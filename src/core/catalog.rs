//! The catalog: engine 0.
//!
//! The catalog binds every collection to one engine, for good, and keeps the
//! collection's definition: bytes the engine checked when the collection was
//! created and that only the engine interprets. Its changes
//! are ordinary log records (`kind = Catalog`), applied like any other
//! section, so catalog and data agree at every sequence number. After each
//! change the whole catalog is written to `core/catalog.ckpt` (atomic
//! replace, BLAKE3 checksum), so recovery never needs the catalog's log
//! records again. A checkpoint that fails its checksum keeps the database
//! closed.

use std::{
    borrow::Cow,
    path::PathBuf,
    sync::{Arc, Mutex, OnceLock, PoisonError, RwLock},
};

use super::{
    codec::{Reader, Writer},
    fs,
    record::{Section, Seq},
    state::{StateRecord, catalog_digest},
};
use crate::{
    engine::{Conflict, Engine, EngineId, Staged},
    error::{Error, Result},
    feed::Change,
};

/// Catalog checkpoint file name, inside `core/`.
pub(crate) const CHECKPOINT: &str = "catalog.ckpt";

/// Format version of the catalog section and checkpoint. Format 2 added the
/// collection definition; format 1 was never released.
const FORMAT: u16 = 2;

/// The format of a catalog that holds the commit keys collection (0.9.29):
/// laid out as format 2, under a number older versions refuse, so a
/// database with commit keys enabled does not open in a version that would
/// commit without recording them. Its define section is written in it too.
const FORMAT_COMMIT_KEYS: u16 = 3;

/// The format of a catalog with features enabled beyond commit keys
/// (0.9.30): format 2 with a feature mask after the format number. Versions
/// before 0.9.30 refuse it, and a version refuses a mask bit it does not
/// know ([`Error::NewerFormat`]). A section that enables features is
/// written in it too.
const FORMAT_FEATURES: u16 = 4;

/// Feature bit: commit keys (`Database::enable_commit_keys`). Never stored
/// in the mask on its own: it follows from the commit keys collection.
pub(crate) const FEATURE_COMMIT_KEYS: u64 = 1;
/// Feature bit: content releases (0.9.30).
pub(crate) const FEATURE_RELEASES: u64 = 1 << 1;
/// Every feature bit this version knows.
/// Feature bit: the auth audit chain's records are sealed from the commit
/// that set it (0.9.31). The checkpoint keeps that commit's sequence number
/// after the mask.
pub(crate) const FEATURE_SEALED_AUDIT: u64 = 1 << 2;
/// Feature bit: a content draft whose fields are its published revision's
/// is stored as a mark in its head (0.9.39).
pub(crate) const FEATURE_DRAFT_REFERENCES: u64 = 1 << 3;
/// Feature bit: content types and spaces can keep fewer revisions, and
/// commits can remove revisions (0.9.40).
pub(crate) const FEATURE_REVISION_POLICY: u64 = 1 << 4;
/// Feature bit: content stores keep large values in value files of their
/// own, from the open after the catalog holds it (0.9.44).
pub(crate) const FEATURE_VALUE_FILES: u64 = 1 << 5;
const KNOWN_FEATURES: u64 = FEATURE_COMMIT_KEYS
    | FEATURE_RELEASES
    | FEATURE_SEALED_AUDIT
    | FEATURE_DRAFT_REFERENCES
    | FEATURE_REVISION_POLICY
    | FEATURE_VALUE_FILES;

/// The format a catalog of `collections` with the feature mask `features`
/// is written in.
fn format_for<'c>(collections: impl IntoIterator<Item = &'c Collection>, features: u64) -> u16 {
    if features & !FEATURE_COMMIT_KEYS != 0 {
        FORMAT_FEATURES
    } else if collections
        .into_iter()
        .any(|c| c.engine == EngineId::COMMIT_KEYS)
    {
        FORMAT_COMMIT_KEYS
    } else {
        FORMAT
    }
}

/// Check a catalog format: one this version reads, one a newer version
/// wrote ([`Error::NewerFormat`]: the data is not damaged), or neither
/// (corrupt).
fn check_format(format: u16, what: &'static str, at: u64) -> Result<()> {
    if (FORMAT..=FORMAT_FEATURES).contains(&format) {
        Ok(())
    } else if format > FORMAT_FEATURES {
        Err(Error::NewerFormat { what, format })
    } else {
        Err(Error::corrupt(what, at))
    }
}

/// Check a feature mask: a bit this version does not know was set by a
/// newer one.
fn check_features(features: u64, what: &'static str) -> Result<u64> {
    if features & !KNOWN_FEATURES == 0 {
        Ok(features)
    } else {
        Err(Error::NewerFormat {
            what,
            format: FORMAT_FEATURES,
        })
    }
}

/// The one catalog operation in this version.
const OP_DEFINE: u8 = 1;
/// Replace an existing collection's definition (0.4).
const OP_REDEFINE: u8 = 2;
/// Enable features: a mask of bits to set (0.9.30, format 4 only).
const OP_FEATURES: u8 = 3;
/// The backup taken before value files were enabled: its path and its last
/// commit (0.9.44, format 4 only, after the [`OP_FEATURES`] that sets
/// [`FEATURE_VALUE_FILES`] in the same section).
const OP_VALUE_FILES: u8 = 4;

/// Longest collection name.
pub(crate) const MAX_NAME: usize = 64;

/// Longest collection definition.
pub(crate) const MAX_DEFINITION: usize = 64 * 1024;

/// The default auth realm, created with the database.
pub(crate) const DEFAULT_REALM: Collection = Collection::fixed(1, EngineId::AUTH, "users");

/// The default content space, created with the database.
pub(crate) const DEFAULT_SPACE: Collection = Collection::fixed(2, EngineId::CONTENT, "site");

/// A collection: an id, the engine it belongs to, a name, and the engine's
/// definition of it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Collection {
    pub(crate) id: u32,
    pub(crate) engine: EngineId,
    pub(crate) name: Cow<'static, str>,
    pub(crate) definition: Cow<'static, [u8]>,
}

impl Collection {
    const fn fixed(id: u32, engine: EngineId, name: &'static str) -> Self {
        Collection {
            id,
            engine,
            name: Cow::Borrowed(name),
            definition: Cow::Borrowed(&[]),
        }
    }
}

#[derive(Debug, Default)]
struct State {
    through: Seq,
    collections: Vec<Collection>,
    /// Features enabled with [`OP_FEATURES`]; commit keys follow from
    /// their collection instead.
    features: u64,
    /// The commit that enabled [`FEATURE_SEALED_AUDIT`]: audit records of
    /// later commits are sealed.
    sealed_audit_from: Option<Seq>,
    /// The backup taken before [`FEATURE_VALUE_FILES`] was enabled.
    value_files_backup: Option<SwitchBackup>,
}

/// The backup a one-way switch took first: where it went and the last
/// commit it holds.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct SwitchBackup {
    pub(crate) path: String,
    pub(crate) position: Seq,
}

/// The catalog engine.
#[derive(Debug)]
pub(crate) struct Catalog {
    path: PathBuf,
    state: RwLock<State>,
    /// The digest of the checkpoint on disk; `None` before the first.
    digest: Mutex<Option<[u8; 32]>>,
    /// The state record, told of each new checkpoint before and after it
    /// replaces the old one.
    record: OnceLock<Arc<StateRecord>>,
}

impl Catalog {
    /// Load the catalog from `core/catalog.ckpt`, or start empty when the
    /// file does not exist.
    pub(crate) fn open(core_dir: &std::path::Path) -> Result<Self> {
        let path = core_dir.join(CHECKPOINT);
        let (state, digest) = match fs::read_optional(&path)? {
            Some(bytes) => (decode_checkpoint(&bytes)?, Some(catalog_digest(&bytes))),
            None => (State::default(), None),
        };
        Ok(Catalog {
            path,
            state: RwLock::new(state),
            digest: Mutex::new(digest),
            record: OnceLock::new(),
        })
    }

    /// The digest of the checkpoint on disk; `None` before the first.
    pub(crate) fn digest(&self) -> Option<[u8; 32]> {
        *self.digest.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// From now on, tell `record` of each new checkpoint.
    pub(crate) fn set_record(&self, record: Arc<StateRecord>) {
        let _ = self.record.set(record);
    }

    /// True when no checkpoint was ever written.
    pub(crate) fn is_empty(&self) -> bool {
        let state = self.state.read().unwrap_or_else(PoisonError::into_inner);
        state.through == 0 && state.collections.is_empty()
    }

    /// The collection with `id`, if defined.
    pub(crate) fn collection(&self, id: u32) -> Option<Collection> {
        let state = self.state.read().unwrap_or_else(PoisonError::into_inner);
        state.collections.iter().find(|c| c.id == id).cloned()
    }

    /// True when `id` is defined and bound to `engine`. Checked for every
    /// section before it reaches its engine; allocates nothing.
    pub(crate) fn binds(&self, id: u32, engine: EngineId) -> bool {
        let state = self.state.read().unwrap_or_else(PoisonError::into_inner);
        state
            .collections
            .iter()
            .any(|c| c.id == id && c.engine == engine)
    }

    /// Every collection, in id order.
    pub(crate) fn collections(&self) -> Vec<Collection> {
        let state = self.state.read().unwrap_or_else(PoisonError::into_inner);
        let mut all = state.collections.clone();
        all.sort_by_key(|c| c.id);
        all
    }

    /// The collection named `name`, if defined.
    #[cfg_attr(not(any(feature = "auth", feature = "content")), allow(dead_code))]
    pub(crate) fn named(&self, name: &str) -> Option<Collection> {
        let state = self.state.read().unwrap_or_else(PoisonError::into_inner);
        state.collections.iter().find(|c| c.name == name).cloned()
    }

    /// The features enabled: the mask's bits, and commit keys when their
    /// collection is defined.
    pub(crate) fn features(&self) -> u64 {
        let state = self.state.read().unwrap_or_else(PoisonError::into_inner);
        let keys = state
            .collections
            .iter()
            .any(|c| c.engine == EngineId::COMMIT_KEYS);
        state.features | if keys { FEATURE_COMMIT_KEYS } else { 0 }
    }

    /// The commit that enabled sealed audit records, when one did: records
    /// of every later commit are sealed.
    pub(crate) fn sealed_audit_from(&self) -> Option<Seq> {
        self.state
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .sealed_audit_from
    }

    /// The backup taken before value files were enabled, once they are.
    #[cfg_attr(not(any(feature = "auth", feature = "content")), allow(dead_code))]
    pub(crate) fn value_files_backup(&self) -> Option<SwitchBackup> {
        self.state
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .value_files_backup
            .clone()
    }

    /// The id the next new collection gets: one above the highest in use.
    #[cfg_attr(not(any(feature = "auth", feature = "content")), allow(dead_code))]
    pub(crate) fn next_id(&self) -> Option<u32> {
        let state = self.state.read().unwrap_or_else(PoisonError::into_inner);
        state
            .collections
            .iter()
            .map(|c| c.id)
            .max()
            .unwrap_or(0)
            .checked_add(1)
    }
}

/// The ids of the collections a catalog section at `seq` defines.
///
/// # Errors
///
/// [`Error::Unreadable`] when the section does not decode.
pub(crate) fn defined_by(seq: Seq, section: &Section<'_>) -> Result<Vec<u32>> {
    check_format(section.format, "a catalog section", seq)?;
    if section.flags != 0 {
        return Err(Error::corrupt("a catalog section format", seq));
    }
    let mut ids = Vec::new();
    let mut r = Reader::new(section.body, "a catalog section", seq);
    while !r.is_empty() {
        match r.u8()? {
            OP_DEFINE => {
                ids.push(r.u32()?);
                let _engine = r.u16()?;
                let _name = r.str16()?;
                let _definition = r.bytes32()?;
            }
            OP_REDEFINE => {
                let _id = r.u32()?;
                let _definition = r.bytes32()?;
            }
            OP_FEATURES if section.format == FORMAT_FEATURES => {
                let _ = check_features(r.u64()?, "a catalog feature")?;
            }
            OP_VALUE_FILES if section.format == FORMAT_FEATURES => {
                let _path = r.str16()?;
                let _position = r.u64()?;
            }
            _ => return Err(Error::corrupt("a catalog operation", seq)),
        }
    }
    Ok(ids)
}

impl CatalogStaged {
    /// Work that defines `collections`.
    pub(crate) fn define(collections: Vec<Collection>) -> CatalogStaged {
        CatalogStaged {
            defines: collections,
            redefines: Vec::new(),
            features: 0,
            value_files_backup: None,
        }
    }

    /// Work that enables the features `mask` names.
    pub(crate) fn enable(mask: u64) -> CatalogStaged {
        CatalogStaged {
            defines: Vec::new(),
            redefines: Vec::new(),
            features: mask,
            value_files_backup: None,
        }
    }

    /// Work that enables value files, recording the backup taken first.
    #[cfg_attr(not(feature = "content"), allow(dead_code))]
    pub(crate) fn enable_value_files(backup: SwitchBackup) -> CatalogStaged {
        CatalogStaged {
            defines: Vec::new(),
            redefines: Vec::new(),
            features: FEATURE_VALUE_FILES,
            value_files_backup: Some(backup),
        }
    }

    /// Work that replaces the definition of collection `id`.
    #[cfg_attr(not(feature = "auth"), allow(dead_code))]
    pub(crate) fn redefine(id: u32, definition: Vec<u8>) -> CatalogStaged {
        CatalogStaged {
            defines: Vec::new(),
            redefines: vec![(id, definition)],
            features: 0,
            value_files_backup: None,
        }
    }
}

impl Engine for Catalog {
    fn id(&self) -> EngineId {
        EngineId::CATALOG
    }

    fn name(&self) -> &'static str {
        "catalog"
    }

    fn format(&self) -> u16 {
        FORMAT
    }

    fn define(&self, _definition: &[u8]) -> Result<()> {
        Err(Error::invalid("engine", "the catalog holds no collections"))
    }

    fn apply(&self, seq: Seq, section: &Section<'_>, _changes: &mut Vec<Change>) -> Result<()> {
        check_format(section.format, "a catalog section", seq)?;
        if section.flags != 0 {
            return Err(Error::corrupt("a catalog section format", seq));
        }
        let mut state = self.state.write().unwrap_or_else(PoisonError::into_inner);
        if seq <= state.through {
            return Ok(());
        }
        let mut next = state.collections.clone();
        let mut features = state.features;
        let mut sealed_audit_from = state.sealed_audit_from;
        let mut value_files_backup = state.value_files_backup.clone();
        let mut r = Reader::new(section.body, "a catalog section", seq);
        while !r.is_empty() {
            let op = r.u8()?;
            if op == OP_VALUE_FILES && section.format == FORMAT_FEATURES {
                let path = r.str16()?;
                let position = r.u64()?;
                if features & FEATURE_VALUE_FILES == 0 {
                    return Err(Error::corrupt(
                        "a catalog change (a switch backup without its feature)",
                        seq,
                    ));
                }
                if value_files_backup.is_none() {
                    value_files_backup = Some(SwitchBackup {
                        path: path.to_owned(),
                        position,
                    });
                }
                continue;
            }
            if op == OP_FEATURES && section.format == FORMAT_FEATURES {
                features |= check_features(r.u64()?, "a catalog feature")? & !FEATURE_COMMIT_KEYS;
                if features & FEATURE_SEALED_AUDIT != 0 && sealed_audit_from.is_none() {
                    sealed_audit_from = Some(seq);
                }
                continue;
            }
            if op == OP_REDEFINE {
                let id = r.u32()?;
                let definition = r.bytes32()?;
                let Some(existing) = next.iter_mut().find(|c| c.id == id) else {
                    return Err(Error::corrupt("a catalog change (no collection)", seq));
                };
                existing.definition = definition.to_vec().into();
                continue;
            }
            if op != OP_DEFINE {
                return Err(Error::corrupt("a catalog operation", seq));
            }
            let id = r.u32()?;
            let engine = EngineId(r.u16()?);
            let name = r.str16()?;
            let definition = r.bytes32()?;
            match next.iter().find(|c| c.id == id || c.name == name) {
                // A collection's engine and definition never change here.
                Some(existing)
                    if existing.engine != engine
                        || existing.id != id
                        || *existing.definition != *definition =>
                {
                    return Err(Error::corrupt("a catalog change (rebinding)", seq));
                }
                Some(_) => {}
                None => next.push(Collection {
                    id,
                    engine,
                    name: name.to_owned().into(),
                    definition: definition.to_vec().into(),
                }),
            }
        }
        let bytes = encode_checkpoint(
            seq,
            &next,
            features,
            sealed_audit_from,
            value_files_backup.as_ref(),
        )?;
        let digest = catalog_digest(&bytes);
        if let Some(record) = self.record.get() {
            record.catalog_next(digest)?;
        }
        crash_point!();
        fs::write_atomic(&self.path, &bytes)?;
        crash_point!();
        if let Some(record) = self.record.get() {
            record.catalog_written(digest)?;
        }
        *self.digest.lock().unwrap_or_else(PoisonError::into_inner) = Some(digest);
        state.collections = next;
        state.features = features;
        state.sealed_audit_from = sealed_audit_from;
        state.value_files_backup = value_files_backup;
        state.through = seq;
        Ok(())
    }

    fn durable_through(&self) -> Seq {
        self.state
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .through
    }

    fn checkpoint(&self, upto: Seq) -> Result<Seq> {
        // Every change is written as it is applied, so the catalog holds
        // everything through any point.
        Ok(upto.max(self.durable_through()))
    }

    fn reclaim(&self, _watermark: Seq) {}
}

/// Catalog work in one transaction.
#[derive(Debug)]
pub(crate) struct CatalogStaged {
    defines: Vec<Collection>,
    redefines: Vec<(u32, Vec<u8>)>,
    /// Feature bits to set.
    features: u64,
    /// The backup taken before value files, with [`FEATURE_VALUE_FILES`].
    value_files_backup: Option<SwitchBackup>,
}

impl Staged for CatalogStaged {
    fn engine(&self) -> EngineId {
        EngineId::CATALOG
    }

    fn collection(&self) -> u32 {
        0
    }

    fn is_empty(&self) -> bool {
        self.defines.is_empty() && self.redefines.is_empty() && self.features == 0
    }

    fn validate(&self, _snapshot: Seq) -> std::result::Result<(), Conflict> {
        // Catalog changes run alone, inside the commit lock.
        Ok(())
    }

    fn reserve(&self, _seq: Seq) {}

    fn format(&self) -> Option<u16> {
        Some(format_for(&self.defines, self.features))
    }

    fn encode(&self, _seq: Seq, out: &mut Vec<u8>) -> Result<()> {
        let mut w = Writer::new(out);
        for c in &self.defines {
            if c.name.is_empty() || c.name.len() > MAX_NAME {
                return Err(Error::invalid("collection name", "must be 1 to 64 bytes"));
            }
            if c.definition.len() > MAX_DEFINITION {
                return Err(Error::invalid(
                    "collection definition",
                    "larger than 64 KiB",
                ));
            }
            w.u8(OP_DEFINE);
            w.u32(c.id);
            w.u16(c.engine.0);
            w.str16(&c.name)?;
            w.bytes32(&c.definition)?;
        }
        for (id, definition) in &self.redefines {
            if definition.len() > MAX_DEFINITION {
                return Err(Error::invalid(
                    "collection definition",
                    "larger than 64 KiB",
                ));
            }
            w.u8(OP_REDEFINE);
            w.u32(*id);
            w.bytes32(definition)?;
        }
        if self.features != 0 {
            w.u8(OP_FEATURES);
            w.u64(self.features);
        }
        if let Some(backup) = &self.value_files_backup {
            w.u8(OP_VALUE_FILES);
            w.str16(&backup.path)?;
            w.u64(backup.position);
        }
        Ok(())
    }
}

fn encode_checkpoint(
    through: Seq,
    collections: &[Collection],
    features: u64,
    sealed_audit_from: Option<Seq>,
    value_files_backup: Option<&SwitchBackup>,
) -> Result<Vec<u8>> {
    let mut buf = Vec::new();
    let mut w = Writer::new(&mut buf);
    let format = format_for(collections, features);
    w.u16(format);
    if format == FORMAT_FEATURES {
        let keys = collections
            .iter()
            .any(|c| c.engine == EngineId::COMMIT_KEYS);
        w.u64(features | if keys { FEATURE_COMMIT_KEYS } else { 0 });
        if features & FEATURE_SEALED_AUDIT != 0 {
            w.u64(sealed_audit_from.ok_or_else(|| {
                Error::corrupt("the catalog (sealed audit without its commit)", through)
            })?);
        }
        if features & FEATURE_VALUE_FILES != 0 {
            let backup = value_files_backup.ok_or_else(|| {
                Error::corrupt("the catalog (value files without their backup)", through)
            })?;
            w.str16(&backup.path)?;
            w.u64(backup.position);
        }
    }
    w.u64(through);
    w.u32(u32::try_from(collections.len()).map_err(|_| Error::invalid("catalog", "too large"))?);
    for c in collections {
        w.u32(c.id);
        w.u16(c.engine.0);
        w.str16(&c.name)?;
        w.bytes32(&c.definition)?;
    }
    let sum = crypt_io::hash::blake3(&buf);
    buf.extend_from_slice(&sum);
    Ok(buf)
}

fn decode_checkpoint(bytes: &[u8]) -> Result<State> {
    let corrupt = || Error::corrupt("the catalog checkpoint", 0);
    let split = bytes.len().checked_sub(32).ok_or_else(corrupt)?;
    let (body, sum) = bytes.split_at(split);
    if crypt_io::hash::blake3(body)[..] != *sum {
        return Err(corrupt());
    }
    let mut r = Reader::new(body, "the catalog checkpoint", 0);
    let format = r.u16()?;
    check_format(format, "the catalog checkpoint", 0)?;
    let features = if format == FORMAT_FEATURES {
        check_features(r.u64()?, "a catalog feature")? & !FEATURE_COMMIT_KEYS
    } else {
        0
    };
    let sealed_audit_from = if features & FEATURE_SEALED_AUDIT != 0 {
        Some(r.u64()?)
    } else {
        None
    };
    let value_files_backup = if features & FEATURE_VALUE_FILES != 0 {
        Some(SwitchBackup {
            path: r.str16()?.to_owned(),
            position: r.u64()?,
        })
    } else {
        None
    };
    let through = r.u64()?;
    let count = r.u32()?;
    let mut collections = Vec::new();
    for _ in 0..count {
        let id = r.u32()?;
        let engine = EngineId(r.u16()?);
        let name = r.str16()?.to_owned().into();
        let definition = r.bytes32()?.to_vec().into();
        collections.push(Collection {
            id,
            engine,
            name,
            definition,
        });
    }
    r.finish()?;
    Ok(State {
        through,
        collections,
        features,
        sealed_audit_from,
        value_files_backup,
    })
}

/// Runs this module's decoders on `data`, for fuzzing and tests. Errors are
/// expected; a panic, a hang, or an allocation the input asked for is a bug.
#[cfg(any(fuzzing, test))]
pub(crate) fn fuzz(data: &[u8]) {
    let _ = decode_checkpoint(data);
    let section = Section {
        engine: EngineId::CATALOG,
        collection: 0,
        format: FORMAT,
        flags: 0,
        body: data,
    };
    let _ = defined_by(1, &section);
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_dir() -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "nex-db-catalog-{}-{}",
            std::process::id(),
            id_forge::ulid::Ulid::new()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn section(body: &[u8]) -> Section<'_> {
        Section {
            engine: EngineId::CATALOG,
            flags: 0,
            format: FORMAT,
            collection: 0,
            body,
        }
    }

    fn bootstrap_body() -> Vec<u8> {
        let mut body = Vec::new();
        CatalogStaged::define(vec![DEFAULT_REALM, DEFAULT_SPACE])
            .encode(1, &mut body)
            .unwrap();
        body
    }

    /// Re-stamp a checkpoint with `format`, its checksum made good.
    fn stamped(bytes: &[u8], format: u16) -> Vec<u8> {
        let mut body = bytes[..bytes.len() - 32].to_vec();
        body[..2].copy_from_slice(&format.to_le_bytes());
        let sum = crypt_io::hash::blake3(&body);
        body.extend_from_slice(&sum[..]);
        body
    }

    /// Formats 2 and 3 read; a format above 3 is a newer version's, not
    /// damage; 0 and 1 are corrupt. A catalog section is checked the same.
    #[test]
    fn test_catalog_formats_newer_and_unknown() {
        let bytes = encode_checkpoint(7, &[], 0, None, None).unwrap();
        assert_eq!(u16::from_le_bytes([bytes[0], bytes[1]]), FORMAT);
        for format in [FORMAT, FORMAT_COMMIT_KEYS] {
            assert!(decode_checkpoint(&stamped(&bytes, format)).is_ok());
        }
        for format in [5, u16::MAX] {
            let err = decode_checkpoint(&stamped(&bytes, format)).unwrap_err();
            assert!(
                matches!(err, Error::NewerFormat { format: f, .. } if f == format),
                "{err:?}"
            );
            assert!(err.to_string().contains("made by a newer nex-db"), "{err}");
            assert_eq!(err.code(), "NEX-1015");
        }
        for format in [0, 1] {
            let err = decode_checkpoint(&stamped(&bytes, format)).unwrap_err();
            assert!(matches!(err, Error::Unreadable { .. }), "{err:?}");
        }
        let body = bootstrap_body();
        let mut newer = section(&body);
        newer.format = 5;
        assert!(matches!(
            defined_by(1, &newer),
            Err(Error::NewerFormat { format: 5, .. })
        ));
    }

    /// Features: the mask survives a checkpoint; only format 4 carries it;
    /// a bit this version does not know is a newer version's.
    #[test]
    fn test_features_round_trip_and_unknown_bits_are_newer() {
        let bytes = encode_checkpoint(7, &[], FEATURE_RELEASES, None, None).unwrap();
        assert_eq!(u16::from_le_bytes([bytes[0], bytes[1]]), FORMAT_FEATURES);
        assert_eq!(
            decode_checkpoint(&bytes).unwrap().features,
            FEATURE_RELEASES
        );
        let none = encode_checkpoint(7, &[], 0, None, None).unwrap();
        assert_eq!(u16::from_le_bytes([none[0], none[1]]), FORMAT);
        let keys = Collection::fixed(3, EngineId::COMMIT_KEYS, ".commit-keys");
        let only_keys = encode_checkpoint(7, std::slice::from_ref(&keys), 0, None, None).unwrap();
        assert_eq!(
            u16::from_le_bytes([only_keys[0], only_keys[1]]),
            FORMAT_COMMIT_KEYS
        );
        // An unknown bit, its checksum made good.
        let mut body = bytes[..bytes.len() - 32].to_vec();
        body[2..10].copy_from_slice(&(FEATURE_RELEASES | (1 << 9)).to_le_bytes());
        let sum = crypt_io::hash::blake3(&body);
        body.extend_from_slice(&sum[..]);
        let err = decode_checkpoint(&body).unwrap_err();
        assert!(matches!(err, Error::NewerFormat { .. }), "{err:?}");

        // A section enabling a feature applies, and the catalog reports it.
        let dir = temp_dir();
        let catalog = Catalog::open(&dir).unwrap();
        let mut out = Vec::new();
        let staged = CatalogStaged::enable(FEATURE_RELEASES);
        assert_eq!(Staged::format(&staged), Some(FORMAT_FEATURES));
        staged.encode(1, &mut out).unwrap();
        let mut enabling = section(&out);
        enabling.format = FORMAT_FEATURES;
        catalog.apply(1, &enabling, &mut Vec::new()).unwrap();
        assert_eq!(catalog.features(), FEATURE_RELEASES);
        drop(catalog);
        assert_eq!(Catalog::open(&dir).unwrap().features(), FEATURE_RELEASES);
        // Format 2 knows no feature operation.
        let mut plain = section(&out);
        plain.format = FORMAT;
        assert!(defined_by(2, &plain).is_err());
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Sealed audit records start at the commit that enabled them, kept
    /// across checkpoints and not moved by enabling again.
    #[test]
    fn test_sealed_audit_keeps_the_commit_that_enabled_it() {
        let dir = temp_dir();
        let catalog = Catalog::open(&dir).unwrap();
        assert_eq!(catalog.sealed_audit_from(), None);
        let enable = |seq: Seq, mask: u64| {
            let mut out = Vec::new();
            CatalogStaged::enable(mask).encode(1, &mut out).unwrap();
            let mut s = section(&out);
            s.format = FORMAT_FEATURES;
            catalog.apply(seq, &s, &mut Vec::new()).unwrap();
        };
        enable(3, FEATURE_RELEASES);
        assert_eq!(catalog.sealed_audit_from(), None);
        enable(9, FEATURE_SEALED_AUDIT);
        enable(12, FEATURE_SEALED_AUDIT | FEATURE_RELEASES);
        assert_eq!(catalog.sealed_audit_from(), Some(9));
        assert_eq!(catalog.features(), FEATURE_SEALED_AUDIT | FEATURE_RELEASES);
        drop(catalog);
        let catalog = Catalog::open(&dir).unwrap();
        assert_eq!(catalog.sealed_audit_from(), Some(9));
        assert_eq!(catalog.features(), FEATURE_SEALED_AUDIT | FEATURE_RELEASES);
        // A checkpoint with the bit and no commit cannot be written; one
        // cut short of its commit is corrupt.
        assert!(encode_checkpoint(7, &[], FEATURE_SEALED_AUDIT, None, None).is_err());
        let bytes = encode_checkpoint(7, &[], FEATURE_SEALED_AUDIT, Some(5), None).unwrap();
        let mut body = bytes[..bytes.len() - 32].to_vec();
        body.truncate(10);
        let sum = crypt_io::hash::blake3(&body);
        body.extend_from_slice(&sum[..]);
        assert!(decode_checkpoint(&body).is_err());
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// The backup recorded with value files comes back from the checkpoint,
    /// and the bit is never written without it.
    #[test]
    fn test_value_files_checkpoint_keeps_its_backup() {
        assert!(encode_checkpoint(7, &[], FEATURE_VALUE_FILES, None, None).is_err());
        let backup = SwitchBackup {
            path: "D:/backups/site-before-value-files".to_owned(),
            position: 41,
        };
        let bytes = encode_checkpoint(
            7,
            &[],
            FEATURE_VALUE_FILES | FEATURE_SEALED_AUDIT,
            Some(5),
            Some(&backup),
        )
        .unwrap();
        let state = decode_checkpoint(&bytes).unwrap();
        assert_eq!(state.value_files_backup, Some(backup));
        assert_eq!(state.sealed_audit_from, Some(5));
        assert_eq!(state.features, FEATURE_VALUE_FILES | FEATURE_SEALED_AUDIT);
    }

    #[test]
    fn test_apply_bootstrap_persists_across_open() {
        let dir = temp_dir();
        let catalog = Catalog::open(&dir).unwrap();
        assert!(catalog.is_empty());
        catalog
            .apply(1, &section(&bootstrap_body()), &mut Vec::new())
            .unwrap();
        drop(catalog);

        let catalog = Catalog::open(&dir).unwrap();
        assert_eq!(catalog.durable_through(), 1);
        assert_eq!(catalog.collection(1), Some(DEFAULT_REALM));
        assert_eq!(catalog.collection(2), Some(DEFAULT_SPACE));
        assert!(catalog.binds(1, EngineId::AUTH));
        assert!(!catalog.binds(1, EngineId::CONTENT));
        assert_eq!(catalog.next_id(), Some(3));
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn test_definition_round_trips_through_checkpoint() {
        let dir = temp_dir();
        let catalog = Catalog::open(&dir).unwrap();
        let mut body = Vec::new();
        CatalogStaged::define(vec![Collection {
            id: 7,
            engine: EngineId(9),
            name: "notes".into(),
            definition: b"def".to_vec().into(),
        }])
        .encode(1, &mut body)
        .unwrap();
        catalog.apply(1, &section(&body), &mut Vec::new()).unwrap();
        drop(catalog);
        let catalog = Catalog::open(&dir).unwrap();
        let notes = catalog.named("notes").unwrap();
        assert_eq!((notes.id, &*notes.definition), (7, &b"def"[..]));
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn test_defined_by_lists_definitions_not_redefinitions() {
        let mut body = bootstrap_body();
        CatalogStaged::redefine(1, b"policy".to_vec())
            .encode(2, &mut body)
            .unwrap();
        assert_eq!(defined_by(1, &section(&body)).unwrap(), vec![1, 2]);
        let cut = &body[..body.len() - 1];
        assert!(matches!(
            defined_by(1, &section(cut)),
            Err(Error::Unreadable { .. })
        ));
        assert!(matches!(
            defined_by(1, &section(&[9])),
            Err(Error::Unreadable { .. })
        ));
    }

    #[test]
    fn test_apply_same_seq_twice_is_skipped() {
        let dir = temp_dir();
        let catalog = Catalog::open(&dir).unwrap();
        catalog
            .apply(1, &section(&bootstrap_body()), &mut Vec::new())
            .unwrap();
        catalog
            .apply(1, &section(b"garbage"), &mut Vec::new())
            .unwrap();
        assert_eq!(catalog.durable_through(), 1);
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn test_apply_engine_rebinding_is_corrupt() {
        let dir = temp_dir();
        let catalog = Catalog::open(&dir).unwrap();
        catalog
            .apply(1, &section(&bootstrap_body()), &mut Vec::new())
            .unwrap();
        let mut body = Vec::new();
        CatalogStaged::define(vec![Collection::fixed(1, EngineId::CONTENT, "users")])
            .encode(2, &mut body)
            .unwrap();
        assert!(matches!(
            catalog.apply(2, &section(&body), &mut Vec::new()),
            Err(Error::Unreadable { .. })
        ));
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn test_open_damaged_checkpoint_is_corrupt() {
        let dir = temp_dir();
        let catalog = Catalog::open(&dir).unwrap();
        catalog
            .apply(1, &section(&bootstrap_body()), &mut Vec::new())
            .unwrap();
        drop(catalog);
        let path = dir.join(CHECKPOINT);
        let mut bytes = std::fs::read(&path).unwrap();
        bytes[4] ^= 1;
        std::fs::write(&path, bytes).unwrap();
        assert!(matches!(Catalog::open(&dir), Err(Error::Unreadable { .. })));
        std::fs::remove_dir_all(dir).unwrap();
    }
}
