//! A backup's record (0.9.57): what someone who can write a backup
//! directory but lacks the database's key must not be able to change
//! unseen.
//!
//! Every finished pass writes `AUTH` into the backup directory: the
//! manifest's digest, a digest of every file it names (a store dump: of its
//! pairs, in order), and a chain digest over every record of the backup's
//! log up to the last one the pass copied, all under one MAC. A pass that
//! rewrites a key file or the manifest first adds the new digest to
//! `AUTH.pending`, under the MAC too and bound to the pass, so a pass
//! stopped part way leaves files that equal either the record or a pending
//! entry of the next pass: the backup still restores, to the record's end.
//!
//! A restore has no key: it digests what it reads, compares with the
//! record (damage shows there), and writes what it computed beside the
//! record into the restored directory (`auth/restored`). The restored
//! database's first open checks the MACs and the digests, and only then
//! writes its state record.
//!
//! The key comes from the state record's key, so both processes of split
//! auth hold it.

use std::path::Path;

use crypt_io::{
    Zeroizing,
    hash::{Blake3Hasher, blake3},
    mac,
};

use crate::{
    core::{
        codec::{Reader, Writer},
        fs as nfs,
        record::Seq,
    },
    error::{Error, Result},
};

/// The record, in the backup directory.
pub(crate) const RECORD_FILE: &str = "AUTH";
/// Digests a pass wrote ahead of the files they name.
pub(crate) const PENDING_FILE: &str = "AUTH.pending";
/// The manifest's name among pending entries.
pub(crate) const MANIFEST_ITEM: &str = "BACKUP";
/// In a restored database's `auth/`: what the restore read, for its first
/// open to check.
pub(crate) const RESTORED_FILE: &str = "restored";
/// In a database restored from a backup without a record (by
/// [`restore_unauthenticated`](crate::restore_unauthenticated)).
pub(crate) const UNAUTHENTICATED_FILE: &str = "restored-unauthenticated";

const RECORD_MAGIC: &[u8; 8] = b"NXDBAUTH";
const PENDING_MAGIC: &[u8; 8] = b"NXDBPEND";
const RESTORED_MAGIC: &[u8; 8] = b"NXDBREST";
const FORMAT: u16 = 1;
const BACKUP_LABEL: &[u8] = b"nex-db 2026 backup record";
const MAX_PENDING: usize = 4096;

/// The key of every backup record, from the state record's key.
pub(crate) fn backup_key(state_key: &[u8; 32]) -> Zeroizing<[u8; 32]> {
    Zeroizing::new(mac::blake3_keyed(state_key, BACKUP_LABEL))
}

fn damaged(what: &'static str) -> Error {
    Error::corrupt(what, 0)
}

fn check_mac(key: &[u8; 32], signed: &[u8], tag: &[u8], what: &'static str) -> Result<()> {
    mac::blake3_keyed_check(key, signed, tag).map_err(|_| damaged(what))
}

/// One step of the chain digest over a backup's log.
pub(crate) fn chain(previous: &[u8; 32], record: &[u8]) -> [u8; 32] {
    let mut h = Blake3Hasher::new();
    h.update(previous);
    h.update(&(record.len() as u64).to_le_bytes());
    h.update(record);
    h.finalize()
}

/// The digest of a file's bytes.
pub(crate) fn file_digest(bytes: &[u8]) -> [u8; 32] {
    blake3(bytes)
}

/// The digest of a store dump, over its records in order.
pub(crate) struct DumpDigest(Blake3Hasher);

impl DumpDigest {
    pub(crate) fn new() -> Self {
        DumpDigest(Blake3Hasher::new())
    }

    pub(crate) fn add(&mut self, record: &[u8]) {
        self.0.update(&(record.len() as u64).to_le_bytes());
        self.0.update(record);
    }

    pub(crate) fn finish(self) -> [u8; 32] {
        self.0.finalize()
    }
}

/// What a finished pass vouches for.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Record {
    /// The pass that wrote it, from 1.
    pub(crate) pass: u64,
    pub(crate) base: Seq,
    pub(crate) from: Seq,
    /// The digest of the manifest's bytes.
    pub(crate) manifest: [u8; 32],
    /// The backup log's last record the record covers.
    pub(crate) end: Seq,
    /// That record's offset in the backup log.
    pub(crate) end_at: u64,
    /// The chain digest over the backup log up to `end`.
    pub(crate) chain: [u8; 32],
    /// Each item of the manifest: its kind, path, and digest.
    pub(crate) items: Vec<(u8, String, [u8; 32])>,
}

impl Record {
    fn body(&self) -> Result<Vec<u8>> {
        let mut out = Vec::with_capacity(128 + self.items.len() * 64);
        let mut w = Writer::new(&mut out);
        w.bytes(RECORD_MAGIC);
        w.u16(FORMAT);
        w.u64(self.pass);
        w.u64(self.base);
        w.u64(self.from);
        w.bytes(&self.manifest);
        w.u64(self.end);
        w.u64(self.end_at);
        w.bytes(&self.chain);
        w.u16(
            u16::try_from(self.items.len())
                .map_err(|_| Error::invalid("backup", "too many files"))?,
        );
        for (kind, rel, digest) in &self.items {
            w.u8(*kind);
            w.str16(rel)?;
            w.bytes(digest);
        }
        Ok(out)
    }

    /// The record's bytes, under `key`.
    pub(crate) fn encode(&self, key: &[u8; 32]) -> Result<Vec<u8>> {
        let mut out = self.body()?;
        let tag = mac::blake3_keyed(key, &out);
        out.extend_from_slice(&tag);
        Ok(out)
    }

    /// The record in `bytes`, its MAC unchecked: a restore has no key.
    pub(crate) fn decode(bytes: &[u8]) -> Result<Record> {
        let what = "the backup record";
        let signed = bytes
            .len()
            .checked_sub(32)
            .map(|at| &bytes[..at])
            .ok_or_else(|| damaged(what))?;
        let mut r = Reader::new(signed, what, 0);
        if r.fixed::<8>()? != *RECORD_MAGIC {
            return Err(damaged(what));
        }
        let format = r.u16()?;
        if format != FORMAT {
            return Err(Error::NewerFormat { what, format });
        }
        let pass = r.u64()?;
        let base = r.u64()?;
        let from = r.u64()?;
        let manifest = r.fixed::<32>()?;
        let end = r.u64()?;
        let end_at = r.u64()?;
        let chain = r.fixed::<32>()?;
        let mut items = Vec::new();
        for _ in 0..r.u16()? {
            let kind = r.u8()?;
            let rel = r.str16()?.to_owned();
            items.push((kind, rel, r.fixed::<32>()?));
        }
        r.finish()?;
        Ok(Record {
            pass,
            base,
            from,
            manifest,
            end,
            end_at,
            chain,
            items,
        })
    }

    /// Check the MAC of the record in `bytes`.
    pub(crate) fn check(bytes: &[u8], key: &[u8; 32]) -> Result<()> {
        let what = "the backup record";
        let at = bytes.len().checked_sub(32).ok_or_else(|| damaged(what))?;
        check_mac(key, &bytes[..at], &bytes[at..], what)
    }

    /// The record of the backup in `dir`, with its bytes.
    pub(crate) fn read(dir: &Path) -> Result<Option<(Record, Vec<u8>)>> {
        match nfs::read_optional(&dir.join(RECORD_FILE))? {
            Some(bytes) => Ok(Some((Record::decode(&bytes)?, bytes))),
            None => Ok(None),
        }
    }

    pub(crate) fn write(&self, dir: &Path, key: &[u8; 32]) -> Result<()> {
        nfs::write_atomic(&dir.join(RECORD_FILE), &self.encode(key)?)
    }

    /// The digest the record names for `rel` (the manifest's, for
    /// [`MANIFEST_ITEM`]).
    pub(crate) fn digest_of(&self, rel: &str) -> Option<[u8; 32]> {
        if rel == MANIFEST_ITEM {
            return Some(self.manifest);
        }
        self.items
            .iter()
            .find(|(_, r, _)| r == rel)
            .map(|(_, _, d)| *d)
    }
}

/// A digest a pass wrote ahead of the file it names.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Pending {
    pass: u64,
    rel: String,
    digest: [u8; 32],
    tag: [u8; 32],
}

fn pending_signed(base: Seq, from: Seq, pass: u64, rel: &str, digest: &[u8; 32]) -> Vec<u8> {
    let mut out = Vec::with_capacity(64 + rel.len());
    out.extend_from_slice(b"pending");
    out.extend_from_slice(&base.to_le_bytes());
    out.extend_from_slice(&from.to_le_bytes());
    out.extend_from_slice(&pass.to_le_bytes());
    out.extend_from_slice(&(rel.len() as u64).to_le_bytes());
    out.extend_from_slice(rel.as_bytes());
    out.extend_from_slice(digest);
    out
}

fn encode_pending(entries: &[Pending]) -> Result<Vec<u8>> {
    let mut out = Vec::new();
    let mut w = Writer::new(&mut out);
    w.bytes(PENDING_MAGIC);
    w.u16(FORMAT);
    w.u32(u32::try_from(entries.len()).map_err(|_| Error::invalid("backup", "too many"))?);
    for e in entries {
        w.u64(e.pass);
        w.str16(&e.rel)?;
        w.bytes(&e.digest);
        w.bytes(&e.tag);
    }
    Ok(out)
}

/// The pending entries in `bytes`, their MACs unchecked.
pub(crate) fn decode_pending(bytes: &[u8]) -> Result<Vec<Pending>> {
    let what = "the backup's pending digests";
    let mut r = Reader::new(bytes, what, 0);
    if r.fixed::<8>()? != *PENDING_MAGIC {
        return Err(damaged(what));
    }
    let format = r.u16()?;
    if format != FORMAT {
        return Err(Error::NewerFormat { what, format });
    }
    let count = r.u32()? as usize;
    if count > MAX_PENDING {
        return Err(damaged(what));
    }
    let mut entries = Vec::with_capacity(count);
    for _ in 0..count {
        entries.push(Pending {
            pass: r.u64()?,
            rel: r.str16()?.to_owned(),
            digest: r.fixed::<32>()?,
            tag: r.fixed::<32>()?,
        });
    }
    r.finish()?;
    Ok(entries)
}

/// The pending entries of the backup in `dir`, with the file's bytes
/// (empty when there is none).
pub(crate) fn read_pending(dir: &Path) -> Result<(Vec<Pending>, Vec<u8>)> {
    match nfs::read_optional(&dir.join(PENDING_FILE))? {
        Some(bytes) => Ok((decode_pending(&bytes)?, bytes)),
        None => Ok((Vec::new(), Vec::new())),
    }
}

/// Where a pass adds its pending digests: the backup directory, the key,
/// and the pass.
#[derive(Clone)]
pub(crate) struct PendingWriter {
    pub(crate) dir: std::path::PathBuf,
    pub(crate) key: Zeroizing<[u8; 32]>,
    pub(crate) base: Seq,
    pub(crate) from: Seq,
    pub(crate) pass: u64,
}

impl std::fmt::Debug for PendingWriter {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PendingWriter")
            .field("pass", &self.pass)
            .finish_non_exhaustive()
    }
}

impl PendingWriter {
    /// Add `digest` for `rel` before the file is written. Cost: a write
    /// and sync of the small pending file.
    pub(crate) fn add(&self, rel: &str, digest: [u8; 32]) -> Result<()> {
        let (mut entries, _) = read_pending(&self.dir)?;
        if entries
            .iter()
            .any(|e| e.pass == self.pass && e.rel == rel && e.digest == digest)
        {
            return Ok(());
        }
        // Entries of earlier passes are void: dropped.
        entries.retain(|e| e.pass == self.pass);
        if entries.len() >= MAX_PENDING {
            return Err(Error::invalid(
                "backup",
                "too many files changed in one pass",
            ));
        }
        let signed = pending_signed(self.base, self.from, self.pass, rel, &digest);
        entries.push(Pending {
            pass: self.pass,
            rel: rel.to_owned(),
            digest,
            tag: mac::blake3_keyed(&self.key, &signed),
        });
        nfs::write_atomic(&self.dir.join(PENDING_FILE), &encode_pending(&entries)?)
    }
}

/// Remove the pending entries once the pass's record is written.
pub(crate) fn clear_pending(dir: &Path) -> Result<()> {
    remove_synced(&dir.join(PENDING_FILE))
}

/// Remove a file written with `write_atomic` (and its `.next` copy), and
/// sync its directory. A file that is not there is fine.
pub(crate) fn remove_synced(path: &Path) -> Result<()> {
    let mut removed = false;
    for p in [path.to_path_buf(), nfs::next_of(path)] {
        match std::fs::remove_file(&p) {
            Ok(()) => removed = true,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => return Err(Error::storage("removing a file", e)),
        }
    }
    match path.parent() {
        Some(dir) if removed => nfs::sync_names(dir),
        _ => Ok(()),
    }
}

/// Whether `digest` is the one `record` names for `rel`, or one the pass
/// after it wrote ahead. Without the key: a restore's first check.
pub(crate) fn accepts(record: &Record, pending: &[Pending], rel: &str, digest: &[u8; 32]) -> bool {
    record.digest_of(rel).as_ref() == Some(digest)
        || pending
            .iter()
            .any(|e| e.pass == record.pass + 1 && e.rel == rel && e.digest == *digest)
}

/// Whether `pending` holds an entry of the pass after `record`: a pass of
/// this version that stopped after it announced a file. A version before
/// 0.9.57 writes none.
pub(crate) fn pass_stopped(record: &Record, pending: &[Pending]) -> bool {
    pending.iter().any(|e| e.pass == record.pass + 1)
}

/// Check the MAC of every pending entry of the pass after `record`.
pub(crate) fn check_pending(key: &[u8; 32], record: &Record, pending: &[Pending]) -> Result<()> {
    for e in pending.iter().filter(|e| e.pass == record.pass + 1) {
        let signed = pending_signed(record.base, record.from, e.pass, &e.rel, &e.digest);
        check_mac(key, &signed, &e.tag, "the backup's pending digests")?;
    }
    Ok(())
}

/// What a restore read: the record and pending entries as they were, and
/// the digests it computed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Restored {
    pub(crate) record: Vec<u8>,
    pub(crate) pending: Vec<u8>,
    pub(crate) manifest: [u8; 32],
    pub(crate) items: Vec<(String, [u8; 32])>,
    pub(crate) end: Seq,
    pub(crate) chain: [u8; 32],
}

impl Restored {
    pub(crate) fn encode(&self) -> Result<Vec<u8>> {
        let mut out = Vec::new();
        let mut w = Writer::new(&mut out);
        w.bytes(RESTORED_MAGIC);
        w.u16(FORMAT);
        w.bytes32(&self.record)?;
        w.bytes32(&self.pending)?;
        w.bytes(&self.manifest);
        w.u16(
            u16::try_from(self.items.len())
                .map_err(|_| Error::invalid("backup", "too many files"))?,
        );
        for (rel, digest) in &self.items {
            w.str16(rel)?;
            w.bytes(digest);
        }
        w.u64(self.end);
        w.bytes(&self.chain);
        Ok(out)
    }

    pub(crate) fn decode(bytes: &[u8]) -> Result<Restored> {
        let what = "the restored backup's digests";
        let mut r = Reader::new(bytes, what, 0);
        if r.fixed::<8>()? != *RESTORED_MAGIC {
            return Err(damaged(what));
        }
        let format = r.u16()?;
        if format != FORMAT {
            return Err(Error::NewerFormat { what, format });
        }
        let record = r.bytes32()?.to_vec();
        let pending = r.bytes32()?.to_vec();
        let manifest = r.fixed::<32>()?;
        let mut items = Vec::new();
        for _ in 0..r.u16()? {
            let rel = r.str16()?.to_owned();
            items.push((rel, r.fixed::<32>()?));
        }
        let end = r.u64()?;
        let chain = r.fixed::<32>()?;
        r.finish()?;
        Ok(Restored {
            record,
            pending,
            manifest,
            items,
            end,
            chain,
        })
    }

    /// Check, with the key, that the restore read what a pass of this
    /// database wrote: the MACs, then every digest it computed.
    pub(crate) fn check(&self, state_key: &[u8; 32]) -> Result<()> {
        let changed = || damaged("the restored backup (changed without the key)");
        let key = backup_key(state_key);
        Record::check(&self.record, &key).map_err(|_| changed())?;
        let record = Record::decode(&self.record)?;
        let pending = if self.pending.is_empty() {
            Vec::new()
        } else {
            decode_pending(&self.pending)?
        };
        check_pending(&key, &record, &pending).map_err(|_| changed())?;
        if !accepts(&record, &pending, MANIFEST_ITEM, &self.manifest) {
            return Err(changed());
        }
        for (rel, digest) in &self.items {
            if !accepts(&record, &pending, rel, digest) {
                return Err(changed());
            }
        }
        if self.end != record.end || self.chain != record.chain {
            return Err(changed());
        }
        Ok(())
    }

    /// After [`check`](Self::check): every item the record names is in the
    /// directory as the record (or a pending entry) says, by `live`, the
    /// digests [`live_digests`](crate::backup::live_digests) read from it
    /// before the stores opened.
    pub(crate) fn check_live(&self, live: &[(String, [u8; 32])]) -> Result<()> {
        let record = Record::decode(&self.record)?;
        let pending = if self.pending.is_empty() {
            Vec::new()
        } else {
            decode_pending(&self.pending)?
        };
        for (_, rel, _) in &record.items {
            let found = live.iter().find(|(r, _)| r == rel).map(|(_, d)| d);
            if !found.is_some_and(|d| accepts(&record, &pending, rel, d)) {
                return Err(damaged(
                    "the restored database (its files are not the ones the backup's record names)",
                ));
            }
        }
        Ok(())
    }
}

/// Tests only: restore a backup whose key file a test changed. The record
/// refuses that at the restore (checked here): `Corrupt`, or, when a pass
/// stopped before it announced a file left log records past the record,
/// `BackupExtendedByOlderVersion`, as for a later pass by an older version,
/// which the files cannot be told from. The replay's answer to a
/// damaged slot is then reached as for a backup without a record: restored
/// unauthenticated, accepted, and opened.
#[cfg(all(test, feature = "auth"))]
pub(crate) fn open_changed_backup(
    backup: &Path,
    into: &Path,
    point: crate::RestorePoint,
) -> Result<crate::Database> {
    let checked = into.with_extension("checked");
    let refused = crate::restore(backup, &checked, point);
    assert!(
        refused.as_ref().is_err_and(|e| {
            e.is_corrupt() || matches!(e, Error::BackupExtendedByOlderVersion { .. })
        }),
        "the record let a changed key file through: {refused:?}"
    );
    let _ = std::fs::remove_dir_all(&checked);
    for file in [RECORD_FILE, PENDING_FILE] {
        remove_synced(&backup.join(file))?;
    }
    let _ = crate::restore_unauthenticated(backup, into, point)?;
    assert!(matches!(
        crate::open(into),
        Err(Error::BackupBeforeAuthentication)
    ));
    let _ = crate::reauthenticate(into, crate::Keys::default())?;
    crate::open(into)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn record() -> Record {
        Record {
            pass: 3,
            base: 10,
            from: 8,
            manifest: [1; 32],
            end: 40,
            end_at: 999,
            chain: [2; 32],
            items: vec![(1, "core/catalog.ckpt".to_owned(), [3; 32])],
        }
    }

    #[test]
    fn test_a_record_round_trips_and_fails_its_mac_when_changed() {
        let key = [7; 32];
        let mut bytes = record().encode(&key).unwrap();
        assert_eq!(Record::decode(&bytes).unwrap(), record());
        Record::check(&bytes, &key).unwrap();
        assert!(Record::check(&bytes, &[8; 32]).is_err());
        bytes[20] ^= 1;
        assert!(Record::check(&bytes, &key).is_err());
    }

    #[test]
    fn test_pending_entries_count_only_for_the_next_pass() {
        let dir = std::env::temp_dir().join(format!(
            "nex-db-pending-{}-{}",
            std::process::id(),
            id_forge::ulid::Ulid::new()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let r = record();
        let writer = |pass| PendingWriter {
            dir: dir.clone(),
            key: Zeroizing::new([7; 32]),
            base: r.base,
            from: r.from,
            pass,
        };
        writer(4).add("auth/keys", [5; 32]).unwrap();
        let (pending, _) = read_pending(&dir).unwrap();
        assert!(accepts(&r, &pending, "auth/keys", &[5; 32]));
        check_pending(&[7; 32], &r, &pending).unwrap();
        assert!(check_pending(&[8; 32], &r, &pending).is_err());
        // An entry of another pass, even under the key, is not accepted.
        writer(5).add("auth/keys", [6; 32]).unwrap();
        let (pending, _) = read_pending(&dir).unwrap();
        assert!(!accepts(&r, &pending, "auth/keys", &[6; 32]));
        clear_pending(&dir).unwrap();
        assert!(read_pending(&dir).unwrap().0.is_empty());
        std::fs::remove_dir_all(dir).ok();
    }
}
