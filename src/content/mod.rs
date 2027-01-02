//! The content engine: entities, their drafts and revisions, and routes.
//!
//! Entities live in an lsm-db store in `content/store/` (its own write-ahead
//! log is off: the commit log is the write-ahead log). Per entity the store
//! keeps a head (identity, the working draft, what is published) and its
//! fixed revisions. Routes are stored too, so the route index is rebuilt at
//! open from them alone, and `apply` updates the index in the same commit as
//! the entity it points to.
//!
//! Staging computes every record a commit writes (heads, revisions, routes);
//! `apply` stores them as they are, so a replay writes the same bytes.

pub(crate) mod assets;
mod cache;
mod drafts;
pub(crate) mod entity;
pub(crate) mod keyed;
#[cfg(all(test, nex_latency))]
mod latency;
pub(crate) mod lists;
pub(crate) mod locale;
#[cfg(all(test, nex_measure))]
mod measure;
mod paths;
pub(crate) mod related;
pub(crate) mod releases;
mod route_cache;
pub(crate) mod schedule;
pub(crate) mod seal;
pub(crate) mod search;
mod store;
mod tree;
pub(crate) mod types;

use std::{
    collections::{HashMap, HashSet},
    fmt,
    ops::Bound,
    path::{Path, PathBuf},
    sync::{
        Arc, Mutex, PoisonError, RwLock,
        atomic::{AtomicBool, AtomicU64, Ordering},
    },
    time::SystemTime,
};

use store::{Batch, DUE_KEYED, DUE_SEALED, META_KEYED, Store};

use self::{
    cache::EntryCache,
    entity::{
        Action, Body, DraftFields, Entity, Entry, Head, Patch, Published, Revision, RevisionInfo,
        RouteEntry, RouteKind, Status, Visibility, decode_route, encode_route, ref_set,
    },
    keyed::IndexKey,
    lists::{Cursor, Listing, Page},
    locale::{Locale, SpaceSpec},
    route_cache::RouteCache,
    schedule::{Schedules, Wake},
    search::{Hits, Search, SearchIndex},
    types::{Revisions, Rule, Type, TypeIndex, Types},
};
use crate::{
    Database,
    core::{
        codec::{Reader, Writer},
        conflict::ConflictTable,
        now_ms,
        pipeline::SnapshotGuard,
        record::{Section, Seq},
        versions::{Lookup, Prior, Versions},
    },
    engine::{Conflict, Engine, EngineId, Staged},
    error::{Error, Result},
    feed::Change,
    ids::{AccountId, EntityId, ReleaseId},
};

/// Deepest a page tree goes: an entity has at most 64 ancestors.
const MAX_DEPTH: usize = 64;

/// Conflict key of an entity's place in the page tree: written by a parent
/// change for the entity and each ancestor of its new parent, so two
/// concurrent changes that together make a cycle never both land.
fn tree_conflict(rid: EntityId) -> Vec<u8> {
    let mut key = Vec::with_capacity(17);
    key.push(b'p');
    key.extend_from_slice(rid.as_bytes());
    key
}

/// Section format 1 (0.1 to 0.3): create operations only. Read, never
/// written.
const FORMAT_CREATE_ONLY: u16 = 1;
/// Section format 2, written from 0.4.
const FORMAT: u16 = 2;

/// Create an entity from a 0.1 to 0.3 record (format 1 sections only).
const OP_CREATE: u8 = 1;
/// Store an entity's head.
const OP_PUT_HEAD: u8 = 2;
/// Store a fixed revision.
const OP_PUT_REVISION: u8 = 3;
/// Set a route.
const OP_PUT_ROUTE: u8 = 4;
/// Remove a route.
const OP_DELETE_ROUTE: u8 = 5;
/// Replace the space's settings.
const OP_SET_SPACE: u8 = 6;
/// Replace the space's types.
const OP_SET_TYPES: u8 = 7;
/// Remove an entity and its revisions.
const OP_DELETE_ENTITY: u8 = 8;
/// Record that an entity refers to another.
const OP_PUT_LINK: u8 = 9;
/// Remove such a record.
const OP_DELETE_LINK: u8 = 10;
/// Nothing to change: the first section under a re-key's new keys (0.9.18).
const OP_REKEYED: u8 = 11;
/// Store a release's head (0.9.30).
const OP_PUT_RELEASE: u8 = 12;
/// Remove a release, its items, and its schedule (0.9.30).
const OP_DELETE_RELEASE: u8 = 13;
/// Store one item of a release (0.9.30).
const OP_PUT_RELEASE_ITEM: u8 = 14;
/// Remove one item of a release (0.9.30).
const OP_DELETE_RELEASE_ITEM: u8 = 15;
/// Remove one revision of an entity, outside its revision policy (0.9.40).
const OP_DELETE_REVISION: u8 = 16;

/// Most entities one delete removes, counting those it cascades to.
const MAX_CASCADE: usize = 1000;

/// The status an entity's old path redirects with when the path changes.
const MOVED: u16 = 301;

/// Key of the store's applied-through mark.
const META_APPLIED: &[u8] = b"\0meta/applied";

/// Key of the sequence number the listing rows were last written at: equal
/// to [`META_APPLIED`] when they follow every head. A store from before the
/// rows, or one a build without them wrote to, has another value or none,
/// and its rows are built again at open.
const META_LISTS: &[u8] = b"\0meta/lists";

/// Key of the sequence number the page tree, schedule, and unique value
/// rows were last written at: equal to [`META_APPLIED`] when they follow
/// every head. A store from before them, or one a build without them wrote
/// to, has another value or none, and its rows are built again at open.
const META_INDEXES: &[u8] = b"\0meta/indexes";

/// Key of the sequence number the draft route rows were last written at:
/// equal to [`META_APPLIED`] when they follow every head. A store from
/// before them (0.9.23 and earlier), or one such a build wrote to, has
/// another value or none, and its rows are built again at open.
const META_DRAFTS: &[u8] = b"\0meta/drafts";

/// Key of the sequence number the path rows (`content::paths`) were last
/// written at: equal to [`META_APPLIED`] when they follow every route
/// write. A store from before them (0.9.26 and earlier), or one such a
/// build wrote to, has another value or none: rows that no longer open are
/// dropped and rows for the heads' paths are added at open.
const META_PATHS: &[u8] = b"\0meta/paths";

/// The applied mark at which the asset hash rows were last written: equal
/// to [`META_APPLIED`] when they follow every head. A store from before
/// them, or one an older build wrote to, has them written again at open.
const META_ASSETS: &[u8] = b"\0meta/assets";

/// Where the pass that seals values again stood at the last checkpoint
/// (since 0.9.59): the generation it seals under (u32), whether its round
/// had sealed anything (a byte), and the key it goes on from. An open under
/// that generation goes on from there rather than from the first key.
/// Written with the checkpoint's flush, after the values it sealed, so a
/// position on disk never runs ahead of them; gone once a round finds
/// nothing left. Earlier versions ignore it.
const META_RESEAL: &[u8] = b"\0meta/reseal";

/// Heads read at a time when a store opens, and listing rows written at a
/// time when they are built.
const OPEN_PAGE: usize = 4096;

/// A sequence number the store keeps under `key`.
fn read_mark(store: &Store, key: &[u8]) -> Result<Option<Seq>> {
    store
        .get(key)?
        .map(|bytes| {
            let bytes: [u8; 8] = match bytes.as_slice() {
                [seq @ .., APPLIED_KEYED] if seq.len() == 8 => seq,
                seq => seq,
            }
            .try_into()
            .map_err(|_| Error::corrupt("the content store mark", 0))?;
            Ok(u64::from_le_bytes(bytes))
        })
        .transpose()
}

/// Last byte of the applied mark of a store whose rows are under keyed
/// digests, after the sequence number: versions before 0.9.20 read the mark
/// first at every open and refuse 9 bytes as damage, so they never open
/// such a store and miss its rows.
const APPLIED_KEYED: u8 = 1;

/// Put the applied mark `seq` into `batch`: with [`APPLIED_KEYED`] after it
/// when the store's rows are under keyed digests.
fn put_applied(batch: &mut Batch, keyed: bool, seq: Seq) {
    let mut mark = [0u8; 9];
    mark[..8].copy_from_slice(&seq.to_le_bytes());
    mark[8] = APPLIED_KEYED;
    batch.put(META_APPLIED, if keyed { &mark[..] } else { &mark[..8] });
}

/// True when the store's applied mark says its rows are under keyed
/// digests.
fn applied_is_keyed(store: &Store) -> Result<bool> {
    Ok(store.get(META_APPLIED)?.is_some_and(|mark| mark.len() == 9))
}

/// The first key after every key that starts with `prefix` (which ends in
/// a tag byte below 0xFF).
fn prefix_end(prefix: &[u8]) -> Vec<u8> {
    let mut end = prefix.to_vec();
    if let Some(last) = end.last_mut() {
        *last += 1;
    }
    end
}

/// Move the route rows stored under their site and path to keyed digests of
/// them, a page at a time: each page is written under the digests and
/// deleted under the names in one batch, so a crash between pages leaves
/// each route in one place, and the next open moves the rest. A route
/// value is opened under its old key and sealed under the new one (each
/// is its associated data).
fn key_routes(store: &Store, collection: u32) -> Result<()> {
    let Some(index) = store.index() else {
        return Ok(());
    };
    let prefix = route_prefix(collection);
    let mut from = Bound::Included(prefix.clone());
    let end = Bound::Excluded(prefix_end(&prefix));
    loop {
        let page = store.scan_limit((from, end.clone()), OPEN_PAGE)?;
        let full = page.len() == OPEN_PAGE;
        let mut batch = Batch::new();
        let mut last = None;
        for (key, value) in page {
            let bad = || Error::corrupt("a route key", 0);
            let rest = key.get(prefix.len()..).ok_or_else(bad)?;
            let at = rest.iter().position(|b| *b == 0).ok_or_else(bad)?;
            let site = std::str::from_utf8(&rest[..at]).map_err(|_| bad())?;
            let path = std::str::from_utf8(&rest[at + 1..]).map_err(|_| bad())?;
            batch.put(index.route_key(collection, site, path), value);
            batch.delete(key.clone());
            last = Some(key);
        }
        let Some(last) = last else {
            return Ok(());
        };
        crash_point!();
        store.write(batch)?;
        if !full {
            return Ok(());
        }
        from = Bound::Excluded(last);
    }
}

/// True when the store holds a row under `prefix`, as stored.
fn any_row(store: &Store, prefix: &[u8]) -> Result<bool> {
    let range = (
        Bound::Included(prefix.to_vec()),
        Bound::Excluded(prefix_end(prefix)),
    );
    Ok(store.keys_limit(range, 1)?.next().is_some())
}

/// Delete every key under `prefix`, a page at a time, each page starting
/// after the last (not at the prefix, where it would pass the deletions
/// before it again).
fn drop_rows(store: &Store, prefix: &[u8]) -> Result<()> {
    let mut from = Bound::Included(prefix.to_vec());
    let end = Bound::Excluded(prefix_end(prefix));
    loop {
        let page = store.keys_limit((from, end.clone()), OPEN_PAGE)?;
        let full = page.len() == OPEN_PAGE;
        let mut batch = Batch::new();
        let mut last = None;
        for key in page {
            batch.delete(key.clone());
            last = Some(key);
        }
        let Some(last) = last else {
            return Ok(());
        };
        store.write(batch)?;
        if !full {
            return Ok(());
        }
        from = Bound::Excluded(last);
    }
}

fn prefix(collection: u32, tag: u8) -> Vec<u8> {
    let mut key = Vec::with_capacity(48);
    key.extend_from_slice(&collection.to_be_bytes());
    key.push(tag);
    key
}

fn entity_prefix(collection: u32) -> Vec<u8> {
    prefix(collection, b'e')
}

fn entity_key(collection: u32, rid: EntityId) -> Vec<u8> {
    let mut key = entity_prefix(collection);
    key.extend_from_slice(rid.as_bytes());
    key
}

/// [`entity_key`] on the stack, for reads that must not allocate.
fn entity_key_array(collection: u32, rid: EntityId) -> [u8; 21] {
    let mut key = [0; 21];
    key[..4].copy_from_slice(&collection.to_be_bytes());
    key[4] = b'e';
    key[5..].copy_from_slice(rid.as_bytes());
    key
}

fn revision_prefix(collection: u32, rid: EntityId) -> Vec<u8> {
    let mut key = prefix(collection, b'v');
    key.extend_from_slice(rid.as_bytes());
    key
}

fn revision_key(collection: u32, rid: EntityId, n: u32) -> Vec<u8> {
    let mut key = revision_prefix(collection, rid);
    key.extend_from_slice(&n.to_be_bytes());
    key
}

fn link_prefix(collection: u32, target: EntityId) -> Vec<u8> {
    let mut key = prefix(collection, b'b');
    key.extend_from_slice(target.as_bytes());
    key
}

/// The stored record that `source` refers to `target`: found by a scan of
/// the target's prefix.
fn link_key(collection: u32, target: EntityId, source: EntityId) -> Vec<u8> {
    let mut key = link_prefix(collection, target);
    key.extend_from_slice(source.as_bytes());
    key
}

/// Conflict key of the references to `target`: written by a commit that
/// adds one and by a commit that deletes the target, so the two never
/// both land.
fn link_conflict(target: EntityId) -> Vec<u8> {
    let mut key = Vec::with_capacity(17);
    key.push(b'l');
    key.extend_from_slice(target.as_bytes());
    key
}

fn space_key(collection: u32) -> Vec<u8> {
    prefix(collection, b'm')
}

/// Conflict key of the space's settings.
const SPACE_CONFLICT_KEY: &[u8] = b"m";

fn types_key(collection: u32) -> Vec<u8> {
    prefix(collection, b't')
}

/// Conflict key of the space's types.
const TYPES_CONFLICT_KEY: &[u8] = b"t";

fn route_prefix(collection: u32) -> Vec<u8> {
    prefix(collection, b'r')
}

/// The store key of a route: a keyed digest of its site and path when there
/// is an index key, or the two as they are.
fn stored_route_key(index: Option<&IndexKey>, collection: u32, site: &str, path: &str) -> Vec<u8> {
    if let Some(index) = index {
        return index.route_key(collection, site, path).to_vec();
    }
    let mut key = route_prefix(collection);
    key.extend_from_slice(site.as_bytes());
    key.push(0);
    key.extend_from_slice(path.as_bytes());
    key
}

/// Run `f` on the stored key of a route, built on the stack (always under
/// an index key, and when short without one), so a read takes no
/// allocation for it.
fn with_route_key<T>(
    index: Option<&IndexKey>,
    collection: u32,
    site: &str,
    path: &str,
    f: impl FnOnce(&[u8]) -> T,
) -> T {
    if let Some(index) = index {
        return f(&index.route_key(collection, site, path));
    }
    let mut buf = [0u8; 256];
    let len = 5 + site.len() + 1 + path.len();
    if len > buf.len() {
        return f(&stored_route_key(None, collection, site, path));
    }
    buf[..4].copy_from_slice(&collection.to_be_bytes());
    buf[4] = b'r';
    buf[5..5 + site.len()].copy_from_slice(site.as_bytes());
    buf[5 + site.len()] = 0;
    buf[6 + site.len()..len].copy_from_slice(path.as_bytes());
    f(&buf[..len])
}

/// Conflict-table key for a route.
fn route_key(site: &str, path: &str) -> Vec<u8> {
    let mut key = Vec::with_capacity(2 + site.len() + path.len());
    key.push(b'r');
    key.extend_from_slice(site.as_bytes());
    key.push(0);
    key.extend_from_slice(path.as_bytes());
    key
}

/// Why a [`compact`](Database::compact) is due: see
/// [`Database::compact_due`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
#[non_exhaustive]
pub struct CompactDue {
    pub(crate) sealed: bool,
    pub(crate) keyed: bool,
}

impl CompactDue {
    /// True when content stored in plaintext was sealed, or still is to be
    /// sealed ([`Database::encrypt_content`] does it), and its plaintext
    /// may still be in the stores' older files.
    #[must_use]
    pub fn sealed(&self) -> bool {
        self.sealed
    }

    /// True when route, unique value, or listing rows stored under their
    /// names were moved to keyed digests of them (0.9.20), and the names
    /// may still be in the stores' older files.
    #[must_use]
    pub fn keyed(&self) -> bool {
        self.keyed
    }

    /// True when either reason holds.
    #[must_use]
    pub fn any(&self) -> bool {
        self.sealed || self.keyed
    }

    /// The reasons in a store's compaction record.
    pub(crate) fn from_record(due: u8) -> CompactDue {
        CompactDue {
            sealed: due & DUE_SEALED != 0,
            keyed: due & DUE_KEYED != 0,
        }
    }
}

/// Why a store holding plaintext keeps the database closed (0.9.57).
const PLAINTEXT_STORE: &str = "a content store holding plaintext (values from before 0.9.18, to be \
     sealed by 0.9.56's encrypt_content, or values written without the key)";

/// The content engine.
pub(crate) struct ContentEngine {
    collection: u32,
    dir: PathBuf,
    store: Store,
    /// Highest seq the store holds (in memory or on disk).
    applied: AtomicU64,
    /// Highest seq the store holds on disk: the mark at the last flush.
    durable: AtomicU64,
    /// Keeps a checkpoint's mark from interleaving with an apply's batch.
    writing: Mutex<()>,
    routes: RouteCache,
    /// Published bodies by locale, word by word.
    search: SearchIndex,
    /// The earliest schedule; the schedules are rows in the store.
    schedules: Schedules,
    /// The space's default locale and fallback chains.
    space: RwLock<SpaceSpec>,
    /// The space's types, and what they index.
    types: RwLock<Types>,
    type_index: Mutex<TypeIndex>,
    /// False while the unique value rows are written again for changed
    /// types: a checkpoint then leaves [`META_INDEXES`] behind, so a crash
    /// before they are done builds them again at open.
    indexes_follow: AtomicBool,
    /// False when the open could not check the path rows for ones no key
    /// opens (this process held no keys): [`META_PATHS`] is then left
    /// behind, so an open that holds the keys checks again.
    paths_follow: bool,
    /// Entity head versions kept for running snapshots.
    versions: Versions,
    /// Published entries read lately, decoded.
    cache: EntryCache,
    conflicts: ConflictTable,
    /// The latest publication time given out or stored: each publication
    /// is later than it, so listings follow publication order even when
    /// the system clock steps back.
    published_ms: AtomicU64,
    /// The highest plaintext section applied: the store is not marked
    /// sealed until its mark is past it.
    last_plain: AtomicU64,
    /// The highest section applied under each key generation: the previous
    /// generation's keys are dropped once the log holds nothing under them.
    sections: Mutex<std::collections::BTreeMap<u32, Seq>>,
    /// Checkpoints that flushed the store, and the count when the pass last
    /// found nothing to seal: what it sealed is on disk once a flush
    /// follows.
    flushes: AtomicU64,
    clean_at: AtomicU64,
    /// True from a re-key in this process until its keys retire: a commit
    /// sealed under the previous keys before the switch may still be on
    /// its way to apply.
    switched: AtomicBool,
    /// The log position of the last re-key's switch: no section under the
    /// previous keys is accepted above it. From the state record at the
    /// open and from the re-key; a replica learns it from the first section
    /// under the new keys it applies, and the state record keeps it.
    switched_at: AtomicU64,
    /// Where the pass that seals values again stands.
    sweep: Mutex<Sweep>,
    /// Values the pass sealed again in this process.
    resealed: AtomicU64,
    /// True once the store is marked sealed on disk, with every value the
    /// pass sealed: a compaction from then on leaves no plaintext.
    sealed_on_disk: AtomicBool,
}

/// The pass that seals the store's values under the current file key.
#[derive(Default)]
struct Sweep {
    /// The position last written as [`META_RESEAL`], to write it only when
    /// it moved.
    saved: Option<Vec<u8>>,
    /// The key the pass goes on from.
    at: Vec<u8>,
    /// The generation the round under way seals under, and whether it has
    /// sealed anything: a round that seals nothing ends the pass.
    round: Option<u32>,
    found: bool,
    /// The generation a whole round found nothing to seal under.
    clean: Option<u32>,
}

impl Sweep {
    /// The pass as the last checkpoint left it ([`META_RESEAL`]), when it
    /// stood under the store's current generation and that generation is
    /// not known clean; else from the start.
    fn resumed(clean: Option<u32>, store: &Store) -> Result<Sweep> {
        let saved = store.get(META_RESEAL)?;
        let mut sweep = Sweep {
            clean,
            saved: saved.clone(),
            ..Sweep::default()
        };
        let current = store.keys().map(|k| k.generation);
        if let Some(bytes) = saved.filter(|b| b.len() >= 5) {
            let generation = u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]);
            if Some(generation) == current && clean != current {
                sweep.round = Some(generation);
                sweep.found = bytes[4] != 0;
                sweep.at = bytes[5..].to_vec();
            }
        }
        Ok(sweep)
    }

    /// The position to keep as [`META_RESEAL`]: `None` once no round is
    /// under way.
    fn position(&self) -> Option<Vec<u8>> {
        let generation = self.round?;
        let mut bytes = generation.to_le_bytes().to_vec();
        bytes.push(u8::from(self.found));
        bytes.extend_from_slice(&self.at);
        Some(bytes)
    }
}

/// Batches of the pass one checkpoint runs, at most: about 4,000 values.
const CHECKPOINT_BATCHES: usize = 16;

impl fmt::Debug for ContentEngine {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ContentEngine")
            .field("collection", &self.collection)
            .field("applied", &self.applied.load(Ordering::Relaxed))
            .finish_non_exhaustive()
    }
}

impl ContentEngine {
    /// Open the store in `dir`, configured by `store`, and rebuild the
    /// in-memory indexes from it; the caches start at `shares`.
    pub(crate) fn open(
        dir: &Path,
        collection: u32,
        keys: Option<seal::SpaceKeys>,
        wake: Arc<Wake>,
        store: lsm_db::LsmConfig,
        shares: crate::budget::Shares,
    ) -> Result<Self> {
        let store = Store::open(crate::core::fs::open_store(dir, store)?, collection, keys)?;
        // Every store holds its sealed mark (0.9.57), and a marked store
        // refuses a value in plaintext. A store without it gets it here: a
        // new one, one a version before 0.9.57 made, or one whose mark was
        // removed. Only if it holds no plaintext: plaintext from before
        // 0.9.18 cannot be told from values written without the key. The
        // mark is written by the first checkpoint, once the open is done:
        // plaintext sections the log still holds (a database 0.8.1 stopped)
        // keep it closed with its files as they were, so 0.9.56 can still
        // seal them.
        // While a re-key's previous keys are held, the mark is not written
        // here: under the current key it would say the re-key's pass is
        // done, and let the previous keys go. The pass writes it.
        if let Some(keys) = store.keys().filter(|_| store.sealed_from().is_none()) {
            if store.holds_plaintext()? {
                return Err(Error::corrupt(PLAINTEXT_STORE, 0));
            }
            if keys.retiring.is_some() {
                store.hold_sealed(0);
            } else {
                store.note_sealed(0);
            }
        }
        // A store under keyed digests needs the index key.
        if store.index().is_none() && applied_is_keyed(&store)? {
            return Err(Error::KeyUnavailable);
        }
        // A store written before keyed digests holds its route, unique
        // value, and listing rows under their names. The applied mark that
        // older versions refuse goes first, so no store file holds a keyed
        // row without it; then the routes move to their digests here, the
        // other rows are written again from the heads below, and the keyed
        // mark is written with them, last.
        let keyed_before = store.is_keyed()?;
        let convert = store.index().is_some() && !keyed_before;
        let recorded = store.recorded_due()?;
        let mut due = store.due();
        if convert {
            // Rows under their names to move or drop: the compaction record
            // says so in the first batch, before any of them changes.
            let legacy = any_row(&store, &route_prefix(collection))?
                || any_row(&store, &lists::prefix(collection, false))?
                || any_row(&store, &types::unique_prefix(collection, false))?
                || any_row(&store, &paths::prefix(collection, false))?;
            let mut batch = Batch::new();
            put_applied(
                &mut batch,
                true,
                read_mark(&store, META_APPLIED)?.unwrap_or(0),
            );
            if legacy {
                due |= DUE_KEYED;
                Store::put_due(&mut batch, due);
            }
            store.write(batch)?;
            store.took_due(due);
            key_routes(&store, collection)?;
            paths::key_rows(&store, collection)?;
        }
        // While a re-key's previous keys are held, no mark is believed: the
        // pass reads every value again, and counts what is left under them.
        let clean = store
            .keys()
            .filter(|keys| keys.retiring.is_none() && store.is_sealed() && store.mark_is_current())
            .map(|keys| keys.generation);
        let applied = read_mark(&store, META_APPLIED)?.unwrap_or(0);
        let search = SearchIndex::new();
        let schedules = Schedules::new(wake);
        let types = match store.get(types_key(collection))? {
            Some(bytes) => Types::decode(&bytes, applied)?,
            None => Types::default(),
        };
        let mut type_index = TypeIndex::default();
        // Listing rows that do not follow every head (a store from before
        // them, or one a build without them wrote to) are dropped and
        // written again from the heads below.
        let rebuild = convert || read_mark(&store, META_LISTS)? != Some(applied);
        if rebuild {
            drop_rows(&store, &lists::prefix(collection, false))?;
            drop_rows(&store, &lists::prefix(collection, true))?;
        }
        // The same for the page tree, schedule, and unique value rows.
        let reindex = convert || read_mark(&store, META_INDEXES)? != Some(applied);
        if reindex {
            drop_rows(&store, &tree::prefix(collection))?;
            drop_rows(&store, &schedule::prefix(collection))?;
            drop_rows(&store, &types::unique_prefix(collection, false))?;
            drop_rows(&store, &types::unique_prefix(collection, true))?;
        }
        // The same for the draft route rows.
        let redraft = convert || read_mark(&store, META_DRAFTS)? != Some(applied);
        if redraft {
            drop_rows(&store, &drafts::prefix(collection, false))?;
            drop_rows(&store, &drafts::prefix(collection, true))?;
        }
        // The same for the asset hash rows.
        let reasset = convert || read_mark(&store, META_ASSETS)? != Some(applied);
        if reasset {
            drop_rows(&store, &assets::prefix(collection, false))?;
            drop_rows(&store, &assets::prefix(collection, true))?;
        }
        // Path rows cannot be built again whole (a redirect's path is in no
        // other row): keep them, drop those a re-key by an older version
        // left unreadable, and add rows for every head's paths.
        let repath = read_mark(&store, META_PATHS)? != Some(applied);
        let checked = repath && paths::drop_unreadable(&store, collection)?;
        let mut rows = Batch::new();
        let mut pending = 0;
        // Entities stored by 0.1 to 0.3 have no route records, and they and
        // heads of the format before have no reference records: those are
        // written now, from the heads.
        let mut links = Batch::new();
        let mut any_links = false;
        let mut published_ms = 0;
        let start = entity_prefix(collection);
        let mut from = Bound::Included(start.clone());
        let end = Bound::Excluded(prefix_end(&start));
        loop {
            let heads = store.scan_limit((from.clone(), end.clone()), OPEN_PAGE)?;
            let full = heads.len() == OPEN_PAGE;
            let mut last = None;
            for (key, value) in heads {
                last = Some(key);
                // An asset's draft rows hold its hash, from its draft's
                // fields; nothing else here reads a draft's fields.
                let mut head = Head::decode(&value, applied, DraftFields::Skip)?;
                if reasset && head.kind == assets::KIND && head.drafts_left_out() {
                    head = Head::decode(
                        &value,
                        applied,
                        DraftFields::Load(&mut |rid, n| {
                            Ok(store
                                .get(revision_key(collection, rid, n))?
                                .map(|bytes| Revision::decode(&bytes, applied))
                                .transpose()?
                                .map(|r| r.body.fields))
                        }),
                    )?;
                }
                let legacy = Head::is_legacy(&value);
                if rebuild {
                    lists::change(&mut rows, store.index(), collection, None, Some(&head))?;
                }
                if reindex {
                    tree::put(&mut rows, collection, &head);
                    schedule::put(&mut rows, collection, &head);
                    for (locale, n) in unique_published(&types, &head) {
                        let keys = unique_keys_at(
                            &store,
                            collection,
                            &types,
                            (&head, legacy),
                            locale,
                            n,
                            &HashMap::new(),
                        )?;
                        for key in keys {
                            rows.put(
                                types::unique_store_key(store.index(), collection, &key),
                                head.rid.as_bytes(),
                            );
                        }
                    }
                }
                if redraft {
                    let _ = drafts::put(&mut rows, store.index(), collection, &head);
                }
                if reasset {
                    let _ = assets::put(&mut rows, store.index(), collection, &head);
                }
                if repath {
                    // The paths revisions were published at: where a move
                    // made by an older build left a 301.
                    let mut recorded = Vec::new();
                    for (_, value) in store.scan_prefix(&revision_prefix(collection, head.rid))? {
                        if let Some(path) = Revision::decode(&value, applied)?.body.path {
                            recorded.push(path);
                        }
                    }
                    let _ = paths::put(&mut rows, store.index(), collection, &head, &recorded)?;
                }
                if rebuild || reindex || redraft || reasset || repath {
                    pending += 1;
                    if pending == OPEN_PAGE {
                        store.write(std::mem::take(&mut rows))?;
                        pending = 0;
                    }
                }
                published_ms = published_ms.max(head.last_published_ms());
                type_index.add(&head);
                search.update(&types, &head, false, |locale, n| {
                    published_body(&store, collection, &head, legacy, locale, n)
                })?;
                if !Head::is_current(&value) {
                    for target in head.refs() {
                        links.put(link_key(collection, target, head.rid), []);
                        any_links = true;
                    }
                }
                // Entities stored by 0.1 to 0.3 have no route records: their
                // routes are written now, from the entities, unless a route
                // record has taken the path since.
                if Head::is_legacy(&value) {
                    let base = head.base();
                    if let Some(path) = base.draft_path() {
                        let key = stored_route_key(store.index(), collection, &head.site, path);
                        if store.get(&key)?.is_none() {
                            links.put(key, encode_route(&page(&head, base.locale, 1)));
                            any_links = true;
                        }
                    }
                }
            }
            match last {
                Some(key) if full => from = Bound::Excluded(key),
                _ => break,
            }
        }
        if rebuild {
            rows.put(META_LISTS, applied.to_le_bytes());
        }
        if reindex {
            rows.put(META_INDEXES, applied.to_le_bytes());
        }
        if redraft {
            rows.put(META_DRAFTS, applied.to_le_bytes());
        }
        if reasset {
            rows.put(META_ASSETS, applied.to_le_bytes());
        }
        if checked {
            rows.put(META_PATHS, applied.to_le_bytes());
        }
        if convert {
            rows.put(META_KEYED, [1]);
        }
        if rebuild || reindex || redraft || reasset || repath {
            store.write(rows)?;
        }
        schedules.refresh(&store, collection)?;
        let space = match store.get(space_key(collection))? {
            Some(bytes) => SpaceSpec::decode(&bytes, applied)?,
            None => SpaceSpec::default(),
        };
        if any_links {
            store.write(links)?;
        }
        // The compaction record. A store holding plaintext where a sealed
        // value belongs is due once it is sealed. A store no version from
        // 0.9.23 on has opened has no record, and what an earlier version
        // converted is unknown: a store holding content that is keyed, or
        // under keys, counts as due.
        if store.keys().is_some() && !store.is_sealed() && store.read_plaintext() {
            due |= DUE_SEALED;
        }
        if recorded.is_none()
            && (any_row(&store, &entity_prefix(collection))?
                || any_row(&store, &route_prefix(collection))?
                || any_row(&store, &prefix(collection, keyed::ROUTE_TAG))?)
        {
            if keyed_before {
                due |= DUE_KEYED;
            }
            if store.keys().is_some() {
                due |= DUE_SEALED;
            }
        }
        // Not flushed here: the record reaches the disk no later than the
        // change it follows (in the same batch, or one written before it),
        // and an open after a crash that lost it finds the same reasons.
        if store.recorded_due()? != Some(due) {
            let mut batch = Batch::new();
            Store::put_due(&mut batch, due);
            store.write(batch)?;
            store.took_due(due);
        }
        let sealed_on_disk = store.is_sealed();
        let sweep = Sweep::resumed(clean, &store)?;
        Ok(ContentEngine {
            collection,
            dir: dir.to_path_buf(),
            store,
            applied: AtomicU64::new(applied),
            durable: AtomicU64::new(applied),
            writing: Mutex::new(()),
            routes: RouteCache::new(shares.route_cache),
            search,
            schedules,
            space: RwLock::new(space),
            types: RwLock::new(types),
            type_index: Mutex::new(type_index),
            indexes_follow: AtomicBool::new(true),
            paths_follow: !repath || checked,
            versions: Versions::new(),
            cache: EntryCache::new(shares.entry_cache),
            conflicts: ConflictTable::new(),
            published_ms: AtomicU64::new(published_ms),
            last_plain: AtomicU64::new(0),
            sections: Mutex::new(std::collections::BTreeMap::new()),
            // A store marked sealed under its current key holds nothing
            // to seal, and that is on disk.
            flushes: AtomicU64::new(1),
            clean_at: AtomicU64::new(if clean.is_some() { 0 } else { u64::MAX }),
            switched: AtomicBool::new(false),
            switched_at: AtomicU64::new(crate::core::state::NOT_SWITCHED),
            sweep: Mutex::new(sweep),
            resealed: AtomicU64::new(0),
            sealed_on_disk: AtomicBool::new(sealed_on_disk),
        })
    }

    /// The store's compaction record: [`DUE_KEYED`] and [`DUE_SEALED`].
    pub(crate) fn compact_due(&self) -> u8 {
        self.store.due()
    }

    /// A publication time: now, or a millisecond after the latest one when
    /// the clock reads earlier.
    fn publish_ms(&self) -> u64 {
        let now = now_ms();
        let mut last = self.published_ms.load(Ordering::Acquire);
        loop {
            let next = now.max(last.saturating_add(1));
            match self.published_ms.compare_exchange_weak(
                last,
                next,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => return next,
                Err(seen) => last = seen,
            }
        }
    }

    /// The space this engine holds.
    pub(crate) fn collection(&self) -> u32 {
        self.collection
    }

    #[cfg_attr(not(feature = "auth"), allow(dead_code))]
    /// The space's keys: `None` only for a store opened without them.
    pub(crate) fn space_keys(&self) -> Option<Arc<seal::SpaceKeys>> {
        self.store.keys()
    }

    /// Run the pass that seals the store's values under the current file
    /// key for at most `batches` batches. True once a whole round finds
    /// nothing left to seal.
    fn sweep(&self, batches: usize) -> Result<bool> {
        let Some(keys) = self.store.keys() else {
            return Ok(true);
        };
        let mut sweep = self.sweep.lock().unwrap_or_else(PoisonError::into_inner);
        if sweep.clean == Some(keys.generation) {
            return Ok(true);
        }
        for _ in 0..batches {
            let generation = self.store.keys().map_or(keys.generation, |k| k.generation);
            if sweep.round != Some(generation) {
                sweep.round = Some(generation);
                sweep.at.clear();
                sweep.found = false;
            }
            let at = std::mem::take(&mut sweep.at);
            let (next, count) = self.store.reseal(&at, &self.writing)?;
            if count > 0 {
                sweep.found = true;
                self.resealed.fetch_add(count as u64, Ordering::AcqRel);
            }
            match next {
                Some(at) => sweep.at = at,
                None if sweep.found => sweep.found = false,
                None => {
                    sweep.clean = Some(generation);
                    sweep.round = None;
                    self.clean_at
                        .store(self.flushes.load(Ordering::Acquire), Ordering::Release);
                    return Ok(true);
                }
            }
        }
        Ok(false)
    }

    /// Write where the pass stands as [`META_RESEAL`] when it moved since
    /// the last write, in the batch the checkpoint's flush makes durable.
    fn save_sweep(&self) -> Result<()> {
        let mut sweep = self.sweep.lock().unwrap_or_else(PoisonError::into_inner);
        let position = sweep.position();
        if position == sweep.saved {
            return Ok(());
        }
        let mut batch = Batch::new();
        match &position {
            Some(bytes) => batch.put(META_RESEAL, bytes),
            None => batch.delete(META_RESEAL),
        }
        self.store.write(batch)?;
        sweep.saved = position;
        Ok(())
    }

    /// Seal every value of the store under the current file key now
    /// (readers and writers go on); the next checkpoint records it.
    pub(crate) fn seal_all(&self) -> Result<()> {
        while !self.sweep(64)? {}
        Ok(())
    }

    #[cfg_attr(not(feature = "auth"), allow(dead_code))]
    /// True while values or log sections of the space are still to be
    /// sealed under the current keys: a conversion from plaintext, or a
    /// re-key, under way.
    pub(crate) fn sealing(&self) -> bool {
        let Some(keys) = self.store.keys() else {
            return false;
        };
        let clean = self
            .sweep
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clean;
        !self.store.is_sealed() || clean != Some(keys.generation) || keys.retiring.is_some()
    }

    #[cfg_attr(not(feature = "auth"), allow(dead_code))]
    /// Values the pass sealed in this process.
    pub(crate) fn resealed_values(&self) -> u64 {
        self.resealed.load(Ordering::Acquire)
    }

    #[cfg_attr(not(feature = "auth"), allow(dead_code))]
    /// Take the keys of a new generation, switched at log position
    /// `switched_at` (see [`set_switched_at`](Self::set_switched_at)); the
    /// previous ones are kept until [`retire`](Self::retire).
    pub(crate) fn rekey_switch(&self, keys: seal::SpaceKeys, switched_at: Seq) {
        self.switched.store(true, Ordering::Release);
        self.switched_at.store(switched_at, Ordering::Release);
        self.store.set_keys(keys);
    }

    /// The log position of the last re-key's switch, from the state record:
    /// a section under the previous keys above it is refused.
    pub(crate) fn set_switched_at(&self, switched_at: Seq) {
        self.switched_at.store(switched_at, Ordering::Release);
    }

    #[cfg_attr(not(feature = "auth"), allow(dead_code))]
    /// True when the previous generation's keys can go: every value is
    /// sealed under the current key and on disk, and the log is truncated
    /// past every section under the previous keys (`floor`). Where one may
    /// still be on its way (after a re-key in this process, or on a
    /// `replica`, which receives what its primary wrote before the re-key),
    /// a section under the current keys must also have followed them all.
    pub(crate) fn ready_to_retire(&self, floor: Seq, replica: bool) -> bool {
        let Some(keys) = self.store.keys() else {
            return true;
        };
        if keys.retiring.is_none() {
            return true;
        }
        let clean = self
            .sweep
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clean;
        if clean != Some(keys.generation)
            || self.flushes.load(Ordering::Acquire) <= self.clean_at.load(Ordering::Acquire)
            || !self.store.mark_is_current()
        {
            return false;
        }
        let sections = self.sections.lock().unwrap_or_else(PoisonError::into_inner);
        let old = sections
            .range(..keys.generation)
            .map(|(_, seq)| *seq)
            .max()
            .unwrap_or(0);
        let new = sections.get(&keys.generation).copied().unwrap_or(0);
        let followed = new > old || !(replica || self.switched.load(Ordering::Acquire));
        followed && floor >= old
    }

    #[cfg_attr(not(feature = "auth"), allow(dead_code))]
    /// Before the previous keys go, after
    /// [`ready_to_retire`](Self::ready_to_retire): true when a value of the
    /// store is still under them, counted from the store itself rather than
    /// from the pass's marks. The pass then runs again from the start.
    pub(crate) fn holds_under_previous(&self) -> Result<bool> {
        if !self.store.holds_under_previous()? {
            return Ok(false);
        }
        let mut sweep = self.sweep.lock().unwrap_or_else(PoisonError::into_inner);
        sweep.clean = None;
        sweep.round = None;
        Ok(true)
    }

    /// Tests only: where the pass stands (as [`META_RESEAL`] keeps it),
    /// and the row on disk.
    #[cfg(all(test, feature = "auth"))]
    pub(crate) fn pass_position(&self) -> (Option<Vec<u8>>, Option<Vec<u8>>) {
        let held = self
            .sweep
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .position();
        (held, self.store.get(META_RESEAL).unwrap())
    }

    /// Tests only: the pass says it is done, after a flush, and the
    /// sealed mark is written under the current key, whatever the store
    /// holds.
    #[cfg(all(test, feature = "auth"))]
    pub(crate) fn pretend_pass_done(&self) {
        let keys = self.store.keys().expect("the space's keys");
        self.sweep
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clean = Some(keys.generation);
        let _ = self.flushes.fetch_max(1, Ordering::AcqRel);
        self.clean_at.store(0, Ordering::Release);
        self.store
            .mark_sealed(self.store.sealed_from().unwrap_or(0))
            .unwrap();
    }

    #[cfg_attr(not(feature = "auth"), allow(dead_code))]
    /// True unless a re-key's previous keys are held and no section under
    /// the current keys was applied since the open.
    pub(crate) fn marked_since_open(&self) -> bool {
        let Some(keys) = self.store.keys() else {
            return true;
        };
        keys.retiring.is_none()
            || self
                .sections
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .contains_key(&keys.generation)
    }

    #[cfg_attr(not(feature = "auth"), allow(dead_code))]
    /// Drop the previous generation's keys.
    pub(crate) fn retire(&self) {
        if let Some(keys) = self.store.keys() {
            self.switched.store(false, Ordering::Release);
            self.store.set_keys(keys.retired());
            self.sections
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .retain(|g, _| *g >= keys.generation);
        }
    }

    /// Take `definition` (as the catalog holds it): the settings a new
    /// space starts with, until `set_space` stores others.
    pub(crate) fn adopt(&self, definition: &[u8]) -> Result<()> {
        if definition.is_empty() || self.store.get(space_key(self.collection))?.is_some() {
            return Ok(());
        }
        *self.space.write().unwrap_or_else(PoisonError::into_inner) =
            SpaceSpec::decode(definition, 0)?;
        Ok(())
    }

    /// The stored head bytes of `rid` as a snapshot at `at` sees them.
    fn head_bytes_at(&self, rid: EntityId, at: Seq) -> Result<Option<Vec<u8>>> {
        Ok(self.head_bytes_latest(rid, at)?.0)
    }

    /// As [`head_bytes_at`](Self::head_bytes_at), and whether they are the
    /// store's latest (no version kept for snapshots stood in for them).
    fn head_bytes_latest(&self, rid: EntityId, at: Seq) -> Result<(Option<Vec<u8>>, bool)> {
        let key = entity_key(self.collection, rid);
        // The store first, the versions second (see `core::versions`).
        let stored = self.store.get(&key)?;
        match self.versions.lookup(&key, at) {
            Lookup::Untracked => Ok((stored, true)),
            Lookup::Tracked { value, newest } => Ok((value.map(|v| v.to_vec()), newest)),
        }
    }

    /// The route at `path` on `site` as a snapshot at `at` sees it: the
    /// cache or the store first, the versions second (see `core::versions`),
    /// as for heads. A cached route is the store's latest, so it answers
    /// when the versions do not track the path; when they do, their version
    /// at `at` answers. Allocates nothing on a cache hit while no snapshot
    /// runs and no commit is being applied.
    fn route_at(&self, site: &str, path: &str, at: Seq) -> Result<Option<RouteEntry>> {
        if let Some(entry) = self.routes.get(site, path) {
            if !self.versions.tracks_any() {
                return Ok(Some(entry));
            }
            return with_route_key(self.store.index(), self.collection, site, path, |key| {
                match self.versions.lookup(key, at) {
                    Lookup::Untracked => Ok(Some(entry)),
                    // Not the cached route when it is newer than the cache:
                    // a commit applied and not yet visible.
                    Lookup::Tracked { value, .. } => {
                        value.as_deref().map(|v| decode_route(v, at)).transpose()
                    }
                }
            });
        }
        let ticket = self.routes.ticket();
        let key = stored_route_key(self.store.index(), self.collection, site, path);
        let stored = self.store.get(&key)?;
        let found = match self.versions.lookup(&key, at) {
            Lookup::Untracked => stored
                .as_deref()
                .map(|v| decode_route(v, at))
                .transpose()?
                .map(|e| (e, true)),
            Lookup::Tracked { value, newest } => value
                .as_deref()
                .map(|v| decode_route(v, at))
                .transpose()?
                .map(|e| (e, newest)),
        };
        if let Some((entry, true)) = found {
            self.routes.fill(ticket, site, path, entry);
        }
        Ok(found.map(|(entry, _)| entry))
    }

    /// The route a preview serves at `path` on `site` as a snapshot at `at`
    /// sees it: the site as if every entity being written, waiting for
    /// review, or published were published from its drafts. A page stays
    /// its entity's while one of the entity's drafts keeps the path; a
    /// draft takes the place of any other route (a redirect, a gone marker,
    /// a canary), as its publish would; a page whose entity's drafts all
    /// left the path redirects to the entity with 301. When the drafts of
    /// several entities set the path, the entity created first answers.
    fn preview_route(&self, site: &str, path: &str, at: Seq) -> Result<Option<RouteEntry>> {
        let route = self.route_at(site, path, at)?;
        let mut moved = None;
        if let Some(
            route @ RouteEntry {
                entity,
                kind: RouteKind::Page,
                canary: false,
                ..
            },
        ) = route
        {
            if let Some(head) = self.head_at(entity, at)? {
                if let Some(entry) = draft_page(&head, site, path, Some(route.locale)) {
                    return Ok(Some(entry));
                }
                if drafts::previewed(head.status) {
                    moved = Some(RouteEntry {
                        kind: RouteKind::Redirect {
                            to: entity,
                            status: MOVED,
                        },
                        ..route
                    });
                }
            }
        }
        for rid in drafts::at(&self.store, self.collection, site, path)? {
            if let Some(entry) = self
                .head_at(rid, at)?
                .and_then(|head| draft_page(&head, site, path, None))
            {
                return Ok(Some(entry));
            }
        }
        Ok(moved.or(route))
    }

    /// The assets whose drafts hold `hash` at `at`, oldest first.
    fn assets_with_hash(&self, hash: &[u8; 32], at: Seq) -> Result<Vec<EntityId>> {
        let mut out = Vec::new();
        for rid in assets::with_hash(&self.store, self.collection, hash)? {
            if self
                .head_at(rid, at)?
                .is_some_and(|head| assets::holds(&head, hash))
            {
                out.push(rid);
            }
        }
        Ok(out)
    }

    /// The variants of asset `original` at `at`, with their names.
    fn asset_variants(&self, original: EntityId, at: Seq) -> Result<Vec<(String, EntityId)>> {
        let mut out = Vec::new();
        for rid in self.stored_referrers(original)? {
            if rid == original {
                continue;
            }
            if let Some(name) = self
                .head_at(rid, at)?
                .and_then(|head| assets::variant_name(&head, original))
            {
                out.push((name, rid));
            }
        }
        Ok(out)
    }

    /// Up to `limit` entities related to `rid` at `at`: its declared
    /// relations that are published, then the published entities of its
    /// type and site by shared terms. Empty when `rid` is not published.
    fn related(&self, rid: EntityId, limit: usize, at: Seq) -> Result<Vec<EntityId>> {
        let Some(entry) = self.published_in(rid, None, at)? else {
            return Ok(Vec::new());
        };
        let mut out = Vec::with_capacity(limit);
        let mut taken: HashSet<EntityId> = HashSet::from([rid]);
        for target in related::declared(&entry) {
            if out.len() == limit {
                return Ok(out);
            }
            if self.published_in(target, None, at)?.is_some() && taken.insert(target) {
                out.push(target);
            }
        }
        let types = self.types();
        let mut tally = related::Tally::default();
        for term in related::terms(&types, &entry) {
            for (inv, other) in lists::referring(
                &self.store,
                self.collection,
                entry.site_name(),
                entry.kind(),
                term,
                related::PER_TERM,
            )? {
                if !taken.contains(&other) {
                    tally.add(other, inv);
                }
            }
        }
        for other in tally.ranked() {
            if out.len() == limit {
                break;
            }
            // Rows are the store's latest state; the entity must be
            // published at `at` too.
            if self.published_in(other, None, at)?.is_some() {
                out.push(other);
            }
        }
        Ok(out)
    }

    /// The space's default locale, without copying the settings.
    fn default_locale(&self) -> Locale {
        self.space
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .default_locale
    }

    fn head_at(&self, rid: EntityId, at: Seq) -> Result<Option<Head>> {
        let Some(bytes) = self.head_bytes_at(rid, at)? else {
            return Ok(None);
        };
        let mut missing = false;
        let head = Head::decode(
            &bytes,
            at,
            DraftFields::Load(&mut |rid, n| {
                let found = self.revision_at(rid, n, at)?;
                missing |= found.is_none();
                Ok(found.map(|r| r.body.fields))
            }),
        );
        match head {
            // As for a published body (see `published_from`): the head was
            // read before a delete and the revision after it.
            Err(_) if missing && self.store.get(entity_key(self.collection, rid))?.is_none() => {
                Ok(None)
            }
            head => head.map(Some),
        }
    }

    /// The head of `rid` as the store holds it. A head an apply in
    /// progress recorded for snapshots, but has not written yet, is not
    /// seen: its revision may not be in the store yet.
    fn head(&self, rid: EntityId) -> Result<Option<Head>> {
        self.head_at(rid, self.latest())
    }

    /// The newest commit the store holds.
    fn latest(&self) -> Seq {
        self.applied.load(Ordering::Acquire)
    }

    /// Revision `n` of `rid` as a snapshot at `at` sees it: the store
    /// first, the versions second (see `core::versions`), as for heads.
    fn revision_at(&self, rid: EntityId, n: u32, at: Seq) -> Result<Option<Revision>> {
        let key = revision_key(self.collection, rid, n);
        let stored = self.store.get(&key)?;
        match self.versions.lookup(&key, at) {
            Lookup::Untracked => stored.map(|b| Revision::decode(&b, 0)).transpose(),
            Lookup::Tracked { value, .. } => value.map(|b| Revision::decode(&b, 0)).transpose(),
        }
    }

    /// Decode `bytes` for the rows derived from a head and for what an
    /// apply reports: an asset's drafts' fields are read (its draft rows
    /// hold its hash), from `written` (the revisions the applying commit
    /// writes) or the store; no other row uses a draft's fields.
    fn decode_derived(
        &self,
        bytes: &[u8],
        at: Seq,
        written: &HashMap<Vec<u8>, &[u8]>,
    ) -> Result<Head> {
        let head = Head::decode(bytes, at, DraftFields::Skip)?;
        if head.kind != assets::KIND || !head.drafts_left_out() {
            return Ok(head);
        }
        Head::decode(
            bytes,
            at,
            DraftFields::Load(&mut |rid, n| {
                let key = revision_key(self.collection, rid, n);
                let found = match written.get(&key) {
                    Some(bytes) => Some(Revision::decode(bytes, at)?),
                    None => self.revision(rid, n)?,
                };
                Ok(found.map(|r| r.body.fields))
            }),
        )
    }

    fn revision(&self, rid: EntityId, n: u32) -> Result<Option<Revision>> {
        self.store
            .get(revision_key(self.collection, rid, n))?
            .map(|bytes| Revision::decode(&bytes, 0))
            .transpose()
    }

    fn types(&self) -> Types {
        self.types
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    fn type_index(&self) -> std::sync::MutexGuard<'_, TypeIndex> {
        self.type_index
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
    }

    /// The entities whose stored references name `target`.
    fn stored_referrers(&self, target: EntityId) -> Result<Vec<EntityId>> {
        let start = link_prefix(self.collection, target);
        self.store
            .keys_prefix(&start)?
            .map(|key| {
                key.get(start.len()..)
                    .and_then(|b| <[u8; 16]>::try_from(b).ok())
                    .map(EntityId::from_bytes)
                    .ok_or_else(|| Error::corrupt("a reference key", 0))
            })
            .collect()
    }

    /// Every head in the store, each with whether it is a record from 0.1
    /// to 0.3.
    /// Write into `batch` the rows derived from the head at `key` changing
    /// to `new` (`None`: deleted; with whether its bodies are its drafts):
    /// listing, page tree, schedule, and draft route rows; and note in `derived` the
    /// unique values it releases and claims. `prior` is what the versions
    /// held before the write; without it (a replay of a commit recorded
    /// already) the store's head is the one replaced. Returns whether the
    /// entity is new.
    fn derive(
        &self,
        batch: &mut Batch,
        derived: &mut Derived<'_>,
        key: &[u8],
        prior: Option<Prior>,
        new: Option<(&Head, bool)>,
        seq: Seq,
    ) -> Result<bool> {
        let (old, created) = match prior {
            Some(prior) => (prior.value, prior.new),
            None => (self.store.get(key)?.map(Arc::from), false),
        };
        let legacy = old.as_deref().is_some_and(Head::is_legacy);
        let old = old
            .map(|value| self.decode_derived(&value, seq, &derived.written))
            .transpose()?;
        let head = new.map(|(head, _)| head);
        lists::change(
            batch,
            self.store.index(),
            self.collection,
            old.as_ref(),
            head,
        )?;
        let _ = tree::change(batch, self.collection, old.as_ref(), head);
        drafts::change(
            batch,
            self.store.index(),
            self.collection,
            old.as_ref(),
            head,
        );
        assets::change(
            batch,
            self.store.index(),
            self.collection,
            old.as_ref(),
            head,
        );
        derived.schedules |= schedule::change(batch, self.collection, old.as_ref(), head);
        self.unique_change(derived, old.as_ref().map(|h| (h, legacy)), new)?;
        Ok(created)
    }

    /// Note in `derived` the unique values a head changing from `old` to
    /// `new` releases and claims. A published locale whose revision stays
    /// keeps its values without a read.
    fn unique_change(
        &self,
        derived: &mut Derived<'_>,
        old: Option<(&Head, bool)>,
        new: Option<(&Head, bool)>,
    ) -> Result<()> {
        let types = &derived.types;
        let before = old.map_or_else(Vec::new, |(h, _)| unique_published(types, h));
        let after = new.map_or_else(Vec::new, |(h, _)| unique_published(types, h));
        let mut released = Vec::new();
        if let Some((head, legacy)) = old {
            for (locale, n) in before.iter().filter(|p| !after.contains(p)) {
                released.extend(unique_keys_at(
                    &self.store,
                    self.collection,
                    types,
                    (head, legacy),
                    *locale,
                    *n,
                    &derived.written,
                )?);
            }
        }
        let mut claimed = Vec::new();
        if let Some((head, legacy)) = new {
            for (locale, n) in after.iter().filter(|p| !before.contains(p)) {
                claimed.extend(unique_keys_at(
                    &self.store,
                    self.collection,
                    types,
                    (head, legacy),
                    *locale,
                    *n,
                    &derived.written,
                )?);
            }
        }
        if let Some((head, _)) = old {
            for key in released {
                // Only the entity's own claim is released: another may
                // have taken the value earlier in the commit.
                let holder = match derived.unique.get(&key) {
                    Some(holder) => *holder,
                    None => self.unique_holder(&key)?,
                };
                if holder == Some(head.rid) {
                    let _ = derived.unique.insert(key, None);
                }
            }
        }
        if let Some((head, _)) = new {
            for key in claimed {
                let _ = derived.unique.insert(key, Some(head.rid));
            }
        }
        Ok(())
    }

    /// The published entity holding unique `key` in the store.
    fn unique_holder(&self, key: &[u8]) -> Result<Option<EntityId>> {
        self.store
            .get(types::unique_store_key(
                self.store.index(),
                self.collection,
                key,
            ))?
            .map(|value| types::decode_holder(&value))
            .transpose()
    }

    /// Write every unique value of every head again, for types that now
    /// have more unique fields (types only grow, so none is dropped), then
    /// the mark at `seq`.
    fn rewrite_unique(&self, types: &Types, seq: Seq) -> Result<()> {
        let start = entity_prefix(self.collection);
        let mut from = Bound::Included(start.clone());
        let end = Bound::Excluded(prefix_end(&start));
        let mut rows = Batch::new();
        loop {
            let heads = self
                .store
                .scan_limit((from.clone(), end.clone()), OPEN_PAGE)?;
            let full = heads.len() == OPEN_PAGE;
            let mut last = None;
            for (key, value) in heads {
                last = Some(key);
                // Unique values are in published bodies.
                let head = Head::decode(&value, seq, DraftFields::Skip)?;
                let legacy = Head::is_legacy(&value);
                for (locale, n) in unique_published(types, &head) {
                    let keys = unique_keys_at(
                        &self.store,
                        self.collection,
                        types,
                        (&head, legacy),
                        locale,
                        n,
                        &HashMap::new(),
                    )?;
                    for key in keys {
                        rows.put(
                            types::unique_store_key(self.store.index(), self.collection, &key),
                            head.rid.as_bytes(),
                        );
                    }
                }
            }
            if rows.len() >= OPEN_PAGE {
                self.store.write(std::mem::take(&mut rows))?;
            }
            match last {
                Some(key) if full => from = Bound::Excluded(key),
                _ => break,
            }
        }
        rows.put(META_INDEXES, seq.to_le_bytes());
        self.store.write(rows)?;
        Ok(())
    }

    fn all_heads(&self) -> Result<Vec<(Head, bool)>> {
        let start = entity_prefix(self.collection);
        self.store
            .scan_prefix(&start)?
            .map(|(_, value)| {
                Ok((
                    Head::decode(&value, 0, DraftFields::Skip)?,
                    Head::is_legacy(&value),
                ))
            })
            .collect()
    }

    /// The space's settings.
    fn space(&self) -> SpaceSpec {
        self.space
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    /// The published entry of `rid` as a snapshot at `at` sees it: in
    /// `asked` (the space's default locale when `None`), else along its
    /// fallback chain, else in the entity's own locale.
    fn published_in(&self, rid: EntityId, asked: Option<Locale>, at: Seq) -> Result<Option<Entry>> {
        let asked = asked.unwrap_or_else(|| self.default_locale());
        // The cache holds the store's latest state, which is what `at` sees
        // unless a version is kept for the entity (checked after the cache,
        // see `cache`).
        if let Some(entry) = self.cache.get(rid, asked) {
            let sees_latest = !self.versions.tracks_any()
                || match self
                    .versions
                    .lookup(&entity_key_array(self.collection, rid), at)
                {
                    Lookup::Untracked => true,
                    Lookup::Tracked { newest, .. } => newest,
                };
            if sees_latest {
                return Ok(Some(entry));
            }
        }
        let ticket = self.cache.ticket(rid);
        let (bytes, latest) = self.head_bytes_latest(rid, at)?;
        let entry = self.published_from(rid, bytes, asked, at)?;
        if let (Some(entry), true) = (&entry, latest) {
            self.cache.fill(ticket, rid, asked, entry);
        }
        Ok(entry)
    }

    /// The published entry of `rid` from its head `bytes`.
    fn published_from(
        &self,
        rid: EntityId,
        bytes: Option<Vec<u8>>,
        asked: Locale,
        at: Seq,
    ) -> Result<Option<Entry>> {
        let Some(bytes) = bytes else {
            return Ok(None);
        };
        // A record from 0.1 to 0.3 holds its draft whole; other drafts are
        // not read.
        let head = Head::decode(&bytes, at, DraftFields::Skip)?;
        let space = self.space();
        let found = space
            .order(asked)
            .chain(std::iter::once(head.base().locale))
            .find_map(|l| {
                head.variant(l)
                    .and_then(|v| v.published.clone().map(|p| (v, p)))
            });
        let Some((variant, published)) = found else {
            return Ok(None);
        };
        // A record from 0.1 to 0.3 is its own published body.
        let mut body = if Head::is_legacy(&bytes) {
            variant.draft().clone()
        } else {
            match self.revision_at(rid, published.revision, at)? {
                Some(revision) => revision.body,
                // A plain read that took the head from the store before a
                // delete, and the revision after the delete was visible and
                // its kept versions gone: the entity is gone for it too.
                None if self.store.get(entity_key(self.collection, rid))?.is_none() => {
                    return Ok(None);
                }
                None => return Err(Error::corrupt("an entity without its revision", at)),
            }
        };
        // The path can move without a new revision.
        body.path = published.path;
        Ok(Some(head.entry(
            variant.locale,
            published.revision,
            body,
            Some(asked),
        )))
    }

    /// The working draft of `rid` in `locale` (its own when `None`).
    fn draft_in(&self, rid: EntityId, locale: Option<Locale>, at: Seq) -> Result<Option<Entry>> {
        Ok(self.head_at(rid, at)?.and_then(|head| {
            let variant = match locale {
                Some(l) => head.variant(l)?,
                None => head.base(),
            };
            Some(head.entry(
                variant.locale,
                head.last_revision,
                variant.draft().clone(),
                None,
            ))
        }))
    }

    /// The head of release `id` as stored.
    fn release_head(&self, id: ReleaseId) -> Result<Option<releases::Head>> {
        self.store
            .get(releases::head_key(self.collection, id))?
            .map(|v| releases::Head::decode(&v, 0))
            .transpose()
    }

    /// The items of release `id` as stored, in entity id order.
    fn release_items(&self, id: ReleaseId) -> Result<Vec<(EntityId, releases::Item)>> {
        self.store
            .scan_prefix(&releases::item_prefix(self.collection, id))?
            .map(|(key, value)| {
                Ok((
                    releases::item_entity(&key, 0)?,
                    releases::Item::decode(&value, 0)?,
                ))
            })
            .collect()
    }

    /// Release `id` as stored.
    fn release(&self, id: ReleaseId) -> Result<Option<releases::Release>> {
        let Some(head) = self.release_head(id)? else {
            return Ok(None);
        };
        let items = self
            .release_items(id)?
            .into_iter()
            .map(|(rid, item)| item.public(rid))
            .collect();
        Ok(Some(head.release(id, items)))
    }

    /// Every release as stored, in id order (the order they were created).
    fn all_releases(&self) -> Result<Vec<releases::Release>> {
        let prefix = releases::head_prefix(self.collection);
        let mut all = Vec::new();
        for key in self.store.keys_prefix(&prefix)? {
            let id = key
                .get(prefix.len()..)
                .and_then(|b| <[u8; 16]>::try_from(b).ok())
                .map(ReleaseId::from_bytes)
                .ok_or_else(|| Error::corrupt("a release key", 0))?;
            if let Some(release) = self.release(id)? {
                all.push(release);
            }
        }
        Ok(all)
    }

    fn revisions(&self, rid: EntityId) -> Result<Vec<RevisionInfo>> {
        let start = revision_prefix(self.collection, rid);
        let mut out = Vec::new();
        for (key, value) in self.store.scan_prefix(&start)? {
            let n = key
                .get(start.len()..)
                .and_then(|b| <[u8; 4]>::try_from(b).ok())
                .map(u32::from_be_bytes)
                .ok_or_else(|| Error::corrupt("a revision key", 0))?;
            let revision = Revision::decode(&value, 0)?;
            out.push(RevisionInfo {
                number: n,
                locale: revision.locale,
                at_ms: revision.at_ms,
                message: revision.message,
            });
        }
        Ok(out)
    }
}

/// The body of revision `n`, published in `locale` of `head`: the stored
/// revision, or for a record from 0.1 to 0.3 (`legacy`), its draft.
fn published_body(
    store: &Store,
    collection: u32,
    head: &Head,
    legacy: bool,
    locale: Locale,
    n: u32,
) -> Result<Body> {
    if legacy {
        return head
            .variant(locale)
            .map(|v| v.draft().clone())
            .ok_or_else(|| Error::corrupt("an entity record", 0));
    }
    match store.get(revision_key(collection, head.rid, n))? {
        Some(bytes) => Ok(Revision::decode(&bytes, 0)?.body),
        None => Err(Error::corrupt("an entity without its revision", 0)),
    }
}

/// The published locales and revisions of `head` whose bodies hold unique
/// values: none when its type has no unique field.
fn unique_published(types: &Types, head: &Head) -> Vec<(Locale, u32)> {
    if !types.has_unique(&head.kind) {
        return Vec::new();
    }
    head.variants
        .iter()
        .filter_map(|v| v.published.as_ref().map(|p| (v.locale, p.revision)))
        .collect()
}

/// The unique keys the body `head` publishes in `locale` at revision `n`
/// holds. A revision the applying commit writes is read from `written`
/// (revision key to record), any other from the store.
fn unique_keys_at(
    store: &Store,
    collection: u32,
    types: &Types,
    (head, legacy): (&Head, bool),
    locale: Locale,
    n: u32,
    written: &HashMap<Vec<u8>, &[u8]>,
) -> Result<Vec<Vec<u8>>> {
    let own = if legacy || written.is_empty() {
        None
    } else {
        written.get(&revision_key(collection, head.rid, n))
    };
    let body = match own {
        Some(bytes) => Revision::decode(bytes, 0)?.body,
        None => published_body(store, collection, head, legacy, locale, n)?,
    };
    Ok(types.unique_keys(&head.kind, &body))
}

/// What one apply changes in the rows derived from heads, beyond those it
/// writes into its batch at once.
struct Derived<'a> {
    /// The types before the commit. When it changes them, the values of
    /// fields that become unique are written after it.
    types: Types,
    /// Unique values released (`None`) and claimed, by key.
    unique: HashMap<Vec<u8>, Option<EntityId>>,
    /// The revisions the commit writes, by store key.
    written: HashMap<Vec<u8>, &'a [u8]>,
    /// A schedule row changed.
    schedules: bool,
}

/// `route` as a reader gets it: `None`, and an event, for a canary.
fn served(observers: &crate::observe::Observers, route: Option<RouteEntry>) -> Option<RouteEntry> {
    match route {
        Some(route) if route.canary => {
            observers.security(crate::SecurityEvent::CanaryRequested);
            None
        }
        route => route,
    }
}

/// The page a preview serves at `path` on `site` for `head`: its draft in
/// `locale` when that draft sets the path, else its first draft that does
/// (its own locale first). `None` when no draft sets it, or the entity is
/// archived or trashed.
fn draft_page(head: &Head, site: &str, path: &str, locale: Option<Locale>) -> Option<RouteEntry> {
    if !drafts::previewed(head.status) || head.site != site {
        return None;
    }
    let sets = |v: &&entity::Variant| v.draft_path() == Some(path);
    let variant = locale
        .and_then(|l| head.variant(l))
        .filter(sets)
        .or_else(|| head.variants.iter().find(sets))?;
    Some(page(head, variant.locale, head.last_revision))
}

/// The page route of `head` in `locale` at `revision`.
fn page(head: &Head, locale: Locale, revision: u32) -> RouteEntry {
    RouteEntry {
        entity: head.rid,
        revision,
        kind: RouteKind::Page,
        visibility: head.visibility,
        locale,
        canary: false,
    }
}

/// One operation as read from a section.
enum Op<'a> {
    Create(&'a [u8]),
    PutHead(EntityId, &'a [u8]),
    PutRevision(EntityId, u32, &'a [u8]),
    PutRoute(&'a str, &'a str, &'a [u8]),
    DeleteRoute(&'a str, &'a str),
    SetSpace(&'a [u8]),
    SetTypes(&'a [u8]),
    DeleteEntity(EntityId),
    PutLink(EntityId, EntityId),
    DeleteLink(EntityId, EntityId),
    Rekeyed,
    PutRelease(ReleaseId, &'a [u8]),
    DeleteRelease(ReleaseId),
    PutReleaseItem(ReleaseId, EntityId, &'a [u8]),
    DeleteReleaseItem(ReleaseId, EntityId),
    DeleteRevision(EntityId, u32),
}

fn decode_ops(seq: Seq, format: u16, body: &[u8]) -> Result<Vec<Op<'_>>> {
    let mut r = Reader::new(body, "a content section", seq);
    let mut ops = Vec::new();
    while !r.is_empty() {
        let op = match (format, r.u8()?) {
            (FORMAT_CREATE_ONLY, OP_CREATE) => Op::Create(r.bytes32()?),
            (FORMAT, OP_PUT_HEAD) => Op::PutHead(EntityId::from_bytes(r.fixed()?), r.bytes32()?),
            (FORMAT, OP_PUT_REVISION) => {
                Op::PutRevision(EntityId::from_bytes(r.fixed()?), r.u32()?, r.bytes32()?)
            }
            (FORMAT, OP_PUT_ROUTE) => Op::PutRoute(r.str16()?, r.str16()?, r.bytes16()?),
            (FORMAT, OP_DELETE_ROUTE) => Op::DeleteRoute(r.str16()?, r.str16()?),
            (FORMAT, OP_SET_SPACE) => Op::SetSpace(r.bytes16()?),
            (FORMAT, OP_SET_TYPES) => Op::SetTypes(r.bytes32()?),
            (FORMAT, OP_DELETE_ENTITY) => Op::DeleteEntity(EntityId::from_bytes(r.fixed()?)),
            (FORMAT, OP_PUT_LINK) => Op::PutLink(
                EntityId::from_bytes(r.fixed()?),
                EntityId::from_bytes(r.fixed()?),
            ),
            (FORMAT, OP_DELETE_LINK) => Op::DeleteLink(
                EntityId::from_bytes(r.fixed()?),
                EntityId::from_bytes(r.fixed()?),
            ),
            (FORMAT, OP_REKEYED) => Op::Rekeyed,
            (FORMAT, OP_PUT_RELEASE) => {
                Op::PutRelease(ReleaseId::from_bytes(r.fixed()?), r.bytes32()?)
            }
            (FORMAT, OP_DELETE_RELEASE) => Op::DeleteRelease(ReleaseId::from_bytes(r.fixed()?)),
            (FORMAT, OP_PUT_RELEASE_ITEM) => Op::PutReleaseItem(
                ReleaseId::from_bytes(r.fixed()?),
                EntityId::from_bytes(r.fixed()?),
                r.bytes16()?,
            ),
            (FORMAT, OP_DELETE_RELEASE_ITEM) => Op::DeleteReleaseItem(
                ReleaseId::from_bytes(r.fixed()?),
                EntityId::from_bytes(r.fixed()?),
            ),
            (FORMAT, OP_DELETE_REVISION) => {
                Op::DeleteRevision(EntityId::from_bytes(r.fixed()?), r.u32()?)
            }
            _ => return Err(Error::corrupt("a content operation", seq)),
        };
        ops.push(op);
    }
    Ok(ops)
}

impl Engine for ContentEngine {
    fn state_fact(&self) -> Option<(u32, crate::core::state::Fact)> {
        Some((
            self.collection,
            crate::core::state::Fact {
                floor: self.durable.load(Ordering::Acquire),
                sealed: self.store.sealed_from().is_some(),
                switched: self.switched_at.load(Ordering::Acquire),
            },
        ))
    }

    fn id(&self) -> EngineId {
        EngineId::CONTENT
    }

    fn name(&self) -> &'static str {
        "content"
    }

    fn format(&self) -> u16 {
        FORMAT
    }

    fn define(&self, definition: &[u8]) -> Result<()> {
        // A space's definition is the settings it starts with; empty for
        // the defaults.
        if definition.is_empty() {
            return Ok(());
        }
        SpaceSpec::decode(definition, 0)
            .map(|_| ())
            .map_err(|_| Error::invalid("space definition", "not space settings"))
    }

    fn apply(&self, seq: Seq, section: &Section<'_>, changes: &mut Vec<Change>) -> Result<()> {
        let known = section.format == FORMAT || section.format == FORMAT_CREATE_ONLY;
        let sealed = section.flags == crate::core::record::SEALED && section.format == FORMAT;
        if !known || (section.flags != 0 && !sealed) || section.collection != self.collection {
            return Err(Error::corrupt("a content section header", seq));
        }
        if seq <= self.applied.load(Ordering::Acquire) {
            return Ok(());
        }
        let opened;
        let body: &[u8] = if sealed {
            let keys = self.store.keys().ok_or(Error::KeyUnavailable)?;
            // Above the switch, a section under the previous keys is
            // refused before anything is opened.
            if keys.retiring.is_some()
                && seal::SpaceKeys::section_generation(seq, section)? != keys.generation
                && seq > self.switched_at.load(Ordering::Acquire)
            {
                return Err(Error::corrupt(crate::core::state::OLD_KEY_SECTION, seq));
            }
            let (plain, generation) = keys.open_section(seq, section)?;
            if generation == keys.generation {
                if keys.retiring.is_some() {
                    // A replica learns where its primary switched: no
                    // section under the previous keys follows this one.
                    let _ = self.switched_at.fetch_min(seq, Ordering::AcqRel);
                }
            } else if seq > self.switched_at.load(Ordering::Acquire) {
                // Above the switch every section is under the new keys (the
                // stores were flushed to it with writes held): one under
                // the previous keys was not written by this database.
                return Err(Error::corrupt(crate::core::state::OLD_KEY_SECTION, seq));
            }
            let mut sections = self.sections.lock().unwrap_or_else(PoisonError::into_inner);
            let last = sections.entry(generation).or_insert(0);
            *last = (*last).max(seq);
            drop(sections);
            opened = plain;
            &opened
        } else {
            // Once the store is sealed, a plaintext section past its mark
            // was not written by this database.
            if self.store.sealed_from().is_some_and(|from| seq > from) {
                return Err(Error::corrupt("a content section in plaintext", seq));
            }
            let _ = self.last_plain.fetch_max(seq, Ordering::AcqRel);
            section.body
        };
        let ops = decode_ops(seq, section.format, body)?;
        let mut batch = Batch::new();
        let mut routes: Vec<(String, String)> = Vec::new();
        let mut heads = Vec::new();
        let mut space = None;
        let mut types = None;
        let mut deleted = Vec::new();
        // Revisions this commit writes, by entity: a delete later in the same
        // commit removes them too (they are not in the store yet).
        let mut written: HashMap<EntityId, Vec<Vec<u8>>> = HashMap::new();
        let changes_types = ops.iter().any(|op| matches!(op, Op::SetTypes(_)));
        let mut derived = Derived {
            types: self.types(),
            unique: HashMap::new(),
            written: ops
                .iter()
                .filter_map(|op| match op {
                    Op::PutRevision(rid, n, value) => {
                        Some((revision_key(self.collection, *rid, *n), *value))
                    }
                    _ => None,
                })
                .collect(),
            schedules: false,
        };
        for op in &ops {
            match op {
                Op::Create(record) => {
                    let head = self.decode_derived(record, seq, &derived.written)?;
                    let key = entity_key(self.collection, head.rid);
                    let prior = self
                        .versions
                        .record_prior(&key, seq, Some(record), || self.store.get(&key))?;
                    let new = self.derive(
                        &mut batch,
                        &mut derived,
                        &key,
                        prior,
                        Some((&head, true)),
                        seq,
                    )?;
                    batch.put(key, record);
                    for target in head.refs() {
                        batch.put(link_key(self.collection, target, head.rid), []);
                    }
                    changes.push(Change::EntityChanged {
                        entity: head.rid,
                        revision: 1,
                    });
                    let base = head.base();
                    if let Some(path) = base.draft_path() {
                        let entry = page(&head, base.locale, 1);
                        let stored =
                            stored_route_key(self.store.index(), self.collection, &head.site, path);
                        let value = encode_route(&entry);
                        self.versions
                            .record(&stored, seq, Some(&value), || self.store.get(&stored))?;
                        batch.put(stored, value);
                        routes.push((head.site.clone(), path.to_owned()));
                    }
                    heads.push((head, true, new));
                }
                Op::PutHead(rid, value) => {
                    let key = entity_key(self.collection, *rid);
                    let head = self.decode_derived(value, seq, &derived.written)?;
                    let prior = self
                        .versions
                        .record_prior(&key, seq, Some(value), || self.store.get(&key))?;
                    let legacy = Head::is_legacy(value);
                    let new = self.derive(
                        &mut batch,
                        &mut derived,
                        &key,
                        prior,
                        Some((&head, legacy)),
                        seq,
                    )?;
                    batch.put(key, *value);
                    // A head of the format before records no references
                    // in its section.
                    if !Head::is_current(value) {
                        for target in head.refs() {
                            batch.put(link_key(self.collection, target, head.rid), []);
                        }
                    }
                    changes.push(Change::EntityChanged {
                        entity: *rid,
                        revision: head.base().published.as_ref().map_or(0, |p| p.revision),
                    });
                    heads.push((head, false, new));
                }
                Op::PutRevision(rid, n, value) => {
                    let key = revision_key(self.collection, *rid, *n);
                    batch.put(key.clone(), *value);
                    written.entry(*rid).or_default().push(key);
                }
                Op::PutRoute(site, path, value) => {
                    // Refuse a value that would not decode on a read.
                    let entry = decode_route(value, seq)?;
                    let key = stored_route_key(self.store.index(), self.collection, site, path);
                    let old = self.store.get(&key)?;
                    self.versions
                        .record(&key, seq, Some(value), || Ok(old.clone()))?;
                    let old = old.map(|v| decode_route(&v, seq)).transpose()?;
                    paths::change(
                        &mut batch,
                        self.store.index(),
                        self.collection,
                        site,
                        path,
                        old.as_ref(),
                        Some(&entry),
                    )?;
                    batch.put(key, *value);
                    routes.push(((*site).to_owned(), (*path).to_owned()));
                }
                Op::DeleteRoute(site, path) => {
                    let key = stored_route_key(self.store.index(), self.collection, site, path);
                    let old = self.store.get(&key)?;
                    self.versions.record(&key, seq, None, || Ok(old.clone()))?;
                    let old = old.map(|v| decode_route(&v, seq)).transpose()?;
                    paths::change(
                        &mut batch,
                        self.store.index(),
                        self.collection,
                        site,
                        path,
                        old.as_ref(),
                        None,
                    )?;
                    batch.delete(key);
                    routes.push(((*site).to_owned(), (*path).to_owned()));
                }
                Op::SetSpace(value) => {
                    space = Some(SpaceSpec::decode(value, seq)?);
                    batch.put(space_key(self.collection), *value);
                }
                Op::SetTypes(value) => {
                    types = Some(Types::decode(value, seq)?);
                    batch.put(types_key(self.collection), *value);
                }
                Op::DeleteEntity(rid) => {
                    let key = entity_key(self.collection, *rid);
                    let old = self.store.get(&key)?;
                    let prior = self
                        .versions
                        .record_prior(&key, seq, None, || Ok(old.clone()))?;
                    // The head the delete removes: the store's, or one this
                    // commit wrote before it.
                    let removed = match &prior {
                        Some(prior) => prior.value.as_deref().map(<[u8]>::to_vec),
                        None => old,
                    };
                    if let Some(removed) = &removed {
                        deleted.push((*rid, Head::decode(removed, seq, DraftFields::Skip)?.kind));
                    }
                    let _ = self.derive(&mut batch, &mut derived, &key, prior, None, seq)?;
                    batch.delete(key);
                    // A snapshot from before this commit reads the old head
                    // from the kept versions, and the revision it names from
                    // there too: kept as the head is, before the store
                    // changes.
                    let start = revision_prefix(self.collection, *rid);
                    for (rev, value) in self.store.scan_prefix(&start)? {
                        self.versions.record(&rev, seq, None, || Ok(Some(value)))?;
                        batch.delete(rev);
                    }
                    for rev in written.remove(rid).unwrap_or_default() {
                        batch.delete(rev);
                    }
                    changes.push(Change::EntityChanged {
                        entity: *rid,
                        revision: 0,
                    });
                }
                Op::DeleteRevision(rid, n) => {
                    // A snapshot from before this commit still reads it,
                    // from the kept versions.
                    let key = revision_key(self.collection, *rid, *n);
                    let old = self.store.get(&key)?;
                    self.versions.record(&key, seq, None, || Ok(old))?;
                    batch.delete(key);
                }
                Op::PutLink(target, source) => {
                    batch.put(link_key(self.collection, *target, *source), []);
                }
                Op::DeleteLink(target, source) => {
                    batch.delete(link_key(self.collection, *target, *source));
                }
                Op::Rekeyed => {}
                Op::PutRelease(id, value) => {
                    let new = releases::Head::decode(value, seq)?;
                    let key = releases::head_key(self.collection, *id);
                    let old = self
                        .store
                        .get(&key)?
                        .map(|v| releases::Head::decode(&v, seq))
                        .transpose()?;
                    let before = old.as_ref().and_then(|h| h.state.due());
                    let after = new.state.due();
                    if before != after {
                        if let Some(at) = before {
                            batch.delete(releases::due_key(self.collection, at, *id));
                        }
                        if let Some(at) = after {
                            batch.put(releases::due_key(self.collection, at, *id), []);
                        }
                        derived.schedules = true;
                    }
                    batch.put(key, *value);
                }
                Op::DeleteRelease(id) => {
                    let key = releases::head_key(self.collection, *id);
                    if let Some(old) = self.store.get(&key)? {
                        if let Some(at) = releases::Head::decode(&old, seq)?.state.due() {
                            batch.delete(releases::due_key(self.collection, at, *id));
                            derived.schedules = true;
                        }
                    }
                    for item in self
                        .store
                        .keys_prefix(&releases::item_prefix(self.collection, *id))?
                    {
                        batch.delete(item);
                    }
                    batch.delete(key);
                }
                Op::PutReleaseItem(id, rid, value) => {
                    let _ = releases::Item::decode(value, seq)?;
                    batch.put(releases::item_key(self.collection, *id, *rid), *value);
                }
                Op::DeleteReleaseItem(id, rid) => {
                    batch.delete(releases::item_key(self.collection, *id, *rid));
                }
            }
        }
        for (key, holder) in derived.unique {
            let key = types::unique_store_key(self.store.index(), self.collection, &key);
            match holder {
                Some(rid) => batch.put(key, rid.as_bytes()),
                None => batch.delete(key),
            }
        }
        put_applied(&mut batch, self.store.index().is_some(), seq);
        batch.put(META_LISTS, seq.to_le_bytes());
        batch.put(META_DRAFTS, seq.to_le_bytes());
        batch.put(META_ASSETS, seq.to_le_bytes());
        if self.paths_follow {
            batch.put(META_PATHS, seq.to_le_bytes());
        }
        if !changes_types {
            batch.put(META_INDEXES, seq.to_le_bytes());
        }
        {
            let _writing = self.writing.lock().unwrap_or_else(PoisonError::into_inner);
            if changes_types {
                self.indexes_follow.store(false, Ordering::Release);
            }
            self.store.write(batch)?;
            self.applied.store(seq, Ordering::Release);
            if let Some(types) = &types {
                // New unique fields hold the values of entities stored.
                self.rewrite_unique(types, seq)?;
                self.indexes_follow.store(true, Ordering::Release);
            }
        }
        if derived.schedules {
            self.schedules.refresh(&self.store, self.collection)?;
        }
        // After the store holds the change, before the commit is visible.
        for (head, _, _) in &heads {
            self.cache.forget(head.rid);
        }
        for (rid, _) in &deleted {
            self.cache.forget(*rid);
        }
        for (site, path) in routes {
            self.routes.forget(&site, &path);
            changes.push(Change::RouteChanged { site, path });
        }
        {
            let mut index = self.type_index();
            for (head, _, new) in &heads {
                if *new {
                    index.add(head);
                }
                let _ = self
                    .published_ms
                    .fetch_max(head.last_published_ms(), Ordering::AcqRel);
            }
            for (_, kind) in &deleted {
                index.remove(kind);
            }
        }
        for (rid, _) in &deleted {
            self.search.remove(*rid);
        }
        if let Some(space) = space {
            *self.space.write().unwrap_or_else(PoisonError::into_inner) = space;
            // Fallback chains and the default locale shape every entry.
            self.cache.clear();
        }
        if let Some(types) = types {
            // Changed searchable fields index every entity again.
            if self.types().search_differs(&types) {
                for (head, legacy) in self.all_heads()? {
                    self.search.update(&types, &head, true, |locale, n| {
                        published_body(&self.store, self.collection, &head, legacy, locale, n)
                    })?;
                }
            } else {
                for (head, legacy, _) in &heads {
                    self.search.update(&types, head, false, |locale, n| {
                        published_body(&self.store, self.collection, head, *legacy, locale, n)
                    })?;
                }
            }
            *self.types.write().unwrap_or_else(PoisonError::into_inner) = types;
        } else if !heads.is_empty() {
            // After the write: a revision this commit published is stored.
            let types = self.types();
            for (head, legacy, _) in &heads {
                self.search.update(&types, head, false, |locale, n| {
                    published_body(&self.store, self.collection, head, *legacy, locale, n)
                })?;
            }
        }
        Ok(())
    }

    fn under_new_keys(&self, seq: Seq, section: &Section<'_>) -> bool {
        if section.flags != crate::core::record::SEALED || section.format != FORMAT {
            return false;
        }
        self.store.keys().is_some_and(|keys| {
            keys.retiring.is_some()
                && seal::SpaceKeys::section_generation(seq, section)
                    .is_ok_and(|generation| generation == keys.generation)
        })
    }

    fn learn_switch(&self, seq: Seq) {
        if self
            .store
            .keys()
            .is_some_and(|keys| keys.retiring.is_some())
        {
            let _ = self.switched_at.fetch_min(seq, Ordering::AcqRel);
        }
    }

    fn readable(&self, seq: Seq, section: &Section<'_>) -> Result<()> {
        if section.flags != crate::core::record::SEALED {
            return Ok(());
        }
        self.store
            .keys()
            .ok_or(Error::KeyUnavailable)?
            .can_open(seq, section)
    }

    fn durable_through(&self) -> Seq {
        self.durable.load(Ordering::Acquire)
    }

    fn backup(&self, out: &mut dyn crate::engine::BackupSink) -> Result<()> {
        // Values as stored: sealed ones stay sealed in the backup.
        crate::engine::dump_store(self.store.lsm(), &self.dir, out)
    }

    fn dumps_live(&self) -> bool {
        true
    }

    fn begin_dump(&self, token: u64, kept: &Arc<crate::engine::Kept>) -> bool {
        self.store.priors().begin(token, kept)
    }

    fn backup_stores(&self, token: u64, out: &mut dyn crate::engine::BackupSink) -> Result<()> {
        if !self.store.priors().runs(token) {
            return Ok(());
        }
        crate::engine::dump_store_at_base(
            self.store.lsm(),
            self.store.priors(),
            token,
            &self.dir,
            out,
        )
    }

    fn end_dump(&self, token: u64) {
        self.store.priors().end(token);
    }

    fn compact(&self) -> Result<()> {
        // Read before the merge: once the store is marked sealed on disk,
        // every plaintext value is overwritten in the files it merges.
        let sealed = self.sealed_on_disk.load(Ordering::Acquire);
        self.store.lsm().compact()?;
        // The rows a conversion moved were flushed by the checkpoint before
        // the merge, so it dropped their old copies. The cleared record is
        // on disk at the next checkpoint; a crash before it leaves the
        // reasons set, and another compaction clears them.
        let _writing = self.writing.lock().unwrap_or_else(PoisonError::into_inner);
        let due = self.store.due();
        let left = if sealed { 0 } else { due & DUE_SEALED };
        if left != due {
            let mut batch = Batch::new();
            Store::put_due(&mut batch, left);
            crash_point!();
            self.store.write(batch)?;
            self.store.took_due(left);
        }
        Ok(())
    }

    fn checkpoint(&self, upto: Seq) -> Result<Seq> {
        // The store holds every content section through `upto`; say so in
        // its mark, so a store untouched by recent commits does not hold the
        // log back.
        let mark = {
            let _writing = self.writing.lock().unwrap_or_else(PoisonError::into_inner);
            let mark = upto.max(self.applied.load(Ordering::Acquire));
            let mut batch = Batch::new();
            put_applied(&mut batch, self.store.index().is_some(), mark);
            // No head changes here: the rows still follow every head.
            batch.put(META_LISTS, mark.to_le_bytes());
            batch.put(META_DRAFTS, mark.to_le_bytes());
            batch.put(META_ASSETS, mark.to_le_bytes());
            if self.paths_follow {
                batch.put(META_PATHS, mark.to_le_bytes());
            }
            if self.indexes_follow.load(Ordering::Acquire) {
                batch.put(META_INDEXES, mark.to_le_bytes());
            }
            self.store.write(batch)?;
            self.applied.store(mark, Ordering::Release);
            mark
        };
        // The mark the open noted, with this flush.
        if self.store.mark_due() {
            if let Some(from) = self.store.sealed_from() {
                self.store.mark_sealed(from)?;
            }
        }
        // Go on sealing values a conversion or a re-key left, a few
        // thousand at a time; once none is left, record it with this flush.
        let swept = self.sweep(CHECKPOINT_BATCHES)?;
        self.save_sweep()?;
        if swept && self.store.keys().is_some() {
            match self.store.sealed_from() {
                Some(from) if !self.store.mark_is_current() => self.store.mark_sealed(from)?,
                None if self.last_plain.load(Ordering::Acquire) <= mark => {
                    self.store.mark_sealed(mark)?;
                }
                _ => {}
            }
        }
        crash_point!();
        let sealed = self.store.is_sealed();
        self.store.flush()?;
        crate::core::fs::sync_names(&self.dir)?;
        if sealed {
            self.sealed_on_disk.store(true, Ordering::Release);
        }
        self.flushes.fetch_add(1, Ordering::AcqRel);
        let _ = self.durable.fetch_max(mark, Ordering::AcqRel);
        Ok(mark)
    }

    fn reclaim(&self, watermark: Seq) {
        self.conflicts.prune(watermark);
        self.versions.prune(watermark);
    }

    fn kept_bytes(&self) -> usize {
        self.versions.bytes()
    }

    fn memory(&self, out: &mut crate::observe::Memory) {
        let (documents, words) = self.search.size();
        out.routes_cached += self.routes.len();
        out.route_cache_bytes += self.routes.bytes();
        out.entries_cached += self.cache.len();
        out.entry_cache_bytes += self.cache.bytes();
        out.search_documents += documents;
        out.search_words += words;
        out.snapshot_keys += self.versions.len();
        out.snapshot_bytes += self.versions.bytes();
        crate::engine::add_store(out, self.store.lsm());
    }

    fn compaction_failures(&self, out: &mut dyn FnMut(crate::observe::StorageEvent)) {
        crate::engine::compaction_failure(self.store.lsm(), &self.dir, out);
    }

    fn budget_parts(&self) -> (usize, usize) {
        (1, 1)
    }

    fn set_shares(&self, shares: crate::budget::Shares) -> Result<()> {
        self.cache.set_capacity(shares.entry_cache);
        self.routes.set_capacity(shares.route_cache);
        Ok(self
            .store
            .lsm()
            .set_memtable_capacity(shares.write_buffer)?)
    }
}

/// An operation staged in a transaction.
#[derive(Debug)]
enum StagedOp {
    Revision(EntityId, u32, Vec<u8>),
    Route(String, String, Option<RouteEntry>),
    Space(Vec<u8>),
    Types(Vec<u8>),
    Delete(EntityId),
    #[cfg_attr(not(feature = "auth"), allow(dead_code))]
    /// Marks the first section under a re-key's new keys.
    Rekeyed,
}

/// One transaction's content work.
pub(crate) struct ContentStaged<'e> {
    engine: &'e ContentEngine,
    /// Heads as this work left them, in the order first touched.
    heads: Vec<Head>,
    ops: Vec<StagedOp>,
    /// Revisions this work recorded, by entity and number.
    revisions: HashMap<(EntityId, u32), (Locale, Body)>,
    /// Routes as this work left them.
    routes: HashMap<(String, String), Option<RouteEntry>>,
    /// The space's types as this work left them.
    types: Option<Types>,
    /// Unique values this work published, and the entity holding each.
    unique: HashMap<Vec<u8>, EntityId>,
    /// References this work added (`true`) or removed, by target and
    /// source.
    links: HashMap<(EntityId, EntityId), bool>,
    /// Entities this work deleted.
    deleted: HashSet<EntityId>,
    /// Release heads as this work left them (`None`: deleted), in the
    /// order first touched.
    release_heads: Vec<(ReleaseId, Option<releases::Head>)>,
    /// Release items as this work left them (`None`: removed).
    release_items: std::collections::BTreeMap<(ReleaseId, EntityId), Option<releases::Item>>,
    /// True when the database has releases enabled.
    releases: bool,
    /// True when the database has draft references enabled: heads are
    /// written with draft marks (`Feature::DraftReferences`).
    draft_marks: bool,
    /// True when the database has revision policies enabled
    /// (`Feature::RevisionPolicy`).
    revision_policy: bool,
    /// Entities this work recorded a revision of.
    recorded: HashSet<EntityId>,
    /// Stored revisions this work removes, by entity: those outside the
    /// entity's policy as its head was last put.
    pruned: HashMap<EntityId, Vec<u32>>,
    /// The newest revision and the published revisions of each stored head
    /// this work rewrites, as the store held them.
    before: HashMap<EntityId, (u32, Vec<u32>)>,
    writes: Vec<Vec<u8>>,
    /// Checked at commit as well as the writes: a serializable commit.
    serializable: bool,
    /// Conflict keys of what this work read, when serializable.
    reads: std::sync::Mutex<Vec<Vec<u8>>>,
}

impl<'e> ContentStaged<'e> {
    pub(crate) fn new(engine: &'e ContentEngine) -> Self {
        ContentStaged {
            engine,
            heads: Vec::new(),
            ops: Vec::new(),
            revisions: HashMap::new(),
            routes: HashMap::new(),
            types: None,
            unique: HashMap::new(),
            links: HashMap::new(),
            deleted: HashSet::new(),
            release_heads: Vec::new(),
            release_items: std::collections::BTreeMap::new(),
            releases: false,
            draft_marks: false,
            revision_policy: false,
            recorded: HashSet::new(),
            pruned: HashMap::new(),
            before: HashMap::new(),
            writes: Vec::new(),
            serializable: false,
            reads: std::sync::Mutex::new(Vec::new()),
        }
    }

    /// Make the commit serializable: what this work reads is checked too.
    pub(crate) fn serializable(mut self, on: bool) -> Self {
        self.serializable = on;
        self
    }

    /// Let this work create releases: the database has them enabled.
    pub(crate) fn releases(mut self, on: bool) -> Self {
        self.releases = on;
        self
    }

    /// Write heads with draft marks: the database has draft references
    /// enabled.
    pub(crate) fn draft_marks(mut self, on: bool) -> Self {
        self.draft_marks = on;
        self
    }

    /// Let this work set revision policies and remove revisions: the
    /// database has them enabled.
    pub(crate) fn revision_policy(mut self, on: bool) -> Self {
        self.revision_policy = on;
        self
    }

    /// Note that this work read the item conflict key `key` names.
    fn note(&self, key: Vec<u8>) {
        if self.serializable {
            self.reads
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .push(key);
        }
    }
}

impl Staged for ContentStaged<'_> {
    fn engine(&self) -> EngineId {
        EngineId::CONTENT
    }

    fn collection(&self) -> u32 {
        self.engine.collection
    }

    fn is_empty(&self) -> bool {
        self.heads.is_empty()
            && self.ops.is_empty()
            && self.links.is_empty()
            && self.release_heads.is_empty()
            && self.release_items.is_empty()
    }

    fn validate_reads(&self, snapshot: Seq) -> std::result::Result<(), Conflict> {
        let reads = self
            .reads
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if self
            .engine
            .conflicts
            .conflicts(reads.iter().map(Vec::as_slice), snapshot)
        {
            Err(Conflict)
        } else {
            Ok(())
        }
    }

    fn validate(&self, snapshot: Seq) -> std::result::Result<(), Conflict> {
        if self
            .engine
            .conflicts
            .conflicts(self.writes.iter().map(Vec::as_slice), snapshot)
        {
            Err(Conflict)
        } else {
            Ok(())
        }
    }

    fn reserve(&self, seq: Seq) {
        self.engine
            .conflicts
            .record(self.writes.iter().map(Vec::as_slice), seq);
    }

    fn sealed(&self) -> bool {
        self.engine.store.keys().is_some()
    }

    fn encode(&self, seq: Seq, out: &mut Vec<u8>) -> Result<()> {
        // Sealed under the keys current as the commit is sequenced, so
        // sections never go back to an older generation.
        match self.engine.store.keys() {
            Some(keys) => {
                let mut plain = crypt_io::Zeroizing::new(Vec::new());
                self.encode_ops(&mut plain)?;
                keys.seal_section(seq, self.engine.collection, FORMAT, &plain, out)
            }
            None => self.encode_ops(out),
        }
    }
}

impl ContentStaged<'_> {
    /// The operations, as a section body holds them before sealing.
    fn encode_ops(&self, out: &mut Vec<u8>) -> Result<()> {
        let mut w = Writer::new(out);
        for op in &self.ops {
            match op {
                StagedOp::Revision(rid, n, value) => {
                    w.u8(OP_PUT_REVISION);
                    w.bytes(rid.as_bytes());
                    w.u32(*n);
                    w.bytes32(value)?;
                }
                StagedOp::Route(site, path, Some(entry)) => {
                    w.u8(OP_PUT_ROUTE);
                    w.str16(site)?;
                    w.str16(path)?;
                    w.bytes16(&encode_route(entry))?;
                }
                StagedOp::Route(site, path, None) => {
                    w.u8(OP_DELETE_ROUTE);
                    w.str16(site)?;
                    w.str16(path)?;
                }
                StagedOp::Space(value) => {
                    w.u8(OP_SET_SPACE);
                    w.bytes16(value)?;
                }
                StagedOp::Types(value) => {
                    w.u8(OP_SET_TYPES);
                    w.bytes32(value)?;
                }
                StagedOp::Delete(rid) => {
                    w.u8(OP_DELETE_ENTITY);
                    w.bytes(rid.as_bytes());
                }
                StagedOp::Rekeyed => w.u8(OP_REKEYED),
            }
        }
        let mut links: Vec<_> = self.links.iter().collect();
        links.sort_unstable();
        for ((target, source), present) in links {
            w.u8(if *present {
                OP_PUT_LINK
            } else {
                OP_DELETE_LINK
            });
            w.bytes(target.as_bytes());
            w.bytes(source.as_bytes());
        }
        for head in &self.heads {
            w.u8(OP_PUT_HEAD);
            w.bytes(head.rid.as_bytes());
            w.bytes32(&head.encode(self.draft_marks)?)?;
        }
        for (id, head) in &self.release_heads {
            match head {
                Some(head) => {
                    w.u8(OP_PUT_RELEASE);
                    w.bytes(id.as_bytes());
                    w.bytes32(&head.encode()?)?;
                }
                None => {
                    w.u8(OP_DELETE_RELEASE);
                    w.bytes(id.as_bytes());
                }
            }
        }
        for ((id, rid), item) in &self.release_items {
            // A deleted release's items go with it.
            if self
                .release_heads
                .iter()
                .any(|(r, head)| r == id && head.is_none())
            {
                continue;
            }
            match item {
                Some(item) => {
                    w.u8(OP_PUT_RELEASE_ITEM);
                    w.bytes(id.as_bytes());
                    w.bytes(rid.as_bytes());
                    w.bytes16(&item.encode())?;
                }
                None => {
                    w.u8(OP_DELETE_RELEASE_ITEM);
                    w.bytes(id.as_bytes());
                    w.bytes(rid.as_bytes());
                }
            }
        }
        let mut pruned: Vec<_> = self.pruned.iter().collect();
        pruned.sort_unstable_by_key(|(rid, _)| **rid);
        for (rid, numbers) in pruned {
            for n in numbers {
                w.u8(OP_DELETE_REVISION);
                w.bytes(rid.as_bytes());
                w.u32(*n);
            }
        }
        Ok(())
    }
}

/// Content operations inside a [`Transaction`](crate::Transaction).
///
/// Returned by [`Transaction::content`](crate::Transaction::content).
pub struct ContentTx<'t, 'db> {
    pub(crate) staged: &'t mut ContentStaged<'db>,
}

impl fmt::Debug for ContentTx<'_, '_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ContentTx")
            .field("entities", &self.staged.heads.len())
            .finish()
    }
}

impl ContentTx<'_, '_> {
    #[cfg_attr(not(feature = "auth"), allow(dead_code))]
    /// Stage the first section under a re-key's new keys: it changes
    /// nothing, and the previous keys are dropped only after it.
    pub(crate) fn mark_rekeyed(&mut self) {
        if self.staged.engine.store.keys().is_some() {
            self.staged.ops.push(StagedOp::Rekeyed);
        }
    }

    /// The head of `rid` as this transaction sees it.
    fn head(&self, rid: EntityId) -> Result<Head> {
        self.staged
            .note(entity_key(self.staged.engine.collection, rid));
        if let Some(head) = self.staged.heads.iter().find(|h| h.rid == rid) {
            return Ok(head.clone());
        }
        if self.staged.deleted.contains(&rid) {
            return Err(Error::invalid("entity", "no such entity"));
        }
        self.staged
            .engine
            .head(rid)?
            .ok_or_else(|| Error::invalid("entity", "no such entity"))
    }

    /// The working draft of `rid` in its own locale as this transaction
    /// sees it (its own changes included), or `None` when it does not
    /// exist. In [`commit_serializable`](crate::Database::commit_serializable),
    /// a change to the entity by another commit makes this one run again.
    ///
    /// # Errors
    ///
    /// [`Error::Storage`] or [`Error::Unreadable`] when the store cannot be read.
    pub fn draft(&self, rid: EntityId) -> Result<Option<Entry>> {
        match self.head(rid) {
            Ok(head) => {
                let base = head.base();
                Ok(Some(head.entry(
                    base.locale,
                    head.last_revision,
                    base.draft().clone(),
                    None,
                )))
            }
            Err(Error::Invalid { .. }) => Ok(None),
            Err(err) => Err(err),
        }
    }

    /// The space's types as this transaction sees them.
    fn types(&self) -> Types {
        self.staged.note(TYPES_CONFLICT_KEY.to_vec());
        match &self.staged.types {
            Some(types) => types.clone(),
            None => self.staged.engine.types(),
        }
    }

    fn put_head(&mut self, mut head: Head) -> Result<()> {
        let types = self.types();
        for variant in &head.variants {
            types.check(&head.kind, variant.draft())?;
        }
        if head.kind == assets::KIND {
            assets::check_head(&head)?;
        }
        head.updated_ms = now_ms();
        head.status = match head.status {
            Status::Draft | Status::Review if head.is_published() => Status::Published,
            Status::Published if !head.is_published() => Status::Draft,
            status => status,
        };
        let refs = head.refs();
        let old = match self.staged.heads.iter().find(|h| h.rid == head.rid) {
            Some(prev) => prev.refs(),
            None => self.stored_refs(head.rid)?,
        };
        self.check_terms(&types, &head, &old)?;
        self.check_original(&head, &old)?;
        self.link(head.rid, &old, &refs)?;
        // A commit that records a revision, or that takes a revision out of
        // what is published, applies the policy.
        let unprotects = self.staged.before.get(&head.rid).is_some_and(|(_, was)| {
            was.iter().any(|n| {
                !head
                    .variants
                    .iter()
                    .any(|v| v.published.as_ref().is_some_and(|p| p.revision == *n))
            })
        });
        if unprotects || self.staged.recorded.contains(&head.rid) {
            self.prune(&types, &head)?;
        }
        let key = entity_key(self.staged.engine.collection, head.rid);
        match self.staged.heads.iter_mut().find(|h| h.rid == head.rid) {
            Some(slot) => *slot = head,
            None => {
                self.staged.heads.push(head);
                self.staged.writes.push(key);
            }
        }
        Ok(())
    }

    /// Refuse a term added to a terms field that is not of the field's
    /// taxonomy. Terms already there (in `old`) are not read again.
    fn check_terms(&self, types: &Types, head: &Head, old: &[EntityId]) -> Result<()> {
        for variant in &head.variants {
            for (name, value) in &variant.draft().fields {
                let Some(taxonomy) = types.taxonomy(&head.kind, name) else {
                    continue;
                };
                for term in value.refs().filter(|t| !old.contains(t)) {
                    self.staged
                        .note(entity_key(self.staged.engine.collection, term));
                    let kind = match self.staged.heads.iter().find(|h| h.rid == term) {
                        Some(h) => Some(h.kind.clone()),
                        None => self.staged.engine.head(term)?.map(|h| h.kind),
                    };
                    // A term that does not exist is refused by `link`.
                    if kind.is_some_and(|k| k != taxonomy) {
                        return Err(Error::invalid("field value", "a term of another taxonomy"));
                    }
                }
            }
        }
        Ok(())
    }

    /// Refuse an asset that is a variant of itself or of an entity that is
    /// not an asset. An original already referred to (in `old`) is not
    /// read again.
    fn check_original(&self, head: &Head, old: &[EntityId]) -> Result<()> {
        if head.kind != assets::KIND {
            return Ok(());
        }
        for variant in &head.variants {
            let Some(original) = assets::original_of(&variant.draft().fields) else {
                continue;
            };
            if original == head.rid {
                return Err(Error::invalid("asset", "a variant of itself"));
            }
            if old.contains(&original) {
                continue;
            }
            self.staged
                .note(entity_key(self.staged.engine.collection, original));
            let kind = match self.staged.heads.iter().find(|h| h.rid == original) {
                Some(h) => Some(h.kind.clone()),
                None => self.staged.engine.head(original)?.map(|h| h.kind),
            };
            // An original that does not exist is refused by `link`.
            if kind.is_some_and(|k| k != assets::KIND) {
                return Err(Error::invalid(
                    "asset",
                    "a variant of an entity that is not an asset",
                ));
            }
        }
        Ok(())
    }

    /// The references of the stored head of `rid`, before this work
    /// rewrites it. A head stored by 0.1 to 0.3 is its own published body:
    /// that body is kept as the revision the rewritten head points at.
    fn stored_refs(&mut self, rid: EntityId) -> Result<Vec<EntityId>> {
        let engine = self.staged.engine;
        let Some(bytes) = engine.head_bytes_at(rid, engine.latest())? else {
            return Ok(Vec::new());
        };
        // References and a record from 0.1 to 0.3, which holds its draft.
        let stored = Head::decode(&bytes, 0, DraftFields::Skip)?;
        let _ = self.staged.before.entry(rid).or_insert_with(|| {
            (
                stored.last_revision,
                stored
                    .variants
                    .iter()
                    .filter_map(|v| v.published.as_ref().map(|p| p.revision))
                    .collect(),
            )
        });
        if Head::is_legacy(&bytes) {
            let base = stored.base();
            if let Some(published) = &base.published {
                let revision =
                    Revision::new(base.locale, stored.created_ms, "", base.draft().clone())?;
                self.staged.ops.push(StagedOp::Revision(
                    rid,
                    published.revision,
                    revision.encode()?,
                ));
                let _ = self.staged.revisions.insert(
                    (rid, published.revision),
                    (base.locale, base.draft().clone()),
                );
            }
        }
        Ok(stored.refs())
    }

    /// Stage the change of `source`'s references from `old` to `new`. An
    /// added reference must name an entity that exists.
    fn link(&mut self, source: EntityId, old: &[EntityId], new: &[EntityId]) -> Result<()> {
        for &target in new.iter().filter(|t| !old.contains(t)) {
            if target != source && !self.exists(target)? {
                return Err(Error::invalid("field value", "refers to no entity"));
            }
            self.staged.writes.push(link_conflict(target));
            let _ = self.staged.links.insert((target, source), true);
        }
        for &target in old.iter().filter(|t| !new.contains(t)) {
            let _ = self.staged.links.insert((target, source), false);
        }
        Ok(())
    }

    fn exists(&self, rid: EntityId) -> Result<bool> {
        self.staged
            .note(entity_key(self.staged.engine.collection, rid));
        if self.staged.heads.iter().any(|h| h.rid == rid) {
            return Ok(true);
        }
        if self.staged.deleted.contains(&rid) {
            return Ok(false);
        }
        let engine = self.staged.engine;
        Ok(engine.head_bytes_at(rid, engine.latest())?.is_some())
    }

    /// The entities referring to `target` as this transaction sees it,
    /// other than `target` itself.
    fn referrers(&self, target: EntityId) -> Result<Vec<EntityId>> {
        self.staged.note(link_conflict(target));
        let mut out: Vec<EntityId> = self
            .staged
            .engine
            .stored_referrers(target)?
            .into_iter()
            .filter(|s| self.staged.links.get(&(target, *s)) != Some(&false))
            .collect();
        for ((t, s), present) in &self.staged.links {
            if *t == target && *present && !out.contains(s) {
                out.push(*s);
            }
        }
        out.retain(|s| *s != target && !self.staged.deleted.contains(s));
        out.sort_unstable();
        Ok(out)
    }

    /// Refuse publishing `locales` of `head` when another entity's
    /// published value takes one of their unique values. The body each
    /// publishes is its draft; locales published before keep the keys they
    /// hold.
    fn claim_unique(&mut self, head: &Head, locales: &[Locale]) -> Result<()> {
        let types = self.types();
        let keys: Vec<Vec<u8>> = locales
            .iter()
            .filter_map(|l| head.variant(*l))
            .flat_map(|v| types.unique_keys(&head.kind, v.draft()))
            .collect();
        for key in keys {
            let holder = match self.staged.unique.get(&key) {
                Some(rid) => Some(*rid),
                None => self.staged.engine.unique_holder(&key)?,
            };
            if holder.is_some_and(|r| r != head.rid) {
                return Err(Error::AlreadyExists {
                    what: "field value",
                });
            }
            self.staged.writes.push(key.clone());
            let _ = self.staged.unique.insert(key, head.rid);
        }
        Ok(())
    }

    /// The revision policy of entities of `kind`, as this work sees it:
    /// their type's, else the space's default.
    fn policy(&self, types: &Types, kind: &str) -> Revisions {
        types
            .revisions(kind)
            .or_else(|| self.space_settings().revisions)
            .unwrap_or_default()
    }

    /// The space's settings as this work left them.
    fn space_settings(&self) -> SpaceSpec {
        for op in self.staged.ops.iter().rev() {
            if let StagedOp::Space(bytes) = op {
                // This work encoded them: they decode.
                if let Ok(spec) = SpaceSpec::decode(bytes, 0) {
                    return spec;
                }
            }
        }
        self.staged.engine.space()
    }

    /// Note the revisions of `head` outside its revision policy: all but
    /// the newest `n` of [`Revisions::Keep`], except any a locale
    /// publishes. Those this work recorded are not written; the commit
    /// removes the stored ones. Called each time a head is put that
    /// recorded a revision or stopped publishing one, so the last call
    /// (the head as the commit writes it) decides.
    fn prune(&mut self, types: &Types, head: &Head) -> Result<()> {
        let rid = head.rid;
        let keep = match self.policy(types, &head.kind) {
            Revisions::Keep(n) => n,
            Revisions::All => u32::MAX,
        };
        let cutoff = head.last_revision.saturating_sub(keep);
        if cutoff == 0 {
            let _ = self.staged.pruned.remove(&rid);
            return Ok(());
        }
        let published: Vec<u32> = head
            .variants
            .iter()
            .filter_map(|v| v.published.as_ref().map(|p| p.revision))
            .collect();
        let out = |n: u32| n <= cutoff && !published.contains(&n);
        self.staged
            .ops
            .retain(|op| !matches!(op, StagedOp::Revision(r, n, _) if *r == rid && out(*n)));
        self.staged
            .revisions
            .retain(|(r, n), _| *r != rid || !out(*n));
        let engine = self.staged.engine;
        let collection = engine.collection;
        let (last, was_published) = self.staged.before.get(&rid).cloned().unwrap_or_default();
        // Every commit that records a revision, or stops publishing one,
        // under the policy removes what falls outside it, so the stored
        // revisions at or below the cutoff the stored head had are those
        // it published. Only the numbers past that cutoff and those it
        // published can be left; each is checked by key. A revision still
        // there at that cutoff, and not published, means the history was
        // never pruned under this policy (it was set or narrowed since):
        // then every stored revision up to the cutoff is listed, once. The
        // listing passes the delete marks of revisions removed before, so
        // it is kept off the common path.
        let before = last.saturating_sub(keep);
        let swept = before == 0
            || was_published.contains(&before)
            || !engine
                .store
                .contains(&revision_key(collection, rid, before))?;
        let mut gone = Vec::new();
        if swept {
            let mut numbers: Vec<u32> = (before + 1..=cutoff).collect();
            numbers.extend(was_published.iter().copied().filter(|n| *n <= before));
            for n in numbers {
                if out(n) && engine.store.contains(&revision_key(collection, rid, n))? {
                    gone.push(n);
                }
            }
        } else {
            let start = revision_prefix(collection, rid);
            let keys = engine.store.keys_in(
                revision_key(collection, rid, 0)..=revision_key(collection, rid, cutoff),
            )?;
            for key in keys {
                let n = key
                    .get(start.len()..)
                    .and_then(|b| <[u8; 4]>::try_from(b).ok())
                    .map(u32::from_be_bytes)
                    .ok_or_else(|| Error::corrupt("a revision key", 0))?;
                if out(n) {
                    gone.push(n);
                }
            }
        }
        gone.sort_unstable();
        gone.dedup();
        if gone.is_empty() {
            let _ = self.staged.pruned.remove(&rid);
        } else {
            let _ = self.staged.pruned.insert(rid, gone);
        }
        Ok(())
    }

    /// Keep `policy`'s revisions of entities whose type sets no policy of
    /// its own (0.9.40). With [`Revisions::Keep`], the next commit that
    /// records a revision of such an entity removes the revisions past
    /// the newest `n`, except any a locale publishes. Kept by
    /// [`set_space`](Self::set_space).
    ///
    /// # Errors
    ///
    /// [`Error::Invalid`] for `Revisions::Keep(0)`, or when the database
    /// does not have [`Feature::RevisionPolicy`](crate::Feature::RevisionPolicy)
    /// enabled.
    pub fn set_default_revisions(&mut self, policy: Revisions) -> Result<()> {
        if !self.staged.revision_policy {
            return Err(Error::invalid(
                "revisions",
                "needs Feature::RevisionPolicy (Database::enable)",
            ));
        }
        let mut spec = self.space_settings();
        spec.revisions = Some(policy.check()?);
        self.put_space(spec);
        Ok(())
    }

    /// Define `ty` in the space, or extend it: a redefinition keeps every
    /// field, kind, and flag it had, and the revision policy it had unless
    /// it sets one ([`Type::revisions`]).
    ///
    /// # Errors
    ///
    /// [`Error::Invalid`] when the name or a field name breaks its rule, a
    /// field is declared twice, a redefinition drops something, the type
    /// becomes a singleton while it has more than one entity, a new
    /// unique field already has a value two published entities share, or
    /// the type sets a revision policy that is `Revisions::Keep(0)` or the
    /// database does not have
    /// [`Feature::RevisionPolicy`](crate::Feature::RevisionPolicy) enabled.
    pub fn define(&mut self, ty: Type) -> Result<()> {
        if let Some(policy) = ty.revisions {
            if !self.staged.revision_policy {
                return Err(Error::invalid(
                    "revisions",
                    "needs Feature::RevisionPolicy (Database::enable)",
                ));
            }
            let _ = policy.check()?;
        }
        entity::check_name("type", &ty.name)?;
        for (name, _, _) in &ty.fields {
            entity::check_name("field name", name)?;
        }
        let engine = self.staged.engine;
        let next = self.types().with(ty.clone())?;
        if ty.singleton && engine.type_index().count(&ty.name).0 > 1 {
            return Err(Error::invalid("type", "has more than one entity"));
        }
        let mut seen = HashMap::new();
        for (head, legacy) in engine.all_heads()? {
            if !next.has_unique(&head.kind) {
                continue;
            }
            for variant in &head.variants {
                let Some(p) = &variant.published else {
                    continue;
                };
                let body = published_body(
                    &engine.store,
                    engine.collection,
                    &head,
                    legacy,
                    variant.locale,
                    p.revision,
                )?;
                for key in next.unique_keys(&head.kind, &body) {
                    if seen.insert(key, head.rid).is_some_and(|r| r != head.rid) {
                        return Err(Error::invalid(
                            "type",
                            "published entities share a value of a unique field",
                        ));
                    }
                }
            }
        }
        self.staged
            .ops
            .retain(|op| !matches!(op, StagedOp::Types(_)));
        self.staged.ops.push(StagedOp::Types(next.encode()?));
        self.staged.writes.push(TYPES_CONFLICT_KEY.to_vec());
        self.staged.types = Some(next);
        Ok(())
    }

    /// The route at `path` on `site` as this transaction sees it.
    fn route(&self, site: &str, path: &str) -> Result<Option<RouteEntry>> {
        self.staged.note(route_key(site, path));
        match self.staged.routes.get(&(site.to_owned(), path.to_owned())) {
            Some(entry) => Ok(*entry),
            None => self.staged.engine.route_at(site, path, Seq::MAX),
        }
    }

    fn put_route(&mut self, site: &str, path: &str, entry: Option<RouteEntry>) {
        let _ = self
            .staged
            .routes
            .insert((site.to_owned(), path.to_owned()), entry);
        self.staged.writes.push(route_key(site, path));
        self.staged
            .ops
            .push(StagedOp::Route(site.to_owned(), path.to_owned(), entry));
    }

    /// Refuse `path` on `site` when another entity's page (or this
    /// entity's page in another locale) is there. Redirects and gone
    /// markers give way.
    fn check_free(&self, site: &str, path: &str, rid: EntityId, locale: Locale) -> Result<()> {
        match self.route(site, path)? {
            Some(RouteEntry {
                entity,
                kind: RouteKind::Page,
                locale: at,
                ..
            }) if entity != rid || at != locale => Err(Error::AlreadyExists { what: "path" }),
            _ => Ok(()),
        }
    }

    /// Serve `locale` of `head` at its published path, and leave the old
    /// published path, if it differs, as a 301 to the entity.
    fn route_published(&mut self, head: &Head, locale: Locale, old: Option<&str>) -> Result<()> {
        let Some(published) = head.variant(locale).and_then(|v| v.published.as_ref()) else {
            return Ok(());
        };
        let new = published.path.as_deref();
        if let Some(path) = new {
            self.check_free(&head.site, path, head.rid, locale)?;
            self.put_route(
                &head.site,
                path,
                Some(page(head, locale, published.revision)),
            );
        }
        if let Some(old) = old.filter(|old| Some(*old) != new) {
            let moved = RouteEntry {
                entity: head.rid,
                revision: published.revision,
                kind: RouteKind::Redirect {
                    to: head.rid,
                    status: MOVED,
                },
                visibility: head.visibility,
                locale,
                canary: false,
            };
            self.put_route(&head.site, old, Some(moved));
        }
        Ok(())
    }

    /// The locale and body of revision `n` of `rid` as this transaction
    /// sees it.
    fn revision_body(&self, rid: EntityId, n: u32) -> Result<Option<(Locale, Body)>> {
        if let Some(found) = self.staged.revisions.get(&(rid, n)) {
            return Ok(Some(found.clone()));
        }
        Ok(self
            .staged
            .engine
            .revision(rid, n)?
            .map(|r| (r.locale, r.body)))
    }

    fn record_revision(&mut self, head: &mut Head, locale: Locale, message: &str) -> Result<u32> {
        let draft = head
            .variant(locale)
            .ok_or_else(|| Error::invalid("locale", "the entity has no such translation"))?
            .draft()
            .clone();
        self.record_body(head, locale, draft, message)
    }

    fn record_body(
        &mut self,
        head: &mut Head,
        locale: Locale,
        draft: Body,
        message: &str,
    ) -> Result<u32> {
        let n = head
            .last_revision
            .checked_add(1)
            .ok_or_else(|| Error::invalid("entity", "has too many revisions"))?;
        let revision = Revision::new(locale, now_ms(), message, draft.clone())?;
        self.staged
            .ops
            .push(StagedOp::Revision(head.rid, n, revision.encode()?));
        let _ = self.staged.revisions.insert((head.rid, n), (locale, draft));
        let _ = self.staged.recorded.insert(head.rid);
        head.last_revision = n;
        Ok(n)
    }

    /// Create `entity` as a draft and return its record id. Nothing is
    /// published, so neither [`Content::get`] nor [`Content::resolve`] finds
    /// it until [`publish`](Self::publish).
    ///
    /// ```no_run
    /// # fn main() -> nex_db::Result<()> {
    /// use nex_db::Entity;
    /// let db = nex_db::open("data/site")?;
    /// let rid = db.commit(|tx| {
    ///     let rid =
    ///         tx.content().create(Entity::new("page").field("title", "Hello").path("/hello"))?;
    ///     tx.content().publish(rid)?;
    ///     Ok(rid)
    /// })?;
    /// # let _ = rid;
    /// # Ok(())
    /// # }
    /// ```
    ///
    /// # Errors
    ///
    /// - [`Error::AlreadyExists`] (`what = "path"`) when another entity is
    ///   served at the path on its site.
    /// - [`Error::Invalid`] when a name, path, site, or value breaks its rule.
    pub fn create(&mut self, entity: Entity) -> Result<EntityId> {
        let rid = EntityId::generate();
        let engine = self.staged.engine;
        if self
            .types()
            .get(entity.kind_name())
            .is_some_and(|t| t.singleton)
        {
            let staged = self
                .staged
                .heads
                .iter()
                .any(|h| h.kind == entity.kind_name());
            if staged || engine.type_index().count(entity.kind_name()).0 > 0 {
                return Err(Error::AlreadyExists { what: "singleton" });
            }
            self.staged
                .writes
                .push(format!("k{}", entity.kind_name()).into_bytes());
        }
        self.staged.note(SPACE_CONFLICT_KEY.to_vec());
        let default = engine.space().default_locale;
        let head = entity.into_head(rid, now_ms(), default)?;
        if let Some(parent) = head.parent {
            let _ = self.check_parent(rid, parent)?;
        }
        let base = head.base();
        if let Some(path) = base.draft_path() {
            self.check_free(&head.site, path, rid, base.locale)?;
        }
        self.put_head(head)?;
        Ok(rid)
    }

    /// Create an entity and publish it: [`create`](Self::create), then
    /// [`publish`](Self::publish), in this transaction.
    ///
    /// # Errors
    ///
    /// As [`create`](Self::create) and [`publish`](Self::publish).
    pub fn put(&mut self, entity: Entity) -> Result<EntityId> {
        let id = self.create(entity)?;
        let _ = self.publish(id)?;
        Ok(id)
    }

    /// Change the working draft of the entity's own locale. Records no
    /// revision.
    ///
    /// # Errors
    ///
    /// [`Error::Invalid`] when the entity does not exist or the result
    /// breaks a rule of [`create`](Self::create).
    pub fn save_draft(&mut self, rid: EntityId, patch: Patch) -> Result<()> {
        let mut head = self.head(rid)?;
        let locale = head.base().locale;
        self.patch_variant(&mut head, locale, patch)?;
        self.put_head(head)?;
        Ok(())
    }

    fn patch_variant(&self, head: &mut Head, locale: Locale, patch: Patch) -> Result<()> {
        let variant = head
            .variant_mut(locale)
            .ok_or_else(|| Error::invalid("locale", "the entity has no such translation"))?;
        variant.patch(patch)
    }

    /// Change the draft of the `locale` translation, starting it when there
    /// is none: a new translation starts from the fields of the entity's
    /// own draft, without a path. Each call records the revision its own
    /// locale publishes as the one the translation was made from, so it
    /// leaves [`Listing::outdated`].
    ///
    /// # Errors
    ///
    /// [`Error::Invalid`] when the entity does not exist, has 64 locales,
    /// or the result breaks a rule of [`create`](Self::create).
    pub fn translate(&mut self, rid: EntityId, locale: Locale, patch: Patch) -> Result<()> {
        let mut head = self.head(rid)?;
        let source = head.base().published.as_ref().map_or(0, |p| p.revision);
        match head.variant_mut(locale) {
            Some(variant) => variant.source = source,
            None => {
                let draft = Body {
                    path: None,
                    fields: head.base().draft().fields.clone(),
                };
                head.add_variant(locale, draft, source)?;
            }
        }
        self.patch_variant(&mut head, locale, patch)?;
        self.put_head(head)?;
        Ok(())
    }

    /// Copy revision `n` (its fields and its path) into the working draft
    /// of the locale it was recorded in. Records no revision; publishing
    /// the draft then records a new one with the same contents, so the
    /// history only grows. What readers see does not change until then.
    ///
    /// # Errors
    ///
    /// [`Error::Invalid`] when the entity does not exist, is in the trash,
    /// has no revision `n`, no longer has the revision's locale, or the
    /// revision breaks a rule its type has now.
    pub fn revert(&mut self, rid: EntityId, n: u32) -> Result<()> {
        let mut head = self.head(rid)?;
        if head.status == Status::Trashed {
            return Err(Error::invalid("entity", "is in the trash"));
        }
        let (locale, body) = self
            .revision_body(rid, n)?
            .ok_or_else(|| Error::invalid("revision", "the entity has no such revision"))?;
        head.variant_mut(locale)
            .ok_or_else(|| Error::invalid("locale", "the entity has no such translation"))?
            .set_draft(body);
        self.put_head(head)
    }

    /// Record the working draft of the entity's own locale as a fixed
    /// revision with `message` (at most 1,024 bytes) and return its number.
    ///
    /// # Errors
    ///
    /// [`Error::Invalid`] when the entity does not exist or the message is
    /// too long.
    pub fn save_revision(&mut self, rid: EntityId, message: &str) -> Result<u32> {
        let mut head = self.head(rid)?;
        let locale = head.base().locale;
        let n = self.record_revision(&mut head, locale, message)?;
        self.put_head(head)?;
        Ok(n)
    }

    /// Publish the working draft of the entity's own locale. See
    /// [`publish_in`](Self::publish_in).
    ///
    /// # Errors
    ///
    /// As [`publish_in`](Self::publish_in).
    pub fn publish(&mut self, rid: EntityId) -> Result<u32> {
        let locale = self.head(rid)?.base().locale;
        self.publish_in(rid, &[locale])
    }

    /// Publish the working drafts of `locales` and return the newest
    /// revision published. A locale whose draft has not changed since its
    /// published revision keeps that revision; otherwise a new one is
    /// recorded. Each locale is then served at its draft's path; a
    /// different path it was published at before becomes a 301 to it.
    ///
    /// # Errors
    ///
    /// - [`Error::AlreadyExists`] (`what = "path"`) when another page is
    ///   served at a path.
    /// - [`Error::Invalid`] when the entity does not exist, is trashed, or
    ///   has no translation for a locale.
    pub fn publish_in(&mut self, rid: EntityId, locales: &[Locale]) -> Result<u32> {
        let mut head = self.head(rid)?;
        if head.status == Status::Trashed {
            return Err(Error::invalid("entity", "is in the trash"));
        }
        let mut newest = 0;
        for &locale in locales {
            let variant = head
                .variant(locale)
                .ok_or_else(|| Error::invalid("locale", "the entity has no such translation"))?;
            // The newest revision of the entity if it is this locale's,
            // then the published one: either is kept when the draft has not
            // changed since.
            let mut keep = None;
            let candidates = [
                Some(head.last_revision).filter(|n| *n > 0),
                variant.published.as_ref().map(|p| p.revision),
            ];
            for n in candidates.into_iter().flatten() {
                if let Some((l, body)) = self.revision_body(rid, n)? {
                    if l == locale && &body == variant.draft() {
                        keep = Some(n);
                        break;
                    }
                }
            }
            let n = match keep {
                Some(n) => n,
                None => self.record_revision(&mut head, locale, "")?,
            };
            let now = self.staged.engine.publish_ms();
            let Some(variant) = head.variant_mut(locale) else {
                continue;
            };
            let old = variant.published.take().and_then(|p| p.path);
            variant.published = Some(Published {
                revision: n,
                at_ms: now,
                path: variant.draft_path().map(str::to_owned),
                refs: ref_set(variant.draft().refs()),
            });
            // The revision holds the draft's fields: the head marks them.
            variant.draft_is_published();
            if head.first_published_ms == 0 {
                head.first_published_ms = now;
            }
            head.status = Status::Published;
            self.route_published(&head, locale, old.as_deref())?;
            newest = newest.max(n);
        }
        self.claim_unique(&head, locales)?;
        self.put_head(head)?;
        Ok(newest)
    }

    /// Stop serving the entity in every locale. See
    /// [`unpublish_in`](Self::unpublish_in).
    ///
    /// # Errors
    ///
    /// As [`unpublish_in`](Self::unpublish_in).
    pub fn unpublish(&mut self, rid: EntityId) -> Result<bool> {
        let locales: Vec<Locale> = self.head(rid)?.variants.iter().map(|v| v.locale).collect();
        self.unpublish_in(rid, &locales)
    }

    /// Stop serving `locales` of the entity: their paths no longer resolve
    /// and readers fall back to other locales. Drafts and revisions stay.
    /// When no locale is left published the status becomes
    /// [`Status::Draft`]. Returns `false` when none of them was published.
    ///
    /// # Errors
    ///
    /// [`Error::Invalid`] when the entity does not exist.
    pub fn unpublish_in(&mut self, rid: EntityId, locales: &[Locale]) -> Result<bool> {
        let mut head = self.head(rid)?;
        let site = head.site.clone();
        let mut any = false;
        for &locale in locales {
            let Some(published) = head.variant_mut(locale).and_then(|v| v.published.take()) else {
                continue;
            };
            any = true;
            if let Some(path) = published.path {
                self.put_route(&site, &path, None);
            }
        }
        if any {
            self.put_head(head)?;
        }
        Ok(any)
    }

    /// Serve the entity's own locale at `path`. See
    /// [`set_path_in`](Self::set_path_in).
    ///
    /// # Errors
    ///
    /// As [`set_path_in`](Self::set_path_in).
    pub fn set_path(&mut self, rid: EntityId, path: &str) -> Result<()> {
        let locale = self.head(rid)?.base().locale;
        self.set_path_in(rid, locale, path)
    }

    /// Serve `locale` of the entity at `path` from now on: its draft's path
    /// changes, and when it is published, it moves at once and its old path
    /// becomes a 301 to it.
    ///
    /// The entity's descendants in the page tree follow in the same locale:
    /// each draft or published path of theirs under the entity's old path
    /// moves to the same place under `path` (`/docs/intro` to
    /// `/guide/intro`), a published one leaving a 301. Paths that lie
    /// elsewhere stay.
    ///
    /// Costs one head read per descendant, and for each that moves a head
    /// write and two route writes, in this transaction.
    ///
    /// # Errors
    ///
    /// - [`Error::AlreadyExists`] (`what = "path"`) when another page is
    ///   served at the path, or at a descendant's new path; nothing moves.
    /// - [`Error::Invalid`] when the entity does not exist, has no such
    ///   translation, or the path (or a descendant's new one) breaks its
    ///   rule.
    pub fn set_path_in(&mut self, rid: EntityId, locale: Locale, path: &str) -> Result<()> {
        let mut head = self.head(rid)?;
        let before: Vec<String> = head
            .variant(locale)
            .map(|v| {
                [
                    v.draft_path().map(str::to_owned),
                    v.published.as_ref().and_then(|p| p.path.clone()),
                ]
            })
            .into_iter()
            .flatten()
            .flatten()
            .filter(|old| old != path)
            .collect();
        self.patch_variant(&mut head, locale, Patch::new().path(path))?;
        self.check_free(&head.site, path, rid, locale)?;
        let old = head
            .variant_mut(locale)
            .and_then(|v| v.published.as_mut())
            .map(|p| p.path.replace(path.to_owned()));
        if let Some(old) = old {
            self.route_published(&head, locale, old.as_deref())?;
        }
        self.put_head(head)?;
        if !before.is_empty() {
            self.follow_path(rid, locale, &before, path)?;
        }
        Ok(())
    }

    /// Move the paths of `rid`'s descendants in `locale` that lie under one
    /// of `before` (its old paths) to the same place under `path`: a draft
    /// path and a published path each on its own, the published one leaving
    /// a 301 as [`set_path_in`](Self::set_path_in) does. A descendant whose
    /// path lies elsewhere keeps it, and so do its own descendants unless
    /// theirs lie under `before`.
    fn follow_path(
        &mut self,
        rid: EntityId,
        locale: Locale,
        before: &[String],
        path: &str,
    ) -> Result<()> {
        let base = path.strip_suffix('/').unwrap_or(path);
        let moved = |old: Option<&str>| -> Option<String> {
            let old = old?;
            before.iter().find_map(|from| {
                let rest = old.strip_prefix(from.as_str())?;
                rest.starts_with('/').then(|| format!("{base}{rest}"))
            })
        };
        // The tree is at most 64 deep and has no cycle, so the walk ends.
        let mut parents = vec![rid];
        while let Some(parent) = parents.pop() {
            for child in self.referrers(parent)? {
                let mut head = self.head(child)?;
                if head.parent != Some(parent) {
                    continue;
                }
                parents.push(child);
                let Some(variant) = head.variant(locale) else {
                    continue;
                };
                let draft = moved(variant.draft_path());
                let published = moved(variant.published.as_ref().and_then(|p| p.path.as_deref()));
                if draft.is_none() && published.is_none() {
                    continue;
                }
                if let Some(new) = &draft {
                    self.patch_variant(&mut head, locale, Patch::new().path(new))?;
                }
                if let Some(new) = &published {
                    entity::check_path(new)?;
                    self.check_free(&head.site, new, child, locale)?;
                    let old = head
                        .variant_mut(locale)
                        .and_then(|v| v.published.as_mut())
                        .and_then(|p| p.path.replace(new.clone()));
                    self.route_published(&head, locale, old.as_deref())?;
                }
                self.put_head(head)?;
            }
        }
        Ok(())
    }

    /// Set the entity's status to `status`: [`Status::Draft`] or
    /// [`Status::Review`] for an unpublished entity, or
    /// [`Status::Archived`], which also unpublishes every locale.
    ///
    /// # Errors
    ///
    /// [`Error::Invalid`] when the entity does not exist, for
    /// [`Status::Published`] (use [`publish`](Self::publish)) and
    /// [`Status::Trashed`], and for `Draft` or `Review` while published.
    pub fn set_status(&mut self, rid: EntityId, status: Status) -> Result<()> {
        match status {
            Status::Archived => {
                let _ = self.unpublish(rid)?;
            }
            Status::Draft | Status::Review => {
                if self.head(rid)?.is_published() {
                    return Err(Error::invalid("status", "unpublish the entity first"));
                }
            }
            Status::Published | Status::Trashed => {
                return Err(Error::invalid(
                    "status",
                    "set by publish and trash, not set_status",
                ));
            }
        }
        let mut head = self.head(rid)?;
        head.status = status;
        self.put_head(head)?;
        Ok(())
    }

    /// Set who may see the entity. The routes of its published locales
    /// carry the change at once, and so do the redirects to it: a page made
    /// private never answers `Public` at an address it left. A redirect
    /// added before 0.9.27 with [`add_redirect`](Self::add_redirect), which
    /// the entity's path rows do not hold (see
    /// [`Content::routes`](crate::Content::routes)), keeps the visibility
    /// it had; add it again to have it follow.
    ///
    /// Costs one range of the entity's path rows and a read of each route
    /// there.
    ///
    /// # Errors
    ///
    /// [`Error::Invalid`] when the entity does not exist.
    pub fn set_visibility(&mut self, rid: EntityId, visibility: Visibility) -> Result<()> {
        let mut head = self.head(rid)?;
        head.visibility = visibility;
        let site = head.site.clone();
        let routes: Vec<(String, RouteEntry)> = head
            .variants
            .iter()
            .filter_map(|v| {
                let p = v.published.as_ref()?;
                Some((p.path.clone()?, page(&head, v.locale, p.revision)))
            })
            .collect();
        for (path, entry) in routes {
            self.put_route(&site, &path, Some(entry));
        }
        let engine = self.staged.engine;
        let mut places = paths::candidates(&engine.store, engine.collection, rid)?;
        places.extend(self.staged.routes.keys().cloned());
        places.sort();
        places.dedup();
        let mut redirects = Vec::new();
        for (site, path) in places {
            if let Some(
                entry @ RouteEntry {
                    kind: RouteKind::Redirect { to, .. },
                    ..
                },
            ) = self.route(&site, &path)?
            {
                if to == rid && entry.visibility != visibility {
                    redirects.push((site, path, entry));
                }
            }
        }
        for (site, path, entry) in redirects {
            self.put_route(
                &site,
                &path,
                Some(RouteEntry {
                    visibility,
                    ..entry
                }),
            );
        }
        self.put_head(head)?;
        Ok(())
    }

    /// Take the entity off the site: every path it is published at answers
    /// [`RouteKind::Gone`] (410), readers no longer find it, and its status
    /// becomes [`Status::Trashed`]. Drafts and revisions stay, so
    /// [`restore`](Self::restore) can bring it back.
    ///
    /// # Errors
    ///
    /// [`Error::Invalid`] when the entity does not exist or is already in
    /// the trash.
    pub fn trash(&mut self, rid: EntityId) -> Result<()> {
        let mut head = self.head(rid)?;
        if head.status == Status::Trashed {
            return Err(Error::invalid("entity", "is in the trash"));
        }
        let site = head.site.clone();
        let mut gone = Vec::new();
        for variant in &mut head.variants {
            if let Some(path) = variant.published.take().and_then(|p| p.path) {
                gone.push((variant.locale, path));
            }
        }
        for (locale, path) in &gone {
            let entry = RouteEntry {
                entity: rid,
                revision: 0,
                kind: RouteKind::Gone,
                visibility: head.visibility,
                locale: *locale,
                canary: false,
            };
            self.put_route(&site, path, Some(entry));
        }
        head.gone.extend(gone);
        head.status = Status::Trashed;
        for variant in &mut head.variants {
            variant.schedule = None;
        }
        self.put_head(head)
    }

    /// Bring a trashed entity back as a draft. The paths its trash left
    /// gone are free again (until it is published).
    ///
    /// # Errors
    ///
    /// [`Error::Invalid`] when the entity does not exist or is not in the
    /// trash.
    pub fn restore(&mut self, rid: EntityId) -> Result<()> {
        let mut head = self.head(rid)?;
        if head.status != Status::Trashed {
            return Err(Error::invalid("entity", "is not in the trash"));
        }
        let site = head.site.clone();
        for (_, path) in std::mem::take(&mut head.gone) {
            let ours = matches!(
                self.route(&site, &path)?,
                Some(RouteEntry { entity, kind: RouteKind::Gone, .. }) if entity == rid
            );
            if ours {
                self.put_route(&site, &path, None);
            }
        }
        head.status = Status::Draft;
        self.put_head(head)
    }

    /// Remove the entity and its revisions for good. The paths it is
    /// published at, and those its trash left gone, answer
    /// [`RouteKind::Gone`] (410) until another entity takes them.
    ///
    /// Each entity referring to it is handled by the rule of its referring
    /// field ([`Type::reference`]): [`Rule::Restrict`] (also the rule of a
    /// field none is declared for, but `related`, whose rule is
    /// [`Rule::Detach`]) refuses the delete, [`Rule::Detach`]
    /// removes the field, and [`Rule::Cascade`] deletes that entity too,
    /// by the same rules. A field in a published body is detached by
    /// publishing a new revision without it.
    ///
    /// # Errors
    ///
    /// - [`Error::Restricted`] when a reference rule keeps the entity (or
    ///   one it cascades to).
    /// - [`Error::Invalid`] when the entity does not exist or the delete
    ///   cascades to more than 1,000 entities.
    pub fn delete(&mut self, rid: EntityId) -> Result<()> {
        let _ = self.head(rid)?;
        // Plan first, so a refusal stages nothing.
        let types = self.types();
        let mut doomed = vec![rid];
        let mut seen: HashSet<EntityId> = doomed.iter().copied().collect();
        let mut detach = Vec::new();
        let mut stale = Vec::new();
        let mut next = 0;
        while let Some(&target) = doomed.get(next) {
            next += 1;
            for source in self.referrers(target)? {
                if seen.contains(&source) {
                    continue;
                }
                let head = self.head(source)?;
                match self.rule_for(&types, &head, target)? {
                    None => stale.push((target, source)),
                    Some(Rule::Cascade) => {
                        if doomed.len() >= MAX_CASCADE {
                            return Err(Error::invalid(
                                "delete",
                                "cascades to more than 1,000 entities",
                            ));
                        }
                        let _ = seen.insert(source);
                        doomed.push(source);
                    }
                    Some(Rule::Detach) => detach.push((source, target)),
                    Some(_) => return Err(Error::Restricted { what: "entity" }),
                }
            }
        }
        // A reference record no field backs (left by a format before) is
        // dropped.
        for key in stale {
            let _ = self.staged.links.insert(key, false);
        }
        for (source, target) in detach {
            if !seen.contains(&source) {
                self.detach(source, target)?;
            }
        }
        for rid in doomed {
            self.remove(rid)?;
        }
        Ok(())
    }

    /// The strongest rule of the fields of `head` that refer to `target`:
    /// restrict, then cascade, then detach. `None` when no field does.
    fn rule_for(&self, types: &Types, head: &Head, target: EntityId) -> Result<Option<Rule>> {
        // A parent keeps its children: move or delete them first.
        if head.parent == Some(target) {
            return Ok(Some(Rule::Restrict));
        }
        let mut names: Vec<String> = Vec::new();
        for variant in &head.variants {
            names.extend(variant.draft().fields_referring(target).map(str::to_owned));
            let Some(published) = &variant.published else {
                continue;
            };
            if !published.refs.contains(&target) {
                continue;
            }
            if let Some((_, body)) = self.revision_body(head.rid, published.revision)? {
                names.extend(body.fields_referring(target).map(str::to_owned));
            }
        }
        let rank = |rule: Rule| match rule {
            Rule::Detach => 0,
            Rule::Cascade => 1,
            _ => 2,
        };
        Ok(names
            .iter()
            .map(|name| types.rule(&head.kind, name))
            .max_by_key(|rule| rank(*rule)))
    }

    /// Remove every field of `source` that refers to `target`: from its
    /// drafts, and from each published body by publishing a new revision
    /// without it.
    fn detach(&mut self, source: EntityId, target: EntityId) -> Result<()> {
        let mut head = self.head(source)?;
        let before = head.clone();
        for variant in &mut head.variants {
            if variant.draft().fields_referring(target).next().is_some() {
                let _ = variant.draft_mut().detach(target);
            }
        }
        let published: Vec<(Locale, u32)> = head
            .variants
            .iter()
            .filter_map(|v| {
                let p = v.published.as_ref().filter(|p| p.refs.contains(&target))?;
                Some((v.locale, p.revision))
            })
            .collect();
        for (locale, n) in published {
            let mut body = match self.revision_body(source, n)? {
                Some((_, body)) => body,
                // A head from 0.1 to 0.3: its draft was its published body.
                None => before
                    .variant(locale)
                    .map(|v| v.draft().clone())
                    .ok_or_else(|| Error::corrupt("an entity without its revision", 0))?,
            };
            let _ = body.detach(target);
            let refs = ref_set(body.refs());
            let n = self.record_body(&mut head, locale, body, "")?;
            if let Some(p) = head.variant_mut(locale).and_then(|v| v.published.as_mut()) {
                p.revision = n;
                p.at_ms = self.staged.engine.publish_ms();
                p.refs = refs;
            }
            self.route_published(&head, locale, None)?;
        }
        self.put_head(head)
    }

    /// Delete `rid` itself: trash it, then remove it and its references.
    fn remove(&mut self, rid: EntityId) -> Result<()> {
        let head = self.head(rid)?;
        if head.status != Status::Trashed {
            self.trash(rid)?;
        }
        let refs = match self.staged.heads.iter().find(|h| h.rid == rid) {
            Some(head) => head.refs(),
            None => self.stored_refs(rid)?,
        };
        for target in refs {
            let _ = self.staged.links.insert((target, rid), false);
        }
        self.staged.heads.retain(|h| h.rid != rid);
        // Revisions this work recorded for the entity go with it: never
        // written, rather than written and left behind.
        self.staged
            .ops
            .retain(|op| !matches!(op, StagedOp::Revision(r, ..) if *r == rid));
        self.staged.revisions.retain(|(r, _), _| *r != rid);
        let _ = self.staged.pruned.remove(&rid);
        let _ = self.staged.deleted.insert(rid);
        self.staged.ops.push(StagedOp::Delete(rid));
        self.staged
            .writes
            .push(entity_key(self.staged.engine.collection, rid));
        self.staged.writes.push(link_conflict(rid));
        Ok(())
    }

    /// Walk up from `parent`: refuse it when `rid` is among its ancestors
    /// (a cycle) or the tree would be deeper than 64. Returns `parent` and
    /// its ancestors.
    fn check_parent(&self, rid: EntityId, parent: EntityId) -> Result<Vec<EntityId>> {
        let mut line = Vec::new();
        let mut at = Some(parent);
        while let Some(p) = at {
            if p == rid {
                return Err(Error::invalid("parent", "would make a cycle"));
            }
            if line.len() >= MAX_DEPTH {
                return Err(Error::invalid("parent", "the tree is deeper than 64"));
            }
            line.push(p);
            at = self.head(p)?.parent;
        }
        Ok(line)
    }

    /// Place the entity under `parent` in the page tree, or at its root
    /// with `None`. Takes effect at once, published or not.
    ///
    /// # Errors
    ///
    /// [`Error::Invalid`] when the entity or the parent does not exist, the
    /// parent is the entity or one of its descendants, or the tree would be
    /// deeper than 64.
    pub fn set_parent(&mut self, rid: EntityId, parent: Option<EntityId>) -> Result<()> {
        let mut head = self.head(rid)?;
        if let Some(parent) = parent {
            let line = self.check_parent(rid, parent)?;
            self.staged
                .writes
                .extend(line.into_iter().map(tree_conflict));
        }
        self.staged.writes.push(tree_conflict(rid));
        head.parent = parent;
        self.put_head(head)
    }

    /// Set the entity's place among its parent's children, lowest first.
    ///
    /// # Errors
    ///
    /// [`Error::Invalid`] when the entity does not exist.
    pub fn set_order(&mut self, rid: EntityId, order: i64) -> Result<()> {
        let mut head = self.head(rid)?;
        head.order = order;
        self.put_head(head)
    }

    /// Mark the entity sticky or not ([`Entity::sticky`]). Takes effect at
    /// once, published or not.
    ///
    /// # Errors
    ///
    /// [`Error::Invalid`] when the entity does not exist.
    pub fn set_sticky(&mut self, rid: EntityId, sticky: bool) -> Result<()> {
        let mut head = self.head(rid)?;
        head.sticky = sticky;
        self.put_head(head)
    }

    /// Redirect `from` on `site` to the entity `to` with `status` (301,
    /// 302, 307, or 308): [`Content::resolve`] answers
    /// [`RouteKind::Redirect`], and the entity's current path is
    /// `get(to)?.route()`. Replaces a redirect or a gone marker at `from`.
    /// A redirect stays when its target is deleted; remove it with
    /// [`remove_route`](Self::remove_route).
    ///
    /// # Errors
    ///
    /// - [`Error::AlreadyExists`] (`what = "path"`) when an entity is
    ///   served at `from`.
    /// - [`Error::Invalid`] when the site, the path, or the status breaks
    ///   its rule, or `to` names no entity.
    pub fn add_redirect(
        &mut self,
        site: &str,
        from: &str,
        to: EntityId,
        status: u16,
    ) -> Result<()> {
        entity::check_site(site)?;
        entity::check_path(from)?;
        if !matches!(status, 301 | 302 | 307 | 308) {
            return Err(Error::invalid("status", "must be 301, 302, 307, or 308"));
        }
        let target = self.head(to)?;
        if let Some(RouteEntry {
            kind: RouteKind::Page,
            ..
        }) = self.route(site, from)?
        {
            return Err(Error::AlreadyExists { what: "path" });
        }
        let entry = RouteEntry {
            entity: to,
            revision: target.base().published.as_ref().map_or(0, |p| p.revision),
            kind: RouteKind::Redirect { to, status },
            visibility: target.visibility,
            locale: target.base().locale,
            canary: false,
        };
        self.put_route(site, from, Some(entry));
        Ok(())
    }

    /// Make `path` on `site` a canary: a path nothing is served at, which
    /// only a scanner or someone guessing would request (an old admin
    /// path, a backup file name). [`Content::resolve`](crate::Content::resolve)
    /// answers `None` for it, as for any unknown path, and raises
    /// [`SecurityEvent::CanaryRequested`](crate::SecurityEvent::CanaryRequested)
    /// on the observer, on the thread that resolved it. Remove it with
    /// [`remove_route`](Self::remove_route); a page published at the path
    /// later takes it over.
    ///
    /// # Errors
    ///
    /// - [`Error::Invalid`] when `site` or `path` is not valid.
    /// - [`Error::AlreadyExists`] when an entity is served at `path`.
    pub fn add_canary(&mut self, site: &str, path: &str) -> Result<()> {
        entity::check_site(site)?;
        entity::check_path(path)?;
        if let Some(RouteEntry {
            kind: RouteKind::Page,
            ..
        }) = self.route(site, path)?
        {
            return Err(Error::AlreadyExists { what: "path" });
        }
        let entry = RouteEntry {
            entity: EntityId::from_bytes([0; 16]),
            revision: 0,
            kind: RouteKind::Gone,
            visibility: Visibility::Public,
            locale: self.staged.engine.default_locale(),
            canary: true,
        };
        self.put_route(site, path, Some(entry));
        Ok(())
    }

    /// Remove the redirect, gone marker, or canary at `path` on `site`, so
    /// the path resolves to nothing. Returns `false` when there is none.
    ///
    /// # Errors
    ///
    /// [`Error::Invalid`] when an entity is served at `path`: unpublish it
    /// or give it another path instead.
    pub fn remove_route(&mut self, site: &str, path: &str) -> Result<bool> {
        match self.route(site, path)? {
            None => Ok(false),
            Some(RouteEntry {
                kind: RouteKind::Page,
                ..
            }) => Err(Error::invalid("path", "an entity is served there")),
            Some(_) => {
                self.put_route(site, path, None);
                Ok(true)
            }
        }
    }

    /// Replace the entity's authors, in order (at most 16; a repeat counts
    /// once). Takes effect at once, published or not.
    ///
    /// # Errors
    ///
    /// [`Error::Invalid`] when the entity does not exist or there are more
    /// than 16 authors.
    pub fn set_authors(&mut self, rid: EntityId, authors: &[AccountId]) -> Result<()> {
        let mut head = self.head(rid)?;
        let mut list = Vec::with_capacity(authors.len());
        for author in authors {
            if !list.contains(author) {
                list.push(*author);
            }
        }
        if list.len() > entity::MAX_AUTHORS {
            return Err(Error::invalid("authors", "at most 16"));
        }
        head.authors = list;
        self.put_head(head)
    }

    /// Schedule `action` for the entity's own locale at `at`. See
    /// [`schedule_in`](Self::schedule_in).
    ///
    /// # Errors
    ///
    /// As [`schedule_in`](Self::schedule_in).
    pub fn schedule(&mut self, rid: EntityId, action: Action, at: SystemTime) -> Result<()> {
        let locale = self.head(rid)?.base().locale;
        self.schedule_in(rid, locale, action, at)
    }

    /// Schedule `action` for `locale` of the entity at `at`: the database
    /// publishes the locale's working draft as it is then
    /// ([`publish_in`](Self::publish_in)), or unpublishes it, in a commit of
    /// its own, within moments of `at` (at once for a time already past).
    /// One schedule per locale: a new one replaces it. A schedule that
    /// cannot run (the path is taken by then) is dropped and reported to
    /// the observer ([`Observer::on_error`](crate::Observer::on_error)).
    /// Trashing the entity drops its schedules.
    ///
    /// # Errors
    ///
    /// [`Error::Invalid`] when the entity does not exist, is in the trash,
    /// has no such translation, or `at` is before 1970.
    pub fn schedule_in(
        &mut self,
        rid: EntityId,
        locale: Locale,
        action: Action,
        at: SystemTime,
    ) -> Result<()> {
        let at_ms = at
            .duration_since(SystemTime::UNIX_EPOCH)
            .map(|d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
            .map_err(|_| Error::invalid("time", "before 1970"))?;
        let mut head = self.head(rid)?;
        if head.status == Status::Trashed {
            return Err(Error::invalid("entity", "is in the trash"));
        }
        head.variant_mut(locale)
            .ok_or_else(|| Error::invalid("locale", "the entity has no such translation"))?
            .schedule = Some((action, at_ms));
        self.put_head(head)
    }

    /// Drop the schedule of the entity's own locale. See
    /// [`cancel_schedule_in`](Self::cancel_schedule_in).
    ///
    /// # Errors
    ///
    /// As [`cancel_schedule_in`](Self::cancel_schedule_in).
    pub fn cancel_schedule(&mut self, rid: EntityId) -> Result<bool> {
        let locale = self.head(rid)?.base().locale;
        self.cancel_schedule_in(rid, locale)
    }

    /// Drop the schedule of `locale`; `false` when it had none.
    ///
    /// # Errors
    ///
    /// [`Error::Invalid`] when the entity does not exist.
    pub fn cancel_schedule_in(&mut self, rid: EntityId, locale: Locale) -> Result<bool> {
        let mut head = self.head(rid)?;
        let Some(variant) = head.variant_mut(locale) else {
            return Ok(false);
        };
        if variant.schedule.take().is_none() {
            return Ok(false);
        }
        self.put_head(head)?;
        Ok(true)
    }

    /// Run the schedule `action` at `at` of `locale` of `rid`, if it is
    /// still there: drop it, then publish or unpublish.
    pub(crate) fn fire(
        &mut self,
        rid: EntityId,
        locale: Locale,
        action: Action,
        at: u64,
    ) -> Result<()> {
        if !self.clear_schedule(rid, locale, action, at)? {
            return Ok(());
        }
        match action {
            Action::Publish => {
                let _ = self.publish_in(rid, &[locale])?;
            }
            Action::Unpublish => {
                let _ = self.unpublish_in(rid, &[locale])?;
            }
        }
        Ok(())
    }

    /// Drop the schedule `action` at `at` of `locale` of `rid`, if it is
    /// still there; true when it was.
    pub(crate) fn clear_schedule(
        &mut self,
        rid: EntityId,
        locale: Locale,
        action: Action,
        at: u64,
    ) -> Result<bool> {
        let Ok(mut head) = self.head(rid) else {
            return Ok(false);
        };
        let Some(variant) = head.variant_mut(locale) else {
            return Ok(false);
        };
        if variant.schedule != Some((action, at)) {
            return Ok(false);
        }
        variant.schedule = None;
        self.put_head(head)?;
        Ok(true)
    }

    /// The head of release `id` as this transaction sees it.
    fn release_head(&self, id: ReleaseId) -> Result<Option<releases::Head>> {
        self.staged.note(releases::conflict(id));
        if let Some((_, head)) = self.staged.release_heads.iter().find(|(r, _)| *r == id) {
            return Ok(head.clone());
        }
        self.staged.engine.release_head(id)
    }

    /// The head of release `id`, which must exist and not be published.
    fn editable_release(&self, id: ReleaseId) -> Result<releases::Head> {
        let head = self
            .release_head(id)?
            .ok_or_else(|| Error::invalid("release", "no such release"))?;
        if matches!(head.state, releases::State::Published(_)) {
            return Err(Error::invalid("release", "is already published"));
        }
        Ok(head)
    }

    fn put_release(&mut self, id: ReleaseId, head: Option<releases::Head>) {
        self.staged.writes.push(releases::conflict(id));
        if head.is_none() {
            self.staged.release_items.retain(|(r, _), _| *r != id);
        }
        match self.staged.release_heads.iter_mut().find(|(r, _)| *r == id) {
            Some(slot) => slot.1 = head,
            None => self.staged.release_heads.push((id, head)),
        }
    }

    /// One item of release `id` as this transaction sees it.
    fn release_item(&self, id: ReleaseId, rid: EntityId) -> Result<Option<releases::Item>> {
        if let Some(item) = self.staged.release_items.get(&(id, rid)) {
            return Ok(item.clone());
        }
        self.staged
            .engine
            .store
            .get(releases::item_key(self.staged.engine.collection, id, rid))?
            .map(|v| releases::Item::decode(&v, 0))
            .transpose()
    }

    /// The items of release `id` as this transaction sees them, in entity
    /// id order.
    fn release_items(&self, id: ReleaseId) -> Result<Vec<(EntityId, releases::Item)>> {
        let mut items: std::collections::BTreeMap<EntityId, releases::Item> =
            self.staged.engine.release_items(id)?.into_iter().collect();
        let first = (id, EntityId::from_bytes([0; 16]));
        let last = (id, EntityId::from_bytes([0xff; 16]));
        for ((_, rid), item) in self.staged.release_items.range(first..=last) {
            match item {
                Some(item) => {
                    let _ = items.insert(*rid, item.clone());
                }
                None => {
                    let _ = items.remove(rid);
                }
            }
        }
        Ok(items.into_iter().collect())
    }

    /// Create a release named `name` (1 to 256 bytes): a set of entities to
    /// publish or unpublish together, in one commit, now
    /// ([`publish_release`](Self::publish_release)) or at a set time
    /// ([`schedule_release`](Self::schedule_release)). It starts
    /// [`Open`](crate::ReleaseState::Open) and empty.
    ///
    /// Releases must be enabled first:
    /// [`Database::enable`](crate::Database::enable) with
    /// [`Feature::Releases`](crate::Feature::Releases), a one-way step for
    /// versions before 0.9.30.
    ///
    /// # Errors
    ///
    /// [`Error::Invalid`] when releases are not enabled, or for a name
    /// outside 1 to 256 bytes.
    pub fn create_release(&mut self, name: &str) -> Result<ReleaseId> {
        if !self.staged.releases {
            return Err(Error::invalid(
                "releases",
                "are not enabled (Database::enable(Feature::Releases))",
            ));
        }
        let head = releases::Head::new(name, now_ms())?;
        let id = ReleaseId::generate();
        self.put_release(id, Some(head));
        Ok(id)
    }

    /// Add to release `id` an item: `action` on `locales` of the entity.
    /// An entity is in a release once; adding it again replaces its item.
    /// The release publishes each locale's working draft as it is when the
    /// release runs, not as it was when it was added.
    ///
    /// A release holds at most 1,000 items, and its items must fit one
    /// commit: each is counted at about twice the entity's size as it is
    /// now, and an add that would take the release past the log's record
    /// limit (16 MiB, less 1 MiB kept for the release's own rows) is
    /// refused. [`schedule_release`](Self::schedule_release) counts them
    /// again.
    ///
    /// # Errors
    ///
    /// [`Error::Invalid`] when the release does not exist or is published,
    /// the entity does not exist, is in the trash, or has no such
    /// translation, `locales` is empty, or the release would be too large.
    pub fn add_to_release(
        &mut self,
        id: ReleaseId,
        rid: EntityId,
        locales: &[Locale],
        action: Action,
    ) -> Result<()> {
        let mut release = self.editable_release(id)?;
        if locales.is_empty() {
            return Err(Error::invalid("locales", "name at least one"));
        }
        let entity = self.head(rid)?;
        if entity.status == Status::Trashed {
            return Err(Error::invalid("entity", "is in the trash"));
        }
        let mut locales = locales.to_vec();
        locales.sort_unstable();
        locales.dedup();
        if locales.iter().any(|l| entity.variant(*l).is_none()) {
            return Err(Error::invalid(
                "locale",
                "the entity has no such translation",
            ));
        }
        let bytes = releases::estimate(entity.encode(false)?.len());
        let old = self.release_item(id, rid)?;
        let items = release.items + u32::from(old.is_none());
        if items as usize > releases::MAX_ITEMS {
            return Err(Error::invalid("release", "holds at most 1,000 items"));
        }
        let total = release.bytes - old.map_or(0, |o| u64::from(o.bytes)) + u64::from(bytes);
        if total > releases::MAX_BYTES {
            return Err(Error::invalid(
                "release",
                "its items would not fit one commit (16 MiB)",
            ));
        }
        release.items = items;
        release.bytes = total;
        let item = releases::Item {
            action,
            bytes,
            locales,
        };
        let _ = self.staged.release_items.insert((id, rid), Some(item));
        self.put_release(id, Some(release));
        Ok(())
    }

    /// Remove the entity's item from release `id`; `false` when it had
    /// none.
    ///
    /// # Errors
    ///
    /// [`Error::Invalid`] when the release does not exist or is published.
    pub fn remove_from_release(&mut self, id: ReleaseId, rid: EntityId) -> Result<bool> {
        let mut release = self.editable_release(id)?;
        let Some(old) = self.release_item(id, rid)? else {
            return Ok(false);
        };
        release.items -= 1;
        release.bytes -= u64::from(old.bytes);
        let _ = self.staged.release_items.insert((id, rid), None);
        self.put_release(id, Some(release));
        Ok(true)
    }

    /// Publish release `id` at `at`: the database runs it, in a commit of
    /// its own, within moments of `at` (at once for a time already past;
    /// at the next open when `at` passed while the database was closed).
    /// The run is reported to the observer
    /// ([`Observer::on_release`](crate::Observer::on_release)), with how
    /// late it ran. A run that cannot publish every item publishes none and
    /// leaves the release [`Failed`](crate::ReleaseState::Failed).
    ///
    /// The items' sizes are counted again from the entities as they are
    /// now, and a release that would no longer fit one commit is refused
    /// here rather than at its time. A draft that grows after this can
    /// still make the run fail.
    ///
    /// # Errors
    ///
    /// [`Error::Invalid`] when the release does not exist or is published,
    /// would not fit one commit, or `at` is before 1970.
    pub fn schedule_release(&mut self, id: ReleaseId, at: SystemTime) -> Result<()> {
        let at = releases::ms(at)?;
        let mut release = self.editable_release(id)?;
        let mut total = 0u64;
        for (rid, mut item) in self.release_items(id)? {
            let bytes = match self.head(rid) {
                Ok(entity) => releases::estimate(entity.encode(false)?.len()),
                // Skipped when the release runs.
                Err(Error::Invalid { .. }) => 0,
                Err(err) => return Err(err),
            };
            if bytes != item.bytes {
                item.bytes = bytes;
                let _ = self.staged.release_items.insert((id, rid), Some(item));
            }
            total += u64::from(bytes);
        }
        if total > releases::MAX_BYTES {
            return Err(Error::invalid(
                "release",
                "its items would not fit one commit (16 MiB)",
            ));
        }
        release.bytes = total;
        release.state = releases::State::Scheduled(at);
        self.put_release(id, Some(release));
        Ok(())
    }

    /// Drop release `id`'s schedule: it is open again. `false` when it was
    /// not scheduled.
    ///
    /// # Errors
    ///
    /// [`Error::Invalid`] when the release does not exist.
    pub fn cancel_release_schedule(&mut self, id: ReleaseId) -> Result<bool> {
        let Some(mut release) = self.release_head(id)? else {
            return Err(Error::invalid("release", "no such release"));
        };
        if !matches!(release.state, releases::State::Scheduled(_)) {
            return Ok(false);
        }
        release.state = releases::State::Open;
        self.put_release(id, Some(release));
        Ok(true)
    }

    /// Publish release `id` in this transaction: each item publishes the
    /// working drafts of its locales as they are now
    /// ([`publish_in`](Self::publish_in)) or unpublishes them
    /// ([`unpublish_in`](Self::unpublish_in)), all in this commit, and the
    /// release becomes [`Published`](crate::ReleaseState::Published) in it
    /// too. Items whose entity was deleted or is in the trash are skipped
    /// and named in the result. Any other item that cannot run (its path is
    /// taken, its translation is gone) fails the whole release, and nothing
    /// is published.
    ///
    /// # Errors
    ///
    /// [`Error::Invalid`] when the release does not exist or is already
    /// published, and the errors of the items' publishes.
    pub fn publish_release(&mut self, id: ReleaseId) -> Result<releases::Released> {
        self.run_release(id, &mut None)
    }

    /// [`publish_release`](Self::publish_release), leaving in `failing` the
    /// entity whose item was running when it failed.
    fn run_release(
        &mut self,
        id: ReleaseId,
        failing: &mut Option<EntityId>,
    ) -> Result<releases::Released> {
        let mut release = self.editable_release(id)?;
        let mut released = releases::Released::default();
        for (rid, item) in self.release_items(id)? {
            *failing = Some(rid);
            match self.head(rid) {
                Ok(entity) if entity.status != Status::Trashed => {}
                Ok(_) | Err(Error::Invalid { .. }) => {
                    released.skip(rid);
                    continue;
                }
                Err(err) => return Err(err),
            }
            match item.action {
                Action::Publish => {
                    let _ = self.publish_in(rid, &item.locales)?;
                }
                Action::Unpublish => {
                    let _ = self.unpublish_in(rid, &item.locales)?;
                }
            }
            released.ran(rid);
        }
        *failing = None;
        release.state = releases::State::Published(now_ms());
        self.put_release(id, Some(release));
        Ok(released)
    }

    /// Delete release `id` with its items, cancelling its schedule. The
    /// entities are not changed. `false` when there is no such release.
    ///
    /// # Errors
    ///
    /// [`Error::Storage`] or [`Error::Unreadable`] when the store cannot be
    /// read.
    pub fn delete_release(&mut self, id: ReleaseId) -> Result<bool> {
        if self.release_head(id)?.is_none() {
            return Ok(false);
        }
        self.put_release(id, None);
        Ok(true)
    }

    /// Run release `id` scheduled at `at`, if it is still scheduled then
    /// and `at` has come: the state change and the items land in this one
    /// commit, so a release runs once. `None` when there is nothing to run.
    ///
    /// The items' sizes are counted again first, so a draft that grew past
    /// what one commit holds fails the run here, named. On failure `trace`
    /// names the item that failed, and the largest item in any case.
    pub(crate) fn fire_release(
        &mut self,
        id: ReleaseId,
        at: u64,
        trace: &mut releases::Trace,
    ) -> Result<Option<releases::Released>> {
        *trace = releases::Trace::default();
        let Some(release) = self.release_head(id)? else {
            return Ok(None);
        };
        // The clock may have gone back since the schedule was read.
        if release.state != releases::State::Scheduled(at) || at > now_ms() {
            return Ok(None);
        }
        let mut total = 0u64;
        let mut largest = 0u32;
        for (rid, _) in self.release_items(id)? {
            let bytes = match self.head(rid) {
                Ok(entity) => releases::estimate(entity.encode(false)?.len()),
                Err(Error::Invalid { .. }) => 0,
                Err(err) => return Err(err),
            };
            if trace.largest.is_none() || bytes > largest {
                largest = bytes;
                trace.largest = Some(rid);
            }
            total += u64::from(bytes);
        }
        if total > releases::MAX_BYTES {
            trace.item = trace.largest;
            return Err(Error::invalid(
                "release",
                "its items no longer fit one commit (16 MiB): a draft grew after it was scheduled",
            ));
        }
        self.run_release(id, &mut trace.item).map(Some)
    }

    /// Mark release `id` scheduled at `at` failed for `reason`, if it is
    /// still scheduled then; true when it was.
    pub(crate) fn fail_release(&mut self, id: ReleaseId, at: u64, reason: &str) -> Result<bool> {
        let Some(mut release) = self.release_head(id)? else {
            return Ok(false);
        };
        if release.state != releases::State::Scheduled(at) {
            return Ok(false);
        }
        release.fail(now_ms(), reason);
        self.put_release(id, Some(release));
        Ok(true)
    }

    /// Replace the space's settings: its default locale and fallback
    /// chains. Entities keep the locales they were written in; readers who
    /// ask for no locale get the new default. The space's default revision
    /// policy stays as it is
    /// ([`set_default_revisions`](Self::set_default_revisions)).
    pub fn set_space(&mut self, mut spec: SpaceSpec) {
        spec.revisions = self.space_settings().revisions;
        self.put_space(spec);
    }

    fn put_space(&mut self, spec: SpaceSpec) {
        self.staged
            .ops
            .retain(|op| !matches!(op, StagedOp::Space(_)));
        self.staged.ops.push(StagedOp::Space(spec.encode()));
        self.staged.writes.push(SPACE_CONFLICT_KEY.to_vec());
    }
}

/// The content engine's operations outside a transaction.
///
/// Returned by [`Database::content`].
#[derive(Debug, Clone, Copy)]
pub struct Content<'db> {
    pub(crate) db: &'db Database,
    pub(crate) engine: &'db ContentEngine,
}

impl Content<'_> {
    fn engine(&self) -> &ContentEngine {
        self.engine
    }

    /// The space this handle acts on.
    pub(crate) fn collection(&self) -> u32 {
        self.engine.collection
    }

    /// The published revision of `rid`, or `None` when nothing is
    /// published (or the entity does not exist).
    ///
    /// # Errors
    ///
    /// [`Error::Storage`] when the store cannot be read, [`Error::Unreadable`]
    /// when a stored record fails its checks.
    pub fn get(&self, rid: EntityId) -> Result<Option<Entry>> {
        self.engine().published_in(rid, None, self.db.visible())
    }

    /// The published revision of `rid` in `locale`, else along the space's
    /// fallback chain for it, else in the entity's own locale;
    /// [`Entry::fallback`] says when another locale was served.
    ///
    /// # Errors
    ///
    /// As [`get`](Self::get).
    pub fn get_in(&self, rid: EntityId, locale: Locale) -> Result<Option<Entry>> {
        self.engine()
            .published_in(rid, Some(locale), self.db.visible())
    }

    /// The working draft of `rid` in `locale`, or `None` when it has no
    /// such translation.
    ///
    /// # Errors
    ///
    /// As [`get`](Self::get).
    pub fn draft_in(&self, rid: EntityId, locale: Locale) -> Result<Option<Entry>> {
        self.engine().draft_in(rid, Some(locale), self.db.visible())
    }

    /// Define or extend a type in its own commit. See
    /// [`ContentTx::define`].
    ///
    /// ```
    /// # #[cfg(feature = "content")]
    /// # fn main() -> nex_db::Result<()> {
    /// # let dir = std::env::temp_dir().join(format!("nex-db-define-doc-{}", std::process::id()));
    /// # let _ = std::fs::remove_dir_all(&dir);
    /// use nex_db::{Entity, FieldType, Type};
    /// let db = nex_db::open(&dir)?;
    /// db.content().define(Type::new("post").field("words", FieldType::Int))?;
    /// assert!(db.content().create(Entity::new("post").field("words", "many")).is_err());
    /// # drop(db);
    /// # std::fs::remove_dir_all(&dir).unwrap();
    /// # Ok(())
    /// # }
    /// # #[cfg(not(feature = "content"))]
    /// # fn main() {}
    /// ```
    ///
    /// # Errors
    ///
    /// As [`ContentTx::define`], plus the errors of [`Database::commit`].
    pub fn define(&self, ty: Type) -> Result<()> {
        self.db
            .commit(|tx| tx.content_of(self.engine.collection).define(ty.clone()))
    }

    /// The type named `name`, if the space defines it.
    #[must_use]
    pub fn type_named(&self, name: &str) -> Option<Type> {
        self.engine().types().get(name).cloned()
    }

    /// The space's settings.
    pub fn space(&self) -> SpaceSpec {
        self.engine().space()
    }

    /// Set the space's default revision policy in its own commit. See
    /// [`ContentTx::set_default_revisions`].
    ///
    /// # Errors
    ///
    /// As [`ContentTx::set_default_revisions`], and the errors of
    /// [`Database::commit`].
    pub fn set_default_revisions(&self, policy: Revisions) -> Result<()> {
        self.db.commit(|tx| {
            tx.content_of(self.engine.collection)
                .set_default_revisions(policy)
        })
    }

    /// Replace the space's settings in their own commit. See
    /// [`ContentTx::set_space`].
    ///
    /// # Errors
    ///
    /// The errors of [`Database::commit`].
    pub fn set_space(&self, spec: SpaceSpec) -> Result<()> {
        self.db.commit(|tx| {
            tx.content_of(self.engine.collection)
                .set_space(spec.clone());
            Ok(())
        })
    }

    /// The working draft of `rid`, for editors, or `None` when the entity
    /// does not exist.
    ///
    /// # Errors
    ///
    /// As [`get`](Self::get).
    pub fn draft(&self, rid: EntityId) -> Result<Option<Entry>> {
        self.engine().draft_in(rid, None, self.db.visible())
    }

    /// Every revision of `rid`, oldest first.
    ///
    /// # Errors
    ///
    /// As [`get`](Self::get).
    pub fn revisions(&self, rid: EntityId) -> Result<Vec<RevisionInfo>> {
        self.engine().revisions(rid)
    }

    /// Revision `n` of `rid` as it was recorded, or `None`.
    ///
    /// # Errors
    ///
    /// As [`get`](Self::get).
    pub fn revision(&self, rid: EntityId, n: u32) -> Result<Option<Entry>> {
        let engine = self.engine();
        let Some(head) = engine.head(rid)? else {
            return Ok(None);
        };
        Ok(engine
            .revision(rid, n)?
            .map(|r| head.entry(r.locale, n, r.body, None)))
    }

    /// The route at `path` on `site`, or `None`. Only published entities
    /// are routed. Reads memory only and allocates nothing.
    ///
    /// A deleted entity's paths resolve as [`RouteKind::Gone`], and a moved
    /// entity's old path as [`RouteKind::Redirect`], both naming that entity
    /// ([`RouteEntry::entity`]): only [`RouteKind::Page`] means the entity
    /// is served at `path`.
    ///
    /// ```no_run
    /// # fn main() -> nex_db::Result<()> {
    /// use nex_db::RouteKind;
    /// let db = nex_db::open("data/site")?;
    /// match db.content().resolve("example.com", "/u/ann")? {
    ///     Some(route) if route.kind() == RouteKind::Page => {
    ///         let page = db.content().get(route.entity())?;
    ///         # let _ = page;
    ///     }
    ///     _ => {}
    /// }
    /// # Ok(())
    /// # }
    /// ```
    ///
    /// Each call reads the last visible commit, so a commit can land
    /// between this call and the next: a route found here can point at an
    /// entity a later [`get`](Self::get) no longer finds. Resolve and read
    /// inside [`Database::read`](crate::Database::read) to see both at one commit.
    ///
    /// # Errors
    ///
    /// [`Error::Storage`] or [`Error::Unreadable`] when the route is not cached and
    /// reading it from the store fails.
    pub fn resolve(&self, site: &str, path: &str) -> Result<Option<RouteEntry>> {
        let route = self.engine().route_at(site, path, self.db.visible())?;
        Ok(served(self.db.observers(), route))
    }

    /// Every route that names the entity `rid`: the pages it is served at
    /// in each locale, the redirects to it, and the paths its trash or
    /// delete left gone, as `(site, path, route)` sorted by site and path.
    /// Canaries are not listed.
    ///
    /// After a version before 0.9.27 wrote to the database, the open
    /// rebuilds the rows this reads from the paths entities hold and the
    /// paths their revisions were published at. A redirect that version
    /// added with `add_redirect`, or left at a path it served only between
    /// two moves with no publish between, is in neither and is not listed,
    /// though it still redirects: route rows hold a digest of the path.
    ///
    /// Reads the last visible commit: one range of the entity's path rows,
    /// then the route at each.
    ///
    /// # Errors
    ///
    /// As [`resolve`](Self::resolve).
    pub fn routes(&self, rid: EntityId) -> Result<Vec<(String, String, RouteEntry)>> {
        let engine = self.engine();
        let at = self.db.visible();
        let mut out = Vec::new();
        for (site, path) in paths::candidates(&engine.store, engine.collection, rid)? {
            if let Some(route) = engine.route_at(&site, &path, at)? {
                if paths::owner(&route) == Some(rid) {
                    out.push((site, path, route));
                }
            }
        }
        out.sort_by(|a, b| (&a.0, &a.1).cmp(&(&b.0, &b.1)));
        out.dedup_by(|a, b| a.0 == b.0 && a.1 == b.1);
        Ok(out)
    }

    /// The route at `path` on `site` for a preview: the site as it would
    /// be if every entity being written, waiting for review, or published
    /// were published from its working drafts. For editors, behind a check
    /// the application makes (a preview token, a session); never for the
    /// public, who use [`resolve`](Self::resolve), which never answers a
    /// draft.
    ///
    /// A page stays its entity's while one of the entity's drafts keeps the
    /// path. A draft takes the place of a redirect, a gone marker, or a
    /// canary there, as its publish would, and a page whose entity's drafts
    /// all moved away answers a 301 redirect to the entity. When the drafts
    /// of several entities set the path, the entity created first answers.
    /// Archived and trashed entities are left out. A draft page's
    /// [`revision`](RouteEntry::revision) is the entity's newest; read the
    /// draft itself with [`draft_in`](Self::draft_in) and the route's
    /// [`locale`](RouteEntry::locale).
    ///
    /// ```
    /// # #[cfg(feature = "content")]
    /// # fn main() -> nex_db::Result<()> {
    /// # let dir = std::env::temp_dir().join(format!("nex-db-preview-doc-{}", std::process::id()));
    /// # let _ = std::fs::remove_dir_all(&dir);
    /// use nex_db::{Entity, RouteKind, DEFAULT_SITE};
    /// let db = nex_db::open(&dir)?;
    /// let rid = db.content().create(Entity::new("page").path("/soon"))?;
    /// assert!(db.content().resolve(DEFAULT_SITE, "/soon")?.is_none());
    /// let route = db.content().resolve_draft(DEFAULT_SITE, "/soon")?.unwrap();
    /// assert_eq!((route.entity(), route.kind()), (rid, RouteKind::Page));
    /// let draft = db.content().draft_in(rid, route.locale())?;
    /// # let _ = draft;
    /// # drop(db);
    /// # std::fs::remove_dir_all(&dir).unwrap();
    /// # Ok(())
    /// # }
    /// # #[cfg(not(feature = "content"))]
    /// # fn main() {}
    /// ```
    ///
    /// Reads the last visible commit, as `resolve` does; the rows that say
    /// which drafts set a path are read from the store, one range of up to
    /// 16 keys, then each candidate's head.
    ///
    /// # Errors
    ///
    /// As [`resolve`](Self::resolve), and when reading a head fails.
    pub fn resolve_draft(&self, site: &str, path: &str) -> Result<Option<RouteEntry>> {
        let route = self.engine().preview_route(site, path, self.db.visible())?;
        Ok(served(self.db.observers(), route))
    }

    /// The first page of `listing`: published entities only, read from an
    /// index, never by scanning.
    ///
    /// ```no_run
    /// # fn main() -> nex_db::Result<()> {
    /// use nex_db::Listing;
    /// let db = nex_db::open("data/site")?;
    /// let page = db.content().list(&Listing::latest("post").site("example.com").limit(10))?;
    /// for post in page.items() {
    ///     # let _ = post;
    /// }
    /// if let Some(more) = page.next() {
    ///     let older = db.content().next_page(more)?;
    ///     # let _ = older;
    /// }
    /// # Ok(())
    /// # }
    /// ```
    ///
    /// # Errors
    ///
    /// As [`get`](Self::get).
    pub fn list(&self, listing: &Listing) -> Result<Page<Entry>> {
        self.page(listing, None)
    }

    /// The page after `cursor`.
    ///
    /// # Errors
    ///
    /// As [`get`](Self::get).
    pub fn next_page(&self, cursor: &Cursor) -> Result<Page<Entry>> {
        self.page(&cursor.listing, Some(cursor.after))
    }

    fn page(&self, listing: &Listing, after: Option<(u64, [u8; 16])>) -> Result<Page<Entry>> {
        let engine = self.engine();
        let (ids, last) = lists::page(&engine.store, engine.collection, listing, after)?;
        let mut items = Vec::with_capacity(ids.len());
        let at = self.db.visible();
        for rid in ids {
            // Unpublished (or deleted) since the index was read: left out.
            let entry = match listing.filter {
                Some(lists::Filter::Outdated(locale)) => engine
                    .draft_in(rid, Some(locale), at)?
                    .filter(|e| e.locale() == locale),
                _ => engine.published_in(rid, None, at)?,
            };
            if let Some(entry) = entry {
                items.push(entry);
            }
        }
        Ok(Page {
            items,
            next: last.map(|after| Cursor {
                listing: listing.clone(),
                after,
            }),
        })
    }

    /// The published entities of `locale` holding every word of `query` in
    /// a searchable field ([`Type::searchable`]), best first. English
    /// locales match word forms ("running" finds "runs") and skip common
    /// words; other locales match words as they are, without case. Reads
    /// memory only.
    ///
    /// ```no_run
    /// # fn main() -> nex_db::Result<()> {
    /// use nex_db::{Locale, Search};
    /// let db = nex_db::open("data/site")?;
    /// let hits = db.content().search(Locale::EN, &Search::new("rust tips").kind("post"))?;
    /// let ids: Vec<_> = hits.items().iter().map(|h| h.entity()).collect();
    /// let entries = db.content().get_many(&ids, Locale::EN)?;
    /// # let _ = entries;
    /// # Ok(())
    /// # }
    /// ```
    ///
    /// # Errors
    ///
    /// [`Error::Invalid`] when the query is over 1,024 bytes or 16 words.
    pub fn search(&self, locale: Locale, query: &Search) -> Result<Hits> {
        self.engine().search.search(locale, query)
    }

    /// Every entry of `listing`, page by page, for sitemaps and feeds. Each
    /// page is read when the one before it runs out; an entity published
    /// meanwhile may be missed or, when it moves, seen twice.
    ///
    /// ```no_run
    /// # fn main() -> nex_db::Result<()> {
    /// use nex_db::Listing;
    /// let db = nex_db::open("data/site")?;
    /// for entry in db.content().stream(Listing::latest("post").limit(1000)) {
    ///     let entry = entry?;
    ///     # let _ = entry;
    /// }
    /// # Ok(())
    /// # }
    /// ```
    pub fn stream(&self, listing: Listing) -> Stream<'_> {
        Stream {
            content: *self,
            listing,
            after: None,
            buffer: std::collections::VecDeque::new(),
            done: false,
        }
    }

    /// The published revisions of `rids` in `locale` (as
    /// [`get_in`](Self::get_in)), all read at one snapshot, in order;
    /// `None` where nothing is published.
    ///
    /// # Errors
    ///
    /// [`Error::Invalid`] for more than 1,000 ids, and the errors of
    /// [`get`](Self::get).
    pub fn get_many(&self, rids: &[EntityId], locale: Locale) -> Result<Vec<Option<Entry>>> {
        if rids.len() > lists::MAX_PAGE {
            return Err(Error::invalid("ids", "at most 1,000"));
        }
        let snapshot = self.db.snapshot();
        let at = snapshot.seq();
        rids.iter()
            .map(|rid| self.engine().published_in(*rid, Some(locale), at))
            .collect()
    }

    /// Mark an entity sticky or not in its own commit. See
    /// [`ContentTx::set_sticky`].
    ///
    /// # Errors
    ///
    /// As [`ContentTx::set_sticky`], plus the errors of
    /// [`Database::commit`].
    pub fn set_sticky(&self, rid: EntityId, sticky: bool) -> Result<()> {
        self.db.commit(|tx| {
            tx.content_of(self.engine.collection)
                .set_sticky(rid, sticky)
        })
    }

    /// Add a redirect in its own commit. See [`ContentTx::add_redirect`].
    ///
    /// # Errors
    ///
    /// As [`ContentTx::add_redirect`], plus the errors of
    /// [`Database::commit`].
    pub fn add_redirect(&self, site: &str, from: &str, to: EntityId, status: u16) -> Result<()> {
        self.db.commit(|tx| {
            tx.content_of(self.engine.collection)
                .add_redirect(site, from, to, status)
        })
    }

    /// Make `path` on `site` a canary in its own commit. See
    /// [`ContentTx::add_canary`].
    ///
    /// # Errors
    ///
    /// As [`ContentTx::add_canary`], plus the errors of
    /// [`Database::commit`].
    pub fn add_canary(&self, site: &str, path: &str) -> Result<()> {
        self.db
            .commit(|tx| tx.content_of(self.engine.collection).add_canary(site, path))
    }

    /// Remove a redirect or gone marker in its own commit. See
    /// [`ContentTx::remove_route`].
    ///
    /// # Errors
    ///
    /// As [`ContentTx::remove_route`], plus the errors of
    /// [`Database::commit`].
    pub fn remove_route(&self, site: &str, path: &str) -> Result<bool> {
        self.db.commit(|tx| {
            tx.content_of(self.engine.collection)
                .remove_route(site, path)
        })
    }

    /// Create an entity in its own commit. See [`ContentTx::create`].
    ///
    /// # Errors
    ///
    /// As [`ContentTx::create`], plus the errors of [`Database::commit`].
    pub fn create(&self, entity: Entity) -> Result<EntityId> {
        self.db
            .commit(|tx| tx.content_of(self.engine.collection).create(entity.clone()))
    }

    /// Create an entity and publish it, in one commit: the shortest way to
    /// store a page. [`get`](Self::get) and [`resolve`](Self::resolve) see
    /// it once this returns. Use [`create`](Self::create) for a draft.
    ///
    /// ```
    /// # #[cfg(feature = "content")]
    /// # fn main() -> nex_db::Result<()> {
    /// use nex_db::Entity;
    /// # let dir = std::env::temp_dir().join(format!("nex-db-doc-put-{}", std::process::id()));
    /// # let _ = std::fs::remove_dir_all(&dir);
    /// let db = nex_db::open(&dir)?;
    /// let id = db.content().put(Entity::new("page").field("title", "Hello").path("/hello"))?;
    /// let page = db.content().get(id)?.expect("published");
    /// assert_eq!(page.field("title").and_then(|v| v.as_text()), Some("Hello"));
    /// # drop(db);
    /// # let _ = std::fs::remove_dir_all(&dir);
    /// # Ok(())
    /// # }
    /// # #[cfg(not(feature = "content"))]
    /// # fn main() {}
    /// ```
    ///
    /// # Errors
    ///
    /// As [`ContentTx::put`], plus the errors of [`Database::commit`].
    pub fn put(&self, entity: Entity) -> Result<EntityId> {
        self.db
            .commit(|tx| tx.content_of(self.engine.collection).put(entity.clone()))
    }

    /// Change a draft in its own commit. See [`ContentTx::save_draft`].
    ///
    /// # Errors
    ///
    /// As [`ContentTx::save_draft`], plus the errors of
    /// [`Database::commit`].
    pub fn save_draft(&self, rid: EntityId, patch: Patch) -> Result<()> {
        self.db.commit(|tx| {
            tx.content_of(self.engine.collection)
                .save_draft(rid, patch.clone())
        })
    }

    /// Copy an old revision into its locale's draft in its own commit. See
    /// [`ContentTx::revert`].
    ///
    /// # Errors
    ///
    /// As [`ContentTx::revert`], plus the errors of [`Database::commit`].
    pub fn revert(&self, rid: EntityId, n: u32) -> Result<()> {
        self.db
            .commit(|tx| tx.content_of(self.engine.collection).revert(rid, n))
    }

    /// Record a revision in its own commit. See
    /// [`ContentTx::save_revision`].
    ///
    /// # Errors
    ///
    /// As [`ContentTx::save_revision`], plus the errors of
    /// [`Database::commit`].
    pub fn save_revision(&self, rid: EntityId, message: &str) -> Result<u32> {
        self.db.commit(|tx| {
            tx.content_of(self.engine.collection)
                .save_revision(rid, message)
        })
    }

    /// Publish in its own commit. See [`ContentTx::publish`].
    ///
    /// # Errors
    ///
    /// As [`ContentTx::publish`], plus the errors of [`Database::commit`].
    pub fn publish(&self, rid: EntityId) -> Result<u32> {
        self.db
            .commit(|tx| tx.content_of(self.engine.collection).publish(rid))
    }

    /// Unpublish in its own commit. See [`ContentTx::unpublish`].
    ///
    /// # Errors
    ///
    /// As [`ContentTx::unpublish`], plus the errors of [`Database::commit`].
    pub fn unpublish(&self, rid: EntityId) -> Result<bool> {
        self.db
            .commit(|tx| tx.content_of(self.engine.collection).unpublish(rid))
    }

    /// Trash an entity in its own commit. See [`ContentTx::trash`].
    ///
    /// # Errors
    ///
    /// As [`ContentTx::trash`], plus the errors of [`Database::commit`].
    pub fn trash(&self, rid: EntityId) -> Result<()> {
        self.db
            .commit(|tx| tx.content_of(self.engine.collection).trash(rid))
    }

    /// Restore an entity in its own commit. See [`ContentTx::restore`].
    ///
    /// # Errors
    ///
    /// As [`ContentTx::restore`], plus the errors of [`Database::commit`].
    pub fn restore(&self, rid: EntityId) -> Result<()> {
        self.db
            .commit(|tx| tx.content_of(self.engine.collection).restore(rid))
    }

    /// Delete an entity in its own commit. See [`ContentTx::delete`].
    ///
    /// # Errors
    ///
    /// As [`ContentTx::delete`], plus the errors of [`Database::commit`].
    pub fn delete(&self, rid: EntityId) -> Result<()> {
        self.db
            .commit(|tx| tx.content_of(self.engine.collection).delete(rid))
    }

    /// The entities that refer to `rid` (other than `rid` itself): through
    /// an [`Entity`](crate::Value::Entity) field of a draft or of a
    /// published body, in any locale. Sorted by record id. One prefix read
    /// of the reference records, which every commit keeps current.
    ///
    /// # Errors
    ///
    /// As [`get`](Self::get).
    pub fn referenced_by(&self, rid: EntityId) -> Result<Vec<EntityId>> {
        let mut out = self.engine().stored_referrers(rid)?;
        out.retain(|s| *s != rid);
        Ok(out)
    }

    /// The assets whose working drafts hold the media hash `hash`, in any
    /// locale and status (the trash included), oldest first, at most 64:
    /// to find a file already stored before storing it again. Reads the
    /// last visible commit; one range of the hash index, then each
    /// candidate's head.
    ///
    /// ```
    /// use nex_db::{Asset, Entity};
    /// # let dir = std::env::temp_dir().join(format!("nex-db-doc-hash-{}", std::process::id()));
    /// # let _ = std::fs::remove_dir_all(&dir);
    /// # let db = nex_db::open(&dir)?;
    /// let hash = [3; 32];
    /// let id = match db.content().assets_with_hash(&hash)?.first() {
    ///     Some(&stored) => stored,
    ///     None => db.content().create(Asset::new("application/pdf", 90_112, hash).into())?,
    /// };
    /// assert_eq!(db.content().assets_with_hash(&hash)?, vec![id]);
    /// # drop(db);
    /// # std::fs::remove_dir_all(&dir).unwrap();
    /// # Ok::<(), nex_db::Error>(())
    /// ```
    ///
    /// # Errors
    ///
    /// As [`get`](Self::get).
    pub fn assets_with_hash(&self, hash: &[u8; 32]) -> Result<Vec<EntityId>> {
        self.engine().assets_with_hash(hash, self.db.visible())
    }

    /// The variants of asset `rid`, each with its name: the assets whose
    /// `variant_of` (in their own locale) is `rid`, sorted by record id.
    /// Reads the reference records, then each one's head.
    ///
    /// # Errors
    ///
    /// As [`get`](Self::get).
    pub fn variants(&self, rid: EntityId) -> Result<Vec<(String, EntityId)>> {
        self.engine().asset_variants(rid, self.db.visible())
    }

    /// Up to `limit` published entities related to `rid`, for a "related
    /// posts" block. First the entities its published body declares in its
    /// `related` field (an entity, or a list of them), in that order; then
    /// the published entities of its type and site that share the most
    /// terms with it ([`Type::terms`]), ties to the most recently first
    /// published. Each comes once, never `rid` itself. Empty when `rid` is
    /// not published. Read the entries with [`get_many`](Self::get_many);
    /// check [`Entry::visibility`] as for a listing.
    ///
    /// Reads the body as [`get`](Self::get) does. Terms count from the
    /// first 16 in field order, and per term from its 200 most recently
    /// first published entities. A deleted entity drops out of a `related`
    /// field ([`Rule::Detach`]) unless the type declares another rule.
    ///
    /// ```
    /// use nex_db::{Entity, Type, Value};
    /// # let dir = std::env::temp_dir().join(format!("nex-db-doc-related-{}", std::process::id()));
    /// # let _ = std::fs::remove_dir_all(&dir);
    /// # let db = nex_db::open(&dir)?;
    /// let content = db.content();
    /// content.define(Type::new("post").terms("tags", "tag"))?;
    /// let rust = content.create(Entity::new("tag"))?;
    /// let post = |tags: &[_]| content.put(Entity::new("post").field("tags", Value::from(tags)));
    /// let first = post(&[rust])?;
    /// let second = post(&[rust])?;
    /// let guide = content.put(
    ///     Entity::new("post")
    ///         .field("related", Value::Entity(first))
    ///         .field("tags", Value::from(&[rust][..])),
    /// )?;
    /// assert_eq!(content.related(guide, 5)?, vec![first, second]);
    /// # drop(db);
    /// # std::fs::remove_dir_all(&dir).unwrap();
    /// # Ok::<(), nex_db::Error>(())
    /// ```
    ///
    /// # Errors
    ///
    /// [`Error::Invalid`] when `limit` is 0 or over 100, and the errors of
    /// [`get`](Self::get).
    pub fn related(&self, rid: EntityId, limit: usize) -> Result<Vec<EntityId>> {
        if limit == 0 || limit > related::MAX_LIMIT {
            return Err(Error::invalid("limit", "1 to 100"));
        }
        self.engine().related(rid, limit, self.db.visible())
    }

    /// The children of `rid` in the page tree, in any status, lowest
    /// [`order`](crate::Entry::order) first (ties by record id): for menus
    /// and section pages. One store scan; read each with
    /// [`get`](Self::get) to serve only published ones.
    ///
    /// # Errors
    ///
    /// [`Error::Storage`] or [`Error::Unreadable`] from the store.
    pub fn try_children(&self, rid: EntityId) -> Result<Vec<EntityId>> {
        let engine = self.engine();
        tree::children(&engine.store, engine.collection, rid)
    }

    /// The ancestors of `rid`, its parent first and the root last: for
    /// breadcrumbs. Empty for an entity at the root or one that does not
    /// exist.
    ///
    /// # Errors
    ///
    /// As [`get`](Self::get).
    pub fn ancestors(&self, rid: EntityId) -> Result<Vec<EntityId>> {
        let engine = self.engine();
        let mut out = Vec::new();
        let mut at = engine.head(rid)?.and_then(|h| h.parent);
        while let Some(p) = at {
            if out.len() >= MAX_DEPTH || out.contains(&p) {
                break;
            }
            out.push(p);
            at = engine.head(p)?.and_then(|h| h.parent);
        }
        Ok(out)
    }

    /// Schedule `action` for the entity's own locale in its own commit.
    /// See [`ContentTx::schedule_in`].
    ///
    /// ```no_run
    /// # fn main() -> nex_db::Result<()> {
    /// use std::time::{Duration, SystemTime};
    /// use nex_db::{Action, Entity};
    /// let db = nex_db::open("data/site")?;
    /// let rid = db.content().create(Entity::new("post").path("/launch"))?;
    /// let monday = SystemTime::now() + Duration::from_secs(3 * 86_400);
    /// db.content().schedule(rid, Action::Publish, monday)?;
    /// # Ok(())
    /// # }
    /// ```
    ///
    /// # Errors
    ///
    /// As [`ContentTx::schedule_in`], plus the errors of
    /// [`Database::commit`].
    pub fn schedule(&self, rid: EntityId, action: Action, at: SystemTime) -> Result<()> {
        self.db.commit(|tx| {
            tx.content_of(self.engine.collection)
                .schedule(rid, action, at)
        })
    }

    /// Fire every schedule due at `now`, each in its own commit; a schedule
    /// whose commit fails is dropped (the failure goes to the observer).
    /// False when a schedule could neither run nor be dropped.
    pub(crate) fn fire_due(&self, now: u64) -> bool {
        let engine = self.engine();
        let Ok(due) = Schedules::due(&engine.store, engine.collection, now) else {
            return false;
        };
        let mut done = self.fire_releases(now);
        for (at, rid, locale, action) in due {
            let fired = self.db.commit(|tx| {
                tx.content_of(self.engine.collection)
                    .fire(rid, locale, action, at)
            });
            if fired.is_err()
                && self
                    .db
                    .commit(|tx| {
                        tx.content_of(self.engine.collection)
                            .clear_schedule(rid, locale, action, at)
                    })
                    .is_err()
            {
                done = false;
            }
        }
        done
    }

    /// Release `id` as stored: its name, state, and items. See
    /// [`ContentTx::create_release`].
    ///
    /// # Errors
    ///
    /// [`Error::Storage`] or [`Error::Unreadable`] when the store cannot be
    /// read.
    pub fn release(&self, id: ReleaseId) -> Result<Option<releases::Release>> {
        self.engine().release(id)
    }

    /// Every release of the space, published and failed ones included, in
    /// the order they were created. Published releases stay until
    /// [`delete_release`](Self::delete_release).
    ///
    /// # Errors
    ///
    /// [`Error::Storage`] or [`Error::Unreadable`] when the store cannot be
    /// read.
    pub fn releases(&self) -> Result<Vec<releases::Release>> {
        self.engine().all_releases()
    }

    /// Create a release in its own commit. See
    /// [`ContentTx::create_release`].
    ///
    /// # Errors
    ///
    /// As [`ContentTx::create_release`], plus the errors of
    /// [`Database::commit`].
    pub fn create_release(&self, name: &str) -> Result<ReleaseId> {
        self.db
            .commit(|tx| tx.content_of(self.engine.collection).create_release(name))
    }

    /// Add an item to a release in its own commit. See
    /// [`ContentTx::add_to_release`].
    ///
    /// # Errors
    ///
    /// As [`ContentTx::add_to_release`], plus the errors of
    /// [`Database::commit`].
    pub fn add_to_release(
        &self,
        id: ReleaseId,
        rid: EntityId,
        locales: &[Locale],
        action: Action,
    ) -> Result<()> {
        self.db.commit(|tx| {
            tx.content_of(self.engine.collection)
                .add_to_release(id, rid, locales, action)
        })
    }

    /// Remove an item from a release in its own commit. See
    /// [`ContentTx::remove_from_release`].
    ///
    /// # Errors
    ///
    /// As [`ContentTx::remove_from_release`], plus the errors of
    /// [`Database::commit`].
    pub fn remove_from_release(&self, id: ReleaseId, rid: EntityId) -> Result<bool> {
        self.db.commit(|tx| {
            tx.content_of(self.engine.collection)
                .remove_from_release(id, rid)
        })
    }

    /// Schedule a release in its own commit. See
    /// [`ContentTx::schedule_release`].
    ///
    /// # Errors
    ///
    /// As [`ContentTx::schedule_release`], plus the errors of
    /// [`Database::commit`].
    pub fn schedule_release(&self, id: ReleaseId, at: SystemTime) -> Result<()> {
        self.db.commit(|tx| {
            tx.content_of(self.engine.collection)
                .schedule_release(id, at)
        })
    }

    /// Drop a release's schedule in its own commit. See
    /// [`ContentTx::cancel_release_schedule`].
    ///
    /// # Errors
    ///
    /// As [`ContentTx::cancel_release_schedule`], plus the errors of
    /// [`Database::commit`].
    pub fn cancel_release_schedule(&self, id: ReleaseId) -> Result<bool> {
        self.db.commit(|tx| {
            tx.content_of(self.engine.collection)
                .cancel_release_schedule(id)
        })
    }

    /// Publish a release in its own commit. See
    /// [`ContentTx::publish_release`].
    ///
    /// # Errors
    ///
    /// As [`ContentTx::publish_release`], plus the errors of
    /// [`Database::commit`].
    pub fn publish_release(&self, id: ReleaseId) -> Result<releases::Released> {
        self.db
            .commit(|tx| tx.content_of(self.engine.collection).publish_release(id))
    }

    /// Delete a release in its own commit. See
    /// [`ContentTx::delete_release`].
    ///
    /// # Errors
    ///
    /// As [`ContentTx::delete_release`], plus the errors of
    /// [`Database::commit`].
    pub fn delete_release(&self, id: ReleaseId) -> Result<bool> {
        self.db
            .commit(|tx| tx.content_of(self.engine.collection).delete_release(id))
    }

    /// Run every release due at `now`, each in its own commit, and report
    /// each to the observer. False when a release could neither run nor be
    /// marked failed.
    fn fire_releases(&self, now: u64) -> bool {
        let engine = self.engine();
        let Ok(due) = Schedules::due_releases(&engine.store, engine.collection, now) else {
            return false;
        };
        let mut done = true;
        for (at, id) in due {
            let mut trace = releases::Trace::default();
            let fired = self.db.commit(|tx| {
                tx.content_of(self.engine.collection)
                    .fire_release(id, at, &mut trace)
            });
            let event = |released: Option<&releases::Released>,
                         failed: Option<String>,
                         item: Option<EntityId>| {
                crate::observe::ReleaseEvent {
                    release: id,
                    scheduled: releases::time(at),
                    fired: releases::time(now_ms()),
                    published: released.map_or(0, |r| r.published().len()),
                    skipped: released.map_or(0, |r| r.skipped().len()),
                    failed,
                    item,
                }
            };
            match fired {
                Ok(Some(released)) => {
                    self.db
                        .observers()
                        .release(&event(Some(&released), None, None));
                }
                Ok(None) => {}
                Err(err) => {
                    // The item that failed; when the commit itself was too
                    // large, the largest item.
                    let item = trace.item.or(match &err {
                        Error::Invalid {
                            field: "commit", ..
                        } => trace.largest,
                        _ => None,
                    });
                    let reason = match item {
                        Some(rid) => format!("item {rid}: {err}"),
                        None => err.to_string(),
                    };
                    match self.db.commit(|tx| {
                        tx.content_of(self.engine.collection)
                            .fail_release(id, at, &reason)
                    }) {
                        Ok(true) => {
                            self.db.observers().error(&err);
                            self.db
                                .observers()
                                .release(&event(None, Some(reason), item));
                        }
                        Ok(false) => {}
                        Err(_) => done = false,
                    }
                }
            }
        }
        done
    }

    /// Place an entity in the page tree in its own commit. See
    /// [`ContentTx::set_parent`].
    ///
    /// # Errors
    ///
    /// As [`ContentTx::set_parent`], plus the errors of
    /// [`Database::commit`].
    pub fn set_parent(&self, rid: EntityId, parent: Option<EntityId>) -> Result<()> {
        self.db.commit(|tx| {
            tx.content_of(self.engine.collection)
                .set_parent(rid, parent)
        })
    }

    /// Replace an entity's authors in its own commit. See
    /// [`ContentTx::set_authors`].
    ///
    /// # Errors
    ///
    /// As [`ContentTx::set_authors`], plus the errors of
    /// [`Database::commit`].
    pub fn set_authors(&self, rid: EntityId, authors: &[AccountId]) -> Result<()> {
        self.db.commit(|tx| {
            tx.content_of(self.engine.collection)
                .set_authors(rid, authors)
        })
    }

    /// Move an entity in its own commit. See [`ContentTx::set_path`].
    ///
    /// # Errors
    ///
    /// As [`ContentTx::set_path`], plus the errors of [`Database::commit`].
    pub fn set_path(&self, rid: EntityId, path: &str) -> Result<()> {
        self.db
            .commit(|tx| tx.content_of(self.engine.collection).set_path(rid, path))
    }
}

/// Every entry of a listing, page by page: an iterator from
/// [`Content::stream`].
#[derive(Debug)]
pub struct Stream<'db> {
    content: Content<'db>,
    listing: Listing,
    after: Option<(u64, [u8; 16])>,
    buffer: std::collections::VecDeque<Entry>,
    done: bool,
}

impl Iterator for Stream<'_> {
    type Item = Result<Entry>;

    fn next(&mut self) -> Option<Result<Entry>> {
        loop {
            if let Some(entry) = self.buffer.pop_front() {
                return Some(Ok(entry));
            }
            if self.done {
                return None;
            }
            match self.content.page(&self.listing, self.after) {
                Ok(page) => {
                    match page.next {
                        Some(cursor) => self.after = Some(cursor.after),
                        None => self.done = true,
                    }
                    self.buffer.extend(page.items);
                }
                Err(err) => {
                    self.done = true;
                    return Some(Err(err));
                }
            }
        }
    }
}

/// Content reads at one snapshot, inside [`Database::read`](crate::Database::read).
///
/// Returned by [`Read::content`](crate::Read::content).
#[derive(Debug)]
pub struct ContentRead<'r> {
    pub(crate) engine: &'r ContentEngine,
    pub(crate) snapshot: &'r SnapshotGuard<'r>,
    pub(crate) observers: &'r crate::observe::Observers,
}

impl ContentRead<'_> {
    fn at(&self) -> Result<Seq> {
        if self.snapshot.expired() {
            return Err(Error::SnapshotTooOld);
        }
        Ok(self.snapshot.seq())
    }

    /// The published revision of `rid` as of the snapshot, or `None`.
    ///
    /// # Errors
    ///
    /// [`Error::SnapshotTooOld`] past the snapshot age limit, and the errors
    /// of [`Content::get`].
    pub fn get(&self, rid: EntityId) -> Result<Option<Entry>> {
        let at = self.at()?;
        self.engine.published_in(rid, None, at)
    }

    /// As [`Content::get_in`], as of the snapshot.
    ///
    /// # Errors
    ///
    /// As [`get`](Self::get).
    pub fn get_in(&self, rid: EntityId, locale: Locale) -> Result<Option<Entry>> {
        let at = self.at()?;
        self.engine.published_in(rid, Some(locale), at)
    }

    /// The working draft of `rid` as of the snapshot, or `None`.
    ///
    /// # Errors
    ///
    /// As [`get`](Self::get).
    pub fn draft(&self, rid: EntityId) -> Result<Option<Entry>> {
        let at = self.at()?;
        self.engine.draft_in(rid, None, at)
    }

    /// The route at `path` on `site` as of the snapshot, or `None`.
    ///
    /// # Errors
    ///
    /// [`Error::SnapshotTooOld`] past the snapshot age limit.
    pub fn resolve(&self, site: &str, path: &str) -> Result<Option<RouteEntry>> {
        let at = self.at()?;
        let route = self.engine.route_at(site, path, at)?;
        Ok(served(self.observers, route))
    }
}

/// Runs this module's decoders on `data`, for fuzzing and tests. Errors are
/// expected; a panic, a hang, or an allocation the input asked for is a bug.
#[cfg(any(fuzzing, test))]
pub(crate) fn fuzz(data: &[u8]) {
    let _ = decode_ops(1, FORMAT, data);
    let _ = decode_ops(1, FORMAT_CREATE_ONLY, data);
    let _ = Head::decode(data, 0, DraftFields::Skip);
    let _ = Head::decode(
        data,
        0,
        DraftFields::Load(&mut |_, n| Ok((n % 2 == 0).then(Vec::new))),
    );
    let _ = Revision::decode(data, 0);
    let _ = decode_route(data, 0);
    let _ = SpaceSpec::decode(data, 0);
    let _ = Types::decode(data, 0);
    let _ = releases::Head::decode(data, 0);
    let _ = releases::Item::decode(data, 0);
    let _ = releases::decode_due(0, data);
}

#[cfg(test)]
mod tests {
    use super::*;
    use lsm_db::Lsm;

    /// The shares of a database's default space under the default budget.
    fn test_shares() -> crate::budget::Shares {
        crate::budget::Budget::new(crate::budget::DEFAULT_BUDGET).shares(2, 1)
    }

    /// A section that publishes `rid` with title `n` as revision `n`.
    fn publish_section(rid: EntityId, n: u32) -> Vec<u8> {
        let mut head = Entity::new("page")
            .field("title", n.to_string().as_str())
            .into_head(rid, 1, Locale::EN)
            .unwrap();
        head.last_revision = n;
        head.variants[0].published = Some(Published {
            revision: n,
            at_ms: u64::from(n),
            path: None,
            refs: Vec::new(),
        });
        let revision =
            Revision::new(Locale::EN, u64::from(n), "", head.base().draft().clone()).unwrap();
        let mut body = Vec::new();
        let mut w = Writer::new(&mut body);
        w.u8(OP_PUT_REVISION);
        w.bytes(rid.as_bytes());
        w.u32(n);
        w.bytes32(&revision.encode().unwrap()).unwrap();
        w.u8(OP_PUT_HEAD);
        w.bytes(rid.as_bytes());
        w.bytes32(&head.encode(false).unwrap()).unwrap();
        body
    }

    fn apply_section(engine: &ContentEngine, seq: Seq, body: &[u8]) {
        engine
            .apply(
                seq,
                &Section {
                    engine: EngineId::CONTENT,
                    flags: 0,
                    format: FORMAT,
                    collection: 2,
                    body,
                },
                &mut Vec::new(),
            )
            .unwrap();
    }

    fn title_at(engine: &ContentEngine, rid: EntityId, at: Seq) -> Option<String> {
        engine.published_in(rid, None, at).unwrap().and_then(|e| {
            e.field("title")
                .and_then(|v| v.as_text())
                .map(str::to_owned)
        })
    }

    /// The interleaving the reader-threads test found: a plain read takes
    /// its sequence number (1); commit 2 becomes visible and the watermark
    /// passes it; commit 3 is applied, not yet visible; the reader reads.
    /// It must see commit 2, not the store's commit 3, or its next read (at
    /// 2) goes back. Forced here by applying and reclaiming by hand.
    #[test]
    fn test_a_read_older_than_the_watermark_never_sees_an_invisible_commit() {
        let dir = std::env::temp_dir().join(format!(
            "nex-db-content-watermark-{}-{}",
            std::process::id(),
            now_ms()
        ));
        {
            let engine = ContentEngine::open(
                &dir,
                2,
                None,
                Arc::default(),
                lsm_db::LsmConfig::default(),
                test_shares(),
            )
            .unwrap();
            let rid = EntityId::from_bytes([5; 16]);
            apply_section(&engine, 1, &publish_section(rid, 1));
            engine.reclaim(1);
            apply_section(&engine, 2, &publish_section(rid, 2));
            // Cached as the latest while commit 2 is the newest.
            assert_eq!(title_at(&engine, rid, 2).as_deref(), Some("2"));
            apply_section(&engine, 3, &publish_section(rid, 3));
            engine.reclaim(2);
            // The reader that took 1 before any of this, then reads twice.
            assert_eq!(title_at(&engine, rid, 1).as_deref(), Some("2"));
            assert_eq!(title_at(&engine, rid, 2).as_deref(), Some("2"));
            // Visible now: commit 3, from the store and then the cache.
            assert_eq!(title_at(&engine, rid, 3).as_deref(), Some("3"));
            assert_eq!(title_at(&engine, rid, 3).as_deref(), Some("3"));
            assert_eq!(title_at(&engine, rid, 2).as_deref(), Some("2"));
            engine.reclaim(3);
            assert_eq!(title_at(&engine, rid, 1).as_deref(), Some("3"));
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A snapshot from before a commit that deletes an entity still reads
    /// it whole: its head comes from the kept versions, and so must the
    /// revision the head names, which the delete removes from the store.
    #[test]
    fn test_a_snapshot_before_a_delete_still_reads_the_deleted_entity() {
        let dir = std::env::temp_dir().join(format!(
            "nex-db-content-deleted-{}-{}",
            std::process::id(),
            now_ms()
        ));
        {
            let engine = ContentEngine::open(
                &dir,
                2,
                None,
                Arc::default(),
                lsm_db::LsmConfig::default(),
                test_shares(),
            )
            .unwrap();
            let old = EntityId::from_bytes([6; 16]);
            let new = EntityId::from_bytes([7; 16]);
            apply_section(&engine, 1, &publish_section(old, 1));
            engine.reclaim(1);
            assert_eq!(title_at(&engine, old, 1).as_deref(), Some("1"));
            // Commit 2 deletes `old` and publishes `new`; a snapshot at 1
            // still runs, so the watermark stays at 1.
            let mut body = vec![OP_DELETE_ENTITY];
            body.extend_from_slice(old.as_bytes());
            body.extend_from_slice(&publish_section(new, 1));
            apply_section(&engine, 2, &body);
            assert_eq!(title_at(&engine, old, 1).as_deref(), Some("1"));
            assert_eq!(title_at(&engine, new, 1), None);
            engine.reclaim(1);
            assert_eq!(title_at(&engine, old, 1).as_deref(), Some("1"));
            // At 2, the commit whole.
            assert_eq!(title_at(&engine, old, 2), None);
            assert_eq!(title_at(&engine, new, 2).as_deref(), Some("1"));
            // Once no snapshot needs them, the kept versions go.
            engine.reclaim(2);
            assert_eq!(engine.versions.len(), 0);
            assert_eq!(title_at(&engine, old, 2), None);
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_entity_key_array_matches_entity_key() {
        let rid = EntityId::from_bytes([7; 16]);
        assert_eq!(entity_key_array(3, rid).to_vec(), entity_key(3, rid));
    }

    /// Routes half moved to keyed digests (a crash after a flush between
    /// two pages of the move) finish moving at the next open: each route
    /// ends in one place, its value opening under its new key, and a route
    /// key that does not parse is damage.
    #[test]
    fn test_routes_half_moved_to_keyed_digests_finish_moving() {
        let dir = std::env::temp_dir().join(format!(
            "nex-db-content-key-routes-{}-{}",
            std::process::id(),
            id_forge::ulid::Ulid::new()
        ));
        let keys = seal::SpaceKeys::of(
            &crate::core::keys::RealmKeys {
                root: crate::core::keys::RootKey::from_bytes([5; 32]),
                generation: 0,
                lasting: None,
                retiring: None,
                id: Default::default(),
            },
            crypt_io::Zeroizing::new([6; 32]),
        );
        let store = Store::open(Lsm::open(&dir).unwrap(), 9, Some(keys)).unwrap();
        let index = store.index().unwrap();
        let path = |n: usize| format!("/n-{n}");
        let value = |n: usize| format!("route {n}").into_bytes();
        let mut batch = Batch::new();
        for n in 0..10 {
            if n < 4 {
                batch.put(index.route_key(9, "s", &path(n)), value(n));
            } else {
                batch.put(stored_route_key(None, 9, "s", &path(n)), value(n));
            }
        }
        store.write(batch).unwrap();
        key_routes(&store, 9).unwrap();
        assert!(
            store
                .scan_prefix(&route_prefix(9))
                .unwrap()
                .next()
                .is_none()
        );
        let moved = store.scan_prefix(&[&9u32.to_be_bytes()[..], &[keyed::ROUTE_TAG]].concat());
        assert_eq!(moved.unwrap().len(), 10);
        for n in 0..10 {
            let key = index.route_key(9, "s", &path(n));
            assert_eq!(store.get(key).unwrap(), Some(value(n)), "route {n}");
        }
        // Again: nothing left to move.
        key_routes(&store, 9).unwrap();
        // A key with no separator between site and path does not parse.
        let mut batch = Batch::new();
        batch.put([&route_prefix(9)[..], b"no-separator"].concat(), b"x");
        store.write(batch).unwrap();
        assert!(matches!(
            key_routes(&store, 9),
            Err(Error::Unreadable { .. })
        ));
        drop(store);
        let _ = std::fs::remove_dir_all(dir);
    }

    /// A store under keyed digests carries its applied mark with a ninth
    /// byte. Versions before 0.9.20 read that mark first at every open and
    /// take exactly 8 bytes, so they refuse the store as damaged rather
    /// than open it and miss its rows.
    #[test]
    fn test_a_keyed_store_has_an_applied_mark_older_versions_refuse() {
        let dir = std::env::temp_dir().join(format!(
            "nex-db-content-keyed-mark-{}-{}",
            std::process::id(),
            id_forge::ulid::Ulid::new()
        ));
        {
            let db = crate::Database::open(&dir).unwrap();
            let rid = db
                .content()
                .create(Entity::new("page").path("/marked"))
                .unwrap();
            let _ = db.content().publish(rid).unwrap();
        }
        let store = Lsm::open(dir.join("content").join("store")).unwrap();
        let mark = store.get(META_APPLIED).unwrap().unwrap();
        assert_eq!((mark.len(), mark[8]), (9, APPLIED_KEYED));
        assert!(<[u8; 8]>::try_from(mark.as_slice()).is_err());
        assert!(store.get(META_KEYED).unwrap().is_some());
        drop(store);
        // This version reads it, and resolves the route.
        let db = crate::Database::open(&dir).unwrap();
        assert!(
            db.content()
                .resolve(crate::DEFAULT_SITE, "/marked")
                .unwrap()
                .is_some()
        );
        drop(db);
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn test_route_key_separates_site_and_path() {
        assert_ne!(route_key("a", "/bc"), route_key("a/", "bc"));
    }

    #[test]
    fn test_keys_start_with_their_prefixes() {
        let rid = EntityId::from_bytes([4; 16]);
        assert!(entity_key(2, rid).starts_with(&entity_prefix(2)));
        assert!(!entity_key(2, rid).starts_with(META_APPLIED));
        assert!(revision_key(2, rid, 7).starts_with(&revision_prefix(2, rid)));
        assert!(stored_route_key(None, 2, "a", "/b").starts_with(&route_prefix(2)));
    }

    #[test]
    fn test_kinds_are_counted_once_per_entity() {
        let dir = std::env::temp_dir().join(format!(
            "nex-db-content-kinds-{}-{}",
            std::process::id(),
            now_ms()
        ));
        let count = |db: &crate::Database| db.content().engine().type_index().count("page").0;
        let first;
        {
            let db = crate::Database::open(&dir).unwrap();
            let rids: Vec<EntityId> = (0..3)
                .map(|i| {
                    db.content()
                        .create(Entity::new("page").path(format!("/k/{i}")))
                        .unwrap()
                })
                .collect();
            first = rids[0];
            // Writes to an entity that exists do not count it again.
            let _ = db.content().publish(rids[0]).unwrap();
            let _ = db.content().unpublish(rids[0]).unwrap();
            let _ = db.content().publish(rids[0]).unwrap();
            assert_eq!(count(&db), 3);
            // While a snapshot runs, the overlay tracks the heads: a new
            // entity still counts once, and its next write not again.
            db.read(|_| {
                std::thread::scope(|s| {
                    s.spawn(|| {
                        let rid = db.content().create(Entity::new("page")).unwrap();
                        let _ = db.content().publish(rid).unwrap();
                        // Created and changed in one commit: once.
                        db.commit(|tx| {
                            let mut content = tx.content();
                            let rid = content.create(Entity::new("page"))?;
                            content.publish(rid)
                        })
                        .unwrap();
                    })
                    .join()
                    .unwrap()
                });
                Ok(())
            })
            .unwrap();
            assert_eq!(count(&db), 5);
            db.content().delete(rids[1]).unwrap();
            assert_eq!(count(&db), 4);
        }
        let db = crate::Database::open(&dir).unwrap();
        assert_eq!(count(&db), 4);
        db.content().delete(first).unwrap();
        assert_eq!(count(&db), 3);
        drop(db);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_a_snapshot_ends_when_its_versions_pass_the_cap() {
        let dir = std::env::temp_dir().join(format!(
            "nex-db-content-snapshot-cap-{}-{}",
            std::process::id(),
            now_ms()
        ));
        {
            let db = crate::Database::open(&dir).unwrap();
            db.core().set_max_snapshot_bytes(64 * 1024);
            let rid = db
                .content()
                .create(Entity::new("page").path("/cap"))
                .unwrap();
            let _ = db.content().publish(rid).unwrap();
            let big = "x".repeat(4096);
            let write = |n: usize| {
                std::thread::scope(|s| {
                    s.spawn(|| {
                        for _ in 0..n {
                            db.content()
                                .save_draft(rid, crate::Patch::new().set("title", big.as_str()))
                                .unwrap();
                        }
                    })
                    .join()
                    .unwrap();
                });
            };
            let seen = db
                .read(|r| {
                    // Under the cap: the snapshot reads, and memory holds
                    // what it needs.
                    write(2);
                    assert!(r.content().get(rid)?.is_some());
                    let kept = db.memory().snapshot_bytes();
                    assert!(kept > 8 * 1024 && kept <= 64 * 1024, "{kept}");
                    // Past the cap: the snapshot ends instead of memory
                    // growing.
                    write(40);
                    assert!(db.memory().snapshot_bytes() <= 64 * 1024);
                    Ok(r.content().get(rid).err())
                })
                .unwrap();
            assert!(matches!(seen, Some(Error::SnapshotTooOld)), "{seen:?}");
            assert_eq!(db.memory().snapshot_bytes(), 0);
            // A new snapshot reads as before.
            db.read(|r| {
                assert!(r.content().get(rid)?.is_some());
                Ok(())
            })
            .unwrap();
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Listing rows in the content store at `dir`, read with the database
    /// closed.
    fn stored_rows(dir: &Path) -> Vec<Vec<u8>> {
        let store = Lsm::open(dir.join("content").join("store")).unwrap();
        store
            .scan_prefix(&lists::prefix(crate::core::catalog::DEFAULT_SPACE.id, true))
            .unwrap()
            .map(|(key, _)| key)
            .collect()
    }

    /// Every entity a listing holds, page after page.
    fn listed(db: &crate::Database, listing: &Listing) -> Vec<EntityId> {
        let mut out = Vec::new();
        let mut page = db.content().list(listing).unwrap();
        loop {
            out.extend(page.items().iter().map(Entry::id));
            match page.next() {
                Some(next) => page = db.content().next_page(next).unwrap(),
                None => return out,
            }
        }
    }

    /// Several writes of one entity in one commit leave its rows for its
    /// last head only, and a delete in the same commit leaves none.
    #[test]
    fn test_one_commit_leaves_the_rows_of_the_last_head() {
        let dir = std::env::temp_dir().join(format!(
            "nex-db-content-rows-commit-{}-{}",
            std::process::id(),
            now_ms()
        ));
        let rows = {
            let db = crate::Database::open(&dir).unwrap();
            db.commit(|tx| {
                let a = tx.content().create(Entity::new("page").path("/a"))?;
                let _ = tx.content().publish(a)?;
                tx.content().set_sticky(a, true)?;
                tx.content().set_sticky(a, false)?;
                let b = tx.content().create(Entity::new("page").path("/b"))?;
                let _ = tx.content().publish(b)?;
                tx.content().delete(b)?;
                let c = tx.content().create(Entity::new("page").path("/c"))?;
                let _ = tx.content().publish(c)?;
                let _ = tx.content().unpublish(c)?;
                Ok(())
            })
            .unwrap();
            assert_eq!(listed(&db, &Listing::latest("page")).len(), 1);
            drop(db);
            stored_rows(&dir)
        };
        // Two orders for the one published entity.
        assert_eq!(rows.len(), 2);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Rows that do not follow the heads (no mark: a store from before
    /// them, or one an older build wrote to) are built again at open.
    #[test]
    fn test_listing_rows_are_built_again_when_the_mark_differs() {
        let dir = std::env::temp_dir().join(format!(
            "nex-db-content-rows-rebuild-{}-{}",
            std::process::id(),
            now_ms()
        ));
        let want = {
            let db = crate::Database::open(&dir).unwrap();
            for i in 0..30 {
                db.commit(|tx| {
                    let rid = tx
                        .content()
                        .create(Entity::new("page").path(format!("/p/{i}")))?;
                    let _ = tx.content().publish(rid)?;
                    if i % 7 == 0 {
                        tx.content().set_sticky(rid, true)?;
                    }
                    Ok(())
                })
                .unwrap();
            }
            let want = (
                listed(&db, &Listing::latest("page").limit(4)),
                listed(&db, &Listing::latest("page").sticky_first().limit(4)),
            );
            assert_eq!(want.0.len(), 30);
            assert_eq!(want.1.len(), 30);
            want
        };
        let rows = stored_rows(&dir);
        assert_eq!(rows.len(), 30 * 2 + 5 * 2);
        {
            // An older build's writes: the mark is gone, a row is lost, and
            // a row is left for an entity no longer listed.
            let store = Lsm::open(dir.join("content").join("store")).unwrap();
            let mut batch = lsm_db::Batch::new();
            batch.delete(META_LISTS);
            batch.delete(rows[3].clone());
            let mut stale = rows[0].clone();
            let len = stale.len();
            stale[len - 16..].copy_from_slice(&[0xEE; 16]);
            batch.put(stale, []);
            store.write(batch).unwrap();
        }
        {
            let db = crate::Database::open(&dir).unwrap();
            assert_eq!(listed(&db, &Listing::latest("page").limit(4)), want.0);
            assert_eq!(
                listed(&db, &Listing::latest("page").sticky_first().limit(4)),
                want.1
            );
        }
        assert_eq!(stored_rows(&dir), rows);
        // A reopen with the mark in place builds nothing.
        drop(crate::Database::open(&dir).unwrap());
        assert_eq!(stored_rows(&dir), rows);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_a_commit_leaves_no_versions_for_its_own_snapshot() {
        let dir = std::env::temp_dir().join(format!(
            "nex-db-content-own-snapshot-{}-{}",
            std::process::id(),
            now_ms()
        ));
        {
            let db = crate::Database::open(&dir).unwrap();
            let rid = db.content().create(Entity::new("page").path("/a")).unwrap();
            let _ = db.content().publish(rid).unwrap();
            let content = db.content();
            // Reads after the commit take the fast path: nothing tracked.
            assert!(!content.engine().versions.tracks_any());
            // A running snapshot keeps what it needs.
            db.read(|r| {
                std::thread::scope(|s| {
                    s.spawn(|| db.content().unpublish(rid).unwrap())
                        .join()
                        .unwrap()
                });
                assert!(content.engine().versions.tracks_any());
                assert!(r.content().resolve(crate::DEFAULT_SITE, "/a")?.is_some());
                Ok(())
            })
            .unwrap();
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_routes_past_the_cache_resolve_from_the_store() {
        let dir = std::env::temp_dir().join(format!(
            "nex-db-content-route-cache-{}-{}",
            std::process::id(),
            now_ms()
        ));
        // Several times what the route cache holds in a unit test.
        let pages = 300;
        {
            let db = crate::Database::open(&dir).unwrap();
            let mut rids = Vec::new();
            for n in 0..pages {
                let rid = db
                    .content()
                    .create(Entity::new("page").path(format!("/p/{n}")))
                    .unwrap();
                let _ = db.content().publish(rid).unwrap();
                rids.push(rid);
            }
            for _ in 0..2 {
                for (n, rid) in rids.iter().enumerate() {
                    let route = db
                        .content()
                        .resolve(crate::DEFAULT_SITE, &format!("/p/{n}"))
                        .unwrap()
                        .unwrap();
                    assert_eq!(route.entity(), *rid);
                }
                let content = db.content();
                let routes = &content.engine().routes;
                assert!(routes.len() < pages / 2, "{}", routes.len());
                assert!(routes.bytes() <= test_shares().route_cache);
            }
            let missing = db.content().resolve(crate::DEFAULT_SITE, "/p/none");
            assert!(missing.unwrap().is_none());
            // A path removed while cached is gone at once.
            let _ = db.content().unpublish(rids[0]).unwrap();
            let first = db.content().resolve(crate::DEFAULT_SITE, "/p/0").unwrap();
            assert!(first.is_none());
        }
        let db = crate::Database::open(&dir).unwrap();
        assert_eq!(db.content().engine().routes.len(), 0);
        let last = format!("/p/{}", pages - 1);
        assert!(
            db.content()
                .resolve(crate::DEFAULT_SITE, &last)
                .unwrap()
                .is_some()
        );
        drop(db);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_a_create_section_from_0_3_applies_and_reopens_published() {
        let dir = std::env::temp_dir().join(format!(
            "nex-db-content-legacy-{}-{}",
            std::process::id(),
            now_ms()
        ));
        let rid = EntityId::from_bytes([6; 16]);
        let home = EntityId::from_bytes([7; 16]);
        let record = Entity::new("page")
            .field("title", "Old")
            .field("up", home)
            .path("/old")
            .encode_v1(rid, 3)
            .unwrap();
        let home_record = Entity::new("page").encode_v1(home, 3).unwrap();
        let mut body = Vec::new();
        let mut w = Writer::new(&mut body);
        w.u8(OP_CREATE);
        w.bytes32(&record).unwrap();
        {
            let engine = ContentEngine::open(
                &dir,
                2,
                None,
                Arc::default(),
                lsm_db::LsmConfig::default(),
                test_shares(),
            )
            .unwrap();
            engine
                .apply(
                    1,
                    &Section {
                        engine: EngineId::CONTENT,
                        flags: 0,
                        format: FORMAT_CREATE_ONLY,
                        collection: 2,
                        body: &body,
                    },
                    &mut Vec::new(),
                )
                .unwrap();
            let route = engine
                .route_at(crate::DEFAULT_SITE, "/old", Seq::MAX)
                .unwrap()
                .unwrap();
            assert_eq!((route.entity, route.revision), (rid, 1));
            let _ = engine.checkpoint(1).unwrap();
        }
        let _ = std::fs::remove_dir_all(&dir);

        // A store written by 0.3 has the records and no route or reference
        // records.
        {
            let store = Lsm::open(&dir).unwrap();
            store.put(entity_key(2, rid), &record).unwrap();
            store.put(entity_key(2, home), &home_record).unwrap();
            store.flush().unwrap();
        }
        let engine = ContentEngine::open(
            &dir,
            2,
            None,
            Arc::default(),
            lsm_db::LsmConfig::default(),
            test_shares(),
        )
        .unwrap();
        assert!(
            engine
                .route_at(crate::DEFAULT_SITE, "/old", Seq::MAX)
                .unwrap()
                .is_some()
        );
        let entry = engine.published_in(rid, None, Seq::MAX).unwrap().unwrap();
        assert_eq!(entry.status(), Status::Published);
        assert_eq!(entry.revision(), 1);
        assert_eq!(entry.field("title").and_then(|v| v.as_text()), Some("Old"));
        // Its references are recorded at open.
        assert_eq!(engine.stored_referrers(home).unwrap(), vec![rid]);

        // Editing it keeps its published body: the record becomes revision 1.
        let mut staged = ContentStaged::new(&engine);
        ContentTx {
            staged: &mut staged,
        }
        .save_draft(rid, Patch::new().set("title", "New").remove("up"))
        .unwrap();
        let mut body = Vec::new();
        staged.encode(2, &mut body).unwrap();
        engine
            .apply(
                2,
                &Section {
                    engine: EngineId::CONTENT,
                    flags: 0,
                    format: FORMAT,
                    collection: 2,
                    body: &body,
                },
                &mut Vec::new(),
            )
            .unwrap();
        let entry = engine.published_in(rid, None, Seq::MAX).unwrap().unwrap();
        assert_eq!(entry.field("title").and_then(|v| v.as_text()), Some("Old"));
        let draft = engine.draft_in(rid, None, Seq::MAX).unwrap().unwrap();
        assert_eq!(draft.field("title").and_then(|v| v.as_text()), Some("New"));
        // The published body still refers to `home`.
        assert_eq!(engine.stored_referrers(home).unwrap(), vec![rid]);
        drop(engine);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_decode_ops_refuses_an_op_of_the_wrong_format() {
        assert!(decode_ops(1, FORMAT_CREATE_ONLY, &[OP_PUT_HEAD]).is_err());
        assert!(decode_ops(1, FORMAT, &[OP_CREATE]).is_err());
        assert!(decode_ops(1, FORMAT, &[0xEE]).is_err());
        let mut link = vec![OP_PUT_LINK];
        link.extend_from_slice(&[1; 32]);
        assert!(decode_ops(1, FORMAT, &link).is_ok());
        assert!(decode_ops(1, FORMAT, &link[..20]).is_err());
        assert!(decode_ops(1, FORMAT_CREATE_ONLY, &link).is_err());
    }

    /// The keys under `prefix` in the default space's content store.
    fn stored_keys(dir: &Path, prefix: &[u8]) -> Vec<(Vec<u8>, Vec<u8>)> {
        let store = Lsm::open(dir.join("content").join("store")).unwrap();
        store.scan_prefix(prefix).unwrap().collect()
    }

    /// The keys under `prefix` in the open default space's store.
    fn live_keys(db: &crate::Database, prefix: &[u8]) -> Vec<(Vec<u8>, Vec<u8>)> {
        db.content()
            .engine()
            .store
            .scan_prefix(prefix)
            .unwrap()
            .collect()
    }

    fn default_space() -> u32 {
        crate::core::catalog::DEFAULT_SPACE.id
    }

    /// Unique values, page tree rows, and schedules that do not follow the
    /// heads (no mark: a store from before them, or one an older build
    /// wrote to) are built again at open; with the mark, nothing is.
    #[test]
    fn test_index_rows_are_built_again_when_the_mark_differs() {
        use std::time::Duration;
        let dir = std::env::temp_dir().join(format!(
            "nex-db-content-index-rebuild-{}-{}",
            std::process::id(),
            now_ms()
        ));
        let space = default_space();
        let later = SystemTime::now() + Duration::from_secs(86_400);
        let (root, kids) = {
            let db = crate::Database::open(&dir).unwrap();
            db.content()
                .define(
                    Type::new("post")
                        .field("slug", crate::FieldType::Text)
                        .unique(),
                )
                .unwrap();
            for i in 0..20 {
                let rid = db
                    .content()
                    .create(Entity::new("post").field("slug", format!("s{i}")))
                    .unwrap();
                let _ = db.content().publish(rid).unwrap();
            }
            let root = db.content().create(Entity::new("page")).unwrap();
            let kids: Vec<EntityId> = (0..5)
                .map(|i| {
                    db.content()
                        .create(Entity::new("page").parent(root).order(5 - i))
                        .unwrap()
                })
                .collect();
            db.content()
                .schedule(kids[0], Action::Publish, later)
                .unwrap();
            (root, kids)
        };
        let want: Vec<EntityId> = kids.iter().rev().copied().collect();
        let unique = stored_keys(&dir, &types::unique_prefix(space, true));
        let tree = stored_keys(&dir, &tree::prefix(space));
        let sched = stored_keys(&dir, &schedule::prefix(space));
        assert_eq!((unique.len(), tree.len(), sched.len()), (20, 5, 1));
        {
            // An older build's writes: the mark is gone, rows are lost, and
            // stale rows are left behind.
            let store = Lsm::open(dir.join("content").join("store")).unwrap();
            let mut batch = lsm_db::Batch::new();
            batch.delete(META_INDEXES);
            batch.delete(unique[3].0.clone());
            batch.delete(tree[1].0.clone());
            batch.delete(sched[0].0.clone());
            let mut stale = unique[0].0.clone();
            stale.extend_from_slice(b"-stale");
            batch.put(stale, [0xEE; 16]);
            let mut stale = tree[0].0.clone();
            let len = stale.len();
            stale[len - 16..].copy_from_slice(&[0xEE; 16]);
            batch.put(stale, []);
            store.write(batch).unwrap();
        }
        {
            let db = crate::Database::open(&dir).unwrap();
            assert_eq!(db.content().try_children(root).unwrap(), want);
            assert!(db.content().engine().schedules.next().is_some());
        }
        assert_eq!(
            stored_keys(&dir, &types::unique_prefix(space, true)),
            unique
        );
        assert_eq!(stored_keys(&dir, &tree::prefix(space)), tree);
        assert_eq!(stored_keys(&dir, &schedule::prefix(space)), sched);
        // A reopen with the mark in place builds nothing: a row removed now
        // stays removed.
        {
            let store = Lsm::open(dir.join("content").join("store")).unwrap();
            let mut batch = lsm_db::Batch::new();
            batch.delete(tree[1].0.clone());
            store.write(batch).unwrap();
        }
        drop(crate::Database::open(&dir).unwrap());
        assert_eq!(stored_keys(&dir, &tree::prefix(space)).len(), 4);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A field that becomes unique holds the values already published, in
    /// the store, and a delete in the same commit leaves none behind.
    #[test]
    fn test_a_new_unique_field_stores_the_published_values() {
        let dir = std::env::temp_dir().join(format!(
            "nex-db-content-unique-new-{}-{}",
            std::process::id(),
            now_ms()
        ));
        let space = default_space();
        {
            let db = crate::Database::open(&dir).unwrap();
            db.content()
                .define(Type::new("post").field("slug", crate::FieldType::Text))
                .unwrap();
            let mut posts = Vec::new();
            for i in 0..3 {
                let rid = db
                    .content()
                    .create(Entity::new("post").field("slug", format!("s{i}")))
                    .unwrap();
                let _ = db.content().publish(rid).unwrap();
                posts.push(rid);
            }
            assert!(live_keys(&db, &types::unique_prefix(space, true)).is_empty());
            db.commit(|tx| {
                tx.content().delete(posts[2])?;
                tx.content().define(
                    Type::new("post")
                        .field("slug", crate::FieldType::Text)
                        .unique(),
                )
            })
            .unwrap();
            let rows = live_keys(&db, &types::unique_prefix(space, true));
            let holders: Vec<[u8; 16]> = rows
                .iter()
                .map(|(_, v)| <[u8; 16]>::try_from(v.as_slice()).unwrap())
                .collect();
            assert_eq!(holders.len(), 2);
            assert!(holders.contains(posts[0].as_bytes()));
            assert!(holders.contains(posts[1].as_bytes()));
            let again = db
                .content()
                .create(Entity::new("post").field("slug", "s1"))
                .unwrap();
            assert!(db.content().publish(again).is_err());
            // The deleted entity's value is free.
            let freed = db
                .content()
                .create(Entity::new("post").field("slug", "s2"))
                .unwrap();
            let _ = db.content().publish(freed).unwrap();
            // Deleting frees a value and drops its schedule.
            let later = SystemTime::now() + std::time::Duration::from_secs(3_600);
            db.content()
                .schedule(posts[0], Action::Unpublish, later)
                .unwrap();
            assert_eq!(live_keys(&db, &schedule::prefix(space)).len(), 1);
            db.content().delete(posts[0]).unwrap();
            assert!(live_keys(&db, &schedule::prefix(space)).is_empty());
            assert!(db.content().engine().schedules.next().is_none());
        }
        let db = crate::Database::open(&dir).unwrap();
        let s0 = db
            .content()
            .create(Entity::new("post").field("slug", "s0"))
            .unwrap();
        let _ = db.content().publish(s0).unwrap();
        let s1 = db
            .content()
            .create(Entity::new("post").field("slug", "s1"))
            .unwrap();
        assert!(db.content().publish(s1).is_err());
        drop(db);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A store no version from 0.9.23 on has opened has no compaction
    /// record: one holding content that is keyed and under keys counts as
    /// due for both reasons at its first open, and an empty one for none.
    #[test]
    fn test_a_store_with_no_compaction_record_counts_as_due_when_it_holds_content() {
        let dir = std::env::temp_dir().join(format!(
            "nex-db-content-due-unknown-{}-{}",
            std::process::id(),
            id_forge::ulid::Ulid::new()
        ));
        let (full, empty) = (dir.join("full"), dir.join("empty"));
        {
            let db = crate::Database::open(&full).unwrap();
            let rid = db
                .content()
                .create(Entity::new("page").path("/due"))
                .unwrap();
            let _ = db.content().publish(rid).unwrap();
            assert_eq!(db.content().engine().compact_due(), 0);
            drop(crate::Database::open(&empty).unwrap());
        }
        for at in [&full, &empty] {
            let store = Lsm::open(at.join("content").join("store")).unwrap();
            assert_eq!(store.get(store::META_DUE).unwrap(), Some(vec![0]));
            let mut batch = lsm_db::Batch::new();
            batch.delete(store::META_DUE);
            store.write(batch).unwrap();
            store.flush().unwrap();
        }
        let db = crate::Database::open(&full).unwrap();
        assert_eq!(db.content().engine().compact_due(), DUE_KEYED | DUE_SEALED);
        db.compact().unwrap();
        assert_eq!(db.content().engine().compact_due(), 0);
        drop(db);
        let db = crate::Database::open(&empty).unwrap();
        assert_eq!(db.content().engine().compact_due(), 0);
        drop(db);
        let _ = std::fs::remove_dir_all(dir);
    }

    /// A store still holding plaintext from before 0.9.18 keeps the
    /// database closed (0.9.57), even under `reauthenticate`: 0.9.56 seals
    /// it.
    #[test]
    fn test_a_store_holding_plaintext_from_before_0_9_18_keeps_the_database_closed() {
        fn copy(from: &Path, to: &Path) {
            std::fs::create_dir_all(to).unwrap();
            for entry in std::fs::read_dir(from).unwrap() {
                let path = entry.unwrap().path();
                let target = to.join(path.file_name().unwrap());
                if path.is_dir() {
                    copy(&path, &target);
                } else if path.file_name().is_some_and(|name| name == "LOCK") {
                    // The lock file of the process that made the fixture, which
                    // ended long ago. It names that process's id, which a thread
                    // of a runner can have now, and the open in a build without
                    // file locks takes such a file for one in use. A stopped
                    // database opens the same without it.
                } else {
                    let _ = std::fs::copy(&path, &target).unwrap();
                }
            }
        }
        let dir = std::env::temp_dir().join(format!(
            "nex-db-content-due-early-{}-{}",
            std::process::id(),
            id_forge::ulid::Ulid::new()
        ));
        copy(
            &Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/content-0.9.17"),
            &dir,
        );
        // 0.9.57: the store's plaintext keeps the database closed, before
        // and after `reauthenticate`; 0.9.56 seals it.
        for _ in 0..2 {
            match crate::Database::open(&dir) {
                Err(crate::Error::Corrupt { what, .. } | crate::Error::Unreadable { what, .. }) => {
                    assert_eq!(what, PLAINTEXT_STORE);
                }
                other => panic!("opened or another error: {:?}", other.err()),
            }
        }
        match crate::reauthenticate(&dir, crate::Keys::default()) {
            Err(crate::Error::Corrupt { what, .. } | crate::Error::Unreadable { what, .. }) => {
                assert_eq!(what, PLAINTEXT_STORE);
            }
            other => panic!("accepted or another error: {other:?}"),
        }
        let _ = std::fs::remove_dir_all(dir);
    }

    /// Draft route rows a store lacks (one no version from 0.9.24 on has
    /// written to) are built from the heads at open.
    #[test]
    fn test_draft_routes_missing_from_a_store_are_built_at_open() {
        let dir = std::env::temp_dir().join(format!(
            "nex-db-content-drafts-open-{}-{}",
            std::process::id(),
            id_forge::ulid::Ulid::new()
        ));
        let (rid, collection) = {
            let db = crate::Database::open(&dir).unwrap();
            let rid = db.content().create(Entity::new("page").path("/d")).unwrap();
            assert!(
                db.content()
                    .resolve_draft(crate::DEFAULT_SITE, "/d")
                    .unwrap()
                    .is_some()
            );
            (rid, db.content().engine().collection())
        };
        {
            let store = Lsm::open(dir.join("content").join("store")).unwrap();
            let mut batch = lsm_db::Batch::new();
            let mut rows = 0;
            for prefix in [
                drafts::prefix(collection, true),
                drafts::prefix(collection, false),
            ] {
                for (key, _) in store.scan_prefix(&prefix).unwrap() {
                    batch.delete(key);
                    rows += 1;
                }
            }
            assert_eq!(rows, 1);
            batch.delete(META_DRAFTS);
            store.write(batch).unwrap();
            store.flush().unwrap();
        }
        let db = crate::Database::open(&dir).unwrap();
        let route = db
            .content()
            .resolve_draft(crate::DEFAULT_SITE, "/d")
            .unwrap();
        assert_eq!(route.map(|r| r.entity()), Some(rid));
        drop(db);
        let _ = std::fs::remove_dir_all(dir);
    }

    /// Asset hash rows a store lacks (one a version before 0.9.32 wrote
    /// to) are built from the heads at open.
    #[test]
    fn test_asset_hash_rows_missing_from_a_store_are_built_at_open() {
        let dir = std::env::temp_dir().join(format!(
            "nex-db-content-assets-open-{}-{}",
            std::process::id(),
            id_forge::ulid::Ulid::new()
        ));
        let hash = [4; 32];
        let (rid, collection) = {
            let db = crate::Database::open(&dir).unwrap();
            let rid = db
                .content()
                .create(assets::Asset::new("image/png", 3, hash).into())
                .unwrap();
            assert_eq!(db.content().assets_with_hash(&hash).unwrap(), [rid]);
            (rid, db.content().engine().collection())
        };
        {
            let store = Lsm::open(dir.join("content").join("store")).unwrap();
            let mut batch = lsm_db::Batch::new();
            let mut rows = 0;
            for prefix in [
                assets::prefix(collection, true),
                assets::prefix(collection, false),
            ] {
                for (key, _) in store.scan_prefix(&prefix).unwrap() {
                    batch.delete(key);
                    rows += 1;
                }
            }
            assert_eq!(rows, 1);
            batch.delete(META_ASSETS);
            store.write(batch).unwrap();
            store.flush().unwrap();
        }
        let db = crate::Database::open(&dir).unwrap();
        assert_eq!(db.content().assets_with_hash(&hash).unwrap(), [rid]);
        drop(db);
        let _ = std::fs::remove_dir_all(dir);
    }

    /// Path rows a store lacks (one a version before 0.9.27 wrote to) are
    /// added at open for the paths the heads and revisions hold: the page,
    /// the gone path, and the 301 a move left at a published path come
    /// back; a redirect added with `add_redirect` is in neither and is not
    /// listed, and a row no held key opens is dropped.
    #[test]
    fn test_path_rows_missing_from_a_store_are_added_at_open() {
        let dir = std::env::temp_dir().join(format!(
            "nex-db-content-paths-open-{}-{}",
            std::process::id(),
            id_forge::ulid::Ulid::new()
        ));
        let site = crate::DEFAULT_SITE;
        let (rid, gone, collection) = {
            let db = crate::Database::open(&dir).unwrap();
            let content = db.content();
            let rid = content.create(Entity::new("page").path("/a")).unwrap();
            let _ = content.publish(rid).unwrap();
            content.set_path(rid, "/b").unwrap();
            content.add_redirect(site, "/r", rid, 301).unwrap();
            let gone = content.create(Entity::new("page").path("/g")).unwrap();
            let _ = content.publish(gone).unwrap();
            content.trash(gone).unwrap();
            assert_eq!(content.routes(rid).unwrap().len(), 3);
            assert_eq!(content.routes(gone).unwrap().len(), 1);
            (rid, gone, content.engine().collection())
        };
        {
            let store = Lsm::open(dir.join("content").join("store")).unwrap();
            let mut batch = lsm_db::Batch::new();
            let mut rows = 0;
            for prefix in [
                paths::prefix(collection, true),
                paths::prefix(collection, false),
            ] {
                for (key, _) in store.scan_prefix(&prefix).unwrap() {
                    batch.delete(key);
                    rows += 1;
                }
            }
            assert_eq!(rows, 4);
            // A row no held key opens, as a re-key by an older version
            // leaves one: dropped at the open.
            let mut stale = paths::prefix(collection, true);
            stale.extend_from_slice(rid.as_bytes());
            stale.extend_from_slice(&[7; 32]);
            batch.put(&stale, [1; 64]);
            batch.delete(META_PATHS);
            store.write(batch).unwrap();
            store.flush().unwrap();
        }
        let db = crate::Database::open(&dir).unwrap();
        {
            let content = db.content();
            let store = &content.engine().store;
            let mut stale = paths::prefix(collection, true);
            stale.extend_from_slice(rid.as_bytes());
            stale.extend_from_slice(&[7; 32]);
            assert!(store.lsm().get(&stale).unwrap().is_none());
        }
        let listed = |rid| -> Vec<String> {
            db.content()
                .routes(rid)
                .unwrap()
                .into_iter()
                .map(|(s, p, _)| {
                    assert_eq!(s, site);
                    p
                })
                .collect()
        };
        assert_eq!(listed(rid), ["/a", "/b"]);
        assert_eq!(listed(gone), ["/g"]);
        drop(db);
        let _ = std::fs::remove_dir_all(dir);
    }
    /// A release runs only at its scheduled time and only while still
    /// scheduled then: a clock that reads earlier than the time (it went
    /// back) runs nothing, and of two runs racing (the schedule thread
    /// and another), one runs it.
    #[test]
    fn test_a_release_runs_once_and_never_early() {
        let dir = std::env::temp_dir().join(format!(
            "nex-db-release-unit-{}-{}",
            std::process::id(),
            id_forge::ulid::Ulid::new()
        ));
        let db = crate::Database::open(&dir).unwrap();
        db.enable(crate::Feature::Releases).unwrap();
        let rid = db
            .content()
            .create(Entity::new("page").path("/early"))
            .unwrap();
        let id = db.content().create_release("r").unwrap();
        db.content()
            .add_to_release(id, rid, &[Locale::EN], Action::Publish)
            .unwrap();
        let future = SystemTime::now() + std::time::Duration::from_secs(3600);
        db.content().schedule_release(id, future).unwrap();
        let at = releases::ms(future).unwrap();
        let fire = |at: u64| {
            db.commit(|tx| {
                tx.content()
                    .fire_release(id, at, &mut releases::Trace::default())
            })
            .unwrap()
        };
        // Not yet its time: as if the clock had gone back past it.
        assert!(fire(at).is_none());
        // Not its scheduled time.
        assert!(fire(at - 1).is_none());
        assert!(
            db.content()
                .resolve(entity::DEFAULT_SITE, "/early")
                .unwrap()
                .is_none()
        );

        // Due now: this run and the schedule thread's race; one runs it.
        let past = SystemTime::now() - std::time::Duration::from_secs(1);
        db.content().schedule_release(id, past).unwrap();
        let at = releases::ms(past).unwrap();
        let ran = usize::from(fire(at).is_some());
        for _ in 0..200 {
            if matches!(
                db.content().release(id).unwrap().unwrap().state(),
                releases::ReleaseState::Published { .. }
            ) {
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
        assert!(fire(at).is_none(), "a published release runs no more");
        assert!(ran <= 1);
        assert!(
            db.content()
                .resolve(entity::DEFAULT_SITE, "/early")
                .unwrap()
                .is_some()
        );
        drop(db);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
