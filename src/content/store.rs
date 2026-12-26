//! A space's store, with the values that hold content sealed.
//!
//! Entity heads (`e`), revisions (`v`), routes (`r`), the space's settings
//! (`m`), and its types (`t`) are sealed on write and opened on read. The
//! other rows (listing, tree, schedule, unique-value, and reference rows)
//! hold ids or flags in their values and are written as they are; their
//! keys, like every key, stay readable.
//!
//! Route, unique value, and listing rows are stored under keyed digests of
//! their names (`content::keyed`) when the store has an index key; a store
//! written before then is moved to them at open, and [`META_KEYED`] records
//! it.
//!
//! A store written before content was sealed holds plaintext values until
//! a pass seals them again ([`Store::reseal`]). Once a pass finds none left
//! and the log holds no plaintext section above the store's mark, the store
//! records it ([`META_SEALED`], itself sealed), and from then on a
//! plaintext value where a sealed one belongs is damage.
//!
//! Both conversions leave the old rows and values in the store's older
//! files until a compaction merges them away. [`META_DUE`] records that a
//! compaction is due for either reason, from the first write that converts
//! something until a compaction after the conversion is done.

use std::{
    ops::{Bound, RangeBounds},
    sync::{
        Arc, PoisonError, RwLock,
        atomic::{AtomicBool, AtomicU8, AtomicU64, Ordering},
    },
};

use lsm_db::Lsm;

use super::{
    keyed::{self, IndexKey},
    seal::{self, SpaceKeys},
};
use crate::{
    core::record::Seq,
    error::{Error, Result},
};

/// Key of the store's sealed mark: the sequence number from which every
/// content section in the log is sealed, sealed under the file key.
pub(crate) const META_SEALED: &[u8] = b"\0meta/sealed";

/// Key of the store's keyed mark: present once every route, unique value,
/// and listing row is stored under keyed digests. Its value is the format,
/// 1.
pub(crate) const META_KEYED: &[u8] = b"\0meta/keyed";

/// Key of the store's compaction record: one byte, [`DUE_KEYED`] and
/// [`DUE_SEALED`] for the conversions whose old rows or values may still be
/// in the store's files. Absent in a store no version from 0.9.23 on has
/// opened.
pub(crate) const META_DUE: &[u8] = b"\0meta/due";

/// Rows were moved to keyed digests, or dropped under their names.
pub(crate) const DUE_KEYED: u8 = 1;

/// Plaintext values were sealed, or the store still holds some.
pub(crate) const DUE_SEALED: u8 = 2;

/// Tags of the rows whose values are sealed: entity heads, revisions,
/// routes (before and under keyed digests), the space's settings, its
/// types, and release heads (0.9.30, which hold the release's name).
const SEALED_TAGS: &[u8] = &[
    b'e',
    b'v',
    b'r',
    keyed::ROUTE_TAG,
    b'm',
    b't',
    super::paths::KEYED_TAG,
    super::paths::PLAIN_TAG,
    super::releases::HEAD_TAG,
];

/// Values a pass reads and seals again at a time, under the write lock.
pub(crate) const RESEAL_BATCH: usize = 256;

/// Writes for the store, gathered and sealed as one batch.
#[derive(Default)]
pub(crate) struct Batch {
    ops: Vec<(Vec<u8>, Option<Vec<u8>>)>,
}

impl Batch {
    pub(crate) fn new() -> Batch {
        Batch::default()
    }

    pub(crate) fn put(&mut self, key: impl AsRef<[u8]>, value: impl AsRef<[u8]>) {
        self.ops
            .push((key.as_ref().to_vec(), Some(value.as_ref().to_vec())));
    }

    pub(crate) fn delete(&mut self, key: impl AsRef<[u8]>) {
        self.ops.push((key.as_ref().to_vec(), None));
    }

    pub(crate) fn len(&self) -> usize {
        self.ops.len()
    }
}

/// Pairs a scan returned, values opened.
pub(crate) type Pairs = std::vec::IntoIter<(Vec<u8>, Vec<u8>)>;

/// A space's store and its keys.
pub(crate) struct Store {
    lsm: Lsm,
    /// The id the space's keys start with.
    prefix: [u8; 4],
    /// The space's keys; `None` when this process holds no root key (split
    /// auth), and the store is then written in plaintext.
    keys: RwLock<Option<Arc<SpaceKeys>>>,
    /// The space's index key, the same in every key generation: `None`
    /// when this process holds no keys, and the store's keys are then
    /// written in plaintext.
    index: Option<Arc<IndexKey>>,
    /// True once the store records that it holds no plaintext.
    sealed: AtomicBool,
    /// The sequence number from which every content section is sealed:
    /// `u64::MAX` until the store is sealed.
    sealed_from: AtomicU64,
    /// Sealed in memory only: the mark is written at the next checkpoint
    /// ([`note_sealed`](Self::note_sealed)).
    mark_due: AtomicBool,
    /// The compaction record as last written ([`META_DUE`]).
    due: AtomicU8,
    /// True once a read in this process found a plaintext value where the
    /// store seals one.
    plain_read: AtomicBool,
    /// What the store's keys held when a backup's dump began, while one
    /// runs: every write here goes through it.
    priors: crate::engine::Priors,
}

impl Store {
    /// Open the store in `lsm` for collection `collection`, with `keys`.
    ///
    /// # Errors
    ///
    /// [`Error::KeyUnavailable`] when the store records that it is sealed
    /// or keyed and no keys are given; [`Error::Unreadable`] when its mark
    /// does not open.
    pub(crate) fn open(lsm: Lsm, collection: u32, keys: Option<SpaceKeys>) -> Result<Store> {
        let store = Store {
            lsm,
            prefix: collection.to_be_bytes(),
            index: keys.as_ref().map(|k| k.index.clone()),
            keys: RwLock::new(keys.map(Arc::new)),
            sealed: AtomicBool::new(false),
            sealed_from: AtomicU64::new(u64::MAX),
            mark_due: AtomicBool::new(false),
            due: AtomicU8::new(0),
            plain_read: AtomicBool::new(false),
            priors: crate::engine::Priors::default(),
        };
        if let Some(mark) = store.lsm.get(META_SEALED)? {
            let keys = store.keys().ok_or(Error::KeyUnavailable)?;
            let plain = keys.open_value(META_SEALED, &mark)?;
            let from = u64::from_le_bytes(
                plain
                    .as_slice()
                    .try_into()
                    .map_err(|_| Error::corrupt("the content store's sealed mark", 0))?,
            );
            store.sealed.store(true, Ordering::Release);
            store.sealed_from.store(from, Ordering::Release);
        }
        if store.index.is_none() && store.lsm.get(META_KEYED)?.is_some() {
            return Err(Error::KeyUnavailable);
        }
        if let Some(due) = store.recorded_due()? {
            store.due.store(due, Ordering::Release);
        }
        Ok(store)
    }

    /// The compaction record as stored, `None` when there is none.
    pub(crate) fn recorded_due(&self) -> Result<Option<u8>> {
        self.lsm
            .get(META_DUE)?
            .map(|value| match value.as_slice() {
                [due] if due & !(DUE_KEYED | DUE_SEALED) == 0 => Ok(*due),
                _ => Err(Error::corrupt("the content store's compaction record", 0)),
            })
            .transpose()
    }

    /// The compaction record: [`DUE_KEYED`] and [`DUE_SEALED`].
    pub(crate) fn due(&self) -> u8 {
        self.due.load(Ordering::Acquire)
    }

    /// Put the compaction record `due` into `batch`; call
    /// [`took_due`](Self::took_due) once the batch is written.
    pub(crate) fn put_due(batch: &mut Batch, due: u8) {
        batch.put(META_DUE, [due]);
    }

    /// The compaction record `due` was written.
    pub(crate) fn took_due(&self, due: u8) {
        self.due.store(due, Ordering::Release);
    }

    /// True once a read in this process found a plaintext value where the
    /// store seals one.
    pub(crate) fn read_plaintext(&self) -> bool {
        self.plain_read.load(Ordering::Acquire)
    }

    /// The space's index key, when this process holds the space's keys.
    pub(crate) fn index(&self) -> Option<&IndexKey> {
        self.index.as_deref()
    }

    /// True when the store records that its rows are under keyed digests.
    pub(crate) fn is_keyed(&self) -> Result<bool> {
        Ok(self.lsm.get(META_KEYED)?.is_some())
    }

    /// The store under its keys.
    pub(crate) fn lsm(&self) -> &Lsm {
        &self.lsm
    }

    /// What the store's keys held when a backup's dump began.
    pub(crate) fn priors(&self) -> &crate::engine::Priors {
        &self.priors
    }

    /// The space's keys, when this process holds them.
    pub(crate) fn keys(&self) -> Option<Arc<SpaceKeys>> {
        self.keys
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    /// Take new keys (a re-key, or the previous generation retired).
    pub(crate) fn set_keys(&self, keys: SpaceKeys) {
        *self.keys.write().unwrap_or_else(PoisonError::into_inner) = Some(Arc::new(keys));
    }

    /// True once the store holds no plaintext value.
    pub(crate) fn is_sealed(&self) -> bool {
        self.sealed.load(Ordering::Acquire)
    }

    /// The sequence number from which every content section is sealed, once
    /// the store is.
    pub(crate) fn sealed_from(&self) -> Option<Seq> {
        self.is_sealed()
            .then(|| self.sealed_from.load(Ordering::Acquire))
    }

    /// Record that the store holds no plaintext value and that the log
    /// holds no plaintext content section from `from` on. Written to the
    /// store here; durable at its next flush.
    pub(crate) fn mark_sealed(&self, from: Seq) -> Result<()> {
        let keys = self.keys().ok_or(Error::KeyUnavailable)?;
        let mark = keys.seal_value(META_SEALED, &from.to_le_bytes())?;
        let mut batch = crate::engine::NotedBatch::new();
        batch.put(META_SEALED, mark);
        crash_point!();
        batch.write(&self.lsm, &self.priors)?;
        self.sealed_from.store(from, Ordering::Release);
        self.sealed.store(true, Ordering::Release);
        self.mark_due.store(false, Ordering::Release);
        Ok(())
    }

    /// As [`mark_sealed`](Self::mark_sealed), in memory: the store refuses
    /// plaintext from `from` on at once, and the mark is written by the
    /// next checkpoint, so an open that fails leaves the files as they
    /// were.
    pub(crate) fn note_sealed(&self, from: Seq) {
        self.sealed_from.store(from, Ordering::Release);
        self.sealed.store(true, Ordering::Release);
        self.mark_due.store(true, Ordering::Release);
    }

    /// As [`note_sealed`](Self::note_sealed), without writing the mark: a
    /// re-key's pass has not sealed every value under the current key yet,
    /// and a mark under it would say it had. The pass writes it once a
    /// whole round finds nothing left to seal.
    pub(crate) fn hold_sealed(&self, from: Seq) {
        self.sealed_from.store(from, Ordering::Release);
        self.sealed.store(true, Ordering::Release);
    }

    /// True when a sealed value of the store is under a key other than the
    /// current file key: a count over every value, read from the store.
    pub(crate) fn holds_under_previous(&self) -> Result<bool> {
        let Some(keys) = self.keys() else {
            return Ok(false);
        };
        for (key, value) in self.lsm.scan_prefix(&self.prefix)? {
            if self.holds_sealed(&key) && seal::is_sealed(&value) && !keys.is_current(&value) {
                return Ok(true);
            }
        }
        Ok(false)
    }

    /// True while the mark [`note_sealed`](Self::note_sealed) noted is not
    /// written yet.
    pub(crate) fn mark_due(&self) -> bool {
        self.mark_due.load(Ordering::Acquire)
    }

    /// True when the sealed mark is sealed under the current file key. A
    /// missing mark never says the pass is done.
    pub(crate) fn mark_is_current(&self) -> bool {
        match (self.lsm.get(META_SEALED), self.keys()) {
            (Ok(Some(mark)), Some(keys)) => keys.is_current(&mark),
            _ => false,
        }
    }

    /// True when the store holds a value it seals in plaintext.
    pub(crate) fn holds_plaintext(&self) -> Result<bool> {
        for (key, value) in self.lsm.scan_prefix(&self.prefix)? {
            if self.holds_sealed(&key) && !seal::is_sealed(&value) {
                return Ok(true);
            }
        }
        Ok(false)
    }

    /// True when the value at `key` is one this store seals.
    fn holds_sealed(&self, key: &[u8]) -> bool {
        key.len() > 4 && key[..4] == self.prefix && SEALED_TAGS.contains(&key[4])
    }

    /// The value at `key` as stored, opened when it is sealed.
    fn open_value(&self, key: &[u8], value: Vec<u8>) -> Result<Vec<u8>> {
        if !self.holds_sealed(key) {
            return Ok(value);
        }
        if seal::is_sealed(&value) {
            return self
                .keys()
                .ok_or(Error::KeyUnavailable)?
                .open_value(key, &value);
        }
        if self.is_sealed() {
            return Err(Error::corrupt("a content value stored in plaintext", 0));
        }
        if !self.plain_read.load(Ordering::Relaxed) {
            self.plain_read.store(true, Ordering::Release);
        }
        Ok(value)
    }

    pub(crate) fn get(&self, key: impl AsRef<[u8]>) -> Result<Option<Vec<u8>>> {
        let key = key.as_ref();
        match self.lsm.get(key)? {
            Some(value) => self.open_value(key, value).map(Some),
            None => Ok(None),
        }
    }

    /// Write `batch`, sealing the values that hold content.
    pub(crate) fn write(&self, batch: Batch) -> Result<()> {
        let keys = self.keys();
        let mut out = crate::engine::NotedBatch::new();
        for (key, value) in batch.ops {
            match value {
                Some(value) => match &keys {
                    Some(keys) if self.holds_sealed(&key) => {
                        let sealed = keys.seal_value(&key, &value)?;
                        out.put(&key, sealed);
                    }
                    _ => out.put(&key, value),
                },
                None => out.delete(&key),
            }
        }
        out.write(&self.lsm, &self.priors)
    }

    fn opened(&self, pairs: lsm_db::Scan) -> Result<Pairs> {
        pairs
            .map(|(key, value)| self.open_value(&key, value).map(|value| (key, value)))
            .collect::<Result<Vec<_>>>()
            .map(Vec::into_iter)
    }

    pub(crate) fn scan_limit<R>(&self, range: R, limit: usize) -> Result<Pairs>
    where
        R: RangeBounds<Vec<u8>>,
    {
        self.opened(self.lsm.scan_limit(range, limit)?)
    }

    /// True when `key` holds a value; the value is not read.
    pub(crate) fn contains(&self, key: &[u8]) -> Result<bool> {
        Ok(self.lsm.contains(key)?)
    }

    /// The keys in `range`, in order; their values are not read.
    pub(crate) fn keys_in<R>(&self, range: R) -> Result<lsm_db::ScanKeys>
    where
        R: RangeBounds<Vec<u8>>,
    {
        Ok(self.lsm.scan_keys(range)?)
    }

    /// The first `limit` keys in `range`, in order; their values are not
    /// read.
    pub(crate) fn keys_limit<R>(&self, range: R, limit: usize) -> Result<lsm_db::ScanKeys>
    where
        R: RangeBounds<Vec<u8>>,
    {
        Ok(self.lsm.scan_keys_limit(range, limit)?)
    }

    /// The keys that start with `prefix`, in order; their values are not
    /// read.
    pub(crate) fn keys_prefix(&self, prefix: &[u8]) -> Result<lsm_db::ScanKeys> {
        self.keys_in((Bound::Included(prefix.to_vec()), after_prefix(prefix)))
    }

    pub(crate) fn scan_prefix(&self, prefix: &[u8]) -> Result<Pairs> {
        self.opened(self.lsm.scan_prefix(prefix)?)
    }

    pub(crate) fn flush(&self) -> Result<()> {
        self.lsm.flush()?;
        Ok(())
    }

    /// Seal again, under the current file key, up to [`RESEAL_BATCH`]
    /// values from `from` (a key, inclusive) on: plaintext values and ones
    /// sealed under the previous generation's key. `lock` is held while a
    /// batch is read again and written, so no apply writes between.
    ///
    /// Returns the key to continue from (`None` at the end of the store)
    /// and how many values were sealed again.
    pub(crate) fn reseal<T>(
        &self,
        from: &[u8],
        lock: &std::sync::Mutex<T>,
    ) -> Result<(Option<Vec<u8>>, usize)> {
        let Some(keys) = self.keys() else {
            return Ok((None, 0));
        };
        let page = self.lsm.scan_limit(
            (Bound::Included(from.to_vec()), Bound::Unbounded),
            RESEAL_BATCH,
        )?;
        let mut last = None;
        let mut stale = Vec::new();
        let mut seen = 0;
        for (key, value) in page {
            seen += 1;
            if self.holds_sealed(&key) && !keys.is_current(&value) {
                stale.push(key.clone());
            }
            last = Some(key);
        }
        let next = match last {
            Some(mut key) if seen == RESEAL_BATCH => {
                key.push(0);
                Some(key)
            }
            _ => None,
        };
        if stale.is_empty() {
            return Ok((next, 0));
        }
        let _writing = lock.lock().unwrap_or_else(PoisonError::into_inner);
        // The keys may have changed since the scan (a re-key), and the
        // values with them (an apply): read both again.
        let keys = self.keys().ok_or(Error::KeyUnavailable)?;
        let mut out = crate::engine::NotedBatch::new();
        let mut count = 0;
        let mut plain = false;
        for key in stale {
            let Some(value) = self.lsm.get(&key)? else {
                continue;
            };
            if keys.is_current(&value) {
                continue;
            }
            let value = if seal::is_sealed(&value) {
                keys.open_value(&key, &value)?
            } else if self.is_sealed() {
                // Plaintext in a sealed store was never written by this
                // database: sealing it would make it read as genuine.
                return Err(Error::corrupt("a content value stored in plaintext", 0));
            } else {
                plain = true;
                value
            };
            out.put(&key, keys.seal_value(&key, &value)?);
            count += 1;
        }
        // Sealing plaintext leaves it in the older files: the compaction
        // record says so in the same batch.
        let due = self.due() | DUE_SEALED;
        let record = plain && due != self.due();
        if record {
            out.put(META_DUE, [due]);
        }
        if count > 0 {
            crash_point!();
            out.write(&self.lsm, &self.priors)?;
            if record {
                self.took_due(due);
            }
            crash_point!();
        }
        Ok((next, count))
    }
}

/// The bound just past every key that starts with `prefix`: the prefix
/// with its trailing `0xFF` bytes dropped and its last byte raised by one,
/// or no bound when every byte is `0xFF`.
fn after_prefix(prefix: &[u8]) -> Bound<Vec<u8>> {
    let mut end = prefix.to_vec();
    while let Some(last) = end.pop() {
        if last < u8::MAX {
            end.push(last + 1);
            return Bound::Excluded(end);
        }
    }
    Bound::Unbounded
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::core::keys::{RealmKeys, RootKey};

    fn temp_dir() -> std::path::PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "nex-db-content-store-{}-{}",
            std::process::id(),
            id_forge::ulid::Ulid::new()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn keys(generation: u32, byte: u8) -> SpaceKeys {
        SpaceKeys::of(
            &RealmKeys {
                root: RootKey::from_bytes([byte; 32]),
                generation,
                lasting: None,
                retiring: None,
                id: Default::default(),
            },
            crypt_io::Zeroizing::new([byte; 32]),
        )
    }

    fn key(tag: u8, rest: &[u8]) -> Vec<u8> {
        let mut key = 2u32.to_be_bytes().to_vec();
        key.push(tag);
        key.extend_from_slice(rest);
        key
    }

    #[test]
    fn test_content_values_are_sealed_and_rows_are_not() {
        let dir = temp_dir();
        let store = Store::open(Lsm::open(&dir).unwrap(), 2, Some(keys(0, 7))).unwrap();
        let mut batch = Batch::new();
        batch.put(key(b'e', b"1"), b"head bytes");
        batch.put(key(b'i', b"row"), [1]);
        store.write(batch).unwrap();
        let raw = store.lsm().get(key(b'e', b"1")).unwrap().unwrap();
        assert!(seal::is_sealed(&raw));
        assert!(!raw.windows(10).any(|w| w == b"head bytes"));
        assert_eq!(store.lsm().get(key(b'i', b"row")).unwrap().unwrap(), [1]);
        assert_eq!(store.get(key(b'e', b"1")).unwrap().unwrap(), b"head bytes");
        let all: Vec<_> = store.scan_prefix(&2u32.to_be_bytes()).unwrap().collect();
        assert_eq!(all[0].1, b"head bytes");
        std::fs::remove_dir_all(dir).ok();
    }

    /// The key reads agree with `get` and the scans: live keys are there,
    /// deleted ones are not, an overwritten one comes once, in a sealed
    /// space too (from memory, then from a run after a flush), and a prefix
    /// ending in `0xFF` bytes ends where it should.
    #[test]
    fn test_key_reads_agree_with_values() {
        let dir = temp_dir();
        let store = Store::open(Lsm::open(&dir).unwrap(), 2, Some(keys(0, 7))).unwrap();
        let mut batch = Batch::new();
        for (tag, rest) in [
            (b'e', &b"1"[..]),
            (b'e', b"2"),
            (b'e', b"3"),
            (b'i', b"a\xFF"),
            (b'i', b"a\xFF\xFF"),
            (b'i', b"b"),
            (b'\xFF', b"\xFF"),
        ] {
            batch.put(key(tag, rest), b"first");
        }
        store.write(batch).unwrap();
        let mut batch = Batch::new();
        batch.delete(key(b'e', b"2"));
        batch.put(key(b'e', b"3"), b"second");
        store.write(batch).unwrap();
        for pass in 0..2 {
            for (tag, rest, held) in [
                (b'e', &b"1"[..], true),
                (b'e', b"2", false),
                (b'e', b"3", true),
                (b'e', b"4", false),
                (b'i', b"b", true),
            ] {
                let k = key(tag, rest);
                assert_eq!(store.contains(&k).unwrap(), held, "{pass} {k:?}");
                assert_eq!(store.get(&k).unwrap().is_some(), held, "{pass} {k:?}");
            }
            for prefix in [
                key(b'e', b""),
                key(b'i', b""),
                key(b'i', b"a\xFF"),
                key(b'\xFF', b"\xFF"),
                2u32.to_be_bytes().to_vec(),
            ] {
                let keys: Vec<_> = store.keys_prefix(&prefix).unwrap().collect();
                let pairs: Vec<_> = store
                    .scan_prefix(&prefix)
                    .unwrap()
                    .map(|(k, _)| k)
                    .collect();
                assert_eq!(keys, pairs, "{pass} {prefix:?}");
                assert!(keys.iter().all(|k| k.starts_with(&prefix)));
            }
            assert_eq!(store.keys_prefix(&key(b'e', b"")).unwrap().len(), 2);
            assert_eq!(store.keys_prefix(&key(b'i', b"a\xFF")).unwrap().len(), 2);
            let range = key(b'e', b"")..key(b'i', b"");
            let limited: Vec<_> = store.keys_limit(range.clone(), 1).unwrap().collect();
            assert_eq!(limited, [key(b'e', b"1")]);
            let all: Vec<_> = store.keys_in(range.clone()).unwrap().collect();
            let pairs: Vec<_> = store
                .scan_limit(range, usize::MAX)
                .unwrap()
                .map(|(k, _)| k)
                .collect();
            assert_eq!(all, pairs);
            store.flush().unwrap();
        }
        std::fs::remove_dir_all(dir).ok();
    }

    #[test]
    fn test_a_pass_seals_plaintext_and_then_plaintext_is_damage() {
        let dir = temp_dir();
        let lsm = Lsm::open(&dir).unwrap();
        let mut batch = lsm_db::Batch::new();
        for n in 0..600u32 {
            batch.put(key(b'v', &n.to_be_bytes()), b"plain revision");
        }
        lsm.write(batch).unwrap();
        let store = Store::open(lsm, 2, Some(keys(0, 7))).unwrap();
        assert_eq!(
            store.get(key(b'v', &[0, 0, 0, 5])).unwrap().unwrap(),
            b"plain revision"
        );
        let lock = std::sync::Mutex::new(());
        let (mut from, mut total) = (Some(Vec::new()), 0);
        while let Some(at) = from {
            let (next, count) = store.reseal(&at, &lock).unwrap();
            total += count;
            from = next;
        }
        assert_eq!(total, 600);
        assert_eq!(store.reseal(&[], &lock).unwrap().1, 0);
        store.mark_sealed(9).unwrap();
        let mut batch = lsm_db::Batch::new();
        batch.put(key(b'v', &[0, 0, 0, 5]), b"planted");
        store.lsm().write(batch).unwrap();
        assert!(matches!(
            store.get(key(b'v', &[0, 0, 0, 5])),
            Err(Error::Unreadable { .. })
        ));
        drop(store);
        let lsm = Lsm::open(&dir).unwrap();
        assert!(matches!(
            Store::open(lsm, 2, None),
            Err(Error::KeyUnavailable)
        ));
        let store = Store::open(Lsm::open(&dir).unwrap(), 2, Some(keys(0, 7))).unwrap();
        assert_eq!(store.sealed_from(), Some(9));
        std::fs::remove_dir_all(dir).ok();
    }

    #[test]
    fn test_a_pass_never_seals_plaintext_found_in_a_sealed_store() {
        let dir = temp_dir();
        let store = Store::open(Lsm::open(&dir).unwrap(), 2, Some(keys(0, 7))).unwrap();
        let mut batch = Batch::new();
        batch.put(key(b'v', &[0, 0, 0, 5]), b"real revision");
        store.write(batch).unwrap();
        store.mark_sealed(9).unwrap();
        // Written into the files by someone without the key.
        let mut batch = lsm_db::Batch::new();
        batch.put(key(b'v', &[0, 0, 0, 6]), b"planted");
        store.lsm().write(batch).unwrap();
        assert!(store.get(key(b'v', &[0, 0, 0, 6])).is_err());
        let lock = std::sync::Mutex::new(());
        assert!(store.reseal(&[], &lock).is_err_and(|e| e.is_corrupt()));
        // Left as found, never sealed into a value that reads as genuine.
        let raw = store.lsm().get(key(b'v', &[0, 0, 0, 6])).unwrap().unwrap();
        assert_eq!(raw, b"planted");
        assert!(store.get(key(b'v', &[0, 0, 0, 6])).is_err());
        drop(store);
        std::fs::remove_dir_all(dir).ok();
    }

    #[test]
    fn test_a_pass_seals_values_of_the_previous_generation_again() {
        let dir = temp_dir();
        let old = keys(0, 7);
        let store = Store::open(Lsm::open(&dir).unwrap(), 2, Some(old.clone())).unwrap();
        let mut batch = Batch::new();
        batch.put(key(b'r', b"/a"), b"route");
        store.write(batch).unwrap();
        let mut new = keys(1, 9);
        new.retiring = Some(old.to_retire());
        store.set_keys(new.clone());
        assert_eq!(store.get(key(b'r', b"/a")).unwrap().unwrap(), b"route");
        let lock = std::sync::Mutex::new(());
        assert_eq!(store.reseal(&[], &lock).unwrap(), (None, 1));
        store.set_keys(new.retired());
        assert_eq!(store.get(key(b'r', b"/a")).unwrap().unwrap(), b"route");
        std::fs::remove_dir_all(dir).ok();
    }
}

/// Power cuts on the simulated disk (`RUSTFLAGS="--cfg outage"`), with a
/// content store opened as a database with `Feature::ValueFiles` opens it:
/// sealed values of 8 KiB and more in value files, secure deletion on.
#[cfg(all(test, outage))]
mod power_cut {
    use std::{
        collections::BTreeMap,
        path::Path,
        sync::atomic::{AtomicUsize, Ordering},
    };

    use super::*;
    use crate::core::keys::{RealmKeys, RootKey};

    type State = BTreeMap<Vec<u8>, Vec<u8>>;

    fn keys() -> SpaceKeys {
        SpaceKeys::of(
            &RealmKeys {
                root: RootKey::from_bytes([7; 32]),
                generation: 0,
                lasting: None,
                retiring: None,
                id: Default::default(),
            },
            crypt_io::Zeroizing::new([7; 32]),
        )
    }

    fn key(tag: u8, rest: &[u8]) -> Vec<u8> {
        let mut key = 2u32.to_be_bytes().to_vec();
        key.push(tag);
        key.extend_from_slice(rest);
        key
    }

    /// `len` bytes that differ between tags and along the value.
    fn value(tag: u8, len: usize) -> Vec<u8> {
        (0..len)
            .map(|i| tag.wrapping_add(u8::try_from(i / 64 % 251).unwrap()))
            .collect()
    }

    fn open(dir: &Path) -> Result<Store> {
        let budget = crate::budget::Budget::new(crate::budget::DEFAULT_BUDGET);
        let config = budget.content_config(budget.shares(2, 1), true);
        Store::open(Lsm::open_with(dir, config)?, 2, Some(keys()))
    }

    /// The writes, each followed by a flush: what the store holds before
    /// any and after each.
    fn writes() -> Vec<Batch> {
        let mut first = Batch::new();
        first.put(key(b'v', b"1"), value(1, 20 * 1024));
        first.put(key(b'v', b"2"), value(2, 20 * 1024));
        first.put(key(b'i', b"row"), [1]);
        let mut second = Batch::new();
        second.put(key(b'v', b"1"), value(3, 12 * 1024));
        second.delete(key(b'v', b"2"));
        vec![first, second]
    }

    fn states() -> Vec<State> {
        let mut out = vec![State::new()];
        for batch in writes() {
            let mut next = out[out.len() - 1].clone();
            for (key, value) in batch.ops {
                match value {
                    Some(value) => drop(next.insert(key, value)),
                    None => drop(next.remove(&key)),
                }
            }
            out.push(next);
        }
        out
    }

    fn contents(store: &Store) -> std::result::Result<State, String> {
        let mut out = State::new();
        for k in [key(b'v', b"1"), key(b'v', b"2"), key(b'i', b"row")] {
            let got = store.get(&k).map_err(|e| format!("get: {e}"))?;
            if store.contains(&k).map_err(|e| format!("contains: {e}"))? != got.is_some() {
                return Err(format!("contains and get disagree on {k:?}"));
            }
            if let Some(v) = got {
                let _ = out.insert(k, v);
            }
        }
        Ok(out)
    }

    /// A value file the manifest does not name: the state between a value
    /// file's write and the manifest that takes it in.
    fn value_file_ahead_of_manifest(dir: &Path) -> bool {
        let Ok(entries) = outage::fs::read_dir(dir) else {
            return false;
        };
        let manifest = outage::fs::read_to_string(dir.join("MANIFEST")).unwrap_or_default();
        entries.filter_map(std::result::Result::ok).any(|e| {
            let name = e.file_name().to_string_lossy().into_owned();
            name.starts_with("val-") && name.ends_with(".vlog") && !manifest.contains(&name)
        })
    }

    /// Every state a power cut can leave, through writes, flushes, a full
    /// compaction and a close: the store opens, holds what the last
    /// acknowledged flush covered (or what a later write left), opens every
    /// sealed value, and does it again after a compaction. The cut between
    /// a value file's write and the manifest that names it is among them.
    #[test]
    fn test_value_files_survive_a_power_cut_at_every_point() {
        let states = states();
        let ahead = AtomicUsize::new(0);
        let model = if cfg!(windows) {
            outage::Model::ordered()
        } else {
            outage::Model::strict()
        };
        let err = |e: Error| std::io::Error::other(e.to_string());
        let report = outage::Outage::new()
            .model(model)
            .run(
                |root, acks| {
                    acks.push(0usize);
                    let store = open(&root.join("db")).map_err(err)?;
                    for (n, batch) in writes().into_iter().enumerate() {
                        store.write(batch).map_err(err)?;
                        store.flush().map_err(err)?;
                        acks.push(n + 1);
                    }
                    store.lsm().compact().map_err(|e| err(e.into()))?;
                    assert!(store.lsm().value_space().files() > 0);
                    drop(store);
                    std::io::Result::Ok(())
                },
                |root, acked: &[usize]| {
                    let dir = root.join("db");
                    if value_file_ahead_of_manifest(&dir) {
                        let _ = ahead.fetch_add(1, Ordering::Relaxed);
                    }
                    let acked = acked.last().copied().unwrap_or(0);
                    let store = match open(&dir) {
                        Ok(store) => store,
                        Err(e) => return Err(format!("{acked} flushes acknowledged; open: {e}")),
                    };
                    for when in ["after the open", "after a compaction"] {
                        let found = contents(&store)?;
                        if !states[acked..].contains(&found) {
                            return Err(format!(
                                "{when}: {acked} flushes acknowledged, found {} keys",
                                found.len()
                            ));
                        }
                        store.lsm().compact().map_err(|e| format!("compact: {e}"))?;
                    }
                    Ok(())
                },
            )
            .unwrap_or_else(|e| panic!("{e}"));
        assert!(report.states_checked > 0);
        assert!(
            ahead.load(Ordering::Relaxed) > 0,
            "no cut fell between a value file and its manifest"
        );
        println!(
            "{} power-cut states; {} checks found a value file the manifest did not name yet",
            report.states_checked,
            ahead.load(Ordering::Relaxed)
        );
    }
}
