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

use std::{
    ops::{Bound, RangeBounds},
    sync::{
        Arc, PoisonError, RwLock,
        atomic::{AtomicBool, AtomicU64, Ordering},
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

/// Tags of the rows whose values are sealed: entity heads, revisions,
/// routes (before and under keyed digests), the space's settings, and its
/// types.
const SEALED_TAGS: &[u8] = &[b'e', b'v', b'r', keyed::ROUTE_TAG, b'm', b't'];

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
}

impl Store {
    /// Open the store in `lsm` for collection `collection`, with `keys`.
    ///
    /// # Errors
    ///
    /// [`Error::KeyUnavailable`] when the store records that it is sealed
    /// or keyed and no keys are given; [`Error::Corrupt`] when its mark
    /// does not open.
    pub(crate) fn open(lsm: Lsm, collection: u32, keys: Option<SpaceKeys>) -> Result<Store> {
        let store = Store {
            lsm,
            prefix: collection.to_be_bytes(),
            index: keys.as_ref().map(|k| k.index.clone()),
            keys: RwLock::new(keys.map(Arc::new)),
            sealed: AtomicBool::new(false),
            sealed_from: AtomicU64::new(u64::MAX),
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
        Ok(store)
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
        let mut batch = lsm_db::Batch::new();
        batch.put(META_SEALED, mark);
        crash_point!();
        self.lsm.write(batch)?;
        self.sealed_from.store(from, Ordering::Release);
        self.sealed.store(true, Ordering::Release);
        Ok(())
    }

    /// True when the sealed mark is sealed under the current file key, or
    /// there is none.
    pub(crate) fn mark_is_current(&self) -> bool {
        match (self.lsm.get(META_SEALED), self.keys()) {
            (Ok(None), _) => true,
            (Ok(Some(mark)), Some(keys)) => keys.is_current(&mark),
            _ => false,
        }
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
        let mut out = lsm_db::Batch::new();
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
        self.lsm.write(out)?;
        Ok(())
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
        let mut out = lsm_db::Batch::new();
        let mut count = 0;
        for key in stale {
            let Some(value) = self.lsm.get(&key)? else {
                continue;
            };
            if keys.is_current(&value) {
                continue;
            }
            let plain = if seal::is_sealed(&value) {
                keys.open_value(&key, &value)?
            } else {
                value
            };
            out.put(&key, keys.seal_value(&key, &plain)?);
            count += 1;
        }
        if count > 0 {
            crash_point!();
            self.lsm.write(out)?;
            crash_point!();
        }
        Ok((next, count))
    }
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
            Err(Error::Corrupt { .. })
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
