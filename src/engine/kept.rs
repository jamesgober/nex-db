//! What a store's keys held when a backup's dump began.
//!
//! A first backup dumps every store while writes go on (`dev/PLAN.md`
//! D-219). The dump must read each store as it was at one commit, the
//! backup's base, though commits keep changing it. lsm-db has no snapshot
//! a scan could read, so this module keeps one beside the store: from the
//! base on, every write to the store first keeps the value each of its keys
//! held, the first time the key is written; the dump reads a page of the
//! store, then takes the kept value for every key written since, drops the
//! keys created since, and adds back the keys deleted since.
//!
//! Correctness rests on one order: a write keeps a key's value before it
//! changes the store, and the dump reads the store before it looks at what
//! was kept. A page read after a write finds the key kept; a page read
//! before it holds the value from before the write, which is the kept one.
//! A dump starts with writes frozen (no commit applies, no checkpoint runs),
//! and the start waits for any other write in flight ([`Priors::write`]
//! holds a shared lock from its check to the end of its store write), so
//! every write after the start is seen.
//!
//! Cost while a dump runs: one store read per key written for the first
//! time since the base, under one lock per store, and memory for those keys
//! and values, capped for all stores together ([`Kept`]); a dump whose keys
//! pass the cap stops, and the backup takes the store with writes frozen
//! instead. With no dump running, a write reads one atomic flag.

use std::sync::{
    Arc,
    atomic::{AtomicBool, AtomicUsize, Ordering},
};
#[cfg(any(feature = "auth", feature = "content"))]
use std::{
    collections::BTreeMap,
    ops::Bound,
    sync::{Mutex, PoisonError, RwLock},
};

#[cfg(any(feature = "auth", feature = "content"))]
use crate::error::{Error, Result};

#[cfg(any(feature = "auth", feature = "content"))]
/// What one kept key costs besides its key and value bytes: the map entry,
/// the two `Vec`s, and the allocator's overhead (an estimate).
const KEY_OVERHEAD: usize = 96;

/// The memory the dumps of one backup may keep, shared by its stores.
/// Without an engine with stores nothing is kept.
#[derive(Debug)]
#[cfg_attr(not(any(feature = "auth", feature = "content")), allow(dead_code))]
pub(crate) struct Kept {
    bytes: AtomicUsize,
    cap: usize,
    over: AtomicBool,
}

impl Kept {
    /// At most `cap` bytes of kept keys and values over every store.
    pub(crate) fn new(cap: usize) -> Arc<Self> {
        Arc::new(Kept {
            bytes: AtomicUsize::new(0),
            cap,
            over: AtomicBool::new(false),
        })
    }

    /// True once the stores kept more than the cap: the dumps stopped.
    pub(crate) fn over(&self) -> bool {
        self.over.load(Ordering::Acquire)
    }

    /// Bytes kept over every store now.
    #[cfg(all(test, any(feature = "auth", feature = "content")))]
    pub(crate) fn bytes(&self) -> usize {
        self.bytes.load(Ordering::Relaxed)
    }

    /// Tests only: count `n` more bytes kept.
    #[cfg(all(test, feature = "content"))]
    pub(crate) fn add(&self, n: usize) {
        let _ = self.bytes.fetch_add(n, Ordering::Relaxed);
    }

    /// True once the stores keep more than half the cap, or stopped.
    #[cfg_attr(not(any(feature = "auth", feature = "content")), allow(dead_code))]
    pub(crate) fn past_half(&self) -> bool {
        self.over() || self.bytes.load(Ordering::Relaxed) > self.cap / 2
    }
}

/// The error a dump returns once its stores kept more than the cap.
#[cfg(any(feature = "auth", feature = "content"))]
pub(crate) fn over_cap() -> Error {
    Error::invalid(
        "backup",
        "too many writes while the stores were copied: copied again with writes held",
    )
}

#[cfg(any(feature = "auth", feature = "content"))]
/// One dump in progress.
#[derive(Debug)]
struct Dump {
    /// The backup this dump is for.
    token: u64,
    kept: Arc<Kept>,
    /// Keys written since the base, and what each held then (`None`: the
    /// key did not exist).
    keys: BTreeMap<Vec<u8>, Option<Vec<u8>>>,
    /// Bytes this store's keys count in `kept`.
    bytes: usize,
}

#[cfg(any(feature = "auth", feature = "content"))]
/// One store's kept values, for the dump of a backup.
#[derive(Debug, Default)]
pub(crate) struct Priors {
    /// Held shared by each write from its check to the end of its store
    /// write, and exclusively by the start and end of a dump.
    gate: RwLock<()>,
    /// True while a dump runs; read without a lock by every write.
    active: AtomicBool,
    dump: Mutex<Option<Dump>>,
}

#[cfg(any(feature = "auth", feature = "content"))]
impl Priors {
    /// Run `write`, a write of `keys` to `store`, keeping first what each
    /// key held if a dump runs and has not kept it yet.
    ///
    /// # Errors
    ///
    /// A store read's error (nothing is written then), or `write`'s.
    pub(crate) fn write<'k>(
        &self,
        store: &lsm_db::Lsm,
        keys: impl IntoIterator<Item = &'k [u8]>,
        write: impl FnOnce() -> Result<()>,
    ) -> Result<()> {
        let _gate = {
            span!("priors.gate");
            self.gate.read().unwrap_or_else(PoisonError::into_inner)
        };
        if self.active.load(Ordering::Acquire) {
            span!("priors.keep");
            let mut guard = self.dump.lock().unwrap_or_else(PoisonError::into_inner);
            if let Some(dump) = guard.as_mut() {
                if !dump.kept.over() {
                    for key in keys {
                        if dump.keys.contains_key(key) {
                            continue;
                        }
                        let value = store.get(key)?;
                        let cost = KEY_OVERHEAD + key.len() + value.as_ref().map_or(0, Vec::len);
                        let _ = dump.keys.insert(key.to_vec(), value);
                        dump.bytes += cost;
                        let all = dump.kept.bytes.fetch_add(cost, Ordering::AcqRel) + cost;
                        if all > dump.kept.cap {
                            // The dump stops at its next page; free the
                            // memory now.
                            dump.kept.over.store(true, Ordering::Release);
                            dump.keys = BTreeMap::new();
                            let _ = dump.kept.bytes.fetch_sub(dump.bytes, Ordering::AcqRel);
                            dump.bytes = 0;
                            break;
                        }
                    }
                }
            }
        }
        span!("store.write");
        write()
    }

    /// Start a dump for the backup `token`, sharing `kept`. Called with
    /// writes frozen. False when another backup's dump runs.
    pub(crate) fn begin(&self, token: u64, kept: &Arc<Kept>) -> bool {
        let _gate = self.gate.write().unwrap_or_else(PoisonError::into_inner);
        let mut guard = self.dump.lock().unwrap_or_else(PoisonError::into_inner);
        if guard.is_some() {
            return false;
        }
        *guard = Some(Dump {
            token,
            kept: Arc::clone(kept),
            keys: BTreeMap::new(),
            bytes: 0,
        });
        self.active.store(true, Ordering::Release);
        true
    }

    /// True while the dump of the backup `token` runs.
    pub(crate) fn runs(&self, token: u64) -> bool {
        self.dump
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .as_ref()
            .is_some_and(|d| d.token == token)
    }

    /// End the dump of the backup `token`, if it runs, and free what it
    /// kept.
    pub(crate) fn end(&self, token: u64) {
        let _gate = self.gate.write().unwrap_or_else(PoisonError::into_inner);
        let mut guard = self.dump.lock().unwrap_or_else(PoisonError::into_inner);
        if guard.as_ref().is_some_and(|d| d.token == token) {
            if let Some(dump) = guard.take() {
                let _ = dump.kept.bytes.fetch_sub(dump.bytes, Ordering::AcqRel);
            }
            self.active.store(false, Ordering::Release);
        }
    }

    /// A page of the store as read now (`page`, in key order, the keys
    /// after `after` through `through`, or to the end when `through` is
    /// `None`), made into the same keys as the store held at the dump's
    /// base: a key written since takes its kept value, one created since is
    /// left out, and one deleted since is added back.
    ///
    /// # Errors
    ///
    /// [`over_cap`] once the dump stopped, and an invalid-state error when
    /// the dump of `token` does not run.
    pub(crate) fn as_at_base(
        &self,
        token: u64,
        page: Vec<(Vec<u8>, Vec<u8>)>,
        after: Option<&[u8]>,
        through: Option<&[u8]>,
    ) -> Result<Vec<(Vec<u8>, Vec<u8>)>> {
        let guard = self.dump.lock().unwrap_or_else(PoisonError::into_inner);
        let dump = guard
            .as_ref()
            .filter(|d| d.token == token)
            .ok_or_else(|| Error::invalid("backup", "the store's dump ended early"))?;
        if dump.kept.over() {
            return Err(over_cap());
        }
        if dump.keys.is_empty() {
            return Ok(page);
        }
        let low = after.map_or(Bound::Unbounded, Bound::Excluded);
        let high = through.map_or(Bound::Unbounded, Bound::Included);
        // Keys deleted since the base, in this page's range.
        let mut gone = dump
            .keys
            .range::<[u8], _>((low, high))
            .filter_map(|(k, v)| v.as_ref().map(|v| (k, v)))
            .peekable();
        let mut out = Vec::with_capacity(page.len());
        for (key, value) in page {
            while let Some((k, v)) = gone.peek() {
                if k.as_slice() > key.as_slice() {
                    break;
                }
                if k.as_slice() < key.as_slice() {
                    out.push(((*k).clone(), (*v).clone()));
                }
                let _ = gone.next();
            }
            match dump.keys.get(&key) {
                Some(Some(before)) => out.push((key, before.clone())),
                Some(None) => {}
                None => out.push((key, value)),
            }
        }
        out.extend(gone.map(|(k, v)| (k.clone(), v.clone())));
        Ok(out)
    }
}

#[cfg(any(feature = "auth", feature = "content"))]
/// An lsm-db batch that remembers the keys it writes, for [`Priors`].
#[derive(Debug, Default)]
pub(crate) struct NotedBatch {
    batch: lsm_db::Batch,
    /// Each key, as a 4-byte length and the bytes.
    keys: Vec<u8>,
}

#[cfg(any(feature = "auth", feature = "content"))]
impl NotedBatch {
    pub(crate) fn new() -> Self {
        Self::default()
    }

    fn note(&mut self, key: &[u8]) {
        let len = u32::try_from(key.len()).unwrap_or(u32::MAX);
        self.keys.extend_from_slice(&len.to_le_bytes());
        self.keys.extend_from_slice(key);
    }

    pub(crate) fn put(&mut self, key: impl AsRef<[u8]>, value: impl AsRef<[u8]>) {
        self.note(key.as_ref());
        self.batch.put(key, value);
    }

    pub(crate) fn delete(&mut self, key: impl AsRef<[u8]>) {
        self.note(key.as_ref());
        self.batch.delete(key);
    }

    /// True when the batch holds nothing to write.
    #[cfg_attr(not(feature = "auth"), allow(dead_code))]
    pub(crate) fn is_empty(&self) -> bool {
        self.batch.is_empty()
    }

    /// Write the batch to `store`, through `priors`.
    ///
    /// # Errors
    ///
    /// The store's error.
    pub(crate) fn write(self, store: &lsm_db::Lsm, priors: &Priors) -> Result<()> {
        let NotedBatch { batch, keys } = self;
        priors.write(store, Keys(&keys), || Ok(store.write(batch)?))
    }
}

#[cfg(any(feature = "auth", feature = "content"))]
/// The keys of a [`NotedBatch`].
struct Keys<'a>(&'a [u8]);

#[cfg(any(feature = "auth", feature = "content"))]
impl<'a> Iterator for Keys<'a> {
    type Item = &'a [u8];

    fn next(&mut self) -> Option<&'a [u8]> {
        let (len, rest) = self.0.split_first_chunk::<4>()?;
        let len = usize::try_from(u32::from_le_bytes(*len)).ok()?;
        let key = rest.get(..len)?;
        self.0 = &rest[len..];
        Some(key)
    }
}

#[cfg(all(test, any(feature = "auth", feature = "content")))]
mod tests {
    use super::*;

    fn store(name: &str) -> (std::path::PathBuf, lsm_db::Lsm) {
        let dir = std::env::temp_dir().join(format!("nex-db-kept-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let lsm = crate::core::fs::open_store(&dir, lsm_db::LsmConfig::new()).unwrap();
        (dir, lsm)
    }

    fn put(lsm: &lsm_db::Lsm, priors: &Priors, key: &str, value: Option<&str>) {
        let mut batch = NotedBatch::new();
        match value {
            Some(v) => batch.put(key, v),
            None => batch.delete(key),
        }
        batch.write(lsm, priors).unwrap();
    }

    fn page(lsm: &lsm_db::Lsm) -> Vec<(Vec<u8>, Vec<u8>)> {
        lsm.scan(..).unwrap().collect()
    }

    fn strs(pairs: &[(Vec<u8>, Vec<u8>)]) -> Vec<(String, String)> {
        pairs
            .iter()
            .map(|(k, v)| {
                (
                    String::from_utf8(k.clone()).unwrap(),
                    String::from_utf8(v.clone()).unwrap(),
                )
            })
            .collect()
    }

    #[test]
    fn test_a_page_reads_as_the_store_held_it_at_the_start() {
        let (dir, lsm) = store("base");
        let priors = Priors::default();
        for (k, v) in [("b", "1"), ("d", "1"), ("f", "1")] {
            put(&lsm, &priors, k, Some(v));
        }
        let kept = Kept::new(1 << 20);
        assert!(priors.begin(7, &kept));
        assert!(!priors.begin(8, &kept), "one dump at a time");
        put(&lsm, &priors, "a", Some("new")); // created since
        put(&lsm, &priors, "b", Some("2")); // changed since
        put(&lsm, &priors, "b", Some("3")); // and again
        put(&lsm, &priors, "d", None); // deleted since
        put(&lsm, &priors, "g", Some("x")); // created since
        put(&lsm, &priors, "g", None); // and deleted
        let whole = priors.as_at_base(7, page(&lsm), None, None).unwrap();
        assert_eq!(
            strs(&whole),
            [("b", "1"), ("d", "1"), ("f", "1")].map(|(k, v)| (k.to_owned(), v.to_owned()))
        );
        // A page through "c" adds back nothing after it.
        let part: Vec<_> = page(&lsm).into_iter().take(2).collect(); // a, b
        let first = priors
            .as_at_base(7, part, None, Some(b"b".as_slice()))
            .unwrap();
        assert_eq!(strs(&first), [("b".to_owned(), "1".to_owned())]);
        let rest: Vec<_> = page(&lsm).into_iter().skip(2).collect(); // f
        let second = priors
            .as_at_base(7, rest, Some(b"b".as_slice()), None)
            .unwrap();
        assert_eq!(
            strs(&second),
            [("d", "1"), ("f", "1")].map(|(k, v)| (k.to_owned(), v.to_owned()))
        );
        assert!(kept.bytes() > 0);
        priors.end(8); // another backup's end changes nothing
        assert!(priors.runs(7));
        priors.end(7);
        assert!(!priors.runs(7));
        assert_eq!(kept.bytes(), 0);
        put(&lsm, &priors, "z", Some("after"));
        drop(lsm);
        let _ = std::fs::remove_dir_all(dir);
    }

    /// Keys deleted since the base that sort after a page's last key are
    /// added back to the page that ends the range, and only to it.
    #[test]
    fn test_keys_deleted_past_a_pages_end_are_added_back() {
        let (dir, lsm) = store("tail");
        let priors = Priors::default();
        for (k, v) in [("a", "1"), ("b", "1"), ("c", "1"), ("d", "1")] {
            put(&lsm, &priors, k, Some(v));
        }
        let kept = Kept::new(1 << 20);
        assert!(priors.begin(3, &kept));
        put(&lsm, &priors, "c", None);
        put(&lsm, &priors, "d", None);
        let all = [("a", "1"), ("b", "1"), ("c", "1"), ("d", "1")]
            .map(|(k, v)| (k.to_owned(), v.to_owned()));
        // One page to the end: a, b read, c and d added back after them.
        let whole = priors.as_at_base(3, page(&lsm), None, None).unwrap();
        assert_eq!(strs(&whole), all);
        // A page through "c" adds back c, not d; the last page adds d.
        let first = priors
            .as_at_base(3, page(&lsm), None, Some(b"c".as_slice()))
            .unwrap();
        assert_eq!(strs(&first), all[..3]);
        let last = priors
            .as_at_base(3, Vec::new(), Some(b"c".as_slice()), None)
            .unwrap();
        assert_eq!(strs(&last), all[3..]);
        priors.end(3);
        drop(lsm);
        let _ = std::fs::remove_dir_all(dir);
    }

    /// A dump's start waits for a write already past its check: once it
    /// returns, that write is in the store, so a page read later holds it
    /// as the base held it, and nothing kept says otherwise.
    #[test]
    fn test_a_dump_start_waits_for_a_write_in_flight() {
        use std::sync::{atomic::AtomicBool, mpsc};
        let (dir, lsm) = store("flight");
        let priors = Priors::default();
        put(&lsm, &priors, "a", Some("1"));
        let written = AtomicBool::new(false);
        std::thread::scope(|scope| {
            let (inside, entered) = mpsc::channel::<()>();
            let (lsm, priors, written) = (&lsm, &priors, &written);
            let _ = scope.spawn(move || {
                let mut batch = lsm_db::Batch::new();
                batch.put("a", "2");
                priors
                    .write(lsm, [b"a".as_slice()], || {
                        inside.send(()).unwrap();
                        std::thread::sleep(std::time::Duration::from_millis(200));
                        lsm.write(batch)?;
                        written.store(true, Ordering::Release);
                        Ok(())
                    })
                    .unwrap();
            });
            entered.recv().unwrap();
            let kept = Kept::new(1 << 20);
            assert!(priors.begin(5, &kept));
            assert!(
                written.load(Ordering::Acquire),
                "the dump started before a write in flight ended"
            );
        });
        let base = priors.as_at_base(5, page(&lsm), None, None).unwrap();
        assert_eq!(strs(&base), [("a".to_owned(), "2".to_owned())]);
        priors.end(5);
        drop(lsm);
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn test_a_dump_past_its_cap_stops() {
        let (dir, lsm) = store("cap");
        let priors = Priors::default();
        let kept = Kept::new(KEY_OVERHEAD * 3);
        assert!(priors.begin(1, &kept));
        for i in 0..10 {
            put(&lsm, &priors, &format!("k{i}"), Some("v"));
        }
        assert!(kept.over());
        assert_eq!(kept.bytes(), 0, "freed when it stopped");
        assert!(priors.as_at_base(1, page(&lsm), None, None).is_err());
        priors.end(1);
        drop(lsm);
        let _ = std::fs::remove_dir_all(dir);
    }
}
