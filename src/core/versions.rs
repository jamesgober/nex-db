//! Versions kept for running snapshots.
//!
//! An engine's store holds only the latest state. A read at an older
//! snapshot (`db.read`) needs the value a key had then, so each engine keeps,
//! in memory, every version of each key written since the oldest running
//! snapshot, together with the value the key had before the first of them.
//! A read at snapshot `S` takes the newest version at or below `S` when the
//! key is tracked, and the store otherwise.
//!
//! Correctness rests on one rule: a key leaves the overlay only when its
//! newest version is at or below the watermark (the oldest running
//! snapshot), so for every running snapshot the store holds the version it
//! must see. Snapshots older than the age limit are left out of the
//! watermark and their reads fail, so a forgotten reader cannot hold memory.
//!
//! Cost: one store read per written key in `apply` (for the value before),
//! and memory for the keys written while a snapshot runs. Pruned after every
//! commit, so without running snapshots the overlay stays empty, and a read
//! then takes no lock: it sees a count of zero and goes to the store.
//!
//! A read that is not a registered snapshot (a plain `get`) can hold a
//! sequence number older than the watermark, so older than every version a
//! key keeps. It gets the oldest kept version, the
//! newest one at or below the watermark, which was visible when the
//! watermark was taken. Reading the store instead would be wrong: the
//! store may already hold a commit that is applied but not yet visible,
//! and the reader's next read, at the visible sequence number, would then
//! find the key tracked and go back to an older version.
//!
//! A reader reads the store first and asks the overlay second. An apply
//! records a key here before it writes the store, so a reader that saw the
//! store's new value finds the key tracked and takes its version instead;
//! asking first would leave a window where the key is not tracked yet but
//! the store already holds a value the snapshot must not see.

// A build with no engine feature keeps no versions outside the tests.
#![cfg_attr(not(any(feature = "auth", feature = "content")), allow(dead_code))]

use std::{
    collections::HashMap,
    sync::{
        Arc, PoisonError, RwLock,
        atomic::{AtomicUsize, Ordering},
    },
};

use super::record::Seq;
use crate::error::Result;

/// One key's versions, oldest first. The first entry is the value before the
/// key was first written while tracked, at sequence number 0.
type Chain = Vec<(Seq, Option<Arc<[u8]>>)>;

/// What [`Versions::lookup`] found.
#[derive(Debug)]
#[cfg_attr(not(feature = "content"), allow(dead_code))]
pub(crate) enum Lookup {
    /// Not tracked: read the store.
    Untracked,
    /// Tracked: the value at the snapshot (`None`: did not exist), and
    /// whether it is the key's newest version.
    Tracked {
        value: Option<Arc<[u8]>>,
        newest: bool,
    },
}

/// Heap a tracked key costs besides its bytes: the key's `Vec`, the chain's
/// `Vec`, and the hash table slot (estimated).
const KEY_OVERHEAD: usize = 64;
/// Heap a kept version costs besides its value: the chain entry and the
/// value's reference count (estimated).
const VERSION_OVERHEAD: usize = 40;

fn version_bytes(value: Option<&Arc<[u8]>>) -> usize {
    VERSION_OVERHEAD + value.map_or(0, |v| v.len())
}

fn chain_bytes(key: &[u8], chain: &Chain) -> usize {
    KEY_OVERHEAD
        + key.len()
        + chain
            .iter()
            .map(|(_, v)| version_bytes(v.as_ref()))
            .sum::<usize>()
}

/// What a key held just before a write, from [`Versions::record_prior`].
#[derive(Debug)]
pub(crate) struct Prior {
    /// The first write of its commit to a key that held nothing.
    pub(crate) new: bool,
    /// The value before the write, `None` when the key held nothing.
    pub(crate) value: Option<Arc<[u8]>>,
}

/// Recent versions by key.
#[derive(Debug, Default)]
pub(crate) struct Versions {
    keys: RwLock<HashMap<Vec<u8>, Chain>>,
    /// Keys tracked, set under the write lock: zero lets a reader skip the
    /// lock.
    tracked: AtomicUsize,
    /// Heap the kept versions hold: keys and values plus the estimated
    /// overheads above. Changed under the write lock.
    bytes: AtomicUsize,
}

impl Versions {
    pub(crate) fn new() -> Self {
        Self::default()
    }

    /// Record that `key` holds `value` from `seq` on (`None`: removed).
    /// `before` reads the value the store holds now; it is called only when
    /// the key is not tracked yet, and before the store is changed.
    ///
    /// Returns true when this is the first write of `seq` to the key and
    /// the key held no value before it: for a head, a new entity.
    pub(crate) fn record(
        &self,
        key: &[u8],
        seq: Seq,
        value: Option<&[u8]>,
        before: impl FnOnce() -> Result<Option<Vec<u8>>>,
    ) -> Result<bool> {
        Ok(self
            .record_prior(key, seq, value, before)?
            .is_some_and(|prior| prior.new))
    }

    /// [`record`](Self::record), returning what the key held just before
    /// this write: the store's value, or an earlier write of the same
    /// commit. `None` when a later commit is recorded already (a replay):
    /// the write changes nothing a snapshot sees.
    pub(crate) fn record_prior(
        &self,
        key: &[u8],
        seq: Seq,
        value: Option<&[u8]>,
        before: impl FnOnce() -> Result<Option<Vec<u8>>>,
    ) -> Result<Option<Prior>> {
        let mut keys = self.keys.write().unwrap_or_else(PoisonError::into_inner);
        let mut added = 0;
        if !keys.contains_key(key) {
            let old: Option<Arc<[u8]>> = before()?.map(Arc::from);
            added += KEY_OVERHEAD + key.len() + version_bytes(old.as_ref());
            let _ = keys.insert(key.to_vec(), vec![(0, old)]);
        }
        let mut prior = Prior {
            new: false,
            value: None,
        };
        let mut removed = 0;
        if let Some(chain) = keys.get_mut(key) {
            let value: Option<Arc<[u8]>> = value.map(Arc::from);
            match chain.last_mut() {
                // A later commit is recorded already (a replay).
                Some((last, _)) if *last > seq => return Ok(None),
                // A second write to the key in one commit: a snapshot at
                // `seq` sees the last one, as the store will.
                Some((last, held)) if *last == seq => {
                    removed += version_bytes(held.as_ref());
                    added += version_bytes(value.as_ref());
                    prior.value = std::mem::replace(held, value);
                }
                newest => {
                    prior.value = newest.and_then(|(_, held)| held.clone());
                    prior.new = prior.value.is_none();
                    added += version_bytes(value.as_ref());
                    chain.push((seq, value));
                }
            }
        }
        let bytes = self.bytes.load(Ordering::Relaxed);
        self.bytes
            .store((bytes + added).saturating_sub(removed), Ordering::Relaxed);
        self.tracked.store(keys.len(), Ordering::Release);
        Ok(Some(prior))
    }

    /// True when any kept version's value satisfies `f`.
    #[cfg_attr(not(feature = "auth"), allow(dead_code))]
    pub(crate) fn any(&self, f: impl Fn(&[u8]) -> bool) -> bool {
        if self.tracked.load(Ordering::Acquire) == 0 {
            return false;
        }
        self.keys
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .values()
            .flatten()
            .any(|(_, value)| value.as_deref().is_some_and(&f))
    }

    /// True when any key is tracked; false lets a caller skip building a
    /// key to ask with.
    #[cfg_attr(not(feature = "content"), allow(dead_code))]
    pub(crate) fn tracks_any(&self) -> bool {
        self.tracked.load(Ordering::Acquire) != 0
    }

    /// What a snapshot at `at` sees of `key`: whether the key is tracked,
    /// and if so its value then and whether that is its newest version (so
    /// the store's latest state as well).
    #[cfg_attr(not(feature = "content"), allow(dead_code))]
    pub(crate) fn lookup(&self, key: &[u8], at: Seq) -> Lookup {
        if self.tracked.load(Ordering::Acquire) == 0 {
            return Lookup::Untracked;
        }
        let keys = self.keys.read().unwrap_or_else(PoisonError::into_inner);
        let Some(chain) = keys.get(key) else {
            return Lookup::Untracked;
        };
        // A snapshot older than every kept version sees the oldest (see
        // the module notes).
        let i = chain.iter().rposition(|(seq, _)| *seq <= at).unwrap_or(0);
        match chain.get(i) {
            Some((_, value)) => Lookup::Tracked {
                value: value.clone(),
                newest: i + 1 == chain.len(),
            },
            None => Lookup::Untracked,
        }
    }

    /// The value `key` had at snapshot `at`, when the key is tracked:
    /// `Some(None)` means it did not exist then. `None` means not tracked:
    /// read the store.
    #[cfg_attr(not(feature = "auth"), allow(dead_code))]
    pub(crate) fn at(&self, key: &[u8], at: Seq) -> Option<Option<Arc<[u8]>>> {
        if self.tracked.load(Ordering::Acquire) == 0 {
            return None;
        }
        let keys = self.keys.read().unwrap_or_else(PoisonError::into_inner);
        let chain = keys.get(key)?;
        // A snapshot older than every kept version sees the oldest (see
        // the module notes).
        chain
            .iter()
            .rev()
            .find(|(seq, _)| *seq <= at)
            .or_else(|| chain.first())
            .map(|(_, value)| value.clone())
    }

    /// Drop what no running snapshot can read: a key whose newest version is
    /// at or below `watermark` leaves; others keep the newest version at or
    /// below it and everything after.
    pub(crate) fn prune(&self, watermark: Seq) {
        let mut keys = self.keys.write().unwrap_or_else(PoisonError::into_inner);
        let mut bytes = 0;
        keys.retain(|key, chain| {
            if chain.last().is_some_and(|(seq, _)| *seq <= watermark) {
                return false;
            }
            let keep_from = chain
                .iter()
                .rposition(|(seq, _)| *seq <= watermark)
                .unwrap_or(0);
            let _ = chain.drain(..keep_from);
            bytes += chain_bytes(key, chain);
            true
        });
        self.bytes.store(bytes, Ordering::Relaxed);
        self.tracked.store(keys.len(), Ordering::Release);
    }

    /// Keys tracked now.
    pub(crate) fn len(&self) -> usize {
        self.tracked.load(Ordering::Acquire)
    }

    /// Heap the kept versions hold, with estimated overheads.
    pub(crate) fn bytes(&self) -> usize {
        self.bytes.load(Ordering::Relaxed)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn bytes(v: &Option<Option<Arc<[u8]>>>) -> Option<Option<&[u8]>> {
        v.as_ref().map(|inner| inner.as_deref())
    }

    #[test]
    fn test_reads_at_each_snapshot_see_their_version() {
        let versions = Versions::new();
        versions
            .record(b"k", 5, Some(b"five"), || Ok(Some(b"old".to_vec())))
            .unwrap();
        versions
            .record(b"k", 8, None, || panic!("tracked already"))
            .unwrap();
        assert_eq!(bytes(&versions.at(b"k", 4)), Some(Some(&b"old"[..])));
        assert_eq!(bytes(&versions.at(b"k", 5)), Some(Some(&b"five"[..])));
        assert_eq!(bytes(&versions.at(b"k", 7)), Some(Some(&b"five"[..])));
        assert_eq!(bytes(&versions.at(b"k", 8)), Some(None));
        assert_eq!(versions.at(b"other", 8), None);
    }

    #[test]
    fn test_bytes_follow_what_is_kept() {
        let versions = Versions::new();
        let recount = |v: &Versions| {
            let keys = v.keys.read().unwrap();
            keys.iter().map(|(k, c)| chain_bytes(k, c)).sum::<usize>()
        };
        assert!(versions.record(b"k", 2, Some(b"two"), || Ok(None)).unwrap());
        assert!(!versions.record(b"k", 2, Some(b"2"), || Ok(None)).unwrap());
        assert!(!versions.record(b"k", 3, None, || Ok(None)).unwrap());
        assert!(
            versions
                .record(b"k", 4, Some(b"four"), || Ok(None))
                .unwrap()
        );
        assert!(
            !versions
                .record(b"j", 4, Some(b"x"), || Ok(Some(b"old".to_vec())))
                .unwrap()
        );
        assert_eq!(versions.bytes(), recount(&versions));
        assert_eq!(versions.len(), 2);
        versions.prune(3);
        assert_eq!(versions.bytes(), recount(&versions));
        versions.prune(4);
        assert_eq!((versions.len(), versions.bytes()), (0, 0));
    }

    #[test]
    fn test_prune_keeps_what_the_watermark_can_read() {
        let versions = Versions::new();
        versions.record(b"a", 3, Some(b"a3"), || Ok(None)).unwrap();
        versions.record(b"b", 3, Some(b"b3"), || Ok(None)).unwrap();
        versions
            .record(b"b", 6, Some(b"b6"), || unreachable!())
            .unwrap();
        versions.prune(4);
        // `a` ends at 3: the store holds it for every snapshot from 4 on.
        assert_eq!(versions.at(b"a", 4), None);
        // `b` changes at 6: a snapshot at 4 still needs b3.
        assert_eq!(bytes(&versions.at(b"b", 4)), Some(Some(&b"b3"[..])));
        assert_eq!(bytes(&versions.at(b"b", 6)), Some(Some(&b"b6"[..])));
        versions.prune(6);
        assert_eq!(versions.len(), 0);
    }

    #[test]
    fn test_older_than_kept_sees_the_oldest_kept_version_not_the_store() {
        let versions = Versions::new();
        versions
            .record(b"k", 2, Some(b"v2"), || Ok(Some(b"v1".to_vec())))
            .unwrap();
        versions.record(b"k", 3, Some(b"v3"), || Ok(None)).unwrap();
        // The watermark passes 2 while 3 is applied and not yet visible.
        versions.prune(2);
        // A plain read that took its sequence number (1) before.
        assert_eq!(bytes(&versions.at(b"k", 1)), Some(Some(&b"v2"[..])));
        assert!(matches!(
            versions.lookup(b"k", 1),
            Lookup::Tracked { value: Some(v), newest: false } if &*v == b"v2"
        ));
        assert!(matches!(
            versions.lookup(b"k", 3),
            Lookup::Tracked { value: Some(v), newest: true } if &*v == b"v3"
        ));
    }

    #[test]
    fn test_a_second_write_in_one_commit_replaces_the_first() {
        let versions = Versions::new();
        versions.record(b"k", 5, Some(b"x"), || Ok(None)).unwrap();
        versions.record(b"k", 5, Some(b"y"), || Ok(None)).unwrap();
        assert_eq!(bytes(&versions.at(b"k", 5)), Some(Some(&b"y"[..])));
        assert_eq!(bytes(&versions.at(b"k", 4)), Some(None));
        assert!(matches!(
            versions.lookup(b"k", 5),
            Lookup::Tracked { newest: true, .. }
        ));
    }

    #[test]
    fn test_a_replayed_earlier_record_is_ignored() {
        let versions = Versions::new();
        versions
            .record(b"k", 7, Some(b"seven"), || Ok(None))
            .unwrap();
        versions
            .record(b"k", 5, Some(b"five"), || Ok(None))
            .unwrap();
        assert_eq!(bytes(&versions.at(b"k", 7)), Some(Some(&b"seven"[..])));
        assert_eq!(bytes(&versions.at(b"k", 6)), Some(None));
    }
}
