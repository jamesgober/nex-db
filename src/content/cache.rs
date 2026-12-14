//! Published entries kept decoded, so a read of a page served before takes
//! no store read and no decode.
//!
//! The cache holds entries as the store holds them now (the latest state).
//! A reader uses it only for a key the snapshot overlay does not track, in
//! which case the store's latest state is the one its snapshot sees.
//!
//! Filling races with applies: a reader reads the store, an apply changes
//! the entity, the reader caches what it read. So an apply, after it writes
//! the store and before its commit becomes visible, removes each entity it
//! changed and raises its shard's generation under the shard's lock; a
//! reader caches what it read only if the generation it saw before reading
//! the store is still current.
//!
//! Cost: memory for up to `capacity` bytes of entries (each charged its
//! estimated heap, [`Entry::heap_estimate`]); a read-locked map lookup on
//! every read; on every apply, one write-locked removal per changed entity.
//! The capacity is the space's share of the database's memory budget and
//! changes when spaces are added; an entry larger than a shard's share is
//! read from the store each time.

use std::{
    collections::HashMap,
    sync::{
        PoisonError, RwLock,
        atomic::{AtomicU64, AtomicUsize, Ordering},
    },
};

use super::{entity::Entry, locale::Locale};
use crate::ids::EntityId;

const SHARDS: usize = 64;

/// What a cached entry is charged besides its own heap: its place in the
/// entity's vector and, for the entity's first, the map slot.
const ENTRY_OVERHEAD: usize = std::mem::size_of::<(Locale, Entry, usize)>()
    + std::mem::size_of::<(EntityId, Vec<(Locale, Entry, usize)>)>();

/// A shard's entries by entity, each with the locale asked for and its
/// charge, and the sum of the charges.
#[derive(Default)]
struct Entries {
    map: HashMap<EntityId, Vec<(Locale, Entry, usize)>>,
    bytes: usize,
}

impl Entries {
    fn remove(&mut self, rid: &EntityId) {
        if let Some(entries) = self.map.remove(rid) {
            self.bytes -= entries.iter().map(|(_, _, charge)| charge).sum::<usize>();
        }
    }

    /// Drop entities other than `spare`, any of them (the cache keeps no
    /// use order, so a read writes nothing), until at most `keep` bytes are
    /// left.
    fn trim(&mut self, keep: usize, spare: Option<EntityId>) {
        while self.bytes > keep {
            let Some(rid) = self.map.keys().find(|rid| Some(**rid) != spare).copied() else {
                break;
            };
            self.remove(&rid);
        }
    }
}

/// One shard: its entries; and a generation, raised whenever an entity of
/// the shard changes.
#[derive(Default)]
struct Shard {
    map: RwLock<Entries>,
    generation: AtomicU64,
}

/// Published entries by entity and the locale asked for.
pub(crate) struct EntryCache {
    shards: Box<[Shard]>,
    /// Bytes per shard at most; 0 turns the cache off.
    per_shard: AtomicUsize,
}

impl std::fmt::Debug for EntryCache {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("EntryCache")
            .field("per_shard", &self.per_shard.load(Ordering::Relaxed))
            .finish_non_exhaustive()
    }
}

/// A shard's generation seen before a store read, for [`EntryCache::fill`].
#[derive(Debug, Clone, Copy)]
pub(crate) struct Ticket(u64);

impl EntryCache {
    /// A cache of up to `capacity` bytes (0: none).
    pub(crate) fn new(capacity: usize) -> Self {
        EntryCache {
            shards: (0..SHARDS).map(|_| Shard::default()).collect(),
            per_shard: AtomicUsize::new(capacity / SHARDS),
        }
    }

    /// Hold at most `capacity` bytes from now on, dropping entries now if
    /// it holds more.
    pub(crate) fn set_capacity(&self, capacity: usize) {
        let per_shard = capacity / SHARDS;
        self.per_shard.store(per_shard, Ordering::Relaxed);
        for shard in self.shards.iter() {
            shard
                .map
                .write()
                .unwrap_or_else(PoisonError::into_inner)
                .trim(per_shard, None);
        }
    }

    /// Entities cached now (takes each shard's read lock in turn).
    pub(crate) fn len(&self) -> usize {
        self.shards
            .iter()
            .map(|s| {
                s.map
                    .read()
                    .unwrap_or_else(PoisonError::into_inner)
                    .map
                    .len()
            })
            .sum()
    }

    /// The bytes the cached entries are charged now; never above the
    /// capacity (takes each shard's read lock in turn).
    pub(crate) fn bytes(&self) -> usize {
        self.shards
            .iter()
            .map(|s| s.map.read().unwrap_or_else(PoisonError::into_inner).bytes)
            .sum()
    }

    fn shard(&self, rid: EntityId) -> &Shard {
        // Ids end in random bits.
        &self.shards[usize::from(rid.as_bytes()[15]) % SHARDS]
    }

    /// The cached entry of `rid` asked for in `asked`.
    pub(crate) fn get(&self, rid: EntityId, asked: Locale) -> Option<Entry> {
        self.shard(rid)
            .map
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .map
            .get(&rid)?
            .iter()
            .find(|(l, _, _)| *l == asked)
            .map(|(_, e, _)| e.clone())
    }

    /// Take before reading the store for an entry to cache.
    pub(crate) fn ticket(&self, rid: EntityId) -> Ticket {
        Ticket(self.shard(rid).generation.load(Ordering::Acquire))
    }

    /// Cache `entry`, read after `ticket`, unless `rid`'s shard changed
    /// since.
    pub(crate) fn fill(&self, ticket: Ticket, rid: EntityId, asked: Locale, entry: &Entry) {
        let per_shard = self.per_shard.load(Ordering::Relaxed);
        let charge = ENTRY_OVERHEAD + entry.heap_estimate();
        if charge > per_shard {
            return; // off, or larger than the shard's share
        }
        let shard = self.shard(rid);
        let mut map = shard.map.write().unwrap_or_else(PoisonError::into_inner);
        if shard.generation.load(Ordering::Acquire) != ticket.0 {
            return;
        }
        if map
            .map
            .get(&rid)
            .is_some_and(|entries| entries.iter().any(|(l, _, _)| *l == asked))
        {
            return;
        }
        if map.bytes + charge > per_shard {
            map.trim(per_shard - charge, Some(rid));
            if map.bytes + charge > per_shard {
                return; // this entity's other locales fill the shard
            }
        }
        map.bytes += charge;
        map.map
            .entry(rid)
            .or_default()
            .push((asked, entry.clone(), charge));
    }

    /// Forget `rid`: after an apply wrote its change to the store, before
    /// the commit becomes visible.
    pub(crate) fn forget(&self, rid: EntityId) {
        let shard = self.shard(rid);
        let mut map = shard.map.write().unwrap_or_else(PoisonError::into_inner);
        let _ = shard.generation.fetch_add(1, Ordering::AcqRel);
        map.remove(&rid);
    }

    /// Forget everything: a change to how every entry reads.
    pub(crate) fn clear(&self) {
        for shard in self.shards.iter() {
            let mut map = shard.map.write().unwrap_or_else(PoisonError::into_inner);
            let _ = shard.generation.fetch_add(1, Ordering::AcqRel);
            map.map.clear();
            map.bytes = 0;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::content::entity::Entity;

    fn entry(n: u8) -> (EntityId, Entry) {
        let rid = EntityId::from_bytes([n; 16]);
        let head = Entity::new("page")
            .field("n", i64::from(n))
            .into_head(rid, 1, Locale::EN)
            .unwrap();
        let entry = head.entry(Locale::EN, 1, head.base().draft().clone(), None);
        (rid, entry)
    }

    #[test]
    fn test_a_fill_after_a_change_is_refused() {
        let cache = EntryCache::new(1 << 20);
        let (rid, e) = entry(1);
        let ticket = cache.ticket(rid);
        cache.forget(rid);
        cache.fill(ticket, rid, Locale::EN, &e);
        assert!(cache.get(rid, Locale::EN).is_none());
        let ticket = cache.ticket(rid);
        cache.fill(ticket, rid, Locale::EN, &e);
        assert_eq!(cache.get(rid, Locale::EN), Some(e.clone()));
        assert!(cache.get(rid, Locale::new("fr").unwrap()).is_none());
        cache.forget(rid);
        assert!(cache.get(rid, Locale::EN).is_none());
        let ticket = cache.ticket(rid);
        cache.fill(ticket, rid, Locale::EN, &e);
        cache.clear();
        assert!(cache.get(rid, Locale::EN).is_none());
    }

    #[test]
    fn test_a_full_shard_makes_room_and_zero_is_off() {
        // Room for one entry per shard; ids ending in the same byte share
        // one.
        let (a, ea) = entry(1);
        let (b, eb) = entry(1 + SHARDS as u8);
        let one = ENTRY_OVERHEAD + ea.heap_estimate();
        let cache = EntryCache::new(SHARDS * one);
        cache.fill(cache.ticket(a), a, Locale::EN, &ea);
        assert_eq!(cache.bytes(), one);
        cache.fill(cache.ticket(b), b, Locale::EN, &eb);
        assert!(cache.get(a, Locale::EN).is_none());
        assert!(cache.get(b, Locale::EN).is_some());
        assert_eq!((cache.len(), cache.bytes()), (1, one));
        cache.forget(b);
        assert_eq!((cache.len(), cache.bytes()), (0, 0));
        let off = EntryCache::new(0);
        off.fill(off.ticket(a), a, Locale::EN, &ea);
        assert!(off.get(a, Locale::EN).is_none());
    }

    /// The bytes stay within the capacity as it is lowered, and an entry
    /// larger than a shard's share is not cached.
    #[test]
    fn test_the_cache_stays_within_its_bytes() {
        let cache = EntryCache::new(1 << 20);
        for n in 0..=255u8 {
            let (rid, e) = entry(n);
            cache.fill(cache.ticket(rid), rid, Locale::EN, &e);
            cache.fill(cache.ticket(rid), rid, Locale::new("fr").unwrap(), &e);
            assert!(cache.bytes() <= 1 << 20);
        }
        assert_eq!(cache.len(), 256);
        cache.set_capacity(8 * 1024);
        assert!(cache.bytes() <= 8 * 1024, "{}", cache.bytes());
        assert!(cache.len() < 256);

        let rid = EntityId::from_bytes([9; 16]);
        let head = Entity::new("page")
            .field("body", "x".repeat(64 * 1024))
            .into_head(rid, 1, Locale::EN)
            .unwrap();
        let big = head.entry(Locale::EN, 1, head.base().draft().clone(), None);
        assert!(big.heap_estimate() > 64 * 1024);
        cache.set_capacity(1 << 20);
        cache.fill(cache.ticket(rid), rid, Locale::EN, &big);
        assert!(
            cache.get(rid, Locale::EN).is_none(),
            "larger than 16 KiB a shard"
        );
    }
}
