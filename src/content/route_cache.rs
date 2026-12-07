//! Routes kept decoded, so a path resolved before takes no store read.
//!
//! The store holds every route; this cache holds at most `capacity` bytes
//! of them (each route charged its path, its site, and a fixed allowance
//! for its slot), as the store holds them now (the latest state). A reader uses a
//! cached route only for a path the snapshot overlay does not track;
//! otherwise the overlay answers (see `ContentEngine::route_at`).
//!
//! Filling races with applies as the entry cache's does: a reader reads the
//! store, an apply changes the route, the reader caches what it read. So an
//! apply, after it writes the store and before its commit becomes visible,
//! removes each path it changed and raises the generation under the lock;
//! a reader caches what it read only if the generation it saw before
//! reading the store is still current.
//!
//! Eviction is a second chance in bulk: a read marks its route used (a
//! relaxed store, skipped when the mark is already set); a fill into a full
//! cache drops every route not used since the last sweep and clears the
//! marks of the rest, then, if that left more than seven eighths, drops
//! more in map order. A sweep visits every route, at most once per
//! `capacity / 8` bytes of fills. A path that does not exist is never
//! cached: each lookup for it is a point read in the store. The capacity is
//! the space's share of the database's memory budget and changes when spaces
//! are added.
//!
//! Cost: memory for up to `capacity` bytes of routes;
//! a read-locked lookup on every read; on every apply, one write-locked
//! removal per changed path; a miss is one store read (about 5 µs when the
//! store's block is not cached, under 0.5 µs when it is).

use std::{
    collections::HashMap,
    sync::{
        PoisonError, RwLock,
        atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering},
    },
};

use super::entity::RouteEntry;

#[derive(Debug)]
struct Cached {
    entry: RouteEntry,
    used: AtomicBool,
}

/// What a cached route is charged besides its path and site bytes: the
/// cached value, the path's box, and the hash table slot with the
/// allocator's overhead (an estimate).
const ROUTE_OVERHEAD: usize = std::mem::size_of::<Cached>() + std::mem::size_of::<Box<str>>() + 48;

/// The bytes a route at `path` on `site` is charged.
fn charge(site: &str, path: &str) -> usize {
    ROUTE_OVERHEAD + site.len() + path.len()
}

#[derive(Debug, Default)]
struct Inner {
    /// Routes by site, then path.
    sites: HashMap<Box<str>, HashMap<Box<str>, Cached>>,
    len: usize,
    /// The routes' charges.
    bytes: usize,
}

impl Inner {
    fn remove(&mut self, site: &str, path: &str) {
        if let Some(paths) = self.sites.get_mut(site) {
            if paths.remove(path).is_some() {
                self.len -= 1;
                self.bytes -= charge(site, path);
                if paths.is_empty() {
                    let _ = self.sites.remove(site);
                }
            }
        }
    }

    /// Make room: drop the routes not used since the last sweep, then more
    /// if needed, down to `keep` bytes.
    fn sweep(&mut self, keep: usize) {
        let (mut len, mut bytes) = (0, 0);
        for (site, paths) in &mut self.sites {
            paths.retain(|path, cached| {
                let used = cached.used.swap(false, Ordering::Relaxed);
                if used {
                    len += 1;
                    bytes += charge(site, path);
                }
                used
            });
        }
        for (site, paths) in &mut self.sites {
            if bytes <= keep {
                break;
            }
            let mut doomed = Vec::new();
            for path in paths.keys() {
                if bytes <= keep {
                    break;
                }
                bytes -= charge(site, path);
                len -= 1;
                doomed.push(path.clone());
            }
            for path in doomed {
                let _ = paths.remove(&path);
            }
        }
        self.sites.retain(|_, paths| !paths.is_empty());
        self.len = len;
        self.bytes = bytes;
    }
}

/// Decoded routes by site and path, at most `capacity` bytes of them.
#[derive(Debug)]
pub(crate) struct RouteCache {
    inner: RwLock<Inner>,
    generation: AtomicU64,
    capacity: AtomicUsize,
}

/// The generation seen before a store read, for [`RouteCache::fill`].
#[derive(Debug, Clone, Copy)]
pub(crate) struct Ticket(u64);

impl RouteCache {
    /// A cache of up to `capacity` bytes of routes (0: none).
    pub(crate) fn new(capacity: usize) -> Self {
        RouteCache {
            inner: RwLock::new(Inner::default()),
            generation: AtomicU64::new(0),
            capacity: AtomicUsize::new(capacity),
        }
    }

    /// Hold at most `capacity` bytes from now on, dropping routes now if
    /// it holds more.
    pub(crate) fn set_capacity(&self, capacity: usize) {
        let mut inner = self.inner.write().unwrap_or_else(PoisonError::into_inner);
        self.capacity.store(capacity, Ordering::Relaxed);
        if inner.bytes > capacity {
            inner.sweep(capacity - capacity.div_ceil(8));
        }
    }

    /// The cached route at `path` on `site`. Allocates nothing.
    pub(crate) fn get(&self, site: &str, path: &str) -> Option<RouteEntry> {
        if self.capacity.load(Ordering::Relaxed) == 0 {
            return None;
        }
        let inner = self.inner.read().unwrap_or_else(PoisonError::into_inner);
        let cached = inner.sites.get(site)?.get(path)?;
        if !cached.used.load(Ordering::Relaxed) {
            cached.used.store(true, Ordering::Relaxed);
        }
        Some(cached.entry)
    }

    /// Take before reading the store for a route to cache.
    pub(crate) fn ticket(&self) -> Ticket {
        Ticket(self.generation.load(Ordering::Acquire))
    }

    /// Cache `entry`, read after `ticket`, unless a route changed since.
    pub(crate) fn fill(&self, ticket: Ticket, site: &str, path: &str, entry: RouteEntry) {
        let mut inner = self.inner.write().unwrap_or_else(PoisonError::into_inner);
        let capacity = self.capacity.load(Ordering::Relaxed);
        let cost = charge(site, path);
        if cost > capacity / 8 || self.generation.load(Ordering::Acquire) != ticket.0 {
            return; // off, too large for the cache, or changed since
        }
        if inner.sites.get(site).is_some_and(|p| p.contains_key(path)) {
            return;
        }
        if inner.bytes + cost > capacity {
            inner.sweep(capacity - capacity.div_ceil(8));
        }
        let _ = inner.sites.entry(Box::from(site)).or_default().insert(
            Box::from(path),
            Cached {
                entry,
                used: AtomicBool::new(false),
            },
        );
        inner.len += 1;
        inner.bytes += cost;
    }

    /// Forget `path` on `site`: after an apply wrote its change to the
    /// store, before the commit becomes visible.
    pub(crate) fn forget(&self, site: &str, path: &str) {
        let mut inner = self.inner.write().unwrap_or_else(PoisonError::into_inner);
        let _ = self.generation.fetch_add(1, Ordering::AcqRel);
        inner.remove(site, path);
    }

    /// Routes cached now.
    pub(crate) fn len(&self) -> usize {
        self.inner
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .len
    }

    /// The bytes the cached routes are charged now; never above the
    /// capacity.
    pub(crate) fn bytes(&self) -> usize {
        self.inner
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .bytes
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        content::{
            entity::{RouteKind, Visibility},
            locale::Locale,
        },
        ids::EntityId,
    };

    fn entry(n: u8) -> RouteEntry {
        RouteEntry {
            entity: EntityId::from_bytes([n; 16]),
            revision: 1,
            kind: RouteKind::Page,
            visibility: Visibility::Public,
            locale: Locale::EN,
            canary: false,
        }
    }

    #[test]
    fn test_a_fill_after_a_change_is_refused() {
        let cache = RouteCache::new(1 << 20);
        let ticket = cache.ticket();
        cache.forget("s", "/other");
        cache.fill(ticket, "s", "/a", entry(1));
        assert_eq!(cache.get("s", "/a"), None);
        cache.fill(cache.ticket(), "s", "/a", entry(1));
        assert_eq!(cache.get("s", "/a"), Some(entry(1)));
        cache.forget("s", "/a");
        assert_eq!(cache.get("s", "/a"), None);
        assert_eq!((cache.len(), cache.bytes()), (0, 0));
    }

    #[test]
    fn test_the_cache_stays_within_capacity_and_keeps_what_is_used() {
        // Room for 64 routes of paths "/100" to "/163".
        let capacity = 64 * charge("s", "/100");
        let cache = RouteCache::new(capacity);
        for i in 100..164u8 {
            cache.fill(cache.ticket(), "s", &format!("/{i}"), entry(i));
        }
        assert_eq!((cache.len(), cache.bytes()), (64, capacity));
        // Read between every two sweeps: kept through all of them.
        for i in 164..=255u8 {
            for j in 100..108u8 {
                assert!(cache.get("s", &format!("/{j}")).is_some());
            }
            cache.fill(cache.ticket(), "s", &format!("/{i}"), entry(i));
            assert!(cache.bytes() <= capacity);
        }
        for i in 100..108u8 {
            assert_eq!(cache.get("s", &format!("/{i}")), Some(entry(i)));
        }
        // Lowering the capacity drops routes now.
        cache.set_capacity(capacity / 4);
        assert!(cache.bytes() <= capacity / 4);
        assert!(cache.len() < 16 + 1);
        // A route larger than an eighth of the capacity is not cached.
        let long = "/".repeat(capacity / 8);
        cache.fill(cache.ticket(), "s", &long, entry(1));
        assert_eq!(cache.get("s", &long), None);
        let off = RouteCache::new(0);
        off.fill(off.ticket(), "s", "/a", entry(1));
        assert_eq!(off.get("s", "/a"), None);
    }
}
