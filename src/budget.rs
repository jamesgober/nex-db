//! The memory budget: one figure, split across the parts of a database's
//! memory that are caches or buffers.
//!
//! - Half is one block cache, shared by every store the database opens (a
//!   realm's accounts, a space's content), so a busy store takes the room an
//!   idle one leaves.
//! - A quarter is the stores' write buffers, divided evenly across them, at
//!   most 4 MiB (lsm-db's default) and at least 256 KiB each.
//! - An eighth is the spaces' entry caches and an eighth their route caches,
//!   divided evenly across the spaces and bounded in bytes.
//!
//! The shares are set again whenever a realm or space is added, so the
//! budget holds however many collections there are (above the 256 KiB floor
//! per write buffer: 32 stores at the smallest budget take 8 MiB).
//!
//! The stores' block indexes are read through the block cache in parts
//! (lsm-db's `cache_index`), so they are in the budget too; only each run's
//! top level stays in memory, about a 64th of the index
//! (`Memory::store_index_bytes`).
//!
//! Not in the budget, each bounded on its own: the snapshot overlay, the
//! change feed, sessions, the auth engine's data-key cache, and a
//! compaction's transient buffers. Two parts grow with the data: the runs'
//! top levels (about 0.25 bytes per entity) and the search index (with
//! searchable fields).
//!
//! With the auth engine in another process (`split-auth`), that process
//! takes a quarter of the budget, split there the same way (it has no
//! entry or route caches, so it uses three quarters of its part), and the
//! application keeps the rest. Auth stores hold accounts only: sessions
//! are outside the budget, and a session check reads no store.

use lsm_db::{BlockCache, LsmConfig};

/// The budget a database has when none is set: 64 MiB.
#[cfg(test)]
pub(crate) const DEFAULT_BUDGET: usize = crate::db::DEFAULT_MEMORY_BUDGET;

/// The smallest budget; a smaller one is raised to it.
pub(crate) const MIN_BUDGET: usize = 4 * 1024 * 1024;

/// The bytes per second each store's background compaction writes at
/// most (lsm-db's `compaction_rate`); 0: as fast as it can.
const COMPACTION_RATE: u64 = 0;

/// Measurements only: the compaction rate stores opened from now on take,
/// in bytes per second; `u64::MAX`: [`COMPACTION_RATE`].
#[cfg(test)]
pub(crate) static TEST_COMPACTION_RATE: std::sync::atomic::AtomicU64 =
    std::sync::atomic::AtomicU64::new(u64::MAX);

/// The compaction rate a store opens with.
fn compaction_rate() -> u64 {
    #[cfg(test)]
    match TEST_COMPACTION_RATE.load(std::sync::atomic::Ordering::Relaxed) {
        u64::MAX => {}
        rate => return rate,
    }
    COMPACTION_RATE
}

/// The part of the budget an auth process takes: a quarter.
#[cfg(feature = "split-auth")]
const AUTH_PROCESS_PART: usize = 4;

/// The most one store's write buffer holds.
const MAX_WRITE_BUFFER: usize = lsm_db::DEFAULT_MEMTABLE_CAPACITY;

/// The smallest value, as stored, that a content store with value files
/// keeps in one: 8 KiB. Revision bodies and drafts of a few pages and up go
/// there; heads, rows and small entities stay in the runs, where a read
/// costs no second file read.
#[cfg(feature = "content")]
pub(crate) const VALUE_FILE_MIN: usize = 8 * 1024;

/// The least one store's write buffer holds.
const MIN_WRITE_BUFFER: usize = 256 * 1024;

/// Unit tests keep a space's route cache small, so they evict and read
/// routes from the store (measurements use the real share).
#[cfg(all(test, not(nex_measure)))]
const TEST_ROUTE_CACHE: usize = 8 * 1024;

/// One collection's part of the budget.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Shares {
    /// Its store's write buffer bound, in bytes.
    pub(crate) write_buffer: usize,
    /// A space's entry cache, in bytes.
    pub(crate) entry_cache: usize,
    /// A space's route cache, in bytes.
    pub(crate) route_cache: usize,
}

/// The budget and the block cache every store shares.
#[derive(Debug)]
pub(crate) struct Budget {
    /// The budget the database was given, raised to [`MIN_BUDGET`].
    total: usize,
    /// This process's part of it, which the shares divide.
    part: usize,
    cache: BlockCache,
}

impl Budget {
    /// A budget of `total` bytes, raised to [`MIN_BUDGET`].
    pub(crate) fn new(total: usize) -> Self {
        let total = total.max(MIN_BUDGET);
        Budget {
            total,
            part: total,
            cache: BlockCache::new(total / 2),
        }
    }

    /// A budget of `total` bytes, raised to [`MIN_BUDGET`], with the auth
    /// engine in another process: this process's part, and the bytes the
    /// auth process takes (a quarter), which it raises to [`MIN_BUDGET`]
    /// itself.
    #[cfg(feature = "split-auth")]
    pub(crate) fn without_auth(total: usize) -> (Self, usize) {
        let whole = total.max(MIN_BUDGET);
        let auth = whole / AUTH_PROCESS_PART;
        let mut budget = Budget::new(whole - auth);
        budget.total = whole;
        (budget, auth)
    }

    /// The budget the database was given, in bytes.
    pub(crate) const fn total(&self) -> usize {
        self.total
    }

    /// The block cache every store shares.
    pub(crate) const fn block_cache(&self) -> &BlockCache {
        &self.cache
    }

    /// Each collection's share with `stores` stores open in this process,
    /// `spaces` of them spaces.
    pub(crate) fn shares(&self, stores: usize, spaces: usize) -> Shares {
        let write_buffer =
            (self.part / 4 / stores.max(1)).clamp(MIN_WRITE_BUFFER, MAX_WRITE_BUFFER);
        let cache = self.part / 8 / spaces.max(1);
        #[cfg(all(test, not(nex_measure)))]
        let route_cache = cache.min(TEST_ROUTE_CACHE);
        #[cfg(not(all(test, not(nex_measure))))]
        let route_cache = cache;
        Shares {
            write_buffer,
            entry_cache: cache,
            route_cache,
        }
    }

    /// How a store opens under this budget with `shares`.
    pub(crate) fn store_config(&self, shares: Shares) -> LsmConfig {
        LsmConfig::new()
            .block_cache(&self.cache)
            .cache_index(true)
            .memtable_capacity(shares.write_buffer)
            .secure_delete(true)
            .compaction_rate(compaction_rate())
    }

    /// How a content store opens: as [`store_config`](Self::store_config),
    /// and with `value_files` its values of [`VALUE_FILE_MIN`] bytes or
    /// more (as stored, sealed) in value files of their own.
    #[cfg(feature = "content")]
    pub(crate) fn content_config(&self, shares: Shares, value_files: bool) -> LsmConfig {
        let config = self.store_config(shares);
        if value_files {
            config.value_separation(VALUE_FILE_MIN)
        } else {
            config
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_the_shares_add_up_to_the_budget() {
        let budget = Budget::new(DEFAULT_BUDGET);
        assert_eq!(budget.block_cache().capacity(), 32 << 20);
        // One realm and one space: write buffers at lsm-db's default.
        let two = budget.shares(2, 1);
        assert_eq!(two.write_buffer, 4 << 20);
        assert_eq!(two.entry_cache, 8 << 20);
        // Sixteen realms and sixteen spaces share the same quarter and
        // eighths.
        let many = budget.shares(32, 16);
        assert_eq!(many.write_buffer, 512 << 10);
        assert_eq!(many.entry_cache, 512 << 10);
        assert!(32 * many.write_buffer + 16 * 2 * many.entry_cache <= budget.total() / 2);

        // A smaller budget is raised to the least; write buffers keep their
        // floor.
        let small = Budget::new(1);
        assert_eq!(small.total(), MIN_BUDGET);
        assert_eq!(small.shares(32, 16).write_buffer, MIN_WRITE_BUFFER);
        let config = small.store_config(small.shares(2, 1));
        assert_eq!(config.shared_block_cache(), Some(small.block_cache()));
        assert_eq!(config.memtable_capacity_bytes(), 512 << 10);
    }

    #[cfg(feature = "split-auth")]
    #[test]
    fn test_an_auth_process_takes_a_quarter_of_the_budget() {
        let (app, auth) = Budget::without_auth(DEFAULT_BUDGET);
        assert_eq!(auth, 16 << 20);
        assert_eq!(app.total(), DEFAULT_BUDGET);
        assert_eq!(app.block_cache().capacity(), 24 << 20);
        // The auth process at the default: lsm-db's own cache and write
        // buffer sizes for one realm, as before it took a part.
        let process = Budget::new(auth);
        assert_eq!(process.block_cache().capacity(), 8 << 20);
        assert_eq!(process.shares(1, 0).write_buffer, 4 << 20);
        // The shares add up to the budget.
        assert!(
            app.block_cache().capacity()
                + 2 * app.shares(1, 1).entry_cache
                + app.shares(1, 1).write_buffer
                + process.block_cache().capacity()
                + process.shares(1, 0).write_buffer
                <= DEFAULT_BUDGET
        );
    }
}
