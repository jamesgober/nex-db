//! Health and observers: how the database reports on itself.
//!
//! An [`Observer`] set with [`Builder::observer`](crate::Builder::observer)
//! hears about every commit, every error a call returns, and every security
//! event; with none set, nothing is called. Security events carry ids and
//! kinds only, never an identifier, token, or hash.

use std::{
    fmt,
    time::{Duration, SystemTime},
};

use crate::{
    error::Error,
    feed::Position,
    ids::{AccountId, EntityId, ReleaseId},
};

/// The database's health.
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Health {
    /// Serving reads and writes.
    Ready,
    /// Replaying its log; nothing is served yet.
    Recovering,
    /// Serving reads only, after a failed write: restart the process to
    /// recover.
    ReadOnly {
        /// Why writes stopped.
        reason: &'static str,
    },
}

/// What a database holds in memory, by structure: from
/// [`Database::memory`](crate::Database::memory), summed over every realm and
/// space this process hosts (an auth engine in a separate process is not
/// counted).
///
/// Counts are exact. Bounded structures say their bound; the others grow
/// with the data. Poll it from a metrics loop: it takes each structure's
/// lock briefly, and the entry cache's shard locks in turn.
#[non_exhaustive]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Memory {
    pub(crate) routes_cached: usize,
    pub(crate) entries_cached: usize,
    pub(crate) search_documents: usize,
    pub(crate) search_words: usize,
    pub(crate) snapshot_keys: usize,
    pub(crate) snapshot_bytes: usize,
    pub(crate) sessions: usize,
    pub(crate) session_bytes: usize,
    pub(crate) stores: usize,
    pub(crate) store_buffer_bytes: usize,
    pub(crate) store_write_buffer_bytes: usize,
    pub(crate) store_cache_bytes: usize,
    pub(crate) store_index_bytes: usize,
    pub(crate) store_compaction_bytes: usize,
    pub(crate) store_runs: usize,
    pub(crate) store_retired_runs: usize,
    pub(crate) ship_buffer_bytes: usize,
    pub(crate) feed_commits: usize,
    pub(crate) feed_bytes: usize,
    pub(crate) budget_bytes: usize,
    pub(crate) entry_cache_bytes: usize,
    pub(crate) route_cache_bytes: usize,
}

impl Memory {
    /// The memory budget, in bytes (see
    /// [`Builder::memory_budget`](crate::Builder::memory_budget)). Since
    /// 0.9.11.
    #[must_use]
    pub const fn budget_bytes(&self) -> usize {
        self.budget_bytes
    }

    /// What the parts the budget bounds hold now: the sum of
    /// [`store_write_buffer_bytes`](Self::store_write_buffer_bytes),
    /// [`store_cache_bytes`](Self::store_cache_bytes),
    /// [`entry_cache_bytes`](Self::entry_cache_bytes), and
    /// [`route_cache_bytes`](Self::route_cache_bytes). It stays within
    /// [`budget_bytes`](Self::budget_bytes) but for the write buffers'
    /// per-record overhead and the 256 KiB floor per store. Since 0.9.11.
    #[must_use]
    pub const fn budget_held_bytes(&self) -> usize {
        self.store_write_buffer_bytes
            + self.store_cache_bytes
            + self.entry_cache_bytes
            + self.route_cache_bytes
    }

    /// Routes held decoded (bounded in bytes by
    /// [`route_cache_bytes`](Self::route_cache_bytes)'s share).
    #[must_use]
    pub const fn routes_cached(&self) -> usize {
        self.routes_cached
    }

    /// The bytes the spaces' route caches are charged: each route's path
    /// and site plus a fixed allowance. Bounded by an eighth of the budget.
    /// Since 0.9.11.
    #[must_use]
    pub const fn route_cache_bytes(&self) -> usize {
        self.route_cache_bytes
    }

    /// Entities whose published entries are held decoded (bounded in bytes
    /// by [`entry_cache_bytes`](Self::entry_cache_bytes)'s share).
    #[must_use]
    pub const fn entries_cached(&self) -> usize {
        self.entries_cached
    }

    /// The bytes the spaces' entry caches are charged: each entry's
    /// estimated heap plus a fixed allowance. Bounded by an eighth of the
    /// budget. Since 0.9.11.
    #[must_use]
    pub const fn entry_cache_bytes(&self) -> usize {
        self.entry_cache_bytes
    }

    /// Entities indexed for search, counted once per locale: grows with
    /// published entities of types that have searchable fields.
    #[must_use]
    pub const fn search_documents(&self) -> usize {
        self.search_documents
    }

    /// Distinct words in the search indexes.
    #[must_use]
    pub const fn search_words(&self) -> usize {
        self.search_words
    }

    /// Keys whose older versions are kept for running snapshots and commits
    /// not yet visible. Empty when no snapshot runs.
    #[must_use]
    pub const fn snapshot_keys(&self) -> usize {
        self.snapshot_keys
    }

    /// Heap those versions hold: keys and values, plus an estimated 64
    /// bytes per key and 40 per version.
    #[must_use]
    pub const fn snapshot_bytes(&self) -> usize {
        self.snapshot_bytes
    }

    /// Sessions held in memory (bounded by
    /// [`Builder::max_sessions`](crate::Builder::max_sessions) per realm).
    #[must_use]
    pub const fn sessions(&self) -> usize {
        self.sessions
    }

    /// The heap the session tables hold, estimated: the
    /// [`sessions`](Self::sessions) and revocation tombstones in their
    /// cells (a payload past 56 bytes in a block of its own), the index
    /// over them, the timers that reclaim them, the per-account index,
    /// device bindings, and the links between rotated tokens. Cells and
    /// index stay allocated when entries go and are reused, so this follows
    /// the most entries held at once, as the process's heap does. The
    /// allocator's own overhead is not counted. Since 0.9.38.
    #[must_use]
    pub const fn session_bytes(&self) -> usize {
        self.session_bytes
    }

    /// Stores open (one per realm and per space).
    #[must_use]
    pub const fn stores(&self) -> usize {
        self.stores
    }

    /// The most the stores' write buffers and block cache hold together,
    /// counting key and value bytes: a bound, not what they hold now. Since
    /// 0.9.11 the write buffers' shares of the budget plus the one block
    /// cache (12 MiB per store before).
    /// [`store_held_bytes`](Self::store_held_bytes) is what they hold now.
    #[must_use]
    pub const fn store_buffer_bytes(&self) -> usize {
        self.store_buffer_bytes
    }

    /// The heap the stores hold now, estimated: the sum of
    /// [`store_write_buffer_bytes`](Self::store_write_buffer_bytes),
    /// [`store_cache_bytes`](Self::store_cache_bytes),
    /// [`store_index_bytes`](Self::store_index_bytes), and
    /// [`store_compaction_bytes`](Self::store_compaction_bytes).
    #[must_use]
    pub const fn store_held_bytes(&self) -> usize {
        self.store_write_buffer_bytes
            + self.store_cache_bytes
            + self.store_index_bytes
            + self.store_compaction_bytes
    }

    /// The heap the stores' write buffers hold: the chunks their keys and
    /// values are copied into (4 KiB growing to 256 KiB; a key or value of
    /// 32 KiB or more has an allocation of its own), 40 to 50 bytes per
    /// record, and room allocated but not yet filled. Each falls to zero when
    /// its store flushes, at its share of the budget in key and value bytes
    /// (at most 4 MiB).
    #[must_use]
    pub const fn store_write_buffer_bytes(&self) -> usize {
        self.store_write_buffer_bytes
    }

    /// The bytes the block cache holds. Since 0.9.11 one cache, half the
    /// budget, shared by every store (8 MiB per store before).
    #[must_use]
    pub const fn store_cache_bytes(&self) -> usize {
        self.store_cache_bytes
    }

    /// The heap the stores' runs' indexes hold outside the block cache
    /// (with those of runs retired but still being read). Since 0.9.12 a
    /// run's block index is read through the block cache in parts of 64
    /// entries, inside the memory budget; this counts the top levels that
    /// stay in memory, one entry per part, about a 64th of the index: about
    /// 2.4 MiB at 10,000,000 published pages with a path (154 MiB before).
    #[must_use]
    pub const fn store_index_bytes(&self) -> usize {
        self.store_index_bytes
    }

    /// The heap the stores' running compactions hold; 0 when none runs.
    #[must_use]
    pub const fn store_compaction_bytes(&self) -> usize {
        self.store_compaction_bytes
    }

    /// Sorted runs on disk, over every store.
    #[must_use]
    pub const fn store_runs(&self) -> usize {
        self.store_runs
    }

    /// Runs a compaction replaced that a read in progress still holds.
    /// Normally 0; a figure that stays up means a read that does not end.
    #[must_use]
    pub const fn store_retired_runs(&self) -> usize {
        self.store_retired_runs
    }

    /// The heap the buffer of recent commits for read replicas holds
    /// (bounded: 32 MiB of records). 0 until the first
    /// [`Database::ship`](crate::Database::ship).
    #[must_use]
    pub const fn ship_buffer_bytes(&self) -> usize {
        self.ship_buffer_bytes
    }

    /// Recent commits whose changes the change feed keeps for
    /// [`Database::feed`](crate::Database::feed) (bounded: 65,536).
    #[must_use]
    pub const fn feed_commits(&self) -> usize {
        self.feed_commits
    }

    /// The heap those changes hold, estimated (bounded: 4 MiB).
    #[must_use]
    pub const fn feed_bytes(&self) -> usize {
        self.feed_bytes
    }
}

/// A commit that landed, as [`Observer::on_commit`] sees it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CommitInfo {
    pub(crate) position: Position,
    pub(crate) attempts: u32,
    pub(crate) took: Duration,
}

impl CommitInfo {
    /// The commit's position in the change feed.
    #[must_use]
    pub const fn position(&self) -> Position {
        self.position
    }

    /// How many times the transaction ran (more than 1 after a conflict).
    #[must_use]
    pub const fn attempts(&self) -> u32 {
        self.attempts
    }

    /// From the first attempt to the commit being visible.
    #[must_use]
    pub const fn took(&self) -> Duration {
        self.took
    }
}

/// Something an operator or intrusion detection should know about.
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SecurityEvent {
    /// A sign-in failed: a wrong password for `account`, or (`None`) an
    /// identifier no account has.
    SignInFailed {
        /// The account, when the identifier named one.
        account: Option<AccountId>,
    },
    /// Repeated failures locked `account` out.
    LockedOut {
        /// The account.
        account: AccountId,
    },
    /// A sign-in was refused because the account's standing blocks it.
    SignInBlocked,
    /// A revoked session's token was presented again.
    RevokedSessionPresented,
    /// A canary path was resolved (`ContentTx::add_canary`):
    /// most likely a scanner. The path is the one the application just
    /// resolved on this thread.
    CanaryRequested,
    /// A decoy token was presented (`AuthTx::plant_decoy`):
    /// someone is using a token that was only ever planted for attackers.
    DecoyPresented,
    /// The database was sealed (`Database::seal`):
    /// its auth keys are out of memory and auth calls are refused. Raised
    /// once the seal lock is let go, so a seal and an unseal on two threads
    /// can be told in the other order: `Database::is_sealed` is the answer,
    /// not the last of these events.
    Sealed,
    /// The database was unsealed (`Database::unseal`). See
    /// [`Sealed`](Self::Sealed) on the order.
    Unsealed,
    /// An admin listing was refused because the realm's listing budget
    /// for the minute is used up (`RealmPolicy::listing_budget`), for the
    /// account listed or for the accounts the minute may list: something
    /// may be listing every account.
    ListingBudgetExhausted,
    /// The database was re-keyed (`Database::rekey`).
    Rekeyed,
    /// A proof of a device key failed (`Auth::prove_device`, feature
    /// `device`): a forged, old, used, or misplaced challenge, or a wrong
    /// signature. Someone may hold a bound session's token without its
    /// device.
    DeviceProofFailed,
    /// An external identity was linked to `account`
    /// (`AuthTx::link_external`), raised
    /// once the commit lands. A link the account's owner did not make is
    /// a way to take the account over.
    ExternalLinked {
        /// The account.
        account: AccountId,
    },
    /// An external identity was unlinked from `account`
    /// (`AuthTx::unlink_external`),
    /// raised once the commit lands.
    ExternalUnlinked {
        /// The account.
        account: AccountId,
    },
    /// A token that `AuthTx::rotate` replaced was
    /// presented after its session moved on (0.9.35), so two parties hold
    /// the session: the session was revoked
    /// (`Revoked { reason: Revoked }`), and `account` signs in again.
    RotatedTokenReused {
        /// The account.
        account: AccountId,
    },
    /// A recovery code was refused for `account` (0.9.56): wrong, already
    /// used, or tried while the account was locked out by wrong codes.
    /// Raised once the commit that tried it lands.
    RecoveryCodeFailed {
        /// The account.
        account: AccountId,
    },
    /// An identifier or linked identity was looked up whose row names an
    /// account that does not list it (0.9.56): a row written into the
    /// store without the key, or damage to it. The call was refused with
    /// [`Error::Unreadable`](crate::Error::Unreadable), and every lookup of that
    /// identifier is until the row is repaired; other accounts are not
    /// affected.
    IdentifierMismatch,
    /// [`reauthenticate`](crate::reauthenticate) accepted the database's
    /// files as they were, as its authenticated state (0.9.57).
    Reauthenticated,
    /// A database restored to an earlier point removed a TOTP secret or a
    /// passkey of `account` again at its first open (or the unseal of one
    /// opened sealed), because a commit after the restore point had removed
    /// it (0.9.59). A second factor the account enrolled after that point
    /// is not given back, so the account may have none left while its owner
    /// believes it has: ask it to enrol one again before giving access
    /// that needs one. Raised once the commit lands, for each such account
    /// of each realm, so register the observer before that open. Not
    /// raised for an account a later commit erased. A crash right after
    /// that commit loses the event, and the next open does not raise it
    /// again.
    RestoreRemovedSecondFactor {
        /// The account.
        account: AccountId,
    },
}

/// A scheduled content release ran, or could not (0.9.30): raised after
/// its commit, from the thread that fires schedules.
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReleaseEvent {
    /// The release.
    pub release: ReleaseId,
    /// When it was scheduled for.
    pub scheduled: SystemTime,
    /// When it ran: past `scheduled` by the time the schedule thread took
    /// to wake, or by the time the database was closed.
    pub fired: SystemTime,
    /// Entities its items published or unpublished; 0 when it failed.
    pub published: usize,
    /// Items skipped: their entity was deleted or is in the trash.
    pub skipped: usize,
    /// Why it failed, when it did: nothing was published, and the release
    /// is now `ReleaseState::Failed`. Names the item that failed, when one
    /// did.
    pub failed: Option<String>,
    /// The entity whose item failed the run, when one did: its publish or
    /// unpublish failed, or its draft grew so the release no longer fits
    /// one commit (then the largest item).
    pub item: Option<EntityId>,
}

impl ReleaseEvent {
    /// How late the release ran: `fired` less `scheduled` (zero when the
    /// clock reads earlier).
    #[must_use]
    pub fn late(&self) -> Duration {
        self.fired
            .duration_since(self.scheduled)
            .unwrap_or(Duration::ZERO)
    }
}

/// Receives commits, errors, and security events. Every method has an
/// empty default. Calls happen on the thread that made the database call,
/// so they should be quick (hand work to another thread).
///
/// No call is made with a lock of the database held, so an observer may
/// call the database back: seal it on an event, back it up, re-key it, or
/// read and write. Storage events gathered by a checkpoint are raised once
/// it has let go of its lock, on the thread that ran it (the checkpoint
/// thread, a commit that ran one, once it returned, or a call such as
/// [`Database::compact`](crate::Database::compact)), also when it failed.
/// An event raised by a call made from inside a commit's closure is raised
/// there, and a seal from there is refused, as any seal is.
pub trait Observer: Send + Sync + 'static {
    /// A commit landed.
    fn on_commit(&self, _commit: &CommitInfo) {}

    /// A call returned `error`.
    fn on_error(&self, _error: &Error) {}

    /// A security event happened.
    fn on_security_event(&self, _event: &SecurityEvent) {}

    /// A scheduled content release ran or failed (0.9.30).
    fn on_release(&self, _event: &ReleaseEvent) {}

    /// Something happened to a store that no call returned (0.9.50): a
    /// background compaction failed. Reported from the call that noticed
    /// it, [`Database::health`](crate::Database::health) or a commit that
    /// made a checkpoint.
    fn on_storage_event(&self, _event: &StorageEvent) {}
}

/// Something that happened to a store outside any call (0.9.50).
#[non_exhaustive]
#[derive(Debug)]
pub enum StorageEvent {
    /// A store's background compaction failed. Nothing is lost and reads
    /// and writes go on: every run the compaction read stays, its files
    /// are removed, and the next flush that reaches the trigger tries
    /// again. A compaction that keeps failing lets the number of runs
    /// ([`Memory::store_runs`]), and with it the cost of a read, grow; a
    /// full disk or a damaged run file are the usual causes.
    CompactionFailed {
        /// The store's directory.
        store: std::path::PathBuf,
        /// The store's failed compactions since the database opened, this
        /// one included: a count that keeps rising is a store that cannot
        /// compact.
        failures: u64,
        /// Why it failed: [`Error::Storage`] with the store's error as its
        /// source.
        error: Error,
    },
    /// On Unix, the database directory, or a key file kept outside it
    /// ([`Keys::file`](crate::Keys::file)), can be read by other users:
    /// its mode gives group or others any access (0.9.56). Reported once
    /// at open; nothing is changed, as the directory or file is the
    /// application's. The database makes its own directories (and a new
    /// database directory) owner-only and narrows `auth` to owner-only at
    /// open. Never reported on Windows, where access comes from the
    /// directory's ACL (see the API documentation, "File permissions").
    OpenToOthers {
        /// The directory or file.
        path: std::path::PathBuf,
        /// Its permission bits, as `ls -l` shows them in octal (0o755).
        mode: u32,
    },
    /// A backup found a slot of a data key file that does not open: the
    /// account it holds a key for cannot be read until it is put back (see
    /// `docs/RECOVERY.md`, "A damaged slot in the data key file"). The
    /// backup is taken all the same (0.9.56). With `kept`, the backup
    /// directory's copy keeps the slot as its earlier backup had it, whole,
    /// and a repair or a restore can take the key from there; without, the
    /// copy holds the slot as it is now (a first backup into the
    /// directory, an account made since its last backup, or a slot that
    /// belongs to no stored account). Told once per slot per backup, after
    /// the backup has let go of its locks (an observer may seal or back
    /// up), also by a backup that then fails, and with split auth too.
    DataKeySlotDamaged {
        /// The data key file.
        file: std::path::PathBuf,
        /// The slot's number.
        slot: u32,
        /// Whether the backup's copy keeps the slot's earlier, whole bytes.
        kept: bool,
    },
    /// A record that fails its check was left out of a listing or an
    /// erasure that reads every record of its kind (0.9.56), so the rest
    /// go on; told once per record, after the next checkpoint. The record
    /// itself cannot be used: an API key whose record does not open is
    /// refused. See `docs/RECOVERY.md`, "A record fails a check on an open
    /// database".
    UnreadableRecord {
        /// The store that holds it.
        store: std::path::PathBuf,
        /// What it is.
        what: &'static str,
    },
    /// A temporary file the database left in one of its own directories
    /// (a crash part way through replacing a file) could not be removed at
    /// open (another program may hold it open), or the directory could
    /// not be listed. The database opened all the same; the file takes
    /// room until it is removed (0.9.56). Since 0.9.59 also a folder of
    /// removals a restore kept aside, already applied, that could not be
    /// renamed or removed, at an open or an unseal; nothing reads it, and
    /// the next open tries again.
    LeftoverKept {
        /// The file, or the directory that could not be listed.
        path: std::path::PathBuf,
        /// Why it could not be removed: [`Error::Storage`].
        error: Error,
    },
}

/// The observer, or none.
#[derive(Clone, Default)]
pub(crate) struct Observers(pub(crate) Option<std::sync::Arc<dyn Observer>>);

impl fmt::Debug for Observers {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(if self.0.is_some() {
            "Some(observer)"
        } else {
            "None"
        })
    }
}

/// While an observer is told: the thread is not the restore's pass, even
/// when the pass raised the event, so a call back from the observer meets
/// the gate every other caller meets.
struct Outside {
    #[cfg(feature = "auth")]
    _scope: crate::auth::PassScope,
}

impl Outside {
    fn enter() -> Outside {
        Outside {
            #[cfg(feature = "auth")]
            _scope: crate::auth::PassScope::suspend(),
        }
    }
}

impl Observers {
    pub(crate) fn commit(&self, commit: &CommitInfo) {
        if let Some(o) = &self.0 {
            let _outside = Outside::enter();
            o.on_commit(commit);
        }
    }

    pub(crate) fn error(&self, error: &Error) {
        if let Some(o) = &self.0 {
            let _outside = Outside::enter();
            o.on_error(error);
        }
    }

    pub(crate) fn storage(&self, event: &StorageEvent) {
        if let Some(o) = &self.0 {
            let _outside = Outside::enter();
            o.on_storage_event(event);
        }
    }

    #[cfg_attr(not(feature = "content"), allow(dead_code))]
    pub(crate) fn release(&self, event: &ReleaseEvent) {
        if let Some(o) = &self.0 {
            let _outside = Outside::enter();
            o.on_release(event);
        }
    }

    #[cfg_attr(not(feature = "auth"), allow(dead_code))]
    pub(crate) fn security(&self, event: SecurityEvent) {
        if let Some(o) = &self.0 {
            let _outside = Outside::enter();
            o.on_security_event(&event);
        }
    }
}
