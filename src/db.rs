//! The database facade: open, the engines it hosts, transactions.
//!
//! The commit pipeline, recovery, and the catalog live in
//! [`Core`](crate::core::pipeline::Core); this module holds the typed engines
//! and hands them to the core through the [`Registry`] contract.

#[cfg(any(feature = "auth", feature = "content"))]
use std::sync::atomic::{AtomicBool, Ordering};
#[cfg(feature = "auth")]
use std::{
    cell::Cell,
    sync::{RwLock, atomic::AtomicU64},
};
use std::{
    fmt,
    path::{Path, PathBuf},
    sync::{Arc, Mutex, PoisonError},
    time::Duration,
};

#[cfg(feature = "auth")]
use crate::auth::{Auth, AuthEngine, AuthPart, AuthRead, AuthSlot, AuthTx, mode::AuthMode};
#[cfg(feature = "content")]
use crate::content::{Content, ContentEngine, ContentRead, ContentStaged, ContentTx};
use crate::{
    core::{
        catalog::{Collection, DEFAULT_REALM, DEFAULT_SPACE, MAX_NAME},
        fs,
        keys::{self, Keys},
        pipeline::{ATTEMPTS, Attempt, CHECKPOINT_EVERY, Core, SnapshotGuard},
        record::Seq,
    },
    engine::{Engine, EngineId, Registry, Staged},
    error::{Error, Result},
    feed::{Feed, FeedLog, Position},
    observe::{CommitInfo, Health, Observer, Observers},
};

/// Open (or create) the database in the directory `path`.
///
/// A new directory gets a new database. An existing one is recovered: the
/// commit log is replayed into every engine, so every commit that returned
/// `Ok` before a crash is back, and none that did not return appears in part.
/// Nothing is served until recovery has finished.
///
/// One process owns a directory at a time.
///
/// ```no_run
/// # fn main() -> nex_db::Result<()> {
/// let db = nex_db::open("data/site")?;
/// # let _ = db;
/// # Ok(())
/// # }
/// ```
///
/// # Errors
///
/// - [`Error::Locked`] when another process (or another `Database` in this
///   process) owns the directory.
/// - [`Error::KeyUnavailable`] when the key file of an existing database is
///   missing or damaged. The database stays closed.
/// - [`Error::Corrupt`] when the log, the catalog, or a store fails a check
///   before the log's tail. The database stays closed.
/// - [`Error::RestoreRefused`] at the first open of a restored database
///   that cannot apply a change made after its restore point. The database
///   stays closed.
/// - [`Error::Storage`] when the operating system refuses an operation.
pub fn open(path: impl AsRef<Path>) -> Result<Database> {
    Database::open(path)
}

/// Accept a database's files as they are, once, as its authenticated
/// state (0.9.57).
///
/// From 0.9.57 a database keeps a state record and, in each account
/// store, a state row, both under its key; the open checks the files
/// against them. A database made before 0.9.57 has neither, and its open
/// returns [`Error::Unauthenticated`]; files changed since by a version
/// before 0.9.57 (after going back to it) give
/// [`Error::WrittenByOlderVersion`]. This function writes a new state
/// record and new state rows from the files as they stand, and opens the
/// database once to check it.
///
/// It accepts every change in the directory that is not plaintext,
/// including one made by someone who can write its files but lacks its
/// key: older row values, removed rows, catalog records. Run it only when
/// the directory is known to be intact (for a database made before
/// 0.9.57, at the upgrade), never as an answer to an open that fails on
/// its own. Otherwise restore from a backup.
///
/// A plain account record (from 0.2 or earlier, or written without the
/// key) is still refused, as is a content store holding values from
/// before 0.9.18 that were never sealed: open that one with 0.9.56 first,
/// until its values are sealed.
///
/// # Errors
///
/// - [`Error::AlreadyAuthenticated`] when the database opens without it:
///   nothing is written.
/// - [`Error::Sealed`] when the database is sealed: unseal it with the
///   version it was sealed by, or run this with that version's keys.
/// - [`Error::Corrupt`] for a plain account record or an unsealed content
///   store, and as [`open`] for any other check.
/// - As [`open`].
pub fn reauthenticate(path: impl AsRef<Path>, keys: Keys) -> Result<Reauthenticated> {
    let path = path.as_ref();
    match Database::builder(path).keys(keys.clone()).open() {
        Ok(db) => {
            drop(db);
            return Err(Error::AlreadyAuthenticated);
        }
        Err(
            Error::Unauthenticated { .. }
            | Error::WrittenByOlderVersion { .. }
            | Error::BackupBeforeAuthentication
            | Error::RekeyUnfinished { replica: true },
        ) => {}
        Err(other) => return Err(other),
    }
    #[cfg(feature = "auth")]
    if crate::auth::is_sealed(&path.join("auth")) {
        return Err(Error::Sealed);
    }
    let mut builder = Database::builder(path).keys(keys.clone());
    builder.accept_state = true;
    let db = builder.open()?;
    let mut stores = Vec::new();
    let names: std::collections::BTreeMap<u32, String> = db
        .core()
        .catalog()
        .collections()
        .into_iter()
        .map(|c| (c.id, c.name.to_string()))
        .collect();
    db.registry().each(&mut |engine| {
        if let Some((collection, fact)) = engine.state_fact() {
            stores.push(AcceptedStore {
                engine: engine.name(),
                collection: names.get(&collection).cloned().unwrap_or_default(),
                position: Position::from_u64(fact.floor),
                sealed: fact.sealed,
            });
        }
    });
    db.inner
        .observers
        .security(crate::observe::SecurityEvent::Reauthenticated);
    drop(db);
    // Checked the way every later open checks it.
    drop(Database::builder(path).keys(keys).open()?);
    Ok(Reauthenticated { stores })
}

/// What [`reauthenticate`] accepted.
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Reauthenticated {
    /// Every store, as it was accepted.
    pub stores: Vec<AcceptedStore>,
}

/// One store [`reauthenticate`] accepted.
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AcceptedStore {
    /// The engine: `"auth"` or `"content"`.
    pub engine: &'static str,
    /// The realm's or space's name.
    pub collection: String,
    /// The last commit the store held when it was accepted.
    pub position: Position,
    /// The store is sealed (content values under the key).
    pub sealed: bool,
}

/// Realms, and spaces, beyond the default one a database can hold.
#[cfg_attr(not(any(feature = "auth", feature = "content")), allow(dead_code))]
const MAX_EXTRA: usize = 15;

/// The engines this build hosts, apart from the catalog: one per realm and
/// one per space.
struct Engines {
    #[cfg_attr(not(any(feature = "auth", feature = "content")), allow(dead_code))]
    dir: PathBuf,
    /// The database id ([`keys::DbId`]) every check of its state binds.
    #[cfg_attr(not(feature = "auth"), allow(dead_code))]
    db_id: keys::DbId,
    /// The root key and the key ring; `None` with split auth, where only
    /// the auth process holds them, and while the database is sealed.
    #[cfg(feature = "auth")]
    root: RwLock<Option<keys::Root>>,
    /// Where the root key comes from, to fetch it again at an unseal; a
    /// re-key changes it.
    #[cfg(feature = "auth")]
    keys: RwLock<Keys>,
    /// The content root key, which every space's keys come from: kept
    /// while sealed (it derives no auth key). With split auth the auth
    /// process derives it and hands it over at the open and each re-key.
    #[cfg(feature = "content")]
    content_root: std::sync::RwLock<Option<crate::core::content_keys::ContentRoot>>,
    /// True while the database is sealed.
    #[cfg(feature = "auth")]
    sealed: AtomicBool,
    /// One seal or unseal at a time.
    #[cfg(feature = "auth")]
    sealing: Mutex<()>,
    /// One call at a time applies the removals a restore kept aside: an
    /// unseal answers once they are applied, whichever call applied them.
    reapplying: Mutex<()>,
    /// True while a restored database applies the removals made after its
    /// restore point, until they are all applied: every auth call but the
    /// pass's own answers [`Error::Sealed`], and
    /// [`is_sealed`](Database::is_sealed) says true. Set before the keys
    /// are taken, so no caller is served in between.
    #[cfg(feature = "auth")]
    pass: AtomicBool,
    /// Raised as each seal begins, and when a seal is undone or the
    /// database unsealed, under `sealing`: a backup that reads the same
    /// number at its base and at its end saw no seal or unseal between.
    #[cfg(feature = "auth")]
    seal_turns: AtomicU64,
    /// Held by a re-key (written) and a backup (read), so a backup copies
    /// the key files of one generation.
    rekeying: std::sync::RwLock<()>,
    /// A re-key made ready before writes are held, until it is prepared
    /// ([`Engines::rekey_ready`]). Unused with split auth, whose auth
    /// process keeps its own.
    #[cfg(feature = "auth")]
    ready: Mutex<Option<crate::auth::rekey::Ready>>,
    /// The log position of the last re-key's switch, from the state record
    /// and each re-key: every space hosted from now on refuses a section
    /// under the previous keys above it.
    #[cfg(feature = "content")]
    switched_at: std::sync::atomic::AtomicU64,
    /// With split auth: the auth process reported that the last re-key
    /// finished (its previous keys left the ring), for the state record.
    #[cfg(feature = "split-auth")]
    split_finished: AtomicBool,
    #[cfg(feature = "auth")]
    max_sessions: usize,
    /// Under [`reauthenticate`]: stores take their state as they are.
    #[cfg(feature = "auth")]
    accept_state: bool,
    /// The channel to the auth process, with split auth.
    #[cfg(feature = "split-auth")]
    channel: Option<Arc<crate::auth::split::Channel>>,
    /// Keeps an auth process of this database that is still ending from
    /// writing the auth files under an embedded engine.
    #[cfg(feature = "auth")]
    _auth_lock: Option<fs::DirLock>,
    #[cfg(feature = "auth")]
    auth: AuthSlot,
    /// Named realms, in the order they were hosted. A slot is set once and
    /// never moves, so a reference to its engine stays valid.
    #[cfg(feature = "auth")]
    realms: [std::sync::OnceLock<AuthSlot>; MAX_EXTRA],
    #[cfg(feature = "content")]
    content: ContentEngine,
    #[cfg(feature = "content")]
    spaces: [std::sync::OnceLock<ContentEngine>; MAX_EXTRA],
    /// Shared by every space's schedules.
    #[cfg(feature = "content")]
    wake: Arc<crate::content::schedule::Wake>,
    /// Content stores opened from now on keep large values in value files
    /// (`Feature::ValueFiles`): set at the open from the catalog, and by
    /// the call that enables it.
    #[cfg(feature = "content")]
    value_files: AtomicBool,
    /// Hosting takes one collection at a time.
    #[cfg_attr(not(any(feature = "auth", feature = "content")), allow(dead_code))]
    hosting: Mutex<()>,
    /// The memory budget, and the block cache every store shares.
    #[cfg(any(feature = "auth", feature = "content"))]
    budget: crate::budget::Budget,
    /// The commit keys engine, once `enable_commit_keys` defined it.
    #[cfg(any(feature = "auth", feature = "content"))]
    commit_keys: std::sync::OnceLock<crate::commit_keys::CommitKeys>,
    /// How long a commit key is kept, in ms.
    #[cfg(any(feature = "auth", feature = "content"))]
    idempotency_window_ms: u64,
    /// The keys shipments to and from read replicas are sealed with: the
    /// one a shipment is written under, and the one a replica also takes
    /// after a re-key (see `Root::ship_keys`). `None` with split auth,
    /// where this process holds no root key. Kept apart from `root`, which
    /// a seal clears; a re-key changes them.
    ship_keys: std::sync::RwLock<Option<keys::ShipKeys>>,
    /// Told of failed background compactions.
    observers: Observers,
    /// Background compactions that failed since the open, by store
    /// directory: one entry per store that has failed.
    compaction_failures: Mutex<Vec<(PathBuf, u64)>>,
}

/// How a re-key failed.
#[cfg(feature = "auth")]
enum RekeyFailed {
    /// Before its switch: nothing changed.
    Before(Error),
    /// At or after its switch: the files are left to the next open, which
    /// finishes it or finds it never happened.
    After(Error),
}

#[cfg(feature = "auth")]
impl From<Error> for RekeyFailed {
    fn from(err: Error) -> Self {
        RekeyFailed::Before(err)
    }
}

impl Engines {
    /// Tell the observer of every store whose background compaction failed
    /// since the last look, with the store's count of failures since the
    /// open: one lock per store this process opens. Returns the count of
    /// failures since the open, over every store.
    fn report_compaction_failures(&self) -> u64 {
        let mut events = Vec::new();
        self.each(&mut |engine| engine.compaction_failures(&mut |event| events.push(event)));
        let total = {
            let mut counts = self
                .compaction_failures
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            for event in &mut events {
                let crate::observe::StorageEvent::CompactionFailed {
                    store, failures, ..
                } = event
                else {
                    continue;
                };
                *failures = match counts.iter_mut().find(|(dir, _)| dir == store) {
                    Some((_, n)) => {
                        *n += 1;
                        *n
                    }
                    None => {
                        counts.push((store.clone(), 1));
                        1
                    }
                };
            }
            counts.iter().map(|(_, n)| n).sum()
        };
        // Outside the lock: an observer may ask for the count.
        for event in &events {
            self.observers.storage(event);
        }
        total
    }

    /// The shares of the memory budget with one more store open (and one
    /// more space, for a space), for a store about to open.
    #[cfg(any(feature = "auth", feature = "content"))]
    fn next_shares(&self, space: bool) -> crate::budget::Shares {
        let (stores, spaces) = self.budget_parts();
        self.budget.shares(stores + 1, spaces + usize::from(space))
    }

    /// The stores open in this process, and how many are spaces'.
    #[cfg(any(feature = "auth", feature = "content"))]
    fn budget_parts(&self) -> (usize, usize) {
        let (mut stores, mut spaces) = (0, 0);
        self.each(&mut |engine| {
            let (a, b) = engine.budget_parts();
            stores += a;
            spaces += b;
        });
        (stores, spaces)
    }

    /// Give every engine its share of the memory budget, after a store
    /// opened.
    ///
    /// # Errors
    ///
    /// The first error a store returns when lowering its write buffer
    /// flushes it.
    #[cfg(any(feature = "auth", feature = "content"))]
    fn rebalance(&self) -> Result<()> {
        let (stores, spaces) = self.budget_parts();
        let shares = self.budget.shares(stores, spaces);
        let mut first = Ok(());
        self.each(&mut |engine| {
            let done = engine.set_shares(shares);
            if first.is_ok() {
                first = done;
            }
        });
        first
    }

    #[cfg(feature = "auth")]
    fn realm(&self, collection: u32) -> Option<&AuthSlot> {
        if collection == DEFAULT_REALM.id {
            return Some(&self.auth);
        }
        self.realms
            .iter()
            .filter_map(std::sync::OnceLock::get)
            .find(|e| e.collection() == collection)
    }

    /// The keys of named realm `collection`: `None` while sealed.
    ///
    /// # Errors
    ///
    /// [`Error::KeyUnavailable`] when this process holds no root key and
    /// the database is not sealed (split auth).
    #[cfg(feature = "auth")]
    fn realm_keys(&self, collection: u32) -> Result<Option<keys::RealmKeys>> {
        if self.sealed.load(Ordering::Acquire) {
            return Ok(None);
        }
        let root = self.root.read().unwrap_or_else(PoisonError::into_inner);
        match root.as_ref() {
            Some(root) => Ok(Some(realm_keys(root, collection))),
            None => Err(Error::KeyUnavailable),
        }
    }

    /// Every realm whose engine is in this process, the default first.
    #[cfg(feature = "auth")]
    fn local_realms(&self, f: &mut dyn FnMut(&AuthEngine) -> Result<()>) -> Result<()> {
        let realms = self.realms.iter().filter_map(std::sync::OnceLock::get);
        for slot in std::iter::once(&self.auth).chain(realms) {
            if let Some(engine) = slot.local() {
                f(engine)?;
            }
        }
        Ok(())
    }

    /// Hold every auth caller but the restore's pass ([`PassScope`]), or
    /// let them through again; under the hosting lock, so a realm hosted
    /// meanwhile starts as the others are.
    ///
    /// [`PassScope`]: crate::auth::PassScope
    #[cfg(feature = "auth")]
    fn set_pass(&self, on: bool) {
        let _hosting = self.hosting.lock().unwrap_or_else(PoisonError::into_inner);
        self.pass.store(on, Ordering::Release);
        for realm in std::iter::once(&self.auth)
            .chain(self.realms.iter().filter_map(std::sync::OnceLock::get))
        {
            realm.set_gated(on);
        }
    }

    /// Drop every auth key from memory, after a restore's pass that did
    /// not end well: no checkpoint, no mark, and no other write, so it
    /// works with writes stopped. The database counts as sealed; the
    /// files still say unsealed, and the removals are still aside, so the
    /// next open applies them before it serves anyone (and the next
    /// unseal, in this process).
    #[cfg(feature = "auth")]
    fn drop_keys(&self) {
        let _hosting = self.hosting.lock().unwrap_or_else(PoisonError::into_inner);
        self.sealed.store(true, Ordering::Release);
        #[cfg(feature = "split-auth")]
        if let Some(channel) = &self.channel {
            // Unreachable auth process: it holds nothing this process
            // serves, as every call fails, and its keys end with it.
            let _ = crate::auth::split::drop_keys(channel);
            return;
        }
        let _ = self.local_realms(&mut |engine| {
            engine.seal_begin_flag();
            engine.seal_finish();
            Ok(())
        });
        drop(
            self.root
                .write()
                .unwrap_or_else(PoisonError::into_inner)
                .take(),
        );
    }

    /// Start a seal: from now on new realms open sealed and auth commits
    /// are refused; then wait for the auth commits under way.
    #[cfg(feature = "auth")]
    fn seal_begin(&self) -> Result<()> {
        let _ = self.seal_turns.fetch_add(1, Ordering::AcqRel);
        #[cfg(feature = "split-auth")]
        if let Some(channel) = &self.channel {
            crate::auth::split::seal_begin(channel)?;
            self.sealed.store(true, Ordering::Release);
            return Ok(());
        }
        {
            let _hosting = self.hosting.lock().unwrap_or_else(PoisonError::into_inner);
            self.sealed.store(true, Ordering::Release);
            self.local_realms(&mut |engine| {
                engine.seal_begin_flag();
                Ok(())
            })?;
        }
        self.local_realms(&mut |engine| {
            engine.wait_idle();
            Ok(())
        })
    }

    /// Finish a seal, after its checkpoint: write the sealed mark, then
    /// drop every key.
    #[cfg(feature = "auth")]
    fn seal_finish(&self) -> Result<()> {
        #[cfg(feature = "split-auth")]
        if let Some(channel) = &self.channel {
            return crate::auth::split::seal_finish(channel);
        }
        let _hosting = self.hosting.lock().unwrap_or_else(PoisonError::into_inner);
        crate::auth::mark_sealed(&self.dir.join("auth"))?;
        crash_point!();
        self.local_realms(&mut |engine| {
            engine.seal_finish();
            Ok(())
        })?;
        drop(
            self.root
                .write()
                .unwrap_or_else(PoisonError::into_inner)
                .take(),
        );
        Ok(())
    }

    /// Take the keys again, from the root key `root` (fetched again for an
    /// unseal, still held after a failed seal), and serve auth commits.
    /// The sealed mark is removed once every realm holds its keys and has
    /// written its session checkpoint.
    #[cfg(feature = "auth")]
    /// Unseal every realm with `root`. `undo` for a seal that failed, where
    /// realms may still hold their keys; else a failure seals again the
    /// realms it unsealed, so none holds its keys while the database is
    /// sealed. `core` is given for an unseal (not an undo): the keys a
    /// failure drops go with checkpoints held off, as in a seal.
    fn unseal_with(&self, root: keys::Root, core: Option<&Core>) -> Result<()> {
        let hosting = self.hosting.lock().unwrap_or_else(PoisonError::into_inner);
        let done = self
            .local_realms(&mut |engine| engine.unseal(&realm_keys(&root, engine.collection())))
            .and_then(|()| {
                crash_point!();
                crate::auth::clear_sealed(&self.dir.join("auth"))
            });
        if let Err(err) = done {
            if let Some(core) = core {
                // Checkpoints before hosting, the order a checkpoint and a
                // re-key take them in.
                drop(hosting);
                let _held = core.hold_checkpoints();
                let _hosting = self.hosting.lock().unwrap_or_else(PoisonError::into_inner);
                let _ = self.local_realms(&mut |engine| {
                    engine.seal_finish();
                    Ok(())
                });
            }
            return Err(err);
        }
        *self.root.write().unwrap_or_else(PoisonError::into_inner) = Some(root);
        self.sealed.store(false, Ordering::Release);
        self.local_realms(&mut |engine| {
            engine.resume();
            Ok(())
        })
    }

    /// Unseal: fetch the root key again from its source and check it.
    #[cfg(feature = "auth")]
    fn unseal(&self, core: &Core) -> Result<()> {
        #[cfg(feature = "split-auth")]
        if let Some(channel) = &self.channel {
            // A failed unseal in the auth process drops the keys it took:
            // no checkpoint may run there meanwhile.
            let _held = core.hold_checkpoints();
            crate::auth::split::unseal(channel)?;
            self.sealed.store(false, Ordering::Release);
            return Ok(());
        }
        let keys = self
            .keys
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .clone();
        self.unseal_with(
            keys::root_key(&keys, &self.dir.join("auth"), false)?,
            Some(core),
        )
    }

    /// Re-key: a new root key from `keys`, and new encryption keys for
    /// every realm and space. Called with writes held and every store
    /// flushed to `switched` (the switch position; [`NOT_SWITCHED`] on a
    /// replica, which learns it from its primary), and `facts` what the
    /// stores now say for the state `record`. The next generation's state
    /// rows, session checkpoints and state record are written first, under
    /// the new keys, then the key ring (the switch), then they take the
    /// current ones' place.
    ///
    /// [`NOT_SWITCHED`]: crate::core::state::NOT_SWITCHED
    #[cfg(feature = "auth")]
    fn rekey_ready(&self, keys: &Keys) -> Result<()> {
        let _hosting = self.hosting.lock().unwrap_or_else(PoisonError::into_inner);
        #[cfg(feature = "split-auth")]
        if let Some(channel) = &self.channel {
            return crate::auth::split::rekey_ready(channel, keys);
        }
        let ready = crate::auth::rekey::ready(
            &self.dir.join("auth"),
            &self.root,
            &self.keys,
            keys,
            &|f| self.local_realms(f),
        )?;
        *self.ready.lock().unwrap_or_else(PoisonError::into_inner) = Some(ready);
        // The next data key files are written, nothing else: a stop here
        // opens with the previous key, which removes them.
        stop_point!("rekey.ready");
        Ok(())
    }

    /// A re-key made ready that will not be prepared: what it wrote goes.
    #[cfg(feature = "auth")]
    fn rekey_unready(&self) {
        let _hosting = self.hosting.lock().unwrap_or_else(PoisonError::into_inner);
        #[cfg(feature = "split-auth")]
        if let Some(channel) = &self.channel {
            let _ = crate::auth::split::rekey_drop(channel);
            return;
        }
        drop(
            self.ready
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .take(),
        );
        let _ = crate::auth::rekey::drop_prepared(&|f| self.local_realms(f));
    }

    #[cfg(feature = "auth")]
    fn rekey(
        &self,
        switched: crate::core::record::Seq,
        record: Option<&crate::core::state::StateRecord>,
        facts: &[(EngineId, u32, crate::core::state::Fact)],
    ) -> std::result::Result<(), RekeyFailed> {
        let _hosting = self.hosting.lock().unwrap_or_else(PoisonError::into_inner);
        // Each space's keys go into the ring with the realms', marked as a
        // space's, and the spaces take their new keys once it is written.
        #[cfg(feature = "content")]
        let spaces = {
            let mut spaces = Vec::new();
            self.local_spaces(&mut |engine| {
                if let Some(keys) = engine.space_keys() {
                    spaces.push((
                        engine.collection() | crate::core::content_keys::SPACE_TAG,
                        keys.to_retire(),
                    ));
                }
            });
            spaces
        };
        #[cfg(not(feature = "content"))]
        let spaces = Vec::new();
        #[cfg(feature = "split-auth")]
        if let Some(channel) = &self.channel {
            let next = crate::auth::split::rekey_prepare(channel, &spaces, switched)?;
            #[cfg(feature = "content")]
            let state_key = next.as_ref().map(|c| c.state_keys(&self.db_id).current);
            #[cfg(not(feature = "content"))]
            let state_key: Option<crypt_io::Zeroizing<[u8; 32]>> = None;
            if let (Some(record), Some(key)) = (record, state_key) {
                if let Err(err) = record.write_rekeyed(key, facts, switched) {
                    let _ = record.drop_rekeyed();
                    let _ = crate::auth::split::rekey_drop(channel);
                    return Err(RekeyFailed::Before(err));
                }
            }
            crash_point!();
            // From here a failure leaves the files to the next open.
            crate::auth::split::rekey_switch(channel).map_err(RekeyFailed::After)?;
            crash_point!();
            if let Some(record) = record {
                record.rekeyed().map_err(RekeyFailed::After)?;
            }
            self.split_finished.store(false, Ordering::Release);
            #[cfg(feature = "content")]
            self.content_rekeyed(next, switched);
            #[cfg(not(feature = "content"))]
            let _ = next;
            return Ok(());
        }
        let auth_dir = self.dir.join("auth");
        let ready = self
            .ready
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .take()
            .ok_or_else(|| Error::invalid("keys", "no re-key ready"))?;
        let prepared = crate::auth::rekey::prepare(
            &self.root,
            ready,
            &|f| self.local_realms(f),
            crate::replica::KEY_LABEL,
            spaces,
            switched,
        )?;
        if let Some(record) = record {
            let key = prepared.next().state_keys(&self.db_id).current;
            if let Err(err) = record.write_rekeyed(key, facts, switched) {
                let _ = record.drop_rekeyed();
                let _ = crate::auth::rekey::drop_prepared(&|f| self.local_realms(f));
                return Err(RekeyFailed::Before(err));
            }
        }
        stop_point!("rekey.record");
        // From here a failure leaves the files to the next open.
        crate::auth::rekey::switch(&auth_dir, &self.root, &self.keys, prepared, &|f| {
            self.local_realms(f)
        })
        .map_err(RekeyFailed::After)?;
        stop_point!("rekey.switched");
        self.refresh_ship_keys();
        if let Some(record) = record {
            record.rekeyed().map_err(RekeyFailed::After)?;
        }
        #[cfg(feature = "content")]
        {
            let next = self
                .root
                .read()
                .unwrap_or_else(PoisonError::into_inner)
                .as_ref()
                .map(crate::core::content_keys::ContentRoot::of);
            if next.is_some() {
                self.content_rekeyed(next, switched);
            }
        }
        Ok(())
    }

    /// Every space whose engine is in this process, the default first.
    #[cfg(feature = "content")]
    fn local_spaces(&self, f: &mut dyn FnMut(&ContentEngine)) {
        f(&self.content);
        for engine in self.spaces.iter().filter_map(std::sync::OnceLock::get) {
            f(engine);
        }
    }

    /// After the key ring changed: every space's keys from the content
    /// root `next` of a re-key, or, with `None`, without the previous
    /// generation's once they left the ring.
    #[cfg(all(feature = "auth", feature = "content"))]
    fn content_rekeyed(
        &self,
        next: Option<crate::core::content_keys::ContentRoot>,
        switched: crate::core::record::Seq,
    ) {
        let mut current = self
            .content_root
            .write()
            .unwrap_or_else(PoisonError::into_inner);
        let Some(now) = current.as_ref() else {
            return;
        };
        let retired = next.is_none();
        let next = next.unwrap_or_else(|| now.without_retiring());
        crash_point!();
        if !retired {
            self.switched_at.store(switched, Ordering::Release);
        }
        self.local_spaces(&mut |engine| {
            if retired {
                engine.retire();
            } else {
                engine.rekey_switch(
                    crate::content::seal::space_keys(&next, engine.collection()),
                    switched,
                );
            }
        });
        *current = Some(next);
    }

    /// The switch position the state record holds: every space refuses a
    /// section under the previous keys above it.
    #[cfg(feature = "content")]
    fn set_switched_at(&self, switched: crate::core::record::Seq) {
        self.switched_at.store(switched, Ordering::Release);
        self.local_spaces(&mut |engine| engine.set_switched_at(switched));
    }

    /// Whether the last re-key has finished: the key ring holds no previous
    /// keys, after at least one re-key. With split auth, as the auth
    /// process last reported.
    #[cfg(feature = "auth")]
    fn rekey_finished(&self) -> bool {
        #[cfg(feature = "split-auth")]
        if self.channel.is_some() {
            return self.split_finished.load(Ordering::Acquire);
        }
        self.root
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .as_ref()
            .and_then(|root| root.ring.as_ref())
            .is_some_and(|ring| ring.generation > 0 && ring.retiring.is_empty())
    }

    /// Whether the key ring still holds a re-key's previous keys. Unknown
    /// (false) with split auth, whose account stores check it.
    #[cfg(feature = "auth")]
    fn ring_retiring(&self) -> bool {
        self.root
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .as_ref()
            .and_then(|root| root.ring.as_ref())
            .is_some_and(|ring| !ring.retiring.is_empty())
    }

    /// The shipment keys again from the root key and the ring, after the
    /// ring changed.
    #[cfg(feature = "auth")]
    fn refresh_ship_keys(&self) {
        let keys = self
            .root
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .as_ref()
            .map(|root| root.ship_keys(crate::replica::KEY_LABEL));
        if let Some(keys) = keys {
            *self
                .ship_keys
                .write()
                .unwrap_or_else(PoisonError::into_inner) = Some(keys);
        }
    }

    /// A replica's first shipment under the shipment key its primary's
    /// re-key took: the ring keeps that key in place of the previous one,
    /// which no longer opens a shipment here.
    #[cfg(feature = "auth")]
    fn take_next_ship_key(&self) -> Result<()> {
        let mut slot = self.root.write().unwrap_or_else(PoisonError::into_inner);
        let Some(root) = slot.as_mut() else {
            return Ok(());
        };
        let Some(next) = root.ship_keys(crate::replica::KEY_LABEL).next else {
            return Ok(());
        };
        let Some(ring) = root.ring.as_mut() else {
            return Ok(());
        };
        let mut written = ring.clone();
        written.ship = next;
        keys::write_ring(&self.dir.join("auth"), &root.key, &written)?;
        *ring = written;
        let keys = root.ship_keys(crate::replica::KEY_LABEL);
        drop(slot);
        *self
            .ship_keys
            .write()
            .unwrap_or_else(PoisonError::into_inner) = Some(keys);
        Ok(())
    }

    /// A replica's ring made a primary's (`reauthenticate`): the previous
    /// seal keys and the replica flag go, the previous file keys stay for
    /// the values the pass has not sealed again yet. Written after the
    /// checkpoint that put every applied commit in the stores.
    #[cfg(feature = "auth")]
    fn promote_ring(&self) -> Result<()> {
        let mut slot = self.root.write().unwrap_or_else(PoisonError::into_inner);
        let Some(root) = slot.as_mut() else {
            return Ok(());
        };
        let Some(ring) = root.ring.as_mut().filter(|ring| ring.replica) else {
            return Ok(());
        };
        let mut next = ring.clone();
        next.replica = false;
        for (_, keys) in &mut next.retiring {
            *keys = keys.without_seal();
        }
        keys::write_ring(&self.dir.join("auth"), &root.key, &next)?;
        *ring = next;
        Ok(())
    }

    /// After a re-key: seal the stores again under the new keys (the
    /// auth process seals its own, with split auth).
    #[cfg(feature = "auth")]
    fn reseal(&self) -> Result<()> {
        #[cfg(feature = "split-auth")]
        if self.channel.is_some() {
            #[cfg(feature = "content")]
            self.seal_content()?;
            return Ok(());
        }
        crate::auth::rekey::reseal(&|f| self.local_realms(f))?;
        #[cfg(feature = "content")]
        self.seal_content()?;
        Ok(())
    }

    /// Seal every space's values under its current keys now.
    #[cfg(feature = "content")]
    fn seal_content(&self) -> Result<()> {
        let mut result = Ok(());
        self.local_spaces(&mut |engine| {
            if result.is_ok() {
                result = engine.seal_all();
            }
        });
        result
    }

    /// Undo a seal that failed before its mark was written: the root key
    /// is still held.
    #[cfg(feature = "auth")]
    fn seal_undo(&self) -> Result<()> {
        let _ = self.seal_turns.fetch_add(1, Ordering::AcqRel);
        #[cfg(feature = "split-auth")]
        if let Some(channel) = &self.channel {
            crate::auth::split::unseal(channel)?;
            self.sealed.store(false, Ordering::Release);
            return Ok(());
        }
        let root = self
            .root
            .write()
            .unwrap_or_else(PoisonError::into_inner)
            .take();
        match root {
            Some(root) => self.unseal_with(root, None),
            // The keys were dropped: the seal took effect.
            None => Ok(()),
        }
    }

    #[cfg(feature = "content")]
    fn space(&self, collection: u32) -> Option<&ContentEngine> {
        if collection == DEFAULT_SPACE.id {
            return Some(&self.content);
        }
        self.spaces
            .iter()
            .filter_map(std::sync::OnceLock::get)
            .find(|e| e.collection() == collection)
    }
}

/// The default realm's engine: opened here, or hosted by the auth process.
#[cfg(feature = "auth")]
fn open_default_realm(
    auth_dir: &Path,
    root: Option<&keys::RealmKeys>,
    sealed: bool,
    #[cfg(feature = "split-auth")] channel: Option<&Arc<crate::auth::split::Channel>>,
    max_sessions: usize,
    store: lsm_db::LsmConfig,
    accept_state: bool,
) -> Result<AuthSlot> {
    #[cfg(feature = "split-auth")]
    if let Some(channel) = channel {
        return Ok(AuthSlot::Remote(crate::auth::split::RemoteAuth::host(
            channel,
            DEFAULT_REALM.id,
            &[],
        )?));
    }
    if root.is_none() && !sealed {
        return Err(Error::KeyUnavailable);
    }
    Ok(AuthSlot::Local(AuthEngine::open_accepting(
        &auth_dir.join("accounts"),
        root,
        DEFAULT_REALM.id,
        max_sessions,
        store,
        accept_state,
    )?))
}

/// The keys of realm `collection`: the default realm's root key is the
/// database's, a named realm's is derived from it.
#[cfg(feature = "auth")]
pub(crate) fn realm_keys(root: &keys::Root, collection: u32) -> keys::RealmKeys {
    if collection == DEFAULT_REALM.id {
        return root.realm(collection, None);
    }
    let mut label = b"nex-db 2026 realm root ".to_vec();
    label.extend_from_slice(&collection.to_be_bytes());
    root.realm(collection, Some(&label))
}

thread_local! {
    /// Commits running on this thread: a seal from inside one would wait
    /// for itself.
    #[cfg(feature = "auth")]
    static COMMITTING: Cell<usize> = const { Cell::new(0) };
}

/// Counts a commit on this thread while it lives.
#[cfg(feature = "auth")]
struct Committing;

#[cfg(feature = "auth")]
impl Committing {
    fn enter() -> Committing {
        COMMITTING.with(|c| c.set(c.get() + 1));
        Committing
    }
}

#[cfg(feature = "auth")]
impl Drop for Committing {
    fn drop(&mut self) {
        COMMITTING.with(|c| c.set(c.get().saturating_sub(1)));
    }
}

/// Put `engine` in the first free slot.
#[cfg(any(feature = "auth", feature = "content"))]
fn place<T>(slots: &[std::sync::OnceLock<T>; MAX_EXTRA], engine: T) -> Result<()> {
    let slot = slots.iter().find(|s| s.get().is_none()).ok_or_else(|| {
        Error::invalid(
            "collections",
            "at most 15 realms and 15 spaces besides the defaults",
        )
    })?;
    slot.set(engine)
        .map_err(|_| Error::invalid("collections", "hosted twice"))
}

impl Registry for Engines {
    fn after_checkpoint(&self) {
        self.report_compaction_failures();
    }

    #[cfg(feature = "auth")]
    fn seal_turn(&self) -> u64 {
        self.seal_turns.load(Ordering::Acquire)
    }

    fn get(&self, id: EngineId, collection: u32) -> Option<&dyn Engine> {
        let _ = collection;
        match id {
            #[cfg(feature = "auth")]
            EngineId::AUTH => self.realm(collection).map(AuthSlot::engine),
            #[cfg(feature = "content")]
            EngineId::CONTENT => self.space(collection).map(|e| e as &dyn Engine),
            #[cfg(any(feature = "auth", feature = "content"))]
            EngineId::COMMIT_KEYS => self
                .commit_keys
                .get()
                .filter(|e| e.collection() == collection)
                .map(|e| e as &dyn Engine),
            _ => None,
        }
    }

    #[cfg(feature = "auth")]
    fn seal_audit_from(&self, from: crate::core::record::Seq) -> Result<()> {
        let _hosting = self.hosting.lock().unwrap_or_else(PoisonError::into_inner);
        std::iter::once(&self.auth)
            .chain(self.realms.iter().filter_map(std::sync::OnceLock::get))
            .try_for_each(|realm| realm.seal_audit_from(from))
    }

    fn host(&self, collection: &Collection) -> Result<()> {
        let _hosting = self.hosting.lock().unwrap_or_else(PoisonError::into_inner);
        match collection.engine {
            #[cfg(feature = "auth")]
            EngineId::AUTH => {
                if let Some(engine) = self.realm(collection.id) {
                    return engine.adopt(&collection.definition);
                }
                #[cfg(feature = "split-auth")]
                if let Some(channel) = &self.channel {
                    let remote = crate::auth::split::RemoteAuth::host(
                        channel,
                        collection.id,
                        &collection.definition,
                    )?;
                    remote.set_gated(self.pass.load(Ordering::Acquire));
                    return place(&self.realms, AuthSlot::Remote(remote));
                }
                // Sealed, the realm opens without its keys, as every other
                // realm did.
                let root = self.realm_keys(collection.id)?;
                crash_point!();
                let dir = self.dir.join("auth").join("realms");
                fs::create_dir(&dir)?;
                let dir = dir.join(collection.id.to_string());
                fs::create_dir(&dir)?;
                let engine = AuthEngine::open_accepting(
                    &dir.join("accounts"),
                    root.as_ref(),
                    collection.id,
                    self.max_sessions,
                    self.budget.store_config(self.next_shares(false)),
                    self.accept_state,
                )?;
                crash_point!();
                engine.adopt(&collection.definition)?;
                engine.set_gated(self.pass.load(Ordering::Acquire));
                place(&self.realms, AuthSlot::Local(engine))?;
                self.rebalance()
            }
            #[cfg(feature = "content")]
            EngineId::CONTENT => {
                if let Some(engine) = self.space(collection.id) {
                    return engine.adopt(&collection.definition);
                }
                crash_point!();
                let dir = self.dir.join("content").join("spaces");
                fs::create_dir(&dir)?;
                let dir = dir.join(collection.id.to_string());
                fs::create_dir(&dir)?;
                let shares = self.next_shares(true);
                let keys = self
                    .content_root
                    .read()
                    .unwrap_or_else(PoisonError::into_inner)
                    .as_ref()
                    .map(|c| crate::content::seal::space_keys(c, collection.id));
                let engine = ContentEngine::open(
                    &dir.join("store"),
                    collection.id,
                    keys,
                    Arc::clone(&self.wake),
                    self.budget
                        .content_config(shares, self.value_files.load(Ordering::Acquire)),
                    shares,
                )?;
                crash_point!();
                engine.set_switched_at(self.switched_at.load(Ordering::Acquire));
                engine.adopt(&collection.definition)?;
                place(&self.spaces, engine)?;
                self.rebalance()
            }
            #[cfg(any(feature = "auth", feature = "content"))]
            EngineId::COMMIT_KEYS => {
                if let Some(engine) = self.commit_keys.get() {
                    if engine.collection() != collection.id {
                        return Err(Error::corrupt("the catalog (commit keys)", 0));
                    }
                    return engine.define(&collection.definition);
                }
                let engine = crate::commit_keys::CommitKeys::open(
                    &self.dir.join("keys").join("store"),
                    collection.id,
                    self.idempotency_window_ms,
                    self.budget.store_config(self.next_shares(false)),
                )?;
                engine.define(&collection.definition)?;
                crash_point!();
                self.commit_keys
                    .set(engine)
                    .map_err(|_| Error::invalid("commit keys", "hosted twice"))?;
                self.rebalance()
            }
            _ => Ok(()),
        }
    }

    fn each(&self, f: &mut dyn FnMut(&dyn Engine)) {
        #[cfg(feature = "auth")]
        {
            f(self.auth.engine());
            for engine in self.realms.iter().filter_map(std::sync::OnceLock::get) {
                f(engine.engine());
            }
        }
        #[cfg(feature = "content")]
        {
            f(&self.content);
            for engine in self.spaces.iter().filter_map(std::sync::OnceLock::get) {
                f(engine);
            }
        }
        #[cfg(any(feature = "auth", feature = "content"))]
        if let Some(engine) = self.commit_keys.get() {
            f(engine);
        }
        let _ = f;
    }

    #[cfg(feature = "split-auth")]
    fn failed(&self) -> Option<Error> {
        self.channel.as_ref().and_then(|c| c.failure())
    }

    #[cfg(feature = "split-auth")]
    fn copies_root_key(&self) -> bool {
        self.channel.is_none()
    }

    #[cfg(feature = "auth")]
    fn checkpointed(&self, floor: crate::core::record::Seq, replica: bool) -> Result<()> {
        #[cfg(feature = "content")]
        let spaces_ready = {
            let mut ready = true;
            self.local_spaces(&mut |engine| ready &= engine.ready_to_retire(floor, replica));
            ready
        };
        // What each space's pass says, counted again from its store: run
        // once every realm is ready too.
        #[cfg(feature = "content")]
        let spaces_left = || -> Result<bool> {
            let mut left = false;
            let mut counted = Ok(());
            self.local_spaces(&mut |engine| match engine.holds_under_previous() {
                Ok(found) => left |= found,
                Err(err) => counted = Err(err),
            });
            counted.map(|()| left)
        };
        #[cfg(not(feature = "content"))]
        let spaces_left = || -> Result<bool> { Ok(false) };
        #[cfg(not(feature = "content"))]
        let spaces_ready = true;
        #[cfg(feature = "split-auth")]
        if let Some(channel) = &self.channel {
            let spaces_ready = spaces_ready && !spaces_left()?;
            let retired = crate::auth::split::retire(channel, floor, spaces_ready)?;
            if retired {
                self.split_finished.store(true, Ordering::Release);
            }
            #[cfg(feature = "content")]
            if retired {
                self.content_rekeyed(None, crate::core::state::NOT_SWITCHED);
            }
            return Ok(());
        }
        let retired = crate::auth::rekey::retire(
            &self.dir.join("auth"),
            &self.root,
            floor,
            replica,
            &|f| self.local_realms(f),
            spaces_ready,
            &spaces_left,
        )?;
        #[cfg(feature = "content")]
        if retired {
            self.content_rekeyed(None, crate::core::state::NOT_SWITCHED);
        }
        let _ = retired;
        Ok(())
    }

    fn rekey_finished(&self) -> bool {
        #[cfg(feature = "auth")]
        return Engines::rekey_finished(self);
        #[cfg(not(feature = "auth"))]
        false
    }
}

/// Check the files against the state record before the log replays: the
/// catalog checkpoint is the one it names (or the next, written when a crash
/// came), and no engine's files are behind their last checkpoint or lost
/// their seal.
/// The catalog checkpoint's digest is returned when it is the record's
/// `next` one, which a stop between writing the checkpoint and recording it
/// leaves: the caller records it as the current one once the open passed.
fn check_state(
    record: &crate::core::state::StateRecord,
    catalog: &crate::core::catalog::Catalog,
    engines: &dyn Registry,
) -> Result<Option<[u8; 32]>> {
    // A missing checkpoint is recovery's to answer, as before: rebuilt
    // from a log that holds every commit (whose records are the log's
    // limit until it is authenticated), otherwise `Corrupt`.
    let mut promote = None;
    if let Some(digest) = catalog.digest() {
        if !record.allows_catalog(Some(digest)) {
            return Err(Error::WrittenByOlderVersion {
                what: "the catalog checkpoint",
            });
        }
        if record.is_catalog_next(digest) {
            promote = Some(digest);
        }
    }
    let mut failed = None;
    engines.each(&mut |engine| {
        let Some((collection, now)) = engine.state_fact() else {
            return;
        };
        let Some(fact) = record.fact(engine.id(), collection) else {
            return;
        };
        if now.floor < fact.floor {
            failed.get_or_insert(Error::corrupt(
                "a store behind its last checkpoint",
                now.floor,
            ));
        }
        if fact.sealed && !now.sealed {
            failed.get_or_insert(Error::WrittenByOlderVersion {
                what: "a content store's sealed mark",
            });
        }
    });
    failed.map_or(Ok(promote), Err)
}

/// A collection, as [`Database::collections`] lists it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CollectionInfo {
    name: String,
    kind: CollectionKind,
}

impl CollectionInfo {
    /// The collection's name.
    #[must_use]
    pub fn name(&self) -> &str {
        &self.name
    }

    /// What it holds.
    #[must_use]
    pub const fn kind(&self) -> CollectionKind {
        self.kind
    }
}

/// What a collection holds.
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum CollectionKind {
    /// A realm: accounts and sessions.
    Realm,
    /// A space: content.
    Space,
    /// An engine this build does not name.
    Other,
}

/// Opens a database with settings other than the defaults. Made by
/// [`Database::builder`].
///
/// ```no_run
/// # fn main() -> nex_db::Result<()> {
/// let db = nex_db::Database::builder("data/site")
///     .keys(nex_db::Keys::env("SITE_DB_KEY"))
///     .open()?;
/// # let _ = db;
/// # Ok(())
/// # }
/// ```
#[derive(Debug, Clone)]
#[must_use]
pub struct Builder {
    dir: std::path::PathBuf,
    keys: Keys,
    checkpoint_every: u64,
    #[cfg_attr(not(feature = "auth"), allow(dead_code))]
    max_sessions: usize,
    #[cfg(feature = "auth")]
    auth: AuthMode,
    observers: Observers,
    /// Open as a read replica.
    replica: bool,
    #[cfg_attr(not(any(feature = "auth", feature = "content")), allow(dead_code))]
    memory_budget: usize,
    #[cfg_attr(not(any(feature = "auth", feature = "content")), allow(dead_code))]
    idempotency_window: Duration,
    /// Set only by [`reauthenticate`].
    #[cfg_attr(not(feature = "auth"), allow(dead_code))]
    accept_state: bool,
    /// Tests only: skip the check for a re-key an earlier version left
    /// unfinished, to reach what lies behind it.
    #[cfg(test)]
    skip_unfinished_check: bool,
}

impl Builder {
    /// Where the auth engine runs: [`AuthMode::embedded`] (the default), or
    /// with the `split-auth` feature
    /// `AuthMode::separate_process`.
    #[cfg(feature = "auth")]
    #[cfg_attr(docsrs, doc(cfg(feature = "auth")))]
    pub fn auth(mut self, mode: AuthMode) -> Self {
        self.auth = mode;
        self
    }

    /// Where the root key comes from. The default is a key file inside the
    /// database directory; see [`Keys`].
    pub fn keys(mut self, keys: Keys) -> Self {
        self.keys = keys;
        self
    }

    /// How much log to write between checkpoints, in bytes (default 64
    /// MiB). A checkpoint writes every engine's own files and drops the log
    /// records they hold, so the log, and the time an open takes, stay
    /// bounded. Since 0.9.50 the commit that crosses the mark wakes the
    /// database's checkpoint thread and returns; a commit checkpoints on its
    /// own thread only when the log has run four marks past the last
    /// checkpoint, so writes faster than checkpoints still keep it bounded.
    /// A checkpoint also runs at close.
    pub fn checkpoint_every(mut self, bytes: u64) -> Self {
        self.checkpoint_every = bytes;
        self
    }

    /// Most sessions (and revocation tombstones) the auth engine holds at
    /// once (default 1,000,000; at most 4,294,967,295). Past it, issuing a
    /// session fails with [`Error::Busy`] until expired ones are reclaimed.
    /// A revocation is held a day at most, never past its session's expiry.
    /// Memory follows the sessions held, not this limit, so a high limit
    /// costs nothing until it is used; the limit keeps a flood of sign-ins
    /// from taking all of it. One account holds at most 1,000 live sessions
    /// and 16 live single-use tokens; a new one evicts its oldest.
    pub fn max_sessions(mut self, n: usize) -> Self {
        self.max_sessions = n.clamp(1, u32::MAX as usize);
        self
    }

    /// The memory the database's caches and write buffers may hold, in
    /// bytes (default 64 MiB, at least 4 MiB; a smaller figure is raised to
    /// it). Since 0.9.11.
    ///
    /// Half is one block cache that every store shares, a quarter the
    /// stores' write buffers (at most 4 MiB and at least 256 KiB each), and
    /// an eighth each the spaces' entry caches and route caches. The shares
    /// are divided evenly across the realms and spaces and set again when
    /// one is added. The rest of what the database holds is reported in
    /// [`Memory`](crate::Memory). The snapshot overlay, the change feed, and
    /// sessions are bounded on their own. The stores' block indexes are
    /// read through the block cache in parts, so the budget bounds them
    /// too; each run's top level stays in memory
    /// ([`store_index_bytes`](crate::Memory::store_index_bytes), about a
    /// 64th of the index). The search index (with searchable fields) grows
    /// with the data. A larger budget keeps more of a large database's
    /// reads in memory; a smaller one reads more from the files.
    ///
    /// ```no_run
    /// # fn main() -> nex_db::Result<()> {
    /// let db = nex_db::Database::builder("data/site")
    ///     .memory_budget(256 * 1024 * 1024)
    ///     .open()?;
    /// assert_eq!(db.memory().budget_bytes(), 256 * 1024 * 1024);
    /// # Ok(())
    /// # }
    /// ```
    pub fn memory_budget(mut self, bytes: usize) -> Self {
        self.memory_budget = bytes;
        self
    }

    /// How long an idempotency key of
    /// `commit_with` is kept (default 24 hours, at
    /// least 1 second). A key used again within the window commits
    /// nothing; after it, the key is new again. Since 0.9.29.
    ///
    /// Each key held takes about 100 bytes of store (an estimate), so the
    /// store holds about the keyed commits of one window.
    pub fn idempotency_window(mut self, window: Duration) -> Self {
        self.idempotency_window = window.max(Duration::from_secs(1));
        self
    }

    /// Report commits, errors, and security events to `observer`. See
    /// [`Observer`].
    pub fn observer(mut self, observer: impl Observer) -> Self {
        self.observers = Observers(Some(std::sync::Arc::new(observer)));
        self
    }

    /// Open (or create) the database.
    ///
    /// # Errors
    ///
    /// As [`open`](crate::open). [`Error::KeyUnavailable`] also when the key
    /// is not the one the database was created with.
    pub fn open(self) -> Result<Database> {
        Database::open_with(self)
    }

    /// Open the directory as a read replica (0.8): see
    /// [`Replica`](crate::Replica). The keys must be the primary's.
    ///
    /// # Errors
    ///
    /// - [`Error::Invalid`] when the directory holds no database (a replica
    ///   starts from a restored backup of its primary), holds revocations
    ///   still to apply again after a restore to an earlier point (restore
    ///   with `RestorePoint::Latest`), or the auth engine runs in its own
    ///   process.
    /// - As [`open`](Self::open).
    pub fn open_replica(mut self) -> Result<crate::Replica> {
        self.replica = true;
        crate::Replica::new(Database::open_with(self)?).map_err(Error::at_open)
    }
}

/// Most sessions (and revocation tombstones) the auth engine holds at once,
/// by default. Staging refuses a session past the limit; the session table
/// has room for twice as many, so a commit that was staged in time always
/// applies.
const DEFAULT_MAX_SESSIONS: usize = 1_000_000;

/// The memory budget when none is set: 64 MiB. See
/// [`Builder::memory_budget`].
pub(crate) const DEFAULT_MEMORY_BUDGET: usize = 64 * 1024 * 1024;

/// How long an idempotency key is kept unless the builder says otherwise.
const DEFAULT_IDEMPOTENCY_WINDOW: Duration = Duration::from_secs(24 * 60 * 60);

/// An open database.
///
/// `Database` is `Send` and `Sync`: share it between threads by reference or
/// behind an `Arc`. Dropping it writes the engines' buffered changes to their
/// own files (best effort; the commit log already holds them) and releases
/// the directory.
pub struct Database {
    inner: Arc<Inner>,
    /// True for the handle `open` returned. Other handles (the scheduler's)
    /// neither stop the scheduler nor checkpoint when dropped.
    owner: bool,
    /// Fires scheduled publishing; stopped when the owner is dropped.
    #[cfg(feature = "content")]
    scheduler: Option<crate::content::schedule::Scheduler>,
    /// Runs the checkpoints commits ask for; stopped when the owner is
    /// dropped.
    checkpointer: Option<std::thread::JoinHandle<()>>,
}

/// What every handle of one open database shares.
pub(crate) struct Inner {
    engines: Engines,
    core: Core,
    observers: Observers,
}

impl fmt::Debug for Database {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Database")
            .field("dir", &self.inner.core.dir())
            .field("visible", &self.inner.core.visible())
            .field("halted", &self.inner.core.halted())
            .finish_non_exhaustive()
    }
}

impl Database {
    /// Open (or create) the database in `path`. Same as [`open`](crate::open).
    ///
    /// # Errors
    ///
    /// See [`open`](crate::open).
    pub fn open(path: impl AsRef<Path>) -> Result<Database> {
        Database::builder(path).open()
    }

    /// A builder for opening the database in `path` with settings other than
    /// the defaults.
    pub fn builder(path: impl AsRef<Path>) -> Builder {
        Builder {
            dir: path.as_ref().to_path_buf(),
            keys: Keys::default(),
            checkpoint_every: CHECKPOINT_EVERY,
            max_sessions: DEFAULT_MAX_SESSIONS,
            #[cfg(feature = "auth")]
            auth: AuthMode::default(),
            observers: Observers::default(),
            replica: false,
            memory_budget: DEFAULT_MEMORY_BUDGET,
            idempotency_window: DEFAULT_IDEMPOTENCY_WINDOW,
            accept_state: false,
            #[cfg(test)]
            skip_unfinished_check: false,
        }
    }

    /// Open with `builder`. Stored data that fails a check here keeps the
    /// database closed: [`Error::Corrupt`].
    fn open_with(builder: Builder) -> Result<Database> {
        Self::open_checked(builder).map_err(Error::at_open)
    }

    fn open_checked(builder: Builder) -> Result<Database> {
        let (core, new_database) = Core::open(&builder.dir)?;
        core.set_checkpoint_every(builder.checkpoint_every);
        // What a crash left of temporary files, once the log has shown
        // this is a database, and before any engine, the auth process, or
        // the checkpoint thread writes: never in the directory itself.
        if !new_database {
            let report = &mut |event: crate::observe::StorageEvent| {
                builder.observers.storage(&event);
            };
            let auth = builder.dir.join("auth");
            fs::remove_leftovers(&builder.dir.join("core"), &fs::CORE_FILES, report);
            fs::remove_leftovers(&auth, &fs::AUTH_FILES, report);
            for collection in core.catalog().collections() {
                if collection.engine == EngineId::AUTH && collection.id != DEFAULT_REALM.id {
                    let realm = auth.join("realms").join(collection.id.to_string());
                    fs::remove_leftovers(&realm, &fs::REALM_FILES, report);
                }
            }
        }
        if builder.replica {
            if new_database {
                return Err(Error::invalid(
                    "replica",
                    "start from a restored backup of the primary",
                ));
            }
            if crate::backup::removals_waiting(core.dir())? {
                return Err(Error::invalid(
                    "replica",
                    "restored to an earlier point: restore with RestorePoint::Latest",
                ));
            }
            #[cfg(feature = "split-auth")]
            if !matches!(builder.auth.0, crate::auth::mode::Mode::Embedded) {
                return Err(Error::invalid(
                    "replica",
                    "the auth engine must be embedded in a replica",
                ));
            }
            core.set_replica();
        }
        let dir = core.dir().to_path_buf();
        let auth_dir = dir.join("auth");
        fs::create_dir(&auth_dir)?;
        // The database id every check of its state binds (0.9.57): drawn by
        // a new database before anything else is written, and by
        // `reauthenticate` for a database made before 0.9.57, which writes
        // it only once the whole open has passed.
        let (db_id, id_pending) = if new_database {
            (keys::create_id(&auth_dir)?, false)
        } else {
            match keys::read_id(&auth_dir)? {
                id if id != keys::DbId::default() || !builder.accept_state => (id, false),
                _ => (keys::draw_id()?, true),
            }
        };
        // A directory `restore_unauthenticated` made stays closed until it
        // is accepted as it is: answered before any store opens, so no
        // store's own check answers first. Sealed, it opens sealed as
        // before (accepting needs it unsealed).
        #[cfg(any(
            feature = "content",
            all(feature = "auth", not(feature = "split-auth"))
        ))]
        {
            #[cfg(feature = "auth")]
            let sealed_dir = crate::auth::is_sealed(&auth_dir);
            #[cfg(not(feature = "auth"))]
            let sealed_dir = false;
            if !builder.accept_state
                && !sealed_dir
                && auth_dir
                    .join(crate::backup_record::UNAUTHENTICATED_FILE)
                    .exists()
            {
                return Err(Error::BackupBeforeAuthentication);
            }
        }
        // The first open after a restore: what the restored files are now,
        // read before any store opens (with split auth, before the auth
        // process opens its own), and checked under the key below.
        let restored_live =
            match fs::read_optional(&auth_dir.join(crate::backup_record::RESTORED_FILE))? {
                Some(bytes)
                    if !builder.accept_state
                        && !auth_dir.join(crate::core::state::STATE_FILE).exists() =>
                {
                    let restored = crate::backup_record::Restored::decode(&bytes)?;
                    Some(crate::backup::live_digests(&dir, &restored)?)
                }
                _ => None,
            };
        // The memory budget; an auth process takes its part of it.
        #[cfg(feature = "split-auth")]
        let (budget, auth_budget) = match &builder.auth.0 {
            crate::auth::mode::Mode::Separate(_) => {
                crate::budget::Budget::without_auth(builder.memory_budget)
            }
            crate::auth::mode::Mode::Embedded => {
                (crate::budget::Budget::new(builder.memory_budget), 0)
            }
        };
        #[cfg(all(
            any(feature = "auth", feature = "content"),
            not(feature = "split-auth")
        ))]
        let budget = crate::budget::Budget::new(builder.memory_budget);
        #[cfg(feature = "split-auth")]
        let channel = match &builder.auth.0 {
            crate::auth::mode::Mode::Separate(program) => Some(crate::auth::split::start(
                program.as_deref(),
                &dir,
                &builder.keys,
                new_database,
                builder.max_sessions,
                auth_budget,
            )?),
            crate::auth::mode::Mode::Embedded => None,
        };
        #[cfg(not(feature = "split-auth"))]
        let channel: Option<()> = None;
        // A build without the auth engine still checks the key, so the
        // database never opens under the wrong one. With split auth only
        // the auth process reads it.
        #[cfg_attr(not(feature = "auth"), allow(unused_variables))]
        let root = match &channel {
            Some(_) => None,
            None => Some(keys::Root {
                id: db_id,
                ..keys::root_key(&builder.keys, &auth_dir, new_database)?
            }),
        };
        let ship_keys = root
            .as_ref()
            .map(|root| root.ship_keys(crate::replica::KEY_LABEL));
        // The state record's keys, from the current generation's content
        // root and the database id. With split auth this process holds no
        // root key; the auth process hands over the content root.
        let state_keys = root.as_ref().map(|root| root.state_keys(&db_id));
        // A sealed database checks its key, as above, and then opens its
        // realms without it. With split auth the auth process does the same
        // and says so.
        #[cfg(feature = "auth")]
        let sealed = match &channel {
            #[cfg(feature = "split-auth")]
            Some(channel) => crate::auth::split::sealed(channel)?,
            #[cfg(not(feature = "split-auth"))]
            Some(()) => false,
            None => crate::auth::is_sealed(&auth_dir),
        };
        // With split auth the auth process derives the content keys and
        // hands them over: they derive no auth key.
        #[cfg(feature = "content")]
        let content_root = match &channel {
            #[cfg(feature = "split-auth")]
            Some(channel) => Some(crate::auth::split::content_keys(channel)?),
            _ => root
                .as_ref()
                .map(crate::core::content_keys::ContentRoot::of),
        };
        #[cfg(feature = "content")]
        let state_keys = state_keys.or_else(|| content_root.as_ref().map(|c| c.state_keys(&db_id)));
        // Before any store opens, from the key ring alone; with split auth
        // the auth process runs the same function.
        #[cfg(test)]
        let checked = !builder.skip_unfinished_check;
        #[cfg(not(test))]
        let checked = true;
        if checked {
            crate::core::keys::check_ring_at_open(
                root.as_ref().and_then(|root| root.ring.as_ref()),
                new_database,
                builder.replica || builder.accept_state,
            )?;
        }
        #[cfg(feature = "auth")]
        let root = if sealed { None } else { root };
        #[cfg(feature = "auth")]
        let auth_lock = match &channel {
            Some(_) => None,
            None => Some(crate::auth::lock_auth(&auth_dir)?),
        };
        // The default realm and space open with their shares of the
        // budget; every share is set again once the catalog's collections
        // are hosted.
        #[cfg(any(feature = "auth", feature = "content"))]
        let shares = budget.shares(2, 1);
        // Value files take effect at the open after the catalog holds the
        // bit: the stores open before the log is replayed.
        #[cfg(feature = "content")]
        let value_files =
            core.catalog().features() & crate::core::catalog::FEATURE_VALUE_FILES != 0;
        #[cfg(feature = "auth")]
        let auth = open_default_realm(
            &auth_dir,
            root.as_ref()
                .map(|root| realm_keys(root, DEFAULT_REALM.id))
                .as_ref(),
            sealed,
            #[cfg(feature = "split-auth")]
            channel.as_ref(),
            builder.max_sessions,
            budget.store_config(shares),
            builder.accept_state,
        )?;

        #[cfg(feature = "content")]
        let wake = Arc::new(crate::content::schedule::Wake::default());
        let engines = Engines {
            dir: dir.clone(),
            db_id,
            #[cfg(feature = "auth")]
            auth,
            #[cfg(feature = "auth")]
            _auth_lock: auth_lock,
            #[cfg(feature = "auth")]
            root: RwLock::new(root),
            #[cfg(feature = "auth")]
            keys: RwLock::new(builder.keys.clone()),
            #[cfg(feature = "auth")]
            sealed: AtomicBool::new(sealed),
            #[cfg(feature = "auth")]
            sealing: Mutex::new(()),
            reapplying: Mutex::new(()),
            #[cfg(feature = "auth")]
            seal_turns: AtomicU64::new(0),
            rekeying: std::sync::RwLock::new(()),
            #[cfg(feature = "auth")]
            ready: Mutex::new(None),
            #[cfg(feature = "content")]
            switched_at: std::sync::atomic::AtomicU64::new(crate::core::state::NOT_SWITCHED),
            #[cfg(feature = "split-auth")]
            split_finished: AtomicBool::new(false),
            #[cfg(feature = "split-auth")]
            channel,
            #[cfg(feature = "auth")]
            max_sessions: builder.max_sessions,
            #[cfg(feature = "auth")]
            accept_state: builder.accept_state,
            #[cfg(feature = "auth")]
            pass: AtomicBool::new(false),
            #[cfg(feature = "auth")]
            realms: [const { std::sync::OnceLock::new() }; MAX_EXTRA],
            #[cfg(feature = "content")]
            content: ContentEngine::open(
                &dir.join("content").join("store"),
                DEFAULT_SPACE.id,
                content_root
                    .as_ref()
                    .map(|c| crate::content::seal::space_keys(c, DEFAULT_SPACE.id)),
                Arc::clone(&wake),
                budget.content_config(shares, value_files),
                shares,
            )?,
            #[cfg(feature = "content")]
            spaces: [const { std::sync::OnceLock::new() }; MAX_EXTRA],
            #[cfg(feature = "content")]
            content_root: std::sync::RwLock::new(content_root),
            #[cfg(feature = "content")]
            wake,
            #[cfg(feature = "content")]
            value_files: AtomicBool::new(value_files),
            hosting: Mutex::new(()),
            #[cfg(any(feature = "auth", feature = "content"))]
            budget,
            #[cfg(any(feature = "auth", feature = "content"))]
            commit_keys: std::sync::OnceLock::new(),
            #[cfg(any(feature = "auth", feature = "content"))]
            idempotency_window_ms: u64::try_from(builder.idempotency_window.as_millis())
                .unwrap_or(u64::MAX),
            ship_keys: std::sync::RwLock::new(ship_keys),
            observers: builder.observers.clone(),
            compaction_failures: Mutex::new(Vec::new()),
        };
        #[cfg(any(feature = "auth", feature = "content"))]
        engines.rebalance()?;
        // Collections the catalog already holds get their engines before
        // the log replays into them; ones the log defines, as it replays.
        for collection in core.catalog().collections() {
            engines.host(&collection)?;
        }
        if let Some(from) = core.catalog().sealed_audit_from() {
            engines.seal_audit_from(from)?;
        }
        let mut accepted_before_open = None;
        let mut promote_catalog = None;
        let mut first_after_restore = false;
        if let Some(state_keys) = state_keys {
            let key = state_keys.current.clone();
            let auth = builder.dir.join("auth");
            let accept = builder.accept_state;
            // Accepting, a record that does not check is replaced: only its
            // last acceptance is carried over, when it can be read.
            let opened = match crate::core::state::StateRecord::open(&auth, &state_keys) {
                Ok(opened) => opened,
                Err(_) if accept => None,
                // Under no key that counts: `WrittenByOlderVersion`. One
                // that checks but does not decode: `Corrupt`.
                Err(err) => return Err(err),
            };
            let accepted_before = opened.as_ref().and_then(|r| r.accepted());
            // Accepting replaces the record, but not one that says a re-key
            // finished: checked against the ring below.
            #[cfg(feature = "auth")]
            let accepted_finished = accept && opened.as_ref().is_some_and(|r| r.finished());
            // A database restored from a backup without a record stays
            // closed until it is accepted as it is.
            if !accept
                && auth
                    .join(crate::backup_record::UNAUTHENTICATED_FILE)
                    .exists()
            {
                return Err(Error::BackupBeforeAuthentication);
            }
            // A restored database: what the restore read is checked under
            // the key, and its state record then made from the stores.
            let restored = match fs::read_optional(&auth.join(crate::backup_record::RESTORED_FILE))?
            {
                Some(bytes) if opened.is_none() && !accept => {
                    let restored = crate::backup_record::Restored::decode(&bytes)?;
                    restored.check(&key)?;
                    restored.check_live(restored_live.as_deref().unwrap_or_default())?;
                    crate::backup::check_restored_log(
                        &restored,
                        &builder.dir.join("core").join("log"),
                    )?;
                    true
                }
                _ => false,
            };
            let record = match opened {
                Some(record) if !accept => {
                    promote_catalog = check_state(&record, core.catalog(), &engines)?;
                    record
                }
                Some(_) => crate::core::state::StateRecord::new(&auth, key),
                None if new_database && !accept && !restored => {
                    crate::core::state::StateRecord::create(&auth, key)?
                }
                None if new_database || accept || restored => {
                    crate::core::state::StateRecord::new(&auth, key)
                }
                None => {
                    // Stores that hold a state row were written by 0.9.57
                    // or later, which wrote the record first: it was
                    // removed.
                    let mut holds = false;
                    engines.each(&mut |e| holds |= e.holds_state());
                    return Err(if holds {
                        Error::WrittenByOlderVersion {
                            what: "the database's state record (missing beside stores that hold \
                                   authenticated state)",
                        }
                    } else {
                        Error::Unauthenticated {
                            what: "the database",
                        }
                    });
                }
            };
            // A key ring that still holds the previous keys of a re-key the
            // record marks finished: a ring from before it finished, put
            // back. Split auth: the auth process's account stores check it.
            #[cfg(feature = "auth")]
            if (record.finished() || accepted_finished) && engines.ring_retiring() {
                return Err(Error::WrittenByOlderVersion {
                    what: crate::core::state::RING_AFTER_FINISH,
                });
            }
            #[cfg(feature = "content")]
            engines.set_switched_at(record.switched());
            core.set_state(Arc::new(record));
            accepted_before_open = accepted_before;
            first_after_restore = restored;
        }

        // After a restore the log stays whole until the state record is
        // written: a stop before leaves the next open the log the restore
        // wrote to check again.
        core.recover_cut(
            &engines,
            new_database,
            &[DEFAULT_REALM, DEFAULT_SPACE],
            !first_after_restore,
        )?;
        let auth_dir = builder.dir.join("auth");
        let restored_file = auth_dir.join(crate::backup_record::RESTORED_FILE);
        let unauthenticated_file = auth_dir.join(crate::backup_record::UNAUTHENTICATED_FILE);
        // A catalog checkpoint a stop left written but not yet recorded as
        // the current one: recorded now that the open passed, unless
        // recovery replaced it meanwhile.
        if let (Some(digest), Some(record)) = (promote_catalog, core.state_record()) {
            record.promote_catalog(digest)?;
        }
        if builder.accept_state || (core.state_record().is_some() && restored_file.exists()) {
            // The files as they are become the authenticated state: the
            // catalog checkpoint, and every store after a checkpoint.
            // Accepting, the record is written last, after the id and the
            // state rows: a stop before it leaves a database that does not
            // open until it is accepted again, never one accepted without
            // a trace.
            if builder.accept_state {
                // The acceptance stays visible in the record: when, and how
                // many stores it took as they stood.
                let mut stores = 0u32;
                engines.each(&mut |e| stores += u32::from(e.state_fact().is_some()));
                if let Some(record) = core.state_record() {
                    record.note_accepted(crate::core::now_ms(), stores, accepted_before_open);
                }
                // Everything checked: the id, then the stores' state rows,
                // then the record at the checkpoint, each binding the id.
                if id_pending {
                    keys::write_id(&auth_dir, db_id)?;
                    stop_point!("accept.id");
                }
                let mut released = Ok(());
                engines.each(&mut |e| {
                    if released.is_ok() {
                        released = e.release_state();
                    }
                });
                released?;
                stop_point!("accept.rows");
            }
            if let Some(digest) = core.catalog().digest() {
                core.state_record()
                    .ok_or(Error::KeyUnavailable)?
                    .catalog_written(digest)?;
            }
            core.checkpoint(&engines, true)?;
            // A replica made a primary: its previous seal keys go, now that
            // every commit it applied is in the stores.
            #[cfg(feature = "auth")]
            if builder.accept_state {
                engines.promote_ring()?;
            }
            // A stop here leaves the state record written and the restore's
            // files in place: the next open checks them again.
            crash_point!();
            // Checked, or accepted: the restore's files go.
            for file in [&restored_file, &unauthenticated_file] {
                crate::backup_record::remove_synced(file)?;
            }
        }
        for expected in [DEFAULT_REALM, DEFAULT_SPACE] {
            // A default collection keeps its id, engine, and name; its
            // definition (a realm's policy) may change.
            let found = core.catalog().collection(expected.id);
            if !found.is_some_and(|c| c.engine == expected.engine && c.name == expected.name) {
                return Err(Error::corrupt("the catalog (default collections)", 0));
            }
        }
        // Unix only: a directory or key file others can read, reported and
        // left as it is; `auth` too when it could not be narrowed.
        let auth = builder.dir.join("auth");
        for path in [builder.dir.as_path(), auth.as_path()]
            .into_iter()
            .chain(builder.keys.key_file_path())
        {
            if let Some(mode) = fs::open_to_others(path) {
                builder
                    .observers
                    .storage(&crate::observe::StorageEvent::OpenToOthers {
                        path: path.to_path_buf(),
                        mode,
                    });
            }
        }
        #[cfg_attr(not(feature = "content"), allow(unused_mut))]
        let mut db = Database {
            inner: Arc::new(Inner {
                engines,
                core,
                observers: builder.observers,
            }),
            owner: true,
            #[cfg(feature = "content")]
            scheduler: None,
            checkpointer: None,
        };
        if builder.replica {
            // A replica changes only by following its primary: no
            // revocations to apply again (refused above), and no schedules
            // fired here (the primary fires them as commits it ships).
            return Ok(db);
        }
        // A restored database applies again the revocations made after its
        // restore point, before anything else. Sealed, at the unseal.
        // Nobody holds the database yet, and no thread of its own has
        // started; held all the same, so nothing but the pass is served.
        #[cfg(feature = "auth")]
        if !sealed {
            db.inner.engines.set_pass(true);
            db.reapply_pending()?;
            db.inner.engines.set_pass(false);
            db.mark_unfinished_rekey()?;
        } else if crate::backup::removals_waiting(db.path())? {
            // Opened sealed with removals waiting: held from the open, so
            // no call passes the gate before the unseal takes the keys and
            // goes on to read them while the pass runs. Let go only when a
            // pass ends well.
            db.inner.engines.set_pass(true);
        }
        #[cfg(not(feature = "auth"))]
        db.reapply_pending()?;
        #[cfg(feature = "content")]
        {
            db.scheduler = Some(crate::content::schedule::Scheduler::start(Arc::clone(
                &db.inner,
            ))?);
        }
        db.checkpointer = start_checkpointer(&db.inner);
        Ok(db)
    }

    /// A primary that opens with a re-key unfinished: every realm and
    /// space that has had no section under the new keys since the open gets
    /// one, as the re-key's own commit gives it. A replica drops the
    /// previous keys, and learns the switch, only from such a section; a
    /// stop between the switch and that commit would otherwise leave an
    /// idle realm without one. Split auth has no replicas.
    #[cfg(feature = "auth")]
    fn mark_unfinished_rekey(&self) -> Result<()> {
        let engines = &self.inner.engines;
        #[cfg(feature = "split-auth")]
        if engines.channel.is_some() {
            return Ok(());
        }
        if !engines.ring_retiring() {
            return Ok(());
        }
        let mut realms = Vec::new();
        engines.local_realms(&mut |engine| {
            if !engine.marked_since_open()? {
                realms.push(engine.collection());
            }
            Ok(())
        })?;
        #[cfg(feature = "content")]
        let mut spaces = Vec::new();
        #[cfg(feature = "content")]
        engines.local_spaces(&mut |engine| {
            if !engine.marked_since_open() {
                spaces.push(engine.collection());
            }
        });
        #[cfg(feature = "content")]
        let none = realms.is_empty() && spaces.is_empty();
        #[cfg(not(feature = "content"))]
        let none = realms.is_empty();
        if none {
            return Ok(());
        }
        let mut told = Vec::new();
        let done = self.commit_told(&mut told, &mut |tx: &mut Transaction<'_>| {
            for &realm in &realms {
                tx.auth_of(realm).mark_rekeyed()?;
            }
            #[cfg(feature = "content")]
            for &space in &spaces {
                tx.content_of(space).mark_rekeyed();
            }
            Ok(())
        });
        self.tell_kept(told, &done);
        done.map(|_| ())
    }

    /// Another handle of the database `inner` belongs to, for the database's
    /// own threads.
    #[cfg(feature = "content")]
    pub(crate) fn handle(inner: Arc<Inner>) -> Database {
        Database {
            inner,
            owner: false,
            scheduler: None,
            checkpointer: None,
        }
    }

    /// Back the database up into `to` while it runs.
    ///
    /// Into an empty directory (or one that does not exist), this writes a
    /// full backup: every store as of the last commit (the base) and the
    /// commit log from the oldest record the database keeps. It copies
    /// while writes go on; writes wait for a moment at the base and at the
    /// end, for the commits made meanwhile and the key files. While a store
    /// is copied, a write to it keeps first what its keys held, up to
    /// 64 MiB for the whole backup; past that the backup copies every store
    /// again with writes waiting, as it does for split auth's part. Into a
    /// directory that already holds
    /// a backup of this database, it adds the commits made since, and
    /// [`restore`](crate::restore) can then reach any commit in between.
    /// It copies the commits already made while writes go on; writes wait
    /// only for the ones made meanwhile and for the key files. One backup
    /// at a time goes into a directory. Data stays as the database stores it: auth records sealed,
    /// content as stored. The root key is copied only for a database whose
    /// key lives in its own directory ([`BackupInfo::holds_key`](crate::BackupInfo::holds_key)).
    ///
    /// A store takes one copy at a time: a first backup that starts while
    /// another first backup (into another directory) is copying a store
    /// copies that store in its last step instead, with writes waiting for
    /// the copy. Run first backups one after another to keep that wait
    /// short.
    ///
    /// A backup of a sealed database restores to a database that opens
    /// sealed; unseal it as the original. A seal never waits for a backup
    /// (0.9.56): a backup, first or later, fails when the database is
    /// sealed or unsealed while it runs, and leaves a directory that
    /// restores whole, a later one to its last finished step. A later
    /// backup into a directory whose first backup was taken sealed fails
    /// once auth changes were committed since: back up into a new directory
    /// then.
    ///
    /// While a first backup copies, the database keeps every log record
    /// from where the backup started, and commits go on, so the log grows.
    /// Back up to another disk than the database's, or check first that the
    /// backup's disk has room for the whole database: a commit that meets
    /// a full disk stops writes. A first backup that fails removes what it
    /// wrote.
    ///
    /// ```no_run
    /// # fn main() -> nex_db::Result<()> {
    /// let db = nex_db::open("data/site")?;
    /// let first = db.backup("backups/site")?;
    /// // Later: add what was committed since.
    /// let later = db.backup("backups/site")?;
    /// assert!(later.incremental() && later.base() == first.base());
    /// # Ok(())
    /// # }
    /// ```
    ///
    /// # Errors
    ///
    /// - [`Error::Invalid`] when `to` holds something that is not a backup, a
    ///   backup of another database, or one the log has moved past (a
    ///   checkpoint dropped commits it lacks), or a first backup taken
    ///   sealed with auth changes since: back up into a new directory. Also
    ///   when the database was sealed or unsealed while a backup ran: take
    ///   it again. And while sealed, when a data key slot in use
    ///   changed since the directory's last backup: refused before anything
    ///   is written there. Unseal and take it again, or back up into a new
    ///   directory and keep this one until the damage is repaired, since it
    ///   may hold the only good copy of the slot. Since 0.9.59, on a
    ///   restored database opened sealed whose removals made after the
    #[cfg_attr(
        feature = "auth",
        doc = "  restore point are not applied yet: [`unseal`](Self::unseal)"
    )]
    #[cfg_attr(
        not(feature = "auth"),
        doc = "  restore point are not applied yet: `unseal` (auth builds)"
    )]
    ///   applies them; nothing was written.
    /// - [`Error::Locked`] when another backup into `to`, or a restore from
    ///   it, is running, from this process or another: the directory was
    ///   not changed. Try again once it has finished.
    /// - [`Error::Storage`] when a file cannot be read or written.
    pub fn backup(&self, to: impl AsRef<Path>) -> Result<crate::BackupInfo> {
        // A restored database whose removals are not applied yet holds the
        // restore point's state, and the removals wait apart from the log
        // a backup copies: such a backup would give them back. Only a
        // restore makes the folder, and only a pass that ended well
        // removes it, so asking once, before anything is written, holds.
        if crate::backup::removals_waiting(self.path())? {
            return Err(Error::invalid(
                "backup",
                "the removals made after the restore point are not applied yet; unseal first",
            ));
        }
        // A re-key waits for a backup; a seal does not (see `backup`).
        let keys = self
            .inner
            .engines
            .rekeying
            .read()
            .unwrap_or_else(PoisonError::into_inner);
        // Told once the lock is let go, also when the backup failed: an
        // observer may seal, back up, re-key, or read and write.
        let found = std::cell::RefCell::new(Vec::new());
        let result = crate::backup::backup(
            &self.inner.core,
            &self.inner.engines,
            self.inner.core.dir(),
            to.as_ref(),
            &|event| {
                if let crate::observe::StorageEvent::DataKeySlotDamaged { file, slot, kept } = event
                {
                    found.borrow_mut().push((file.clone(), *slot, *kept));
                }
            },
        );
        drop(keys);
        for (file, slot, kept) in found.into_inner() {
            self.inner
                .observers
                .storage(&crate::observe::StorageEvent::DataKeySlotDamaged { file, slot, kept });
        }
        result
    }

    /// True when the catalog holds collection `id` of `engine`.
    #[cfg_attr(not(feature = "auth"), allow(dead_code))]
    pub(crate) fn catalog_binds(&self, id: u32, engine: crate::engine::EngineId) -> bool {
        self.inner.core.catalog().binds(id, engine)
    }

    /// The directory the database lives in.
    #[must_use]
    pub fn path(&self) -> &Path {
        self.inner.core.dir()
    }

    /// Whether the database serves writes: [`Health::ReadOnly`] after a
    /// failed write, until the process restarts.
    ///
    /// A background compaction that failed since the last look is not a
    /// change of health, since reads and writes go on; it is reported to the
    /// observer as [`StorageEvent::CompactionFailed`](crate::StorageEvent).
    #[must_use]
    pub fn health(&self) -> Health {
        let _ = self.inner.engines.report_compaction_failures();
        if self.inner.core.halted() || self.inner.engines.failed().is_some() {
            Health::ReadOnly {
                reason: "a write could not be made durable; copy the database directory before \
                         restarting (docs/RECOVERY.md)",
            }
        } else {
            Health::Ready
        }
    }

    /// Background compactions that failed since the database opened, over
    /// every store this process opens (0.9.50). Each failure not reported
    /// yet is reported to the observer first, as
    /// [`health`](Self::health) does. Nothing is lost by a failed
    /// compaction, but a count that keeps rising means one store cannot
    /// compact (a full disk, a damaged run) and its runs, and the cost of a
    /// read, grow: alert on any count above 0. Stores in a split auth
    /// process are not counted.
    #[must_use]
    pub fn compaction_failures(&self) -> u64 {
        self.inner.engines.report_compaction_failures()
    }

    /// What the database holds in memory now, by structure: see
    /// [`Memory`](crate::Memory). For a metrics loop, not for each request.
    ///
    /// ```
    /// # let dir = std::env::temp_dir().join(format!("nex-db-memory-{}", std::process::id()));
    /// # let _ = std::fs::remove_dir_all(&dir);
    /// let db = nex_db::open(&dir)?;
    /// let memory = db.memory();
    /// assert_eq!(memory.snapshot_keys(), 0); // no snapshot is running
    /// # drop(db);
    /// # let _ = std::fs::remove_dir_all(&dir);
    /// # Ok::<(), nex_db::Error>(())
    /// ```
    #[must_use]
    pub fn memory(&self) -> crate::Memory {
        let mut out = crate::Memory::default();
        self.inner
            .engines
            .each(&mut |engine| engine.memory(&mut out));
        out.ship_buffer_bytes = self.inner.core.ship_buffer_bytes();
        (out.feed_bytes, out.feed_commits) = self.inner.core.feed().usage();
        #[cfg(any(feature = "auth", feature = "content"))]
        {
            let budget = &self.inner.engines.budget;
            out.budget_bytes = budget.total();
            out.store_buffer_bytes += budget.block_cache().capacity();
            out.store_cache_bytes += budget.block_cache().bytes();
        }
        out
    }

    #[cfg_attr(not(feature = "auth"), allow(dead_code))]
    pub(crate) fn observers(&self) -> &Observers {
        &self.inner.observers
    }

    /// Write the commits after `after` to `out` as one shipment for a read
    /// replica, and return the position of the last commit in it (`after`
    /// when there is nothing new). See [`Replica`](crate::Replica).
    ///
    /// The shipment is sealed under a key derived from the root key, so it
    /// may travel over any transport. It holds at most about 16 MiB of
    /// records; a replica further behind takes several. From the first call
    /// the database keeps its recent records (up to 32 MiB) in memory so
    /// later shipments read no file; a replica behind those is shipped
    /// records read from the log, while writes wait.
    ///
    /// The per-account data keys never travel in the log, so a shipment
    /// also carries the data key of each account whose private records
    /// (the account record, its TOTP secret, its recovery codes) its
    /// commits write, sealed with the rest. Treat a shipment as the log:
    /// one kept after the account is erased still opens the records it
    /// holds of it, for whoever holds the root key. Shipments are written
    /// in format 2 from 0.9.49, which replicas from before 0.9.49 refuse:
    /// upgrade replicas before their primary.
    ///
    /// # Errors
    ///
    /// - [`Error::ReplicaBehind`] when the log no longer holds `after` (a
    ///   checkpoint has dropped it): seed the replica again from a backup.
    /// - [`Error::Invalid`] with split auth (this process holds no root key).
    /// - [`Error::Sealed`] when the commits to ship include an auth commit
    ///   and the database is sealed: ship again once it is unsealed.
    /// - [`Error::Storage`] when writing to `out` fails.
    pub fn ship(&self, after: Position, out: &mut impl std::io::Write) -> Result<Position> {
        crate::replica::ship(self, after, out)
    }

    pub(crate) fn core(&self) -> &Core {
        &self.inner.core
    }

    /// Tests only: run a checkpoint now, cutting the log.
    #[cfg(all(test, feature = "content"))]
    pub(crate) fn checkpoint_now(&self) -> Result<()> {
        let done = self.inner.core.checkpoint(&self.inner.engines, true);
        self.inner.report_after_checkpoint();
        done
    }

    /// The engines, for a shipment to find the keys its records need.
    pub(crate) fn registry(&self) -> &dyn Registry {
        &self.inner.engines
    }

    /// The shipment keys: the one shipments are written under, and the
    /// other one a replica takes (see `Root::ship_keys`).
    pub(crate) fn ship_keys(&self) -> Option<keys::ShipKeys> {
        self.inner
            .engines
            .ship_keys
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    /// A shipment opened under the second shipment key: from now on it is
    /// the only one (see `Root::ship_keys`). Written to the key ring first.
    pub(crate) fn take_next_ship_key(&self) -> Result<()> {
        #[cfg(feature = "auth")]
        self.inner.engines.take_next_ship_key()?;
        Ok(())
    }

    /// Commit records shipped from a primary. See [`Core::receive`].
    /// What a checkpoint found is reported after, with the replica's
    /// receive lock let go ([`after_receive`](Self::after_receive)).
    pub(crate) fn receive(&self, records: Vec<Arc<[u8]>>) -> Result<crate::core::record::Seq> {
        self.inner.core.receive(&self.inner.engines, records)
    }

    /// Report what the checkpoints of a receive found: storage events, told
    /// to observers once the replica's receive lock is let go, since one
    /// may call back into the replica.
    pub(crate) fn after_receive(&self) {
        self.inner.report_after_checkpoint();
    }

    /// The position of the last visible commit, to start a change feed
    /// from now.
    #[must_use]
    pub fn position(&self) -> Position {
        Position(self.inner.core.visible())
    }

    /// The changes committed after `from`, in order. See [`Feed`].
    ///
    /// # Errors
    ///
    /// [`Error::FeedBehind`] when `from` is older than the feed keeps (the
    /// changes of the last 65,536 commits that changed something, and at
    /// most about 4 MiB of them, since the database was opened).
    pub fn feed(&self, from: Position) -> Result<Feed<'_>> {
        Feed::new(self, from)
    }

    /// A snapshot at the last visible commit, for a group of reads.
    #[cfg_attr(not(feature = "content"), allow(dead_code))]
    pub(crate) fn snapshot(&self) -> crate::core::pipeline::SnapshotGuard<'_> {
        self.inner.core.snapshot()
    }

    /// The last visible commit: single reads see the state through it.
    #[cfg_attr(not(feature = "content"), allow(dead_code))]
    pub(crate) fn visible(&self) -> Seq {
        self.inner.core.visible()
    }

    pub(crate) fn feed_log(&self) -> &FeedLog {
        self.inner.core.feed()
    }

    /// The auth engine: sessions, accounts, passwords.
    #[cfg(feature = "auth")]
    #[cfg_attr(docsrs, doc(cfg(feature = "auth")))]
    #[must_use]
    pub fn auth(&self) -> Auth<'_> {
        Auth {
            db: self,
            engine: self.inner.engines.auth.get(),
        }
    }

    /// The auth process's id, with split auth.
    #[cfg(feature = "split-auth")]
    #[doc(hidden)]
    #[must_use]
    pub fn auth_process_id(&self) -> Option<u32> {
        self.inner.engines.channel.as_ref().map(|c| c.pid())
    }

    /// The content engine: entities and routes.
    #[cfg(feature = "content")]
    #[cfg_attr(docsrs, doc(cfg(feature = "content")))]
    #[must_use]
    pub fn content(&self) -> Content<'_> {
        Content {
            db: self,
            engine: &self.inner.engines.content,
        }
    }

    /// The engine of realm `collection`; the default realm's when there is
    /// none (callers pass ids of realms they found).
    #[cfg(feature = "auth")]
    pub(crate) fn realm_engine(&self, collection: u32) -> crate::auth::AuthRef<'_> {
        self.inner
            .engines
            .realm(collection)
            .unwrap_or(&self.inner.engines.auth)
            .get()
    }

    /// The engine of space `collection`; the default space's when there is
    /// none (callers pass ids of spaces they found).
    #[cfg(feature = "content")]
    pub(crate) fn space_engine(&self, collection: u32) -> &ContentEngine {
        self.inner
            .engines
            .space(collection)
            .unwrap_or(&self.inner.engines.content)
    }

    /// Every space, the default first.
    #[cfg(feature = "content")]
    pub(crate) fn spaces(&self) -> impl Iterator<Item = Content<'_>> {
        std::iter::once(&self.inner.engines.content)
            .chain(
                self.inner
                    .engines
                    .spaces
                    .iter()
                    .filter_map(std::sync::OnceLock::get),
            )
            .map(|engine| Content { db: self, engine })
    }

    #[cfg_attr(not(any(feature = "auth", feature = "content")), allow(dead_code))]
    fn check_collection_name(name: &str) -> Result<()> {
        if name.is_empty()
            || name.len() > MAX_NAME
            || !name
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
        {
            return Err(Error::invalid(
                "collection name",
                "must be 1 to 64 ASCII letters, digits, '-', or '_'",
            ));
        }
        Ok(())
    }

    /// Seal the database: take every auth key out of memory, so auth calls
    /// are refused with [`Error::Sealed`] until an operator calls
    /// [`unseal`](Self::unseal). Content calls go on. For a suspected
    /// intrusion: whoever has taken over the process can no longer read
    /// accounts, validate or issue tokens, or sign anything.
    ///
    /// The seal refuses new auth commits, waits for the ones under way,
    /// checkpoints, waits for another checkpoint under way, writes a mark
    /// into the auth directory, and drops the keys. So a seal may take two
    /// checkpoints: each writes what the stores took in since the last one
    /// (by default at most 64 MiB of log, which took 0.03 to 0.8 s on
    /// GitHub-hosted Linux and Windows runners). The mark outlives the process: the database opens sealed
    /// until it is unsealed. It still checks its root key when it opens.
    /// Raises [`SecurityEvent::Sealed`](crate::SecurityEvent::Sealed). A
    /// database already sealed stays as it is. A seal waits for a later
    /// [`backup`](Self::backup) under way to end (one copies the log since
    /// the directory's last backup); a first backup goes on and then fails.
    ///
    /// ```no_run
    /// # fn main() -> nex_db::Result<()> {
    /// let db = nex_db::open("data/site")?;
    /// db.seal()?;
    /// assert!(db.is_sealed());
    /// assert!(matches!(db.auth().validate("token"), Err(nex_db::Error::Sealed)));
    /// db.unseal()?;
    /// # Ok(())
    /// # }
    /// ```
    ///
    /// What it does not do: code that already runs inside the process can
    /// call [`unseal`](Self::unseal) itself, when the root key's source is
    /// still there to read; the seal guards the keys in memory, and the key
    /// source needs its own protection. Sessions stay in memory (they hold
    /// no secret), and so do the account record versions kept for running
    /// snapshots, which are sealed values.
    ///
    /// # Errors
    ///
    /// - [`Error::ReadOnlyReplica`] on a read replica.
    /// - [`Error::Invalid`] when called from inside a commit's closure,
    ///   which the seal would wait for.
    /// - [`Error::Storage`] when the checkpoint or the mark cannot be
    ///   written. The database is then not sealed.
    #[cfg(feature = "auth")]
    #[cfg_attr(docsrs, doc(cfg(feature = "auth")))]
    pub fn seal(&self) -> Result<()> {
        let engines = &self.inner.engines;
        if self.inner.core.is_replica() {
            return Err(Error::ReadOnlyReplica);
        }
        if COMMITTING.with(Cell::get) > 0 {
            return Err(Error::invalid("seal", "called from inside a commit"));
        }
        let one = engines
            .sealing
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        if engines.sealed.load(Ordering::Acquire) {
            return Ok(());
        }
        let done = engines.seal_begin().and_then(|()| {
            crash_point!();
            self.inner.core.checkpoint(engines, false)?;
            crash_point!();
            #[cfg(test)]
            crate::auth::before_seal_finish();
            // The keys go with checkpoints held off. A checkpoint that
            // started after the one above still fetches the keys for its
            // mark and the session checkpoint; finding them gone midway, it
            // failed and stopped writes.
            let _held = self.inner.core.hold_checkpoints();
            engines.seal_finish()
        });
        if done.is_err() {
            // Back to serving auth calls, when the keys are still held. An
            // undo in the auth process that fails drops what it fetched:
            // checkpoints are held off, as for every drop of the keys.
            let _held = self.inner.core.hold_checkpoints();
            let _ = engines.seal_undo();
        }
        // Observers are told with the seal lock let go: one may seal,
        // unseal, or re-key.
        drop(one);
        self.inner.report_after_checkpoint();
        done?;
        self.inner.observers.security(crate::SecurityEvent::Sealed);
        Ok(())
    }

    /// Re-key the database while it serves calls: from now on it opens with
    /// the root key from `keys` (give the same source to [`Builder::keys`]
    /// at the next open), and every realm's encryption keys are new.
    ///
    /// The steps, each one safe to crash after:
    ///
    /// 1. The new key is read from `keys`; a [`Keys::file`] that does not
    ///    exist yet is created with a new random key.
    /// 2. The key ring `auth/keyring` is written, sealed under the new key.
    ///    It keeps what does not change and the previous encryption keys.
    ///    From here only the new key opens the database.
    /// 3. Every realm seals new log sections, account-store values, and the
    ///    session checkpoint under its new keys. A key file inside the
    ///    directory ([`Keys::in_directory`]) that is no longer the source
    ///    is overwritten with zeros and deleted. On SSDs, copy-on-write
    ///    file systems, or disks with snapshots, copies of it may remain.
    /// 4. The account store's values sealed under the previous file key,
    ///    and the data key file, are sealed again under the new one; then a
    ///    checkpoint.
    /// 5. Once nothing the database may read again is under the previous
    ///    keys (usually at that checkpoint), the ring is written without
    ///    them.
    ///
    /// What does not change: the keyed digests of tokens, API keys,
    /// recovery codes, passkey credential ids, and identifiers (nex-db never
    /// keeps what they digest, so it cannot digest them again under a new
    /// key), and the audit chain's keys and the audit export signing key.
    /// The ring keeps them. Since 0.9.59 the shipment key of read replicas
    /// changes, to one from the new key (see [`Replica`](crate::Replica));
    /// before, it stayed. Old versions
    /// of the values sealed again stay in the account store's older files
    /// until compaction rewrites them, and a backup taken before the re-key
    /// still opens with the old key.
    ///
    /// After a root key may have leaked, a re-key alone is not enough: it
    /// seals each account's data key again but does not replace it, so the
    /// old root key and an old copy of `auth/account-keys` still open those
    /// accounts' secrets in later copies of the files. `docs/API.md`
    /// ("Re-keying") lists what else to do.
    ///
    /// A read replica of a re-keyed primary stops receiving with
    /// [`Error::KeyUnavailable`] at the first shipment after the re-key
    /// (before 0.9.59, at the first auth change under the new keys); re-key
    /// it with the same key and receive again. Raises
    /// [`SecurityEvent::Rekeyed`](crate::SecurityEvent::Rekeyed).
    ///
    /// # Errors
    ///
    /// - [`Error::Sealed`] while sealed.
    /// - [`Error::Invalid`] when `keys` gives the current key, when both the
    ///   current and the new source are [`Keys::in_directory`], when the
    ///   previous re-key has not finished yet (retry after a checkpoint),
    ///   when called from inside a commit's closure, or, since 0.9.56, on a
    ///   restored database whose removals made after the restore point are
    ///   not applied yet ([`unseal`](Self::unseal) applies them).
    /// - [`Error::KeyUnavailable`] when the new key cannot be read.
    /// - [`Error::Unreadable`] when a slot of a data key file is damaged,
    ///   since 0.9.55: nothing has changed then. Keep the database running
    ///   and do not copy an older data key file over the live one: see
    ///   `docs/RECOVERY.md`.
    /// - [`Error::Storage`] when a file cannot be written. After step 2
    ///   the re-key went through: open with the new key; the rest of it
    ///   finishes at the next checkpoints.
    #[cfg(feature = "auth")]
    #[cfg_attr(docsrs, doc(cfg(feature = "auth")))]
    pub fn rekey(&self, keys: Keys) -> Result<()> {
        let untold = self.rekey_untold(keys);
        self.tell_rekeyed(untold)
    }

    /// A re-key with what it tells observers kept back: a replica tells
    /// them once its receive lock is let go too ([`tell_rekeyed`]).
    ///
    /// [`tell_rekeyed`]: Self::tell_rekeyed
    #[cfg(feature = "auth")]
    pub(crate) fn rekey_untold(&self, keys: Keys) -> Untold {
        let mut told = Vec::new();
        let done = self.rekey_locked(&keys, &mut told);
        Untold { told, done }
    }

    /// Tell observers what a re-key kept back, then return its result.
    #[cfg(feature = "auth")]
    pub(crate) fn tell_rekeyed(&self, untold: Untold) -> Result<()> {
        // Called with every lock let go: an observer may seal, back up, or
        // re-key. That includes what the re-key's own commit tells, on the
        // failed path too.
        let Untold { told, done } = untold;
        self.tell_kept(told, &done);
        self.inner.report_after_checkpoint();
        done?;
        self.inner.observers.security(crate::SecurityEvent::Rekeyed);
        Ok(())
    }

    #[cfg(feature = "auth")]
    fn rekey_locked(&self, keys: &Keys, told: &mut Vec<Told>) -> Result<()> {
        let engines = &self.inner.engines;
        if COMMITTING.with(Cell::get) > 0 {
            return Err(Error::invalid("rekey", "called from inside a commit"));
        }
        let one = engines
            .sealing
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        if engines.sealed.load(Ordering::Acquire) {
            return Err(Error::Sealed);
        }
        // A restored database whose removals are not applied yet (an
        // unseal is applying them, or one failed): a re-key would retire the
        // keys they are sealed under.
        if crate::backup::removals_waiting(self.path())? {
            return Err(Error::invalid(
                "rekey",
                "the removals made after the restore point are not applied yet; unseal first",
            ));
        }
        let held = engines
            .rekeying
            .write()
            .unwrap_or_else(PoisonError::into_inner);
        let done = self.rekey_held(keys, told);
        drop(held);
        drop(one);
        done
    }

    /// Tests only: a re-key's switch alone, as a stop right after it leaves
    /// the files.
    #[cfg(all(test, feature = "auth", feature = "content"))]
    pub(crate) fn rekey_switch_only(&self, keys: &Keys) -> Result<()> {
        self.inner.engines.rekey_ready(keys)?;
        self.switch_held()
    }

    /// Tests only: every record the log holds, in order.
    #[cfg(all(test, feature = "auth", feature = "content"))]
    pub(crate) fn records_for_test(&self, f: &mut dyn FnMut(&[u8])) {
        self.inner
            .core
            .records(|_, bytes| {
                f(bytes);
                Ok(())
            })
            .unwrap();
    }

    /// Tests only: `reauthenticate`'s open of `path` without the check for
    /// a re-key an earlier version left unfinished.
    #[cfg(all(test, feature = "auth", feature = "content"))]
    pub(crate) fn open_accepting_unchecked(path: &Path, keys: crate::Keys) -> Result<Database> {
        let mut builder = Database::builder(path).keys(keys).checkpoint_every(1 << 40);
        builder.accept_state = true;
        builder.skip_unfinished_check = true;
        builder.open()
    }

    /// Tests only: every space's pass says it is done and its sealed mark
    /// is written under the current key, whatever its store holds.
    #[cfg(all(test, feature = "auth", feature = "content"))]
    pub(crate) fn pretend_content_passes_done(&self) {
        self.inner
            .engines
            .local_spaces(&mut |engine| engine.pretend_pass_done());
    }

    /// Tests only: the key ring's shipment key replaced with `ship`, on
    /// disk and here, as a version before 0.9.59 leaves it at a re-key.
    #[cfg(all(test, feature = "auth", feature = "content"))]
    pub(crate) fn set_ship_key_for_test(&self, ship: crypt_io::Zeroizing<[u8; 32]>) {
        let engines = &self.inner.engines;
        {
            let mut slot = engines.root.write().unwrap();
            let root = slot.as_mut().unwrap();
            let ring = root.ring.as_mut().unwrap();
            ring.ship = ship;
            keys::write_ring(&engines.dir.join("auth"), &root.key, ring).unwrap();
        }
        engines.refresh_ship_keys();
    }

    /// Tests only: where the default space's pass stands, and the row the
    /// store keeps of it.
    #[cfg(all(test, feature = "auth", feature = "content"))]
    pub(crate) fn content_pass_position(&self) -> (Option<Vec<u8>>, Option<Vec<u8>>) {
        self.inner.engines.content.pass_position()
    }

    /// Tests only: some realm's engine holds a previous log seal key.
    #[cfg(all(test, feature = "auth", feature = "content"))]
    pub(crate) fn previous_seal_key_held(&self) -> bool {
        let mut held = false;
        self.inner
            .engines
            .local_realms(&mut |engine| {
                held |= engine.holds_previous_seal_key();
                Ok(())
            })
            .unwrap();
        held
    }

    /// Tests only: stop writes, as a crash leaves them, so dropping the
    /// database writes nothing more (no closing checkpoint).
    #[cfg(all(test, feature = "auth", feature = "content"))]
    pub(crate) fn halt_for_test(&self) {
        self.inner.core.halt_for_test();
    }

    /// The re-key's switch, with writes held: every store flushed to the
    /// last commit, the switch position, then the next generation's files
    /// and the key ring ([`Engines::rekey`]). A failure at or after the
    /// ring stops writes: the files are left to the next open.
    ///
    /// Cost while writes are held: a flush of every store (a normal
    /// checkpoint runs first, so it holds little), one scan of each
    /// account store, one session checkpoint and one state record more,
    /// and the key ring; see `docs/API.md` for a measured figure.
    #[cfg(feature = "auth")]
    fn switch_held(&self) -> Result<()> {
        let engines = &self.inner.engines;
        let core = &self.inner.core;
        let frozen = match core.freeze() {
            Ok(frozen) => frozen,
            Err(err) => {
                engines.rekey_unready();
                return Err(err);
            }
        };
        let facts = match frozen.checkpoint_facts(engines) {
            Ok(facts) => facts,
            Err(err) => {
                // Refused before the switch; writes stop, as for any
                // failed flush.
                engines.rekey_unready();
                frozen.halt(&err);
                return Err(err);
            }
        };
        stop_point!("rekey.flushed");
        // A replica learns where its primary switched from the first
        // section under the new keys it receives.
        let switched = if core.is_replica() {
            crate::core::state::NOT_SWITCHED
        } else {
            frozen.last()
        };
        match engines.rekey(switched, core.state_record().map(|r| &**r), &facts) {
            Ok(()) => Ok(()),
            Err(RekeyFailed::Before(err)) => {
                engines.rekey_unready();
                Err(err)
            }
            Err(RekeyFailed::After(err)) => {
                if let Some(record) = core.state_record() {
                    record.stop_writes();
                }
                frozen.halt(&err);
                Err(err)
            }
        }
    }

    /// The re-key itself, with the seal lock and the re-key lock held.
    /// What its commit tells observers is kept in `told`, for the caller to
    /// tell once it holds no lock.
    #[cfg(feature = "auth")]
    fn rekey_held(&self, keys: &Keys, told: &mut Vec<Told>) -> Result<()> {
        let engines = &self.inner.engines;
        // A normal checkpoint first, while writes go on: the flush with
        // writes held then has little to write.
        self.inner.core.checkpoint(engines, true)?;
        // While writes go on: every data key written again under the next
        // file key, and every account store counted under the next row key
        // from a snapshot. With writes held only what changed since.
        engines.rekey_ready(keys)?;
        self.switch_held()?;
        crash_point!();
        // One section under the new keys in every realm: a replica drops
        // the previous keys only after it, and the audit chain records the
        // re-key. A replica writes nothing of its own.
        if !self.inner.core.is_replica() {
            let realms: Vec<u32> = self
                .inner
                .core
                .catalog()
                .collections()
                .into_iter()
                .filter(|c| c.engine == EngineId::AUTH)
                .map(|c| c.id)
                .collect();
            #[cfg(feature = "content")]
            let spaces: Vec<u32> = self
                .inner
                .core
                .catalog()
                .collections()
                .into_iter()
                .filter(|c| c.engine == EngineId::CONTENT)
                .map(|c| c.id)
                .collect();
            self.commit_told(told, &mut |tx: &mut Transaction<'_>| {
                for &realm in &realms {
                    tx.auth_of(realm).mark_rekeyed()?;
                }
                #[cfg(feature = "content")]
                for &space in &spaces {
                    tx.content_of(space).mark_rekeyed();
                }
                Ok(())
            })?;
        }
        crash_point!();
        engines.reseal()?;
        self.inner.core.checkpoint(engines, true)
    }

    /// Seal all content now: every space's store values still in
    /// plaintext (content written before 0.9.18) or under the previous
    /// keys after a re-key, then an empty log record and a checkpoint, which
    /// records that the stores hold no plaintext and drops every log record
    /// written before, overwriting it (in the segment the log is still
    /// writing too).
    /// Readers and writers go on meanwhile; the pass takes each space's
    /// write lock for at most 256 values at a time. Without this call
    /// checkpoints do the same work a few thousand values at a time;
    /// `key_status` says when it is done (with split
    /// auth it reports nothing; this call's return does).
    ///
    /// What stays readable: store keys (paths, unique values, listing and
    /// schedule rows), the sizes of values and log records, and the
    /// catalog. Old plaintext copies stay in the stores' older files until
    /// compaction rewrites them, and in backups taken before; call
    /// [`compact`](Self::compact) after this to overwrite the store files.
    ///
    /// # Errors
    ///
    /// - [`Error::Invalid`] from inside a commit's closure.
    /// - [`Error::Storage`] when a store or the log cannot be written; the
    ///   pass goes on where it stopped at the next call or checkpoint.
    #[cfg(feature = "content")]
    #[cfg_attr(docsrs, doc(cfg(feature = "content")))]
    pub fn encrypt_content(&self) -> Result<()> {
        let engines = &self.inner.engines;
        #[cfg(feature = "auth")]
        if COMMITTING.with(Cell::get) > 0 {
            return Err(Error::invalid(
                "encrypt_content",
                "called from inside a commit",
            ));
        }
        if engines
            .content_root
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .is_none()
        {
            return Err(Error::invalid(
                "encrypt_content",
                "the database holds no content keys",
            ));
        }
        engines.seal_content()?;
        // An empty record first, so the checkpoint drops every record
        // written before the seal, the newest one included.
        self.inner.core.seal_log(engines)?;
        // Waits for a first backup copying the log, which keeps its
        // records until it is done.
        let cut = self.inner.core.checkpoint_unpinned(engines);
        self.inner.report_after_checkpoint();
        cut
    }

    /// Make the database's files hold no value deleted or overwritten
    /// before this call.
    ///
    /// First an empty record and a checkpoint: every store takes what the
    /// commit log holds, and the log drops every record before the empty
    /// one, including those in the segment it is still writing. Then each
    /// store merges its files into one. Every store file this replaces, and
    /// every part of the log it drops, is overwritten with zeros and flushed
    /// before it is removed (as every compaction and checkpoint does). A
    /// store file that a read in another thread still uses when the merge
    /// ends is overwritten as soon as that read finishes. With split auth
    /// the auth process compacts its own stores.
    ///
    /// Run it after a purge, after deleting accounts or content that must
    /// not stay readable on disk, or after
    /// `encrypt_content` finishes, so no file keeps
    /// what was written before the content was sealed. Commits go on while
    /// it runs. Its cost is one full merge of every store, about the time to
    /// read and write all the data once, plus one more write of what it
    /// replaces.
    ///
    /// What it cannot reach: a copy-on-write file system, a disk that remaps
    /// blocks (SSD wear levelling), or a snapshot may keep old blocks, and
    /// the small files nex-db replaces by rename (the catalog, the session
    /// checkpoint, the key ring) leave their earlier blocks to the file
    /// system. Encryption with
    /// `rekey` is what makes such leftovers unreadable.
    ///
    /// # Errors
    ///
    /// - [`Error::Invalid`] from inside a commit's closure.
    /// - [`Error::Storage`] when a store or the log cannot be written; what
    ///   was done stays done, and the call can be repeated.
    pub fn compact(&self) -> Result<()> {
        let engines = &self.inner.engines;
        #[cfg(feature = "auth")]
        if COMMITTING.with(Cell::get) > 0 {
            return Err(Error::invalid("compact", "called from inside a commit"));
        }
        self.inner.core.seal_log(engines)?;
        // Waits for a first backup copying the log, which keeps its
        // records until it is done.
        let cut = self.inner.core.checkpoint_unpinned(engines);
        self.inner.report_after_checkpoint();
        cut?;
        let mut failed = None;
        engines.each(&mut |engine| {
            if let Err(err) = engine.compact() {
                failed = failed.take().or(Some(err));
            }
        });
        failed.map_or(Ok(()), Err)
    }

    /// Whether [`compact`](Self::compact) is due because content was
    /// converted in place: sealed from plaintext
    /// ([`CompactDue::sealed`](crate::CompactDue::sealed)), or its store
    /// keys moved to keyed digests
    /// ([`CompactDue::keyed`](crate::CompactDue::keyed)). The old values or
    /// names stay in the stores' older files, and in backups taken before,
    /// until a compaction merges them away.
    ///
    /// Each space's store records the reasons in the same write as the
    /// first change that converts something, and the open writes them
    /// before it returns, so the answer is right as soon as
    /// [`open`](crate::open) returns and after a crash. A space that still
    /// holds plaintext reports `sealed` from its open on: call
    /// `encrypt_content` before `compact`, or the
    /// reason stays. `compact` clears a reason only after its merge, and
    /// `sealed` only once no plaintext is left. A backup carries the
    /// reasons as they were when it was taken.
    ///
    /// A space a version before 0.9.23 converted carries no record, so at
    /// its first open from 0.9.23 on a space holding content reports
    /// `keyed` when its keys are keyed digests and `sealed` when it is
    /// stored under keys, whether or not a compaction followed. A new or
    /// empty database reports neither. With split auth the application
    /// process holds the content stores and answers.
    ///
    /// Cheap: one atomic read per space. Works while the database is
    /// sealed.
    #[cfg(feature = "content")]
    #[cfg_attr(docsrs, doc(cfg(feature = "content")))]
    #[must_use]
    pub fn compact_due(&self) -> crate::CompactDue {
        let mut due = 0;
        self.inner
            .engines
            .local_spaces(&mut |engine| due |= engine.compact_due());
        crate::CompactDue::from_record(due)
    }

    /// Where the database's keys stand: the number of re-keys, whether the
    /// last one is still finishing, and how many values it has sealed
    /// again. `None` while sealed, and with split auth (the auth process
    /// holds the keys). Cheap: a few atomic reads per realm, for a metrics
    /// loop or to follow a re-key from another thread.
    #[cfg(feature = "auth")]
    #[cfg_attr(docsrs, doc(cfg(feature = "auth")))]
    #[must_use]
    pub fn key_status(&self) -> Option<crate::KeyStatus> {
        let engines = &self.inner.engines;
        let mut status = crate::KeyStatus {
            generation: 0,
            finishing: false,
            resealed: 0,
            content_sealing: false,
            content_resealed: 0,
        };
        #[cfg(feature = "content")]
        engines.local_spaces(&mut |engine| {
            status.content_sealing |= engine.sealing();
            status.content_resealed += engine.resealed_values();
        });
        let mut held = true;
        let _ = engines.local_realms(&mut |engine| {
            match engine.key_generation() {
                Ok((generation, finishing)) => {
                    status.generation = status.generation.max(generation);
                    status.finishing |= finishing;
                    status.resealed += engine.resealed_values();
                }
                Err(_) => held = false,
            }
            Ok(())
        });
        (held && engines.auth.local().is_some()).then_some(status)
    }

    /// Tests of split auth only, and may go at any time: whether the auth
    /// process holds its keys, read from its sealed flag (it drops its keys
    /// when it sets the flag); `None` without an auth process, or when it
    /// does not answer.
    #[cfg(feature = "split-auth")]
    #[doc(hidden)]
    #[must_use]
    pub fn auth_process_holds_keys(&self) -> Option<bool> {
        let channel = self.inner.engines.channel.as_ref()?;
        crate::auth::split::sealed(channel)
            .ok()
            .map(|sealed| !sealed)
    }

    /// Unseal a sealed database: fetch the root key again from its source
    /// (as [`Builder::keys`] set it), check it, and serve auth calls again.
    /// Sessions issued before the seal are valid again, as long as they
    /// have not expired. Raises
    /// [`SecurityEvent::Unsealed`](crate::SecurityEvent::Unsealed). A
    /// database that is not sealed stays as it is.
    ///
    /// # Errors
    ///
    /// - [`Error::KeyUnavailable`] when the key source cannot be read or
    ///   holds another key. The database stays sealed.
    /// - [`Error::Storage`] when a session checkpoint or the mark cannot be
    ///   written. The database stays sealed; call again.
    /// - For a restored database opened sealed, an error from applying the
    ///   removals made after the restore point (a seal that came in
    ///   meanwhile, or a failed write, for example). Since 0.9.59 auth
    ///   calls answer [`Error::Sealed`] from the open until the removals
    ///   are applied, and `is_sealed` stays true; a backup is refused until
    ///   then too. After the error the database is sealed again, its sealed
    ///   mark written; when the mark cannot be written either (writes
    ///   stopped, for one), every key is dropped from memory without a
    ///   write, and the next open applies the removals before it serves
    ///   anyone. Before 0.9.59 it stayed unsealed. An unseal answers `Ok`
    ///   only once they are applied, also one that finds the database
    ///   unsealed already (since 0.9.56); a re-key is refused until then.
    /// - [`Error::RestoreRefused`] for a restored database opened sealed
    ///   whose removals include a change that cannot be applied again (its
    ///   account's data key slot in the backup is damaged or missing): the
    ///   database is sealed again and nothing was written. Restore again
    ///   from another backup, or to a point after that change.
    #[cfg(feature = "auth")]
    #[cfg_attr(docsrs, doc(cfg(feature = "auth")))]
    pub fn unseal(&self) -> Result<()> {
        let engines = &self.inner.engines;
        let one = engines
            .sealing
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        if !engines.sealed.load(Ordering::Acquire) {
            drop(one);
            // Another unseal may be applying the removals still: this one
            // answers once they are applied.
            return self.reapply_or_seal();
        }
        let _ = engines.seal_turns.fetch_add(1, Ordering::AcqRel);
        // A restored database opened sealed: until its removals are
        // applied, only the pass that applies them may use the keys. The
        // open holds callers already; held here too, before the keys are
        // taken, for removals that came to wait after the open.
        // A failure to tell counts as removals waiting.
        if crate::backup::removals_waiting(self.path()).unwrap_or(true) {
            engines.set_pass(true);
        }
        engines.unseal(&self.inner.core)?;
        // With the seal lock let go: the commit below and the event tell
        // observers, and one may seal, unseal, or re-key. A restored
        // database opened sealed applies its removals now.
        drop(one);
        let reapplied = self.reapply_pending();
        self.inner
            .observers
            .security(crate::SecurityEvent::Unsealed);
        self.seal_if_failed(reapplied)
    }

    /// Apply the removals a restore kept aside ([`reapply_pending`]),
    /// sealed again when they are not all applied.
    ///
    /// [`reapply_pending`]: Self::reapply_pending
    #[cfg(feature = "auth")]
    fn reapply_or_seal(&self) -> Result<()> {
        let reapplied = self.reapply_pending();
        self.seal_if_failed(reapplied)
    }

    /// Drop the keys after a failed pass whose seal failed too, unless a
    /// pass has applied the removals since: another unseal's pass that
    /// ended well, whose caller was told the database is open. Decided
    /// under the lock every pass holds, by `core/reapply`, which only a
    /// pass that ended well removes: a pass that starts after the keys are
    /// dropped finds none and fails, and its caller is told so.
    #[cfg(feature = "auth")]
    fn drop_keys_unless_applied(&self) {
        let engines = &self.inner.engines;
        let held = engines
            .reapplying
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        // A failure to tell counts as removals waiting: the keys go.
        if crate::backup::removals_waiting(self.path()).unwrap_or(true) {
            // With checkpoints held off, as a seal drops them.
            let _checkpoints = self.inner.core.hold_checkpoints();
            engines.drop_keys();
        }
        drop(held);
    }

    /// A restore whose removals were not all applied must not serve auth
    /// calls, whatever stopped them: an account could be back as it was
    /// at the restore point, with a second factor, a key, or a password it
    /// had replaced or removed since, and a TOTP secret enrolled meanwhile
    /// would be taken for the one removed when the pass runs again.
    ///
    /// Once the pass ends well, every caller is let through. After any
    /// error of the pass ([`Error::RestoreRefused`] or another) the
    /// database is sealed, and the error is answered: first as
    /// [`seal`](Self::seal) seals (a checkpoint and the sealed mark, so the
    /// next open opens sealed); when that fails too (writes stopped, for
    /// one), every key is dropped from memory without a write, and the
    /// next open applies the removals before it serves anyone. Callers
    /// stay held either way until a pass ends well.
    #[cfg(feature = "auth")]
    fn seal_if_failed(&self, reapplied: Result<()>) -> Result<()> {
        match reapplied {
            Ok(()) => {
                self.inner.engines.set_pass(false);
                Ok(())
            }
            Err(err) => {
                if self.seal().is_err() {
                    self.drop_keys_unless_applied();
                }
                Err(err)
            }
        }
    }

    /// True while the database is sealed ([`seal`](Self::seal)), from the
    /// start of a seal to the end of an unseal. For a restored database,
    /// also until the removals made after its restore point are applied:
    /// auth calls answer [`Error::Sealed`] meanwhile. This is the answer: the
    /// `Sealed` and `Unsealed` events are raised once the seal lock is let
    /// go, so with a seal and an unseal on two threads they can arrive in
    /// the other order.
    #[cfg(feature = "auth")]
    #[cfg_attr(docsrs, doc(cfg(feature = "auth")))]
    #[must_use]
    pub fn is_sealed(&self) -> bool {
        let engines = &self.inner.engines;
        engines.sealed.load(Ordering::Acquire) || engines.pass.load(Ordering::Acquire)
    }

    /// Define a realm named `name`: a namespace of accounts and sessions of
    /// its own, with its own keys, held apart from every other realm. See
    /// [`auth_realm`](Self::auth_realm).
    ///
    /// ```no_run
    /// # fn main() -> nex_db::Result<()> {
    /// use nex_db::RealmPolicy;
    /// let db = nex_db::open("data/site")?;
    /// db.define_realm("staff", RealmPolicy::new().pending_verification())?;
    /// let staff = db.auth_realm("staff")?;
    /// # let _ = staff;
    /// # Ok(())
    /// # }
    /// ```
    ///
    /// # Errors
    ///
    /// - [`Error::AlreadyExists`] when a collection has that name.
    /// - [`Error::Invalid`] when the name breaks its rule or the database
    ///   holds 15 realms besides the default.
    /// - [`Error::Sealed`] while the database is sealed.
    /// - [`Error::Storage`] as for any commit.
    #[cfg(feature = "auth")]
    #[cfg_attr(docsrs, doc(cfg(feature = "auth")))]
    pub fn define_realm(&self, name: &str, policy: crate::RealmPolicy) -> Result<()> {
        Database::check_collection_name(name)?;
        if self.is_sealed() {
            return Err(Error::Sealed);
        }
        let _ = self.inner.core.define_collection(
            &self.inner.engines,
            EngineId::AUTH,
            name,
            &policy.encode(),
        )?;
        Ok(())
    }

    /// Replace the policy of realm `name` (`"users"` is the default
    /// realm). It applies to sign-ins and sessions from now on; sessions
    /// already issued keep their limits.
    ///
    /// A restore to an earlier point ([`restore`](crate::restore)) gives
    /// back each realm's policy as it was at that point, stricter or not:
    /// a policy set later is not applied again. Set the policies again
    /// after such a restore, before the database serves anyone (an
    /// application that sets them at each start does).
    ///
    /// # Errors
    ///
    /// - [`Error::Invalid`] when there is no such realm.
    /// - [`Error::Storage`] as for any commit.
    #[cfg(feature = "auth")]
    #[cfg_attr(docsrs, doc(cfg(feature = "auth")))]
    pub fn set_realm_policy(&self, name: &str, policy: crate::RealmPolicy) -> Result<()> {
        let collection = self
            .inner
            .core
            .catalog()
            .named(name)
            .filter(|c| c.engine == EngineId::AUTH)
            .ok_or_else(|| Error::invalid("realm", "no such realm"))?;
        self.inner
            .core
            .redefine_collection(&self.inner.engines, collection.id, &policy.encode())
    }

    /// The realm named `name` (`"users"` is the one [`auth`](Self::auth)
    /// gives).
    ///
    /// # Errors
    ///
    /// [`Error::Invalid`] when there is no such realm.
    #[cfg(feature = "auth")]
    #[cfg_attr(docsrs, doc(cfg(feature = "auth")))]
    pub fn auth_realm(&self, name: &str) -> Result<Auth<'_>> {
        let engine = self
            .inner
            .core
            .catalog()
            .named(name)
            .filter(|c| c.engine == EngineId::AUTH)
            .and_then(|c| self.inner.engines.realm(c.id))
            .ok_or_else(|| Error::invalid("realm", "no such realm"))?;
        Ok(Auth {
            db: self,
            engine: engine.get(),
        })
    }

    /// Define a space named `name`: content of its own (entities, routes,
    /// types), starting with `spec`'s settings. See
    /// [`content_space`](Self::content_space).
    ///
    /// # Errors
    ///
    /// As `define_realm`, for spaces.
    #[cfg(feature = "content")]
    #[cfg_attr(docsrs, doc(cfg(feature = "content")))]
    pub fn define_space(&self, name: &str, spec: crate::SpaceSpec) -> Result<()> {
        Database::check_collection_name(name)?;
        let _ = self.inner.core.define_collection(
            &self.inner.engines,
            EngineId::CONTENT,
            name,
            &spec.encode(),
        )?;
        Ok(())
    }

    /// The space named `name` (`"site"` is the one [`content`](Self::content)
    /// gives).
    ///
    /// # Errors
    ///
    /// [`Error::Invalid`] when there is no such space.
    #[cfg(feature = "content")]
    #[cfg_attr(docsrs, doc(cfg(feature = "content")))]
    pub fn content_space(&self, name: &str) -> Result<Content<'_>> {
        let engine = self
            .inner
            .core
            .catalog()
            .named(name)
            .filter(|c| c.engine == EngineId::CONTENT)
            .and_then(|c| self.inner.engines.space(c.id))
            .ok_or_else(|| Error::invalid("space", "no such space"))?;
        Ok(Content { db: self, engine })
    }

    /// Every collection: realms and spaces, by name.
    #[must_use]
    pub fn collections(&self) -> Vec<CollectionInfo> {
        self.inner
            .core
            .catalog()
            .collections()
            .into_iter()
            .filter(|c| c.engine != EngineId::COMMIT_KEYS)
            .map(|c| CollectionInfo {
                name: c.name.into_owned(),
                kind: match c.engine {
                    EngineId::AUTH => CollectionKind::Realm,
                    EngineId::CONTENT => CollectionKind::Space,
                    _ => CollectionKind::Other,
                },
            })
            .collect()
    }

    #[cfg(feature = "content")]
    pub(crate) fn content_engine(&self) -> &ContentEngine {
        &self.inner.engines.content
    }

    /// Run `f` as one atomic commit across every engine it touches.
    ///
    /// `f` stages typed operations on the [`Transaction`]; nothing is written
    /// until it returns `Ok`. Then the commit is checked against concurrent
    /// commits (first committer wins: it conflicts when a key it writes was
    /// committed after it started), written to the log as one record, synced,
    /// and applied to each engine. Reads inside `f` see the latest committed
    /// state, not one snapshot; when a write is derived from them, use
    /// [`commit_serializable`](Self::commit_serializable). When `commit` returns `Ok`, the commit
    /// survives a crash. When `f` returns an error, nothing is written and the
    /// error is returned.
    ///
    /// On a conflict `f` runs again, up to four times in all, so `f` must not
    /// have side effects outside the transaction. Do slow work, such as
    /// hashing a password, before calling `commit`.
    ///
    /// ```no_run
    /// # #[cfg(all(feature = "auth", feature = "content"))]
    /// # fn main() -> nex_db::Result<()> {
    /// use nex_db::Entity;
    ///
    /// let db = nex_db::open("data/site")?;
    /// let password = db.auth().hash_password("correct horse battery staple")?;
    /// let account = db.commit(|tx| {
    ///     let account = tx.auth().create_account("ann@example.com", &password)?;
    ///     tx.content().create(Entity::new("profile").field("account", account).path("/u/ann"))?;
    ///     Ok(account)
    /// })?;
    /// # let _ = account;
    /// # Ok(())
    /// # }
    /// # #[cfg(not(all(feature = "auth", feature = "content")))]
    /// # fn main() {}
    /// ```
    ///
    /// # Errors
    ///
    /// - Any error `f` returns, unchanged.
    /// - [`Error::Conflict`] when every attempt conflicted.
    /// - [`Error::Invalid`] when the commit is larger than 16 MiB.
    /// - [`Error::Storage`] when the log write or sync failed. The database
    ///   then refuses every later commit (reads continue); restart the
    ///   process so recovery can decide what is durable.
    pub fn commit<T, F>(&self, mut f: F) -> Result<T>
    where
        F: FnMut(&mut Transaction<'_>) -> Result<T>,
    {
        self.commit_as(false, &mut f)
    }

    /// Run `f` as one atomic commit, as [`commit`](Self::commit) does, and
    /// also check what it read: the commit conflicts (and `f` runs again)
    /// when an item `f` read was changed by a commit after its snapshot.
    /// The result is as if the commits ran one after another. Checked are
    /// the items read by key: entities, routes, the space's types and
    /// settings, references to an entity, accounts, identifiers, sessions,
    /// and the roles policy. Listings and other index reads are not.
    ///
    /// ```no_run
    /// # #[cfg(feature = "content")]
    /// # fn main() -> nex_db::Result<()> {
    /// use nex_db::{Entity, Patch};
    /// let db = nex_db::open("data/site")?;
    /// # let (from, to) = (nex_db::EntityId::from_bytes([1; 16]), nex_db::EntityId::from_bytes([2; 16]));
    /// // Move one seat from `from` to `to`, reading both first.
    /// db.commit_serializable(|tx| {
    ///     let seats = |e: Option<nex_db::Entry>| e.and_then(|e| e.field("seats")?.as_int()).unwrap_or(0);
    ///     let (a, b) = (seats(tx.content().draft(from)?), seats(tx.content().draft(to)?));
    ///     tx.content().save_draft(from, Patch::new().set("seats", a - 1))?;
    ///     tx.content().save_draft(to, Patch::new().set("seats", b + 1))
    /// })?;
    /// # Ok(())
    /// # }
    /// # #[cfg(not(feature = "content"))]
    /// # fn main() {}
    /// ```
    ///
    /// # Errors
    ///
    /// As [`commit`](Self::commit).
    pub fn commit_serializable<T, F>(&self, mut f: F) -> Result<T>
    where
        F: FnMut(&mut Transaction<'_>) -> Result<T>,
    {
        self.commit_as(true, &mut f)
    }

    /// Run `f` as one atomic commit, as [`commit`](Self::commit) does, with
    /// `options`: an idempotency key, and how many times to run `f` when a
    /// commit conflicts.
    ///
    /// With a key, a retried request commits at most once. When a commit
    /// already used the key within the idempotency window (24 hours unless
    /// [`Builder::idempotency_window`] says otherwise), `f` does not run,
    /// nothing is written, and the result is [`Committed::Duplicate`] with
    /// that commit's position. Otherwise `f` runs and commits with the key
    /// in the same log record, and the result is [`Committed::New`]. Two
    /// commits racing with one key: one commits, the other conflicts, runs
    /// again, and finds the key used. A transaction that stages nothing
    /// records no key, since there is nothing to repeat.
    ///
    /// Keys need [`enable_commit_keys`](Self::enable_commit_keys) first, a
    /// one-way step for older versions; until then a keyed commit is
    /// refused, and a commit without a key works as `commit` does.
    ///
    /// ```
    /// # #[cfg(feature = "content")]
    /// # fn main() -> nex_db::Result<()> {
    /// # let dir = std::env::temp_dir().join(format!("nex-db-commit-with-doc-{}", std::process::id()));
    /// # let _ = std::fs::remove_dir_all(&dir);
    /// use nex_db::{CommitOptions, Committed, Entity};
    /// let db = nex_db::open(&dir)?;
    /// db.enable_commit_keys()?;
    /// let request = CommitOptions::new().idempotency_key(b"order-7d1c");
    /// let first = db.commit_with(request.clone(), |tx| {
    ///     tx.content().create(Entity::new("order").path("/orders/7d1c"))
    /// })?;
    /// assert!(matches!(first, Committed::New(_)));
    /// // The same request again: nothing is created twice.
    /// let again = db.commit_with(request, |tx| {
    ///     tx.content().create(Entity::new("order").path("/orders/7d1c"))
    /// })?;
    /// assert!(matches!(again, Committed::Duplicate { .. }));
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
    /// - [`Error::Invalid`] when the options carry a key and commit keys
    ///   are not enabled.
    /// - The errors of [`commit`](Self::commit), with
    ///   [`Error::Conflict`] after `options`' attempts.
    #[cfg(any(feature = "auth", feature = "content"))]
    #[cfg_attr(docsrs, doc(cfg(any(feature = "auth", feature = "content"))))]
    pub fn commit_with<T, F>(&self, options: CommitOptions, mut f: F) -> Result<Committed<T>>
    where
        F: FnMut(&mut Transaction<'_>) -> Result<T>,
    {
        if options.invalid {
            let err = Error::invalid("idempotency key", "must be 1 to 128 bytes");
            self.inner.observers.error(&err);
            return Err(err);
        }
        let plan = Plan {
            serializable: options.serializable,
            attempts: options.attempts,
            key: options.key,
        };
        self.commit_planned(&plan, &mut f)
    }

    /// Enable the idempotency keys of [`commit_with`](Self::commit_with):
    /// define the store they are kept in. Calling it again does nothing.
    ///
    /// This is a one-way step for older versions. A database where it has
    /// not run opens in any version; once it has run, the catalog is
    /// written in format 3 and a version before 0.9.29 refuses to open the
    /// database (0.9.28 and older report it as corrupt; it is not, and
    /// needs 0.9.29 or later). Nothing in nex-db runs it on its own.
    ///
    /// # Errors
    ///
    /// The errors of [`commit`](Self::commit); [`Error::Invalid`] on a
    /// read replica.
    #[cfg(any(feature = "auth", feature = "content"))]
    #[cfg_attr(docsrs, doc(cfg(any(feature = "auth", feature = "content"))))]
    pub fn enable_commit_keys(&self) -> Result<()> {
        if self.commit_keys_enabled() {
            return Ok(());
        }
        match self.inner.core.define_collection(
            &self.inner.engines,
            EngineId::COMMIT_KEYS,
            crate::commit_keys::NAME,
            crate::commit_keys::DEFINITION,
        ) {
            // Enabled by a call racing this one.
            Ok(_) | Err(Error::AlreadyExists { .. }) => Ok(()),
            Err(err) => Err(err),
        }
    }

    /// Enable `feature`: a one-way step for older versions. Calling it
    /// again does nothing; nothing in nex-db calls it on its own.
    ///
    /// - [`Feature::CommitKeys`] is
    ///   [`enable_commit_keys`](Self::enable_commit_keys): versions before
    ///   0.9.29 refuse the database afterwards.
    /// - [`Feature::Releases`] lets content releases be created
    ///   (`ContentTx::create_release`).
    ///   The catalog is then written in format 4, which versions before
    ///   0.9.30 refuse: 0.9.29 reports it as made by a newer nex-db
    ///   ([`Error::NewerFormat`]), 0.9.28 and older as corrupt. It is not
    ///   corrupt; it needs 0.9.30 or later.
    /// - [`Feature::SealedAudit`] seals the audit records of every commit
    ///   after this one, in every realm: their action (`session.issued`)
    ///   and target (`account <id>`) are sealed with AES-256-GCM-SIV under
    ///   a key derived from the realm's audit key. Their commit and time
    ///   stay readable, and records written before stay as they are. The
    ///   catalog is then written in format 4 with a bit versions before
    ///   0.9.31 do not know: 0.9.29 and 0.9.30 report the database as made
    ///   by a newer nex-db, 0.9.28 and older as corrupt. It is not corrupt;
    ///   it needs 0.9.31 or later.
    /// - [`Feature::DraftReferences`] stores a content draft that has not
    ///   changed since it was published as a mark naming its published
    ///   revision, in place of a second copy of its fields: a publish
    ///   writes its fields once, in the revision, and a head carries only
    ///   the drafts that differ from what is published. Heads are then
    ///   written in a format versions before 0.9.39 cannot read, and the
    ///   catalog with a bit they do not know: 0.9.29 to 0.9.38 report the
    ///   database as made by a newer nex-db, 0.9.28 and older as corrupt.
    ///   It is not corrupt; it needs 0.9.39 or later.
    /// - [`Feature::RevisionPolicy`] lets a content type
    ///   (`Type::revisions`) or a space
    ///   (`ContentTx::set_default_revisions`)
    ///   keep only its newest revisions (`Revisions::Keep`):
    ///   the commit that records a revision removes the older ones, except
    ///   any a locale publishes. Enabling it changes nothing until a policy
    ///   is set; from then on types, space settings and commits are written
    ///   in formats versions before 0.9.40 cannot read, and the catalog
    ///   carries a bit they do not know: 0.9.29 to 0.9.39 report the
    ///   database as made by a newer nex-db, 0.9.28 and older as corrupt.
    ///   It is not corrupt; it needs 0.9.40 or later.
    ///
    /// A database where no feature was enabled opens in any version.
    ///
    /// # Errors
    ///
    /// The errors of [`commit`](Self::commit); [`Error::Invalid`] on a
    /// read replica, or for a feature this build does not include.
    #[cfg(any(feature = "auth", feature = "content"))]
    #[cfg_attr(docsrs, doc(cfg(any(feature = "auth", feature = "content"))))]
    pub fn enable(&self, feature: Feature) -> Result<()> {
        match feature {
            Feature::CommitKeys => self.enable_commit_keys(),
            #[cfg(feature = "content")]
            Feature::Releases => self
                .inner
                .core
                .enable_features(&self.inner.engines, crate::core::catalog::FEATURE_RELEASES),
            #[cfg(not(feature = "content"))]
            Feature::Releases => Err(Error::invalid(
                "feature",
                "releases need the content feature of nex-db",
            )),
            #[cfg(feature = "auth")]
            Feature::SealedAudit => self.inner.core.enable_features(
                &self.inner.engines,
                crate::core::catalog::FEATURE_SEALED_AUDIT,
            ),
            #[cfg(not(feature = "auth"))]
            Feature::SealedAudit => Err(Error::invalid(
                "feature",
                "sealed audit records need the auth feature of nex-db",
            )),
            #[cfg(feature = "content")]
            Feature::DraftReferences => self.inner.core.enable_features(
                &self.inner.engines,
                crate::core::catalog::FEATURE_DRAFT_REFERENCES,
            ),
            #[cfg(not(feature = "content"))]
            Feature::DraftReferences => Err(Error::invalid(
                "feature",
                "draft references need the content feature of nex-db",
            )),
            #[cfg(feature = "content")]
            Feature::RevisionPolicy => self.inner.core.enable_features(
                &self.inner.engines,
                crate::core::catalog::FEATURE_REVISION_POLICY,
            ),
            #[cfg(not(feature = "content"))]
            Feature::RevisionPolicy => Err(Error::invalid(
                "feature",
                "revision policies need the content feature of nex-db",
            )),
            Feature::ValueFiles => Err(Error::invalid(
                "feature",
                "value files are enabled with enable_value_files, which backs the database up first",
            )),
        }
    }

    /// Back the database up into `backup`, read the backup back, then
    /// enable [`Feature::ValueFiles`]: content stores keep each value of
    /// 8 KiB or more (as stored, sealed) in a value file of its own, with a
    /// small pointer in the runs, so a compaction moves the pointer and
    /// leaves the value where it is. Returns the backup, or `None` when
    /// value files were already enabled (nothing is done then).
    ///
    /// **Not for production yet.** Power-cut runs against value files on
    /// ext4 and XFS, with nex-db's settings, have not been done. Do not
    /// enable it on a database whose data you need until they pass.
    ///
    /// The steps, in order; a failure at any of them enables nothing and
    /// returns the error that says what failed:
    ///
    /// 1. A full backup into `backup`, which must be empty or not exist, so
    ///    a new backup chain starts there. Every file of it is synced.
    /// 2. A read-back: the manifest, every file, and every record of the
    ///    store dumps and the log archive against its checksum, and the
    ///    archive's commits without a gap from the base to the last.
    /// 3. A `SWITCH` file in `backup`, then the commit that enables value
    ///    files and records the backup's path and last commit
    ///    ([`value_files_backup`](Self::value_files_backup)).
    ///
    /// A crash before the commit leaves the database as it was. Calling
    /// this again with the same `backup` then works: a directory holding a
    /// backup and its `SWITCH` file is brought up to date (an incremental
    /// backup), read back, and used. Backups taken before stay valid, and
    /// restore the database as it was before value files. Copy the
    /// database directory as well if that is how you keep copies: this is
    /// a one-way step.
    ///
    /// - Content stores take it up at the next open of the database (a
    ///   store's settings are fixed while it is open); a space created
    ///   after this call has value files from the start. Values already
    ///   stored move to value files as compactions rewrite them;
    ///   [`compact`](Self::compact) moves them all at once.
    /// - One way, for older versions and for the stores: the catalog
    ///   carries a bit 0.9.29 to 0.9.43 do not know (they report the
    ///   database as made by a newer nex-db, NEX-1015, and 0.9.28 and older
    ///   as corrupt, NEX-1007; it is not corrupt), and each store that
    ///   opened with value files keeps its manifest in lsm-db's version 2
    ///   for good.
    /// - Cost: the backup and its read-back, once; then a read of a value
    ///   in a value file costs one more file read, and a flush that moves
    ///   values costs one more sync. Large values are written once instead
    ///   of at every compaction.
    /// - Secure deletion: a value deleted or replaced stays in its value
    ///   file until the file is rewritten, which happens once half its bytes
    ///   are dead, or at [`compact`](Self::compact), which rewrites every
    ///   value file holding one. Content values are sealed, so what stays is
    ///   ciphertext under the space's keys.
    ///
    /// # Errors
    ///
    /// - [`Error::Invalid`] when `backup` holds anything but a switch's
    ///   backup, its path is not UTF-8, on a read replica, or without the
    ///   content feature of nex-db.
    /// - [`Error::LogDamaged`], [`Error::Unreadable`], or [`Error::Storage`]
    ///   when the backup does not read back, naming what failed.
    /// - The errors of [`backup`](Self::backup) and of
    ///   [`commit`](Self::commit).
    #[cfg(any(feature = "auth", feature = "content"))]
    #[cfg_attr(docsrs, doc(cfg(any(feature = "auth", feature = "content"))))]
    pub fn enable_value_files(
        &self,
        backup: impl AsRef<Path>,
    ) -> Result<Option<crate::BackupInfo>> {
        #[cfg(feature = "content")]
        {
            let bit = crate::core::catalog::FEATURE_VALUE_FILES;
            if self.inner.core.catalog().features() & bit != 0 {
                return Ok(None);
            }
            if self.inner.core.is_replica() {
                return Err(Error::invalid(
                    "value files",
                    "enable them on the primary; a replica follows its commits",
                ));
            }
            let backup = backup.as_ref();
            let path = std::path::absolute(backup)
                .map_err(|e| Error::storage("resolving the backup directory", e))?;
            let path_text = path
                .to_str()
                .ok_or_else(|| Error::invalid("backup directory", "its path must be UTF-8"))?
                .to_owned();
            let holds = match std::fs::read_dir(backup) {
                Ok(mut entries) => entries.next().is_some(),
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => false,
                Err(e) => return Err(Error::storage("reading the backup directory", e)),
            };
            if holds && !crate::backup::switch_marked(backup) {
                return Err(Error::invalid(
                    "backup directory",
                    "must be empty or not exist: enabling value files starts a new backup chain",
                ));
            }
            let info = self.backup(backup)?;
            crate::backup::verify(backup, &info)?;
            crate::backup::mark_switch(backup, "value files\n")?;
            // A crash here leaves the database without value files and a
            // backup that a second call brings up to date.
            crash_point!();
            self.inner.core.enable_value_files(
                &self.inner.engines,
                crate::core::catalog::SwitchBackup {
                    path: path_text,
                    position: info.position().get(),
                },
            )?;
            self.inner
                .engines
                .value_files
                .store(true, Ordering::Release);
            Ok(Some(info))
        }
        #[cfg(not(feature = "content"))]
        {
            let _ = backup;
            Err(Error::invalid(
                "feature",
                "value files need the content feature of nex-db",
            ))
        }
    }

    /// The backup [`enable_value_files`](Self::enable_value_files) took
    /// before it enabled value files: its directory, as an absolute path,
    /// and the last commit it holds. `None` while value files are off.
    #[cfg(any(feature = "auth", feature = "content"))]
    #[cfg_attr(docsrs, doc(cfg(any(feature = "auth", feature = "content"))))]
    #[must_use]
    pub fn value_files_backup(&self) -> Option<(PathBuf, crate::Position)> {
        self.inner
            .core
            .catalog()
            .value_files_backup()
            .map(|b| (PathBuf::from(b.path), crate::Position(b.position)))
    }

    /// The features enabled on this database (`enable`).
    #[must_use]
    pub fn features(&self) -> Vec<Feature> {
        let mask = self.inner.core.catalog().features();
        Feature::ALL
            .into_iter()
            .filter(|f| mask & f.bit() != 0)
            .collect()
    }

    /// True once `feature` is enabled on this database.
    #[must_use]
    pub fn is_enabled(&self, feature: Feature) -> bool {
        self.inner.core.catalog().features() & feature.bit() != 0
    }

    /// True once [`enable_commit_keys`](Self::enable_commit_keys) has run
    /// on this database.
    #[cfg(any(feature = "auth", feature = "content"))]
    #[cfg_attr(docsrs, doc(cfg(any(feature = "auth", feature = "content"))))]
    #[must_use]
    pub fn commit_keys_enabled(&self) -> bool {
        self.inner.engines.commit_keys.get().is_some()
    }

    fn commit_as<T, F>(&self, serializable: bool, f: &mut F) -> Result<T>
    where
        F: FnMut(&mut Transaction<'_>) -> Result<T>,
    {
        let plan = Plan {
            serializable,
            attempts: ATTEMPTS,
            key: None,
        };
        match self.commit_planned(&plan, f)? {
            Committed::New(value) => Ok(value),
            // No key, so never a duplicate.
            Committed::Duplicate { .. } => Err(Error::Conflict),
        }
    }

    fn commit_planned<T, F>(&self, plan: &Plan, f: &mut F) -> Result<Committed<T>>
    where
        F: FnMut(&mut Transaction<'_>) -> Result<T>,
    {
        let started = std::time::Instant::now();
        let result = self.commit_attempts(f, started, plan, &mut |event| self.tell(event));
        // A commit may checkpoint (it holds no lock and no commit runs
        // here now).
        self.inner.report_after_checkpoint();
        if let Err(err) = &result {
            self.inner.observers.error(err);
        }
        result
    }

    /// Apply again the removals a restore kept aside (`core/reapply`), if
    /// any are left, one call at a time. What the commit tells observers,
    /// or its error, is told once that lock is let go.
    pub(crate) fn reapply_pending(&self) -> Result<()> {
        let mut told = Vec::new();
        let held = self
            .inner
            .engines
            .reapplying
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let done = {
            #[cfg(feature = "auth")]
            let _pass = crate::auth::PassScope::enter();
            crate::backup::reapply(self, &mut told)
        };
        drop(held);
        self.tell_kept(told, &done);
        self.inner.report_after_checkpoint();
        done
    }

    /// Commit `f` and keep what the commit tells observers in `told`, for a
    /// caller that holds a lock and tells them once it is let go
    /// ([`tell_kept`](Self::tell_kept)).
    #[cfg_attr(not(feature = "auth"), allow(dead_code))]
    pub(crate) fn commit_told<T, F>(&self, told: &mut Vec<Told>, f: &mut F) -> Result<T>
    where
        F: FnMut(&mut Transaction<'_>) -> Result<T>,
    {
        let plan = Plan {
            serializable: false,
            attempts: ATTEMPTS,
            key: None,
        };
        let done = self.commit_attempts(f, std::time::Instant::now(), &plan, &mut |event| {
            told.push(event);
        });
        match done {
            Ok(Committed::New(value)) => Ok(value),
            // No key, so never a duplicate.
            Ok(Committed::Duplicate { .. }) => Err(Error::Conflict),
            Err(err) => {
                told.push(Told::Failed);
                Err(err)
            }
        }
    }

    /// Tell observers what was kept in `told` by a call that held a lock;
    /// a failed commit is told with the error `done` returns.
    fn tell_kept<T>(&self, told: Vec<Told>, done: &Result<T>) {
        for event in told {
            match (event, done) {
                (Told::Failed, Err(err)) => self.inner.observers.error(err),
                (Told::Failed, Ok(_)) => {}
                (event, _) => self.tell(event),
            }
        }
    }

    /// Tell the observer what a commit told.
    fn tell(&self, event: Told) {
        match event {
            Told::Commit(info) => self.inner.observers.commit(&info),
            #[cfg(feature = "auth")]
            Told::Security(event) => self.inner.observers.security(event),
            Told::Storage(event) => self.inner.observers.storage(&event),
            Told::Failed => {}
        }
    }

    /// Run `f` and commit it, trying again on a conflict; what the commit
    /// tells observers goes to `tell`.
    fn commit_attempts<T, F>(
        &self,
        f: &mut F,
        started: std::time::Instant,
        plan: &Plan,
        tell: &mut dyn FnMut(Told),
    ) -> Result<Committed<T>>
    where
        F: FnMut(&mut Transaction<'_>) -> Result<T>,
    {
        #[cfg(any(feature = "auth", feature = "content"))]
        let keys = match plan.key {
            Some(digest) => Some((
                self.inner.engines.commit_keys.get().ok_or_else(|| {
                    Error::invalid(
                        "commit keys",
                        "are not enabled (Database::enable_commit_keys)",
                    )
                })?,
                digest,
            )),
            None => None,
        };
        for attempt in 1..=plan.attempts {
            let snapshot = self.inner.core.snapshot();
            // Looked up after the snapshot is taken: a commit with the key
            // sequenced before it is in the store, and one after it
            // conflicts with this one.
            #[cfg(any(feature = "auth", feature = "content"))]
            if let Some((engine, digest)) = keys {
                if let Some(used) = engine.used(&digest, crate::core::now_ms())? {
                    return Ok(Committed::Duplicate {
                        position: Position(used.seq),
                    });
                }
            }
            // The transaction ends before the snapshot, and both before a
            // pending reclaim, so neither holds back what it drops.
            let outcome = {
                #[cfg(feature = "auth")]
                let _committing = Committing::enter();
                let mut tx = Transaction::new(self, snapshot.seq(), plan.serializable);
                let value = f(&mut tx);
                value.map(|value| {
                    // A transaction that staged nothing records no key.
                    #[cfg(any(feature = "auth", feature = "content"))]
                    if let Some((engine, digest)) = keys {
                        if tx.staged().iter().any(|work| !work.is_empty()) {
                            tx.key = Some(crate::commit_keys::KeyStaged::new(
                                engine,
                                digest,
                                crate::core::now_ms(),
                            ));
                        }
                    }
                    let committed =
                        self.inner
                            .core
                            .commit(&self.inner.engines, &snapshot, &tx.staged());
                    #[cfg(feature = "auth")]
                    let committed = committed.map(|seq| (seq, std::mem::take(&mut tx.security)));
                    #[cfg(not(feature = "auth"))]
                    let committed = committed.map(|seq| (seq, ()));
                    (value, committed)
                })
            };
            drop(snapshot);
            self.inner.core.reclaim_if_pending(&self.inner.engines);
            let (value, committed) = outcome?;
            match committed {
                Ok((seq, _security)) => {
                    if let Some(seq) = seq {
                        tell(Told::Commit(CommitInfo {
                            position: Position(seq),
                            attempts: attempt as u32,
                            took: started.elapsed(),
                        }));
                    }
                    #[cfg(feature = "auth")]
                    for event in _security {
                        tell(Told::Security(event));
                    }
                    return Ok(Committed::New(value));
                }
                Err(Attempt::Conflict) => {
                    self.inner.core.wait_for_sequenced();
                }
                Err(Attempt::Failed(err)) => return Err(err),
            }
        }
        Err(Error::Conflict)
    }
}

impl Database {
    /// Run `f` with reads that all see one snapshot: every engine as of the
    /// same commit, whatever commits while `f` runs.
    ///
    /// ```
    /// # #[cfg(all(feature = "auth", feature = "content"))]
    /// # fn main() -> nex_db::Result<()> {
    /// # let dir = std::env::temp_dir().join(format!("nex-db-read-doc-{}", std::process::id()));
    /// # let _ = std::fs::remove_dir_all(&dir);
    /// let db = nex_db::open(&dir)?;
    /// let rid = db.content().create(nex_db::Entity::new("page").path("/a"))?;
    /// let (route, page) = db.read(|r| {
    ///     let route = r.content().resolve(nex_db::DEFAULT_SITE, "/a")?;
    ///     Ok((route, r.content().get(rid)?))
    /// })?;
    /// assert_eq!(route.map(|r| r.entity()), page.map(|p| p.id()));
    /// # drop(db);
    /// # std::fs::remove_dir_all(&dir).unwrap();
    /// # Ok(())
    /// # }
    /// # #[cfg(not(all(feature = "auth", feature = "content")))]
    /// # fn main() {}
    /// ```
    ///
    /// A snapshot may run for 60 seconds; reads after that fail with
    /// [`Error::SnapshotTooOld`]. Sessions are the exception to the
    /// snapshot: a revoked session is revoked for every reader at once.
    ///
    /// # Errors
    ///
    /// Any error `f` returns, unchanged.
    pub fn read<T, F>(&self, f: F) -> Result<T>
    where
        F: FnOnce(&Read<'_>) -> Result<T>,
    {
        let read = Read {
            db: self,
            snapshot: self.inner.core.snapshot(),
        };
        let result = f(&read);
        drop(read);
        self.inner.core.reclaim_if_pending(&self.inner.engines);
        result
    }
}

/// Reads at one snapshot, handed to the closure of [`Database::read`].
pub struct Read<'db> {
    #[cfg_attr(not(any(feature = "auth", feature = "content")), allow(dead_code))]
    db: &'db Database,
    snapshot: SnapshotGuard<'db>,
}

impl fmt::Debug for Read<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Read")
            .field("snapshot", &self.snapshot.seq())
            .finish_non_exhaustive()
    }
}

impl Read<'_> {
    /// Auth reads at this snapshot.
    #[cfg(feature = "auth")]
    #[cfg_attr(docsrs, doc(cfg(feature = "auth")))]
    #[must_use]
    pub fn auth(&self) -> AuthRead<'_> {
        AuthRead {
            engine: self.db.inner.engines.auth.get(),
            snapshot: &self.snapshot,
            observers: self.db.observers(),
        }
    }

    /// Content reads at this snapshot.
    #[cfg(feature = "content")]
    #[cfg_attr(docsrs, doc(cfg(feature = "content")))]
    #[must_use]
    pub fn content(&self) -> ContentRead<'_> {
        ContentRead {
            engine: self.db.content_engine(),
            snapshot: &self.snapshot,
            observers: self.db.observers(),
        }
    }
}

impl Drop for Database {
    fn drop(&mut self) {
        if !self.owner {
            return;
        }
        #[cfg(feature = "content")]
        if let Some(scheduler) = self.scheduler.take() {
            scheduler.stop();
        }
        self.inner.core.stop_checkpoints();
        if let Some(thread) = self.checkpointer.take() {
            let _ = thread.join();
        }
        // Best effort: the log holds every commit, so a failure here only
        // means a longer replay at the next open.
        let _ = self.inner.core.checkpoint(&self.inner.engines, false);
        self.inner.report_after_checkpoint();
    }
}

/// Start the thread that runs the checkpoints commits ask for, so the
/// commit that crosses the mark returns without waiting for one (D-211).
/// Without the thread (one could not be started), commits checkpoint on
/// their own thread, as before.
fn start_checkpointer(inner: &Arc<Inner>) -> Option<std::thread::JoinHandle<()>> {
    inner.core.start_checkpoints();
    let thread_inner = Arc::clone(inner);
    let spawned = std::thread::Builder::new()
        .name(crate::core::pipeline::CHECKPOINT_THREAD.to_owned())
        .spawn(move || {
            while thread_inner.core.checkpoint_when_due(&thread_inner.engines) {
                thread_inner.report_after_checkpoint();
            }
        });
    if spawned.is_err() {
        inner.core.stop_checkpoints();
    }
    spawned.ok()
}

impl Inner {
    #[cfg(feature = "content")]
    pub(crate) fn content_engine(&self) -> &ContentEngine {
        &self.engines.content
    }

    /// Raise the storage events gathered since the last checkpoint, when
    /// one ran since the last call. Called only where no lock of the
    /// database is held and no commit runs on this thread: an observer may
    /// seal, back up, re-key, or read and write. Cost: one atomic swap.
    fn report_after_checkpoint(&self) {
        if self.core.take_report_due() {
            self.engines.after_checkpoint();
        }
    }
}

/// How `Database::commit_with` runs a commit.
///
/// ```
/// use nex_db::CommitOptions;
/// let options = CommitOptions::new()
///     .idempotency_key(b"request-0f3a")
///     .attempts(8);
/// ```
#[derive(Clone)]
pub struct CommitOptions {
    key: Option<[u8; 32]>,
    attempts: usize,
    serializable: bool,
    invalid: bool,
}

impl fmt::Debug for CommitOptions {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // The key's digest is no secret, but says nothing useful either.
        f.debug_struct("CommitOptions")
            .field("keyed", &self.key.is_some())
            .field("attempts", &self.attempts)
            .field("serializable", &self.serializable)
            .finish()
    }
}

impl Default for CommitOptions {
    fn default() -> Self {
        Self::new()
    }
}

impl CommitOptions {
    /// No key, the attempts of [`Database::commit`] (4), snapshot
    /// isolation.
    #[must_use]
    pub fn new() -> Self {
        CommitOptions {
            key: None,
            attempts: ATTEMPTS,
            serializable: false,
            invalid: false,
        }
    }

    /// Commit at most once for `key` (1 to 128 bytes, such as a request
    /// id) within the idempotency window. A key outside that length makes
    /// `Database::commit_with` fail with [`Error::Invalid`]. Only a
    /// digest of the key is stored.
    #[must_use]
    pub fn idempotency_key(mut self, key: &[u8]) -> Self {
        match commit_key_digest(key) {
            Ok(digest) => {
                self.key = Some(digest);
                self.invalid = false;
            }
            Err(_) => {
                self.key = None;
                self.invalid = true;
            }
        }
        self
    }

    /// Run the closure at most `n` times when commits conflict (1 to 16;
    /// default 4).
    #[must_use]
    pub fn attempts(mut self, n: usize) -> Self {
        self.attempts = n.clamp(1, 16);
        self
    }

    /// Check what the closure read too, as
    /// [`Database::commit_serializable`] does.
    #[must_use]
    pub fn serializable(mut self, on: bool) -> Self {
        self.serializable = on;
        self
    }
}

/// Longest idempotency key, in bytes.
const MAX_COMMIT_KEY: usize = 128;

/// The digest of an idempotency key.
fn commit_key_digest(key: &[u8]) -> Result<[u8; 32]> {
    if key.is_empty() || key.len() > MAX_COMMIT_KEY {
        return Err(Error::invalid("idempotency key", "must be 1 to 128 bytes"));
    }
    let mut input = Vec::with_capacity(24 + key.len());
    input.extend_from_slice(b"nex-db 2026 commit key\0");
    input.extend_from_slice(key);
    Ok(crypt_io::hash::blake3(&input))
}

/// A feature `Database::enable` turns on: each is a one-way step for
/// older versions, taken only when the application asks.
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Feature {
    /// Idempotency keys for `Database::commit_with` (0.9.29).
    CommitKeys,
    /// Content releases (0.9.30).
    Releases,
    /// Sealed audit records (0.9.31): each realm's audit chain seals the
    /// action and target of every record of a later commit.
    SealedAudit,
    /// Draft references (0.9.39): a content draft unchanged since its
    /// publish is stored as a mark naming its published revision.
    DraftReferences,
    /// Revision policies (0.9.40): a content type or space can keep only
    /// its newest revisions.
    RevisionPolicy,
    /// Value files (0.9.44): content stores keep values of 8 KiB and more
    /// in value files of their own, which compaction does not rewrite.
    /// Enabled only by `Database::enable_value_files`, which backs the
    /// database up first.
    ValueFiles,
}

impl Feature {
    const ALL: [Feature; 6] = [
        Feature::CommitKeys,
        Feature::Releases,
        Feature::SealedAudit,
        Feature::DraftReferences,
        Feature::RevisionPolicy,
        Feature::ValueFiles,
    ];

    fn bit(self) -> u64 {
        match self {
            Feature::CommitKeys => crate::core::catalog::FEATURE_COMMIT_KEYS,
            Feature::Releases => crate::core::catalog::FEATURE_RELEASES,
            Feature::SealedAudit => crate::core::catalog::FEATURE_SEALED_AUDIT,
            Feature::DraftReferences => crate::core::catalog::FEATURE_DRAFT_REFERENCES,
            Feature::RevisionPolicy => crate::core::catalog::FEATURE_REVISION_POLICY,
            Feature::ValueFiles => crate::core::catalog::FEATURE_VALUE_FILES,
        }
    }
}

/// What `Database::commit_with` did.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Committed<T> {
    /// The closure ran and its work committed (or it staged nothing), with
    /// the closure's value.
    New(T),
    /// A commit already used the idempotency key within the window: the
    /// closure did not run and nothing was written.
    Duplicate {
        /// The commit that used the key.
        position: Position,
    },
}

/// A re-key's result with what it tells observers, kept back until every
/// lock of the caller is let go.
#[cfg(feature = "auth")]
pub(crate) struct Untold {
    told: Vec<Told>,
    done: Result<()>,
}

/// What a commit tells observers once it landed (or that it failed),
/// kept when the caller holds a lock.
pub(crate) enum Told {
    Commit(CommitInfo),
    #[cfg(feature = "auth")]
    Security(crate::SecurityEvent),
    /// A storage event from the work around a commit.
    Storage(crate::observe::StorageEvent),
    /// The commit failed; the caller tells `on_error` with its error.
    Failed,
}

/// The settings of one call that commits.
struct Plan {
    serializable: bool,
    attempts: usize,
    #[cfg_attr(not(any(feature = "auth", feature = "content")), allow(dead_code))]
    key: Option<[u8; 32]>,
}

/// One commit in progress, handed to the closure of [`Database::commit`].
///
/// Each engine's operations are reached through its method
/// (`auth`, `content`). An
/// engine the transaction does not touch gets no part in the commit.
pub struct Transaction<'db> {
    #[cfg_attr(not(any(feature = "auth", feature = "content")), allow(dead_code))]
    db: &'db Database,
    snapshot: Seq,
    /// What the closure reads is checked too.
    #[cfg_attr(not(any(feature = "auth", feature = "content")), allow(dead_code))]
    serializable: bool,
    /// One part per realm touched.
    #[cfg(feature = "auth")]
    auth: Vec<AuthPart<'db>>,
    /// Security events to raise once the commit lands.
    #[cfg(feature = "auth")]
    security: Vec<crate::SecurityEvent>,
    /// The idempotency key of `commit_with`, once the closure staged work.
    #[cfg(any(feature = "auth", feature = "content"))]
    key: Option<crate::commit_keys::KeyStaged<'db>>,
    /// One part per space touched.
    #[cfg(feature = "content")]
    content: Vec<ContentStaged<'db>>,
}

impl fmt::Debug for Transaction<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Transaction")
            .field("snapshot", &self.snapshot)
            .finish_non_exhaustive()
    }
}

impl<'db> Transaction<'db> {
    fn new(db: &'db Database, snapshot: Seq, serializable: bool) -> Self {
        Transaction {
            db,
            snapshot,
            serializable,
            #[cfg(feature = "auth")]
            auth: Vec::new(),
            #[cfg(feature = "auth")]
            security: Vec::new(),
            #[cfg(any(feature = "auth", feature = "content"))]
            key: None,
            #[cfg(feature = "content")]
            content: Vec::new(),
        }
    }

    /// Auth operations in this transaction.
    #[cfg(feature = "auth")]
    #[cfg_attr(docsrs, doc(cfg(feature = "auth")))]
    pub fn auth(&mut self) -> AuthTx<'_, 'db> {
        self.auth_of(DEFAULT_REALM.id)
    }

    /// Auth operations of realm `name` in this transaction.
    ///
    /// # Errors
    ///
    /// [`Error::Invalid`] when there is no such realm.
    #[cfg(feature = "auth")]
    #[cfg_attr(docsrs, doc(cfg(feature = "auth")))]
    pub fn auth_realm(&mut self, name: &str) -> Result<AuthTx<'_, 'db>> {
        let id = self.db.auth_realm(name)?.collection();
        Ok(self.auth_of(id))
    }

    #[cfg(feature = "auth")]
    pub(crate) fn auth_of(&mut self, collection: u32) -> AuthTx<'_, 'db> {
        let db = self.db;
        let engine = db.realm_engine(collection);
        let at = match self
            .auth
            .iter()
            .position(|s| s.collection() == engine.collection())
        {
            Some(at) => at,
            None => {
                self.auth.push(AuthPart::new(engine, self.serializable));
                self.auth.len() - 1
            }
        };
        AuthTx {
            part: &mut self.auth[at],
            security: &mut self.security,
        }
    }

    /// Content operations in this transaction.
    #[cfg(feature = "content")]
    #[cfg_attr(docsrs, doc(cfg(feature = "content")))]
    pub fn content(&mut self) -> ContentTx<'_, 'db> {
        self.content_of(DEFAULT_SPACE.id)
    }

    /// Content operations of space `name` in this transaction.
    ///
    /// # Errors
    ///
    /// [`Error::Invalid`] when there is no such space.
    #[cfg(feature = "content")]
    #[cfg_attr(docsrs, doc(cfg(feature = "content")))]
    pub fn content_space(&mut self, name: &str) -> Result<ContentTx<'_, 'db>> {
        let id = self.db.content_space(name)?.collection();
        Ok(self.content_of(id))
    }

    #[cfg(feature = "content")]
    pub(crate) fn content_of(&mut self, collection: u32) -> ContentTx<'_, 'db> {
        let db = self.db;
        let engine = db.space_engine(collection);
        let at = match self
            .content
            .iter()
            .position(|s| s.collection() == engine.collection())
        {
            Some(at) => at,
            None => {
                let features = db.inner.core.catalog().features();
                self.content.push(
                    ContentStaged::new(engine)
                        .serializable(self.serializable)
                        .releases(features & crate::core::catalog::FEATURE_RELEASES != 0)
                        // `--cfg nex_draft_marks` runs a test suite on
                        // marked heads without enabling the feature.
                        .draft_marks(
                            cfg!(nex_draft_marks)
                                || features & crate::core::catalog::FEATURE_DRAFT_REFERENCES != 0,
                        )
                        .revision_policy(
                            features & crate::core::catalog::FEATURE_REVISION_POLICY != 0,
                        ),
                );
                self.content.len() - 1
            }
        };
        ContentTx {
            staged: &mut self.content[at],
        }
    }

    /// Every engine's staged work, for the core.
    fn staged(&self) -> Vec<&dyn Staged> {
        #[allow(unused_mut)]
        let mut staged: Vec<&dyn Staged> = Vec::new();
        #[cfg(feature = "auth")]
        for work in &self.auth {
            staged.push(work.staged());
        }
        #[cfg(feature = "content")]
        for work in &self.content {
            staged.push(work);
        }
        #[cfg(any(feature = "auth", feature = "content"))]
        if let Some(key) = &self.key {
            staged.push(key);
        }
        staged
    }
}

#[cfg(all(test, feature = "auth", feature = "content"))]
mod tests {
    use std::path::PathBuf;
    use std::sync::{Arc, Mutex};

    use crate::{Database, Health, Observer, StorageEvent};

    /// A database restored to a point before an API key was revoked, made
    /// to open sealed: the revocation waits for the unseal. Returns the
    /// test's root directory, the restored directory, and the key.
    #[cfg(all(feature = "auth", feature = "content"))]
    fn sealed_restore_with_a_revoked_key(name: &str) -> (PathBuf, PathBuf, String) {
        let root = std::env::temp_dir().join(format!(
            "nex-db-{name}-{}-{}",
            std::process::id(),
            id_forge::ulid::Ulid::new()
        ));
        let (live, backup, into) = (root.join("live"), root.join("backup"), root.join("into"));
        let (point, key) = {
            let db = crate::open(&live).unwrap();
            let ann = db.auth().sign_up("ann", "a long password").unwrap();
            let key = db.auth().create_api_key(ann, &["a"], None).unwrap();
            let point = db.backup(&backup).unwrap().position();
            assert!(db.auth().revoke_api_key(key.id()).unwrap());
            let _ = db.backup(&backup).unwrap();
            (point, key.as_str().to_owned())
        };
        let _ = crate::restore(&backup, &into, crate::RestorePoint::Position(point)).unwrap();
        std::fs::write(into.join("auth").join("sealed"), b"sealed\n").unwrap();
        (root, into, key)
    }

    /// When whether a restore's removals wait cannot be told, nothing
    /// takes it as "none": the open fails, a backup is refused with the
    /// error, and an unseal holds callers and ends sealed.
    #[cfg(all(feature = "auth", feature = "content"))]
    #[test]
    fn test_a_failure_to_look_for_a_restores_removals_fails_closed() {
        use crate::{ApiKeyCheck, Error};

        let (root, into, key) = sealed_restore_with_a_revoked_key("removals-unknown");
        let db = crate::open(&into).unwrap();
        let dir = db.path().to_path_buf();
        let plant = |on: bool| {
            *crate::backup::PLANT_REAPPLY_ERROR.lock().unwrap() = on.then(|| dir.clone());
        };
        plant(true);
        let second = root.join("second");
        assert!(matches!(db.backup(&second), Err(Error::Storage { .. })));
        assert!(!second.exists());
        assert!(db.unseal().is_err());
        assert!(db.is_sealed());
        assert!(matches!(
            db.auth().validate_api_key(&key),
            Err(Error::Sealed)
        ));
        drop(db);
        assert!(crate::open(&dir).is_err());
        plant(false);
        let db = crate::open(&dir).unwrap();
        db.unseal().unwrap();
        assert!(!matches!(
            db.auth().validate_api_key(&key),
            Ok(ApiKeyCheck::Valid { .. })
        ));
        drop(db);
        let _ = std::fs::remove_dir_all(&root);
    }

    /// A database restored to a point before an API key was revoked and
    /// `rounds` password changes of each of `accounts` accounts (`u0`, ...):
    /// "a password given up", then "the last long password". With `page`
    /// above 0, each round's commit also creates a page with a text field
    /// of that many bytes: bytes in the records kept for the pass that the
    /// pass reads past. Returns the test's root directory, the restored
    /// directory, and the key.
    #[cfg(all(feature = "auth", feature = "content"))]
    fn restore_before_password_changes(
        name: &str,
        accounts: usize,
        rounds: usize,
        page: usize,
    ) -> (PathBuf, PathBuf, String) {
        let root = std::env::temp_dir().join(format!(
            "nex-db-{name}-{}-{}",
            std::process::id(),
            id_forge::ulid::Ulid::new()
        ));
        let (live, backup, into) = (root.join("live"), root.join("backup"), root.join("into"));
        let (point, key) = {
            let db = crate::open(&live).unwrap();
            let hash = db.auth().hash_password("the first long password").unwrap();
            let ids: Vec<crate::AccountId> = db
                .commit(|tx| {
                    (0..accounts)
                        .map(|n| tx.auth().create_account(&format!("u{n}"), &hash))
                        .collect()
                })
                .unwrap();
            let key = db.auth().create_api_key(ids[0], &["a"], None).unwrap();
            let point = db.backup(&backup).unwrap().position();
            let old = db.auth().hash_password("a password given up").unwrap();
            let last = db.auth().hash_password("the last long password").unwrap();
            for round in 0..rounds {
                let to = if round + 1 < rounds { &old } else { &last };
                db.commit(|tx| {
                    for id in &ids {
                        tx.auth().set_password(*id, to)?;
                    }
                    if page > 0 {
                        let text: String = (0..page)
                            .map(|i| char::from(b'a' + ((i * 7 + round) % 26) as u8))
                            .collect();
                        let _ = tx.content().create(
                            crate::Entity::new("page")
                                .path(format!("/round{round}"))
                                .field("body", text),
                        )?;
                    }
                    Ok(())
                })
                .unwrap();
            }
            assert!(db.auth().revoke_api_key(key.id()).unwrap());
            let _ = db.backup(&backup).unwrap();
            (point, key.as_str().to_owned())
        };
        let _ = crate::restore(&backup, &into, crate::RestorePoint::Position(point)).unwrap();
        (root, into, key)
    }

    /// A pass that runs past the snapshot age limit on every try fails the
    /// open with an error that names the time, not damage; nothing is
    /// applied, and the next open on a quicker pass applies every removal.
    #[test]
    #[cfg(all(feature = "auth", feature = "content"))]
    fn test_a_pass_out_of_time_says_so_and_applies_nothing() {
        use std::time::Duration;

        let (root, into, key) = restore_before_password_changes("pass-time", 2, 1, 0);
        let age = |d: Duration| crate::core::pipeline::TEST_SNAPSHOT_AGE.with(|a| a.set(d));
        let delay = |d: Duration| crate::backup::TEST_PASS_DELAY.with(|a| a.set(d));
        age(Duration::from_millis(200));
        delay(Duration::from_millis(300));
        let opened = crate::open(&into).map(|_| ());
        delay(Duration::ZERO);
        age(crate::core::pipeline::MAX_SNAPSHOT_AGE);
        let Err(err) = opened else {
            panic!("the pass did not run out of time");
        };
        assert!(
            matches!(
                err,
                crate::Error::Invalid {
                    field: "restored database",
                    ..
                }
            ),
            "{err:?}"
        );
        let text = err.to_string();
        assert!(
            text.contains("60 s") && text.contains("not damaged"),
            "{text}"
        );
        assert!(crate::backup::removals_waiting(&into).unwrap());
        let db = crate::open(&into).unwrap();
        applied_once(&db, &key);
        drop(db);
        let _ = std::fs::remove_dir_all(&root);
    }

    /// A pass larger than one commit may be fails the open with an error
    /// that names the size and the way back, before anything is written:
    /// the removals still wait, the next open with room applies every one,
    /// and a restore to the latest point opens without a pass.
    #[test]
    #[cfg(all(feature = "auth", feature = "content"))]
    fn test_a_pass_too_large_says_so_and_applies_nothing() {
        let (root, into, key) = restore_before_password_changes("pass-size", 2, 1, 0);
        let cap = |n: usize| crate::core::pipeline::TEST_MAX_RECORD.with(|c| c.set(n));
        cap(64);
        let opened = crate::open(&into).map(|_| ());
        cap(crate::core::log::MAX_RECORD);
        let Err(err) = opened else {
            panic!("the pass was not refused");
        };
        assert!(
            matches!(
                err,
                crate::Error::Invalid {
                    field: "restored database",
                    ..
                }
            ),
            "{err:?}"
        );
        let text = err.to_string();
        assert!(
            text.contains("16 MiB") && text.contains("not damaged") && text.contains("later point"),
            "{text}"
        );
        assert!(crate::backup::removals_waiting(&into).unwrap());
        let db = crate::open(&into).unwrap();
        applied_once(&db, &key);
        drop(db);
        let _ = std::fs::remove_dir_all(&root);
    }

    /// Whether `password` signs `u1` in.
    #[cfg(all(feature = "auth", feature = "content"))]
    fn works(db: &Database, password: &str) -> bool {
        matches!(
            db.auth().verify_password("u1", password),
            Ok(crate::PasswordCheck::Verified(_))
        )
    }

    /// Every removal applied, once: the last password works, the one given
    /// up does not, and the key stays revoked.
    #[cfg(all(feature = "auth", feature = "content"))]
    fn applied_once(db: &Database, key: &str) {
        assert!(works(db, "the last long password"));
        assert!(!works(db, "a password given up"));
        assert!(!works(db, "the first long password"));
        assert!(!matches!(
            db.auth().validate_api_key(key),
            Ok(crate::ApiKeyCheck::Valid { .. })
        ));
    }

    /// The segment files of the removals a restore kept aside.
    #[cfg(all(feature = "auth", feature = "content"))]
    fn segments(into: &std::path::Path) -> usize {
        std::fs::read_dir(into.join("core").join(crate::backup::REAPPLY))
            .unwrap()
            .filter(|e| {
                e.as_ref()
                    .unwrap()
                    .file_name()
                    .to_string_lossy()
                    .ends_with(".wal")
            })
            .count()
    }

    /// The end of the pass stopped at each of its steps, as a crash stops
    /// it: the next open applies every removal once, and a change made
    /// after it is never undone by what is left.
    #[cfg(all(feature = "auth", feature = "content"))]
    fn end_of_the_pass_stopped_at_every_step(
        accounts: usize,
        rounds: usize,
        page: usize,
        files: usize,
    ) {
        let (root, restored, key) =
            restore_before_password_changes("pass-end", accounts, rounds, page);
        assert!(segments(&restored) >= files, "{}", segments(&restored));
        for step in ["reapply.committed", "reapply.marked", "reapply.renamed"] {
            let into = root.join(step);
            copy_tree(&restored, &into);
            let stopped = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                crate::stop::set(step);
                crate::open(&into).map(|_| ())
            }));
            assert!(stopped.is_err(), "{step} was not reached");
            {
                let db = crate::open(&into).unwrap();
                applied_once(&db, &key);
                let Ok(crate::PasswordCheck::Verified(u1)) =
                    db.auth().verify_password("u1", "the last long password")
                else {
                    panic!("the last password signs in");
                };
                let hash = db
                    .auth()
                    .hash_password("a password after the open")
                    .unwrap();
                db.auth().set_password(u1, &hash).unwrap();
            }
            let db = crate::open(&into).unwrap();
            assert!(works(&db, "a password after the open"), "{step}");
            assert!(!works(&db, "the last long password"), "{step}");
            let core = into.join("core");
            assert!(!core.join(crate::backup::REAPPLY).exists(), "{step}");
            assert!(!core.join("reapply.done").exists(), "{step}");
        }
        let _ = std::fs::remove_dir_all(&root);
    }

    /// A copy of the directory tree at `from`, made at `to`.
    #[cfg(all(feature = "auth", feature = "content"))]
    fn copy_tree(from: &std::path::Path, to: &std::path::Path) {
        std::fs::create_dir_all(to).unwrap();
        for entry in std::fs::read_dir(from).unwrap() {
            let entry = entry.unwrap();
            let at = to.join(entry.file_name());
            if entry.file_type().unwrap().is_dir() {
                copy_tree(&entry.path(), &at);
            } else {
                let _ = std::fs::copy(entry.path(), at).unwrap();
            }
        }
    }

    #[cfg(all(feature = "auth", feature = "content"))]
    #[test]
    fn test_the_end_of_a_pass_stopped_at_every_step() {
        end_of_the_pass_stopped_at_every_step(3, 2, 0, 1);
    }

    /// As above, with records enough for several segment files. The bytes
    /// are in pages the pass reads past, so the pass stays short: one that
    /// staged as many password changes would run near the snapshot age
    /// limit in a debug build.
    #[cfg(all(feature = "auth", feature = "content"))]
    #[test]
    fn test_the_end_of_a_pass_over_several_segments_stopped_at_every_step() {
        end_of_the_pass_stopped_at_every_step(3, 24, 900 * 1024, 2);
    }

    /// As above, with every byte a password change the pass stages again:
    /// 1,000 accounts and 110 rounds. In a debug build its pass comes near
    /// the snapshot age limit, so it runs by hand, in a release build:
    /// `cargo test --release --lib -- --ignored over_several_segments_of_password_changes`.
    #[cfg(all(feature = "auth", feature = "content"))]
    #[test]
    #[ignore = "a release build, by hand"]
    fn test_the_end_of_a_pass_over_several_segments_of_password_changes() {
        end_of_the_pass_stopped_at_every_step(1000, 110, 0, 2);
    }

    /// Keeps the leftovers reported.
    #[cfg(all(feature = "auth", feature = "content"))]
    #[derive(Default)]
    struct Leftovers(Mutex<Vec<PathBuf>>);

    #[cfg(all(feature = "auth", feature = "content"))]
    impl Observer for Arc<Leftovers> {
        fn on_storage_event(&self, event: &StorageEvent) {
            if let StorageEvent::LeftoverKept { path, .. } = event {
                self.0.lock().unwrap().push(path.clone());
            }
        }
    }

    /// A removal that cannot finish once the removals are applied (another
    /// program holds a file, say) does not refuse the open: it is reported,
    /// nothing reads what is left, and the next open finishes it.
    #[cfg(all(feature = "auth", feature = "content"))]
    #[test]
    fn test_a_removal_that_cannot_finish_is_reported_and_finished_later() {
        for (point, left) in [
            ("reapply.rename", "reapply"),
            ("reapply.remove", "reapply.done"),
        ] {
            let (root, into, key) = restore_before_password_changes("removal-held", 3, 2, 0);
            let leftovers = Arc::new(Leftovers::default());
            {
                crate::stop::fail(point);
                let db = Database::builder(&into)
                    .observer(Arc::clone(&leftovers))
                    .open()
                    .unwrap();
                assert!(!crate::stop::fails(point), "{point} was not reached");
                applied_once(&db, &key);
                let Ok(crate::PasswordCheck::Verified(u1)) =
                    db.auth().verify_password("u1", "the last long password")
                else {
                    panic!("the last password signs in");
                };
                let hash = db
                    .auth()
                    .hash_password("a password after the open")
                    .unwrap();
                db.auth().set_password(u1, &hash).unwrap();
            }
            let core = into.join("core");
            assert_eq!(*leftovers.0.lock().unwrap(), [core.join(left)]);
            assert!(core.join(left).exists());
            let db = crate::open(&into).unwrap();
            assert!(works(&db, "a password after the open"), "{point}");
            assert!(!core.join(crate::backup::REAPPLY).exists());
            assert!(!core.join("reapply.done").exists());
            drop(db);
            let _ = std::fs::remove_dir_all(&root);
        }
    }

    /// The mark that the removals are applied cannot be written: the open
    /// fails, and so does an unseal, which leaves the database sealed. The
    /// next try applies them.
    #[cfg(all(feature = "auth", feature = "content"))]
    #[test]
    fn test_a_mark_that_cannot_be_written_serves_nobody() {
        let (root, into, key) = restore_before_password_changes("mark-fails", 3, 2, 0);
        crate::stop::fail("reapply.mark");
        assert!(crate::open(&into).is_err());
        assert!(!crate::stop::fails("reapply.mark"));
        let reapply = into.join("core").join(crate::backup::REAPPLY);
        assert!(reapply.exists() && !reapply.join("DONE").exists());
        std::fs::write(into.join("auth").join("sealed"), b"sealed\n").unwrap();
        let db = crate::open(&into).unwrap();
        crate::stop::fail("reapply.mark");
        assert!(db.unseal().is_err());
        assert!(db.is_sealed());
        assert!(matches!(
            db.auth().validate_api_key(&key),
            Err(crate::Error::Sealed)
        ));
        db.unseal().unwrap();
        applied_once(&db, &key);
        drop(db);
        let _ = std::fs::remove_dir_all(&root);
    }

    /// After a failed pass whose seal fails too, the keys are gone from
    /// memory, not only held behind the gate.
    #[cfg(all(feature = "auth", feature = "content"))]
    #[test]
    fn test_keys_are_dropped_when_a_failed_pass_cannot_seal() {
        let (root, into, _) = sealed_restore_with_a_revoked_key("keys-dropped");
        let db = crate::open(&into).unwrap();
        let blocker = into.join("content").join("store").join("MANIFEST.tmp");
        std::fs::create_dir(&blocker).unwrap();
        let _ = db
            .content()
            .create(crate::Entity::new("page").path("/a"))
            .unwrap();
        assert!(db.compact().is_err());
        assert!(db.unseal().is_err());
        assert!(db.inner.engines.root.read().unwrap().is_none());
        let mut held = 0;
        let _ = db.inner.engines.local_realms(&mut |engine| {
            held += usize::from(engine.key_generation().is_ok());
            Ok(())
        });
        assert_eq!(held, 0);
        drop(db);
        let _ = std::fs::remove_dir_all(&root);
    }

    /// The pass's commit lands, its mark cannot be written, and no seal
    /// can be made (the unseal runs inside a commit): the keys go with no
    /// checkpoint, content goes on, and the next opens are right.
    #[cfg(all(feature = "auth", feature = "content"))]
    #[test]
    fn test_a_mark_that_fails_inside_a_commit_then_a_restart() {
        let (root, into, key) = restore_before_password_changes("mark-in-commit", 3, 2, 0);
        std::fs::write(into.join("auth").join("sealed"), b"sealed\n").unwrap();
        {
            let db = crate::open(&into).unwrap();
            crate::stop::fail("reapply.mark");
            let inner = db.commit(|_| Ok(db.unseal().is_err())).unwrap();
            assert!(inner && !crate::stop::fails("reapply.mark"));
            assert!(db.is_sealed());
            assert!(!works(&db, "a password given up") && !works(&db, "the last long password"));
            for n in 0..50 {
                let _ = db
                    .content()
                    .create(crate::Entity::new("page").path(format!("/p{n}")))
                    .unwrap();
            }
            let _ = db.compact();
            assert!(db.is_sealed());
        }
        let db = crate::open(&into).unwrap();
        db.unseal().unwrap();
        applied_once(&db, &key);
        drop(db);
        let _ = std::fs::remove_dir_all(&root);
    }

    /// The drop after a failed pass keeps the keys when the removals are
    /// applied (another pass ended well), and drops them while they wait.
    #[cfg(all(feature = "auth", feature = "content"))]
    #[test]
    fn test_the_drop_after_a_failed_pass_asks_whether_the_removals_are_applied() {
        let root = std::env::temp_dir().join(format!(
            "nex-db-drop-asks-{}-{}",
            std::process::id(),
            id_forge::ulid::Ulid::new()
        ));
        let db = crate::open(&root).unwrap();
        let held = |db: &Database| db.inner.engines.root.read().unwrap().is_some();
        db.drop_keys_unless_applied();
        assert!(held(&db), "no removals kept aside");
        let reapply = root.join("core").join(crate::backup::REAPPLY);
        std::fs::create_dir(&reapply).unwrap();
        std::fs::write(reapply.join("DONE"), b"applied\n").unwrap();
        db.drop_keys_unless_applied();
        assert!(held(&db), "removals applied");
        std::fs::remove_file(reapply.join("DONE")).unwrap();
        db.drop_keys_unless_applied();
        assert!(!held(&db), "removals waiting");
        drop(db);
        let _ = std::fs::remove_dir_all(&root);
    }

    /// A call on a restored database opened sealed, with removals waiting,
    /// never passes the gate before an unseal's pass has ended well: it is
    /// held from the open, so it cannot pass while still sealed and then
    /// read the keys the unseal takes while the pass runs.
    #[cfg(all(feature = "auth", feature = "content"))]
    #[test]
    fn test_a_call_on_a_sealed_restore_never_passes_the_gate_before_its_pass() {
        use std::sync::mpsc;
        use std::time::{Duration, Instant};

        use crate::Error;

        const CALLER: &str = "nex-test-past-gate";
        let (root, into, key) = sealed_restore_with_a_revoked_key("past-gate");
        let db = crate::open(&into).unwrap();
        assert!(db.is_sealed());
        // The caller stops right past the gate, until let go.
        let (at, arrived) = mpsc::channel::<()>();
        let (go, waits) = mpsc::channel::<()>();
        let (at, waits) = (Mutex::new(at), Mutex::new(Some(waits)));
        *crate::auth::PAST_GATE.lock().unwrap() = Some(Arc::new(move || {
            if std::thread::current().name() == Some(CALLER) {
                let _ = at.lock().unwrap().send(());
                if let Some(waits) = waits.lock().unwrap().take() {
                    let _ = waits.recv_timeout(Duration::from_secs(30));
                }
            }
        }));
        let (past, answer) = std::thread::scope(|s| {
            let caller = std::thread::Builder::new()
                .name(CALLER.into())
                .spawn_scoped(s, || db.auth().validate_api_key(&key))
                .unwrap();
            let until = Instant::now() + Duration::from_secs(5);
            let mut past = false;
            while !caller.is_finished() && Instant::now() < until {
                if arrived.recv_timeout(Duration::from_millis(20)).is_ok() {
                    past = true;
                    break;
                }
            }
            db.unseal().unwrap();
            drop(go);
            (past, caller.join().unwrap())
        });
        *crate::auth::PAST_GATE.lock().unwrap() = None;
        assert!(!past, "a call passed the gate before the unseal");
        assert!(matches!(answer, Err(Error::Sealed)), "{answer:?}");
        assert!(!matches!(
            db.auth().validate_api_key(&key),
            Ok(crate::ApiKeyCheck::Valid { .. })
        ));
        drop(db);
        let _ = std::fs::remove_dir_all(&root);
    }

    /// Held by the tests that set the checkpoint and seal hooks, which are
    /// shared by every test in the process.
    #[cfg(all(feature = "auth", feature = "content"))]
    static SEAL_HOOKS: Mutex<()> = Mutex::new(());

    /// A checkpoint that starts after a seal's own checkpoint and finds the
    /// keys held, then pauses before it fetches them for its mark, while the
    /// seal goes on to drop them. Before 0.9.59 the seal dropped the keys
    /// under it: the checkpoint failed with `Sealed` and stopped every later
    /// write. Now the seal waits for it (held up to 2 s here, then let go)
    /// and drops the keys after: both succeed and writes go on.
    #[cfg(all(feature = "auth", feature = "content"))]
    #[test]
    fn test_a_checkpoint_that_found_the_keys_keeps_them_through_a_seal() {
        use std::sync::mpsc;
        use std::time::Duration;

        const RACING: &str = "nex-test-checkpoint-beside-seal";
        const SEALING: &str = "nex-test-seal-beside-checkpoint";
        let _hooks = SEAL_HOOKS
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let dir = std::env::temp_dir().join(format!(
            "nex-db-seal-race-{}-{}",
            std::process::id(),
            id_forge::ulid::Ulid::new()
        ));
        let db = Arc::new(crate::open(&dir).unwrap());
        let _ = db.auth().sign_up("ann", "a long password").unwrap();
        let (arrive, arrived) = mpsc::channel::<()>();
        let (release, released) = mpsc::channel::<()>();
        let released = Mutex::new(released);
        // The racing checkpoint stops where it has found the keys, until
        // the seal has returned or 2 s passed.
        *crate::auth::CHECKPOINT_STEP.lock().unwrap() = Some(Arc::new(move |step| {
            if step == "keyed" && std::thread::current().name() == Some(RACING) {
                let _ = arrive.send(());
                let _ = released
                    .lock()
                    .unwrap()
                    .recv_timeout(Duration::from_secs(2));
            }
        }));
        // After the seal's checkpoint, once: start the racing checkpoint
        // and wait until it has found the keys.
        let racing = Arc::new(Mutex::new(None));
        let arrived = Mutex::new(Some(arrived));
        {
            let racing = Arc::clone(&racing);
            let db = Arc::downgrade(&db);
            *crate::auth::BEFORE_SEAL_FINISH.lock().unwrap() = Some(Arc::new(move || {
                if std::thread::current().name() != Some(SEALING) {
                    return;
                }
                let Some(arrived) = arrived.lock().unwrap().take() else {
                    return;
                };
                let Some(db) = db.upgrade() else {
                    return;
                };
                let handle = std::thread::Builder::new()
                    .name(RACING.into())
                    .spawn(move || db.checkpoint_now())
                    .unwrap();
                *racing.lock().unwrap() = Some(handle);
                arrived.recv_timeout(Duration::from_secs(10)).unwrap();
            }));
        }
        let sealed = std::thread::scope(|scope| {
            std::thread::Builder::new()
                .name(SEALING.into())
                .spawn_scoped(scope, || db.seal())
                .unwrap()
                .join()
                .unwrap()
        });
        *crate::auth::BEFORE_SEAL_FINISH.lock().unwrap() = None;
        let _ = release.send(());
        let checkpointed = racing.lock().unwrap().take().unwrap().join().unwrap();
        *crate::auth::CHECKPOINT_STEP.lock().unwrap() = None;
        sealed.unwrap();
        checkpointed.unwrap();
        // Writes go on, and the database is sealed.
        let _ = db
            .content()
            .put(crate::Entity::new("page").path("/after-the-seal"))
            .unwrap();
        db.checkpoint_now().unwrap();
        assert!(db.is_sealed());
        assert!(matches!(
            db.auth().sign_up("bob", "a long password"),
            Err(crate::Error::Sealed)
        ));
        drop(db);
        std::fs::remove_dir_all(dir).unwrap();
    }

    /// A checkpoint paused at `step` on its own thread while `meet` runs on
    /// this one: `meet` gets whether the checkpoint had ended when it
    /// returned. The checkpoint is let go after `meet`, or after 2 s.
    #[cfg(all(feature = "auth", feature = "content"))]
    fn beside_a_paused_checkpoint<T>(
        db: &Database,
        step: &'static str,
        meet: impl FnOnce(&dyn Fn() -> bool) -> T,
    ) -> (T, crate::Result<()>) {
        use std::sync::atomic::{AtomicBool, Ordering};
        use std::sync::mpsc;
        use std::time::Duration;

        const PAUSED: &str = "nex-test-paused-checkpoint";
        let _hooks = SEAL_HOOKS
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let (arrive, arrived) = mpsc::channel::<()>();
        let (release, released) = mpsc::channel::<()>();
        let released = Mutex::new(released);
        let once = AtomicBool::new(false);
        *crate::auth::CHECKPOINT_STEP.lock().unwrap() = Some(Arc::new(move |at| {
            if at == step
                && std::thread::current().name() == Some(PAUSED)
                && !once.swap(true, Ordering::AcqRel)
            {
                let _ = arrive.send(());
                let _ = released
                    .lock()
                    .unwrap()
                    .recv_timeout(Duration::from_secs(2));
            }
        }));
        let ended = AtomicBool::new(false);
        let out = std::thread::scope(|scope| {
            let checkpoint = std::thread::Builder::new()
                .name(PAUSED.into())
                .spawn_scoped(scope, || {
                    let done = db.checkpoint_now();
                    ended.store(true, Ordering::Release);
                    done
                })
                .unwrap();
            arrived.recv_timeout(Duration::from_secs(10)).unwrap();
            let met = meet(&|| ended.load(Ordering::Acquire));
            let _ = release.send(());
            (met, checkpoint.join().unwrap())
        });
        *crate::auth::CHECKPOINT_STEP.lock().unwrap() = None;
        out
    }

    /// A checkpoint that found the database sealed pauses; an unseal runs
    /// to the end meanwhile (it does not wait), and a session is revoked.
    /// The checkpoint then finds the keys for the session checkpoint, those
    /// the unseal installed. Both succeed, writes go on, and after a
    /// checkpoint that cuts the log and a reopen the revocation holds.
    #[cfg(all(feature = "auth", feature = "content"))]
    #[test]
    fn test_an_unseal_beside_a_checkpoint_that_found_the_database_sealed() {
        use crate::{SessionSpec, Validation};

        let dir = std::env::temp_dir().join(format!(
            "nex-db-unseal-beside-{}-{}",
            std::process::id(),
            id_forge::ulid::Ulid::new()
        ));
        let db = crate::open(&dir).unwrap();
        let ann = db.auth().sign_up("ann", "a long password").unwrap();
        let kept = db.auth().issue_session(ann, SessionSpec::web()).unwrap();
        let revoked = db.auth().issue_session(ann, SessionSpec::web()).unwrap();
        let revoked_id = match db.auth().validate(&revoked).unwrap() {
            Validation::Valid(session) => session.id(),
            other => panic!("{other:?}"),
        };
        db.seal().unwrap();
        let (ended_first, checkpointed) = beside_a_paused_checkpoint(&db, "sealed", |ended| {
            db.unseal().unwrap();
            assert!(db.auth().revoke_session(ann, revoked_id).unwrap());
            ended()
        });
        assert!(!ended_first, "the checkpoint was not held at its step");
        checkpointed.unwrap();
        let _ = db
            .content()
            .put(crate::Entity::new("page").path("/after-the-unseal"))
            .unwrap();
        db.checkpoint_now().unwrap();
        drop(db);
        let db = crate::open(&dir).unwrap();
        assert!(matches!(
            db.auth().validate(&kept).unwrap(),
            Validation::Valid(_)
        ));
        assert!(!matches!(
            db.auth().validate(&revoked).unwrap(),
            Validation::Valid(_)
        ));
        drop(db);
        std::fs::remove_dir_all(dir).unwrap();
    }

    /// A re-key meets a checkpoint that found the keys held and pauses
    /// before it fetches them: the re-key's switch waits for it (its
    /// writes hold checkpoints off), so the checkpoint writes its mark and
    /// session checkpoint under one generation. Both succeed, and the
    /// database opens with the new key only.
    #[cfg(all(feature = "auth", feature = "content"))]
    #[test]
    fn test_a_rekey_waits_for_a_checkpoint_that_found_the_keys() {
        let dir = std::env::temp_dir().join(format!(
            "nex-db-rekey-beside-{}-{}",
            std::process::id(),
            id_forge::ulid::Ulid::new()
        ));
        let (old, new) = ([3u8; 32], [4u8; 32]);
        let db = Database::builder(&dir)
            .keys(crate::Keys::secret(&mut old.clone()))
            .open()
            .unwrap();
        let _ = db.auth().sign_up("ann", "a long password").unwrap();
        let (ended_first, checkpointed) = beside_a_paused_checkpoint(&db, "keyed", |ended| {
            db.rekey(crate::Keys::secret(&mut new.clone())).unwrap();
            ended()
        });
        assert!(
            ended_first,
            "the re-key ended while the checkpoint held its keys"
        );
        checkpointed.unwrap();
        let _ = db
            .content()
            .put(crate::Entity::new("page").path("/after-the-rekey"))
            .unwrap();
        db.checkpoint_now().unwrap();
        drop(db);
        assert!(
            Database::builder(&dir)
                .keys(crate::Keys::secret(&mut old.clone()))
                .open()
                .is_err()
        );
        let db = Database::builder(&dir)
            .keys(crate::Keys::secret(&mut new.clone()))
            .open()
            .unwrap();
        assert!(matches!(
            db.auth().verify_password("ann", "a long password").unwrap(),
            crate::PasswordCheck::Verified(_)
        ));
        drop(db);
        std::fs::remove_dir_all(dir).unwrap();
    }

    /// An unseal's save of the session checkpoint and a checkpoint's save
    /// meet, in either order: they run one at a time, the mark saved last
    /// is never below one already saved (the log may be cut past it), and
    /// a revocation in the window stays revoked after a checkpoint that
    /// cuts the log and a reopen.
    #[cfg(all(feature = "auth", feature = "content"))]
    #[test]
    fn test_an_unseal_and_a_checkpoint_save_sessions_one_at_a_time() {
        use std::sync::mpsc;
        use std::time::Duration;

        use crate::{SessionSpec, Validation};

        const UNSEAL: &str = "nex-test-unseal-save";
        const CHECKPOINT: &str = "nex-test-checkpoint-save";
        let wait = Duration::from_secs(30);
        for unseal_first in [false, true] {
            let dir = std::env::temp_dir().join(format!(
                "nex-db-save-race-{}-{}",
                std::process::id(),
                id_forge::ulid::Ulid::new()
            ));
            let db = crate::open(&dir).unwrap();
            let ann = db.auth().sign_up("ann", "a long password").unwrap();
            let kept = db.auth().issue_session(ann, SessionSpec::web()).unwrap();
            let revoked = db.auth().issue_session(ann, SessionSpec::web()).unwrap();
            let revoked_id = match db.auth().validate(&revoked).unwrap() {
                Validation::Valid(session) => session.id(),
                other => panic!("{other:?}"),
            };
            db.seal().unwrap();
            // Commits while sealed: the checkpoint's mark is above the one
            // the unseal starts from.
            for n in 0..3 {
                let _ = db
                    .content()
                    .put(crate::Entity::new("page").path(format!("/sealed/{n}")))
                    .unwrap();
            }
            let saved = || {
                let file = std::fs::read(dir.join("auth").join("sessions.ckpt")).unwrap();
                u64::from_le_bytes(file[2..10].try_into().unwrap())
            };
            // Each named thread stops as its save starts, until let go.
            let (at, arrived) = mpsc::channel::<&'static str>();
            let (go_unseal, unseal_waits) = mpsc::channel::<()>();
            let (go_checkpoint, checkpoint_waits) = mpsc::channel::<()>();
            let gates = Arc::new(Mutex::new((Some(unseal_waits), Some(checkpoint_waits))));
            {
                let gates = Arc::clone(&gates);
                *crate::auth::BEFORE_SAVE.lock().unwrap() = Some(Arc::new(move || {
                    let name = std::thread::current().name().map(str::to_owned);
                    let gate = match name.as_deref() {
                        Some(UNSEAL) => gates.lock().unwrap().0.take().map(|g| (UNSEAL, g)),
                        Some(CHECKPOINT) => gates.lock().unwrap().1.take().map(|g| (CHECKPOINT, g)),
                        _ => None,
                    };
                    if let Some((name, gate)) = gate {
                        at.send(name).unwrap();
                        gate.recv_timeout(Duration::from_secs(30)).unwrap();
                    }
                }));
            }
            std::thread::scope(|scope| {
                let db = &db;
                let unseal = std::thread::Builder::new()
                    .name(UNSEAL.into())
                    .spawn_scoped(scope, || db.unseal())
                    .unwrap();
                assert_eq!(arrived.recv_timeout(wait).unwrap(), UNSEAL);
                // The realm holds its keys again: a checkpoint now saves
                // the sessions too.
                let checkpoint = std::thread::Builder::new()
                    .name(CHECKPOINT.into())
                    .spawn_scoped(scope, || db.checkpoint_now())
                    .unwrap();
                assert_eq!(arrived.recv_timeout(wait).unwrap(), CHECKPOINT);
                if unseal_first {
                    go_unseal.send(()).unwrap();
                    unseal.join().unwrap().unwrap();
                    let first = saved();
                    // Served again: the revocation lands while the
                    // checkpoint's save waits.
                    assert!(db.auth().revoke_session(ann, revoked_id).unwrap());
                    go_checkpoint.send(()).unwrap();
                    checkpoint.join().unwrap().unwrap();
                    assert!(saved() >= first, "{} < {first}", saved());
                } else {
                    // The checkpoint saves and cuts the log first; the
                    // unseal, which read its mark before, saves after.
                    go_checkpoint.send(()).unwrap();
                    checkpoint.join().unwrap().unwrap();
                    let first = saved();
                    go_unseal.send(()).unwrap();
                    unseal.join().unwrap().unwrap();
                    assert!(saved() >= first, "{} < {first}", saved());
                    assert!(db.auth().revoke_session(ann, revoked_id).unwrap());
                }
            });
            *crate::auth::BEFORE_SAVE.lock().unwrap() = None;
            // Reopened as after a crash, with the log cut where the
            // checkpoint cut it: both sessions are as they were.
            drop(db);
            let db = crate::open(&dir).unwrap();
            assert!(
                matches!(db.auth().validate(&kept).unwrap(), Validation::Valid(_)),
                "{unseal_first}"
            );
            assert!(
                !matches!(db.auth().validate(&revoked).unwrap(), Validation::Valid(_)),
                "{unseal_first}: the revoked session is valid again"
            );
            drop(db);
            std::fs::remove_dir_all(dir).unwrap();
        }
    }

    /// An unseal that fails after some realms took their keys back drops
    /// those keys again: no realm holds keys while the database is sealed.
    #[cfg(feature = "auth")]
    #[test]
    fn test_a_failed_unseal_leaves_no_realm_with_its_keys() {
        let dir = std::env::temp_dir().join(format!(
            "nex-db-unseal-fails-{}-{}",
            std::process::id(),
            id_forge::ulid::Ulid::new()
        ));
        let db = crate::open(&dir).unwrap();
        db.define_realm("staff", crate::RealmPolicy::new()).unwrap();
        let _ = db
            .auth_realm("staff")
            .unwrap()
            .sign_up("ann", "a long password");
        db.seal().unwrap();
        let held = || {
            let mut held = 0;
            db.inner
                .engines
                .local_realms(&mut |engine| {
                    held += usize::from(!engine.sealed());
                    Ok(())
                })
                .unwrap();
            held
        };
        assert_eq!(held(), 0);
        // The sealed mark cannot be removed: the unseal's last step fails.
        #[cfg(windows)]
        let lock = {
            use std::os::windows::fs::OpenOptionsExt;
            let mark = dir.join("auth").join(crate::auth::SEALED_FILE);
            std::fs::OpenOptions::new()
                .read(true)
                .share_mode(0)
                .open(&mark)
                .unwrap()
        };
        #[cfg(unix)]
        let lock = {
            use std::os::unix::fs::PermissionsExt;
            let auth = dir.join("auth");
            std::fs::set_permissions(&auth, std::fs::Permissions::from_mode(0o500)).unwrap();
            auth
        };
        let failed = db.unseal();
        #[cfg(windows)]
        drop(lock);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&lock, std::fs::Permissions::from_mode(0o700)).unwrap();
        }
        if failed.is_ok() {
            // Run with rights that remove it anyway (root): nothing shown.
            drop(db);
            std::fs::remove_dir_all(dir).unwrap();
            return;
        }
        assert!(db.is_sealed());
        assert_eq!(held(), 0);
        db.unseal().unwrap();
        assert_eq!(held(), 2);
        drop(db);
        std::fs::remove_dir_all(dir).unwrap();
    }

    /// Keeps the store and count of each compaction failure reported.
    #[derive(Default)]
    struct Failures(Mutex<Vec<(PathBuf, u64)>>);

    impl Observer for Arc<Failures> {
        fn on_storage_event(&self, event: &StorageEvent) {
            match event {
                StorageEvent::CompactionFailed {
                    store,
                    failures,
                    error,
                } => {
                    assert!(matches!(error, crate::Error::Storage { .. }), "{error:?}");
                    self.0.lock().unwrap().push((store.clone(), *failures));
                }
                StorageEvent::OpenToOthers { .. }
                | StorageEvent::DataKeySlotDamaged { .. }
                | StorageEvent::UnreadableRecord { .. }
                | StorageEvent::LeftoverKept { .. } => {}
            }
        }
    }

    #[test]
    fn test_a_failed_compaction_reaches_the_observer_once_with_its_count() {
        let dir = std::env::temp_dir().join(format!(
            "nex-db-compaction-{}-{}",
            std::process::id(),
            id_forge::ulid::Ulid::new()
        ));
        let failures = Arc::new(Failures::default());
        let db = Database::builder(&dir)
            .observer(Arc::clone(&failures))
            .open()
            .unwrap();
        let content = dir.join("content").join("store");
        let accounts = dir.join("auth").join("accounts");
        assert_eq!(db.compaction_failures(), 0);
        crate::engine::tests_fault::arm(&content);
        assert_eq!(db.health(), Health::Ready);
        assert_eq!(*failures.0.lock().unwrap(), vec![(content.clone(), 1)]);
        // Reported once: the next look finds nothing new, and the count
        // stays.
        assert_eq!(db.health(), Health::Ready);
        assert_eq!(failures.0.lock().unwrap().len(), 1);
        assert_eq!(db.compaction_failures(), 1);
        // A checkpoint looks too; each store counts its own.
        crate::engine::tests_fault::arm(&accounts);
        db.inner.core.checkpoint(&db.inner.engines, false).unwrap();
        crate::engine::tests_fault::arm(&content);
        assert_eq!(db.compaction_failures(), 3);
        assert_eq!(
            *failures.0.lock().unwrap(),
            vec![(content.clone(), 1), (accounts, 1), (content, 2)]
        );
        drop(db);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A close while the checkpoint thread is part-way through a
    /// checkpoint waits for it to end, then runs the closing checkpoint and
    /// releases the directory: a reopen in the same process succeeds at once
    /// and finds every commit (D-211).
    #[test]
    fn test_a_close_waits_for_the_checkpoint_in_flight() {
        use std::sync::atomic::{AtomicBool, Ordering};
        use std::time::{Duration, Instant};

        use crate::Entity;

        const HELD: Duration = Duration::from_millis(400);
        let dir = std::env::temp_dir().join(format!(
            "nex-db-close-{}-{}",
            std::process::id(),
            id_forge::ulid::Ulid::new()
        ));
        let page = |db: &Database, n: usize| {
            db.commit(|tx| {
                let rid = tx
                    .content()
                    .create(Entity::new("page").path(format!("/close/{n}")))?;
                tx.content().publish(rid)
            })
            .unwrap();
        };
        let db = Database::builder(&dir)
            .checkpoint_every(1024)
            .open()
            .unwrap();
        let (entered, on_entry) = std::sync::mpsc::channel();
        let finished = Arc::new(AtomicBool::new(false));
        let done = Arc::clone(&finished);
        let entered = Mutex::new(entered);
        db.inner.core.pause_checkpoints(move || {
            let _ = entered.lock().unwrap().send(());
            std::thread::sleep(HELD);
            done.store(true, Ordering::Release);
        });
        let mut written = 0;
        while on_entry.try_recv().is_err() {
            assert!(written < 10_000, "the checkpoint thread never started");
            page(&db, written);
            written += 1;
            std::thread::sleep(Duration::from_millis(1));
        }
        // The thread holds a checkpoint now; commits go on meanwhile.
        page(&db, written);
        written += 1;
        let closing = Instant::now();
        drop(db);
        assert!(
            finished.load(Ordering::Acquire),
            "the close returned before the checkpoint in flight ended"
        );
        // Nothing in the close has a timeout, so this bounds a hang only:
        // the closing checkpoint flushes every store, and a busy CI runner
        // has taken over five seconds for that.
        assert!(closing.elapsed() < HELD + Duration::from_secs(60));
        let db = Database::open(&dir).unwrap();
        for n in 0..written {
            assert!(
                db.content()
                    .resolve(crate::DEFAULT_SITE, &format!("/close/{n}"))
                    .unwrap()
                    .is_some(),
                "page {n} of {written}"
            );
        }
        drop(db);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A checkpoint says its storage events are due only once it is over:
    /// while it runs, a report on another thread finds nothing due, so it
    /// cannot take the flag and leave what this checkpoint finds untold.
    #[cfg(all(feature = "auth", feature = "content"))]
    #[test]
    fn test_a_checkpoint_says_its_report_is_due_once_it_is_over() {
        use std::sync::mpsc;
        use std::time::Duration;

        use crate::Entity;

        let dir = std::env::temp_dir().join(format!(
            "nex-db-report-due-{}-{}",
            std::process::id(),
            id_forge::ulid::Ulid::new()
        ));
        let db = Database::builder(&dir)
            .checkpoint_every(1024)
            .open()
            .unwrap();
        let _ = db.inner.core.take_report_due();
        let (seen, on_seen) = mpsc::channel();
        let seen = Mutex::new(seen);
        let inner = Arc::downgrade(&db.inner);
        let first = std::sync::atomic::AtomicBool::new(true);
        db.inner.core.pause_checkpoints(move || {
            if !first.swap(false, std::sync::atomic::Ordering::AcqRel) {
                return;
            }
            if let Some(inner) = inner.upgrade() {
                // Taken here, as a report on another thread would.
                let _ = seen.lock().unwrap().send(inner.core.take_report_due());
            }
        });
        let mut n = 0;
        let due = loop {
            if let Ok(due) = on_seen.try_recv() {
                break due;
            }
            assert!(n < 10_000, "the checkpoint thread never started");
            db.commit(|tx| {
                let rid = tx
                    .content()
                    .create(Entity::new("page").path(format!("/due/{n}")))?;
                tx.content().publish(rid)
            })
            .unwrap();
            n += 1;
            std::thread::sleep(Duration::from_millis(1));
        };
        // (Once it is over, the checkpoint thread takes the flag itself.)
        assert!(!due, "the report was due while the checkpoint ran");
        drop(db);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
