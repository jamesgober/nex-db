//! Scheduled publishing: the schedule rows and the thread that fires them.
//!
//! Each locale of an entity can hold one schedule (publish or unpublish at a
//! time), kept in its head. Each schedule also has a row in the content
//! store, written in the same batch as the head, so the schedules hold no
//! memory: the key is collection, `s`, the time (big-endian), the entity,
//! the action, and the locale tag, so rows sort by time. The space keeps
//! only the earliest time in memory. One thread per open database sleeps
//! until the earliest schedule is due (or a commit changes the schedules),
//! then fires each due schedule in its own commit.

use std::{
    ops::Bound,
    sync::{
        Arc, Condvar, Mutex, PoisonError,
        atomic::{AtomicU64, Ordering},
    },
    thread::JoinHandle,
    time::Duration,
};

use super::store::{Batch, Store};

use super::{entity::Action, entity::Head, locale::Locale, releases};
use crate::{
    Database,
    core::now_ms,
    db::Inner,
    error::{Error, Result},
    ids::{EntityId, ReleaseId},
};

/// Longest the thread sleeps without a look at the clock: a clock that
/// steps, or a schedule this misses, waits at most this long.
const MAX_SLEEP: Duration = Duration::from_secs(30);
/// Pause after a schedule could not fire, so a failing one does not spin.
const BACKOFF: Duration = Duration::from_secs(1);
/// Due schedules read at a time; the thread reads again after firing them.
const DUE_PAGE: usize = 1024;
/// The earliest time when no schedule waits.
const NONE: u64 = u64::MAX;

const TAG: u8 = b's';

/// One schedule: time, entity, locale, action.
pub(crate) type Row = (u64, EntityId, Locale, Action);

/// The key prefix of every row of `collection`.
pub(crate) fn prefix(collection: u32) -> Vec<u8> {
    let mut key = Vec::with_capacity(48);
    key.extend_from_slice(&collection.to_be_bytes());
    key.push(TAG);
    key
}

fn row_key(collection: u32, (at, rid, locale, action): Row) -> Vec<u8> {
    let mut key = prefix(collection);
    key.extend_from_slice(&at.to_be_bytes());
    key.extend_from_slice(rid.as_bytes());
    key.push(action.code());
    key.extend_from_slice(locale.as_str().as_bytes());
    key
}

fn decode(prefix_len: usize, key: &[u8]) -> Result<Row> {
    let bad = || Error::corrupt("a schedule key", 0);
    let rest = key.get(prefix_len..).ok_or_else(bad)?;
    if rest.len() < 8 + 16 + 1 {
        return Err(bad());
    }
    let (at, rest) = rest.split_at(8);
    let (rid, rest) = rest.split_at(16);
    let at = u64::from_be_bytes(at.try_into().map_err(|_| bad())?);
    let rid = EntityId::from_bytes(rid.try_into().map_err(|_| bad())?);
    let action = Action::of(rest[0], 0)?.ok_or_else(bad)?;
    let tag = std::str::from_utf8(&rest[1..]).map_err(|_| bad())?;
    let locale = Locale::new(tag).map_err(|_| bad())?;
    Ok((at, rid, locale, action))
}

/// `head`'s schedules.
fn rows(head: &Head) -> Vec<Row> {
    head.variants
        .iter()
        .filter_map(|v| v.schedule.map(|(a, at)| (at, head.rid, v.locale, a)))
        .collect()
}

/// Write into `batch` the row changes of a head changing from `old` to
/// `new` (`None`: none, or deleted). True when a row changed.
pub(crate) fn change(
    batch: &mut Batch,
    collection: u32,
    old: Option<&Head>,
    new: Option<&Head>,
) -> bool {
    let before = old.map(rows).unwrap_or_default();
    let after = new.map(rows).unwrap_or_default();
    let mut changed = false;
    for row in &before {
        if !after.contains(row) {
            batch.delete(row_key(collection, *row));
            changed = true;
        }
    }
    for row in &after {
        if !before.contains(row) {
            batch.put(row_key(collection, *row), []);
            changed = true;
        }
    }
    changed
}

/// Put `head`'s rows into `batch` (a rebuild).
pub(crate) fn put(batch: &mut Batch, collection: u32, head: &Head) {
    for row in rows(head) {
        batch.put(row_key(collection, row), []);
    }
}

/// The earliest schedule of one space, and the wake signal.
#[derive(Debug)]
pub(crate) struct Schedules {
    /// When the earliest schedule is due; [`NONE`] when none waits.
    earliest: AtomicU64,
    /// Shared by every space of the database.
    wake: Arc<Wake>,
}

impl Schedules {
    pub(crate) fn new(wake: Arc<Wake>) -> Self {
        Schedules {
            earliest: AtomicU64::new(NONE),
            wake,
        }
    }

    /// Read the earliest schedule of `collection` from `store`, of an
    /// entity or a release; wake the thread when it changed.
    pub(crate) fn refresh(&self, store: &Store, collection: u32) -> Result<()> {
        let start = prefix(collection);
        let end = super::prefix_end(&start);
        let first = store.scan_limit((Bound::Included(start.clone()), Bound::Excluded(end)), 1)?;
        let entity = match first.into_iter().next() {
            Some((key, _)) => decode(start.len(), &key)?.0,
            None => NONE,
        };
        let start = releases::due_prefix(collection);
        let end = super::prefix_end(&start);
        let first = store.scan_limit((Bound::Included(start.clone()), Bound::Excluded(end)), 1)?;
        let release = match first.into_iter().next() {
            Some((key, _)) => releases::decode_due(start.len(), &key)?.0,
            None => NONE,
        };
        let at = entity.min(release);
        if self.earliest.swap(at, Ordering::AcqRel) != at {
            self.wake.notify();
        }
        Ok(())
    }

    /// When the earliest schedule is due, if there is one.
    pub(crate) fn next(&self) -> Option<u64> {
        Some(self.earliest.load(Ordering::Acquire)).filter(|at| *at != NONE)
    }

    /// Schedules due at `now`, earliest first: at most [`DUE_PAGE`].
    pub(crate) fn due(store: &Store, collection: u32, now: u64) -> Result<Vec<Row>> {
        let start = prefix(collection);
        let end = match now.checked_add(1) {
            Some(after) => {
                let mut end = start.clone();
                end.extend_from_slice(&after.to_be_bytes());
                end
            }
            None => super::prefix_end(&start),
        };
        store
            .scan_limit(
                (Bound::Included(start.clone()), Bound::Excluded(end)),
                DUE_PAGE,
            )?
            .map(|(key, _)| decode(start.len(), &key))
            .collect()
    }
}

impl Schedules {
    /// Releases due at `now`, earliest first: at most [`DUE_PAGE`].
    pub(crate) fn due_releases(
        store: &Store,
        collection: u32,
        now: u64,
    ) -> Result<Vec<(u64, ReleaseId)>> {
        let start = releases::due_prefix(collection);
        let end = match now.checked_add(1) {
            Some(after) => {
                let mut end = start.clone();
                end.extend_from_slice(&after.to_be_bytes());
                end
            }
            None => super::prefix_end(&start),
        };
        store
            .scan_limit(
                (Bound::Included(start.clone()), Bound::Excluded(end)),
                DUE_PAGE,
            )?
            .map(|(key, _)| releases::decode_due(start.len(), &key))
            .collect()
    }
}

/// Wakes the scheduling thread: a commit changed the schedules, or the
/// database is closing.
#[derive(Debug, Default)]
pub(crate) struct Wake {
    /// (woken, stopping).
    state: Mutex<(bool, bool)>,
    signal: Condvar,
}

impl Wake {
    fn notify(&self) {
        self.state.lock().unwrap_or_else(PoisonError::into_inner).0 = true;
        self.signal.notify_all();
    }

    fn stop(&self) {
        self.state.lock().unwrap_or_else(PoisonError::into_inner).1 = true;
        self.signal.notify_all();
    }

    /// Sleep up to `limit` or until woken; false once stopping.
    fn sleep(&self, limit: Duration) -> bool {
        let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        if !state.0 && !state.1 {
            state = self
                .signal
                .wait_timeout(state, limit)
                .unwrap_or_else(PoisonError::into_inner)
                .0;
        }
        state.0 = false;
        !state.1
    }
}

/// The scheduling thread of one open database.
#[derive(Debug)]
pub(crate) struct Scheduler {
    wake: Arc<Wake>,
    thread: Option<JoinHandle<()>>,
}

impl Scheduler {
    /// Start the thread for the database `inner` belongs to.
    pub(crate) fn start(inner: Arc<Inner>) -> Result<Scheduler> {
        let wake = Arc::clone(&inner.content_engine().schedules.wake);
        // Every space shares the one wake signal.
        let thread_wake = Arc::clone(&wake);
        let thread = std::thread::Builder::new()
            .name("nex-db-schedule".to_owned())
            .spawn(move || run(&Database::handle(inner), &thread_wake))
            .map_err(|e| Error::storage("starting the scheduling thread", e))?;
        Ok(Scheduler {
            wake,
            thread: Some(thread),
        })
    }

    /// Stop the thread and wait for it.
    pub(crate) fn stop(mut self) {
        self.wake.stop();
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}

fn run(db: &Database, wake: &Wake) {
    loop {
        // A pass with nothing due allocates nothing.
        let now = now_ms();
        let next = db
            .spaces()
            .filter_map(|s| s.engine().schedules.next())
            .min();
        let sleep = match next {
            Some(at) if at <= now => {
                let mut done = true;
                for space in db.spaces() {
                    done &= space.fire_due(now);
                }
                if done {
                    continue;
                }
                BACKOFF
            }
            Some(at) => Duration::from_millis(at - now).min(MAX_SLEEP),
            None => MAX_SLEEP,
        };
        if !wake.sleep(sleep) {
            return;
        }
    }
}
