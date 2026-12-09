//! Content releases (0.9.30): many entities published or unpublished in
//! one commit, now or at a set time.
//!
//! A release is a head row and one row per item, in the space's store:
//!
//! ```text
//! 'g' release id                -> head: name, state, totals (sealed)
//! 'G' release id, entity id     -> item: action, size estimate, locales
//! 'S' time ms (BE), release id  -> (empty)   scheduled releases, in time order
//! ```
//!
//! The `S` rows follow the heads: `apply` writes them in the head's batch,
//! so the scheduling thread finds a due release with one range read, as it
//! finds entity schedules.

use std::time::{Duration, SystemTime};

use super::{Locale, entity::Action};
use crate::{
    core::{
        codec::{Reader, Writer},
        record::Seq,
    },
    error::{Error, Result},
    ids::{EntityId, ReleaseId},
};

/// Tag of a release's head row (sealed: it holds the name).
pub(crate) const HEAD_TAG: u8 = b'g';
/// Tag of a release's item rows.
pub(crate) const ITEM_TAG: u8 = b'G';
/// Tag of the scheduled releases, in time order.
pub(crate) const DUE_TAG: u8 = b'S';

/// Most items a release holds.
pub const MAX_ITEMS: usize = 1000;
/// Longest release name, in bytes.
const MAX_NAME: usize = 256;
/// Longest failure reason kept.
const MAX_REASON: usize = 1024;

/// Bytes a release's items may come to by their estimates: the log's
/// record limit less 1 MiB for the release's own rows, the routes, and the
/// section's framing and sealing.
pub(crate) const MAX_BYTES: u64 = (crate::core::log::MAX_RECORD as u64) - (1 << 20);

/// Head row format.
const HEAD_FORMAT: u8 = 1;
/// Item row format.
const ITEM_FORMAT: u8 = 1;

/// Where a release is in its life.
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ReleaseState {
    /// Being put together; published only when asked.
    Open,
    /// Published by the database within moments of `at` (at once for a
    /// time already past, or at the next open after it passed while the
    /// database was closed).
    Scheduled {
        /// When.
        at: SystemTime,
    },
    /// Published: every item ran, in one commit.
    Published {
        /// When it ran.
        at: SystemTime,
    },
    /// A scheduled run could not publish every item, and published none.
    /// The release can be changed and published or scheduled again.
    Failed {
        /// When it was tried.
        at: SystemTime,
        /// Why it failed.
        reason: String,
    },
}

/// One item of a release: what to do to which locales of an entity.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReleaseItem {
    entity: EntityId,
    locales: Vec<Locale>,
    action: Action,
}

impl ReleaseItem {
    /// The entity.
    #[must_use]
    pub fn entity(&self) -> EntityId {
        self.entity
    }

    /// The locales the action runs on.
    #[must_use]
    pub fn locales(&self) -> &[Locale] {
        &self.locales
    }

    /// Publish or unpublish.
    #[must_use]
    pub fn action(&self) -> Action {
        self.action
    }
}

/// A release as stored: [`Content::release`](crate::Content::release).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Release {
    id: ReleaseId,
    name: String,
    created: SystemTime,
    state: ReleaseState,
    items: Vec<ReleaseItem>,
}

impl Release {
    /// The release's id.
    #[must_use]
    pub fn id(&self) -> ReleaseId {
        self.id
    }

    /// Its name.
    #[must_use]
    pub fn name(&self) -> &str {
        &self.name
    }

    /// When it was created.
    #[must_use]
    pub fn created(&self) -> SystemTime {
        self.created
    }

    /// Where it is in its life.
    #[must_use]
    pub fn state(&self) -> &ReleaseState {
        &self.state
    }

    /// Its items, in entity id order.
    #[must_use]
    pub fn items(&self) -> &[ReleaseItem] {
        &self.items
    }
}

/// What publishing a release did.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Released {
    published: Vec<EntityId>,
    skipped: Vec<EntityId>,
}

impl Released {
    /// The entities whose items ran (published or unpublished).
    #[must_use]
    pub fn published(&self) -> &[EntityId] {
        &self.published
    }

    /// The entities skipped: deleted, or in the trash.
    #[must_use]
    pub fn skipped(&self) -> &[EntityId] {
        &self.skipped
    }

    pub(crate) fn ran(&mut self, rid: EntityId) {
        self.published.push(rid);
    }

    pub(crate) fn skip(&mut self, rid: EntityId) {
        self.skipped.push(rid);
    }
}

pub(crate) fn time(ms: u64) -> SystemTime {
    SystemTime::UNIX_EPOCH + Duration::from_millis(ms)
}

/// Milliseconds since 1970 of `at`.
///
/// # Errors
///
/// [`Error::Invalid`] for a time before 1970.
pub(crate) fn ms(at: SystemTime) -> Result<u64> {
    at.duration_since(SystemTime::UNIX_EPOCH)
        .map(|d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
        .map_err(|_| Error::invalid("time", "before 1970"))
}

/// A release's state as stored: times in ms.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum State {
    Open,
    Scheduled(u64),
    Published(u64),
    Failed(u64, String),
}

impl State {
    fn public(&self) -> ReleaseState {
        match self {
            State::Open => ReleaseState::Open,
            State::Scheduled(at) => ReleaseState::Scheduled { at: time(*at) },
            State::Published(at) => ReleaseState::Published { at: time(*at) },
            State::Failed(at, reason) => ReleaseState::Failed {
                at: time(*at),
                reason: reason.clone(),
            },
        }
    }

    /// When the release is due, when it is scheduled.
    pub(crate) fn due(&self) -> Option<u64> {
        match self {
            State::Scheduled(at) => Some(*at),
            _ => None,
        }
    }
}

/// A release's head row.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Head {
    pub(crate) name: String,
    pub(crate) created_ms: u64,
    pub(crate) state: State,
    /// Items held.
    pub(crate) items: u32,
    /// The items' size estimates, summed.
    pub(crate) bytes: u64,
}

impl Head {
    pub(crate) fn new(name: &str, created_ms: u64) -> Result<Head> {
        if name.is_empty() || name.len() > MAX_NAME {
            return Err(Error::invalid("release name", "must be 1 to 256 bytes"));
        }
        Ok(Head {
            name: name.to_owned(),
            created_ms,
            state: State::Open,
            items: 0,
            bytes: 0,
        })
    }

    pub(crate) fn encode(&self) -> Result<Vec<u8>> {
        let mut out = Vec::with_capacity(64 + self.name.len());
        let mut w = Writer::new(&mut out);
        w.u8(HEAD_FORMAT);
        w.u64(self.created_ms);
        match &self.state {
            State::Open => {
                w.u8(0);
                w.u64(0);
            }
            State::Scheduled(at) => {
                w.u8(1);
                w.u64(*at);
            }
            State::Published(at) => {
                w.u8(2);
                w.u64(*at);
            }
            State::Failed(at, _) => {
                w.u8(3);
                w.u64(*at);
            }
        }
        w.u32(self.items);
        w.u64(self.bytes);
        w.str16(&self.name)?;
        let reason = match &self.state {
            State::Failed(_, reason) => reason.as_str(),
            _ => "",
        };
        w.str16(reason)?;
        Ok(out)
    }

    pub(crate) fn decode(bytes: &[u8], seq: Seq) -> Result<Head> {
        let mut r = Reader::new(bytes, "a release", seq);
        if r.u8()? != HEAD_FORMAT {
            return Err(Error::corrupt("a release (format)", seq));
        }
        let created_ms = r.u64()?;
        let code = r.u8()?;
        let at = r.u64()?;
        let items = r.u32()?;
        let bytes = r.u64()?;
        let name = r.str16()?.to_owned();
        let reason = r.str16()?.to_owned();
        r.finish()?;
        let state = match code {
            0 => State::Open,
            1 => State::Scheduled(at),
            2 => State::Published(at),
            3 => State::Failed(at, reason),
            _ => return Err(Error::corrupt("a release (state)", seq)),
        };
        Ok(Head {
            name,
            created_ms,
            state,
            items,
            bytes,
        })
    }

    pub(crate) fn release(&self, id: ReleaseId, items: Vec<ReleaseItem>) -> Release {
        Release {
            id,
            name: self.name.clone(),
            created: time(self.created_ms),
            state: self.state.public(),
            items,
        }
    }

    /// Fail the release at `at_ms` for `reason` (cut to 1 KiB).
    pub(crate) fn fail(&mut self, at_ms: u64, reason: &str) {
        let mut end = reason.len().min(MAX_REASON);
        while !reason.is_char_boundary(end) {
            end -= 1;
        }
        self.state = State::Failed(at_ms, reason[..end].to_owned());
    }
}

/// An item row's value.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Item {
    pub(crate) action: Action,
    /// Bytes its commit is estimated to write, when it was added.
    pub(crate) bytes: u32,
    pub(crate) locales: Vec<Locale>,
}

impl Item {
    pub(crate) fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(8 + 16 * self.locales.len());
        let mut w = Writer::new(&mut out);
        w.u8(ITEM_FORMAT);
        w.u8(self.action.code());
        w.u32(self.bytes);
        // At most 64 locales: an entity holds no more variants.
        w.u8(u8::try_from(self.locales.len()).unwrap_or(u8::MAX));
        for locale in &self.locales {
            let tag = locale.as_str().as_bytes();
            w.u8(u8::try_from(tag.len()).unwrap_or(u8::MAX));
            w.bytes(tag);
        }
        out
    }

    pub(crate) fn decode(bytes: &[u8], seq: Seq) -> Result<Item> {
        let bad = || Error::corrupt("a release item", seq);
        let mut r = Reader::new(bytes, "a release item", seq);
        if r.u8()? != ITEM_FORMAT {
            return Err(bad());
        }
        let action = Action::of(r.u8()?, seq)?.ok_or_else(bad)?;
        let size = r.u32()?;
        let count = r.u8()?;
        let mut locales = Vec::with_capacity(usize::from(count));
        for _ in 0..count {
            let len = r.u8()?;
            let tag = r.take(usize::from(len))?;
            let tag = std::str::from_utf8(tag).map_err(|_| bad())?;
            locales.push(Locale::new(tag).map_err(|_| bad())?);
        }
        r.finish()?;
        Ok(Item {
            action,
            bytes: size,
            locales,
        })
    }

    pub(crate) fn public(&self, entity: EntityId) -> ReleaseItem {
        ReleaseItem {
            entity,
            locales: self.locales.clone(),
            action: self.action,
        }
    }
}

/// The key of a release's head row.
pub(crate) fn head_key(collection: u32, id: ReleaseId) -> Vec<u8> {
    let mut key = super::prefix(collection, HEAD_TAG);
    key.extend_from_slice(id.as_bytes());
    key
}

/// The prefix of every release head of `collection`.
pub(crate) fn head_prefix(collection: u32) -> Vec<u8> {
    super::prefix(collection, HEAD_TAG)
}

/// The prefix of a release's item rows.
pub(crate) fn item_prefix(collection: u32, id: ReleaseId) -> Vec<u8> {
    let mut key = super::prefix(collection, ITEM_TAG);
    key.extend_from_slice(id.as_bytes());
    key
}

/// The key of one item row.
pub(crate) fn item_key(collection: u32, id: ReleaseId, rid: EntityId) -> Vec<u8> {
    let mut key = item_prefix(collection, id);
    key.extend_from_slice(rid.as_bytes());
    key
}

/// The entity an item key names.
pub(crate) fn item_entity(key: &[u8], seq: Seq) -> Result<EntityId> {
    key.len()
        .checked_sub(16)
        .and_then(|at| key.get(at..))
        .and_then(|b| <[u8; 16]>::try_from(b).ok())
        .map(EntityId::from_bytes)
        .ok_or_else(|| Error::corrupt("a release item key", seq))
}

/// The prefix of every scheduled release row of `collection`.
pub(crate) fn due_prefix(collection: u32) -> Vec<u8> {
    super::prefix(collection, DUE_TAG)
}

/// The key of a scheduled release's row.
pub(crate) fn due_key(collection: u32, at: u64, id: ReleaseId) -> Vec<u8> {
    let mut key = due_prefix(collection);
    key.extend_from_slice(&at.to_be_bytes());
    key.extend_from_slice(id.as_bytes());
    key
}

/// The time and release a scheduled release's row names.
pub(crate) fn decode_due(prefix_len: usize, key: &[u8]) -> Result<(u64, ReleaseId)> {
    let bad = || Error::corrupt("a scheduled release key", 0);
    let rest = key.get(prefix_len..).ok_or_else(bad)?;
    if rest.len() != 8 + 16 {
        return Err(bad());
    }
    let at = u64::from_be_bytes(rest[..8].try_into().map_err(|_| bad())?);
    let id = ReleaseId::from_bytes(rest[8..].try_into().map_err(|_| bad())?);
    Ok((at, id))
}

/// The conflict key of a release: written by every change to it, so two
/// commits changing one release never both land.
pub(crate) fn conflict(id: ReleaseId) -> Vec<u8> {
    let mut key = Vec::with_capacity(17);
    key.push(HEAD_TAG);
    key.extend_from_slice(id.as_bytes());
    key
}

/// Bytes publishing an entity whose head encodes to `head` bytes is
/// estimated to write: the head, a revision of each locale (no more than
/// the head together), and 1 KiB for routes and framing.
/// What a scheduled run left behind for its report.
#[derive(Debug, Default, Clone, Copy)]
pub(crate) struct Trace {
    /// The entity whose item failed the run, when one did.
    pub(crate) item: Option<EntityId>,
    /// The entity with the largest item.
    pub(crate) largest: Option<EntityId>,
}

pub(crate) fn estimate(head: usize) -> u32 {
    u32::try_from(head.saturating_mul(2).saturating_add(1024)).unwrap_or(u32::MAX)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_head_and_item_round_trip() {
        let mut head = Head::new("spring launch", 5).unwrap();
        for state in [
            State::Open,
            State::Scheduled(9),
            State::Published(10),
            State::Failed(11, "the path /a is taken".to_owned()),
        ] {
            head.state = state;
            head.items = 3;
            head.bytes = 4096;
            assert_eq!(Head::decode(&head.encode().unwrap(), 1).unwrap(), head);
        }
        let item = Item {
            action: Action::Unpublish,
            bytes: 2048,
            locales: vec![Locale::EN, Locale::new("fr-CA").unwrap()],
        };
        assert_eq!(Item::decode(&item.encode(), 1).unwrap(), item);
        assert!(Head::new("", 0).is_err());
        assert!(Head::new(&"n".repeat(257), 0).is_err());
    }

    #[test]
    fn test_a_failure_reason_is_cut_at_a_char_boundary() {
        let mut head = Head::new("r", 0).unwrap();
        head.fail(1, &"\u{e9}".repeat(600));
        let State::Failed(_, reason) = &head.state else {
            panic!("not failed");
        };
        assert!(reason.len() <= MAX_REASON);
        assert!(Head::decode(&head.encode().unwrap(), 1).is_ok());
    }

    #[test]
    fn test_due_keys_sort_by_time_and_decode() {
        let a = ReleaseId::from_bytes([9; 16]);
        let b = ReleaseId::from_bytes([1; 16]);
        let early = due_key(2, 100, a);
        let late = due_key(2, 200, b);
        assert!(early < late);
        let prefix = due_prefix(2).len();
        assert_eq!(decode_due(prefix, &late).unwrap(), (200, b));
        assert!(decode_due(prefix, &late[..late.len() - 1]).is_err());
    }

    #[test]
    fn test_the_largest_release_fits_one_record() {
        // Items at their estimates up to the limit, and the rows the
        // release writes beside them, stay under the log's record limit.
        let rows = MAX_ITEMS as u64 * 256 + 64 * 1024;
        assert!(MAX_BYTES + rows < crate::core::log::MAX_RECORD as u64);
    }
}
