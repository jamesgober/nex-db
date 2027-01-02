//! The session table: sessions and revocation tombstones by token digest.
//!
//! Entries live in the fixed-key [`Table`]: a validation reads one slot
//! without a lock and allocates nothing (the payload's first 56 bytes are
//! inline, the rest in an extension block). Each slot keeps its last use in
//! the word readers may raise, saved by checkpoints. The timer wheel
//! reclaims a slot when its time passes: a session at its expiry (or idle
//! limit), a tombstone a day after it was made or at its session's expiry,
//! whichever is first.
//!
//! The table is read-latest by design: a revocation is visible to every
//! reader at once, so no snapshot can revive a revoked session. Signing an
//! account out everywhere turns each of its live sessions into a tombstone
//! when the commit applies (found through a per-account index), so a
//! validation needs no epoch lookup. It lives in memory; a checkpoint saves
//! it and the log after the checkpoint rebuilds the rest at open.

use std::{
    collections::{HashMap, VecDeque},
    sync::{
        Mutex, MutexGuard, PoisonError, RwLock,
        atomic::{AtomicU64, Ordering},
    },
};

use super::types::{Bound, MAX_PAYLOAD, Payload, RevokeReason, Session, SessionId};
use crate::{
    ids::AccountId,
    table::{At, Refused, Table},
    wheel::Wheel,
};

/// Words per slot: account (2), created, expires, idle, recheck, a meta
/// word (kind, reason, payload length, epoch), the session id (2, kept so
/// a validation need not derive it), and the payload's start.
const WORDS: usize = 16;
/// Words before the payload.
const HEAD: usize = 9;
/// Payload bytes kept in the slot itself.
const INLINE: usize = (WORDS - HEAD) * 8;
/// Words of an extension block: the rest of a full payload.
const EXT: usize = (MAX_PAYLOAD - INLINE) / 8;
const _: () = assert!(INLINE + EXT * 8 == MAX_PAYLOAD);

const KIND_LIVE: u64 = 1;
const KIND_REVOKED: u64 = 2;
const KIND_DECOY: u64 = 3;
/// Set in a live session's meta word when the session is bound to a
/// device; its binding is in the table's side map. Bits 8 to 15 hold a
/// tombstone's reason, and are free in a live slot.
const FLAG_BOUND: u64 = 1 << 8;
/// What a bound session reads as when its binding is missing: a device no
/// record has, and no proof. Never valid.
const NO_BINDING: Bound = Bound {
    device: [0; 16],
    every_ms: 0,
};

/// The longest a tombstone is kept: a day from when it was made, never
/// past its session's expiry (for a rotated token from 0.9.35, for every
/// reason from 0.9.37). A tombstone only says why a token stopped working.
/// It never keeps a session from coming back: tokens are random, and a
/// revocation is logged after the issue it ends, so every replay, restore,
/// and replica applies the two in that order; once the tombstone is gone
/// the token reads as unknown.
const TOMBSTONE_MS: u64 = 24 * 60 * 60 * 1000;
/// Tokens a rotation replaced that are kept per session, as tombstones
/// linked to the session's current token: one more rotation removes the
/// oldest, so a session holds at most this many plus itself however often
/// it rotates.
pub(crate) const ROTATED_KEPT: usize = 2;
/// A token a rotation replaced less than this long ago is kept whatever
/// [`ROTATED_KEPT`] says, so rotating a stolen token quickly never makes the
/// owner's token read as never issued: presenting it is still found as
/// reuse. A session bound to a device keeps such a token for this long, or
/// as long as a proof of it holds if that is longer (see
/// [`SessionTable::link`]), and a session that ends keeps only
/// the last [`ROTATED_KEPT`] (see [`SessionTable::trim_ended`]).
pub(crate) const ROTATED_RECENT_MS: u64 = 60 * 60 * 1000;
/// The most replaced tokens one session keeps, recent ones included: a
/// rotation that would go past it while they are all recent is refused.
/// A page that proves its device every four minutes rotates 15 times an
/// hour; this leaves room for four such pages on one session. Cost: up to
/// this many tombstones per rotating session, each one entry of the table
/// (about 170 bytes), all counted against `max_sessions`.
pub(crate) const MAX_ROTATED_KEPT: usize = 64;
/// How long after a rotation the token it replaced may still be presented
/// without counting as reuse: a request sent before the rotation, still in
/// flight.
pub(crate) const ROTATION_GRACE_MS: u64 = 60 * 1000;
/// Shards of the table, and the slots in the first index of each.
const SHARDS: usize = 16;
const BASE_SLOTS: usize = 512;
/// The wheel's tick: a slot is reclaimed at most this long after its time.
const TICK_MS: u64 = 1000;
/// The table's room, as a multiple of the most entries it is meant to hold
/// (`max_sessions`, which every call that adds an entry checks before it
/// stages one). The room above it is allocated only as entries arrive. It
/// keeps an apply from finding a shard full: an entry already in the log
/// would otherwise stop writes, and the open after them.
const ROOM: usize = 4;
/// Tombstones one account keeps at most, as a share of the table: a new one
/// past it removes the account's oldest that is not a token a live session
/// keeps from its rotations (those are bounded by [`MAX_ROTATED_KEPT`] per
/// session already), or else its oldest; that token then reads as never
/// issued. One account that signs in and out without end then cannot fill
/// the table every account shares, nor push out the replaced token whose
/// reuse would show that someone else holds a copy.
const ENDED_SHARE: usize = 64;
/// The bounds of that share: at least this many tombstones per account
/// (one session's rotations kept, twice over)...
const MIN_ENDED: usize = 2 * MAX_ROTATED_KEPT;
/// ...and at most this many.
const MAX_ENDED: usize = 1_000;

type Words = [u64; WORDS];
type ExtWords = [u64; EXT];

/// One entry as a reader sees it: a live session, or the tombstone a
/// revocation leaves.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
// The session is returned by value, payload inline, so a read allocates
// nothing; boxing it would allocate on every validation.
#[allow(clippy::large_enum_variant)]
pub(crate) enum Slot {
    Live(Session),
    Revoked(RevokeReason),
    /// A token planted for attackers to find: never a session.
    Decoy,
}

/// Where an entry was found, for [`SessionTable::touch`].
#[derive(Debug, Clone, Copy)]
pub(crate) struct Place(At);

/// The table has no room for another entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Full;

/// What an entry counts against in its account's caps: `None` for a
/// session, and for a single-use token its purpose (a reset link, a sign-in
/// challenge, ...), the first bytes of its payload, so one purpose's tokens
/// never push out another's.
pub(crate) fn class(session: &Session) -> Option<[u8; 4]> {
    (session.idle_ms == SINGLE_USE_IDLE).then(|| {
        let mut purpose = [0u8; 4];
        let bytes = session.payload.as_bytes();
        let n = bytes.len().min(4);
        purpose[..n].copy_from_slice(&bytes[..n]);
        purpose
    })
}

/// Why a session older than its account's `epoch` ended.
fn ended_by(epoch: u32) -> RevokeReason {
    if epoch == super::ERASED_EPOCH {
        RevokeReason::Erased
    } else {
        RevokeReason::SignedOutEverywhere
    }
}

fn reason_code(reason: RevokeReason) -> u64 {
    match reason {
        RevokeReason::Revoked => 1,
        RevokeReason::Rotated => 2,
        RevokeReason::SignedOutEverywhere => 3,
        RevokeReason::Erased => 4,
        RevokeReason::Displaced => 5,
    }
}

fn reason_of(code: u64) -> Option<RevokeReason> {
    Some(match code {
        1 => RevokeReason::Revoked,
        2 => RevokeReason::Rotated,
        3 => RevokeReason::SignedOutEverywhere,
        4 => RevokeReason::Erased,
        5 => RevokeReason::Displaced,
        _ => return None,
    })
}

fn word(bytes: &[u8]) -> u64 {
    let mut w = [0; 8];
    w.copy_from_slice(bytes);
    u64::from_le_bytes(w)
}

fn account_of(words: &Words) -> AccountId {
    let mut b = [0; 16];
    b[..8].copy_from_slice(&words[0].to_le_bytes());
    b[8..].copy_from_slice(&words[1].to_le_bytes());
    AccountId::from_bytes(b)
}

fn kind(words: &Words) -> u64 {
    words[6] & 0xFF
}

fn encode_live(session: &Session) -> (Words, Option<ExtWords>) {
    let payload = session.payload.as_bytes();
    let account = session.account.as_bytes();
    let mut words = [0; WORDS];
    words[0] = word(&account[..8]);
    words[1] = word(&account[8..]);
    words[2] = session.created_ms;
    words[3] = session.expires_ms;
    words[4] = session.idle_ms;
    words[5] = session.recheck_ms;
    words[6] = KIND_LIVE | ((payload.len() as u64) << 16) | (u64::from(session.epoch) << 32);
    if session.bound.is_some() {
        words[6] |= FLAG_BOUND;
    }
    words[7] = word(&session.id.0[..8]);
    words[8] = word(&session.id.0[8..]);
    let mut bytes = [0; MAX_PAYLOAD];
    bytes[..payload.len()].copy_from_slice(payload);
    for (w, chunk) in words[HEAD..]
        .iter_mut()
        .zip(bytes[..INLINE].chunks_exact(8))
    {
        *w = word(chunk);
    }
    let ext = (payload.len() > INLINE).then(|| {
        let mut ext = [0; EXT];
        for (w, chunk) in ext.iter_mut().zip(bytes[INLINE..].chunks_exact(8)) {
            *w = word(chunk);
        }
        ext
    });
    (words, ext)
}

fn encode_revoked(account: AccountId, reason: RevokeReason, until_ms: u64) -> Words {
    let account = account.as_bytes();
    let mut words = [0; WORDS];
    words[0] = word(&account[..8]);
    words[1] = word(&account[8..]);
    words[3] = until_ms;
    words[6] = KIND_REVOKED | (reason_code(reason) << 8);
    words
}

/// The idle limit that marks a single-use token in the session table: never
/// listed or counted as a session.
pub(crate) const SINGLE_USE_IDLE: u64 = u64::MAX;

fn decode(words: &Words, ext: Option<&ExtWords>) -> Option<Slot> {
    match kind(words) {
        KIND_LIVE => {
            let len = usize::from((words[6] >> 16) as u16);
            let mut bytes = [0; MAX_PAYLOAD];
            for (chunk, w) in bytes[..INLINE].chunks_exact_mut(8).zip(&words[HEAD..]) {
                chunk.copy_from_slice(&w.to_le_bytes());
            }
            if let Some(ext) = ext {
                for (chunk, w) in bytes[INLINE..].chunks_exact_mut(8).zip(ext) {
                    chunk.copy_from_slice(&w.to_le_bytes());
                }
            }
            Some(Slot::Live(Session {
                id: {
                    let mut id = [0; 16];
                    id[..8].copy_from_slice(&words[7].to_le_bytes());
                    id[8..].copy_from_slice(&words[8].to_le_bytes());
                    SessionId(id)
                },
                account: account_of(words),
                created_ms: words[2],
                expires_ms: words[3],
                epoch: (words[6] >> 32) as u32,
                idle_ms: words[4],
                recheck_ms: words[5],
                payload: Payload::from_array(len, bytes)?,
                // The binding itself is in the side map: see `fill`.
                bound: (words[6] & FLAG_BOUND != 0).then_some(NO_BINDING),
            }))
        }
        KIND_REVOKED => reason_of((words[6] >> 8) & 0xFF).map(Slot::Revoked),
        KIND_DECOY => Some(Slot::Decoy),
        _ => None,
    }
}

/// When the entry's slot can be reclaimed: a session at its expiry or idle
/// limit, whichever is first; a tombstone at its own time.
fn deadline(words: &Words, seen: u64) -> u64 {
    match (kind(words), words[4]) {
        (KIND_LIVE, 0) => words[3],
        (KIND_LIVE, idle) => words[3].min(seen.saturating_add(idle)),
        _ => words[3],
    }
}

/// How far the clock may go back between two sweeps before a sweep lowers
/// every last use (see [`SessionTable::reclaim`]).
const CLOCK_BACK_MS: u64 = 1_000;

/// What one writer at a time changes.
#[derive(Debug)]
struct Writer {
    wheel: Wheel<u64>,
    /// Where each account's live sessions are.
    accounts: HashMap<AccountId, Vec<u64>>,
    /// Where each account's tombstones are, oldest first, with their
    /// digests (a place is reused once its entry is gone): those made in
    /// this process. A checkpoint keeps no account with a tombstone, so the
    /// ones it restores end by time alone.
    ended: HashMap<AccountId, VecDeque<(u64, [u8; 32])>>,
    /// The latest time a sweep ran at: a sweep at an earlier time (the
    /// clock set back) lowers every last use first.
    swept_ms: u64,
}

impl Writer {
    fn index(&mut self, account: AccountId, at: At) {
        self.accounts.entry(account).or_default().push(at.to_u64());
    }

    fn unindex(&mut self, account: AccountId, at: At) {
        if let Some(places) = self.accounts.get_mut(&account) {
            places.retain(|p| *p != at.to_u64());
            if places.is_empty() {
                let _ = self.accounts.remove(&account);
            }
        }
    }

    /// The tombstone at `at` is gone.
    fn forget_ended(&mut self, account: AccountId, at: At) {
        if let Some(places) = self.ended.get_mut(&account) {
            places.retain(|(p, _)| *p != at.to_u64());
            if places.is_empty() {
                let _ = self.ended.remove(&account);
            }
        }
    }
}

/// A bound session's binding, and the state of its proofs. The proof state
/// is held in this process only: never logged, never checkpointed, so
/// after a restart every bound session needs a new proof.
#[derive(Debug)]
struct Binding {
    bound: Bound,
    /// Until when the last proof holds, in ms; 0 for never proven.
    proven_until: AtomicU64,
    /// When the challenge of the last proof accepted was made, in ms.
    last_challenge: AtomicU64,
}

/// Rotations: which token replaced which. Held in this process only and
/// rebuilt from the log at open (a rotation's revoke and issue are one
/// commit), so links of rotations before a checkpoint are not restored;
/// their tombstones then end by time.
#[derive(Debug, Default)]
struct Links {
    /// A replaced token's successor, and when the rotation was.
    next: HashMap<[u8; 32], ([u8; 32], u64)>,
    /// A token's predecessor.
    prev: HashMap<[u8; 32], [u8; 32]>,
    /// Replaced tokens whose session was bound to a device when the
    /// rotation that replaced them applied, each with how long a proof of
    /// that session held then: see [`SessionTable::link`].
    bound: HashMap<[u8; 32], u64>,
}

impl Links {
    /// Forget `digest`, whose slot is gone.
    fn unlink(&mut self, digest: &[u8; 32]) {
        let _ = self.bound.remove(digest);
        if let Some((next, _)) = self.next.remove(digest) {
            if self.prev.get(&next) == Some(digest) {
                let _ = self.prev.remove(&next);
            }
        }
        if let Some(prev) = self.prev.remove(digest) {
            if self.next.get(&prev).is_some_and(|(n, _)| n == digest) {
                let _ = self.next.remove(&prev);
            }
        }
    }
}

/// What presenting a rotated token found: the live session its rotations
/// lead to, and whether it was presented within the grace after the
/// rotation that replaced it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Reuse {
    pub(crate) current: [u8; 32],
    pub(crate) in_grace: bool,
}

/// Sessions by token digest.
#[derive(Debug)]
pub(crate) struct SessionTable {
    table: Table<WORDS, EXT>,
    writer: Mutex<Writer>,
    /// The bindings of bound sessions, by token digest: one entry for each
    /// live slot with [`FLAG_BOUND`]. Written under the writer's lock.
    bindings: RwLock<HashMap<[u8; 32], Binding>>,
    /// Rotations, written under the writer's lock.
    links: RwLock<Links>,
    /// Tombstones one account keeps at most.
    max_ended: usize,
}

impl SessionTable {
    /// A table with room for `max` entries, its clock at `now_ms`.
    pub(crate) fn new(max: usize, now_ms: u64) -> Self {
        SessionTable {
            table: Table::new(SHARDS, BASE_SLOTS, max.saturating_mul(ROOM)),
            writer: Mutex::new(Writer {
                wheel: Wheel::new(TICK_MS, now_ms),
                accounts: HashMap::new(),
                ended: HashMap::new(),
                swept_ms: 0,
            }),
            bindings: RwLock::new(HashMap::new()),
            links: RwLock::new(Links::default()),
            max_ended: (max / ENDED_SHARE).clamp(MIN_ENDED, MAX_ENDED),
        }
    }

    /// `account`'s session `digest` at `at` became a tombstone: past the
    /// account's share, its oldest tombstones go.
    fn note_ended(&self, w: &mut Writer, account: AccountId, at: At, digest: [u8; 32]) {
        if account == AccountId::from_bytes([0; 16]) {
            return;
        }
        let places = w.ended.entry(account).or_default();
        places.push_back((at.to_u64(), digest));
        let mut gone = Vec::new();
        if places.len() > self.max_ended {
            // Past the share: the oldest that no rotation link keeps goes
            // first. The entry just added is never picked: a rotation ends
            // its old token before linking it, so that entry has no link
            // yet, and it is the one reuse detection needs most. Scans the
            // account's tombstones (at most `MAX_ENDED`) only when it is
            // past its share.
            let links = self.links.read().unwrap_or_else(PoisonError::into_inner);
            while places.len() > self.max_ended {
                let newest = places.len() - 1;
                let pick = places
                    .iter()
                    .take(newest)
                    .position(|(_, d)| !links.next.contains_key(d))
                    .unwrap_or(0);
                if let Some(oldest) = places.remove(pick) {
                    gone.push(oldest);
                }
            }
        }
        for (place, digest) in gone {
            let at = At::from_u64(place);
            if let Some((found, entry)) = self.table.read_at(at) {
                if found == digest && kind(&entry.words) == KIND_REVOKED {
                    let _ = self.table.remove(at);
                    self.links().unlink(&digest);
                }
            }
        }
    }

    fn links(&self) -> std::sync::RwLockWriteGuard<'_, Links> {
        self.links.write().unwrap_or_else(PoisonError::into_inner)
    }

    /// Record that `new` replaced `old` at `at_ms`, a rotation, once both
    /// are in the table. The tokens the session replaced last stay: the
    /// last [`ROTATED_KEPT`], and every one replaced within
    /// [`ROTATED_RECENT_MS`] before this rotation (at most
    /// [`MAX_ROTATED_KEPT`] in all). An older one's tombstone is removed, so
    /// its token reads as never issued. Decided by the rotations' own times,
    /// so a replay keeps the same ones.
    ///
    /// For a session bound to a device, a token kept only because it is
    /// recent (past the last [`ROTATED_KEPT`]) is kept for
    /// [`ROTATED_RECENT_MS`] after its rotation, or as long as a proof of the
    /// session holds if that is longer, not a day: its tombstone's time is
    /// brought forward once, by the rotation that takes it past the last
    /// [`ROTATED_KEPT`], and later rotations keep it until then, up to
    /// [`MAX_ROTATED_KEPT`] (past that the oldest goes, as for any session).
    /// A bound session rotates only while a proof of its
    /// device holds, and a copy rotated under that proof works until the
    /// proof ends, so until then the token it replaced must find it; after
    /// that a copy of an old token can do nothing. A page that proves every
    /// few minutes would otherwise leave a tombstone per proof for a day
    /// after it closed.
    ///
    /// Only a token replaced while its session was bound, by a rotation that
    /// finds the session still bound, is brought forward, and its time uses
    /// the longer of the proof's time when it was replaced and when it is
    /// brought forward. A session's binding and its proof's time are set at
    /// its issue, a rotation keeps both, and removing the device ends the
    /// session, so these always agree; checking both keeps the rule from
    /// shortening a token replaced while its session was unbound, or by a
    /// shorter proof time than the one it was replaced under.
    pub(crate) fn link(&self, old: [u8; 32], new: [u8; 32], at_ms: u64) {
        let mut w = self.writer();
        let bound = self.table.get(&new).is_some_and(|found| {
            kind(&found.words) == KIND_LIVE && found.words[6] & FLAG_BOUND != 0
        });
        // How long a token past the last two is kept: an hour, or as long
        // as a proof of the session holds if that is longer.
        let kept_ms = self
            .bindings()
            .get(&new)
            .map_or(0, |binding| binding.bound.every_ms)
            .max(ROTATED_RECENT_MS);
        let mut links = self.links();
        let _ = links.next.insert(old, (new, at_ms));
        let _ = links.prev.insert(new, old);
        if bound {
            let _ = links.bound.insert(old, kept_ms);
        }
        // Walk back past the kept ones; drop the rest of the chain.
        let mut kept = new;
        let mut count = 0;
        let mut shorten = Vec::new();
        while let Some(prev) = links.prev.get(&kept).copied() {
            let replaced_ms = links.next.get(&prev).map_or(0, |(_, at)| *at);
            // How long `prev` is kept past the last two: for a token replaced
            // while bound, the time set when it passed them (or set now, for
            // the one this rotation takes past them); else an hour.
            let keep = match links.bound.get(&prev) {
                Some(&set) if bound && count == ROTATED_KEPT => set.max(kept_ms),
                Some(&set) if bound => set,
                _ => ROTATED_RECENT_MS,
            };
            let recent = at_ms.saturating_sub(replaced_ms) < keep;
            if count >= MAX_ROTATED_KEPT || (count >= ROTATED_KEPT && !recent) {
                break;
            }
            // The token this rotation takes past the last two; those before
            // it were brought forward by the rotations that took them past.
            if count == ROTATED_KEPT && bound && links.bound.contains_key(&prev) {
                shorten.push((prev, keep, replaced_ms.saturating_add(keep)));
            }
            kept = prev;
            count += 1;
        }
        self.drop_before(&mut w, &mut links, kept);
        for (digest, keep, until_ms) in shorten {
            let _ = links.bound.insert(digest, keep);
            self.shorten(&mut w, &digest, until_ms);
        }
    }

    /// Bring the tombstone of `digest` forward to `until_ms`, when it would
    /// be kept longer. Called under the writer's lock.
    fn shorten(&self, w: &mut Writer, digest: &[u8; 32], until_ms: u64) {
        if let Some(found) = self.table.get(digest) {
            if kind(&found.words) == KIND_REVOKED && found.words[3] > until_ms {
                let mut words = found.words;
                words[3] = until_ms;
                let _ = self.table.update(found.at, &words, None);
                let _ = w.wheel.insert(until_ms, found.at.to_u64());
            }
        }
    }

    /// Remove the rotations before `kept` in its chain: their links, and the
    /// tombstones of the tokens they replaced, which then read as never
    /// issued. Called under the writer's lock.
    fn drop_before(&self, w: &mut Writer, links: &mut Links, kept: [u8; 32]) {
        let mut gone = links.prev.remove(&kept);
        while let Some(digest) = gone {
            let _ = links.next.remove(&digest);
            let _ = links.bound.remove(&digest);
            gone = links.prev.remove(&digest);
            if let Some(found) = self.table.get(&digest) {
                if kind(&found.words) == KIND_REVOKED {
                    w.forget_ended(account_of(&found.words), found.at);
                    let _ = self.table.remove(found.at);
                }
            }
        }
    }

    /// The session whose last token is `end` has ended: of the tokens its
    /// rotations replaced, only the last [`ROTATED_KEPT`] stay. With no live
    /// session left, [`reuse_of`](Self::reuse_of) finds nothing for any of
    /// them, so the older ones would only make a token read as revoked
    /// rather than unknown, each holding an entry for up to a day. The last
    /// two stay so a request the browser sent just before still reads as
    /// replaced. Called under the writer's lock.
    fn trim_ended(&self, w: &mut Writer, end: [u8; 32]) {
        let mut links = self.links();
        let mut kept = end;
        for _ in 0..ROTATED_KEPT {
            match links.prev.get(&kept) {
                Some(prev) => kept = *prev,
                None => return,
            }
        }
        self.drop_before(w, &mut links, kept);
    }

    /// The session whose token `last` was rotated out ended there, with no
    /// token replacing it (the commit also signed its account out, or the
    /// new token found no room): its chain is trimmed as
    /// [`trim_ended`](Self::trim_ended) trims one, `last` and the two
    /// before it kept.
    pub(crate) fn end_rotated(&self, last: [u8; 32]) {
        let mut w = self.writer();
        self.trim_ended(&mut w, last);
    }

    /// For a rotated token's `digest`: the live session its rotations lead
    /// to at `now_ms`, if it is still live. Reads the links under their
    /// read lock: only for a token already refused.
    pub(crate) fn reuse_of(&self, digest: &[u8; 32], now_ms: u64) -> Option<Reuse> {
        let links = self.links.read().unwrap_or_else(PoisonError::into_inner);
        let (mut current, at_ms) = *links.next.get(digest)?;
        for _ in 0..=MAX_ROTATED_KEPT {
            let found = self.table.get(&current)?;
            if kind(&found.words) == KIND_LIVE {
                return Some(Reuse {
                    current,
                    in_grace: now_ms.saturating_sub(at_ms) < ROTATION_GRACE_MS
                        && links.prev.get(&current) == Some(digest),
                });
            }
            current = links.next.get(&current)?.0;
        }
        None
    }

    /// How many of the tokens `digest`'s session replaced it keeps that a
    /// rotation at `now_ms` would keep only because they are recent: the
    /// next rotation is refused once they reach [`MAX_ROTATED_KEPT`].
    pub(crate) fn recent_rotations(&self, digest: &[u8; 32], now_ms: u64) -> usize {
        let links = self.links.read().unwrap_or_else(PoisonError::into_inner);
        let mut kept = *digest;
        let mut count = 0;
        while let Some(prev) = links.prev.get(&kept) {
            let replaced_ms = links.next.get(prev).map_or(0, |(_, at)| *at);
            if count >= MAX_ROTATED_KEPT || now_ms.saturating_sub(replaced_ms) >= ROTATED_RECENT_MS
            {
                break;
            }
            kept = *prev;
            count += 1;
        }
        count
    }

    /// How many replaced tokens are marked as replaced while bound.
    #[cfg(test)]
    pub(crate) fn bound_links_len(&self) -> usize {
        self.links
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .bound
            .len()
    }

    /// How many rotations are linked: at most [`MAX_ROTATED_KEPT`] per live
    /// session, plus those of sessions that ended since.
    #[cfg(test)]
    pub(crate) fn links_len(&self) -> usize {
        self.links
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .next
            .len()
    }

    fn writer(&self) -> MutexGuard<'_, Writer> {
        self.writer.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn bindings(&self) -> std::sync::RwLockReadGuard<'_, HashMap<[u8; 32], Binding>> {
        self.bindings.read().unwrap_or_else(PoisonError::into_inner)
    }

    /// Drop the binding of `digest`, when the slot `words` was a bound
    /// session's. Called under the writer's lock.
    fn unbind(&self, digest: &[u8; 32], words: &Words) {
        if kind(words) == KIND_LIVE && words[6] & FLAG_BOUND != 0 {
            let _ = self
                .bindings
                .write()
                .unwrap_or_else(PoisonError::into_inner)
                .remove(digest);
        }
    }

    /// `slot` with a bound session's binding read from the side map. A
    /// bound session whose binding is missing keeps [`NO_BINDING`].
    fn fill(&self, digest: &[u8; 32], mut slot: Slot) -> Slot {
        if let Slot::Live(session) = &mut slot {
            if session.bound.is_some() {
                session.bound = Some(
                    self.bindings()
                        .get(digest)
                        .map_or(NO_BINDING, |binding| binding.bound),
                );
            }
        }
        slot
    }

    /// The slot for `digest`, when a live session was last used, and where
    /// it is. Takes no lock and allocates nothing; a bound session reads
    /// its binding under the side map's read lock.
    pub(crate) fn get_seen(&self, digest: &[u8; 32]) -> Option<(Slot, u64, Place)> {
        let found = self.table.get(digest)?;
        let slot = decode(&found.words, found.ext.as_ref())?;
        Some((self.fill(digest, slot), found.aux, Place(found.at)))
    }

    /// As [`get_seen`](Self::get_seen), the last use at most `now_ms`: one
    /// after it (the clock went forward, then back) is moved back to
    /// `now_ms`, so an idle limit runs from now and not from that later
    /// time. One compare; the store only when the clock went back.
    pub(crate) fn get_seen_at(&self, digest: &[u8; 32], now_ms: u64) -> Option<(Slot, u64, Place)> {
        let (slot, seen, place) = self.get_seen(digest)?;
        if seen > now_ms {
            self.table.lower_aux(place.0, now_ms);
            return Some((slot, now_ms, place));
        }
        Some((slot, seen, place))
    }

    /// True when the bound session `digest` has a proof that holds at
    /// `now_ms`.
    pub(crate) fn proven(&self, digest: &[u8; 32], now_ms: u64) -> bool {
        self.bindings()
            .get(digest)
            .is_some_and(|binding| now_ms < binding.proven_until.load(Ordering::Acquire))
    }

    /// The proof state of the bound session `digest`: until when its last
    /// proof holds, and when the challenge of the last proof accepted was
    /// made.
    pub(crate) fn proof_of(&self, digest: &[u8; 32]) -> Option<(u64, u64)> {
        self.bindings().get(digest).map(|binding| {
            (
                binding.proven_until.load(Ordering::Acquire),
                binding.last_challenge.load(Ordering::Acquire),
            )
        })
    }

    /// Give the bound session `digest` the proof state `state` (see
    /// [`proof_of`](Self::proof_of)): a rotated session's, for the session
    /// that replaces it. A state never goes back.
    pub(crate) fn carry_proof(&self, digest: &[u8; 32], state: (u64, u64)) {
        if let Some(binding) = self.bindings().get(digest) {
            let _ = binding.proven_until.fetch_max(state.0, Ordering::AcqRel);
            let _ = binding.last_challenge.fetch_max(state.1, Ordering::AcqRel);
        }
    }

    /// Accept a proof of the bound session `digest` whose challenge was
    /// made at `issued_ms`, holding until `until_ms`. False when the
    /// session has no binding, or a proof whose challenge was made at
    /// `issued_ms` or later was accepted already: a challenge works once,
    /// and never after a newer one.
    #[cfg(feature = "device")]
    pub(crate) fn accept_proof(&self, digest: &[u8; 32], issued_ms: u64, until_ms: u64) -> bool {
        let bindings = self.bindings();
        let Some(binding) = bindings.get(digest) else {
            return false;
        };
        if binding
            .last_challenge
            .fetch_max(issued_ms, Ordering::AcqRel)
            >= issued_ms
        {
            return false;
        }
        let _ = binding.proven_until.fetch_max(until_ms, Ordering::AcqRel);
        true
    }

    /// How many bindings the side map holds.
    #[cfg(test)]
    pub(crate) fn bindings_len(&self) -> usize {
        self.bindings().len()
    }

    /// The slot for `digest`. Takes no lock and allocates nothing.
    pub(crate) fn get(&self, digest: &[u8; 32]) -> Option<Slot> {
        self.get_seen(digest).map(|(slot, ..)| slot)
    }

    /// Record that the session found at `place` was used at `now_ms`: one
    /// relaxed atomic. Should the session have been reclaimed and its slot
    /// reused since, the new session's last use becomes `now_ms`, which is
    /// no earlier than its creation: harmless.
    pub(crate) fn touch(&self, place: Place, now_ms: u64) {
        self.table.raise_aux(place.0, now_ms);
    }

    /// Install a live session. A digest already in the table keeps its
    /// entry, so a revoked one stays revoked. A session issued before its
    /// account's current epoch (`epoch`) goes in as a tombstone.
    pub(crate) fn insert(
        &self,
        digest: [u8; 32],
        session: Session,
        epoch: u32,
    ) -> Result<(), Full> {
        self.put(digest, session, session.created_ms, epoch)
    }

    fn put(&self, digest: [u8; 32], session: Session, seen: u64, epoch: u32) -> Result<(), Full> {
        let mut w = self.writer();
        let live = session.epoch >= epoch;
        let (words, ext) = if live {
            encode_live(&session)
        } else {
            let reason = ended_by(epoch);
            let until = session
                .expires_ms
                .min(session.created_ms.saturating_add(TOMBSTONE_MS));
            (encode_revoked(session.account, reason, until), None)
        };
        match self.table.insert(&digest, &words, ext.as_ref(), seen) {
            Ok(at) => {
                let _ = w.wheel.insert(deadline(&words, seen), at.to_u64());
                if !live {
                    self.note_ended(&mut w, session.account, at, digest);
                }
                if live {
                    w.index(session.account, at);
                    if let Some(bound) = session.bound {
                        let _ = self
                            .bindings
                            .write()
                            .unwrap_or_else(PoisonError::into_inner)
                            .insert(
                                digest,
                                Binding {
                                    bound,
                                    proven_until: AtomicU64::new(0),
                                    last_challenge: AtomicU64::new(0),
                                },
                            );
                    }
                }
                Ok(())
            }
            Err(Refused::Exists(_)) => Ok(()),
            Err(Refused::Full) => Err(Full),
        }
    }

    fn put_tombstone(
        &self,
        w: &mut Writer,
        digest: [u8; 32],
        reason: RevokeReason,
        until_ms: u64,
    ) -> Result<(), Full> {
        let words = encode_revoked(AccountId::from_bytes([0; 16]), reason, until_ms);
        match self.table.insert(&digest, &words, None, 0) {
            Ok(at) => {
                let _ = w.wheel.insert(until_ms, at.to_u64());
                Ok(())
            }
            Err(Refused::Exists(_)) => Ok(()),
            Err(Refused::Full) => Err(Full),
        }
    }

    /// Hold `digest` as a decoy: never a session, never reclaimed. A digest
    /// already in the table keeps its entry.
    pub(crate) fn plant_decoy(&self, digest: [u8; 32]) -> Result<(), Full> {
        let _w = self.writer();
        let mut words = [0; WORDS];
        words[3] = u64::MAX;
        words[6] = KIND_DECOY;
        match self.table.insert(&digest, &words, None, 0) {
            Ok(_) | Err(Refused::Exists(_)) => Ok(()),
            Err(Refused::Full) => Err(Full),
        }
    }

    /// Replace the session with a tombstone, kept a day from `now_ms` and
    /// never past the session's expiry. `now_ms` is the revocation's own
    /// time, so a replay keeps the same tombstone.
    pub(crate) fn revoke(
        &self,
        digest: [u8; 32],
        reason: RevokeReason,
        now_ms: u64,
    ) -> Result<(), Full> {
        let mut w = self.writer();
        match self.table.get(&digest) {
            // A decoy retired: gone, as a token never issued.
            Some(found) if kind(&found.words) == KIND_DECOY => {
                let _ = self.table.remove(found.at);
                Ok(())
            }
            Some(found) => {
                let account = account_of(&found.words);
                let was_live = kind(&found.words) == KIND_LIVE;
                if was_live {
                    w.unindex(account, found.at);
                    self.unbind(&digest, &found.words);
                }
                // A tombstone ends a day after the revocation at the latest:
                // for a rotated token from 0.9.35 (a session proven every
                // few minutes kept one per rotation for its whole life), for
                // every reason from 0.9.37 (a sign-out held its slot for the
                // session's whole lifetime, past its idle limit). The slot's
                // earlier timer may be later than that, so set one at the end.
                let until = found.words[3].min(now_ms.saturating_add(TOMBSTONE_MS));
                let _ = w.wheel.insert(until, found.at.to_u64());
                let words = encode_revoked(account, reason, until);
                let _ = self.table.update(found.at, &words, None);
                if was_live {
                    self.note_ended(&mut w, account, found.at, digest);
                    // A rotation's chain goes on in `link`; any other end
                    // is the session's.
                    if reason != RevokeReason::Rotated {
                        self.trim_ended(&mut w, digest);
                    }
                }
                Ok(())
            }
            None => self.put_tombstone(&mut w, digest, reason, now_ms.saturating_add(TOMBSTONE_MS)),
        }
    }

    /// The account was signed out everywhere (or erased) at `epoch`, at
    /// `now_ms`: every live session it has from an earlier epoch becomes a
    /// tombstone, kept as [`revoke`](Self::revoke) keeps one.
    pub(crate) fn raise(&self, account: AccountId, epoch: u32, now_ms: u64) {
        let mut w = self.writer();
        let Some(places) = w.accounts.remove(&account) else {
            return;
        };
        let mut kept = Vec::new();
        for place in places {
            let at = At::from_u64(place);
            let Some((digest, found)) = self.table.read_at(at) else {
                continue;
            };
            match decode(&found.words, found.ext.as_ref()) {
                Some(Slot::Live(session)) if session.epoch < epoch => {
                    let until = session.expires_ms.min(now_ms.saturating_add(TOMBSTONE_MS));
                    let words = encode_revoked(account, ended_by(epoch), until);
                    let _ = self.table.update(at, &words, None);
                    let _ = w.wheel.insert(until, place);
                    self.unbind(&digest, &found.words);
                    self.note_ended(&mut w, account, at, digest);
                    self.trim_ended(&mut w, digest);
                }
                Some(Slot::Live(_)) => kept.push(place),
                _ => {}
            }
        }
        if !kept.is_empty() {
            let _ = w.accounts.insert(account, kept);
        }
    }

    /// Reclaim the slots whose time has passed at `now_ms`: an expired
    /// session is invalid either way, and a tombstone outlives its session
    /// only to say why it ended. Returns how many were reclaimed. Visits
    /// only the wheel's due slots, so a call with nothing due is cheap.
    pub(crate) fn reclaim(&self, now_ms: u64) -> usize {
        let mut w = self.writer();
        // The clock was set back by more than a second since the last
        // sweep. The wheel visits nothing until the time it reached, so a
        // last use the clock ahead left later than now would stay there,
        // and stretch its session's idle limit by the jump. One pass over
        // the table lowers each to now (as `get_seen_at` does for the one
        // it reads). Cost: one pass over the table per jump back (an
        // estimated 20 to 50 ms at 1,000,000 sessions), none otherwise.
        if now_ms.saturating_add(CLOCK_BACK_MS) < w.swept_ms {
            let mut later = Vec::new();
            self.table.for_each(|_, found| {
                if kind(&found.words) == KIND_LIVE && found.aux > now_ms {
                    later.push(found.at);
                }
            });
            for at in later {
                self.table.lower_aux(at, now_ms);
            }
        }
        w.swept_ms = now_ms;
        let mut due = Vec::new();
        w.wheel.advance(now_ms, |place| due.push(place));
        let mut reclaimed = 0;
        for place in due {
            let at = At::from_u64(place);
            let Some((digest, found)) = self.table.read_at(at) else {
                continue;
            };
            // A last use after now (the clock went forward, then back) is
            // moved back to now, as `get_seen_at` does.
            let seen = if found.aux > now_ms {
                self.table.lower_aux(at, now_ms);
                now_ms
            } else {
                found.aux
            };
            let when = deadline(&found.words, seen);
            if when <= now_ms {
                match kind(&found.words) {
                    KIND_LIVE => {
                        w.unindex(account_of(&found.words), at);
                        self.trim_ended(&mut w, digest);
                    }
                    KIND_REVOKED => w.forget_ended(account_of(&found.words), at),
                    _ => {}
                }
                if self.table.remove(at) {
                    reclaimed += 1;
                }
                self.unbind(&digest, &found.words);
                self.links().unlink(&digest);
            } else {
                // Used since the timer was set, or a tombstone now: later.
                let _ = w.wheel.insert(when, place);
            }
        }
        reclaimed
    }

    /// How many places the per-account index holds for `account`: at least
    /// its live entries of either kind. One map lookup.
    pub(crate) fn indexed(&self, account: AccountId) -> usize {
        self.writer().accounts.get(&account).map_or(0, Vec::len)
    }

    /// The live entries of `account` at `now_ms` (sessions and single-use
    /// tokens, before their expiry): each with its digest, when it was made,
    /// and its [`class`]. From the per-account index.
    pub(crate) fn entries_of(
        &self,
        account: AccountId,
        now_ms: u64,
    ) -> Vec<([u8; 32], u64, Option<[u8; 4]>)> {
        let w = self.writer();
        let Some(places) = w.accounts.get(&account) else {
            return Vec::new();
        };
        places
            .iter()
            .filter_map(|place| {
                let (digest, found) = self.table.read_at(At::from_u64(*place))?;
                match decode(&found.words, found.ext.as_ref())? {
                    Slot::Live(s) if s.account == account && now_ms < s.expires_ms => {
                        Some((digest, s.created_ms, class(&s)))
                    }
                    _ => None,
                }
            })
            .collect()
    }

    /// Remove the live entry `digest` outright, so its token reads as never
    /// issued: an account's oldest, evicted for a new one. A tombstone or a
    /// decoy stays.
    pub(crate) fn evict(&self, digest: [u8; 32]) {
        let mut w = self.writer();
        if let Some(found) = self.table.get(&digest) {
            if kind(&found.words) == KIND_LIVE {
                w.unindex(account_of(&found.words), found.at);
                self.trim_ended(&mut w, digest);
                let _ = self.table.remove(found.at);
                self.unbind(&digest, &found.words);
                self.links().unlink(&digest);
            }
        }
    }

    /// Live sessions of `account` that are still valid at `now_ms` under
    /// `epoch`, from the per-account index.
    pub(crate) fn live_for(&self, account: AccountId, epoch: u32, now_ms: u64) -> u32 {
        u32::try_from(self.sessions_of(account, epoch, now_ms).len()).unwrap_or(u32::MAX)
    }

    /// The live sessions of `account` at `epoch` (not single-use tokens):
    /// each with its digest and when it was last used.
    pub(crate) fn sessions_of(
        &self,
        account: AccountId,
        epoch: u32,
        now_ms: u64,
    ) -> Vec<([u8; 32], Session, u64)> {
        let w = self.writer();
        let Some(places) = w.accounts.get(&account) else {
            return Vec::new();
        };
        places
            .iter()
            .filter_map(|place| {
                let (digest, found) = self.table.read_at(At::from_u64(*place))?;
                if deadline(&found.words, found.aux) <= now_ms {
                    return None;
                }
                match self.fill(&digest, decode(&found.words, found.ext.as_ref())?) {
                    Slot::Live(s)
                        if s.account == account
                            && s.epoch == epoch
                            && now_ms < s.expires_ms
                            && s.idle_ms != SINGLE_USE_IDLE =>
                    {
                        Some((digest, s, found.aux))
                    }
                    _ => None,
                }
            })
            .collect()
    }

    /// Number of entries, tombstones included.
    pub(crate) fn len(&self) -> usize {
        self.table.len()
    }

    /// The heap the table holds, estimated: the cells, index, extension
    /// blocks, and bookkeeping of the entries (allocated, used or not), the
    /// timer wheel, the per-account index, the bindings, and the rotation
    /// links. A hash map is counted by its buckets (a key, a value, and a
    /// control byte each); the allocator's own overhead is not counted.
    /// Takes each lock in turn, never two at once; visits each account in
    /// the per-account index, nothing else per entry.
    pub(crate) fn memory(&self) -> usize {
        fn map<K, V>(map: &HashMap<K, V>) -> usize {
            // The map keeps at most seven of every eight buckets full.
            map.capacity().div_ceil(7) * 8 * (std::mem::size_of::<(K, V)>() + 1)
        }
        let table = self.table.memory();
        let writer = {
            let w = self.writer();
            w.wheel.memory()
                + map(&w.accounts)
                + w.accounts
                    .values()
                    .map(|places| places.capacity() * std::mem::size_of::<u64>())
                    .sum::<usize>()
                + map(&w.ended)
                + w.ended
                    .values()
                    .map(|places| places.capacity() * std::mem::size_of::<(u64, [u8; 32])>())
                    .sum::<usize>()
        };
        let bindings = map(&self.bindings());
        let links = {
            let links = self.links.read().unwrap_or_else(PoisonError::into_inner);
            map(&links.next) + map(&links.prev) + map(&links.bound)
        };
        table + writer + bindings + links
    }

    /// Every entry, for a checkpoint: the digest, the slot, and a time (when
    /// a live session was last used; until when a tombstone is kept).
    pub(crate) fn snapshot(&self) -> Vec<([u8; 32], Slot, u64)> {
        let _w = self.writer();
        let mut out = Vec::with_capacity(self.table.len());
        self.table.for_each(|digest, found| {
            if let Some(slot) = decode(&found.words, found.ext.as_ref()) {
                let slot = self.fill(&digest, slot);
                let time = match slot {
                    Slot::Live(_) => found.aux,
                    Slot::Revoked(_) => found.words[3],
                    Slot::Decoy => 0,
                };
                out.push((digest, slot, time));
            }
        });
        out
    }

    /// Put an entry back as a checkpoint held it, with its time (see
    /// [`snapshot`](Self::snapshot)); `epoch` is the account's current one.
    /// A tombstone is kept a day from `now_ms` at most, so the ones a
    /// checkpoint from an earlier version holds (each until its session's
    /// expiry: rotated ones before 0.9.35, the rest before 0.9.37) drain
    /// within a day.
    pub(crate) fn restore(
        &self,
        digest: [u8; 32],
        slot: Slot,
        time: u64,
        epoch: u32,
        now_ms: u64,
    ) -> Result<(), Full> {
        match slot {
            // A last use after now: the clock was ahead when it was saved,
            // and is right again. Kept, it would stretch the idle limit.
            Slot::Live(session) => self.put(digest, session, time.min(now_ms), epoch),
            Slot::Revoked(reason) => {
                let mut w = self.writer();
                let time = time.min(now_ms.saturating_add(TOMBSTONE_MS));
                self.put_tombstone(&mut w, digest, reason, time)
            }
            Slot::Decoy => self.plant_decoy(digest),
        }
    }
}

/// The current epoch of each account that was ever signed out everywhere.
/// An account not listed is at epoch 0. Read by staging and when a commit
/// applies, never by a validation.
#[derive(Debug, Default)]
pub(crate) struct EpochTable {
    epochs: RwLock<HashMap<AccountId, u32>>,
}

impl EpochTable {
    pub(crate) fn new() -> Self {
        Self::default()
    }

    /// The account's epoch. Allocates nothing.
    pub(crate) fn get(&self, account: AccountId) -> u32 {
        let epochs = self.epochs.read().unwrap_or_else(PoisonError::into_inner);
        epochs.get(&account).copied().unwrap_or(0)
    }

    /// Raise the account's epoch to `epoch`. An epoch never goes down, so a
    /// replayed or reordered raise is harmless.
    pub(crate) fn raise(&self, account: AccountId, epoch: u32) {
        let mut epochs = self.epochs.write().unwrap_or_else(PoisonError::into_inner);
        let current = epochs.entry(account).or_insert(0);
        *current = (*current).max(epoch);
    }

    /// Every account's epoch, for a checkpoint.
    pub(crate) fn snapshot(&self) -> Vec<(AccountId, u32)> {
        let epochs = self.epochs.read().unwrap_or_else(PoisonError::into_inner);
        epochs.iter().map(|(a, e)| (*a, *e)).collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn session() -> Session {
        Session {
            id: SessionId([5; 16]),
            account: AccountId::from_bytes([7; 16]),
            created_ms: 1,
            expires_ms: 10_000,
            epoch: 0,
            idle_ms: 0,
            recheck_ms: 0,
            payload: Payload::EMPTY,
            bound: None,
        }
    }

    fn table() -> SessionTable {
        SessionTable::new(10_000, 0)
    }

    /// A digest spread like a MAC output.
    fn digest(n: u8) -> [u8; 32] {
        let mut d = [n; 32];
        d[..8].copy_from_slice(
            &u64::from(n)
                .wrapping_mul(0x9E37_79B9_7F4A_7C15)
                .to_le_bytes(),
        );
        d
    }

    #[test]
    fn test_reclaim_drops_expired_sessions_and_old_tombstones() {
        let table = table();
        table.insert(digest(1), session(), 0).unwrap(); // expires at 10 s
        let longer = Session {
            id: SessionId::NONE,
            expires_ms: 100_000,
            ..session()
        };
        table.insert(digest(2), longer, 0).unwrap();
        table.revoke(digest(2), RevokeReason::Revoked, 5).unwrap(); // kept until 100 s
        table.revoke(digest(3), RevokeReason::Revoked, 5).unwrap(); // unknown: a day
        assert_eq!(table.reclaim(50_000), 1);
        assert_eq!(table.get(&digest(1)), None);
        assert_eq!(
            table.get(&digest(2)),
            Some(Slot::Revoked(RevokeReason::Revoked))
        );
        assert_eq!(table.reclaim(100_000), 1);
        assert_eq!(table.len(), 1);
        // The wheel rounds up to its next tick.
        assert_eq!(table.reclaim(5 + TOMBSTONE_MS), 0);
        assert_eq!(table.reclaim(5 + TOMBSTONE_MS + TICK_MS), 1);
        assert_eq!(table.len(), 0);
    }

    #[test]
    fn test_idle_session_is_reclaimed_only_after_its_idle_limit() {
        let table = table();
        let idle = Session {
            id: SessionId::NONE,
            idle_ms: 3_000,
            ..session()
        };
        table.insert(digest(1), idle, 0).unwrap();
        let (_, _, place) = table.get_seen(&digest(1)).unwrap();
        table.touch(place, 2_500);
        // Due 3 s after creation, but used at 2.5 s: kept until 5.5 s.
        assert_eq!(table.reclaim(4_000), 0);
        assert_eq!(table.reclaim(5_499), 0);
        assert_eq!(table.reclaim(6_000), 1);
    }

    /// A last use after now (the clock went forward, then back) is moved
    /// back to now, by the sweep and by a read, so the idle limit runs from
    /// now.
    #[test]
    fn test_a_last_use_after_now_is_moved_back_by_the_sweep() {
        let table = table();
        let idle = Session {
            id: SessionId::NONE,
            idle_ms: 3_000,
            expires_ms: 1_000_000,
            ..session()
        };
        table.insert(digest(1), idle, 0).unwrap();
        let (_, _, place) = table.get_seen(&digest(1)).unwrap();
        // Used at 6 s while the clock read 1.5 s ahead; the sweep at 4.5 s
        // (due 3 s after creation, the next whole tick) moves it back.
        table.touch(place, 6_000);
        assert_eq!(table.reclaim(4_500), 0);
        assert_eq!(table.get_seen(&digest(1)).unwrap().1, 4_500);
        assert_eq!(table.reclaim(7_000), 0);
        assert_eq!(table.reclaim(9_000), 1);
        // Used a minute ahead, then read at 3 s: the read moves it back.
        table.insert(digest(2), idle, 0).unwrap();
        let (_, _, place) = table.get_seen(&digest(2)).unwrap();
        table.touch(place, 63_001);
        assert_eq!(table.get_seen_at(&digest(2), 3_000).unwrap().1, 3_000);
        assert_eq!(table.get_seen(&digest(2)).unwrap().1, 3_000);
        assert_eq!(table.get_seen_at(&digest(2), 5_000).unwrap().1, 3_000);
        assert_eq!(table.reclaim(5_999), 0);
        assert_eq!(table.reclaim(6_000), 1);
    }

    /// The clock an hour ahead for a use and a sweep, then right again:
    /// the sweeps that follow lower the last use, so a session unused past
    /// its idle limit is over, not stretched by the hour.
    #[test]
    fn test_a_sweep_after_the_clock_went_back_lowers_last_uses() {
        const HOUR: u64 = 3_600_000;
        let table = table();
        let idle = Session {
            id: SessionId::NONE,
            idle_ms: 30 * 60_000,
            expires_ms: 1_000 * HOUR,
            ..session()
        };
        table.insert(digest(1), idle, 0).unwrap();
        let (_, _, place) = table.get_seen(&digest(1)).unwrap();
        table.touch(place, HOUR + 60_000);
        assert_eq!(table.reclaim(HOUR + 60_000), 0);
        for minute in 2..=50 {
            let _ = table.reclaim(minute * 60_000);
        }
        let now = 50 * 60_000;
        let seen = table.get_seen_at(&digest(1), now).map(|(_, seen, _)| seen);
        assert!(
            seen.is_none_or(|seen| now - seen >= idle.idle_ms),
            "last use {seen:?} at {now}"
        );
        // A jump back of a second or less changes nothing.
        let table = self::table();
        table.insert(digest(2), idle, 0).unwrap();
        let (_, _, place) = table.get_seen(&digest(2)).unwrap();
        table.touch(place, 10_500);
        let _ = table.reclaim(10_500);
        let _ = table.reclaim(9_600);
        assert_eq!(table.get_seen_at(&digest(2), 20_000).unwrap().1, 10_500);
    }

    #[test]
    fn test_payload_and_last_use_round_trip() {
        for len in [0, 11, INLINE, INLINE + 1, MAX_PAYLOAD] {
            let table = table();
            let bytes: Vec<u8> = (0..len).map(|i| i as u8 ^ 0x5A).collect();
            let with = Session {
                id: SessionId::NONE,
                payload: Payload::new(&bytes).unwrap(),
                ..session()
            };
            table.insert(digest(5), with, 0).unwrap();
            assert_eq!(table.get(&digest(5)), Some(Slot::Live(with)));
            let (_, _, place) = table.get_seen(&digest(5)).unwrap();
            table.touch(place, 7);
            table.touch(place, 4);
            assert_eq!(table.get_seen(&digest(5)).map(|(_, seen, _)| seen), Some(7));
            let other = SessionTable::new(10_000, 0);
            for (digest, slot, seen) in table.snapshot() {
                other.restore(digest, slot, seen, 0, 10).unwrap();
            }
            assert_eq!(
                other.get_seen(&digest(5)).map(|(s, seen, _)| (s, seen)),
                Some((Slot::Live(with), 7))
            );
        }
    }

    /// A last use after now, saved while the clock was ahead, is loaded as
    /// now: the idle limit counts from no later than the load.
    #[test]
    fn test_a_last_use_after_now_is_lowered_when_loaded() {
        let table = table();
        table.insert(digest(5), session(), 0).unwrap();
        let (_, _, place) = table.get_seen(&digest(5)).unwrap();
        table.touch(place, 9_000);
        let other = SessionTable::new(10_000, 0);
        for (digest, slot, seen) in table.snapshot() {
            other.restore(digest, slot, seen, 0, 5_000).unwrap();
        }
        assert_eq!(
            other.get_seen(&digest(5)).map(|(_, seen, _)| seen),
            Some(5_000)
        );
    }

    #[test]
    fn test_live_for_counts_only_current_unexpired_sessions() {
        let table = table();
        table.insert(digest(1), session(), 0).unwrap();
        let later = Session {
            id: SessionId::NONE,
            epoch: 1,
            ..session()
        };
        table.insert(digest(2), later, 0).unwrap();
        table.insert(digest(3), session(), 0).unwrap();
        table.revoke(digest(3), RevokeReason::Revoked, 0).unwrap();
        let other = Session {
            id: SessionId::NONE,
            account: AccountId::from_bytes([8; 16]),
            ..session()
        };
        table.insert(digest(4), other, 0).unwrap();
        let account = AccountId::from_bytes([7; 16]);
        assert_eq!(table.live_for(account, 0, 5), 1);
        assert_eq!(table.live_for(account, 1, 5), 1);
        assert_eq!(table.live_for(account, 0, 10_000), 0);
    }

    #[test]
    fn test_raise_turns_older_sessions_into_tombstones() {
        let table = table();
        let account = AccountId::from_bytes([7; 16]);
        table.insert(digest(1), session(), 0).unwrap();
        table.insert(digest(2), session(), 0).unwrap();
        table.raise(account, 1, 5);
        let out = Some(Slot::Revoked(RevokeReason::SignedOutEverywhere));
        assert_eq!(table.get(&digest(1)), out);
        assert_eq!(table.get(&digest(2)), out);
        // Issued before the raise, applied after it.
        table.insert(digest(3), session(), 1).unwrap();
        assert_eq!(table.get(&digest(3)), out);
        let current = Session {
            id: SessionId::NONE,
            epoch: 1,
            ..session()
        };
        table.insert(digest(4), current, 1).unwrap();
        assert!(matches!(table.get(&digest(4)), Some(Slot::Live(_))));
        assert_eq!(table.live_for(account, 1, 5), 1);
    }

    #[test]
    fn test_epoch_only_rises() {
        let epochs = EpochTable::new();
        let account = AccountId::from_bytes([7; 16]);
        assert_eq!(epochs.get(account), 0);
        epochs.raise(account, 2);
        epochs.raise(account, 1);
        assert_eq!(epochs.get(account), 2);
    }

    #[test]
    fn test_insert_then_get_returns_live() {
        let table = table();
        table.insert(digest(1), session(), 0).unwrap();
        assert_eq!(table.get(&digest(1)), Some(Slot::Live(session())));
        assert_eq!(table.get(&digest(2)), None);
        assert_eq!(table.len(), 1);
    }

    fn bound(device: u8) -> Session {
        Session {
            bound: Some(Bound {
                device: [device; 16],
                every_ms: 60_000,
            }),
            ..session()
        }
    }

    /// Every way a bound session leaves the table drops its binding: a
    /// revocation, a sign-out everywhere, an eviction, and the wheel.
    #[test]
    fn test_bindings_do_not_outlive_their_sessions() {
        let table = table();
        for n in 1..=4 {
            table.insert(digest(n), bound(n), 0).unwrap();
        }
        let other = Session {
            account: AccountId::from_bytes([8; 16]),
            ..bound(5)
        };
        table.insert(digest(5), other, 0).unwrap();
        table.insert(digest(6), session(), 0).unwrap();
        assert_eq!(table.bindings_len(), 5);
        let Some(Slot::Live(read)) = table.get(&digest(2)) else {
            panic!("not live");
        };
        assert_eq!(read.bound, bound(2).bound);
        table.revoke(digest(1), RevokeReason::Rotated, 5).unwrap();
        table.evict(digest(2));
        assert_eq!(table.bindings_len(), 3);
        // Signed out everywhere: both of the account's.
        table.raise(AccountId::from_bytes([7; 16]), 1, 5);
        assert_eq!(table.bindings_len(), 1);
        // Expired: the wheel takes the last.
        assert_eq!(table.reclaim(20_000), 5);
        assert_eq!(table.bindings_len(), 0);
        // A tombstone revoked again, and an unbound session: nothing to drop.
        table.insert(digest(7), session(), 0).unwrap();
        table.revoke(digest(7), RevokeReason::Revoked, 5).unwrap();
        assert_eq!(table.bindings_len(), 0);
    }

    #[cfg(feature = "device")]
    #[test]
    fn test_a_proof_holds_for_its_window_and_a_challenge_works_once() {
        let table = table();
        table.insert(digest(1), bound(1), 0).unwrap();
        assert!(!table.proven(&digest(1), 1_000));
        assert!(table.accept_proof(&digest(1), 900, 61_000));
        assert!(table.proven(&digest(1), 1_000));
        assert!(table.proven(&digest(1), 60_999));
        assert!(!table.proven(&digest(1), 61_000));
        // The same challenge again, or an older one: refused.
        assert!(!table.accept_proof(&digest(1), 900, 70_000));
        assert!(!table.accept_proof(&digest(1), 800, 70_000));
        assert!(table.accept_proof(&digest(1), 901, 70_000));
        assert!(table.proven(&digest(1), 69_999));
        // No binding: no proof.
        table.insert(digest(2), session(), 0).unwrap();
        assert!(!table.accept_proof(&digest(2), 900, 70_000));
        assert!(!table.proven(&digest(2), 1));
        // Carried to a successor, and kept by a snapshot's restore only as
        // a binding: the proof is this process's.
        table.insert(digest(3), bound(1), 0).unwrap();
        table.carry_proof(&digest(3), table.proof_of(&digest(1)).unwrap());
        assert!(table.proven(&digest(3), 69_999));
        assert!(!table.accept_proof(&digest(3), 901, 80_000));
        let other = SessionTable::new(10_000, 0);
        for (digest, slot, seen) in table.snapshot() {
            other.restore(digest, slot, seen, 0, 0).unwrap();
        }
        assert_eq!(other.get(&digest(3)), table.get(&digest(3)));
        assert!(!other.proven(&digest(3), 1));
    }

    /// Rotate the session at `digest(from)` into `digest(to)` at `at`, as
    /// a commit applies a rotation.
    fn rotate(table: &SessionTable, from: u8, to: u8, at: u64) {
        table
            .revoke(digest(from), RevokeReason::Rotated, at)
            .unwrap();
        table.insert(digest(to), session(), 0).unwrap();
        table.link(digest(from), digest(to), at);
    }

    #[test]
    fn test_rotations_keep_a_constant_number_of_entries() {
        let table = table();
        table.insert(digest(1), session(), 0).unwrap();
        // An hour apart: only the last two replaced are kept.
        for n in 1..60u8 {
            rotate(&table, n, n + 1, u64::from(n) * ROTATED_RECENT_MS);
            assert!(table.len() <= 1 + ROTATED_KEPT, "{} after {n}", table.len());
            assert!(table.links_len() <= ROTATED_KEPT);
        }
        assert_eq!(table.len(), 1 + ROTATED_KEPT);
        // The two kept read as rotated; older ones as never issued.
        for n in [58, 59] {
            assert_eq!(
                table.get(&digest(n)),
                Some(Slot::Revoked(RevokeReason::Rotated))
            );
        }
        assert_eq!(table.get(&digest(57)), None);
        assert!(matches!(table.get(&digest(60)), Some(Slot::Live(_))));
    }

    /// Rotations a second apart keep every token they replaced in the last
    /// hour, up to the most a session keeps; an hour later the old ones go
    /// with the next rotation.
    #[test]
    fn test_quick_rotations_keep_the_tokens_they_replaced() {
        let table = table();
        table.insert(digest(1), session(), 0).unwrap();
        for n in 1..=MAX_ROTATED_KEPT as u8 {
            rotate(&table, n, n + 1, u64::from(n) * 1000);
        }
        let current = digest(MAX_ROTATED_KEPT as u8 + 1);
        // A second after the last rotation.
        let now = (MAX_ROTATED_KEPT as u64 + 1) * 1000;
        assert_eq!(table.len(), 1 + MAX_ROTATED_KEPT);
        assert_eq!(table.recent_rotations(&current, now), MAX_ROTATED_KEPT);
        // The first token, rotated away as many rotations ago as a session
        // keeps, still leads to the session: its reuse is found.
        assert_eq!(
            table.reuse_of(&digest(1), now).map(|r| r.current),
            Some(current)
        );
        // An hour on, they no longer count as recent, and the next rotation
        // keeps only the last two.
        let later = now + ROTATED_RECENT_MS;
        assert_eq!(table.recent_rotations(&current, later), 0);
        let next = MAX_ROTATED_KEPT as u8 + 1;
        rotate(&table, next, next + 1, later);
        assert_eq!(table.len(), 1 + ROTATED_KEPT);
    }

    #[test]
    fn test_a_rotated_token_leads_to_its_session_with_a_grace_for_the_last() {
        let table = table();
        table.insert(digest(1), session(), 0).unwrap();
        rotate(&table, 1, 2, 1_000);
        rotate(&table, 2, 3, 5_000);
        // The token replaced last: in grace for a minute after its rotation.
        let last = table.reuse_of(&digest(2), 5_000 + ROTATION_GRACE_MS - 1);
        assert_eq!(
            last,
            Some(Reuse {
                current: digest(3),
                in_grace: true
            })
        );
        assert!(
            !table
                .reuse_of(&digest(2), 5_000 + ROTATION_GRACE_MS)
                .unwrap()
                .in_grace
        );
        // The one before it: no grace, its successor was used to rotate.
        assert_eq!(
            table.reuse_of(&digest(1), 1_001),
            Some(Reuse {
                current: digest(3),
                in_grace: false
            })
        );
        // The session itself, or a token no rotation replaced: nothing.
        assert_eq!(table.reuse_of(&digest(3), 5_000), None);
        assert_eq!(table.reuse_of(&digest(9), 5_000), None);
        // Once the session ends, nothing to revoke.
        table
            .revoke(digest(3), RevokeReason::Revoked, 6_000)
            .unwrap();
        assert_eq!(table.reuse_of(&digest(1), 7_000), None);
    }

    /// Rotate a session ten times a second apart, so every replaced token
    /// is recent and kept: the table holds the session and ten tombstones.
    fn ten_rotations(table: &SessionTable, first: u8) {
        ten_rotations_of(table, first, session());
    }

    fn ten_rotations_of(table: &SessionTable, first: u8, session: Session) {
        table.insert(digest(first), session, 0).unwrap();
        for n in first..first + 10 {
            table
                .revoke(
                    digest(n),
                    RevokeReason::Rotated,
                    1_000 + u64::from(n) * 1000,
                )
                .unwrap();
            table.insert(digest(n + 1), session, 0).unwrap();
            table.link(digest(n), digest(n + 1), 1_000 + u64::from(n) * 1000);
        }
    }

    /// The tokens `first..first + 11` of a session [`ten_rotations`] made,
    /// after the session ended: the last two replaced read as rotated, the
    /// older ones as never issued, and none leads to a session.
    fn kept_after_the_end(table: &SessionTable, first: u8) {
        for n in first..first + 8 {
            assert_eq!(table.get(&digest(n)), None, "token {n}");
        }
        for n in [first + 8, first + 9] {
            assert_eq!(
                table.get(&digest(n)),
                Some(Slot::Revoked(RevokeReason::Rotated))
            );
            assert_eq!(table.reuse_of(&digest(n), 20_000), None);
        }
    }

    /// When a session ends, only the last two tokens its rotations replaced
    /// stay, whichever way it ends: revoked, signed out everywhere, evicted,
    /// or expired.
    #[test]
    fn test_an_ended_session_keeps_only_its_last_two_replaced_tokens() {
        // Revoked.
        let table = table();
        ten_rotations(&table, 1);
        assert_eq!(table.len(), 11);
        table
            .revoke(digest(11), RevokeReason::Revoked, 15_000)
            .unwrap();
        assert_eq!(table.len(), 1 + ROTATED_KEPT);
        assert_eq!(table.links_len(), ROTATED_KEPT);
        kept_after_the_end(&table, 1);
        assert_eq!(
            table.get(&digest(11)),
            Some(Slot::Revoked(RevokeReason::Revoked))
        );

        // Signed out everywhere.
        let table = SessionTable::new(10_000, 0);
        ten_rotations(&table, 1);
        table.raise(AccountId::from_bytes([7; 16]), 1, 15_000);
        assert_eq!(table.len(), 1 + ROTATED_KEPT);
        kept_after_the_end(&table, 1);

        // Evicted for a newer session: its own token reads as never issued.
        let table = SessionTable::new(10_000, 0);
        ten_rotations(&table, 1);
        table.evict(digest(11));
        assert_eq!(table.len(), ROTATED_KEPT);
        kept_after_the_end(&table, 1);
        assert_eq!(table.get(&digest(11)), None);

        // Ended by its idle limit, at 5 s, long before its expiry, which is
        // when its tombstones would end.
        let table = SessionTable::new(10_000, 0);
        let idle = Session {
            expires_ms: 1_000_000,
            idle_ms: 5_000,
            ..session()
        };
        ten_rotations_of(&table, 1, idle);
        assert_eq!(table.reclaim(1 + 5_000 + TICK_MS), 1);
        assert_eq!(table.len(), ROTATED_KEPT);
        kept_after_the_end(&table, 1);
    }

    /// A rotation is not an end: the chain goes on, and every recent token
    /// still leads to the session.
    #[test]
    fn test_a_rotation_does_not_trim_the_chain() {
        let table = table();
        ten_rotations(&table, 1);
        assert_eq!(table.len(), 11);
        assert_eq!(
            table.reuse_of(&digest(1), 12_000).map(|r| r.current),
            Some(digest(11))
        );
    }

    const MINUTE: u64 = 60 * 1000;

    /// A session for thirty days, bound to a device or not.
    fn month(bound: bool) -> Session {
        Session {
            expires_ms: 30 * TOMBSTONE_MS,
            bound: bound.then_some(Bound {
                device: [1; 16],
                every_ms: 5 * MINUTE,
            }),
            ..session()
        }
    }

    /// Rotate `digest(from)` into `digest(to)` at `at`, the new token
    /// keeping `kind`'s session, as a commit applies a rotation.
    fn rotate_as(table: &SessionTable, kind: Session, from: u8, to: u8, at: u64) {
        table
            .revoke(digest(from), RevokeReason::Rotated, at)
            .unwrap();
        table.insert(digest(to), kind, 0).unwrap();
        table.link(digest(from), digest(to), at);
    }

    /// The limit for a session not bound to a device, as `rotate`'s docs
    /// state it: a copy of the owner's token rotated twice at once, then once
    /// more an hour later, takes the owner's token out of the chain, so the
    /// owner's copy is no longer found as reuse while the session lives.
    /// Within the hour it still is.
    #[test]
    fn test_an_unbound_owners_token_is_found_only_within_the_hour_of_the_last_burst() {
        let table = table();
        table.insert(digest(0), month(false), 0).unwrap();
        rotate_as(&table, month(false), 0, 1, 1_000);
        rotate_as(&table, month(false), 1, 2, 2_000);
        assert_eq!(
            table.reuse_of(&digest(0), 3_000).map(|r| r.current),
            Some(digest(2))
        );
        // A rotation within the hour of the burst keeps it.
        rotate_as(&table, month(false), 2, 3, 1_000 + ROTATED_RECENT_MS - 1);
        assert_eq!(
            table
                .reuse_of(&digest(0), 1_000 + ROTATED_RECENT_MS)
                .map(|r| r.current),
            Some(digest(3))
        );
        // The first one an hour after the burst does not.
        rotate_as(&table, month(false), 3, 4, 2_000 + ROTATED_RECENT_MS);
        assert_eq!(table.reuse_of(&digest(0), 3 * ROTATED_RECENT_MS), None);
        assert!(table.get(&digest(0)).is_none());
        assert!(matches!(table.get(&digest(4)), Some(Slot::Live(_))));
    }

    /// A token replaced more than two rotations ago, presented 59 minutes
    /// after its rotation, still leads to the session in both kinds; at 61
    /// minutes a bound session's has gone, an unbound one's has not (it
    /// goes at the next rotation an hour after its own, or after a day).
    #[test]
    fn test_reuse_at_59_and_61_minutes_bound_and_not() {
        for bound in [true, false] {
            let table = table();
            let kind = month(bound);
            table.insert(digest(1), kind, 0).unwrap();
            for n in 1..=3u8 {
                rotate_as(&table, kind, n, n + 1, u64::from(n) * 1000);
            }
            assert_eq!(table.len(), 4);
            let at = |minutes: u64| 1000 + minutes * MINUTE;
            let _ = table.reclaim(at(59));
            assert_eq!(
                table.reuse_of(&digest(1), at(59)).map(|r| r.current),
                Some(digest(4)),
                "bound {bound}"
            );
            let _ = table.reclaim(at(61));
            let found = table.reuse_of(&digest(1), at(61)).map(|r| r.current);
            if bound {
                assert_eq!(found, None);
                assert_eq!(table.get(&digest(1)), None);
                assert_eq!(table.len(), 1 + ROTATED_KEPT);
            } else {
                assert_eq!(found, Some(digest(4)));
                assert_eq!(table.len(), 4);
            }
            // The last two replaced stay a day in both.
            for n in [2, 3] {
                assert_eq!(
                    table.get(&digest(n)),
                    Some(Slot::Revoked(RevokeReason::Rotated))
                );
                assert!(table.reuse_of(&digest(n), at(61)).is_some());
            }
        }
    }

    /// A bound session with this proof time, for thirty days.
    fn proving_every(every_ms: u64) -> Session {
        Session {
            bound: Some(Bound {
                device: [1; 16],
                every_ms,
            }),
            ..month(true)
        }
    }

    /// The time a tombstone is kept until, as a checkpoint saves it.
    fn kept_until(table: &SessionTable, n: u8) -> Option<u64> {
        table
            .snapshot()
            .into_iter()
            .find(|(d, ..)| *d == digest(n))
            .map(|(.., time)| time)
    }

    /// A bound session whose proofs hold for longer than an hour keeps a
    /// replaced token as long as a proof can hold: a copy rotated under the
    /// owner's proof works until that proof ends, and the owner's token
    /// must find it until then.
    #[test]
    fn test_a_long_proof_keeps_the_replaced_tokens_as_long() {
        let table = table();
        let kind = proving_every(5 * 60 * MINUTE);
        table.insert(digest(1), kind, 0).unwrap();
        for n in 1..=3u8 {
            rotate_as(&table, kind, n, n + 1, u64::from(n) * 1000);
        }
        assert_eq!(kept_until(&table, 1), Some(1000 + 5 * 60 * MINUTE));
        // Past the hour, within the proof's time: still found.
        let _ = table.reclaim(61 * MINUTE);
        assert_eq!(
            table.reuse_of(&digest(1), 61 * MINUTE).map(|r| r.current),
            Some(digest(4))
        );
        let _ = table.reclaim(5 * 60 * MINUTE);
        assert!(table.reuse_of(&digest(1), 5 * 60 * MINUTE).is_some());
        let _ = table.reclaim(5 * 60 * MINUTE + 1000 + TICK_MS);
        assert_eq!(table.get(&digest(1)), None);
        assert_eq!(table.len(), 1 + ROTATED_KEPT);
    }

    /// A rotation after the hour, still under a five-hour proof, keeps the
    /// tokens replaced before it: a thief who rotates a copy three times,
    /// waits 61 minutes and rotates once more is still found by the owner's
    /// token.
    #[test]
    fn test_a_rotation_after_the_hour_keeps_tokens_within_a_long_proof() {
        let table = table();
        let kind = proving_every(5 * 60 * MINUTE);
        table.insert(digest(1), kind, 0).unwrap();
        for n in 1..=3u8 {
            rotate_as(&table, kind, n, n + 1, u64::from(n) * 1000);
        }
        rotate_as(&table, kind, 4, 5, 61 * MINUTE);
        assert_eq!(table.len(), 5);
        assert_eq!(kept_until(&table, 1), Some(1000 + 5 * 60 * MINUTE));
        assert_eq!(
            table.reuse_of(&digest(1), 62 * MINUTE).map(|r| r.current),
            Some(digest(5))
        );
        // An hour-long proof: the same rotation drops them, as before.
        let table = SessionTable::new(10_000, 0);
        let kind = proving_every(10 * MINUTE);
        table.insert(digest(1), kind, 0).unwrap();
        for n in 1..=3u8 {
            rotate_as(&table, kind, n, n + 1, u64::from(n) * 1000);
        }
        rotate_as(&table, kind, 4, 5, 61 * MINUTE);
        assert_eq!(table.len(), 1 + ROTATED_KEPT);
        assert_eq!(table.reuse_of(&digest(1), 62 * MINUTE), None);
    }

    /// A session with 24-hour proofs that rotates every 14 minutes and 24
    /// seconds, 100 times in a day, never waits: the hour holds about four
    /// rotations, far from the limit. It keeps the newest
    /// [`MAX_ROTATED_KEPT`] replaced tokens, all within their proof time;
    /// each rotation past that drops the oldest, as for any session.
    #[test]
    fn test_a_day_of_rotations_under_24_hour_proofs_keeps_the_newest_64() {
        let table = SessionTable::new(10_000, 0);
        let kind = proving_every(24 * 60 * MINUTE);
        let step = 24 * 60 * MINUTE / 100;
        table.insert(digest(1), kind, 0).unwrap();
        for n in 1..=100u8 {
            let at = u64::from(n) * step;
            assert!(
                table.recent_rotations(&digest(n), at) < MAX_ROTATED_KEPT,
                "rotation {n} would wait"
            );
            rotate_as(&table, kind, n, n + 1, at);
            assert_eq!(
                table.len(),
                1 + usize::from(n).min(MAX_ROTATED_KEPT),
                "after rotation {n}"
            );
        }
        let now = 100 * step;
        assert_eq!(table.links_len(), MAX_ROTATED_KEPT);
        assert_eq!(table.bound_links_len(), MAX_ROTATED_KEPT);
        // Tokens 37 to 100 are kept and lead to the session; 1 to 36 went.
        let oldest = 101 - MAX_ROTATED_KEPT as u8;
        for n in 1..=100u8 {
            let found = table.reuse_of(&digest(n), now).map(|r| r.current);
            let want = (n >= oldest).then_some(digest(101));
            assert_eq!(found, want, "token {n}");
        }
    }

    /// A token's time is set once, when it passes the last two, from the
    /// longer of the proof time it was replaced under and the one then.
    /// A later rotation with a shorter proof time never brings it forward
    /// again, and a time is never made longer than it was.
    #[test]
    fn test_a_replaced_token_keeps_the_longer_proof_time() {
        let table = table();
        let long = proving_every(5 * 60 * MINUTE);
        let short = proving_every(5 * MINUTE);
        table.insert(digest(1), long, 0).unwrap();
        // Tokens 1 and 2 replaced under the long proof time, 3 and later
        // under the short one.
        rotate_as(&table, long, 1, 2, 1000);
        rotate_as(&table, long, 2, 3, 2000);
        for n in 3..=6u8 {
            rotate_as(&table, short, n, n + 1, u64::from(n) * 1000);
        }
        assert_eq!(kept_until(&table, 1), Some(1000 + 5 * 60 * MINUTE));
        assert_eq!(kept_until(&table, 2), Some(2000 + 5 * 60 * MINUTE));
        assert_eq!(kept_until(&table, 3), Some(3000 + ROTATED_RECENT_MS));
        assert_eq!(kept_until(&table, 4), Some(4000 + ROTATED_RECENT_MS));
        // The last two keep their day.
        assert_eq!(kept_until(&table, 5), Some(5000 + TOMBSTONE_MS));
        // A session that expires in half an hour: its tokens end then, and
        // bringing them forward to an hour would make them longer.
        let table = SessionTable::new(10_000, 0);
        let soon = Session {
            expires_ms: 30 * MINUTE,
            ..proving_every(5 * MINUTE)
        };
        table.insert(digest(1), soon, 0).unwrap();
        for n in 1..=3u8 {
            rotate_as(&table, soon, n, n + 1, u64::from(n) * 1000);
        }
        assert_eq!(kept_until(&table, 1), Some(30 * MINUTE));
    }

    /// The marks of tokens replaced while bound go with their tokens: at a
    /// session's end past the last two, and with the last two a day later.
    #[test]
    fn test_the_marks_of_bound_replacements_empty() {
        let table = table();
        let kind = month(true);
        table.insert(digest(1), kind, 0).unwrap();
        for n in 1..=10u8 {
            rotate_as(&table, kind, n, n + 1, u64::from(n) * 1000);
        }
        assert_eq!(table.bound_links_len(), 10);
        let _ = table.reclaim(11 * 1000 + ROTATED_RECENT_MS + TICK_MS);
        assert_eq!(table.bound_links_len(), ROTATED_KEPT);
        table
            .revoke(digest(11), RevokeReason::Revoked, 2 * ROTATED_RECENT_MS)
            .unwrap();
        assert_eq!(table.bound_links_len(), ROTATED_KEPT);
        let _ = table.reclaim(3 * TOMBSTONE_MS);
        assert_eq!(table.len(), 0);
        assert_eq!(table.links_len(), 0);
        assert_eq!(table.bound_links_len(), 0);
        // Ended early: the trim takes the marks of what it removes.
        let table = SessionTable::new(10_000, 0);
        table.insert(digest(1), kind, 0).unwrap();
        for n in 1..=10u8 {
            rotate_as(&table, kind, n, n + 1, u64::from(n) * 1000);
        }
        table.raise(AccountId::from_bytes([7; 16]), 1, 12_000);
        assert_eq!(table.bound_links_len(), ROTATED_KEPT);
    }

    /// Sixty-four rotations of a bound session within the hour keep every
    /// token they replaced, and the sixty-fifth waits, as for any session;
    /// an hour after each rotation its token goes without another rotation.
    #[test]
    fn test_a_bound_session_keeps_64_within_the_hour_then_its_last_two() {
        let table = table();
        let kind = month(true);
        table.insert(digest(1), kind, 0).unwrap();
        for n in 1..=MAX_ROTATED_KEPT as u8 {
            rotate_as(&table, kind, n, n + 1, u64::from(n) * 1000);
        }
        let current = digest(MAX_ROTATED_KEPT as u8 + 1);
        let now = (MAX_ROTATED_KEPT as u64 + 1) * 1000;
        assert_eq!(table.len(), 1 + MAX_ROTATED_KEPT);
        assert_eq!(table.recent_rotations(&current, now), MAX_ROTATED_KEPT);
        assert_eq!(
            table.reuse_of(&digest(1), now).map(|r| r.current),
            Some(current)
        );
        let _ = table.reclaim(now + ROTATED_RECENT_MS + TICK_MS);
        assert_eq!(table.len(), 1 + ROTATED_KEPT);
        assert_eq!(table.links_len(), ROTATED_KEPT);
    }

    /// The figures of a page proving its device every four minutes: 16
    /// entries while it proves (the session, the two replaced last, and the
    /// 13 others replaced in the last hour), and 3 an hour after it stopped. The same rotations of an unbound
    /// session keep their 16 after that hour.
    #[test]
    fn test_a_page_proving_every_four_minutes_holds_16_then_3() {
        for bound in [true, false] {
            let table = table();
            let kind = month(bound);
            table.insert(digest(1), kind, 0).unwrap();
            let mut most = 0;
            let mut at = 0;
            // Two hours of proofs.
            for n in 1..=30u8 {
                at = u64::from(n) * 4 * MINUTE;
                let _ = table.reclaim(at);
                rotate_as(&table, kind, n, n + 1, at);
                most = most.max(table.len());
            }
            assert_eq!(most, 16, "bound {bound}");
            assert_eq!(table.len(), 16);
            let _ = table.reclaim(at + ROTATED_RECENT_MS + TICK_MS);
            assert_eq!(table.len(), if bound { 3 } else { 16 });
        }
    }

    /// A simulated day of the weekly soak: a bound visitor signs in, proves
    /// every four minutes, and signs out after 30 minutes, 48 times. Each
    /// ended session keeps three entries for a day (its own tombstone and
    /// the two tokens replaced last), as before 0.9.55.
    #[test]
    fn test_a_day_of_sign_outs_every_30_minutes_keeps_three_per_session() {
        // More tokens than `digest` has: two bytes of the number.
        let token = |n: u16| {
            let mut d = digest((n % 251) as u8);
            d[30..].copy_from_slice(&n.to_le_bytes());
            d
        };
        let table = table();
        let kind = month(true);
        let mut n = 0u16;
        for session in 0..48u64 {
            let start = session * 30 * MINUTE;
            table.insert(token(n), kind, 0).unwrap();
            for proof in 1..=7u64 {
                let at = start + proof * 4 * MINUTE;
                let _ = table.reclaim(at);
                table.revoke(token(n), RevokeReason::Rotated, at).unwrap();
                table.insert(token(n + 1), kind, 0).unwrap();
                table.link(token(n), token(n + 1), at);
                n += 1;
            }
            let end = start + 30 * MINUTE;
            let _ = table.reclaim(end);
            table.revoke(token(n), RevokeReason::Revoked, end).unwrap();
            n += 1;
            assert_eq!(table.len(), 3 * (session as usize + 1), "session {session}");
        }
        // At the end of the day nothing has reached its day yet.
        let _ = table.reclaim(24 * 60 * MINUTE);
        assert_eq!(table.len(), 3 * 48);
    }

    /// A checkpoint keeps the earlier time of a bound session's recent
    /// token, and a replay of the same rotations, at any later time, gives
    /// the same entries: the times come from the rotations alone.
    #[test]
    fn test_the_shorter_time_survives_a_checkpoint_and_a_replay() {
        let kind = month(true);
        let build = || {
            let table = table();
            table.insert(digest(1), kind, 0).unwrap();
            for n in 1..=3u8 {
                rotate_as(&table, kind, n, n + 1, u64::from(n) * 1000);
            }
            table
        };
        let first = build();
        let replayed = build();
        let mut a = first.snapshot();
        let mut b = replayed.snapshot();
        a.sort_by_key(|(d, ..)| *d);
        b.sort_by_key(|(d, ..)| *d);
        assert_eq!(a, b);
        let time_of = |snapshot: &[([u8; 32], Slot, u64)], n: u8| {
            snapshot.iter().find(|(d, ..)| *d == digest(n)).map(|e| e.2)
        };
        assert_eq!(time_of(&a, 1), Some(1000 + ROTATED_RECENT_MS));
        assert_eq!(time_of(&a, 2), Some(2000 + TOMBSTONE_MS));
        // Restored from the checkpoint: the earlier time holds, with no
        // rotation links (they are not saved).
        let restored = table();
        for (digest, slot, time) in a {
            restored.restore(digest, slot, time, 0, 4000).unwrap();
        }
        assert_eq!(restored.len(), 4);
        let _ = restored.reclaim(1000 + ROTATED_RECENT_MS + TICK_MS);
        assert_eq!(restored.len(), 3);
        assert_eq!(restored.get(&digest(1)), None);
    }

    #[test]
    fn test_every_tombstone_ends_a_day_after_it_was_made() {
        let table = table();
        let account = AccountId::from_bytes([7; 16]);
        let long = Session {
            expires_ms: 30 * TOMBSTONE_MS,
            ..session()
        };
        let reasons = [
            RevokeReason::Rotated,
            RevokeReason::Revoked,
            RevokeReason::Displaced,
        ];
        for (n, reason) in (1..).zip(reasons) {
            table.insert(digest(n), long, 0).unwrap();
            table.revoke(digest(n), reason, 500).unwrap();
        }
        // Signed out everywhere at the same time.
        table.insert(digest(4), long, 0).unwrap();
        table.raise(account, 1, 500);
        // Issued before a sign-out everywhere, applied after it: a day from
        // its creation.
        let late = Session {
            created_ms: 500,
            ..long
        };
        table.insert(digest(5), late, 1).unwrap();
        // A short session's tombstone still ends at its expiry.
        table.insert(digest(6), session(), 1).unwrap();
        table.revoke(digest(6), RevokeReason::Revoked, 500).unwrap();
        assert_eq!(table.len(), 6);
        assert_eq!(table.reclaim(20_000), 1);
        assert_eq!(table.get(&digest(6)), None);
        assert_eq!(table.reclaim(500 + TOMBSTONE_MS - 1), 0);
        assert_eq!(
            table.get(&digest(2)),
            Some(Slot::Revoked(RevokeReason::Revoked))
        );
        assert_eq!(
            table.get(&digest(4)),
            Some(Slot::Revoked(RevokeReason::SignedOutEverywhere))
        );
        // The wheel rounds up to its next tick.
        assert_eq!(table.reclaim(500 + TOMBSTONE_MS + TICK_MS), 5);
        assert_eq!(table.len(), 0);
        // Revoking a tombstone again never makes it last longer.
        table.insert(digest(7), long, 0).unwrap();
        table.revoke(digest(7), RevokeReason::Revoked, 500).unwrap();
        table.revoke(digest(7), RevokeReason::Revoked, 900).unwrap();
        assert_eq!(table.reclaim(500 + TOMBSTONE_MS + TICK_MS), 1);
        // A checkpoint's tombstones from an earlier version (each until its
        // session's expiry) are kept a day from the restore at most.
        let other = SessionTable::new(10_000, 0);
        for (n, reason) in (8..).zip(reasons) {
            other
                .restore(digest(n), Slot::Revoked(reason), 30 * TOMBSTONE_MS, 0, 100)
                .unwrap();
        }
        assert_eq!(other.reclaim(100 + TOMBSTONE_MS - 1), 0);
        assert_eq!(other.reclaim(100 + TOMBSTONE_MS + TICK_MS), 3);
        assert_eq!(other.len(), 0);
    }

    #[test]
    fn test_revoke_then_insert_stays_revoked() {
        let table = table();
        table.insert(digest(1), session(), 0).unwrap();
        table.revoke(digest(1), RevokeReason::Revoked, 0).unwrap();
        table.insert(digest(1), session(), 0).unwrap();
        assert_eq!(
            table.get(&digest(1)),
            Some(Slot::Revoked(RevokeReason::Revoked))
        );
    }

    /// A digest spread like a MAC output, from a wider number.
    fn wide(n: u64) -> [u8; 32] {
        let mut d = [0; 32];
        for (i, chunk) in d.chunks_exact_mut(8).enumerate() {
            let word = (n + 1)
                .wrapping_mul(0x9E37_79B9_7F4A_7C15)
                .rotate_left(16 * i as u32);
            chunk.copy_from_slice(&word.to_le_bytes());
        }
        d
    }

    #[test]
    fn test_memory_follows_the_most_entries_held() {
        let table = table();
        let empty = table.memory();
        // One account each, so no account's cap on tombstones applies.
        let long = |n: u64| Session {
            expires_ms: 30 * TOMBSTONE_MS,
            account: AccountId::from_bytes(wide(n)[..16].try_into().unwrap()),
            ..session()
        };
        for n in 0..5_000u64 {
            table.insert(wide(n), long(n), 0).unwrap();
        }
        let full = table.memory();
        // At least a cell, an index slot, and a timer per entry.
        assert!(full - empty >= 5_000 * (24 + 8 * WORDS + 4 + 16), "{full}");
        // Tombstones hold what their sessions held; a timer each more.
        for n in 0..5_000u64 {
            table.revoke(wide(n), RevokeReason::Revoked, 500).unwrap();
        }
        let revoked = table.memory();
        assert!(revoked >= full, "{revoked} < {full}");
        // Reclaimed, the cells stay allocated (a list of the free ones
        // grows, a few bytes each), and new entries reuse them. The
        // accounts' queues of tombstones go with them.
        assert_eq!(table.reclaim(500 + TOMBSTONE_MS + TICK_MS), 5_000);
        let reclaimed = table.memory();
        assert!(
            reclaimed >= full && reclaimed <= revoked + 5_000 * 16,
            "{reclaimed} against {full} and {revoked}"
        );
        for n in 5_000..10_000u64 {
            table.insert(wide(n), long(n), 0).unwrap();
        }
        let again = table.memory();
        assert!(again <= reclaimed + reclaimed / 10, "{again} > {reclaimed}");
    }
}
