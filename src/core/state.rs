//! The state record, `auth/state` (0.9.57): what someone who can write the
//! database's files but lacks its key must not be able to change unseen.
//!
//! It holds floors and facts only, each written after the files it speaks
//! for are on disk:
//!
//! - per engine collection, the lowest mark its files may show (its mark at
//!   the last checkpoint), and whether its store is sealed;
//! - the digest of the catalog checkpoint, and the digest of the next one
//!   while that one is being written.
//!
//! So after a crash the files are at or past what the record says, never
//! behind it: a store above its floor, a store sealed that the record does
//! not list yet, or a catalog checkpoint equal to the `next` digest are what
//! a crash leaves. A store below its floor, a sealed store without its mark,
//! a catalog checkpoint equal to neither digest, or a record that fails its
//! MAC keep the database closed.
//!
//! The record is a file of its own, which versions before 0.9.57 leave as
//! they find it. Its MAC key comes from the current key generation's content
//! root and the database id ([`StateKeys`]): only the current generation's
//! key counts, ever. A re-key writes the next generation's record
//! ([`STATE_REKEYED`]) before its switch, and it takes the record's place
//! after. The record also keeps, per collection, the log position of the
//! last re-key's switch (no log section under a previous key is accepted
//! above it), whether that re-key has finished (a key ring that still holds
//! the previous keys then keeps the database closed), and the last time
//! the files were accepted as they stood by `reauthenticate`, so that stays
//! visible later.

use std::{
    collections::BTreeMap,
    path::{Path, PathBuf},
    sync::{
        Mutex, PoisonError,
        atomic::{AtomicBool, Ordering},
    },
};

use crypt_io::{Zeroizing, mac};

pub(crate) use super::keys::StateKeys;
use super::{fs, record::Seq};
use crate::{
    engine::EngineId,
    error::{Error, Result},
};

/// The record's file name, inside `auth/`.
pub(crate) const STATE_FILE: &str = "state";
/// The next generation's record, written by a re-key before its switch.
pub(crate) const STATE_REKEYED: &str = "state.rekeyed";
const MAGIC: &[u8; 8] = b"NXDBSTAT";
const FORMAT: u16 = 1;
const FACT_SEALED: u8 = 1;
const MAX_FACTS: usize = 4096;

/// What the record says of one engine collection.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Fact {
    /// The lowest mark the collection's files may show.
    pub(crate) floor: Seq,
    /// Its store is sealed: it must hold its sealed mark.
    pub(crate) sealed: bool,
    /// The log position of the last re-key's switch: no section under a
    /// previous key is accepted above it. [`NOT_SWITCHED`] when there was no
    /// re-key, or (a replica) it is not known yet.
    pub(crate) switched: Seq,
}

/// What a log section under a previous key above the last re-key's switch
/// is refused as: no such section was written by this database.
#[cfg_attr(not(any(feature = "auth", feature = "content")), allow(dead_code))]
pub(crate) const OLD_KEY_SECTION: &str =
    "a log section under a previous key, past the re-key's switch";

/// What a key ring that still holds a re-key's previous keys is refused as
/// beside a mark that says the re-key finished: the ring was put back from
/// before it finished. `reauthenticate` refuses it too.
#[cfg_attr(not(feature = "auth"), allow(dead_code))]
pub(crate) const RING_AFTER_FINISH: &str =
    "the key ring (it holds the previous keys of a re-key that finished)";

/// [`Fact::switched`] when no switch position is known.
pub(crate) const NOT_SWITCHED: Seq = Seq::MAX;

impl Fact {
    /// What a collection's files say: `floor`, `sealed`, and no switch
    /// position.
    #[cfg_attr(not(any(test, feature = "split-auth")), allow(dead_code))]
    pub(crate) fn of(floor: Seq, sealed: bool) -> Fact {
        Fact {
            floor,
            sealed,
            switched: NOT_SWITCHED,
        }
    }
}

/// The last time `reauthenticate` accepted the files as they stood.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Accepted {
    /// When, in milliseconds since the Unix epoch.
    pub(crate) at_ms: u64,
    /// The stores it accepted.
    pub(crate) stores: u32,
    /// How many times the files were accepted, as far as the record knew.
    pub(crate) times: u32,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
struct Body {
    catalog: [u8; 32],
    catalog_next: Option<[u8; 32]>,
    facts: BTreeMap<(u16, u32), Fact>,
    accepted: Option<Accepted>,
    /// The last re-key has finished: its previous keys left the key ring.
    finished: bool,
}

/// The state record of an open database.
pub(crate) struct StateRecord {
    path: PathBuf,
    /// The current generation's key; a re-key switches it.
    key: Mutex<Zeroizing<[u8; 32]>>,
    body: Mutex<Body>,
    /// The next generation's record, written and not yet in place.
    rekeyed: Mutex<Option<(Zeroizing<[u8; 32]>, Body)>>,
    /// Written again at the next checkpoint: holding an acceptance not yet
    /// written.
    due: AtomicBool,
    /// A re-key failed after its key ring was written: the record is never
    /// written again in this process, under either key. The next open
    /// takes the files as the failure left them.
    stopped: AtomicBool,
}

impl std::fmt::Debug for StateRecord {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("StateRecord").finish_non_exhaustive()
    }
}

/// The digest of a catalog checkpoint's bytes, as the record keeps it.
pub(crate) fn catalog_digest(bytes: &[u8]) -> [u8; 32] {
    crypt_io::hash::blake3(bytes)
}

impl StateRecord {
    /// The record in `auth_dir`, checked under the current generation's
    /// key in `keys`. `Ok(None)` when there is none.
    ///
    /// The next generation's record a re-key left ([`STATE_REKEYED`]) takes
    /// the record's place when it checks under the key (a stop after the
    /// switch, before it was put in place); otherwise (a stop before the
    /// switch) it is removed.
    ///
    /// # Errors
    ///
    /// [`Error::WrittenByOlderVersion`] when it fails its MAC under the
    /// key (a re-key by a version before 0.9.57 leaves it under a key that
    /// no longer counts, and so does a change made without the key);
    /// [`Error::Corrupt`] (as [`Error::corrupt`]) when it does not decode;
    /// a storage error when it cannot be read.
    pub(crate) fn open(auth_dir: &Path, keys: &StateKeys) -> Result<Option<StateRecord>> {
        let path = auth_dir.join(STATE_FILE);
        let rekeyed = auth_dir.join(STATE_REKEYED);
        let mut found = fs::read_optional(&path)?;
        if let Some(next) = fs::read_optional(&rekeyed)? {
            if verify(&keys.current, &next)
                && !found.as_ref().is_some_and(|b| verify(&keys.current, b))
            {
                fs::rename_over(&rekeyed, &path)?;
                found = Some(next);
            } else {
                fs::remove_durably(&rekeyed)?;
            }
        }
        let Some(bytes) = found else {
            return Ok(None);
        };
        if !verify(&keys.current, &bytes) {
            return Err(Error::WrittenByOlderVersion {
                what: "the database's state record",
            });
        }
        let body = decode(&bytes)?;
        Ok(Some(StateRecord {
            path,
            key: Mutex::new(keys.current.clone()),
            body: Mutex::new(body),
            rekeyed: Mutex::new(None),
            due: AtomicBool::new(false),
            stopped: AtomicBool::new(false),
        }))
    }

    /// A record for a new database, written once it has something to say.
    pub(crate) fn new(auth_dir: &Path, key: Zeroizing<[u8; 32]>) -> StateRecord {
        StateRecord {
            path: auth_dir.join(STATE_FILE),
            key: Mutex::new(key),
            body: Mutex::new(Body::default()),
            rekeyed: Mutex::new(None),
            due: AtomicBool::new(false),
            stopped: AtomicBool::new(false),
        }
    }

    /// True while the record holds what is not written yet.
    pub(crate) fn due(&self) -> bool {
        self.due.load(Ordering::Acquire)
    }

    /// Before a re-key's switch, with writes held and every store flushed:
    /// write the next generation's record under its `key`, beside the
    /// record. It holds `facts` (the stores' marks) and `switched` as every
    /// collection's switch position, and the re-key as not finished. A stop
    /// before the switch leaves it under a key no ring holds: the next open
    /// removes it.
    #[cfg_attr(not(feature = "auth"), allow(dead_code))]
    pub(crate) fn write_rekeyed(
        &self,
        key: Zeroizing<[u8; 32]>,
        facts: &[(EngineId, u32, Fact)],
        switched: Seq,
    ) -> Result<()> {
        let mut next = self
            .body
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone();
        merge(&mut next, facts);
        for fact in next.facts.values_mut() {
            fact.switched = switched;
        }
        next.finished = false;
        let rekeyed = self.path.with_file_name(STATE_REKEYED);
        fs::write_atomic(&rekeyed, &encode(&key, &next)?)?;
        *self.rekeyed.lock().unwrap_or_else(PoisonError::into_inner) = Some((key, next));
        Ok(())
    }

    /// After the switch: the next generation's record takes the record's
    /// place, and its key is kept from now on. A stop before leaves it to
    /// the next open, which puts it in place.
    #[cfg_attr(not(feature = "auth"), allow(dead_code))]
    pub(crate) fn rekeyed(&self) -> Result<()> {
        let Some((key, next)) = self
            .rekeyed
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .take()
        else {
            return Ok(());
        };
        let mut body = self.body.lock().unwrap_or_else(PoisonError::into_inner);
        // The new key first: whatever fails below, no later write puts the
        // record under the previous key, which a finished re-key drops.
        *self.key.lock().unwrap_or_else(PoisonError::into_inner) = key;
        *body = next;
        fail_point!("rekey.record-in-place");
        fs::rename_over(&self.path.with_file_name(STATE_REKEYED), &self.path)
    }

    /// A re-key failed after its key ring was written: no write of the
    /// record from now on (see `stopped`).
    #[cfg_attr(not(feature = "auth"), allow(dead_code))]
    pub(crate) fn stop_writes(&self) {
        self.stopped.store(true, Ordering::Release);
    }

    /// A re-key stopped before its switch: the next generation's record
    /// goes.
    #[cfg_attr(not(feature = "auth"), allow(dead_code))]
    pub(crate) fn drop_rekeyed(&self) -> Result<()> {
        if self
            .rekeyed
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .take()
            .is_some()
        {
            fs::remove_durably(&self.path.with_file_name(STATE_REKEYED))?;
        }
        Ok(())
    }

    /// Whether the last re-key has finished, as far as the record says.
    pub(crate) fn finished(&self) -> bool {
        self.body
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .finished
    }

    /// The last re-key has finished: its previous keys left the key ring.
    /// Written at once; after the ring, so a stop between leaves it to the
    /// next open.
    #[cfg_attr(not(feature = "auth"), allow(dead_code))]
    pub(crate) fn finish(&self) -> Result<()> {
        let mut body = self.body.lock().unwrap_or_else(PoisonError::into_inner);
        if body.finished {
            return Ok(());
        }
        let mut next = body.clone();
        next.finished = true;
        self.write(&next)?;
        *body = next;
        Ok(())
    }

    /// The lowest switch position over every collection:
    /// [`NOT_SWITCHED`] when none is known.
    pub(crate) fn switched(&self) -> Seq {
        self.body
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .facts
            .values()
            .map(|f| f.switched)
            .min()
            .unwrap_or(NOT_SWITCHED)
    }

    /// Note an acceptance by `reauthenticate` of `stores` stores at
    /// `at_ms`, after `before` (the last one the previous record held, if
    /// it could be read). Written by the next write of the record.
    pub(crate) fn note_accepted(&self, at_ms: u64, stores: u32, before: Option<Accepted>) {
        let mut body = self.body.lock().unwrap_or_else(PoisonError::into_inner);
        body.accepted = Some(Accepted {
            at_ms,
            stores,
            times: before.map_or(1, |b| b.times.saturating_add(1)),
        });
        // Written by the next write of the record, even one that changes
        // nothing else.
        self.due.store(true, Ordering::Release);
    }

    /// The last acceptance by `reauthenticate` the record holds.
    pub(crate) fn accepted(&self) -> Option<Accepted> {
        self.body
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .accepted
    }

    /// A new database's record, written at once, before its first log
    /// record: a database whose log holds a record always has one, so a
    /// crash in its first open leaves a directory that opens.
    ///
    /// # Errors
    ///
    /// A storage error when the record cannot be written.
    pub(crate) fn create(auth_dir: &Path, key: Zeroizing<[u8; 32]>) -> Result<StateRecord> {
        fs::create_dir(auth_dir)?;
        let record = StateRecord::new(auth_dir, key);
        record.write(&Body::default())?;
        Ok(record)
    }

    /// The key of this database's backup records, of the current
    /// generation: a backup directory holds one generation's backups, as a
    /// later backup after a re-key goes into a new one.
    pub(crate) fn backup_key(&self) -> Zeroizing<[u8; 32]> {
        crate::backup_record::backup_key(&self.key.lock().unwrap_or_else(PoisonError::into_inner))
    }

    /// What the record says of `engine`'s collection `collection`.
    pub(crate) fn fact(&self, engine: EngineId, collection: u32) -> Option<Fact> {
        self.body
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .facts
            .get(&(engine.0, collection))
            .copied()
    }

    /// Whether the catalog checkpoint with `digest` is one the record
    /// allows: the current one, or the next while it is being written. A
    /// record that names none (a new database's, before its first catalog
    /// change) allows only a database without a checkpoint.
    pub(crate) fn allows_catalog(&self, digest: Option<[u8; 32]>) -> bool {
        let body = self.body.lock().unwrap_or_else(PoisonError::into_inner);
        match digest {
            None => body.catalog == [0; 32] && body.catalog_next.is_none(),
            Some(d) => d == body.catalog || body.catalog_next == Some(d),
        }
    }

    /// Whether `digest` is the `next` catalog checkpoint, not yet the
    /// current one.
    pub(crate) fn is_catalog_next(&self, digest: [u8; 32]) -> bool {
        let body = self.body.lock().unwrap_or_else(PoisonError::into_inner);
        body.catalog_next == Some(digest) && body.catalog != digest
    }

    /// Record `digest` as the current catalog checkpoint when it is still
    /// the `next` one: after a stop between writing the checkpoint and
    /// recording it. Left as it is when a later change replaced it.
    pub(crate) fn promote_catalog(&self, digest: [u8; 32]) -> Result<()> {
        let mut body = self.body.lock().unwrap_or_else(PoisonError::into_inner);
        if body.catalog_next != Some(digest) {
            return Ok(());
        }
        let mut next = body.clone();
        next.catalog = digest;
        next.catalog_next = None;
        self.write(&next)?;
        *body = next;
        Ok(())
    }

    /// Before the catalog checkpoint is replaced: record the digest of the
    /// new one as `next`.
    pub(crate) fn catalog_next(&self, digest: [u8; 32]) -> Result<()> {
        let mut body = self.body.lock().unwrap_or_else(PoisonError::into_inner);
        let mut next = body.clone();
        next.catalog_next = Some(digest);
        self.write(&next)?;
        *body = next;
        Ok(())
    }

    /// Once the catalog checkpoint is replaced: the new one is current.
    pub(crate) fn catalog_written(&self, digest: [u8; 32]) -> Result<()> {
        let mut body = self.body.lock().unwrap_or_else(PoisonError::into_inner);
        let mut next = body.clone();
        next.catalog = digest;
        next.catalog_next = None;
        self.write(&next)?;
        *body = next;
        Ok(())
    }

    /// After a checkpoint: the floors and facts of every engine collection,
    /// each at most what its files now hold. A collection the record knew
    /// and `facts` leaves out keeps its entry.
    pub(crate) fn checkpointed(&self, facts: &[(EngineId, u32, Fact)]) -> Result<()> {
        let mut body = self.body.lock().unwrap_or_else(PoisonError::into_inner);
        let mut next = body.clone();
        merge(&mut next, facts);
        if next == *body && !self.due() {
            return Ok(());
        }
        self.write(&next)?;
        *body = next;
        Ok(())
    }

    fn write(&self, body: &Body) -> Result<()> {
        if self.stopped.load(Ordering::Acquire) {
            return Err(Error::KeyUnavailable);
        }
        let key = self.key.lock().unwrap_or_else(PoisonError::into_inner);
        fs::write_atomic(&self.path, &encode(&key, body)?)?;
        self.due.store(false, Ordering::Release);
        Ok(())
    }
}

/// `facts` into `body`: a floor is never lowered, a seal never forgotten,
/// and a switch position only learned (a replica learns it from the first
/// section under the new keys).
fn merge(body: &mut Body, facts: &[(EngineId, u32, Fact)]) {
    for (engine, collection, fact) in facts {
        let entry = body.facts.entry((engine.0, *collection)).or_insert(*fact);
        entry.floor = entry.floor.max(fact.floor);
        entry.sealed |= fact.sealed;
        entry.switched = entry.switched.min(fact.switched);
    }
}

fn mac_of(key: &[u8; 32], bytes: &[u8]) -> [u8; 32] {
    mac::blake3_keyed(key, bytes)
}

fn encode(key: &[u8; 32], body: &Body) -> Result<Vec<u8>> {
    if body.facts.len() > MAX_FACTS {
        return Err(Error::invalid("state record", "too many collections"));
    }
    let mut out = Vec::with_capacity(8 + 2 + 65 + 4 + body.facts.len() * 23 + 32 + 1);
    out.extend_from_slice(MAGIC);
    out.extend_from_slice(&FORMAT.to_le_bytes());
    out.extend_from_slice(&body.catalog);
    match body.catalog_next {
        Some(next) => {
            out.push(1);
            out.extend_from_slice(&next);
        }
        None => out.push(0),
    }
    out.extend_from_slice(&(body.facts.len() as u32).to_le_bytes());
    for ((engine, collection), fact) in &body.facts {
        out.extend_from_slice(&engine.to_le_bytes());
        out.extend_from_slice(&collection.to_le_bytes());
        out.extend_from_slice(&fact.floor.to_le_bytes());
        out.push(if fact.sealed { FACT_SEALED } else { 0 });
        out.extend_from_slice(&fact.switched.to_le_bytes());
    }
    match body.accepted {
        Some(a) => {
            out.push(1);
            out.extend_from_slice(&a.at_ms.to_le_bytes());
            out.extend_from_slice(&a.stores.to_le_bytes());
            out.extend_from_slice(&a.times.to_le_bytes());
        }
        None => out.push(0),
    }
    out.push(u8::from(body.finished));
    let tag = mac_of(key, &out);
    out.extend_from_slice(&tag);
    Ok(out)
}

/// Whether `bytes` end in their MAC under `key`.
fn verify(key: &[u8; 32], bytes: &[u8]) -> bool {
    let Some((signed, tag)) = bytes.len().checked_sub(32).map(|at| bytes.split_at(at)) else {
        return false;
    };
    let expected = mac_of(key, signed);
    tag.iter()
        .zip(&expected)
        .fold(0u8, |acc, (a, b)| acc | (a ^ b))
        == 0
}

/// The body of a record whose MAC [`verify`] checked.
fn decode(bytes: &[u8]) -> Result<Body> {
    let damaged = || Error::corrupt("the state record", 0);
    let signed = &bytes[..bytes.len().checked_sub(32).ok_or_else(damaged)?];
    let mut at = 0;
    let mut take = |n: usize| -> Result<&[u8]> {
        let part = signed.get(at..at + n).ok_or_else(damaged)?;
        at += n;
        Ok(part)
    };
    if take(8)? != MAGIC {
        return Err(damaged());
    }
    let format = u16::from_le_bytes(take(2)?.try_into().map_err(|_| damaged())?);
    if format != FORMAT {
        return Err(Error::NewerFormat {
            what: "state record",
            format,
        });
    }
    let catalog: [u8; 32] = take(32)?.try_into().map_err(|_| damaged())?;
    let catalog_next = match take(1)?[0] {
        0 => None,
        1 => Some(take(32)?.try_into().map_err(|_| damaged())?),
        _ => return Err(damaged()),
    };
    let count = u32::from_le_bytes(take(4)?.try_into().map_err(|_| damaged())?) as usize;
    if count > MAX_FACTS {
        return Err(damaged());
    }
    let mut facts = BTreeMap::new();
    for _ in 0..count {
        let engine = u16::from_le_bytes(take(2)?.try_into().map_err(|_| damaged())?);
        let collection = u32::from_le_bytes(take(4)?.try_into().map_err(|_| damaged())?);
        let floor = u64::from_le_bytes(take(8)?.try_into().map_err(|_| damaged())?);
        let flags = take(1)?[0];
        if flags & !FACT_SEALED != 0 {
            return Err(damaged());
        }
        let sealed = flags & FACT_SEALED != 0;
        let switched = u64::from_le_bytes(take(8)?.try_into().map_err(|_| damaged())?);
        if facts
            .insert(
                (engine, collection),
                Fact {
                    floor,
                    sealed,
                    switched,
                },
            )
            .is_some()
        {
            return Err(damaged());
        }
    }
    let accepted = match take(1)?[0] {
        0 => None,
        1 => Some(Accepted {
            at_ms: u64::from_le_bytes(take(8)?.try_into().map_err(|_| damaged())?),
            stores: u32::from_le_bytes(take(4)?.try_into().map_err(|_| damaged())?),
            times: u32::from_le_bytes(take(4)?.try_into().map_err(|_| damaged())?),
        }),
        _ => return Err(damaged()),
    };
    let finished = match take(1)?[0] {
        0 => false,
        1 => true,
        _ => return Err(damaged()),
    };
    if at != signed.len() {
        return Err(damaged());
    }
    Ok(Body {
        catalog,
        catalog_next,
        facts,
        accepted,
        finished,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn dir(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "nex-db-state-{name}-{}-{}",
            std::process::id(),
            id_forge::ulid::Ulid::new()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn key(b: u8) -> Zeroizing<[u8; 32]> {
        Zeroizing::new([b; 32])
    }

    fn keys(current: u8) -> StateKeys {
        StateKeys {
            current: key(current),
        }
    }

    #[test]
    fn test_the_record_round_trips_and_keeps_floors_and_seals() {
        let d = dir("round");
        let record = StateRecord::new(&d, key(1));
        record
            .checkpointed(&[(EngineId::AUTH, 1, Fact::of(9, false))])
            .unwrap();
        record.catalog_next([4; 32]).unwrap();
        record.catalog_written([4; 32]).unwrap();
        // A lower floor or a lost seal never makes it into the record.
        record
            .checkpointed(&[(EngineId::AUTH, 1, Fact::of(3, false))])
            .unwrap();
        let read = StateRecord::open(&d, &keys(1)).unwrap().unwrap();
        assert_eq!(read.fact(EngineId::AUTH, 1), Some(Fact::of(9, false)));
        assert!(read.allows_catalog(Some([4; 32])));
        assert!(!read.allows_catalog(Some([5; 32])));
        assert!(!read.allows_catalog(None));
        std::fs::remove_dir_all(d).ok();
    }

    #[test]
    fn test_a_record_changed_or_under_another_key_is_refused() {
        let d = dir("refused");
        let record = StateRecord::new(&d, key(1));
        record.catalog_written([4; 32]).unwrap();
        assert!(matches!(
            StateRecord::open(&d, &keys(2)),
            Err(Error::WrittenByOlderVersion { .. })
        ));
        let path = d.join(STATE_FILE);
        let mut bytes = std::fs::read(&path).unwrap();
        bytes[12] ^= 1;
        std::fs::write(&path, &bytes).unwrap();
        assert!(StateRecord::open(&d, &keys(1)).is_err());
        std::fs::remove_dir_all(d).ok();
    }

    #[test]
    fn test_the_next_generations_record_takes_its_place_only_under_the_key() {
        let d = dir("rekeyed");
        let record = StateRecord::new(&d, key(1));
        record.catalog_written([4; 32]).unwrap();
        let fact = [(EngineId::AUTH, 1, Fact::of(9, false))];
        // A stop before the switch: key 1 is still current, and the next
        // record goes.
        record.write_rekeyed(key(2), &fact, 9).unwrap();
        let read = StateRecord::open(&d, &keys(1)).unwrap().unwrap();
        assert!(!d.join(STATE_REKEYED).exists());
        assert_eq!(read.switched(), NOT_SWITCHED);
        // A stop after the switch: key 2 is current, and the next record
        // takes the place of the one under key 1, which no longer counts.
        record.write_rekeyed(key(2), &fact, 9).unwrap();
        let read = StateRecord::open(&d, &keys(2)).unwrap().unwrap();
        assert_eq!(read.switched(), 9);
        assert!(!read.finished());
        read.finish().unwrap();
        assert!(StateRecord::open(&d, &keys(2)).unwrap().unwrap().finished());
        // The previous key never counts.
        assert!(matches!(
            StateRecord::open(&d, &keys(1)),
            Err(Error::WrittenByOlderVersion { .. })
        ));
        std::fs::remove_dir_all(d).ok();
    }

    #[test]
    fn test_an_acceptance_is_kept_and_counted() {
        let d = dir("accepted");
        let record = StateRecord::new(&d, key(1));
        record.note_accepted(7, 2, None);
        record.checkpointed(&[]).unwrap();
        let read = StateRecord::open(&d, &keys(1)).unwrap().unwrap();
        let first = read.accepted().unwrap();
        assert_eq!((first.at_ms, first.stores, first.times), (7, 2, 1));
        read.note_accepted(9, 3, Some(first));
        read.checkpointed(&[]).unwrap();
        let again = StateRecord::open(&d, &keys(1)).unwrap().unwrap();
        assert_eq!(again.accepted().unwrap().times, 2);
        std::fs::remove_dir_all(d).ok();
    }
}
