//! Read replicas: a copy of a database that follows its primary's log.
//!
//! The primary writes its commits after a position as a *shipment*
//! ([`Database::ship`]); a replica reads a shipment and commits the records
//! in it, in order, through the same path a commit takes after it is
//! encoded ([`Replica::receive`]). The bytes go through whatever the
//! application carries them over: a pipe, a socket, a file.
//!
//! A shipment is sealed end to end: every frame is encrypted and
//! authenticated (XChaCha20-Poly1305) under a key both databases derive from
//! their root key, so a replica refuses a frame that was changed, dropped
//! in the middle, reordered, or taken from another shipment, and the
//! transport learns nothing it carries. Its layout:
//!
//! ```text
//! preamble  magic "NXDBSHIP" | version u16 | shipment id [16]
//! frame     length u32 | nonce [24] | ciphertext | tag [16]
//! ```
//!
//! Frame 0 holds the position the shipment continues from and a BLAKE3
//! hash of the primary's record at that position; the replica checks it
//! against its own last record, so it only ever extends the same history.
//! From version 2, frame 1 holds the keys the records need that the log
//! never carries: the per-account data keys of the accounts whose private
//! records they write, each with its engine, collection, and the first
//! commit that needs it:
//!
//! ```text
//! keys      count u32 | count x (engine u16 | collection u32 | seq u64 |
//!           account [16] | key [32])
//! ```
//!
//! Every later frame holds one commit record. The authenticated data of a
//! frame is the preamble and the frame's number. A replica reads versions 1
//! to 3; a primary writes version 2 (3 after its re-key, below), so
//! replicas are upgraded first.
//!
//! The key: until the first re-key, both databases derive it from their
//! root key. A primary's re-key (since 0.9.59) takes a new one from the new
//! root key, and writes version 3 under it (the layout of version 2), so a
//! replica that cannot open it answers that it needs the same re-key
//! ([`Error::KeyUnavailable`]). A re-keyed replica takes both its current
//! key and the one a primary re-keyed with its root key would take; the
//! first shipment under the second makes it the only one. A primary of an
//! earlier version keeps its key at a re-key, and its replicas keep it
//! with it.

use std::{
    collections::{HashMap, HashSet},
    io::{Read, Write},
    path::Path,
    sync::{Arc, Mutex, PoisonError},
};

use crate::{
    Database,
    core::{
        codec::{Reader, Writer},
        log::MAX_RECORD,
        record::{self, Seq},
        ship::Kept,
    },
    engine::{EngineId, ShipNote, ShippedKey},
    error::{Error, Result},
    feed::{Feed, Position},
    observe::Health,
};
use crypt_io::{Crypt, Zeroizing};

const MAGIC: &[u8; 8] = b"NXDBSHIP";
/// The version written: frame 1 holds keys (0.9.49).
const VERSION: u16 = 2;
/// The version before frame 1 held keys, still read.
const VERSION_NO_KEYS: u16 = 1;
/// Version 2 under a shipment key a primary's re-key took (0.9.59): the
/// same layout. A replica that cannot open it needs the re-key too
/// ([`Error::KeyUnavailable`]), where one that cannot open version 2 is
/// another database's.
const VERSION_REKEYED: u16 = 3;
/// One key in frame 1: engine, collection, seq, account, key.
const KEY_ENTRY: usize = 2 + 4 + 8 + 16 + 32;
/// Magic, version, shipment id.
const PREAMBLE: usize = 8 + 2 + 16;
/// Nonce and tag around each frame's plaintext.
const SEAL: usize = 24 + 16;
/// Records a shipment holds at most, in bytes: a replica far behind takes
/// several shipments.
pub(crate) const SHIPMENT_BYTES: usize = 16 * 1024 * 1024;

/// How long a re-key of a replica waits for a receive under way.
#[cfg(feature = "auth")]
const REKEY_WAIT: std::time::Duration = std::time::Duration::from_secs(5);
/// The label the shipment key is derived from the root key with.
pub(crate) const KEY_LABEL: &[u8] = b"nex-db replication stream v1";
const HEAD: &str = "a shipment";

fn hash(record: &[u8]) -> [u8; 32] {
    crypt_io::hash::blake3(record)
}

fn aad(preamble: &[u8; PREAMBLE], frame: u64) -> [u8; PREAMBLE + 8] {
    let mut aad = [0u8; PREAMBLE + 8];
    aad[..PREAMBLE].copy_from_slice(preamble);
    aad[PREAMBLE..].copy_from_slice(&frame.to_le_bytes());
    aad
}

fn io(what: &'static str) -> impl Fn(std::io::Error) -> Error {
    move |e| Error::storage(what, e)
}

fn keys_of(db: &Database) -> Result<crate::core::keys::ShipKeys> {
    db.ship_keys().ok_or(Error::invalid(
        "replication",
        "needs the root key in this process (not with split auth)",
    ))
}

/// Write the commits after `after` to `out` as one shipment, and return
/// the position of the last commit in it (`after` itself when there is
/// nothing new).
pub(crate) fn ship(db: &Database, after: Position, out: &mut dyn Write) -> Result<Position> {
    let ship_keys = keys_of(db)?;
    let key = &ship_keys.current;
    let (mut records, noted) = db.core().shipment(after.0, SHIPMENT_BYTES)?;
    let first = hash(
        &records
            .first()
            .ok_or(Error::ReplicaBehind { oldest: after.0 })?
            .1,
    );
    // A section read from the log under seal keys a re-key dropped (the
    // log still holds records from before its switch, past the one the
    // replica holds): the replica is behind the re-key and restores from
    // a backup.
    let keys = match keys_frame(db, &mut records, noted) {
        Err(Error::KeyUnavailable) if !noted => Err(Error::ReplicaBehind { oldest: after.0 }),
        other => other,
    }?;
    let mut preamble = [0u8; PREAMBLE];
    preamble[..8].copy_from_slice(MAGIC);
    let version = if ship_keys.taken_at_rekey {
        VERSION_REKEYED
    } else {
        VERSION
    };
    preamble[8..10].copy_from_slice(&version.to_le_bytes());
    let id = crypt_io::generate_key().map_err(|e| Error::storage("drawing random bytes", e))?;
    preamble[10..].copy_from_slice(&id[..16]);
    out.write_all(&preamble).map_err(io("writing a shipment"))?;

    let count = u32::try_from(records.len() - 1)
        .map_err(|_| Error::invalid("shipment", "too many records"))?;
    let mut head = Vec::with_capacity(44);
    {
        let mut w = Writer::new(&mut head);
        w.u64(after.0);
        w.bytes(&first);
        w.u32(count);
    }
    let mut frame = |index: u64, plain: &[u8]| -> Result<()> {
        let sealed = Crypt::xchacha20_poly1305()
            .encrypt_with_aad(&key[..], plain, &aad(&preamble, index))
            .map_err(|e| Error::storage("sealing a shipment", e))?;
        let len = u32::try_from(sealed.len())
            .map_err(|_| Error::invalid("shipment", "a record too large"))?;
        out.write_all(&len.to_le_bytes())
            .and_then(|()| out.write_all(&sealed))
            .map_err(io("writing a shipment"))
    };
    frame(0, &head)?;
    frame(1, &keys)?;
    drop(keys);
    let mut last = after.0;
    for (index, (seq, record, _)) in records.iter().enumerate().skip(1) {
        frame(index as u64 + 1, record)?;
        last = *seq;
    }
    out.flush().map_err(io("writing a shipment"))?;
    Ok(Position(last))
}

/// Frame 1 of a shipment of `records` (the first is the record the replica
/// holds): the keys the others need on a replica. With `noted`, the
/// records came from the ship buffer with the accounts each needs;
/// otherwise each section is opened to find them (the log holds no
/// section under keys a finished re-key dropped, past the record the
/// replica holds). Records past the one whose keys would not fit the
/// frame are left for the next shipment.
fn keys_frame(db: &Database, records: &mut Vec<Kept>, noted: bool) -> Result<Zeroizing<Vec<u8>>> {
    let registry = db.registry();
    let mut keys: Vec<(EngineId, u32, Seq, ShippedKey)> = Vec::new();
    let mut seen = HashSet::new();
    let mut found = Vec::new();
    let mut accounts = Vec::new();
    let mut end = records.len();
    for (index, (seq, bytes, notes)) in records.iter().enumerate().skip(1) {
        let before = keys.len();
        if noted {
            found.extend(notes.iter().flat_map(|n| n.iter().copied()));
        } else {
            let view = record::decode(bytes, *seq)?;
            for section in &view.sections {
                let Some(engine) = registry.get(section.engine, section.collection) else {
                    continue;
                };
                engine.keyed_accounts(view.seq, section, &mut accounts)?;
                found.extend(accounts.drain(..).map(|account| ShipNote {
                    engine: section.engine,
                    collection: section.collection,
                    account,
                }));
            }
        }
        for note in found.drain(..) {
            if !seen.insert((note.engine, note.collection, note.account)) {
                continue;
            }
            let engine = registry
                .get(note.engine, note.collection)
                .ok_or_else(|| note.engine.missing())?;
            // None when the account was erased since: the replica needs no
            // key for it.
            if let Some(key) = engine.account_key(note.account)? {
                let shipped = ShippedKey {
                    account: note.account,
                    key,
                };
                keys.push((note.engine, note.collection, *seq, shipped));
            }
        }
        if 4 + keys.len() * KEY_ENTRY > MAX_RECORD {
            if index == 1 {
                return Err(Error::invalid("shipment", "a record needs too many keys"));
            }
            for (engine, collection, _, shipped) in keys.drain(before..) {
                let _ = seen.remove(&(engine, collection, shipped.account));
            }
            end = index;
            break;
        }
    }
    records.truncate(end);
    let mut plain = Zeroizing::new(Vec::with_capacity(4 + keys.len() * KEY_ENTRY));
    let mut w = Writer::new(&mut plain);
    w.u32(u32::try_from(keys.len()).map_err(|_| Error::invalid("shipment", "too many keys"))?);
    for (engine, collection, seq, shipped) in &keys {
        w.u16(engine.0);
        w.u32(*collection);
        w.u64(*seq);
        w.bytes(&shipped.account);
        w.bytes(&shipped.key[..]);
    }
    Ok(plain)
}

/// A read replica: a database that follows another's log and serves reads.
///
/// Open one with [`open_replica`] on a directory restored from a backup of
/// the primary ([`restore`](crate::restore) with
/// [`RestorePoint::Latest`](crate::RestorePoint::Latest)), under the
/// primary's key source. Then pass it what [`Database::ship`] writes:
///
/// ```no_run
/// # fn main() -> nex_db::Result<()> {
/// use nex_db::RestorePoint;
///
/// // On the primary: a backup to seed the replica.
/// let primary = nex_db::open("data/site")?;
/// primary.backup("backups/site")?;
///
/// // On the replica's machine: restore it once, then follow.
/// nex_db::restore("backups/site", "data/replica", RestorePoint::Latest)?;
/// let replica = nex_db::open_replica("data/replica")?;
///
/// // Each round: the replica's position goes to the primary, the shipment
/// // comes back (here through a buffer; in practice a socket or a pipe).
/// let mut shipment = Vec::new();
/// primary.ship(replica.position(), &mut shipment)?;
/// let at = replica.receive(&mut shipment.as_slice())?;
/// assert_eq!(at, primary.position());
/// # Ok(())
/// # }
/// ```
///
/// Its reads are the database's: `auth`,
/// `content`, [`read`](Replica::read), and
/// [`feed`](Replica::feed). Every write fails with
/// [`Error::ReadOnlyReplica`]. A replica's directory is a complete
/// database: to promote it after losing the primary, drop the replica and
/// open the directory with [`open`](crate::open).
pub struct Replica {
    db: Database,
    /// The last record held: its sequence number and hash. Taken while
    /// receiving, so one shipment applies at a time.
    last: Mutex<(Seq, [u8; 32])>,
}

impl std::fmt::Debug for Replica {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Replica")
            .field("dir", &self.db.path())
            .field("position", &self.db.position())
            .finish_non_exhaustive()
    }
}

impl Replica {
    /// Tests only: the database the replica applies to.
    #[cfg(all(test, feature = "auth", feature = "content"))]
    pub(crate) fn database(&self) -> &Database {
        &self.db
    }

    pub(crate) fn new(db: Database) -> Result<Replica> {
        let _ = keys_of(&db)?;
        let (seq, record) = db.core().last_record()?.ok_or(Error::invalid(
            "replica",
            "start from a restored backup of the primary",
        ))?;
        Ok(Replica {
            db,
            last: Mutex::new((seq, hash(&record))),
        })
    }

    /// Commit the records of one shipment from `from`, and return the
    /// position reached. Records the replica already holds are skipped, so
    /// receiving a shipment twice is harmless. A shipment cut short commits
    /// the records that arrived whole.
    ///
    /// # Errors
    ///
    /// - [`Error::Invalid`] when the shipment does not continue this
    ///   replica: it is from another database (or under another key),
    ///   continues from another position, or does not start where this
    ///   replica's history does.
    /// - [`Error::Unreadable`] when a frame fails its seal or does not decode.
    /// - [`Error::KeyUnavailable`] when the primary was re-keyed and this
    ///   replica was not: since 0.9.59 at the shipment's first frame, sealed
    ///   under the shipment key the primary's re-key took, before anything
    ///   of it is written; from a primary of an earlier version at the first
    ///   commit under keys this replica does not hold, with the commits
    ///   before it held. `rekey` the replica with the same key and receive
    ///   again.
    /// - [`Error::Storage`] when reading `from`, or writing the replica's
    ///   log, fails.
    pub fn receive(&self, from: &mut impl Read) -> Result<Position> {
        // The keys are read with the lock held, which a re-key holds too.
        let mut last = self.last.lock().unwrap_or_else(PoisonError::into_inner);
        let received = self.receive_held(&mut last, from);
        // Storage events are told with the lock let go: an observer may
        // call back into the replica, receive or re-key included.
        drop(last);
        self.db.after_receive();
        received
    }

    fn receive_held(&self, last: &mut (Seq, [u8; 32]), from: &mut impl Read) -> Result<Position> {
        let keys = keys_of(&self.db)?;
        let mut frames = Frames::open(from, &keys.current, keys.next.as_deref())?;
        let (after, first, count) = frames.head()?;
        if after != last.0 {
            return Err(Error::invalid(
                "shipment",
                "it continues from another position than this replica's",
            ));
        }
        if first != last.1 {
            return Err(Error::invalid(
                "shipment",
                "its history differs from this replica's: another database",
            ));
        }
        if frames.version != VERSION_NO_KEYS {
            let keys = frames.keys()?;
            self.take_keys(last.0, keys)?;
        }
        let mut batch: Vec<Arc<[u8]>> = Vec::new();
        let mut bytes = 0;
        let mut taken = 0u32;
        while taken < count {
            let Some(record) = frames.next()? else {
                break;
            };
            taken += 1;
            bytes += record.len();
            batch.push(Arc::from(record.as_slice()));
            if bytes >= SHIPMENT_BYTES / 4 {
                self.commit(last, std::mem::take(&mut batch))?;
                bytes = 0;
            }
        }
        self.commit(last, batch)?;
        // The primary was re-keyed with this replica's root key, by a
        // version that takes a new shipment key at a re-key: the previous
        // one opens no shipment here from now on.
        if frames.took_next {
            self.db.take_next_ship_key()?;
        }
        Ok(Position(last.0))
    }

    /// Keep the keys of a shipment's frame 1, before its records apply:
    /// only those of commits after `held`, so a key never comes back for an
    /// account whose erasure this replica has applied.
    fn take_keys(&self, held: Seq, keys: Vec<(EngineId, u32, Seq, ShippedKey)>) -> Result<()> {
        let mut by_engine: HashMap<(EngineId, u32), Vec<ShippedKey>> = HashMap::new();
        for (engine, collection, seq, shipped) in keys {
            if seq > held {
                by_engine
                    .entry((engine, collection))
                    .or_default()
                    .push(shipped);
            }
        }
        let registry = self.db.registry();
        for ((engine, collection), taken) in by_engine {
            registry
                .get(engine, collection)
                .ok_or_else(|| engine.missing())?
                .take_keys(&taken)?;
        }
        Ok(())
    }

    fn commit(&self, last: &mut (Seq, [u8; 32]), batch: Vec<Arc<[u8]>>) -> Result<()> {
        let Some(tail) = batch.last().map(|r| hash(r)) else {
            return Ok(());
        };
        match self.db.receive(batch) {
            Ok(seq) => {
                *last = (seq, tail);
                Ok(())
            }
            Err(err) => {
                // Some records may have committed before the failure: take
                // the last one from the log again.
                if let Ok(Some((seq, record))) = self.db.core().last_record() {
                    *last = (seq, hash(&record));
                }
                Err(err)
            }
        }
    }

    /// The position of the last commit the replica holds: what to ship
    /// after next.
    #[must_use]
    pub fn position(&self) -> Position {
        self.db.position()
    }

    /// Auth reads, as on the primary. Writes fail with
    /// [`Error::ReadOnlyReplica`].
    #[cfg(feature = "auth")]
    #[cfg_attr(docsrs, doc(cfg(feature = "auth")))]
    #[must_use]
    pub fn auth(&self) -> crate::Auth<'_> {
        self.db.auth()
    }

    /// Content reads, as on the primary. Writes fail with
    /// [`Error::ReadOnlyReplica`].
    #[cfg(feature = "content")]
    #[cfg_attr(docsrs, doc(cfg(feature = "content")))]
    #[must_use]
    pub fn content(&self) -> crate::Content<'_> {
        self.db.content()
    }

    /// Read several things at one snapshot. See [`Database::read`].
    ///
    /// # Errors
    ///
    /// As [`Database::read`].
    pub fn read<T, F>(&self, f: F) -> Result<T>
    where
        F: FnOnce(&crate::Read<'_>) -> Result<T>,
    {
        self.db.read(f)
    }

    /// The changes committed after `from`, as on the primary (the replica's
    /// own commits are the primary's). See [`Database::feed`].
    ///
    /// # Errors
    ///
    /// As [`Database::feed`].
    pub fn feed(&self, from: Position) -> Result<Feed<'_>> {
        self.db.feed(from)
    }

    /// Whether the replica can follow: [`Health::ReadOnly`] after a failed
    /// write to its own log.
    #[must_use]
    pub fn health(&self) -> Health {
        self.db.health()
    }

    /// The replica's directory.
    #[must_use]
    pub fn path(&self) -> &Path {
        self.db.path()
    }

    /// Re-key the replica, as [`Database::rekey`] does a database. Give it
    /// the key the primary was (or will be) re-keyed with, so both derive
    /// the same keys; re-key a replica before its primary and it never
    /// stops. A replica that refused a shipment with
    /// [`Error::KeyUnavailable`] receives it again once re-keyed. A
    /// [`receive`](Self::receive) on another thread waits for the re-key,
    /// and a re-key for the shipment being received, up to 5 seconds: a
    /// shipment is opened, and the next shipment key taken, under one root
    /// key.
    ///
    /// # Errors
    ///
    /// As [`Database::rekey`], and, since 0.9.59, [`Error::Busy`] when a
    /// receive on another thread has not ended within 5 seconds (its
    /// sender stalled, say); nothing has changed then. Retry once the
    /// receive has ended, or give `receive` a reader with a time limit.
    #[cfg(feature = "auth")]
    #[cfg_attr(docsrs, doc(cfg(feature = "auth")))]
    pub fn rekey(&self, keys: crate::Keys) -> Result<()> {
        // Held as `receive` holds it, which takes it before any lock of
        // the database: no shipment is open while the keys change.
        let receiving = self.receiving(REKEY_WAIT)?;
        let untold = self.db.rekey_untold(keys);
        // Observers are told with the lock let go: one may call back into
        // the replica, receive or re-key included.
        drop(receiving);
        self.db.tell_rekeyed(untold)
    }

    /// The receive lock, waited for at most `wait`: a receive holds it
    /// while it reads its shipment, which a stalled sender can keep from
    /// ending.
    #[cfg(feature = "auth")]
    fn receiving(
        &self,
        wait: std::time::Duration,
    ) -> Result<std::sync::MutexGuard<'_, (Seq, [u8; 32])>> {
        let until = std::time::Instant::now() + wait;
        let mut pause = std::time::Duration::from_millis(1);
        loop {
            match self.last.try_lock() {
                Ok(held) => return Ok(held),
                Err(std::sync::TryLockError::Poisoned(held)) => return Ok(held.into_inner()),
                Err(std::sync::TryLockError::WouldBlock) => {}
            }
            let now = std::time::Instant::now();
            if now >= until {
                return Err(Error::Busy {
                    what: "the replica's receive slot (a receive is under way)",
                });
            }
            std::thread::sleep(pause.min(until - now));
            pause = (pause * 2).min(std::time::Duration::from_millis(50));
        }
    }

    /// Where the replica's keys stand. See [`Database::key_status`]. A
    /// replica keeps the previous keys until it has received a commit under
    /// the new ones after the last under them.
    #[cfg(feature = "auth")]
    #[cfg_attr(docsrs, doc(cfg(feature = "auth")))]
    #[must_use]
    pub fn key_status(&self) -> Option<crate::KeyStatus> {
        self.db.key_status()
    }
}

/// The frames of one shipment, opened one at a time.
struct Frames<'a, R: Read + ?Sized> {
    from: &'a mut R,
    key: &'a [u8; 32],
    /// The other key frame 0 may be sealed under (see `Root::ship_keys`),
    /// and whether it was: then it opens every later frame.
    next: Option<&'a [u8; 32]>,
    took_next: bool,
    preamble: [u8; PREAMBLE],
    version: u16,
    index: u64,
}

impl<'a, R: Read + ?Sized> Frames<'a, R> {
    /// Read and check the preamble.
    fn open(from: &'a mut R, key: &'a [u8; 32], next: Option<&'a [u8; 32]>) -> Result<Self> {
        let mut preamble = [0u8; PREAMBLE];
        if read_full(from, &mut preamble)? < PREAMBLE {
            return Err(Error::invalid("shipment", "too short"));
        }
        let version = u16::from_le_bytes([preamble[8], preamble[9]]);
        if &preamble[..8] != MAGIC || !(VERSION_NO_KEYS..=VERSION_REKEYED).contains(&version) {
            return Err(Error::invalid("shipment", "not a shipment of this version"));
        }
        Ok(Frames {
            from,
            key,
            next,
            took_next: false,
            preamble,
            version,
            index: 0,
        })
    }

    /// The next frame's plaintext; `None` at the end of the input, or where
    /// it was cut inside a frame (what came before was whole).
    fn next(&mut self) -> Result<Option<Zeroizing<Vec<u8>>>> {
        let mut len = [0u8; 4];
        if read_full(self.from, &mut len)? < 4 {
            return Ok(None);
        }
        let len = u32::from_le_bytes(len) as usize;
        if !(SEAL..=MAX_RECORD + SEAL).contains(&len) {
            return Err(Error::corrupt(HEAD, self.index));
        }
        // Grown as the bytes arrive: a length that claims more than the
        // input holds allocates no more than the input.
        let mut sealed = Vec::with_capacity(len.min(64 * 1024));
        let _ = (&mut *self.from)
            .take(len as u64)
            .read_to_end(&mut sealed)
            .map_err(io("reading a shipment"))?;
        if sealed.len() < len {
            return Ok(None);
        }
        let index = self.index;
        let aad = aad(&self.preamble, index);
        let cipher = Crypt::xchacha20_poly1305();
        let mut plain = cipher.decrypt_with_aad(&self.key[..], &sealed, &aad);
        if let (Err(_), 0, Some(next)) = (&plain, index, self.next) {
            plain = cipher.decrypt_with_aad(&next[..], &sealed, &aad);
            if plain.is_ok() {
                self.key = next;
                self.took_next = true;
            }
        }
        let plain = plain.map_err(|_| {
            if index == 0 && self.version == VERSION_REKEYED {
                Error::KeyUnavailable
            } else if index == 0 {
                Error::invalid("shipment", "sealed under another key: another database")
            } else {
                Error::corrupt(HEAD, index)
            }
        })?;
        self.index += 1;
        Ok(Some(Zeroizing::new(plain)))
    }

    /// Frame 0: the position the shipment continues from, the hash of the
    /// record there, and how many records follow.
    fn head(&mut self) -> Result<(Seq, [u8; 32], u32)> {
        let head = self.next()?.ok_or(Error::corrupt(HEAD, 0))?;
        let mut r = Reader::new(&head[..], HEAD, 0);
        let after = r.u64()?;
        let first: [u8; 32] = r.fixed()?;
        let count = r.u32()?;
        r.finish()?;
        Ok((after, first, count))
    }

    /// Frame 1 of a version 2 shipment: the keys its records need.
    fn keys(&mut self) -> Result<Vec<(EngineId, u32, Seq, ShippedKey)>> {
        let plain = self.next()?.ok_or(Error::corrupt(HEAD, 1))?;
        let mut r = Reader::new(&plain[..], HEAD, 1);
        let count = r.u32()? as usize;
        if count > plain.len() / KEY_ENTRY {
            return Err(Error::corrupt(HEAD, 1));
        }
        let mut keys = Vec::with_capacity(count);
        for _ in 0..count {
            let engine = EngineId(r.u16()?);
            let collection = r.u32()?;
            let seq = r.u64()?;
            let account = r.fixed()?;
            let key = Zeroizing::new(r.fixed()?);
            keys.push((engine, collection, seq, ShippedKey { account, key }));
        }
        r.finish()?;
        Ok(keys)
    }
}

/// The shipment reader, for fuzzing and tests: arbitrary bytes under a
/// fixed key. Errors are expected; a panic, a hang, or an allocation the
/// input did not justify is a bug.
#[cfg(any(fuzzing, test))]
pub(crate) fn fuzz(data: &[u8]) {
    let key = [7u8; 32];
    let mut input = data;
    let Ok(mut frames) = Frames::open(&mut input, &key, None) else {
        return;
    };
    if frames.head().is_err() {
        return;
    }
    if frames.version != VERSION_NO_KEYS && frames.keys().is_err() {
        return;
    }
    while let Ok(Some(_)) = frames.next() {}
}

/// Read into `buf` until it is full or the input ends; how many bytes came.
fn read_full(from: &mut (impl Read + ?Sized), buf: &mut [u8]) -> Result<usize> {
    let mut got = 0;
    while got < buf.len() {
        match from.read(&mut buf[got..]) {
            Ok(0) => break,
            Ok(n) => got += n,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
            Err(e) => return Err(Error::storage("reading a shipment", e)),
        }
    }
    Ok(got)
}

/// Open the read replica in `path`, under the default key source. See
/// [`Replica`] and [`Builder::open_replica`](crate::Builder::open_replica).
///
/// # Errors
///
/// - [`Error::Invalid`] when `path` holds no database (a replica starts
///   from a restored backup of its primary), or one with revocations still
///   to apply again from a restore to an earlier point.
/// - As [`open`](crate::open).
pub fn open_replica(path: impl AsRef<Path>) -> Result<Replica> {
    Database::builder(path).open_replica()
}
