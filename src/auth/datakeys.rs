//! Per-account data keys, in a file of fixed slots beside the account store.
//!
//! Each account gets a random key that seals its private records (the
//! account record with its password hash, its TOTP secret, its recovery
//! codes). The key never travels in the commit log: it is written to its
//! slot and synced while the commit that first uses it is staged, so the
//! log and the account store hold those records only as ciphertext under
//! it. Erasing the account overwrites its slot with zeros and syncs: every
//! copy of its records, in the log or a store file, can no longer be read.
//!
//! The file is a header and 96-byte slots:
//!
//! ```text
//! header   "NXDBKEYS" [8], format u16 (1 or 2), slot size u16 (96),
//!          format 1: [4] zero; format 2: key generation u32
//! slot     account [16], created ms u64, nonce [24], key [32], tag [16]
//! ```
//!
//! An all-zero slot is free. The key is sealed with XChaCha20-Poly1305
//! under the auth file key, with the account id as associated data, so a
//! slot copied to another account fails to open. Every slot is sealed under
//! the file key of the header's generation (0 for format 1); a re-key
//! writes the whole file again under the new one.

use std::{
    collections::{HashMap, HashSet},
    fs::{File, OpenOptions},
    io::{Read, Seek, SeekFrom, Write},
    path::{Path, PathBuf},
    sync::{Mutex, PoisonError},
};

use crypt_io::{Crypt, Zeroizing};

use crate::{
    core::fs,
    error::{Error, Result},
    ids::AccountId,
};

const MAGIC: &[u8; 8] = b"NXDBKEYS";
const FORMAT: u16 = 1;
/// The header names the key generation (0.9.15).
const FORMAT_GENERATION: u16 = 2;
const HEADER: usize = 16;
const SLOT: usize = 96;
/// The sealed key in a slot: nonce, key, and tag.
const SEALED: usize = 72;
/// Unsealed keys kept in memory; the cache is emptied when it fills.
const CACHE: usize = 65_536;

/// The file keys the slots may be sealed under: the current generation's,
/// and the previous one's during a re-key.
#[derive(Clone)]
pub(crate) struct SlotKeys {
    pub(crate) generation: u32,
    pub(crate) current: Zeroizing<[u8; 32]>,
    pub(crate) retiring: Option<(u32, Zeroizing<[u8; 32]>)>,
}

impl SlotKeys {
    fn of(&self, generation: u32) -> Result<&[u8; 32]> {
        if generation == self.generation {
            return Ok(&self.current);
        }
        match &self.retiring {
            Some((g, key)) if *g == generation => Ok(key),
            _ => Err(Error::KeyUnavailable),
        }
    }
}

/// The data key file of one realm.
pub(crate) struct DataKeys {
    path: PathBuf,
    keys: std::sync::RwLock<SlotKeys>,
    inner: Mutex<Inner>,
    /// One pass that seals the file again at a time.
    resealing: Mutex<()>,
}

impl std::fmt::Debug for DataKeys {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DataKeys")
            .field("path", &self.path)
            .finish_non_exhaustive()
    }
}

struct Inner {
    /// The open file; `None` from just before a reseal replaces it until
    /// it is opened again.
    file: Option<File>,
    /// The generation of the file key the slots are sealed under.
    generation: u32,
    /// Each account's slot and the time its key was made.
    slots: HashMap<AccountId, (u32, u64)>,
    /// Free slots, below `count`.
    free: Vec<u32>,
    /// Slots in the file.
    count: u32,
    cache: HashMap<AccountId, Zeroizing<[u8; 32]>>,
    /// Keys made by this process, and when, until a checkpoint finds their
    /// accounts (or drops the keys of commits that never landed).
    pending: HashMap<AccountId, u64>,
    /// Accounts whose creating work is still staged or committing, with
    /// how many such works: their keys are never settled meanwhile.
    holds: HashMap<AccountId, u32>,
    /// While the file is sealed again: the slots written since its bytes
    /// were read, sealed again under the lock before the new file replaces
    /// it.
    changed: Option<HashSet<u32>>,
}

fn io(what: &'static str) -> impl Fn(std::io::Error) -> Error {
    move |e| Error::storage(what, e)
}

/// Open the data key file at `path` for reading and writing; it must exist.
fn open_file(path: &Path) -> Result<File> {
    OpenOptions::new()
        .read(true)
        .write(true)
        .open(path)
        .map_err(io("opening the data key file"))
}

impl Inner {
    /// The data key file, opened again when a reseal closed it and could
    /// not open it again.
    fn file(&mut self, path: &Path) -> Result<&mut File> {
        let file = match self.file.take() {
            Some(file) => file,
            None => open_file(path)?,
        };
        Ok(self.file.insert(file))
    }
}

/// Replace `path` with `next`. Some file systems (exFAT and FAT among
/// them) refuse to rename over a file that is open, so the caller closes
/// its handle first; `held` says whether it still holds one, and tests
/// refuse the rename then, as those file systems do.
fn replace(next: &Path, path: &Path, held: bool) -> std::io::Result<()> {
    #[cfg(test)]
    if (held && tests::REFUSE_OVER_OPEN.with(std::cell::Cell::get))
        || tests::REFUSE_ANY.with(std::cell::Cell::get)
    {
        return Err(std::io::Error::from(std::io::ErrorKind::PermissionDenied));
    }
    #[cfg(not(test))]
    let _ = held;
    std::fs::rename(next, path)
}

/// `slot` sealed under `old` again under `new`; a free slot stays zeros.
fn reseal_slot(slot: &[u8], old: &[u8; 32], new: &[u8; 32]) -> Result<[u8; SLOT]> {
    let mut out = [0u8; SLOT];
    if slot.iter().all(|b| *b == 0) {
        return Ok(out);
    }
    let corrupt = || Error::corrupt("a data key", 0);
    let account = &slot[..16];
    let plain = Zeroizing::new(
        Crypt::xchacha20_poly1305()
            .decrypt_with_aad(&old[..], &slot[24..24 + SEALED], account)
            .map_err(|_| corrupt())?,
    );
    let sealed = Crypt::xchacha20_poly1305()
        .encrypt_with_aad(&new[..], &plain, account)
        .map_err(|e| Error::storage("sealing a data key", e))?;
    if sealed.len() != SEALED {
        return Err(corrupt());
    }
    out[..24].copy_from_slice(&slot[..24]);
    out[24..].copy_from_slice(&sealed);
    Ok(out)
}

/// The file header for slots sealed under the file key of `generation`.
fn header(generation: u32) -> [u8; HEADER] {
    let mut header = [0u8; HEADER];
    header[..8].copy_from_slice(MAGIC);
    let format = if generation == 0 {
        FORMAT
    } else {
        FORMAT_GENERATION
    };
    header[8..10].copy_from_slice(&format.to_le_bytes());
    header[10..12].copy_from_slice(&(SLOT as u16).to_le_bytes());
    header[12..].copy_from_slice(&generation.to_le_bytes());
    header
}

impl DataKeys {
    /// Open the file at `path`, creating it when there is none.
    pub(crate) fn open(path: &Path, keys: SlotKeys) -> Result<DataKeys> {
        // A reseal syncs the new file before it replaces this one, and
        // where a rename over a file is not one step (FAT and exFAT), a
        // crash can leave the new file alone: it is whole, so take it.
        let next = path.with_extension("next");
        if !path.exists() && next.exists() {
            std::fs::rename(&next, path).map_err(io("replacing the data key file"))?;
            if let Some(dir) = path.parent() {
                fs::sync_names(dir)?;
            }
        }
        let fresh = !path.exists();
        let mut file = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .open(path)
            .map_err(io("opening the data key file"))?;
        if fresh {
            file.write_all(&header(keys.generation))
                .and_then(|()| file.sync_all())
                .map_err(io("writing the data key file"))?;
            if let Some(dir) = path.parent() {
                fs::sync_names(dir)?;
            }
        }
        let mut bytes = Vec::new();
        let _ = file
            .seek(SeekFrom::Start(0))
            .and_then(|_| file.read_to_end(&mut bytes))
            .map_err(io("reading the data key file"))?;
        let corrupt = || Error::corrupt("the data key file", 0);
        let header = bytes.get(..HEADER).ok_or_else(corrupt)?;
        if &header[..8] != MAGIC || header[10..12] != (SLOT as u16).to_le_bytes() {
            return Err(corrupt());
        }
        let generation = match u16::from_le_bytes([header[8], header[9]]) {
            FORMAT => 0,
            FORMAT_GENERATION => {
                u32::from_le_bytes(header[12..16].try_into().map_err(|_| corrupt())?)
            }
            _ => return Err(corrupt()),
        };
        // A slot cut short by a crash while the file grew never held a key
        // a commit used: the sync came first.
        let body = &bytes[HEADER..];
        let count = u32::try_from(body.len() / SLOT).map_err(|_| corrupt())?;
        let mut slots = HashMap::new();
        let mut free = Vec::new();
        for (n, slot) in body.chunks_exact(SLOT).enumerate() {
            let n = n as u32;
            if slot.iter().all(|b| *b == 0) {
                free.push(n);
                continue;
            }
            let account = AccountId::from_bytes(slot[..16].try_into().map_err(|_| corrupt())?);
            let created = u64::from_le_bytes(slot[16..24].try_into().map_err(|_| corrupt())?);
            if slots.insert(account, (n, created)).is_some() {
                return Err(corrupt());
            }
        }
        free.reverse();
        Ok(DataKeys {
            path: path.to_path_buf(),
            keys: std::sync::RwLock::new(keys),
            inner: Mutex::new(Inner {
                file: Some(file),
                generation,
                slots,
                free,
                count,
                cache: HashMap::new(),
                pending: HashMap::new(),
                holds: HashMap::new(),
                changed: None,
            }),
            resealing: Mutex::new(()),
        })
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, Inner> {
        self.inner.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn keys(&self) -> std::sync::RwLockReadGuard<'_, SlotKeys> {
        self.keys.read().unwrap_or_else(PoisonError::into_inner)
    }

    /// Take the file keys of a re-key (or of the end of one).
    pub(crate) fn set_keys(&self, keys: SlotKeys) {
        *self.keys.write().unwrap_or_else(PoisonError::into_inner) = keys;
    }

    /// The generation of the file key the slots are sealed under.
    pub(crate) fn generation(&self) -> u32 {
        self.lock().generation
    }

    /// Write the file again with every slot sealed under the current file
    /// key, when it is under another: to a new file, synced, then renamed
    /// over this one, so a crash leaves one or the other whole. The slots
    /// are sealed again without the lock, so keys are read and made
    /// meanwhile; the lock is taken again only to seal the slots written
    /// since, and to replace the file.
    pub(crate) fn reseal(&self) -> Result<()> {
        let _one = self
            .resealing
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let keys = self.keys().clone();
        let (bytes, from) = {
            let mut inner = self.lock();
            if inner.generation == keys.generation {
                return Ok(());
            }
            let mut bytes = Vec::new();
            let file = inner.file(&self.path)?;
            let _ = file
                .seek(SeekFrom::Start(0))
                .and_then(|_| file.read_to_end(&mut bytes))
                .map_err(io("reading the data key file"))?;
            inner.changed = Some(HashSet::new());
            (Zeroizing::new(bytes), inner.generation)
        };
        let next = self.path.with_extension("next");
        let done = self.reseal_into(&keys, from, &bytes, &next);
        if done.is_err() {
            self.lock().changed = None;
            // Never the only copy: where a failed rename removed this file
            // first, the next open takes the new one.
            if self.path.exists() {
                let _ = std::fs::remove_file(&next);
            }
        }
        done
    }

    fn reseal_into(&self, keys: &SlotKeys, from: u32, bytes: &[u8], next: &Path) -> Result<()> {
        let old = keys.of(from)?;
        let body = bytes
            .get(HEADER..)
            .ok_or_else(|| Error::corrupt("the data key file", 0))?;
        let mut out = Zeroizing::new(Vec::with_capacity(bytes.len()));
        out.extend_from_slice(&header(keys.generation));
        for slot in body.chunks_exact(SLOT) {
            out.extend_from_slice(&reseal_slot(slot, old, &keys.current)?);
        }
        let write = |file: &mut File, at: u64, data: &[u8]| {
            file.seek(SeekFrom::Start(at))
                .and_then(|_| file.write_all(data))
        };
        // A copy an earlier reseal left (the file itself is there, or this
        // would not run), then a new file that follows no link.
        match std::fs::remove_file(next) {
            Err(e) if e.kind() != std::io::ErrorKind::NotFound => {
                return Err(Error::storage("writing the data key file", e));
            }
            _ => {}
        }
        let mut file = OpenOptions::new()
            .read(true)
            .write(true)
            .create_new(true)
            .open(next)
            .map_err(io("writing the data key file"))?;
        write(&mut file, 0, &out)
            .and_then(|()| file.sync_all())
            .map_err(io("writing the data key file"))?;
        drop(out);
        crash_point!();
        let mut inner = self.lock();
        let changed = inner.changed.take().unwrap_or_default();
        for n in changed {
            let at = (HEADER + n as usize * SLOT) as u64;
            let mut slot = [0u8; SLOT];
            let current = inner.file(&self.path)?;
            current
                .seek(SeekFrom::Start(at))
                .and_then(|_| current.read_exact(&mut slot))
                .map_err(io("reading the data key file"))?;
            write(&mut file, at, &reseal_slot(&slot, old, &keys.current)?)
                .map_err(io("writing the data key file"))?;
        }
        file.sync_all().map_err(io("writing the data key file"))?;
        drop(file);
        // Closed before the rename, which some file systems refuse over an
        // open file. Calls that need it meanwhile wait for the lock.
        drop(inner.file.take());
        replace(next, &self.path, inner.file.is_some())
            .map_err(io("replacing the data key file"))?;
        // The file at the path is the new one from here, whatever fails.
        inner.generation = keys.generation;
        if let Some(dir) = self.path.parent() {
            fs::sync_names(dir)?;
        }
        crash_point!();
        inner.file = Some(open_file(&self.path)?);
        Ok(())
    }

    /// Open every slot under the file key it is sealed under, and fail
    /// with [`Error::Corrupt`] (at the slot's number) at the first that
    /// does not open: a re-key checks this before it switches the key
    /// ring, since a slot it cannot seal again after the switch would stop
    /// every later checkpoint. Cost: one read of the file and one AEAD
    /// open per account (an estimated 1 to 2 s at 1,000,000 accounts,
    /// once per re-key).
    pub(crate) fn check(&self) -> Result<()> {
        let mut inner = self.lock();
        let mut bytes = Vec::new();
        let file = inner.file(&self.path)?;
        let _ = file
            .seek(SeekFrom::Start(0))
            .and_then(|_| file.read_to_end(&mut bytes))
            .map_err(io("reading the data key file"))?;
        let bytes = Zeroizing::new(bytes);
        let keys = self.keys();
        let key = keys.of(inner.generation)?;
        let body = bytes
            .get(HEADER..)
            .ok_or_else(|| Error::corrupt("the data key file", 0))?;
        for (n, slot) in body.chunks_exact(SLOT).enumerate() {
            if slot.iter().all(|b| *b == 0) {
                continue;
            }
            let opened = Crypt::xchacha20_poly1305()
                .decrypt_with_aad(&key[..], &slot[24..24 + SEALED], &slot[..16])
                .map(Zeroizing::new);
            if opened.is_err() {
                return Err(Error::corrupt(
                    "a slot of the data key file (damaged: keep the database running, do not re-key, and do not replace the file; see docs/RECOVERY.md)",
                    n as u64,
                ));
            }
        }
        Ok(())
    }

    /// The key of `account`, or `None` when it has none (an account from
    /// before 0.5, or one erased).
    pub(crate) fn get(&self, account: AccountId) -> Result<Option<Zeroizing<[u8; 32]>>> {
        let mut inner = self.lock();
        if let Some(key) = inner.cache.get(&account) {
            return Ok(Some(key.clone()));
        }
        let Some(&(n, _)) = inner.slots.get(&account) else {
            return Ok(None);
        };
        let mut slot = [0u8; SLOT];
        let at = (HEADER + n as usize * SLOT) as u64;
        let file = inner.file(&self.path)?;
        file.seek(SeekFrom::Start(at))
            .and_then(|_| file.read_exact(&mut slot))
            .map_err(io("reading a data key"))?;
        let corrupt = || Error::corrupt("a data key", 0);
        if slot[..16] != account.as_bytes()[..] {
            return Err(corrupt());
        }
        let plain = Crypt::xchacha20_poly1305()
            .decrypt_with_aad(
                &self.keys().of(inner.generation)?[..],
                &slot[24..24 + SEALED],
                account.as_bytes(),
            )
            .map(Zeroizing::new)
            .map_err(|_| corrupt())?;
        let key: [u8; 32] = plain[..].try_into().map_err(|_| corrupt())?;
        let key = Zeroizing::new(key);
        if inner.cache.len() >= CACHE {
            inner.cache.clear();
        }
        let _ = inner.cache.insert(account, key.clone());
        Ok(Some(key))
    }

    /// The key of `account`, made now (written and synced) when it has
    /// none.
    pub(crate) fn get_or_make(
        &self,
        account: AccountId,
        now_ms: u64,
    ) -> Result<Zeroizing<[u8; 32]>> {
        if let Some(key) = self.get(account)? {
            return Ok(key);
        }
        let key =
            crypt_io::generate_key().map_err(|e| Error::storage("drawing random bytes", e))?;
        let key: Zeroizing<[u8; 32]> = Zeroizing::new(
            key[..]
                .try_into()
                .map_err(|_| Error::invalid("data key", "not 32 bytes"))?,
        );
        let mut inner = self.lock();
        // Made meanwhile by another commit of the same account.
        if inner.slots.contains_key(&account) {
            drop(inner);
            return self
                .get(account)?
                .ok_or_else(|| Error::corrupt("a data key", 0));
        }
        self.write_slot(&mut inner, account, &key, now_ms)?;
        let _ = inner.pending.insert(account, now_ms);
        Ok(key)
    }

    /// Keep `key` as the key of `account`, written and synced, as a replica
    /// does with a key its primary made. A key already held is kept as it
    /// is. Not tracked as made by this process: an account whose records
    /// have not arrived yet keeps its key, and the commit that erases it
    /// destroys the key.
    pub(crate) fn put(
        &self,
        account: AccountId,
        key: &Zeroizing<[u8; 32]>,
        now_ms: u64,
    ) -> Result<()> {
        let mut inner = self.lock();
        if inner.slots.contains_key(&account) {
            return Ok(());
        }
        self.write_slot(&mut inner, account, key, now_ms)
    }

    /// Seal `key` into a free slot (or a new one) for `account`, which has
    /// none, and sync it.
    fn write_slot(
        &self,
        inner: &mut Inner,
        account: AccountId,
        key: &Zeroizing<[u8; 32]>,
        now_ms: u64,
    ) -> Result<()> {
        let sealed = Crypt::xchacha20_poly1305()
            .encrypt_with_aad(
                &self.keys().of(inner.generation)?[..],
                &key[..],
                account.as_bytes(),
            )
            .map_err(|e| Error::storage("sealing a data key", e))?;
        if sealed.len() != SEALED {
            return Err(Error::corrupt("a sealed data key", 0));
        }
        let mut slot = [0u8; SLOT];
        slot[..16].copy_from_slice(account.as_bytes());
        slot[16..24].copy_from_slice(&now_ms.to_le_bytes());
        slot[24..24 + SEALED].copy_from_slice(&sealed);
        let (n, grows) = match inner.free.pop() {
            Some(n) => (n, false),
            None => (inner.count, true),
        };
        let at = (HEADER + n as usize * SLOT) as u64;
        let written = match inner.file(&self.path) {
            Ok(file) => file
                .seek(SeekFrom::Start(at))
                .and_then(|_| file.write_all(&slot))
                .and_then(|()| {
                    if grows {
                        file.sync_all()
                    } else {
                        file.sync_data()
                    }
                })
                .map_err(io("writing a data key")),
            Err(e) => Err(e),
        };
        if let Err(e) = written {
            if !grows {
                inner.free.push(n);
            }
            return Err(e);
        }
        if grows {
            inner.count += 1;
        }
        if let Some(changed) = inner.changed.as_mut() {
            let _ = changed.insert(n);
        }
        let _ = inner.slots.insert(account, (n, now_ms));
        if inner.cache.len() >= CACHE {
            inner.cache.clear();
        }
        let _ = inner.cache.insert(account, key.clone());
        Ok(())
    }

    /// Put back `account`'s slot from `from`, a copy of this file (from a
    /// backup), when the live slot is damaged (0.9.56). Refused, changing
    /// nothing, unless: the copy is under the same key generation; it has
    /// a slot for `account` that opens under the current file key with
    /// the account as associated data; the live slot of that number does
    /// not open (damaged), and no other live slot names `account`. The one
    /// slot is written, synced, and read back. Returns its number.
    pub(crate) fn repair_slot(&self, account: AccountId, from: &Path) -> Result<u32> {
        let refused = |why: &'static str| Error::invalid("data key slot", why);
        let copy =
            Zeroizing::new(std::fs::read(from).map_err(io("reading the copied data key file"))?);
        let mut inner = self.lock();
        let header = copy
            .get(..HEADER)
            .ok_or_else(|| refused("the copy is not a data key file"))?;
        if &header[..8] != MAGIC || header[10..12] != (SLOT as u16).to_le_bytes() {
            return Err(refused("the copy is not a data key file"));
        }
        let generation = match u16::from_le_bytes([header[8], header[9]]) {
            FORMAT => 0,
            FORMAT_GENERATION => {
                u32::from_le_bytes([header[12], header[13], header[14], header[15]])
            }
            _ => return Err(refused("the copy is not a data key file")),
        };
        if generation != inner.generation {
            return Err(refused(
                "the copy is under another key generation (taken before a re-key)",
            ));
        }
        let keys = self.keys();
        let key = keys.of(inner.generation)?;
        let opens = |slot: &[u8]| {
            slot[..16] == account.as_bytes()[..]
                && Crypt::xchacha20_poly1305()
                    .decrypt_with_aad(&key[..], &slot[24..24 + SEALED], account.as_bytes())
                    .map(Zeroizing::new)
                    .is_ok_and(|plain| plain.len() == 32)
        };
        let found = copy[HEADER..]
            .chunks_exact(SLOT)
            .enumerate()
            .find(|(_, slot)| slot[..16] == account.as_bytes()[..]);
        let Some((n, good)) = found else {
            return Err(refused("the copy holds no key for the account"));
        };
        if !opens(good) {
            return Err(refused("the copy's slot for the account does not open"));
        }
        let n = u32::try_from(n).map_err(|_| refused("the copy is not a data key file"))?;
        if let Some(&(live, _)) = inner.slots.get(&account) {
            if live != n {
                return Err(refused("the account's live slot has another number"));
            }
        }
        let at = (HEADER + n as usize * SLOT) as u64;
        let mut current = [0u8; SLOT];
        if n < inner.count {
            let file = inner.file(&self.path)?;
            file.seek(SeekFrom::Start(at))
                .and_then(|_| file.read_exact(&mut current))
                .map_err(io("reading a data key"))?;
        } else {
            return Err(refused("the live file has no slot of that number"));
        }
        if current.iter().all(|b| *b == 0) {
            return Err(refused("the live slot is free (erased, or never written)"));
        }
        if opens(&current) {
            return Err(refused("the live slot is not damaged"));
        }
        // A damaged account id may name another account: never one that
        // holds a slot of its own elsewhere.
        let named =
            AccountId::from_bytes(current[..16].try_into().map_err(|_| refused("damaged"))?);
        if named != account && inner.slots.get(&named).is_some_and(|&(m, _)| m != n) {
            return Err(refused("the live slot names another account's"));
        }
        let mut slot = [0u8; SLOT];
        slot.copy_from_slice(good);
        let file = inner.file(&self.path)?;
        file.seek(SeekFrom::Start(at))
            .and_then(|_| file.write_all(&slot))
            .and_then(|()| file.sync_data())
            .map_err(io("writing a data key"))?;
        let mut back = [0u8; SLOT];
        file.seek(SeekFrom::Start(at))
            .and_then(|_| file.read_exact(&mut back))
            .map_err(io("reading a data key"))?;
        if back != slot || !opens(&back) {
            return Err(Error::corrupt(
                "a data key slot (written back, it reads differently)",
                u64::from(n),
            ));
        }
        drop(keys);
        if named != account {
            let _ = inner.slots.remove(&named);
        }
        let created = u64::from_le_bytes(slot[16..24].try_into().map_err(|_| refused("damaged"))?);
        let _ = inner.slots.insert(account, (n, created));
        let _ = inner.cache.remove(&account);
        if let Some(changed) = inner.changed.as_mut() {
            let _ = changed.insert(n);
        }
        Ok(n)
    }

    /// The file's bytes for a backup, read under the lock so no slot is
    /// caught half written. With `old`, the backup's copy from an earlier
    /// backup, every slot that differs from it must be free or open under
    /// the file key with the account it names (all of them after a
    /// re-key): a slot damaged since is refused, so the backup keeps its
    /// whole copy, the one a repair takes it from (0.9.56). Cost: one
    /// compare of the two files and one AEAD open per changed slot (the
    /// accounts made since the last backup; every account once after a
    /// re-key, an estimated 1 to 2 s at 1,000,000).
    pub(crate) fn backup_bytes(&self, old: Option<&[u8]>) -> Result<Vec<u8>> {
        let mut inner = self.lock();
        let mut bytes = Vec::new();
        let file = inner.file(&self.path)?;
        let _ = file
            .seek(SeekFrom::Start(0))
            .and_then(|_| file.read_to_end(&mut bytes))
            .map_err(io("reading the data key file"))?;
        let Some(old) = old else {
            return Ok(bytes);
        };
        let keys = self.keys();
        let key = keys.of(inner.generation)?;
        let same_header = old.get(..HEADER) == bytes.get(..HEADER);
        let body = bytes
            .get(HEADER..)
            .ok_or_else(|| Error::corrupt("the data key file", 0))?;
        for (n, slot) in body.chunks_exact(SLOT).enumerate() {
            let at = HEADER + n * SLOT;
            if same_header && old.get(at..at + SLOT) == Some(slot) {
                continue;
            }
            if slot.iter().all(|b| *b == 0) {
                continue;
            }
            let opens = Crypt::xchacha20_poly1305()
                .decrypt_with_aad(&key[..], &slot[24..24 + SEALED], &slot[..16])
                .map(Zeroizing::new)
                .is_ok();
            if !opens {
                return Err(Error::corrupt(
                    "a slot of the data key file (damaged: this backup is not taken, so the backup directory keeps its whole copy; see docs/RECOVERY.md)",
                    n as u64,
                ));
            }
        }
        Ok(bytes)
    }

    /// Clear the slot of `account` whose account id is damaged: one that
    /// names another account (or none) but whose sealed key opens with
    /// `account`, which it was sealed with. For an erasure of an account
    /// whose key is lost. Cost: an AEAD open per slot not mapped to a
    /// live account (an estimated 1 to 2 s at 1,000,000, only then).
    pub(crate) fn clear_damaged(&self, account: AccountId) -> Result<()> {
        let mut inner = self.lock();
        if inner.slots.contains_key(&account) {
            return Ok(());
        }
        let mut bytes = Vec::new();
        let file = inner.file(&self.path)?;
        let _ = file
            .seek(SeekFrom::Start(0))
            .and_then(|_| file.read_to_end(&mut bytes))
            .map_err(io("reading the data key file"))?;
        let keys = self.keys();
        let key = keys.of(inner.generation)?;
        let found = bytes
            .get(HEADER..)
            .unwrap_or_default()
            .chunks_exact(SLOT)
            .position(|slot| {
                slot[..16] != account.as_bytes()[..]
                    && slot.iter().any(|b| *b != 0)
                    && Crypt::xchacha20_poly1305()
                        .decrypt_with_aad(&key[..], &slot[24..24 + SEALED], account.as_bytes())
                        .map(Zeroizing::new)
                        .is_ok()
            });
        drop(keys);
        let Some(n) = found else {
            return Ok(());
        };
        let n = u32::try_from(n).map_err(|_| Error::corrupt("the data key file", 0))?;
        let named = AccountId::from_bytes(
            bytes[HEADER + n as usize * SLOT..][..16]
                .try_into()
                .map_err(|_| Error::corrupt("the data key file", 0))?,
        );
        let at = (HEADER + n as usize * SLOT) as u64;
        let file = inner.file(&self.path)?;
        file.seek(SeekFrom::Start(at))
            .and_then(|_| file.write_all(&[0u8; SLOT]))
            .and_then(|()| file.sync_data())
            .map_err(io("destroying a data key"))?;
        if let Some(changed) = inner.changed.as_mut() {
            let _ = changed.insert(n);
        }
        if inner.slots.get(&named).is_some_and(|&(m, _)| m == n) {
            let _ = inner.slots.remove(&named);
        }
        inner.free.push(n);
        Ok(())
    }

    /// Destroy the key of `account`: its slot is overwritten with zeros and
    /// synced. Nothing to do when it has none.
    pub(crate) fn destroy(&self, account: AccountId) -> Result<()> {
        let mut inner = self.lock();
        let _ = inner.cache.remove(&account);
        let Some(&(n, _)) = inner.slots.get(&account) else {
            return Ok(());
        };
        let at = (HEADER + n as usize * SLOT) as u64;
        let file = inner.file(&self.path)?;
        file.seek(SeekFrom::Start(at))
            .and_then(|_| file.write_all(&[0u8; SLOT]))
            .and_then(|()| file.sync_data())
            .map_err(io("destroying a data key"))?;
        if let Some(changed) = inner.changed.as_mut() {
            let _ = changed.insert(n);
        }
        let _ = inner.slots.remove(&account);
        inner.free.push(n);
        Ok(())
    }

    /// Work that creates `account` is staged: its key is not settled until
    /// [`release`](Self::release).
    pub(crate) fn hold(&self, account: AccountId) {
        *self.lock().holds.entry(account).or_insert(0) += 1;
    }

    /// The work that held `account` applied or was dropped.
    pub(crate) fn release(&self, account: AccountId) {
        let mut inner = self.lock();
        if let Some(n) = inner.holds.get_mut(&account) {
            *n -= 1;
            if *n == 0 {
                let _ = inner.holds.remove(&account);
            }
        }
    }

    /// The accounts whose keys this process made before `before_ms` and
    /// whose creating work is over, no longer tracked: the caller drops the
    /// keys of those that do not exist (their creating commit never
    /// landed). Before 0.8 a key's age alone decided, so a commit that
    /// passed its snapshot check just under the limit could lose the key
    /// of the account it was creating to a checkpoint before it applied.
    pub(crate) fn settle(&self, before_ms: u64) -> Vec<AccountId> {
        let mut inner = self.lock();
        let old: Vec<AccountId> = inner
            .pending
            .iter()
            .filter(|(a, made)| **made < before_ms && !inner.holds.contains_key(a))
            .map(|(a, _)| *a)
            .collect();
        for account in &old {
            let _ = inner.pending.remove(account);
        }
        old
    }

    /// The file, for a backup.
    #[allow(dead_code)]
    pub(crate) fn path(&self) -> &Path {
        &self.path
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    thread_local! {
        /// Refuse a rename over the data key file while it is open, as
        /// exFAT and FAT do.
        pub(super) static REFUSE_OVER_OPEN: std::cell::Cell<bool> =
            const { std::cell::Cell::new(false) };
        /// Refuse every rename over the data key file.
        pub(super) static REFUSE_ANY: std::cell::Cell<bool> =
            const { std::cell::Cell::new(false) };
    }

    fn slot_keys(byte: u8) -> SlotKeys {
        SlotKeys {
            generation: 0,
            current: Zeroizing::new([byte; 32]),
            retiring: None,
        }
    }

    #[test]
    fn test_keys_are_made_once_survive_a_reopen_and_are_destroyed() {
        let dir = std::env::temp_dir().join(format!(
            "nex-db-datakeys-{}-{}",
            std::process::id(),
            crate::core::now_ms()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("account-keys");
        let (a, b) = (
            AccountId::from_bytes([1; 16]),
            AccountId::from_bytes([2; 16]),
        );
        let key_a = {
            let keys = DataKeys::open(&path, slot_keys(3)).unwrap();
            assert!(keys.get(a).unwrap().is_none());
            let key_a = keys.get_or_make(a, 5).unwrap();
            assert_eq!(*keys.get_or_make(a, 6).unwrap(), *key_a);
            let _ = keys.get_or_make(b, 7).unwrap();
            assert_eq!(keys.settle(6), [a]);
            assert!(keys.settle(6).is_empty());
            key_a
        };
        let keys = DataKeys::open(&path, slot_keys(3)).unwrap();
        assert_eq!(*keys.get(a).unwrap().unwrap(), *key_a);
        keys.destroy(a).unwrap();
        assert!(keys.get(a).unwrap().is_none());
        drop(keys);
        let keys = DataKeys::open(&path, slot_keys(3)).unwrap();
        assert!(keys.get(a).unwrap().is_none());
        assert!(keys.get(b).unwrap().is_some());
        // The freed slot is used again, and the file does not grow.
        let len = std::fs::metadata(&path).unwrap().len();
        let _ = keys.get_or_make(AccountId::from_bytes([9; 16]), 8).unwrap();
        assert_eq!(std::fs::metadata(&path).unwrap().len(), len);
        // Under another file key nothing opens.
        drop(keys);
        let keys = DataKeys::open(&path, slot_keys(4)).unwrap();
        assert!(keys.get(b).is_err());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_a_shipped_key_is_kept_once_and_not_settled() {
        let dir = reseal_dir("put");
        let path = dir.join("account-keys");
        let a = AccountId::from_bytes([1; 16]);
        let key = Zeroizing::new([5u8; 32]);
        let keys = DataKeys::open(&path, slot_keys(3)).unwrap();
        keys.put(a, &key, 9).unwrap();
        // A key already held is kept as it is.
        keys.put(a, &Zeroizing::new([6u8; 32]), 10).unwrap();
        assert_eq!(*keys.get(a).unwrap().unwrap(), *key);
        // Not made by this process: a checkpoint never drops it.
        assert!(keys.settle(u64::MAX).is_empty());
        drop(keys);
        let keys = DataKeys::open(&path, slot_keys(3)).unwrap();
        assert_eq!(*keys.get(a).unwrap().unwrap(), *key);
        keys.destroy(a).unwrap();
        assert!(keys.get(a).unwrap().is_none());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_a_reseal_moves_every_slot_to_the_new_file_key() {
        let dir = std::env::temp_dir().join(format!(
            "nex-db-datakeys-reseal-{}-{}",
            std::process::id(),
            crate::core::now_ms()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("account-keys");
        let (a, b) = (
            AccountId::from_bytes([1; 16]),
            AccountId::from_bytes([2; 16]),
        );
        let keys = DataKeys::open(&path, slot_keys(3)).unwrap();
        let key_a = keys.get_or_make(a, 5).unwrap();
        let _ = keys.get_or_make(b, 5).unwrap();
        keys.destroy(b).unwrap();
        let next = SlotKeys {
            generation: 1,
            current: Zeroizing::new([7; 32]),
            retiring: Some((0, Zeroizing::new([3; 32]))),
        };
        keys.set_keys(next.clone());
        // Still under generation 0, read with the retiring key.
        assert_eq!(keys.generation(), 0);
        let c = AccountId::from_bytes([3; 16]);
        let key_c = keys.get_or_make(c, 6).unwrap();
        keys.reseal().unwrap();
        assert_eq!(keys.generation(), 1);
        drop(keys);
        // Only the new key opens it now.
        let only_new = SlotKeys {
            retiring: None,
            ..next
        };
        let keys = DataKeys::open(&path, only_new).unwrap();
        assert_eq!(keys.generation(), 1);
        assert_eq!(*keys.get(a).unwrap().unwrap(), *key_a);
        assert_eq!(*keys.get(c).unwrap().unwrap(), *key_c);
        assert!(keys.get(b).unwrap().is_none());
        drop(keys);
        let old = SlotKeys {
            generation: 0,
            current: Zeroizing::new([3; 32]),
            retiring: None,
        };
        let keys = DataKeys::open(&path, old).unwrap();
        assert!(matches!(keys.get(a), Err(Error::KeyUnavailable)));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_keys_made_and_destroyed_during_a_reseal_are_kept() {
        let dir = std::env::temp_dir().join(format!(
            "nex-db-datakeys-reseal-busy-{}-{}",
            std::process::id(),
            crate::core::now_ms()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("account-keys");
        let account = |i: u32| {
            let mut bytes = [0u8; 16];
            bytes[..4].copy_from_slice(&(i + 1).to_le_bytes());
            AccountId::from_bytes(bytes)
        };
        let keys = DataKeys::open(&path, slot_keys(3)).unwrap();
        let mut made: Vec<_> = (0..500)
            .map(|i| (account(i), keys.get_or_make(account(i), 5).unwrap()))
            .collect();
        let next = SlotKeys {
            generation: 1,
            current: Zeroizing::new([7; 32]),
            retiring: Some((0, Zeroizing::new([3; 32]))),
        };
        keys.set_keys(next.clone());
        // Keys made and destroyed while the file is sealed again.
        let during = std::thread::scope(|s| {
            let maker = s.spawn(|| {
                let mut during = Vec::new();
                for i in 500..700 {
                    during.push((account(i), keys.get_or_make(account(i), 6).unwrap()));
                    if i % 4 == 0 {
                        keys.destroy(account(i - 500)).unwrap();
                    }
                }
                during
            });
            keys.reseal().unwrap();
            maker.join().unwrap()
        });
        // Whatever the maker did after the reseal is already under the new
        // key: the generation changed under the lock.
        assert_eq!(keys.generation(), 1);
        made.extend(during);
        drop(keys);
        let keys = DataKeys::open(
            &path,
            SlotKeys {
                retiring: None,
                ..next
            },
        )
        .unwrap();
        for (i, (who, key)) in made.iter().enumerate() {
            let destroyed = i < 200 && i % 4 == 0;
            match keys.get(*who).unwrap() {
                Some(read) => {
                    assert!(!destroyed, "{i}");
                    assert_eq!(*read, **key, "{i}");
                }
                None => assert!(destroyed, "{i}"),
            }
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    fn reseal_dir(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "nex-db-datakeys-{name}-{}-{}",
            std::process::id(),
            crate::core::now_ms()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn test_a_reseal_finishes_where_a_rename_over_an_open_file_fails() {
        let dir = reseal_dir("reseal-held");
        let path = dir.join("account-keys");
        let a = AccountId::from_bytes([1; 16]);
        let keys = DataKeys::open(&path, slot_keys(3)).unwrap();
        let key_a = keys.get_or_make(a, 5).unwrap();
        let next = SlotKeys {
            generation: 1,
            current: Zeroizing::new([7; 32]),
            retiring: Some((0, Zeroizing::new([3; 32]))),
        };
        keys.set_keys(next.clone());
        REFUSE_OVER_OPEN.with(|refuse| refuse.set(true));
        let done = keys.reseal();
        REFUSE_OVER_OPEN.with(|refuse| refuse.set(false));
        done.unwrap();
        assert_eq!(keys.generation(), 1);
        assert!(!path.with_extension("next").exists());
        // The handle opened again after the rename reads and writes the
        // new file.
        assert_eq!(*keys.get(a).unwrap().unwrap(), *key_a);
        let b = AccountId::from_bytes([2; 16]);
        let key_b = keys.get_or_make(b, 6).unwrap();
        drop(keys);
        let keys = DataKeys::open(
            &path,
            SlotKeys {
                retiring: None,
                ..next
            },
        )
        .unwrap();
        assert_eq!(*keys.get(a).unwrap().unwrap(), *key_a);
        assert_eq!(*keys.get(b).unwrap().unwrap(), *key_b);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_a_failed_rename_keeps_the_file_and_a_later_reseal_finishes() {
        let dir = reseal_dir("reseal-refused");
        let path = dir.join("account-keys");
        let a = AccountId::from_bytes([1; 16]);
        let keys = DataKeys::open(&path, slot_keys(3)).unwrap();
        let key_a = keys.get_or_make(a, 5).unwrap();
        keys.set_keys(SlotKeys {
            generation: 1,
            current: Zeroizing::new([7; 32]),
            retiring: Some((0, Zeroizing::new([3; 32]))),
        });
        // The rename fails after the handle was closed: the old file stays,
        // the next call opens it again, and nothing is lost.
        REFUSE_ANY.with(|refuse| refuse.set(true));
        let done = keys.reseal();
        REFUSE_ANY.with(|refuse| refuse.set(false));
        assert!(done.is_err());
        assert_eq!(keys.generation(), 0);
        assert!(!path.with_extension("next").exists());
        assert_eq!(*keys.get(a).unwrap().unwrap(), *key_a);
        keys.reseal().unwrap();
        assert_eq!(keys.generation(), 1);
        assert_eq!(*keys.get(a).unwrap().unwrap(), *key_a);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_a_crash_that_left_only_the_new_file_opens_it() {
        let dir = reseal_dir("reseal-only-next");
        let path = dir.join("account-keys");
        let a = AccountId::from_bytes([1; 16]);
        let next = SlotKeys {
            generation: 1,
            current: Zeroizing::new([7; 32]),
            retiring: Some((0, Zeroizing::new([3; 32]))),
        };
        let key_a = {
            let keys = DataKeys::open(&path, slot_keys(3)).unwrap();
            let key_a = keys.get_or_make(a, 5).unwrap();
            keys.set_keys(next.clone());
            keys.reseal().unwrap();
            key_a
        };
        // Where a rename over a file is not one step, a crash can remove
        // the old file before the new one takes its name.
        std::fs::rename(&path, path.with_extension("next")).unwrap();
        let keys = DataKeys::open(&path, next).unwrap();
        assert_eq!(keys.generation(), 1);
        assert_eq!(*keys.get(a).unwrap().unwrap(), *key_a);
        assert!(!path.with_extension("next").exists());
        let _ = std::fs::remove_dir_all(&dir);
    }
}
