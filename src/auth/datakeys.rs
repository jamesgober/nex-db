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
    /// Whether free slots may be taken: only once a scan of the accounts
    /// found none stored that needs a data key and has no slot (see
    /// [`DataKeys::hold_free`]). Until then new slots go at the end.
    free_checked: bool,
    free_held: bool,
    /// Slots in the file.
    count: u32,
    /// The other slots that name an account besides its slot in `slots`,
    /// found at open (a copy of a slot written over another, or a repair
    /// into a second place): never free, and destroyed with its key.
    extra: HashMap<AccountId, Vec<u32>>,
    /// Accounts with two slots that open under different keys: which key
    /// its records are under cannot be told, so it has none (it counts as
    /// lacking its key, and a re-key is refused) until it is erased.
    undecided: HashSet<AccountId>,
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
    /// A re-key's copy of the file under the next generation's file key
    /// ([`DataKeys::write_rekeyed`]), from before writes are held until
    /// its switch.
    rekeyed: Option<Rekeyed>,
}

/// A re-key's copy of the data key file ([`REKEYED`]) under the next
/// generation's file key, and the slots written in the file since it was
/// read, to seal again into it before it takes the file's place.
struct Rekeyed {
    file: Option<File>,
    generation: u32,
    key: Zeroizing<[u8; 32]>,
    /// The file key the file's slots are under.
    old: Zeroizing<[u8; 32]>,
    changed: HashSet<u32>,
}

/// The suffix of a re-key's copy of the data key file (0.9.57): written
/// under the next generation's file key before the switch, and put in the
/// file's place at it, so no slot is under the previous file key after it.
/// Not `.next`, which a pass that seals the file again uses.
pub(crate) const REKEYED: &str = "rekeyed";

impl Inner {
    /// Slot `n` was written: a pass that seals the file again, or a
    /// re-key's copy, seals it again before the new file is put in place.
    fn note_changed(&mut self, n: u32) {
        if let Some(changed) = self.changed.as_mut() {
            let _ = changed.insert(n);
        }
        if let Some(rekeyed) = self.rekeyed.as_mut() {
            let _ = rekeyed.changed.insert(n);
        }
    }
}

/// A slot's number and the time its key was made.
type SlotAt = (u32, u64);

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

    /// Slot `n` is free from now on: on the free list, and no longer one of
    /// any account's other slots (`extra`), so an erasure never clears it
    /// under whoever takes it next.
    fn free_slot(&mut self, n: u32) {
        for others in self.extra.values_mut() {
            others.retain(|&m| m != n);
        }
        self.extra.retain(|_, others| !others.is_empty());
        if !self.free.contains(&n) {
            self.free.push(n);
        }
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

/// The key generation the header of the data key file at `path` names;
/// `None` when there is no file. [`Error::Corrupt`] for a header that does
/// not decode.
fn header_generation(path: &Path) -> Result<Option<u32>> {
    let Some(bytes) = fs::read_optional(path)? else {
        return Ok(None);
    };
    let corrupt = || Error::corrupt("the data key file", 0);
    let header = bytes.get(..HEADER).ok_or_else(corrupt)?;
    if &header[..8] != MAGIC {
        return Err(corrupt());
    }
    match u16::from_le_bytes([header[8], header[9]]) {
        FORMAT => Ok(Some(0)),
        FORMAT_GENERATION => Ok(Some(u32::from_le_bytes(
            header[12..16].try_into().map_err(|_| corrupt())?,
        ))),
        _ => Err(corrupt()),
    }
}

impl DataKeys {
    /// Open the file at `path`, creating it when there is none.
    pub(crate) fn open(path: &Path, keys: SlotKeys) -> Result<DataKeys> {
        // A reseal syncs the new file before it replaces this one, and
        // where a rename over a file is not one step (FAT and exFAT), a
        // crash can leave the new file alone: it is whole, so take it.
        // A re-key's copy ([`REKEYED`]): put in place when the switch
        // came (the copy is under the current generation and the file is
        // not); otherwise the re-key stopped before its switch, and it goes.
        let rekeyed = path.with_extension(REKEYED);
        if let Some(copy) = header_generation(&rekeyed)? {
            if copy == keys.generation && header_generation(path)? != Some(keys.generation) {
                fs::rename_over(&rekeyed, path)?;
            } else {
                fs::remove_durably(&rekeyed)?;
            }
        }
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
        let mut named: HashMap<AccountId, Vec<(u32, u64)>> = HashMap::new();
        let mut free = Vec::new();
        for (n, slot) in body.chunks_exact(SLOT).enumerate() {
            let n = n as u32;
            if slot.iter().all(|b| *b == 0) {
                free.push(n);
                continue;
            }
            let account = AccountId::from_bytes(slot[..16].try_into().map_err(|_| corrupt())?);
            let created = u64::from_le_bytes(slot[16..24].try_into().map_err(|_| corrupt())?);
            named.entry(account).or_default().push((n, created));
        }
        free.reverse();
        // An account named by more than one slot: the lowest slot that
        // opens wins when every slot that opens holds the same key (or
        // only one opens); with none that opens, the lowest, which counts
        // as damaged. Two that open under different keys cannot be told
        // apart: the account is undecided. Cost: an AEAD open per slot of
        // such an account, at open only.
        let mut extra = HashMap::new();
        let mut undecided = HashSet::new();
        let key = keys.of(generation).ok();
        for (account, mut found) in named {
            if found.len() == 1 {
                let _ = slots.insert(account, found[0]);
                continue;
            }
            found.sort_unstable();
            // Each slot that opens, and the key it holds.
            let mut opened = Vec::<(SlotAt, Zeroizing<Vec<u8>>)>::new();
            for &(n, created) in &found {
                let at = n as usize * SLOT;
                let slot = &body[at..at + SLOT];
                if let Some(plain) = key.as_ref().and_then(|key| {
                    Crypt::xchacha20_poly1305()
                        .decrypt_with_aad(&key[..], &slot[24..24 + SEALED], account.as_bytes())
                        .ok()
                }) {
                    opened.push(((n, created), Zeroizing::new(plain)));
                }
            }
            let winner = match opened.first() {
                Some((first, plain)) => {
                    if opened.iter().any(|(_, other)| other[..] != plain[..]) {
                        let _ = undecided.insert(account);
                    }
                    *first
                }
                None if key.is_none() => {
                    let _ = undecided.insert(account);
                    found[0]
                }
                None => found[0],
            };
            let _ = slots.insert(account, winner);
            let _ = extra.insert(
                account,
                found
                    .iter()
                    .map(|&(n, _)| n)
                    .filter(|&n| n != winner.0)
                    .collect::<Vec<u32>>(),
            );
        }
        Ok(DataKeys {
            path: path.to_path_buf(),
            keys: std::sync::RwLock::new(keys),
            inner: Mutex::new(Inner {
                file: Some(file),
                generation,
                slots,
                free,
                free_checked: false,
                free_held: false,
                count,
                extra,
                undecided,
                cache: HashMap::new(),
                pending: HashMap::new(),
                holds: HashMap::new(),
                changed: None,
                rekeyed: None,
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

    /// A re-key, before writes are held: write the file again with every
    /// slot sealed under the next generation's file key `key` (of
    /// `generation`) to its copy ([`REKEYED`]), synced. Slots written from
    /// here on are sealed again into it at [`finish_rekeyed`](Self::finish_rekeyed)
    /// and [`switch_rekeyed`](Self::switch_rekeyed). Cost: one read of the
    /// file and one AEAD open and seal per slot, while writes go on.
    pub(crate) fn write_rekeyed(&self, generation: u32, key: &[u8; 32]) -> Result<()> {
        let _one = self
            .resealing
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let keys = self.keys().clone();
        let path = self.path.with_extension(REKEYED);
        let (bytes, old) = {
            let mut inner = self.lock();
            let old = Zeroizing::new(*keys.of(inner.generation)?);
            let mut bytes = Vec::new();
            let file = inner.file(&self.path)?;
            let _ = file
                .seek(SeekFrom::Start(0))
                .and_then(|_| file.read_to_end(&mut bytes))
                .map_err(io("reading the data key file"))?;
            inner.rekeyed = Some(Rekeyed {
                file: None,
                generation,
                key: Zeroizing::new(*key),
                old: old.clone(),
                changed: HashSet::new(),
            });
            (Zeroizing::new(bytes), old)
        };
        let written = (|| {
            let body = bytes
                .get(HEADER..)
                .ok_or_else(|| Error::corrupt("the data key file", 0))?;
            let mut out = Zeroizing::new(Vec::with_capacity(bytes.len()));
            out.extend_from_slice(&header(generation));
            for slot in body.chunks_exact(SLOT) {
                out.extend_from_slice(&reseal_slot(slot, &old, key)?);
            }
            match std::fs::remove_file(&path) {
                Err(e) if e.kind() != std::io::ErrorKind::NotFound => {
                    return Err(Error::storage("writing the data key file", e));
                }
                _ => {}
            }
            let mut file = OpenOptions::new()
                .read(true)
                .write(true)
                .create_new(true)
                .open(&path)
                .map_err(io("writing the data key file"))?;
            file.write_all(&out)
                .and_then(|()| file.sync_all())
                .map_err(io("writing the data key file"))?;
            if let Some(dir) = self.path.parent() {
                fs::sync_names(dir)?;
            }
            Ok(file)
        })();
        let mut inner = self.lock();
        match written {
            Ok(file) => {
                if let Some(rekeyed) = inner.rekeyed.as_mut() {
                    rekeyed.file = Some(file);
                }
                Ok(())
            }
            Err(err) => {
                inner.rekeyed = None;
                drop(inner);
                let _ = std::fs::remove_file(&path);
                Err(err)
            }
        }
    }

    /// Seal the slots written since the copy was read into it, and sync
    /// it: under the lock, so the copy holds every slot as the file holds
    /// it now. With writes held, before the switch.
    pub(crate) fn finish_rekeyed(&self) -> Result<()> {
        let mut inner = self.lock();
        self.catch_up(&mut inner)
    }

    fn catch_up(&self, inner: &mut Inner) -> Result<()> {
        let Some(mut rekeyed) = inner.rekeyed.take() else {
            return Err(Error::invalid("keys", "no data key copy prepared"));
        };
        let done = (|| {
            if rekeyed.changed.is_empty() {
                return Ok(());
            }
            let current = inner.file(&self.path)?;
            let Some(copy) = rekeyed.file.as_mut() else {
                return Err(Error::invalid("keys", "no data key copy prepared"));
            };
            for n in rekeyed.changed.drain() {
                let at = (HEADER + n as usize * SLOT) as u64;
                let mut slot = [0u8; SLOT];
                current
                    .seek(SeekFrom::Start(at))
                    .and_then(|_| current.read_exact(&mut slot))
                    .map_err(io("reading the data key file"))?;
                let sealed = reseal_slot(&slot, &rekeyed.old, &rekeyed.key)?;
                copy.seek(SeekFrom::Start(at))
                    .and_then(|_| copy.write_all(&sealed))
                    .map_err(io("writing the data key file"))?;
            }
            copy.sync_all().map_err(io("writing the data key file"))
        })();
        inner.rekeyed = Some(rekeyed);
        done
    }

    /// The switch: the slots written since [`finish_rekeyed`](Self::finish_rekeyed)
    /// sealed into the copy, then the copy in the file's place, under
    /// `keys` (the new generation's file key only). A failure leaves the
    /// copy to the next open, which puts it in place.
    pub(crate) fn switch_rekeyed(&self, keys: SlotKeys) -> Result<()> {
        let mut inner = self.lock();
        self.catch_up(&mut inner)?;
        let Some(rekeyed) = inner.rekeyed.take() else {
            return Err(Error::invalid("keys", "no data key copy prepared"));
        };
        drop(rekeyed.file);
        fail_point!("rekey.keys-in-place");
        // Closed before the rename, which some file systems refuse over an
        // open file.
        drop(inner.file.take());
        fs::rename_over(&self.path.with_extension(REKEYED), &self.path)?;
        inner.generation = rekeyed.generation;
        inner.cache.clear();
        *self.keys.write().unwrap_or_else(PoisonError::into_inner) = keys;
        inner.file = Some(open_file(&self.path)?);
        Ok(())
    }

    /// A re-key that will not switch: its copy goes.
    pub(crate) fn drop_rekeyed(&self) -> Result<()> {
        let mut inner = self.lock();
        drop(inner.rekeyed.take());
        drop(inner);
        fs::remove_durably(&self.path.with_extension(REKEYED))
    }

    /// Every slot that does not open under the file key with the account
    /// it names: its number, the account it names, and whether that
    /// account is being made now (its creating work staged or committing,
    /// or its key made by this process and not yet found by a checkpoint).
    /// A re-key checks this before it switches the key ring, since a slot
    /// it cannot seal again after the switch would stop every later
    /// checkpoint. Cost: one read of the file and one AEAD open per
    /// account (an estimated 1 to 2 s at 1,000,000 accounts, once per
    /// re-key).
    pub(crate) fn damaged(&self) -> Result<Vec<(u32, AccountId, bool)>> {
        let mut inner = self.lock();
        let bytes = read_all(&mut inner, &self.path)?;
        let keys = self.keys();
        let key = keys.of(inner.generation)?;
        let body = bytes
            .get(HEADER..)
            .ok_or_else(|| Error::corrupt("the data key file", 0))?;
        let mut found = Vec::new();
        for (n, slot) in body.chunks_exact(SLOT).enumerate() {
            if slot.iter().all(|b| *b == 0) || opens_as(&key[..], slot, &slot[..16]) {
                continue;
            }
            let named = named_by(slot);
            let making = inner.pending.contains_key(&named) || inner.holds.contains_key(&named);
            let n = u32::try_from(n).map_err(|_| Error::corrupt("the data key file", 0))?;
            found.push((n, named, making));
        }
        Ok(found)
    }

    /// Clear slot `n`, found by [`damaged`](Self::damaged) and proven to
    /// be nobody's by the caller, when it still does not open, names no
    /// account being made, and is not the slot of the account it names in
    /// another place: written as zeros and synced, and free again.
    pub(crate) fn clear_nobodys(&self, n: u32) -> Result<()> {
        let mut inner = self.lock();
        if n >= inner.count {
            return Ok(());
        }
        let slot = read_slot(&mut inner, &self.path, n)?;
        let keys = self.keys();
        let key = keys.of(inner.generation)?;
        if slot.iter().all(|b| *b == 0) || opens_as(&key[..], &slot, &slot[..16]) {
            return Ok(());
        }
        drop(keys);
        let named = named_by(&slot);
        if inner.pending.contains_key(&named) || inner.holds.contains_key(&named) {
            return Ok(());
        }
        let at = (HEADER + n as usize * SLOT) as u64;
        let file = inner.file(&self.path)?;
        file.seek(SeekFrom::Start(at))
            .and_then(|_| file.write_all(&[0u8; SLOT]))
            .and_then(|()| file.sync_data())
            .map_err(io("clearing a data key slot"))?;
        inner.note_changed(n);
        if inner.slots.get(&named).is_some_and(|&(m, _)| m == n) {
            let _ = inner.slots.remove(&named);
            let _ = inner.cache.remove(&named);
        }
        inner.free_slot(n);
        Ok(())
    }

    /// Those of `accounts` that have no whole slot in the file on disk: no
    /// slot names them, or the one that does is past the file's end or does
    /// not open for them under the file key. Memory says only where to look
    /// (every slot that names an account is mapped at open, and every write
    /// since keeps the map); what the slot holds is read from the file, so
    /// a slot damaged or cut off while the database runs counts as lacking.
    /// The caller passes the accounts that need a data key (see
    /// `AuthEngine::lacking_keys`). Cost: one AEAD open per account, and
    /// one read of 96 bytes each, or of the whole file when there are many
    /// (an estimated 1 to 2 s at 1,000,000).
    pub(crate) fn lacking(&self, accounts: &[AccountId]) -> Result<Vec<AccountId>> {
        let mut inner = self.lock();
        let whole_file = if accounts.len() > 256 {
            Some(read_all(&mut inner, &self.path)?)
        } else {
            None
        };
        let keys = self.keys();
        let key = keys.of(inner.generation)?;
        let mut found = Vec::new();
        for &account in accounts {
            let slot = match inner.slots.get(&account).map(|&(n, _)| n) {
                None => None,
                Some(n) => match &whole_file {
                    Some(bytes) => {
                        let at = HEADER + n as usize * SLOT;
                        bytes.get(at..at + SLOT).map(|s| {
                            let mut slot = [0u8; SLOT];
                            slot.copy_from_slice(s);
                            slot
                        })
                    }
                    None => read_slot_if_any(&mut inner, &self.path, n)?,
                },
            };
            let whole = !inner.undecided.contains(&account)
                && slot.is_some_and(|slot| {
                    slot[..16] == account.as_bytes()[..] && opens_as(&key[..], &slot, &slot[..16])
                });
            if !whole {
                found.push(account);
            }
        }
        Ok(found)
    }

    /// The slot memory maps `account` to, if any: where to look, not
    /// whether it is whole (see [`lacking`](Self::lacking)).
    pub(crate) fn slot_number(&self, account: AccountId) -> Option<u32> {
        self.lock().slots.get(&account).map(|&(n, _)| n)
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
        let corrupt = || Error::corrupt("a data key", 0);
        if inner.undecided.contains(&account) {
            return Err(corrupt());
        }
        let mut slot = [0u8; SLOT];
        let at = (HEADER + n as usize * SLOT) as u64;
        let file = inner.file(&self.path)?;
        file.seek(SeekFrom::Start(at))
            .and_then(|_| file.read_exact(&mut slot))
            .map_err(io("reading a data key"))?;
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

    /// As [`get_or_make`](Self::get_or_make), and before the first key
    /// that could take a free slot, `lacking` (whether any stored account
    /// that needs a data key has no slot) decides whether free slots are
    /// taken from then on (see [`hold_free`](Self::hold_free)). Cost: one
    /// scan of the accounts per process, at the first account made while
    /// the file has a free slot (an estimated 0.3 to 1 s at 1,000,000).
    pub(crate) fn get_or_make_checked(
        &self,
        account: AccountId,
        now_ms: u64,
        lacking: &dyn Fn() -> Result<bool>,
    ) -> Result<Zeroizing<[u8; 32]>> {
        if let Some(key) = self.get(account)? {
            return Ok(key);
        }
        let unchecked = {
            let inner = self.lock();
            !inner.free_checked && !inner.free.is_empty()
        };
        if unchecked {
            self.hold_free(lacking()?);
        }
        self.get_or_make(account, now_ms)
    }

    /// Whether free slots are taken from now on: not while `held`. An
    /// all-zero slot reads as free, but a zeroed sector makes one of a
    /// stored account too; while any stored account that needs a data key
    /// has no slot, one of the free slots may be its, which a backup keeps
    /// and a repair puts back, so none is taken until the next open.
    pub(crate) fn hold_free(&self, held: bool) {
        let mut inner = self.lock();
        inner.free_checked = true;
        inner.free_held = held;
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
        let reuse = inner.free_checked && !inner.free_held;
        let (n, grows) = match if reuse { inner.free.pop() } else { None } {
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
        inner.note_changed(n);
        let _ = inner.slots.insert(account, (n, now_ms));
        if inner.cache.len() >= CACHE {
            inner.cache.clear();
        }
        let _ = inner.cache.insert(account, key.clone());
        Ok(())
    }

    /// Put back `account`'s slot from `from`, a copy of this file (from a
    /// backup). The caller has found that `account` is stored, needs a data
    /// key, and has no whole slot on disk; `others` are the other accounts
    /// of which that is true, and `stored` says whether an account is
    /// stored and needs a data key (a read of the store only). The live
    /// slot is the one that names `account`, also when it is zeros or past
    /// the end of a file that lost its end; else the one whose sealed key
    /// opens with `account` (its id damaged); else the slot of the copy's
    /// number (`by_number`). Refused, changing nothing, unless: the copy is
    /// under the same key generation; it has a slot for `account` that
    /// opens under the current file key with the account as associated
    /// data; the live slot does not open for the account it names; that
    /// account, when another, is not stored, not being made, and has no
    /// slot elsewhere; and a slot found by number alone does not open for
    /// any of `others` (a copy whose slot numbers differ, as a replica's
    /// do, could otherwise name the slot of another damaged account whose
    /// key still opens). A slot found by number that holds another
    /// account's whole slot (made since the file lost its end) is left as
    /// it is, and the account's slot goes at the end of the file. The one
    /// slot is written, synced, and read back; the file grows to hold it
    /// when it lost its end.
    pub(crate) fn repair_slot(
        &self,
        account: AccountId,
        from: &Path,
        others: &[AccountId],
        stored: &dyn Fn(AccountId) -> Result<bool>,
    ) -> Result<u32> {
        let refused = |why: &'static str| Error::invalid("data key slot", why);
        let copy = Zeroizing::new(match std::fs::read(from) {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                // Left under its `.next` name alone by a crash on FAT or
                // exFAT (see `fs::write_atomic`).
                std::fs::read(fs::next_of(from)).map_err(io("reading the copied data key file"))?
            }
            read => read.map_err(io("reading the copied data key file"))?,
        });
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
        let id = account.as_bytes();
        let found = copy[HEADER..]
            .chunks_exact(SLOT)
            .enumerate()
            .find(|(_, slot)| slot[..16] == id[..]);
        let Some((copied, good)) = found else {
            return Err(refused("the copy holds no key for the account"));
        };
        if !opens_as(&key[..], good, id) {
            return Err(refused("the copy's slot for the account does not open"));
        }
        let copied =
            u32::try_from(copied).map_err(|_| refused("the copy is not a data key file"))?;
        let mut by_number = false;
        let n = if let Some(&(n, _)) = inner.slots.get(&account) {
            n
        } else {
            let bytes = read_all(&mut inner, &self.path)?;
            let by_key = bytes
                .get(HEADER..)
                .unwrap_or_default()
                .chunks_exact(SLOT)
                .position(|slot| slot[..16] != id[..] && opens_as(&key[..], slot, id));
            match by_key {
                Some(n) => u32::try_from(n).map_err(|_| refused("damaged"))?,
                None => {
                    by_number = true;
                    copied
                }
            }
        };
        // Past the end of a file that lost its end: zeros, as a slot the
        // file grows to hold reads.
        let mut n = n;
        let mut current = read_slot_if_any(&mut inner, &self.path, n)?;
        // Found by number, and that place holds another account's whole
        // slot: one made since the file lost its end took the number of
        // this account's lost slot. A slot's number does not matter (the
        // file is read by account id at each open), so it goes at the end.
        if by_number
            && current.is_some_and(|c| {
                c.iter().any(|b| *b != 0) && c[..16] != id[..] && opens_as(&key[..], &c, &c[..16])
            })
        {
            n = inner.count;
            current = read_slot_if_any(&mut inner, &self.path, n)?;
        }
        let grows = current.is_none();
        let current = current.unwrap_or([0u8; SLOT]);
        let zeros = current.iter().all(|b| *b == 0);
        if !zeros && opens_as(&key[..], &current, &current[..16]) {
            return Err(refused("the live slot opens, for the account it names"));
        }
        let named = named_by(&current);
        if !zeros
            && named != account
            && (inner.slots.get(&named).is_some_and(|&(m, _)| m != n)
                || inner.pending.contains_key(&named)
                || inner.holds.contains_key(&named)
                || stored(named)?)
        {
            return Err(refused("the live slot names another account"));
        }
        // Cost: one AEAD open per other account without a whole slot.
        if by_number
            && !zeros
            && others
                .iter()
                .any(|&other| other != account && opens_as(&key[..], &current, other.as_bytes()))
        {
            return Err(refused("the live slot holds another stored account's key"));
        }
        let mut slot = [0u8; SLOT];
        slot.copy_from_slice(good);
        let at = (HEADER + n as usize * SLOT) as u64;
        let file = inner.file(&self.path)?;
        file.seek(SeekFrom::Start(at))
            .and_then(|_| file.write_all(&slot))
            .and_then(|()| {
                if grows {
                    file.sync_all()
                } else {
                    file.sync_data()
                }
            })
            .map_err(io("writing a data key"))?;
        let mut back = [0u8; SLOT];
        file.seek(SeekFrom::Start(at))
            .and_then(|_| file.read_exact(&mut back))
            .map_err(io("reading a data key"))?;
        if back != slot || !opens_as(&key[..], &back, id) {
            return Err(Error::corrupt(
                "a data key slot (written back, it reads differently)",
                u64::from(n),
            ));
        }
        drop(keys);
        if named != account && inner.slots.get(&named).is_some_and(|&(m, _)| m == n) {
            let _ = inner.slots.remove(&named);
        }
        let created = u64::from_le_bytes(slot[16..24].try_into().map_err(|_| refused("damaged"))?);
        let _ = inner.slots.insert(account, (n, created));
        let _ = inner.cache.remove(&account);
        inner.free.retain(|&m| m != n);
        for others in inner.extra.values_mut() {
            others.retain(|&m| m != n);
        }
        inner.extra.retain(|_, others| !others.is_empty());
        // The slots between the file's old end and this one stay out of
        // the free list: they may be other accounts' slots that the file
        // lost, which a repair puts back.
        inner.count = inner.count.max(n + 1);
        inner.note_changed(n);
        Ok(n)
    }

    /// The file's bytes for a backup, read under the lock so no slot is
    /// caught half written, and the slots that do not open under the file
    /// key with the account they name. With `old`, the backup's copy from
    /// an earlier backup under the same key generation, a slot that changed
    /// and does not open keeps its old bytes when they open for the account
    /// they name and that account is `lacking` (stored, needing a data key,
    /// and with no whole slot on disk: see [`lacking`](Self::lacking)). The
    /// same holds for the old slots past the end of a live file that lost
    /// its end. A slot is freed only by its account's erasure, so while that
    /// account is stored with no whole slot, nobody else has held its slot
    /// since: what the live slot holds, whatever its bytes (every one of
    /// them damaged, or zeros from a zeroed sector), or its absence, is that
    /// account's slot, damaged. The backup's copy stays whole, the one a
    /// repair takes the slot from, and a restore from it gives the account
    /// its key. Never the old bytes of an account erased since, whose slot
    /// the live file may hold for another, and never over a live slot that
    /// opens. A slot of zeros, or past the end, kept this way is reported as
    /// damaged; any other slot of zeros is free. When the live slot opens
    /// for another account than the old bytes name (an account made since
    /// the file lost its end took the lost slot's number), the old slot is
    /// kept at the end of the copy instead, under the same rule, and
    /// reported as damaged at that number: a slot's number does not matter,
    /// as the file is read by account id. `lacking` is asked with no lock
    /// of this file held. Cost: one compare of the two files, one AEAD
    /// open per changed slot (the accounts made since the last backup;
    /// every account once after a re-key, an estimated 1 to 2 s at
    /// 1,000,000), and one check of `lacking` per changed slot that does not
    /// open.
    pub(crate) fn backup_bytes(
        &self,
        old: Option<&[u8]>,
        lacking: &dyn Fn(AccountId) -> Result<bool>,
    ) -> Result<KeyFileCopy> {
        let mut changed = Vec::new();
        let mut moved: Vec<(AccountId, [u8; SLOT])> = Vec::new();
        let mut bytes = {
            let mut inner = self.lock();
            let bytes = read_all(&mut inner, &self.path)?;
            let keys = self.keys();
            let key = keys.of(inner.generation)?;
            let same_header = old.and_then(|old| old.get(..HEADER)) == bytes.get(..HEADER);
            let live = bytes.len().saturating_sub(HEADER) / SLOT;
            let before_count = if same_header {
                old.map_or(0, |old| old.len().saturating_sub(HEADER) / SLOT)
            } else {
                0
            };
            for n in 0..live.max(before_count) {
                let at = HEADER + n * SLOT;
                let slot = bytes.get(at..at + SLOT);
                let before = if same_header {
                    old.and_then(|old| old.get(at..at + SLOT))
                } else {
                    None
                };
                let zeros = slot.is_none_or(|s| s.iter().all(|b| *b == 0));
                if before.is_some() && before == slot {
                    continue;
                }
                if let Some(slot) = slot {
                    if !zeros && opens_as(&key[..], slot, &slot[..16]) {
                        // Another account's whole slot where the earlier
                        // copy held one of its own: kept at the end below
                        // while that account lacks its slot.
                        if let Some(before) = before.filter(|b| {
                            b.iter().any(|x| *x != 0)
                                && b[..16] != slot[..16]
                                && opens_as(&key[..], b, &b[..16])
                        }) {
                            let mut old = [0u8; SLOT];
                            old.copy_from_slice(before);
                            moved.push((named_by(before), old));
                        }
                        continue;
                    }
                }
                let owner = before
                    .filter(|b| b.iter().any(|x| *x != 0))
                    .map(named_by)
                    .filter(|owner| {
                        opens_as(&key[..], before.unwrap_or_default(), owner.as_bytes())
                    });
                if zeros && owner.is_none() {
                    continue;
                }
                let number =
                    u32::try_from(n).map_err(|_| Error::corrupt("the data key file", 0))?;
                changed.push((number, owner));
            }
            bytes
        };
        let mut damaged = Vec::with_capacity(changed.len());
        for (number, owner) in changed {
            let kept = match owner {
                Some(owner) => lacking(owner)?,
                None => false,
            };
            let at = HEADER + number as usize * SLOT;
            if kept {
                let before = old
                    .and_then(|old| old.get(at..at + SLOT))
                    .ok_or_else(|| Error::corrupt("the data key file", 0))?;
                if bytes.len() < at + SLOT {
                    bytes.resize(at + SLOT, 0);
                }
                bytes[at..at + SLOT].copy_from_slice(before);
            } else if bytes
                .get(at..at + SLOT)
                .is_none_or(|s| s.iter().all(|b| *b == 0))
            {
                // Zeros or past the end, and nobody's: free.
                continue;
            }
            damaged.push((number, kept));
        }
        for (owner, old) in moved {
            if !lacking(owner)? {
                continue;
            }
            // Whole slots only: a torn tail of the live file is dropped
            // from the copy (it never held a key a commit used).
            let count = bytes.len().saturating_sub(HEADER) / SLOT;
            let have = bytes
                .get(HEADER..HEADER + count * SLOT)
                .unwrap_or_default()
                .chunks_exact(SLOT)
                .any(|s| s == &old[..]);
            if have {
                continue;
            }
            bytes.truncate(HEADER + count * SLOT);
            bytes.extend_from_slice(&old);
            let number =
                u32::try_from(count).map_err(|_| Error::corrupt("the data key file", 0))?;
            damaged.push((number, true));
        }
        Ok(KeyFileCopy {
            bytes: std::mem::take(&mut *bytes),
            damaged,
        })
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
                    && opens_as(&key[..], slot, account.as_bytes())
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
        inner.note_changed(n);
        if inner.slots.get(&named).is_some_and(|&(m, _)| m == n) {
            let _ = inner.slots.remove(&named);
        }
        inner.free_slot(n);
        Ok(())
    }

    /// Destroy the key of `account`: its slot, and any other slot found
    /// naming it at open that still names it on disk, is overwritten with
    /// zeros and synced. Another slot that names someone else now (given
    /// free and taken since) is left alone. Nothing to do when it has none.
    /// Cost: a read of 96 bytes per other slot, only for an account that
    /// has one.
    pub(crate) fn destroy(&self, account: AccountId) -> Result<()> {
        let mut inner = self.lock();
        let _ = inner.cache.remove(&account);
        let Some(&(n, _)) = inner.slots.get(&account) else {
            return Ok(());
        };
        let mut all = Vec::new();
        for m in inner.extra.get(&account).cloned().unwrap_or_default() {
            if read_slot_if_any(&mut inner, &self.path, m)?
                .is_some_and(|slot| slot[..16] == account.as_bytes()[..])
            {
                all.push(m);
            }
        }
        all.push(n);
        let file = inner.file(&self.path)?;
        for &m in &all {
            let at = (HEADER + m as usize * SLOT) as u64;
            file.seek(SeekFrom::Start(at))
                .and_then(|_| file.write_all(&[0u8; SLOT]))
                .map_err(io("destroying a data key"))?;
        }
        file.sync_data().map_err(io("destroying a data key"))?;
        let _ = inner.extra.remove(&account);
        for &m in &all {
            inner.note_changed(m);
            inner.free_slot(m);
        }
        let _ = inner.slots.remove(&account);
        let _ = inner.undecided.remove(&account);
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

/// The data key file at `path` for a backup taken while the database is
/// sealed, when no key can open a slot. With `old`, the backup's copy from
/// an earlier backup, a slot that one account held there and that holds
/// other bytes now, not zeros, refuses the backup: it is another account's
/// slot (an erasure and a sign-up since) or damage, and only a key tells
/// which, so the copy is neither replaced with it nor kept as it was
/// (which would lose the new account's key). A later backup runs this
/// check before it writes anything into the directory, and again at each
/// copy, so a backup that began sealed and is refused leaves the directory
/// byte for byte as it was. One that began unsealed never takes this copy:
/// it stops before its next key copy, with the steps it finished in place,
/// and the directory restores whole to the last of them. A sealed database
/// makes and erases no accounts, so the refusal lasts until a backup after
/// the unseal. A
/// first backup into a new directory is taken; the refused directory is
/// kept until any damage is repaired, since it may hold the only good copy
/// of the slot. Cost: one compare of the two files, twice.
pub(crate) fn sealed_copy(path: &Path, old: Option<&[u8]>) -> Result<Vec<u8>> {
    let bytes = std::fs::read(path).map_err(io("reading the data key file"))?;
    let Some(old) = old else {
        return Ok(bytes);
    };
    let changed = old.get(..HEADER) != bytes.get(..HEADER)
        || old
            .get(HEADER..)
            .unwrap_or_default()
            .chunks_exact(SLOT)
            .zip(bytes.get(HEADER..).unwrap_or_default().chunks_exact(SLOT))
            .any(|(was, now)| {
                was.iter().any(|b| *b != 0) && now.iter().any(|b| *b != 0) && was != now
            });
    if changed {
        return Err(Error::invalid(
            "backup",
            "a data key slot changed since this directory's last backup and cannot be checked \
             while sealed: unseal first, or back up into a new directory and keep this one",
        ));
    }
    Ok(bytes)
}

/// What a backup copies of a data key file: the bytes, and each slot that
/// did not open with whether its old bytes were kept.
pub(crate) struct KeyFileCopy {
    /// The bytes to write as the backup's copy.
    pub(crate) bytes: Vec<u8>,
    /// Each damaged slot's number, and whether the copy keeps the slot's
    /// bytes from the backup's earlier copy.
    pub(crate) damaged: Vec<(u32, bool)>,
}

/// Whether `slot` opens under `key` with `account` as associated data, to
/// a key of 32 bytes.
fn opens_as(key: &[u8], slot: &[u8], account: &[u8]) -> bool {
    Crypt::xchacha20_poly1305()
        .decrypt_with_aad(key, &slot[24..24 + SEALED], account)
        .map(Zeroizing::new)
        .is_ok_and(|plain| plain.len() == 32)
}

/// The account `slot` names in its first 16 bytes.
fn named_by(slot: &[u8]) -> AccountId {
    let mut id = [0u8; 16];
    id.copy_from_slice(&slot[..16]);
    AccountId::from_bytes(id)
}

/// The whole file, read under the lock.
fn read_all(inner: &mut Inner, path: &Path) -> Result<Zeroizing<Vec<u8>>> {
    let mut bytes = Vec::new();
    let file = inner.file(path)?;
    let _ = file
        .seek(SeekFrom::Start(0))
        .and_then(|_| file.read_to_end(&mut bytes))
        .map_err(io("reading the data key file"))?;
    Ok(Zeroizing::new(bytes))
}

/// Slot `n`, read under the lock; `None` when the file ends before it.
fn read_slot_if_any(inner: &mut Inner, path: &Path, n: u32) -> Result<Option<[u8; SLOT]>> {
    let mut slot = [0u8; SLOT];
    let file = inner.file(path)?;
    match file
        .seek(SeekFrom::Start((HEADER + n as usize * SLOT) as u64))
        .and_then(|_| file.read_exact(&mut slot))
    {
        Ok(()) => Ok(Some(slot)),
        Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => Ok(None),
        Err(e) => Err(io("reading a data key")(e)),
    }
}

/// Slot `n`, read under the lock.
fn read_slot(inner: &mut Inner, path: &Path, n: u32) -> Result<[u8; SLOT]> {
    let mut slot = [0u8; SLOT];
    let file = inner.file(path)?;
    file.seek(SeekFrom::Start((HEADER + n as usize * SLOT) as u64))
        .and_then(|_| file.read_exact(&mut slot))
        .map_err(io("reading a data key"))?;
    Ok(slot)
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
        // The freed slot is used again once no account is found without
        // its slot, and the file does not grow.
        keys.hold_free(false);
        let len = std::fs::metadata(&path).unwrap().len();
        let _ = keys.get_or_make(AccountId::from_bytes([9; 16]), 8).unwrap();
        assert_eq!(std::fs::metadata(&path).unwrap().len(), len);
        // Under another file key nothing opens.
        drop(keys);
        let keys = DataKeys::open(&path, slot_keys(4)).unwrap();
        assert!(keys.get(b).is_err());
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A backup's copy keeps a damaged slot's earlier bytes only for an
    /// account still stored: never the key of one erased since.
    /// A repair from a copy whose slot numbers differ (a replica's) finds
    /// the account's slot by number alone, where the live file holds
    /// another damaged account's slot: its id damaged, its key whole. That
    /// slot is not written over.
    #[test]
    fn test_a_repair_by_number_never_takes_another_stored_accounts_key() {
        let dir = std::env::temp_dir().join(format!(
            "nex-db-datakeys-by-number-{}-{}",
            std::process::id(),
            crate::core::now_ms()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let (path, copy) = (dir.join("account-keys"), dir.join("copy"));
        let (a, b) = (
            AccountId::from_bytes([1; 16]),
            AccountId::from_bytes([2; 16]),
        );
        {
            let keys = DataKeys::open(&path, slot_keys(3)).unwrap();
            let _ = keys.get_or_make(a, 5).unwrap();
            let _ = keys.get_or_make(b, 6).unwrap();
        }
        let at = |n: usize| HEADER + n * SLOT;
        // The copy holds a's slot at b's number, and b's at a's.
        let live = std::fs::read(&path).unwrap();
        let mut copied = live.clone();
        copied[at(0)..at(1)].copy_from_slice(&live[at(1)..at(2)]);
        copied[at(1)..at(2)].copy_from_slice(&live[at(0)..at(1)]);
        std::fs::write(&copy, &copied).unwrap();
        // a's live slot is damaged in every byte, b's in its id alone.
        let mut damaged = live.clone();
        damaged[at(0)..at(1)].fill(0xA5);
        damaged[at(1)] ^= 1;
        std::fs::write(&path, &damaged).unwrap();
        let keys = DataKeys::open(&path, slot_keys(3)).unwrap();
        let stored = |id: AccountId| Ok(id == a || id == b);
        assert!(matches!(
            keys.repair_slot(a, &copy, &[a, b], &stored),
            Err(Error::Invalid { .. })
        ));
        let now = std::fs::read(&path).unwrap();
        assert_eq!(now[at(1)..at(2)], damaged[at(1)..at(2)]);
        assert!(opens_as(&[3u8; 32], &now[at(1)..at(2)], b.as_bytes()));
        drop(keys);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_a_backup_keeps_earlier_bytes_only_for_a_stored_account() {
        let dir = reseal_dir("backup-kept");
        let path = dir.join("account-keys");
        let (a, b) = (
            AccountId::from_bytes([1; 16]),
            AccountId::from_bytes([2; 16]),
        );
        let keys = DataKeys::open(&path, slot_keys(3)).unwrap();
        let _ = keys.get_or_make(a, 5).unwrap();
        let _ = keys.get_or_make(b, 6).unwrap();
        let _ = keys.settle(100);
        let everyone = |_: AccountId| -> Result<bool> { Ok(true) };
        let old = keys.backup_bytes(None, &everyone).unwrap().bytes;
        for at in [0, 40] {
            // The live slot of `a`, its id or its sealed key damaged.
            let mut bytes = old.clone();
            bytes[HEADER + at] ^= 1;
            std::fs::write(&path, &bytes).unwrap();
            let slot = HEADER..HEADER + SLOT;
            let kept = keys.backup_bytes(Some(&old), &everyone).unwrap();
            assert_eq!(kept.damaged, [(0, true)], "{at}");
            assert_eq!(kept.bytes[slot.clone()], old[slot.clone()], "{at}");
            let erased = |id: AccountId| -> Result<bool> { Ok(id != a) };
            let taken = keys.backup_bytes(Some(&old), &erased).unwrap();
            assert_eq!(taken.damaged, [(0, false)], "{at}");
            assert_eq!(taken.bytes[slot.clone()], bytes[slot], "{at}");
        }
        drop(keys);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Whether a slot is whole comes from the file on disk: a slot whose
    /// id is damaged while the file is open, and one cut off with the
    /// file's end, lack their account although memory still maps them.
    #[test]
    fn test_lacking_reads_the_slot_on_disk() {
        let dir = reseal_dir("lacking");
        let path = dir.join("account-keys");
        let (a, b, c) = (
            AccountId::from_bytes([1; 16]),
            AccountId::from_bytes([2; 16]),
            AccountId::from_bytes([3; 16]),
        );
        let keys = DataKeys::open(&path, slot_keys(3)).unwrap();
        for (n, id) in [a, b, c].into_iter().enumerate() {
            let _ = keys.get_or_make(id, n as u64).unwrap();
        }
        assert!(keys.lacking(&[a, b, c]).unwrap().is_empty());
        let mut bytes = std::fs::read(&path).unwrap();
        bytes[HEADER] ^= 1;
        bytes.truncate(HEADER + 2 * SLOT);
        std::fs::write(&path, &bytes).unwrap();
        // Memory still maps all three, and a's key is cached.
        assert!(keys.get(a).unwrap().is_some());
        assert_eq!(keys.lacking(&[a, b, c]).unwrap(), [a, c]);
        // The same through one read of the whole file.
        let many: Vec<AccountId> = std::iter::repeat_n(b, 300).chain([a, c]).collect();
        assert_eq!(keys.lacking(&many).unwrap(), [a, c]);
        drop(keys);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Two slots that name one account: where both open with the same key
    /// (a slot copied over another), the lower one is its slot and the key
    /// reads; where they open with different keys, which one its records
    /// are under cannot be told, so it lacks its key; with one damaged,
    /// the one that opens is its slot. Either way the file opens, and an
    /// erasure zeroes every slot that names the account.
    #[test]
    fn test_two_slots_for_one_account_open_and_are_erased_together() {
        let dir = reseal_dir("two-slots");
        let path = dir.join("account-keys");
        let (a, b, c) = (
            AccountId::from_bytes([1; 16]),
            AccountId::from_bytes([2; 16]),
            AccountId::from_bytes([3; 16]),
        );
        let slot =
            |bytes: &[u8], n: usize| bytes[HEADER + n * SLOT..HEADER + (n + 1) * SLOT].to_vec();
        for case in ["same", "different", "damaged"] {
            let _ = std::fs::remove_file(&path);
            let keys = DataKeys::open(&path, slot_keys(3)).unwrap();
            let key_a = keys.get_or_make(a, 1).unwrap();
            let _ = keys.get_or_make(b, 2).unwrap();
            let _ = keys.get_or_make(c, 3).unwrap();
            drop(keys);
            let mut bytes = std::fs::read(&path).unwrap();
            let second = match case {
                // b's slot becomes a copy of a's.
                "same" => slot(&bytes, 0),
                // b's slot holds b's key, sealed as a's.
                "different" => {
                    let file_key = *slot_keys(3).of(0).unwrap();
                    let key_b = DataKeys::open(&path, slot_keys(3))
                        .unwrap()
                        .get(b)
                        .unwrap()
                        .unwrap();
                    let sealed = Crypt::xchacha20_poly1305()
                        .encrypt_with_aad(&file_key, &key_b[..], a.as_bytes())
                        .unwrap();
                    let mut new = slot(&bytes, 1);
                    new[..16].copy_from_slice(a.as_bytes());
                    new[24..24 + SEALED].copy_from_slice(&sealed);
                    new
                }
                _ => {
                    let mut new = slot(&bytes, 0);
                    new[40] ^= 1;
                    new
                }
            };
            bytes[HEADER + SLOT..HEADER + 2 * SLOT].copy_from_slice(&second);
            std::fs::write(&path, &bytes).unwrap();
            let keys = DataKeys::open(&path, slot_keys(3)).unwrap();
            assert_eq!(keys.slot_number(a), Some(0), "{case}");
            if case == "different" {
                assert!(keys.get(a).is_err(), "{case}");
                assert_eq!(keys.lacking(&[a, c]).unwrap(), [a], "{case}");
            } else {
                assert_eq!(keys.get(a).unwrap().as_deref(), Some(&*key_a), "{case}");
                assert!(keys.lacking(&[a, c]).unwrap().is_empty(), "{case}");
            }
            assert!(keys.get(c).unwrap().is_some(), "{case}");
            keys.destroy(a).unwrap();
            let bytes = std::fs::read(&path).unwrap();
            assert!(slot(&bytes, 0).iter().all(|x| *x == 0), "{case}");
            assert!(slot(&bytes, 1).iter().all(|x| *x == 0), "{case}");
            assert!(keys.get(a).unwrap().is_none(), "{case}");
            drop(keys);
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A live file that lost its end keeps the backup's old slots past it
    /// for the accounts that lack their slot, and a repair writes past the
    /// end to put one back.
    #[test]
    fn test_a_shortened_file_keeps_the_old_slots_and_is_repaired() {
        let dir = reseal_dir("shortened");
        let (path, copy) = (dir.join("account-keys"), dir.join("copy"));
        let (a, b) = (
            AccountId::from_bytes([1; 16]),
            AccountId::from_bytes([2; 16]),
        );
        let keys = DataKeys::open(&path, slot_keys(3)).unwrap();
        let _ = keys.get_or_make(a, 5).unwrap();
        let _ = keys.get_or_make(b, 6).unwrap();
        let _ = keys.settle(100);
        let none = |_: AccountId| -> Result<bool> { Ok(false) };
        let old = keys.backup_bytes(None, &none).unwrap().bytes;
        std::fs::write(&copy, &old).unwrap();
        let short = old[..HEADER + SLOT].to_vec();
        std::fs::write(&path, &short).unwrap();
        let lacking = |id: AccountId| -> Result<bool> { Ok(id == b) };
        let kept = keys.backup_bytes(Some(&old), &lacking).unwrap();
        assert_eq!(kept.damaged, [(1, true)]);
        assert_eq!(kept.bytes, old);
        // Not lacking: the short file is the copy, and nothing is reported.
        let taken = keys.backup_bytes(Some(&old), &none).unwrap();
        assert!(taken.damaged.is_empty());
        assert_eq!(taken.bytes, short);
        let stored = |id: AccountId| Ok(id == a || id == b);
        assert_eq!(keys.repair_slot(b, &copy, &[b], &stored).unwrap(), 1);
        assert_eq!(std::fs::read(&path).unwrap(), old);
        assert!(keys.lacking(&[a, b]).unwrap().is_empty());
        drop(keys);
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

    /// A re-key's copy of the file holds every slot written after it was
    /// read: keys made and destroyed between the copy and its catch-up,
    /// and between that and the switch, read back under the new file key
    /// alone once the copy is in the file's place.
    #[test]
    fn test_slots_written_between_a_rekeys_copy_and_its_switch_are_in_the_copy() {
        let dir = reseal_dir("rekeyed-between");
        let path = dir.join("account-keys");
        let account = |i: u32| {
            let mut bytes = [0u8; 16];
            bytes[..4].copy_from_slice(&(i + 1).to_le_bytes());
            AccountId::from_bytes(bytes)
        };
        let keys = DataKeys::open(&path, slot_keys(3)).unwrap();
        let mut made: Vec<_> = (0..10)
            .map(|i| (account(i), keys.get_or_make(account(i), 5).unwrap()))
            .collect();
        keys.write_rekeyed(1, &[7; 32]).unwrap();
        // Between the copy and the catch-up with writes held.
        made.extend((10..20).map(|i| (account(i), keys.get_or_make(account(i), 6).unwrap())));
        keys.destroy(account(0)).unwrap();
        keys.finish_rekeyed().unwrap();
        // Between the catch-up and the switch.
        made.extend((20..25).map(|i| (account(i), keys.get_or_make(account(i), 7).unwrap())));
        keys.destroy(account(1)).unwrap();
        let next = SlotKeys {
            generation: 1,
            current: Zeroizing::new([7; 32]),
            retiring: None,
        };
        keys.switch_rekeyed(next.clone()).unwrap();
        drop(keys);
        let keys = DataKeys::open(&path, next).unwrap();
        for (i, (who, key)) in made.iter().enumerate() {
            match keys.get(*who).unwrap() {
                Some(read) => {
                    assert!(i > 1, "{i} was destroyed");
                    assert_eq!(*read, **key, "{i}");
                }
                None => assert!(i <= 1, "{i} is lost"),
            }
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A re-key's copy is put in the file's place at the next open only
    /// when it is under the generation the open's keys name and the file is
    /// not: a copy left by a stop before the switch, or one of another
    /// generation, is removed and the file kept.
    #[test]
    fn test_a_rekeys_copy_is_taken_only_under_the_generation_of_the_keys() {
        let dir = reseal_dir("rekeyed-generation");
        let path = dir.join("account-keys");
        let ann = AccountId::from_bytes([1; 16]);
        let next = SlotKeys {
            generation: 1,
            current: Zeroizing::new([7; 32]),
            retiring: None,
        };
        let made = {
            let keys = DataKeys::open(&path, slot_keys(3)).unwrap();
            let made = keys.get_or_make(ann, 5).unwrap();
            keys.write_rekeyed(1, &[7; 32]).unwrap();
            made
        };
        let copy = path.with_extension(REKEYED);
        let saved = std::fs::read(&copy).unwrap();
        // Stopped before the switch: the keys still name generation 0.
        {
            let keys = DataKeys::open(&path, slot_keys(3)).unwrap();
            assert!(!copy.exists());
            assert_eq!(keys.generation(), 0);
            assert_eq!(*keys.get(ann).unwrap().unwrap(), *made);
        }
        // A copy of a generation the keys do not name.
        std::fs::write(&copy, &saved).unwrap();
        {
            let keys = DataKeys::open(
                &path,
                SlotKeys {
                    generation: 2,
                    ..next.clone()
                },
            )
            .unwrap();
            assert!(!copy.exists());
            assert_eq!(keys.generation(), 0);
        }
        // Stopped after the switch, before the copy took the file's place.
        std::fs::write(&copy, &saved).unwrap();
        let keys = DataKeys::open(&path, next).unwrap();
        assert!(!copy.exists());
        assert_eq!(keys.generation(), 1);
        assert_eq!(*keys.get(ann).unwrap().unwrap(), *made);
        drop(keys);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A re-key's switch cut inside its rename over the file, where that
    /// takes two steps: the file removed, the copy not yet renamed. The open
    /// under the new generation takes the copy, and every key reads back.
    #[test]
    fn test_a_rekeys_copy_is_taken_when_the_switch_lost_the_files_name() {
        let dir = reseal_dir("rekeyed-lost-name");
        let path = dir.join("account-keys");
        let ann = AccountId::from_bytes([1; 16]);
        let next = SlotKeys {
            generation: 1,
            current: Zeroizing::new([7; 32]),
            retiring: None,
        };
        let made = {
            let keys = DataKeys::open(&path, slot_keys(3)).unwrap();
            let made = keys.get_or_make(ann, 5).unwrap();
            keys.write_rekeyed(1, &[7; 32]).unwrap();
            keys.finish_rekeyed().unwrap();
            made
        };
        std::fs::remove_file(&path).unwrap();
        let keys = DataKeys::open(&path, next).unwrap();
        assert!(!path.with_extension(REKEYED).exists());
        assert_eq!(keys.generation(), 1);
        assert_eq!(*keys.get(ann).unwrap().unwrap(), *made);
        drop(keys);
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
