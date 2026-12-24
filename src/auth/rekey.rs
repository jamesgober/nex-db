//! Online re-keying: a new root key, and every realm's encryption keys
//! after it, while the database serves calls.
//!
//! A re-key writes the key ring under the new root key first: it holds each
//! realm's lasting keys (the digest keys and audit keys, which never change)
//! and the previous generation's encryption keys. From then on the database
//! opens only with the new key. Each realm then seals new values under the
//! new generation, a pass seals the account store's values and the data key
//! file again, and once nothing the realm may read again is under the old
//! keys (see [`AuthEngine::ready_to_retire`]) the ring is written again
//! without them.

use std::{
    path::Path,
    sync::{PoisonError, RwLock},
};

use crate::{
    auth::{AuthEngine, lasting_keys, retiring_keys},
    core::{
        fs,
        keys::{self, KeyRing, Keys, Retiring, Root},
        record::Seq,
    },
    db::realm_keys,
    error::{Error, Result},
};

/// Where the database's keys stand: see
/// [`Database::key_status`](crate::Database::key_status).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct KeyStatus {
    pub(crate) generation: u32,
    pub(crate) finishing: bool,
    pub(crate) resealed: u64,
    pub(crate) content_sealing: bool,
    pub(crate) content_resealed: u64,
}

impl KeyStatus {
    /// The number of re-keys the database has had.
    #[must_use]
    pub fn generation(&self) -> u32 {
        self.generation
    }

    /// True while a re-key is finishing: the previous keys are still held,
    /// for values not yet sealed again or log records not yet dropped. A
    /// checkpoint ends it; [`Database::rekey`](crate::Database::rekey) is
    /// refused until then.
    #[must_use]
    pub fn finishing(&self) -> bool {
        self.finishing
    }

    /// The account-store values the re-key under way has sealed again in
    /// this process, over every realm (0 once it has finished). A pass
    /// after a restart counts again from 0 and skips what an earlier one
    /// sealed.
    #[must_use]
    pub fn resealed(&self) -> u64 {
        self.resealed
    }

    /// True while content is still being sealed under the current keys:
    /// the conversion of content stored in plaintext before 0.9.18, or
    /// the content part of a re-key. Checkpoints go on with it a few
    /// thousand values at a time;
    /// `Database::encrypt_content`
    /// finishes it at once. False with split auth, where content is stored
    /// in plaintext, and in a build without the content engine.
    #[must_use]
    pub fn content_sealing(&self) -> bool {
        self.content_sealing
    }

    /// The content-store values sealed (from plaintext, or again after a
    /// re-key) in this process, over every space. A pass after a restart
    /// counts again from 0 and skips what an earlier one sealed.
    #[must_use]
    pub fn content_resealed(&self) -> u64 {
        self.content_resealed
    }
}

/// Generations a database can go through: the id of a key holds its
/// generation in 24 bits.
const MAX_GENERATION: u32 = (1 << 24) - 1;

/// Every realm hosted here, through `f`.
pub(crate) type EachRealm<'a> = &'a dyn Fn(&mut dyn FnMut(&AuthEngine) -> Result<()>) -> Result<()>;

/// Switch every realm to a new generation under the root key from `new`:
/// write the key ring and take the new keys. The stores are sealed again
/// after, by [`reseal`].
/// `root` and `keys` are the database's (or the auth process's) root key
/// and key source, replaced here. The caller holds the hosting lock, so no
/// realm is created meanwhile.
///
/// Returns once every realm seals under the new keys; the old keys leave
/// the ring at a later checkpoint ([`retire`]).
pub(crate) fn rekey(
    auth_dir: &Path,
    root: &RwLock<Option<Root>>,
    keys: &RwLock<Keys>,
    new: &Keys,
    each: EachRealm<'_>,
    ship_label: &[u8],
    spaces: Vec<(u32, Retiring)>,
) -> Result<()> {
    let current = keys.read().unwrap_or_else(PoisonError::into_inner).clone();
    if new.in_dir() && current.in_dir() {
        return Err(Error::invalid(
            "keys",
            "the new root key needs a source of its own: Keys::file, Keys::env, or Keys::secret",
        ));
    }
    {
        let mut slot = root.write().unwrap_or_else(PoisonError::into_inner);
        let old = slot.as_ref().ok_or(Error::KeyUnavailable)?;
        if old.ring.as_ref().is_some_and(|r| !r.retiring.is_empty()) {
            return Err(Error::invalid("keys", crate::auth::RETIRING));
        }
        // Every data key must seal again under the new keys after the
        // switch, or every later checkpoint fails and writes stop: read
        // them all first, and change nothing when one is damaged.
        each(&mut |engine| engine.check_data_keys())?;
        let new_key = keys::new_root_key(new, auth_dir)?;
        if new_key.same(&old.key) {
            return Err(Error::invalid(
                "keys",
                "the new root key is the current one",
            ));
        }
        let generation = old
            .generation()
            .checked_add(1)
            .filter(|g| *g <= MAX_GENERATION)
            .ok_or(Error::invalid("keys", "too many re-keys"))?;
        let mut lasting = Vec::new();
        let mut retiring = Vec::new();
        each(&mut |engine| {
            let realm = realm_keys(old, engine.collection());
            lasting.push((engine.collection(), lasting_keys(&realm)));
            retiring.push((engine.collection(), retiring_keys(&realm)));
            Ok(())
        })?;
        retiring.extend(spaces);
        let ring = KeyRing {
            generation,
            ship: old.ship_key(ship_label),
            index: Some(old.index_key(keys::INDEX_LABEL)),
            lasting,
            retiring,
        };
        // The switch: from here the database opens with the new key only.
        keys::write_ring(auth_dir, &new_key, &ring)?;
        crash_point!();
        let next = Root {
            key: new_key,
            ring: Some(ring),
        };
        let switched =
            each(&mut |engine| engine.rekey_switch(&realm_keys(&next, engine.collection())));
        *slot = Some(next);
        *keys.write().unwrap_or_else(PoisonError::into_inner) = new.clone();
        switched?;
    }
    if current.in_dir() {
        // The old key would open nothing written from now on, but it
        // still derives the lasting keys: it does not stay beside the data,
        // nor does a copy a crash left under its `.next` name.
        let key_file = auth_dir.join(keys::KEY_FILE);
        wipe(&fs::next_of(&key_file))?;
        wipe(&key_file)?;
        fs::sync_names(auth_dir)?;
    }
    Ok(())
}

/// Overwrite the file at `path` with zeros, sync it, and remove it. On a
/// file system that writes in place the key's bytes are gone; one that
/// copies on write, or a disk that remaps blocks, may keep them, as for any
/// deleted file.
fn wipe(path: &Path) -> Result<()> {
    use std::io::Write;
    let err = |e| Error::storage("wiping the old key file", e);
    let len = match std::fs::metadata(path) {
        Ok(meta) => meta.len(),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(e) => return Err(err(e)),
    };
    let mut file = std::fs::OpenOptions::new()
        .write(true)
        .open(path)
        .map_err(err)?;
    let zeros = vec![0u8; usize::try_from(len).unwrap_or(0)];
    file.write_all(&zeros)
        .and_then(|()| file.sync_all())
        .map_err(err)?;
    drop(file);
    std::fs::remove_file(path).map_err(err)
}

/// Seal every realm's account store and data key file again under the
/// new keys.
pub(crate) fn reseal(each: EachRealm<'_>) -> Result<()> {
    each(&mut |engine| engine.reseal())
}

/// After a checkpoint whose lowest mark is `floor`: when every realm holds
/// nothing under the retiring keys, and `spaces_ready` says the same of
/// every content space, write the key ring without them, then drop them.
/// See [`AuthEngine::ready_to_retire`] for `replica`. True when the keys
/// were dropped.
pub(crate) fn retire(
    auth_dir: &Path,
    root: &RwLock<Option<Root>>,
    floor: Seq,
    replica: bool,
    each: EachRealm<'_>,
    spaces_ready: bool,
) -> Result<bool> {
    let mut slot = root.write().unwrap_or_else(PoisonError::into_inner);
    let Some(current) = slot.as_mut() else {
        return Ok(false);
    };
    let Some(ring) = current.ring.as_mut() else {
        return Ok(false);
    };
    if ring.retiring.is_empty() || !spaces_ready {
        return Ok(false);
    }
    let mut ready = true;
    each(&mut |engine| {
        ready &= engine.ready_to_retire(floor, replica);
        Ok(())
    })?;
    if !ready {
        return Ok(false);
    }
    let mut next = ring.clone();
    next.retiring.clear();
    keys::write_ring(auth_dir, &current.key, &next)?;
    crash_point!();
    *ring = next;
    each(&mut |engine| engine.retire())?;
    Ok(true)
}
