//! The database root key and where it comes from.
//!
//! The auth engine derives its keys from one 32-byte root key with keyed
//! BLAKE3 and a fixed label per use. The root key comes from a [`Keys`]
//! source: a key file in the database directory (the default), a key file
//! elsewhere, an environment variable, the operating system's credential
//! store (feature `vault`), or key bytes the application holds in memory. Keeping the key outside the directory means a copy of the
//! directory alone, or a backup of it, opens nothing.
//!
//! The directory keeps a key check, `auth/key.check`: a keyed hash of the
//! root key, which reveals nothing about it. Opening with a different key
//! fails with [`Error::KeyUnavailable`] before anything is decrypted, rather
//! than as damage later. A missing or damaged key file of an existing
//! database also keeps it closed: a new key would make every stored digest
//! and sealed record unreadable.
//!
//! A database re-keyed at least once (`Database::rekey`) keeps a key ring,
//! `auth/keyring`, sealed under a key derived from the current root key. It holds what the root key no longer gives: the keys
//! each realm keeps across re-keys (the digest keys of values nex-db cannot
//! compute again, and the audit keys), the shipment key, the content index
//! key, and, until every
//! value sealed under them has been sealed again, the previous generation's
//! encryption keys. When the ring is there, opening it is the key check.

// Without auth, only the shipment key is taken from the root key: the
// re-key parts are unused.
#![cfg_attr(not(feature = "auth"), allow(dead_code))]

use std::{
    fmt,
    path::{Path, PathBuf},
};

use crypt_io::Zeroizing;

use super::fs;
use crate::error::{Error, Result};

/// Label of the content index key, derived from the root key of the first
/// generation and kept in the key ring from then on. Here, not with the
/// content keys, because a re-key writes it into the ring in every build,
/// with or without the content engine, so the ring is the same.
pub(crate) const INDEX_LABEL: &[u8] = b"nex-db 2026 content index";
/// Key file name, inside `auth/`.
pub(crate) const KEY_FILE: &str = "keys";

/// Key check file name, inside `auth/`.
pub(crate) const CHECK_FILE: &str = "key.check";

/// Label of the key check.
const CHECK_LABEL: &[u8] = b"nex-db 2026 root key check";

/// Key ring file name, inside `auth/`.
pub(crate) const RING_FILE: &str = "keyring";
const RING_MAGIC: &[u8; 8] = b"NXDBRING";
/// Format 2 adds the content index key; format 1 is still read.
const RING_FORMAT: u16 = 2;
/// The format before the content index key.
const RING_FORMAT_1: u16 = 1;
/// Format 2 with one more byte, of flags (0.9.57): written only while a
/// flag is set, so every other ring stays format 2, which earlier versions
/// read.
const RING_FORMAT_3: u16 = 3;
/// Flag of format 3: the ring is a read replica's, whose re-key has not
/// finished (see [`KeyRing::replica`]).
const RING_REPLICA: u8 = 1;
/// Magic, format, generation: the key ring's associated data.
const RING_HEADER: usize = 8 + 2 + 4;
/// Label of the key the key ring is sealed under.
const RING_LABEL: &[u8] = b"nex-db 2026 key ring";
/// Keys a realm keeps across re-keys.
pub(crate) const LASTING: usize = 9;
/// Realms a key ring holds at most: the default and 15 more, with room.
const RING_REALMS: usize = 64;

/// Where a database's root key comes from. Give it to
/// [`Builder::keys`](crate::Builder::keys).
///
/// ```no_run
/// # fn main() -> nex_db::Result<()> {
/// let db = nex_db::Database::builder("data/site")
///     .keys(nex_db::Keys::file("/etc/site/nex-db.key"))
///     .open()?;
/// # let _ = db;
/// # Ok(())
/// # }
/// ```
#[derive(Clone, PartialEq, Eq)]
pub struct Keys(Source);

#[derive(Clone)]
enum Source {
    Directory,
    File(PathBuf),
    Env(String),
    #[cfg(feature = "vault")]
    Vault(String),
    Secret(Zeroizing<[u8; 32]>),
}

impl PartialEq for Source {
    fn eq(&self, other: &Self) -> bool {
        match (self, other) {
            (Source::Directory, Source::Directory) => true,
            (Source::File(a), Source::File(b)) => a == b,
            (Source::Env(a), Source::Env(b)) => a == b,
            #[cfg(feature = "vault")]
            (Source::Vault(a), Source::Vault(b)) => a == b,
            // In constant time: the key is a secret.
            (Source::Secret(a), Source::Secret(b)) => {
                a.iter()
                    .zip(b.iter())
                    .fold(0u8, |acc, (x, y)| acc | (x ^ y))
                    == 0
            }
            _ => false,
        }
    }
}

impl Eq for Source {}

impl Keys {
    /// A key file inside the database directory, `auth/keys`, created with
    /// the database. The default.
    ///
    /// Anyone who can read the directory holds the key, and anyone who can
    /// write it can change the files and make the database's checks agree:
    /// the records, the state record, and each backup's record are all
    /// authenticated under this key. So is a copy of the directory, a
    /// backup of it, or a disk image. Keep the key elsewhere (a file
    /// outside the directory, the environment, the credential store, or a
    /// secret derived and passed in with [`Keys::secret`]) wherever the
    /// directory, its copies, or its backups can be read or written by
    /// anyone the key must be kept from.
    #[must_use]
    pub fn in_directory() -> Keys {
        Keys(Source::Directory)
    }

    /// A key file at `path`, outside the database directory. Created (owner
    /// read and write only on Unix) when a new database is created and the
    /// file does not exist yet; for an existing database it must be there.
    #[must_use]
    pub fn file(path: impl Into<PathBuf>) -> Keys {
        Keys(Source::File(path.into()))
    }

    /// The root key in the environment variable `var`, as 64 hexadecimal
    /// characters. Make one with any source of 32 random bytes; the variable
    /// must be set for a new database too.
    #[must_use]
    pub fn env(var: impl Into<String>) -> Keys {
        Keys(Source::Env(var.into()))
    }

    /// The root key in the operating system's credential store under
    /// `name`, as 64 hexadecimal characters, read through key-vault's
    /// `OsFetch`: a generic credential in Credential Manager on Windows, a
    /// generic password whose service is `name` in the Keychain on macOS,
    /// and the systemd credential `name` (`$CREDENTIALS_DIRECTORY/name`)
    /// on Linux and other Unix systems. Nothing about the key is in the
    /// configuration but its name. The secret must be there for a new
    /// database too; a missing one, a name the store cannot hold (empty,
    /// over 255 bytes, with a control character, `/` or `\`), or a secret
    /// that is not 64 hexadecimal characters is [`Error::KeyUnavailable`]
    /// at open. Feature `vault`.
    ///
    /// Storing one (a key of 32 random bytes as hexadecimal):
    ///
    /// - Windows: `cmdkey /generic:nex-db.site /user:nex-db /pass:<hex>`
    /// - macOS: `security add-generic-password -s nex-db.site -a nex-db -w
    ///   <hex>`, then run the program once where someone can answer the
    ///   Keychain's prompt and choose Always Allow. The read never prompts
    ///   itself: a program not yet allowed, or a locked keychain, gets
    ///   `KeyUnavailable` at once
    /// - Linux: `LoadCredential=nex-db.site:/path/to/key` or
    ///   `LoadCredentialEncrypted=` (from `systemd-creds encrypt`) in the
    ///   service's unit
    ///
    /// With split auth the auth process reads the store itself, so the
    /// application never holds the key.
    ///
    /// ```no_run
    /// # fn main() -> nex_db::Result<()> {
    /// let db = nex_db::Database::builder("data/site")
    ///     .keys(nex_db::Keys::vault("nex-db.site"))
    ///     .open()?;
    /// # let _ = db;
    /// # Ok(())
    /// # }
    /// ```
    #[cfg(feature = "vault")]
    #[must_use]
    pub fn vault(name: impl Into<String>) -> Keys {
        Keys(Source::Vault(name.into()))
    }

    /// The root key as 32 bytes the application holds, for a key derived
    /// from a secret of its own or fetched from a key service. The key is
    /// copied into memory nex-db overwrites when the last copy is dropped,
    /// and `key` is overwritten with zeros, so the caller keeps no copy.
    /// Nothing is written to disk: the same bytes must be given at every
    /// open, and a database created with them opens with nothing else.
    ///
    /// A key of 32 zero bytes is refused at open with
    /// [`Error::KeyUnavailable`]: it is a buffer that was never filled.
    /// With split auth it is refused too, as [`Keys::env`] is: the auth
    /// process would have to take the key from the application.
    ///
    /// ```
    /// let mut key = [7u8; 32]; // derived from the application's secret
    /// let keys = nex_db::Keys::secret(&mut key);
    /// assert_eq!(key, [0u8; 32]);
    /// assert_eq!(format!("{keys:?}"), "Keys::secret(..)");
    /// ```
    #[must_use]
    pub fn secret(key: &mut [u8; 32]) -> Keys {
        let mut held = Zeroizing::new([0u8; 32]);
        held.copy_from_slice(key);
        // Through the caller's own reference: the write cannot be dropped.
        key.fill(0);
        Keys(Source::Secret(held))
    }
}

impl Default for Keys {
    fn default() -> Self {
        Keys::in_directory()
    }
}

impl fmt::Debug for Keys {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // Names where the key is, never the key.
        match &self.0 {
            Source::Directory => f.write_str("Keys::in_directory()"),
            Source::File(path) => write!(f, "Keys::file({})", path.display()),
            Source::Env(var) => write!(f, "Keys::env({var})"),
            #[cfg(feature = "vault")]
            Source::Vault(name) => write!(f, "Keys::vault({name})"),
            Source::Secret(_) => f.write_str("Keys::secret(..)"),
        }
    }
}

/// Get the root key from `keys` for the database whose auth directory is
/// `auth_dir`, creating it when the source allows and the database is new,
/// and check it against the directory's key check.
///
/// # Errors
///
/// [`Error::KeyUnavailable`] when the key cannot be read, is malformed, or
/// is not the key this database was created with.
pub(crate) fn root_key(keys: &Keys, auth_dir: &Path, new_database: bool) -> Result<Root> {
    #[cfg(feature = "split-auth")]
    let _ = LOADED.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    // `auth` is owner-only: narrowed here when this process's user owns it,
    // and reported at open while group or others can read it.
    fs::narrow(auth_dir, 0o700);
    let root = match &keys.0 {
        Source::Directory => {
            let path = auth_dir.join(KEY_FILE);
            if new_database {
                create_file_if_missing(&path)?;
            }
            load_file(&path)?
        }
        Source::File(path) => {
            if new_database {
                create_file_if_missing(path)?;
            }
            load_file(path)?
        }
        Source::Env(var) => from_env(var)?,
        #[cfg(feature = "vault")]
        Source::Vault(name) => from_vault(name)?,
        Source::Secret(key) => from_secret(key)?,
    };
    let ring = check(&root, auth_dir)?;
    Ok(Root {
        key: root,
        ring,
        id: read_id(auth_dir)?,
    })
}

/// The database id file, inside `auth/` (0.9.57).
pub(crate) const ID_FILE: &str = "id";

/// A database's id: 16 random bytes drawn when it is made, kept in
/// `auth/id` in plain form and read without the key. Every MAC that
/// authenticates the database's state binds it, so two databases under one
/// root key cannot swap records or stores; the file itself needs no MAC, as
/// changing it fails every one of those checks.
#[derive(Clone, Copy, Default, PartialEq, Eq)]
pub(crate) struct DbId(pub(crate) [u8; 16]);

impl std::fmt::Debug for DbId {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("DbId(..)")
    }
}

/// The id in `auth_dir`. A missing or malformed file gives an id of zeros,
/// which no database made by 0.9.57 or later has: every check bound to it
/// then fails, and the database stays closed until
/// [`reauthenticate`](crate::reauthenticate).
pub(crate) fn read_id(auth_dir: &Path) -> Result<DbId> {
    Ok(fs::read_optional(&auth_dir.join(ID_FILE))?
        .and_then(|bytes| <[u8; 16]>::try_from(bytes.as_slice()).ok())
        .map_or(DbId([0; 16]), DbId))
}

/// Write `id` to `auth_dir`.
pub(crate) fn write_id(auth_dir: &Path, id: DbId) -> Result<()> {
    fs::create_dir(auth_dir)?;
    fs::write_atomic(&auth_dir.join(ID_FILE), &id.0)
}

/// Draw a new id and write it to `auth_dir`, unless a whole one is there:
/// a first open that a crash stopped keeps the id it drew.
pub(crate) fn create_id(auth_dir: &Path) -> Result<DbId> {
    let found = read_id(auth_dir)?;
    if found.0 != [0; 16] {
        return Ok(found);
    }
    let id = draw_id()?;
    write_id(auth_dir, id)?;
    Ok(id)
}

/// A new database id, not written anywhere yet.
pub(crate) fn draw_id() -> Result<DbId> {
    let drawn = crypt_io::generate_key().map_err(|e| Error::storage("drawing random bytes", e))?;
    let mut id = [0u8; 16];
    id.copy_from_slice(&drawn[..16]);
    Ok(DbId(id))
}

/// A key for one purpose, derived from `base` and bound to the database
/// `id` and to `scope` (a realm and store, say): each part goes in with
/// its length in front, so no two inputs read alike.
pub(crate) fn bound_key(
    base: &[u8; 32],
    purpose: &[u8],
    id: &DbId,
    scope: &[u8],
) -> Zeroizing<[u8; 32]> {
    let mut input = Zeroizing::new(Vec::with_capacity(8 + purpose.len() + 16 + scope.len()));
    input.extend_from_slice(&(purpose.len() as u32).to_le_bytes());
    input.extend_from_slice(purpose);
    input.extend_from_slice(&(id.0.len() as u32).to_le_bytes());
    input.extend_from_slice(&id.0);
    input.extend_from_slice(&(scope.len() as u32).to_le_bytes());
    input.extend_from_slice(scope);
    Zeroizing::new(crypt_io::mac::blake3_keyed(base, &input))
}

/// Get a new root key for a re-key from `keys`, creating a key file that
/// is not there yet; its own key check is not consulted.
///
/// # Errors
///
/// [`Error::KeyUnavailable`] when the key cannot be read or is malformed.
pub(crate) fn new_root_key(keys: &Keys, auth_dir: &Path) -> Result<RootKey> {
    match &keys.0 {
        Source::Directory => {
            let path = auth_dir.join(KEY_FILE);
            create_file_if_missing(&path)?;
            load_file(&path)
        }
        Source::File(path) => {
            create_file_if_missing(path)?;
            load_file(path)
        }
        Source::Env(var) => from_env(var),
        #[cfg(feature = "vault")]
        Source::Vault(name) => from_vault(name),
        Source::Secret(key) => from_secret(key),
    }
}

/// Root keys this process has loaded (or tried to): none, in an application
/// that opens its databases with split auth.
#[cfg(feature = "split-auth")]
static LOADED: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

/// How many times this process has loaded a root key, for tests of split
/// auth: the application process never does.
#[cfg(feature = "split-auth")]
#[doc(hidden)]
#[must_use]
pub fn root_keys_loaded() -> u64 {
    LOADED.load(std::sync::atomic::Ordering::Relaxed)
}

impl Keys {
    /// The key file this source names outside the database directory, if
    /// it names one.
    pub(crate) fn key_file_path(&self) -> Option<&Path> {
        match &self.0 {
            Source::File(path) => Some(path),
            _ => None,
        }
    }

    /// The source as the auth process's hello carries it: a kind (1 the
    /// directory, 2 a file, 3 a variable, 4 a credential store name) and
    /// its name.
    #[cfg(feature = "split-auth")]
    pub(crate) fn wire(&self) -> Result<(u8, Option<&str>)> {
        Ok(match &self.0 {
            Source::Directory => (1, None),
            Source::File(path) => (
                2,
                Some(
                    path.to_str()
                        .ok_or(Error::invalid("key file", "must be UTF-8 with split auth"))?,
                ),
            ),
            // The auth process reads the store itself: the application
            // holds only the name.
            #[cfg(feature = "vault")]
            Source::Vault(name) => (4, Some(name.as_str())),
            // The auth process inherits its environment from the application,
            // so a key in the environment is in the application too: refused,
            // since keeping the key out of the application is the point.
            Source::Env(_) => {
                return Err(Error::invalid(
                    "keys",
                    "Keys::env leaves the root key in the application's environment; use Keys::file or Keys::in_directory with split auth",
                ));
            }
            // The auth process would have to take the key from the
            // application, which then held it.
            Source::Secret(_) => {
                return Err(Error::invalid(
                    "keys",
                    "Keys::secret holds the root key in the application; use Keys::file or Keys::in_directory with split auth",
                ));
            }
        })
    }
}

impl Keys {
    /// Whether the key is a file inside the database directory.
    pub(crate) fn in_dir(&self) -> bool {
        matches!(self.0, Source::Directory)
    }

    /// The source from the auth process's hello: the inverse of `wire`.
    #[cfg(feature = "split-auth")]
    pub(crate) fn from_wire(kind: u8, name: Option<&str>) -> Result<Keys> {
        match (kind, name) {
            (1, None) => Ok(Keys::in_directory()),
            (2, Some(path)) => Ok(Keys::file(path)),
            #[cfg(feature = "vault")]
            (4, Some(name)) => Ok(Keys::vault(name)),
            _ => Err(Error::invalid("keys", "unknown key source")),
        }
    }
}

/// Compare `root` with the directory's key check, writing the check when
/// there is none (a new database, or one from 0.1 or 0.2). With a key ring
/// the ring is the check: it opens only with the current root key. Returns
/// the ring.
fn check(root: &RootKey, auth_dir: &Path) -> Result<Option<KeyRing>> {
    let path = auth_dir.join(CHECK_FILE);
    let expected = root.derive(CHECK_LABEL);
    if let Some(ring) = read_ring(auth_dir, root)? {
        // A re-key writes the ring first, then the check: a crash between
        // leaves the check of the previous key.
        if fs::read_optional(&path)?.is_none_or(|stored| stored[..] != expected[..]) {
            fs::write_atomic(&path, &expected[..])?;
        }
        return Ok(Some(ring));
    }
    match fs::read_optional(&path)? {
        Some(stored) if stored[..] == expected[..] => Ok(None),
        Some(_) => Err(Error::KeyUnavailable),
        None => fs::write_atomic(&path, &expected[..]).map(|()| None),
    }
}

/// The key ring's checks at open, before any store opens: one function
/// for the application process and the auth process, so split auth refuses
/// what an embedded open refuses (D-338).
///
/// - A re-key a version before 0.9.57 began and did not finish (see
///   [`KeyRing::begun_by_an_earlier_version`]). That version finishes it;
///   taken over here, the previous keys could go while values still need
///   them. Refused under `reauthenticate` too.
/// - A replica's directory whose re-key has not finished: its ring still
///   holds the previous seal keys. Only a replica opens it
///   (`opens_replica`), or `reauthenticate`, which makes it a primary's
///   (`opens_replica` too: it accepts the directory).
///
/// # Errors
///
/// [`Error::RekeyUnfinished`] for either.
pub(crate) fn check_ring_at_open(
    ring: Option<&KeyRing>,
    new_database: bool,
    opens_replica: bool,
) -> Result<()> {
    let Some(ring) = ring else {
        return Ok(());
    };
    if !new_database && ring.begun_by_an_earlier_version() {
        return Err(Error::RekeyUnfinished { replica: false });
    }
    if !opens_replica && ring.replica {
        return Err(Error::RekeyUnfinished { replica: true });
    }
    Ok(())
}

/// The keys one realm keeps across re-keys, in the order the auth engine
/// names them.
#[derive(Clone)]
pub(crate) struct Lasting(pub(crate) [Zeroizing<[u8; 32]>; LASTING]);

/// The previous generation's encryption keys of one realm: its log seal key
/// and its file key.
#[derive(Clone)]
pub(crate) struct Retiring {
    pub(crate) generation: u32,
    pub(crate) seal: Zeroizing<[u8; 32]>,
    pub(crate) file: Zeroizing<[u8; 32]>,
}

impl Retiring {
    /// The same keys without the log seal key (zeros in the ring): a
    /// re-key of a database that is not a replica flushes every store to
    /// its switch with writes held, so no log section under the previous
    /// seal key is ever read again, and the key leaves the ring at the
    /// switch. Only the file key stays, for values at rest.
    pub(crate) fn without_seal(&self) -> Retiring {
        Retiring {
            seal: Zeroizing::new([0u8; 32]),
            ..self.clone()
        }
    }

    /// The log seal key, unless it left the ring ([`without_seal`](Self::without_seal)).
    pub(crate) fn seal_key(&self) -> Option<&[u8; 32]> {
        (*self.seal != [0u8; 32]).then_some(&*self.seal)
    }
}

/// The id of a key of kind `kind` (the low byte) in key generation
/// `generation`: generation 0 keeps the ids from before re-keying.
pub(crate) fn generation_id(kind: u32, generation: u32) -> u32 {
    (generation << 8) | kind
}

/// The key `id` names among `current` (of `generation`) and `retiring`.
/// [`Error::KeyUnavailable`] for a generation this process does not hold.
pub(crate) fn key_of<'k>(
    id: u32,
    kind: u32,
    generation: u32,
    current: &'k [u8; 32],
    retiring: Option<(u32, &'k [u8; 32])>,
) -> Result<&'k [u8; 32]> {
    if id & 0xff != kind {
        return Err(Error::corrupt("a key id", 0));
    }
    let wanted = id >> 8;
    if wanted == generation {
        return Ok(current);
    }
    match retiring {
        Some((g, key)) if g == wanted => Ok(key),
        _ => Err(Error::KeyUnavailable),
    }
}

/// A database's key ring: what the current root key does not give.
#[derive(Clone)]
pub(crate) struct KeyRing {
    /// The current generation: the number of re-keys.
    pub(crate) generation: u32,
    /// The shipment key of read replicas.
    pub(crate) ship: Zeroizing<[u8; 32]>,
    /// The key the content stores' keyed digests come from: kept from the
    /// first generation, as the stored digests cannot be computed again
    /// under another key. `None` in a ring of format 1, which was written
    /// before it: the current root key then gives it.
    pub(crate) index: Option<Zeroizing<[u8; 32]>>,
    /// Each realm's lasting keys, by collection, for the realms that
    /// existed at a re-key.
    pub(crate) lasting: Vec<(u32, Lasting)>,
    /// The previous generation's encryption keys, by collection, while
    /// values sealed under them may remain.
    pub(crate) retiring: Vec<(u32, Retiring)>,
    /// A read replica's ring whose re-key has not finished (0.9.57): it
    /// still holds the previous seal keys, for what its primary wrote
    /// before its own re-key. A normal open of the directory refuses it;
    /// `reauthenticate` makes it a primary's. Cleared with `retiring`.
    pub(crate) replica: bool,
}

impl KeyRing {
    /// True when the ring holds a re-key that a version before 0.9.57
    /// began, or that such a version re-keyed again after a later one, and
    /// that has not finished. That version finishes it: 0.9.57 refuses to
    /// take it over (`Error::RekeyUnfinished`).
    ///
    /// What each version writes at a re-key's switch, in a ring sealed
    /// under the new root key, so that no one without that key can write
    /// one:
    /// - 0.9.55 and 0.9.56: format 2; every retiring entry keeps its log
    ///   seal key.
    /// - 0.9.57 on a primary: format 2; every retiring entry's log seal key
    ///   is zero ([`Retiring::without_seal`]).
    /// - 0.9.57 on a read replica: format 3 with the replica flag; the seal
    ///   keys stay until the re-key finishes. `reauthenticate` writes a
    ///   primary's ring without them.
    ///
    /// Without retiring keys there is no re-key under way.
    pub(crate) fn begun_by_an_earlier_version(&self) -> bool {
        !self.replica
            && self
                .retiring
                .iter()
                .any(|(_, keys)| keys.seal_key().is_some())
    }

    fn encode(&self) -> Result<Zeroizing<Vec<u8>>> {
        let too_many = || Error::invalid("key ring", "too many realms");
        if self.lasting.len() > RING_REALMS || self.retiring.len() > RING_REALMS {
            return Err(too_many());
        }
        let mut plain = Zeroizing::new(Vec::with_capacity(
            40 + self.lasting.len() * (4 + 32 * LASTING) + self.retiring.len() * 72,
        ));
        plain.extend_from_slice(&self.ship[..]);
        plain.extend_from_slice(&(self.lasting.len() as u16).to_le_bytes());
        for (collection, lasting) in &self.lasting {
            plain.extend_from_slice(&collection.to_le_bytes());
            for key in &lasting.0 {
                plain.extend_from_slice(&key[..]);
            }
        }
        plain.extend_from_slice(&(self.retiring.len() as u16).to_le_bytes());
        for (collection, retiring) in &self.retiring {
            plain.extend_from_slice(&collection.to_le_bytes());
            plain.extend_from_slice(&retiring.generation.to_le_bytes());
            plain.extend_from_slice(&retiring.seal[..]);
            plain.extend_from_slice(&retiring.file[..]);
        }
        let index = self
            .index
            .as_ref()
            .ok_or(Error::invalid("key ring", "no content index key"))?;
        plain.extend_from_slice(&index[..]);
        if self.replica {
            plain.push(RING_REPLICA);
        }
        Ok(plain)
    }

    /// The format this ring is written in.
    fn format(&self) -> u16 {
        if self.replica {
            RING_FORMAT_3
        } else {
            RING_FORMAT
        }
    }

    fn decode(generation: u32, format: u16, plain: &[u8]) -> Result<KeyRing> {
        let corrupt = || Error::corrupt("the key ring", 0);
        let mut at = 0usize;
        let mut take = |n: usize| -> Result<&[u8]> {
            let part = plain.get(at..at + n).ok_or_else(corrupt)?;
            at += n;
            Ok(part)
        };
        let key = |bytes: &[u8]| -> Zeroizing<[u8; 32]> {
            let mut key = Zeroizing::new([0u8; 32]);
            key.copy_from_slice(bytes);
            key
        };
        let ship = key(take(32)?);
        let count = usize::from(u16::from_le_bytes(
            take(2)?.try_into().map_err(|_| corrupt())?,
        ));
        if count > RING_REALMS {
            return Err(corrupt());
        }
        let mut lasting = Vec::with_capacity(count);
        for _ in 0..count {
            let collection = u32::from_le_bytes(take(4)?.try_into().map_err(|_| corrupt())?);
            let mut keys: [Zeroizing<[u8; 32]>; LASTING] =
                std::array::from_fn(|_| Zeroizing::new([0u8; 32]));
            for slot in &mut keys {
                *slot = key(take(32)?);
            }
            lasting.push((collection, Lasting(keys)));
        }
        let count = usize::from(u16::from_le_bytes(
            take(2)?.try_into().map_err(|_| corrupt())?,
        ));
        if count > RING_REALMS {
            return Err(corrupt());
        }
        let mut retiring = Vec::with_capacity(count);
        for _ in 0..count {
            let collection = u32::from_le_bytes(take(4)?.try_into().map_err(|_| corrupt())?);
            let generation = u32::from_le_bytes(take(4)?.try_into().map_err(|_| corrupt())?);
            let seal = key(take(32)?);
            let file = key(take(32)?);
            retiring.push((
                collection,
                Retiring {
                    generation,
                    seal,
                    file,
                },
            ));
        }
        let index = match format {
            RING_FORMAT_1 => None,
            _ => Some(key(take(32)?)),
        };
        let replica = match format {
            RING_FORMAT_3 => match take(1)?[0] {
                RING_REPLICA => true,
                _ => return Err(corrupt()),
            },
            _ => false,
        };
        if at != plain.len() {
            return Err(corrupt());
        }
        Ok(KeyRing {
            generation,
            ship,
            index,
            lasting,
            retiring,
            replica,
        })
    }
}

fn ring_header_of(format: u16, generation: u32) -> [u8; RING_HEADER] {
    let mut header = [0u8; RING_HEADER];
    header[..8].copy_from_slice(RING_MAGIC);
    header[8..10].copy_from_slice(&format.to_le_bytes());
    header[10..].copy_from_slice(&generation.to_le_bytes());
    header
}

/// The key generation the key ring at `path` names, read from its header
/// without the key: 0 when there is none (a database never re-keyed). A
/// re-key moves it on even when it goes back to an earlier root key, which
/// the key check (of the root key alone) does not tell.
pub(crate) fn ring_generation(path: &Path) -> Result<u32> {
    let Some(bytes) = fs::read_optional(path)? else {
        return Ok(0);
    };
    match bytes.get(..RING_HEADER) {
        Some(header) if &header[..8] == RING_MAGIC => Ok(u32::from_le_bytes([
            header[10], header[11], header[12], header[13],
        ])),
        _ => Err(Error::corrupt("the key ring", 0)),
    }
}

/// The key ring in `auth_dir`, opened with `root`: `None` when there is
/// none (a database never re-keyed).
///
/// # Errors
///
/// [`Error::KeyUnavailable`] when the ring does not open with `root`: it
/// is another key, or the ring was changed.
pub(crate) fn read_ring(auth_dir: &Path, root: &RootKey) -> Result<Option<KeyRing>> {
    let Some(bytes) = fs::read_optional(&auth_dir.join(RING_FILE))? else {
        return Ok(None);
    };
    let header = bytes.get(..RING_HEADER).ok_or(Error::KeyUnavailable)?;
    let format = u16::from_le_bytes([header[8], header[9]]);
    if &header[..8] != RING_MAGIC
        || !(format == RING_FORMAT || format == RING_FORMAT_1 || format == RING_FORMAT_3)
    {
        return Err(Error::corrupt("the key ring", 0));
    }
    let generation =
        u32::from_le_bytes(header[10..].try_into().map_err(|_| Error::KeyUnavailable)?);
    let plain = Zeroizing::new(
        crypt_io::Crypt::xchacha20_poly1305()
            .decrypt_with_aad(&root.derive(RING_LABEL)[..], &bytes[RING_HEADER..], header)
            .map_err(|_| Error::KeyUnavailable)?,
    );
    KeyRing::decode(generation, format, &plain).map(Some)
}

/// Write `ring` to `auth_dir` sealed under `root`, then `root`'s key check.
pub(crate) fn write_ring(auth_dir: &Path, root: &RootKey, ring: &KeyRing) -> Result<()> {
    let header = ring_header_of(ring.format(), ring.generation);
    let sealed = crypt_io::Crypt::xchacha20_poly1305()
        .encrypt_with_aad(&root.derive(RING_LABEL)[..], &ring.encode()?, &header)
        .map_err(|e| Error::storage("sealing the key ring", e))?;
    let mut bytes = Vec::with_capacity(RING_HEADER + sealed.len());
    bytes.extend_from_slice(&header);
    bytes.extend_from_slice(&sealed);
    fs::write_atomic(&auth_dir.join(RING_FILE), &bytes)?;
    crash_point!();
    fs::write_atomic(&auth_dir.join(CHECK_FILE), &root.derive(CHECK_LABEL)[..])
}

/// A database's root key and its key ring.
pub(crate) struct Root {
    pub(crate) key: RootKey,
    pub(crate) ring: Option<KeyRing>,
    /// The database id, read from `auth/id` with the key.
    pub(crate) id: DbId,
}

/// Label of the shipment key a primary's re-key takes from the new root
/// key (0.9.59). Before the first re-key the root key gives it under the
/// first label (`replica::KEY_LABEL`), as before.
pub(crate) const SHIP_LABEL_NEXT: &[u8] = b"nex-db replication stream v2";

/// The shipment keys of a database (see [`Root::ship_keys`]).
#[derive(Clone)]
pub(crate) struct ShipKeys {
    /// The key shipments are written under.
    pub(crate) current: Zeroizing<[u8; 32]>,
    /// True when `current` is one a re-key took ([`SHIP_LABEL_NEXT`]):
    /// shipments under it say so in their version, so that a replica
    /// without it answers that it needs a re-key.
    pub(crate) taken_at_rekey: bool,
    /// The other key a replica takes, if any.
    pub(crate) next: Option<Zeroizing<[u8; 32]>>,
}

/// Label of the content root key, derived from the database's root key.
pub(crate) const CONTENT_ROOT_LABEL: &[u8] = b"nex-db 2026 content root";
/// Label of a generation's state base, derived from its content root key.
const STATE_BASE_LABEL: &[u8] = b"nex-db 2026 authenticated state";
/// Purpose of the state record's key, derived from the state base.
const STATE_PURPOSE: &[u8] = b"state record";

/// The key the state record and a backup's record are checked under
/// (0.9.57): the current generation's only. A key of another generation
/// never counts, so whoever holds an older root key cannot write them; a
/// re-key writes the next generation's record before its switch.
pub(crate) struct StateKeys {
    pub(crate) current: Zeroizing<[u8; 32]>,
}

impl StateKeys {
    /// The state key of database `id` under the content root key
    /// `content_root` of key generation `generation`. The generation is
    /// bound too: after a re-key back to an earlier root key, files of the
    /// generation that used it before do not count.
    pub(crate) fn of(content_root: &RootKey, id: &DbId, generation: u32) -> StateKeys {
        StateKeys {
            current: bound_key(
                &content_root.derive(STATE_BASE_LABEL),
                STATE_PURPOSE,
                id,
                &generation.to_le_bytes(),
            ),
        }
    }
}

impl Root {
    /// The content root key of this generation.
    pub(crate) fn content_root_key(&self) -> RootKey {
        self.key.sub(CONTENT_ROOT_LABEL)
    }

    /// The state keys of database `id` ([`StateKeys::of`]).
    pub(crate) fn state_keys(&self, id: &DbId) -> StateKeys {
        StateKeys::of(&self.content_root_key(), id, self.generation())
    }
}

impl std::fmt::Debug for Root {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Root(..)")
    }
}

/// One realm's keys: its root key of the current generation, and what the
/// key ring holds for it.
pub(crate) struct RealmKeys {
    pub(crate) root: RootKey,
    pub(crate) generation: u32,
    pub(crate) lasting: Option<Lasting>,
    pub(crate) retiring: Option<Retiring>,
    /// The database id, which a realm's store state binds. A space's keys
    /// carry zeros: a content store keeps no such state.
    pub(crate) id: DbId,
}

impl Root {
    /// The current generation: 0 until the first re-key.
    pub(crate) fn generation(&self) -> u32 {
        self.ring.as_ref().map_or(0, |r| r.generation)
    }

    /// The keys of realm `collection`, whose root key is the database's
    /// (`default`) or derived from it with `label`.
    pub(crate) fn realm(&self, collection: u32, label: Option<&[u8]>) -> RealmKeys {
        let root = match label {
            Some(label) => self.key.sub(label),
            None => RootKey(self.key.0.clone()),
        };
        let ring = self.ring.as_ref();
        RealmKeys {
            root,
            id: self.id,
            generation: self.generation(),
            lasting: ring.and_then(|r| {
                r.lasting
                    .iter()
                    .find(|(c, _)| *c == collection)
                    .map(|(_, l)| l.clone())
            }),
            retiring: ring.and_then(|r| {
                r.retiring
                    .iter()
                    .find(|(c, _)| *c == collection)
                    .map(|(_, l)| l.clone())
            }),
        }
    }

    /// The shipment key: the root key's until the first re-key, then the
    /// one the ring keeps. Up to 0.9.58 a re-key kept it; since 0.9.59 a
    /// primary's re-key replaces it with one from the new root key
    /// ([`SHIP_LABEL_NEXT`]).
    pub(crate) fn ship_key(&self, label: &[u8]) -> Zeroizing<[u8; 32]> {
        match &self.ring {
            Some(ring) => ring.ship.clone(),
            None => self.key.derive(label),
        }
    }

    /// The shipment keys a replica takes: the ring's (or the root key's),
    /// and, after a re-key, the one a primary of 0.9.59 or later re-keyed
    /// with the same root key uses, when it differs. A shipment under the
    /// second makes it the ring's ([`KeyRing::ship`]).
    pub(crate) fn ship_keys(&self, label: &[u8]) -> ShipKeys {
        let current = self.ship_key(label);
        let taken = self.ring.as_ref().map(|_| self.key.derive(SHIP_LABEL_NEXT));
        let taken_at_rekey = taken.as_ref().is_some_and(|t| t[..] == current[..]);
        ShipKeys {
            current,
            taken_at_rekey,
            next: taken.filter(|_| !taken_at_rekey),
        }
    }

    /// The content index key: kept in the ring once there is one of format
    /// 2, and until then the current root key's (a ring of format 1 was
    /// written before the content stores used it, and the next re-key
    /// keeps what this returns).
    pub(crate) fn index_key(&self, label: &[u8]) -> Zeroizing<[u8; 32]> {
        match self.ring.as_ref().and_then(|ring| ring.index.as_ref()) {
            Some(index) => index.clone(),
            None => self.key.derive(label),
        }
    }
}

/// The root key in the environment variable `var` (64 hexadecimal
/// characters).
/// The root key from bytes the application gave: refused when all zero.
fn from_secret(key: &Zeroizing<[u8; 32]>) -> Result<RootKey> {
    if key.iter().fold(0u8, |acc, b| acc | b) == 0 {
        return Err(Error::KeyUnavailable);
    }
    Ok(RootKey(key.clone()))
}

fn from_env(var: &str) -> Result<RootKey> {
    let text = Zeroizing::new(std::env::var(var).map_err(|_| Error::KeyUnavailable)?);
    parse_hex(&text).ok_or(Error::KeyUnavailable)
}

/// The root key in the OS credential store under `name`, as 64
/// hexadecimal characters. The secret comes back in key-vault's `RawKey`,
/// which wipes it on drop.
#[cfg(feature = "vault")]
fn from_vault(name: &str) -> Result<RootKey> {
    use key_vault::{FetchContext, KeyFetch, OsFetch};
    let raw = OsFetch::new(name)
        .and_then(|fetch| fetch.fetch(&FetchContext::new("nex-db root key")))
        .map_err(|_| Error::KeyUnavailable)?;
    let text = std::str::from_utf8(raw.expose_secret()).map_err(|_| Error::KeyUnavailable)?;
    parse_hex(text).ok_or(Error::KeyUnavailable)
}

/// A root key written as 64 hexadecimal characters (either case, spaces
/// around allowed).
fn parse_hex(text: &str) -> Option<RootKey> {
    let text = text.trim().as_bytes();
    if text.len() != 64 {
        return None;
    }
    let hex = |c: u8| match c {
        b'0'..=b'9' => Some(c - b'0'),
        b'a'..=b'f' => Some(c - b'a' + 10),
        b'A'..=b'F' => Some(c - b'A' + 10),
        _ => None,
    };
    let mut key = Zeroizing::new([0u8; 32]);
    for (byte, pair) in key.iter_mut().zip(text.chunks_exact(2)) {
        *byte = (hex(pair[0])? << 4) | hex(pair[1])?;
    }
    Some(RootKey(key))
}

/// Key file format version.
const FORMAT: u16 = 1;

/// Key file length: format, key, checksum.
const FILE_LEN: usize = 2 + 32 + 32;

/// The 32-byte root key, wiped when dropped (each copy too).
#[derive(Clone)]
pub(crate) struct RootKey(Zeroizing<[u8; 32]>);

impl std::fmt::Debug for RootKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("RootKey(..)")
    }
}

impl RootKey {
    /// Whether `other` is the same key (compared through their key checks).
    pub(crate) fn same(&self, other: &RootKey) -> bool {
        let (a, b) = (self.derive(CHECK_LABEL), other.derive(CHECK_LABEL));
        a.iter()
            .zip(b.iter())
            .fold(0u8, |acc, (x, y)| acc | (x ^ y))
            == 0
    }

    /// A root key of `bytes`, for tests.
    #[cfg(all(test, feature = "content"))]
    pub(crate) fn from_bytes(bytes: [u8; 32]) -> RootKey {
        RootKey(Zeroizing::new(bytes))
    }

    /// A root of its own made of a key derived or kept before.
    #[cfg(feature = "content")]
    pub(crate) fn from_derived(bytes: Zeroizing<[u8; 32]>) -> RootKey {
        RootKey(bytes)
    }

    /// A root key received from the auth process.
    #[cfg(all(feature = "split-auth", feature = "content"))]
    pub(crate) fn from_secret(bytes: Zeroizing<[u8; 32]>) -> RootKey {
        RootKey(bytes)
    }

    /// The key's bytes, to send to the application process.
    #[cfg(all(feature = "content", any(test, feature = "split-auth")))]
    pub(crate) fn secret(&self) -> &[u8; 32] {
        &self.0
    }

    /// A root of its own for one realm (or other part) named by `label`.
    #[cfg_attr(not(feature = "auth"), allow(dead_code))]
    pub(crate) fn sub(&self, label: &[u8]) -> RootKey {
        RootKey(self.derive(label))
    }

    /// Derive a 32-byte key for one use, named by `label`.
    pub(crate) fn derive(&self, label: &[u8]) -> Zeroizing<[u8; 32]> {
        Zeroizing::new(crypt_io::mac::blake3_keyed(&self.0, label))
    }
}

/// Create the key file at `path` unless one is already there.
pub(crate) fn create_file_if_missing(path: &Path) -> Result<()> {
    if fs::read_optional(path)?.is_some() {
        return Ok(());
    }
    let key = crypt_io::generate_key().map_err(|e| Error::storage("drawing random bytes", e))?;
    let mut bytes = Zeroizing::new(Vec::with_capacity(FILE_LEN));
    bytes.extend_from_slice(&FORMAT.to_le_bytes());
    bytes.extend_from_slice(&key[..]);
    let sum = crypt_io::hash::blake3(&bytes);
    bytes.extend_from_slice(&sum);
    fs::write_atomic(path, &bytes)
}

/// Load the root key from the key file at `path`.
pub(crate) fn load_file(path: &Path) -> Result<RootKey> {
    let bytes = fs::read_optional(path)
        .map_err(|_| Error::KeyUnavailable)?
        .ok_or(Error::KeyUnavailable)?;
    let bytes = Zeroizing::new(bytes);
    if bytes.len() != FILE_LEN || bytes[..2] != FORMAT.to_le_bytes() {
        return Err(Error::KeyUnavailable);
    }
    let (body, sum) = bytes.split_at(2 + 32);
    if crypt_io::hash::blake3(body)[..] != *sum {
        return Err(Error::KeyUnavailable);
    }
    let mut key = Zeroizing::new([0u8; 32]);
    key.copy_from_slice(&body[2..]);
    Ok(RootKey(key))
}

/// Runs this module's decoders on `data`, for fuzzing and tests. Errors are
/// expected; a panic, a hang, or an allocation the input asked for is a bug.
#[cfg(any(fuzzing, test))]
pub(crate) fn fuzz(data: &[u8]) {
    if let Ok(text) = std::str::from_utf8(data) {
        let _ = parse_hex(text);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_dir() -> std::path::PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "nex-db-keys-{}-{}",
            std::process::id(),
            id_forge::ulid::Ulid::new()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn ring() -> KeyRing {
        let key = |b: u8| Zeroizing::new([b; 32]);
        KeyRing {
            generation: 3,
            ship: key(1),
            index: Some(key(2)),
            lasting: vec![
                (1, Lasting(std::array::from_fn(|i| key(10 + i as u8)))),
                (7, Lasting(std::array::from_fn(|i| key(40 + i as u8)))),
            ],
            retiring: vec![(
                7,
                Retiring {
                    generation: 2,
                    seal: key(90),
                    file: key(91),
                },
            )],
            replica: false,
        }
    }

    #[test]
    fn test_a_key_ring_opens_under_its_root_key_only() {
        let dir = temp_dir();
        assert!(
            read_ring(&dir, &RootKey(Zeroizing::new([5; 32])))
                .unwrap()
                .is_none()
        );
        let root = RootKey(Zeroizing::new([5; 32]));
        let written = ring();
        write_ring(&dir, &root, &written).unwrap();
        let read = read_ring(&dir, &root).unwrap().unwrap();
        assert_eq!(read.generation, 3);
        assert_eq!(*read.ship, [1; 32]);
        assert_eq!(read.index.as_deref(), Some(&[2; 32]));
        assert_eq!(read.lasting.len(), 2);
        assert_eq!(read.lasting[1].0, 7);
        assert_eq!(*read.lasting[1].1.0[8], [48; 32]);
        assert_eq!(read.retiring.len(), 1);
        assert_eq!(read.retiring[0].1.generation, 2);
        assert_eq!(*read.retiring[0].1.file, [91; 32]);
        // The key check was written after it.
        assert!(dir.join(CHECK_FILE).exists());
        // Another root key, or any changed byte, opens nothing.
        assert!(matches!(
            read_ring(&dir, &RootKey(Zeroizing::new([6; 32]))),
            Err(Error::KeyUnavailable)
        ));
        let bytes = std::fs::read(dir.join(RING_FILE)).unwrap();
        for at in [0, 9, 11, RING_HEADER + 3, bytes.len() - 1] {
            let mut bad = bytes.clone();
            bad[at] ^= 1;
            std::fs::write(dir.join(RING_FILE), &bad).unwrap();
            assert!(read_ring(&dir, &root).is_err(), "byte {at}");
        }
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn test_a_key_ring_with_too_many_realms_is_refused() {
        let mut many = ring();
        many.lasting = (0..=RING_REALMS as u32)
            .map(|c| (c, many.lasting[0].1.clone()))
            .collect();
        assert!(many.encode().is_err());
        let plain = ring().encode().unwrap();
        assert!(KeyRing::decode(3, RING_FORMAT, &plain).is_ok());
        assert!(KeyRing::decode(3, RING_FORMAT, &plain[..plain.len() - 1]).is_err());
    }

    /// The ring tells whose re-key it holds: an earlier version's keeps the
    /// previous seal keys, a primary's of 0.9.57 zeroes them, and a
    /// replica's keeps them under its flag.
    #[test]
    fn test_the_ring_tells_a_rekey_an_earlier_version_began() {
        let earlier = ring();
        assert!(earlier.retiring.iter().all(|(_, r)| r.seal_key().is_some()));
        assert!(earlier.begun_by_an_earlier_version());
        let mut primary = ring();
        for (_, keys) in &mut primary.retiring {
            *keys = keys.without_seal();
        }
        assert!(!primary.begun_by_an_earlier_version());
        let mut replica = ring();
        replica.replica = true;
        assert!(!replica.begun_by_an_earlier_version());
        let mut finished = ring();
        finished.retiring.clear();
        assert!(!finished.begun_by_an_earlier_version());
        // One entry with its seal key is enough.
        let mut mixed = ring();
        let first = mixed.retiring[0].1.without_seal();
        mixed.retiring.push((9, first));
        assert!(mixed.begun_by_an_earlier_version());
    }

    /// A replica's ring whose re-key has not finished is written in format
    /// 3 with its flag; without the flag the ring stays format 2, which
    /// earlier versions read.
    #[test]
    fn test_a_replicas_unfinished_key_ring_says_so_in_format_3() {
        let dir = temp_dir();
        let root = RootKey(Zeroizing::new([5; 32]));
        let mut written = ring();
        written.replica = true;
        write_ring(&dir, &root, &written).unwrap();
        let bytes = std::fs::read(dir.join(RING_FILE)).unwrap();
        assert_eq!(u16::from_le_bytes([bytes[8], bytes[9]]), RING_FORMAT_3);
        assert!(read_ring(&dir, &root).unwrap().unwrap().replica);
        written.replica = false;
        write_ring(&dir, &root, &written).unwrap();
        let bytes = std::fs::read(dir.join(RING_FILE)).unwrap();
        assert_eq!(u16::from_le_bytes([bytes[8], bytes[9]]), RING_FORMAT);
        assert!(!read_ring(&dir, &root).unwrap().unwrap().replica);
        // Format 3 with no flag byte, or an unknown one, is refused.
        let plain = ring().encode().unwrap();
        assert!(KeyRing::decode(3, RING_FORMAT_3, &plain).is_err());
        let mut flagged = plain.to_vec();
        flagged.push(2);
        assert!(KeyRing::decode(3, RING_FORMAT_3, &flagged).is_err());
        std::fs::remove_dir_all(dir).unwrap();
    }

    /// A ring of format 1 (written before the content index key) still
    /// opens, without one, and the root key gives the index key until a
    /// re-key writes a ring of format 2 that keeps it.
    #[test]
    fn test_a_key_ring_of_format_1_opens_without_an_index_key() {
        let dir = temp_dir();
        let root = RootKey(Zeroizing::new([5; 32]));
        let mut old = ring();
        old.index = None;
        let mut plain = ring().encode().unwrap();
        let len = plain.len() - 32;
        plain.truncate(len);
        let header = ring_header_of(RING_FORMAT_1, old.generation);
        let sealed = crypt_io::Crypt::xchacha20_poly1305()
            .encrypt_with_aad(&root.derive(RING_LABEL)[..], &plain, &header)
            .unwrap();
        let mut bytes = header.to_vec();
        bytes.extend_from_slice(&sealed);
        std::fs::write(dir.join(RING_FILE), &bytes).unwrap();
        let read = read_ring(&dir, &root).unwrap().unwrap();
        assert!(read.index.is_none());
        assert_eq!(read.lasting.len(), 2);
        let opened = Root {
            key: root.clone(),
            ring: Some(read),
            id: DbId::default(),
        };
        assert_eq!(*opened.index_key(b"label"), *root.derive(b"label"));
        // Written again, the ring is of format 2 and must carry the key.
        assert!(old.encode().is_err());
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn test_create_then_load_returns_same_key() {
        let dir = temp_dir();
        create_file_if_missing(&dir.join(KEY_FILE)).unwrap();
        let a = load_file(&dir.join(KEY_FILE)).unwrap().derive(b"x");
        create_file_if_missing(&dir.join(KEY_FILE)).unwrap();
        let b = load_file(&dir.join(KEY_FILE)).unwrap().derive(b"x");
        assert_eq!(*a, *b);
        assert_ne!(*a, *load_file(&dir.join(KEY_FILE)).unwrap().derive(b"y"));
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn test_load_missing_is_key_unavailable() {
        let dir = temp_dir();
        assert!(matches!(
            load_file(&dir.join(KEY_FILE)),
            Err(Error::KeyUnavailable)
        ));
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn test_load_damaged_is_key_unavailable() {
        let dir = temp_dir();
        create_file_if_missing(&dir.join(KEY_FILE)).unwrap();
        let path = dir.join(KEY_FILE);
        let mut bytes = std::fs::read(&path).unwrap();
        bytes[5] ^= 1;
        std::fs::write(&path, bytes).unwrap();
        assert!(matches!(
            load_file(&dir.join(KEY_FILE)),
            Err(Error::KeyUnavailable)
        ));
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn test_root_key_from_another_source_is_key_unavailable() {
        let dir = temp_dir();
        let _ = root_key(&Keys::in_directory(), &dir, true).unwrap();
        let other = dir.join("other.key");
        assert!(matches!(
            root_key(&Keys::file(&other), &dir, true),
            Err(Error::KeyUnavailable)
        ));
        // The right key again opens.
        let _ = root_key(&Keys::in_directory(), &dir, false).unwrap();
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn test_env_key_unset_is_key_unavailable() {
        let dir = temp_dir();
        assert!(matches!(
            root_key(&Keys::env("NEX_DB_TEST_KEY_NEVER_SET_4f1c"), &dir, true),
            Err(Error::KeyUnavailable)
        ));
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn test_parse_hex_takes_64_hex_characters_only() {
        let key = parse_hex(&format!(" {} ", "aB".repeat(32))).unwrap();
        assert_eq!(*key.0, [0xab; 32]);
        assert!(parse_hex(&"a".repeat(63)).is_none());
        assert!(parse_hex(&"a".repeat(65)).is_none());
        assert!(parse_hex(&format!("{}g", "a".repeat(63))).is_none());
    }

    #[test]
    fn test_debug_hides_key() {
        let dir = temp_dir();
        create_file_if_missing(&dir.join(KEY_FILE)).unwrap();
        assert_eq!(
            format!("{:?}", load_file(&dir.join(KEY_FILE)).unwrap()),
            "RootKey(..)"
        );
        assert_eq!(format!("{:?}", Keys::env("V")), "Keys::env(V)");
        std::fs::remove_dir_all(dir).unwrap();
    }
}
