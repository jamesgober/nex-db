//! The auth engine: accounts, password hashing, sessions.
//!
//! Accounts, identifiers, and credentials live in an lsm-db store in
//! `auth/accounts/` (its own write-ahead log is off: the commit log is the
//! write-ahead log). Sessions live in memory in the session table and are
//! rebuilt from the commit log at open. Tokens and identifiers are stored only
//! as keyed BLAKE3 digests; passwords only as Argon2id hashes, checked inside
//! the engine.
//!
//! There is no query, scan, list, or export of credentials, session digests,
//! or identifiers. The operations below are the whole surface.

mod audit;
mod datakeys;
#[cfg(feature = "device")]
pub(crate) mod device;
#[cfg(feature = "audit-export")]
pub(crate) mod export;
pub(crate) mod keys;
pub(crate) mod mode;
#[cfg(feature = "passkey")]
pub(crate) mod passkey;
pub(crate) mod realm;
pub(crate) mod recovery;
pub(crate) mod rekey;
pub(crate) mod roles;
mod sessions;
#[cfg(feature = "split-auth")]
pub(crate) mod split;
pub(crate) mod token;
pub(crate) mod totp;
pub(crate) mod types;

use std::{
    collections::{HashMap, HashSet},
    fmt,
    path::{Path, PathBuf},
    sync::{
        Arc, Condvar, Mutex, OnceLock, PoisonError, RwLock,
        atomic::{AtomicBool, AtomicU32, AtomicU64, AtomicUsize, Ordering},
    },
    time::{Duration, SystemTime},
};

use crypt_io::{Crypt, Zeroizing, kdf, mac};
use lsm_db::Lsm;

use crate::engine::NotedBatch;

use self::{
    audit::{AuditChain, Tail},
    roles::{Account, Policy, Role, RoleId},
    sessions::{EpochTable, SessionTable, Slot},
    token::Token,
    types::{
        HashedPassword, PasswordCheck, PasswordMark, Payload, Purpose, RevokeReason, Session,
        SessionId, SessionSpec, SignIn, Standing, Validation, ms_of, time_of,
    },
};
use crate::{
    Database,
    core::{
        codec::{Reader, Writer},
        conflict::ConflictTable,
        fs,
        keys::{DbId, LASTING, Lasting, RealmKeys, Retiring, bound_key, generation_id, key_of},
        now_ms,
        pipeline::SnapshotGuard,
        record::{SEALED, Section, Seq},
        versions::Versions,
    },
    engine::{Conflict, Engine, EngineId, ShippedKey, Staged},
    error::{Error, Result},
    feed::Change,
    ids::AccountId,
    observe::SecurityEvent,
};

/// Section format 1: the operations in plain form, as 0.1 and 0.2 wrote
/// them. Never read: anyone who can write a database's files can make one
/// without its key, so such a section is refused as damage.
const FORMAT_PLAIN: u16 = 1;

/// Why a section in plain form, or a plain account record, is refused.
const PLAIN_AUTH: &str = "an auth record in plain form, as only 0.2 and earlier wrote \
                          it or as someone without the key could write it; it is never read";

/// Section format 2, written from 0.3: the operations padded and encrypted
/// (see [`seal`]).
const FORMAT: u16 = 2;

/// Id of the key that seals format 2 sections: XChaCha20-Poly1305 under the
/// log seal key derived from the root key. A re-keyed generation `g` has id
/// `g << 8 | 1`.
const SEAL_KEY_ID: u32 = 1;

/// Sealed plaintext is padded to a multiple of this many bytes, so one
/// operation of any kind (the largest, a session with a full 256-byte
/// payload, is about 350 bytes) gives a section of the same size.
const PAD_BUCKET: usize = 512;

/// Create an account with its record and credential in plain form (format
/// 1 logs only; read, never written).
const OP_CREATE_ACCOUNT: u8 = 1;
/// Create an account whose record, credential included, is already sealed.
const OP_CREATE_SEALED_ACCOUNT: u8 = 4;
/// Issue a session without an epoch (format 1 logs only; read as epoch 0).
const OP_ISSUE_SESSION: u8 = 2;
/// Issue a session at the account's epoch.
const OP_ISSUE_SESSION_AT_EPOCH: u8 = 5;
/// Raise an account's epoch: every older session of the account ends.
const OP_RAISE_EPOCH: u8 = 6;
/// Replace an account's sealed record (a standing change; 0.3 logs).
const OP_UPDATE_ACCOUNT: u8 = 7;
/// Replace an account's sealed record, saying what changed.
const OP_UPDATE_ACCOUNT_AS: u8 = 8;
/// Point an identifier at an account, or remove it.
const OP_SET_IDENTIFIER: u8 = 9;
/// Replace the realm's role policy.
const OP_SET_POLICY: u8 = 10;
/// Store an API key's record (made, or revoked).
const OP_PUT_KEY: u8 = 11;
/// Replace an account's recovery codes (`used` 0), or record one used (1).
const OP_PUT_RECOVERY: u8 = 12;
/// Store an account's TOTP record (`what`: 1 added, 2 confirmed, 3 a code
/// used), or remove it (4, with an empty record).
const OP_PUT_TOTP: u8 = 13;
const TOTP_ADDED: u8 = 1;
const TOTP_CONFIRMED: u8 = 2;
const TOTP_USED: u8 = 3;
const TOTP_REMOVED: u8 = 4;
/// The payload of a second-factor challenge: a single-use token no
/// [`Purpose`] makes, so only `verify_totp` redeems it.
const CHALLENGE_PAYLOAD: [u8; 4] = [b'S', 0xF0, 0, 0];
/// Store a passkey (`what`: 1 added, 2 used), or remove it (3).
const OP_PUT_PASSKEY: u8 = 14;
#[cfg_attr(not(feature = "passkey"), allow(dead_code))]
const PASSKEY_ADDED: u8 = 1;
#[cfg_attr(not(feature = "passkey"), allow(dead_code))]
const PASSKEY_USED: u8 = 2;
const PASSKEY_REMOVED: u8 = 3;
/// Payloads of passkey challenges: single-use tokens no [`Purpose`] makes.
#[cfg(feature = "passkey")]
const PASSKEY_REGISTRATION_PAYLOAD: [u8; 4] = [b'S', 0xF1, 0, 0];
#[cfg(feature = "passkey")]
const PASSKEY_SIGN_IN_PAYLOAD: [u8; 4] = [b'S', 0xF2, 0, 0];
/// How long a second-factor challenge lasts: five minutes.
const CHALLENGE_MS: u64 = 5 * 60 * 1000;
/// Create an account whose record is sealed under its data key, with the
/// time it was made in the clear: replaying the log never needs the key.
const OP_CREATE_KEYED_ACCOUNT: u8 = 15;
/// Erase an account: its records go, and its data key is destroyed.
const OP_ERASE_ACCOUNT: u8 = 16;
/// A decoy token's digest (0.7): digest [32], at_ms u64.
const OP_PLANT_DECOY: u8 = 17;
/// An account's oldest session or token, removed for a new one (0.8):
/// digest [32], at_ms u64.
const OP_EVICT_SESSION: u8 = 18;
/// A re-key: the realm's keys are of generation `u32` from here. Written
/// at the time `u64`, sealed under the new keys.
const OP_REKEYED: u8 = 19;
/// Store a device's key (`what`: 1 bound), or remove it (2): account [16],
/// device [16], what u8, sealed record bytes32 (empty when removed), at_ms
/// u64.
const OP_PUT_DEVICE: u8 = 20;
#[cfg_attr(not(feature = "device"), allow(dead_code))]
const DEVICE_ADDED: u8 = 1;
const DEVICE_REMOVED: u8 = 2;
/// Issue a session bound to a device: what [`OP_ISSUE_SESSION_AT_EPOCH`]
/// carries, then device [16] and every_ms u64. Only bound sessions use it.
const OP_ISSUE_BOUND_SESSION: u8 = 21;
/// The highest auth operation this version knows: a section holding a
/// higher one was written by a newer version, and is refused as
/// [`Error::NewerFormat`], not as damage (0.9.59). Sections are sealed, so
/// only a writer holding the keys put it there.
const OP_LAST: u8 = OP_ISSUE_BOUND_SESSION;
/// Most devices one account binds.
#[cfg(feature = "device")]
const MAX_DEVICES: usize = 32;

/// Most live sessions one account holds; a new one evicts the oldest.
const MAX_SESSIONS_PER_ACCOUNT: usize = 1_000;
/// Most live single-use tokens one account holds for each purpose (reset
/// links, sign-in challenges, ...); a new one evicts the oldest of its
/// purpose.
const MAX_SINGLE_USE_PER_ACCOUNT: usize = 16;
/// Most open passkey sign-in challenges (they name no account); a new one
/// evicts the oldest.
const MAX_OPEN_CHALLENGES: usize = 10_000;
/// The epoch of an erased account: its sessions end as `Erased`.
pub(crate) const ERASED_EPOCH: u32 = u32::MAX;
/// The data key file, next to the account store.
const KEYS_FILE: &str = "account-keys";
/// A data key made this long ago whose account was never created is
/// dropped at the next checkpoint.
const ORPHAN_KEY_MS: u64 = 60 * 1000;

/// What an account update changed, for the audit chain.
const UPDATE_STANDING: u8 = 1;
const UPDATE_PASSWORD: u8 = 2;
const UPDATE_IDENTIFIERS: u8 = 3;
const UPDATE_ROLES: u8 = 4;
/// More than one of the above, in one commit.
const UPDATE_SEVERAL: u8 = 5;

/// Most identifiers one account has (the first and four more). With
/// [`MAX_ACCOUNT_ROLES`] it keeps the largest account record inside one
/// sealed bucket.
const MAX_IDENTIFIERS: usize = 5;
/// The policy every password check runs under: at most
/// [`types::MAX_HASH_COST`], Argon2id only.
const CHECK_POLICY: kdf::Argon2Policy = kdf::Argon2Policy::new().with_max_cost(
    types::MAX_HASH_COST.0,
    types::MAX_HASH_COST.1,
    types::MAX_HASH_COST.2,
);

/// Most roles one account holds.
const MAX_ACCOUNT_ROLES: usize = 16;

/// Accounts and unknown identifiers whose failures are counted at once.
/// When it fills, the oldest windows that hold no lock-out go first, then
/// the oldest of all: counting never stops for a new one.
const MAX_COUNTED: usize = 100_000;

/// Wrong second-factor codes one account may give in [`CODE_DAY_MS`]:
/// past it the account is locked out until that day is over, however the
/// codes were spread. Bounds slow guessing: at 30 a day, finding one of the
/// three codes valid at a time takes about 30 years on average.
const MAX_WRONG_CODES_PER_DAY: u32 = 30;

/// The period [`MAX_WRONG_CODES_PER_DAY`] counts over.
const CODE_DAY_MS: u64 = 24 * 60 * 60 * 1000;
const OP_REVOKE_SESSION: u8 = 3;

/// Revoke reasons in the log.
const REASON_REVOKED: u8 = 1;
const REASON_ROTATED: u8 = 2;
/// A session a newer one with a limit per account took the place of
/// (0.9.16), in the log and in checkpoints.
const REASON_DISPLACED: u8 = 5;

/// Longest identifier (an email address), in bytes.
const MAX_IDENTIFIER: usize = 320;

/// Longest password, in bytes. Bounds the work one sign-in can demand.
const MAX_PASSWORD: usize = 1024;

/// The session table has no room: staging keeps it well below its size, so
/// this halts writes rather than lose an acknowledged session.
fn table_full() -> Error {
    Error::Busy {
        what: "the session table",
    }
}

/// Key of the account store's applied-through mark.
const META_APPLIED: &[u8] = b"\0meta/applied";
/// The store's authenticated state, written in every batch beside the
/// rows it changes (0.9.57): format, the mark, and a MAC over the realm,
/// the mark, and the store's set hash (the XOR of a keyed digest of every
/// row). A row written, removed or put back by someone without the key, or
/// a mark moved, no longer matches it.
///
/// The set hash itself is never written, logged, returned or shown: with it
/// and a MAC from the past, someone who learned an older key could tell
/// which rows a store held; without it, only the MAC is on disk.
const META_STATE: &[u8] = b"\0meta/state";
/// The next generation's state row, written by a re-key before its switch
/// and put in place of [`META_STATE`] after it (0.9.57).
const META_STATE_REKEYED: &[u8] = b"\0meta/state-rekeyed";
/// The store's own rows, left out of the set hash.
const META_PREFIX: &[u8] = b"\0meta/";
const STATE_FORMAT: u8 = 1;
/// Format, mark, switch position, finished, MAC.
const STATE_LEN: usize = 1 + 8 + 8 + 1 + 32;
/// Purpose of the key of each row's digest: from the current generation's
/// seal key, so a re-key counts the set hash again under the new one.
const ROW_PURPOSE: &[u8] = b"account store rows";
/// Purpose of the state row's MAC key: from the current generation's seal
/// key, so after a re-key only the new root key writes it.
const MAC_PURPOSE: &[u8] = b"account store state";

/// The session checkpoint file, next to the account store.
const SESSIONS_FILE: &str = "sessions.ckpt";
/// What a store whose rows no longer give the running set hash answers.
pub(crate) const STORE_CHANGED_RUNNING: &str =
    "the account store (its rows do not match its running state)";
/// The next generation's session checkpoint, written by a re-key before its
/// switch and put in place of [`SESSIONS_FILE`] after it (0.9.57).
const SESSIONS_REKEYED: &str = "sessions.ckpt.rekeyed";

/// Format of the session checkpoint file.
const SESSIONS_FORMAT: u16 = 2;
/// The same, with a bound flag (and when set, the device and the proof
/// interval) after each live session: written only when a live session is
/// bound, so a database that binds none keeps format 2.
const SESSIONS_FORMAT_BOUND: u16 = 3;
/// The session checkpoint before it held lock-outs (0.1 to 0.7).
const SESSIONS_FORMAT_1: u16 = 1;
/// The highest session checkpoint format this version knows: a higher one
/// was written by a newer version ([`Error::NewerFormat`], 0.9.59).
const SESSIONS_FORMAT_LAST: u16 = SESSIONS_FORMAT_BOUND;

/// Slot kinds in the session checkpoint.
const SLOT_LIVE: u8 = 1;
const SLOT_REVOKED: u8 = 2;
/// A decoy (0.7): the digest alone.
const SLOT_DECOY: u8 = 3;

/// A revocation by `revoke_all`, kept only in checkpoints (the log raises
/// the epoch instead).
const REASON_SIGNED_OUT_EVERYWHERE: u8 = 3;
/// An erased account's session, kept only in checkpoints.
const REASON_ERASED: u8 = 4;

/// Standing codes in account records.
const STANDING_ACTIVE: u8 = 1;
const STANDING_PENDING: u8 = 2;
const STANDING_LOCKED_OUT: u8 = 3;
const STANDING_SUSPENDED: u8 = 4;
const STANDING_BANNED: u8 = 5;

/// Credential kind: an Argon2id password hash.
const CREDENTIAL_PASSWORD: u8 = 1;

/// Key labels for the keys derived from the root key.
const TOKEN_KEY_LABEL: &[u8] = b"nex-db 2026 auth token digest";
const SINGLE_USE_KEY_LABEL: &[u8] = b"nex-db 2026 auth single-use token digest";
const SESSION_ID_KEY_LABEL: &[u8] = b"nex-db 2026 auth session id";
const API_KEY_LABEL: &[u8] = b"nex-db 2026 auth api key digest";
const RECOVERY_LABEL: &[u8] = b"nex-db 2026 auth recovery code digest";
const PASSKEY_LABEL: &[u8] = b"nex-db 2026 auth passkey credential digest";
/// Keys device challenges. Derived from the session id key, a lasting key,
/// so it needs no place of its own in the key ring.
#[cfg(feature = "device")]
const DEVICE_CHALLENGE_LABEL: &[u8] = b"nex-db 2026 auth device challenge";
/// Keys passkey sign-in challenges. Derived from the passkey key, a
/// lasting key, so it needs no place of its own in the key ring.
#[cfg(feature = "passkey")]
const PASSKEY_SIGN_IN_LABEL: &[u8] = b"nex-db 2026 auth passkey sign-in challenge";

/// The longest a single-use token lives: 30 days.
const MAX_SINGLE_USE_MS: u64 = 30 * 24 * 60 * 60 * 1000;
const IDENTIFIER_KEY_LABEL: &[u8] = b"nex-db 2026 auth identifier digest";
const SEAL_KEY_LABEL: &[u8] = b"nex-db 2026 auth log seal";
const FILE_KEY_LABEL: &[u8] = b"nex-db 2026 auth file";
const AUDIT_KEY_LABEL: &[u8] = b"nex-db 2026 auth audit";
/// The seed of a realm's Ed25519 key for signed audit exports.
const AUDIT_SIGN_LABEL: &[u8] = b"nex-db audit export signing v1";

/// The keys a realm keeps across re-keys, in the order the key ring holds
/// them: the digest keys (what they digest is never stored, so nothing can
/// be digested again under a new key) and the audit chain's keys.
const LASTING_LABELS: [&[u8]; LASTING] = [
    TOKEN_KEY_LABEL,
    SINGLE_USE_KEY_LABEL,
    SESSION_ID_KEY_LABEL,
    API_KEY_LABEL,
    RECOVERY_LABEL,
    PASSKEY_LABEL,
    IDENTIFIER_KEY_LABEL,
    AUDIT_KEY_LABEL,
    AUDIT_SIGN_LABEL,
];

/// The lasting keys of a realm: from the key ring, or derived from its root
/// key when the realm has not been through a re-key.
/// Where the audit chain's key is among the lasting keys.
const LASTING_AUDIT: usize = 7;

pub(crate) fn lasting_keys(keys: &RealmKeys) -> Lasting {
    keys.lasting
        .clone()
        .unwrap_or_else(|| Lasting(std::array::from_fn(|i| keys.root.derive(LASTING_LABELS[i]))))
}

/// First byte of a sealed account-store value. Plain values from 0.1 and 0.2
/// start with their format byte, 1.
const VALUE_SEALED: u8 = 2;

/// Id of the key that seals account-store values: XChaCha20-Poly1305 under
/// the file key. A re-keyed generation `g` has id `g << 8 | 1`.
const FILE_KEY_ID: u32 = 1;
/// Id of the per-account data key, for an account's private records.
const DATA_KEY_ID: u32 = 2;

/// Format of the plaintext inside a sealed account record (0.3).
const ACCOUNT_FORMAT_SEALED: u8 = 2;
/// The same with the account's further identifiers and its roles (0.4).
const ACCOUNT_FORMAT_SEALED_ROLES: u8 = 3;

fn store_key(collection: u32, tag: u8, id: &[u8]) -> Vec<u8> {
    let mut key = Vec::with_capacity(5 + id.len());
    key.extend_from_slice(&collection.to_be_bytes());
    key.push(tag);
    key.extend_from_slice(id);
    key
}

fn account_key(collection: u32, account: AccountId) -> Vec<u8> {
    store_key(collection, b'a', account.as_bytes())
}

fn identifier_key(collection: u32, digest: &[u8; 32]) -> Vec<u8> {
    store_key(collection, b'i', digest)
}

fn api_key_key(collection: u32, digest: &[u8; 32]) -> Vec<u8> {
    store_key(collection, b'k', digest)
}

fn api_key_id_key(collection: u32, id: &keys::ApiKeyId) -> Vec<u8> {
    store_key(collection, b'K', &id.0)
}

/// Conflict key of an API key.
fn api_key_conflict(id: &keys::ApiKeyId) -> Vec<u8> {
    let mut key = Vec::with_capacity(17);
    key.push(b'k');
    key.extend_from_slice(&id.0);
    key
}

fn recovery_key(collection: u32, account: AccountId) -> Vec<u8> {
    store_key(collection, b'r', account.as_bytes())
}

/// Conflict key of an account's recovery codes.
fn recovery_conflict(account: &AccountId) -> Vec<u8> {
    let mut key = Vec::with_capacity(17);
    key.push(b'R');
    key.extend_from_slice(account.as_bytes());
    key
}

fn passkey_key(collection: u32, digest: &[u8; 32]) -> Vec<u8> {
    store_key(collection, b'w', digest)
}

/// The account's index of its passkeys: one key per passkey.
fn passkey_index_key(collection: u32, account: AccountId, digest: &[u8; 32]) -> Vec<u8> {
    let mut key = store_key(collection, b'W', account.as_bytes());
    key.extend_from_slice(digest);
    key
}

/// Conflict key of a passkey.
#[cfg_attr(not(feature = "passkey"), allow(dead_code))]
fn passkey_conflict(digest: &[u8; 32]) -> Vec<u8> {
    let mut key = Vec::with_capacity(33);
    key.push(b'w');
    key.extend_from_slice(digest);
    key
}

/// The account's device `device`: its sealed record.
fn device_key(collection: u32, account: AccountId, device: &[u8; 16]) -> Vec<u8> {
    let mut key = store_key(collection, b'd', account.as_bytes());
    key.extend_from_slice(device);
    key
}

/// Conflict key of an account's devices (`None`: their number, which a
/// bind and a removal change), or of one device (a removal, and the bound
/// sessions issued with it).
fn device_conflict(account: &AccountId, device: Option<&[u8; 16]>) -> Vec<u8> {
    let mut key = Vec::with_capacity(33);
    key.push(b'D');
    key.extend_from_slice(account.as_bytes());
    if let Some(device) = device {
        key.extend_from_slice(device);
    }
    key
}

/// A passkey sign-in that held: the account and its new session, or the
/// block on the account (`until`, `None` for an administrator's).
#[cfg(feature = "passkey")]
type PasskeyOutcome = std::result::Result<(AccountId, Token), Option<SystemTime>>;

/// A passkey's listed id: the first half of its credential digest.
#[cfg(feature = "passkey")]
fn passkey_id(digest: &[u8; 32]) -> passkey::PasskeyId {
    let mut id = [0; 16];
    id.copy_from_slice(&digest[..16]);
    passkey::PasskeyId(id)
}

fn totp_key(collection: u32, account: AccountId) -> Vec<u8> {
    store_key(collection, b't', account.as_bytes())
}

/// Conflict key of an account's TOTP record.
#[cfg_attr(not(feature = "totp"), allow(dead_code))]
fn totp_conflict(account: &AccountId) -> Vec<u8> {
    let mut key = Vec::with_capacity(17);
    key.push(b'T');
    key.extend_from_slice(account.as_bytes());
    key
}

fn credential_key(collection: u32, account: AccountId) -> Vec<u8> {
    store_key(collection, b'c', account.as_bytes())
}

fn policy_key(collection: u32) -> Vec<u8> {
    store_key(collection, b'p', b"")
}

/// Conflict key of the role policy: two role definitions conflict.
const POLICY_CONFLICT_KEY: &[u8] = b"P";

/// Conflict key of an account's epoch: two sign-outs everywhere of one
/// account conflict, so each raises the epoch it read.
fn epoch_key(account: &AccountId) -> Vec<u8> {
    let mut key = Vec::with_capacity(17);
    key.push(b'E');
    key.extend_from_slice(account.as_bytes());
    key
}

/// Conflict key of an account's sessions under a limit per account: two
/// issues with a limit for one account conflict, so each counts the
/// other's session.
fn per_account_key(account: &AccountId) -> Vec<u8> {
    let mut key = Vec::with_capacity(17);
    key.push(b'L');
    key.extend_from_slice(account.as_bytes());
    key
}

/// Conflict-table key for a session digest.
fn session_key(digest: &[u8; 32]) -> Vec<u8> {
    let mut key = Vec::with_capacity(33);
    key.push(b's');
    key.extend_from_slice(digest);
    key
}

/// Trim, check, and lower-case an identifier.
/// Longest provider name of an external identity, in bytes.
const MAX_PROVIDER: usize = 64;
/// Longest subject of an external identity, in bytes (OpenID Connect
/// allows 255 ASCII characters).
const MAX_SUBJECT: usize = 255;

/// The bytes an external identity's digest is taken over: a leading NUL
/// that no normalized identifier has (control characters are refused), a
/// tag, then the provider with its length and the subject, as given. So no
/// identifier an account can add has the digest of an external identity.
fn external_text(provider: &str, subject: &str) -> Result<Vec<u8>> {
    if provider.is_empty()
        || provider.len() > MAX_PROVIDER
        || !provider.bytes().all(|b| b.is_ascii_graphic())
    {
        return Err(Error::invalid(
            "provider",
            "must be 1 to 64 printable ASCII bytes without spaces",
        ));
    }
    if subject.is_empty() || subject.len() > MAX_SUBJECT || subject.chars().any(char::is_control) {
        return Err(Error::invalid(
            "subject",
            "must be 1 to 255 bytes without control characters",
        ));
    }
    let mut text = Vec::with_capacity(10 + provider.len() + subject.len());
    text.extend_from_slice(b"\0external\0");
    // At most 64, checked above.
    text.push(provider.len() as u8);
    text.extend_from_slice(provider.as_bytes());
    text.extend_from_slice(subject.as_bytes());
    Ok(text)
}

fn normalize_identifier(identifier: &str) -> Result<String> {
    let trimmed = identifier.trim();
    if trimmed.is_empty() || trimmed.len() > MAX_IDENTIFIER {
        return Err(Error::invalid("identifier", "must be 1 to 320 bytes"));
    }
    if trimmed.chars().any(char::is_control) {
        return Err(Error::invalid("identifier", "contains a control character"));
    }
    Ok(trimmed.to_lowercase())
}

/// How long opening waits for the auth lock that an ending auth process
/// of the same database (split auth) still holds.
const AUTH_LOCK_WAIT: Duration = Duration::from_secs(10);

/// Take the lock on `auth_dir`, held by whichever process opens the auth
/// stores: the database in embedded mode, the auth process in split mode.
/// Waits a while for an auth process that is still ending.
pub(crate) fn lock_auth(auth_dir: &Path) -> Result<fs::DirLock> {
    let started = std::time::Instant::now();
    loop {
        match fs::DirLock::acquire(auth_dir) {
            Err(Error::Locked) if started.elapsed() < AUTH_LOCK_WAIT => {
                std::thread::sleep(Duration::from_millis(20));
            }
            other => return other,
        }
    }
}

/// What [`Error::Busy`] names when a realm's listing budget is used up.
pub(crate) const LISTING_BUDGET: &str = "the admin listing budget";

/// The items admin listings returned in one minute (`now_ms / 60,000`),
/// per account listed. The budget holds for each account, so one account
/// listing its own items again and again uses up only its own; and as many
/// accounts as the budget may be listed in the minute, so a walk over every
/// account is slowed as before.
#[derive(Debug, Default)]
struct ListingWindow {
    minute: u64,
    used: HashMap<AccountId, u64>,
}

impl ListingWindow {
    /// Start a new count when `minute` is not this window's.
    fn at(&mut self, minute: u64) {
        if self.minute != minute {
            self.minute = minute;
            self.used.clear();
            self.used.shrink_to(64);
        }
    }

    /// Whether a listing of `account` may run in `minute` under `budget`
    /// items. The listing that crosses the budget runs whole; the next is
    /// refused.
    fn allowed(&mut self, minute: u64, account: AccountId, budget: u64) -> bool {
        self.at(minute);
        match self.used.get(&account) {
            Some(used) => *used < budget,
            None => u64::try_from(self.used.len()).unwrap_or(u64::MAX) < budget,
        }
    }

    /// Count `items` a listing of `account` returned in `minute`; an empty
    /// one counts one. A listing that started in a minute the window has
    /// moved past is not counted again in the new one.
    fn charge(&mut self, minute: u64, account: AccountId, items: usize) {
        if minute < self.minute {
            return;
        }
        self.at(minute);
        let used = self.used.entry(account).or_insert(0);
        *used = used.saturating_add(u64::try_from(items.max(1)).unwrap_or(u64::MAX));
    }
}

/// The file whose presence in the auth directory means the database is
/// sealed: it opens with no auth key until an operator unseals it.
pub(crate) const SEALED_FILE: &str = "sealed";

/// True when the database whose auth directory is `auth_dir` is sealed: the
/// mark is there (read as [`fs::write_atomic`] files are, so a mark a crash
/// left under its `.next` name counts), or it cannot be read.
pub(crate) fn is_sealed(auth_dir: &Path) -> bool {
    !matches!(fs::read_optional(&auth_dir.join(SEALED_FILE)), Ok(None))
}

/// Mark the database sealed, durably: the file, then its name.
pub(crate) fn mark_sealed(auth_dir: &Path) -> Result<()> {
    fs::write_atomic(
        &auth_dir.join(SEALED_FILE),
        b"sealed
",
    )
}

/// Remove the sealed mark, durably: first a copy a crash left under its
/// `.next` name, which [`is_sealed`] would take, then the mark.
pub(crate) fn clear_sealed(auth_dir: &Path) -> Result<()> {
    let path = auth_dir.join(SEALED_FILE);
    let mut removed = false;
    for path in [fs::next_of(&path), path] {
        match std::fs::remove_file(path) {
            Ok(()) => removed = true,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => return Err(Error::storage("removing the sealed mark", e)),
        }
    }
    if removed {
        fs::sync_names(auth_dir)?;
    }
    Ok(())
}

fn check_password(password: &str) -> Result<()> {
    if password.is_empty() || password.len() > MAX_PASSWORD {
        return Err(Error::invalid("password", "must be 1 to 1024 bytes"));
    }
    Ok(())
}

/// Tests only: called as each save of a session checkpoint starts, before
/// it waits for another save.
#[cfg(test)]
pub(crate) static BEFORE_SAVE: Mutex<Option<Arc<dyn Fn() + Send + Sync>>> = Mutex::new(None);

#[cfg(test)]
fn before_save() {
    let hook = BEFORE_SAVE
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .clone();
    if let Some(hook) = hook {
        hook();
    }
}

/// Tests only: called by a seal after its checkpoint, before it holds
/// checkpoints off and drops the keys.
#[cfg(test)]
pub(crate) static BEFORE_SEAL_FINISH: Mutex<Option<Arc<dyn Fn() + Send + Sync>>> = Mutex::new(None);

#[cfg(test)]
pub(crate) fn before_seal_finish() {
    let hook = BEFORE_SEAL_FINISH
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .clone();
    if let Some(hook) = hook {
        hook();
    }
}

/// Tests only: called by a realm's checkpoint once it has looked at the
/// seal, with `"keyed"` when it found the keys held (before it fetches them
/// for the mark) or `"sealed"` when it found none.
#[cfg(test)]
pub(crate) static CHECKPOINT_STEP: Mutex<Option<StepHook>> = Mutex::new(None);

/// Tests only: what [`CHECKPOINT_STEP`] holds.
#[cfg(test)]
pub(crate) type StepHook = Arc<dyn Fn(&str) + Send + Sync>;

#[cfg(test)]
fn checkpoint_step(step: &str) {
    let hook = CHECKPOINT_STEP
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .clone();
    if let Some(hook) = hook {
        hook(step);
    }
}

/// What only the root key opens: the realm's keys, its accounts' data keys,
/// and its audit chain. Dropped whole when the database is sealed, and every
/// key is wiped when the last holder lets go.
struct Unsealed {
    /// Keys each row's digest in the account store's set hash: this
    /// generation's. Not a lasting key: the set hash is an XOR, so whoever
    /// knows the key that digests rows can choose rows that leave it as it
    /// is, and must lose that power with a re-key.
    row_key: Zeroizing<[u8; 32]>,
    /// Keys the state row's MAC: this generation's only, ever.
    mac_key: Zeroizing<[u8; 32]>,
    /// The database id, which both keys bind.
    id: DbId,
    token_key: Zeroizing<[u8; 32]>,
    /// Digests single-use tokens, apart from sessions: one is never the
    /// other.
    single_use_key: Zeroizing<[u8; 32]>,
    /// Makes a session's listed id from its digest.
    session_id_key: Zeroizing<[u8; 32]>,
    /// Digests API keys, apart from sessions.
    api_key_key: Zeroizing<[u8; 32]>,
    /// Digests recovery codes.
    recovery_key: Zeroizing<[u8; 32]>,
    /// Digests passkey credential ids.
    #[cfg_attr(not(feature = "passkey"), allow(dead_code))]
    passkey_key: Zeroizing<[u8; 32]>,
    identifier_key: Zeroizing<[u8; 32]>,
    /// Keys device challenges.
    #[cfg(feature = "device")]
    device_key: Zeroizing<[u8; 32]>,
    /// Keys passkey sign-in challenges.
    #[cfg(feature = "passkey")]
    sign_in_key: Zeroizing<[u8; 32]>,
    /// The encryption keys: of the log sections and the account store.
    enc: GenKeys,
    /// The lasting keys, for the next generation.
    lasting: Lasting,
    /// Each account's data key; kept across generations.
    keys: Arc<datakeys::DataKeys>,
    /// The realm's audit chain; kept across generations.
    audit: Arc<AuditChain>,
    /// The seed of the realm's key for signed audit exports.
    #[cfg(feature = "audit-export")]
    audit_sign: Zeroizing<[u8; 32]>,
}

/// A realm's encryption keys of one key generation, and the previous
/// generation's while a re-key may leave values sealed under them.
#[derive(Clone)]
struct GenKeys {
    generation: u32,
    /// Seals and opens this engine's log sections.
    seal_key: Zeroizing<[u8; 32]>,
    /// Seals and opens account-store values and the session checkpoint,
    /// and the data key file's slots.
    file_key: Zeroizing<[u8; 32]>,
    retiring: Option<Retiring>,
}

impl GenKeys {
    fn of(realm: &RealmKeys) -> GenKeys {
        GenKeys {
            generation: realm.generation,
            seal_key: realm.root.derive(SEAL_KEY_LABEL),
            file_key: realm.root.derive(FILE_KEY_LABEL),
            retiring: realm.retiring.clone(),
        }
    }

    /// The file key `id` names.
    fn file_for(&self, id: u32) -> Result<&[u8; 32]> {
        key_of(
            id,
            FILE_KEY_ID,
            self.generation,
            &self.file_key,
            self.retiring.as_ref().map(|r| (r.generation, &*r.file)),
        )
    }

    /// The log seal key `id` names.
    fn seal_for(&self, id: u32) -> Result<&[u8; 32]> {
        key_of(
            id,
            SEAL_KEY_ID,
            self.generation,
            &self.seal_key,
            self.retiring
                .as_ref()
                .and_then(|r| r.seal_key().map(|key| (r.generation, key))),
        )
    }

    /// Seal an account-store value at `store_key` under the current file
    /// key.
    fn seal_file(&self, store_key: &[u8], plain: &[u8]) -> Result<Vec<u8>> {
        seal_with(
            &self.file_key,
            generation_id(FILE_KEY_ID, self.generation),
            store_key,
            plain,
        )
    }

    /// Open a value sealed under the file key of any generation held.
    fn open_file(&self, store_key: &[u8], value: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
        let id = key_id(value)?;
        open_with(self.file_for(id)?, id, store_key, value)
    }

    /// The same keys without the previous generation's: for what a
    /// previous key must never open (the session checkpoint).
    fn current_only(&self) -> GenKeys {
        GenKeys {
            retiring: None,
            ..self.clone()
        }
    }

    /// The data key file's keys.
    fn slot_keys(&self) -> datakeys::SlotKeys {
        datakeys::SlotKeys {
            generation: self.generation,
            current: self.file_key.clone(),
            retiring: self
                .retiring
                .as_ref()
                .map(|r| (r.generation, r.file.clone())),
        }
    }
}

impl Unsealed {
    /// A realm's keys: `lasting`, the encryption keys `enc`, and what they
    /// guard.
    fn of(
        lasting: &Lasting,
        enc: GenKeys,
        keys: Arc<datakeys::DataKeys>,
        audit: Arc<AuditChain>,
        (id, collection): (DbId, u32),
    ) -> Unsealed {
        let key = |i: usize| lasting.0[i].clone();
        // Bound to the database, the realm, the store, and the key
        // generation, each with its length in front (`bound_key`): after a
        // re-key back to an earlier root key, the state rows of the
        // generation that used it before do not count.
        let mut scope = collection.to_be_bytes().to_vec();
        scope.extend_from_slice(b"accounts");
        scope.extend_from_slice(&enc.generation.to_le_bytes());
        Unsealed {
            row_key: bound_key(&enc.seal_key, ROW_PURPOSE, &id, &scope),
            mac_key: bound_key(&enc.seal_key, MAC_PURPOSE, &id, &scope),
            id,
            token_key: key(0),
            single_use_key: key(1),
            session_id_key: key(2),
            api_key_key: key(3),
            recovery_key: key(4),
            passkey_key: key(5),
            identifier_key: key(6),
            #[cfg(feature = "device")]
            device_key: Zeroizing::new(mac::blake3_keyed(&lasting.0[2], DEVICE_CHALLENGE_LABEL)),
            #[cfg(feature = "passkey")]
            sign_in_key: Zeroizing::new(mac::blake3_keyed(&lasting.0[5], PASSKEY_SIGN_IN_LABEL)),
            enc,
            lasting: lasting.clone(),
            keys,
            audit,
            #[cfg(feature = "audit-export")]
            audit_sign: key(8),
        }
    }

    fn seal_file(&self, store_key: &[u8], plain: &[u8]) -> Result<Vec<u8>> {
        self.enc.seal_file(store_key, plain)
    }

    fn open_file(&self, store_key: &[u8], value: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
        self.enc.open_file(store_key, value)
    }
}

/// A re-key prepared and not switched yet
/// ([`AuthEngine::rekey_prepare`]).
struct Prepared {
    /// The next generation's keys.
    next: Arc<Unsealed>,
    /// The set hash counted under its row key.
    counted: Zeroizing<[u8; 32]>,
    /// The switch position.
    switched: Seq,
}

/// A re-key's count of the account store under the next row key, taken
/// from a snapshot before writes are held ([`AuthEngine::rekey_ready`]).
struct Ready {
    row_key: Zeroizing<[u8; 32]>,
    counted: Zeroizing<[u8; 32]>,
}

/// What every store write since a re-key's snapshot changed in the set hash
/// under the next row key.
struct Shadow {
    row_key: Zeroizing<[u8; 32]>,
    delta: Zeroizing<[u8; 32]>,
}

/// Store tags whose values may be sealed under the file key.
const RESEALED_TAGS: [u8; 7] = *b"acdkrtw";

/// Values a re-key pass reads at a time, and at most seals again under one
/// store write: the pass holds no more than this in memory, and holds the
/// apply lock for no longer than this many values.
const RESEAL_BATCH: usize = 256;

/// Why a re-key is refused while the previous one is finishing.
pub(crate) const RETIRING: &str =
    "the previous re-key is still finishing: retry after the next checkpoint";

/// True when `value` is sealed under a file key of a generation other than
/// `generation`.
fn under_old_file_key(value: &[u8], generation: u32) -> bool {
    value.first() == Some(&VALUE_SEALED)
        && key_id(value).is_ok_and(|id| id & 0xff == FILE_KEY_ID && id >> 8 != generation)
}

/// The retiring keys a re-key keeps of the encryption keys `enc`.
fn retiring_of(enc: &GenKeys) -> Retiring {
    Retiring {
        generation: enc.generation,
        seal: enc.seal_key.clone(),
        file: enc.file_key.clone(),
    }
}

/// The encryption keys a realm's key ring keeps while a re-key from
/// `realm` retires them.
pub(crate) fn retiring_keys(realm: &RealmKeys) -> Retiring {
    retiring_of(&GenKeys::of(realm))
}

/// A session's listed id, from its digest.
fn session_id_of(unsealed: &Unsealed, digest: &[u8; 32]) -> SessionId {
    let full = mac::blake3_keyed(&unsealed.session_id_key, digest);
    let mut id = [0; 16];
    id.copy_from_slice(&full[..16]);
    SessionId(id)
}

/// Stripes of a realm's key slot. A thread reads its own stripe, so session
/// checks on many threads write no shared cache line; a seal or an unseal
/// writes every stripe.
const KEY_STRIPES: usize = 32;

thread_local! {
    /// Above zero on the thread applying a restore's removals
    /// ([`PassScope`]).
    static IN_PASS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

/// Held by the thread that applies the removals a restore kept aside: its
/// calls pass the gate every other caller meets until the pass has ended
/// well ([`AuthEngine::gated`]).
pub(crate) struct PassScope {
    was: usize,
}

impl PassScope {
    /// Enter the pass on this thread.
    pub(crate) fn enter() -> PassScope {
        let was = IN_PASS.with(|c| c.replace(c.get() + 1));
        PassScope { was }
    }

    /// Leave it while an observer is told: an observer is any other
    /// caller, even on the pass's thread.
    pub(crate) fn suspend() -> PassScope {
        let was = IN_PASS.with(|c| c.replace(0));
        PassScope { was }
    }
}

impl Drop for PassScope {
    fn drop(&mut self) {
        IN_PASS.with(|c| c.set(self.was));
    }
}

/// [`Error::Sealed`] while `gated` is set, unless this thread runs the pass.
pub(crate) fn gate(gated: &AtomicBool) -> Result<()> {
    if gated.load(Ordering::Acquire) && IN_PASS.with(std::cell::Cell::get) == 0 {
        return Err(Error::Sealed);
    }
    #[cfg(test)]
    past_gate();
    Ok(())
}

/// Tests only: called by each call the gate lets through, before it reads
/// any key.
#[cfg(test)]
pub(crate) static PAST_GATE: Mutex<Option<Arc<dyn Fn() + Send + Sync>>> = Mutex::new(None);

#[cfg(test)]
fn past_gate() {
    let hook = PAST_GATE
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .clone();
    if let Some(hook) = hook {
        hook();
    }
}

/// The stripe each new thread takes next.
static NEXT_STRIPE: AtomicUsize = AtomicUsize::new(0);

thread_local! {
    /// This thread's stripe.
    static STRIPE: usize = NEXT_STRIPE.fetch_add(1, Ordering::Relaxed) % KEY_STRIPES;
}

/// One stripe, on a cache line of its own.
#[derive(Default)]
#[repr(align(128))]
struct KeyStripe(RwLock<Option<Arc<Unsealed>>>);

/// The generation of a realm's keys, on a cache line of its own: every key
/// read loads it, and nothing but a re-key or an unseal writes it.
#[repr(align(128))]
struct KeyGeneration(AtomicU32);

/// A realm's keys, `None` while sealed, held in every stripe and once more
/// in `latest`, which a re-key writes first.
///
/// A re-key raises the generation while it holds `latest`'s write lock,
/// then fills the stripes one at a time. A reader whose stripe holds keys
/// older than the generation reads `latest` instead, waiting for the switch
/// if it is still being made, so no call sees the previous keys once the
/// generation has moved: work staged then would be refused at commit as
/// begun under the previous keys, on every retry while the stripes fill.
struct KeySlot {
    stripes: Box<[KeyStripe]>,
    latest: RwLock<Option<Arc<Unsealed>>>,
    /// The generation of the keys held. A commit staged under an earlier
    /// one that is sequenced after a section under it is refused (see
    /// the encode of `AuthStaged`).
    generation: KeyGeneration,
}

impl KeySlot {
    fn new(generation: u32) -> KeySlot {
        KeySlot {
            stripes: (0..KEY_STRIPES).map(|_| KeyStripe::default()).collect(),
            latest: RwLock::new(None),
            generation: KeyGeneration(AtomicU32::new(generation)),
        }
    }

    /// The generation of the keys held.
    fn generation(&self) -> u32 {
        self.generation.0.load(Ordering::Acquire)
    }

    /// Set the generation of the keys about to be put in place by
    /// [`set`](Self::set): at an unseal.
    fn set_generation(&self, generation: u32) {
        self.generation.0.store(generation, Ordering::Release);
    }

    fn mine(&self) -> &RwLock<Option<Arc<Unsealed>>> {
        &self.stripes[STRIPE.with(|s| *s)].0
    }

    /// A reference to the keys, for a call that holds them a while; never
    /// older than the generation.
    fn get(&self) -> Option<Arc<Unsealed>> {
        let keys = self
            .mine()
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .clone();
        match keys {
            Some(keys) if keys.enc.generation < self.generation() => self
                .latest
                .read()
                .unwrap_or_else(PoisonError::into_inner)
                .clone(),
            keys => keys,
        }
    }

    /// `f` of the keys under this thread's stripe's read lock, or under
    /// `latest`'s when the stripe is older than the generation.
    fn with<T>(&self, f: impl FnOnce(&Unsealed) -> T) -> Option<T> {
        let stripe = self.mine().read().unwrap_or_else(PoisonError::into_inner);
        match stripe.as_deref() {
            Some(keys) if keys.enc.generation < self.generation() => {
                drop(stripe);
                self.latest
                    .read()
                    .unwrap_or_else(PoisonError::into_inner)
                    .as_deref()
                    .map(f)
            }
            keys => keys.map(f),
        }
    }

    /// Put `keys` of a new generation in place: the generation moves to
    /// theirs while `latest` is held, then the stripes are filled.
    fn switch(&self, keys: Arc<Unsealed>) {
        {
            let mut latest = self.latest.write().unwrap_or_else(PoisonError::into_inner);
            self.set_generation(keys.enc.generation);
            *latest = Some(Arc::clone(&keys));
        }
        #[cfg(test)]
        tests::pause_in_switch();
        self.fill(Some(keys));
    }

    /// Put `keys` in `latest` and every stripe. Once `None` is in every
    /// stripe, the old keys are dropped when the last call holding them
    /// ends.
    fn set(&self, keys: Option<Arc<Unsealed>>) {
        *self.latest.write().unwrap_or_else(PoisonError::into_inner) = keys.clone();
        self.fill(keys);
    }

    /// Put `keys` in every stripe.
    fn fill(&self, keys: Option<Arc<Unsealed>>) {
        for stripe in self.stripes.iter() {
            let old = std::mem::replace(
                &mut *stripe.0.write().unwrap_or_else(PoisonError::into_inner),
                keys.clone(),
            );
            drop(old);
        }
    }
}

/// A count of the transactions with an auth part on a realm, and a wait for
/// none. A seal sets the realm's `sealing` flag first and then waits: a
/// transaction that entered before sees the flag when it commits and is
/// refused, or commits before the wait ends.
#[derive(Default)]
struct InFlight {
    count: Mutex<usize>,
    idle: Condvar,
}

impl InFlight {
    fn enter(&self) {
        *self.count.lock().unwrap_or_else(PoisonError::into_inner) += 1;
    }

    fn leave(&self) {
        let mut count = self.count.lock().unwrap_or_else(PoisonError::into_inner);
        *count = count.saturating_sub(1);
        if *count == 0 {
            self.idle.notify_all();
        }
    }

    fn wait_idle(&self) {
        let mut count = self.count.lock().unwrap_or_else(PoisonError::into_inner);
        while *count > 0 {
            count = self
                .idle
                .wait(count)
                .unwrap_or_else(PoisonError::into_inner);
        }
    }
}

/// The auth engine.
pub(crate) struct AuthEngine {
    collection: u32,
    /// The account store's directory.
    dir: PathBuf,
    /// The session checkpoint file.
    sessions_file: PathBuf,
    /// Every key of the realm, its data keys, and its audit chain: `None`
    /// while the database is sealed. A call holds them as an `Arc` for its
    /// length, or (the digests on hot paths) borrows them under its
    /// stripe's read lock; a seal waits only for those borrows.
    unsealed: KeySlot,
    /// Set from the start of a seal to the end of an unseal: auth commits
    /// are refused.
    sealing: AtomicBool,
    /// Set while a restored database applies the removals made after its
    /// restore point: every call through [`Auth`], [`AuthRead`], and
    /// [`AuthTx`] answers [`Error::Sealed`], except the pass's own
    /// ([`PassScope`]). Checkpoints and the commit path are not held.
    gated: AtomicBool,
    /// Transactions with an auth part on this realm: a seal waits for them.
    in_flight: InFlight,
    /// Whether the session checkpoint was read into the tables: not yet,
    /// when the database opened sealed.
    loaded: AtomicBool,
    /// Take the store's rows as they are, once, at the first load: see
    /// [`open_accepting`](Self::open_accepting).
    accept_state: bool,
    accounts: Lsm,
    /// What the account store's keys held when a backup's dump began,
    /// while one runs: every write to the store goes through it.
    accounts_priors: crate::engine::Priors,
    /// Highest seq whose account changes the account store holds.
    applied: AtomicU64,
    /// The account store's mark at its last flush.
    accounts_durable: AtomicU64,
    /// Highest seq whose session changes the session checkpoint holds.
    sessions_through: AtomicU64,
    /// One save of the session checkpoint at a time: an unseal's and a
    /// checkpoint's, which would otherwise share the replaced file's
    /// `.next` name, and could put an older save last.
    saving: Mutex<()>,
    /// The key generation the session checkpoint was last written under.
    saved_generation: AtomicU32,
    /// During a re-key: the highest seq whose changes may hold values
    /// sealed under the previous generation (0: none).
    last_old: AtomicU64,
    /// The last section whose account-store changes are written: every
    /// section at or below it has written all it writes. A re-key pass
    /// that starts here sees them all.
    stored_through: AtomicU64,
    /// During a re-key: the store's mark when the last pass that sealed its
    /// values again began.
    resealed: AtomicU64,
    /// During a re-key: the highest seq applied under the current
    /// generation. A replica drops the previous keys only past it, since no
    /// section under them follows one under the new keys.
    last_new: AtomicU64,
    /// During a re-key: the values sealed again so far in this process.
    resealed_values: AtomicU64,
    /// Keeps a checkpoint's mark from interleaving with an apply's batch.
    writing: Mutex<()>,
    /// The set hash of the account store as written so far, whose MAC is
    /// kept beside each batch in [`META_STATE`]. A secret: wiped when
    /// replaced or dropped, and never written, logged, returned or shown.
    set_hash: Mutex<Zeroizing<[u8; 32]>>,
    /// The state row on disk lacks what the engine holds (accepting: not
    /// written yet; or the re-key's finished mark): the next write
    /// replaces it, and a re-key cannot finish until then.
    state_due: AtomicBool,
    /// The log position of the last re-key's switch: no section under the
    /// previous keys is accepted above it. Kept in the state row. A replica
    /// learns it from the first section under the new keys it applies.
    /// [`NOT_SWITCHED`](crate::core::state::NOT_SWITCHED) when there was
    /// none, or it is not known yet.
    switched_at: AtomicU64,
    /// The last re-key has finished: its previous keys left the key ring.
    /// Kept in the state row; a ring that still holds them keeps the
    /// database closed.
    finished: AtomicBool,
    /// A re-key prepared and not switched yet: the next generation's keys
    /// and the set hash counted under its row key.
    rekeying: Mutex<Option<Prepared>>,
    /// A re-key's work done before writes are held
    /// ([`rekey_ready`](Self::rekey_ready)).
    ready: Mutex<Option<Ready>>,
    /// While a re-key is ready and not prepared: the next row key, and what
    /// every store write since the snapshot changed in the set hash under
    /// it. Locked under `set_hash`.
    shadow: Mutex<Option<Shadow>>,
    /// Accepting the store as it is: its state row is held back until the
    /// whole open has passed ([`release_state`](Self::release_state)).
    state_held: AtomicBool,
    sessions: SessionTable,
    epochs: EpochTable,
    /// Account record versions kept for running snapshots.
    versions: Versions,
    /// Failed sign-ins and second-factor checks, by [`Throttled`] key: an
    /// account's id, or the keyed digest of an identifier that names none,
    /// so a known and an unknown identifier lock out alike.
    failures: Mutex<HashMap<[u8; 16], Throttle>>,
    /// Wrong second-factor codes, by account id: a count of its own that
    /// only an accepted code clears (a password never does, so a password
    /// cannot buy more guesses), and a count per day.
    code_failures: Mutex<HashMap<[u8; 16], CodeThrottle>>,
    conflicts: ConflictTable,
    /// Password hashes in progress, bounded by `max_hashing`, and the
    /// callers waiting for one to end.
    hashing: Arc<Hashing>,
    max_hashing: usize,
    /// Most sessions and tombstones held at once.
    max_sessions: usize,
    /// The realm's roles, replaced as a whole on each change.
    policy: RwLock<Arc<Policy>>,
    /// The realm's policy (its catalog definition).
    realm: RwLock<realm::RealmPolicy>,
    /// The items the admin listings returned this minute, against the
    /// realm's listing budget.
    listed: Mutex<ListingWindow>,
    /// The commit that enabled sealed audit records ([`u64::MAX`]: none):
    /// the records of every later commit are sealed. Set from the catalog
    /// before any later commit applies, so the choice follows the log.
    sealed_audit_from: AtomicU64,
    /// A hash checked for unknown identifiers, so they cost what a wrong
    /// password costs.
    dummy: OnceLock<String>,
    /// API key rows that did not open, each told to the owner once, and
    /// the reports not yet told (with the store's other events).
    unreadable: Mutex<(HashSet<Vec<u8>>, Vec<crate::observe::StorageEvent>)>,
    /// Random, made at open and never stored: part of every device
    /// challenge, so a challenge works only in the process that made it.
    #[cfg(feature = "device")]
    instance: [u8; 16],
}

impl fmt::Debug for AuthEngine {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AuthEngine")
            .field("collection", &self.collection)
            .field("applied", &self.applied.load(Ordering::Relaxed))
            .finish_non_exhaustive()
    }
}

impl AuthEngine {
    /// Open the engine's store in `dir`, configured by `store`. With no
    /// `root` the database is sealed: the engine opens without a key, its
    /// session checkpoint unread, and refuses every call until
    /// [`unseal`](Self::unseal).
    #[cfg_attr(not(any(test, feature = "split-auth")), allow(dead_code))]
    pub(crate) fn open(
        dir: &Path,
        root: Option<&RealmKeys>,
        collection: u32,
        max_sessions: usize,
        store: lsm_db::LsmConfig,
    ) -> Result<Self> {
        Self::open_accepting(dir, root, collection, max_sessions, store, false)
    }

    /// As [`open`](Self::open). With `accept`, a store whose state row is
    /// missing or does not match takes a new one, from the rows as they
    /// are; a plain account row is still refused. Only
    /// [`reauthenticate`](crate::reauthenticate) passes it.
    pub(crate) fn open_accepting(
        dir: &Path,
        root: Option<&RealmKeys>,
        collection: u32,
        max_sessions: usize,
        store: lsm_db::LsmConfig,
        accept: bool,
    ) -> Result<Self> {
        let accounts = fs::open_store(dir, store)?;
        let auth_dir = dir.parent().unwrap_or(dir).to_path_buf();
        let sessions_file = auth_dir.join(SESSIONS_FILE);
        let applied = match accounts.get(META_APPLIED)? {
            Some(bytes) => {
                let bytes: [u8; 8] = bytes
                    .as_slice()
                    .try_into()
                    .map_err(|_| Error::corrupt("the account store mark", 0))?;
                u64::from_le_bytes(bytes)
            }
            None => 0,
        };
        let max_hashing = processors();
        let policy = match accounts.get(policy_key(collection))? {
            Some(bytes) => Policy::decode(&bytes, 0)?,
            None => Policy::default(),
        };
        let engine = AuthEngine {
            unreadable: Mutex::default(),
            gated: AtomicBool::new(false),
            collection,
            dir: dir.to_path_buf(),
            sessions_file,
            unsealed: KeySlot::new(root.map_or(0, |r| r.generation)),
            sealing: AtomicBool::new(root.is_none()),
            in_flight: InFlight::default(),
            loaded: AtomicBool::new(false),
            accept_state: accept,
            accounts,
            accounts_priors: crate::engine::Priors::default(),
            applied: AtomicU64::new(applied),
            accounts_durable: AtomicU64::new(applied),
            // Sealed, the session checkpoint is unread; it holds everything
            // through the store's mark, since a seal checkpoints first and
            // nothing changes a session while sealed. Unsealed, the
            // checkpoint sets it.
            sessions_through: AtomicU64::new(if root.is_none() { applied } else { 0 }),
            saving: Mutex::new(()),
            saved_generation: AtomicU32::new(0),
            last_old: AtomicU64::new(0),
            stored_through: AtomicU64::new(applied),
            resealed: AtomicU64::new(0),
            last_new: AtomicU64::new(0),
            resealed_values: AtomicU64::new(0),
            writing: Mutex::new(()),
            set_hash: Mutex::new(Zeroizing::new([0; 32])),
            state_due: AtomicBool::new(false),
            switched_at: AtomicU64::new(crate::core::state::NOT_SWITCHED),
            finished: AtomicBool::new(false),
            rekeying: Mutex::new(None),
            ready: Mutex::new(None),
            shadow: Mutex::new(None),
            state_held: AtomicBool::new(false),
            sessions: SessionTable::new(max_sessions, now_ms()),
            epochs: EpochTable::new(),
            versions: Versions::new(),
            failures: Mutex::new(HashMap::new()),
            code_failures: Mutex::new(HashMap::new()),
            conflicts: ConflictTable::new(),
            hashing: Arc::default(),
            max_hashing,
            max_sessions,
            policy: RwLock::new(Arc::new(policy)),
            realm: RwLock::new(realm::RealmPolicy::new()),
            listed: Mutex::new(ListingWindow::default()),
            sealed_audit_from: AtomicU64::new(u64::MAX),
            dummy: OnceLock::new(),
            #[cfg(feature = "device")]
            instance: device::DeviceId::generate()?.0,
        };
        if let Some(root) = root {
            engine.unsealed.set(Some(engine.load(root)?));
        }
        Ok(engine)
    }

    /// Derive the realm's keys from `root` and open what they guard: the
    /// session checkpoint (restored into the tables the first time), the
    /// data keys, and the audit chain at the checkpoint's tail.
    fn load(&self, realm: &RealmKeys) -> Result<Arc<Unsealed>> {
        let auth_dir = self.dir.parent().unwrap_or(&self.dir).to_path_buf();
        let lasting = lasting_keys(realm);
        let enc = GenKeys::of(realm);
        let checkpoint = self.read_sessions(&enc)?;
        let keys = Arc::new(datakeys::DataKeys::open(
            &auth_dir.join(KEYS_FILE),
            enc.slot_keys(),
        )?);
        let audit = Arc::new(AuditChain::open(
            &auth_dir,
            lasting.0[LASTING_AUDIT].clone(),
            checkpoint.as_ref().map(|c| c.tail),
        )?);
        if realm.retiring.is_some() {
            // Values under the previous generation may be anywhere in the
            // store: the next checkpoint seals them again.
            let _ = self.last_old.fetch_max(
                self.applied.load(Ordering::Acquire).max(1),
                Ordering::AcqRel,
            );
        }
        let unsealed = Arc::new(Unsealed::of(
            &lasting,
            enc,
            keys,
            audit,
            (realm.id, self.collection),
        ));
        if self.loaded.load(Ordering::Acquire) {
            return Ok(unsealed);
        }
        if self.accept_state {
            self.accept_rows(&unsealed)?;
        } else {
            self.check_state(&unsealed)?;
        }
        self.loaded.store(true, Ordering::Release);
        if let Some(checkpoint) = checkpoint {
            for (account, epoch) in checkpoint.epochs {
                self.epochs.raise(account, epoch);
            }
            for (digest, slot, time) in checkpoint.slots {
                let (slot, epoch) = match slot {
                    Slot::Live(session) => (
                        Slot::Live(Session {
                            id: session_id_of(&unsealed, &digest),
                            ..session
                        }),
                        self.epochs.get(session.account),
                    ),
                    other => (other, 0),
                };
                // Never keeps the database closed: past the table's room
                // (a checkpoint from a larger `max_sessions`), an entry is
                // left out and its token reads as never issued.
                let _ = self.sessions.restore(digest, slot, time, epoch, now_ms());
            }
            if self.sealing.load(Ordering::Acquire) {
                // Unsealing an engine opened sealed: it starts at the
                // store's mark, which the checkpoint (written by the seal)
                // may be below. Nothing changes a session while sealed, so
                // the checkpoint holds every session change through it.
                let _ = self
                    .sessions_through
                    .fetch_max(checkpoint.through, Ordering::AcqRel);
            } else {
                self.sessions_through
                    .store(checkpoint.through, Ordering::Release);
            }
            let mut failures = self.failures.lock().unwrap_or_else(PoisonError::into_inner);
            for (key, until) in checkpoint.lockouts {
                let _ = failures.insert(
                    key,
                    Throttle {
                        count: 0,
                        start: 0,
                        until,
                    },
                );
            }
        }
        Ok(unsealed)
    }

    /// Seal the audit records of every commit after `from` (the commit
    /// that enabled sealed audit records).
    pub(crate) fn seal_audit_from(&self, from: Seq) {
        self.sealed_audit_from.store(from, Ordering::Release);
    }

    /// The realm's keys, or [`Error::Sealed`] while the database is sealed.
    fn unsealed(&self) -> Result<Arc<Unsealed>> {
        self.unsealed.get().ok_or(Error::Sealed)
    }

    /// `f` of the realm's keys, without taking a reference to them: for the
    /// hot paths. `f` must not call back into the engine.
    fn with_keys<T>(&self, f: impl FnOnce(&Unsealed) -> T) -> Result<T> {
        self.unsealed.with(f).ok_or(Error::Sealed)
    }

    /// Hold every caller but the restore's pass ([`PassScope`]), or let
    /// them through again.
    pub(crate) fn set_gated(&self, on: bool) {
        self.gated.store(on, Ordering::Release);
    }

    /// [`Error::Sealed`] while a restore's pass holds the realm, for any
    /// caller but the pass.
    pub(crate) fn serving(&self) -> Result<()> {
        gate(&self.gated)
    }

    /// Start a seal: refuse auth commits from now on.
    pub(crate) fn seal_begin_flag(&self) {
        self.sealing.store(true, Ordering::SeqCst);
    }

    /// Wait for the transactions with an auth part that are under way, after
    /// [`seal_begin_flag`](Self::seal_begin_flag). Must not be called from
    /// inside one of them.
    pub(crate) fn wait_idle(&self) {
        self.in_flight.wait_idle();
    }

    /// Serve auth commits again, when the realm holds its keys: after an
    /// unseal, or a seal that failed before the keys were dropped.
    pub(crate) fn resume(&self) {
        if !self.sealed() {
            self.sealing.store(false, Ordering::SeqCst);
        }
    }

    /// Finish a seal, after a checkpoint: drop the realm's keys, data keys,
    /// and audit chain. A call already holding them ends with them; every
    /// later one is refused.
    pub(crate) fn seal_finish(&self) {
        self.unsealed.set(None);
    }

    /// True while the realm holds no keys.
    pub(crate) fn sealed(&self) -> bool {
        self.unsealed.with(|_| ()).is_none()
    }

    /// Take the realm's keys from `root` again; auth commits wait for
    /// [`resume`](Self::resume). The session checkpoint is written at once
    /// at the store's mark, before the database's sealed mark is removed:
    /// the log may have been truncated past the checkpoint's own mark while
    /// sealed.
    pub(crate) fn unseal(&self, root: &RealmKeys) -> Result<()> {
        if self.sealed() {
            self.unsealed.set_generation(root.generation);
            self.unsealed.set(Some(self.load(root)?));
            self.save_sessions(self.sessions_through.load(Ordering::Acquire))?;
        }
        Ok(())
    }

    /// Prepare a re-key to the keys of a new generation, `realm`, with
    /// writes held and the store and the session checkpoint flushed: the
    /// next generation's state row (the set hash counted under its row key,
    /// the store's mark, `switched` as the switch position) and session
    /// checkpoint, written beside the current ones under its keys. Nothing
    /// counts until [`rekey_switch`](Self::rekey_switch); a stop before the
    /// switch leaves them under keys no ring holds, and the next open
    /// removes them. Cost: one scan of the account store, one store flush
    /// and one session checkpoint written, per re-key.
    pub(crate) fn rekey_ready(&self, realm: &RealmKeys) -> Result<()> {
        let old = self.unsealed()?;
        if old.enc.retiring.is_some() {
            return Err(Error::invalid("keys", RETIRING));
        }
        let enc = GenKeys::of(realm);
        let next = Unsealed::of(
            &old.lasting,
            enc.clone(),
            Arc::clone(&old.keys),
            Arc::clone(&old.audit),
            (old.id, self.collection),
        );
        let counted = old
            .keys
            .write_rekeyed(enc.generation, &enc.file_key)
            .and_then(|()| self.count_for_rekey(&old.row_key, &next.row_key));
        match counted {
            Ok(counted) => {
                *self.ready.lock().unwrap_or_else(PoisonError::into_inner) = Some(Ready {
                    row_key: next.row_key.clone(),
                    counted,
                });
                Ok(())
            }
            Err(err) => {
                let _ = self.rekey_drop();
                Err(err)
            }
        }
    }

    /// The store's rows from a snapshot, counted under the current row key
    /// `now` and the next one `next`: under `now` they must give the set
    /// hash the engine held at the snapshot, or the store changed without
    /// the key while the database ran, and the re-key would make that
    /// change genuine (it is refused, before anything is written). Every
    /// write from the snapshot on adds its change under `next` to the
    /// shadow, which [`rekey_prepare`](Self::rekey_prepare) takes.
    fn count_for_rekey(&self, now: &[u8; 32], next: &[u8; 32]) -> Result<Zeroizing<[u8; 32]>> {
        let (rows, held) = {
            let set_hash = self.set_hash.lock().unwrap_or_else(PoisonError::into_inner);
            *self.shadow.lock().unwrap_or_else(PoisonError::into_inner) = Some(Shadow {
                row_key: Zeroizing::new(*next),
                delta: Zeroizing::new([0u8; 32]),
            });
            (self.accounts.scan(..)?, set_hash.clone())
        };
        let mut counted = Zeroizing::new([0u8; 32]);
        let mut found = Zeroizing::new([0u8; 32]);
        for (row, value) in rows {
            if !row.starts_with(META_PREFIX) {
                xor_into(&mut counted, &row_digest(next, &row, &value));
                xor_into(&mut found, &row_digest(now, &row, &value));
            }
        }
        if !same_bytes(&found, &held) {
            return Err(Error::corrupt(STORE_CHANGED_RUNNING, 0));
        }
        Ok(counted)
    }

    /// With writes held, every store flushed to `switched`: the next
    /// generation's state row and session checkpoint, and the data key
    /// file's copy brought up to date (see [`rekey_ready`](Self::rekey_ready)).
    pub(crate) fn rekey_prepare(&self, realm: &RealmKeys, switched: Seq) -> Result<()> {
        let old = self.unsealed()?;
        if old.enc.retiring.is_some() {
            return Err(Error::invalid("keys", RETIRING));
        }
        let ready = self
            .ready
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .take()
            .ok_or_else(|| Error::invalid("keys", "no re-key ready"))?;
        // Off a replica the previous seal key goes at the switch: every
        // section under it is at or below the switch, which the flush
        // put in the stores.
        let previous = retiring_of(&old.enc);
        let enc = GenKeys {
            retiring: Some(if switched == crate::core::state::NOT_SWITCHED {
                previous
            } else {
                previous.without_seal()
            }),
            ..GenKeys::of(realm)
        };
        let next = Unsealed::of(
            &old.lasting,
            enc,
            Arc::clone(&old.keys),
            Arc::clone(&old.audit),
            (old.id, self.collection),
        );
        let _writing = self.writing.lock().unwrap_or_else(PoisonError::into_inner);
        // The snapshot's count and every change since: the set hash under
        // the next row key, without a scan while writes are held.
        let counted = {
            let _set_hash = self.set_hash.lock().unwrap_or_else(PoisonError::into_inner);
            let shadow = self
                .shadow
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .take()
                .filter(|s| {
                    same_bytes(&s.row_key, &next.row_key)
                        && same_bytes(&ready.row_key, &next.row_key)
                })
                .ok_or_else(|| Error::invalid("keys", "no re-key ready"))?;
            let mut counted = ready.counted.clone();
            xor_into(&mut counted, &shadow.delta);
            counted
        };
        let applied = self.applied.load(Ordering::Acquire);
        let mut batch = Batch::new();
        batch.put(
            META_STATE_REKEYED,
            state_row(
                &next.mac_key,
                self.collection,
                applied,
                &counted,
                switched,
                false,
            ),
        );
        self.write_store(batch)?;
        self.accounts.flush()?;
        stop_point!("rekey.rows");
        let through = self.sessions_through.load(Ordering::Acquire);
        let bytes = self.checkpoint_bytes(through, &old, &next.enc)?;
        fs::write_atomic(&self.sessions_file.with_file_name(SESSIONS_REKEYED), &bytes)?;
        stop_point!("rekey.sessions");
        old.keys.finish_rekeyed()?;
        *self.rekeying.lock().unwrap_or_else(PoisonError::into_inner) = Some(Prepared {
            next: Arc::new(next),
            counted,
            switched,
        });
        Ok(())
    }

    /// After the key ring was written under the new root key: take the
    /// prepared keys, keeping the current encryption keys as the retiring
    /// ones (values are sealed under the new keys from now on, and both
    /// open), and put the next generation's state row and session
    /// checkpoint in place. A stop before leaves them to the next open,
    /// which puts them in place.
    pub(crate) fn rekey_switch(&self) -> Result<()> {
        let Some(Prepared {
            next,
            counted,
            switched,
        }) = self
            .rekeying
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .take()
        else {
            return Err(Error::invalid("keys", "no re-key prepared"));
        };
        let _writing = self.writing.lock().unwrap_or_else(PoisonError::into_inner);
        let generation = next.enc.generation;
        let keys = Arc::clone(&next.keys);
        let slot_keys = next.enc.current_only().slot_keys();
        self.unsealed.switch(next);
        *self.set_hash.lock().unwrap_or_else(PoisonError::into_inner) = counted;
        self.switched_at.store(switched, Ordering::Release);
        self.finished.store(false, Ordering::Release);
        // Every value the store holds now may be under the old keys.
        let _ = self.last_old.fetch_max(
            self.applied.load(Ordering::Acquire).max(1),
            Ordering::AcqRel,
        );
        // The state row the write below makes is the prepared one: same
        // keys, mark, set hash and switch position.
        let mut batch = Batch::new();
        batch.delete(META_STATE_REKEYED);
        self.write_store(batch)?;
        self.accounts.flush()?;
        stop_point!("rekey.row-in-place");
        fail_point!("rekey.sessions-in-place");
        fs::rename_over(
            &self.sessions_file.with_file_name(SESSIONS_REKEYED),
            &self.sessions_file,
        )?;
        self.saved_generation.store(generation, Ordering::Release);
        // The data key file's copy under the new file key in its place:
        // no slot is under the previous file key from here on.
        keys.switch_rekeyed(slot_keys)
    }

    /// A re-key that stopped before its switch: what it prepared goes.
    pub(crate) fn rekey_drop(&self) -> Result<()> {
        drop(
            self.ready
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .take(),
        );
        {
            let _set_hash = self.set_hash.lock().unwrap_or_else(PoisonError::into_inner);
            drop(
                self.shadow
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .take(),
            );
        }
        let copy = self.unsealed().map(|u| u.keys.drop_rekeyed());
        if self
            .rekeying
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .take()
            .is_some()
        {
            let _writing = self.writing.lock().unwrap_or_else(PoisonError::into_inner);
            let mut batch = Batch::new();
            batch.delete(META_STATE_REKEYED);
            self.write_store(batch)?;
            self.accounts.flush()?;
            fs::remove_durably(&self.sessions_file.with_file_name(SESSIONS_REKEYED))?;
        }
        copy.unwrap_or(Ok(()))
    }

    /// Seal every account-store value and data key under the retiring file
    /// key again under the current one. Runs beside commits: each batch is
    /// read and written under the lock an apply writes under, so a value a
    /// commit changes meanwhile is read again first.
    pub(crate) fn reseal(&self) -> Result<()> {
        let unsealed = self.unsealed()?;
        if unsealed.enc.retiring.is_none() {
            return Ok(());
        }
        // A state row that lacks what the engine holds: written first.
        if self.state_due.load(Ordering::Acquire) && !self.state_held.load(Ordering::Acquire) {
            let _writing = self.writing.lock().unwrap_or_else(PoisonError::into_inner);
            self.write_store(Batch::new())?;
        }
        let generation = unsealed.enc.generation;
        // Sections past this one may still be writing: one under the old
        // keys raises `last_old` past it, and the next checkpoint runs a
        // pass again.
        let through = self.stored_through.load(Ordering::Acquire);
        for tag in RESEALED_TAGS {
            use std::ops::Bound;
            // A page at a time, from just after the last key of the one
            // before: a pass after a restart reads what an earlier one
            // sealed again, and skips it.
            let end = Bound::Excluded(store_key(self.collection, tag + 1, b""));
            let mut from = Bound::Included(store_key(self.collection, tag, b""));
            loop {
                let page: Vec<(Vec<u8>, Vec<u8>)> = self
                    .accounts
                    .scan_limit((from.clone(), end.clone()), RESEAL_BATCH)?
                    .collect();
                let Some((last, _)) = page.last() else {
                    break;
                };
                from = Bound::Excluded(last.clone());
                let full = page.len() == RESEAL_BATCH;
                let old: Vec<Vec<u8>> = page
                    .into_iter()
                    .filter(|(_, value)| under_old_file_key(value, generation))
                    .map(|(key, _)| key)
                    .collect();
                if !old.is_empty() {
                    let _writing = self.writing.lock().unwrap_or_else(PoisonError::into_inner);
                    let mut batch = Batch::new();
                    let mut sealed = 0u64;
                    // Read again under the lock: a commit may have changed
                    // the value since the page was read.
                    for key in &old {
                        if let Some(value) = self.accounts.get(key)? {
                            if under_old_file_key(&value, generation) {
                                let plain = unsealed.open_file(key, &value)?;
                                batch.put(key.clone(), unsealed.seal_file(key, &plain)?);
                                sealed += 1;
                            }
                        }
                    }
                    if !batch.is_empty() {
                        self.write_store(batch)?;
                        let _ = self.resealed_values.fetch_add(sealed, Ordering::AcqRel);
                    }
                    crash_point!();
                }
                if !full {
                    break;
                }
            }
        }
        unsealed.keys.reseal()?;
        let _ = self.resealed.fetch_max(through.max(1), Ordering::AcqRel);
        Ok(())
    }

    /// Fail with [`Error::Unreadable`] when a stored account that needs a
    /// data key has no whole slot on disk (see `lacking_keys`): checked
    /// before a re-key switches the keys, since after the switch the
    /// backups' copies of its slot are under the old generation and can no
    /// longer repair it, and a slot that cannot be sealed again would stop
    /// every later checkpoint. Every re-key asks it, damaged slots or not:
    /// a slot of zeros, or one cut off with the file's end, is otherwise
    /// seen nowhere. When no account lacks its slot, a slot that does not
    /// open is nobody's (a flipped bit in a slot an erasure freed, or a
    /// write a crash cut short for an account that never landed) and is
    /// cleared, unless it names an account being made now. Cost: one scan
    /// of the realm's account, second-factor, and recovery rows, one read
    /// of the file, and one AEAD open per slot (an estimated 2 to 4 s at
    /// 1,000,000 accounts, once per re-key).
    pub(crate) fn check_data_keys(&self) -> Result<()> {
        let keys = &self.unsealed()?.keys;
        let damaged = keys.damaged()?;
        let somebody = |n: u32| Error::corrupt(SLOT_DAMAGED, u64::from(n));
        if !self.lacking_keys(keys, None)?.is_empty() {
            return Err(somebody(damaged.first().map_or(0, |&(n, ..)| n)));
        }
        if let Some(&(n, ..)) = damaged.iter().find(|&&(_, _, making)| making) {
            return Err(somebody(n));
        }
        for (n, ..) in damaged {
            keys.clear_nobodys(n)?;
        }
        Ok(())
    }

    /// True when nothing this realm holds or may read again is under the
    /// retiring keys: a pass sealed the store again after the last change
    /// under them, the store is flushed past it, the log below `floor` (the
    /// lowest mark, past which replay never reads) is dropped, the session
    /// checkpoint and the data key file are under the current keys, and no
    /// version kept for a snapshot is under them. Also true when there is no
    /// re-key under way.
    ///
    /// On a `replica`, also a section under the current keys must have
    /// been applied after the last one under the previous keys: until then
    /// the primary may not have been re-keyed yet. A re-key commits one to
    /// every realm.
    pub(crate) fn ready_to_retire(&self, floor: Seq, replica: bool) -> bool {
        let Ok(unsealed) = self.unsealed() else {
            return false;
        };
        if unsealed.enc.retiring.is_none() {
            return true;
        }
        let generation = unsealed.enc.generation;
        let last = self.last_old.load(Ordering::Acquire);
        !self.state_due.load(Ordering::Acquire)
            && self.resealed.load(Ordering::Acquire) >= last
            && self.accounts_durable.load(Ordering::Acquire) >= last
            && floor >= last
            && (!replica || self.last_new.load(Ordering::Acquire) > last)
            && self.saved_generation.load(Ordering::Acquire) == generation
            && unsealed.keys.generation() == generation
            && !self
                .versions
                .any(|value| under_old_file_key(value, generation))
    }

    /// Before the retiring keys go, after
    /// [`ready_to_retire`](Self::ready_to_retire): true when a value of the
    /// account store is still under the previous file key, counted from the
    /// store itself, every row, rather than from the pass's marks. The pass
    /// then runs again at the next checkpoint.
    pub(crate) fn holds_under_previous(&self) -> Result<bool> {
        let unsealed = self.unsealed()?;
        if unsealed.enc.retiring.is_none() {
            return Ok(false);
        }
        let generation = unsealed.enc.generation;
        for (row, value) in self.accounts.scan(..)? {
            if !row.starts_with(META_PREFIX) && under_old_file_key(&value, generation) {
                self.resealed.store(0, Ordering::Release);
                return Ok(true);
            }
        }
        Ok(false)
    }

    /// Tests only: the engine holds a previous log seal key.
    #[cfg(all(test, feature = "content"))]
    pub(crate) fn holds_previous_seal_key(&self) -> bool {
        self.unsealed().is_ok_and(|unsealed| {
            unsealed
                .enc
                .retiring
                .as_ref()
                .is_some_and(|retiring| retiring.seal_key().is_some())
        })
    }

    /// True unless a re-key's previous keys are held and no section under
    /// the current keys was applied since the open.
    pub(crate) fn marked_since_open(&self) -> Result<bool> {
        let unsealed = self.unsealed()?;
        Ok(unsealed.enc.retiring.is_none() || self.last_new.load(Ordering::Acquire) > 0)
    }

    /// Drop the retiring keys, after [`ready_to_retire`](Self::ready_to_retire)
    /// and the key ring was written without them.
    pub(crate) fn retire(&self) -> Result<()> {
        let current = self.unsealed()?;
        let enc = GenKeys {
            retiring: None,
            ..current.enc.clone()
        };
        current.keys.set_keys(enc.slot_keys());
        let next = Unsealed::of(
            &current.lasting,
            enc,
            Arc::clone(&current.keys),
            Arc::clone(&current.audit),
            (current.id, self.collection),
        );
        self.unsealed.set(Some(Arc::new(next)));
        self.last_old.store(0, Ordering::Release);
        self.resealed.store(0, Ordering::Release);
        self.last_new.store(0, Ordering::Release);
        self.resealed_values.store(0, Ordering::Release);
        // The finished mark, after the ring: from now on a ring that still
        // holds the previous keys keeps the database closed. A stop before
        // it is written leaves it to the next open.
        let _writing = self.writing.lock().unwrap_or_else(PoisonError::into_inner);
        self.finished.store(true, Ordering::Release);
        if self.sealed() || self.state_held.load(Ordering::Acquire) {
            self.state_due.store(true, Ordering::Release);
            return Ok(());
        }
        stop_point!("retire.row");
        self.write_store(Batch::new())?;
        self.accounts.flush()?;
        Ok(())
    }

    /// The key generation of the realm's encryption keys, and whether a
    /// re-key is still retiring the previous one.
    pub(crate) fn key_generation(&self) -> Result<(u32, bool)> {
        let unsealed = self.unsealed()?;
        Ok((unsealed.enc.generation, unsealed.enc.retiring.is_some()))
    }

    /// The values a re-key under way has sealed again in this process.
    pub(crate) fn resealed_values(&self) -> u64 {
        self.resealed_values.load(Ordering::Acquire)
    }

    /// Write the session checkpoint through `through`: the audit chain's
    /// tail (after syncing the chain), epochs, sessions not yet expired, and
    /// tombstones, sealed under the file key.
    fn save_sessions(&self, through: Seq) -> Result<()> {
        #[cfg(test)]
        before_save();
        let _saving = self.saving.lock().unwrap_or_else(PoisonError::into_inner);
        // Never below the mark already saved: a checkpoint may have saved a
        // higher one (and the log been cut past `through`) while this one
        // waited. The snapshot below, taken after that save, holds every
        // session change through it.
        let through = through.max(self.sessions_through.load(Ordering::Acquire));
        let unsealed = self.unsealed()?;
        let file = self.checkpoint_bytes(through, &unsealed, &unsealed.enc)?;
        fs::write_atomic(&self.sessions_file, &file)?;
        let _ = self.sessions_through.fetch_max(through, Ordering::AcqRel);
        self.saved_generation
            .store(unsealed.enc.generation, Ordering::Release);
        Ok(())
    }

    /// The session checkpoint through `through`, as its file holds it,
    /// sealed under the file key of `enc`; the audit chain's tail from
    /// `unsealed`, after syncing the chain.
    fn checkpoint_bytes(
        &self,
        through: Seq,
        unsealed: &Unsealed,
        enc: &GenKeys,
    ) -> Result<Vec<u8>> {
        let epochs = self.epochs.snapshot();
        // Slots whose time has passed go first: they are invalid either way.
        let _ = self.sessions.reclaim(now_ms());
        let slots = self.sessions.snapshot();
        // Format 2 unless a live session is bound: a database that binds
        // none writes what 0.9.24 reads.
        let bound = slots
            .iter()
            .any(|(_, slot, _)| matches!(slot, Slot::Live(s) if s.bound.is_some()));
        let mut plain =
            Zeroizing::new(Vec::with_capacity(8 + epochs.len() * 20 + slots.len() * 70));
        let tail = unsealed.audit.sync()?;
        let mut w = Writer::new(&mut plain);
        tail.encode(&mut w);
        w.u32(u32::try_from(epochs.len()).map_err(|_| Error::invalid("epochs", "too many"))?);
        for (account, epoch) in &epochs {
            w.bytes(account.as_bytes());
            w.u32(*epoch);
        }
        w.u32(u32::try_from(slots.len()).map_err(|_| Error::invalid("sessions", "too many"))?);
        for (digest, slot, seen) in &slots {
            w.bytes(digest);
            match slot {
                Slot::Live(session) => {
                    w.u8(SLOT_LIVE);
                    w.bytes(session.account.as_bytes());
                    w.u64(session.created_ms);
                    w.u64(session.expires_ms);
                    w.u32(session.epoch);
                    w.u64(session.idle_ms);
                    w.u64(session.recheck_ms);
                    w.bytes16(session.payload.as_bytes())?;
                    w.u64(*seen);
                    if bound {
                        match session.bound {
                            Some(b) => {
                                w.u8(1);
                                w.bytes(&b.device);
                                w.u64(b.every_ms);
                            }
                            None => w.u8(0),
                        }
                    }
                }
                Slot::Decoy => w.u8(SLOT_DECOY),
                Slot::Revoked(reason) => {
                    w.u8(SLOT_REVOKED);
                    w.u64(*seen);
                    w.u8(match reason {
                        RevokeReason::Rotated => REASON_ROTATED,
                        RevokeReason::SignedOutEverywhere => REASON_SIGNED_OUT_EVERYWHERE,
                        RevokeReason::Erased => REASON_ERASED,
                        RevokeReason::Displaced => REASON_DISPLACED,
                        RevokeReason::Revoked => REASON_REVOKED,
                    });
                }
            }
        }
        // Lock-outs in force, so a restart does not lift one (format 2).
        let lockouts = self.lockouts(now_ms());
        w.u32(u32::try_from(lockouts.len()).map_err(|_| Error::invalid("lock-outs", "too many"))?);
        for (key, until) in &lockouts {
            w.bytes(key);
            w.u64(*until);
        }
        let sealed = enc.seal_file(&sessions_aad(through), &plain)?;
        let mut file = Vec::with_capacity(14 + sealed.len());
        let mut w = Writer::new(&mut file);
        w.u16(if bound {
            SESSIONS_FORMAT_BOUND
        } else {
            SESSIONS_FORMAT
        });
        w.u64(through);
        w.bytes32(&sealed)?;
        Ok(file)
    }

    /// Read the session checkpoint under the current generation's file key
    /// of `enc` only: a previous key never opens it, as it holds what
    /// changes state (epochs, lock-outs, revoked sessions). The next
    /// generation's checkpoint a re-key left takes its place when it opens
    /// under the key (a stop after the switch, before it was put in place);
    /// otherwise (a stop before the switch) it is removed.
    fn read_sessions(&self, enc: &GenKeys) -> Result<Option<Checkpoint>> {
        let current = enc.current_only();
        let rekeyed = self.sessions_file.with_file_name(SESSIONS_REKEYED);
        let found = read_checkpoint(&self.sessions_file, &current);
        if fs::read_optional(&rekeyed)?.is_none() {
            return found;
        }
        if found.is_err() {
            if let Ok(Some(next)) = read_checkpoint(&rekeyed, &current) {
                fs::rename_over(&rekeyed, &self.sessions_file)?;
                return Ok(Some(next));
            }
        }
        fs::remove_durably(&rekeyed)?;
        found
    }

    /// The realm's roles as last applied.
    fn policy(&self) -> Arc<Policy> {
        Arc::clone(&self.policy.read().unwrap_or_else(PoisonError::into_inner))
    }

    fn session_id(&self, digest: &[u8; 32]) -> Result<SessionId> {
        self.with_keys(|keys| session_id_of(keys, digest))
    }

    #[cfg(feature = "passkey")]
    fn passkey_digest(&self, credential_id: &[u8]) -> Result<[u8; 32]> {
        self.with_keys(|keys| mac::blake3_keyed(&keys.passkey_key, credential_id))
    }

    /// The passkey with credential digest `digest`, if one is stored.
    #[cfg(feature = "passkey")]
    fn passkey_record(&self, digest: &[u8; 32]) -> Result<Option<passkey::PasskeyRecord>> {
        let key = passkey_key(self.collection, digest);
        match self.accounts.get(&key)? {
            Some(value) => Ok(Some(passkey::PasskeyRecord::decode(
                &self.unsealed()?.open_file(&key, &value)?,
            )?)),
            None => Ok(None),
        }
    }

    /// The credential digests of `account`'s passkeys.
    #[cfg(feature = "passkey")]
    fn passkeys_of(&self, account: AccountId) -> Result<Vec<[u8; 32]>> {
        let start = store_key(self.collection, b'W', account.as_bytes());
        let mut end = start.clone();
        while let Some(last) = end.pop() {
            if last < u8::MAX {
                end.push(last + 1);
                break;
            }
        }
        self.accounts
            .scan(start.clone()..end)?
            .map(|(key, _)| {
                key.get(start.len()..)
                    .and_then(|b| <[u8; 32]>::try_from(b).ok())
                    .ok_or_else(|| Error::corrupt("a passkey index key", 0))
            })
            .collect()
    }

    /// `account`'s TOTP record, if it has one.
    fn totp_record(&self, account: AccountId) -> Result<Option<totp::TotpRecord>> {
        let key = totp_key(self.collection, account);
        match self.accounts.get(&key)? {
            // A row whose key is missing is damage, never "no second
            // factor": the password alone must not sign such an account in.
            Some(value) => match self.open_private(account, &key, &value)? {
                Some(plain) => Ok(Some(totp::TotpRecord::decode(&plain)?)),
                None => Err(Error::corrupt(MISSING_KEY_TOTP, 0)),
            },
            None => Ok(None),
        }
    }

    /// True when `account` must give a second factor to sign in. A build
    /// without the `mfa` feature still answers, so it cannot sign such an
    /// account in on the password alone.
    fn needs_second_factor(&self, account: AccountId) -> Result<bool> {
        Ok(self.totp_record(account)?.is_some_and(|r| r.confirmed))
    }

    fn recovery_digest(&self, account: AccountId, symbols: &[u8]) -> Result<[u8; 32]> {
        let mut input = Zeroizing::new(Vec::with_capacity(16 + symbols.len()));
        input.extend_from_slice(account.as_bytes());
        input.extend_from_slice(symbols);
        self.with_keys(|keys| mac::blake3_keyed(&keys.recovery_key, &input))
    }

    /// The digests of `account`'s unused recovery codes.
    fn recovery_digests(&self, account: AccountId) -> Result<Vec<[u8; 32]>> {
        let key = recovery_key(self.collection, account);
        match self.accounts.get(&key)? {
            Some(value) => match self.open_private(account, &key, &value)? {
                Some(plain) => recovery::decode(&plain),
                None => Err(Error::corrupt(MISSING_KEY_RECOVERY, 0)),
            },
            None => Ok(Vec::new()),
        }
    }

    fn api_key_digest(&self, random: &[u8; 32]) -> Result<[u8; 32]> {
        self.with_keys(|keys| mac::blake3_keyed(&keys.api_key_key, random))
    }

    /// An API key's id: from its digest, and no way back.
    fn api_key_id(&self, digest: &[u8; 32]) -> Result<keys::ApiKeyId> {
        let mut input = [0; 34];
        input[..32].copy_from_slice(digest);
        input[32..].copy_from_slice(b"id");
        let full = self.with_keys(|keys| mac::blake3_keyed(&keys.api_key_key, &input))?;
        let mut id = [0; 16];
        id.copy_from_slice(&full[..16]);
        Ok(keys::ApiKeyId(id))
    }

    /// The record of the API key with `digest`.
    fn api_key_record(&self, digest: &[u8; 32]) -> Result<Option<keys::KeyRecord>> {
        let key = api_key_key(self.collection, digest);
        match self.accounts.get(&key)? {
            Some(value) => Ok(Some(keys::KeyRecord::decode(
                &self.unsealed()?.open_file(&key, &value)?,
            )?)),
            None => Ok(None),
        }
    }

    /// The digest of the API key with `id`.
    fn api_key_digest_of(&self, id: &keys::ApiKeyId) -> Result<Option<[u8; 32]>> {
        match self.accounts.get(api_key_id_key(self.collection, id))? {
            Some(bytes) => Ok(Some(
                <[u8; 32]>::try_from(bytes.as_slice())
                    .map_err(|_| Error::corrupt("an api key index", 0))?,
            )),
            None => Ok(None),
        }
    }

    /// The tag of a passkey sign-in challenge whose first 16 bytes are
    /// `head` (its random part and the second it was made in).
    #[cfg(feature = "passkey")]
    fn sign_in_tag(&self, head: &[u8; 16]) -> Result<[u8; 16]> {
        let mac = self.with_keys(|keys| mac::blake3_keyed(&keys.sign_in_key, head))?;
        let mut tag = [0u8; 16];
        tag.copy_from_slice(&mac[..16]);
        Ok(tag)
    }

    /// True when this realm made the sign-in challenge (its tag holds) at
    /// most five minutes before `now`, and not after it. `None` when the
    /// tag does not hold: a challenge made before 0.9.56, or none at all.
    #[cfg(feature = "passkey")]
    fn sign_in_challenge_fresh(&self, challenge: &[u8; 32], now: u64) -> Result<Option<bool>> {
        let mut head = [0u8; 16];
        head.copy_from_slice(&challenge[..16]);
        let tag = self.sign_in_tag(&head)?;
        if !crypt_io::Tag::from(tag).ct_eq(&challenge[16..]) {
            return Ok(None);
        }
        let mut second = [0u8; 4];
        second.copy_from_slice(&head[12..]);
        let made_ms = u64::from(u32::from_le_bytes(second)) * 1000;
        Ok(Some(made_ms <= now && now - made_ms <= CHALLENGE_MS))
    }

    fn single_use_digest(&self, random: &[u8; 32]) -> Result<[u8; 32]> {
        self.with_keys(|keys| mac::blake3_keyed(&keys.single_use_key, random))
    }

    fn token_digest(&self, random: &[u8; 32]) -> Result<[u8; 32]> {
        self.with_keys(|keys| mac::blake3_keyed(&keys.token_key, random))
    }

    fn identifier_digest(&self, normalized: &str) -> Result<[u8; 32]> {
        self.with_keys(|keys| mac::blake3_keyed(&keys.identifier_key, normalized.as_bytes()))
    }

    /// The digest of an external identity, under the identifier key.
    fn external_digest(&self, provider: &str, subject: &str) -> Result<[u8; 32]> {
        let text = external_text(provider, subject)?;
        self.with_keys(|keys| mac::blake3_keyed(&keys.identifier_key, &text))
    }

    fn account_exists(&self, account: AccountId) -> Result<bool> {
        Ok(self
            .accounts
            .get(account_key(self.collection, account))?
            .is_some())
    }

    fn account_for(&self, digest: &[u8; 32]) -> Result<Option<AccountId>> {
        match self.accounts.get(identifier_key(self.collection, digest))? {
            Some(bytes) => {
                let bytes: [u8; 16] = bytes
                    .as_slice()
                    .try_into()
                    .map_err(|_| Error::corrupt("an identifier record", 0))?;
                Ok(Some(AccountId::from_bytes(bytes)))
            }
            None => Ok(None),
        }
    }

    /// The account identifier `digest` names, when the account's sealed
    /// record lists the digest too (0.9.56). The identifier row is not
    /// sealed: one written without the key, naming another account, is
    /// `Unreadable` rather than a way into that account. A row naming no
    /// record names nobody, as at sign-in. Cost: one record read and
    /// decrypt (2 to 5 us, an estimate).
    fn account_proven(&self, digest: &[u8; 32]) -> Result<Option<AccountId>> {
        let Some(account) = self.account_for(digest)? else {
            return Ok(None);
        };
        match self.load_account(account)? {
            None => Ok(None),
            Some(record) if record.all_identifiers().any(|d| d == digest) => Ok(Some(account)),
            Some(_) => Err(identifier_mismatch()),
        }
    }

    /// Whether `id` is stored and needs a data key: its account record, its
    /// second factor, or its recovery codes are sealed under it. An account
    /// from before 0.5 that has not changed since has its record under the
    /// file key and may still have the other two under its data key.
    fn needs_key(&self, id: AccountId) -> Result<bool> {
        for key in [
            account_key(self.collection, id),
            totp_key(self.collection, id),
            recovery_key(self.collection, id),
        ] {
            if self.accounts.get(&key)?.is_some_and(|v| needs_data_key(&v)) {
                return Ok(true);
            }
        }
        Ok(false)
    }

    /// The one rule for data key slots: every stored account that needs a
    /// data key (see `needs_key`) has exactly one slot, under its id, that
    /// opens for it. Answers which accounts break it, among `among`, or
    /// among all stored accounts when `None`: the store says which need a
    /// key, the file on disk whether their slot is whole (see
    /// [`DataKeys::lacking`](datakeys::DataKeys::lacking)). The re-key, the
    /// backup, the repair, the erasure's clean-up, and the free slots all
    /// ask this, and nothing else, about damage. Never called with a lock
    /// of the data key file held. An account erased while this runs is not
    /// counted: each one found is asked of the store a second time, after
    /// its slot was read. Cost: for a few accounts, three reads of the
    /// store and one AEAD open each; for all, one scan of the realm's
    /// account, second-factor, and recovery rows and one read of the file
    /// (an estimated 1 to 3 s at 1,000,000 accounts), plus three reads per
    /// account found.
    pub(crate) fn lacking_keys(
        &self,
        keys: &datakeys::DataKeys,
        among: Option<&[AccountId]>,
    ) -> Result<Vec<AccountId>> {
        let needing: Vec<AccountId> = match among {
            Some(ids) => {
                let mut needing = Vec::with_capacity(ids.len());
                for &id in ids {
                    if self.needs_key(id)? {
                        needing.push(id);
                    }
                }
                needing
            }
            None => {
                let mut needing = std::collections::BTreeSet::new();
                for &kind in b"atr" {
                    let start = store_key(self.collection, kind, &[]);
                    for (key, value) in self.accounts.scan_prefix(&start)? {
                        let Some(id) = key
                            .get(start.len()..)
                            .and_then(|b| <[u8; 16]>::try_from(b).ok())
                        else {
                            continue;
                        };
                        if needs_data_key(&value) {
                            let _ = needing.insert(AccountId::from_bytes(id));
                        }
                    }
                }
                needing.into_iter().collect()
            }
        };
        // Asked of the store again for those found: an erasure removes the
        // records before it clears the slot, so one that ran after the
        // first read no longer needs a key here, and is not damage.
        let mut lacking = Vec::new();
        for id in keys.lacking(&needing)? {
            if self.needs_key(id)? {
                lacking.push(id);
            }
        }
        Ok(lacking)
    }

    /// Whether `account` is stored, needs a data key, and has no whole slot
    /// on disk: its key is lost until a repair.
    fn key_lost(&self, account: AccountId) -> Result<bool> {
        let keys = &self.unsealed()?.keys;
        Ok(!self.lacking_keys(keys, Some(&[account]))?.is_empty())
    }

    /// Put back `account`'s damaged data key slot from the backup at
    /// `backup` (its copy of this realm's data key file).
    pub(crate) fn repair_data_key_slot(
        &self,
        account: AccountId,
        root: &Path,
        backup: &Path,
    ) -> Result<u32> {
        // Asked of the slot on disk, not of the key: one that a sign-in
        // read before the damage is still in memory.
        if !self.key_lost(account)? {
            return Err(Error::invalid(
                "data key slot",
                "the account is not stored, or its slot is whole",
            ));
        }
        let keys = &self.unsealed()?.keys;
        let file = keys.path();
        // The file's place under the database directory, as the backup's
        // base holds it: `auth/account-keys`, or a realm's own.
        let rel = file
            .strip_prefix(root)
            .map_err(|_| Error::invalid("data key slot", "the data key file is not under auth"))?;
        let others = self.lacking_keys(keys, None)?;
        let stored = |id: AccountId| self.needs_key(id);
        keys.repair_slot(account, &backup.join("base").join(rel), &others, &stored)
    }

    /// The account's record as a snapshot at `at` sees it.
    fn load_account_at(&self, account: AccountId, at: Seq) -> Result<Option<AccountRecord>> {
        let key = account_key(self.collection, account);
        // The store first, the versions second (see `core::versions`).
        let stored = self.accounts.get(&key)?;
        match self.versions.at(&key, at) {
            Some(Some(value)) => self.decode_account(account, &key, &value),
            Some(None) => Ok(None),
            None => match stored {
                Some(value) => self.decode_account(account, &key, &value),
                None => Ok(None),
            },
        }
    }

    /// The account's record, sealed or (from 0.1 and 0.2) plain.
    ///
    /// A sealed record whose data key is missing is an error: an erasure
    /// removes the record before it destroys the key, so the record is
    /// still there only when the key file is damaged (a slot that names
    /// another account, say). A second read of the record tells that from
    /// an erasure that landed while this read ran.
    fn load_account(&self, account: AccountId) -> Result<Option<AccountRecord>> {
        let key = account_key(self.collection, account);
        let Some(value) = self.accounts.get(&key)? else {
            return Ok(None);
        };
        match self.decode_account(account, &key, &value)? {
            Some(record) => Ok(Some(record)),
            None if self.accounts.get(&key)?.is_some() => Err(Error::corrupt(
                "an account record whose data key is missing (the data key file is damaged)",
                0,
            )),
            None => Ok(None),
        }
    }

    /// The digests of every identifier row that names `account`, found by
    /// reading all of them: for an erasure whose record cannot be read.
    /// Cost: one pass over the realm's identifier rows (an estimated 0.1 to
    /// 0.3 s at 1,000,000 accounts), only on that path.
    fn identifiers_naming(&self, account: AccountId) -> Result<Vec<[u8; 32]>> {
        let start = store_key(self.collection, b'i', &[]);
        let mut found = Vec::new();
        for (key, value) in self.accounts.scan_prefix(&start)? {
            if value.as_slice() == &account.as_bytes()[..] {
                let digest = key
                    .get(start.len()..)
                    .and_then(|b| <[u8; 32]>::try_from(b).ok())
                    .ok_or_else(|| Error::corrupt("an identifier key", 0))?;
                found.push(digest);
            }
        }
        Ok(found)
    }

    /// The throttle keys of every identifier of `account`, from its stored
    /// record and from `value`, the record about to replace it. A record
    /// that cannot be read adds none: its account cannot sign in until it
    /// can, and one that is erased later has nothing left to lock out.
    fn identifier_throttles(&self, account: AccountId, key: &[u8], value: &[u8]) -> Vec<[u8; 16]> {
        let mut keys = Vec::new();
        let stored = self.accounts.get(key).ok().flatten();
        for bytes in [stored.as_deref(), Some(value)].into_iter().flatten() {
            if let Ok(Some(record)) = self.decode_account(account, key, bytes) {
                keys.extend(record.all_identifiers().map(throttle_key));
            }
        }
        keys.sort_unstable();
        keys.dedup();
        keys
    }

    /// [`load_account`](Self::load_account), with a record whose data key
    /// is missing read as gone: while the commits after a restore point
    /// are applied again, before an erasure among them removes the record.
    fn load_account_or_erased(&self, account: AccountId) -> Result<Option<AccountRecord>> {
        let key = account_key(self.collection, account);
        let Some(value) = self.accounts.get(&key)? else {
            return Ok(None);
        };
        self.decode_account(account, &key, &value)
    }

    /// Stage into `batch` the removal of every record of `account`: its
    /// record and credential, the identifiers that still name it, its TOTP
    /// record, recovery codes, passkeys, and API keys.
    fn stage_erasure(
        &self,
        seq: Seq,
        account: AccountId,
        identifiers: &[[u8; 32]],
        batch: &mut Batch,
    ) -> Result<()> {
        let key = account_key(self.collection, account);
        self.versions
            .record(&key, seq, None, || Ok(self.accounts.get(&key)?))?;
        batch.delete(key);
        batch.delete(credential_key(self.collection, account));
        for digest in identifiers {
            if self.account_for(digest)? == Some(account) {
                batch.delete(identifier_key(self.collection, digest));
            }
        }
        batch.delete(totp_key(self.collection, account));
        batch.delete(recovery_key(self.collection, account));
        let start = store_key(self.collection, b'W', account.as_bytes());
        for (index, _) in self.accounts.scan_prefix(&start)? {
            if let Some(digest) = index.get(start.len()..) {
                batch.delete(store_key(self.collection, b'w', digest));
            }
            batch.delete(index);
        }
        let start = store_key(self.collection, b'd', account.as_bytes());
        for (key, _) in self.accounts.scan_prefix(&start)? {
            batch.delete(key);
        }
        // API keys have no index by account: every key record is read, which
        // an erasure, a rare call, can afford.
        let start = store_key(self.collection, b'k', b"");
        let unsealed = self.unsealed()?;
        for (key, value) in self.accounts.scan_prefix(&start)? {
            let Some(record) = self.api_key_row(&unsealed, &key, &value)? else {
                continue;
            };
            if record.account == account {
                batch.delete(api_key_id_key(self.collection, &record.id));
                batch.delete(key);
            }
        }
        Ok(())
    }

    /// The API key record in a row read by a scan of all of them, or
    /// `None` when it fails its check: left out, and told to the owner
    /// once ([`StorageEvent::UnreadableRecord`]). Such a key cannot be used
    /// (its check reads the same row), and one bad row no longer stops
    /// every listing, nor an erasure of any account, which is applied
    /// again at every open until it lands.
    ///
    /// [`StorageEvent::UnreadableRecord`]: crate::StorageEvent::UnreadableRecord
    fn api_key_row(
        &self,
        unsealed: &Unsealed,
        key: &[u8],
        value: &[u8],
    ) -> Result<Option<keys::KeyRecord>> {
        match unsealed
            .open_file(key, value)
            .and_then(|plain| keys::KeyRecord::decode(&plain))
        {
            Ok(record) => Ok(Some(record)),
            // A damaged generation in the row reads as a key not held: the
            // keys in use are all held here, so it is the row's damage too.
            Err(err) if err.is_corrupt() || matches!(err, Error::KeyUnavailable) => {
                let mut unreadable = self
                    .unreadable
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner);
                if unreadable.0.insert(key.to_vec()) {
                    unreadable
                        .1
                        .push(crate::observe::StorageEvent::UnreadableRecord {
                            store: self.dir.clone(),
                            what: "an API key record",
                        });
                }
                Ok(None)
            }
            Err(err) => Err(err),
        }
    }

    /// Seal `plain`, a private record of `account` stored at `store_key`,
    /// under the account's data key, made (and synced) when it has none.
    /// Destroy the keys made before `before_ms` for accounts whose
    /// creating commit never landed and whose creating work is over.
    fn drop_orphan_keys(&self, before_ms: u64) -> Result<()> {
        let unsealed = self.unsealed()?;
        for account in unsealed.keys.settle(before_ms) {
            if !self.account_exists(account)? {
                unsealed.keys.destroy(account)?;
            }
        }
        Ok(())
    }

    fn seal_private(&self, account: AccountId, store_key: &[u8], plain: &[u8]) -> Result<Vec<u8>> {
        let keys = &self.unsealed()?.keys;
        let slotless = || Ok(!self.lacking_keys(keys, None)?.is_empty());
        let key = keys.get_or_make_checked(account, now_ms(), &slotless)?;
        seal_with(&key, DATA_KEY_ID, store_key, plain)
    }

    /// Open a private record of `account`: sealed under its data key, or
    /// (records from before 0.5) under the file key. `None` when its data
    /// key was destroyed: the account was erased.
    fn open_private(
        &self,
        account: AccountId,
        store_key: &[u8],
        value: &[u8],
    ) -> Result<Option<Zeroizing<Vec<u8>>>> {
        let unsealed = self.unsealed()?;
        match key_id(value)? {
            id if id & 0xff == FILE_KEY_ID => unsealed.open_file(store_key, value).map(Some),
            _ => match unsealed.keys.get(account)? {
                Some(key) => open_with(&key, DATA_KEY_ID, store_key, value).map(Some),
                None => Ok(None),
            },
        }
    }

    /// The account record in `value`; `None` when the account was erased
    /// (an older snapshot still holds its sealed record).
    fn decode_account(
        &self,
        account: AccountId,
        key: &[u8],
        value: &[u8],
    ) -> Result<Option<AccountRecord>> {
        if value.first() == Some(&VALUE_SEALED) {
            return match self.open_private(account, key, value)? {
                Some(plain) => AccountRecord::decode(&plain).map(Some),
                None => Ok(None),
            };
        }
        // A plain record (0.2 and earlier) is never read: anyone who can
        // write the store's files could make one.
        Err(Error::corrupt(PLAIN_AUTH, 0))
    }

    /// Add the audit record of the `n`-th operation of commit `seq`. Called
    /// before the operation changes the session table, so a revocation can
    /// still name the session's account.
    fn audit_op(&self, seq: Seq, n: u32, op: &Op<'_>) -> Result<()> {
        let account = |a: AccountId| format!("account {a}");
        let (at_ms, action, target) = match op {
            Op::CreateSealedAccount {
                account: a,
                value,
                created_ms,
                ..
            } => {
                let created = match created_ms {
                    Some(ms) => *ms,
                    // 0.3 and 0.4 logs: the record is under the file key.
                    None => {
                        let key = account_key(self.collection, *a);
                        AccountRecord::decode(&self.unsealed()?.open_file(&key, value)?)?.created_ms
                    }
                };
                (created, "account.created", account(*a))
            }
            Op::EraseAccount {
                account: a, at_ms, ..
            } => (*at_ms, "account.erased", account(*a)),
            Op::IssueSession { session, .. } => (
                session.created_ms,
                "session.issued",
                account(session.account),
            ),
            Op::PlantDecoy { at_ms, .. } => (*at_ms, "session.decoy_planted", "session".to_owned()),
            Op::Rekeyed { generation, at_ms } => {
                (*at_ms, "keys.rekeyed", format!("generation {generation}"))
            }
            Op::EvictSession { digest, at_ms } => {
                let target = match self.sessions.get(digest) {
                    Some(Slot::Live(session)) => account(session.account),
                    _ => "session".to_owned(),
                };
                (*at_ms, "session.evicted", target)
            }
            Op::RevokeSession {
                digest,
                reason,
                at_ms,
            } => {
                let action = match reason {
                    RevokeReason::Rotated => "session.rotated",
                    RevokeReason::Displaced => "session.displaced",
                    _ => "session.revoked",
                };
                let target = match self.sessions.get(digest) {
                    Some(Slot::Live(session)) => account(session.account),
                    _ => "session".to_owned(),
                };
                (*at_ms, action, target)
            }
            Op::RaiseEpoch {
                account: a, at_ms, ..
            } => (*at_ms, "account.signed_out_everywhere", account(*a)),
            Op::UpdateAccount {
                account: a,
                what,
                at_ms,
                ..
            } => {
                let action = match *what {
                    UPDATE_PASSWORD => "account.password_changed",
                    UPDATE_IDENTIFIERS => "account.identifiers_changed",
                    UPDATE_ROLES => "account.roles_changed",
                    UPDATE_SEVERAL => "account.changed",
                    _ => "account.standing_changed",
                };
                (*at_ms, action, account(*a))
            }
            Op::SetIdentifier {
                account: a, at_ms, ..
            } => match a {
                Some(a) => (*at_ms, "identifier.added", account(*a)),
                None => (*at_ms, "identifier.removed", "identifier".to_owned()),
            },
            Op::SetPolicy { at_ms, .. } => (*at_ms, "policy.changed", "roles".to_owned()),
            Op::PutPasskey {
                account: a,
                what,
                at_ms,
                ..
            } => (
                *at_ms,
                match *what {
                    1 => "account.passkey_added",
                    2 => "account.passkey_used",
                    _ => "account.passkey_removed",
                },
                account(*a),
            ),
            Op::PutDevice {
                account: a,
                what,
                at_ms,
                ..
            } => (
                *at_ms,
                if *what == DEVICE_REMOVED {
                    "account.device_removed"
                } else {
                    "account.device_added"
                },
                account(*a),
            ),
            Op::PutTotp {
                account: a,
                what,
                at_ms,
                ..
            } => (
                *at_ms,
                match *what {
                    TOTP_ADDED => "account.totp_added",
                    TOTP_CONFIRMED => "account.totp_confirmed",
                    TOTP_USED => "account.totp_used",
                    _ => "account.totp_removed",
                },
                account(*a),
            ),
            Op::PutRecovery {
                account: a,
                used,
                at_ms,
                ..
            } => (
                *at_ms,
                if *used {
                    "account.recovery_code_used"
                } else {
                    "account.recovery_codes_set"
                },
                account(*a),
            ),
            Op::PutKey {
                account: a,
                revoked,
                at_ms,
                ..
            } => (
                *at_ms,
                if *revoked {
                    "api_key.revoked"
                } else {
                    "api_key.created"
                },
                account(*a),
            ),
        };
        let sealed = seq > self.sealed_audit_from.load(Ordering::Acquire);
        self.unsealed()?
            .audit
            .append(seq, n, at_ms, action, &target, sealed)
    }

    /// What the change feed reports for `op`: ids and kinds only. Called
    /// before the operation changes the session table, so a revocation can
    /// still name the session's account.
    fn change_of(&self, op: &Op<'_>) -> Option<Change> {
        Some(match op {
            Op::CreateSealedAccount { account, .. } => Change::AccountCreated { account: *account },
            Op::RevokeSession { digest, .. } => Change::SessionRevoked {
                account: match self.sessions.get(digest) {
                    Some(Slot::Live(session)) => Some(session.account),
                    _ => None,
                },
            },
            Op::RaiseEpoch { account, .. } => Change::SessionRevoked {
                account: Some(*account),
            },
            Op::UpdateAccount {
                account,
                what: UPDATE_STANDING,
                ..
            } => Change::StandingChanged { account: *account },
            Op::UpdateAccount { account, .. } => Change::AccountChanged { account: *account },
            Op::EraseAccount { account, .. } => Change::AccountErased { account: *account },
            Op::IssueSession { .. }
            | Op::PlantDecoy { .. }
            | Op::Rekeyed { .. }
            | Op::EvictSession { .. }
            | Op::SetIdentifier { .. }
            | Op::SetPolicy { .. }
            | Op::PutKey { .. }
            | Op::PutRecovery { .. }
            | Op::PutTotp { .. }
            | Op::PutPasskey { .. }
            | Op::PutDevice { .. } => {
                return None;
            }
        })
    }

    #[cfg_attr(not(feature = "split-auth"), allow(dead_code))]
    /// The realm this engine holds.
    pub(crate) fn collection(&self) -> u32 {
        self.collection
    }

    /// The realm's policy.
    pub(crate) fn realm(&self) -> realm::RealmPolicy {
        *self.realm.read().unwrap_or_else(PoisonError::into_inner)
    }

    /// Take `definition` (as the catalog holds it) as the realm's policy.
    pub(crate) fn adopt(&self, definition: &[u8]) -> Result<()> {
        let policy = realm::RealmPolicy::decode(definition)
            .map_err(|_| Error::corrupt("a realm definition", 0))?;
        *self.realm.write().unwrap_or_else(PoisonError::into_inner) = policy;
        Ok(())
    }

    /// Count a failure for `key` at `now`. On the realm's
    /// `lockout_failures`-th failure within its window, lock `key` out for
    /// the realm's lock-out time, and return when the lock-out ends.
    fn count_failure(&self, key: [u8; 16], now: u64) -> Option<u64> {
        let realm = self.realm();
        let mut failures = self.failures.lock().unwrap_or_else(PoisonError::into_inner);
        if failures.len() >= MAX_COUNTED && !failures.contains_key(&key) {
            failures.retain(|_, t| t.live(now, realm.lockout_window_ms));
            if failures.len() >= MAX_COUNTED {
                // Still full of live windows: drop the oldest that holds no
                // lock-out (or the oldest of all), never refuse to count.
                let oldest = failures
                    .iter()
                    .min_by_key(|(_, t)| (t.until > now, t.start))
                    .map(|(k, _)| *k);
                if let Some(oldest) = oldest {
                    let _ = failures.remove(&oldest);
                }
            }
        }
        let entry = failures.entry(key).or_insert(Throttle {
            count: 0,
            start: now,
            until: 0,
        });
        if now.saturating_sub(entry.start) >= realm.lockout_window_ms {
            entry.count = 0;
            entry.start = now;
        }
        entry.count += 1;
        if entry.count >= realm.lockout_failures {
            entry.count = 0;
            entry.start = now;
            entry.until = now.saturating_add(realm.lockout_ms);
            return Some(entry.until);
        }
        None
    }

    /// Count a wrong second-factor code for `account` at `now`: on the
    /// realm's `lockout_failures`-th wrong code since the last accepted one
    /// (across challenges and sign-ins), lock the account out for the
    /// realm's lock-out time; past [`MAX_WRONG_CODES_PER_DAY`] in a day,
    /// until that day is over. Returns when a lock-out ends.
    fn count_code_failure(&self, account: [u8; 16], now: u64) -> Option<u64> {
        let realm = self.realm();
        let mut codes = self
            .code_failures
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        if codes.len() >= MAX_COUNTED && !codes.contains_key(&account) {
            codes.retain(|_, t| t.live(now));
            if codes.len() >= MAX_COUNTED {
                let oldest = codes
                    .iter()
                    .min_by_key(|(_, t)| (t.until > now, t.day_start))
                    .map(|(k, _)| *k);
                if let Some(oldest) = oldest {
                    let _ = codes.remove(&oldest);
                }
            }
        }
        let entry = codes.entry(account).or_insert(CodeThrottle {
            count: 0,
            day_start: now,
            day_count: 0,
            until: 0,
        });
        if now.saturating_sub(entry.day_start) >= CODE_DAY_MS {
            entry.day_start = now;
            entry.day_count = 0;
        }
        entry.count = entry.count.saturating_add(1);
        entry.day_count = entry.day_count.saturating_add(1);
        if entry.count >= realm.lockout_failures {
            entry.count = 0;
            entry.until = entry.until.max(now.saturating_add(realm.lockout_ms));
        }
        if entry.day_count >= MAX_WRONG_CODES_PER_DAY {
            entry.until = entry.until.max(entry.day_start.saturating_add(CODE_DAY_MS));
        }
        (entry.until > now).then_some(entry.until)
    }

    /// When `account`'s lock-out by wrong codes ends, if it is locked out.
    fn code_locked_until(&self, account: [u8; 16], now: u64) -> Option<u64> {
        self.code_failures
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get(&account)
            .map(|t| t.until)
            .filter(|&until| until > now)
    }

    /// A password was set for `account` (its record at `key` becomes
    /// `value`): its lock-outs end, by wrong passwords on the account and
    /// on each identifier of the record before and after, and by wrong
    /// codes, the day's too. The day's count of wrong codes is kept
    /// (0.9.56), so past 30 in a day each reset gives one more guess: 30 a
    /// day, and one more for each reset. A recovery form asks for the
    /// password first (`docs/API.md`), so a reset alone buys none.
    fn password_set(&self, account: AccountId, key: &[u8], value: &[u8]) {
        self.end_code_lockout(*account.as_bytes());
        self.clear_failures(*account.as_bytes());
        for by in self.identifier_throttles(account, key, value) {
            self.clear_failures(by);
        }
    }

    /// End `account`'s lock-out by wrong codes and the count toward the
    /// next one, keeping the day's count.
    fn end_code_lockout(&self, account: [u8; 16]) {
        if let Some(entry) = self
            .code_failures
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get_mut(&account)
        {
            entry.count = 0;
            entry.until = 0;
        }
    }

    /// An accepted code: the account's count of wrong codes starts again.
    fn clear_code_failures(&self, account: [u8; 16]) {
        let _ = self
            .code_failures
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .remove(&account);
    }

    /// When `key`'s lock-out ends, if it is locked out at `now`: by
    /// failures (passwords and codes), or by wrong codes alone.
    fn locked_until(&self, key: [u8; 16], now: u64) -> Option<u64> {
        let by_failures = self
            .failures
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get(&key)
            .map(|t| t.until)
            .filter(|&until| until > now);
        let by_codes = self
            .code_failures
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get(&key)
            .map(|t| t.until)
            .filter(|&until| until > now);
        by_failures.max(by_codes)
    }

    fn clear_failures(&self, key: [u8; 16]) {
        let _ = self
            .failures
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .remove(&key);
    }

    /// The lock-outs in force at `now`, for the session checkpoint.
    /// A lock-out by wrong codes is saved as one by failures, which locks
    /// the same: the counts themselves start again after a restart.
    fn lockouts(&self, now: u64) -> Vec<([u8; 16], u64)> {
        let mut held: HashMap<[u8; 16], u64> = self
            .failures
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .iter()
            .filter(|(_, t)| t.until > now)
            .map(|(k, t)| (*k, t.until))
            .collect();
        for (k, t) in self
            .code_failures
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .iter()
            .filter(|(_, t)| t.until > now)
        {
            let until = held.entry(*k).or_insert(0);
            *until = (*until).max(t.until);
        }
        held.into_iter().collect()
    }

    /// A password-hashing slot. With every slot taken, a caller waits up
    /// to [`HASH_WAIT`] for one, behind at most two waiting per slot (two
    /// in all in the auth process); past either, [`Error::Busy`].
    fn hashing_slot(&self) -> Result<HashingSlot<'_>> {
        self.hashing.take(self.max_hashing, HASH_WAIT)
    }

    /// Count this engine's password hashes in `hashing`, shared by every
    /// realm of the auth process (see [`Hashing::for_auth_process`]).
    #[cfg(feature = "split-auth")]
    pub(crate) fn with_hashing(mut self, hashing: &Arc<Hashing>) -> Self {
        self.hashing = Arc::clone(hashing);
        self
    }

    /// Check a session token: the validation, and whether the token is a
    /// decoy (answered `Unknown`, as any token never issued).
    fn validate_checked(&self, token: &str) -> Result<(Validation, bool)> {
        let Some(random) = token::parse(token) else {
            return Ok((Validation::Malformed, false));
        };
        let digest = self.token_digest(&random)?;
        let now = now_ms();
        // No epoch lookup: signing an account out everywhere turns its
        // sessions into tombstones when the commit applies.
        let validation = match self.sessions.get_seen_at(&digest, now) {
            None => Validation::Unknown,
            Some((Slot::Decoy, ..)) => return Ok((Validation::Unknown, true)),
            Some((Slot::Revoked(reason), ..)) => Validation::Revoked { reason },
            Some((Slot::Live(session), seen, _)) if !in_time(&session, seen, now) => {
                Validation::Expired
            }
            // A bound session: valid only while a proof holds.
            Some((Slot::Live(session), ..))
                if session.bound.is_some() && !self.sessions.proven(&digest, now) =>
            {
                Validation::ProofNeeded
            }
            Some((Slot::Live(session), _, place)) => {
                self.sessions.touch(place, now);
                Validation::Valid(session)
            }
        };
        Ok((validation, false))
    }

    /// The device challenge for the session with token digest `digest`
    /// made at `issued_ms`: `issued_ms` (8 bytes, little-endian), then the
    /// first 24 bytes of a keyed BLAKE3 MAC of the digest, `issued_ms`, and
    /// this process's instance.
    #[cfg(feature = "device")]
    fn challenge_at(&self, digest: &[u8; 32], issued_ms: u64) -> Result<[u8; 32]> {
        let mut input = [0u8; 56];
        input[..32].copy_from_slice(digest);
        input[32..40].copy_from_slice(&issued_ms.to_le_bytes());
        input[40..].copy_from_slice(&self.instance);
        let mac = self.with_keys(|keys| mac::blake3_keyed(&keys.device_key, &input))?;
        let mut challenge = [0u8; 32];
        challenge[..8].copy_from_slice(&issued_ms.to_le_bytes());
        challenge[8..].copy_from_slice(&mac[..24]);
        Ok(challenge)
    }

    /// A challenge for the device of the session `token` names, and
    /// whether the token is a decoy. `None` unless the token names a live
    /// session bound to a device. Writes nothing.
    #[cfg(feature = "device")]
    fn device_challenge(&self, token: &str) -> Result<(Option<device::DeviceChallenge>, bool)> {
        let Some(random) = token::parse(token) else {
            return Ok((None, false));
        };
        let digest = self.token_digest(&random)?;
        let now = now_ms();
        match self.sessions.get_seen_at(&digest, now) {
            Some((Slot::Decoy, ..)) => Ok((None, true)),
            Some((Slot::Live(session), seen, _))
                if session.bound.is_some() && in_time(&session, seen, now) =>
            {
                Ok((
                    Some(device::DeviceChallenge {
                        bytes: Zeroizing::new(self.challenge_at(&digest, now)?),
                    }),
                    false,
                ))
            }
            _ => Ok((None, false)),
        }
    }

    /// Check a proof of a bound session's device key: the validation, and
    /// the security event to raise (a decoy, or a proof that failed).
    /// Outcomes other than a proof are those of `validate`.
    #[cfg(feature = "device")]
    fn prove_device(
        &self,
        token: &str,
        challenge: &[u8; 32],
        signature: &[u8],
    ) -> Result<(Validation, Option<SecurityEvent>)> {
        self.prove_device_at(token, challenge, signature, now_ms())
    }

    #[cfg(feature = "device")]
    fn prove_device_at(
        &self,
        token: &str,
        challenge: &[u8; 32],
        signature: &[u8],
        now: u64,
    ) -> Result<(Validation, Option<SecurityEvent>)> {
        let Some(random) = token::parse(token) else {
            return Ok((Validation::Malformed, None));
        };
        let digest = self.token_digest(&random)?;
        let (session, place) = match self.sessions.get_seen_at(&digest, now) {
            None => return Ok((Validation::Unknown, None)),
            Some((Slot::Decoy, ..)) => {
                return Ok((Validation::Unknown, Some(SecurityEvent::DecoyPresented)));
            }
            Some((Slot::Revoked(reason), ..)) => return Ok((Validation::Revoked { reason }, None)),
            Some((Slot::Live(session), seen, _)) if !in_time(&session, seen, now) => {
                return Ok((Validation::Expired, None));
            }
            Some((Slot::Live(session), _, place)) => (session, place),
        };
        let failed = Ok((
            Validation::ProofNeeded,
            Some(SecurityEvent::DeviceProofFailed),
        ));
        let Some(bound) = session.bound else {
            return failed;
        };
        let mut issued = [0u8; 8];
        issued.copy_from_slice(&challenge[..8]);
        let issued_ms = u64::from_le_bytes(issued);
        // Made here, for this session, within five minutes, and newer than
        // the last challenge accepted for it.
        let expected = self.challenge_at(&digest, issued_ms)?;
        let mut tag = [0u8; 24];
        tag.copy_from_slice(&expected[8..]);
        if !crypt_io::Tag::from(tag).ct_eq(&challenge[8..])
            || issued_ms > now
            || now - issued_ms > CHALLENGE_MS
            || self
                .sessions
                .proof_of(&digest)
                .is_none_or(|(_, last)| issued_ms <= last)
        {
            return failed;
        }
        let Some(record) = self.device_record(session.account, &bound.device)? else {
            return failed;
        };
        if !record.key.verifies(challenge, signature)
            || !self
                .sessions
                .accept_proof(&digest, issued_ms, now.saturating_add(bound.every_ms))
        {
            return failed;
        }
        self.sessions.touch(place, now);
        Ok((Validation::Valid(session), None))
    }

    /// The record of `account`'s device `device`, if it has one.
    #[cfg(feature = "device")]
    fn device_record(
        &self,
        account: AccountId,
        device: &[u8; 16],
    ) -> Result<Option<device::DeviceRecord>> {
        let key = device_key(self.collection, account, device);
        match self.accounts.get(&key)? {
            Some(value) => Ok(Some(device::DeviceRecord::decode(
                &self.unsealed()?.open_file(&key, &value)?,
            )?)),
            None => Ok(None),
        }
    }

    /// The ids of `account`'s devices, as the store holds them.
    #[cfg(feature = "device")]
    fn devices_of(&self, account: AccountId) -> Result<Vec<[u8; 16]>> {
        let start = store_key(self.collection, b'd', account.as_bytes());
        self.accounts
            .scan_prefix(&start)?
            .map(|(key, _)| {
                key.get(start.len()..)
                    .and_then(|b| <[u8; 16]>::try_from(b).ok())
                    .ok_or_else(|| Error::corrupt("a device key", 0))
            })
            .collect()
    }

    /// The devices of `account`, oldest first.
    #[cfg(feature = "device")]
    fn device_list(&self, account: AccountId) -> Result<Vec<device::DeviceInfo>> {
        let minute = self.listing_allowed(account, now_ms())?;
        let mut out = Vec::new();
        for id in self.devices_of(account)? {
            if let Some(record) = self.device_record(account, &id)? {
                out.push(device::DeviceInfo {
                    id: device::DeviceId(id),
                    created_ms: record.created_ms,
                    algorithm: record.key.algorithm(),
                });
            }
        }
        out.sort_by_key(|d| (d.created_ms, d.id));
        self.listed(account, minute, out.len());
        Ok(out)
    }

    fn hash_password(&self, password: &str) -> Result<HashedPassword> {
        if self.sealed() {
            return Err(Error::Sealed);
        }
        check_password(password)?;
        let _slot = self.hashing_slot()?;
        let phc = kdf::argon2_hash(password.as_bytes())
            .map_err(|_| Error::invalid("password", "could not be hashed"))?;
        Ok(HashedPassword(types::Hashed::Phc(phc)))
    }

    /// Check `password` for `identifier`. Unknown identifiers cost one
    /// Argon2id check, like a wrong password.
    fn check(&self, identifier: &str, password: &str) -> Result<Checked> {
        check_password(password)?;
        let digest = normalize_identifier(identifier)
            .ok()
            .map(|normalized| self.identifier_digest(&normalized))
            .transpose()?;
        // The epoch is read before the record: a password change raises it
        // in the commit that writes the new hash, so a record read after
        // it is never older than the epoch. An issue then requires both
        // unchanged.
        let found = match &digest {
            Some(digest) => match self.account_for(digest)? {
                Some(account) => {
                    let epoch = self.epochs.get(account);
                    match self.load_account(account)? {
                        // A row naming an account that does not list it:
                        // see `account_proven`.
                        Some(record) if !record.all_identifiers().any(|d| d == digest) => {
                            return Err(identifier_mismatch());
                        }
                        record => record.map(|record| (account, epoch, record)),
                    }
                }
                None => None,
            },
            None => None,
        };
        // The identifier's own throttle key: part of its keyed digest.
        let by = match &digest {
            Some(digest) => throttle_key(digest),
            None => throttle_key(&mac::blake3_keyed(
                &self.unsealed()?.identifier_key,
                identifier.as_bytes(),
            )),
        };
        // The throttle key: the account, or the identifier that names none,
        // so both lock out after the same failures and answer alike.
        let key = match &found {
            Some((account, ..)) => *account.as_bytes(),
            None => by,
        };
        let _slot = self.hashing_slot()?;
        // Built before the lookup result is used, so the first sign-in of a
        // process costs the same extra hash whether the identifier exists or
        // not.
        let dummy = self.dummy_hash()?;
        let now = now_ms();
        // Locked out by failures (or wrong codes): no password is checked,
        // and every password answers the same, after the same work as a
        // check. A guess during a lock-out learns nothing. The lock-out is
        // shown only to the identifier that reached it itself (or to every
        // one for wrong codes, which needed the password): another
        // identifier of the account answers as any wrong password, so a
        // lock-out never tells that two identifiers are one account.
        let locked = self.locked_until(key, now);
        let own = if by == key {
            locked
        } else {
            self.locked_until(by, now)
                .max(self.code_locked_until(key, now))
        };
        if locked.or(own).is_some() {
            let _ = kdf::argon2_check_with_policy(dummy, password.as_bytes(), &CHECK_POLICY);
            return Ok(match own {
                Some(until) => Checked::Blocked(Some(time_of(until))),
                None => Checked::Quiet { by },
            });
        }
        match found {
            // A standing that takes access away (locked out by an
            // administrator, suspended, banned): no password is checked, and
            // every password answers as a wrong one, the right one too, so a
            // guess never learns that it was right. The application tells
            // the person some other way.
            Some((account, _, ref record)) if record.standing.blocked_until(now).is_some() => {
                let _ = kdf::argon2_check_with_policy(dummy, password.as_bytes(), &CHECK_POLICY);
                Ok(Checked::Wrong {
                    account: Some(account),
                    key,
                    by,
                    barred: true,
                })
            }
            Some((account, epoch, record)) => {
                match kdf::argon2_check_with_policy(&record.phc, password.as_bytes(), &CHECK_POLICY)
                {
                    Ok(()) => {
                        if by != key {
                            self.clear_failures(by);
                        }
                        Ok(Checked::Verified(PasswordMark {
                            account,
                            epoch,
                            credential: credential_mark(&record.phc),
                        }))
                    }
                    Err(crypt_io::Error::AuthenticationFailed) => Ok(Checked::Wrong {
                        account: Some(account),
                        key,
                        by,
                        barred: false,
                    }),
                    Err(_) => Err(Error::corrupt("a stored password hash", 0)),
                }
            }
            None => {
                let _ = kdf::argon2_check_with_policy(dummy, password.as_bytes(), &CHECK_POLICY);
                Ok(Checked::Wrong {
                    account: None,
                    key,
                    by,
                    barred: false,
                })
            }
        }
    }

    fn dummy_hash(&self) -> Result<&str> {
        if let Some(hash) = self.dummy.get() {
            return Ok(hash);
        }
        let random =
            crypt_io::generate_key().map_err(|e| Error::storage("drawing random bytes", e))?;
        let hash = kdf::argon2_hash(&random[..])
            .map_err(|_| Error::invalid("password", "could not be hashed"))?;
        Ok(self.dummy.get_or_init(|| hash))
    }

    /// What may be read of an account: never its credential or its
    /// identifiers. At `at`, as a snapshot there sees it; else the latest.
    fn account_view(&self, account: AccountId, at: Option<Seq>) -> Result<Option<AccountView>> {
        let record = match at {
            Some(at) => self.load_account_at(account, at)?,
            None => self.load_account(account)?,
        };
        Ok(record.map(|record| AccountView {
            created_ms: record.created_ms,
            standing: record.standing,
            roles: record.roles,
        }))
    }

    /// The account `identifier` names, if any.
    fn account_named(&self, identifier: &str) -> Result<Option<AccountId>> {
        match normalize_identifier(identifier) {
            Ok(normalized) => self.account_proven(&self.identifier_digest(&normalized)?),
            Err(_) => Ok(None),
        }
    }

    /// The account an external identity is linked to, if any.
    fn account_external(&self, provider: &str, subject: &str) -> Result<Option<AccountId>> {
        self.account_proven(&self.external_digest(provider, subject)?)
    }

    /// Refuse an admin listing once the minute's listing budget is used up.
    /// Returns the minute (of `now`, in ms) to count the listing in, or
    /// `None` when the realm has no limit.
    fn listing_allowed(&self, account: AccountId, now: u64) -> Result<Option<u64>> {
        let budget = u64::from(
            self.realm
                .read()
                .unwrap_or_else(PoisonError::into_inner)
                .listing_budget,
        );
        if budget == 0 {
            return Ok(None);
        }
        let minute = now / 60_000;
        let mut listed = self.listed.lock().unwrap_or_else(PoisonError::into_inner);
        if listed.allowed(minute, account, budget) {
            Ok(Some(minute))
        } else {
            Err(Error::Busy {
                what: LISTING_BUDGET,
            })
        }
    }

    /// Count `items` (at least one) an admin listing of `account` returned
    /// in `minute`.
    fn listed(&self, account: AccountId, minute: Option<u64>, items: usize) {
        if let Some(minute) = minute {
            self.listed
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .charge(minute, account, items);
        }
    }

    /// The live sessions of `account`, newest first.
    fn session_list(&self, account: AccountId) -> Result<Vec<types::SessionInfo>> {
        let now = now_ms();
        let minute = self.listing_allowed(account, now)?;
        let epoch = self.epochs.get(account);
        let unsealed = self.unsealed()?;
        let mut out: Vec<types::SessionInfo> = self
            .sessions
            .sessions_of(account, epoch, now)
            .into_iter()
            .map(|(digest, session, seen)| types::SessionInfo {
                id: session_id_of(&unsealed, &digest),
                created_ms: session.created_ms,
                expires_ms: session.expires_ms,
                last_used_ms: seen.max(session.created_ms),
                idle_ms: session.idle_ms,
            })
            .collect();
        out.sort_by(|a, b| b.created_ms.cmp(&a.created_ms).then(a.id.cmp(&b.id)));
        self.listed(account, minute, out.len());
        Ok(out)
    }

    /// Check an API key's text.
    fn api_key_check(&self, text: &str) -> Result<keys::ApiKeyCheck> {
        let Some(random) = token::parse(text) else {
            return Ok(keys::ApiKeyCheck::Malformed);
        };
        let now = now_ms();
        Ok(match self.api_key_record(&self.api_key_digest(&random)?)? {
            Some(record) => match record.check(now) {
                // A live key acts for its account only while an
                // administrator has not taken the account's access away
                // (suspended or banned) and it is not erased: one read of the
                // account record. A lock-out does not stop it: other
                // people's wrong passwords cause one, and they must not be
                // able to stop the account's programs.
                keys::ApiKeyCheck::Valid { account, .. } => match self.load_account(account)? {
                    None => keys::ApiKeyCheck::Revoked,
                    Some(stored)
                        if matches!(
                            stored.standing.at(now),
                            Standing::Suspended { .. } | Standing::Banned { .. }
                        ) =>
                    {
                        keys::ApiKeyCheck::Blocked
                    }
                    Some(_) => record.check(now),
                },
                other => other,
            },
            None => keys::ApiKeyCheck::Unknown,
        })
    }

    /// The API keys of `account`, oldest first, revoked ones included.
    /// Keys have no index by account: every key record is read and opened
    /// (an estimated 1 to 2 us per stored key), which a settings page can
    /// afford.
    fn api_key_list(&self, account: AccountId) -> Result<Vec<keys::ApiKeyInfo>> {
        let minute = self.listing_allowed(account, now_ms())?;
        let start = store_key(self.collection, b'k', b"");
        let mut out = Vec::new();
        let unsealed = self.unsealed()?;
        for (key, value) in self.accounts.scan_prefix(&start)? {
            let Some(record) = self.api_key_row(&unsealed, &key, &value)? else {
                continue;
            };
            if record.account == account {
                out.push(record.info());
            }
        }
        out.sort_by_key(|k| (k.created_ms, k.id));
        self.listed(account, minute, out.len());
        Ok(out)
    }

    /// The passkeys of `account`, oldest first.
    #[cfg(feature = "passkey")]
    fn passkey_list(&self, account: AccountId) -> Result<Vec<passkey::PasskeyInfo>> {
        let minute = self.listing_allowed(account, now_ms())?;
        let mut out = Vec::new();
        for digest in self.passkeys_of(account)? {
            if let Some(record) = self.passkey_record(&digest)? {
                out.push(passkey::PasskeyInfo {
                    id: passkey_id(&digest),
                    created_ms: record.created_ms,
                    last_used_ms: record.last_used_ms,
                });
            }
        }
        out.sort_by_key(|p| (p.created_ms, p.id));
        self.listed(account, minute, out.len());
        Ok(out)
    }
}

/// What may be read of an account record outside the engine.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct AccountView {
    created_ms: u64,
    /// As stored: a lock-out that has run out is still a lock-out here.
    standing: Standing,
    roles: Vec<RoleId>,
}

/// The engine of one realm as the facade reaches it: in this process, or,
/// in split mode, in the auth process (each call one round trip).
#[derive(Debug, Clone, Copy)]
pub(crate) enum AuthRef<'a> {
    Local(&'a AuthEngine),
    #[cfg(feature = "split-auth")]
    Remote(&'a split::RemoteAuth),
}

/// A hosted realm's engine: here, or a stand-in for the one in the auth
/// process.
#[derive(Debug)]
// One per realm, set once: the size does not matter.
#[allow(clippy::large_enum_variant)]
pub(crate) enum AuthSlot {
    Local(AuthEngine),
    #[cfg(feature = "split-auth")]
    Remote(split::RemoteAuth),
}

impl AuthSlot {
    pub(crate) fn get(&self) -> AuthRef<'_> {
        match self {
            AuthSlot::Local(engine) => AuthRef::Local(engine),
            #[cfg(feature = "split-auth")]
            AuthSlot::Remote(remote) => AuthRef::Remote(remote),
        }
    }

    pub(crate) fn engine(&self) -> &dyn Engine {
        match self {
            AuthSlot::Local(engine) => engine,
            #[cfg(feature = "split-auth")]
            AuthSlot::Remote(remote) => remote,
        }
    }

    pub(crate) fn collection(&self) -> u32 {
        self.get().collection()
    }

    /// Hold every caller but a restore's pass, or let them through again.
    pub(crate) fn set_gated(&self, on: bool) {
        match self {
            AuthSlot::Local(engine) => engine.set_gated(on),
            #[cfg(feature = "split-auth")]
            AuthSlot::Remote(remote) => remote.set_gated(on),
        }
    }

    /// The engine, when it runs in this process.
    pub(crate) fn local(&self) -> Option<&AuthEngine> {
        match self {
            AuthSlot::Local(engine) => Some(engine),
            #[cfg(feature = "split-auth")]
            AuthSlot::Remote(_) => None,
        }
    }

    /// Take `definition` (as the catalog holds it) as the realm's policy.
    pub(crate) fn adopt(&self, definition: &[u8]) -> Result<()> {
        match self {
            AuthSlot::Local(engine) => engine.adopt(definition),
            #[cfg(feature = "split-auth")]
            AuthSlot::Remote(remote) => remote.adopt(definition),
        }
    }

    /// Seal the audit records of every commit after `from`, here or in the
    /// auth process.
    pub(crate) fn seal_audit_from(&self, from: Seq) -> Result<()> {
        match self {
            AuthSlot::Local(engine) => {
                engine.seal_audit_from(from);
                Ok(())
            }
            #[cfg(feature = "split-auth")]
            AuthSlot::Remote(remote) => remote.seal_audit_from(from),
        }
    }
}

impl AuthRef<'_> {
    pub(crate) fn collection(self) -> u32 {
        match self {
            AuthRef::Local(engine) => engine.collection,
            #[cfg(feature = "split-auth")]
            AuthRef::Remote(remote) => remote.collection(),
        }
    }

    /// [`Error::Sealed`] while a restore's pass holds the realm, for any
    /// caller but the pass. Every call below checks it first.
    pub(crate) fn serving(self) -> Result<()> {
        match self {
            AuthRef::Local(engine) => engine.serving(),
            #[cfg(feature = "split-auth")]
            AuthRef::Remote(remote) => remote.serving(),
        }
    }

    /// The validation, and whether the token was a decoy.
    fn validate(self, token: &str) -> Result<(Validation, bool)> {
        self.serving()?;
        match self {
            AuthRef::Local(engine) => engine.validate_checked(token),
            #[cfg(feature = "split-auth")]
            AuthRef::Remote(remote) => remote.validate(token),
        }
    }

    fn hash_password(self, password: &str) -> Result<HashedPassword> {
        self.serving()?;
        match self {
            AuthRef::Local(engine) => engine.hash_password(password),
            #[cfg(feature = "split-auth")]
            AuthRef::Remote(remote) => remote.hash_password(password),
        }
    }

    fn check(self, identifier: &str, password: &str) -> Result<Checked> {
        self.serving()?;
        match self {
            AuthRef::Local(engine) => engine.check(identifier, password),
            #[cfg(feature = "split-auth")]
            AuthRef::Remote(remote) => remote.check(identifier, password),
        }
    }

    fn clear_failures(self, key: [u8; 16]) -> Result<()> {
        self.serving()?;
        match self {
            AuthRef::Local(engine) => {
                engine.clear_failures(key);
                Ok(())
            }
            #[cfg(feature = "split-auth")]
            AuthRef::Remote(remote) => remote.clear_failures(key),
        }
    }

    fn count_failure(self, key: [u8; 16], now: u64) -> Result<Option<u64>> {
        self.serving()?;
        match self {
            AuthRef::Local(engine) => Ok(engine.count_failure(key, now)),
            #[cfg(feature = "split-auth")]
            AuthRef::Remote(remote) => remote.count_failure(key, now),
        }
    }

    #[cfg(feature = "totp")]
    fn locked_until(self, key: [u8; 16], now: u64) -> Result<Option<u64>> {
        self.serving()?;
        match self {
            AuthRef::Local(engine) => Ok(engine.locked_until(key, now)),
            #[cfg(feature = "split-auth")]
            AuthRef::Remote(remote) => remote.locked_until(key, now),
        }
    }

    fn needs_second_factor(self, account: AccountId) -> Result<bool> {
        self.serving()?;
        match self {
            AuthRef::Local(engine) => engine.needs_second_factor(account),
            #[cfg(feature = "split-auth")]
            AuthRef::Remote(remote) => remote.needs_second_factor(account),
        }
    }

    fn account_view(self, account: AccountId, at: Option<Seq>) -> Result<Option<AccountView>> {
        self.serving()?;
        match self {
            AuthRef::Local(engine) => engine.account_view(account, at),
            #[cfg(feature = "split-auth")]
            AuthRef::Remote(remote) => remote.account_view(account, at),
        }
    }

    fn account_named(self, identifier: &str) -> Result<Option<AccountId>> {
        self.serving()?;
        match self {
            AuthRef::Local(engine) => engine.account_named(identifier),
            #[cfg(feature = "split-auth")]
            AuthRef::Remote(remote) => remote.account_named(identifier),
        }
    }

    fn account_external(self, provider: &str, subject: &str) -> Result<Option<AccountId>> {
        self.serving()?;
        match self {
            AuthRef::Local(engine) => engine.account_external(provider, subject),
            #[cfg(feature = "split-auth")]
            AuthRef::Remote(remote) => remote.account_external(provider, subject),
        }
    }

    fn sessions(self, account: AccountId) -> Result<Vec<types::SessionInfo>> {
        self.serving()?;
        match self {
            AuthRef::Local(engine) => engine.session_list(account),
            #[cfg(feature = "split-auth")]
            AuthRef::Remote(remote) => remote.sessions(account),
        }
    }

    fn api_key_check(self, text: &str) -> Result<keys::ApiKeyCheck> {
        self.serving()?;
        match self {
            AuthRef::Local(engine) => engine.api_key_check(text),
            #[cfg(feature = "split-auth")]
            AuthRef::Remote(remote) => remote.api_key_check(text),
        }
    }

    fn api_keys(self, account: AccountId) -> Result<Vec<keys::ApiKeyInfo>> {
        self.serving()?;
        match self {
            AuthRef::Local(engine) => engine.api_key_list(account),
            #[cfg(feature = "split-auth")]
            AuthRef::Remote(remote) => remote.api_keys(account),
        }
    }

    #[cfg(feature = "passkey")]
    fn passkeys(self, account: AccountId) -> Result<Vec<passkey::PasskeyInfo>> {
        self.serving()?;
        match self {
            AuthRef::Local(engine) => engine.passkey_list(account),
            #[cfg(feature = "split-auth")]
            AuthRef::Remote(remote) => remote.passkeys(account),
        }
    }

    #[cfg(feature = "device")]
    fn devices(self, account: AccountId) -> Result<Vec<device::DeviceInfo>> {
        self.serving()?;
        match self {
            AuthRef::Local(engine) => engine.device_list(account),
            #[cfg(feature = "split-auth")]
            AuthRef::Remote(remote) => remote.devices(account),
        }
    }

    /// A device challenge, and whether the token was a decoy.
    #[cfg(feature = "device")]
    fn device_challenge(self, token: &str) -> Result<(Option<device::DeviceChallenge>, bool)> {
        self.serving()?;
        match self {
            AuthRef::Local(engine) => engine.device_challenge(token),
            #[cfg(feature = "split-auth")]
            AuthRef::Remote(remote) => remote.device_challenge(token),
        }
    }

    /// A proof's validation, and the security event it raises.
    #[cfg(feature = "device")]
    fn prove_device(
        self,
        token: &str,
        challenge: &[u8; 32],
        signature: &[u8],
    ) -> Result<(Validation, Option<SecurityEvent>)> {
        self.serving()?;
        match self {
            AuthRef::Local(engine) => engine.prove_device(token, challenge, signature),
            #[cfg(feature = "split-auth")]
            AuthRef::Remote(remote) => remote.prove_device(token, challenge, signature),
        }
    }

    /// The realm's roles as last applied.
    fn policy(self) -> Result<Arc<Policy>> {
        self.serving()?;
        match self {
            AuthRef::Local(engine) => Ok(engine.policy()),
            #[cfg(feature = "split-auth")]
            AuthRef::Remote(remote) => remote.policy(),
        }
    }
}

/// The longest a password hash waits for a slot.
const HASH_WAIT: Duration = Duration::from_millis(250);

/// The processor count, read once per process: every realm's hashing limit
/// and the auth process's workers come from the same number, so a count
/// that changes while the process runs (a container given more processors)
/// never lets the realms' hashes together hold more workers than there are.
pub(crate) fn processors() -> usize {
    static COUNT: std::sync::OnceLock<usize> = std::sync::OnceLock::new();
    *COUNT.get_or_init(|| std::thread::available_parallelism().map_or(1, usize::from))
}

/// The workers the auth process runs beyond one per processor.
#[cfg(feature = "split-auth")]
pub(crate) const SPARE_WORKERS: usize = 4;

/// The hashing slots: how many hashes run and how many callers wait.
#[derive(Debug, Default)]
pub(crate) struct Hashing {
    state: Mutex<HashingState>,
    freed: std::sync::Condvar,
    /// The most callers that wait, when not two per slot.
    max_waiting: Option<usize>,
}

#[derive(Debug, Default)]
struct HashingState {
    running: usize,
    waiting: usize,
}

impl Hashing {
    /// The slots of the auth process, one set for all its realms: there a
    /// caller that waits holds one of a fixed number of workers, which
    /// every other request needs too (sessions, commits, reads). The
    /// workers are the processor count and [`SPARE_WORKERS`] more; hashes
    /// run on at most the processor count, and at most two wait, so two
    /// workers are always left for everything else, however many sign-ins
    /// arrive. A sign-in past those is answered `Busy` at once, for the
    /// application to retry. Cost: under a flood of sign-ins, more of them
    /// are answered `Busy`, and none waits longer.
    #[cfg(feature = "split-auth")]
    pub(crate) fn for_auth_process() -> Self {
        Hashing {
            max_waiting: Some(SPARE_WORKERS / 2),
            ..Hashing::default()
        }
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, HashingState> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// One of `max` slots, waiting up to `wait` behind at most `2 * max`
    /// other waiting callers; else `Busy`.
    fn take(&self, max: usize, wait: Duration) -> Result<HashingSlot<'_>> {
        let busy = || Error::Busy {
            what: "password hashing",
        };
        let mut state = self.lock();
        if state.running < max {
            state.running += 1;
            return Ok(HashingSlot(self));
        }
        if state.waiting >= self.max_waiting.unwrap_or(max.saturating_mul(2)) {
            return Err(busy());
        }
        state.waiting += 1;
        let (mut state, _) = self
            .freed
            .wait_timeout_while(state, wait, |s| s.running >= max)
            .unwrap_or_else(PoisonError::into_inner);
        state.waiting -= 1;
        if state.running < max {
            state.running += 1;
            return Ok(HashingSlot(self));
        }
        Err(busy())
    }
}

/// A held password-hashing slot.
struct HashingSlot<'a>(&'a Hashing);

impl Drop for HashingSlot<'_> {
    fn drop(&mut self) {
        self.0.lock().running -= 1;
        self.0.freed.notify_one();
    }
}

/// One decoded auth operation, borrowing the section bytes.
// Lives for one commit, a few at a time: the session inside is kept by
// value rather than boxed.
#[allow(clippy::large_enum_variant)]
enum Op<'a> {
    CreateSealedAccount {
        account: AccountId,
        digest: [u8; 32],
        value: &'a [u8],
        /// In the clear from 0.5 (the record is under the data key).
        created_ms: Option<u64>,
    },
    EraseAccount {
        account: AccountId,
        identifiers: Vec<[u8; 32]>,
        at_ms: u64,
    },
    IssueSession {
        digest: [u8; 32],
        session: Session,
    },
    PlantDecoy {
        digest: [u8; 32],
        at_ms: u64,
    },
    Rekeyed {
        generation: u32,
        at_ms: u64,
    },
    EvictSession {
        digest: [u8; 32],
        at_ms: u64,
    },
    RevokeSession {
        digest: [u8; 32],
        reason: RevokeReason,
        at_ms: u64,
    },
    RaiseEpoch {
        account: AccountId,
        epoch: u32,
        at_ms: u64,
    },
    UpdateAccount {
        account: AccountId,
        what: u8,
        value: &'a [u8],
        at_ms: u64,
    },
    SetIdentifier {
        digest: [u8; 32],
        /// `None` removes the identifier.
        account: Option<AccountId>,
        at_ms: u64,
    },
    SetPolicy {
        value: &'a [u8],
        at_ms: u64,
    },
    PutKey {
        id: [u8; 16],
        digest: [u8; 32],
        account: AccountId,
        revoked: bool,
        value: &'a [u8],
        at_ms: u64,
    },
    PutRecovery {
        account: AccountId,
        used: bool,
        value: &'a [u8],
        at_ms: u64,
    },
    PutTotp {
        account: AccountId,
        what: u8,
        value: &'a [u8],
        at_ms: u64,
    },
    PutPasskey {
        digest: [u8; 32],
        account: AccountId,
        what: u8,
        value: &'a [u8],
        at_ms: u64,
    },
    PutDevice {
        account: AccountId,
        device: [u8; 16],
        what: u8,
        value: &'a [u8],
        at_ms: u64,
    },
}

impl Op<'_> {
    /// The account and value of an operation that writes one of the
    /// account's private records: those sealed under its data key (the
    /// account record, its recovery codes, its TOTP secret).
    fn private(&self) -> Option<(AccountId, &[u8])> {
        match self {
            Op::CreateSealedAccount { account, value, .. }
            | Op::UpdateAccount { account, value, .. }
            | Op::PutRecovery { account, value, .. }
            | Op::PutTotp { account, value, .. } => Some((*account, value)),
            _ => None,
        }
    }
}

/// Add to `out` each account `ops` write a private record of under its data
/// key: the keys a replica needs for them. An account repeated in a row is
/// added once; a shipment drops the other repeats.
fn note_keyed(ops: &[Op<'_>], out: &mut Vec<[u8; 16]>) {
    for op in ops {
        let Some((account, value)) = op.private() else {
            continue;
        };
        // Records from before 0.5, and plain ones, are under no data key.
        if value.first() != Some(&VALUE_SEALED) || key_id(value).ok() != Some(DATA_KEY_ID) {
            continue;
        }
        if out.last() != Some(account.as_bytes()) {
            out.push(*account.as_bytes());
        }
    }
}

fn decode_ops(seq: Seq, body: &[u8]) -> Result<Vec<Op<'_>>> {
    let mut r = Reader::new(body, "an auth section", seq);
    let mut ops = Vec::new();
    while !r.is_empty() {
        let op = match r.u8()? {
            // Only ever written in plain form (format 1), never sealed.
            OP_CREATE_ACCOUNT => return Err(Error::corrupt(PLAIN_AUTH, seq)),
            OP_CREATE_SEALED_ACCOUNT => Op::CreateSealedAccount {
                account: AccountId::from_bytes(r.fixed()?),
                digest: r.fixed()?,
                value: r.bytes32()?,
                created_ms: None,
            },
            OP_CREATE_KEYED_ACCOUNT => {
                let account = AccountId::from_bytes(r.fixed()?);
                let digest = r.fixed()?;
                let created_ms = Some(r.u64()?);
                Op::CreateSealedAccount {
                    account,
                    digest,
                    value: r.bytes32()?,
                    created_ms,
                }
            }
            OP_ERASE_ACCOUNT => {
                let account = AccountId::from_bytes(r.fixed()?);
                let count = r.u8()?;
                if usize::from(count) > MAX_IDENTIFIERS {
                    return Err(Error::corrupt("an erased account's identifiers", seq));
                }
                let mut identifiers = Vec::with_capacity(usize::from(count));
                for _ in 0..count {
                    identifiers.push(r.fixed()?);
                }
                Op::EraseAccount {
                    account,
                    identifiers,
                    at_ms: r.u64()?,
                }
            }
            OP_ISSUE_SESSION => {
                let digest = r.fixed()?;
                let account = AccountId::from_bytes(r.fixed()?);
                let created_ms = r.u64()?;
                let expires_ms = r.u64()?;
                Op::IssueSession {
                    digest,
                    session: Session {
                        id: SessionId::NONE,
                        account,
                        created_ms,
                        expires_ms,
                        epoch: 0,
                        idle_ms: 0,
                        recheck_ms: 0,
                        payload: Payload::EMPTY,
                        bound: None,
                    },
                }
            }
            OP_ISSUE_SESSION_AT_EPOCH => {
                let digest = r.fixed()?;
                let account = AccountId::from_bytes(r.fixed()?);
                let created_ms = r.u64()?;
                let expires_ms = r.u64()?;
                let epoch = r.u32()?;
                let idle_ms = r.u64()?;
                let recheck_ms = r.u64()?;
                let payload = Payload::new(r.bytes16()?)
                    .map_err(|_| Error::corrupt("a session payload", seq))?;
                Op::IssueSession {
                    digest,
                    session: Session {
                        id: SessionId::NONE,
                        account,
                        created_ms,
                        expires_ms,
                        epoch,
                        idle_ms,
                        recheck_ms,
                        payload,
                        bound: None,
                    },
                }
            }
            OP_ISSUE_BOUND_SESSION => {
                let digest = r.fixed()?;
                let account = AccountId::from_bytes(r.fixed()?);
                let created_ms = r.u64()?;
                let expires_ms = r.u64()?;
                let epoch = r.u32()?;
                let idle_ms = r.u64()?;
                let recheck_ms = r.u64()?;
                let payload = Payload::new(r.bytes16()?)
                    .map_err(|_| Error::corrupt("a session payload", seq))?;
                let device = r.fixed()?;
                let every_ms = r.u64()?;
                Op::IssueSession {
                    digest,
                    session: Session {
                        id: SessionId::NONE,
                        account,
                        created_ms,
                        expires_ms,
                        epoch,
                        idle_ms,
                        recheck_ms,
                        payload,
                        bound: Some(types::Bound { device, every_ms }),
                    },
                }
            }
            OP_PUT_DEVICE => Op::PutDevice {
                account: AccountId::from_bytes(r.fixed()?),
                device: r.fixed()?,
                what: match r.u8()? {
                    w @ (DEVICE_ADDED | DEVICE_REMOVED) => w,
                    _ => return Err(Error::corrupt("a device operation", seq)),
                },
                value: r.bytes32()?,
                at_ms: r.u64()?,
            },
            OP_REKEYED => Op::Rekeyed {
                generation: r.u32()?,
                at_ms: r.u64()?,
            },
            OP_PLANT_DECOY => Op::PlantDecoy {
                digest: r.fixed()?,
                at_ms: r.u64()?,
            },
            OP_EVICT_SESSION => Op::EvictSession {
                digest: r.fixed()?,
                at_ms: r.u64()?,
            },
            OP_RAISE_EPOCH => Op::RaiseEpoch {
                account: AccountId::from_bytes(r.fixed()?),
                epoch: r.u32()?,
                at_ms: r.u64()?,
            },
            OP_UPDATE_ACCOUNT => Op::UpdateAccount {
                account: AccountId::from_bytes(r.fixed()?),
                what: UPDATE_STANDING,
                value: r.bytes32()?,
                at_ms: r.u64()?,
            },
            OP_UPDATE_ACCOUNT_AS => Op::UpdateAccount {
                account: AccountId::from_bytes(r.fixed()?),
                what: r.u8()?,
                value: r.bytes32()?,
                at_ms: r.u64()?,
            },
            OP_SET_IDENTIFIER => {
                let digest = r.fixed()?;
                let present = r.u8()?;
                let account = AccountId::from_bytes(r.fixed()?);
                Op::SetIdentifier {
                    digest,
                    account: match present {
                        0 => None,
                        1 => Some(account),
                        _ => return Err(Error::corrupt("an identifier operation", seq)),
                    },
                    at_ms: r.u64()?,
                }
            }
            OP_SET_POLICY => Op::SetPolicy {
                value: r.bytes32()?,
                at_ms: r.u64()?,
            },
            OP_PUT_PASSKEY => Op::PutPasskey {
                digest: r.fixed()?,
                account: AccountId::from_bytes(r.fixed()?),
                what: match r.u8()? {
                    w @ 1..=PASSKEY_REMOVED => w,
                    _ => return Err(Error::corrupt("a passkey operation", seq)),
                },
                value: r.bytes32()?,
                at_ms: r.u64()?,
            },
            OP_PUT_TOTP => Op::PutTotp {
                account: AccountId::from_bytes(r.fixed()?),
                what: match r.u8()? {
                    w @ TOTP_ADDED..=TOTP_REMOVED => w,
                    _ => return Err(Error::corrupt("a TOTP operation", seq)),
                },
                value: r.bytes32()?,
                at_ms: r.u64()?,
            },
            OP_PUT_RECOVERY => Op::PutRecovery {
                account: AccountId::from_bytes(r.fixed()?),
                used: match r.u8()? {
                    0 => false,
                    1 => true,
                    _ => return Err(Error::corrupt("a recovery code operation", seq)),
                },
                value: r.bytes32()?,
                at_ms: r.u64()?,
            },
            OP_PUT_KEY => Op::PutKey {
                id: r.fixed()?,
                digest: r.fixed()?,
                account: AccountId::from_bytes(r.fixed()?),
                revoked: match r.u8()? {
                    0 => false,
                    1 => true,
                    _ => return Err(Error::corrupt("an api key operation", seq)),
                },
                value: r.bytes32()?,
                at_ms: r.u64()?,
            },
            OP_REVOKE_SESSION => {
                let digest = r.fixed()?;
                let reason = match r.u8()? {
                    REASON_REVOKED => RevokeReason::Revoked,
                    REASON_ROTATED => RevokeReason::Rotated,
                    REASON_DISPLACED => RevokeReason::Displaced,
                    _ => return Err(Error::corrupt("an auth revoke reason", seq)),
                };
                let at_ms = r.u64()?;
                Op::RevokeSession {
                    digest,
                    reason,
                    at_ms,
                }
            }
            newer if newer > OP_LAST => {
                return Err(Error::NewerFormat {
                    what: "an auth operation",
                    format: u16::from(newer),
                });
            }
            _ => return Err(Error::corrupt("an auth operation", seq)),
        };
        ops.push(op);
    }
    Ok(ops)
}

impl AuthEngine {
    /// Apply `section`; with `accounts`, also note the accounts whose data
    /// keys a replica needs for it ([`Engine::apply_noting`]).
    fn apply_section(
        &self,
        seq: Seq,
        section: &Section<'_>,
        changes: &mut Vec<Change>,
        accounts: Option<&mut Vec<[u8; 16]>>,
    ) -> Result<()> {
        if section.collection != self.collection {
            return Err(Error::corrupt("an auth section header", seq));
        }
        // The store and the session checkpoint already hold this commit:
        // skipped unread, as the log keeps its last record below the marks.
        // Opening it would need the keys it was sealed under, which a
        // finished re-key has retired. A replica noting the accounts of a
        // shipped commit still reads it.
        if accounts.is_none() && seq <= self.durable_through() {
            let _ = self.stored_through.fetch_max(seq, Ordering::AcqRel);
            return Ok(());
        }
        let unsealed = match self.unsealed() {
            Ok(unsealed) => unsealed,
            // Sealed: the engine's files hold every commit at or below its
            // mark (a seal checkpoints first), so replay skips them unread.
            // A section above it cannot have been committed while sealed.
            Err(_) if seq <= self.durable_through() => return Ok(()),
            Err(err) => return Err(err),
        };
        let plain;
        let body = match (section.format, section.flags) {
            (FORMAT_PLAIN, 0) => return Err(Error::corrupt(PLAIN_AUTH, seq)),
            (FORMAT, SEALED) => {
                // Above the switch, a section under the previous keys is
                // refused before anything is opened.
                if unsealed.enc.retiring.is_some()
                    && section_key_id(seq, section.body)? >> 8 != unsealed.enc.generation
                    && seq > self.switched_at.load(Ordering::Acquire)
                {
                    return Err(Error::corrupt(crate::core::state::OLD_KEY_SECTION, seq));
                }
                let generation;
                (plain, generation) = open(&unsealed.enc, seq, section)?;
                if unsealed.enc.retiring.is_some() {
                    if generation == unsealed.enc.generation {
                        let _ = self.last_new.fetch_max(seq, Ordering::AcqRel);
                        // A replica learns where its primary switched: no
                        // section under the previous keys follows this one.
                        let _ = self.switched_at.fetch_min(seq, Ordering::AcqRel);
                    } else {
                        // Above the switch, every section is under the new
                        // keys (the stores were flushed to it with writes
                        // held): one under the previous keys was not
                        // written by this database.
                        if seq > self.switched_at.load(Ordering::Acquire) {
                            return Err(Error::corrupt(crate::core::state::OLD_KEY_SECTION, seq));
                        }
                        let _ = self.last_old.fetch_max(seq, Ordering::AcqRel);
                    }
                }
                unpad(&plain, seq)?
            }
            _ => return Err(Error::corrupt("an auth section header", seq)),
        };
        let ops = decode_ops(seq, body)?;
        if let Some(accounts) = accounts {
            note_keyed(&ops, accounts);
        }

        // Account changes: one batch with the applied mark, skipped when the
        // store already holds this seq.
        if seq > self.applied.load(Ordering::Acquire) {
            let mut batch = Batch::new();
            let mut policy = None;
            let mut erased = Vec::new();
            let mut lost = Vec::new();
            for op in &ops {
                if let Op::SetIdentifier {
                    digest, account, ..
                } = op
                {
                    let key = identifier_key(self.collection, digest);
                    match account {
                        Some(account) => batch.put(key, account.as_bytes()),
                        None => batch.delete(key),
                    }
                }
                if let Op::SetPolicy { value, .. } = op {
                    policy = Some(Policy::decode(value, seq)?);
                    batch.put(policy_key(self.collection), *value);
                }
                if let Op::PutPasskey {
                    digest,
                    account,
                    what,
                    value,
                    ..
                } = op
                {
                    let key = passkey_key(self.collection, digest);
                    let index = passkey_index_key(self.collection, *account, digest);
                    if *what == PASSKEY_REMOVED {
                        batch.delete(key);
                        batch.delete(index);
                    } else {
                        batch.put(key, *value);
                        batch.put(index, []);
                    }
                }
                if let Op::PutDevice {
                    account,
                    device,
                    what,
                    value,
                    ..
                } = op
                {
                    let key = device_key(self.collection, *account, device);
                    if *what == DEVICE_REMOVED {
                        batch.delete(key);
                    } else {
                        batch.put(key, *value);
                    }
                }
                if let Op::PutTotp {
                    account,
                    what,
                    value,
                    ..
                } = op
                {
                    let key = totp_key(self.collection, *account);
                    if *what == TOTP_REMOVED {
                        batch.delete(key);
                    } else {
                        batch.put(key, *value);
                    }
                }
                if let Op::PutRecovery { account, value, .. } = op {
                    batch.put(recovery_key(self.collection, *account), *value);
                }
                if let Op::PutKey {
                    id, digest, value, ..
                } = op
                {
                    batch.put(api_key_key(self.collection, digest), *value);
                    batch.put(
                        api_key_id_key(self.collection, &keys::ApiKeyId(*id)),
                        digest,
                    );
                }
                if let Op::UpdateAccount {
                    account,
                    what,
                    value,
                    ..
                } = op
                {
                    let key = account_key(self.collection, *account);
                    // A password set (by a reset, or by an administrator)
                    // ends the account's lock-outs, by wrong codes too: else
                    // someone who has the old password could keep the owner
                    // out for the day whatever the owner does. A lock-out
                    // by codes restored after a restart is one by failures,
                    // so both counts go, and so does the count of each of
                    // the account's identifiers (a lock-out by wrong
                    // passwords is held for the identifier that reached it
                    // too, and a checkpoint keeps both). Several changes in
                    // one commit may hold a password too. Read before the
                    // record is replaced, so both its old and its new
                    // identifiers are cleared.
                    if *what == UPDATE_PASSWORD || *what == UPDATE_SEVERAL {
                        self.password_set(*account, &key, value);
                    }
                    self.versions
                        .record(&key, seq, Some(value), || Ok(self.accounts.get(&key)?))?;
                    batch.put(key, *value);
                }
                if let Op::EraseAccount {
                    account,
                    identifiers,
                    ..
                } = op
                {
                    // A slot whose account id was damaged names no account,
                    // so the erasure does not find it by the id: cleared
                    // below, by the sealed key that still opens with this
                    // account. Looked for only when the account has no slot
                    // under its id and its record needs a data key.
                    if !self
                        .lacking_keys(&unsealed.keys, Some(&[*account]))?
                        .is_empty()
                    {
                        lost.push(*account);
                    }
                    self.stage_erasure(seq, *account, identifiers, &mut batch)?;
                    erased.push(*account);
                }
                if let Op::CreateSealedAccount {
                    account,
                    digest,
                    value,
                    ..
                } = op
                {
                    let key = account_key(self.collection, *account);
                    self.versions
                        .record(&key, seq, Some(value), || Ok(self.accounts.get(&key)?))?;
                    batch.put(key, *value);
                    batch.put(identifier_key(self.collection, digest), account.as_bytes());
                }
            }
            if !batch.is_empty() {
                batch.put(META_APPLIED, seq.to_le_bytes());
                let _writing = self.writing.lock().unwrap_or_else(PoisonError::into_inner);
                self.write_store(batch)?;
                self.applied.store(seq, Ordering::Release);
            }
            // The records are gone from the store; now the key every other
            // copy of them needs. A replay destroys nothing twice; one after
            // a crash that came before a damaged slot was cleared leaves it
            // to the next re-key, which clears a slot that is nobody's.
            for account in lost {
                unsealed.keys.clear_damaged(account)?;
            }
            for account in erased {
                unsealed.keys.destroy(account)?;
                let _ = self
                    .failures
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .remove(account.as_bytes());
            }
            if let Some(policy) = policy {
                *self.policy.write().unwrap_or_else(PoisonError::into_inner) = Arc::new(policy);
            }
        }
        let _ = self.stored_through.fetch_max(seq, Ordering::AcqRel);

        // Sessions live in memory: the checkpoint holds them through its
        // mark, and the log the rest.
        if seq <= self.sessions_through.load(Ordering::Acquire) {
            return Ok(());
        }
        // Slots whose time has passed make room first. Visits only due
        // slots of the wheel; usually none.
        let _ = self.sessions.reclaim(now_ms());
        // The proof state of bound sessions this commit rotates: the
        // account, the device, and the state, for the session that
        // replaces each.
        let mut rotated: Vec<(AccountId, [u8; 16], (u64, u64))> = Vec::new();
        // The tokens this commit rotates out, each with its account and
        // when: `rotate` stages the revoke, then the account's next session
        // issued in the commit is the one that replaces it.
        let mut replaced: Vec<(AccountId, [u8; 32], u64)> = Vec::new();
        for (n, op) in ops.into_iter().enumerate() {
            let n = u32::try_from(n).map_err(|_| Error::corrupt("an auth section", seq))?;
            self.audit_op(seq, n, &op)?;
            if let Some(change) = self.change_of(&op) {
                changes.push(change);
            }
            match op {
                // A token with no lifetime (a reset for an identifier that
                // names no account, 0.8) takes no slot: it is committed only
                // so that the work is the same as for a real one.
                Op::IssueSession { session, .. } if session.expires_ms <= session.created_ms => {}
                Op::IssueSession { digest, session } => {
                    let epoch = self.epochs.get(session.account);
                    let session = Session {
                        id: self.session_id(&digest)?,
                        ..session
                    };
                    // Never fails the apply: the record is in the log, and
                    // a failure here would stop writes and then the open.
                    // Every call that stages an entry checks the table's
                    // room first, and the table has several times that;
                    // past even that, the session is dropped and its token
                    // reads as never issued.
                    let inserted = self.sessions.insert(digest, session, epoch).is_ok();
                    if session.idle_ms != sessions::SINGLE_USE_IDLE {
                        if let Some(at) = replaced.iter().position(|(a, ..)| *a == session.account)
                        {
                            let (_, old, at_ms) = replaced.remove(at);
                            if inserted {
                                self.sessions.link(old, digest, at_ms);
                            } else {
                                // No session replaces it: it ended there.
                                self.sessions.end_rotated(old);
                            }
                        }
                    }
                    if let Some(bound) = session.bound {
                        if let Some(at) = rotated
                            .iter()
                            .position(|(a, d, _)| *a == session.account && *d == bound.device)
                        {
                            self.sessions
                                .carry_proof(&digest, rotated.swap_remove(at).2);
                        }
                    }
                }
                Op::EvictSession { digest, .. } => self.sessions.evict(digest),
                // As for an issue: a decoy with no room is left out, and
                // reads as any token never issued.
                Op::PlantDecoy { digest, .. } => {
                    let _ = self.sessions.plant_decoy(digest);
                }
                Op::RevokeSession {
                    digest,
                    reason,
                    at_ms,
                } => {
                    if reason == RevokeReason::Rotated {
                        if let Some(Slot::Live(session)) = self.sessions.get(&digest) {
                            replaced.push((session.account, digest, at_ms));
                            if let Some(bound) = session.bound {
                                if let Some(state) = self.sessions.proof_of(&digest) {
                                    rotated.push((session.account, bound.device, state));
                                }
                            }
                        }
                    }
                    // Fails only for a token not in the table, whose
                    // tombstone found no room: it already reads as never
                    // issued.
                    let _ = self.sessions.revoke(digest, reason, at_ms);
                }
                Op::RaiseEpoch {
                    account,
                    epoch,
                    at_ms,
                } => {
                    self.epochs.raise(account, epoch);
                    self.sessions.raise(account, epoch, at_ms);
                }
                // Again here, for a replay whose store already holds this
                // commit but whose session checkpoint is older and brought
                // a lock-out back (a crash between the two saves of a
                // checkpoint); live, the store part above did it already.
                Op::UpdateAccount {
                    account,
                    what,
                    value,
                    ..
                } if what == UPDATE_PASSWORD || what == UPDATE_SEVERAL => {
                    self.password_set(account, &account_key(self.collection, account), value);
                }
                Op::CreateSealedAccount { .. }
                | Op::EraseAccount { .. }
                | Op::UpdateAccount { .. }
                | Op::SetIdentifier { .. }
                | Op::SetPolicy { .. }
                | Op::PutKey { .. }
                | Op::PutRecovery { .. }
                | Op::PutTotp { .. }
                | Op::PutPasskey { .. }
                | Op::PutDevice { .. }
                | Op::Rekeyed { .. } => {}
            }
        }
        // A token rotated out that no session of the commit replaces (its
        // account was signed out everywhere in the same transaction, which
        // drops the new session): its session ended here, and its chain is
        // trimmed as at any other end.
        for (_, old, _) in replaced {
            self.sessions.end_rotated(old);
        }
        Ok(())
    }
}

impl Engine for AuthEngine {
    fn release_state(&self) -> Result<()> {
        AuthEngine::release_state(self)
    }

    fn holds_state(&self) -> bool {
        matches!(self.accounts.get(META_STATE), Ok(Some(_)))
    }

    fn state_fact(&self) -> Option<(u32, crate::core::state::Fact)> {
        Some((
            self.collection,
            crate::core::state::Fact {
                floor: self.accounts_durable.load(Ordering::Acquire),
                sealed: false,
                switched: self.switched_at.load(Ordering::Acquire),
            },
        ))
    }

    fn id(&self) -> EngineId {
        EngineId::AUTH
    }

    fn name(&self) -> &'static str {
        "auth"
    }

    fn format(&self) -> u16 {
        FORMAT
    }

    fn define(&self, definition: &[u8]) -> Result<()> {
        // A realm's definition is its policy; empty for the defaults.
        realm::RealmPolicy::decode(definition).map(|_| ())
    }

    fn apply(&self, seq: Seq, section: &Section<'_>, changes: &mut Vec<Change>) -> Result<()> {
        self.apply_section(seq, section, changes, None)
    }

    fn apply_noting(
        &self,
        seq: Seq,
        section: &Section<'_>,
        changes: &mut Vec<Change>,
        accounts: &mut Vec<[u8; 16]>,
    ) -> Result<()> {
        self.apply_section(seq, section, changes, Some(accounts))
    }

    fn keyed_accounts(
        &self,
        seq: Seq,
        section: &Section<'_>,
        accounts: &mut Vec<[u8; 16]>,
    ) -> Result<()> {
        if section.collection != self.collection {
            return Err(Error::corrupt("an auth section header", seq));
        }
        let unsealed = self.unsealed()?;
        let plain;
        let body = match (section.format, section.flags) {
            (FORMAT_PLAIN, 0) => return Err(Error::corrupt(PLAIN_AUTH, seq)),
            (FORMAT, SEALED) => {
                (plain, _) = open(&unsealed.enc, seq, section)?;
                unpad(&plain, seq)?
            }
            _ => return Err(Error::corrupt("an auth section header", seq)),
        };
        note_keyed(&decode_ops(seq, body)?, accounts);
        Ok(())
    }

    fn account_key(&self, account: [u8; 16]) -> Result<Option<Zeroizing<[u8; 32]>>> {
        self.unsealed()?.keys.get(AccountId::from_bytes(account))
    }

    fn take_keys(&self, keys: &[ShippedKey]) -> Result<()> {
        let unsealed = self.unsealed()?;
        let now = now_ms();
        for shipped in keys {
            unsealed
                .keys
                .put(AccountId::from_bytes(shipped.account), &shipped.key, now)?;
        }
        Ok(())
    }

    fn under_new_keys(&self, seq: Seq, section: &Section<'_>) -> bool {
        if (section.format, section.flags) != (FORMAT, SEALED) {
            return false;
        }
        let Ok(unsealed) = self.unsealed() else {
            return false;
        };
        unsealed.enc.retiring.is_some()
            && section_key_id(seq, section.body).is_ok_and(|id| id >> 8 == unsealed.enc.generation)
    }

    fn learn_switch(&self, seq: Seq) {
        if self
            .unsealed()
            .is_ok_and(|unsealed| unsealed.enc.retiring.is_some())
        {
            let _ = self.switched_at.fetch_min(seq, Ordering::AcqRel);
        }
    }

    fn readable(&self, seq: Seq, section: &Section<'_>) -> Result<()> {
        if (section.format, section.flags) != (FORMAT, SEALED) {
            return Ok(());
        }
        // Sealed here: apply decides, as it does at replay.
        let Ok(unsealed) = self.unsealed() else {
            return Ok(());
        };
        let id = section_key_id(seq, section.body)?;
        match unsealed.enc.seal_for(id) {
            Err(Error::KeyUnavailable) => Err(Error::KeyUnavailable),
            Ok(_)
                if id >> 8 != unsealed.enc.generation
                    && seq > self.switched_at.load(Ordering::Acquire) =>
            {
                Err(Error::corrupt(crate::core::state::OLD_KEY_SECTION, seq))
            }
            // Damage shows when the section is applied.
            _ => Ok(()),
        }
    }

    fn durable_through(&self) -> Seq {
        self.accounts_durable
            .load(Ordering::Acquire)
            .min(self.sessions_through.load(Ordering::Acquire))
    }

    fn compact(&self) -> Result<()> {
        self.accounts.compact()?;
        Ok(())
    }

    fn checkpoint(&self, upto: Seq) -> Result<Seq> {
        // A re-key under way: seal again what changed under the old keys
        // since the last pass, so the flush below takes it.
        if let Ok(unsealed) = self.unsealed() {
            if unsealed.enc.retiring.is_some()
                && self.last_old.load(Ordering::Acquire) > self.resealed.load(Ordering::Acquire)
            {
                drop(unsealed);
                self.reseal()?;
            }
        }
        let mark = {
            let _writing = self.writing.lock().unwrap_or_else(PoisonError::into_inner);
            let applied = self.applied.load(Ordering::Acquire);
            if self.sealed() {
                #[cfg(test)]
                checkpoint_step("sealed");
                // No key to authenticate a new mark with, and no auth commit
                // while sealed: the mark stays, and the log keeps what is
                // above it until the unseal.
                applied
            } else {
                #[cfg(test)]
                checkpoint_step("keyed");
                let mark = upto.max(applied);
                let mut batch = Batch::new();
                batch.put(META_APPLIED, mark.to_le_bytes());
                self.write_store(batch)?;
                self.applied.store(mark, Ordering::Release);
                // Debug builds count the set hash again from every row at
                // each checkpoint: the running one must equal it.
                #[cfg(debug_assertions)]
                self.recount()?;
                mark
            }
        };
        self.accounts.flush()?;
        fs::sync_names(&self.dir)?;
        let _ = self.accounts_durable.fetch_max(mark, Ordering::AcqRel);
        if self.sealed() {
            // No session changed since the seal's checkpoint, and none
            // changes while sealed: that checkpoint holds every session
            // change through `mark`. The log can then be truncated.
            let _ = self.sessions_through.fetch_max(mark, Ordering::AcqRel);
            return Ok(self.durable_through());
        }
        crash_point!();
        self.drop_orphan_keys(now_ms().saturating_sub(ORPHAN_KEY_MS))?;
        crash_point!();
        self.save_sessions(upto)?;
        Ok(self.durable_through())
    }

    fn reclaim(&self, watermark: Seq) {
        self.conflicts.prune(watermark);
        self.versions.prune(watermark);
    }

    fn kept_bytes(&self) -> usize {
        self.versions.bytes()
    }

    fn memory(&self, out: &mut crate::observe::Memory) {
        out.sessions += self.sessions.len();
        out.session_bytes += self.sessions.memory();
        out.snapshot_keys += self.versions.len();
        out.snapshot_bytes += self.versions.bytes();
        crate::engine::add_store(out, &self.accounts);
    }

    fn compaction_failures(&self, out: &mut dyn FnMut(crate::observe::StorageEvent)) {
        crate::engine::compaction_failure(&self.accounts, &self.dir, out);
        let reports = std::mem::take(
            &mut self
                .unreadable
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .1,
        );
        for event in reports {
            out(event);
        }
    }

    fn budget_parts(&self) -> (usize, usize) {
        (1, 0)
    }

    fn set_shares(&self, shares: crate::budget::Shares) -> Result<()> {
        Ok(self.accounts.set_memtable_capacity(shares.write_buffer)?)
    }

    fn backup(&self, out: &mut dyn crate::engine::BackupSink) -> Result<()> {
        let auth_dir = self.dir.parent().unwrap_or(&self.dir);
        out.file(&self.sessions_file)?;
        out.file(&auth_dir.join(audit::AUDIT_FILE))?;
        let path = auth_dir.join(KEYS_FILE);
        let unsealed = self.unsealed();
        // Sealed or unsealed since the backup began: refused before the
        // copy is written (see `BackupSink::began_sealed`).
        if let Some(began) = out.began_sealed() {
            if began != matches!(unsealed, Err(Error::Sealed)) {
                return Err(crate::backup::sealed_changed());
            }
        }
        match unsealed {
            Ok(unsealed) => {
                let keys = unsealed.keys.clone();
                // A later backup's first copy checks every stored account
                // against its slot (D-270), before the file is read: an
                // account made after the scan is not in it, so it never
                // counts as damaged. The other copies ask only of the
                // owners of changed slots that do not open; the one taken
                // with writes held asks nothing else.
                let scanned = match out.keys_pass() {
                    crate::engine::KeysPass::Scan => Some(
                        self.lacking_keys(&keys, None)?
                            .into_iter()
                            .collect::<HashSet<AccountId>>(),
                    ),
                    _ => None,
                };
                let lacking = |id: AccountId| match &scanned {
                    Some(found) => Ok(found.contains(&id)),
                    None => Ok(!self.lacking_keys(&keys, Some(&[id]))?.is_empty()),
                };
                let reported = std::cell::RefCell::new(Vec::new());
                out.keys(&path, &|old| {
                    let copy = keys.backup_bytes(old, &lacking)?;
                    reported
                        .borrow_mut()
                        .extend(copy.damaged.iter().map(|&(n, _)| n));
                    Ok((copy.bytes, copy.damaged))
                })?;
                // Damage the copy cannot keep a good slot for (the
                // directory's copy holds it damaged too), told now: the
                // copy with writes held sees only slots that changed.
                let reported = reported.into_inner();
                for account in scanned.iter().flatten() {
                    if let Some(n) = keys.slot_number(*account) {
                        if !reported.contains(&n) {
                            out.slot_damaged(&path, n, false);
                        }
                    }
                }
            }
            // Sealed: no key to check the slots with.
            Err(Error::Sealed) => {
                out.keys(&path, &|old| {
                    datakeys::sealed_copy(&path, old).map(|b| (b, Vec::new()))
                })?;
            }
            Err(e) => return Err(e),
        }
        let mut out = self.recounting(out);
        crate::engine::dump_store(&self.accounts, &self.dir, &mut out)?;
        out.finish()
    }

    fn backup_check(&self, out: &dyn crate::engine::BackupSink) -> Result<()> {
        // Only a sealed copy refuses; unsealed, every slot is checked by key.
        match self.unsealed() {
            Err(Error::Sealed) => {}
            Ok(_) => return Ok(()),
            Err(e) => return Err(e),
        }
        let path = self.dir.parent().unwrap_or(&self.dir).join(KEYS_FILE);
        if !path.exists() {
            return Ok(());
        }
        let old = out.backed_up(&path)?;
        datakeys::sealed_copy(&path, old.as_deref()).map(drop)
    }

    fn dumps_live(&self) -> bool {
        true
    }

    fn begin_dump(&self, token: u64, kept: &Arc<crate::engine::Kept>) -> bool {
        self.accounts_priors.begin(token, kept)
    }

    fn backup_files(&self, out: &mut dyn crate::engine::BackupSink) -> Result<()> {
        // The session checkpoint is replaced at checkpoints, by a rename,
        // and checkpoints are held off. The audit chain grows with every
        // apply, so the copy may end part-way through an event; the open
        // cuts it back to the length the session checkpoint, copied first,
        // records, as after a crash.
        let auth_dir = self.dir.parent().unwrap_or(&self.dir);
        out.file(&self.sessions_file)?;
        out.file(&auth_dir.join(audit::AUDIT_FILE))
    }

    fn backup_stores(&self, token: u64, out: &mut dyn crate::engine::BackupSink) -> Result<()> {
        if !self.accounts_priors.runs(token) {
            return Ok(());
        }
        let mut out = self.recounting(out);
        crate::engine::dump_store_at_base(
            &self.accounts,
            &self.accounts_priors,
            token,
            &self.dir,
            &mut out,
        )?;
        out.finish()
    }

    fn end_dump(&self, token: u64) {
        self.accounts_priors.end(token);
    }
}

/// A batch for the account store. It keeps what it writes, so the store's
/// digest follows each batch ([`AuthEngine::write_store`]).
#[derive(Default)]
struct Batch {
    inner: NotedBatch,
    ops: Vec<(Vec<u8>, Option<Vec<u8>>)>,
}

impl Batch {
    fn new() -> Self {
        Self::default()
    }

    fn put(&mut self, key: impl AsRef<[u8]>, value: impl AsRef<[u8]>) {
        self.inner.put(key.as_ref(), value.as_ref());
        self.ops
            .push((key.as_ref().to_vec(), Some(value.as_ref().to_vec())));
    }

    fn delete(&mut self, key: impl AsRef<[u8]>) {
        self.inner.delete(key.as_ref());
        self.ops.push((key.as_ref().to_vec(), None));
    }

    fn is_empty(&self) -> bool {
        self.inner.is_empty()
    }
}

/// One row's part of the account store's set hash: keyed, so no one
/// without the key can say what a row adds, or make two changes cancel.
fn row_digest(key: &[u8; 32], row: &[u8], value: &[u8]) -> [u8; 32] {
    let mut input = Vec::with_capacity(4 + row.len() + value.len());
    input.extend_from_slice(&(row.len() as u32).to_le_bytes());
    input.extend_from_slice(row);
    input.extend_from_slice(value);
    mac::blake3_keyed(key, &input)
}

/// Whether `a` and `b` are equal, in time that does not depend on where
/// they differ.
fn same_bytes(a: &[u8; 32], b: &[u8; 32]) -> bool {
    a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

fn xor_into(hash: &mut [u8; 32], part: &[u8; 32]) {
    for (d, p) in hash.iter_mut().zip(part) {
        *d ^= p;
    }
}

/// The MAC of the state row: the realm, the mark, the set hash, the last
/// re-key's switch position, and whether it finished.
fn state_mac(
    key: &[u8; 32],
    collection: u32,
    applied: Seq,
    set_hash: &[u8; 32],
    switched: Seq,
    finished: bool,
) -> [u8; 32] {
    let mut input = Zeroizing::new(Vec::with_capacity(5 + 4 + 8 + 32 + 8 + 1));
    input.extend_from_slice(b"state");
    input.extend_from_slice(&collection.to_be_bytes());
    input.extend_from_slice(&applied.to_le_bytes());
    input.extend_from_slice(set_hash);
    input.extend_from_slice(&switched.to_le_bytes());
    input.push(u8::from(finished));
    mac::blake3_keyed(key, &input)
}

/// The state row: format, the mark, the switch position, finished, and the
/// MAC. The set hash is not in it.
fn state_row(
    key: &[u8; 32],
    collection: u32,
    applied: Seq,
    set_hash: &[u8; 32],
    switched: Seq,
    finished: bool,
) -> Vec<u8> {
    let mut state = Vec::with_capacity(STATE_LEN);
    state.push(STATE_FORMAT);
    state.extend_from_slice(&applied.to_le_bytes());
    state.extend_from_slice(&switched.to_le_bytes());
    state.push(u8::from(finished));
    state.extend_from_slice(&state_mac(
        key, collection, applied, set_hash, switched, finished,
    ));
    state
}

/// A state row read back: the mark, the switch position, finished, and the
/// MAC.
struct StateRow {
    applied: Seq,
    switched: Seq,
    finished: bool,
    mac: [u8; 32],
}

impl StateRow {
    fn decode(state: &[u8]) -> Option<StateRow> {
        if state.len() != STATE_LEN || state[0] != STATE_FORMAT {
            return None;
        }
        let finished = match state[17] {
            0 => false,
            1 => true,
            _ => return None,
        };
        Some(StateRow {
            applied: Seq::from_le_bytes(state[1..9].try_into().ok()?),
            switched: Seq::from_le_bytes(state[9..17].try_into().ok()?),
            finished,
            mac: state[18..].try_into().ok()?,
        })
    }

    /// Whether it checks under `key`, with set hash `hash`, at mark `held`.
    fn checks(&self, key: &[u8; 32], collection: u32, held: Seq, hash: &[u8; 32]) -> bool {
        self.applied == held
            && same_bytes(
                &self.mac,
                &state_mac(
                    key,
                    collection,
                    self.applied,
                    hash,
                    self.switched,
                    self.finished,
                ),
            )
    }
}

impl AuthEngine {
    /// Write `batch` to the account store with the store's state row beside
    /// it: the mark (the batch's, or the one held) and the MAC of the set
    /// hash after the batch, under this generation's key. Called under
    /// [`writing`](Self::writing), or before the engine is shared.
    fn write_store(&self, batch: Batch) -> Result<()> {
        let (row_key, mac_key) =
            self.with_keys(|keys| (keys.row_key.clone(), keys.mac_key.clone()))?;
        self.write_store_under(batch, &row_key, &mac_key)
    }

    /// As [`write_store`](Self::write_store), under the row and MAC keys
    /// given: for the open, before the engine holds its keys.
    fn write_store_under(
        &self,
        batch: Batch,
        row_key: &[u8; 32],
        mac_key: &[u8; 32],
    ) -> Result<()> {
        let Batch { mut inner, ops } = batch;
        let mut set_hash = self.set_hash.lock().unwrap_or_else(PoisonError::into_inner);
        let mut next = set_hash.clone();
        let mut shadow = self.shadow.lock().unwrap_or_else(PoisonError::into_inner);
        let mut shadow_next = shadow
            .as_ref()
            .map(|s| (s.row_key.clone(), s.delta.clone()));
        let mut applied = self.applied.load(Ordering::Acquire);
        let mut written: HashMap<&[u8], Option<&[u8]>> = HashMap::new();
        for (row, value) in &ops {
            if row.as_slice() == META_APPLIED {
                if let Some(Ok(bytes)) = value.as_deref().map(<[u8; 8]>::try_from) {
                    applied = Seq::from_le_bytes(bytes);
                }
            }
            if row.starts_with(META_PREFIX) {
                continue;
            }
            let before = match written.get(row.as_slice()) {
                Some(before) => before.map(<[u8]>::to_vec),
                None => self.accounts.get(row)?,
            };
            if let Some(before) = &before {
                xor_into(&mut next, &row_digest(row_key, row, before));
            }
            if let Some(value) = value {
                xor_into(&mut next, &row_digest(row_key, row, value));
            }
            if let Some((key, delta)) = shadow_next.as_mut() {
                if let Some(before) = &before {
                    xor_into(delta, &row_digest(key, row, before));
                }
                if let Some(value) = value {
                    xor_into(delta, &row_digest(key, row, value));
                }
            }
            let _ = written.insert(row.as_slice(), value.as_deref());
        }
        // Accepting, the row waits until the whole open has passed.
        let held = self.state_held.load(Ordering::Acquire);
        if !held {
            inner.put(
                META_STATE,
                state_row(
                    mac_key,
                    self.collection,
                    applied,
                    &next,
                    self.switched_at.load(Ordering::Acquire),
                    self.finished.load(Ordering::Acquire),
                ),
            );
        }
        inner.write(&self.accounts, &self.accounts_priors)?;
        *set_hash = next;
        if let (Some(shadow), Some((_, delta))) = (shadow.as_mut(), shadow_next) {
            shadow.delta = delta;
        }
        if !held {
            self.state_due.store(false, Ordering::Release);
        }
        Ok(())
    }

    /// Accepting the store as it stands ([`reauthenticate`](crate::reauthenticate)):
    /// compute its set hash from every row (a plain account row is still
    /// refused), and hold its state row back until
    /// [`release_state`](Self::release_state). Nothing is written here.
    fn accept_rows(&self, unsealed: &Arc<Unsealed>) -> Result<()> {
        // A ring that holds a re-key's previous keys beside a row that says
        // the re-key finished was put back: never accepted. The ring is
        // cleaned before any row says finished, so this holds even for a
        // row that does not check.
        if unsealed.enc.retiring.is_some() {
            for bytes in [
                self.accounts.get(META_STATE)?,
                self.accounts.get(META_STATE_REKEYED)?,
            ]
            .into_iter()
            .flatten()
            {
                if StateRow::decode(&bytes).is_some_and(|row| row.finished) {
                    return Err(Error::WrittenByOlderVersion {
                        what: crate::core::state::RING_AFTER_FINISH,
                    });
                }
            }
        }
        let mut found = Zeroizing::new([0u8; 32]);
        let accounts = store_key(self.collection, b'a', &[]);
        for (row, value) in self.accounts.scan(..)? {
            if row.starts_with(META_PREFIX) {
                continue;
            }
            if row.starts_with(&accounts) && value.first() != Some(&VALUE_SEALED) {
                return Err(Error::corrupt(PLAIN_AUTH, 0));
            }
            xor_into(&mut found, &row_digest(&unsealed.row_key, &row, &value));
        }
        self.state_held.store(true, Ordering::Release);
        self.state_due.store(true, Ordering::Release);
        *self.set_hash.lock().unwrap_or_else(PoisonError::into_inner) = found;
        Ok(())
    }

    /// Write the state row held back while accepting, once the whole open
    /// has passed: the store is authenticated as it stands from here.
    pub(crate) fn release_state(&self) -> Result<()> {
        let _writing = self.writing.lock().unwrap_or_else(PoisonError::into_inner);
        if !self.state_held.swap(false, Ordering::AcqRel) {
            return Ok(());
        }
        self.write_store(Batch::new())?;
        self.accounts.flush()?;
        Ok(())
    }

    /// Count the set hash again from every row and compare it with the
    /// running one (debug builds, at each checkpoint, under the writing
    /// lock). A mismatch is a bug or a change made without the key.
    #[cfg(debug_assertions)]
    fn recount(&self) -> Result<()> {
        let Ok(row_key) = self.with_keys(|k| k.row_key.clone()) else {
            return Ok(());
        };
        let mut found = Zeroizing::new([0u8; 32]);
        for (row, value) in self.accounts.scan(..)? {
            if !row.starts_with(META_PREFIX) {
                xor_into(&mut found, &row_digest(&row_key, &row, &value));
            }
        }
        let running = self.set_hash.lock().unwrap_or_else(PoisonError::into_inner);
        if same_bytes(&found, &running) {
            Ok(())
        } else {
            Err(Error::corrupt(STORE_CHANGED_RUNNING, 0))
        }
    }

    /// Check the account store against its state row, once the realm's
    /// keys are at hand: the MAC of the set hash of every row as it is, and
    /// of the mark, under this generation's key only. A store that holds
    /// rows but no state row, or whose rows or mark were changed without the
    /// key, keeps the database closed.
    ///
    /// The next generation's state row a re-key left takes the row's place
    /// when it checks under the key (a stop after the switch, before it was
    /// put in place); otherwise (a stop before the switch) it is removed.
    /// A row that marks the last re-key finished keeps the database closed
    /// while the key ring still holds that re-key's previous keys: a ring
    /// from before the re-key finished, put back.
    fn check_state(&self, unsealed: &Unsealed) -> Result<()> {
        let mut found = Zeroizing::new([0u8; 32]);
        let mut rows = 0u64;
        for (row, value) in self.accounts.scan(..)? {
            if row.starts_with(META_PREFIX) {
                continue;
            }
            xor_into(&mut found, &row_digest(&unsealed.row_key, &row, &value));
            rows += 1;
        }
        let held = self.applied.load(Ordering::Acquire);
        let checked = |bytes: Option<Vec<u8>>| {
            bytes
                .as_deref()
                .and_then(StateRow::decode)
                .filter(|row| row.checks(&unsealed.mac_key, self.collection, held, &found))
        };
        let state = self.accounts.get(META_STATE)?;
        let had_state = state.is_some();
        let mut row = checked(state);
        let rekeyed = self.accounts.get(META_STATE_REKEYED)?;
        let mut rewrite = false;
        if rekeyed.is_some() {
            if row.is_none() {
                row = checked(rekeyed);
            }
            rewrite = true;
        }
        match row {
            Some(row) => {
                let retiring = unsealed.enc.retiring.is_some();
                if row.finished && retiring {
                    return Err(Error::WrittenByOlderVersion {
                        what: crate::core::state::RING_AFTER_FINISH,
                    });
                }
                // A re-key of this version puts the data key file under the
                // new file key at its switch: one from before it was put
                // back. From then on only the current file key opens a
                // slot (a replica that has not learned the switch, or one
                // made a primary before it did, still needs the previous
                // one; a re-key an earlier version began never opens here).
                if row.switched != crate::core::state::NOT_SWITCHED {
                    if unsealed.keys.generation() != unsealed.enc.generation {
                        return Err(Error::WrittenByOlderVersion {
                            what: "the data key file (from before the last re-key's switch)",
                        });
                    }
                    unsealed
                        .keys
                        .set_keys(unsealed.enc.current_only().slot_keys());
                }
                self.switched_at.store(row.switched, Ordering::Release);
                self.finished.store(row.finished, Ordering::Release);
                // The ring went without the previous keys, and a stop came
                // before the row said so: written by the next write.
                if !retiring && unsealed.enc.generation > 0 && !row.finished {
                    self.finished.store(true, Ordering::Release);
                    self.state_due.store(true, Ordering::Release);
                }
            }
            // A new store: nothing in it yet.
            None if rows == 0 && !had_state => {}
            None if !had_state => {
                return Err(Error::Unauthenticated {
                    what: "the account store",
                });
            }
            None => {
                return Err(Error::WrittenByOlderVersion {
                    what: "the account store",
                });
            }
        }
        *self.set_hash.lock().unwrap_or_else(PoisonError::into_inner) = found;
        if rewrite {
            // The next generation's row in place, or gone: one batch.
            let mut batch = Batch::new();
            batch.delete(META_STATE_REKEYED);
            self.write_store_under(batch, &unsealed.row_key, &unsealed.mac_key)?;
            self.accounts.flush()?;
        }
        Ok(())
    }
}

impl AuthEngine {
    /// `out`, recounting the account store's set hash from the pairs a
    /// dump hands it: the backup is refused when they do not match the state
    /// row among them. Sealed, there is no key to recount with.
    fn recounting<'a>(&self, out: &'a mut dyn crate::engine::BackupSink) -> Recounting<'a> {
        let keys = self
            .with_keys(|k| RecountKeys {
                row: k.row_key.clone(),
                mac: k.mac_key.clone(),
            })
            .ok();
        Recounting {
            out,
            keys,
            collection: self.collection,
            dumped: None,
        }
    }
}

/// A backup sink that recounts what the account store's dump holds
/// (0.9.57): a mismatch found by a backup while the database serves calls,
/// rather than at the next open. Cost: one keyed digest per row dumped.
struct Recounting<'a> {
    out: &'a mut dyn crate::engine::BackupSink,
    keys: Option<RecountKeys>,
    collection: u32,
    dumped: Option<Dumped>,
}

/// The keys a backup recounts an account store with: this generation's
/// only, as a re-key's switch puts the state row under the new keys with
/// writes held.
struct RecountKeys {
    row: Zeroizing<[u8; 32]>,
    mac: Zeroizing<[u8; 32]>,
}

/// What a backup's dump of an account store held.
struct Dumped {
    /// The set hash under this generation's row key.
    hash: Zeroizing<[u8; 32]>,
    rows: u64,
    state: Option<Vec<u8>>,
    applied: Option<Vec<u8>>,
}

impl Recounting<'_> {
    fn finish(self) -> Result<()> {
        let (
            Some(keys),
            Some(Dumped {
                hash,
                rows,
                state,
                applied,
            }),
        ) = (self.keys, self.dumped)
        else {
            return Ok(());
        };
        let mismatch = || Error::corrupt("the account store (its rows do not match its state)", 0);
        let Some(state) = state else {
            return if rows == 0 { Ok(()) } else { Err(mismatch()) };
        };
        let row = StateRow::decode(&state).ok_or_else(mismatch)?;
        let held = applied
            .and_then(|b| <[u8; 8]>::try_from(b.as_slice()).ok())
            .map_or(0, Seq::from_le_bytes);
        if row.checks(&keys.mac, self.collection, held, &hash) {
            Ok(())
        } else {
            Err(mismatch())
        }
    }
}

impl crate::engine::BackupSink for Recounting<'_> {
    fn file(&mut self, path: &Path) -> Result<()> {
        self.out.file(path)
    }

    fn keys(&mut self, path: &Path, read: crate::engine::KeysRead<'_>) -> Result<()> {
        self.out.keys(path, read)
    }

    fn store(
        &mut self,
        dir: &Path,
        pairs: &mut dyn Iterator<Item = (Vec<u8>, Vec<u8>)>,
    ) -> Result<()> {
        let Some(keys) = &self.keys else {
            return self.out.store(dir, pairs);
        };
        let mut hash = Zeroizing::new([0u8; 32]);
        let (mut rows, mut state, mut applied) = (0u64, None, None);
        let mut counted = pairs.inspect(|(row, value)| {
            if row.as_slice() == META_STATE {
                state = Some(value.clone());
            } else if row.as_slice() == META_APPLIED {
                applied = Some(value.clone());
            } else if !row.starts_with(META_PREFIX) {
                xor_into(&mut hash, &row_digest(&keys.row, row, value));
                rows += 1;
            }
        });
        self.out.store(dir, &mut counted)?;
        self.dumped = Some(Dumped {
            hash,
            rows,
            state,
            applied,
        });
        Ok(())
    }

    fn target(&self) -> (&Path, &Path, bool) {
        self.out.target()
    }

    fn merge(&mut self, items: Vec<(u8, String)>) -> Result<()> {
        self.out.merge(items)
    }

    fn backed_up(&self, path: &Path) -> Result<Option<Vec<u8>>> {
        self.out.backed_up(path)
    }

    fn slot_damaged(&mut self, path: &Path, slot: u32, kept: bool) {
        self.out.slot_damaged(path, slot, kept);
    }

    fn keys_pass(&self) -> crate::engine::KeysPass {
        self.out.keys_pass()
    }

    fn began_sealed(&self) -> Option<bool> {
        self.out.began_sealed()
    }

    fn pending_pass(&self) -> Option<(u64, Seq, Seq)> {
        self.out.pending_pass()
    }
}

/// Tests only: the key that digests the rows of realm `collection`'s
/// account store, as whoever holds `realm`'s keys derives it, and one
/// row's digest under it.
#[cfg(all(test, feature = "content"))]
pub(crate) fn forged_row_digest(
    realm: &RealmKeys,
    collection: u32,
    row: &[u8],
    value: &[u8],
) -> [u8; 32] {
    let enc = GenKeys {
        retiring: None,
        ..GenKeys::of(realm)
    };
    let mut scope = collection.to_be_bytes().to_vec();
    scope.extend_from_slice(b"accounts");
    scope.extend_from_slice(&enc.generation.to_le_bytes());
    let key = bound_key(&enc.seal_key, ROW_PURPOSE, &realm.id, &scope);
    row_digest(&key, row, value)
}

/// Tests only: every identifier row taken out of the default realm's
/// account store behind the engine's back, as a change to its files while
/// the database runs. Returns how many.
#[cfg(all(test, feature = "content"))]
pub(crate) fn drop_identifier_rows(db: &crate::Database) -> usize {
    let auth = db.auth();
    #[allow(irrefutable_let_patterns)]
    let AuthRef::Local(engine) = auth.engine else {
        unreachable!("an embedded database")
    };
    let mut prefix = engine.collection.to_be_bytes().to_vec();
    prefix.push(b'i');
    let mut batch = lsm_db::Batch::new();
    let mut n = 0;
    for (row, _) in engine.accounts.scan(..).unwrap() {
        if row.starts_with(&prefix) {
            batch.delete(&row);
            n += 1;
        }
    }
    engine.accounts.write(batch).unwrap();
    engine.accounts.flush().unwrap();
    n
}

/// Tests only: the actions the default realm's audit chain gives.
#[cfg(all(test, feature = "audit-export"))]
pub(crate) fn audit_actions(db: &crate::Database) -> Result<Vec<String>> {
    let auth = db.auth();
    #[allow(irrefutable_let_patterns)]
    let AuthRef::Local(engine) = auth.engine else {
        unreachable!("an embedded database")
    };
    let chain = Arc::clone(&engine.unsealed().unwrap().audit);
    let read = chain.verified()?;
    Ok(read
        .iter()
        .map(|r| format!("{} {}", r.action, r.target))
        .collect())
}

/// Tests only: every audit record written again by whoever holds an older
/// root key (`realm`), the last letters of each target changed. The chain's
/// key is one a re-key keeps. Returns what the records said.
#[cfg(all(test, feature = "audit-export"))]
pub(crate) fn forge_audit_chain(auth_dir: &Path, realm: &RealmKeys) -> Vec<String> {
    let key = lasting_keys(realm).0[LASTING_AUDIT].clone();
    let path = auth_dir.join(audit::AUDIT_FILE);
    let len = std::fs::metadata(&path).unwrap().len();
    let read = audit::read_all(&path, &key);
    let aside = auth_dir.join("aside");
    std::fs::create_dir_all(&aside).unwrap();
    let chain = AuditChain::open(&aside, key, None).unwrap();
    let mut was = Vec::new();
    for (nanos, actor, action, target) in read {
        was.push(format!("{action} {target}"));
        let (seq, n) = actor.trim_start_matches("commit ").split_once('.').unwrap();
        let target: String = target
            .char_indices()
            .map(|(i, c)| if i + 4 >= target.len() { 'X' } else { c })
            .collect();
        chain
            .append(
                seq.parse().unwrap(),
                n.parse().unwrap(),
                nanos / 1_000_000,
                &action,
                &target,
                false,
            )
            .unwrap();
    }
    let _ = chain.sync().unwrap();
    drop(chain);
    let new = std::fs::read(aside.join(audit::AUDIT_FILE)).unwrap();
    assert_eq!(new.len() as u64, len, "as long as it was");
    std::fs::write(&path, new).unwrap();
    std::fs::remove_dir_all(&aside).unwrap();
    was
}

/// Tests only: a session for `account`, issued in commit `seq` by whoever
/// holds `realm`'s keys: the token, and the sealed section's body.
#[cfg(all(test, feature = "content"))]
pub(crate) fn forged_session(
    realm: &RealmKeys,
    collection: u32,
    seq: Seq,
    account: AccountId,
) -> (String, Vec<u8>) {
    let enc = GenKeys {
        retiring: None,
        ..GenKeys::of(realm)
    };
    let lasting = lasting_keys(realm);
    let (token, random) = Token::generate().unwrap();
    let digest = mac::blake3_keyed(&lasting.0[0], &random[..]);
    let mut plain = Zeroizing::new(vec![0u8; 4]);
    let mut w = Writer::new(&mut plain);
    w.u8(OP_ISSUE_SESSION);
    w.bytes(&digest);
    w.bytes(account.as_bytes());
    w.u64(now_ms());
    w.u64(now_ms() + 3_600_000);
    let mut body = Vec::new();
    let id = generation_id(SEAL_KEY_ID, enc.generation);
    seal(&enc.seal_key, id, seq, collection, &mut plain, &mut body).unwrap();
    (token.as_str().to_owned(), body)
}

/// Tests only: an auth section holding `plain` as its operations, sealed
/// under `realm`'s keys as this database seals one at `seq`: what a newer
/// version, or anyone holding the keys, could write.
#[cfg(all(test, feature = "content"))]
pub(crate) fn sealed_ops(realm: &RealmKeys, collection: u32, seq: Seq, plain: &[u8]) -> Vec<u8> {
    let enc = GenKeys {
        retiring: None,
        ..GenKeys::of(realm)
    };
    let mut plain = Zeroizing::new([&[0u8; 4][..], plain].concat());
    let mut body = Vec::new();
    let id = generation_id(SEAL_KEY_ID, enc.generation);
    seal(&enc.seal_key, id, seq, collection, &mut plain, &mut body).unwrap();
    body
}

/// Tests only: the state row whoever holds `realm`'s keys would write for
/// the account store `store` of realm `collection` as it is: what someone
/// with an older root key could forge.
#[cfg(all(test, feature = "content"))]
pub(crate) fn forged_state_row(store: &Lsm, realm: &RealmKeys, collection: u32) -> Vec<u8> {
    let unsealed_keys = {
        let enc = GenKeys {
            retiring: None,
            ..GenKeys::of(realm)
        };
        let mut scope = collection.to_be_bytes().to_vec();
        scope.extend_from_slice(b"accounts");
        scope.extend_from_slice(&enc.generation.to_le_bytes());
        (
            bound_key(&enc.seal_key, ROW_PURPOSE, &realm.id, &scope),
            bound_key(&enc.seal_key, MAC_PURPOSE, &realm.id, &scope),
        )
    };
    let (row_key, mac_key) = unsealed_keys;
    let mut hash = [0u8; 32];
    for (row, value) in store.scan(..).unwrap() {
        if !row.starts_with(META_PREFIX) {
            xor_into(&mut hash, &row_digest(&row_key, &row, &value));
        }
    }
    let applied = store
        .get(META_APPLIED)
        .unwrap()
        .map_or(0, |b| u64::from_le_bytes(b.as_slice().try_into().unwrap()));
    state_row(
        &mac_key,
        collection,
        applied,
        &hash,
        crate::core::state::NOT_SWITCHED,
        false,
    )
}

/// Tests only: an auth section of realm `collection` at `seq` that removes
/// the identifier `digest`, sealed under `realm`'s log seal key, as whoever
/// holds that generation's root key could write it.
#[cfg(all(test, feature = "content"))]
pub(crate) fn forged_identifier_removal(
    realm: &RealmKeys,
    seq: Seq,
    collection: u32,
    digest: [u8; 32],
) -> Vec<u8> {
    let enc = GenKeys {
        retiring: None,
        ..GenKeys::of(realm)
    };
    let mut plain = Zeroizing::new(vec![0; 4]);
    write_ops(
        &[StagedOp::SetIdentifier {
            digest,
            account: None,
            at_ms: now_ms(),
        }],
        &mut plain,
    )
    .unwrap();
    let mut out = Vec::new();
    seal(
        &enc.seal_key,
        generation_id(SEAL_KEY_ID, enc.generation),
        seq,
        collection,
        &mut plain,
        &mut out,
    )
    .unwrap();
    out
}

/// Tests only: the session checkpoint at `path` opened under `from`'s file
/// key, its lock-outs taken out, and sealed again under `to`'s.
#[cfg(all(test, feature = "content"))]
pub(crate) fn forged_sessions_without_lockouts(path: &Path, from: &RealmKeys, to: &RealmKeys) {
    let plain_keys = |realm: &RealmKeys| GenKeys {
        retiring: None,
        ..GenKeys::of(realm)
    };
    let (from, to) = (plain_keys(from), plain_keys(to));
    let lockouts = read_checkpoint(path, &from)
        .unwrap()
        .unwrap()
        .lockouts
        .len();
    assert!(lockouts > 0, "no lock-out to take out");
    let bytes = std::fs::read(path).unwrap();
    let mut r = Reader::new(&bytes, "the session checkpoint", 0);
    let format = r.u16().unwrap();
    let through = r.u64().unwrap();
    let sealed = r.bytes32().unwrap();
    let mut plain = from
        .open_file(&sessions_aad(through), sealed)
        .unwrap()
        .to_vec();
    let cut = plain.len() - lockouts * 24;
    plain.truncate(cut);
    plain[cut - 4..cut].copy_from_slice(&0u32.to_le_bytes());
    let sealed = to.seal_file(&sessions_aad(through), &plain).unwrap();
    let mut file = Vec::new();
    let mut w = Writer::new(&mut file);
    w.u16(format);
    w.u64(through);
    w.bytes32(&sealed).unwrap();
    std::fs::write(path, &file).unwrap();
}

/// An auth operation staged in a transaction.
// Lives for one commit, a few at a time: the session inside is kept by
// value rather than boxed.
#[allow(clippy::large_enum_variant)]
enum StagedOp {
    CreateAccount {
        account: AccountId,
        digest: [u8; 32],
        created_ms: u64,
        /// The account record, sealed while staging (see [`seal_value`]).
        value: Vec<u8>,
    },
    EraseAccount {
        account: AccountId,
        identifiers: Vec<[u8; 32]>,
        at_ms: u64,
    },
    IssueSession {
        digest: [u8; 32],
        session: Session,
    },
    PlantDecoy {
        digest: [u8; 32],
        at_ms: u64,
    },
    Rekeyed {
        generation: u32,
        at_ms: u64,
    },
    EvictSession {
        digest: [u8; 32],
        at_ms: u64,
    },
    RevokeSession {
        digest: [u8; 32],
        reason: RevokeReason,
        at_ms: u64,
    },
    RaiseEpoch {
        account: AccountId,
        epoch: u32,
        at_ms: u64,
    },
    UpdateAccount {
        account: AccountId,
        what: u8,
        /// The new record, sealed while staging.
        value: Vec<u8>,
        at_ms: u64,
    },
    SetIdentifier {
        digest: [u8; 32],
        account: Option<AccountId>,
        at_ms: u64,
    },
    SetPolicy {
        value: Vec<u8>,
        at_ms: u64,
    },
    PutKey {
        id: keys::ApiKeyId,
        digest: [u8; 32],
        account: AccountId,
        revoked: bool,
        /// The key record, sealed while staging.
        value: Vec<u8>,
        at_ms: u64,
    },
    PutRecovery {
        account: AccountId,
        used: bool,
        /// The digests, sealed while staging.
        value: Vec<u8>,
        at_ms: u64,
    },
    #[cfg_attr(not(feature = "passkey"), allow(dead_code))]
    PutPasskey {
        digest: [u8; 32],
        account: AccountId,
        what: u8,
        /// The record, sealed while staging; empty when removed.
        value: Vec<u8>,
        at_ms: u64,
    },
    #[cfg_attr(not(feature = "totp"), allow(dead_code))]
    PutTotp {
        account: AccountId,
        what: u8,
        /// The record, sealed while staging; empty when removed.
        value: Vec<u8>,
        at_ms: u64,
    },
    PutDevice {
        account: AccountId,
        device: [u8; 16],
        what: u8,
        /// The record, sealed while staging; empty when removed.
        value: Vec<u8>,
        at_ms: u64,
    },
}

/// One transaction's auth work.
/// What a transaction staged, in order. Test builds count every op a scan
/// visits ([`STAGED_VISITS`]), so a test can bound a pass's work by its
/// size rather than by the time it takes.
#[derive(Default)]
struct Ops(Vec<StagedOp>);

#[cfg(test)]
type OpsIter<'a> = std::iter::Inspect<std::slice::Iter<'a, StagedOp>, fn(&&'a StagedOp)>;
#[cfg(not(test))]
type OpsIter<'a> = std::slice::Iter<'a, StagedOp>;
#[cfg(test)]
type OpsIterMut<'a> = std::iter::Inspect<std::slice::IterMut<'a, StagedOp>, fn(&&'a mut StagedOp)>;
#[cfg(not(test))]
type OpsIterMut<'a> = std::slice::IterMut<'a, StagedOp>;

#[cfg(test)]
thread_local! {
    /// Staged ops visited by scans on this thread.
    pub(crate) static STAGED_VISITS: std::cell::Cell<u64> = const { std::cell::Cell::new(0) };
}

#[cfg(test)]
fn visited(n: usize) {
    STAGED_VISITS.with(|v| v.set(v.get() + n as u64));
}

impl Ops {
    fn push(&mut self, op: StagedOp) {
        self.0.push(op);
    }

    fn len(&self) -> usize {
        self.0.len()
    }

    fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    fn get_mut(&mut self, at: usize) -> Option<&mut StagedOp> {
        self.0.get_mut(at)
    }

    fn iter(&self) -> OpsIter<'_> {
        #[cfg(test)]
        return self.0.iter().inspect(|_| visited(1));
        #[cfg(not(test))]
        self.0.iter()
    }

    fn iter_mut(&mut self) -> OpsIterMut<'_> {
        #[cfg(test)]
        return self.0.iter_mut().inspect(|_| visited(1));
        #[cfg(not(test))]
        self.0.iter_mut()
    }

    fn retain(&mut self, keep: impl FnMut(&StagedOp) -> bool) {
        #[cfg(test)]
        visited(self.0.len());
        self.0.retain(keep);
    }

    /// Every op, for the commit's section: once per commit.
    fn as_slice(&self) -> &[StagedOp] {
        &self.0
    }
}

impl<'a> IntoIterator for &'a Ops {
    type Item = &'a StagedOp;
    type IntoIter = OpsIter<'a>;

    fn into_iter(self) -> OpsIter<'a> {
        self.iter()
    }
}

pub(crate) struct AuthStaged<'e> {
    engine: &'e AuthEngine,
    /// The realm's keys when this work began: every value it seals, and its
    /// section, are under one key generation.
    keys: Option<Arc<Unsealed>>,
    ops: Ops,
    /// Conflict-table keys this work writes.
    writes: Vec<Vec<u8>>,
    identifiers: HashSet<[u8; 32]>,
    accounts: HashSet<AccountId>,
    /// The records of the accounts this work created, as it left them.
    created: HashMap<AccountId, AccountRecord>,
    issued: HashSet<[u8; 32]>,
    /// Epochs this work raised, by account.
    raised: HashMap<AccountId, u32>,
    /// Account records this work replaced, by account.
    updated: HashMap<AccountId, AccountRecord>,
    /// Where in `ops` each account's last `UpdateAccount` and `RaiseEpoch`
    /// are, so a later one replaces it without a scan of `ops`: a restore's
    /// pass stages hundreds of thousands. Built again after every removal
    /// from `ops` ([`retain_ops`](Self::retain_ops)).
    update_at: HashMap<AccountId, usize>,
    raise_at: HashMap<AccountId, usize>,
    /// The accounts an `EraseAccount` in `ops` erases.
    erased: HashSet<AccountId>,
    /// The commits after a restore point being applied again: a record
    /// whose data key a later erasure destroyed reads as gone, as the
    /// erasure will leave it.
    replaying: bool,
    /// While replaying: the accounts with a change that could not be read,
    /// not erased later in the commits staged so far, each with the last
    /// commit that holds such a change.
    /// The flag: whether the account is there at the restore point. One made
    /// later refuses nothing, but a restore to a later point would meet its
    /// change.
    unapplied: Vec<(AccountId, Seq, bool)>,
    /// While replaying: the accounts whose TOTP secret or passkey was
    /// removed again, in the commits staged so far.
    second_factor_removed: Vec<AccountId>,
    /// Identifiers this work removed.
    removed: HashSet<[u8; 32]>,
    /// The role policy as this work left it.
    policy: Option<Policy>,
    /// Checked at commit as well as the writes: a serializable commit.
    serializable: bool,
    /// Conflict keys of what this work read, when serializable.
    reads: std::sync::Mutex<Vec<Vec<u8>>>,
}

impl Drop for AuthStaged<'_> {
    fn drop(&mut self) {
        // Accounts are held only after their key was made, and a seal waits
        // for this work to end, so the keys are still there.
        if let Ok(unsealed) = self.engine.unsealed() {
            for account in &self.accounts {
                unsealed.keys.release(*account);
            }
        }
        self.engine.in_flight.leave();
    }
}

impl<'e> AuthStaged<'e> {
    pub(crate) fn new(engine: &'e AuthEngine) -> Self {
        engine.in_flight.enter();
        AuthStaged {
            engine,
            keys: engine.unsealed.get(),
            ops: Ops::default(),
            writes: Vec::new(),
            identifiers: HashSet::new(),
            accounts: HashSet::new(),
            created: HashMap::new(),
            issued: HashSet::new(),
            raised: HashMap::new(),
            updated: HashMap::new(),
            update_at: HashMap::new(),
            raise_at: HashMap::new(),
            erased: HashSet::new(),
            replaying: false,
            unapplied: Vec::new(),
            second_factor_removed: Vec::new(),
            removed: HashSet::new(),
            policy: None,
            serializable: false,
            reads: std::sync::Mutex::new(Vec::new()),
        }
    }

    /// Remove the ops `keep` refuses, and find the accounts' last updates,
    /// epoch raises, and erasures again: the only way anything leaves
    /// `ops`.
    fn retain_ops(&mut self, keep: impl FnMut(&StagedOp) -> bool) {
        self.ops.retain(keep);
        self.update_at.clear();
        self.raise_at.clear();
        self.erased.clear();
        for (at, op) in self.ops.iter().enumerate() {
            match op {
                StagedOp::EraseAccount { account, .. } => {
                    let _ = self.erased.insert(*account);
                }
                StagedOp::UpdateAccount { account, .. } => {
                    let _ = self.update_at.insert(*account, at);
                }
                StagedOp::RaiseEpoch { account, .. } => {
                    let _ = self.raise_at.insert(*account, at);
                }
                _ => {}
            }
        }
    }

    /// Stage the account's record as `value`, in place of an update this
    /// work staged for it before (`what` becomes `UPDATE_SEVERAL` when they
    /// differ): one update per account and commit, as before, found
    /// without a scan. It stays where the first one was; no other op
    /// writes the account's record, so the order among them is unchanged.
    fn stage_update(&mut self, account: AccountId, what: u8, value: Vec<u8>, at_ms: u64) {
        if let Some(&at) = self.update_at.get(&account) {
            if let Some(StagedOp::UpdateAccount {
                what: earlier,
                value: staged,
                at_ms: when,
                ..
            }) = self.ops.get_mut(at)
            {
                if *earlier != what {
                    *earlier = UPDATE_SEVERAL;
                }
                *staged = value;
                *when = at_ms;
                return;
            }
        }
        let _ = self.update_at.insert(account, self.ops.len());
        self.ops.push(StagedOp::UpdateAccount {
            account,
            what,
            value,
            at_ms,
        });
    }

    /// Stage the account's epoch as `epoch`, in place of a raise this work
    /// staged for it before: epochs only rise, and the last one is what
    /// lands, so one raise per account and commit holds the same.
    fn stage_raise(&mut self, account: AccountId, epoch: u32, at_ms: u64) {
        if let Some(&at) = self.raise_at.get(&account) {
            if let Some(StagedOp::RaiseEpoch {
                epoch: staged,
                at_ms: when,
                ..
            }) = self.ops.get_mut(at)
            {
                *staged = epoch;
                *when = at_ms;
                return;
            }
        }
        let _ = self.raise_at.insert(account, self.ops.len());
        self.ops.push(StagedOp::RaiseEpoch {
            account,
            epoch,
            at_ms,
        });
    }

    /// Stage the erasure of `account`.
    fn stage_erase(&mut self, account: AccountId, identifiers: Vec<[u8; 32]>, at_ms: u64) {
        let _ = self.erased.insert(account);
        self.ops.push(StagedOp::EraseAccount {
            account,
            identifiers,
            at_ms,
        });
    }

    /// The keys this work seals under.
    fn keys(&self) -> Result<Arc<Unsealed>> {
        match &self.keys {
            Some(keys) => Ok(Arc::clone(keys)),
            None => self.engine.unsealed(),
        }
    }

    /// Make the commit serializable: what this work reads is checked too.
    pub(crate) fn serializable(mut self, on: bool) -> Self {
        self.serializable = on;
        self
    }

    /// [`note`](Self::note) `key`, and pass `value` through.
    fn noted<T>(&self, key: Vec<u8>, value: T) -> T {
        self.note(key);
        value
    }

    /// Note that this work read the item conflict key `key` names.
    fn note(&self, key: Vec<u8>) {
        if self.serializable {
            self.reads
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .push(key);
        }
    }
}

impl Staged for AuthStaged<'_> {
    fn engine(&self) -> EngineId {
        EngineId::AUTH
    }

    fn collection(&self) -> u32 {
        self.engine.collection
    }

    fn is_empty(&self) -> bool {
        self.ops.is_empty()
    }

    /// A commit that takes access away: a restore to an earlier point
    /// applies it again (`reapply`), so what it removed stays removed.
    fn priority(&self) -> bool {
        self.ops.iter().any(|op| {
            matches!(
                op,
                StagedOp::RevokeSession { .. }
                    | StagedOp::RaiseEpoch { .. }
                    | StagedOp::EraseAccount { .. }
                    | StagedOp::UpdateAccount { .. }
                    | StagedOp::PutKey { revoked: true, .. }
                    | StagedOp::PutRecovery { .. }
                    | StagedOp::PutPasskey {
                        what: PASSKEY_REMOVED,
                        ..
                    }
                    | StagedOp::PutDevice {
                        what: DEVICE_REMOVED,
                        ..
                    }
                    | StagedOp::PutTotp {
                        what: TOTP_REMOVED,
                        ..
                    }
            )
        })
    }

    fn validate_reads(&self, snapshot: Seq) -> std::result::Result<(), Conflict> {
        let reads = self
            .reads
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if self
            .engine
            .conflicts
            .conflicts(reads.iter().map(Vec::as_slice), snapshot)
        {
            Err(Conflict)
        } else {
            Ok(())
        }
    }

    fn validate(&self, snapshot: Seq) -> std::result::Result<(), Conflict> {
        if self
            .engine
            .conflicts
            .conflicts(self.writes.iter().map(Vec::as_slice), snapshot)
        {
            Err(Conflict)
        } else {
            Ok(())
        }
    }

    fn reserve(&self, seq: Seq) {
        self.engine
            .conflicts
            .record(self.writes.iter().map(Vec::as_slice), seq);
    }

    fn sealed(&self) -> bool {
        true
    }

    fn encode(&self, seq: Seq, out: &mut Vec<u8>) -> Result<()> {
        let engine = self.engine;
        let mut plain = Zeroizing::new(Vec::with_capacity(PAD_BUCKET));
        plain.extend_from_slice(&[0; 4]);
        write_ops(self.ops.as_slice(), &mut plain)?;
        // A seal started since this work began: refused, and the seal,
        // waiting for this work to end, then finds no commit of it.
        if engine.sealing.load(Ordering::Acquire) {
            return Err(Error::Sealed);
        }
        // Under the keys this work began with: its values were sealed
        // under them, and a re-key counts on one generation per section.
        // Work begun before a re-key and sequenced after it runs again, so
        // no section under the previous keys follows one under the new.
        let keys = self.keys()?;
        if keys.enc.generation != engine.unsealed.generation() {
            return Err(Error::Conflict);
        }
        seal(
            &keys.enc.seal_key,
            generation_id(SEAL_KEY_ID, keys.enc.generation),
            seq,
            engine.collection,
            &mut plain,
            out,
        )
    }
}

/// The operations in plain form: the body of format 1, and the plaintext of
/// format 2.
fn write_ops(ops: &[StagedOp], out: &mut Vec<u8>) -> Result<()> {
    let mut w = Writer::new(out);
    for op in ops {
        match op {
            StagedOp::CreateAccount {
                account,
                digest,
                created_ms,
                value,
            } => {
                w.u8(OP_CREATE_KEYED_ACCOUNT);
                w.bytes(account.as_bytes());
                w.bytes(digest);
                w.u64(*created_ms);
                w.bytes32(value)?;
            }
            StagedOp::EraseAccount {
                account,
                identifiers,
                at_ms,
            } => {
                w.u8(OP_ERASE_ACCOUNT);
                w.bytes(account.as_bytes());
                w.u8(identifiers.len() as u8);
                for digest in identifiers {
                    w.bytes(digest);
                }
                w.u64(*at_ms);
            }
            StagedOp::Rekeyed { generation, at_ms } => {
                w.u8(OP_REKEYED);
                w.u32(*generation);
                w.u64(*at_ms);
            }
            StagedOp::PlantDecoy { digest, at_ms } => {
                w.u8(OP_PLANT_DECOY);
                w.bytes(digest);
                w.u64(*at_ms);
            }
            StagedOp::EvictSession { digest, at_ms } => {
                w.u8(OP_EVICT_SESSION);
                w.bytes(digest);
                w.u64(*at_ms);
            }
            StagedOp::IssueSession { digest, session } => {
                // An unbound session is written as before 0.9.25.
                w.u8(if session.bound.is_some() {
                    OP_ISSUE_BOUND_SESSION
                } else {
                    OP_ISSUE_SESSION_AT_EPOCH
                });
                w.bytes(digest);
                w.bytes(session.account.as_bytes());
                w.u64(session.created_ms);
                w.u64(session.expires_ms);
                w.u32(session.epoch);
                w.u64(session.idle_ms);
                w.u64(session.recheck_ms);
                w.bytes16(session.payload.as_bytes())?;
                if let Some(bound) = session.bound {
                    w.bytes(&bound.device);
                    w.u64(bound.every_ms);
                }
            }
            StagedOp::RevokeSession {
                digest,
                reason,
                at_ms,
            } => {
                w.u8(OP_REVOKE_SESSION);
                w.bytes(digest);
                w.u8(match reason {
                    RevokeReason::Rotated => REASON_ROTATED,
                    RevokeReason::Displaced => REASON_DISPLACED,
                    // Sign-outs everywhere and erasures raise the epoch in
                    // the log instead.
                    RevokeReason::Revoked
                    | RevokeReason::SignedOutEverywhere
                    | RevokeReason::Erased => REASON_REVOKED,
                });
                w.u64(*at_ms);
            }
            StagedOp::RaiseEpoch {
                account,
                epoch,
                at_ms,
            } => {
                w.u8(OP_RAISE_EPOCH);
                w.bytes(account.as_bytes());
                w.u32(*epoch);
                w.u64(*at_ms);
            }
            StagedOp::UpdateAccount {
                account,
                what,
                value,
                at_ms,
            } => {
                w.u8(OP_UPDATE_ACCOUNT_AS);
                w.bytes(account.as_bytes());
                w.u8(*what);
                w.bytes32(value)?;
                w.u64(*at_ms);
            }
            StagedOp::SetIdentifier {
                digest,
                account,
                at_ms,
            } => {
                w.u8(OP_SET_IDENTIFIER);
                w.bytes(digest);
                w.u8(u8::from(account.is_some()));
                w.bytes(account.unwrap_or(AccountId::from_bytes([0; 16])).as_bytes());
                w.u64(*at_ms);
            }
            StagedOp::SetPolicy { value, at_ms } => {
                w.u8(OP_SET_POLICY);
                w.bytes32(value)?;
                w.u64(*at_ms);
            }
            StagedOp::PutPasskey {
                digest,
                account,
                what,
                value,
                at_ms,
            } => {
                w.u8(OP_PUT_PASSKEY);
                w.bytes(digest);
                w.bytes(account.as_bytes());
                w.u8(*what);
                w.bytes32(value)?;
                w.u64(*at_ms);
            }
            StagedOp::PutDevice {
                account,
                device,
                what,
                value,
                at_ms,
            } => {
                w.u8(OP_PUT_DEVICE);
                w.bytes(account.as_bytes());
                w.bytes(device);
                w.u8(*what);
                w.bytes32(value)?;
                w.u64(*at_ms);
            }
            StagedOp::PutTotp {
                account,
                what,
                value,
                at_ms,
            } => {
                w.u8(OP_PUT_TOTP);
                w.bytes(account.as_bytes());
                w.u8(*what);
                w.bytes32(value)?;
                w.u64(*at_ms);
            }
            StagedOp::PutRecovery {
                account,
                used,
                value,
                at_ms,
            } => {
                w.u8(OP_PUT_RECOVERY);
                w.bytes(account.as_bytes());
                w.u8(u8::from(*used));
                w.bytes32(value)?;
                w.u64(*at_ms);
            }
            StagedOp::PutKey {
                id,
                digest,
                account,
                revoked,
                value,
                at_ms,
            } => {
                w.u8(OP_PUT_KEY);
                w.bytes(&id.0);
                w.bytes(digest);
                w.bytes(account.as_bytes());
                w.u8(u8::from(*revoked));
                w.bytes32(value)?;
                w.u64(*at_ms);
            }
        }
    }
    Ok(())
}

/// Seal an account-store value under the file key:
/// `2 | key id u32 | nonce [24] | ciphertext | tag [16]`, with the store key
/// as associated data, so a value moved to another key fails to open.
///
/// Values are sealed while staging, never in `apply`: sealing draws a random
/// nonce, and `apply` must reach the same state on every replay. The sealed
/// bytes travel inside the (sealed) log section and `apply` stores them as
/// they are.
#[cfg(test)]
fn seal_value(key: &[u8; 32], store_key: &[u8], plain: &[u8]) -> Result<Vec<u8>> {
    seal_with(key, FILE_KEY_ID, store_key, plain)
}

/// Seal under `key`, whose id is `id`.
fn seal_with(key: &[u8; 32], id: u32, store_key: &[u8], plain: &[u8]) -> Result<Vec<u8>> {
    let sealed = Crypt::xchacha20_poly1305()
        .encrypt_with_aad(&key[..], plain, store_key)
        .map_err(|e| Error::storage("sealing an account record", e))?;
    let mut out = Vec::with_capacity(5 + sealed.len());
    out.push(VALUE_SEALED);
    out.extend_from_slice(&id.to_le_bytes());
    out.extend_from_slice(&sealed);
    Ok(out)
}

/// The id of the key a sealed value names.
/// Whether an account record is sealed under the account's data key (not
/// plain, and not under the file key as records from before 0.5 are).
fn needs_data_key(value: &[u8]) -> bool {
    value.first() == Some(&VALUE_SEALED) && key_id(value).is_ok_and(|id| id == DATA_KEY_ID)
}

/// What a second factor whose data key is missing answers.
const MISSING_KEY_TOTP: &str =
    "a second factor record whose data key is missing (the data key file is damaged)";

/// What recovery codes whose data key is missing answer.
const MISSING_KEY_RECOVERY: &str =
    "recovery codes whose data key is missing (the data key file is damaged)";

/// What a damaged slot of the data key file answers.
const SLOT_DAMAGED: &str = "a slot of the data key file (damaged: keep the database running, do \
     not re-key, and do not replace the file; see docs/RECOVERY.md)";

fn key_id(value: &[u8]) -> Result<u32> {
    let corrupt = || Error::corrupt("a sealed account record", 0);
    let rest = value.strip_prefix(&[VALUE_SEALED]).ok_or_else(corrupt)?;
    let id = rest.get(..4).ok_or_else(corrupt)?;
    let id = u32::from_le_bytes(id.try_into().map_err(|_| corrupt())?);
    if id != DATA_KEY_ID && id & 0xff != FILE_KEY_ID {
        return Err(corrupt());
    }
    Ok(id)
}

/// Open a value sealed by [`seal_value`].
#[cfg(test)]
fn open_value(key: &[u8; 32], store_key: &[u8], value: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
    open_with(key, FILE_KEY_ID, store_key, value)
}

/// Open a value sealed by [`seal_with`] under `key`, whose id is `want`.
fn open_with(
    key: &[u8; 32],
    want: u32,
    store_key: &[u8],
    value: &[u8],
) -> Result<Zeroizing<Vec<u8>>> {
    let corrupt = || Error::corrupt("a sealed account record", 0);
    let rest = value.strip_prefix(&[VALUE_SEALED]).ok_or_else(corrupt)?;
    let (id, sealed) = rest.split_at_checked(4).ok_or_else(corrupt)?;
    if id != want.to_le_bytes() {
        return Err(corrupt());
    }
    Crypt::xchacha20_poly1305()
        .decrypt_with_aad(&key[..], sealed, store_key)
        .map(Zeroizing::new)
        .map_err(|_| corrupt())
}

/// An account record: what the account store holds per account.
#[derive(Clone)]
struct AccountRecord {
    created_ms: u64,
    /// The identifier the account was created with (or, after it was
    /// removed, the oldest one left).
    digest: [u8; 32],
    standing: Standing,
    phc: Zeroizing<String>,
    /// Further identifiers, oldest first.
    identifiers: Vec<[u8; 32]>,
    roles: Vec<RoleId>,
}

impl AccountRecord {
    /// The sealed plaintext: format, created time, identifier digest,
    /// standing (code, until, reason), the credential (kind and Argon2id
    /// string), then the further identifiers and the role ids.
    fn encode(&self) -> Result<Zeroizing<Vec<u8>>> {
        let mut plain = Zeroizing::new(Vec::with_capacity(
            64 + self.phc.len() + 32 * self.identifiers.len() + 4 * self.roles.len(),
        ));
        let mut w = Writer::new(&mut plain);
        w.u8(ACCOUNT_FORMAT_SEALED_ROLES);
        w.u64(self.created_ms);
        w.bytes(&self.digest);
        let (code, until, reason) = encode_standing(self.standing);
        w.u8(code);
        w.u64(until);
        w.u32(reason);
        w.u8(CREDENTIAL_PASSWORD);
        w.str16(&self.phc)?;
        w.u8(self.identifiers.len() as u8);
        for digest in &self.identifiers {
            w.bytes(digest);
        }
        w.u8(self.roles.len() as u8);
        for role in &self.roles {
            w.u32(role.get());
        }
        Ok(plain)
    }

    fn decode(plain: &[u8]) -> Result<AccountRecord> {
        let corrupt = || Error::corrupt("a sealed account record", 0);
        let mut r = Reader::new(plain, "a sealed account record", 0);
        let format = r.u8()?;
        if format != ACCOUNT_FORMAT_SEALED && format != ACCOUNT_FORMAT_SEALED_ROLES {
            return Err(corrupt());
        }
        let created_ms = r.u64()?;
        let digest = r.fixed::<32>()?;
        let code = r.u8()?;
        let until = r.u64()?;
        let reason = r.u32()?;
        let standing = decode_standing(code, until, reason)?;
        if r.u8()? != CREDENTIAL_PASSWORD {
            return Err(corrupt());
        }
        let phc = Zeroizing::new(r.str16()?.to_owned());
        let mut identifiers = Vec::new();
        let mut roles = Vec::new();
        if format == ACCOUNT_FORMAT_SEALED_ROLES {
            for _ in 0..r.u8()? {
                identifiers.push(r.fixed::<32>()?);
            }
            for _ in 0..r.u8()? {
                roles.push(RoleId::from_u32(r.u32()?));
            }
        }
        r.finish()?;
        Ok(AccountRecord {
            created_ms,
            digest,
            standing,
            phc,
            identifiers,
            roles,
        })
    }

    /// Every identifier of the account, the first one first.
    fn all_identifiers(&self) -> impl Iterator<Item = &[u8; 32]> {
        std::iter::once(&self.digest).chain(&self.identifiers)
    }

    /// The record sealed for `account` under its data key.
    fn seal(&self, engine: &AuthEngine, account: AccountId) -> Result<Vec<u8>> {
        engine.seal_private(
            account,
            &account_key(engine.collection, account),
            &self.encode()?,
        )
    }
}

/// A standing as stored: code, until (ms, 0 for none), reason.
fn encode_standing(standing: Standing) -> (u8, u64, u32) {
    match standing {
        Standing::PendingVerification => (STANDING_PENDING, 0, 0),
        Standing::LockedOut { until } => (STANDING_LOCKED_OUT, ms_of(until).max(1), 0),
        Standing::Suspended { until, reason } => (
            STANDING_SUSPENDED,
            until.map_or(0, |t| ms_of(t).max(1)),
            reason,
        ),
        Standing::Banned { reason } => (STANDING_BANNED, 0, reason),
        // `Standing` is non-exhaustive only for callers; every variant is
        // listed here.
        Standing::Active => (STANDING_ACTIVE, 0, 0),
    }
}

fn decode_standing(code: u8, until: u64, reason: u32) -> Result<Standing> {
    Ok(match code {
        STANDING_ACTIVE => Standing::Active,
        STANDING_PENDING => Standing::PendingVerification,
        STANDING_LOCKED_OUT => Standing::LockedOut {
            until: time_of(until),
        },
        STANDING_SUSPENDED => Standing::Suspended {
            until: (until != 0).then(|| time_of(until)),
            reason,
        },
        STANDING_BANNED => Standing::Banned { reason },
        _ => return Err(Error::corrupt("an account standing", 0)),
    })
}

/// What checking a password found, before failures are counted.
pub(crate) enum Checked {
    /// The password matched: the account, and the marks of what the check
    /// read, for an issue that must find them unchanged.
    Verified(PasswordMark),
    /// Wrong password (with the account when the identifier exists), or an
    /// unknown identifier; `key` is what its failure counts against, and
    /// `by` the identifier's own count (the same key for one that names no
    /// account). `barred`: the account's standing takes access away, and
    /// no password was checked.
    Wrong {
        account: Option<AccountId>,
        key: [u8; 16],
        by: [u8; 16],
        barred: bool,
    },
    /// Locked out, but not by this identifier's own failures: no password
    /// was checked, and the answer is that of a wrong password, counted
    /// against the identifier's own count `by` as for one nobody has.
    Quiet { by: [u8; 16] },
    /// Locked out by failures until then: no password was checked.
    Blocked(Option<SystemTime>),
}

/// A failure counter and the lock-out it may hold.
#[derive(Debug, Clone, Copy)]
struct Throttle {
    /// Failures in the window that began at `start`.
    count: u32,
    start: u64,
    /// When the lock-out ends; 0 for none.
    until: u64,
}

impl Throttle {
    /// Still meaningful at `now`: a live window or a lock-out in force.
    fn live(&self, now: u64, window: u64) -> bool {
        now.saturating_sub(self.start) < window || self.until > now
    }
}

/// The wrong second-factor codes of one account: TOTP codes and (since
/// 0.9.56) recovery codes.
#[derive(Debug, Clone, Copy)]
struct CodeThrottle {
    /// Wrong codes since the last accepted one (or the last lock-out).
    count: u32,
    /// The day [`day_count`](Self::day_count) counts, from its first wrong
    /// code.
    day_start: u64,
    day_count: u32,
    /// When the lock-out ends; 0 for none.
    until: u64,
}

impl CodeThrottle {
    /// Still meaningful at `now`: a day still counting or a lock-out in
    /// force. A count since the last accepted code is kept while its day
    /// is, so a password never resets it.
    fn live(&self, now: u64) -> bool {
        now.saturating_sub(self.day_start) < CODE_DAY_MS || self.until > now
    }
}

/// Whether `session`, last used at `seen`, is still in time at `now`: before
/// its absolute expiry and within its idle limit. The one rule `validate` and
/// `rotate` share. A last use after `now` counts as now:
/// `SessionTable::get_seen_at` moves it back.
fn in_time(session: &Session, seen: u64, now: u64) -> bool {
    now < session.expires_ms && (session.idle_ms == 0 || now - seen.min(now) < session.idle_ms)
}

/// An identifier row naming an account whose sealed record does not list
/// the identifier.
/// What [`identifier_mismatch`] names.
const IDENTIFIER_MISMATCH: &str =
    "an identifier record (it names an account that does not list it)";

fn identifier_mismatch() -> Error {
    Error::corrupt(IDENTIFIER_MISMATCH, 0)
}

/// The mark of a stored credential: whether it is still the one a check
/// read. A digest of the stored hash under its own label, never the hash.
fn credential_mark(phc: &str) -> [u8; 16] {
    let mut input = Vec::with_capacity(32 + phc.len());
    input.extend_from_slice(b"nex-db credential mark");
    input.extend_from_slice(phc.as_bytes());
    let digest = crypt_io::hash::blake3(&input);
    crypt_io::wipe(&mut input);
    let mut mark = [0u8; 16];
    mark.copy_from_slice(&digest[..16]);
    mark
}

/// The throttle key of an identifier that names no account: part of its
/// keyed digest, never the identifier.
fn throttle_key(digest: &[u8; 32]) -> [u8; 16] {
    let mut key = [0u8; 16];
    key.copy_from_slice(&digest[..16]);
    key
}

/// What a session checkpoint holds.
struct Checkpoint {
    through: Seq,
    tail: Tail,
    epochs: Vec<(AccountId, u32)>,
    slots: Vec<([u8; 32], Slot, u64)>,
    /// Lock-outs in force when it was written: key and end.
    lockouts: Vec<([u8; 16], u64)>,
}

/// Read the session checkpoint at `path`, when there is one. A damaged one
/// keeps the database closed: the log below its mark may be gone.
fn read_checkpoint(path: &Path, enc: &GenKeys) -> Result<Option<Checkpoint>> {
    let corrupt = || Error::corrupt("the session checkpoint", 0);
    let Some(bytes) = fs::read_optional(path)? else {
        return Ok(None);
    };
    let mut r = Reader::new(&bytes, "the session checkpoint", 0);
    let format = r.u16()?;
    if format > SESSIONS_FORMAT_LAST {
        return Err(Error::NewerFormat {
            what: "the session checkpoint",
            format,
        });
    }
    if !matches!(
        format,
        SESSIONS_FORMAT_1 | SESSIONS_FORMAT | SESSIONS_FORMAT_BOUND
    ) {
        return Err(corrupt());
    }
    let through = r.u64()?;
    let sealed = r.bytes32()?;
    r.finish()?;
    let plain = enc.open_file(&sessions_aad(through), sealed)?;
    let mut r = Reader::new(&plain, "the session checkpoint", 0);
    let tail = Tail::decode(&mut r)?;
    let mut epochs = Vec::new();
    for _ in 0..r.u32()? {
        epochs.push((AccountId::from_bytes(r.fixed()?), r.u32()?));
    }
    let mut slots = Vec::new();
    for _ in 0..r.u32()? {
        let digest = r.fixed::<32>()?;
        let seen;
        let slot = match r.u8()? {
            SLOT_LIVE => {
                let session = Session {
                    id: SessionId::NONE,
                    account: AccountId::from_bytes(r.fixed()?),
                    created_ms: r.u64()?,
                    expires_ms: r.u64()?,
                    epoch: r.u32()?,
                    idle_ms: r.u64()?,
                    recheck_ms: r.u64()?,
                    payload: Payload::new(r.bytes16()?).map_err(|_| corrupt())?,
                    bound: None,
                };
                seen = r.u64()?;
                let bound = if format == SESSIONS_FORMAT_BOUND {
                    match r.u8()? {
                        0 => None,
                        1 => Some(types::Bound {
                            device: r.fixed()?,
                            every_ms: r.u64()?,
                        }),
                        _ => return Err(corrupt()),
                    }
                } else {
                    None
                };
                Slot::Live(Session { bound, ..session })
            }
            SLOT_DECOY => {
                seen = 0;
                Slot::Decoy
            }
            SLOT_REVOKED => {
                seen = r.u64()?;
                Slot::Revoked(match r.u8()? {
                    REASON_REVOKED => RevokeReason::Revoked,
                    REASON_ROTATED => RevokeReason::Rotated,
                    REASON_SIGNED_OUT_EVERYWHERE => RevokeReason::SignedOutEverywhere,
                    REASON_ERASED => RevokeReason::Erased,
                    REASON_DISPLACED => RevokeReason::Displaced,
                    _ => return Err(corrupt()),
                })
            }
            _ => return Err(corrupt()),
        };
        slots.push((digest, slot, seen));
    }
    let mut lockouts = Vec::new();
    if format != SESSIONS_FORMAT_1 {
        for _ in 0..r.u32()? {
            lockouts.push((r.fixed::<16>()?, r.u64()?));
        }
    }
    r.finish()?;
    Ok(Some(Checkpoint {
        through,
        tail,
        epochs,
        slots,
        lockouts,
    }))
}

/// Associated data of the session checkpoint: binds it to its mark.
fn sessions_aad(through: Seq) -> Vec<u8> {
    let mut aad = Vec::with_capacity(SESSIONS_FILE.len() + 8);
    aad.extend_from_slice(SESSIONS_FILE.as_bytes());
    aad.extend_from_slice(&through.to_le_bytes());
    aad
}

/// Associated data of a sealed section: what binds the ciphertext to its
/// place in the log, so a section copied to another commit or engine fails to
/// open.
fn seal_aad(seq: Seq, collection: u32) -> [u8; 16] {
    let mut aad = [0u8; 16];
    aad[..8].copy_from_slice(&seq.to_le_bytes());
    aad[8..10].copy_from_slice(&EngineId::AUTH.0.to_le_bytes());
    aad[10..14].copy_from_slice(&collection.to_le_bytes());
    aad[14..].copy_from_slice(&FORMAT.to_le_bytes());
    aad
}

/// Seal `plain` into `out` as a format 2 body:
/// `key id u32 | nonce [24] | ciphertext | tag [16]`.
///
/// `plain` starts with four bytes reserved for its length; it is padded with
/// zeros to a multiple of [`PAD_BUCKET`] before encryption, so the section's
/// size says how many buckets it holds, not which operations. XChaCha20 takes
/// a random 192-bit nonce, which cannot repeat in practice under one key.
fn seal(
    key: &[u8; 32],
    id: u32,
    seq: Seq,
    collection: u32,
    plain: &mut Zeroizing<Vec<u8>>,
    out: &mut Vec<u8>,
) -> Result<()> {
    let len = u32::try_from(plain.len() - 4).map_err(|_| Error::invalid("commit", "too large"))?;
    plain[..4].copy_from_slice(&len.to_le_bytes());
    let padded = plain.len().div_ceil(PAD_BUCKET) * PAD_BUCKET;
    plain.resize(padded, 0);
    let sealed = Crypt::xchacha20_poly1305()
        .encrypt_with_aad(&key[..], plain, &seal_aad(seq, collection))
        .map_err(|e| Error::storage("sealing an auth section", e))?;
    out.extend_from_slice(&id.to_le_bytes());
    out.extend_from_slice(&sealed);
    Ok(())
}

/// The key id of a format 2 body.
fn section_key_id(seq: Seq, body: &[u8]) -> Result<u32> {
    let id = body
        .get(..4)
        .ok_or_else(|| Error::corrupt("a sealed auth section", seq))?;
    Ok(u32::from_le_bytes([id[0], id[1], id[2], id[3]]))
}

/// Open a format 2 body under the seal key its id names, and return the
/// plaintext and that key's generation. Any change to the body, or to its
/// sequence number, engine, collection, or format, fails as damage.
fn open(enc: &GenKeys, seq: Seq, section: &Section<'_>) -> Result<(Zeroizing<Vec<u8>>, u32)> {
    let corrupt = || Error::corrupt("a sealed auth section", seq);
    let id = section_key_id(seq, section.body)?;
    let key = enc.seal_for(id).map_err(|e| match e {
        Error::KeyUnavailable => e,
        _ => corrupt(),
    })?;
    Crypt::xchacha20_poly1305()
        .decrypt_with_aad(
            &key[..],
            &section.body[4..],
            &seal_aad(seq, section.collection),
        )
        .map(|plain| (Zeroizing::new(plain), id >> 8))
        .map_err(|_| corrupt())
}

/// The operations inside opened plaintext, without the padding.
fn unpad(plain: &[u8], seq: Seq) -> Result<&[u8]> {
    let mut r = Reader::new(plain, "a sealed auth section", seq);
    let len =
        usize::try_from(r.u32()?).map_err(|_| Error::corrupt("a sealed auth section", seq))?;
    let ops = r.take(len)?;
    if r.take(plain.len() - 4 - len)?.iter().any(|&b| b != 0) {
        return Err(Error::corrupt("a sealed auth section", seq));
    }
    Ok(ops)
}

/// What [`AuthTx::reapply`] answers for one section: the accounts whose
/// change could not be read so far (each with its last commit, and whether
/// it is there at the restore point), and the accounts that section first
/// removed a second factor of.
pub(crate) type Reapplied = (Vec<(AccountId, Seq, bool)>, Vec<AccountId>);

/// Auth operations inside a [`Transaction`](crate::Transaction).
///
/// Returned by [`Transaction::auth`](crate::Transaction::auth). Nothing is
/// written until the transaction commits; if the closure returns an error,
/// nothing is written at all.
pub struct AuthTx<'t, 'db> {
    pub(crate) part: &'t mut AuthPart<'db>,
    /// The transaction's security events, raised once it commits.
    pub(crate) security: &'t mut Vec<SecurityEvent>,
}

impl fmt::Debug for AuthTx<'_, '_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match &*self.part {
            AuthPart::Local(staged) => f
                .debug_struct("AuthTx")
                .field("operations", &staged.ops.len())
                .finish(),
            #[cfg(feature = "split-auth")]
            AuthPart::Remote(_) => f.debug_struct("AuthTx").finish_non_exhaustive(),
        }
    }
}

/// One transaction's work in one realm: staged here, or, in split mode,
/// staged in the auth process.
// Held inline, as the embedded part always was: no allocation per
// transaction for the common case.
#[allow(clippy::large_enum_variant)]
pub(crate) enum AuthPart<'db> {
    Local(AuthStaged<'db>),
    #[cfg(feature = "split-auth")]
    Remote(split::RemoteStaged<'db>),
}

impl<'db> AuthPart<'db> {
    /// [`Error::Sealed`] while a restore's pass holds the realm, for any
    /// caller but the pass.
    pub(crate) fn serving(&self) -> Result<()> {
        match self {
            AuthPart::Local(staged) => staged.engine.serving(),
            #[cfg(feature = "split-auth")]
            AuthPart::Remote(remote) => remote.serving(),
        }
    }

    /// A new part for the realm `engine` holds.
    pub(crate) fn new(engine: AuthRef<'db>, serializable: bool) -> Self {
        match engine {
            AuthRef::Local(engine) => {
                AuthPart::Local(AuthStaged::new(engine).serializable(serializable))
            }
            #[cfg(feature = "split-auth")]
            AuthRef::Remote(remote) => {
                AuthPart::Remote(split::RemoteStaged::new(remote, serializable))
            }
        }
    }

    /// The realm.
    pub(crate) fn collection(&self) -> u32 {
        match self {
            AuthPart::Local(staged) => staged.engine.collection,
            #[cfg(feature = "split-auth")]
            AuthPart::Remote(remote) => remote.collection(),
        }
    }

    /// The work, for the core.
    pub(crate) fn staged(&self) -> &dyn Staged {
        match self {
            AuthPart::Local(staged) => staged,
            #[cfg(feature = "split-auth")]
            AuthPart::Remote(remote) => remote,
        }
    }
}

/// The operations of [`AuthTx`] on work staged in this process: the auth
/// engine's own code, run here in embedded mode and in the auth process in
/// split mode.
pub(crate) struct LocalTx<'t, 'e> {
    pub(crate) staged: &'t mut AuthStaged<'e>,
}

impl<'db> AuthTx<'_, 'db> {
    /// The staged part, or [`Error::Sealed`] while a restore's pass holds
    /// the realm (for any caller but the pass).
    fn part(&mut self) -> Result<&mut AuthPart<'db>> {
        self.part.serving()?;
        Ok(&mut *self.part)
    }

    /// Create an account for `identifier` (an email address or a user name)
    /// with a password hashed by [`Auth::hash_password`].
    ///
    /// The identifier is trimmed and lower-cased; it is stored only as a
    /// keyed digest, so it cannot be read back or listed.
    ///
    /// ```no_run
    /// # fn main() -> nex_db::Result<()> {
    /// let db = nex_db::open("data/site")?;
    /// let password = db.auth().hash_password("correct horse battery staple")?;
    /// let account = db.commit(|tx| tx.auth().create_account("ann@example.com", &password))?;
    /// # let _ = account;
    /// # Ok(())
    /// # }
    /// ```
    ///
    /// # Errors
    ///
    /// - [`Error::AlreadyExists`] (`what = "identifier"`) when an account
    ///   already uses the identifier.
    /// - [`Error::Invalid`] when the identifier is empty, longer than 320
    ///   bytes, or holds a control character.
    pub fn create_account(
        &mut self,
        identifier: &str,
        password: &HashedPassword,
    ) -> Result<AccountId> {
        match self.part()? {
            AuthPart::Local(staged) => LocalTx { staged }.create_account(identifier, password),
            #[cfg(feature = "split-auth")]
            AuthPart::Remote(remote) => remote.create_account(identifier, password),
        }
    }

    /// Issue a session for `account` and return its token. The token is
    /// returned once; nex-db keeps only its digest.
    ///
    /// # Errors
    ///
    /// - [`Error::Invalid`] when the account does not exist, when its
    ///   standing does not let it sign in now (locked out, suspended, or
    ///   banned; `reason = "may not sign in"`), or when the spec binds the
    ///   session to a device the account does not have
    ///   (`reason = "no such device"`).
    /// - [`Error::Busy`] when the session table is full.
    pub fn issue_session(&mut self, account: AccountId, spec: SessionSpec) -> Result<Token> {
        match self.part()? {
            AuthPart::Local(staged) => LocalTx { staged }.issue_session(account, spec),
            #[cfg(feature = "split-auth")]
            AuthPart::Remote(remote) => remote.issue_session(account, spec),
        }
    }

    /// As [`issue_session`](Self::issue_session), and also return the
    /// session's id: the one [`Auth::sessions`](crate::Auth::sessions)
    /// lists and [`revoke_session`](Self::revoke_session) takes. With it the
    /// application can store a record of the session (under its id) in the
    /// same commit that issues it. The id cannot be turned into the token.
    ///
    /// # Errors
    ///
    /// As [`issue_session`](Self::issue_session), and [`Error::Sealed`]
    /// when the database is sealed.
    pub fn issue_session_with_id(
        &mut self,
        account: AccountId,
        spec: SessionSpec,
    ) -> Result<(Token, SessionId)> {
        match self.part()? {
            AuthPart::Local(staged) => LocalTx { staged }.issue_session_with_id(account, spec),
            #[cfg(feature = "split-auth")]
            AuthPart::Remote(remote) => remote.issue_session_with_id(account, spec),
        }
    }

    /// As [`issue_session`](Self::issue_session), for a password checked
    /// with [`Auth::verify_password_marked`](crate::Auth::verify_password_marked):
    /// a session only while the account's credential and its epoch are
    /// those the check read. `None` when either changed since (the
    /// password was set again, or the account was signed out everywhere,
    /// banned, or erased): treat it as a failed sign-in. For an account
    /// with a second factor, call it only once the code checked.
    ///
    /// # Errors
    ///
    /// As [`issue_session`](Self::issue_session).
    pub fn issue_session_marked(
        &mut self,
        mark: &PasswordMark,
        spec: SessionSpec,
    ) -> Result<Option<Token>> {
        match self.part()? {
            AuthPart::Local(staged) => LocalTx { staged }.issue_session_marked(mark, spec),
            #[cfg(feature = "split-auth")]
            AuthPart::Remote(remote) => remote.issue_session_marked(mark, spec),
        }
    }

    /// Stage a second-factor challenge for the account of `mark`, a
    /// single-use token only `verify_totp` redeems, only while `mark` still
    /// stands: `None` when it does not.
    pub(crate) fn stage_challenge_marked(&mut self, mark: &PasswordMark) -> Result<Option<Token>> {
        match self.part()? {
            AuthPart::Local(staged) => LocalTx { staged }.stage_challenge_marked(mark),
            #[cfg(feature = "split-auth")]
            AuthPart::Remote(remote) => remote.stage_challenge_marked(mark),
        }
    }

    /// Mark a re-key in this realm's log. See [`Database::rekey`](crate::Database::rekey).
    pub(crate) fn mark_rekeyed(&mut self) -> Result<()> {
        match self.part()? {
            AuthPart::Local(staged) => LocalTx { staged }.mark_rekeyed(),
            #[cfg(feature = "split-auth")]
            AuthPart::Remote(remote) => remote.mark_rekeyed(),
        }
    }

    /// Plant a decoy: a token that looks like a session token and names no
    /// session. Put it where only an attacker would find and use it (a
    /// honeypot page, a fake backup, a planted cookie). Presenting it is
    /// answered [`Validation::Unknown`], as for any token never issued, and
    /// raises [`SecurityEvent::DecoyPresented`](crate::SecurityEvent::DecoyPresented)
    /// on the observer, on the thread that presented it (to `validate`, and
    /// to `revoke`, `rotate`, or `redeem` on [`Auth`]). A decoy is never
    /// reclaimed; [`retire_decoy`](Self::retire_decoy) removes it, after
    /// which it reads as any token never issued.
    ///
    /// # Errors
    ///
    /// [`Error::Busy`] when the session table is full.
    pub fn plant_decoy(&mut self) -> Result<Token> {
        match self.part()? {
            AuthPart::Local(staged) => LocalTx { staged }.plant_decoy(),
            #[cfg(feature = "split-auth")]
            AuthPart::Remote(remote) => remote.plant_decoy(),
        }
    }

    /// Issue a token for `account` that works once, for `purpose`, for
    /// `ttl` (at most 30 days): email verification, a password reset, a
    /// sign-in link, a preview. It is not a session: it never validates.
    ///
    /// # Errors
    ///
    /// - [`Error::Invalid`] when the account does not exist or `ttl` is
    ///   longer than 30 days.
    /// - [`Error::Busy`] when the session table is full.
    pub fn single_use_token(
        &mut self,
        purpose: Purpose,
        account: AccountId,
        ttl: Duration,
    ) -> Result<Token> {
        match self.part()? {
            AuthPart::Local(staged) => LocalTx { staged }.single_use_token(purpose, account, ttl),
            #[cfg(feature = "split-auth")]
            AuthPart::Remote(remote) => remote.single_use_token(purpose, account, ttl),
        }
    }

    pub(crate) fn stage_single_use(
        &mut self,
        purpose: Purpose,
        account: AccountId,
        ttl: Duration,
    ) -> Result<Token> {
        match self.part()? {
            AuthPart::Local(staged) => LocalTx { staged }.stage_single_use(purpose, account, ttl),
            #[cfg(feature = "split-auth")]
            AuthPart::Remote(remote) => remote.stage_single_use(purpose, account, ttl),
        }
    }

    /// Redeem a single-use token for `purpose`: its account, once. A token
    /// redeemed before, expired, issued for another purpose, or unknown
    /// gives `None`.
    ///
    /// # Errors
    ///
    /// Only storage errors; a malformed token gives `Ok(None)`.
    pub fn redeem(
        &mut self,
        token: impl AsRef<str>,
        purpose: Purpose,
    ) -> Result<Option<AccountId>> {
        match self.part()? {
            AuthPart::Local(staged) => LocalTx { staged }.redeem(token.as_ref(), purpose),
            #[cfg(feature = "split-auth")]
            AuthPart::Remote(remote) => remote.redeem(token.as_ref(), purpose),
        }
    }

    /// Sign `account` out everywhere: every session issued before this
    /// commit ends, at once and on every reader, as
    /// `Revoked { reason: SignedOutEverywhere }`. Returns how many sessions
    /// were live. A session issued later in the same transaction stays valid.
    ///
    /// Commits ahead of ordinary commits.
    ///
    /// # Errors
    ///
    /// [`Error::Invalid`] when the account does not exist.
    pub fn revoke_all(&mut self, account: AccountId) -> Result<u32> {
        match self.part()? {
            AuthPart::Local(staged) => LocalTx { staged }.revoke_all(account),
            #[cfg(feature = "split-auth")]
            AuthPart::Remote(remote) => remote.revoke_all(account),
        }
    }

    /// Replace the session `token` names with a new one for the same
    /// account and the same expiry; the old token becomes
    /// `Revoked { reason: Rotated }`. Use it after a sign-in step-up or a
    /// privilege change, so a token seen before cannot be replayed. A
    /// session bound to a device stays bound to it, and a proof of the
    /// device's key that holds carries over.
    ///
    /// Since 0.9.35 a session keeps the two tokens it replaced last, for a
    /// day at most, and since 0.9.55 every other token it replaced in the
    /// last hour, up to 64 (a sixty-fifth rotation within the hour fails
    /// with [`Error::Busy`]). Since 0.9.58 a session bound to a device
    /// keeps those past the last two for an hour after their rotation, or
    /// as long as a proof of it holds if that is longer (at most 64; past
    /// that the oldest goes), and
    /// a session that ends keeps only the two it replaced last. An older
    /// replaced token reads as `Unknown`. A kept one presented after its
    /// successor was used (more than a minute after its rotation, or any
    /// one before the last) revokes the session: see [`Auth::validate`].
    ///
    /// A bound session is rotated only while a proof of its device holds,
    /// and the proof carries over to the new token. Rotate a bound session
    /// right after a proof: rotated at other times, a copy of its token
    /// taken while that proof holds can be rotated as well, and such a
    /// copy presented after that time, once that proof has ended, is no
    /// longer found. If the application changes a session kind's proof
    /// time between opens, a token already replaced keeps the longer of the
    /// time it was replaced under and the time when it passes the last two.
    ///
    /// A session not bound to a device: a stolen copy of its token is
    /// noticed only if its owner comes back within about an hour of the
    /// thief's last burst of rotations. After a few quick rotations and one
    /// more an hour later, the owner's token reads as `Unknown`, with no
    /// event, and the session stays with whoever holds the newest token. Bind
    /// sessions to a device key where that matters. Without one, a shorter
    /// idle limit ([`SessionSpec::idle`]) and lifetime bound how long a stolen
    /// session can be used.
    ///
    /// # Errors
    ///
    /// [`Error::Invalid`] when the token names no valid session.
    pub fn rotate(&mut self, token: impl AsRef<str>) -> Result<Token> {
        match self.part()? {
            AuthPart::Local(staged) => LocalTx { staged }.rotate(token.as_ref()),
            #[cfg(feature = "split-auth")]
            AuthPart::Remote(remote) => remote.rotate(token.as_ref()),
        }
    }

    /// For a token a rotation replaced and that was presented again: revoke
    /// the session it was rotated into, unless it was presented within the
    /// grace after its rotation. Returns the account when a session was
    /// revoked.
    pub(crate) fn revoke_reused(&mut self, token: &str) -> Result<Option<AccountId>> {
        match self.part()? {
            AuthPart::Local(staged) => LocalTx { staged }.revoke_reused(token),
            #[cfg(feature = "split-auth")]
            AuthPart::Remote(remote) => remote.revoke_reused(token),
        }
    }

    /// Set the account's standing. A standing that takes access away
    /// (`LockedOut`, `Suspended`, `Banned`) also ends every session of the
    /// account, in this commit, ahead of ordinary commits. `by` is the
    /// administrator who set it, or `None` for an automatic change.
    ///
    /// An account created earlier in this transaction is created with the
    /// standing (0.9.53): it lands with it or not at all, and sessions
    /// issued for it earlier in the transaction are dropped when the
    /// standing takes access away.
    ///
    /// # Errors
    ///
    /// [`Error::Invalid`] when the account does not exist.
    pub fn set_standing(
        &mut self,
        account: AccountId,
        standing: Standing,
        by: Option<AccountId>,
    ) -> Result<()> {
        match self.part()? {
            AuthPart::Local(staged) => LocalTx { staged }.set_standing(account, standing, by),
            #[cfg(feature = "split-auth")]
            AuthPart::Remote(remote) => remote.set_standing(account, standing, by),
        }
    }

    /// Erase `account`: its record and password hash, identifiers, second
    /// factors, recovery codes, passkeys, and API keys are removed, and the
    /// key that sealed its private records is destroyed, so no copy of them
    /// (in the commit log, a store file, or a restored backup) can be read
    /// again. Its sessions end at
    /// once as `Revoked { reason: Erased }`. Its identifiers are free for a
    /// new account. Content that refers to the account is the
    /// application's to remove.
    ///
    /// Commits ahead of ordinary commits.
    ///
    /// # Errors
    ///
    /// [`Error::Invalid`] when the account does not exist, or was created in
    /// this same transaction.
    pub fn erase_account(&mut self, account: AccountId) -> Result<()> {
        match self.part()? {
            AuthPart::Local(staged) => LocalTx { staged }.erase_account(account),
            #[cfg(feature = "split-auth")]
            AuthPart::Remote(remote) => remote.erase_account(account),
        }
    }

    /// Stage again what the auth section of commit `seq`, made after a
    /// restore point, took away: ended sessions, sign-outs everywhere,
    /// erasures, removed identifiers, revoked API keys, removed devices,
    /// passkeys and TOTP secrets, used or replaced recovery codes,
    /// and from a replaced account record its password and a standing that
    /// blocks. Everything else in it is left out.
    ///
    /// Answers the accounts with a change in these commits so far that
    /// could not be read (their data key slot in the backup's copy is
    /// damaged or missing) and that no erasure later in them has removed,
    /// each with the last commit that holds such a change. The caller
    /// refuses the open while any is left once every commit is staged
    /// ([`Error::RestoreRefused`]). Also answers the accounts these commits
    /// so far removed a TOTP secret or passkey of again and that no erasure
    /// later in them has removed, for
    /// [`SecurityEvent::RestoreRemovedSecondFactor`].
    pub(crate) fn reapply(&mut self, seq: Seq, section: &Section<'_>) -> Result<Reapplied> {
        // The pass itself: never held by the gate it holds others at.
        match &mut *self.part {
            AuthPart::Local(staged) => LocalTx { staged }.reapply(seq, section),
            #[cfg(feature = "split-auth")]
            AuthPart::Remote(remote) => remote.reapply(seq, section),
        }
    }

    /// Replace the account's password. Every session the account has ends,
    /// in this commit; a session issued later in the same transaction
    /// stays.
    ///
    /// # Errors
    ///
    /// [`Error::Invalid`] when the account does not exist, or was created in
    /// this same transaction.
    pub fn set_password(&mut self, account: AccountId, password: &HashedPassword) -> Result<()> {
        match self.part()? {
            AuthPart::Local(staged) => LocalTx { staged }.set_password(account, password),
            #[cfg(feature = "split-auth")]
            AuthPart::Remote(remote) => remote.set_password(account, password),
        }
    }

    /// Let the account also sign in with `identifier` (a second email
    /// address, a username). An account has at most five identifiers.
    ///
    /// # Errors
    ///
    /// - [`Error::AlreadyExists`] (`what = "identifier"`) when an account
    ///   already uses the identifier.
    /// - [`Error::Invalid`] when the identifier is not valid (as for
    ///   [`create_account`](Self::create_account)), the account has five,
    ///   or the account does not exist or was created in this transaction.
    pub fn add_identifier(&mut self, account: AccountId, identifier: &str) -> Result<()> {
        match self.part()? {
            AuthPart::Local(staged) => LocalTx { staged }.add_identifier(account, identifier),
            #[cfg(feature = "split-auth")]
            AuthPart::Remote(remote) => remote.add_identifier(account, identifier),
        }
    }

    /// Stop the account signing in with `identifier`. Returns `false` when
    /// the identifier is not one of the account's.
    ///
    /// # Errors
    ///
    /// [`Error::Invalid`] when it is the account's only identifier (an
    /// account keeps at least one), or the account does not exist or was
    /// created in this transaction.
    pub fn remove_identifier(&mut self, account: AccountId, identifier: &str) -> Result<bool> {
        match self.part()? {
            AuthPart::Local(staged) => LocalTx { staged }.remove_identifier(account, identifier),
            #[cfg(feature = "split-auth")]
            AuthPart::Remote(remote) => remote.remove_identifier(account, identifier),
        }
    }

    /// Link an external identity to the account: the `sub` claim
    /// (`subject`) an OpenID Connect or OAuth `provider` vouched for, after
    /// the application checked the provider's token. Later,
    /// [`find_external`](Auth::find_external) with the same two names the
    /// account, for a sign-in with no password.
    ///
    /// `provider` is the application's own name for the provider (`google`,
    /// or the issuer URL), 1 to 64 printable ASCII bytes; `subject` is 1 to
    /// 255 bytes. Both are compared exactly, and stored only as a keyed
    /// digest, like an identifier: nothing lists an account's external
    /// identities. They count toward the account's five identifiers. An
    /// identity names one account: linking it again is refused, never
    /// moved; to move it, unlink it first. An email address the provider
    /// reports is no part of an identity and finds nothing here. Raises
    /// [`SecurityEvent::ExternalLinked`] once the commit lands.
    ///
    /// # Errors
    ///
    /// - [`Error::AlreadyExists`] (`what = "external identity"`) when an
    ///   account already has the identity.
    /// - [`Error::Invalid`] when a name breaks its rule, the account has
    ///   five identifiers, or the account does not exist or was created in
    ///   this transaction.
    pub fn link_external(
        &mut self,
        account: AccountId,
        provider: &str,
        subject: &str,
    ) -> Result<()> {
        match self.part()? {
            AuthPart::Local(staged) => LocalTx { staged }.link_external(account, provider, subject),
            #[cfg(feature = "split-auth")]
            AuthPart::Remote(remote) => remote.link_external(account, provider, subject),
        }?;
        self.security
            .push(SecurityEvent::ExternalLinked { account });
        Ok(())
    }

    /// Unlink an external identity from the account. Returns `false` when
    /// it is not linked to the account (or a name breaks its rule). Raises
    /// [`SecurityEvent::ExternalUnlinked`] once the commit lands, when it
    /// was linked.
    ///
    /// There is no way to unlink the last identifier: an account record
    /// always holds one. To end an account, erase it.
    ///
    /// # Errors
    ///
    /// [`Error::Invalid`] when it is the account's last identifier (an
    /// account keeps at least one, an external identity included), or the
    /// account does not exist or was created in this transaction.
    pub fn unlink_external(
        &mut self,
        account: AccountId,
        provider: &str,
        subject: &str,
    ) -> Result<bool> {
        let unlinked = match self.part()? {
            AuthPart::Local(staged) => {
                LocalTx { staged }.unlink_external(account, provider, subject)
            }
            #[cfg(feature = "split-auth")]
            AuthPart::Remote(remote) => remote.unlink_external(account, provider, subject),
        }?;
        if unlinked {
            self.security
                .push(SecurityEvent::ExternalUnlinked { account });
        }
        Ok(unlinked)
    }

    /// Define a role in the realm and return its id. Roles are never
    /// removed, so an id stays valid.
    ///
    /// # Errors
    ///
    /// - [`Error::AlreadyExists`] (`what = "role"`) when a role has the name.
    /// - [`Error::Invalid`] when a name is empty or longer than 64 bytes,
    ///   the role grants more than 64 permissions or inherits more than 64
    ///   roles, inherits one that is not defined, or the realm has 256.
    pub fn define_role(&mut self, role: Role) -> Result<RoleId> {
        match self.part()? {
            AuthPart::Local(staged) => LocalTx { staged }.define_role(role),
            #[cfg(feature = "split-auth")]
            AuthPart::Remote(remote) => remote.define_role(role),
        }
    }

    /// Replace the account's roles with `roles` (at most 16; repeats count
    /// once).
    ///
    /// An account created earlier in this transaction is created with the
    /// roles (0.9.53), so a sign-up commits as one unit:
    ///
    /// ```no_run
    /// # fn main() -> nex_db::Result<()> {
    /// use nex_db::Standing;
    /// let db = nex_db::open("data/site")?;
    /// # let member = nex_db::RoleId::from_u32(1);
    /// let password = db.auth().hash_password("correct horse battery staple")?;
    /// let account = db.commit(|tx| {
    ///     let account = tx.auth().create_account("ann@example.com", &password)?;
    ///     tx.auth().assign_roles(account, &[member])?;
    ///     tx.auth().set_standing(account, Standing::PendingVerification, None)?;
    ///     Ok(account)
    /// })?;
    /// # let _ = account;
    /// # Ok(())
    /// # }
    /// ```
    ///
    /// # Errors
    ///
    /// [`Error::Invalid`] when a role is not defined, there are more than
    /// 16, or the account does not exist.
    pub fn assign_roles(&mut self, account: AccountId, roles: &[RoleId]) -> Result<()> {
        match self.part()? {
            AuthPart::Local(staged) => LocalTx { staged }.assign_roles(account, roles),
            #[cfg(feature = "split-auth")]
            AuthPart::Remote(remote) => remote.assign_roles(account, roles),
        }
    }

    /// Start TOTP for `account`: a new secret. Codes are not asked for at
    /// sign-in until the account confirms one with
    /// [`confirm_totp`](Self::confirm_totp); calling this again before then
    /// replaces the unconfirmed secret. Once TOTP is on, it is refused: to
    /// move to a new secret, turn TOTP off first with
    /// [`remove_totp`](Self::remove_totp) (after checking a code of the
    /// current secret, or as an administrator's reset), then add again.
    ///
    /// # Errors
    ///
    /// [`Error::Invalid`] when the account does not exist, or (`field =
    /// "totp"`, `reason = "already on"`) when TOTP is on.
    #[cfg(feature = "totp")]
    #[cfg_attr(docsrs, doc(cfg(feature = "totp")))]
    pub fn add_totp(&mut self, account: AccountId) -> Result<totp::TotpEnrollment> {
        match self.part()? {
            AuthPart::Local(staged) => LocalTx { staged }.add_totp(account),
            #[cfg(feature = "split-auth")]
            AuthPart::Remote(remote) => remote.add_totp(account),
        }
    }

    /// Confirm `account`'s new TOTP secret with a code from the app: `true`
    /// turns TOTP on, so sign-ins ask for its codes from then on. `false`
    /// for a wrong code, and when TOTP is on already.
    ///
    /// # Errors
    ///
    /// Only storage errors.
    #[cfg(feature = "totp")]
    #[cfg_attr(docsrs, doc(cfg(feature = "totp")))]
    pub fn confirm_totp(&mut self, account: AccountId, code: &str) -> Result<bool> {
        match self.part()? {
            AuthPart::Local(staged) => LocalTx { staged }.confirm_totp(account, code),
            #[cfg(feature = "split-auth")]
            AuthPart::Remote(remote) => remote.confirm_totp(account, code),
        }
    }

    /// Check a TOTP code of `account`, which must have TOTP on: `true` once
    /// per code. For an application that checks the password with
    /// [`verify_password`](Auth::verify_password) and issues sessions
    /// itself; [`Auth::verify_totp`] does both for a sign-in.
    ///
    /// # Errors
    ///
    /// Only storage errors.
    #[cfg(feature = "totp")]
    #[cfg_attr(docsrs, doc(cfg(feature = "totp")))]
    pub fn check_totp(&mut self, account: AccountId, code: &str) -> Result<bool> {
        match self.part()? {
            AuthPart::Local(staged) => LocalTx { staged }.check_totp(account, code),
            #[cfg(feature = "split-auth")]
            AuthPart::Remote(remote) => remote.check_totp(account, code),
        }
    }

    /// Turn TOTP off for `account`; `false` when it had none.
    ///
    /// # Errors
    ///
    /// Only storage errors.
    #[cfg(feature = "totp")]
    #[cfg_attr(docsrs, doc(cfg(feature = "totp")))]
    pub fn remove_totp(&mut self, account: AccountId) -> Result<bool> {
        match self.part()? {
            AuthPart::Local(staged) => LocalTx { staged }.remove_totp(account),
            #[cfg(feature = "split-auth")]
            AuthPart::Remote(remote) => remote.remove_totp(account),
        }
    }

    /// Make a challenge to register a passkey for `account`: give it to
    /// `navigator.credentials.create` (with the account's id as the user
    /// id, so the passkey can sign in without an identifier), then pass
    /// what it returns to [`add_passkey`](Self::add_passkey).
    ///
    /// # Errors
    ///
    /// [`Error::Invalid`] when the account does not exist; [`Error::Busy`]
    /// when the session table is full.
    #[cfg(feature = "passkey")]
    #[cfg_attr(docsrs, doc(cfg(feature = "passkey")))]
    pub fn passkey_registration(
        &mut self,
        account: AccountId,
    ) -> Result<passkey::PasskeyChallenge> {
        match self.part()? {
            AuthPart::Local(staged) => LocalTx { staged }.passkey_registration(account),
            #[cfg(feature = "split-auth")]
            AuthPart::Remote(remote) => remote.passkey_registration(account),
        }
    }

    /// Make a challenge to sign in with a passkey: give it to
    /// `navigator.credentials.get`, then pass what it returns to
    /// [`Auth::verify_passkey`]. It works once, within five minutes, and
    /// stages nothing: a challenge is not stored, so asking for many fills
    /// nothing.
    ///
    /// # Errors
    ///
    /// [`Error::Sealed`] while the database is sealed.
    #[cfg(feature = "passkey")]
    #[cfg_attr(docsrs, doc(cfg(feature = "passkey")))]
    pub fn passkey_sign_in(&mut self) -> Result<passkey::PasskeyChallenge> {
        match self.part()? {
            AuthPart::Local(staged) => LocalTx { staged }.passkey_sign_in(),
            #[cfg(feature = "split-auth")]
            AuthPart::Remote(remote) => remote.passkey_sign_in(),
        }
    }

    /// Register a passkey for `account` from what
    /// `navigator.credentials.create` returned for a
    /// [`passkey_registration`](Self::passkey_registration) challenge.
    /// Checks the client data (type, challenge, origin), the RP ID, the
    /// user's presence (and verification, when `rp` requires it), and that
    /// the key is one crypt-io checks (`ES256`, `EdDSA`, `RS256`).
    /// Attestation is not checked: the passkey is trusted as the account's
    /// because the account asked for it.
    ///
    /// # Errors
    ///
    /// - [`Error::Invalid`] when any check fails or the challenge is
    ///   unknown, used, expired, or another account's.
    /// - [`Error::AlreadyExists`] (`what = "passkey"`) when the credential
    ///   is registered already.
    #[cfg(feature = "passkey")]
    #[cfg_attr(docsrs, doc(cfg(feature = "passkey")))]
    pub fn add_passkey(
        &mut self,
        account: AccountId,
        rp: &passkey::RelyingParty,
        registration: &passkey::PasskeyRegistration<'_>,
    ) -> Result<passkey::PasskeyId> {
        match self.part()? {
            AuthPart::Local(staged) => LocalTx { staged }.add_passkey(account, rp, registration),
            #[cfg(feature = "split-auth")]
            AuthPart::Remote(remote) => remote.add_passkey(account, rp, registration),
        }
    }

    /// Remove the passkey of `account` with `id`; `false` when it has no
    /// such passkey.
    ///
    /// # Errors
    ///
    /// Only storage errors.
    #[cfg(feature = "passkey")]
    #[cfg_attr(docsrs, doc(cfg(feature = "passkey")))]
    pub fn remove_passkey(&mut self, account: AccountId, id: passkey::PasskeyId) -> Result<bool> {
        match self.part()? {
            AuthPart::Local(staged) => LocalTx { staged }.remove_passkey(account, id),
            #[cfg(feature = "split-auth")]
            AuthPart::Remote(remote) => remote.remove_passkey(account, id),
        }
    }

    /// Bind a device's public key to `account` (feature `device`), and
    /// return the device's new id, for [`SessionSpec::device`]. The device
    /// keeps the private key, unexportable where it can (WebCrypto with
    /// `extractable: false`).
    ///
    /// # Errors
    ///
    /// [`Error::Invalid`] when the account does not exist, or already has
    /// 32 devices.
    #[cfg(feature = "device")]
    #[cfg_attr(docsrs, doc(cfg(feature = "device")))]
    pub fn bind_device(
        &mut self,
        account: AccountId,
        key: &device::DeviceKey,
    ) -> Result<device::DeviceId> {
        match self.part()? {
            AuthPart::Local(staged) => LocalTx { staged }.bind_device(account, key),
            #[cfg(feature = "split-auth")]
            AuthPart::Remote(remote) => remote.bind_device(account, key),
        }
    }

    /// Remove the device of `account` with `id` (feature `device`), and
    /// revoke every live session of the account bound to it, in the same
    /// commit (`Revoked { reason: Revoked }`). `false` when the account has
    /// no such device.
    ///
    /// # Errors
    ///
    /// Only storage errors.
    #[cfg(feature = "device")]
    #[cfg_attr(docsrs, doc(cfg(feature = "device")))]
    pub fn remove_device(&mut self, account: AccountId, id: device::DeviceId) -> Result<bool> {
        match self.part()? {
            AuthPart::Local(staged) => LocalTx { staged }.remove_device(account, id.0),
            #[cfg(feature = "split-auth")]
            AuthPart::Remote(remote) => remote.remove_device(account, id),
        }
    }

    /// Check a passkey assertion and, when it holds, redeem its challenge,
    /// record the use, and issue a session. `Ok(None)` when it does not
    /// hold; `Err` only for storage. A blocked account gives its block.
    #[cfg(feature = "passkey")]
    pub(crate) fn complete_passkey(
        &mut self,
        rp: &passkey::RelyingParty,
        assertion: &passkey::PasskeyAssertion<'_>,
        spec: SessionSpec,
    ) -> Result<Option<PasskeyOutcome>> {
        match self.part()? {
            AuthPart::Local(staged) => LocalTx { staged }.complete_passkey(rp, assertion, spec),
            #[cfg(feature = "split-auth")]
            AuthPart::Remote(remote) => remote.complete_passkey(rp, assertion, spec),
        }
    }

    /// Complete a sign-in that answered [`SignIn::NeedsSecondFactor`]:
    /// redeem `challenge` and issue a session, when `code` is a fresh TOTP
    /// code of its account. `None` when the challenge is unknown, used, or
    /// expired; `Some(false)` for a wrong code (the challenge stays).
    #[cfg(feature = "totp")]
    pub(crate) fn complete_second_factor(
        &mut self,
        challenge: &str,
        code: &str,
        spec: SessionSpec,
    ) -> Result<Option<(AccountId, Option<Token>)>> {
        match self.part()? {
            AuthPart::Local(staged) => {
                LocalTx { staged }.complete_second_factor(challenge, code, spec)
            }
            #[cfg(feature = "split-auth")]
            AuthPart::Remote(remote) => remote.complete_second_factor(challenge, code, spec),
        }
    }

    /// Make ten new recovery codes for `account`, replacing any it had:
    /// one-time codes the account holder keeps on paper, for when other
    /// ways to sign in are lost. They are shown here only; nex-db keeps
    /// keyed digests of them.
    ///
    /// # Errors
    ///
    /// [`Error::Invalid`] when the account does not exist.
    pub fn new_recovery_codes(&mut self, account: AccountId) -> Result<recovery::RecoveryCodes> {
        match self.part()? {
            AuthPart::Local(staged) => LocalTx { staged }.new_recovery_codes(account),
            #[cfg(feature = "split-auth")]
            AuthPart::Remote(remote) => remote.new_recovery_codes(account),
        }
    }

    /// Use one of `account`'s recovery codes: `true`, once, for a code it
    /// holds (typed with or without its dash, in either case); `false`
    /// otherwise. Two uses of one code at once give `true` to one. Sign the
    /// account in, or let it set a new password, only on `true`.
    ///
    /// Since 0.9.56 a refused code counts as a wrong second-factor code (the
    /// count TOTP codes share): enough of them lock the account's codes out
    /// for the realm's lock-out time, and then every code is refused
    /// unchecked. A new password ends that lock-out and keeps the day's
    /// count: 30 wrong codes a day, and one more for each reset after
    /// them. Ask for the account's password before taking a code, so a
    /// reset by email alone buys no guesses. Each refusal raises
    /// [`SecurityEvent::RecoveryCodeFailed`] once the commit lands.
    ///
    /// # Errors
    ///
    /// Only storage errors.
    pub fn use_recovery_code(&mut self, account: AccountId, code: &str) -> Result<bool> {
        let used = match self.part()? {
            AuthPart::Local(staged) => LocalTx { staged }.use_recovery_code(account, code),
            #[cfg(feature = "split-auth")]
            AuthPart::Remote(remote) => remote.use_recovery_code(account, code),
        }?;
        if !used {
            self.security
                .push(SecurityEvent::RecoveryCodeFailed { account });
        }
        Ok(used)
    }

    /// Make an API key for `account`: a credential for a program, with
    /// `scopes` (at most 32, each 1 to 64 bytes without spaces; nex-db
    /// stores them and returns them on each check, the application decides
    /// what they allow) and an optional `expiry`. The key's text is in the
    /// result only: show it once.
    ///
    /// # Errors
    ///
    /// [`Error::Invalid`] when the account does not exist, a scope breaks
    /// its rule, or `expiry` has passed.
    pub fn create_api_key(
        &mut self,
        account: AccountId,
        scopes: &[&str],
        expiry: Option<SystemTime>,
    ) -> Result<keys::ApiKey> {
        match self.part()? {
            AuthPart::Local(staged) => LocalTx { staged }.create_api_key(account, scopes, expiry),
            #[cfg(feature = "split-auth")]
            AuthPart::Remote(remote) => remote.create_api_key(account, scopes, expiry),
        }
    }

    /// Revoke the API key with `id`: it answers
    /// [`ApiKeyCheck::Revoked`](keys::ApiKeyCheck::Revoked) from now on.
    /// `false` when there is no such key or it was revoked before.
    ///
    /// # Errors
    ///
    /// Only storage errors.
    pub fn revoke_api_key(&mut self, id: keys::ApiKeyId) -> Result<bool> {
        match self.part()? {
            AuthPart::Local(staged) => LocalTx { staged }.revoke_api_key(id),
            #[cfg(feature = "split-auth")]
            AuthPart::Remote(remote) => remote.revoke_api_key(id),
        }
    }

    /// End the session of `account` with id `id` (from
    /// [`Auth::sessions`]): "sign out that device". `false` when the
    /// account has no such live session.
    ///
    /// # Errors
    ///
    /// Only storage errors.
    pub fn revoke_session(&mut self, account: AccountId, id: types::SessionId) -> Result<bool> {
        match self.part()? {
            AuthPart::Local(staged) => LocalTx { staged }.revoke_session(account, id),
            #[cfg(feature = "split-auth")]
            AuthPart::Remote(remote) => remote.revoke_session(account, id),
        }
    }

    /// Revoke the session `token` names. Returns `true` when a session was
    /// revoked, `false` when the token names no session or one already
    /// revoked. A revoked session never validates again; its token reads as
    /// [`Validation::Revoked`] for a day (never past the session's expiry)
    /// and as [`Validation::Unknown`] after. A decoy answers
    /// `false`, as a token never issued would, and stays planted;
    /// [`Auth::revoke`] also raises [`SecurityEvent::DecoyPresented`] for it.
    ///
    /// # Errors
    ///
    /// Only storage errors; a malformed token returns `Ok(false)`.
    pub fn revoke(&mut self, token: impl AsRef<str>) -> Result<bool> {
        match self.part()? {
            AuthPart::Local(staged) => LocalTx { staged }.revoke(token.as_ref()),
            #[cfg(feature = "split-auth")]
            AuthPart::Remote(remote) => remote.revoke(token.as_ref()),
        }
    }

    /// Remove the decoy `token` (from [`plant_decoy`](Self::plant_decoy)), so
    /// it reads as never issued. Returns `false` when `token` is not a decoy.
    ///
    /// # Errors
    ///
    /// Only storage errors; a malformed token returns `Ok(false)`.
    pub fn retire_decoy(&mut self, token: impl AsRef<str>) -> Result<bool> {
        match self.part()? {
            AuthPart::Local(staged) => LocalTx { staged }.retire_decoy(token.as_ref()),
            #[cfg(feature = "split-auth")]
            AuthPart::Remote(remote) => remote.retire_decoy(token.as_ref()),
        }
    }
}

impl LocalTx<'_, '_> {
    /// True when `account` is in the store and this work has not erased
    /// it: a key, device, or token made after an erasure in the same commit
    /// is refused as for any missing account.
    fn live_account(&self, account: AccountId) -> Result<bool> {
        Ok(!self.erased_here(account) && self.staged.engine.account_exists(account)?)
    }

    /// True when this work erases `account`.
    fn erased_here(&self, account: AccountId) -> bool {
        self.staged.erased.contains(&account)
    }

    fn create_account(&mut self, identifier: &str, password: &HashedPassword) -> Result<AccountId> {
        let engine = self.staged.engine;
        let normalized = normalize_identifier(identifier)?;
        let digest = engine.identifier_digest(&normalized)?;
        if self.staged.identifiers.contains(&digest) || {
            self.staged.note(identifier_key(engine.collection, &digest));
            engine.account_for(&digest)
        }?
        .is_some()
        {
            return Err(Error::AlreadyExists { what: "identifier" });
        }
        let account = AccountId::generate();
        let _ = self.staged.identifiers.insert(digest);
        if self.staged.accounts.insert(account) {
            // Its data key, made below, outlives any checkpoint until this
            // work is dropped (applied or not).
            engine.unsealed()?.keys.hold(account);
        }
        self.staged
            .writes
            .push(identifier_key(engine.collection, &digest));
        self.staged
            .writes
            .push(account_key(engine.collection, account));
        let created_ms = now_ms();
        let record = AccountRecord {
            created_ms,
            digest,
            standing: if engine.realm().pending_verification {
                Standing::PendingVerification
            } else {
                Standing::Active
            },
            phc: Zeroizing::new(password.phc()?.to_owned()),
            identifiers: Vec::new(),
            roles: Vec::new(),
        };
        let value = record.seal(engine, account)?;
        let _ = self.staged.created.insert(account, record);
        self.staged.ops.push(StagedOp::CreateAccount {
            account,
            digest,
            created_ms,
            value,
        });
        Ok(account)
    }

    fn issue_session(&mut self, account: AccountId, spec: SessionSpec) -> Result<Token> {
        self.issue_session_digest(account, spec)
            .map(|(token, _)| token)
    }

    /// Whether `mark` still stands: the account's epoch and credential are
    /// those its check read. This sees a change that landed before it ran.
    /// A change landing after it, before this work's commit applies, is
    /// not seen here: the reads are noted, but noted reads are checked
    /// only in a serializable commit. The epoch closes that gap instead:
    /// what is staged here carries the mark's epoch, and the session table
    /// takes an entry of an earlier epoch than its account's as ended.
    /// Every change of the stored hash raises the epoch (`set_password`,
    /// and a restore applying a later password again), and so do a ban, a
    /// suspension, a sign-out everywhere, and an erasure; no change of the
    /// credential leaves the epoch as it was.
    fn mark_stands(&mut self, mark: &PasswordMark) -> Result<bool> {
        if self.epoch(mark.account) != mark.epoch {
            return Ok(false);
        }
        Ok(self
            .record(mark.account)?
            .is_some_and(|record| credential_mark(&record.phc) == mark.credential))
    }

    fn issue_session_marked(
        &mut self,
        mark: &PasswordMark,
        spec: SessionSpec,
    ) -> Result<Option<Token>> {
        if !self.mark_stands(mark)? {
            return Ok(None);
        }
        self.issue_session(mark.account, spec).map(Some)
    }

    fn stage_challenge_marked(&mut self, mark: &PasswordMark) -> Result<Option<Token>> {
        if !self.mark_stands(mark)? {
            return Ok(None);
        }
        self.stage_challenge(mark.account).map(Some)
    }

    fn issue_session_with_id(
        &mut self,
        account: AccountId,
        spec: SessionSpec,
    ) -> Result<(Token, SessionId)> {
        let (token, digest) = self.issue_session_digest(account, spec)?;
        Ok((token, self.staged.engine.session_id(&digest)?))
    }

    /// Stage a session; its token and the token's digest.
    fn issue_session_digest(
        &mut self,
        account: AccountId,
        spec: SessionSpec,
    ) -> Result<(Token, [u8; 32])> {
        let engine = self.staged.engine;
        // An account created in this transaction is read from its staged
        // record, any other (with this transaction's own changes) from the
        // store, for its standing: one that may not sign in gets no session.
        if let Some(record) = self.staged.created.get(&account) {
            if record.standing.blocked_until(now_ms()).is_some() {
                return Err(Error::invalid("account", "may not sign in"));
            }
        } else {
            match self.record(account)? {
                None => return Err(Error::invalid("account", "no such account")),
                Some(record) if record.standing.blocked_until(now_ms()).is_some() => {
                    return Err(Error::invalid("account", "may not sign in"));
                }
                Some(_) => {}
            }
        }
        if engine.sessions.len() + self.staged.issued.len() >= engine.max_sessions {
            return Err(Error::Busy {
                what: "the session table",
            });
        }
        let bound = spec.bound();
        if let Some(bound) = bound {
            if !self.has_device(account, &bound.device)? {
                return Err(Error::invalid("device", "no such device"));
            }
            // A removal of the device conflicts with this issue: one of
            // them runs again, and either the issue is refused or the
            // removal ends the session.
            self.staged
                .writes
                .push(device_conflict(&account, Some(&bound.device)));
        }
        let created_ms = now_ms();
        if let Some(limit) = spec.per_account() {
            self.displace(account, limit, created_ms);
        }
        let (ttl_ms, idle_ms) = engine.realm().limit(spec.ttl_ms(), spec.idle_ms());
        self.stage_session(Session {
            id: SessionId::NONE,
            account,
            created_ms,
            expires_ms: created_ms.saturating_add(ttl_ms),
            epoch: 0,
            idle_ms,
            recheck_ms: spec
                .recheck_ms()
                .map_or(0, |after| created_ms.saturating_add(after).max(1)),
            payload: Payload::new(spec.payload_bytes())?,
            bound,
        })
    }

    /// True when `account` has the device `device`, with what this work
    /// staged: bound in it and not removed since, or stored and not
    /// removed in it.
    fn has_device(&self, account: AccountId, device: &[u8; 16]) -> Result<bool> {
        let staged = self.staged.ops.iter().rev().find_map(|op| match op {
            StagedOp::PutDevice {
                account: a,
                device: d,
                what,
                ..
            } if *a == account && d == device => Some(*what != DEVICE_REMOVED),
            _ => None,
        });
        if let Some(staged) = staged {
            return Ok(staged);
        }
        let engine = self.staged.engine;
        self.staged.note(device_conflict(&account, Some(device)));
        Ok(engine
            .accounts
            .get(device_key(engine.collection, account, device))?
            .is_some())
    }

    /// Bind `key` to `account` as a new device.
    #[cfg(feature = "device")]
    fn bind_device(
        &mut self,
        account: AccountId,
        key: &device::DeviceKey,
    ) -> Result<device::DeviceId> {
        let engine = self.staged.engine;
        if !self.staged.accounts.contains(&account)
            && !{
                self.staged.note(account_key(engine.collection, account));
                self.live_account(account)
            }?
        {
            return Err(Error::invalid("account", "no such account"));
        }
        // Two binds for one account conflict, so the limit holds.
        self.staged.note(device_conflict(&account, None));
        self.staged.writes.push(device_conflict(&account, None));
        let mut devices: HashSet<[u8; 16]> = engine.devices_of(account)?.into_iter().collect();
        for op in &self.staged.ops {
            if let StagedOp::PutDevice {
                account: a,
                device,
                what,
                ..
            } = op
            {
                if *a == account {
                    if *what == DEVICE_REMOVED {
                        let _ = devices.remove(device);
                    } else {
                        let _ = devices.insert(*device);
                    }
                }
            }
        }
        if devices.len() >= MAX_DEVICES {
            return Err(Error::invalid(
                "device",
                "an account binds at most 32 devices",
            ));
        }
        let id = device::DeviceId::generate()?;
        let record = device::DeviceRecord {
            key: key.clone(),
            created_ms: now_ms(),
        };
        let value = self.staged.keys()?.seal_file(
            &device_key(engine.collection, account, &id.0),
            &record.encode(),
        )?;
        self.staged.ops.push(StagedOp::PutDevice {
            account,
            device: id.0,
            what: DEVICE_ADDED,
            value,
            at_ms: record.created_ms,
        });
        Ok(id)
    }

    /// Remove `account`'s device `device`, and end every live session of
    /// the account bound to it. `false` when the account has no such
    /// device.
    fn remove_device(&mut self, account: AccountId, device: [u8; 16]) -> Result<bool> {
        let engine = self.staged.engine;
        if !self.has_device(account, &device)? {
            return Ok(false);
        }
        self.staged.writes.push(device_conflict(&account, None));
        self.staged
            .writes
            .push(device_conflict(&account, Some(&device)));
        // What this work bound or issued with the device lands no more.
        let mine = |op: &StagedOp| match op {
            StagedOp::PutDevice {
                account: a,
                device: d,
                ..
            } => *a == account && *d == device,
            StagedOp::IssueSession { session, .. } => {
                session.account == account && session.bound.is_some_and(|b| b.device == device)
            }
            _ => false,
        };
        let stored = engine
            .accounts
            .get(device_key(engine.collection, account, &device))?;
        self.staged.retain_ops(|op| !mine(op));
        if stored.is_none() {
            return Ok(true);
        }
        let now = now_ms();
        let epoch = self.epoch(account);
        for (digest, session, _) in engine.sessions.sessions_of(account, epoch, now) {
            if session.bound.is_some_and(|b| b.device == device) {
                self.staged.writes.push(session_key(&digest));
                self.staged.ops.push(StagedOp::RevokeSession {
                    digest,
                    reason: RevokeReason::Revoked,
                    at_ms: now,
                });
            }
        }
        self.staged.ops.push(StagedOp::PutDevice {
            account,
            device,
            what: DEVICE_REMOVED,
            value: Vec::new(),
            at_ms: now,
        });
        Ok(true)
    }

    fn single_use_token(
        &mut self,
        purpose: Purpose,
        account: AccountId,
        ttl: Duration,
    ) -> Result<Token> {
        let engine = self.staged.engine;
        if !self.staged.accounts.contains(&account)
            && !{
                self.staged.note(account_key(engine.collection, account));
                self.live_account(account)
            }?
        {
            return Err(Error::invalid("account", "no such account"));
        }
        self.stage_single_use(purpose, account, ttl)
    }

    /// A single-use token; with a zero `ttl`, one for a request that names
    /// no account: the same commit, but a token with no lifetime, which
    /// never redeems and takes no slot.
    fn stage_single_use(
        &mut self,
        purpose: Purpose,
        account: AccountId,
        ttl: Duration,
    ) -> Result<Token> {
        if !ttl.is_zero() {
            return self.stage_single_use_payload(purpose.payload(), account, ttl);
        }
        let engine = self.staged.engine;
        if engine.sessions.len() + self.staged.issued.len() >= engine.max_sessions {
            return Err(Error::Busy {
                what: "the session table",
            });
        }
        let created_ms = now_ms();
        let session = Session {
            id: SessionId::NONE,
            account: AccountId::from_bytes([0; 16]),
            created_ms,
            expires_ms: created_ms,
            epoch: 0,
            idle_ms: sessions::SINGLE_USE_IDLE,
            recheck_ms: 0,
            payload: Payload::new(&purpose.payload())?,
            bound: None,
        };
        self.stage_digest(session, |random| engine.single_use_digest(random))
            .map(|(token, _)| token)
    }

    fn stage_challenge(&mut self, account: AccountId) -> Result<Token> {
        self.stage_single_use_payload(
            CHALLENGE_PAYLOAD,
            account,
            Duration::from_millis(CHALLENGE_MS),
        )
    }

    fn stage_single_use_payload(
        &mut self,
        payload: [u8; 4],
        account: AccountId,
        ttl: Duration,
    ) -> Result<Token> {
        let engine = self.staged.engine;
        let ttl_ms = u64::try_from(ttl.as_millis()).unwrap_or(u64::MAX);
        if ttl_ms == 0 || ttl_ms > MAX_SINGLE_USE_MS {
            return Err(Error::invalid("ttl", "must be at most 30 days"));
        }
        if engine.sessions.len() + self.staged.issued.len() >= engine.max_sessions {
            return Err(Error::Busy {
                what: "the session table",
            });
        }
        let created_ms = now_ms();
        let session = Session {
            id: SessionId::NONE,
            account,
            created_ms,
            expires_ms: created_ms.saturating_add(ttl_ms),
            epoch: 0,
            idle_ms: sessions::SINGLE_USE_IDLE,
            recheck_ms: 0,
            payload: Payload::new(&payload)?,
            bound: None,
        };
        self.stage_digest(session, |random| engine.single_use_digest(random))
            .map(|(token, _)| token)
    }

    fn redeem(&mut self, token: impl AsRef<str>, purpose: Purpose) -> Result<Option<AccountId>> {
        let engine = self.staged.engine;
        let Some(random) = token::parse(token.as_ref()) else {
            return Ok(None);
        };
        let digest = engine.single_use_digest(&random)?;
        // Two redeems of one token conflict on its key: only one lands.
        self.staged.writes.push(session_key(&digest));
        let account = match self
            .staged
            .noted(session_key(&digest), engine.sessions.get(&digest))
        {
            Some(Slot::Live(session))
                if now_ms() < session.expires_ms
                    && session.payload.as_bytes() == purpose.payload()
                    && {
                        self.staged
                            .note(account_key(engine.collection, session.account));
                        self.live_account(session.account)
                    }? =>
            {
                session.account
            }
            _ => return Ok(None),
        };
        self.staged.ops.push(StagedOp::RevokeSession {
            digest,
            reason: RevokeReason::Revoked,
            at_ms: now_ms(),
        });
        Ok(Some(account))
    }

    /// Mark the re-key in the realm's log: one section under the new keys,
    /// and an audit event.
    pub(crate) fn mark_rekeyed(&mut self) -> Result<()> {
        let generation = self.staged.keys()?.enc.generation;
        self.staged.ops.push(StagedOp::Rekeyed {
            generation,
            at_ms: now_ms(),
        });
        Ok(())
    }

    fn plant_decoy(&mut self) -> Result<Token> {
        let engine = self.staged.engine;
        if engine.sessions.len() + self.staged.issued.len() >= engine.max_sessions {
            return Err(Error::Busy {
                what: "the session table",
            });
        }
        let (token, random) = Token::generate()?;
        let digest = engine.token_digest(&random)?;
        let _ = self.staged.issued.insert(digest);
        self.staged.writes.push(session_key(&digest));
        self.staged.ops.push(StagedOp::PlantDecoy {
            digest,
            at_ms: now_ms(),
        });
        Ok(token)
    }

    /// Make room for one more session of `account` under `limit`: revoke
    /// its oldest live sessions beyond it, and when the sessions this work
    /// issued are themselves too many, drop the oldest of those.
    fn displace(&mut self, account: AccountId, limit: u32, now: u64) {
        let engine = self.staged.engine;
        let limit = usize::try_from(limit)
            .unwrap_or(usize::MAX)
            .min(MAX_SESSIONS_PER_ACCOUNT);
        self.staged.writes.push(per_account_key(&account));
        let epoch = self.epoch(account);
        let ending = |ops: &Ops, digest: &[u8; 32]| {
            ops.iter().any(|op| {
                matches!(op, StagedOp::RevokeSession { digest: d, .. }
                    | StagedOp::EvictSession { digest: d, .. } if d == digest)
            })
        };
        let mut held: Vec<([u8; 32], u64)> = engine
            .sessions
            .sessions_of(account, epoch, now)
            .into_iter()
            .filter(|(digest, _, _)| !ending(&self.staged.ops, digest))
            .map(|(digest, session, _)| (digest, session.created_ms))
            .collect();
        let issued = |op: &StagedOp| {
            matches!(op, StagedOp::IssueSession { session: s, .. }
                if s.account == account
                    && s.idle_ms != sessions::SINGLE_USE_IDLE
                    && s.expires_ms > s.created_ms)
        };
        let staged = self.staged.ops.iter().filter(|op| issued(op)).count();
        let mut over = (held.len() + staged + 1).saturating_sub(limit);
        if over == 0 {
            return;
        }
        // Stable: sessions made in the same millisecond go in index order.
        held.sort_by_key(|(_, made)| *made);
        for (digest, _) in held.into_iter().take(over) {
            self.staged.writes.push(session_key(&digest));
            self.staged.ops.push(StagedOp::RevokeSession {
                digest,
                reason: RevokeReason::Displaced,
                at_ms: now,
            });
            over -= 1;
        }
        // Staged in order: the first are the oldest.
        self.staged.retain_ops(|op| {
            if over > 0 && issued(op) {
                over -= 1;
                false
            } else {
                true
            }
        });
    }

    fn stage_session(&mut self, session: Session) -> Result<(Token, [u8; 32])> {
        let engine = self.staged.engine;
        self.stage_digest(session, |random| engine.token_digest(random))
    }

    fn stage_digest(
        &mut self,
        mut session: Session,
        digest_of: impl FnOnce(&[u8; 32]) -> Result<[u8; 32]>,
    ) -> Result<(Token, [u8; 32])> {
        let (token, random) = Token::generate()?;
        let digest = digest_of(&random)?;
        session.epoch = self.epoch(session.account);
        self.make_room(&session);
        let _ = self.staged.issued.insert(digest);
        self.staged.writes.push(session_key(&digest));
        self.staged
            .ops
            .push(StagedOp::IssueSession { digest, session });
        Ok((token, digest))
    }

    /// Evict the oldest live entries of `session`'s account of its kind
    /// (sessions, or single-use tokens and challenges) while it holds its
    /// most: one account can no longer fill the table every account shares
    /// (before 0.8 it could, and so could requests that name no account).
    fn make_room(&mut self, session: &Session) {
        if session.expires_ms <= session.created_ms {
            // Takes no slot.
            return;
        }
        // Each purpose of single-use token has a cap of its own: reset
        // links asked for by anyone never end a sign-in waiting for its code.
        let class = sessions::class(session);
        let cap = if session.account == AccountId::from_bytes([0; 16]) {
            MAX_OPEN_CHALLENGES
        } else if class.is_some() {
            MAX_SINGLE_USE_PER_ACCOUNT
        } else {
            MAX_SESSIONS_PER_ACCOUNT
        };
        let engine = self.staged.engine;
        let staged = self
            .staged
            .ops
            .iter()
            .filter(|op| {
                matches!(op, StagedOp::IssueSession { session: s, .. }
                    if s.account == session.account
                        && sessions::class(s) == class
                        && s.expires_ms > s.created_ms)
            })
            .count();
        // Most accounts are far under: one lookup, no read of the index.
        if engine.sessions.indexed(session.account) + staged < cap {
            return;
        }
        let mut held: Vec<([u8; 32], u64)> = engine
            .sessions
            .entries_of(session.account, session.created_ms)
            .into_iter()
            .filter(|(digest, _, kind)| {
                *kind == class
                    && !self.staged.ops.iter().any(|op| {
                        matches!(op, StagedOp::EvictSession { digest: d, .. }
                            | StagedOp::RevokeSession { digest: d, .. } if d == digest)
                    })
            })
            .map(|(digest, made, _)| (digest, made))
            .collect();
        if held.len() + staged < cap {
            return;
        }
        // Stable: entries made in the same millisecond go in index order.
        held.sort_by_key(|(_, made)| *made);
        let over = held.len() + staged + 1 - cap;
        for (digest, _) in held.into_iter().take(over) {
            self.staged.ops.push(StagedOp::EvictSession {
                digest,
                at_ms: session.created_ms,
            });
        }
    }

    fn epoch(&self, account: AccountId) -> u32 {
        self.staged
            .raised
            .get(&account)
            .copied()
            .unwrap_or_else(|| {
                self.staged.note(epoch_key(&account));
                self.staged.engine.epochs.get(account)
            })
    }

    fn revoke_all(&mut self, account: AccountId) -> Result<u32> {
        let engine = self.staged.engine;
        if !self.staged.accounts.contains(&account)
            && !{
                self.staged.note(account_key(engine.collection, account));
                self.live_account(account)
            }?
        {
            return Err(Error::invalid("account", "no such account"));
        }
        let epoch = self.epoch(account);
        let live = engine.sessions.live_for(account, epoch, now_ms());
        let next = epoch
            .checked_add(1)
            .ok_or(Error::invalid("account", "signed out too many times"))?;
        // Sessions staged earlier in this transaction end too (none when
        // it issued none: no scan then).
        if !self.staged.issued.is_empty() {
            self.staged.retain_ops(
                |op| !matches!(op, StagedOp::IssueSession { session, .. } if session.account == account),
            );
        }
        let _ = self.staged.raised.insert(account, next);
        self.staged.writes.push(epoch_key(&account));
        self.staged.stage_raise(account, next, now_ms());
        Ok(live)
    }

    fn rotate(&mut self, token: impl AsRef<str>) -> Result<Token> {
        let engine = self.staged.engine;
        let now = now_ms();
        // Exactly what `validate` accepts (absolute expiry, idle limit
        // against the last use), and the current epoch: a session that would
        // not validate is never renewed.
        let session = token::parse(token.as_ref())
            .map(|random| engine.token_digest(&random))
            .transpose()?
            .and_then(|digest| {
                self.staged.note(session_key(&digest));
                match engine.sessions.get_seen_at(&digest, now) {
                    Some((Slot::Live(session), seen, _))
                        if in_time(&session, seen, now)
                            && session.epoch == self.epoch(session.account)
                            && (session.bound.is_none()
                                || engine.sessions.proven(&digest, now)) =>
                    {
                        Some((digest, session))
                    }
                    _ => None,
                }
            });
        let Some((digest, session)) = session else {
            return Err(Error::invalid("token", "names no valid session"));
        };
        // A rotation adds an entry, as an issue does (the token it replaces
        // stays as a tombstone): the same room is checked.
        if engine.sessions.len() + self.staged.issued.len() >= engine.max_sessions {
            return Err(table_full());
        }
        // Every token replaced in the last hour is kept, so reuse of one is
        // found however quickly a copy was rotated; past the most a session
        // keeps, it waits until the oldest is an hour old.
        if engine.sessions.recent_rotations(&digest, now) >= sessions::MAX_ROTATED_KEPT {
            return Err(Error::Busy {
                what: "session rotation",
            });
        }
        if let Some(bound) = session.bound {
            // As for an issue: a removal of the device conflicts.
            self.staged
                .writes
                .push(device_conflict(&session.account, Some(&bound.device)));
        }
        self.staged.writes.push(session_key(&digest));
        self.staged.ops.push(StagedOp::RevokeSession {
            digest,
            reason: RevokeReason::Rotated,
            at_ms: now_ms(),
        });
        // The new token keeps the session's expiry, idle limit, recheck
        // time, and payload.
        self.stage_session(Session {
            id: SessionId::NONE,
            created_ms: now_ms(),
            ..session
        })
        .map(|(token, _)| token)
    }

    fn revoke_reused(&mut self, token: &str) -> Result<Option<AccountId>> {
        let engine = self.staged.engine;
        let Some(random) = token::parse(token) else {
            return Ok(None);
        };
        let digest = engine.token_digest(&random)?;
        self.staged.note(session_key(&digest));
        if engine.sessions.get(&digest) != Some(Slot::Revoked(RevokeReason::Rotated)) {
            return Ok(None);
        }
        let now = now_ms();
        let Some(reuse) = engine.sessions.reuse_of(&digest, now) else {
            return Ok(None);
        };
        self.staged.note(session_key(&reuse.current));
        if reuse.in_grace
            || self.staged.ops.iter().any(
                |op| matches!(op, StagedOp::RevokeSession { digest: d, .. } if *d == reuse.current),
            )
        {
            return Ok(None);
        }
        let Some(Slot::Live(session)) = engine.sessions.get(&reuse.current) else {
            return Ok(None);
        };
        self.staged.writes.push(session_key(&reuse.current));
        self.staged.ops.push(StagedOp::RevokeSession {
            digest: reuse.current,
            reason: RevokeReason::Revoked,
            at_ms: now,
        });
        Ok(Some(session.account))
    }

    fn set_standing(
        &mut self,
        account: AccountId,
        standing: Standing,
        by: Option<AccountId>,
    ) -> Result<()> {
        // Recorded by the audit chain when it lands; not stored in the record.
        let _ = by;
        self.update_any(account, UPDATE_STANDING, |record| {
            record.standing = standing;
            Ok(())
        })?;
        if standing.blocked_until(now_ms()).is_some() {
            let _ = self.revoke_all(account)?;
        }
        Ok(())
    }

    fn erase_account(&mut self, account: AccountId) -> Result<()> {
        let engine = self.staged.engine;
        if self.staged.accounts.contains(&account) {
            return Err(Error::invalid("account", "created in this transaction"));
        }
        // A record whose data key is lost can never be read again, and is
        // still erased, by id: its identifier rows are found by reading
        // them all, as the record that lists them cannot be opened.
        let identifiers: Vec<[u8; 32]> = match self.record(account) {
            // Only the entries that name this account: a database 0.9.55
            // restored without the record's data key may hold a record that
            // still lists an identifier another account has taken since (at
            // most five reads).
            Ok(Some(record)) => {
                let mut naming = Vec::with_capacity(record.identifiers.len() + 1);
                for digest in record.all_identifiers() {
                    if self.index_owner(digest)? == Some(account) {
                        naming.push(*digest);
                    }
                }
                naming
            }
            Ok(None) => return Err(Error::invalid("account", "no such account")),
            Err(err) if err.is_corrupt() => {
                if !engine.key_lost(account)? {
                    return Err(err);
                }
                engine.identifiers_naming(account)?
            }
            Err(err) => return Err(err),
        };
        // Nothing else this work staged for the account lands.
        self.staged.retain_ops(|op| match op {
            StagedOp::IssueSession { session, .. } => session.account != account,
            StagedOp::UpdateAccount { account: a, .. }
            | StagedOp::PutTotp { account: a, .. }
            | StagedOp::PutRecovery { account: a, .. }
            | StagedOp::PutPasskey { account: a, .. }
            | StagedOp::PutDevice { account: a, .. }
            | StagedOp::PutKey { account: a, .. }
            | StagedOp::RaiseEpoch { account: a, .. } => *a != account,
            _ => true,
        });
        let _ = self.staged.updated.remove(&account);
        let _ = self.staged.raised.insert(account, ERASED_EPOCH);
        let collection = engine.collection;
        self.staged.writes.push(account_key(collection, account));
        self.staged.writes.push(epoch_key(&account));
        self.staged.writes.push(recovery_conflict(&account));
        self.staged.writes.push(totp_conflict(&account));
        // What binding or removing a device writes: one landing after
        // this erasure runs again and finds no account.
        self.staged.writes.push(device_conflict(&account, None));
        for digest in &identifiers {
            self.staged.writes.push(identifier_key(collection, digest));
            let _ = self.staged.removed.insert(*digest);
        }
        let at_ms = now_ms();
        self.staged.stage_raise(account, ERASED_EPOCH, at_ms);
        self.staged.stage_erase(account, identifiers, at_ms);
        Ok(())
    }

    /// Note that a restore's replay removed a second factor of `account`
    /// again, once per account.
    #[cfg(any(feature = "totp", feature = "passkey"))]
    fn second_factor_removed_again(&mut self, account: AccountId) {
        if !self.staged.second_factor_removed.contains(&account) {
            self.staged.second_factor_removed.push(account);
        }
    }

    /// Note that a change to `account` in commit `seq` of a restore's
    /// replay could not be applied again. The open is refused once every
    /// commit is staged ([`Error::RestoreRefused`]), naming the account and
    /// the last such commit, unless an erasure later in them removes the
    /// account (`erase_if_present`).
    fn note_unapplied(&mut self, account: AccountId, seq: Seq) -> Result<()> {
        let live = self.live_account(account)?;
        let unapplied = &mut self.staged.unapplied;
        match unapplied.iter_mut().find(|(a, _, _)| *a == account) {
            Some((_, last, _)) => *last = seq,
            None => unapplied.push((account, seq, live)),
        }
        Ok(())
    }

    /// Remove `account`'s TOTP secret again after a restore. Decided by
    /// its row: the secret is never read, so one whose data key an erasure
    /// later in these commits destroyed, or whose key slot is damaged, is
    /// removed all the same, and the removal needs no key. True when a
    /// removal was staged.
    #[cfg(feature = "totp")]
    fn remove_totp_again(&mut self, account: AccountId) -> Result<bool> {
        let engine = self.staged.engine;
        self.staged.note(totp_conflict(&account));
        let staged = self.staged.ops.iter().any(|op| {
            matches!(op, StagedOp::PutTotp { account: a, what: TOTP_REMOVED, .. } if *a == account)
        });
        if staged
            || self.erased_here(account)
            || engine
                .accounts
                .get(totp_key(engine.collection, account))?
                .is_none()
        {
            return Ok(false);
        }
        self.stage_totp(account, None, TOTP_REMOVED)?;
        Ok(true)
    }

    /// Revoke again, after a restore, the API key a later commit revoked.
    /// Found by the digest that commit logged, not by the index, whose row
    /// is not sealed. A record that fails its check is left as it is: such
    /// a key cannot be used, as its check reads the same row
    /// (`api_key_row`), and one damaged row must not keep the database
    /// closed.
    fn revoke_api_key_again(&mut self, id: keys::ApiKeyId, digest: [u8; 32]) -> Result<()> {
        let engine = self.staged.engine;
        self.staged.note(api_key_conflict(&id));
        let mut record = match engine.api_key_record(&digest) {
            Ok(Some(record)) if record.id == id => record,
            Ok(_) => return Ok(()),
            Err(err) if err.is_corrupt() || matches!(err, Error::KeyUnavailable) => {
                return Ok(());
            }
            Err(err) => return Err(err),
        };
        if record.revoked_ms != 0 {
            return Ok(());
        }
        record.revoked_ms = now_ms();
        self.stage_key(digest, &record)
    }

    /// See [`AuthTx::reapply`].
    fn reapply(&mut self, seq: Seq, section: &Section<'_>) -> Result<Reapplied> {
        let engine = self.staged.engine;
        self.staged.replaying = true;
        let plain;
        let body = match (section.format, section.flags) {
            (FORMAT_PLAIN, 0) => return Err(Error::corrupt(PLAIN_AUTH, seq)),
            (FORMAT, SEALED) => {
                plain = open(&engine.unsealed()?.enc, seq, section)?.0;
                unpad(&plain, seq)?
            }
            _ => return Err(Error::corrupt("an auth section header", seq)),
        };
        for op in decode_ops(seq, body)? {
            match op {
                Op::RevokeSession {
                    digest,
                    reason,
                    at_ms,
                } => {
                    self.staged.writes.push(session_key(&digest));
                    self.staged.ops.push(StagedOp::RevokeSession {
                        digest,
                        reason,
                        at_ms,
                    });
                }
                Op::RaiseEpoch {
                    account,
                    epoch,
                    at_ms,
                } if epoch != ERASED_EPOCH && epoch > self.epoch(account) => {
                    let _ = self.staged.raised.insert(account, epoch);
                    self.staged.writes.push(epoch_key(&account));
                    self.staged.stage_raise(account, epoch, at_ms);
                }
                Op::EraseAccount {
                    account,
                    identifiers,
                    ..
                } => self.erase_if_present(account, identifiers)?,
                Op::SetIdentifier {
                    digest,
                    account: None,
                    ..
                } => self.unlink_if_present(digest)?,
                Op::UpdateAccount { account, value, .. } => {
                    let key = account_key(engine.collection, account);
                    let read = match engine.decode_account(account, &key, value) {
                        Ok(later) => self.record(account).map(|now| (later, now)),
                        Err(err) => Err(err),
                    };
                    let (later, now) = match read {
                        Ok((Some(later), Some(now))) => (later, now),
                        Err(err) if !err.is_corrupt() => return Err(err),
                        // Either record cannot be read: its data key is gone
                        // (erased later in these commits), lost, or damaged.
                        // What changed cannot be told: it may have been a
                        // block, a new password, or a lost role, and the
                        // record would stay as at the restore point. The
                        // account is noted, and the open is refused once
                        // every commit is staged, unless an erasure later in
                        // them removes it (`erase_if_present`). This holds
                        // whatever key the record at the restore point is
                        // under: a change since 0.5 is always under the data
                        // key.
                        _ => {
                            self.note_unapplied(account, seq)?;
                            continue;
                        }
                    };
                    let blocks = later.standing.blocked_until(now_ms()).is_some()
                        && later.standing != now.standing;
                    let password = later.phc != now.phc;
                    // Roles the account lost later stay lost; a role it
                    // gained later is never given back.
                    let roles: Vec<RoleId> = now
                        .roles
                        .iter()
                        .copied()
                        .filter(|role| later.roles.contains(role))
                        .collect();
                    let demoted = roles.len() != now.roles.len();
                    if blocks || password || demoted {
                        self.update_record(account, UPDATE_SEVERAL, |record| {
                            if blocks {
                                record.standing = later.standing;
                            }
                            if password {
                                record.phc = later.phc.clone();
                            }
                            if demoted {
                                record.roles = roles;
                            }
                            Ok(())
                        })?;
                    }
                    if blocks || password {
                        let _ = self.revoke_all(account)?;
                    }
                }
                Op::PutKey {
                    id,
                    digest,
                    revoked: true,
                    ..
                } => self.revoke_api_key_again(keys::ApiKeyId(id), digest)?,
                // A device removed after the restore point stays removed,
                // and the sessions bound to it end.
                Op::PutDevice {
                    account,
                    device,
                    what: DEVICE_REMOVED,
                    ..
                } => {
                    let _ = self.remove_device(account, device)?;
                }
                // So does a passkey.
                #[cfg(feature = "passkey")]
                Op::PutPasskey {
                    digest,
                    account,
                    what: PASSKEY_REMOVED,
                    ..
                } => {
                    // By its row, as a TOTP secret: a passkey whose record
                    // fails its check (its key generation damaged too), or
                    // whose index row is missing, is removed all the same.
                    // A record that opens must name this account.
                    if !self.erased_here(account)
                        && engine
                            .accounts
                            .get(passkey_key(engine.collection, &digest))?
                            .is_some()
                    {
                        let names_account = match engine.passkey_record(&digest) {
                            Ok(Some(record)) => record.account == account,
                            Ok(None) => false,
                            Err(err)
                                if err.is_corrupt() || matches!(err, Error::KeyUnavailable) =>
                            {
                                true
                            }
                            Err(err) => return Err(err),
                        };
                        if names_account {
                            self.stage_passkey_removed(account, digest);
                            self.second_factor_removed_again(account);
                        }
                    }
                }
                // A build without passkeys cannot remove one again, and
                // the removals it would apply are dropped once this pass
                // is over: refuse the open rather than give the passkey
                // back for good.
                #[cfg(not(feature = "passkey"))]
                Op::PutPasskey {
                    what: PASSKEY_REMOVED,
                    ..
                } => {
                    return Err(Error::invalid(
                        "restore",
                        "the restored database removes a passkey again: open it first with a build that has the passkey feature",
                    ));
                }
                // A recovery code used (or replaced) later works no more:
                // the codes left are those both sets hold. A code made
                // later is never given back.
                Op::PutRecovery { account, value, .. } => {
                    let key = recovery_key(engine.collection, account);
                    // Stored but unreadable now: its data key is gone (the
                    // account is erased later in these commits) or its slot
                    // is damaged. Which codes were used cannot be told, so
                    // none is kept: a used code must not work again once
                    // the slot is repaired. The account makes new ones.
                    let now = match engine.recovery_digests(account) {
                        Err(err) if err.is_corrupt() => {
                            self.staged.note(recovery_conflict(&account));
                            self.stage_recovery_cleared(account)?;
                            continue;
                        }
                        now => now?,
                    };
                    let later = match engine.open_private(account, &key, value) {
                        Ok(Some(plain)) => recovery::decode(&plain)?,
                        Ok(None) => Vec::new(),
                        // Its codes open now and the later set does not:
                        // none of them is kept.
                        Err(err) if err.is_corrupt() => Vec::new(),
                        Err(err) => return Err(err),
                    };
                    let kept: Vec<[u8; 32]> =
                        now.iter().copied().filter(|d| later.contains(d)).collect();
                    if kept.len() != now.len() {
                        self.staged.note(recovery_conflict(&account));
                        self.stage_recovery(account, &kept, true)?;
                    }
                }
                // A TOTP secret removed later stays removed, as a passkey
                // does: a new secret is only ever added after a removal, so
                // the secret the restore point holds is the one removed
                // (D-356). Decided by its row, never by the secret, which
                // an erasure later in these commits leaves unreadable.
                #[cfg(feature = "totp")]
                Op::PutTotp {
                    account,
                    what: TOTP_REMOVED,
                    ..
                } => {
                    if self.remove_totp_again(account)? {
                        self.second_factor_removed_again(account);
                    }
                }
                // A build without TOTP cannot remove it again: refuse the
                // open rather than give the secret back for good.
                #[cfg(not(feature = "totp"))]
                Op::PutTotp {
                    what: TOTP_REMOVED, ..
                } => {
                    return Err(Error::invalid(
                        "restore",
                        "the restored database removes a TOTP secret again: open it first with a build that has the totp feature",
                    ));
                }
                // Left out on purpose, each named, so an operation added
                // later cannot be dropped here without a decision (D-356):
                // what a later commit added or granted (accounts, sessions,
                // decoys, identifiers taken, API keys, devices, passkeys,
                // TOTP secrets and their uses, and role definitions:
                // `SetPolicy` holds the realm's roles, and a role is only
                // ever added, never changed or removed), a re-key's mark
                // (the keys come from the ring), an epoch no higher than
                // the one staged or the erased one (an erasure is staged by
                // its own operation), and an eviction: an account's oldest
                // session or single-use token removed for a newer one is a
                // limit on room, not access taken away, and a commit with
                // one is not kept for this pass (anyone who can ask for a
                // reset link makes one, so it must not put commits ahead).
                Op::CreateSealedAccount { .. }
                | Op::IssueSession { .. }
                | Op::EvictSession { .. }
                | Op::PlantDecoy { .. }
                | Op::Rekeyed { .. }
                | Op::RaiseEpoch { .. }
                | Op::SetIdentifier { .. }
                | Op::SetPolicy { .. }
                | Op::PutKey { .. }
                | Op::PutDevice { .. }
                | Op::PutPasskey { .. }
                | Op::PutTotp { .. } => {}
            }
        }
        Ok((
            self.staged.unapplied.clone(),
            self.staged.second_factor_removed.clone(),
        ))
    }

    /// Erase `account` again after a restore, when the restored stores
    /// still hold it. Its record usually cannot be opened then: the erasure
    /// destroyed its data key, and the restored key file (copied after the
    /// erasure) no longer holds it, or its slot there is damaged. So whether
    /// it is there is decided by its row, not its record, and its
    /// identifiers come from the logged erasure (those the index still
    /// points at it). Staging the same operations as
    /// [`erase_account`](Self::erase_account) removes everything that gave
    /// access: the record, identifiers,
    /// passkeys, remembered devices, second factors, recovery codes, and API
    /// keys, and the erased epoch ends every session.
    fn erase_if_present(&mut self, account: AccountId, identifiers: Vec<[u8; 32]>) -> Result<()> {
        // A change earlier in these commits that could not be read (its key
        // is gone because of this erasure) does not refuse the open: the
        // erasure removes everything the change could have touched.
        self.staged.unapplied.retain(|(a, _, _)| *a != account);
        // Nor is a second factor removed again told for it: the account is
        // gone once these commits land.
        self.staged.second_factor_removed.retain(|a| *a != account);
        // A sign-out everywhere earlier in these commits is replaced: the
        // erasure ends every session, and they read as erased.
        self.staged.retain_ops(
            |op| !matches!(op, StagedOp::RaiseEpoch { account: a, .. } if *a == account),
        );
        let _ = self.staged.raised.remove(&account);
        match self.record(account) {
            Ok(Some(_)) => return self.erase_account(account),
            Ok(None) => {}
            // Its slot damaged: erased by its row, as one whose key is gone.
            Err(err) if err.is_corrupt() => {}
            Err(err) => return Err(err),
        }
        let engine = self.staged.engine;
        let key = account_key(engine.collection, account);
        if engine.accounts.get(&key)?.is_none() {
            return Ok(());
        }
        let at_ms = now_ms();
        let _ = self.staged.raised.insert(account, ERASED_EPOCH);
        let collection = engine.collection;
        self.staged.writes.push(key);
        self.staged.writes.push(epoch_key(&account));
        // Only identifiers that still point at this account are freed. One
        // it took after the restore point may still belong, in the restored
        // state, to the account that had it at the point (kept there as its
        // only identifier); an earlier step of this replay may have freed
        // one already.
        let mut freed = Vec::with_capacity(identifiers.len());
        for digest in identifiers {
            if self.staged.identifiers.contains(&digest) || self.staged.removed.contains(&digest) {
                continue;
            }
            self.staged.note(identifier_key(collection, &digest));
            if engine.account_for(&digest)? != Some(account) {
                continue;
            }
            self.staged.writes.push(identifier_key(collection, &digest));
            let _ = self.staged.removed.insert(digest);
            freed.push(digest);
        }
        let identifiers = freed;
        self.staged.stage_raise(account, ERASED_EPOCH, at_ms);
        self.staged.stage_erase(account, identifiers, at_ms);
        Ok(())
    }

    /// Take identifier `digest` off the account it points to after a
    /// restore: it was removed after the restore point. Kept when it is the
    /// only identifier the account had at the point (it had another by the
    /// time it was removed). When the account's record cannot be opened
    /// (an erasure later in the log destroyed its data key, or its slot is
    /// damaged), only the index entry goes, so the identifier is free
    /// again.
    fn unlink_if_present(&mut self, digest: [u8; 32]) -> Result<()> {
        let engine = self.staged.engine;
        if self.staged.removed.contains(&digest) {
            return Ok(());
        }
        let Some(owner) = engine.account_for(&digest)? else {
            return Ok(());
        };
        match self.record(owner) {
            Ok(Some(_)) => {
                return match self.remove_digest(owner, digest) {
                    Ok(_) | Err(Error::Invalid { .. }) => Ok(()),
                    Err(err) => Err(err),
                };
            }
            Ok(None) => {}
            // Its slot damaged: only the index entry goes, as for one whose
            // key is gone.
            Err(err) if err.is_corrupt() => {}
            Err(err) => return Err(err),
        }
        let _ = self.staged.identifiers.remove(&digest);
        let _ = self.staged.removed.insert(digest);
        self.staged
            .writes
            .push(identifier_key(engine.collection, &digest));
        self.staged.ops.push(StagedOp::SetIdentifier {
            digest,
            account: None,
            at_ms: now_ms(),
        });
        Ok(())
    }

    fn record(&self, account: AccountId) -> Result<Option<AccountRecord>> {
        // Erased by this work: gone for what it stages after.
        if self.erased_here(account) {
            return Ok(None);
        }
        if let Some(record) = self.staged.updated.get(&account) {
            return Ok(Some(record.clone()));
        }
        {
            self.staged
                .note(account_key(self.staged.engine.collection, account));
            if self.staged.replaying {
                self.staged.engine.load_account_or_erased(account)
            } else {
                self.staged.engine.load_account(account)
            }
        }
    }

    /// [`update_record`](Self::update_record), or for an account this work
    /// created, a change to the record its creation stages: the commit then
    /// holds one creation with the record as changed, so the account lands
    /// with the change or not at all.
    fn update_any(
        &mut self,
        account: AccountId,
        what: u8,
        change: impl FnOnce(&mut AccountRecord) -> Result<()>,
    ) -> Result<()> {
        let Some(staged) = self.staged.created.get(&account) else {
            return self.update_record(account, what, change);
        };
        let mut record = staged.clone();
        change(&mut record)?;
        let sealed = record.seal(self.staged.engine, account)?;
        let op = self.staged.ops.iter_mut().find_map(|op| match op {
            StagedOp::CreateAccount {
                account: a, value, ..
            } if *a == account => Some(value),
            _ => None,
        });
        let Some(value) = op else {
            return Err(Error::invalid("account", "no such account"));
        };
        *value = sealed;
        let _ = self.staged.created.insert(account, record);
        Ok(())
    }

    fn update_record(
        &mut self,
        account: AccountId,
        what: u8,
        change: impl FnOnce(&mut AccountRecord) -> Result<()>,
    ) -> Result<()> {
        let engine = self.staged.engine;
        if self.staged.accounts.contains(&account) {
            return Err(Error::invalid("account", "created in this transaction"));
        }
        let Some(mut record) = self.record(account)? else {
            return Err(Error::invalid("account", "no such account"));
        };
        change(&mut record)?;
        let value = record.seal(engine, account)?;
        let _ = self.staged.updated.insert(account, record);
        self.staged
            .writes
            .push(account_key(engine.collection, account));
        self.staged.stage_update(account, what, value, now_ms());
        Ok(())
    }

    fn policy(&self) -> Policy {
        match &self.staged.policy {
            Some(policy) => policy.clone(),
            None => {
                self.staged.note(POLICY_CONFLICT_KEY.to_vec());
                (*self.staged.engine.policy()).clone()
            }
        }
    }

    fn set_password(&mut self, account: AccountId, password: &HashedPassword) -> Result<()> {
        self.update_record(account, UPDATE_PASSWORD, |record| {
            record.phc = Zeroizing::new(password.phc()?.to_owned());
            Ok(())
        })?;
        let _ = self.revoke_all(account)?;
        Ok(())
    }

    fn add_identifier(&mut self, account: AccountId, identifier: &str) -> Result<()> {
        let normalized = normalize_identifier(identifier)?;
        let digest = self.staged.engine.identifier_digest(&normalized)?;
        self.add_digest(account, digest, "identifier")
    }

    fn link_external(&mut self, account: AccountId, provider: &str, subject: &str) -> Result<()> {
        let digest = self.staged.engine.external_digest(provider, subject)?;
        self.add_digest(account, digest, "external identity")
    }

    /// Point the identifier digest `digest` at `account`, adding it to the
    /// account's record. `what` names it in `AlreadyExists`.
    fn add_digest(
        &mut self,
        account: AccountId,
        digest: [u8; 32],
        what: &'static str,
    ) -> Result<()> {
        let engine = self.staged.engine;
        let taken = self.staged.identifiers.contains(&digest)
            || (!self.staged.removed.contains(&digest) && {
                self.staged.note(identifier_key(engine.collection, &digest));
                engine.account_for(&digest)
            }?
            .is_some());
        if taken {
            return Err(Error::AlreadyExists { what });
        }
        self.update_record(account, UPDATE_IDENTIFIERS, |record| {
            if record.identifiers.len() + 1 >= MAX_IDENTIFIERS {
                return Err(Error::invalid("account", "has five identifiers already"));
            }
            record.identifiers.push(digest);
            Ok(())
        })?;
        let _ = self.staged.identifiers.insert(digest);
        let _ = self.staged.removed.remove(&digest);
        self.staged
            .writes
            .push(identifier_key(engine.collection, &digest));
        self.staged.ops.push(StagedOp::SetIdentifier {
            digest,
            account: Some(account),
            at_ms: now_ms(),
        });
        Ok(())
    }

    fn remove_identifier(&mut self, account: AccountId, identifier: &str) -> Result<bool> {
        let Ok(normalized) = normalize_identifier(identifier) else {
            return Ok(false);
        };
        let digest = self.staged.engine.identifier_digest(&normalized)?;
        self.remove_digest(account, digest)
    }

    fn unlink_external(
        &mut self,
        account: AccountId,
        provider: &str,
        subject: &str,
    ) -> Result<bool> {
        let digest = match self.staged.engine.external_digest(provider, subject) {
            Ok(digest) => digest,
            Err(Error::Invalid { .. }) => return Ok(false),
            Err(e) => return Err(e),
        };
        self.remove_digest(account, digest)
    }

    /// The account the index entry of identifier `digest` names, as this
    /// work leaves it: what it staged for the digest, else the store (read
    /// as a conflict).
    fn index_owner(&self, digest: &[u8; 32]) -> Result<Option<AccountId>> {
        for op in self.staged.ops.iter().rev() {
            match op {
                StagedOp::SetIdentifier {
                    digest: d, account, ..
                } if d == digest => return Ok(*account),
                StagedOp::CreateAccount {
                    digest: d, account, ..
                } if d == digest => return Ok(Some(*account)),
                StagedOp::EraseAccount { identifiers, .. } if identifiers.contains(digest) => {
                    return Ok(None);
                }
                _ => {}
            }
        }
        let engine = self.staged.engine;
        self.staged.note(identifier_key(engine.collection, digest));
        engine.account_for(digest)
    }

    /// Take the identifier digest `digest` off `account`. `false` when the
    /// account does not have it.
    fn remove_digest(&mut self, account: AccountId, digest: [u8; 32]) -> Result<bool> {
        let engine = self.staged.engine;
        let Some(record) = self.record(account)? else {
            return Err(Error::invalid("account", "no such account"));
        };
        if !record.all_identifiers().any(|d| *d == digest) {
            return Ok(false);
        }
        if record.identifiers.is_empty() {
            return Err(Error::invalid("account", "keeps at least one identifier"));
        }
        self.update_record(account, UPDATE_IDENTIFIERS, |record| {
            if record.digest == digest {
                record.digest = record.identifiers.remove(0);
            } else {
                record.identifiers.retain(|d| *d != digest);
            }
            Ok(())
        })?;
        // The index entry goes only while it names this account: a database
        // 0.9.55 restored without the record's data key may hold a record
        // that still lists an identifier another account has taken since.
        if self
            .index_owner(&digest)?
            .is_some_and(|owner| owner != account)
        {
            return Ok(true);
        }
        let _ = self.staged.identifiers.remove(&digest);
        let _ = self.staged.removed.insert(digest);
        self.staged
            .writes
            .push(identifier_key(engine.collection, &digest));
        self.staged.ops.push(StagedOp::SetIdentifier {
            digest,
            account: None,
            at_ms: now_ms(),
        });
        Ok(true)
    }

    fn define_role(&mut self, role: Role) -> Result<RoleId> {
        let (next, id) = self.policy().with(role)?;
        let value = next.encode()?;
        self.staged
            .ops
            .retain(|op| !matches!(op, StagedOp::SetPolicy { .. }));
        self.staged.ops.push(StagedOp::SetPolicy {
            value,
            at_ms: now_ms(),
        });
        self.staged.writes.push(POLICY_CONFLICT_KEY.to_vec());
        self.staged.policy = Some(next);
        Ok(id)
    }

    fn assign_roles(&mut self, account: AccountId, roles: &[RoleId]) -> Result<()> {
        let policy = self.policy();
        let mut list: Vec<RoleId> = Vec::with_capacity(roles.len());
        for role in roles {
            if policy.get(*role).is_none() {
                return Err(Error::invalid("role", "not defined"));
            }
            if !list.contains(role) {
                list.push(*role);
            }
        }
        if list.len() > MAX_ACCOUNT_ROLES {
            return Err(Error::invalid("roles", "an account holds at most 16"));
        }
        self.update_any(account, UPDATE_ROLES, |record| {
            record.roles = list;
            Ok(())
        })
    }

    #[cfg(feature = "totp")]
    fn add_totp(&mut self, account: AccountId) -> Result<totp::TotpEnrollment> {
        let engine = self.staged.engine;
        if !self.staged.accounts.contains(&account) && !self.live_account(account)? {
            return Err(Error::invalid("account", "no such account"));
        }
        self.staged.note(totp_conflict(&account));
        let random =
            crypt_io::generate_key().map_err(|e| Error::storage("drawing random bytes", e))?;
        let mut secret = Zeroizing::new([0; totp::SECRET_LEN]);
        secret.copy_from_slice(&random[..totp::SECRET_LEN]);
        // TOTP is on: a new secret only after an explicit `remove_totp`
        // (the user turning it off, or an administrator's reset).
        if engine.totp_record(account)?.is_some_and(|on| on.confirmed) {
            return Err(Error::invalid("totp", "already on"));
        }
        let record = totp::TotpRecord {
            secret: secret.clone(),
            confirmed: false,
            last_step: 0,
            pending: None,
        };
        self.stage_totp(account, Some(&record), TOTP_ADDED)?;
        Ok(totp::TotpEnrollment { secret })
    }

    #[cfg(feature = "totp")]
    fn confirm_totp(&mut self, account: AccountId, code: &str) -> Result<bool> {
        self.use_totp(account, code, false)
    }

    #[cfg(feature = "totp")]
    fn check_totp(&mut self, account: AccountId, code: &str) -> Result<bool> {
        self.use_totp(account, code, true)
    }

    #[cfg(feature = "totp")]
    fn use_totp(&mut self, account: AccountId, code: &str, confirmed: bool) -> Result<bool> {
        let engine = self.staged.engine;
        self.staged.note(totp_conflict(&account));
        let now = now_ms();
        // A second-factor check (not an enrolment) shares the account's
        // lock-out with its passwords: locked out, no code is checked; a
        // wrong code counts as a failure, wherever the check comes from.
        let key = *account.as_bytes();
        if confirmed && engine.locked_until(key, now).is_some() {
            return Ok(false);
        }
        let Some(record) = engine.totp_record(account)? else {
            return Ok(false);
        };
        // Confirming an account whose TOTP is on confirms nothing: a secret
        // 0.8 left pending beside the confirmed one is never moved to.
        if record.confirmed != confirmed {
            return Ok(false);
        }
        let Some(step) = record.accept(code, now / 1000) else {
            if confirmed {
                // On the shared lock-out, and on a count of wrong codes of
                // its own that no password clears.
                let _ = engine.count_failure(key, now);
                let _ = engine.count_code_failure(key, now);
            }
            // Concurrent uses of one code conflict on the record.
            self.staged.writes.push(totp_conflict(&account));
            return Ok(false);
        };
        if confirmed {
            engine.clear_failures(key);
            engine.clear_code_failures(key);
        }
        let next = totp::TotpRecord {
            secret: record.secret.clone(),
            confirmed: true,
            last_step: step,
            // A secret 0.8 left pending is dropped on the next use.
            pending: None,
        };
        let what = if confirmed { TOTP_USED } else { TOTP_CONFIRMED };
        self.stage_totp(account, Some(&next), what)?;
        Ok(true)
    }

    #[cfg(feature = "totp")]
    fn remove_totp(&mut self, account: AccountId) -> Result<bool> {
        let engine = self.staged.engine;
        self.staged.note(totp_conflict(&account));
        if engine.totp_record(account)?.is_none() {
            return Ok(false);
        }
        self.stage_totp(account, None, TOTP_REMOVED)?;
        Ok(true)
    }

    #[cfg(feature = "totp")]
    fn stage_totp(
        &mut self,
        account: AccountId,
        record: Option<&totp::TotpRecord>,
        what: u8,
    ) -> Result<()> {
        let engine = self.staged.engine;
        let value = match record {
            Some(record) => engine.seal_private(
                account,
                &totp_key(engine.collection, account),
                &record.encode(),
            )?,
            None => Vec::new(),
        };
        self.staged.writes.push(totp_conflict(&account));
        self.staged.ops.push(StagedOp::PutTotp {
            account,
            what,
            value,
            at_ms: now_ms(),
        });
        Ok(())
    }

    #[cfg(feature = "passkey")]
    fn passkey_challenge(
        &mut self,
        payload: [u8; 4],
        account: AccountId,
    ) -> Result<passkey::PasskeyChallenge> {
        let token =
            self.stage_single_use_payload(payload, account, Duration::from_millis(CHALLENGE_MS))?;
        let bytes = token::parse(token.as_str())
            .ok_or_else(|| Error::corrupt("a challenge just made", 0))?;
        Ok(passkey::PasskeyChallenge { bytes })
    }

    #[cfg(feature = "passkey")]
    fn passkey_registration(&mut self, account: AccountId) -> Result<passkey::PasskeyChallenge> {
        if !self.staged.accounts.contains(&account) && !self.live_account(account)? {
            return Err(Error::invalid("account", "no such account"));
        }
        self.passkey_challenge(PASSKEY_REGISTRATION_PAYLOAD, account)
    }

    /// A sign-in challenge that takes no place in the session table:
    /// 12 random bytes, the second it was made in (4 bytes), and a tag of
    /// both under the realm's sign-in key (16 bytes). Anyone may ask for
    /// one, so none is kept: asking for many takes no room. Its use is
    /// recorded when it is redeemed.
    #[cfg(feature = "passkey")]
    fn passkey_sign_in(&mut self) -> Result<passkey::PasskeyChallenge> {
        let engine = self.staged.engine;
        let random =
            crypt_io::generate_key().map_err(|e| Error::storage("drawing random bytes", e))?;
        let mut head = [0u8; 16];
        head[..12].copy_from_slice(&random[..12]);
        // Seconds since 1970 fit 4 bytes until 2106.
        head[12..].copy_from_slice(&((now_ms() / 1000) as u32).to_le_bytes());
        let tag = engine.sign_in_tag(&head)?;
        let mut bytes = Zeroizing::new([0u8; 32]);
        bytes[..16].copy_from_slice(&head);
        bytes[16..].copy_from_slice(&tag);
        Ok(passkey::PasskeyChallenge { bytes })
    }

    /// Redeem a sign-in challenge: `false` unless this realm made it within
    /// its five minutes and it was not redeemed before. The use is recorded
    /// in the commit, as a revoked entry of its digest in the session
    /// table: it holds across a restart, two uses at once conflict, and it
    /// needs no new form on disk. A full table answers `Busy`, as an issue
    /// does. A challenge made before 0.9.56 is redeemed from the table.
    #[cfg(feature = "passkey")]
    fn redeem_sign_in_challenge(&mut self, challenge: &[u8; 32]) -> Result<bool> {
        let engine = self.staged.engine;
        let now = now_ms();
        // Sealed, no challenge redeems; the commit is refused anyway.
        match engine.sign_in_challenge_fresh(challenge, now) {
            Ok(Some(true)) => {}
            Ok(None) => {
                return Ok(self
                    .redeem_passkey_challenge(challenge, PASSKEY_SIGN_IN_PAYLOAD)
                    .is_some());
            }
            Ok(Some(false)) | Err(_) => return Ok(false),
        }
        let digest = engine.single_use_digest(challenge)?;
        self.staged.note(session_key(&digest));
        let staged = self
            .staged
            .ops
            .iter()
            .any(|op| matches!(op, StagedOp::RevokeSession { digest: d, .. } if *d == digest));
        if staged || engine.sessions.get(&digest).is_some() {
            return Ok(false);
        }
        if engine.sessions.len() + self.staged.issued.len() >= engine.max_sessions {
            return Err(table_full());
        }
        self.staged.writes.push(session_key(&digest));
        self.staged.ops.push(StagedOp::RevokeSession {
            digest,
            reason: RevokeReason::Revoked,
            at_ms: now,
        });
        Ok(true)
    }

    #[cfg(feature = "passkey")]
    fn redeem_passkey_challenge(
        &mut self,
        challenge: &[u8; 32],
        payload: [u8; 4],
    ) -> Option<AccountId> {
        let engine = self.staged.engine;
        // Sealed, no challenge redeems; the commit is refused anyway.
        let digest = engine.single_use_digest(challenge).ok()?;
        self.staged.note(session_key(&digest));
        let account = match engine.sessions.get(&digest) {
            Some(Slot::Live(session))
                if now_ms() < session.expires_ms && session.payload.as_bytes() == payload =>
            {
                session.account
            }
            _ => return None,
        };
        self.staged.writes.push(session_key(&digest));
        self.staged.ops.push(StagedOp::RevokeSession {
            digest,
            reason: RevokeReason::Revoked,
            at_ms: now_ms(),
        });
        Some(account)
    }

    #[cfg(feature = "passkey")]
    fn add_passkey(
        &mut self,
        account: AccountId,
        rp: &passkey::RelyingParty,
        registration: &passkey::PasskeyRegistration<'_>,
    ) -> Result<passkey::PasskeyId> {
        let engine = self.staged.engine;
        let bad = |reason| Error::invalid("passkey registration", reason);
        let challenge =
            passkey::check_client_data(rp, registration.client_data_json, "webauthn.create")
                .ok_or_else(|| bad("client data"))?;
        let data = passkey::parse_auth_data(registration.authenticator_data)
            .ok_or_else(|| bad("authenticator data"))?;
        if data.rp_id_hash != crypt_io::hash::sha256(rp.id.as_bytes()) {
            return Err(bad("another relying party"));
        }
        if !passkey::flags_ok(rp, &data) {
            return Err(bad("the user was not present or not verified"));
        }
        let (credential_id, cose_key) = data.credential.ok_or_else(|| bad("no credential"))?;
        crypt_io::sign::CosePublicKey::from_cose_key(cose_key)
            .map_err(|_| bad("a key of another algorithm"))?;
        if self.redeem_passkey_challenge(&challenge, PASSKEY_REGISTRATION_PAYLOAD) != Some(account)
        {
            return Err(bad("challenge unknown, used, or expired"));
        }
        // As for an API key: an erasure landing first makes this run again.
        if !self.staged.accounts.contains(&account)
            && !{
                self.staged
                    .writes
                    .push(account_key(engine.collection, account));
                self.live_account(account)
            }?
        {
            return Err(Error::invalid("account", "no such account"));
        }
        let digest = engine.passkey_digest(credential_id)?;
        self.staged.note(passkey_conflict(&digest));
        if engine.passkey_record(&digest)?.is_some() {
            return Err(Error::AlreadyExists { what: "passkey" });
        }
        let record = passkey::PasskeyRecord {
            account,
            cose_key: cose_key.to_vec(),
            sign_count: data.sign_count,
            created_ms: now_ms(),
            last_used_ms: 0,
        };
        self.stage_passkey(digest, &record, PASSKEY_ADDED)?;
        Ok(passkey_id(&digest))
    }

    #[cfg(feature = "passkey")]
    fn remove_passkey(&mut self, account: AccountId, id: passkey::PasskeyId) -> Result<bool> {
        let engine = self.staged.engine;
        let Some(digest) = engine
            .passkeys_of(account)?
            .into_iter()
            .find(|d| passkey_id(d) == id)
        else {
            return Ok(false);
        };
        self.stage_passkey_removed(account, digest);
        Ok(true)
    }

    /// Stage the removal of `account`'s passkey with credential digest
    /// `digest`: its record and its index row.
    #[cfg(feature = "passkey")]
    fn stage_passkey_removed(&mut self, account: AccountId, digest: [u8; 32]) {
        self.staged.note(passkey_conflict(&digest));
        self.staged.writes.push(passkey_conflict(&digest));
        self.staged.ops.push(StagedOp::PutPasskey {
            digest,
            account,
            what: PASSKEY_REMOVED,
            value: Vec::new(),
            at_ms: now_ms(),
        });
    }

    #[cfg(feature = "passkey")]
    fn stage_passkey(
        &mut self,
        digest: [u8; 32],
        record: &passkey::PasskeyRecord,
        what: u8,
    ) -> Result<()> {
        let engine = self.staged.engine;
        let value = self
            .staged
            .keys()?
            .seal_file(&passkey_key(engine.collection, &digest), &record.encode())?;
        self.staged.writes.push(passkey_conflict(&digest));
        // An erasure writes the account record: a passkey written back
        // (added, or used to sign in) for an account an erasure removes
        // first runs again, and finds no account or no passkey.
        self.staged
            .writes
            .push(account_key(engine.collection, record.account));
        self.staged.ops.push(StagedOp::PutPasskey {
            digest,
            account: record.account,
            what,
            value,
            at_ms: now_ms(),
        });
        Ok(())
    }

    #[cfg(feature = "passkey")]
    fn complete_passkey(
        &mut self,
        rp: &passkey::RelyingParty,
        assertion: &passkey::PasskeyAssertion<'_>,
        spec: SessionSpec,
    ) -> Result<Option<PasskeyOutcome>> {
        let engine = self.staged.engine;
        let Some(challenge) =
            passkey::check_client_data(rp, assertion.client_data_json, "webauthn.get")
        else {
            return Ok(None);
        };
        let Some(data) = passkey::parse_auth_data(assertion.authenticator_data) else {
            return Ok(None);
        };
        if data.rp_id_hash != crypt_io::hash::sha256(rp.id.as_bytes())
            || !passkey::flags_ok(rp, &data)
            || data.credential.is_some()
        {
            return Ok(None);
        }
        if assertion.credential_id.len() > passkey::MAX_CREDENTIAL_ID
            || assertion.signature.len() > passkey::MAX_SIGNATURE
        {
            return Ok(None);
        }
        let digest = engine.passkey_digest(assertion.credential_id)?;
        self.staged.note(passkey_conflict(&digest));
        let Some(mut record) = engine.passkey_record(&digest)? else {
            return Ok(None);
        };
        let Ok(key) = crypt_io::sign::CosePublicKey::from_cose_key(&record.cose_key) else {
            return Ok(None);
        };
        let mut signed = assertion.authenticator_data.to_vec();
        signed.extend_from_slice(&crypt_io::hash::sha256(assertion.client_data_json));
        if key.check(&signed, assertion.signature).is_err() {
            return Ok(None);
        }
        // A counter that does not rise means a cloned authenticator; one
        // that stays at zero is an authenticator without a counter.
        if (data.sign_count != 0 || record.sign_count != 0) && data.sign_count <= record.sign_count
        {
            return Ok(None);
        }
        if !self.redeem_sign_in_challenge(&challenge)? {
            return Ok(None);
        }
        let account = record.account;
        if let Some(stored) = engine.load_account(account)? {
            if let Some(until) = stored.standing.blocked_until(now_ms()) {
                return Ok(Some(Err(until)));
            }
        } else {
            return Ok(None);
        }
        record.sign_count = data.sign_count;
        record.last_used_ms = now_ms();
        self.stage_passkey(digest, &record, PASSKEY_USED)?;
        let token = self.issue_session(account, spec)?;
        Ok(Some(Ok((account, token))))
    }

    #[cfg(feature = "totp")]
    fn complete_second_factor(
        &mut self,
        challenge: &str,
        code: &str,
        spec: SessionSpec,
    ) -> Result<Option<(AccountId, Option<Token>)>> {
        let engine = self.staged.engine;
        let Some(random) = token::parse(challenge) else {
            return Ok(None);
        };
        let digest = engine.single_use_digest(&random)?;
        self.staged.note(session_key(&digest));
        // A challenge from an earlier epoch is dead: one staged just before
        // a password change or a sign-out everywhere, whose commit applied
        // after it, gives no session.
        let account = match engine.sessions.get(&digest) {
            Some(Slot::Live(session))
                if now_ms() < session.expires_ms
                    && session.payload.as_bytes() == CHALLENGE_PAYLOAD
                    && session.epoch == self.epoch(session.account) =>
            {
                session.account
            }
            _ => return Ok(None),
        };
        if !self.check_totp(account, code)? {
            return Ok(Some((account, None)));
        }
        self.staged.writes.push(session_key(&digest));
        self.staged.ops.push(StagedOp::RevokeSession {
            digest,
            reason: RevokeReason::Revoked,
            at_ms: now_ms(),
        });
        let token = self.issue_session(account, spec)?;
        Ok(Some((account, Some(token))))
    }

    fn new_recovery_codes(&mut self, account: AccountId) -> Result<recovery::RecoveryCodes> {
        let engine = self.staged.engine;
        if !self.staged.accounts.contains(&account) && !self.live_account(account)? {
            return Err(Error::invalid("account", "no such account"));
        }
        let mut codes = Vec::with_capacity(recovery::COUNT);
        let mut digests = Vec::with_capacity(recovery::COUNT);
        for _ in 0..recovery::COUNT {
            let (text, symbols) = recovery::generate()?;
            digests.push(engine.recovery_digest(account, &symbols[..])?);
            codes.push(text);
        }
        self.stage_recovery(account, &digests, false)?;
        Ok(recovery::RecoveryCodes { codes })
    }

    fn use_recovery_code(&mut self, account: AccountId, code: &str) -> Result<bool> {
        let engine = self.staged.engine;
        let key = *account.as_bytes();
        let now = now_ms();
        // Locked out by wrong codes: none is checked.
        if engine.code_locked_until(key, now).is_some() {
            return Ok(false);
        }
        let Some(symbols) = recovery::normalize(code) else {
            let _ = engine.count_code_failure(key, now);
            return Ok(false);
        };
        let digest = engine.recovery_digest(account, &symbols[..])?;
        // Two uses at once conflict on the account's codes: one lands.
        self.staged.note(recovery_conflict(&account));
        let mut digests = match self.staged.ops.iter().rev().find_map(|op| match op {
            StagedOp::PutRecovery {
                account: a, value, ..
            } if *a == account => Some(value.clone()),
            _ => None,
        }) {
            Some(sealed) => match engine.open_private(
                account,
                &recovery_key(engine.collection, account),
                &sealed,
            )? {
                Some(plain) => recovery::decode(&plain)?,
                None => Vec::new(),
            },
            None => engine.recovery_digests(account)?,
        };
        let before = digests.len();
        // Keyed digests: comparing them reveals nothing of the code.
        digests.retain(|d| *d != digest);
        if digests.len() == before {
            let _ = engine.count_code_failure(key, now);
            self.staged.writes.push(recovery_conflict(&account));
            return Ok(false);
        }
        // An accepted code, as with TOTP: the count starts again.
        engine.clear_code_failures(key);
        self.stage_recovery(account, &digests, true)?;
        Ok(true)
    }

    fn stage_recovery(
        &mut self,
        account: AccountId,
        digests: &[[u8; 32]],
        used: bool,
    ) -> Result<()> {
        let engine = self.staged.engine;
        let value = engine.seal_private(
            account,
            &recovery_key(engine.collection, account),
            &recovery::encode(digests),
        )?;
        self.staged.writes.push(recovery_conflict(&account));
        self.staged.ops.push(StagedOp::PutRecovery {
            account,
            used,
            value,
            at_ms: now_ms(),
        });
        Ok(())
    }

    /// Stage `account`'s recovery codes as none, without its data key: the
    /// empty set is sealed under the file key, as records from before 0.5
    /// are, so nothing is made for an account whose key is gone or damaged.
    /// For a restore's replay, when its stored codes cannot be read.
    fn stage_recovery_cleared(&mut self, account: AccountId) -> Result<()> {
        let engine = self.staged.engine;
        let key = recovery_key(engine.collection, account);
        let value = self
            .staged
            .keys()?
            .seal_file(&key, &recovery::encode(&[]))?;
        self.staged.writes.push(recovery_conflict(&account));
        self.staged.ops.push(StagedOp::PutRecovery {
            account,
            used: true,
            value,
            at_ms: now_ms(),
        });
        Ok(())
    }

    fn create_api_key(
        &mut self,
        account: AccountId,
        scopes: &[&str],
        expiry: Option<SystemTime>,
    ) -> Result<keys::ApiKey> {
        let engine = self.staged.engine;
        // An erasure writes the account record's key: counted as a write
        // here too, so an erasure landing first makes this run again (every
        // commit checks its writes; a read is checked only in a serializable
        // one), and then find no account.
        if !self.staged.accounts.contains(&account)
            && !{
                self.staged
                    .writes
                    .push(account_key(engine.collection, account));
                self.live_account(account)
            }?
        {
            return Err(Error::invalid("account", "no such account"));
        }
        let scopes = keys::check_scopes(scopes)?;
        let now = now_ms();
        let expires_ms = match expiry {
            Some(at) => {
                let at = keys::ms_since_epoch(at)?;
                if at <= now {
                    return Err(Error::invalid("expiry", "has passed"));
                }
                at
            }
            None => 0,
        };
        let (token, random) = Token::generate()?;
        let digest = engine.api_key_digest(&random)?;
        let id = engine.api_key_id(&digest)?;
        let record = keys::KeyRecord {
            account,
            id,
            created_ms: now,
            expires_ms,
            revoked_ms: 0,
            scopes,
        };
        self.stage_key(digest, &record)?;
        Ok(keys::ApiKey { id, token })
    }

    fn revoke_api_key(&mut self, id: keys::ApiKeyId) -> Result<bool> {
        let engine = self.staged.engine;
        self.staged.note(api_key_conflict(&id));
        let Some(digest) = engine.api_key_digest_of(&id)? else {
            return Ok(false);
        };
        let Some(mut record) = engine.api_key_record(&digest)? else {
            return Ok(false);
        };
        // The index row is not sealed: one pointing at another key's record
        // must never revoke that key in this one's place.
        if record.id != id {
            return Err(Error::corrupt("an api key index", 0));
        }
        if record.revoked_ms != 0 {
            return Ok(false);
        }
        record.revoked_ms = now_ms();
        self.stage_key(digest, &record)?;
        Ok(true)
    }

    fn stage_key(&mut self, digest: [u8; 32], record: &keys::KeyRecord) -> Result<()> {
        let engine = self.staged.engine;
        let value = self
            .staged
            .keys()?
            .seal_file(&api_key_key(engine.collection, &digest), &record.encode()?)?;
        self.staged.writes.push(api_key_conflict(&record.id));
        // As for a passkey: a key made or revoked for an account an
        // erasure removes first runs again, and finds no account or no
        // key.
        self.staged
            .writes
            .push(account_key(engine.collection, record.account));
        self.staged.ops.push(StagedOp::PutKey {
            id: record.id,
            digest,
            account: record.account,
            revoked: record.revoked_ms != 0,
            value,
            at_ms: now_ms(),
        });
        Ok(())
    }

    fn revoke_session(&mut self, account: AccountId, id: types::SessionId) -> Result<bool> {
        let engine = self.staged.engine;
        let epoch = self.epoch(account);
        let unsealed = engine.unsealed()?;
        let found = engine
            .sessions
            .sessions_of(account, epoch, now_ms())
            .into_iter()
            .map(|(digest, ..)| digest)
            .find(|digest| session_id_of(&unsealed, digest) == id);
        let Some(digest) = found else {
            return Ok(false);
        };
        self.staged.note(session_key(&digest));
        self.staged.writes.push(session_key(&digest));
        self.staged.ops.push(StagedOp::RevokeSession {
            digest,
            reason: RevokeReason::Revoked,
            at_ms: now_ms(),
        });
        Ok(true)
    }

    fn revoke(&mut self, token: impl AsRef<str>) -> Result<bool> {
        let engine = self.staged.engine;
        let Some(random) = token::parse(token.as_ref()) else {
            return Ok(false);
        };
        let digest = engine.token_digest(&random)?;
        // A decoy is no session: it answers as a token never issued would,
        // and stays planted (only `retire_decoy` removes it).
        let live = matches!(
            {
                self.staged.note(session_key(&digest));
                engine.sessions.get(&digest)
            },
            Some(Slot::Live(_))
        ) || self.staged.issued.contains(&digest);
        if !live {
            return Ok(false);
        }
        self.staged.writes.push(session_key(&digest));
        self.staged.ops.push(StagedOp::RevokeSession {
            digest,
            reason: RevokeReason::Revoked,
            at_ms: now_ms(),
        });
        Ok(true)
    }

    fn retire_decoy(&mut self, token: &str) -> Result<bool> {
        let engine = self.staged.engine;
        let Some(random) = token::parse(token) else {
            return Ok(false);
        };
        let digest = engine.token_digest(&random)?;
        self.staged.note(session_key(&digest));
        if !matches!(engine.sessions.get(&digest), Some(Slot::Decoy)) {
            return Ok(false);
        }
        // The apply removes a decoy the revocation names.
        self.staged.writes.push(session_key(&digest));
        self.staged.ops.push(StagedOp::RevokeSession {
            digest,
            reason: RevokeReason::Revoked,
            at_ms: now_ms(),
        });
        Ok(true)
    }
}

/// The auth engine's operations outside a transaction.
///
/// Returned by [`Database::auth`]. Each writing call here is its own commit;
/// to write auth and content together, use
/// [`Database::commit`](crate::Database::commit) and
/// [`Transaction::auth`](crate::Transaction::auth).
#[derive(Debug, Clone, Copy)]
pub struct Auth<'db> {
    pub(crate) db: &'db Database,
    pub(crate) engine: AuthRef<'db>,
}

impl Auth<'_> {
    fn engine(&self) -> AuthRef<'_> {
        self.engine
    }

    /// `result`, after raising [`SecurityEvent::IdentifierMismatch`] for
    /// the owner when it refuses an identifier row that names an account
    /// not listing it: the caller sees only the error.
    fn noticed<T>(&self, result: Result<T>) -> Result<T> {
        if let Err(Error::Corrupt { what, .. } | Error::Unreadable { what, .. }) = &result {
            if *what == IDENTIFIER_MISMATCH {
                self.db
                    .observers()
                    .security(SecurityEvent::IdentifierMismatch);
            }
        }
        result
    }

    /// The realm this handle acts on.
    pub(crate) fn collection(&self) -> u32 {
        self.engine.collection()
    }

    /// A signed export of the realm's audit records with ids in `ids`
    /// (feature `audit-export`): every record of the chain is verified
    /// first, then the range is signed with the realm's Ed25519 key, so an
    /// auditor checks it with [`audit_public_key`](Self::audit_public_key)
    /// and no other secret. See [`AuditExport`](crate::AuditExport).
    ///
    /// ```
    /// # fn main() -> nex_db::Result<()> {
    /// # let dir = std::env::temp_dir().join(format!("nex-db-doc-audit-{}", std::process::id()));
    /// # let _ = std::fs::remove_dir_all(&dir);
    /// let db = nex_db::open(&dir)?;
    /// let _ = db.auth().sign_up("ann@example.com", "correct horse battery staple")?;
    /// let bytes = db.auth().audit_export(..)?.to_bytes();
    ///
    /// // The auditor, with the published key only:
    /// let public_key = db.auth().audit_public_key()?;
    /// let export = nex_db::AuditExport::from_bytes(&bytes, &public_key)?;
    /// assert_eq!(export.events()[0].action(), "account.created");
    /// # drop(db);
    /// # let _ = std::fs::remove_dir_all(&dir);
    /// # Ok(())
    /// # }
    /// ```
    ///
    /// # Errors
    ///
    /// - [`Error::Unreadable`] when the chain does not verify.
    /// - [`Error::Invalid`] with split auth when the export would be over
    ///   16 MiB (about 200,000 events): export the range in parts. With
    ///   split auth the auth process makes and signs the export, and this
    ///   process checks the signature (since 0.9.51).
    /// - [`Error::Storage`] when the chain file cannot be read.
    #[cfg(feature = "audit-export")]
    #[cfg_attr(docsrs, doc(cfg(feature = "audit-export")))]
    pub fn audit_export(&self, ids: impl std::ops::RangeBounds<u64>) -> Result<crate::AuditExport> {
        self.engine.serving()?;
        match self.engine() {
            AuthRef::Local(engine) => engine.audit_export((ids.start_bound(), ids.end_bound())),
            #[cfg(feature = "split-auth")]
            AuthRef::Remote(remote) => {
                use std::ops::Bound;
                let first = match ids.start_bound() {
                    Bound::Included(&id) => id,
                    Bound::Excluded(&id) => id.saturating_add(1),
                    Bound::Unbounded => 0,
                };
                let end = match ids.end_bound() {
                    Bound::Included(&id) => id.saturating_add(1),
                    Bound::Excluded(&id) => id,
                    Bound::Unbounded => u64::MAX,
                };
                remote.audit_export(first, end)
            }
        }
    }

    /// The realm's public key for its signed audit exports (feature
    /// `audit-export`): publish it where auditors find it. It is derived
    /// from the root key, so it stays the same across restarts.
    ///
    /// # Errors
    ///
    /// As [`audit_export`](Self::audit_export).
    #[cfg(feature = "audit-export")]
    #[cfg_attr(docsrs, doc(cfg(feature = "audit-export")))]
    pub fn audit_public_key(&self) -> Result<[u8; 32]> {
        self.engine.serving()?;
        match self.engine() {
            AuthRef::Local(engine) => export::public_key(&engine.unsealed()?.audit_sign),
            #[cfg(feature = "split-auth")]
            AuthRef::Remote(remote) => remote.audit_public_key(),
        }
    }

    /// Check a session token. Reads memory only and allocates nothing (with
    /// split auth: one round trip to the auth process, and no allocation
    /// once the calling thread has made one check).
    ///
    /// ```no_run
    /// # fn main() -> nex_db::Result<()> {
    /// let db = nex_db::open("data/site")?;
    /// # let cookie = "";
    /// match db.auth().validate(cookie)? {
    ///     nex_db::Validation::Valid(session) => println!("account {}", session.account()),
    ///     _ => println!("guest"),
    /// }
    /// # Ok(())
    /// # }
    /// ```
    ///
    /// A token that [`AuthTx::rotate`] replaced gives
    /// `Revoked { reason: Rotated }`. Since 0.9.35, presented more than a
    /// minute after its rotation (a request still in flight gets that
    /// minute), it also revokes the session it was rotated into, in a commit
    /// of its own, and raises [`SecurityEvent::RotatedTokenReused`]: two
    /// parties hold the session. The tokens kept for this are those
    /// [`AuthTx::rotate`] lists; one no longer kept reads as `Unknown`. Once
    /// the session has ended only the two it replaced last are kept, and
    /// none of them leads to a session to revoke.
    ///
    /// # Errors
    ///
    /// None embedded. With split auth, where the check is one round trip to
    /// the auth process, [`Error::Storage`] once that process is gone.
    pub fn validate(&self, token: impl AsRef<str>) -> Result<Validation> {
        let (validation, decoy) = self.engine().validate(token.as_ref())?;
        if decoy {
            self.db.observers().security(SecurityEvent::DecoyPresented);
        } else if let Validation::Revoked { reason } = validation {
            self.revoked_presented(token.as_ref(), reason);
        }
        Ok(validation)
    }

    /// A revoked token was presented: raise the event, and when a rotation
    /// replaced it, revoke the session it was rotated into. The token is
    /// refused either way, so a commit that fails (a replica, a sealed
    /// engine, a full queue) leaves only the revocation undone.
    fn revoked_presented(&self, token: &str, reason: RevokeReason) {
        self.db
            .observers()
            .security(SecurityEvent::RevokedSessionPresented);
        if reason != RevokeReason::Rotated {
            return;
        }
        let collection = self.engine.collection();
        if let Ok(Some(account)) = self
            .db
            .commit(|tx| tx.auth_of(collection).revoke_reused(token))
        {
            self.db
                .observers()
                .security(SecurityEvent::RotatedTokenReused { account });
        }
    }

    /// Plant a decoy token in its own commit. See [`AuthTx::plant_decoy`].
    ///
    /// # Errors
    ///
    /// As [`AuthTx::plant_decoy`], plus the errors of [`Database::commit`].
    pub fn plant_decoy(&self) -> Result<Token> {
        self.db
            .commit(|tx| tx.auth_of(self.engine.collection()).plant_decoy())
    }

    /// Hash a password with Argon2id (19 MiB, 2 passes, 1 lane, random
    /// salt). Takes tens of milliseconds by design. Call it before
    /// [`Database::commit`], never inside the closure.
    ///
    /// # Errors
    ///
    /// - [`Error::Invalid`] when the password is empty or longer than 1024
    ///   bytes.
    /// - [`Error::Busy`] when as many hashes as the machine has cores are
    ///   already running.
    pub fn hash_password(&self, password: &str) -> Result<HashedPassword> {
        self.engine().hash_password(password)
    }

    /// Create an account in its own commit. See [`AuthTx::create_account`].
    ///
    /// # Errors
    ///
    /// As [`AuthTx::create_account`], plus the errors of
    /// [`Database::commit`].
    pub fn create_account(&self, identifier: &str, password: &HashedPassword) -> Result<AccountId> {
        self.db.commit(|tx| {
            tx.auth_of(self.engine.collection())
                .create_account(identifier, password)
        })
    }

    /// Create an account from a password: [`hash_password`](Self::hash_password),
    /// then [`create_account`](Self::create_account) in its own commit. To
    /// create the account in a commit with other changes, hash first and
    /// call [`AuthTx::create_account`] in the transaction.
    ///
    /// ```
    /// # #[cfg(feature = "auth")]
    /// # fn main() -> nex_db::Result<()> {
    /// use nex_db::{SessionSpec, SignIn};
    /// # let dir = std::env::temp_dir().join(format!("nex-db-doc-sign-up-{}", std::process::id()));
    /// # let _ = std::fs::remove_dir_all(&dir);
    /// let db = nex_db::open(&dir)?;
    /// let account = db.auth().sign_up("ann@example.com", "correct horse battery staple")?;
    /// let signed_in = db.auth().sign_in("ann@example.com", "correct horse battery staple", SessionSpec::web())?;
    /// assert!(matches!(signed_in, SignIn::Success { account: a, .. } if a == account));
    /// # drop(db);
    /// # let _ = std::fs::remove_dir_all(&dir);
    /// # Ok(())
    /// # }
    /// # #[cfg(not(feature = "auth"))]
    /// # fn main() {}
    /// ```
    ///
    /// # Errors
    ///
    /// As [`hash_password`](Self::hash_password) and
    /// [`create_account`](Self::create_account).
    pub fn sign_up(&self, identifier: &str, password: &str) -> Result<AccountId> {
        let hashed = self.hash_password(password)?;
        self.create_account(identifier, &hashed)
    }

    /// Issue a session in its own commit. See [`AuthTx::issue_session`].
    ///
    /// # Errors
    ///
    /// As [`AuthTx::issue_session`], plus the errors of
    /// [`Database::commit`].
    pub fn issue_session(&self, account: AccountId, spec: SessionSpec) -> Result<Token> {
        self.db.commit(|tx| {
            tx.auth_of(self.engine.collection())
                .issue_session(account, spec)
        })
    }

    /// Revoke a session in its own commit. See [`AuthTx::revoke`].
    ///
    /// # Errors
    ///
    /// The errors of [`Database::commit`].
    pub fn revoke(&self, token: impl AsRef<str>) -> Result<bool> {
        let token = token.as_ref();
        // A decoy sent to sign out (a logout handler that revokes without
        // validating) raises the alarm and stays planted.
        if self.presented_decoy(token)? {
            return Ok(false);
        }
        self.db
            .commit(|tx| tx.auth_of(self.engine.collection()).revoke(token))
    }

    /// Retire a decoy in its own commit. See [`AuthTx::retire_decoy`].
    ///
    /// # Errors
    ///
    /// The errors of [`Database::commit`].
    pub fn retire_decoy(&self, token: impl AsRef<str>) -> Result<bool> {
        let token = token.as_ref();
        self.db
            .commit(|tx| tx.auth_of(self.engine.collection()).retire_decoy(token))
    }

    /// True, after raising [`SecurityEvent::DecoyPresented`], when `token`
    /// is a planted decoy. One memory read (one round trip with split auth).
    fn presented_decoy(&self, token: &str) -> Result<bool> {
        let (_, decoy) = self.engine().validate(token)?;
        if decoy {
            self.db.observers().security(SecurityEvent::DecoyPresented);
        }
        Ok(decoy)
    }

    /// Make new recovery codes in their own commit. See
    /// [`AuthTx::new_recovery_codes`].
    ///
    /// # Errors
    ///
    /// As [`AuthTx::new_recovery_codes`], plus the errors of
    /// [`Database::commit`].
    pub fn new_recovery_codes(&self, account: AccountId) -> Result<recovery::RecoveryCodes> {
        self.db.commit(|tx| {
            tx.auth_of(self.engine.collection())
                .new_recovery_codes(account)
        })
    }

    /// Use a recovery code in its own commit. See
    /// [`AuthTx::use_recovery_code`].
    ///
    /// # Errors
    ///
    /// As [`AuthTx::use_recovery_code`], plus the errors of
    /// [`Database::commit`].
    pub fn use_recovery_code(&self, account: AccountId, code: &str) -> Result<bool> {
        self.db.commit(|tx| {
            tx.auth_of(self.engine.collection())
                .use_recovery_code(account, code)
        })
    }

    /// Make an API key in its own commit. See [`AuthTx::create_api_key`].
    ///
    /// ```no_run
    /// # fn main() -> nex_db::Result<()> {
    /// use nex_db::ApiKeyCheck;
    /// let db = nex_db::open("data/site")?;
    /// # let account = nex_db::AccountId::from_bytes([1; 16]);
    /// let key = db.auth().create_api_key(account, &["posts:read"], None)?;
    /// // Hand `key.as_str()` to the program; on each request:
    /// if let ApiKeyCheck::Valid { account, scopes, .. } = db.auth().validate_api_key(key.as_str())? {
    /// #   let _ = (account, scopes);
    /// }
    /// # Ok(())
    /// # }
    /// ```
    ///
    /// # Errors
    ///
    /// As [`AuthTx::create_api_key`], plus the errors of
    /// [`Database::commit`].
    pub fn create_api_key(
        &self,
        account: AccountId,
        scopes: &[&str],
        expiry: Option<SystemTime>,
    ) -> Result<keys::ApiKey> {
        self.db.commit(|tx| {
            tx.auth_of(self.engine.collection())
                .create_api_key(account, scopes, expiry)
        })
    }

    /// Check an API key's text: its account and scopes, or why it does not
    /// count. One read of the account store and one decryption.
    ///
    /// # Errors
    ///
    /// Only storage errors; a malformed key gives
    /// [`ApiKeyCheck::Malformed`](keys::ApiKeyCheck::Malformed).
    pub fn validate_api_key(&self, text: impl AsRef<str>) -> Result<keys::ApiKeyCheck> {
        self.engine.api_key_check(text.as_ref())
    }

    /// Revoke an API key in its own commit. See [`AuthTx::revoke_api_key`].
    ///
    /// # Errors
    ///
    /// As [`AuthTx::revoke_api_key`], plus the errors of
    /// [`Database::commit`].
    pub fn revoke_api_key(&self, id: keys::ApiKeyId) -> Result<bool> {
        self.db
            .commit(|tx| tx.auth_of(self.engine.collection()).revoke_api_key(id))
    }

    /// The live sessions of `account`, newest first: ids, times, never
    /// tokens or digests. For a "your devices" page.
    ///
    /// # Errors
    ///
    /// None embedded; with split auth, [`Error::Storage`] once the auth
    /// process is gone.
    pub fn sessions(&self, account: AccountId) -> Result<Vec<types::SessionInfo>> {
        self.budgeted(self.engine.sessions(account))
    }

    /// Raise [`SecurityEvent::ListingBudgetExhausted`] when `result` is the
    /// refusal of an admin listing over its budget.
    fn budgeted<T>(&self, result: Result<T>) -> Result<T> {
        if matches!(&result, Err(Error::Busy { what }) if *what == LISTING_BUDGET) {
            self.db
                .observers()
                .security(SecurityEvent::ListingBudgetExhausted);
        }
        result
    }

    /// End one session of `account` in its own commit. See
    /// [`AuthTx::revoke_session`].
    ///
    /// # Errors
    ///
    /// As [`AuthTx::revoke_session`], plus the errors of
    /// [`Database::commit`].
    pub fn revoke_session(&self, account: AccountId, id: types::SessionId) -> Result<bool> {
        self.db.commit(|tx| {
            tx.auth_of(self.engine.collection())
                .revoke_session(account, id)
        })
    }

    /// Sign an account out everywhere in its own commit. See
    /// [`AuthTx::revoke_all`].
    ///
    /// ```no_run
    /// # fn main() -> nex_db::Result<()> {
    /// # let db = nex_db::open("data/site")?;
    /// # let account = nex_db::AccountId::from_bytes([1; 16]);
    /// let ended = db.auth().revoke_all(account)?;
    /// # let _ = ended;
    /// # Ok(())
    /// # }
    /// ```
    ///
    /// # Errors
    ///
    /// As [`AuthTx::revoke_all`], plus the errors of [`Database::commit`].
    pub fn revoke_all(&self, account: AccountId) -> Result<u32> {
        self.db
            .commit(|tx| tx.auth_of(self.engine.collection()).revoke_all(account))
    }

    /// Erase an account in its own commit. See [`AuthTx::erase_account`].
    ///
    /// ```no_run
    /// # fn main() -> nex_db::Result<()> {
    /// # let db = nex_db::open("data/site")?;
    /// # let account = nex_db::AccountId::from_bytes([1; 16]);
    /// db.auth().erase_account(account)?;
    /// assert!(db.auth().account(account)?.is_none());
    /// # Ok(())
    /// # }
    /// ```
    ///
    /// # Errors
    ///
    /// As [`AuthTx::erase_account`], plus the errors of [`Database::commit`].
    pub fn erase_account(&self, account: AccountId) -> Result<()> {
        self.db
            .commit(|tx| tx.auth_of(self.engine.collection()).erase_account(account))
    }

    /// Replace a session's token in its own commit. See
    /// [`AuthTx::rotate`].
    ///
    /// # Errors
    ///
    /// As [`AuthTx::rotate`], plus the errors of [`Database::commit`].
    pub fn rotate(&self, token: impl AsRef<str>) -> Result<Token> {
        let token = token.as_ref();
        if self.presented_decoy(token)? {
            return Err(Error::invalid("token", "names no valid session"));
        }
        self.db
            .commit(|tx| tx.auth_of(self.engine.collection()).rotate(token))
    }

    /// Check `password` for `identifier` inside the engine and, when it
    /// matches, issue a session. The password hash never leaves the engine.
    ///
    /// ```no_run
    /// # fn main() -> nex_db::Result<()> {
    /// let db = nex_db::open("data/site")?;
    /// match db.auth().sign_in("ann@example.com", "correct horse battery staple", nex_db::SessionSpec::web())? {
    ///     nex_db::SignIn::Success { token, .. } => println!("cookie {}", token.as_str().len()),
    ///     _ => println!("wrong identifier or password"),
    /// }
    /// # Ok(())
    /// # }
    /// ```
    ///
    /// # Errors
    ///
    /// - [`Error::Invalid`] when the password is empty or longer than 1024
    ///   bytes.
    /// - [`Error::Busy`] when the hashing slots are full.
    /// - The errors of [`Database::commit`] when issuing the session.
    pub fn sign_in(&self, identifier: &str, password: &str, spec: SessionSpec) -> Result<SignIn> {
        let (check, mark) = self.verify_password_marked(identifier, password)?;
        // The session or challenge is staged only while the credential and
        // epoch the check read still stand: a password changed, or the
        // account signed out everywhere, while the check ran gets neither.
        let changed = |account: AccountId| -> Result<SignIn> {
            self.db.observers().security(SecurityEvent::SignInFailed {
                account: Some(account),
            });
            Ok(SignIn::Failed)
        };
        match (check, mark) {
            (PasswordCheck::Verified(account), Some(mark)) => {
                let token = self.db.commit(|tx| {
                    tx.auth_of(self.engine.collection())
                        .issue_session_marked(&mark, spec)
                })?;
                match token {
                    Some(token) => Ok(SignIn::Success { account, token }),
                    None => changed(account),
                }
            }
            (PasswordCheck::NeedsSecondFactor { account }, Some(mark)) => {
                let challenge = self.db.commit(|tx| {
                    tx.auth_of(self.engine.collection())
                        .stage_challenge_marked(&mark)
                })?;
                match challenge {
                    Some(challenge) => Ok(SignIn::NeedsSecondFactor { challenge }),
                    None => changed(account),
                }
            }
            (PasswordCheck::LockedOut { until }, _) => Ok(SignIn::LockedOut { until }),
            _ => Ok(SignIn::Failed),
        }
    }

    /// Complete a sign-in that answered [`SignIn::NeedsSecondFactor`] with
    /// a code from the account's authenticator app: a session on success.
    /// A wrong code counts as a failed sign-in (lock-out applies) and the
    /// challenge stays for another try until it expires (five minutes);
    /// an unknown, used, or expired challenge gives [`SignIn::Failed`].
    ///
    /// # Errors
    ///
    /// The errors of [`Database::commit`].
    #[cfg(feature = "totp")]
    #[cfg_attr(docsrs, doc(cfg(feature = "totp")))]
    pub fn verify_totp(
        &self,
        challenge: impl AsRef<str>,
        code: &str,
        spec: SessionSpec,
    ) -> Result<SignIn> {
        let engine = self.engine;
        let challenge = challenge.as_ref();
        let outcome = self.db.commit(|tx| {
            tx.auth_of(engine.collection())
                .complete_second_factor(challenge, code, spec)
        })?;
        match outcome {
            Some((account, Some(token))) => Ok(SignIn::Success { account, token }),
            Some((account, None)) => {
                // The code was counted where it was checked; a lock-out is
                // shared with password failures.
                let observers = self.db.observers();
                observers.security(SecurityEvent::SignInFailed {
                    account: Some(account),
                });
                match self.engine().locked_until(*account.as_bytes(), now_ms())? {
                    Some(until) => {
                        observers.security(SecurityEvent::LockedOut { account });
                        Ok(SignIn::LockedOut {
                            until: Some(time_of(until)),
                        })
                    }
                    None => Ok(SignIn::Failed),
                }
            }
            None => Ok(SignIn::Failed),
        }
    }

    /// Make a passkey registration challenge in its own commit. See
    /// [`AuthTx::passkey_registration`].
    ///
    /// # Errors
    ///
    /// As [`AuthTx::passkey_registration`], plus the errors of
    /// [`Database::commit`].
    #[cfg(feature = "passkey")]
    #[cfg_attr(docsrs, doc(cfg(feature = "passkey")))]
    pub fn passkey_registration(&self, account: AccountId) -> Result<passkey::PasskeyChallenge> {
        self.db.commit(|tx| {
            tx.auth_of(self.engine.collection())
                .passkey_registration(account)
        })
    }

    /// Register a passkey in its own commit. See [`AuthTx::add_passkey`].
    ///
    /// # Errors
    ///
    /// As [`AuthTx::add_passkey`], plus the errors of [`Database::commit`].
    #[cfg(feature = "passkey")]
    #[cfg_attr(docsrs, doc(cfg(feature = "passkey")))]
    pub fn add_passkey(
        &self,
        account: AccountId,
        rp: &passkey::RelyingParty,
        registration: &passkey::PasskeyRegistration<'_>,
    ) -> Result<passkey::PasskeyId> {
        self.db.commit(|tx| {
            tx.auth_of(self.engine.collection())
                .add_passkey(account, rp, registration)
        })
    }

    /// Make a passkey sign-in challenge. See [`AuthTx::passkey_sign_in`]:
    /// it stages nothing, so the commit writes nothing.
    ///
    /// # Errors
    ///
    /// As [`AuthTx::passkey_sign_in`], plus the errors of
    /// [`Database::commit`].
    #[cfg(feature = "passkey")]
    #[cfg_attr(docsrs, doc(cfg(feature = "passkey")))]
    pub fn passkey_sign_in(&self) -> Result<passkey::PasskeyChallenge> {
        self.db
            .commit(|tx| tx.auth_of(self.engine.collection()).passkey_sign_in())
    }

    /// Sign in with a passkey: check what `navigator.credentials.get`
    /// returned for a [`passkey_sign_in`](Self::passkey_sign_in) challenge
    /// (the client data's type, challenge, and origin; the RP ID; the
    /// user's presence, and verification when `rp` requires it; the
    /// signature; and a rising signature counter) and issue a session.
    /// A passkey is a sign-in of its own: no password, no TOTP code. Any
    /// failed check gives [`SignIn::Failed`]; a blocked account
    /// [`SignIn::LockedOut`].
    ///
    /// # Errors
    ///
    /// - [`Error::Busy`] when the session table has no room for the
    ///   challenge's record of its use or for the session.
    /// - The errors of [`Database::commit`].
    #[cfg(feature = "passkey")]
    #[cfg_attr(docsrs, doc(cfg(feature = "passkey")))]
    pub fn verify_passkey(
        &self,
        rp: &passkey::RelyingParty,
        assertion: &passkey::PasskeyAssertion<'_>,
        spec: SessionSpec,
    ) -> Result<SignIn> {
        let outcome = self.db.commit(|tx| {
            tx.auth_of(self.engine.collection())
                .complete_passkey(rp, assertion, spec)
        })?;
        Ok(match outcome {
            Some(Ok((account, token))) => SignIn::Success { account, token },
            Some(Err(until)) => {
                self.db.observers().security(SecurityEvent::SignInBlocked);
                SignIn::LockedOut { until }
            }
            None => {
                self.db
                    .observers()
                    .security(SecurityEvent::SignInFailed { account: None });
                SignIn::Failed
            }
        })
    }

    /// The API keys of `account`, oldest first, revoked and expired ones
    /// included: for a settings page that lists and revokes them. A key's
    /// text is never listed (it is not stored).
    ///
    /// ```
    /// # fn main() -> nex_db::Result<()> {
    /// # let dir = std::env::temp_dir().join(format!("nex-db-doc-api-keys-{}", std::process::id()));
    /// let db = nex_db::open(&dir)?;
    /// let ann = db.auth().sign_up("ann@example.com", "a long password")?;
    /// let key = db.auth().create_api_key(ann, &["posts:read"], None)?;
    /// let listed = db.auth().api_keys(ann)?;
    /// assert_eq!(listed.len(), 1);
    /// assert_eq!(listed[0].id(), key.id());
    /// assert_eq!(listed[0].scopes(), ["posts:read"]);
    /// # drop(db);
    /// # let _ = std::fs::remove_dir_all(&dir);
    /// # Ok(())
    /// # }
    /// ```
    ///
    /// # Errors
    ///
    /// Only storage errors.
    pub fn api_keys(&self, account: AccountId) -> Result<Vec<keys::ApiKeyInfo>> {
        self.budgeted(self.engine.api_keys(account))
    }

    /// The passkeys of `account`, oldest first.
    ///
    /// # Errors
    ///
    /// Only storage errors.
    #[cfg(feature = "passkey")]
    #[cfg_attr(docsrs, doc(cfg(feature = "passkey")))]
    pub fn passkeys(&self, account: AccountId) -> Result<Vec<passkey::PasskeyInfo>> {
        self.budgeted(self.engine.passkeys(account))
    }

    /// Remove a passkey in its own commit. See [`AuthTx::remove_passkey`].
    ///
    /// # Errors
    ///
    /// As [`AuthTx::remove_passkey`], plus the errors of
    /// [`Database::commit`].
    #[cfg(feature = "passkey")]
    #[cfg_attr(docsrs, doc(cfg(feature = "passkey")))]
    pub fn remove_passkey(&self, account: AccountId, id: passkey::PasskeyId) -> Result<bool> {
        self.db.commit(|tx| {
            tx.auth_of(self.engine.collection())
                .remove_passkey(account, id)
        })
    }

    /// Bind a device's key in its own commit. See [`AuthTx::bind_device`].
    ///
    /// ```
    /// # fn main() -> nex_db::Result<()> {
    /// # let dir = std::env::temp_dir().join(format!("nex-db-doc-device-{}", std::process::id()));
    /// # let _ = std::fs::remove_dir_all(&dir);
    /// use nex_db::{DeviceKey, SessionSpec, Validation};
    ///
    /// let db = nex_db::open(&dir)?;
    /// let ann = db.auth().sign_up("ann@example.com", "a long password")?;
    /// // The device's public key, from WebCrypto's exportKey("raw", ...).
    /// # let device_key = crypt_io::sign::Ed25519SigningKey::from_seed(&[7; 32]).unwrap();
    /// # let public_key = device_key.public_key();
    /// let device = db.auth().bind_device(ann, &DeviceKey::ed25519(&public_key)?)?;
    /// let token = db.auth().issue_session(ann, SessionSpec::web().device(device))?;
    /// assert_eq!(db.auth().validate(&token)?, Validation::ProofNeeded);
    ///
    /// // The device signs a challenge; the session is valid while the proof holds.
    /// let challenge = db.auth().device_challenge(&token)?.unwrap();
    /// # let signature = device_key.sign(challenge.as_bytes());
    /// let proved = db.auth().prove_device(&token, challenge.as_bytes(), &signature)?;
    /// assert!(matches!(proved, Validation::Valid(s) if s.device() == Some(device)));
    /// assert!(matches!(db.auth().validate(&token)?, Validation::Valid(_)));
    /// # drop(db);
    /// # let _ = std::fs::remove_dir_all(&dir);
    /// # Ok(())
    /// # }
    /// ```
    ///
    /// # Errors
    ///
    /// As [`AuthTx::bind_device`], plus the errors of [`Database::commit`].
    #[cfg(feature = "device")]
    #[cfg_attr(docsrs, doc(cfg(feature = "device")))]
    pub fn bind_device(
        &self,
        account: AccountId,
        key: &device::DeviceKey,
    ) -> Result<device::DeviceId> {
        self.db.commit(|tx| {
            tx.auth_of(self.engine.collection())
                .bind_device(account, key)
        })
    }

    /// The devices of `account`, oldest first (feature `device`).
    ///
    /// # Errors
    ///
    /// Only storage errors.
    #[cfg(feature = "device")]
    #[cfg_attr(docsrs, doc(cfg(feature = "device")))]
    pub fn devices(&self, account: AccountId) -> Result<Vec<device::DeviceInfo>> {
        self.budgeted(self.engine.devices(account))
    }

    /// Remove a device in its own commit. See [`AuthTx::remove_device`].
    ///
    /// # Errors
    ///
    /// As [`AuthTx::remove_device`], plus the errors of
    /// [`Database::commit`].
    #[cfg(feature = "device")]
    #[cfg_attr(docsrs, doc(cfg(feature = "device")))]
    pub fn remove_device(&self, account: AccountId, id: device::DeviceId) -> Result<bool> {
        self.db.commit(|tx| {
            tx.auth_of(self.engine.collection())
                .remove_device(account, id)
        })
    }

    /// A challenge for the device of the session `token` names (feature
    /// `device`): the device signs its 32 bytes and sends the signature to
    /// [`prove_device`](Self::prove_device). `None` unless the token names a
    /// live session bound to a device. Writes nothing: the challenge holds
    /// the time it was made and a MAC under a key of this process, works
    /// within five minutes, and only in this process (a restart, or another
    /// process on a copy, refuses it).
    ///
    /// # Errors
    ///
    /// None embedded. With split auth, [`Error::Storage`] once the auth
    /// process is gone.
    #[cfg(feature = "device")]
    #[cfg_attr(docsrs, doc(cfg(feature = "device")))]
    pub fn device_challenge(
        &self,
        token: impl AsRef<str>,
    ) -> Result<Option<device::DeviceChallenge>> {
        let (challenge, decoy) = self.engine().device_challenge(token.as_ref())?;
        if decoy {
            self.db.observers().security(SecurityEvent::DecoyPresented);
        }
        Ok(challenge)
    }

    /// Check a device's signature of a challenge from
    /// [`device_challenge`](Self::device_challenge) for the session `token`
    /// names (feature `device`). When it holds, the session validates for
    /// the interval its spec set ([`SessionSpec::prove_every`], 10 minutes
    /// by default) and this returns [`Validation::Valid`]. A signature of
    /// P-256 is `r || s` (64 bytes), as WebCrypto's `sign` returns it.
    ///
    /// A challenge works once, never after a newer one was accepted, and
    /// only within five minutes in the process that made it. A failed
    /// proof (a challenge that is forged, old, used, or another session's;
    /// a wrong signature; a session not bound to a device) gives
    /// [`Validation::ProofNeeded`] and raises
    /// [`SecurityEvent::DeviceProofFailed`]. A token that names no live
    /// session gives what [`validate`](Self::validate) gives for it.
    ///
    /// # Errors
    ///
    /// Only storage errors (with split auth, [`Error::Storage`] once the
    /// auth process is gone).
    #[cfg(feature = "device")]
    #[cfg_attr(docsrs, doc(cfg(feature = "device")))]
    pub fn prove_device(
        &self,
        token: impl AsRef<str>,
        challenge: &[u8; 32],
        signature: &[u8],
    ) -> Result<Validation> {
        let (validation, event) =
            self.engine()
                .prove_device(token.as_ref(), challenge, signature)?;
        if let Some(event) = event {
            self.db.observers().security(event);
        } else if let Validation::Revoked { reason } = validation {
            self.revoked_presented(token.as_ref(), reason);
        }
        Ok(validation)
    }

    /// Start TOTP in its own commit. See [`AuthTx::add_totp`].
    ///
    /// # Errors
    ///
    /// As [`AuthTx::add_totp`], plus the errors of [`Database::commit`].
    #[cfg(feature = "totp")]
    #[cfg_attr(docsrs, doc(cfg(feature = "totp")))]
    pub fn add_totp(&self, account: AccountId) -> Result<totp::TotpEnrollment> {
        self.db
            .commit(|tx| tx.auth_of(self.engine.collection()).add_totp(account))
    }

    /// Confirm TOTP in its own commit. See [`AuthTx::confirm_totp`].
    ///
    /// # Errors
    ///
    /// As [`AuthTx::confirm_totp`], plus the errors of [`Database::commit`].
    #[cfg(feature = "totp")]
    #[cfg_attr(docsrs, doc(cfg(feature = "totp")))]
    pub fn confirm_totp(&self, account: AccountId, code: &str) -> Result<bool> {
        self.db.commit(|tx| {
            tx.auth_of(self.engine.collection())
                .confirm_totp(account, code)
        })
    }

    /// Check a TOTP code in its own commit. See [`AuthTx::check_totp`].
    ///
    /// # Errors
    ///
    /// As [`AuthTx::check_totp`], plus the errors of [`Database::commit`].
    #[cfg(feature = "totp")]
    #[cfg_attr(docsrs, doc(cfg(feature = "totp")))]
    pub fn check_totp(&self, account: AccountId, code: &str) -> Result<bool> {
        self.db.commit(|tx| {
            tx.auth_of(self.engine.collection())
                .check_totp(account, code)
        })
    }

    /// Turn TOTP off in its own commit. See [`AuthTx::remove_totp`].
    ///
    /// # Errors
    ///
    /// As [`AuthTx::remove_totp`], plus the errors of [`Database::commit`].
    #[cfg(feature = "totp")]
    #[cfg_attr(docsrs, doc(cfg(feature = "totp")))]
    pub fn remove_totp(&self, account: AccountId) -> Result<bool> {
        self.db
            .commit(|tx| tx.auth_of(self.engine.collection()).remove_totp(account))
    }

    /// Check `password` for `identifier` inside the engine without issuing
    /// a session. Failures are counted per account: ten within fifteen
    /// minutes lock the account out for fifteen minutes, in a durable commit.
    /// An unknown identifier costs the same work as a wrong password, and
    /// both give [`PasswordCheck::Failed`].
    ///
    /// # Errors
    ///
    /// - [`Error::Invalid`] when the password is empty or longer than 1024
    ///   bytes.
    /// - [`Error::Busy`] when the hashing slots are full.
    /// - The errors of [`Database::commit`] when a lock-out is written.
    pub fn verify_password(&self, identifier: &str, password: &str) -> Result<PasswordCheck> {
        self.verify_password_marked(identifier, password)
            .map(|(check, _)| check)
    }

    /// As [`verify_password`](Self::verify_password), and when the password
    /// matched, the mark of what was checked: give it to
    /// [`AuthTx::issue_session_marked`] to issue the session, which then
    /// finds the credential and the account's epoch unchanged or issues
    /// none. An application that issues its own sessions after a password
    /// check uses this pair, so a password changed (or a sign-out
    /// everywhere) while the check ran cannot leave a session behind.
    ///
    /// # Errors
    ///
    /// As [`verify_password`](Self::verify_password).
    pub fn verify_password_marked(
        &self,
        identifier: &str,
        password: &str,
    ) -> Result<(PasswordCheck, Option<PasswordMark>)> {
        self.noticed(self.verify_password_checked(identifier, password))
    }

    fn verify_password_checked(
        &self,
        identifier: &str,
        password: &str,
    ) -> Result<(PasswordCheck, Option<PasswordMark>)> {
        let engine = self.engine();
        match engine.check(identifier, password)? {
            Checked::Verified(mark) => {
                let account = mark.account;
                engine.clear_failures(*account.as_bytes())?;
                if engine.needs_second_factor(account)? {
                    return Ok((PasswordCheck::NeedsSecondFactor { account }, Some(mark)));
                }
                Ok((PasswordCheck::Verified(account), Some(mark)))
            }
            Checked::Blocked(until) => {
                self.db.observers().security(SecurityEvent::SignInBlocked);
                Ok((PasswordCheck::LockedOut { until }, None))
            }
            Checked::Wrong {
                account,
                key,
                by,
                barred,
            } => {
                let observers = self.db.observers();
                observers.security(if barred {
                    SecurityEvent::SignInBlocked
                } else {
                    SecurityEvent::SignInFailed { account }
                });
                // Counted in memory, for a known and an unknown identifier
                // alike: no commit, so the failure that locks out costs no
                // more than any other, and no session ends. Against the
                // account, and the identifier's own count beside it.
                let now = now_ms();
                if engine.count_failure(key, now)?.is_some() {
                    if let Some(account) = account {
                        observers.security(SecurityEvent::LockedOut { account });
                    }
                }
                if by != key {
                    let _ = engine.count_failure(by, now)?;
                }
                Ok((PasswordCheck::Failed, None))
            }
            Checked::Quiet { by } => {
                self.db.observers().security(SecurityEvent::SignInBlocked);
                // Counted as for an identifier nobody has, so this one
                // locks out after the same failures as such one would.
                let _ = engine.count_failure(by, now_ms())?;
                Ok((PasswordCheck::Failed, None))
            }
        }
    }

    /// The account's standing, or `None` when the account does not exist.
    /// A lock-out or suspension that has run out reads as
    /// [`Standing::Active`].
    ///
    /// # Errors
    ///
    /// [`Error::Unreadable`] when the record fails its check, and storage
    /// errors.
    pub fn standing(&self, account: AccountId) -> Result<Option<Standing>> {
        Ok(self
            .engine()
            .account_view(account, None)?
            .map(|view| view.standing.at(now_ms())))
    }

    /// Set an account's standing in its own commit. See
    /// [`AuthTx::set_standing`].
    ///
    /// # Errors
    ///
    /// As [`AuthTx::set_standing`], plus the errors of [`Database::commit`].
    pub fn set_standing(
        &self,
        account: AccountId,
        standing: Standing,
        by: Option<AccountId>,
    ) -> Result<()> {
        self.db.commit(|tx| {
            tx.auth_of(self.engine.collection())
                .set_standing(account, standing, by)
        })
    }

    /// Issue a single-use token in its own commit. See
    /// [`AuthTx::single_use_token`].
    ///
    /// ```no_run
    /// # fn main() -> nex_db::Result<()> {
    /// use std::time::Duration;
    /// use nex_db::Purpose;
    /// let db = nex_db::open("data/site")?;
    /// # let account = nex_db::AccountId::from_bytes([1; 16]);
    /// let link = db.auth().single_use_token(Purpose::VerifyEmail, account, Duration::from_secs(86_400))?;
    /// // ... later, from the link:
    /// let verified = db.auth().redeem(link.as_str(), Purpose::VerifyEmail)?;
    /// # let _ = verified;
    /// # Ok(())
    /// # }
    /// ```
    ///
    /// # Errors
    ///
    /// As [`AuthTx::single_use_token`], plus the errors of
    /// [`Database::commit`].
    pub fn single_use_token(
        &self,
        purpose: Purpose,
        account: AccountId,
        ttl: Duration,
    ) -> Result<Token> {
        self.db.commit(|tx| {
            tx.auth_of(self.engine.collection())
                .single_use_token(purpose, account, ttl)
        })
    }

    /// A single-use token for the account `identifier` names, or `None`
    /// when none does: for a password reset by email address. The work is
    /// the same either way (a token is committed for no account when none
    /// matches, and never redeems), so answer the request the same way too.
    /// Since 0.8 that token takes no room in the session table, and an
    /// account holds at most 16 live single-use tokens (a new one evicts
    /// the oldest), so requests cannot fill the table. Still rate-limit
    /// reset requests: each one is a commit, and sends an email.
    ///
    /// # Errors
    ///
    /// As [`single_use_token`](Self::single_use_token).
    pub fn single_use_token_for(
        &self,
        identifier: &str,
        purpose: Purpose,
        ttl: Duration,
    ) -> Result<Option<Token>> {
        self.noticed(self.single_use_token_checked(identifier, purpose, ttl))
    }

    fn single_use_token_checked(
        &self,
        identifier: &str,
        purpose: Purpose,
        ttl: Duration,
    ) -> Result<Option<Token>> {
        // Checked first, so a bad `ttl` answers alike for every identifier.
        let ttl_ms = u64::try_from(ttl.as_millis()).unwrap_or(u64::MAX);
        if ttl_ms == 0 || ttl_ms > MAX_SINGLE_USE_MS {
            return Err(Error::invalid("ttl", "must be at most 30 days"));
        }
        let engine = self.engine();
        let account = engine.account_named(identifier)?;
        // An identifier that names no account commits a token with no
        // lifetime (same work, no slot taken; before 0.8 it held a slot
        // for `ttl`, so reset requests for made-up addresses could fill the
        // session table).
        let (target, ttl) = match account {
            Some(account) => (account, ttl),
            None => (AccountId::from_bytes([0; 16]), Duration::ZERO),
        };
        let token = self.db.commit(|tx| {
            tx.auth_of(self.engine.collection())
                .stage_single_use(purpose, target, ttl)
        })?;
        Ok(account.map(|_| token))
    }

    /// Redeem a single-use token in its own commit. See
    /// [`AuthTx::redeem`].
    ///
    /// # Errors
    ///
    /// As [`AuthTx::redeem`], plus the errors of [`Database::commit`].
    pub fn redeem(&self, token: impl AsRef<str>, purpose: Purpose) -> Result<Option<AccountId>> {
        let token = token.as_ref();
        if self.presented_decoy(token)? {
            return Ok(None);
        }
        self.db
            .commit(|tx| tx.auth_of(self.engine.collection()).redeem(token, purpose))
    }

    /// Put back the data key of `account` from the backup at `backup`,
    /// when its slot in the data key file is damaged (0.9.56; see
    /// `docs/RECOVERY.md`, "A damaged slot in the data key file"). Returns
    /// the slot's number. The backup must be one taken since the last
    /// re-key, while the slot was whole (any backup taken before the
    /// damage).
    ///
    /// Before anything is written it checks that the backup's slot names
    /// `account` and opens under the current file key, that the live slot
    /// of that number is damaged (it does not open), and that no other
    /// live slot names `account`. Only that slot is written; it is synced
    /// and read back. Nothing else is taken from the backup.
    ///
    /// # Errors
    ///
    /// [`Error::Invalid`] (`data key slot`) when a check fails, naming
    /// which; with split auth, open the database without it to repair;
    /// [`Error::Sealed`] while sealed; storage errors.
    pub fn repair_data_key_slot(
        &self,
        account: AccountId,
        backup: impl AsRef<std::path::Path>,
    ) -> Result<u32> {
        self.engine.serving()?;
        match self.engine {
            AuthRef::Local(engine) => {
                engine.repair_data_key_slot(account, self.db.path(), backup.as_ref())
            }
            #[cfg(feature = "split-auth")]
            AuthRef::Remote(_) => Err(Error::invalid(
                "data key slot",
                "repaired with the database opened without split auth",
            )),
        }
    }

    /// The account, or `None` when it does not exist: its standing (as
    /// [`standing`](Self::standing) reads it), when it was created, and its
    /// roles. Never a credential or an identifier.
    ///
    /// # Errors
    ///
    /// [`Error::Unreadable`] when the record fails its check, and storage
    /// errors.
    pub fn account(&self, account: AccountId) -> Result<Option<Account>> {
        Ok(self
            .engine()
            .account_view(account, None)?
            .map(|view| Account {
                id: account,
                created_at: time_of(view.created_ms),
                standing: view.standing.at(now_ms()),
                roles: view.roles,
            }))
    }

    /// The account's roles; none when the account does not exist.
    ///
    /// # Errors
    ///
    /// As [`account`](Self::account).
    pub fn roles(&self, account: AccountId) -> Result<Vec<RoleId>> {
        Ok(self
            .engine()
            .account_view(account, None)?
            .map(|view| view.roles)
            .unwrap_or_default())
    }

    /// True when one of the account's roles, or a role they inherit, grants
    /// `permission` under the current policy. Checks roles only: a session
    /// check and the account's standing come first.
    ///
    /// # Errors
    ///
    /// As [`account`](Self::account).
    pub fn allowed(&self, account: AccountId, permission: &str) -> Result<bool> {
        let roles = self.roles(account)?;
        Ok(self.engine().policy()?.allows(&roles, permission))
    }

    /// The role with id `role`, if defined.
    #[must_use]
    pub fn role(&self, role: RoleId) -> Option<Role> {
        self.engine().policy().ok()?.get(role).cloned()
    }

    /// The id of the role named `name`, if defined.
    #[must_use]
    pub fn role_named(&self, name: &str) -> Option<RoleId> {
        self.engine().policy().ok()?.named(name)
    }

    /// Define a role in its own commit. See [`AuthTx::define_role`].
    ///
    /// # Errors
    ///
    /// As [`AuthTx::define_role`], plus the errors of [`Database::commit`].
    pub fn define_role(&self, role: Role) -> Result<RoleId> {
        self.db.commit(|tx| {
            tx.auth_of(self.engine.collection())
                .define_role(role.clone())
        })
    }

    /// Replace an account's roles in its own commit. See
    /// [`AuthTx::assign_roles`].
    ///
    /// # Errors
    ///
    /// As [`AuthTx::assign_roles`], plus the errors of [`Database::commit`].
    pub fn assign_roles(&self, account: AccountId, roles: &[RoleId]) -> Result<()> {
        self.db.commit(|tx| {
            tx.auth_of(self.engine.collection())
                .assign_roles(account, roles)
        })
    }

    /// Replace an account's password in its own commit. See
    /// [`AuthTx::set_password`].
    ///
    /// # Errors
    ///
    /// As [`AuthTx::set_password`], plus the errors of [`Database::commit`].
    pub fn set_password(&self, account: AccountId, password: &HashedPassword) -> Result<()> {
        self.db.commit(|tx| {
            tx.auth_of(self.engine.collection())
                .set_password(account, password)
        })
    }

    /// Add an identifier in its own commit. See
    /// [`AuthTx::add_identifier`].
    ///
    /// # Errors
    ///
    /// As [`AuthTx::add_identifier`], plus the errors of
    /// [`Database::commit`].
    pub fn add_identifier(&self, account: AccountId, identifier: &str) -> Result<()> {
        self.db.commit(|tx| {
            tx.auth_of(self.engine.collection())
                .add_identifier(account, identifier)
        })
    }

    /// Remove an identifier in its own commit. See
    /// [`AuthTx::remove_identifier`].
    ///
    /// # Errors
    ///
    /// As [`AuthTx::remove_identifier`], plus the errors of
    /// [`Database::commit`].
    pub fn remove_identifier(&self, account: AccountId, identifier: &str) -> Result<bool> {
        self.db.commit(|tx| {
            tx.auth_of(self.engine.collection())
                .remove_identifier(account, identifier)
        })
    }

    /// Link an external identity in its own commit. See
    /// [`AuthTx::link_external`].
    ///
    /// # Errors
    ///
    /// As [`AuthTx::link_external`], plus the errors of
    /// [`Database::commit`].
    pub fn link_external(&self, account: AccountId, provider: &str, subject: &str) -> Result<()> {
        self.db.commit(|tx| {
            tx.auth_of(self.engine.collection())
                .link_external(account, provider, subject)
        })
    }

    /// Unlink an external identity in its own commit. See
    /// [`AuthTx::unlink_external`].
    ///
    /// # Errors
    ///
    /// As [`AuthTx::unlink_external`], plus the errors of
    /// [`Database::commit`].
    pub fn unlink_external(
        &self,
        account: AccountId,
        provider: &str,
        subject: &str,
    ) -> Result<bool> {
        self.db.commit(|tx| {
            tx.auth_of(self.engine.collection())
                .unlink_external(account, provider, subject)
        })
    }

    /// The account an external identity is linked to, if any: for a sign-in
    /// through an OpenID Connect or OAuth provider, after the application
    /// checked the provider's token. Issue the session with
    /// [`issue_session`](Self::issue_session), after checking the account's
    /// standing. One keyed digest and one read of the account store.
    ///
    /// ```
    /// # #[cfg(feature = "auth")]
    /// # fn main() -> nex_db::Result<()> {
    /// # let dir = std::env::temp_dir().join(format!("nex-db-external-doc-{}", std::process::id()));
    /// # let _ = std::fs::remove_dir_all(&dir);
    /// let db = nex_db::open(&dir)?;
    /// let ann = db.auth().sign_up("ann@example.com", "correct horse battery")?;
    /// db.auth().link_external(ann, "google", "110169484474386276334")?;
    /// assert_eq!(db.auth().find_external("google", "110169484474386276334")?, Some(ann));
    /// assert_eq!(db.auth().find_external("github", "110169484474386276334")?, None);
    /// # drop(db);
    /// # std::fs::remove_dir_all(&dir).unwrap();
    /// # Ok(())
    /// # }
    /// # #[cfg(not(feature = "auth"))]
    /// # fn main() {}
    /// ```
    ///
    /// # Errors
    ///
    /// [`Error::Invalid`] when a name breaks its rule (see
    /// [`AuthTx::link_external`]); [`Error::KeyUnavailable`] while sealed.
    pub fn find_external(&self, provider: &str, subject: &str) -> Result<Option<AccountId>> {
        self.noticed(self.engine().account_external(provider, subject))
    }
}

#[cfg(feature = "audit-export")]
impl AuthEngine {
    /// Sign the audit records with ids in `ids`, after verifying the chain.
    fn audit_export(
        &self,
        ids: (std::ops::Bound<&u64>, std::ops::Bound<&u64>),
    ) -> Result<export::AuditExport> {
        use std::ops::Bound;
        let unsealed = self.unsealed()?;
        let chain = unsealed.audit.verified()?;
        let len = chain.len() as u64;
        let first = match ids.0 {
            Bound::Included(&id) => id,
            Bound::Excluded(&id) => id.saturating_add(1),
            Bound::Unbounded => 0,
        }
        .min(len);
        let end = match ids.1 {
            Bound::Included(&id) => id.saturating_add(1),
            Bound::Excluded(&id) => id,
            Bound::Unbounded => len,
        }
        .clamp(first, len);
        export::export(self.collection, &chain, first, end, &unsealed.audit_sign)
    }
}

/// Auth reads at one snapshot, inside [`Database::read`](crate::Database::read).
///
/// Returned by [`Read::auth`](crate::Read::auth). Sessions are read-latest
/// by design: a session revoked after the snapshot is revoked here too.
#[derive(Debug)]
pub struct AuthRead<'r> {
    pub(crate) engine: AuthRef<'r>,
    pub(crate) snapshot: &'r SnapshotGuard<'r>,
    pub(crate) observers: &'r crate::observe::Observers,
}

impl AuthRead<'_> {
    /// As [`Auth::validate`], at the latest state.
    ///
    /// # Errors
    ///
    /// [`Error::SnapshotTooOld`] past the snapshot age limit.
    pub fn validate(&self, token: impl AsRef<str>) -> Result<Validation> {
        if self.snapshot.expired() {
            return Err(Error::SnapshotTooOld);
        }
        let (validation, decoy) = self.engine.validate(token.as_ref())?;
        if decoy {
            self.observers.security(SecurityEvent::DecoyPresented);
        }
        Ok(validation)
    }

    /// The account's standing as of the snapshot, or `None` when the account
    /// did not exist then.
    ///
    /// # Errors
    ///
    /// [`Error::SnapshotTooOld`] past the snapshot age limit, and the errors
    /// of [`Auth::standing`].
    pub fn standing(&self, account: AccountId) -> Result<Option<Standing>> {
        if self.snapshot.expired() {
            return Err(Error::SnapshotTooOld);
        }
        Ok(self
            .engine
            .account_view(account, Some(self.snapshot.seq()))?
            .map(|view| view.standing.at(now_ms())))
    }
}

/// Runs this module's decoders on `data`, for fuzzing and tests. Errors are
/// expected; a panic, a hang, or an allocation the input asked for is a bug.
#[cfg(any(fuzzing, test))]
pub(crate) fn fuzz(data: &[u8]) {
    let _ = decode_ops(1, data);
    let _ = AccountRecord::decode(data);
    let _ = audit::Tail::decode(&mut Reader::new(data, "fuzz", 0));
    audit::fuzz(data);
    let _ = keys::KeyRecord::decode(data);
    let _ = realm::RealmPolicy::decode(data);
    let _ = recovery::decode(data);
    let _ = roles::Policy::decode(data, 0);
    let _ = totp::TotpRecord::decode(data);
    #[cfg(feature = "passkey")]
    passkey::fuzz(data);
    #[cfg(feature = "device")]
    device::fuzz(data);
    if let Ok(text) = std::str::from_utf8(data) {
        let _ = token::parse(text);
    }
    #[cfg(feature = "split-auth")]
    split::fuzz(data);
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A record that lists an identifier whose index entry is gone, as a
    /// database 0.9.55 restored without the record's data key holds after
    /// the account took that identifier off later. Another account signs
    /// up with it; the first then removing it, or being erased, leaves the
    /// other its identifier.
    #[test]
    fn test_a_stale_identifier_never_takes_another_accounts() {
        const PASSWORD: &str = "correct horse battery staple";
        for erase in [false, true] {
            let dir =
                std::env::temp_dir().join(format!("nex-db-stale-{}", id_forge::ulid::Ulid::new()));
            let db = crate::Database::open(&dir).unwrap();
            let ann = db.auth().sign_up("ann@example.com", PASSWORD).unwrap();
            db.auth().add_identifier(ann, "shared@example.com").unwrap();
            // Only the index entry goes; the record still lists it.
            db.commit(|tx| {
                let auth = tx.auth();
                #[cfg(not(feature = "split-auth"))]
                let AuthPart::Local(staged) = &mut *auth.part;
                #[cfg(feature = "split-auth")]
                let AuthPart::Local(staged) = &mut *auth.part else {
                    unreachable!("embedded auth");
                };
                let normalized = normalize_identifier("shared@example.com")?;
                let digest = staged.engine.identifier_digest(&normalized)?;
                staged
                    .writes
                    .push(identifier_key(staged.engine.collection, &digest));
                staged.ops.push(StagedOp::SetIdentifier {
                    digest,
                    account: None,
                    at_ms: now_ms(),
                });
                Ok(())
            })
            .unwrap();
            let zoe = db.auth().sign_up("shared@example.com", PASSWORD).unwrap();
            if erase {
                db.auth().erase_account(ann).unwrap();
            } else {
                assert!(
                    db.auth()
                        .remove_identifier(ann, "shared@example.com")
                        .unwrap()
                );
            }
            for _ in 0..2 {
                assert!(matches!(
                    db.auth().verify_password("shared@example.com", PASSWORD),
                    Ok(PasswordCheck::Verified(a)) if a == zoe
                ));
                assert!(matches!(
                    db.auth().sign_up("shared@example.com", PASSWORD),
                    Err(Error::AlreadyExists { .. })
                ));
            }
            drop(db);
            let db = crate::Database::open(&dir).unwrap();
            assert!(matches!(
                db.auth().verify_password("shared@example.com", PASSWORD),
                Ok(PasswordCheck::Verified(a)) if a == zoe
            ));
            drop(db);
            let _ = std::fs::remove_dir_all(&dir);
        }
    }

    thread_local! {
        /// Run by [`KeySlot::switch`] on this thread between the move of
        /// the generation and the fill of the stripes.
        static SWITCH_PAUSE: std::cell::RefCell<Option<Box<dyn FnMut()>>> =
            const { std::cell::RefCell::new(None) };
    }

    pub(super) fn pause_in_switch() {
        SWITCH_PAUSE.with(|pause| {
            if let Some(f) = pause.borrow_mut().as_mut() {
                f();
            }
        });
    }

    /// A re-key holds its switch open, between the move of the generation
    /// and the fill of every stripe, while a writer on another thread starts
    /// eight sessions. Writes are held across the switch, so they commit
    /// once it ends: each one commits.
    #[test]
    fn test_a_writer_started_while_a_rekey_switch_is_held_open_commits() {
        use std::{rc::Rc, sync::mpsc, time::Duration};

        let dir =
            std::env::temp_dir().join(format!("nex-db-switch-{}", id_forge::ulid::Ulid::new()));
        std::fs::create_dir_all(dir.join("keys")).unwrap();
        let db = Arc::new(
            crate::Database::builder(dir.join("db"))
                .keys(crate::Keys::file(dir.join("keys").join("a")))
                .open()
                .unwrap(),
        );
        let account = db
            .auth()
            .sign_up("ann@example.com", "correct horse battery staple")
            .unwrap();

        let (go, started) = mpsc::channel::<()>();
        let (done, finished) = mpsc::channel::<Vec<std::result::Result<(), String>>>();
        let writer = {
            let db = Arc::clone(&db);
            std::thread::spawn(move || {
                started.recv().unwrap();
                let results = (0..8)
                    .map(|_| {
                        db.auth()
                            .issue_session(account, crate::SessionSpec::web())
                            .map(|_| ())
                            .map_err(|e| e.to_string())
                    })
                    .collect();
                done.send(results).unwrap();
            })
        };
        let seen = Rc::new(std::cell::Cell::new(false));
        let held = Rc::clone(&seen);
        SWITCH_PAUSE.with(|pause| {
            *pause.borrow_mut() = Some(Box::new(move || {
                go.send(()).unwrap();
                // The writer stages under the stripes while they move.
                std::thread::sleep(Duration::from_millis(50));
                held.set(true);
            }));
        });
        db.rekey(crate::Keys::file(dir.join("keys").join("b")))
            .unwrap();
        SWITCH_PAUSE.with(|pause| *pause.borrow_mut() = None);
        assert!(seen.get(), "the switch ran");
        let results = finished
            .recv_timeout(Duration::from_secs(60))
            .expect("the writer finished once the switch ended");
        writer.join().unwrap();
        assert_eq!(results.len(), 8);
        for result in results {
            assert_eq!(result, Ok(()));
        }
        assert_eq!(db.key_status().map(|s| s.generation()), Some(1));
        drop(db);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// With split auth the application process holds the content keys: no
    /// key it can derive from them is an auth key, so it opens no auth log
    /// section, account value, or data key slot, of any realm, under the
    /// current keys or the previous generation's.
    #[cfg(feature = "content")]
    #[test]
    fn test_the_content_keys_open_no_auth_entry() {
        use crate::core::{
            content_keys::{ContentRoot, SPACE_TAG},
            keys::{KeyRing, Root, RootKey},
        };
        let old = |byte: u8| Retiring {
            generation: 0,
            seal: Zeroizing::new([byte; 32]),
            file: Zeroizing::new([byte; 32]),
        };
        // Generation 1, with the previous keys of realms 1 and 5 and of
        // space 3 still in the ring.
        let root = Root {
            id: Default::default(),
            key: RootKey::from_bytes([7; 32]),
            ring: Some(KeyRing {
                generation: 1,
                ship: Zeroizing::new([8; 32]),
                index: None,
                lasting: Vec::new(),
                retiring: vec![(1, old(1)), (5, old(5)), (3 | SPACE_TAG, old(3))],
                replica: false,
            }),
        };
        let content = ContentRoot::of(&root);

        // Every key of the auth side: each realm's keys, current and
        // previous, and the keys the root key itself gives.
        let auth_labels: [&[u8]; 12] = [
            TOKEN_KEY_LABEL,
            SINGLE_USE_KEY_LABEL,
            SESSION_ID_KEY_LABEL,
            API_KEY_LABEL,
            RECOVERY_LABEL,
            PASSKEY_LABEL,
            IDENTIFIER_KEY_LABEL,
            SEAL_KEY_LABEL,
            FILE_KEY_LABEL,
            AUDIT_KEY_LABEL,
            AUDIT_SIGN_LABEL,
            b"nex-db 2026 realm root ",
        ];
        let mut secret: Vec<[u8; 32]> = vec![*root.key.secret()];
        for label in [
            &b"nex-db 2026 root key check"[..],
            b"nex-db 2026 key ring",
            b"nex-db replication stream v1",
        ] {
            secret.push(*root.key.derive(label));
        }
        let realms = [crate::core::catalog::DEFAULT_REALM.id, 5]
            .map(|id| (id, crate::db::realm_keys(&root, id)));
        for (_, realm) in &realms {
            secret.push(*realm.root.secret());
            for label in auth_labels {
                secret.push(*realm.root.derive(label));
            }
            let previous = realm.retiring.as_ref().unwrap();
            secret.push(*previous.seal);
            secret.push(*previous.file);
        }

        // Every key the application process can derive: the content root,
        // the content index key, each space's root and index key for any
        // id, and each of those under every label either engine uses, and
        // the spaces' previous keys.
        let content_labels: [&[u8]; 3] = [
            b"nex-db 2026 content log seal",
            b"nex-db 2026 content file",
            b"nex-db 2026 content index space ",
        ];
        let mut roots = vec![
            content.root_key().clone(),
            RootKey::from_derived(root.index_key(crate::core::content_keys::INDEX_LABEL)),
        ];
        let mut derived: Vec<[u8; 32]> = Vec::new();
        for id in 0..=64 {
            derived.push(*content.space_index(id));
            let space = content.space(id);
            if let Some(previous) = &space.retiring {
                derived.push(*previous.seal);
                derived.push(*previous.file);
            }
            roots.push(space.root);
        }
        for key in &roots {
            derived.push(*key.secret());
            for label in auth_labels.iter().chain(&content_labels) {
                derived.push(*key.derive(label));
            }
            for id in 0..=64u32 {
                let mut label = b"nex-db 2026 realm root ".to_vec();
                label.extend_from_slice(&id.to_be_bytes());
                derived.push(*key.derive(&label));
            }
        }
        for key in &derived {
            assert!(!secret.contains(key), "a content key is an auth key");
        }

        // And directly: a section and an account value sealed by each realm
        // open under the realm's keys and under none of the derived ones.
        for (id, realm) in &realms {
            let keys = GenKeys::of(realm);
            let mut plain = Zeroizing::new(vec![0u8; 4 + 40]);
            let mut body = Vec::new();
            seal(&keys.seal_key, 1, 9, *id, &mut plain, &mut body).unwrap();
            let value = seal_value(&keys.file_key, b"acct", b"an account record").unwrap();
            let opens_section = |key: &[u8; 32]| {
                Crypt::xchacha20_poly1305()
                    .decrypt_with_aad(&key[..], &body[4..], &seal_aad(9, *id))
                    .is_ok()
            };
            assert!(opens_section(&keys.seal_key));
            assert!(open_value(&keys.file_key, b"acct", &value).is_ok());
            for key in &derived {
                assert!(!opens_section(key));
                assert!(open_value(key, b"acct", &value).is_err());
            }
        }
    }

    #[test]
    fn test_a_listing_window_refuses_at_its_budget_and_resets_each_minute() {
        let ann = AccountId::from_bytes([1; 16]);
        let bob = AccountId::from_bytes([2; 16]);
        let mut window = ListingWindow::default();
        assert!(window.allowed(7, ann, 3));
        window.charge(7, ann, 0);
        assert!(window.allowed(7, ann, 3));
        window.charge(7, ann, 5);
        // Six counted (an empty listing is one): over the budget.
        assert!(!window.allowed(7, ann, 3));
        assert!(!window.allowed(7, ann, 6));
        assert!(window.allowed(7, ann, 7));
        // Another account has a budget of its own.
        assert!(window.allowed(7, bob, 3));
        // The next minute starts from nothing.
        assert!(window.allowed(8, ann, 3));
        window.charge(8, ann, 2);
        assert!(window.allowed(8, ann, 3));
        window.charge(8, ann, 1);
        assert!(!window.allowed(8, ann, 3));
        // A listing that started in minute 7 and ends in minute 8 does not
        // reset minute 8's count.
        window.charge(7, ann, 1);
        assert!(!window.allowed(8, ann, 3));
        // A clock that goes back starts a new window too.
        assert!(window.allowed(5, ann, 3));
        window.charge(5, ann, usize::MAX);
        assert!(!window.allowed(5, ann, u64::MAX));
    }

    #[test]
    fn test_a_listing_window_lets_in_as_many_accounts_as_its_budget() {
        let mut window = ListingWindow::default();
        for n in 0..3u8 {
            let account = AccountId::from_bytes([n; 16]);
            assert!(window.allowed(7, account, 3));
            window.charge(7, account, 1);
        }
        assert!(!window.allowed(7, AccountId::from_bytes([9; 16]), 3));
        // An account already listed this minute still has its own budget.
        assert!(window.allowed(7, AccountId::from_bytes([0; 16]), 3));
        assert!(window.allowed(8, AccountId::from_bytes([9; 16]), 3));
    }

    #[test]
    fn test_normalize_identifier_trims_and_lowercases() {
        assert_eq!(
            normalize_identifier("  Ann@Example.COM ").unwrap(),
            "ann@example.com"
        );
    }

    #[test]
    fn test_normalize_identifier_rejects_empty_long_and_control() {
        assert!(normalize_identifier("   ").is_err());
        assert!(normalize_identifier(&"a".repeat(MAX_IDENTIFIER + 1)).is_err());
        assert!(normalize_identifier("a\u{0}b").is_err());
    }

    #[test]
    fn test_check_password_bounds() {
        assert!(check_password("").is_err());
        assert!(check_password(&"p".repeat(MAX_PASSWORD + 1)).is_err());
        assert!(check_password("p").is_ok());
    }

    #[test]
    fn test_decode_ops_unknown_op_is_corrupt_or_a_newer_format() {
        // Past the last operation this version knows: a newer version's.
        assert!(matches!(
            decode_ops(1, &[0xEE]),
            Err(Error::NewerFormat { format: 0xEE, .. })
        ));
        // At or below it, a number no version uses: damage.
        assert!(matches!(
            decode_ops(1, &[0]),
            Err(Error::Unreadable { at: 1, .. })
        ));
    }

    #[test]
    fn test_decode_ops_truncated_is_corrupt() {
        assert!(decode_ops(1, &[OP_ISSUE_SESSION, 0, 0]).is_err());
    }

    #[test]
    fn test_store_keys_are_distinct_per_kind() {
        let account = AccountId::from_bytes([3; 16]);
        assert_ne!(account_key(1, account), credential_key(1, account));
        assert_ne!(account_key(1, account), account_key(2, account));
        assert!(!identifier_key(1, &[0; 32]).starts_with(META_APPLIED));
    }

    fn sealed_section(body: &[u8], seq: Seq) -> (Seq, Section<'_>) {
        (
            seq,
            Section {
                engine: EngineId::AUTH,
                flags: SEALED,
                format: FORMAT,
                collection: 1,
                body,
            },
        )
    }

    fn sealed_body(key: &[u8; 32], seq: Seq, ops: &[u8]) -> Vec<u8> {
        sealed_body_of(key, 0, seq, ops)
    }

    fn sealed_body_of(key: &[u8; 32], generation: u32, seq: Seq, ops: &[u8]) -> Vec<u8> {
        let mut plain = Zeroizing::new(vec![0; 4]);
        plain.extend_from_slice(ops);
        let mut out = Vec::new();
        let id = generation_id(SEAL_KEY_ID, generation);
        seal(key, id, seq, 1, &mut plain, &mut out).unwrap();
        out
    }

    /// Encryption keys of `generation` from `byte`, retiring `retiring`'s.
    fn enc(byte: u8, generation: u32, retiring: Option<(u8, u32)>) -> GenKeys {
        GenKeys {
            generation,
            seal_key: Zeroizing::new([byte; 32]),
            file_key: Zeroizing::new([byte ^ 0xff; 32]),
            retiring: retiring.map(|(byte, generation)| Retiring {
                generation,
                seal: Zeroizing::new([byte; 32]),
                file: Zeroizing::new([byte ^ 0xff; 32]),
            }),
        }
    }

    #[test]
    fn test_open_takes_the_key_its_generation_names() {
        let old = sealed_body_of(&[7u8; 32], 0, 5, b"old");
        let new = sealed_body_of(&[9u8; 32], 1, 6, b"new");
        let (_, old_section) = sealed_section(&old, 5);
        let (_, new_section) = sealed_section(&new, 6);
        // Both generations held.
        let both = enc(9, 1, Some((7, 0)));
        let (plain, generation) = open(&both, 5, &old_section).unwrap();
        assert_eq!((unpad(&plain, 5).unwrap(), generation), (&b"old"[..], 0));
        let (plain, generation) = open(&both, 6, &new_section).unwrap();
        assert_eq!((unpad(&plain, 6).unwrap(), generation), (&b"new"[..], 1));
        // Retired: the old generation is unavailable, not damaged.
        let current = enc(9, 1, None);
        assert!(matches!(
            open(&current, 5, &old_section),
            Err(Error::KeyUnavailable)
        ));
        // Not yet re-keyed: the new generation is unavailable.
        let before = enc(7, 0, None);
        assert!(matches!(
            open(&before, 6, &new_section),
            Err(Error::KeyUnavailable)
        ));
        // The right generation with the wrong key is damage.
        let wrong = enc(8, 1, None);
        assert!(matches!(
            open(&wrong, 6, &new_section),
            Err(Error::Unreadable { .. })
        ));
    }

    #[test]
    fn test_key_of_checks_the_kind() {
        let current = [1u8; 32];
        let id = generation_id(FILE_KEY_ID, 3);
        assert!(key_of(id, FILE_KEY_ID, 3, &current, None).is_ok());
        assert!(matches!(
            key_of(
                generation_id(DATA_KEY_ID, 3),
                FILE_KEY_ID,
                3,
                &current,
                None
            ),
            Err(Error::Unreadable { .. })
        ));
        assert!(matches!(
            key_of(id, FILE_KEY_ID, 4, &current, None),
            Err(Error::KeyUnavailable)
        ));
        let old = [2u8; 32];
        assert_eq!(
            key_of(id, FILE_KEY_ID, 4, &current, Some((3, &old))).unwrap(),
            &old
        );
    }

    #[test]
    fn test_seal_open_round_trips_and_pads_to_bucket() {
        let key = [7u8; 32];
        let body = sealed_body(&key, 5, b"some operations");
        // Anything up to one bucket seals to the same size; more takes the
        // next bucket.
        let one = sealed_body(&key, 5, &[1]).len();
        assert_eq!(body.len(), one);
        assert_eq!(sealed_body(&key, 5, &[1; PAD_BUCKET - 4]).len(), one);
        assert_eq!(
            sealed_body(&key, 5, &[1; PAD_BUCKET]).len(),
            one + PAD_BUCKET
        );
        let (seq, section) = sealed_section(&body, 5);
        let (plain, _) = open(&enc(7, 0, None), seq, &section).unwrap();
        assert_eq!(unpad(&plain, seq).unwrap(), b"some operations");
    }

    #[test]
    fn test_open_any_changed_byte_is_corrupt() {
        let key = [7u8; 32];
        let body = sealed_body(&key, 5, b"ops");
        for i in 0..body.len() {
            let mut bad = body.clone();
            bad[i] ^= 1;
            let (seq, section) = sealed_section(&bad, 5);
            assert!(open(&enc(7, 0, None), seq, &section).is_err(), "byte {i}");
        }
    }

    #[test]
    fn test_open_elsewhere_in_the_log_is_corrupt() {
        let key = [7u8; 32];
        let body = sealed_body(&key, 5, b"ops");
        let (_, section) = sealed_section(&body, 5);
        let keys = enc(7, 0, None);
        assert!(open(&keys, 6, &section).is_err());
        let moved = Section {
            collection: 2,
            ..section
        };
        assert!(open(&keys, 5, &moved).is_err());
        assert!(open(&enc(8, 0, None), 5, &section).is_err());
    }

    #[test]
    fn test_unpad_nonzero_padding_is_corrupt() {
        let mut plain = vec![0u8; PAD_BUCKET];
        plain[..4].copy_from_slice(&3u32.to_le_bytes());
        assert!(unpad(&plain, 1).is_ok());
        plain[PAD_BUCKET - 1] = 1;
        assert!(unpad(&plain, 1).is_err());
        plain[..4].copy_from_slice(&u32::MAX.to_le_bytes());
        assert!(unpad(&plain, 1).is_err());
    }

    fn sealed_len(op: StagedOp) -> usize {
        let mut plain = Zeroizing::new(vec![0; 4]);
        write_ops(&[op], &mut plain).unwrap();
        let mut out = Vec::new();
        seal(&[3u8; 32], SEAL_KEY_ID, 9, 1, &mut plain, &mut out).unwrap();
        out.len()
    }

    #[test]
    fn test_sealed_single_operations_have_one_size() {
        let account = AccountId::from_bytes([1; 16]);
        // A real Argon2id hash string, the longest field of any operation.
        let phc = kdf::argon2_hash(b"a password").unwrap();
        // The largest record: a suspension with an end and a reason.
        let record = AccountRecord {
            created_ms: u64::MAX,
            digest: [2; 32],
            standing: Standing::Suspended {
                until: Some(time_of(u64::MAX / 2)),
                reason: u32::MAX,
            },
            phc: Zeroizing::new(phc),
            identifiers: vec![[3; 32]; MAX_IDENTIFIERS - 1],
            roles: vec![RoleId::from_u32(u32::MAX); MAX_ACCOUNT_ROLES],
        };
        let value = seal_value(
            &[5; 32],
            &account_key(1, account),
            &record.encode().unwrap(),
        )
        .unwrap();
        let update = sealed_len(StagedOp::UpdateAccount {
            account,
            what: UPDATE_SEVERAL,
            value: value.clone(),
            at_ms: u64::MAX,
        });
        let identifier = sealed_len(StagedOp::SetIdentifier {
            digest: [2; 32],
            account: Some(account),
            at_ms: u64::MAX,
        });
        let create = sealed_len(StagedOp::CreateAccount {
            account,
            digest: [2; 32],
            created_ms: u64::MAX,
            value,
        });
        // A session with the largest payload is the largest single operation.
        let issue = sealed_len(StagedOp::IssueSession {
            digest: [2; 32],
            session: Session {
                id: SessionId::NONE,
                account,
                created_ms: u64::MAX,
                expires_ms: u64::MAX,
                epoch: u32::MAX,
                idle_ms: u64::MAX,
                recheck_ms: u64::MAX,
                payload: Payload::new(&[7; crate::auth::types::MAX_PAYLOAD]).unwrap(),
                bound: None,
            },
        });
        // A bound session's issue is the same size: binding shows nothing.
        let bound_issue = sealed_len(StagedOp::IssueSession {
            digest: [2; 32],
            session: Session {
                id: SessionId::NONE,
                account,
                created_ms: u64::MAX,
                expires_ms: u64::MAX,
                epoch: u32::MAX,
                idle_ms: u64::MAX,
                recheck_ms: u64::MAX,
                payload: Payload::new(&[7; crate::auth::types::MAX_PAYLOAD]).unwrap(),
                bound: Some(types::Bound {
                    device: [8; 16],
                    every_ms: u64::MAX,
                }),
            },
        });
        assert_eq!(issue, bound_issue);
        let revoke = sealed_len(StagedOp::RevokeSession {
            digest: [2; 32],
            reason: RevokeReason::Rotated,
            at_ms: u64::MAX,
        });
        let raise = sealed_len(StagedOp::RaiseEpoch {
            account,
            epoch: u32::MAX,
            at_ms: u64::MAX,
        });
        assert_eq!(revoke, raise);
        assert_eq!(revoke, identifier);
        assert_eq!(create, update);
        assert_eq!(create, issue);
        assert_eq!(issue, revoke);
    }

    /// Before 0.8 a table full of live windows counted nothing for a new
    /// account, so 100,000 accounts with one recent failure each switched
    /// the lock-out off for every other. Now the oldest window goes and the
    /// new key is counted.
    #[test]
    fn test_counting_goes_on_when_the_table_is_full() {
        let dir = std::env::temp_dir().join(format!(
            "nex-db-auth-full-{}-{}",
            std::process::id(),
            id_forge::ulid::Ulid::new()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join(crate::core::keys::KEY_FILE);
        crate::core::keys::create_file_if_missing(&path).unwrap();
        let root = crate::core::keys::RealmKeys {
            root: crate::core::keys::load_file(&path).unwrap(),
            generation: 0,
            lasting: None,
            retiring: None,
            id: Default::default(),
        };
        let engine = AuthEngine::open(
            &dir.join("accounts"),
            Some(&root),
            1,
            1_000,
            lsm_db::LsmConfig::default(),
        )
        .unwrap();
        let now = now_ms();
        for i in 0..MAX_COUNTED as u64 {
            let mut key = [0u8; 16];
            key[..8].copy_from_slice(&i.to_le_bytes());
            let _ = engine.count_failure(key, now);
        }
        let target = [0xEE; 16];
        let failures = engine.realm().lockout_failures;
        let mut locked = None;
        for _ in 0..failures {
            locked = engine.count_failure(target, now);
        }
        assert!(locked.is_some(), "the new key reached its lock-out");
        assert!(engine.locked_until(target, now).is_some());
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Before 0.8 a checkpoint destroyed a data key made over a minute ago
    /// whose account did not exist yet, even while the commit creating the
    /// account was on its way (a closure that took just under the snapshot
    /// limit): the account then landed sealed under a key that was gone.
    #[test]
    fn test_a_checkpoint_keeps_the_key_of_an_account_being_created() {
        let dir = std::env::temp_dir().join(format!(
            "nex-db-auth-keyrace-{}-{}",
            std::process::id(),
            id_forge::ulid::Ulid::new()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join(crate::core::keys::KEY_FILE);
        crate::core::keys::create_file_if_missing(&path).unwrap();
        let root = crate::core::keys::RealmKeys {
            root: crate::core::keys::load_file(&path).unwrap(),
            generation: 0,
            lasting: None,
            retiring: None,
            id: Default::default(),
        };
        let engine = AuthEngine::open(
            &dir.join("accounts"),
            Some(&root),
            1,
            1_000,
            lsm_db::LsmConfig::default(),
        )
        .unwrap();
        let hash = engine
            .hash_password("correct horse battery staple")
            .unwrap();
        let mut staged = AuthStaged::new(&engine);
        let account = LocalTx {
            staged: &mut staged,
        }
        .create_account("ann@example.com", &hash)
        .unwrap();
        // A checkpoint long after the key was made, the commit not applied.
        engine.drop_orphan_keys(u64::MAX).unwrap();
        assert!(
            engine
                .unsealed()
                .unwrap()
                .keys
                .get(account)
                .unwrap()
                .is_some(),
            "the key of an account being created was destroyed"
        );
        // The work ends without landing: the next checkpoint drops it.
        drop(staged);
        engine.drop_orphan_keys(u64::MAX).unwrap();
        assert!(
            engine
                .unsealed()
                .unwrap()
                .keys
                .get(account)
                .unwrap()
                .is_none()
        );
        drop(engine);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A transaction stages one update and one epoch raise per account,
    /// the last of each, found by the account and not by a scan of every
    /// staged op: a restore's pass stages one per password change it
    /// applies again, and a scan for each made the pass quadratic. The
    /// positions stay right after ops are removed.
    #[test]
    fn test_one_update_and_one_raise_per_account_are_staged() {
        let dir = std::env::temp_dir().join(format!(
            "nex-db-auth-staged-{}-{}",
            std::process::id(),
            id_forge::ulid::Ulid::new()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join(crate::core::keys::KEY_FILE);
        crate::core::keys::create_file_if_missing(&path).unwrap();
        let root = crate::core::keys::RealmKeys {
            root: crate::core::keys::load_file(&path).unwrap(),
            generation: 0,
            lasting: None,
            retiring: None,
            id: Default::default(),
        };
        let engine = AuthEngine::open(
            &dir.join("accounts"),
            Some(&root),
            1,
            1_000,
            lsm_db::LsmConfig::default(),
        )
        .unwrap();
        let ann = AccountId::from_bytes([1; 16]);
        let bob = AccountId::from_bytes([2; 16]);
        let mut staged = AuthStaged::new(&engine);
        staged.stage_raise(bob, 1, 10);
        staged.stage_raise(ann, 1, 10);
        staged.stage_update(ann, UPDATE_PASSWORD, vec![1], 10);
        staged.stage_raise(ann, 2, 20);
        staged.stage_update(ann, UPDATE_STANDING, vec![2], 20);
        let raise_of = |staged: &AuthStaged<'_>, account| {
            staged.ops.iter().find_map(|op| match op {
                StagedOp::RaiseEpoch {
                    account: a,
                    epoch,
                    at_ms,
                } if *a == account => Some((*epoch, *at_ms)),
                _ => None,
            })
        };
        assert_eq!(staged.ops.len(), 3);
        assert_eq!(raise_of(&staged, ann), Some((2, 20)));
        assert!(staged.ops.iter().any(|op| matches!(
            op,
            StagedOp::UpdateAccount { account, what: UPDATE_SEVERAL, value, at_ms: 20 }
                if *account == ann && value == &[2]
        )));
        // Bob's raise goes: Ann's ops move, and are still found.
        staged.retain_ops(
            |op| !matches!(op, StagedOp::RaiseEpoch { account, .. } if *account == bob),
        );
        staged.stage_raise(ann, 3, 30);
        staged.stage_update(ann, UPDATE_PASSWORD, vec![3], 30);
        assert_eq!(staged.ops.len(), 2);
        assert_eq!(raise_of(&staged, ann), Some((3, 30)));
        assert_eq!(raise_of(&staged, bob), None);
        staged.stage_raise(bob, 4, 40);
        assert_eq!(staged.ops.len(), 3);
        // An erasure is found, and still after a removal.
        staged.stage_erase(bob, Vec::new(), 50);
        staged.retain_ops(|op| !matches!(op, StagedOp::UpdateAccount { .. }));
        assert!(staged.erased.contains(&bob) && !staged.erased.contains(&ann));
        assert_eq!(staged.ops.len(), 3);
        staged.stage_update(ann, UPDATE_ROLES, vec![5], 60);
        assert!(staged.ops.iter().any(|op| matches!(
            op,
            StagedOp::UpdateAccount {
                what: UPDATE_ROLES,
                ..
            }
        )));
        assert_eq!(staged.ops.len(), 4);
        drop(staged);
        drop(engine);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// An API key is kept as a keyed digest only: what a commit writes for
    /// it (the record, sealed, and the digest) holds neither the key's text
    /// nor its random part, so the database and its keys together give no
    /// key a program could use.
    #[test]
    fn test_an_api_key_is_written_as_a_keyed_digest_only() {
        let dir = std::env::temp_dir().join(format!(
            "nex-db-auth-apikey-{}-{}",
            std::process::id(),
            id_forge::ulid::Ulid::new()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join(crate::core::keys::KEY_FILE);
        crate::core::keys::create_file_if_missing(&path).unwrap();
        let root = crate::core::keys::RealmKeys {
            root: crate::core::keys::load_file(&path).unwrap(),
            generation: 0,
            lasting: None,
            retiring: None,
            id: Default::default(),
        };
        let engine = AuthEngine::open(
            &dir.join("accounts"),
            Some(&root),
            1,
            1_000,
            lsm_db::LsmConfig::default(),
        )
        .unwrap();
        let hash = engine.hash_password("a long password").unwrap();
        let mut staged = AuthStaged::new(&engine);
        let mut tx = LocalTx {
            staged: &mut staged,
        };
        let account = tx.create_account("ann@example.com", &hash).unwrap();
        let key = tx.create_api_key(account, &["posts:read"], None).unwrap();
        let random = token::parse(key.as_str()).unwrap();
        let mut found = 0;
        for op in &staged.ops {
            if let StagedOp::PutKey { digest, value, .. } = op {
                found += 1;
                assert_eq!(*digest, engine.api_key_digest(&random).unwrap());
                let store_key = api_key_key(engine.collection, digest);
                let plain = engine
                    .unsealed()
                    .unwrap()
                    .open_file(&store_key, value)
                    .unwrap();
                for bytes in [&value[..], &plain[..], &digest[..]] {
                    assert!(!bytes.windows(32).any(|w| w == &random[..]));
                    assert!(
                        !bytes
                            .windows(key.as_str().len())
                            .any(|w| w == key.as_str().as_bytes())
                    );
                }
            }
        }
        assert_eq!(found, 1);
        drop(staged);
        drop(engine);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_apply_refuses_plain_format_1_and_mixed_headers() {
        let dir = std::env::temp_dir().join(format!(
            "nex-db-auth-plain-{}-{}",
            std::process::id(),
            id_forge::ulid::Ulid::new()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join(crate::core::keys::KEY_FILE);
        crate::core::keys::create_file_if_missing(&path).unwrap();
        let root = crate::core::keys::RealmKeys {
            root: crate::core::keys::load_file(&path).unwrap(),
            generation: 0,
            lasting: None,
            retiring: None,
            id: Default::default(),
        };
        let engine = AuthEngine::open(
            &dir.join("accounts"),
            Some(&root),
            1,
            1_000_000,
            lsm_db::LsmConfig::default(),
        )
        .unwrap();
        // A format 1 body as 0.1 and 0.2 wrote it: issue session, no epoch.
        let mut body = Vec::new();
        let mut w = Writer::new(&mut body);
        w.u8(OP_ISSUE_SESSION);
        w.bytes(&[4; 32]);
        w.bytes(&[1; 16]);
        w.u64(0);
        w.u64(u64::MAX);
        let plain = Section {
            engine: EngineId::AUTH,
            flags: 0,
            format: FORMAT_PLAIN,
            collection: 1,
            body: &body,
        };
        // Anyone who can write the files can make a plain section: it is
        // refused, and nothing of it applies.
        let refused = engine.apply(1, &plain, &mut Vec::new());
        assert!(
            refused.as_ref().is_err_and(Error::is_corrupt),
            "{refused:?}"
        );
        assert!(engine.sessions.get(&[4; 32]).is_none());
        // A format 2 section must be sealed, and a format 1 one must not.
        let unsealed = Section {
            format: FORMAT,
            ..plain
        };
        assert!(engine.apply(2, &unsealed, &mut Vec::new()).is_err());
        let flagged = Section {
            flags: SEALED,
            ..plain
        };
        assert!(engine.apply(3, &flagged, &mut Vec::new()).is_err());
        drop(engine);
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn test_account_record_round_trips_every_standing() {
        let phc = Zeroizing::new("$argon2id$v=19$m=1,t=1,p=1$c2FsdA$aGFzaA".to_owned());
        for standing in [
            Standing::Active,
            Standing::PendingVerification,
            Standing::LockedOut {
                until: time_of(5_000),
            },
            Standing::Suspended {
                until: None,
                reason: 7,
            },
            Standing::Suspended {
                until: Some(time_of(9_000)),
                reason: 8,
            },
            Standing::Banned { reason: 9 },
        ] {
            let record = AccountRecord {
                created_ms: 3,
                digest: [1; 32],
                standing,
                phc: phc.clone(),
                identifiers: vec![[4; 32]],
                roles: vec![RoleId::from_u32(2)],
            };
            let back = AccountRecord::decode(&record.encode().unwrap()).unwrap();
            assert_eq!(back.standing, standing);
            assert_eq!((back.created_ms, back.digest), (3, [1; 32]));
            assert_eq!(*back.phc, *phc);
        }
    }

    #[test]
    fn test_standing_runs_out_into_active() {
        let locked = Standing::LockedOut {
            until: time_of(100),
        };
        assert_eq!(locked.at(99), locked);
        assert_eq!(locked.at(100), Standing::Active);
        let banned = Standing::Banned { reason: 1 };
        assert_eq!(banned.at(u64::MAX), banned);
        assert_eq!(banned.blocked_until(0), Some(None));
        let open = Standing::Suspended {
            until: None,
            reason: 1,
        };
        assert_eq!(open.blocked_until(u64::MAX), Some(None));
    }

    #[test]
    fn test_sealed_value_round_trips_and_is_bound_to_its_key() {
        let key = [6u8; 32];
        let value = seal_value(&key, b"store key a", b"record").unwrap();
        assert_eq!(value[0], VALUE_SEALED);
        assert_eq!(
            &open_value(&key, b"store key a", &value).unwrap()[..],
            b"record"
        );
        assert!(open_value(&key, b"store key b", &value).is_err());
        assert!(open_value(&[7u8; 32], b"store key a", &value).is_err());
        let mut bad = value.clone();
        let last = bad.len() - 1;
        bad[last] ^= 1;
        assert!(open_value(&key, b"store key a", &bad).is_err());
    }

    /// The first two bytes of the session checkpoint: its format.
    #[cfg(feature = "device")]
    fn checkpoint_format(engine: &AuthEngine) -> u16 {
        engine
            .save_sessions(engine.sessions_through.load(Ordering::Acquire))
            .unwrap();
        let bytes = std::fs::read(&engine.sessions_file).unwrap();
        u16::from_le_bytes([bytes[0], bytes[1]])
    }

    /// A database that binds no session writes the checkpoint 0.9.24
    /// wrote, format 2; one live bound session makes it format 3, which
    /// reads back with the binding.
    #[cfg(feature = "device")]
    #[test]
    fn test_a_checkpoint_is_format_3_only_with_a_bound_session() {
        let dir = std::env::temp_dir().join(format!(
            "nex-db-device-ckpt-{}-{}",
            std::process::id(),
            id_forge::ulid::Ulid::new()
        ));
        {
            let db = crate::open(&dir).unwrap();
            let pw = db.auth().hash_password("pw").unwrap();
            let ann = db.auth().create_account("ann@example.com", &pw).unwrap();
            #[allow(irrefutable_let_patterns)]
            let AuthRef::Local(engine) = db.auth().engine else {
                unreachable!("an embedded database")
            };
            let plain = db.auth().issue_session(ann, SessionSpec::web()).unwrap();
            assert_eq!(checkpoint_format(engine), SESSIONS_FORMAT);
            let signer = crypt_io::sign::Ed25519SigningKey::from_seed(&[1; 32]).unwrap();
            let device = db
                .auth()
                .bind_device(
                    ann,
                    &device::DeviceKey::ed25519(&signer.public_key()).unwrap(),
                )
                .unwrap();
            // A device alone binds no session.
            assert_eq!(checkpoint_format(engine), SESSIONS_FORMAT);
            let bound = db
                .auth()
                .issue_session(ann, SessionSpec::web().device(device))
                .unwrap();
            assert_eq!(checkpoint_format(engine), SESSIONS_FORMAT_BOUND);
            let enc = engine.unsealed().unwrap().enc.clone();
            let checkpoint = read_checkpoint(&engine.sessions_file, &enc)
                .unwrap()
                .unwrap();
            let binding_of = |token: &Token| {
                let digest = engine
                    .token_digest(&token::parse(token.as_str()).unwrap())
                    .unwrap();
                checkpoint
                    .slots
                    .iter()
                    .find_map(|(d, slot, _)| match slot {
                        Slot::Live(session) if *d == digest => Some(session.bound),
                        _ => None,
                    })
                    .unwrap()
            };
            assert_eq!(
                binding_of(&bound),
                Some(types::Bound {
                    device: device.0,
                    every_ms: types::DEFAULT_PROVE_EVERY_MS,
                })
            );
            assert_eq!(binding_of(&plain), None);
            // The bound session ends: format 2 again.
            assert!(db.auth().revoke(&bound).unwrap());
            assert_eq!(checkpoint_format(engine), SESSIONS_FORMAT);
        }
        std::fs::remove_dir_all(dir).unwrap();
    }

    /// A last use after now (the clock went forward, then back) counts as
    /// now and is moved back by the read, so the idle limit runs from now;
    /// and the longest idle limit still makes a session that is listed and
    /// can be ended by its id.
    #[test]
    fn test_a_last_use_after_now_is_moved_back_on_read() {
        let dir = std::env::temp_dir().join(format!(
            "nex-db-idle-ahead-{}-{}",
            std::process::id(),
            id_forge::ulid::Ulid::new()
        ));
        {
            let db = crate::open(&dir).unwrap();
            let pw = db.auth().hash_password("pw").unwrap();
            let ann = db.auth().create_account("ann@example.com", &pw).unwrap();
            #[allow(irrefutable_let_patterns)]
            let AuthRef::Local(engine) = db.auth().engine else {
                unreachable!("an embedded database")
            };
            let spec = SessionSpec::web().idle(Duration::from_secs(60));
            let token = db.auth().issue_session(ann, spec).unwrap();
            let digest = engine
                .token_digest(&token::parse(token.as_str()).unwrap())
                .unwrap();
            let (_, _, place) = engine.sessions.get_seen(&digest).unwrap();
            // Used while the clock read an hour ahead.
            engine.sessions.touch(place, now_ms() + 3_600_000);
            assert!(matches!(
                db.auth().validate(&token).unwrap(),
                Validation::Valid(_)
            ));
            let (Slot::Live(session), seen, _) = engine.sessions.get_seen(&digest).unwrap() else {
                panic!("a live session");
            };
            let now = now_ms();
            assert!(seen <= now);
            assert!(in_time(&session, seen, now + 59_000));
            assert!(!in_time(&session, seen, now + 61_000));

            let lasting = SessionSpec::web().idle(Duration::MAX);
            let _kept = db.auth().issue_session(ann, lasting).unwrap();
            let listed = db.auth().sessions(ann).unwrap();
            assert_eq!(listed.len(), 2);
            for info in listed {
                assert!(db.auth().revoke_session(ann, info.id()).unwrap());
            }
            assert!(db.auth().sessions(ann).unwrap().is_empty());
        }
        std::fs::remove_dir_all(dir).unwrap();
    }

    /// An account from before 0.5 (its record under the file key) with a
    /// ban or a new password after the restore point: a change since 0.5
    /// is sealed under the data key, so with the account's slot damaged in
    /// the backup the open is refused, and with the slot whole the change
    /// is applied. Never the record as it was at the point.
    #[test]
    fn test_a_record_under_the_file_key_takes_its_later_change_or_refuses() {
        for whole in [false, true] {
            for ban in [true, false] {
                let root = std::env::temp_dir().join(format!(
                    "nex-db-file-key-restore-{}-{}",
                    std::process::id(),
                    id_forge::ulid::Ulid::new()
                ));
                let (password, later) = ("a long password", "a later password");
                let (backup, into) = (root.join("backup"), root.join("restored"));
                let (ann, point) = {
                    let db = crate::open(root.join("db")).unwrap();
                    let ann = db.auth().sign_up("ann@example.com", password).unwrap();
                    {
                        let auth = db.auth();
                        let engine = local_engine(&auth);
                        let key = account_key(engine.collection, ann);
                        let sealed = engine.accounts.get(&key).unwrap().unwrap();
                        let plain = engine.open_private(ann, &key, &sealed).unwrap().unwrap();
                        let old = engine.unsealed().unwrap().seal_file(&key, &plain).unwrap();
                        let mut batch = Batch::new();
                        batch.put(key, old);
                        engine.write_store(batch).unwrap();
                    }
                    db.compact().unwrap();
                    let point = db.backup(&backup).unwrap().position();
                    if ban {
                        db.auth()
                            .set_standing(ann, crate::Standing::Banned { reason: 7 }, None)
                            .unwrap();
                    } else {
                        let hash = db.auth().hash_password(later).unwrap();
                        db.auth().set_password(ann, &hash).unwrap();
                    }
                    let _ = db.backup(&backup).unwrap();
                    (ann, point)
                };
                if !whole {
                    let copy = backup.join("base").join("auth").join(KEYS_FILE);
                    let mut bytes = std::fs::read(&copy).unwrap();
                    bytes[16 + 50] ^= 1;
                    std::fs::write(&copy, &bytes).unwrap();
                }
                let case = format!("slot whole: {whole}, ban: {ban}");
                let opened = if whole {
                    let _ = crate::restore(&backup, &into, crate::RestorePoint::Position(point))
                        .unwrap();
                    crate::open(&into)
                } else {
                    crate::backup_record::open_changed_backup(
                        &backup,
                        &into,
                        crate::RestorePoint::Position(point),
                    )
                };
                if whole {
                    let db = opened.unwrap();
                    assert!(
                        !matches!(
                            db.auth().verify_password("ann@example.com", password),
                            Ok(PasswordCheck::Verified(_))
                        ),
                        "{case}"
                    );
                    if ban {
                        assert_eq!(
                            db.auth().standing(ann).unwrap(),
                            Some(crate::Standing::Banned { reason: 7 }),
                        );
                    } else {
                        assert!(matches!(
                            db.auth().verify_password("ann@example.com", later),
                            Ok(PasswordCheck::Verified(_))
                        ));
                    }
                } else {
                    assert!(
                        matches!(opened, Err(Error::RestoreRefused { account, .. }) if account == ann),
                        "{case}"
                    );
                }
                let _ = std::fs::remove_dir_all(&root);
            }
        }
    }

    /// An account from before 0.5, not changed since: its record under the
    /// file key, its second factor and recovery codes under its data key.
    /// With its slot zeroed the record still opens, but a row whose key is
    /// missing is an error, never "off": the password alone does not sign
    /// it in, a code check and a recovery code fail, and the re-key counts
    /// those rows as needing the slot and refuses.
    #[cfg(feature = "totp")]
    #[test]
    fn test_a_second_factor_whose_key_is_missing_is_never_off() {
        let dir = std::env::temp_dir().join(format!(
            "nex-db-old-factor-{}-{}",
            std::process::id(),
            id_forge::ulid::Ulid::new()
        ));
        let password = "a long password";
        let (ann, code) = {
            let db = crate::open(&dir).unwrap();
            let ann = db.auth().sign_up("ann@example.com", password).unwrap();
            let _ = db.auth().add_totp(ann).unwrap();
            let codes = db.auth().new_recovery_codes(ann).unwrap();
            let code = codes.codes().next().unwrap().to_owned();
            let engine = local_engine(&db.auth());
            let mut on = engine.totp_record(ann).unwrap().unwrap();
            on.confirmed = true;
            let key = totp_key(engine.collection, ann);
            let mut batch = Batch::new();
            batch.put(
                key.clone(),
                engine.seal_private(ann, &key, &on.encode()).unwrap(),
            );
            let key = account_key(engine.collection, ann);
            let sealed = engine.accounts.get(&key).unwrap().unwrap();
            let plain = engine.open_private(ann, &key, &sealed).unwrap().unwrap();
            let old = engine.unsealed().unwrap().seal_file(&key, &plain).unwrap();
            batch.put(key, old);
            engine.write_store(batch).unwrap();
            assert!(matches!(
                db.auth()
                    .verify_password("ann@example.com", password)
                    .unwrap(),
                PasswordCheck::NeedsSecondFactor { .. }
            ));
            (ann, code)
        };
        let path = dir.join("auth").join(KEYS_FILE);
        let mut bytes = std::fs::read(&path).unwrap();
        bytes[16..16 + 96].fill(0);
        std::fs::write(&path, &bytes).unwrap();
        let db = crate::open(&dir).unwrap();
        assert!(db.auth().account(ann).unwrap().is_some());
        assert!(matches!(
            db.auth().verify_password("ann@example.com", password),
            Err(Error::Unreadable { .. })
        ));
        assert!(matches!(
            db.auth()
                .sign_in("ann@example.com", password, crate::SessionSpec::web()),
            Err(Error::Unreadable { .. })
        ));
        assert!(matches!(
            db.auth().check_totp(ann, "000000"),
            Err(Error::Unreadable { .. })
        ));
        assert!(matches!(
            db.auth().use_recovery_code(ann, &code),
            Err(Error::Unreadable { .. })
        ));
        let mut new = [9u8; 32];
        assert!(matches!(
            db.rekey(crate::Keys::secret(&mut new)),
            Err(Error::Unreadable { .. })
        ));
        drop(db);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// In the auth process at most two callers wait, however many slots
    /// there are, so waiting hashes never hold every worker: a third
    /// caller is `Busy` at once.
    #[cfg(feature = "split-auth")]
    #[test]
    fn test_the_auth_process_lets_two_hashes_wait_at_most() {
        let hashing = Hashing::for_auth_process();
        let wait = Duration::from_secs(5);
        let max = 8;
        let held: Vec<_> = (0..max).map(|_| hashing.take(max, wait).unwrap()).collect();
        std::thread::scope(|scope| {
            let waiters: Vec<_> = (0..SPARE_WORKERS / 2)
                .map(|_| scope.spawn(|| hashing.take(max, wait).map(drop).is_ok()))
                .collect();
            while hashing.lock().waiting < SPARE_WORKERS / 2
                && !waiters.iter().any(|w| w.is_finished())
            {
                std::thread::yield_now();
            }
            let started = std::time::Instant::now();
            assert!(matches!(hashing.take(max, wait), Err(Error::Busy { .. })));
            assert!(started.elapsed() < Duration::from_secs(1));
            drop(held);
            for waiter in waiters {
                assert!(waiter.join().unwrap());
            }
        });
        assert_eq!(hashing.lock().running, 0);
    }

    /// With every hashing slot taken, a caller waits for one to be freed,
    /// up to its limit, behind at most two waiting per slot.
    #[test]
    fn test_a_hash_waits_briefly_for_a_slot() {
        let hashing = Hashing::default();
        let wait = Duration::from_secs(5);
        let held = hashing.take(1, wait).unwrap();
        std::thread::scope(|scope| {
            let waiter = scope.spawn(|| hashing.take(1, wait).map(drop).is_ok());
            // Until it waits, or has given up (a failure, not a hang).
            while hashing.lock().waiting == 0 && !waiter.is_finished() {
                std::thread::yield_now();
            }
            drop(held);
            assert!(waiter.join().unwrap());
        });
        // Not freed in time: `Busy` after the wait, not before it.
        let held = hashing.take(1, wait).unwrap();
        let started = std::time::Instant::now();
        assert!(matches!(
            hashing.take(1, Duration::from_millis(100)),
            Err(Error::Busy { .. })
        ));
        assert!(started.elapsed() >= Duration::from_millis(100));
        // Two waiting per slot at most: a third is `Busy` at once.
        std::thread::scope(|scope| {
            let waiters: Vec<_> = (0..2)
                .map(|_| scope.spawn(|| hashing.take(1, wait).map(drop).is_ok()))
                .collect();
            while hashing.lock().waiting < 2 && !waiters.iter().any(|w| w.is_finished()) {
                std::thread::yield_now();
            }
            let started = std::time::Instant::now();
            assert!(matches!(hashing.take(1, wait), Err(Error::Busy { .. })));
            assert!(started.elapsed() < Duration::from_secs(1));
            drop(held);
            for waiter in waiters {
                assert!(waiter.join().unwrap());
            }
        });
        assert_eq!(hashing.lock().running, 0);
    }

    /// A passkey sign-in challenge holds for five minutes from the second
    /// it was made in, never before it, and only with its own tag.
    #[cfg(feature = "passkey")]
    #[test]
    fn test_a_sign_in_challenge_holds_for_its_five_minutes() {
        let dir = std::env::temp_dir().join(format!(
            "nex-db-passkey-stale-{}-{}",
            std::process::id(),
            id_forge::ulid::Ulid::new()
        ));
        {
            let db = crate::open(&dir).unwrap();
            #[allow(irrefutable_let_patterns)]
            let AuthRef::Local(engine) = db.auth().engine else {
                unreachable!("an embedded database")
            };
            let made = |second: u32| {
                let mut challenge = [7u8; 32];
                challenge[12..16].copy_from_slice(&second.to_le_bytes());
                let mut head = [0u8; 16];
                head.copy_from_slice(&challenge[..16]);
                challenge[16..].copy_from_slice(&engine.sign_in_tag(&head).unwrap());
                challenge
            };
            let second = 1_900_000_000u32;
            let at = u64::from(second) * 1000;
            let fresh = |challenge: &[u8; 32], now: u64| {
                engine.sign_in_challenge_fresh(challenge, now).unwrap()
            };
            let challenge = made(second);
            assert_eq!(fresh(&challenge, at), Some(true));
            assert_eq!(fresh(&challenge, at + CHALLENGE_MS), Some(true));
            assert_eq!(fresh(&challenge, at + CHALLENGE_MS + 1), Some(false));
            assert_eq!(fresh(&challenge, at - 1), Some(false));
            let mut forged = challenge;
            forged[31] ^= 1;
            assert_eq!(fresh(&forged, at), None);
            // One made by `passkey_sign_in` holds now.
            let issued = *db.auth().passkey_sign_in().unwrap().as_bytes();
            assert_eq!(fresh(&issued, now_ms()), Some(true));
        }
        std::fs::remove_dir_all(dir).unwrap();
    }

    /// A challenge works within five minutes of being made, never one made
    /// in the future, and the proof holds for the session's interval.
    #[cfg(feature = "device")]
    #[test]
    fn test_a_challenge_is_refused_out_of_its_five_minutes() {
        let dir = std::env::temp_dir().join(format!(
            "nex-db-device-stale-{}-{}",
            std::process::id(),
            id_forge::ulid::Ulid::new()
        ));
        {
            let db = crate::open(&dir).unwrap();
            let pw = db.auth().hash_password("pw").unwrap();
            let ann = db.auth().create_account("ann@example.com", &pw).unwrap();
            #[allow(irrefutable_let_patterns)]
            let AuthRef::Local(engine) = db.auth().engine else {
                unreachable!("an embedded database")
            };
            let signer = crypt_io::sign::Ed25519SigningKey::from_seed(&[2; 32]).unwrap();
            let device = db
                .auth()
                .bind_device(
                    ann,
                    &device::DeviceKey::ed25519(&signer.public_key()).unwrap(),
                )
                .unwrap();
            let spec = SessionSpec::web()
                .device(device)
                .prove_every(Duration::from_secs(60))
                .unwrap();
            let token = db.auth().issue_session(ann, spec).unwrap();
            let digest = engine
                .token_digest(&token::parse(token.as_str()).unwrap())
                .unwrap();
            let now = now_ms();
            let prove = |issued: u64, at: u64| {
                let challenge = engine.challenge_at(&digest, issued).unwrap();
                let (validation, event) = engine
                    .prove_device_at(token.as_str(), &challenge, &signer.sign(&challenge), at)
                    .unwrap();
                assert_eq!(
                    event.is_some(),
                    validation == Validation::ProofNeeded,
                    "an event exactly when a proof fails"
                );
                validation
            };
            // Older than five minutes, and from the future.
            assert_eq!(prove(now - CHALLENGE_MS - 1, now), Validation::ProofNeeded);
            assert_eq!(prove(now + 1, now), Validation::ProofNeeded);
            assert!(!engine.sessions.proven(&digest, now));
            // Exactly five minutes old still works.
            assert!(matches!(
                prove(now - CHALLENGE_MS, now),
                Validation::Valid(_)
            ));
            assert!(engine.sessions.proven(&digest, now + 59_999));
            // The window runs out after the interval.
            assert!(!engine.sessions.proven(&digest, now + 60_000));
            // A newer challenge renews it.
            assert!(matches!(prove(now, now + 1_000), Validation::Valid(_)));
            assert!(engine.sessions.proven(&digest, now + 60_999));
            assert!(!engine.sessions.proven(&digest, now + 61_000));
        }
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn test_an_erased_accounts_sealed_record_no_longer_opens() {
        let dir = std::env::temp_dir().join(format!(
            "nex-db-erase-unit-{}-{}",
            std::process::id(),
            id_forge::ulid::Ulid::new()
        ));
        {
            let db = crate::open(&dir).unwrap();
            let pw = db.auth().hash_password("pw").unwrap();
            let ann = db.auth().create_account("ann@example.com", &pw).unwrap();
            #[allow(irrefutable_let_patterns)]
            let AuthRef::Local(engine) = db.auth().engine else {
                unreachable!("an embedded database")
            };
            let key = account_key(engine.collection, ann);
            // The bytes the log and the store hold: under the data key.
            let sealed = engine.accounts.get(&key).unwrap().unwrap();
            assert_eq!(key_id(&sealed).unwrap(), DATA_KEY_ID);
            assert!(engine.unsealed().unwrap().open_file(&key, &sealed).is_err());
            assert!(engine.open_private(ann, &key, &sealed).unwrap().is_some());
            // Bound to its account: another account's key does not open it.
            let bo = db.auth().create_account("bo@example.com", &pw).unwrap();
            assert!(engine.open_private(bo, &key, &sealed).is_err());
            db.auth().erase_account(ann).unwrap();
            assert!(engine.open_private(ann, &key, &sealed).unwrap().is_none());
            assert!(engine.unsealed().unwrap().keys.get(ann).unwrap().is_none());
        }
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn test_audit_chain_records_every_security_write_and_verifies() {
        let dir = std::env::temp_dir().join(format!(
            "nex-db-audit-{}-{}",
            std::process::id(),
            id_forge::ulid::Ulid::new()
        ));
        let auth_dir = dir.join("auth");
        let chain = auth_dir.join(audit::AUDIT_FILE);
        let key = || {
            crate::core::keys::load_file(&auth_dir.join(crate::core::keys::KEY_FILE))
                .unwrap()
                .derive(AUDIT_KEY_LABEL)
        };
        {
            let db = crate::open(&dir).unwrap();
            let pw = db.auth().hash_password("pw").unwrap();
            let ann = db.auth().create_account("ann@example.com", &pw).unwrap();
            let bo = db.auth().create_account("bo@example.com", &pw).unwrap();
            let t = db.auth().issue_session(ann, SessionSpec::web()).unwrap();
            let _ = db.auth().issue_session(bo, SessionSpec::web()).unwrap();
            assert!(db.auth().revoke(&t).unwrap());
            let _ = db.auth().revoke_all(bo).unwrap();
            db.auth()
                .set_standing(ann, Standing::Banned { reason: 1 }, None)
                .unwrap();
        }
        // Two accounts, two sessions, a revocation, a sign-out everywhere,
        // and a ban (the record and the sign-out it implies).
        assert_eq!(audit::verify_file(&chain, &key()).unwrap(), 8);

        {
            let db = crate::open(&dir).unwrap();
            let bo = match db.auth().verify_password("bo@example.com", "pw").unwrap() {
                PasswordCheck::Verified(bo) => bo,
                other => panic!("{other:?}"),
            };
            let _ = db.auth().issue_session(bo, SessionSpec::web()).unwrap();
        }
        assert_eq!(audit::verify_file(&chain, &key()).unwrap(), 9);

        let bytes = std::fs::read(&chain).unwrap();
        for i in [audit_trail::codec::FILE_HEADER_LEN + 9, bytes.len() - 3] {
            let mut bad = bytes.clone();
            bad[i] ^= 1;
            std::fs::write(&chain, &bad).unwrap();
            assert!(audit::verify_file(&chain, &key()).is_err(), "byte {i}");
        }
        std::fs::write(&chain, &bytes).unwrap();
        // Another key does not verify it either.
        assert!(audit::verify_file(&chain, &[9; 32]).is_err());
        std::fs::remove_dir_all(dir).unwrap();
    }

    /// The engine behind an embedded database's or a replica's auth.
    fn local_engine<'a>(auth: &Auth<'a>) -> &'a AuthEngine {
        #[allow(irrefutable_let_patterns)]
        let AuthRef::Local(engine) = auth.engine else {
            unreachable!("an embedded database")
        };
        engine
    }

    /// Two days on: every tombstone made now has gone (D-181), and a
    /// 30-day session has not.
    fn age(auth: &Auth<'_>) {
        let _ = local_engine(auth)
            .sessions
            .reclaim(now_ms() + 2 * 24 * 60 * 60 * 1000);
    }

    /// The tokens of [`revoked_pair`]: two revoked 30-day sessions and a
    /// live one.
    struct Tokens {
        early: Token,
        late: Token,
        live: Token,
    }

    impl Tokens {
        /// Neither revoked token validates; the live one does. With
        /// `aged`, the revoked ones have no tombstone left.
        fn check(&self, auth: &Auth<'_>, aged: bool, path: &str) {
            for token in [&self.early, &self.late] {
                let validation = auth.validate(token).unwrap();
                if aged {
                    assert_eq!(validation, Validation::Unknown, "{path}");
                } else {
                    assert!(
                        matches!(validation, Validation::Revoked { .. }),
                        "{path}: {validation:?}"
                    );
                }
            }
            assert!(
                matches!(auth.validate(&self.live).unwrap(), Validation::Valid(_)),
                "{path}"
            );
        }

        /// [`check`](Self::check) as found (`replayed`: the revocations were
        /// applied again, so their tombstones are back for a day), then two
        /// days on.
        fn check_then_age(&self, auth: &Auth<'_>, replayed: bool, path: &str) {
            self.check(auth, !replayed, path);
            age(auth);
            self.check(auth, true, path);
        }
    }

    /// A password set ends a lock-out also when a crash between the two
    /// saves of a checkpoint (the account store, then the session
    /// checkpoint) leaves an older session checkpoint that holds the
    /// lock-out: the replay skips the store part of the reset, which the
    /// store holds, and still ends the lock-out the checkpoint brought back.
    #[test]
    fn test_a_reset_ends_a_lock_out_an_older_checkpoint_brings_back() {
        let dir = std::env::temp_dir().join(format!(
            "nex-db-reset-replay-{}-{}",
            std::process::id(),
            id_forge::ulid::Ulid::new()
        ));
        let old = dir.with_extension("ckpt");
        let file = {
            let db = crate::open(&dir).unwrap();
            let ann = db
                .auth()
                .sign_up("ann@example.com", "the first password")
                .unwrap();
            for _ in 0..10 {
                let _ = db
                    .auth()
                    .verify_password("ann@example.com", "wrong")
                    .unwrap();
            }
            let locked = |db: &Database| {
                matches!(
                    db.auth()
                        .verify_password("ann@example.com", "the second password")
                        .unwrap(),
                    PasswordCheck::LockedOut { .. }
                )
            };
            assert!(locked(&db));
            let engine = local_engine(&db.auth());
            engine
                .save_sessions(engine.sessions_through.load(Ordering::Acquire))
                .unwrap();
            let _ = std::fs::copy(&engine.sessions_file, &old).unwrap();
            let hashed = db.auth().hash_password("the second password").unwrap();
            db.auth().set_password(ann, &hashed).unwrap();
            assert!(!locked(&db));
            engine.sessions_file.clone()
        };
        let _ = std::fs::copy(&old, &file).unwrap();
        let db = crate::open(&dir).unwrap();
        assert!(matches!(
            db.auth()
                .verify_password("ann@example.com", "the second password")
                .unwrap(),
            PasswordCheck::Verified(_)
        ));
        drop(db);
        std::fs::remove_dir_all(&dir).unwrap();
        std::fs::remove_file(&old).unwrap();
    }

    /// A database at `dir` with a backup at `before` taken before any
    /// session, then: `early` issued, a session checkpoint holding it live
    /// copied to `live_checkpoint`, `early` revoked, and `late` issued and
    /// revoked after that checkpoint. Every session lives 30 days, so one
    /// brought back would validate.
    fn revoked_pair(dir: &Path, before: &Path, live_checkpoint: &Path) -> (Database, Tokens) {
        let db = crate::open(dir).unwrap();
        let pw = db.auth().hash_password("pw").unwrap();
        let ann = db.auth().create_account("ann@example.com", &pw).unwrap();
        let _ = db.backup(before).unwrap();
        let early = db.auth().issue_session(ann, SessionSpec::web()).unwrap();
        let live = db.auth().issue_session(ann, SessionSpec::web()).unwrap();
        let engine = local_engine(&db.auth());
        engine
            .save_sessions(engine.sessions_through.load(Ordering::Acquire))
            .unwrap();
        let _ = std::fs::copy(&engine.sessions_file, live_checkpoint).unwrap();
        assert!(db.auth().revoke(&early).unwrap());
        let late = db.auth().issue_session(ann, SessionSpec::web()).unwrap();
        assert!(db.auth().revoke(&late).unwrap());
        let tokens = Tokens { early, late, live };
        tokens.check(&db.auth(), false, "revoked");
        (db, tokens)
    }

    /// A revoked session's tombstone goes a day after the revocation
    /// (D-181). Once it has gone the token reads `Unknown`, and no path
    /// that rebuilds the session table brings the session back: the table
    /// lives in memory, rebuilt from the session checkpoint and the log
    /// after it, and a revocation is always logged after the issue it ends.
    /// A restore to a point before the revocation brings it back, as it
    /// should; that is not tried here.
    #[test]
    fn test_a_revoked_session_never_comes_back_once_its_tombstone_is_gone() {
        let root = std::env::temp_dir().join(format!(
            "nex-db-tombstone-{}-{}",
            std::process::id(),
            id_forge::ulid::Ulid::new()
        ));
        let at = |name: &str| root.join(name);
        std::fs::create_dir_all(&root).unwrap();

        // A compaction: a checkpoint, the log cut, the stores compacted.
        {
            let (db, tokens) =
                revoked_pair(&at("compact"), &at("compact.bak"), &at("compact.ckpt"));
            age(&db.auth());
            tokens.check(&db.auth(), true, "aged");
            db.compact().unwrap();
            tokens.check(&db.auth(), true, "compacted");
            drop(db);
            let db = crate::open(at("compact")).unwrap();
            tokens.check_then_age(&db.auth(), false, "reopened after a compaction");
        }

        // A reopen whose checkpoint was written after the tombstones went,
        // over a log that still holds every issue and revocation (a clean
        // close keeps the whole log).
        {
            let (db, tokens) = revoked_pair(&at("after"), &at("after.bak"), &at("after.ckpt"));
            age(&db.auth());
            drop(db);
            let db = crate::open(at("after")).unwrap();
            tokens.check_then_age(&db.auth(), false, "checkpoint after the tombstones went");
        }

        // A reopen that replays the whole log: no session checkpoint.
        {
            let (db, tokens) = revoked_pair(&at("start"), &at("start.bak"), &at("start.ckpt"));
            age(&db.auth());
            let file = local_engine(&db.auth()).sessions_file.clone();
            drop(db);
            std::fs::remove_file(&file).unwrap();
            let db = crate::open(at("start")).unwrap();
            tokens.check_then_age(&db.auth(), true, "replay from the start of the log");
        }

        // A reopen from a checkpoint that holds `early` live: a crash after
        // the revocations, before the next checkpoint.
        {
            let (db, tokens) = revoked_pair(&at("crash"), &at("crash.bak"), &at("crash.ckpt"));
            age(&db.auth());
            let file = local_engine(&db.auth()).sessions_file.clone();
            drop(db);
            let _ = std::fs::copy(at("crash.ckpt"), &file).unwrap();
            let db = crate::open(at("crash")).unwrap();
            tokens.check_then_age(
                &db.auth(),
                true,
                "replay from a checkpoint before the revocation",
            );
        }

        // Backups taken after the revocations, restored; and a replica
        // made from a backup taken before any session, catching up.
        {
            let (db, tokens) = revoked_pair(&at("primary"), &at("base"), &at("primary.ckpt"));
            let _ = crate::restore(at("base"), at("replica"), crate::RestorePoint::Latest).unwrap();
            // The base again: a later backup, its log holding the issues and
            // the revocations.
            let _ = db.backup(at("base")).unwrap();
            let _ = db.backup(at("revoked.bak")).unwrap();
            age(&db.auth());
            let _ = db.backup(at("aged.bak")).unwrap();
            for (backup, replayed, path) in [
                (
                    "base",
                    true,
                    "a later backup over a base before the sessions",
                ),
                ("revoked.bak", true, "a backup with the tombstones"),
                // A first backup's log starts below its base (D-219): it
                // replays the revocations too.
                ("aged.bak", true, "a backup taken after the tombstones went"),
            ] {
                let into = at(&format!("{backup}.restored"));
                let _ = crate::restore(at(backup), &into, crate::RestorePoint::Latest).unwrap();
                let restored = crate::open(&into).unwrap();
                tokens.check_then_age(&restored.auth(), replayed, path);
            }
            let replica = crate::open_replica(at("replica")).unwrap();
            loop {
                let mut shipment = Vec::new();
                let shipped = db.ship(replica.position(), &mut shipment).unwrap();
                let _ = replica.receive(&mut shipment.as_slice()).unwrap();
                if shipped == db.position() {
                    break;
                }
            }
            tokens.check_then_age(&replica.auth(), true, "a replica caught up");
        }
        std::fs::remove_dir_all(root).unwrap();
    }
}
