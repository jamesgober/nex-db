//! Split auth: the auth engines in a process of their own.
//!
//! The application process keeps the core (the one commit log, the
//! catalog, snapshots) and the other engines. The auth process holds every
//! auth key and all auth state: it loads the root key itself, opens the
//! realms' stores, and seals and opens the auth sections of the log. The
//! application stores and replays those sections as ciphertext, so a
//! commit that touches auth and content is still one record of one log.
//!
//! The application starts the auth process from its own program (see
//! [`serve_auth_process`]) and talks to it over the child's standard input
//! and output: nothing else can connect to that pipe. On the application's
//! side, [`RemoteAuth`] stands in for each realm's engine (the core calls
//! it as it calls any engine) and [`RemoteStaged`] for a transaction's auth
//! part, which lives in the auth process until the commit attempt ends.
//!
//! The auth process going away, or a malformed frame, fails closed: every
//! auth call returns [`Error::Storage`] and the database stops writes, as
//! after a failed log sync.

pub(crate) mod channel;
mod child;
mod remote;
mod wire;

use std::sync::Weak;

pub(crate) use self::{
    channel::Channel,
    remote::{RemoteAuth, RemoteStaged},
};
use crate::error::Result;

/// The environment variable that makes a program the auth process.
pub(crate) const ENV: &str = "NEX_DB_AUTH_PROCESS";

/// The number of the messages the two processes exchange. The hello and its
/// reply carry it (since 0.9.47), and each side refuses the other unless the
/// numbers match: no message carries a version of its own, so a program
/// that speaks other messages would read them wrongly. Two builds with the
/// same number work together whatever their nex-db versions, so one side
/// can be restarted on a patch release without the other.
///
/// Raised only when a message changes: its layout, a new message either
/// side may send, or what one means. Each raise is listed in
/// `docs/API.md` (Split auth).
pub(crate) const PROTOCOL: u32 = 7;

/// The nex-db version this program was built with: sent with the protocol
/// so an error can name both sides' versions. Never compared.
pub(crate) const VERSION: &str = env!("CARGO_PKG_VERSION");

/// The other side of the channel, as an error names it.
#[derive(Clone, Copy)]
pub(crate) enum Peer {
    /// The auth process's program, seen from the application.
    Program,
    /// The application, seen from the auth process.
    Application,
}

impl Peer {
    fn names(self) -> (&'static str, &'static str) {
        match self {
            Peer::Program => ("the auth program", "this program"),
            Peer::Application => ("the application", "this auth program"),
        }
    }
}

/// Refuse a peer whose hello or reply names another protocol. Its nex-db
/// version, `version`, only goes in the error.
pub(crate) fn check_peer(peer: Peer, protocol: u32, version: &str) -> Result<()> {
    if protocol == PROTOCOL {
        return Ok(());
    }
    let (theirs, ours) = peer.names();
    Err(crate::error::Error::storage(
        "starting the auth process",
        format!(
            "{theirs} speaks auth messages {protocol} (nex-db {version}) and {ours} \
             messages {PROTOCOL} (nex-db {VERSION}): run builds that speak the same messages"
        ),
    ))
}

/// The error for a peer from before 0.9.47, whose hello or reply names no
/// protocol.
pub(crate) fn older_peer(peer: Peer) -> crate::error::Error {
    let (theirs, ours) = peer.names();
    crate::error::Error::storage(
        "starting the auth process",
        format!(
            "{theirs} is from a nex-db version before 0.9.47, which names no auth messages, \
             and {ours} speaks messages {PROTOCOL} (nex-db {VERSION}): restart both from \
             builds of 0.9.47 or later"
        ),
    )
}

/// Message kinds. Each request names its realm (collection) first, except
/// the hello and the password hashing, which are the process's.
pub(crate) mod op {
    pub(crate) const HELLO: u16 = 1;
    pub(crate) const HOST: u16 = 2;
    pub(crate) const APPLY: u16 = 3;
    pub(crate) const DURABLE: u16 = 4;
    pub(crate) const CHECKPOINT: u16 = 5;
    /// No response.
    pub(crate) const RECLAIM: u16 = 6;
    pub(crate) const BACKUP: u16 = 7;
    /// A later backup's first step: refuse now what the key copy would
    /// (protocol 5).
    pub(crate) const BACKUP_CHECK: u16 = 8;
    /// The storage events the realm's engine has to tell since the last
    /// ask: records left out and failed compactions (protocol 5).
    pub(crate) const REPORTS: u16 = 9;
    /// The seal's first step, in every realm: refuse auth commits, then
    /// wait for those under way.
    pub(crate) const SEAL_BEGIN: u16 = 25;
    /// The seal's last step: the sealed mark, then every key dropped.
    pub(crate) const SEAL_FINISH: u16 = 26;
    /// Fetch the root key again and serve auth calls.
    pub(crate) const UNSEAL: u16 = 27;
    /// Whether the auth process opened sealed.
    pub(crate) const SEALED: u16 = 28;
    /// Drop every key from memory, with no checkpoint, mark, or other
    /// write: after a restore's removals that were not all applied, when
    /// a seal could not be written (protocol 7).
    pub(crate) const DROP_KEYS: u16 = 48;
    /// Prepare the re-key made ready ([`REKEY_READY`]), with the switch
    /// position (protocol 6): the next generation's files are written,
    /// nothing counts until [`REKEY_SWITCH`].
    pub(crate) const REKEY: u16 = 29;
    /// The prepared re-key's switch: the key ring, then the next
    /// generation's files in place (protocol 6).
    pub(crate) const REKEY_SWITCH: u16 = 44;
    /// The prepared re-key will not switch: its files go (protocol 6).
    pub(crate) const REKEY_DROP: u16 = 45;
    /// Make a re-key under the root key from the source that follows
    /// ready, while writes go on: the data key files under the next file
    /// key, and each account store counted from a snapshot (protocol 6).
    /// [`REKEY`] then prepares it.
    pub(crate) const REKEY_READY: u16 = 46;
    /// A checkpoint dropped the log below the mark that follows: retire
    /// the previous key generation when nothing is under it.
    pub(crate) const RETIRE: u16 = 30;
    /// The content root key and the spaces' previous keys, which the
    /// application process seals content with.
    #[cfg(feature = "content")]
    pub(crate) const CONTENT_KEYS: u16 = 31;
    /// Merge the realm's store files, wiping the ones replaced.
    pub(crate) const COMPACT: u16 = 32;
    /// The mark the realm's account store holds, which the application's
    /// state record keeps (protocol 6).
    pub(crate) const STATE_FACT: u16 = 43;
    /// Whether the realm's account store holds a state row, which tells an
    /// open whose state record is missing which error to give (protocol 7).
    pub(crate) const HOLDS_STATE: u16 = 47;

    pub(crate) const VALIDATE: u16 = 10;
    pub(crate) const HASH: u16 = 11;
    /// No response.
    pub(crate) const FORGET_HASH: u16 = 12;
    pub(crate) const CHECK: u16 = 13;
    pub(crate) const CLEAR_FAILURES: u16 = 14;
    pub(crate) const COUNT_FAILURE: u16 = 15;
    pub(crate) const NEEDS_SECOND_FACTOR: u16 = 16;
    pub(crate) const ACCOUNT_VIEW: u16 = 17;
    pub(crate) const ACCOUNT_NAMED: u16 = 18;
    pub(crate) const SESSIONS: u16 = 19;
    pub(crate) const API_KEY_CHECK: u16 = 20;
    #[cfg(feature = "passkey")]
    pub(crate) const PASSKEYS: u16 = 21;
    pub(crate) const POLICY: u16 = 22;
    pub(crate) const LOCKED_UNTIL: u16 = 23;
    pub(crate) const API_KEYS: u16 = 24;
    pub(crate) const ACCOUNT_EXTERNAL: u16 = 36;
    /// Seal the realm's audit records of commits after the one that
    /// follows (0.9.31).
    pub(crate) const SEAL_AUDIT: u16 = 37;
    /// A signed export of the realm's audit records in the range that
    /// follows (protocol 2).
    #[cfg(feature = "audit-export")]
    pub(crate) const AUDIT_EXPORT: u16 = 38;
    /// The realm's public key for its audit exports (protocol 2).
    #[cfg(feature = "audit-export")]
    pub(crate) const AUDIT_KEY: u16 = 39;
    #[cfg(feature = "device")]
    pub(crate) const DEVICES: u16 = 33;
    #[cfg(feature = "device")]
    pub(crate) const DEVICE_CHALLENGE: u16 = 34;
    #[cfg(feature = "device")]
    pub(crate) const PROVE_DEVICE: u16 = 35;

    pub(crate) const TX_VALIDATE_READS: u16 = 40;
    pub(crate) const TX_SEAL: u16 = 41;
    /// No response.
    pub(crate) const TX_RELEASE: u16 = 42;

    /// Transaction operations: one per [`AuthTx`](crate::AuthTx) method.
    pub(crate) const CREATE_ACCOUNT: u16 = 50;
    pub(crate) const ISSUE_SESSION: u16 = 51;
    pub(crate) const SINGLE_USE_TOKEN: u16 = 52;
    pub(crate) const STAGE_SINGLE_USE: u16 = 53;
    // 54 staged a challenge without a mark, up to protocol 3.
    pub(crate) const REDEEM: u16 = 55;
    pub(crate) const REVOKE_ALL: u16 = 56;
    pub(crate) const ROTATE: u16 = 57;
    pub(crate) const SET_STANDING: u16 = 58;
    pub(crate) const ERASE_ACCOUNT: u16 = 59;
    pub(crate) const REAPPLY: u16 = 60;
    pub(crate) const SET_PASSWORD: u16 = 61;
    pub(crate) const ADD_IDENTIFIER: u16 = 62;
    pub(crate) const REMOVE_IDENTIFIER: u16 = 63;
    pub(crate) const DEFINE_ROLE: u16 = 64;
    pub(crate) const ASSIGN_ROLES: u16 = 65;
    pub(crate) const NEW_RECOVERY_CODES: u16 = 67;
    pub(crate) const USE_RECOVERY_CODE: u16 = 68;
    pub(crate) const CREATE_API_KEY: u16 = 69;
    pub(crate) const REVOKE_API_KEY: u16 = 70;
    pub(crate) const REVOKE_SESSION: u16 = 71;
    pub(crate) const REVOKE: u16 = 72;
    pub(crate) const PLANT_DECOY: u16 = 73;
    pub(crate) const RETIRE_DECOY: u16 = 74;
    pub(crate) const MARK_REKEYED: u16 = 75;
    #[cfg(feature = "totp")]
    pub(crate) const ADD_TOTP: u16 = 80;
    #[cfg(feature = "totp")]
    pub(crate) const CONFIRM_TOTP: u16 = 81;
    #[cfg(feature = "totp")]
    pub(crate) const CHECK_TOTP: u16 = 82;
    #[cfg(feature = "totp")]
    pub(crate) const REMOVE_TOTP: u16 = 83;
    #[cfg(feature = "passkey")]
    pub(crate) const PASSKEY_REGISTRATION: u16 = 84;
    #[cfg(feature = "passkey")]
    pub(crate) const PASSKEY_SIGN_IN: u16 = 85;
    #[cfg(feature = "passkey")]
    pub(crate) const ADD_PASSKEY: u16 = 86;
    #[cfg(feature = "passkey")]
    pub(crate) const REMOVE_PASSKEY: u16 = 87;
    #[cfg(feature = "passkey")]
    pub(crate) const COMPLETE_PASSKEY: u16 = 88;
    #[cfg(feature = "totp")]
    pub(crate) const COMPLETE_SECOND_FACTOR: u16 = 89;
    #[cfg(feature = "device")]
    pub(crate) const BIND_DEVICE: u16 = 90;
    #[cfg(feature = "device")]
    pub(crate) const REMOVE_DEVICE: u16 = 91;
    pub(crate) const LINK_EXTERNAL: u16 = 92;
    pub(crate) const UNLINK_EXTERNAL: u16 = 93;
    pub(crate) const REVOKE_REUSED: u16 = 94;
    /// As `ISSUE_SESSION`, and the session's id follows the token in the
    /// reply (protocol 3).
    pub(crate) const ISSUE_SESSION_WITH_ID: u16 = 95;
    /// A session, or a second-factor challenge, only while a password mark
    /// stands; `CHECK` replies with the mark (protocol 4).
    pub(crate) const ISSUE_SESSION_MARKED: u16 = 96;
    pub(crate) const STAGE_CHALLENGE_MARKED: u16 = 97;

    /// True for a transaction operation.
    pub(crate) fn is_tx(op: u16) -> bool {
        (50..100).contains(&op)
    }
}

/// A password hash the auth process holds, named by a random handle. The
/// auth process forgets it when this is dropped, and after ten minutes in
/// any case.
pub(crate) struct HashHandle {
    pub(crate) id: [u8; 16],
    pub(crate) channel: Weak<Channel>,
}

impl Drop for HashHandle {
    fn drop(&mut self) {
        if let Some(channel) = self.channel.upgrade() {
            let id = self.id;
            channel.send(op::FORGET_HASH, |w| {
                w.bytes(&id);
                Ok(())
            });
        }
    }
}

/// One request about the whole auth process, sent as the default realm's.
fn process_call<T>(
    channel: &Channel,
    op: u16,
    read: impl FnOnce(&mut crate::core::codec::Reader<'_>) -> Result<T>,
) -> Result<T> {
    channel
        .request(op, |w| {
            w.u32(crate::core::catalog::DEFAULT_REALM.id);
            Ok(())
        })?
        .decode(read)
}

/// True when the auth process opened its realms sealed.
pub(crate) fn sealed(channel: &Channel) -> Result<bool> {
    process_call(channel, op::SEALED, wire::get_bool)
}

/// Have the auth process start a seal.
pub(crate) fn seal_begin(channel: &Channel) -> Result<()> {
    process_call(channel, op::SEAL_BEGIN, |_| Ok(()))
}

/// Have the auth process finish a seal.
pub(crate) fn seal_finish(channel: &Channel) -> Result<()> {
    process_call(channel, op::SEAL_FINISH, |_| Ok(()))
}

/// Have the auth process drop every key from memory, without a write.
pub(crate) fn drop_keys(channel: &Channel) -> Result<()> {
    process_call(channel, op::DROP_KEYS, |_| Ok(()))
}

/// Have the auth process unseal, or undo a seal that failed.
pub(crate) fn unseal(channel: &Channel) -> Result<()> {
    process_call(channel, op::UNSEAL, |_| Ok(()))
}

/// The content keys the auth process derives from the root key: the
/// content root derives no auth key, so the application process may hold
/// it (and keeps it while sealed, as an embedded database does).
#[cfg(feature = "content")]
pub(crate) fn content_keys(channel: &Channel) -> Result<crate::core::content_keys::ContentRoot> {
    process_call(
        channel,
        op::CONTENT_KEYS,
        crate::core::content_keys::ContentRoot::get,
    )
}

/// Have the auth process make a re-key under the root key from `keys`
/// ready, while writes go on: the application process sends where the key
/// is, never the key.
pub(crate) fn rekey_ready(channel: &Channel, keys: &crate::core::keys::Keys) -> Result<()> {
    let (kind, name) = keys.wire()?;
    channel
        .request(op::REKEY_READY, |w| {
            w.u32(crate::core::catalog::DEFAULT_REALM.id);
            w.u8(kind);
            if let Some(name) = name {
                wire::put_str(w, name)?;
            }
            Ok(())
        })?
        .decode(|_| Ok(()))
}

/// Have the auth process prepare the re-key made ready, with writes held
/// and its stores flushed to `switched`: the application process sends its
/// spaces' keys for the key ring. Returns the next generation's content
/// keys, from which the application writes the next generation's state
/// record before [`rekey_switch`].
pub(crate) fn rekey_prepare(
    channel: &Channel,
    spaces: &[(u32, crate::core::keys::Retiring)],
    switched: crate::core::record::Seq,
) -> Result<Option<ContentKeys>> {
    channel
        .request(op::REKEY, |w| {
            w.u32(crate::core::catalog::DEFAULT_REALM.id);
            #[cfg(feature = "content")]
            crate::core::content_keys::put_retiring(w, spaces)?;
            #[cfg(not(feature = "content"))]
            let _ = spaces;
            w.u64(switched);
            Ok(())
        })?
        .decode(|r| {
            #[cfg(feature = "content")]
            return crate::core::content_keys::ContentRoot::get(r).map(Some);
            #[cfg(not(feature = "content"))]
            {
                let _ = r;
                Ok(None)
            }
        })
}

/// The prepared re-key's switch, in the auth process: the key ring under
/// the new root key, then its next generation's files in place, then a
/// pass seals its stores again.
pub(crate) fn rekey_switch(channel: &Channel) -> Result<()> {
    process_call(channel, op::REKEY_SWITCH, |_| Ok(()))
}

/// The prepared re-key will not switch: the auth process removes what it
/// prepared.
pub(crate) fn rekey_drop(channel: &Channel) -> Result<()> {
    process_call(channel, op::REKEY_DROP, |_| Ok(()))
}

/// The content keys a re-key returns.
#[cfg(feature = "content")]
pub(crate) type ContentKeys = crate::core::content_keys::ContentRoot;
/// Without the content engine there are none.
#[cfg(not(feature = "content"))]
pub(crate) type ContentKeys = ();

/// Tell the auth process a checkpoint dropped the log below `floor`, and
/// whether the spaces hold nothing under the previous keys. True when the
/// previous keys left the key ring.
pub(crate) fn retire(
    channel: &Channel,
    floor: crate::core::record::Seq,
    spaces_ready: bool,
) -> Result<bool> {
    channel
        .request(op::RETIRE, |w| {
            w.u32(crate::core::catalog::DEFAULT_REALM.id);
            w.u64(floor);
            wire::put_bool(w, spaces_ready);
            Ok(())
        })?
        .decode(wire::get_bool)
}

/// Start the auth process for the database in `dir` and open its default
/// realm: it loads the root key from `keys` itself.
pub(crate) fn start(
    program: Option<&std::path::Path>,
    dir: &std::path::Path,
    keys: &crate::core::keys::Keys,
    new_database: bool,
    max_sessions: usize,
    budget: usize,
) -> Result<std::sync::Arc<Channel>> {
    let dir = remote::utf8(dir)?;
    let (kind, name) = keys.wire()?;
    Channel::start(program, |w| {
        wire::put_str(w, dir)?;
        w.u8(kind);
        if let Some(name) = name {
            wire::put_str(w, name)?;
        }
        wire::put_bool(w, new_database);
        w.u64(max_sessions as u64);
        w.u32(PROTOCOL);
        wire::put_str(w, VERSION)?;
        // After the protocol, so a peer of another protocol reads that
        // first and says so. Since protocol 2.
        w.u64(budget as u64);
        Ok(())
    })
}

/// Serve as the auth process when this process was started as one; call it
/// first thing in `main`.
///
/// A database opened with
/// [`AuthMode::separate_process`](crate::AuthMode::separate_process) starts
/// the running program again as its auth process. In that process this
/// call serves the database's auth engines until the database closes (or
/// its process ends), then returns `Ok(true)`: `main` should then return.
/// In any other process it returns `Ok(false)` at once and does nothing.
///
/// ```no_run
/// fn main() -> nex_db::Result<()> {
///     if nex_db::serve_auth_process()? {
///         return Ok(());
///     }
///     let db = nex_db::Database::builder("data/site")
///         .auth(nex_db::AuthMode::separate_process())
///         .open()?;
///     # let _ = db;
///     Ok(())
/// }
/// ```
///
/// # Errors
///
/// [`Error::Storage`](crate::Error::Storage) when the channel to the
/// application fails before the database is opened. Errors after that are
/// the application's to see.
pub fn serve_auth_process() -> Result<bool> {
    if std::env::var_os(ENV).is_none() {
        return Ok(false);
    }
    child::serve()?;
    Ok(true)
}

/// Runs this module's decoders on `data`, for fuzzing and tests. Errors are
/// expected; a panic, a hang, or an allocation the input asked for is a bug.
#[cfg(any(fuzzing, test))]
pub(crate) fn fuzz(data: &[u8]) {
    wire::fuzz(data);
    let _ = child::parse_frame(data);
}

#[cfg(test)]
mod tests {
    /// Every message kind has a number of its own, the ones behind
    /// features included: read from this file, so a kind added later is
    /// checked without being listed here.
    #[test]
    fn test_message_kinds_are_distinct() {
        let source = include_str!("mod.rs");
        let start = source.find("pub(crate) mod op {").unwrap();
        let end = start + source[start..].find("\n}\n").unwrap();
        let mut seen = std::collections::HashMap::new();
        for line in source[start..end].lines() {
            let Some(rest) = line.trim().strip_prefix("pub(crate) const ") else {
                continue;
            };
            let (name, value) = rest.split_once(": u16 = ").unwrap();
            let value: u16 = value.trim_end_matches(';').parse().unwrap();
            if let Some(other) = seen.insert(value, name) {
                panic!("{name} and {other} are both {value}");
            }
        }
        assert!(seen.len() > 60, "{} kinds read", seen.len());
    }
}
