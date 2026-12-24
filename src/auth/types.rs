//! The auth engine's public value types.

use std::{
    fmt,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use super::token::Token;
use crate::{
    error::{Error, Result},
    ids::AccountId,
};

/// Longest session lifetime accepted: 400 days.
const MAX_TTL: Duration = Duration::from_secs(400 * 24 * 60 * 60);

/// Largest session payload, in bytes.
pub(crate) const MAX_PAYLOAD: usize = 256;

/// How a new session behaves.
///
/// ```
/// use std::time::Duration;
/// use nex_db::SessionSpec;
///
/// let web = SessionSpec::web();
/// assert_eq!(web.ttl(), Duration::from_secs(30 * 24 * 60 * 60));
/// let short = SessionSpec::new(Duration::from_secs(3600))?
///     .idle(Duration::from_secs(900))
///     .recheck_after(Duration::from_secs(300))
///     .payload(b"role=editor")?
///     .max_per_account(5);
/// assert_eq!(short.ttl(), Duration::from_secs(3600));
/// assert_eq!(short.per_account(), Some(5));
/// assert!(SessionSpec::new(Duration::ZERO).is_err());
/// assert!(SessionSpec::web().payload(&[0; 257]).is_err());
/// # Ok::<(), nex_db::Error>(())
/// ```
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct SessionSpec {
    ttl: Duration,
    idle: Option<Duration>,
    recheck: Option<Duration>,
    /// Most sessions the account keeps, this one included; 0 for no limit.
    per_account: u32,
    payload: Payload,
    /// The device the session is bound to (feature `device`).
    device: Option<[u8; 16]>,
    /// How long a proof of the device's key holds, in ms.
    every_ms: u64,
}

impl fmt::Debug for SessionSpec {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SessionSpec")
            .field("ttl", &self.ttl)
            .field("idle", &self.idle)
            .field("recheck", &self.recheck)
            .field("per_account", &self.per_account())
            .field("payload_len", &self.payload.len)
            .finish()
    }
}

impl SessionSpec {
    /// A browser session: valid for 30 days from issue.
    #[must_use]
    pub const fn web() -> Self {
        SessionSpec {
            ttl: Duration::from_secs(30 * 24 * 60 * 60),
            idle: None,
            recheck: None,
            per_account: 0,
            payload: Payload::EMPTY,
            device: None,
            every_ms: DEFAULT_PROVE_EVERY_MS,
        }
    }

    /// End the session when it goes unused for `limit` (a validation counts
    /// as use). `Duration::ZERO` means no idle limit. Use is remembered in
    /// memory and saved by each checkpoint, so after a crash an idle session
    /// may end up to one checkpoint early or late. A last use later than
    /// the clock reads (the clock was set back) counts as now, so the limit
    /// runs from now. A limit past `u64::MAX - 1` ms is cut to that.
    #[must_use]
    pub const fn idle(mut self, limit: Duration) -> Self {
        self.idle = if limit.is_zero() { None } else { Some(limit) };
        self
    }

    /// Ask the application to check the account again (its standing, its
    /// roles) once `after` has passed since issue: [`Session::recheck_at`]
    /// says when. nex-db does nothing at that time itself.
    #[must_use]
    pub const fn recheck_after(mut self, after: Duration) -> Self {
        self.recheck = Some(after);
        self
    }

    /// Keep at most `n` sessions of the account, this one included: issuing
    /// it revokes the account's oldest sessions beyond `n` in the same
    /// commit, and they validate as
    /// [`Validation::Revoked`] with [`RevokeReason::Displaced`]. `0` means no
    /// limit of its own; every account keeps at most 1,000 either way (the
    /// oldest beyond that are evicted). Single-use tokens do not count.
    ///
    /// Two sign-ins of one account with a limit conflict, and the second
    /// runs again and counts the first's session, so the limit holds under
    /// concurrent sign-ins. Sessions issued earlier in the same commit
    /// count, and one of them beyond the limit is not issued at all: its
    /// token validates as [`Validation::Unknown`].
    #[must_use]
    pub const fn max_per_account(mut self, n: u32) -> Self {
        self.per_account = n;
        self
    }

    /// The limit set with [`max_per_account`](Self::max_per_account), if
    /// any.
    #[must_use]
    pub const fn per_account(&self) -> Option<u32> {
        if self.per_account == 0 {
            None
        } else {
            Some(self.per_account)
        }
    }

    /// Up to 256 bytes stored with the session and returned with every
    /// validation (permissions, attributes). Opaque to nex-db, and not a
    /// secret: it is held unencrypted in memory, like the rest of the
    /// session.
    ///
    /// # Errors
    ///
    /// [`Error::Invalid`] when `bytes` is longer than 256 bytes.
    pub fn payload(mut self, bytes: &[u8]) -> Result<Self> {
        self.payload = Payload::new(bytes)?;
        Ok(self)
    }

    /// Bind the session to `device`, one of the account's devices
    /// ([`Auth::bind_device`](crate::Auth::bind_device)): it validates
    /// only while a proof of the device's key is fresh
    /// ([`Auth::prove_device`](crate::Auth::prove_device)), and gives
    /// [`Validation::ProofNeeded`] otherwise. Issuing it fails when the
    /// device is not the account's.
    #[cfg(feature = "device")]
    #[cfg_attr(docsrs, doc(cfg(feature = "device")))]
    #[must_use]
    pub const fn device(mut self, device: super::device::DeviceId) -> Self {
        self.device = Some(device.0);
        self
    }

    /// How long a proof of a bound session's device key holds: from 1
    /// minute to 24 hours. The default is 10 minutes. Has an effect only
    /// with [`device`](Self::device).
    ///
    /// # Errors
    ///
    /// [`Error::Invalid`] when `every` is shorter than a minute or longer
    /// than 24 hours.
    #[cfg(feature = "device")]
    #[cfg_attr(docsrs, doc(cfg(feature = "device")))]
    pub fn prove_every(mut self, every: Duration) -> Result<Self> {
        let ms = u64::try_from(every.as_millis()).unwrap_or(u64::MAX);
        if !(MIN_PROVE_EVERY_MS..=MAX_PROVE_EVERY_MS).contains(&ms) {
            return Err(Error::invalid(
                "proof interval",
                "must be 1 minute to 24 hours",
            ));
        }
        self.every_ms = ms;
        Ok(self)
    }

    /// The device set with [`device`](Self::device), if any.
    #[cfg(feature = "device")]
    #[cfg_attr(docsrs, doc(cfg(feature = "device")))]
    #[must_use]
    pub const fn bound_device(&self) -> Option<super::device::DeviceId> {
        match self.device {
            Some(id) => Some(super::device::DeviceId(id)),
            None => None,
        }
    }

    /// How long a proof holds, as set with
    /// [`prove_every`](Self::prove_every).
    #[cfg(feature = "device")]
    #[cfg_attr(docsrs, doc(cfg(feature = "device")))]
    #[must_use]
    pub const fn proof_interval(&self) -> Duration {
        Duration::from_millis(self.every_ms)
    }

    /// The binding the spec asks for: the device and the proof interval.
    pub(crate) fn bound(&self) -> Option<Bound> {
        self.device.map(|device| Bound {
            device,
            every_ms: self.every_ms,
        })
    }

    /// The idle limit in ms, 0 for none. At most one below the mark of a
    /// single-use token (since 0.9.56; before, `idle(Duration::MAX)` made a
    /// session that was neither listed nor counted, so it could not be
    /// ended by its id).
    pub(crate) fn idle_ms(&self) -> u64 {
        self.idle.map_or(0, |d| {
            u64::try_from(d.as_millis())
                .unwrap_or(u64::MAX)
                .clamp(1, super::sessions::SINGLE_USE_IDLE - 1)
        })
    }

    pub(crate) fn recheck_ms(&self) -> Option<u64> {
        self.recheck
            .map(|d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
    }

    pub(crate) fn payload_bytes(&self) -> &[u8] {
        self.payload.as_bytes()
    }

    /// A session valid for `ttl` from issue.
    ///
    /// # Errors
    ///
    /// [`Error::Invalid`] when `ttl` is zero or longer than 400 days.
    pub fn new(ttl: Duration) -> Result<Self> {
        if ttl.is_zero() || ttl > MAX_TTL {
            return Err(Error::invalid(
                "session lifetime",
                "must be 1 ms to 400 days",
            ));
        }
        Ok(SessionSpec {
            ttl,
            ..SessionSpec::web()
        })
    }

    /// How long the session stays valid after issue.
    #[must_use]
    pub const fn ttl(&self) -> Duration {
        self.ttl
    }

    pub(crate) fn ttl_ms(&self) -> u64 {
        u64::try_from(self.ttl.as_millis()).unwrap_or(u64::MAX)
    }

    /// The idle limit, recheck time, and limit per account as given.
    #[cfg(feature = "split-auth")]
    pub(crate) fn limits(&self) -> (Option<Duration>, Option<Duration>, u32) {
        (self.idle, self.recheck, self.per_account)
    }

    /// A spec from its parts, checked as [`new`](Self::new) and
    /// [`payload`](Self::payload) check them.
    #[cfg(feature = "split-auth")]
    pub(crate) fn from_parts(
        ttl: Duration,
        idle: Option<Duration>,
        recheck: Option<Duration>,
        per_account: u32,
        payload: &[u8],
    ) -> Result<Self> {
        let mut spec = SessionSpec::new(ttl)?
            .payload(payload)?
            .max_per_account(per_account);
        spec.idle = idle.filter(|d| !d.is_zero());
        spec.recheck = recheck;
        Ok(spec)
    }

    /// The spec bound as `bound` says, checked as
    /// [`prove_every`](Self::prove_every) checks it.
    #[cfg(all(feature = "split-auth", feature = "device"))]
    pub(crate) fn with_bound(self, bound: Option<Bound>) -> Result<Self> {
        match bound {
            Some(bound) => self
                .device(super::device::DeviceId(bound.device))
                .prove_every(Duration::from_millis(bound.every_ms)),
            None => Ok(self),
        }
    }
}

/// How long a proof of a device key holds unless the spec says otherwise:
/// 10 minutes.
pub(crate) const DEFAULT_PROVE_EVERY_MS: u64 = 10 * 60 * 1000;
/// The shortest and longest proof intervals: 1 minute and 24 hours.
#[cfg(feature = "device")]
const MIN_PROVE_EVERY_MS: u64 = 60 * 1000;
#[cfg(feature = "device")]
const MAX_PROVE_EVERY_MS: u64 = 24 * 60 * 60 * 1000;

/// A session's binding to a device: the device's id and how long a proof
/// of its key holds.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Bound {
    pub(crate) device: [u8; 16],
    pub(crate) every_ms: u64,
}

/// Up to [`MAX_PAYLOAD`] bytes, inline.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) struct Payload {
    len: u16,
    bytes: [u8; MAX_PAYLOAD],
}

impl Payload {
    pub(crate) const EMPTY: Payload = Payload {
        len: 0,
        bytes: [0; MAX_PAYLOAD],
    };

    pub(crate) fn new(bytes: &[u8]) -> Result<Payload> {
        if bytes.len() > MAX_PAYLOAD {
            return Err(Error::invalid("session payload", "longer than 256 bytes"));
        }
        let mut payload = Payload::EMPTY;
        payload.bytes[..bytes.len()].copy_from_slice(bytes);
        payload.len = bytes.len() as u16;
        Ok(payload)
    }

    pub(crate) fn as_bytes(&self) -> &[u8] {
        &self.bytes[..usize::from(self.len)]
    }

    /// A payload of the first `len` bytes of `bytes`; the bytes after them
    /// must be zero. `None` if `len` is too long.
    pub(crate) fn from_array(len: usize, bytes: [u8; MAX_PAYLOAD]) -> Option<Payload> {
        Some(Payload {
            len: u16::try_from(len)
                .ok()
                .filter(|l| usize::from(*l) <= MAX_PAYLOAD)?,
            bytes,
        })
    }
}

/// What a single-use token is for. A token redeems only for the purpose
/// it was issued for.
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Purpose {
    /// Confirming an email address.
    VerifyEmail,
    /// Setting a new password.
    ResetPassword,
    /// Signing in from a link.
    SignInLink,
    /// Seeing a draft at its real path.
    Preview,
    /// An application-defined purpose.
    Custom(u16),
}

impl Purpose {
    /// The payload a single-use token stores: a marker and the purpose.
    pub(crate) fn payload(self) -> [u8; 4] {
        let (kind, code) = match self {
            Purpose::VerifyEmail => (1, 0),
            Purpose::ResetPassword => (2, 0),
            Purpose::SignInLink => (3, 0),
            Purpose::Preview => (4, 0),
            Purpose::Custom(code) => (5, code),
        };
        let [a, b] = code.to_le_bytes();
        [b'S', kind, a, b]
    }
}

/// The id of a session, as [`Auth::sessions`](crate::Auth::sessions) lists
/// it: for "sign out that device". Random to anyone without the database's
/// keys, and unrelated to the token: it cannot be turned into one. Its text
/// form is 32 hex digits.
#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct SessionId(pub(crate) [u8; 16]);

impl SessionId {
    /// No session: the id a [`Session`] carries inside the engine, before a
    /// validation sets it.
    pub(crate) const NONE: SessionId = SessionId([0; 16]);
}

impl fmt::Debug for SessionId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "SessionId({self})")
    }
}

impl fmt::Display for SessionId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        for b in self.0 {
            write!(f, "{b:02x}")?;
        }
        Ok(())
    }
}

impl std::str::FromStr for SessionId {
    type Err = Error;

    fn from_str(text: &str) -> Result<SessionId> {
        let bad = || Error::invalid("session id", "not 32 hex digits");
        if text.len() != 32 {
            return Err(bad());
        }
        let mut id = [0; 16];
        for (i, byte) in id.iter_mut().enumerate() {
            *byte = u8::from_str_radix(text.get(i * 2..i * 2 + 2).ok_or_else(bad)?, 16)
                .map_err(|_| bad())?;
        }
        Ok(SessionId(id))
    }
}

/// One live session of an account, as [`Auth::sessions`](crate::Auth::sessions)
/// lists it: never its token.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SessionInfo {
    pub(crate) id: SessionId,
    pub(crate) created_ms: u64,
    pub(crate) expires_ms: u64,
    pub(crate) last_used_ms: u64,
    pub(crate) idle_ms: u64,
}

impl SessionInfo {
    /// The session's id, for [`Auth::revoke_session`](crate::Auth::revoke_session).
    #[must_use]
    pub const fn id(&self) -> SessionId {
        self.id
    }

    /// When the session was issued.
    #[must_use]
    pub fn created_at(&self) -> SystemTime {
        crate::core::time_of(self.created_ms)
    }

    /// When it ends at the latest.
    #[must_use]
    pub fn expires_at(&self) -> SystemTime {
        crate::core::time_of(self.expires_ms)
    }

    /// When it was last used (or issued).
    #[must_use]
    pub fn last_used_at(&self) -> SystemTime {
        crate::core::time_of(self.last_used_ms)
    }

    /// Its idle limit, if it has one.
    #[must_use]
    pub fn idle_limit(&self) -> Option<Duration> {
        (self.idle_ms != 0).then(|| Duration::from_millis(self.idle_ms))
    }
}

/// A valid session, as [`Validation::Valid`] returns it. A `Copy` value of
/// fixed size, the payload inline: validating allocates nothing.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Session {
    /// The session's id; set when the session is returned by a validation,
    /// unset ([`SessionId::NONE`]) inside the engine.
    pub(crate) id: SessionId,
    pub(crate) account: AccountId,
    pub(crate) created_ms: u64,
    pub(crate) expires_ms: u64,
    /// The account's epoch when the session was issued. Signing the account
    /// out everywhere raises the epoch, which ends every older session.
    pub(crate) epoch: u32,
    /// Idle limit in milliseconds; 0 for none.
    pub(crate) idle_ms: u64,
    /// When the application should check the account again, in ms; 0 for
    /// never.
    pub(crate) recheck_ms: u64,
    pub(crate) payload: Payload,
    /// The device the session is bound to, if any.
    pub(crate) bound: Option<Bound>,
}

impl fmt::Debug for Session {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Session")
            .field("account", &self.account)
            .field("created_ms", &self.created_ms)
            .field("expires_ms", &self.expires_ms)
            .field("payload_len", &self.payload.len)
            .finish_non_exhaustive()
    }
}

impl Session {
    /// The session's id: the [`SessionInfo::id`] of this session in
    /// [`Auth::sessions`](crate::Auth::sessions), and what
    /// [`Auth::revoke_session`](crate::Auth::revoke_session) takes. Use it
    /// to tell which listed session is the one making a request (to mark
    /// it "this device", or to keep it when signing out the others).
    ///
    /// ```
    /// # fn main() -> nex_db::Result<()> {
    /// # let dir = std::env::temp_dir().join(format!("nex-db-doc-session-id-{}", std::process::id()));
    /// let db = nex_db::open(&dir)?;
    /// let ann = db.auth().sign_up("ann@example.com", "a long password")?;
    /// let token = db.auth().issue_session(ann, nex_db::SessionSpec::web())?;
    /// let session = db.auth().validate(token.as_str())?.session().unwrap();
    /// let listed = db.auth().sessions(ann)?;
    /// assert!(listed.iter().any(|info| info.id() == session.id()));
    /// # drop(db);
    /// # let _ = std::fs::remove_dir_all(&dir);
    /// # Ok(())
    /// # }
    /// ```
    #[must_use]
    pub const fn id(&self) -> SessionId {
        self.id
    }

    /// The account the session belongs to.
    #[must_use]
    pub const fn account(&self) -> AccountId {
        self.account
    }

    /// When the session was issued.
    #[must_use]
    pub fn created_at(&self) -> SystemTime {
        time_of(self.created_ms)
    }

    /// When the session stops being valid.
    #[must_use]
    pub fn expires_at(&self) -> SystemTime {
        time_of(self.expires_ms)
    }

    /// The idle limit, if the session has one.
    #[must_use]
    pub fn idle_limit(&self) -> Option<Duration> {
        (self.idle_ms != 0).then(|| Duration::from_millis(self.idle_ms))
    }

    /// When the application should check the account again, if it asked.
    #[must_use]
    pub fn recheck_at(&self) -> Option<SystemTime> {
        (self.recheck_ms != 0).then(|| time_of(self.recheck_ms))
    }

    /// The bytes stored with the session.
    #[must_use]
    pub fn payload(&self) -> &[u8] {
        self.payload.as_bytes()
    }

    /// The device the session is bound to, if any
    /// ([`SessionSpec::device`]).
    #[cfg(feature = "device")]
    #[cfg_attr(docsrs, doc(cfg(feature = "device")))]
    #[must_use]
    pub fn device(&self) -> Option<super::device::DeviceId> {
        self.bound.map(|b| super::device::DeviceId(b.device))
    }
}

/// Why a session was revoked.
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RevokeReason {
    /// Revoked with [`revoke`](crate::Auth::revoke) (a sign-out, or an
    /// administrator).
    Revoked,
    /// Replaced by a new token with [`rotate`](crate::Auth::rotate).
    Rotated,
    /// Ended by [`revoke_all`](crate::Auth::revoke_all): the account was
    /// signed out everywhere.
    SignedOutEverywhere,
    /// The account was erased ([`erase_account`](crate::Auth::erase_account)).
    Erased,
    /// A newer session of the account, issued with
    /// [`SessionSpec::max_per_account`], took its place.
    Displaced,
}

/// The outcome of validating a token. Every outcome except `Valid` means the
/// caller is not signed in.
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
// `Valid` carries the session by value, payload inline, so validating
// allocates nothing; boxing it would allocate on every request.
#[allow(clippy::large_enum_variant)]
pub enum Validation {
    /// The token names a live session.
    Valid(Session),
    /// The session's lifetime has passed.
    Expired,
    /// The session was revoked. A revoked session never validates again.
    /// Its token reads as `Revoked` for a day after the revocation (never
    /// past the session's expiry; for every reason since 0.9.37, before
    /// that only for [`RevokeReason::Rotated`]) and as
    /// [`Unknown`](Self::Unknown) after.
    Revoked {
        /// Why it was revoked.
        reason: RevokeReason,
    },
    /// The token is well formed but names no session.
    Unknown,
    /// The text is not a token (wrong length, alphabet, or version).
    Malformed,
    /// The token names a live session bound to a device, and no proof of
    /// the device's key is fresh in this process (see
    /// `Auth::device_challenge` and `Auth::prove_device`, feature
    /// `device`). Like every outcome but `Valid`, the caller is a guest
    /// until a proof holds.
    ProofNeeded,
}

impl Validation {
    /// The session, when valid.
    #[must_use]
    pub const fn session(&self) -> Option<Session> {
        match self {
            Validation::Valid(session) => Some(*session),
            _ => None,
        }
    }
}

/// The outcome of [`sign_in`](crate::Auth::sign_in).
///
/// A wrong password and an unknown identifier both give `Failed`, after the
/// same amount of work, so the outcome does not reveal which accounts exist.
#[non_exhaustive]
#[derive(Debug)]
pub enum SignIn {
    /// The password matched; a new session was issued.
    Success {
        /// The account signed in.
        account: AccountId,
        /// The new session's token, returned once.
        token: Token,
    },
    /// The identifier or the password is wrong.
    Failed,
    /// Sign-in is locked out after repeated failures: wrong passwords
    /// through this identifier, or wrong second-factor codes. No password
    /// was checked, so every password answers the same. `until` is when it
    /// may sign in again; `None` means not without an administrator.
    ///
    /// Another identifier of the account answers [`Failed`](SignIn::Failed)
    /// to a lock-out its own failures did not reach. A ban, a suspension,
    /// or a lock-out set with `set_standing` answers `Failed` to every
    /// password, the right one too: the application tells such a person by
    /// other means. A passkey sign-in, which proves the passkey, answers
    /// `LockedOut` for them.
    LockedOut {
        /// When the account may sign in again, if ever.
        until: Option<SystemTime>,
    },
    /// The password matched and the account has a second factor on: no
    /// session yet. Ask for a code and complete the sign-in with
    /// `verify_totp` (feature `mfa`) within five minutes.
    NeedsSecondFactor {
        /// Carries the half-done sign-in to `verify_totp`: a single-use
        /// token, not a session.
        challenge: Token,
    },
}

/// The outcome of [`verify_password`](crate::Auth::verify_password): a
/// sign-in without a new session.
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PasswordCheck {
    /// The password matched and the account may sign in.
    Verified(AccountId),
    /// The identifier or the password is wrong.
    Failed,
    /// As [`SignIn::LockedOut`].
    LockedOut {
        /// When the account may sign in again, if ever.
        until: Option<SystemTime>,
    },
    /// The password matched and the account has a second factor on: do not
    /// treat it as signed in until a code checks (`check_totp`, feature
    /// `mfa`).
    NeedsSecondFactor {
        /// The account whose password matched.
        account: AccountId,
    },
}

/// What [`verify_password_marked`](crate::Auth::verify_password_marked)
/// checked: the account, and marks of its credential and of its sessions'
/// epoch as they were read for the check. Pass it to
/// [`AuthTx::issue_session_marked`](crate::AuthTx::issue_session_marked),
/// which issues a session only while both still stand: a password changed,
/// or the account signed out everywhere, since the check gets none.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct PasswordMark {
    pub(crate) account: AccountId,
    pub(crate) epoch: u32,
    pub(crate) credential: [u8; 16],
}

impl PasswordMark {
    /// The account whose password matched.
    pub fn account(&self) -> AccountId {
        self.account
    }
}

impl fmt::Debug for PasswordMark {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PasswordMark")
            .field("account", &self.account)
            .finish_non_exhaustive()
    }
}

/// Whether an account may sign in.
///
/// A lock-out or suspension whose `until` has passed reads as `Active`.
/// Setting a standing that takes access away (`LockedOut`, `Suspended`,
/// `Banned`) ends every session of the account in the same commit.
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Standing {
    /// May sign in.
    Active,
    /// May sign in; the application has not verified the account yet.
    PendingVerification,
    /// Locked after repeated failed sign-ins, until a time.
    LockedOut {
        /// When the lock ends.
        until: SystemTime,
    },
    /// Suspended by an administrator, until a time or until lifted.
    Suspended {
        /// When the suspension ends; `None` until lifted.
        until: Option<SystemTime>,
        /// An application-defined reason code.
        reason: u32,
    },
    /// Banned: may not sign in until an administrator sets another standing.
    Banned {
        /// An application-defined reason code.
        reason: u32,
    },
}

impl Standing {
    /// When the account may sign in again, or `None` when it may now
    /// (`Some(None)`: not without an administrator).
    pub(crate) fn blocked_until(&self, now_ms: u64) -> Option<Option<SystemTime>> {
        let passed = |t: SystemTime| ms_of(t) <= now_ms;
        match *self {
            Standing::Active | Standing::PendingVerification => None,
            Standing::LockedOut { until } if passed(until) => None,
            Standing::LockedOut { until } => Some(Some(until)),
            Standing::Suspended {
                until: Some(until), ..
            } if passed(until) => None,
            Standing::Suspended { until, .. } => Some(until),
            Standing::Banned { .. } => Some(None),
        }
    }

    /// The standing as a reader sees it at `now_ms`: a lock or suspension
    /// that has run out reads as `Active`.
    pub(crate) fn at(self, now_ms: u64) -> Standing {
        match self {
            Standing::LockedOut { .. } | Standing::Suspended { .. }
                if self.blocked_until(now_ms).is_none() =>
            {
                Standing::Active
            }
            other => other,
        }
    }
}

/// Milliseconds since the Unix epoch, 0 before it.
pub(crate) fn ms_of(t: SystemTime) -> u64 {
    t.duration_since(UNIX_EPOCH)
        .map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
}

pub(crate) use crate::core::time_of;

/// A password hashed with Argon2id by [`hash_password`](crate::Auth::hash_password).
///
/// Opaque: the hash cannot be read back, and `Debug` shows nothing of it. It
/// is wiped from memory when dropped. Hash before calling
/// [`commit`](crate::Database::commit), because hashing takes tens of
/// milliseconds by design and a commit closure may run more than once.
///
/// With split auth the hash stays in the auth process, and this value is a
/// handle to it: valid for ten minutes, and only for the database that made
/// it.
pub struct HashedPassword(pub(crate) Hashed);

/// Where a hashed password is.
pub(crate) enum Hashed {
    /// The Argon2id string, here.
    Phc(String),
    /// A hash the auth process holds.
    #[cfg(feature = "split-auth")]
    Remote(super::split::HashHandle),
}

impl HashedPassword {
    /// The Argon2id string, for the engine that stores it.
    ///
    /// # Errors
    ///
    /// [`Error::Invalid`] for a handle to a hash an auth process holds.
    pub(crate) fn phc(&self) -> Result<&str> {
        match &self.0 {
            Hashed::Phc(phc) => check_cost(phc).map(|()| phc.as_str()),
            #[cfg(feature = "split-auth")]
            Hashed::Remote(_) => Err(Error::invalid(
                "password",
                "hashed by the auth process of another database",
            )),
        }
    }
}

/// Most memory (KiB), passes, and lanes a password hash may cost to check:
/// over three times the defaults (19 MiB, 2, 1), and far below what
/// crypt-io allows (1 GiB), so a hash sent or planted with a huge cost
/// cannot make one sign-in take seconds and a gigabyte (0.8).
pub(crate) const MAX_HASH_COST: (u32, u32, u32) = (64 * 1024, 8, 4);

/// `Ok` for an Argon2id PHC string within [`MAX_HASH_COST`].
pub(crate) fn check_cost(phc: &str) -> Result<()> {
    let refused = || Error::invalid("password", "not an Argon2id hash within the cost limit");
    let mut parts = phc.split('$');
    if parts.next() != Some("") || parts.next() != Some("argon2id") {
        return Err(refused());
    }
    let params = match parts.next() {
        Some(version) if version.starts_with("v=") => parts.next(),
        other => other,
    }
    .ok_or_else(refused)?;
    let (mut m, mut t, mut p) = (None, None, None);
    for pair in params.split(',') {
        let (key, value) = pair.split_once('=').ok_or_else(refused)?;
        let value: u32 = value.parse().map_err(|_| refused())?;
        let slot = match key {
            "m" => &mut m,
            "t" => &mut t,
            "p" => &mut p,
            _ => continue,
        };
        *slot = Some(value);
    }
    let (max_m, max_t, max_p) = MAX_HASH_COST;
    match (m, t, p) {
        (Some(m), Some(t), Some(p)) if m <= max_m && t <= max_t && p <= max_p => Ok(()),
        _ => Err(refused()),
    }
}

impl fmt::Debug for HashedPassword {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("HashedPassword(..)")
    }
}

impl Drop for HashedPassword {
    fn drop(&mut self) {
        match &mut self.0 {
            Hashed::Phc(phc) => {
                let mut bytes = std::mem::take(phc).into_bytes();
                crypt_io::wipe_vec(&mut bytes);
            }
            // Its handle tells the auth process to forget the hash.
            #[cfg(feature = "split-auth")]
            Hashed::Remote(_) => {}
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_session_spec_new_too_long_is_invalid() {
        assert!(SessionSpec::new(MAX_TTL + Duration::from_secs(1)).is_err());
        assert!(SessionSpec::new(MAX_TTL).is_ok());
    }

    #[test]
    fn test_validation_session_only_when_valid() {
        let session = Session {
            id: SessionId::NONE,
            account: AccountId::from_bytes([1; 16]),
            created_ms: 1,
            expires_ms: 2,
            epoch: 0,
            idle_ms: 0,
            recheck_ms: 0,
            payload: Payload::EMPTY,
            bound: None,
        };
        assert_eq!(Validation::Valid(session).session(), Some(session));
        assert_eq!(Validation::Unknown.session(), None);
        assert_eq!(session.expires_at(), UNIX_EPOCH + Duration::from_millis(2));
    }

    /// Before 0.8 a hash of any cost crypt-io allows (1 GiB, 64 passes)
    /// was stored and checked at every sign-in.
    #[test]
    fn test_a_hash_over_the_cost_limit_is_refused() {
        let phc = |params: &str| {
            HashedPassword(Hashed::Phc(format!(
                "$argon2id$v=19${params}$c2FsdHNhbHQ$aGFzaGhhc2hoYXNo"
            )))
        };
        assert!(phc("m=19456,t=2,p=1").phc().is_ok());
        assert!(phc("m=65536,t=8,p=4").phc().is_ok());
        for over in [
            "m=1048576,t=2,p=1",
            "m=19456,t=64,p=1",
            "m=19456,t=2,p=16",
            "m=19456,t=2",
        ] {
            assert!(phc(over).phc().is_err(), "{over}");
        }
        let other = HashedPassword(Hashed::Phc(
            "$argon2i$v=19$m=8,t=1,p=1$c2FsdA$aGFzaA".to_owned(),
        ));
        assert!(other.phc().is_err());
        let made = crypt_io::kdf::argon2_hash(b"a password").unwrap();
        assert!(
            HashedPassword(Hashed::Phc(made)).phc().is_ok(),
            "crypt-io's defaults pass"
        );
    }

    #[test]
    fn test_hashed_password_debug_hides_hash() {
        let h = HashedPassword(Hashed::Phc("$argon2id$secret".to_owned()));
        assert_eq!(format!("{h:?}"), "HashedPassword(..)");
    }
}
