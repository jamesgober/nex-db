//! The channel's framing and the encoding of what crosses it.
//!
//! A request is `len u32 | id u64 | op u16 | payload` and a response
//! `len u32 | id u64 | status u8 | payload`, little-endian, where `len`
//! counts the bytes after itself. Id 0 marks a message that gets no
//! response. Payloads are built with the crate's [`Writer`] and read with
//! its [`Reader`], so every length is checked against the bytes there are.
//! A frame longer than [`MAX_FRAME`] is a framing error.

use std::{
    io::{self, Read},
    sync::{Mutex, PoisonError},
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use crypt_io::Zeroizing;

use super::super::{
    AccountView, Checked, Standing, decode_standing, encode_standing,
    keys::{ApiKey, ApiKeyCheck, ApiKeyId, ApiKeyInfo},
    recovery::RecoveryCodes,
    roles::{Role, RoleId},
    token::Token,
    types::{
        PasswordMark, Purpose, RevokeReason, Session, SessionId, SessionInfo, SessionSpec,
        Validation,
    },
};
use crate::{
    core::codec::{Reader, Writer},
    error::{Error, Result},
    feed::Change,
    ids::AccountId,
};

/// Longest frame: a log record (16 MiB) and room for its header.
pub(crate) const MAX_FRAME: usize = 16 * 1024 * 1024 + 4096;

/// Response status: the payload is the result.
pub(crate) const OK: u8 = 0;
/// Response status: the payload is an error.
pub(crate) const ERR: u8 = 1;

/// Bytes of a request header after the length: id and op.
pub(crate) const REQUEST_HEAD: usize = 10;
/// Bytes of a response header after the length: id and status.
pub(crate) const RESPONSE_HEAD: usize = 9;

/// What a reply's reader reports when it is malformed.
pub(crate) const REPLY: &str = "a message from the auth process";

/// The read buffer's size: most frames, many at once.
const READ_BUFFER: usize = 64 * 1024;
/// The least room a read is given. A `BufReader` (standard input's, when
/// its handle cannot be copied) passes a read this large straight through,
/// so no frame bytes are left in a buffer this reader cannot wipe.
const MIN_READ: usize = 16 * 1024;
/// What a frame buffer starts with: every request and every reply that
/// carries a secret fits, so none is copied by growing.
pub(crate) const FRAME_BUFFER: usize = 4096;

/// Reads frames off a pipe into one buffer it reuses, and wipes each
/// frame's bytes once it has been handled: a password, token, or secret
/// stays in this buffer only while its frame is handled. A frame longer
/// than the buffer grows it as its bytes arrive (never on the strength of
/// its length alone), and the buffer goes back to its size afterwards.
pub(crate) struct FrameReader<R: Read> {
    input: R,
    buf: Vec<u8>,
    /// The unhandled bytes are `buf[start..end]`; every other byte is zero.
    start: usize,
    end: usize,
}

impl<R: Read> FrameReader<R> {
    pub(crate) fn new(input: R) -> Self {
        FrameReader {
            input,
            buf: vec![0; READ_BUFFER],
            start: 0,
            end: 0,
        }
    }

    /// Hand the next frame (the bytes after its length) to `f`, then wipe
    /// it. `Ok(None)` when the stream ends before a frame starts.
    pub(crate) fn next<T>(
        &mut self,
        head: usize,
        f: impl FnOnce(&[u8]) -> T,
    ) -> io::Result<Option<T>> {
        if !self.fill(4)? {
            return if self.start == self.end {
                Ok(None)
            } else {
                Err(io::ErrorKind::UnexpectedEof.into())
            };
        }
        let mut len = [0u8; 4];
        len.copy_from_slice(&self.buf[self.start..self.start + 4]);
        let len = u32::from_le_bytes(len) as usize;
        if len < head || len > MAX_FRAME {
            return Err(io::Error::new(io::ErrorKind::InvalidData, "frame length"));
        }
        if !self.fill(4 + len)? {
            return Err(io::ErrorKind::UnexpectedEof.into());
        }
        let at = self.start + 4;
        let out = f(&self.buf[at..at + len]);
        crypt_io::wipe(&mut self.buf[self.start..at + len]);
        self.start = at + len;
        if self.start == self.end {
            self.start = 0;
            self.end = 0;
            if self.buf.len() > READ_BUFFER {
                // Every byte is zero: back to the usual size.
                self.buf = vec![0; READ_BUFFER];
            }
        }
        Ok(Some(out))
    }

    /// Read until `n` bytes from `start` are here. `false` when the stream
    /// ends first.
    fn fill(&mut self, n: usize) -> io::Result<bool> {
        while self.end - self.start < n {
            self.room();
            match self.input.read(&mut self.buf[self.end..]) {
                Ok(0) => return Ok(false),
                Ok(k) => self.end += k,
                Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
                Err(e) => return Err(e),
            }
        }
        Ok(true)
    }

    /// Make room to read: the unhandled bytes move to the front when the
    /// space after them is short, and the buffer doubles when that is not
    /// enough. Moved-from and dropped bytes are wiped.
    fn room(&mut self) {
        if self.buf.len() - self.end >= MIN_READ {
            return;
        }
        if self.start > 0 {
            let held = self.end - self.start;
            self.buf.copy_within(self.start..self.end, 0);
            // The old bytes the move did not overwrite.
            crypt_io::wipe(&mut self.buf[held.max(self.start)..self.end]);
            self.start = 0;
            self.end = held;
            if self.buf.len() - self.end >= MIN_READ {
                return;
            }
        }
        let size = (self.buf.len() * 2).max(self.end + MIN_READ);
        let mut grown = vec![0; size];
        grown[..self.end].copy_from_slice(&self.buf[..self.end]);
        crypt_io::wipe(&mut self.buf[..self.end]);
        self.buf = grown;
    }
}

impl<R: Read> Drop for FrameReader<R> {
    fn drop(&mut self) {
        crypt_io::wipe(&mut self.buf[self.start..self.end]);
    }
}

/// Write a frame into `out` (emptied first): `len`, then `head` (id and op,
/// or id and status), then what `f` writes. `out` is a buffer the caller
/// reuses and wipes with [`wipe_frame`] once the frame is sent.
pub(crate) fn frame_into(
    out: &mut Vec<u8>,
    head: impl FnOnce(&mut Writer<'_>),
    f: impl FnOnce(&mut Writer<'_>) -> Result<()>,
) -> Result<()> {
    wipe_frame(out);
    if out.capacity() < FRAME_BUFFER {
        out.reserve_exact(FRAME_BUFFER);
    }
    let mut w = Writer::new(out);
    w.u32(0);
    head(&mut w);
    f(&mut w)?;
    let len = out.len() - 4;
    if len > MAX_FRAME {
        return Err(Error::invalid("commit", "larger than 16 MiB"));
    }
    let len = u32::try_from(len).map_err(|_| Error::invalid("commit", "larger than 16 MiB"))?;
    out[..4].copy_from_slice(&len.to_le_bytes());
    Ok(())
}

/// Wipe a frame buffer's bytes and empty it, keeping its allocation (one
/// that grew past [`READ_BUFFER`] is let go, after the wipe).
pub(crate) fn wipe_frame(out: &mut Vec<u8>) {
    crypt_io::wipe(out);
    out.clear();
    if out.capacity() > READ_BUFFER {
        *out = Vec::new();
    }
}

// Strings and bytes: a u32 length, so no input is cut short by the wire.

pub(crate) fn put_str(w: &mut Writer<'_>, s: &str) -> Result<()> {
    w.bytes32(s.as_bytes())
}

pub(crate) fn get_str<'a>(r: &mut Reader<'a>) -> Result<&'a str> {
    std::str::from_utf8(r.bytes32()?).map_err(|_| Error::corrupt(REPLY, 0))
}

pub(crate) fn put_bool(w: &mut Writer<'_>, b: bool) {
    w.u8(u8::from(b));
}

pub(crate) fn get_bool(r: &mut Reader<'_>) -> Result<bool> {
    match r.u8()? {
        0 => Ok(false),
        1 => Ok(true),
        _ => Err(Error::corrupt(REPLY, 0)),
    }
}

pub(crate) fn put_account(w: &mut Writer<'_>, account: AccountId) {
    w.bytes(account.as_bytes());
}

pub(crate) fn get_account(r: &mut Reader<'_>) -> Result<AccountId> {
    Ok(AccountId::from_bytes(r.fixed()?))
}

pub(crate) fn put_opt_account(w: &mut Writer<'_>, account: Option<AccountId>) {
    match account {
        Some(account) => {
            w.u8(1);
            put_account(w, account);
        }
        None => w.u8(0),
    }
}

pub(crate) fn get_opt_account(r: &mut Reader<'_>) -> Result<Option<AccountId>> {
    Ok(if get_bool(r)? {
        Some(get_account(r)?)
    } else {
        None
    })
}

pub(crate) fn put_token(w: &mut Writer<'_>, token: &Token) -> Result<()> {
    w.str16(token.as_str())
}

/// A password mark, as an application sends it back.
pub(crate) fn put_mark(w: &mut Writer<'_>, mark: &PasswordMark) {
    put_account(w, mark.account);
    w.u32(mark.epoch);
    w.bytes(&mark.credential);
}

pub(crate) fn get_mark(r: &mut Reader<'_>) -> Result<PasswordMark> {
    Ok(PasswordMark {
        account: get_account(r)?,
        epoch: r.u32()?,
        credential: r.fixed()?,
    })
}

/// A token, or none.
pub(crate) fn put_opt_token(w: &mut Writer<'_>, token: Option<&Token>) -> Result<()> {
    match token {
        Some(token) => {
            w.u8(1);
            put_token(w, token)
        }
        None => {
            w.u8(0);
            Ok(())
        }
    }
}

pub(crate) fn get_opt_token(r: &mut Reader<'_>) -> Result<Option<Token>> {
    if get_bool(r)? {
        get_token(r).map(Some)
    } else {
        Ok(None)
    }
}

pub(crate) fn get_token(r: &mut Reader<'_>) -> Result<Token> {
    Token::from_text(r.str16()?.to_owned()).ok_or_else(|| Error::corrupt(REPLY, 0))
}

pub(crate) fn put_duration(w: &mut Writer<'_>, d: Duration) {
    w.u64(d.as_secs());
    w.u32(d.subsec_nanos());
}

pub(crate) fn get_duration(r: &mut Reader<'_>) -> Result<Duration> {
    let secs = r.u64()?;
    let nanos = r.u32()?;
    if nanos >= 1_000_000_000 {
        return Err(Error::corrupt(REPLY, 0));
    }
    Ok(Duration::new(secs, nanos))
}

fn put_opt_duration(w: &mut Writer<'_>, d: Option<Duration>) {
    match d {
        Some(d) => {
            w.u8(1);
            put_duration(w, d);
        }
        None => w.u8(0),
    }
}

fn get_opt_duration(r: &mut Reader<'_>) -> Result<Option<Duration>> {
    Ok(if get_bool(r)? {
        Some(get_duration(r)?)
    } else {
        None
    })
}

/// A time, before or after the Unix epoch, to the nanosecond.
pub(crate) fn put_time(w: &mut Writer<'_>, t: SystemTime) {
    match t.duration_since(UNIX_EPOCH) {
        Ok(d) => {
            w.u8(1);
            put_duration(w, d);
        }
        Err(e) => {
            w.u8(2);
            put_duration(w, e.duration());
        }
    }
}

#[cfg(any(fuzzing, test))]
pub(crate) fn get_time(r: &mut Reader<'_>) -> Result<SystemTime> {
    let tag = r.u8()?;
    let d = get_duration(r)?;
    let t = match tag {
        1 => UNIX_EPOCH.checked_add(d),
        2 => UNIX_EPOCH.checked_sub(d),
        _ => None,
    };
    t.ok_or_else(|| Error::corrupt(REPLY, 0))
}

pub(crate) fn put_opt_time(w: &mut Writer<'_>, t: Option<SystemTime>) {
    match t {
        Some(t) => put_time(w, t),
        None => w.u8(0),
    }
}

pub(crate) fn get_opt_time(r: &mut Reader<'_>) -> Result<Option<SystemTime>> {
    // A tag of 0 is no time; others are read by `get_time`.
    let peek = r.u8()?;
    if peek == 0 {
        return Ok(None);
    }
    let d = get_duration(r)?;
    let t = match peek {
        1 => UNIX_EPOCH.checked_add(d),
        2 => UNIX_EPOCH.checked_sub(d),
        _ => None,
    };
    t.map(Some).ok_or_else(|| Error::corrupt(REPLY, 0))
}

pub(crate) fn put_spec(w: &mut Writer<'_>, spec: &SessionSpec) -> Result<()> {
    let (idle, recheck, per_account) = spec.limits();
    put_duration(w, spec.ttl());
    put_opt_duration(w, idle);
    put_opt_duration(w, recheck);
    w.u32(per_account);
    w.bytes16(spec.payload_bytes())?;
    #[cfg(feature = "device")]
    put_bound(w, spec.bound());
    Ok(())
}

pub(crate) fn get_spec(r: &mut Reader<'_>) -> Result<SessionSpec> {
    let ttl = get_duration(r)?;
    let idle = get_opt_duration(r)?;
    let recheck = get_opt_duration(r)?;
    let per_account = r.u32()?;
    let spec = SessionSpec::from_parts(ttl, idle, recheck, per_account, r.bytes16()?)?;
    #[cfg(feature = "device")]
    let spec = spec.with_bound(get_bound(r)?)?;
    Ok(spec)
}

/// A session's binding: `0`, or `1`, device [16], every_ms u64.
#[cfg(feature = "device")]
fn put_bound(w: &mut Writer<'_>, bound: Option<super::super::types::Bound>) {
    match bound {
        Some(bound) => {
            w.u8(1);
            w.bytes(&bound.device);
            w.u64(bound.every_ms);
        }
        None => w.u8(0),
    }
}

#[cfg(feature = "device")]
fn get_bound(r: &mut Reader<'_>) -> Result<Option<super::super::types::Bound>> {
    Ok(match r.u8()? {
        0 => None,
        1 => Some(super::super::types::Bound {
            device: r.fixed()?,
            every_ms: r.u64()?,
        }),
        _ => return Err(Error::corrupt(REPLY, 0)),
    })
}

pub(crate) fn put_purpose(w: &mut Writer<'_>, purpose: Purpose) {
    let (kind, code) = match purpose {
        Purpose::VerifyEmail => (1, 0),
        Purpose::ResetPassword => (2, 0),
        Purpose::SignInLink => (3, 0),
        Purpose::Preview => (4, 0),
        Purpose::Custom(code) => (5, code),
    };
    w.u8(kind);
    w.u16(code);
}

pub(crate) fn get_purpose(r: &mut Reader<'_>) -> Result<Purpose> {
    let kind = r.u8()?;
    let code = r.u16()?;
    Ok(match kind {
        1 => Purpose::VerifyEmail,
        2 => Purpose::ResetPassword,
        3 => Purpose::SignInLink,
        4 => Purpose::Preview,
        5 => Purpose::Custom(code),
        _ => return Err(Error::corrupt(REPLY, 0)),
    })
}

pub(crate) fn put_standing(w: &mut Writer<'_>, standing: Standing) {
    let (code, until, reason) = encode_standing(standing);
    w.u8(code);
    w.u64(until);
    w.u32(reason);
}

pub(crate) fn get_standing(r: &mut Reader<'_>) -> Result<Standing> {
    let code = r.u8()?;
    let until = r.u64()?;
    let reason = r.u32()?;
    decode_standing(code, until, reason).map_err(|_| Error::corrupt(REPLY, 0))
}

pub(crate) fn put_roles(w: &mut Writer<'_>, roles: &[RoleId]) -> Result<()> {
    w.u32(u32::try_from(roles.len()).map_err(|_| Error::invalid("roles", "too many"))?);
    for role in roles {
        w.u32(role.get());
    }
    Ok(())
}

pub(crate) fn get_roles(r: &mut Reader<'_>) -> Result<Vec<RoleId>> {
    let n = r.u32()? as usize;
    // Each id takes four bytes: a count the bytes cannot hold is refused
    // before anything is reserved.
    let mut roles = Vec::with_capacity(n.min(1024));
    for _ in 0..n {
        roles.push(RoleId::from_u32(r.u32()?));
    }
    Ok(roles)
}

pub(crate) fn put_role(w: &mut Writer<'_>, role: &Role) -> Result<()> {
    put_str(w, &role.name)?;
    w.u32(u32::try_from(role.permissions.len()).map_err(|_| Error::invalid("role", "too large"))?);
    for p in &role.permissions {
        put_str(w, p)?;
    }
    put_roles(w, &role.inherits)
}

pub(crate) fn get_role(r: &mut Reader<'_>) -> Result<Role> {
    let name = get_str(r)?.to_owned();
    let n = r.u32()? as usize;
    let mut permissions = Vec::with_capacity(n.min(64));
    for _ in 0..n {
        permissions.push(get_str(r)?.to_owned());
    }
    let inherits = get_roles(r)?;
    Ok(Role {
        name,
        permissions,
        inherits,
    })
}

pub(crate) fn put_session(w: &mut Writer<'_>, s: &Session) -> Result<()> {
    w.bytes(&s.id.0);
    put_account(w, s.account);
    w.u64(s.created_ms);
    w.u64(s.expires_ms);
    w.u32(s.epoch);
    w.u64(s.idle_ms);
    w.u64(s.recheck_ms);
    w.bytes16(s.payload.as_bytes())?;
    // A bound session is valid only with the feature; without it, none
    // crosses.
    #[cfg(feature = "device")]
    put_bound(w, s.bound);
    Ok(())
}

pub(crate) fn get_session(r: &mut Reader<'_>) -> Result<Session> {
    Ok(Session {
        id: super::super::types::SessionId(r.fixed()?),
        account: get_account(r)?,
        created_ms: r.u64()?,
        expires_ms: r.u64()?,
        epoch: r.u32()?,
        idle_ms: r.u64()?,
        recheck_ms: r.u64()?,
        payload: super::super::types::Payload::new(r.bytes16()?)
            .map_err(|_| Error::corrupt(REPLY, 0))?,
        #[cfg(feature = "device")]
        bound: get_bound(r)?,
        #[cfg(not(feature = "device"))]
        bound: None,
    })
}

fn put_reason(w: &mut Writer<'_>, reason: RevokeReason) {
    w.u8(match reason {
        RevokeReason::Revoked => 1,
        RevokeReason::Rotated => 2,
        RevokeReason::SignedOutEverywhere => 3,
        RevokeReason::Erased => 4,
        RevokeReason::Displaced => 5,
    });
}

fn get_reason(r: &mut Reader<'_>) -> Result<RevokeReason> {
    Ok(match r.u8()? {
        1 => RevokeReason::Revoked,
        2 => RevokeReason::Rotated,
        3 => RevokeReason::SignedOutEverywhere,
        4 => RevokeReason::Erased,
        5 => RevokeReason::Displaced,
        _ => return Err(Error::corrupt(REPLY, 0)),
    })
}

pub(crate) fn put_validation(w: &mut Writer<'_>, v: &Validation) -> Result<()> {
    match v {
        Validation::Valid(session) => {
            w.u8(1);
            put_session(w, session)?;
        }
        Validation::Expired => w.u8(2),
        Validation::Revoked { reason } => {
            w.u8(3);
            put_reason(w, *reason);
        }
        Validation::Unknown => w.u8(4),
        Validation::Malformed => w.u8(5),
        Validation::ProofNeeded => w.u8(7),
    }
    Ok(())
}

/// A validation reply: as [`put_validation`], with a decoy as its own code
/// so the application raises the event.
pub(crate) fn put_checked_validation(
    w: &mut Writer<'_>,
    v: &Validation,
    decoy: bool,
) -> Result<()> {
    if decoy {
        w.u8(6);
        return Ok(());
    }
    put_validation(w, v)
}

/// A validation reply and whether the token was a decoy.
pub(crate) fn get_checked_validation(r: &mut Reader<'_>) -> Result<(Validation, bool)> {
    match r.u8()? {
        6 => Ok((Validation::Unknown, true)),
        code => Ok((validation_of(code, r)?, false)),
    }
}

fn validation_of(code: u8, r: &mut Reader<'_>) -> Result<Validation> {
    Ok(match code {
        1 => Validation::Valid(get_session(r)?),
        2 => Validation::Expired,
        3 => Validation::Revoked {
            reason: get_reason(r)?,
        },
        4 => Validation::Unknown,
        5 => Validation::Malformed,
        7 => Validation::ProofNeeded,
        _ => return Err(Error::corrupt(REPLY, 0)),
    })
}

pub(crate) fn put_checked(w: &mut Writer<'_>, c: &Checked) {
    match c {
        Checked::Verified(mark) => {
            w.u8(1);
            put_account(w, mark.account);
            w.u32(mark.epoch);
            w.bytes(&mark.credential);
        }
        Checked::Wrong {
            account,
            key,
            by,
            barred,
        } => {
            w.u8(2);
            put_opt_account(w, *account);
            w.bytes(key);
            w.bytes(by);
            w.u8(u8::from(*barred));
        }
        Checked::Quiet { by } => {
            w.u8(4);
            w.bytes(by);
        }
        Checked::Blocked(until) => {
            w.u8(3);
            put_opt_time(w, *until);
        }
    }
}

pub(crate) fn get_checked(r: &mut Reader<'_>) -> Result<Checked> {
    Ok(match r.u8()? {
        1 => Checked::Verified(PasswordMark {
            account: get_account(r)?,
            epoch: r.u32()?,
            credential: r.fixed()?,
        }),
        2 => Checked::Wrong {
            account: get_opt_account(r)?,
            key: r.fixed()?,
            by: r.fixed()?,
            barred: match r.u8()? {
                0 => false,
                1 => true,
                _ => return Err(Error::corrupt(REPLY, 0)),
            },
        },
        4 => Checked::Quiet { by: r.fixed()? },
        3 => Checked::Blocked(get_opt_time(r)?),
        _ => return Err(Error::corrupt(REPLY, 0)),
    })
}

pub(crate) fn put_view(w: &mut Writer<'_>, view: Option<&AccountView>) -> Result<()> {
    match view {
        Some(view) => {
            w.u8(1);
            w.u64(view.created_ms);
            put_standing(w, view.standing);
            put_roles(w, &view.roles)?;
        }
        None => w.u8(0),
    }
    Ok(())
}

pub(crate) fn get_view(r: &mut Reader<'_>) -> Result<Option<AccountView>> {
    if !get_bool(r)? {
        return Ok(None);
    }
    Ok(Some(AccountView {
        created_ms: r.u64()?,
        standing: get_standing(r)?,
        roles: get_roles(r)?,
    }))
}

pub(crate) fn put_session_infos(w: &mut Writer<'_>, infos: &[SessionInfo]) -> Result<()> {
    w.u32(u32::try_from(infos.len()).map_err(|_| Error::invalid("sessions", "too many"))?);
    for info in infos {
        w.bytes(&info.id.0);
        w.u64(info.created_ms);
        w.u64(info.expires_ms);
        w.u64(info.last_used_ms);
        w.u64(info.idle_ms);
    }
    Ok(())
}

pub(crate) fn get_session_infos(r: &mut Reader<'_>) -> Result<Vec<SessionInfo>> {
    let n = r.u32()? as usize;
    let mut out = Vec::with_capacity(n.min(4096));
    for _ in 0..n {
        out.push(SessionInfo {
            id: SessionId(r.fixed()?),
            created_ms: r.u64()?,
            expires_ms: r.u64()?,
            last_used_ms: r.u64()?,
            idle_ms: r.u64()?,
        });
    }
    Ok(out)
}

pub(crate) fn put_key_check(w: &mut Writer<'_>, check: &ApiKeyCheck) -> Result<()> {
    match check {
        ApiKeyCheck::Valid {
            account,
            id,
            scopes,
        } => {
            w.u8(1);
            put_account(w, *account);
            w.bytes(&id.0);
            w.u32(u32::try_from(scopes.len()).map_err(|_| Error::invalid("scopes", "too many"))?);
            for scope in scopes {
                put_str(w, scope)?;
            }
        }
        ApiKeyCheck::Expired => w.u8(2),
        ApiKeyCheck::Revoked => w.u8(3),
        ApiKeyCheck::Unknown => w.u8(4),
        ApiKeyCheck::Malformed => w.u8(5),
        ApiKeyCheck::Blocked => w.u8(6),
    }
    Ok(())
}

pub(crate) fn get_key_check(r: &mut Reader<'_>) -> Result<ApiKeyCheck> {
    Ok(match r.u8()? {
        1 => {
            let account = get_account(r)?;
            let id = ApiKeyId(r.fixed()?);
            let n = r.u32()? as usize;
            let mut scopes = Vec::with_capacity(n.min(32));
            for _ in 0..n {
                scopes.push(get_str(r)?.to_owned());
            }
            ApiKeyCheck::Valid {
                account,
                id,
                scopes,
            }
        }
        2 => ApiKeyCheck::Expired,
        3 => ApiKeyCheck::Revoked,
        4 => ApiKeyCheck::Unknown,
        5 => ApiKeyCheck::Malformed,
        6 => ApiKeyCheck::Blocked,
        _ => return Err(Error::corrupt(REPLY, 0)),
    })
}

pub(crate) fn put_key_infos(w: &mut Writer<'_>, infos: &[ApiKeyInfo]) -> Result<()> {
    w.u32(u32::try_from(infos.len()).map_err(|_| Error::invalid("api keys", "too many"))?);
    for info in infos {
        w.bytes(&info.id.0);
        w.u64(info.created_ms);
        w.u64(info.expires_ms);
        w.u64(info.revoked_ms);
        w.u32(u32::try_from(info.scopes.len()).map_err(|_| Error::invalid("scopes", "too many"))?);
        for scope in &info.scopes {
            put_str(w, scope)?;
        }
    }
    Ok(())
}

pub(crate) fn get_key_infos(r: &mut Reader<'_>) -> Result<Vec<ApiKeyInfo>> {
    let n = r.u32()? as usize;
    let mut out = Vec::with_capacity(n.min(256));
    for _ in 0..n {
        let id = ApiKeyId(r.fixed()?);
        let created_ms = r.u64()?;
        let expires_ms = r.u64()?;
        let revoked_ms = r.u64()?;
        let count = r.u32()? as usize;
        let mut scopes = Vec::with_capacity(count.min(32));
        for _ in 0..count {
            scopes.push(get_str(r)?.to_owned());
        }
        out.push(ApiKeyInfo {
            id,
            created_ms,
            expires_ms,
            revoked_ms,
            scopes,
        });
    }
    Ok(out)
}

pub(crate) fn put_api_key(w: &mut Writer<'_>, key: &ApiKey) -> Result<()> {
    w.bytes(&key.id.0);
    put_token(w, &key.token)
}

pub(crate) fn get_api_key(r: &mut Reader<'_>) -> Result<ApiKey> {
    Ok(ApiKey {
        id: ApiKeyId(r.fixed()?),
        token: get_token(r)?,
    })
}

pub(crate) fn put_codes(w: &mut Writer<'_>, codes: &RecoveryCodes) -> Result<()> {
    w.u32(u32::try_from(codes.codes.len()).map_err(|_| Error::invalid("codes", "too many"))?);
    for code in &codes.codes {
        w.str16(code)?;
    }
    Ok(())
}

pub(crate) fn get_codes(r: &mut Reader<'_>) -> Result<RecoveryCodes> {
    let n = r.u32()? as usize;
    let mut codes = Vec::with_capacity(n.min(16));
    for _ in 0..n {
        codes.push(Zeroizing::new(r.str16()?.to_owned()));
    }
    Ok(RecoveryCodes { codes })
}

pub(crate) fn put_change(w: &mut Writer<'_>, change: &Change) -> Result<()> {
    match change {
        Change::AccountCreated { account } => {
            w.u8(1);
            put_account(w, *account);
        }
        Change::SessionRevoked { account } => {
            w.u8(2);
            put_opt_account(w, *account);
        }
        Change::StandingChanged { account } => {
            w.u8(3);
            put_account(w, *account);
        }
        Change::AccountChanged { account } => {
            w.u8(4);
            put_account(w, *account);
        }
        Change::AccountErased { account } => {
            w.u8(5);
            put_account(w, *account);
        }
        _ => return Err(Error::invalid("change", "not one the auth engine makes")),
    }
    Ok(())
}

pub(crate) fn get_change(r: &mut Reader<'_>) -> Result<Change> {
    Ok(match r.u8()? {
        1 => Change::AccountCreated {
            account: get_account(r)?,
        },
        2 => Change::SessionRevoked {
            account: get_opt_account(r)?,
        },
        3 => Change::StandingChanged {
            account: get_account(r)?,
        },
        4 => Change::AccountChanged {
            account: get_account(r)?,
        },
        5 => Change::AccountErased {
            account: get_account(r)?,
        },
        _ => return Err(Error::corrupt(REPLY, 0)),
    })
}

#[cfg(feature = "totp")]
pub(crate) mod totp {
    //! The TOTP values.

    use crypt_io::Zeroizing;

    use super::{
        Reader, Result, Token, Writer, get_account, get_bool, get_token, put_account, put_token,
    };
    use crate::auth::totp::{SECRET_LEN, TotpEnrollment};

    pub(crate) fn put_enrollment(w: &mut Writer<'_>, e: &TotpEnrollment) {
        w.bytes(&e.secret[..]);
    }

    pub(crate) fn get_enrollment(r: &mut Reader<'_>) -> Result<TotpEnrollment> {
        let mut secret = Zeroizing::new([0u8; SECRET_LEN]);
        secret.copy_from_slice(r.take(SECRET_LEN)?);
        Ok(TotpEnrollment { secret })
    }

    pub(crate) fn put_second(
        w: &mut Writer<'_>,
        outcome: &Option<(crate::ids::AccountId, Option<Token>)>,
    ) -> Result<()> {
        match outcome {
            None => w.u8(0),
            Some((account, token)) => {
                w.u8(1);
                put_account(w, *account);
                match token {
                    Some(token) => {
                        w.u8(1);
                        put_token(w, token)?;
                    }
                    None => w.u8(0),
                }
            }
        }
        Ok(())
    }

    pub(crate) fn get_second(
        r: &mut Reader<'_>,
    ) -> Result<Option<(crate::ids::AccountId, Option<Token>)>> {
        if !get_bool(r)? {
            return Ok(None);
        }
        let account = get_account(r)?;
        let token = if get_bool(r)? {
            Some(get_token(r)?)
        } else {
            None
        };
        Ok(Some((account, token)))
    }
}

#[cfg(feature = "device")]
pub(crate) mod device {
    //! The device values.

    use crypt_io::Zeroizing;

    use super::{Error, Reader, Result, Validation, Writer, put_validation, validation_of};
    use crate::{
        auth::device::{DeviceAlgorithm, DeviceChallenge, DeviceId, DeviceInfo, DeviceKey},
        observe::SecurityEvent,
    };

    pub(crate) fn put_key(w: &mut Writer<'_>, key: &DeviceKey) -> Result<()> {
        w.u8(key.code());
        w.bytes16(&key.bytes)
    }

    /// A key, checked as the constructors check it.
    pub(crate) fn get_key(r: &mut Reader<'_>) -> Result<DeviceKey> {
        let code = r.u8()?;
        DeviceKey::from_parts(code, r.bytes16()?)
    }

    pub(crate) fn put_infos(w: &mut Writer<'_>, infos: &[DeviceInfo]) -> Result<()> {
        w.u32(u32::try_from(infos.len()).map_err(|_| Error::invalid("devices", "too many"))?);
        for info in infos {
            w.bytes(&info.id.0);
            w.u64(info.created_ms);
            w.u8(match info.algorithm {
                DeviceAlgorithm::P256 => 1,
                DeviceAlgorithm::Ed25519 => 2,
            });
        }
        Ok(())
    }

    pub(crate) fn get_infos(r: &mut Reader<'_>) -> Result<Vec<DeviceInfo>> {
        let n = r.u32()? as usize;
        let mut out = Vec::with_capacity(n.min(64));
        for _ in 0..n {
            out.push(DeviceInfo {
                id: DeviceId(r.fixed()?),
                created_ms: r.u64()?,
                algorithm: match r.u8()? {
                    1 => DeviceAlgorithm::P256,
                    2 => DeviceAlgorithm::Ed25519,
                    _ => return Err(Error::corrupt(super::REPLY, 0)),
                },
            });
        }
        Ok(out)
    }

    /// A challenge reply: `0` none, `1` and the 32 bytes, `2` a decoy.
    pub(crate) fn put_challenge(
        w: &mut Writer<'_>,
        challenge: Option<&DeviceChallenge>,
        decoy: bool,
    ) {
        match challenge {
            _ if decoy => w.u8(2),
            Some(challenge) => {
                w.u8(1);
                w.bytes(&challenge.bytes[..]);
            }
            None => w.u8(0),
        }
    }

    pub(crate) fn get_challenge(r: &mut Reader<'_>) -> Result<(Option<DeviceChallenge>, bool)> {
        Ok(match r.u8()? {
            0 => (None, false),
            1 => {
                let mut bytes = Zeroizing::new([0u8; 32]);
                bytes.copy_from_slice(r.take(32)?);
                (Some(DeviceChallenge { bytes }), false)
            }
            2 => (None, true),
            _ => return Err(Error::corrupt(super::REPLY, 0)),
        })
    }

    /// A proof reply: the event to raise (`0` none, `1` a decoy, `2` a
    /// failed proof), then the validation. The application raises the
    /// event: the auth process has no observer.
    pub(crate) fn put_proof(
        w: &mut Writer<'_>,
        validation: &Validation,
        event: Option<SecurityEvent>,
    ) -> Result<()> {
        w.u8(match event {
            None => 0,
            Some(SecurityEvent::DecoyPresented) => 1,
            Some(_) => 2,
        });
        put_validation(w, validation)
    }

    pub(crate) fn get_proof(r: &mut Reader<'_>) -> Result<(Validation, Option<SecurityEvent>)> {
        let event = match r.u8()? {
            0 => None,
            1 => Some(SecurityEvent::DecoyPresented),
            2 => Some(SecurityEvent::DeviceProofFailed),
            _ => return Err(Error::corrupt(super::REPLY, 0)),
        };
        let code = r.u8()?;
        Ok((validation_of(code, r)?, event))
    }
}

#[cfg(feature = "passkey")]
pub(crate) mod passkey {
    //! The passkey values.

    use crypt_io::Zeroizing;

    use super::{
        Error, Reader, Result, Writer, get_account, get_bool, get_opt_time, get_str, get_token,
        put_account, put_opt_time, put_str, put_token,
    };
    use crate::auth::{
        PasskeyOutcome,
        passkey::{PasskeyChallenge, PasskeyId, PasskeyInfo, RelyingParty},
    };

    pub(crate) fn put_rp(w: &mut Writer<'_>, rp: &RelyingParty) -> Result<()> {
        put_str(w, &rp.id)?;
        w.u32(u32::try_from(rp.origins.len()).map_err(|_| Error::invalid("origins", "too many"))?);
        for origin in &rp.origins {
            put_str(w, origin)?;
        }
        w.u8(u8::from(rp.user_verification));
        Ok(())
    }

    pub(crate) fn get_rp(r: &mut Reader<'_>) -> Result<RelyingParty> {
        let id = get_str(r)?.to_owned();
        let n = r.u32()? as usize;
        let mut origins = Vec::with_capacity(n.min(16));
        for _ in 0..n {
            origins.push(get_str(r)?.to_owned());
        }
        Ok(RelyingParty {
            id,
            origins,
            user_verification: get_bool(r)?,
        })
    }

    pub(crate) fn put_challenge(w: &mut Writer<'_>, c: &PasskeyChallenge) {
        w.bytes(&c.bytes[..]);
    }

    pub(crate) fn get_challenge(r: &mut Reader<'_>) -> Result<PasskeyChallenge> {
        let mut bytes = Zeroizing::new([0u8; 32]);
        bytes.copy_from_slice(r.take(32)?);
        Ok(PasskeyChallenge { bytes })
    }

    pub(crate) fn put_passkey_infos(w: &mut Writer<'_>, infos: &[PasskeyInfo]) -> Result<()> {
        w.u32(u32::try_from(infos.len()).map_err(|_| Error::invalid("passkeys", "too many"))?);
        for info in infos {
            w.bytes(&info.id.0);
            w.u64(info.created_ms);
            w.u64(info.last_used_ms);
        }
        Ok(())
    }

    pub(crate) fn get_passkey_infos(r: &mut Reader<'_>) -> Result<Vec<PasskeyInfo>> {
        let n = r.u32()? as usize;
        let mut out = Vec::with_capacity(n.min(256));
        for _ in 0..n {
            out.push(PasskeyInfo {
                id: PasskeyId(r.fixed()?),
                created_ms: r.u64()?,
                last_used_ms: r.u64()?,
            });
        }
        Ok(out)
    }

    pub(crate) fn put_outcome(w: &mut Writer<'_>, outcome: &Option<PasskeyOutcome>) -> Result<()> {
        match outcome {
            None => w.u8(0),
            Some(Ok((account, token))) => {
                w.u8(1);
                put_account(w, *account);
                put_token(w, token)?;
            }
            Some(Err(until)) => {
                w.u8(2);
                put_opt_time(w, *until);
            }
        }
        Ok(())
    }

    pub(crate) fn get_outcome(r: &mut Reader<'_>) -> Result<Option<PasskeyOutcome>> {
        Ok(match r.u8()? {
            0 => None,
            1 => Some(Ok((get_account(r)?, get_token(r)?))),
            2 => Some(Err(get_opt_time(r)?)),
            _ => return Err(Error::corrupt(super::REPLY, 0)),
        })
    }
}

// Errors cross as their variant and fields. A variant's text fields are
// `&'static str`; received ones are kept in a bounded table, so a process
// that sends ever new text cannot grow this one's memory.

/// Most distinct texts kept from received errors.
const MAX_INTERNED: usize = 512;
/// Longest text kept from a received error, in bytes.
const MAX_TEXT: usize = 200;
/// The text used past those bounds.
const FALLBACK: &str = "a value the auth process named";
/// Longest message of a received storage error's source, in bytes.
const MAX_SOURCE: usize = 512;

static INTERNED: Mutex<Vec<&'static str>> = Mutex::new(Vec::new());

/// `text` as a `&'static str`: one kept before, or a new one while there is
/// room, or [`FALLBACK`].
fn intern(text: &str) -> &'static str {
    intern_in(&INTERNED, text)
}

/// [`intern`] with the table `table`.
fn intern_in(table: &Mutex<Vec<&'static str>>, text: &str) -> &'static str {
    if text.len() > MAX_TEXT {
        return FALLBACK;
    }
    let mut kept = table.lock().unwrap_or_else(PoisonError::into_inner);
    if let Some(found) = kept.iter().find(|k| **k == text) {
        return found;
    }
    if kept.len() >= MAX_INTERNED {
        return FALLBACK;
    }
    let leaked: &'static str = Box::leak(text.to_owned().into_boxed_str());
    kept.push(leaked);
    leaked
}

/// `text` cut to at most `max` bytes, at a character boundary.
fn cut(text: &str, max: usize) -> &str {
    if text.len() <= max {
        return text;
    }
    let mut end = max;
    while !text.is_char_boundary(end) {
        end -= 1;
    }
    &text[..end]
}

fn put_text(w: &mut Writer<'_>, text: &str) {
    // A cut text always fits a u16 length.
    let text = cut(text, MAX_SOURCE);
    w.u16(text.len() as u16);
    w.bytes(text.as_bytes());
}

pub(crate) fn put_error(w: &mut Writer<'_>, err: &Error) {
    match err {
        Error::AlreadyExists { what } => {
            w.u8(1);
            put_text(w, what);
        }
        Error::Conflict => w.u8(2),
        Error::Busy { what } => {
            w.u8(3);
            put_text(w, what);
        }
        Error::Invalid { field, reason } => {
            w.u8(4);
            put_text(w, field);
            put_text(w, reason);
        }
        Error::KeyUnavailable => w.u8(5),
        Error::Locked => w.u8(6),
        // One tag for both: what the auth process answers after the open is
        // read as `Unreadable`, and an open turns it into `Corrupt`. A peer
        // of 0.9.55 reads tag 7 as it always did.
        Error::Corrupt { what, at } | Error::Unreadable { what, at } => {
            w.u8(7);
            put_text(w, what);
            w.u64(*at);
        }
        Error::Storage { what, source } => {
            w.u8(8);
            put_text(w, what);
            put_text(w, &source.to_string());
        }
        Error::SnapshotTooOld => w.u8(9),
        Error::Restricted { what } => {
            w.u8(10);
            put_text(w, what);
        }
        Error::FeedBehind { oldest } => {
            w.u8(11);
            w.u64(*oldest);
        }
        Error::ReadOnlyReplica => w.u8(12),
        Error::ReplicaBehind { oldest } => {
            w.u8(13);
            w.u64(*oldest);
        }
        Error::Sealed => w.u8(14),
        Error::NewerFormat { what, format } => {
            w.u8(15);
            put_text(w, what);
            w.u16(*format);
        }
        Error::LogDamaged { at } => {
            w.u8(16);
            w.u64(*at);
        }
        Error::SyncFailed => w.u8(17),
        Error::StoreDamaged { store, reason } => {
            w.u8(18);
            put_text(w, &store.to_string_lossy());
            put_text(w, reason);
        }
        Error::RestoreRefused { account, position } => {
            w.u8(19);
            put_account(w, *account);
            w.u64(position.get());
        }
        Error::Unauthenticated { what } => {
            w.u8(20);
            put_text(w, what);
        }
        Error::WrittenByOlderVersion { what } => {
            w.u8(21);
            put_text(w, what);
        }
        Error::BackupBeforeAuthentication => w.u8(22),
        Error::AlreadyAuthenticated => w.u8(23),
        Error::BackupExtendedByOlderVersion { position } => {
            w.u8(24);
            w.u64(position.get());
        }
        Error::RekeyUnfinished { replica } => {
            w.u8(25);
            w.u8(u8::from(*replica));
        }
    }
}

/// The error a reply carries. A malformed one is itself an error, so the
/// call fails either way.
/// A storage event the auth process has to tell: a record left out, or a
/// failed compaction. Other kinds never cross.
pub(crate) fn put_event(w: &mut Writer<'_>, event: &crate::observe::StorageEvent) -> Result<()> {
    use crate::observe::StorageEvent;
    fn path(p: &std::path::Path) -> Result<&str> {
        p.to_str()
            .ok_or(Error::invalid("path", "must be UTF-8 with split auth"))
    }
    match event {
        StorageEvent::UnreadableRecord { store, what } => {
            w.u8(1);
            put_str(w, path(store)?)?;
            put_text(w, what);
        }
        StorageEvent::CompactionFailed { store, error, .. } => {
            w.u8(2);
            put_str(w, path(store)?)?;
            put_error(w, error);
        }
        _ => return Err(Error::invalid("reports", "an event that does not cross")),
    }
    Ok(())
}

pub(crate) fn get_event(r: &mut Reader<'_>) -> Result<crate::observe::StorageEvent> {
    use crate::observe::StorageEvent;
    match r.u8()? {
        1 => {
            let store = std::path::PathBuf::from(get_str(r)?);
            Ok(StorageEvent::UnreadableRecord {
                store,
                what: intern(r.str16()?),
            })
        }
        2 => {
            let store = std::path::PathBuf::from(get_str(r)?);
            Ok(StorageEvent::CompactionFailed {
                store,
                failures: 0,
                error: get_error(r),
            })
        }
        _ => Err(Error::corrupt(REPLY, 0)),
    }
}

pub(crate) fn get_error(r: &mut Reader<'_>) -> Error {
    match read_error(r) {
        Ok(err) => err,
        Err(err) => malformed(err),
    }
}

/// A reply that does not decode is the channel's failure, not damage to
/// stored data: [`Error::Storage`]. Other errors pass through.
pub(crate) fn malformed(err: Error) -> Error {
    match err {
        Error::Corrupt { what, .. } | Error::Unreadable { what, .. } if what == REPLY => {
            Error::storage(
                "reading a reply from the auth process",
                "the reply is malformed",
            )
        }
        err => err,
    }
}

fn read_error(r: &mut Reader<'_>) -> Result<Error> {
    let text = |r: &mut Reader<'_>| -> Result<&'static str> { Ok(intern(r.str16()?)) };
    let err = match r.u8()? {
        1 => Error::AlreadyExists { what: text(r)? },
        2 => Error::Conflict,
        3 => Error::Busy { what: text(r)? },
        4 => Error::Invalid {
            field: text(r)?,
            reason: text(r)?,
        },
        5 => Error::KeyUnavailable,
        6 => Error::Locked,
        7 => Error::Unreadable {
            what: text(r)?,
            at: r.u64()?,
        },
        8 => {
            let what = text(r)?;
            let source = cut(r.str16()?, MAX_SOURCE).to_owned();
            Error::storage(what, source)
        }
        9 => Error::SnapshotTooOld,
        14 => Error::Sealed,
        10 => Error::Restricted { what: text(r)? },
        11 => Error::FeedBehind { oldest: r.u64()? },
        12 => Error::ReadOnlyReplica,
        13 => Error::ReplicaBehind { oldest: r.u64()? },
        15 => Error::NewerFormat {
            what: text(r)?,
            format: r.u16()?,
        },
        16 => Error::LogDamaged { at: r.u64()? },
        17 => Error::SyncFailed,
        18 => Error::StoreDamaged {
            store: text(r)?.into(),
            reason: text(r)?,
        },
        19 => Error::RestoreRefused {
            account: get_account(r)?,
            position: crate::Position::from_u64(r.u64()?),
        },
        20 => Error::Unauthenticated {
            what: intern(r.str16()?),
        },
        21 => Error::WrittenByOlderVersion {
            what: intern(r.str16()?),
        },
        22 => Error::BackupBeforeAuthentication,
        23 => Error::AlreadyAuthenticated,
        24 => Error::BackupExtendedByOlderVersion {
            position: crate::Position::from_u64(r.u64()?),
        },
        25 => Error::RekeyUnfinished {
            replica: r.u8()? != 0,
        },
        _ => return Err(Error::corrupt(REPLY, 0)),
    };
    r.finish()?;
    Ok(err)
}

/// Runs this module's decoders on `data`, for fuzzing and tests. Errors are
/// expected; a panic, a hang, or an allocation the input asked for is a bug.
#[cfg(any(fuzzing, test))]
pub(crate) fn fuzz(data: &[u8]) {
    for head in [REQUEST_HEAD, RESPONSE_HEAD] {
        let mut frames = FrameReader::new(data);
        while let Ok(Some(_)) = frames.next(head, <[u8]>::len) {}
    }
    // Every reader the application uses on a reply, from the start.
    let reader = || Reader::new(data, "fuzz", 0);
    let _ = get_bool(&mut reader());
    let _ = get_account(&mut reader());
    let _ = get_opt_account(&mut reader());
    let _ = get_token(&mut reader());
    let _ = get_duration(&mut reader());
    let _ = get_time(&mut reader());
    let _ = get_opt_time(&mut reader());
    let _ = get_spec(&mut reader());
    let _ = get_purpose(&mut reader());
    let _ = get_standing(&mut reader());
    let _ = get_roles(&mut reader());
    let _ = get_role(&mut reader());
    let _ = get_session(&mut reader());
    let _ = get_checked_validation(&mut reader());
    let _ = get_checked(&mut reader());
    let _ = get_view(&mut reader());
    let _ = get_session_infos(&mut reader());
    let _ = get_key_check(&mut reader());
    let _ = get_key_infos(&mut reader());
    let _ = get_api_key(&mut reader());
    #[cfg(feature = "totp")]
    {
        let _ = totp::get_enrollment(&mut reader());
        let _ = totp::get_second(&mut reader());
    }
    #[cfg(feature = "passkey")]
    {
        let _ = passkey::get_rp(&mut reader());
        let _ = passkey::get_challenge(&mut reader());
        let _ = passkey::get_passkey_infos(&mut reader());
        let _ = passkey::get_outcome(&mut reader());
    }
    #[cfg(feature = "device")]
    {
        let _ = device::get_key(&mut reader());
        let _ = device::get_infos(&mut reader());
        let _ = device::get_challenge(&mut reader());
        let _ = device::get_proof(&mut reader());
    }
    let _ = get_codes(&mut reader());
    let _ = get_change(&mut reader());
    let _ = get_error(&mut reader());
}

#[cfg(test)]
mod tests {
    use super::*;

    fn round(err: &Error) -> Error {
        let mut out = Vec::new();
        put_error(&mut Writer::new(&mut out), err);
        get_error(&mut Reader::new(&out, REPLY, 0))
    }

    #[test]
    fn test_errors_round_trip_with_their_fields() {
        assert!(matches!(
            round(&Error::invalid("password", "must be 1 to 1024 bytes")),
            Error::Invalid {
                field: "password",
                reason: "must be 1 to 1024 bytes"
            }
        ));
        assert!(matches!(round(&Error::Conflict), Error::Conflict));
        // Both carry tag 7 and read back as `Unreadable`: the auth
        // process answers while the database runs.
        assert!(matches!(
            round(&Error::corrupt("a sealed auth section", 7)),
            Error::Unreadable { at: 7, .. }
        ));
        assert!(matches!(
            round(&Error::Corrupt {
                what: "a sealed auth section",
                at: 7
            }),
            Error::Unreadable { at: 7, .. }
        ));
        let storage = round(&Error::storage("syncing", "disk gone"));
        assert!(storage.to_string().contains("disk gone"));
        assert!(matches!(
            round(&Error::ReadOnlyReplica),
            Error::ReadOnlyReplica
        ));
        assert!(matches!(
            round(&Error::ReplicaBehind { oldest: 9 }),
            Error::ReplicaBehind { oldest: 9 }
        ));
        assert!(matches!(
            round(&Error::NewerFormat {
                what: "the catalog checkpoint",
                format: 4
            }),
            Error::NewerFormat {
                what: "the catalog checkpoint",
                format: 4
            }
        ));
        assert!(matches!(
            round(&Error::LogDamaged { at: 77 }),
            Error::LogDamaged { at: 77 }
        ));
        assert!(matches!(round(&Error::SyncFailed), Error::SyncFailed));
        let damaged = round(&Error::StoreDamaged {
            store: "auth/accounts".into(),
            reason: "run-0000000001.sst missing or damaged",
        });
        assert!(
            matches!(&damaged, Error::StoreDamaged { store, reason }
                if store == std::path::Path::new("auth/accounts")
                    && *reason == "run-0000000001.sst missing or damaged"),
            "{damaged:?}"
        );
        let ann = AccountId::from_bytes([3; 16]);
        assert!(matches!(
            round(&Error::RestoreRefused {
                account: ann,
                position: crate::Position::from_u64(9),
            }),
            Error::RestoreRefused { account, position }
                if account == ann && position.get() == 9
        ));
    }

    #[test]
    fn test_interned_texts_are_bounded() {
        // A table of its own: filling the shared one would change what
        // tests running alongside receive.
        let table = Mutex::new(Vec::new());
        let long = "x".repeat(MAX_TEXT + 1);
        assert_eq!(intern_in(&table, &long), FALLBACK);
        for i in 0..MAX_INTERNED + 10 {
            let _ = intern_in(&table, &format!("text {i}"));
        }
        assert!(table.lock().unwrap().len() <= MAX_INTERNED);
        assert_eq!(
            intern_in(&table, "a text never seen before, past the bound"),
            FALLBACK
        );
        assert_eq!(intern_in(&table, "text 3"), "text 3");
    }

    #[test]
    fn test_malformed_error_is_an_error_not_a_panic() {
        let err = get_error(&mut Reader::new(&[99], REPLY, 0));
        assert!(matches!(err, Error::Storage { .. }));
        let err = get_error(&mut Reader::new(&[4, 200, 0], REPLY, 0));
        assert!(matches!(err, Error::Storage { .. }));
    }

    fn first(bytes: &[u8]) -> io::Result<Option<Vec<u8>>> {
        FrameReader::new(bytes).next(REQUEST_HEAD, <[u8]>::to_vec)
    }

    #[test]
    fn test_frame_length_bounds_are_checked() {
        assert!(first(&[3u8, 0, 0, 0, 1, 2, 3]).is_err());
        assert!(first(&u32::MAX.to_le_bytes()).is_err());
        assert!(first(&[]).unwrap().is_none());
        assert!(first(&[20u8, 0]).is_err());
        let mut whole = 12u32.to_le_bytes().to_vec();
        whole.extend_from_slice(&[7; 12]);
        assert!(first(&whole[..15]).is_err(), "a frame cut short");
        assert_eq!(first(&whole).unwrap().unwrap(), [7; 12]);
    }

    /// A reader that hands out at most `step` bytes a call, and lets the
    /// test look at the frame reader's buffer.
    struct Trickle<'a> {
        data: &'a [u8],
        step: usize,
    }

    impl Read for Trickle<'_> {
        fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
            let n = self.step.min(out.len()).min(self.data.len());
            out[..n].copy_from_slice(&self.data[..n]);
            self.data = &self.data[n..];
            Ok(n)
        }
    }

    /// Before 0.8 each frame was read into a new `Vec` and freed unwiped,
    /// and a `BufReader` kept the bytes of the last 64 KiB. Now every
    /// byte of a handled frame is zero in the reader's one buffer, frames
    /// of every size and split anywhere arrive whole, and a long frame's
    /// buffer goes back to its usual size.
    #[test]
    fn test_frames_are_wiped_once_handled() {
        let mut stream = Vec::new();
        let mut sent = Vec::new();
        for (i, size) in [12usize, 5000, 70_000, 12, 300_000, 40]
            .into_iter()
            .enumerate()
        {
            let body: Vec<u8> = (0..size).map(|k| ((k + i) % 251) as u8 | 1).collect();
            stream.extend_from_slice(&u32::try_from(size).unwrap().to_le_bytes());
            stream.extend_from_slice(&body);
            sent.push(body);
        }
        for step in [1usize, 7, 4096, 1 << 20] {
            let mut frames = FrameReader::new(Trickle {
                data: &stream,
                step,
            });
            for body in &sent {
                let got = frames.next(REQUEST_HEAD, <[u8]>::to_vec).unwrap().unwrap();
                assert_eq!(&got, body, "step {step}");
                assert!(
                    frames.buf[..frames.start].iter().all(|&b| b == 0)
                        && frames.buf[frames.end..].iter().all(|&b| b == 0),
                    "step {step}: a handled byte was left"
                );
            }
            assert!(frames.next(REQUEST_HEAD, <[u8]>::len).unwrap().is_none());
            assert_eq!(frames.buf.len(), READ_BUFFER, "step {step}");
            assert!(frames.buf.iter().all(|&b| b == 0));
        }
    }

    #[test]
    fn test_frame_into_reuses_its_buffer_and_wipes_it() {
        let mut out = Vec::new();
        frame_into(
            &mut out,
            |w| {
                w.u64(9);
                w.u16(1);
            },
            |w| put_str(w, "correct horse battery staple, long enough to matter"),
        )
        .unwrap();
        let capacity = out.capacity();
        let at = out.as_ptr();
        assert!(capacity >= FRAME_BUFFER);
        assert_eq!(first(&out).unwrap().unwrap().len(), out.len() - 4);
        wipe_frame(&mut out);
        assert!(out.is_empty());
        assert_eq!(
            (out.capacity(), out.as_ptr()),
            (capacity, at),
            "kept for the next frame"
        );
    }

    #[test]
    fn test_validation_and_spec_round_trip() {
        let spec = SessionSpec::new(Duration::from_millis(1500))
            .unwrap()
            .idle(Duration::from_secs(9))
            .payload(b"p")
            .unwrap()
            .max_per_account(3);
        let mut out = Vec::new();
        put_spec(&mut Writer::new(&mut out), &spec).unwrap();
        assert_eq!(get_spec(&mut Reader::new(&out, REPLY, 0)).unwrap(), spec);
        for v in [
            Validation::Expired,
            Validation::Unknown,
            Validation::Malformed,
            Validation::ProofNeeded,
            Validation::Revoked {
                reason: RevokeReason::Erased,
            },
        ] {
            for decoy in [false, true] {
                let mut out = Vec::new();
                put_checked_validation(&mut Writer::new(&mut out), &v, decoy).unwrap();
                let back = get_checked_validation(&mut Reader::new(&out, REPLY, 0)).unwrap();
                // A decoy always reads back as Unknown, flagged.
                let expect = if decoy { Validation::Unknown } else { v };
                assert_eq!(back, (expect, decoy));
            }
        }
    }
}
