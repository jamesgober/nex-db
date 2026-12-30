//! The application's stand-ins for the auth engines in the auth process.

use std::{
    path::{Path, PathBuf},
    sync::{
        Arc, Mutex, PoisonError, RwLock,
        atomic::{AtomicBool, AtomicU64, Ordering},
    },
    time::{Duration, SystemTime},
};

use super::{
    Channel, HashHandle,
    channel::Reply,
    op,
    wire::{self, get_bool, get_str, put_bool, put_str},
};
use crate::{
    auth::{
        AccountView, Checked, FORMAT, HashedPassword, MAX_IDENTIFIER, MAX_PASSWORD, MAX_PROVIDER,
        MAX_SUBJECT,
        keys::{ApiKey, ApiKeyCheck, ApiKeyId, MAX_SCOPE, MAX_SCOPES},
        realm::RealmPolicy,
        recovery::{self, RecoveryCodes},
        roles::{Policy, Role, RoleId},
        token::{self, Token},
        types::{
            Hashed, PasswordMark, Purpose, SessionId, SessionInfo, SessionSpec, Standing,
            Validation,
        },
    },
    core::{
        codec::{Reader, Writer},
        record::{Section, Seq},
    },
    engine::{BackupSink, Conflict, Engine, EngineId, Staged},
    error::{Error, Result},
    feed::Change,
    ids::AccountId,
};

/// A transaction id the auth process keys staged work by: unique for the
/// life of the channel.
static NEXT_TX: AtomicU64 = AtomicU64::new(1);

/// One realm's engine, in the auth process.
pub(crate) struct RemoteAuth {
    channel: Arc<Channel>,
    collection: u32,
    /// The realm's policy, from its catalog definition (not secret).
    realm: RwLock<RealmPolicy>,
    /// The realm's roles, fetched when first needed and dropped when a
    /// commit changes them.
    policy: Mutex<Option<Arc<Policy>>>,
    /// The last reclaim watermark sent.
    reclaimed: AtomicU64,
    /// When the realm's storage events were last asked for, in ms.
    reported: AtomicU64,
    /// Set while a restored database applies the removals made after its
    /// restore point: every caller but the pass is answered
    /// [`Error::Sealed`] here, before anything reaches the auth process.
    gated: AtomicBool,
}

impl std::fmt::Debug for RemoteAuth {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RemoteAuth")
            .field("collection", &self.collection)
            .finish_non_exhaustive()
    }
}

impl RemoteAuth {
    /// Have the auth process host realm `collection` with `definition`.
    pub(crate) fn host(
        channel: &Arc<Channel>,
        collection: u32,
        definition: &[u8],
    ) -> Result<RemoteAuth> {
        let remote = RemoteAuth {
            channel: Arc::clone(channel),
            collection,
            realm: RwLock::new(RealmPolicy::new()),
            policy: Mutex::new(None),
            reclaimed: AtomicU64::new(0),
            reported: AtomicU64::new(0),
            gated: AtomicBool::new(false),
        };
        remote.adopt(definition)?;
        Ok(remote)
    }

    /// Take `definition` (the realm's catalog definition) as its policy,
    /// here and in the auth process.
    pub(crate) fn adopt(&self, definition: &[u8]) -> Result<()> {
        let policy =
            RealmPolicy::decode(definition).map_err(|_| Error::corrupt("a realm definition", 0))?;
        self.call(op::HOST, |w| w.bytes32(definition), |_| Ok(()))?;
        *self.realm.write().unwrap_or_else(PoisonError::into_inner) = policy;
        Ok(())
    }

    /// Seal the realm's audit records of every commit after `from`, in the
    /// auth process.
    pub(crate) fn seal_audit_from(&self, from: u64) -> Result<()> {
        self.call(
            op::SEAL_AUDIT,
            |w| {
                w.u64(from);
                Ok(())
            },
            |_| Ok(()),
        )
    }

    pub(crate) fn collection(&self) -> u32 {
        self.collection
    }

    /// Hold every caller but the restore's pass, or let them through again.
    pub(crate) fn set_gated(&self, on: bool) {
        self.gated.store(on, Ordering::Release);
    }

    /// [`Error::Sealed`] while a restore's pass holds the realm, for any
    /// caller but the pass.
    pub(crate) fn serving(&self) -> Result<()> {
        crate::auth::gate(&self.gated)
    }

    /// The realm's public key for its audit exports, from the auth process.
    #[cfg(feature = "audit-export")]
    pub(crate) fn audit_public_key(&self) -> Result<[u8; 32]> {
        self.call(op::AUDIT_KEY, |_| Ok(()), |r| r.fixed::<32>())
    }

    /// A signed export of the records with ids in `first..end` (`end`
    /// `u64::MAX` for every record from `first`), made and signed in the
    /// auth process and checked here against the realm's public key.
    #[cfg(feature = "audit-export")]
    pub(crate) fn audit_export(&self, first: u64, end: u64) -> Result<crate::AuditExport> {
        let key = self.audit_public_key()?;
        let bytes = self.call(
            op::AUDIT_EXPORT,
            |w| {
                w.u64(first);
                w.u64(end);
                Ok(())
            },
            |r| Ok(r.bytes32()?.to_vec()),
        )?;
        crate::AuditExport::from_bytes(&bytes, &key)
    }

    /// One round trip: the realm, what `args` writes; the result `read`
    /// decodes.
    fn call<T>(
        &self,
        op: u16,
        args: impl FnOnce(&mut Writer<'_>) -> Result<()>,
        read: impl FnOnce(&mut Reader<'_>) -> Result<T>,
    ) -> Result<T> {
        let collection = self.collection;
        self.channel
            .request(op, |w| {
                w.u32(collection);
                args(w)
            })?
            .decode(read)
    }

    pub(crate) fn validate(&self, token: &str) -> Result<(Validation, bool)> {
        self.call(
            op::VALIDATE,
            |w| put_str(w, token_text(token)),
            wire::get_checked_validation,
        )
    }

    pub(crate) fn hash_password(&self, password: &str) -> Result<HashedPassword> {
        let id = self.call(
            op::HASH,
            |w| put_str(w, at_most(password, MAX_PASSWORD)),
            |r| r.fixed::<16>(),
        )?;
        Ok(HashedPassword(Hashed::Remote(HashHandle {
            id,
            channel: Arc::downgrade(&self.channel),
        })))
    }

    pub(crate) fn check(&self, identifier: &str, password: &str) -> Result<Checked> {
        self.call(
            op::CHECK,
            |w| {
                put_str(w, identifier_text(identifier))?;
                put_str(w, at_most(password, MAX_PASSWORD))
            },
            wire::get_checked,
        )
    }

    pub(crate) fn clear_failures(&self, key: [u8; 16]) -> Result<()> {
        self.call(
            op::CLEAR_FAILURES,
            |w| {
                w.bytes(&key);
                Ok(())
            },
            |_| Ok(()),
        )
    }

    /// When the lock-out this failure started ends (0 on the wire for none).
    pub(crate) fn count_failure(&self, key: [u8; 16], now: u64) -> Result<Option<u64>> {
        self.call(
            op::COUNT_FAILURE,
            |w| {
                w.bytes(&key);
                w.u64(now);
                Ok(())
            },
            |r| Ok(Some(r.u64()?).filter(|&until| until != 0)),
        )
    }

    #[cfg(feature = "totp")]
    pub(crate) fn locked_until(&self, key: [u8; 16], now: u64) -> Result<Option<u64>> {
        self.call(
            op::LOCKED_UNTIL,
            |w| {
                w.bytes(&key);
                w.u64(now);
                Ok(())
            },
            |r| Ok(Some(r.u64()?).filter(|&until| until != 0)),
        )
    }

    pub(crate) fn needs_second_factor(&self, account: AccountId) -> Result<bool> {
        self.call(
            op::NEEDS_SECOND_FACTOR,
            |w| {
                wire::put_account(w, account);
                Ok(())
            },
            get_bool,
        )
    }

    pub(crate) fn account_view(
        &self,
        account: AccountId,
        at: Option<Seq>,
    ) -> Result<Option<AccountView>> {
        self.call(
            op::ACCOUNT_VIEW,
            |w| {
                wire::put_account(w, account);
                match at {
                    Some(seq) => {
                        w.u8(1);
                        w.u64(seq);
                    }
                    None => w.u8(0),
                }
                Ok(())
            },
            wire::get_view,
        )
    }

    pub(crate) fn account_named(&self, identifier: &str) -> Result<Option<AccountId>> {
        self.call(
            op::ACCOUNT_NAMED,
            |w| put_str(w, identifier_text(identifier)),
            wire::get_opt_account,
        )
    }

    pub(crate) fn account_external(
        &self,
        provider: &str,
        subject: &str,
    ) -> Result<Option<AccountId>> {
        self.call(
            op::ACCOUNT_EXTERNAL,
            |w| {
                put_str(w, at_most(provider, MAX_PROVIDER))?;
                put_str(w, at_most(subject, MAX_SUBJECT))
            },
            wire::get_opt_account,
        )
    }

    pub(crate) fn sessions(&self, account: AccountId) -> Result<Vec<SessionInfo>> {
        self.call(
            op::SESSIONS,
            |w| {
                wire::put_account(w, account);
                Ok(())
            },
            wire::get_session_infos,
        )
    }

    pub(crate) fn api_key_check(&self, text: &str) -> Result<ApiKeyCheck> {
        self.call(
            op::API_KEY_CHECK,
            |w| put_str(w, token_text(text)),
            wire::get_key_check,
        )
    }

    pub(crate) fn api_keys(
        &self,
        account: AccountId,
    ) -> Result<Vec<crate::auth::keys::ApiKeyInfo>> {
        self.call(
            op::API_KEYS,
            |w| {
                wire::put_account(w, account);
                Ok(())
            },
            wire::get_key_infos,
        )
    }

    #[cfg(feature = "passkey")]
    pub(crate) fn passkeys(
        &self,
        account: AccountId,
    ) -> Result<Vec<crate::auth::passkey::PasskeyInfo>> {
        self.call(
            op::PASSKEYS,
            |w| {
                wire::put_account(w, account);
                Ok(())
            },
            wire::passkey::get_passkey_infos,
        )
    }

    #[cfg(feature = "device")]
    pub(crate) fn devices(
        &self,
        account: AccountId,
    ) -> Result<Vec<crate::auth::device::DeviceInfo>> {
        self.call(
            op::DEVICES,
            |w| {
                wire::put_account(w, account);
                Ok(())
            },
            wire::device::get_infos,
        )
    }

    /// A device challenge, and whether the token was a decoy.
    #[cfg(feature = "device")]
    pub(crate) fn device_challenge(
        &self,
        token: &str,
    ) -> Result<(Option<crate::auth::device::DeviceChallenge>, bool)> {
        self.call(
            op::DEVICE_CHALLENGE,
            |w| put_str(w, token_text(token)),
            wire::device::get_challenge,
        )
    }

    /// A proof's validation, and the event the application raises.
    #[cfg(feature = "device")]
    pub(crate) fn prove_device(
        &self,
        token: &str,
        challenge: &[u8; 32],
        signature: &[u8],
    ) -> Result<(Validation, Option<crate::observe::SecurityEvent>)> {
        self.call(
            op::PROVE_DEVICE,
            |w| {
                put_str(w, token_text(token))?;
                w.bytes(challenge);
                // A signature of another length fails the check, as an
                // empty one does.
                w.bytes32(bytes_at_most(signature, crate::auth::device::SIGNATURE_LEN))
            },
            wire::device::get_proof,
        )
    }

    /// The realm's roles: kept here until a commit changes them.
    pub(crate) fn policy(&self) -> Result<Arc<Policy>> {
        if let Some(policy) = &*self.policy.lock().unwrap_or_else(PoisonError::into_inner) {
            return Ok(Arc::clone(policy));
        }
        let policy =
            Arc::new(self.call(op::POLICY, |_| Ok(()), |r| Policy::decode(r.bytes32()?, 0))?);
        *self.policy.lock().unwrap_or_else(PoisonError::into_inner) = Some(Arc::clone(&policy));
        Ok(policy)
    }
}

impl Engine for RemoteAuth {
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
        RealmPolicy::decode(definition).map(|_| ())
    }

    fn apply(&self, seq: Seq, section: &Section<'_>, changes: &mut Vec<Change>) -> Result<()> {
        let policy_changed = self.call(
            op::APPLY,
            |w| {
                w.u64(seq);
                w.u16(section.format);
                w.u8(section.flags);
                w.u32(section.collection);
                w.bytes32(section.body)
            },
            |r| {
                let policy_changed = get_bool(r)?;
                for _ in 0..r.u32()? {
                    changes.push(wire::get_change(r)?);
                }
                Ok(policy_changed)
            },
        )?;
        if policy_changed {
            *self.policy.lock().unwrap_or_else(PoisonError::into_inner) = None;
        }
        Ok(())
    }

    /// 0 when the auth process cannot be asked: recovery then replays from
    /// the start of the log, and no checkpoint truncates it.
    fn durable_through(&self) -> Seq {
        self.call(op::DURABLE, |_| Ok(()), |r| r.u64()).unwrap_or(0)
    }

    /// As embedded, so an open whose state record is missing gives the same
    /// error in both modes. False when the auth process cannot be asked:
    /// the open then stays closed as `Unauthenticated`.
    fn holds_state(&self) -> bool {
        self.call(op::HOLDS_STATE, |_| Ok(()), |r| r.u8())
            .is_ok_and(|held| held != 0)
    }

    /// A mark of 0 when the auth process cannot be asked: below any mark
    /// the record holds, so the open stays closed.
    fn state_fact(&self) -> Option<(u32, crate::core::state::Fact)> {
        let floor = self
            .call(op::STATE_FACT, |_| Ok(()), |r| r.u64())
            .unwrap_or(0);
        Some((self.collection, crate::core::state::Fact::of(floor, false)))
    }

    fn compact(&self) -> Result<()> {
        self.call(op::COMPACT, |_| Ok(()), |_| Ok(()))
    }

    fn checkpoint(&self, upto: Seq) -> Result<Seq> {
        self.call(
            op::CHECKPOINT,
            |w| {
                w.u64(upto);
                Ok(())
            },
            |r| r.u64(),
        )
    }

    fn reclaim(&self, watermark: Seq) {
        // Sent only when it moved: commits call this after every commit.
        if self.reclaimed.swap(watermark, Ordering::AcqRel) == watermark {
            return;
        }
        let collection = self.collection;
        self.channel.send(op::RECLAIM, |w| {
            w.u32(collection);
            w.u64(watermark);
            Ok(())
        });
    }

    /// The auth process reads the backup's key files itself.
    fn backup_check(&self, out: &dyn BackupSink) -> Result<()> {
        let (root, base, _) = out.target();
        let (root, base) = (utf8(root)?, utf8(base)?);
        self.call(
            op::BACKUP_CHECK,
            |w| {
                put_str(w, root)?;
                put_str(w, base)?;
                Ok(())
            },
            |_| Ok(()),
        )
    }

    /// The auth process writes its files into the backup itself; this
    /// process never reads them.
    fn backup(&self, out: &mut dyn BackupSink) -> Result<()> {
        let (root, base, keys_only) = out.target();
        let (root, base) = (utf8(root)?, utf8(base)?);
        let pass = out.keys_pass();
        let items = self.call(
            op::BACKUP,
            |w| {
                put_str(w, root)?;
                put_str(w, base)?;
                put_bool(w, keys_only);
                w.u8(pass.to_byte());
                w.u8(match out.began_sealed() {
                    None => 0,
                    Some(false) => 1,
                    Some(true) => 2,
                });
                // Protocol 6: the pass under the backup's record (0: none),
                // its base and log start.
                let (pass, base_seq, from) = out.pending_pass().unwrap_or((0, 0, 0));
                w.u64(pass);
                w.u64(base_seq);
                w.u64(from);
                Ok(())
            },
            |r| {
                let n = r.u32()? as usize;
                let mut items = Vec::with_capacity(n.min(64));
                for _ in 0..n {
                    let kind = r.u8()?;
                    items.push((kind, get_str(r)?.to_owned()));
                }
                let n = r.u32()? as usize;
                let mut damaged = Vec::with_capacity(n.min(64));
                for _ in 0..n {
                    let path = PathBuf::from(get_str(r)?);
                    damaged.push((path, r.u32()?, get_bool(r)?));
                }
                Ok((items, damaged))
            },
        )?;
        let (items, damaged) = items;
        for (path, slot, kept) in damaged {
            out.slot_damaged(&path, slot, kept);
        }
        out.merge(items)
    }

    fn compaction_failures(&self, out: &mut dyn FnMut(crate::observe::StorageEvent)) {
        // Asked at most once a second: this runs after every checkpoint
        // and at every `Database::health`. A channel that fails is told
        // elsewhere; nothing is reported then.
        let now = crate::core::now_ms();
        let last = self.reported.load(Ordering::Acquire);
        if now.saturating_sub(last) < 1_000
            || self
                .reported
                .compare_exchange(last, now, Ordering::AcqRel, Ordering::Acquire)
                .is_err()
        {
            return;
        }
        let events = self.call(
            op::REPORTS,
            |_| Ok(()),
            |r| {
                let n = r.u32()? as usize;
                let mut events = Vec::with_capacity(n.min(64));
                for _ in 0..n {
                    events.push(wire::get_event(r)?);
                }
                Ok(events)
            },
        );
        for event in events.unwrap_or_default() {
            out(event);
        }
    }
}

/// `path` as UTF-8, as the channel carries paths.
pub(crate) fn utf8(path: &Path) -> Result<&str> {
    path.to_str()
        .ok_or(Error::invalid("path", "must be UTF-8 with split auth"))
}

/// One transaction's work in one realm, staged in the auth process under
/// this part's id until the part is dropped.
pub(crate) struct RemoteStaged<'db> {
    remote: &'db RemoteAuth,
    id: u64,
    serializable: bool,
    /// What the last operation's reply said of the staged work.
    empty: bool,
    priority: bool,
    /// An operation reached the auth process: it holds state to release.
    touched: bool,
    /// Set by `validate`: the check runs with the sealing, in one round trip.
    snapshot: AtomicU64,
    /// Set by `validate_reads` for a part that writes too.
    check_reads: AtomicBool,
}

impl<'db> RemoteStaged<'db> {
    pub(crate) fn new(remote: &'db RemoteAuth, serializable: bool) -> Self {
        RemoteStaged {
            remote,
            id: NEXT_TX.fetch_add(1, Ordering::Relaxed),
            serializable,
            empty: true,
            priority: false,
            touched: false,
            snapshot: AtomicU64::new(0),
            check_reads: AtomicBool::new(false),
        }
    }

    /// As [`RemoteAuth::serving`].
    pub(crate) fn serving(&self) -> Result<()> {
        self.remote.serving()
    }

    pub(crate) fn collection(&self) -> u32 {
        self.remote.collection
    }

    /// One operation: run in the auth process on this part's staged work.
    fn tx<T>(
        &mut self,
        op: u16,
        args: impl FnOnce(&mut Writer<'_>) -> Result<()>,
        read: impl FnOnce(&mut Reader<'_>) -> Result<T>,
    ) -> Result<T> {
        let (id, collection, serializable) = (self.id, self.remote.collection, self.serializable);
        self.touched = true;
        let reply: Reply = self.remote.channel.request(op, |w| {
            w.u64(id);
            w.u32(collection);
            put_bool(w, serializable);
            args(w)
        })?;
        let mut r = Reader::new(reply.body(), wire::REPLY, 0);
        let flags = r.u8().map_err(wire::malformed)?;
        self.empty = flags & 1 != 0;
        self.priority = flags & 2 != 0;
        if reply.status == wire::OK {
            read(&mut r)
                .and_then(|value| r.finish().map(|()| value))
                .map_err(wire::malformed)
        } else {
            Err(wire::get_error(&mut r))
        }
    }

    fn account_op<T>(
        &mut self,
        op: u16,
        account: AccountId,
        read: impl FnOnce(&mut Reader<'_>) -> Result<T>,
    ) -> Result<T> {
        self.tx(
            op,
            |w| {
                wire::put_account(w, account);
                Ok(())
            },
            read,
        )
    }

    pub(crate) fn create_account(
        &mut self,
        identifier: &str,
        password: &HashedPassword,
    ) -> Result<AccountId> {
        self.tx(
            op::CREATE_ACCOUNT,
            |w| {
                put_str(w, identifier_text(identifier))?;
                put_password(w, password)
            },
            wire::get_account,
        )
    }

    pub(crate) fn mark_rekeyed(&mut self) -> Result<()> {
        self.tx(op::MARK_REKEYED, |_| Ok(()), |_| Ok(()))
    }

    pub(crate) fn plant_decoy(&mut self) -> Result<Token> {
        self.tx(op::PLANT_DECOY, |_| Ok(()), wire::get_token)
    }

    pub(crate) fn issue_session(&mut self, account: AccountId, spec: SessionSpec) -> Result<Token> {
        self.tx(
            op::ISSUE_SESSION,
            |w| {
                wire::put_account(w, account);
                wire::put_spec(w, &spec)
            },
            wire::get_token,
        )
    }

    pub(crate) fn issue_session_with_id(
        &mut self,
        account: AccountId,
        spec: SessionSpec,
    ) -> Result<(Token, SessionId)> {
        self.tx(
            op::ISSUE_SESSION_WITH_ID,
            |w| {
                wire::put_account(w, account);
                wire::put_spec(w, &spec)
            },
            |r| Ok((wire::get_token(r)?, SessionId(r.fixed()?))),
        )
    }

    fn single_use(
        &mut self,
        op: u16,
        purpose: Purpose,
        account: AccountId,
        ttl: Duration,
    ) -> Result<Token> {
        self.tx(
            op,
            |w| {
                wire::put_purpose(w, purpose);
                wire::put_account(w, account);
                wire::put_duration(w, ttl);
                Ok(())
            },
            wire::get_token,
        )
    }

    pub(crate) fn single_use_token(
        &mut self,
        purpose: Purpose,
        account: AccountId,
        ttl: Duration,
    ) -> Result<Token> {
        self.single_use(op::SINGLE_USE_TOKEN, purpose, account, ttl)
    }

    pub(crate) fn stage_single_use(
        &mut self,
        purpose: Purpose,
        account: AccountId,
        ttl: Duration,
    ) -> Result<Token> {
        self.single_use(op::STAGE_SINGLE_USE, purpose, account, ttl)
    }

    pub(crate) fn issue_session_marked(
        &mut self,
        mark: &PasswordMark,
        spec: SessionSpec,
    ) -> Result<Option<Token>> {
        self.tx(
            op::ISSUE_SESSION_MARKED,
            |w| {
                wire::put_mark(w, mark);
                wire::put_spec(w, &spec)
            },
            wire::get_opt_token,
        )
    }

    pub(crate) fn stage_challenge_marked(&mut self, mark: &PasswordMark) -> Result<Option<Token>> {
        self.tx(
            op::STAGE_CHALLENGE_MARKED,
            |w| {
                wire::put_mark(w, mark);
                Ok(())
            },
            wire::get_opt_token,
        )
    }

    pub(crate) fn redeem(&mut self, token: &str, purpose: Purpose) -> Result<Option<AccountId>> {
        self.tx(
            op::REDEEM,
            |w| {
                put_str(w, token_text(token))?;
                wire::put_purpose(w, purpose);
                Ok(())
            },
            wire::get_opt_account,
        )
    }

    pub(crate) fn revoke_all(&mut self, account: AccountId) -> Result<u32> {
        self.account_op(op::REVOKE_ALL, account, |r| r.u32())
    }

    pub(crate) fn rotate(&mut self, token: &str) -> Result<Token> {
        self.tx(
            op::ROTATE,
            |w| put_str(w, token_text(token)),
            wire::get_token,
        )
    }

    pub(crate) fn revoke_reused(&mut self, token: &str) -> Result<Option<AccountId>> {
        self.tx(
            op::REVOKE_REUSED,
            |w| put_str(w, token_text(token)),
            wire::get_opt_account,
        )
    }

    pub(crate) fn set_standing(
        &mut self,
        account: AccountId,
        standing: Standing,
        by: Option<AccountId>,
    ) -> Result<()> {
        self.tx(
            op::SET_STANDING,
            |w| {
                wire::put_account(w, account);
                wire::put_standing(w, standing);
                wire::put_opt_account(w, by);
                Ok(())
            },
            |_| Ok(()),
        )
    }

    pub(crate) fn erase_account(&mut self, account: AccountId) -> Result<()> {
        self.account_op(op::ERASE_ACCOUNT, account, |_| Ok(()))
    }

    pub(crate) fn reapply(
        &mut self,
        seq: Seq,
        section: &Section<'_>,
    ) -> Result<crate::auth::Reapplied> {
        self.tx(
            op::REAPPLY,
            |w| {
                w.u64(seq);
                w.u16(section.format);
                w.u8(section.flags);
                w.u32(section.collection);
                w.bytes32(section.body)
            },
            |r| {
                let left = (0..r.u16()?)
                    .map(|_| Ok((wire::get_account(r)?, r.u64()?, r.u8()? != 0)))
                    .collect::<Result<Vec<_>>>()?;
                let removed = (0..r.u16()?)
                    .map(|_| wire::get_account(r))
                    .collect::<Result<Vec<_>>>()?;
                Ok((left, removed))
            },
        )
    }

    pub(crate) fn set_password(
        &mut self,
        account: AccountId,
        password: &HashedPassword,
    ) -> Result<()> {
        self.tx(
            op::SET_PASSWORD,
            |w| {
                wire::put_account(w, account);
                put_password(w, password)
            },
            |_| Ok(()),
        )
    }

    pub(crate) fn add_identifier(&mut self, account: AccountId, identifier: &str) -> Result<()> {
        self.tx(
            op::ADD_IDENTIFIER,
            |w| {
                wire::put_account(w, account);
                put_str(w, identifier_text(identifier))
            },
            |_| Ok(()),
        )
    }

    pub(crate) fn remove_identifier(
        &mut self,
        account: AccountId,
        identifier: &str,
    ) -> Result<bool> {
        self.tx(
            op::REMOVE_IDENTIFIER,
            |w| {
                wire::put_account(w, account);
                put_str(w, identifier_text(identifier))
            },
            get_bool,
        )
    }

    pub(crate) fn link_external(
        &mut self,
        account: AccountId,
        provider: &str,
        subject: &str,
    ) -> Result<()> {
        self.tx(
            op::LINK_EXTERNAL,
            |w| {
                wire::put_account(w, account);
                put_str(w, at_most(provider, MAX_PROVIDER))?;
                put_str(w, at_most(subject, MAX_SUBJECT))
            },
            |_| Ok(()),
        )
    }

    pub(crate) fn unlink_external(
        &mut self,
        account: AccountId,
        provider: &str,
        subject: &str,
    ) -> Result<bool> {
        self.tx(
            op::UNLINK_EXTERNAL,
            |w| {
                wire::put_account(w, account);
                put_str(w, at_most(provider, MAX_PROVIDER))?;
                put_str(w, at_most(subject, MAX_SUBJECT))
            },
            get_bool,
        )
    }

    pub(crate) fn define_role(&mut self, role: Role) -> Result<RoleId> {
        // Checked here as the engine checks it, so a role the wire cannot
        // carry fails the same way.
        role.check()?;
        self.tx(
            op::DEFINE_ROLE,
            |w| wire::put_role(w, &role),
            |r| Ok(RoleId::from_u32(r.u32()?)),
        )
    }

    pub(crate) fn assign_roles(&mut self, account: AccountId, roles: &[RoleId]) -> Result<()> {
        self.tx(
            op::ASSIGN_ROLES,
            |w| {
                wire::put_account(w, account);
                wire::put_roles(w, roles)
            },
            |_| Ok(()),
        )
    }

    pub(crate) fn new_recovery_codes(&mut self, account: AccountId) -> Result<RecoveryCodes> {
        self.account_op(op::NEW_RECOVERY_CODES, account, wire::get_codes)
    }

    pub(crate) fn use_recovery_code(&mut self, account: AccountId, code: &str) -> Result<bool> {
        self.tx(
            op::USE_RECOVERY_CODE,
            |w| {
                wire::put_account(w, account);
                // The code as the auth process reads it (it skips dashes
                // and spaces, however many), or empty when it is no code.
                let symbols = recovery::normalize(code);
                let normalized = symbols
                    .as_ref()
                    .and_then(|symbols| std::str::from_utf8(&symbols[..]).ok())
                    .unwrap_or("");
                put_str(w, normalized)
            },
            get_bool,
        )
    }

    pub(crate) fn create_api_key(
        &mut self,
        account: AccountId,
        scopes: &[&str],
        expiry: Option<SystemTime>,
    ) -> Result<ApiKey> {
        self.tx(
            op::CREATE_API_KEY,
            |w| {
                wire::put_account(w, account);
                // Too many scopes go as one more than allowed, each empty:
                // refused for their number all the same.
                if scopes.len() > MAX_SCOPES {
                    w.u32(MAX_SCOPES as u32 + 1);
                    for _ in 0..=MAX_SCOPES {
                        put_str(w, "")?;
                    }
                } else {
                    w.u32(scopes.len() as u32);
                    for scope in scopes {
                        put_str(w, at_most(scope, MAX_SCOPE))?;
                    }
                }
                wire::put_opt_time(w, expiry);
                Ok(())
            },
            wire::get_api_key,
        )
    }

    pub(crate) fn revoke_api_key(&mut self, id: ApiKeyId) -> Result<bool> {
        self.tx(
            op::REVOKE_API_KEY,
            |w| {
                w.bytes(&id.0);
                Ok(())
            },
            get_bool,
        )
    }

    pub(crate) fn revoke_session(&mut self, account: AccountId, id: SessionId) -> Result<bool> {
        self.tx(
            op::REVOKE_SESSION,
            |w| {
                wire::put_account(w, account);
                w.bytes(&id.0);
                Ok(())
            },
            get_bool,
        )
    }

    pub(crate) fn revoke(&mut self, token: &str) -> Result<bool> {
        self.tx(op::REVOKE, |w| put_str(w, token_text(token)), get_bool)
    }

    pub(crate) fn retire_decoy(&mut self, token: &str) -> Result<bool> {
        self.tx(
            op::RETIRE_DECOY,
            |w| put_str(w, token_text(token)),
            get_bool,
        )
    }
}

#[cfg(feature = "totp")]
impl RemoteStaged<'_> {
    pub(crate) fn add_totp(
        &mut self,
        account: AccountId,
    ) -> Result<crate::auth::totp::TotpEnrollment> {
        self.account_op(op::ADD_TOTP, account, wire::totp::get_enrollment)
    }

    fn code_op(&mut self, op: u16, account: AccountId, code: &str) -> Result<bool> {
        self.tx(
            op,
            |w| {
                wire::put_account(w, account);
                put_str(w, at_most(code, crate::auth::totp::DIGITS as usize))
            },
            get_bool,
        )
    }

    pub(crate) fn confirm_totp(&mut self, account: AccountId, code: &str) -> Result<bool> {
        self.code_op(op::CONFIRM_TOTP, account, code)
    }

    pub(crate) fn check_totp(&mut self, account: AccountId, code: &str) -> Result<bool> {
        self.code_op(op::CHECK_TOTP, account, code)
    }

    pub(crate) fn remove_totp(&mut self, account: AccountId) -> Result<bool> {
        self.account_op(op::REMOVE_TOTP, account, get_bool)
    }
}

#[cfg(feature = "device")]
impl RemoteStaged<'_> {
    pub(crate) fn bind_device(
        &mut self,
        account: AccountId,
        key: &crate::auth::device::DeviceKey,
    ) -> Result<crate::auth::device::DeviceId> {
        self.tx(
            op::BIND_DEVICE,
            |w| {
                wire::put_account(w, account);
                wire::device::put_key(w, key)
            },
            |r| Ok(crate::auth::device::DeviceId(r.fixed()?)),
        )
    }

    pub(crate) fn remove_device(
        &mut self,
        account: AccountId,
        id: crate::auth::device::DeviceId,
    ) -> Result<bool> {
        self.tx(
            op::REMOVE_DEVICE,
            |w| {
                wire::put_account(w, account);
                w.bytes(&id.0);
                Ok(())
            },
            get_bool,
        )
    }
}

#[cfg(feature = "passkey")]
use crate::auth::passkey::{MAX_AUTH_DATA, MAX_CLIENT_DATA, MAX_CREDENTIAL_ID, MAX_SIGNATURE};

#[cfg(feature = "passkey")]
impl RemoteStaged<'_> {
    pub(crate) fn passkey_registration(
        &mut self,
        account: AccountId,
    ) -> Result<crate::auth::passkey::PasskeyChallenge> {
        self.account_op(
            op::PASSKEY_REGISTRATION,
            account,
            wire::passkey::get_challenge,
        )
    }

    pub(crate) fn passkey_sign_in(&mut self) -> Result<crate::auth::passkey::PasskeyChallenge> {
        self.tx(
            op::PASSKEY_SIGN_IN,
            |_| Ok(()),
            wire::passkey::get_challenge,
        )
    }

    pub(crate) fn add_passkey(
        &mut self,
        account: AccountId,
        rp: &crate::auth::passkey::RelyingParty,
        registration: &crate::auth::passkey::PasskeyRegistration<'_>,
    ) -> Result<crate::auth::passkey::PasskeyId> {
        self.tx(
            op::ADD_PASSKEY,
            |w| {
                wire::put_account(w, account);
                wire::passkey::put_rp(w, rp)?;
                w.bytes32(bytes_at_most(
                    registration.client_data_json,
                    MAX_CLIENT_DATA,
                ))?;
                w.bytes32(bytes_at_most(
                    registration.authenticator_data,
                    MAX_AUTH_DATA,
                ))
            },
            |r| Ok(crate::auth::passkey::PasskeyId(r.fixed()?)),
        )
    }

    pub(crate) fn remove_passkey(
        &mut self,
        account: AccountId,
        id: crate::auth::passkey::PasskeyId,
    ) -> Result<bool> {
        self.tx(
            op::REMOVE_PASSKEY,
            |w| {
                wire::put_account(w, account);
                w.bytes(&id.0);
                Ok(())
            },
            get_bool,
        )
    }

    pub(crate) fn complete_passkey(
        &mut self,
        rp: &crate::auth::passkey::RelyingParty,
        assertion: &crate::auth::passkey::PasskeyAssertion<'_>,
        spec: SessionSpec,
    ) -> Result<Option<crate::auth::PasskeyOutcome>> {
        self.tx(
            op::COMPLETE_PASSKEY,
            |w| {
                wire::passkey::put_rp(w, rp)?;
                w.bytes32(bytes_at_most(assertion.credential_id, MAX_CREDENTIAL_ID))?;
                w.bytes32(bytes_at_most(assertion.client_data_json, MAX_CLIENT_DATA))?;
                w.bytes32(bytes_at_most(assertion.authenticator_data, MAX_AUTH_DATA))?;
                w.bytes32(bytes_at_most(assertion.signature, MAX_SIGNATURE))?;
                wire::put_spec(w, &spec)
            },
            wire::passkey::get_outcome,
        )
    }
}

#[cfg(feature = "totp")]
impl RemoteStaged<'_> {
    pub(crate) fn complete_second_factor(
        &mut self,
        challenge: &str,
        code: &str,
        spec: SessionSpec,
    ) -> Result<Option<(AccountId, Option<Token>)>> {
        self.tx(
            op::COMPLETE_SECOND_FACTOR,
            |w| {
                put_str(w, token_text(challenge))?;
                put_str(w, at_most(code, crate::auth::totp::DIGITS as usize))?;
                wire::put_spec(w, &spec)
            },
            wire::totp::get_second,
        )
    }
}

/// `text`, or the empty string in its place when it is longer than
/// `longest`, the most the auth process accepts for it: it refuses the
/// empty string, or finds nothing for it, as it does for the longer one.
/// So no request is longer than the longest values allowed make it,
/// whatever the application passes.
fn at_most(text: &str, longest: usize) -> &str {
    if text.len() > longest { "" } else { text }
}

/// `bytes`, or none in their place when longer than `longest`, as
/// [`at_most`] does for text: the auth process refuses both alike.
#[cfg(any(feature = "passkey", feature = "device"))]
fn bytes_at_most(bytes: &[u8], longest: usize) -> &[u8] {
    if bytes.len() > longest { &[] } else { bytes }
}

/// A token or an API key: no longer than one this version issues.
fn token_text(text: &str) -> &str {
    at_most(text, token::TEXT_LEN)
}

/// An identifier trimmed, as the auth process reads it, and no longer
/// than allowed.
fn identifier_text(text: &str) -> &str {
    at_most(text.trim(), MAX_IDENTIFIER)
}

/// A hashed password as an argument: the handle the auth process knows it
/// by, or (made by an embedded database) the hash itself.
fn put_password(w: &mut Writer<'_>, password: &HashedPassword) -> Result<()> {
    match &password.0 {
        Hashed::Phc(phc) => {
            w.u8(1);
            put_str(w, phc)
        }
        Hashed::Remote(handle) => {
            w.u8(2);
            w.bytes(&handle.id);
            Ok(())
        }
    }
}

impl Staged for RemoteStaged<'_> {
    fn engine(&self) -> EngineId {
        EngineId::AUTH
    }

    fn collection(&self) -> u32 {
        self.remote.collection
    }

    fn is_empty(&self) -> bool {
        self.empty
    }

    fn priority(&self) -> bool {
        self.priority
    }

    fn sealed(&self) -> bool {
        true
    }

    /// Kept for [`encode`](Self::encode), which checks and seals in one
    /// round trip.
    fn validate(&self, snapshot: Seq) -> std::result::Result<(), Conflict> {
        self.snapshot.store(snapshot, Ordering::Release);
        Ok(())
    }

    fn validate_reads(&self, snapshot: Seq) -> std::result::Result<(), Conflict> {
        if !self.serializable {
            return Ok(());
        }
        if !self.empty {
            // Checked with the sealing.
            self.check_reads.store(true, Ordering::Release);
            return Ok(());
        }
        if !self.touched {
            return Ok(());
        }
        // A part that only read gets no section: check here. An answer that
        // does not come counts as a conflict, so nothing unchecked lands.
        let (id, collection) = (self.id, self.remote.collection);
        let clear = self
            .remote
            .channel
            .request(op::TX_VALIDATE_READS, |w| {
                w.u64(id);
                w.u32(collection);
                w.u64(snapshot);
                Ok(())
            })
            .and_then(|reply| reply.decode(get_bool));
        match clear {
            Ok(true) => Ok(()),
            _ => Err(Conflict),
        }
    }

    /// Recorded by the auth process when it seals the section.
    fn reserve(&self, _seq: Seq) {}

    /// Check the writes (and reads, when serializable) against commits
    /// after the snapshot, seal the section for `seq`, and record the
    /// writes at `seq`: one round trip, inside the commit lock. A conflict
    /// comes back as [`Error::Conflict`], which the core retries.
    fn encode(&self, seq: Seq, out: &mut Vec<u8>) -> Result<()> {
        let (id, collection) = (self.id, self.remote.collection);
        let snapshot = self.snapshot.load(Ordering::Acquire);
        let reads = self.check_reads.load(Ordering::Acquire);
        let reply = self.remote.channel.request(op::TX_SEAL, |w| {
            w.u64(id);
            w.u32(collection);
            w.u64(snapshot);
            put_bool(w, reads);
            w.u64(seq);
            Ok(())
        })?;
        reply.decode(|r| {
            out.extend_from_slice(r.bytes32()?);
            Ok(())
        })
    }
}

impl Drop for RemoteStaged<'_> {
    fn drop(&mut self) {
        if self.touched {
            let id = self.id;
            self.remote.channel.send(op::TX_RELEASE, |w| {
                w.u64(id);
                Ok(())
            });
        }
    }
}

#[cfg(test)]
mod tests {
    /// Every string and byte string a request carries is bounded (see
    /// `at_most` and `bytes_at_most`): read from this file, so a request
    /// added later that sends one as the application passed it fails here.
    #[test]
    fn test_every_string_a_request_carries_is_bounded() {
        let source = include_str!("remote.rs");
        let needle = concat!("put_", "str(w, ");
        let bounded = ["at_most(", "token_text(", "identifier_text("];
        // Bounded otherwise: a backup's paths (by the system), a hash this
        // program made, a recovery code normalized, the empty string.
        let own = ["root)", "base)", "phc)", "normalized)", "\"\")"];
        let mut seen = 0;
        for (n, line) in source.lines().enumerate() {
            let Some(at) = line.find(needle) else {
                continue;
            };
            let sent = &line[at + needle.len()..];
            seen += 1;
            assert!(
                bounded.iter().chain(&own).any(|b| sent.starts_with(b)),
                "line {}: {}",
                n + 1,
                line.trim()
            );
        }
        assert!(seen > 20, "{seen}");
        // Byte strings: bounded, or made by this program (an engine's
        // definition, a section it sealed).
        let needle = concat!("w.", "bytes32(");
        let ok = ["bytes_at_most(", "definition)", "section.body)"];
        let mut seen = 0;
        for (n, line) in source.lines().enumerate() {
            let Some(at) = line.find(needle) else {
                continue;
            };
            let sent = &line[at + needle.len()..];
            seen += 1;
            assert!(
                ok.iter().any(|b| sent.starts_with(b)),
                "line {}: {}",
                n + 1,
                line.trim()
            );
        }
        assert!(seen >= 9, "{seen}");
    }
}
