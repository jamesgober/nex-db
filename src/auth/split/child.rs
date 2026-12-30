//! The auth process: hosts the realms' engines and serves the channel.
//!
//! It has no core and no log of its own. It loads the root key from the
//! source the hello names, checks it against `auth/key.check`, and opens
//! each realm's store where an embedded database keeps it, so a database
//! opens in either mode. The main thread reads requests: a session check,
//! which reads memory only, is answered there at once; everything else
//! goes to a pool of workers, so a password hash (tens of milliseconds)
//! never holds up a session check.

use std::{
    cell::RefCell,
    collections::{HashMap, VecDeque},
    io::{Read, Write},
    path::PathBuf,
    sync::{
        Arc, Condvar, Mutex, OnceLock, PoisonError, RwLock,
        atomic::{AtomicBool, Ordering},
    },
    time::{Duration, Instant},
};

use crypt_io::Zeroizing;

use super::{
    channel::{HELLO, hello_reply},
    op,
    wire::{self, ERR, FRAME_BUFFER, FrameReader, MAX_FRAME, OK, REQUEST_HEAD, get_bool, get_str},
};
use crate::{
    auth::{
        AuthEngine, AuthStaged, LocalTx, Policy,
        keys::ApiKeyId,
        types::{Hashed, HashedPassword, SessionId},
    },
    core::{
        catalog::DEFAULT_REALM,
        codec::{Reader, Writer},
        fs::{self, DirLock},
        keys::{self, Keys, Root},
        record::{SEALED, Section},
    },
    db::realm_keys,
    engine::{BackupSink, Engine, EngineId, Staged},
    error::{Error, Result},
};

/// Realms besides the default one.
const MAX_REALMS: usize = 15;
/// Password hashes held for the application at once.
const MAX_HASHES: usize = 4096;
/// How long a held hash stays usable.
const HASH_TTL: Duration = Duration::from_secs(10 * 60);
/// Transactions with staged work at once.
const MAX_TXS: usize = 65_536;

/// The engines the auth process hosts.
struct Host {
    dir: PathBuf,
    /// The root key and key ring: `None` while the database is sealed.
    root: RwLock<Option<Root>>,
    /// Where the root key comes from, to fetch it again at an unseal; a
    /// re-key changes it.
    keys: RwLock<Keys>,
    /// True from the start of a seal to the end of an unseal.
    sealed: AtomicBool,
    /// The content keys the application process asks for: derived from
    /// the root key at the open and at each re-key, and kept while sealed.
    #[cfg(feature = "content")]
    content: RwLock<crate::core::content_keys::ContentRoot>,
    max_sessions: usize,
    /// This process's part of the database's memory budget: its realms'
    /// block cache and write buffers.
    budget: crate::budget::Budget,
    auth: AuthEngine,
    realms: [OnceLock<AuthEngine>; MAX_REALMS],
    /// The password-hashing slots every realm here shares.
    hashing: Arc<crate::auth::Hashing>,
    hosting: Mutex<()>,
    /// A re-key prepared and not switched yet.
    rekeying: Mutex<Option<crate::auth::rekey::Prepared>>,
    /// A re-key made ready and not prepared yet.
    ready: Mutex<Option<crate::auth::rekey::Ready>>,
    _lock: DirLock,
}

/// What preparing a re-key returns: the next generation's content keys.
#[cfg(feature = "content")]
type NextContent = crate::core::content_keys::ContentRoot;
/// Without the content engine there are none.
#[cfg(not(feature = "content"))]
type NextContent = ();

/// The largest audit export the auth process sends: one frame holds it.
/// About 200,000 events of 80 bytes.
#[cfg(feature = "audit-export")]
const MAX_AUDIT_EXPORT: usize = 16 * 1024 * 1024;

impl Host {
    /// Open the default realm as the hello asks.
    fn open(hello: &[u8]) -> Result<Host> {
        let mut r = Reader::new(hello, HELLO, 0);
        let dir = PathBuf::from(get_str(&mut r)?);
        let keys = match r.u8()? {
            1 => Keys::in_directory(),
            2 => Keys::file(get_str(&mut r)?),
            3 => Keys::env(get_str(&mut r)?),
            #[cfg(feature = "vault")]
            4 => Keys::vault(get_str(&mut r)?),
            _ => return Err(Error::corrupt(HELLO, 0)),
        };
        let new_database = get_bool(&mut r)?;
        let max_sessions = usize::try_from(r.u64()?).unwrap_or(usize::MAX).max(1);
        // Checked before anything is opened: an application that speaks
        // other messages would read every later one wrongly.
        if r.is_empty() {
            return Err(super::older_peer(super::Peer::Application));
        }
        let protocol = r.u32()?;
        let version = get_str(&mut r)?;
        super::check_peer(super::Peer::Application, protocol, version)?;
        let budget = crate::budget::Budget::new(usize::try_from(r.u64()?).unwrap_or(usize::MAX));
        r.finish()?;
        let auth_dir = dir.join("auth");
        fs::create_dir(&auth_dir)?;
        let lock = crate::auth::lock_auth(&auth_dir)?;
        let root = keys::root_key(&keys, &auth_dir, new_database)?;
        // The checks the application process makes without split auth.
        // The auth process never opens a replica, nor accepts.
        keys::check_ring_at_open(root.ring.as_ref(), new_database, false)?;
        #[cfg(feature = "content")]
        let content = crate::core::content_keys::ContentRoot::of(&root);
        // Sealed: the key is checked above, then dropped.
        let sealed = crate::auth::is_sealed(&auth_dir);
        let root = (!sealed).then_some(root);
        let auth = AuthEngine::open(
            &auth_dir.join("accounts"),
            root.as_ref()
                .map(|root| realm_keys(root, DEFAULT_REALM.id))
                .as_ref(),
            DEFAULT_REALM.id,
            max_sessions,
            budget.store_config(budget.shares(1, 0)),
        )?;
        let hashing = Arc::new(crate::auth::Hashing::for_auth_process());
        let auth = auth.with_hashing(&hashing);
        Ok(Host {
            dir,
            root: RwLock::new(root),
            keys: RwLock::new(keys),
            sealed: AtomicBool::new(sealed),
            #[cfg(feature = "content")]
            content: RwLock::new(content),
            max_sessions,
            budget,
            auth,
            realms: [const { OnceLock::new() }; MAX_REALMS],
            hashing,
            hosting: Mutex::new(()),
            rekeying: Mutex::new(None),
            ready: Mutex::new(None),
            _lock: lock,
        })
    }

    fn engine(&self, collection: u32) -> Result<&AuthEngine> {
        if collection == DEFAULT_REALM.id {
            return Ok(&self.auth);
        }
        self.realms
            .iter()
            .filter_map(OnceLock::get)
            .find(|e| e.collection() == collection)
            .ok_or(Error::invalid("realm", "not hosted by the auth process"))
    }

    /// Open realm `collection` when it is new, then take `definition` as
    /// its policy: as the embedded database hosts a realm.
    fn host(&self, collection: u32, definition: &[u8]) -> Result<()> {
        let _hosting = self.hosting.lock().unwrap_or_else(PoisonError::into_inner);
        if let Ok(engine) = self.engine(collection) {
            return engine.adopt(definition);
        }
        let dir = self.dir.join("auth").join("realms");
        fs::create_dir(&dir)?;
        let dir = dir.join(collection.to_string());
        fs::create_dir(&dir)?;
        // Sealed, the realm opens without its keys, as every other did.
        let root = if self.sealed.load(Ordering::Acquire) {
            None
        } else {
            let root = self.root.read().unwrap_or_else(PoisonError::into_inner);
            Some(realm_keys(
                root.as_ref().ok_or(Error::KeyUnavailable)?,
                collection,
            ))
        };
        let slot = self
            .realms
            .iter()
            .find(|s| s.get().is_none())
            .ok_or(Error::invalid(
                "collections",
                "at most 15 realms and 15 spaces besides the defaults",
            ))?;
        // The write buffers are divided across every realm open here, this
        // one too.
        let stores = 2 + self.realms.iter().filter(|s| s.get().is_some()).count();
        let shares = self.budget.shares(stores, 0);
        let engine = AuthEngine::open(
            &dir.join("accounts"),
            root.as_ref(),
            collection,
            self.max_sessions,
            self.budget.store_config(shares),
        )?
        .with_hashing(&self.hashing);
        engine.adopt(definition)?;
        slot.set(engine)
            .map_err(|_| Error::invalid("collections", "hosted twice"))?;
        let mut first = Ok(());
        let _ = self.each(&mut |engine| {
            let done = engine.set_shares(shares);
            if first.is_ok() {
                first = done;
            }
            Ok(())
        });
        first
    }
}

impl Host {
    /// Every realm, the default first.
    fn each(&self, f: &mut dyn FnMut(&AuthEngine) -> Result<()>) -> Result<()> {
        for engine in
            std::iter::once(&self.auth).chain(self.realms.iter().filter_map(OnceLock::get))
        {
            f(engine)?;
        }
        Ok(())
    }

    /// Start a seal: new realms open sealed and auth commits are refused;
    /// then wait for the auth commits under way.
    fn seal_begin(&self) -> Result<()> {
        {
            let _hosting = self.hosting.lock().unwrap_or_else(PoisonError::into_inner);
            self.sealed.store(true, Ordering::Release);
            self.each(&mut |engine| {
                engine.seal_begin_flag();
                Ok(())
            })?;
        }
        self.each(&mut |engine| {
            engine.wait_idle();
            Ok(())
        })
    }

    /// Finish a seal, after its checkpoint: the sealed mark, then every key
    /// dropped.
    fn seal_finish(&self) -> Result<()> {
        let _hosting = self.hosting.lock().unwrap_or_else(PoisonError::into_inner);
        crate::auth::mark_sealed(&self.dir.join("auth"))?;
        self.each(&mut |engine| {
            engine.seal_finish();
            Ok(())
        })?;
        drop(
            self.root
                .write()
                .unwrap_or_else(PoisonError::into_inner)
                .take(),
        );
        Ok(())
    }

    /// Drop every key from memory, with no checkpoint, mark, or other
    /// write: the application process's restore pass did not end well and
    /// a seal could not be written. The next open applies the removals.
    fn drop_keys(&self) {
        let _hosting = self.hosting.lock().unwrap_or_else(PoisonError::into_inner);
        self.sealed.store(true, Ordering::Release);
        let _ = self.each(&mut |engine| {
            engine.seal_begin_flag();
            engine.seal_finish();
            Ok(())
        });
        drop(
            self.root
                .write()
                .unwrap_or_else(PoisonError::into_inner)
                .take(),
        );
    }

    /// Prepare a re-key of every realm under the root key from `keys`, with
    /// the application process's `spaces` keys in the key ring beside the
    /// realms', and `switched` as the switch position. Returns the next
    /// generation's content keys.
    fn rekey_ready(&self, keys: &Keys) -> Result<()> {
        let _hosting = self.hosting.lock().unwrap_or_else(PoisonError::into_inner);
        if self.sealed.load(Ordering::Acquire) {
            return Err(Error::Sealed);
        }
        let mut rekeying = self.rekeying.lock().unwrap_or_else(PoisonError::into_inner);
        if rekeying.take().is_some() {
            crate::auth::rekey::drop_prepared(&|f| self.each(f))?;
        }
        drop(rekeying);
        let ready = crate::auth::rekey::ready(
            &self.dir.join("auth"),
            &self.root,
            &self.keys,
            keys,
            &|f| self.each(f),
        )?;
        *self.ready.lock().unwrap_or_else(PoisonError::into_inner) = Some(ready);
        Ok(())
    }

    /// Prepare the re-key made ready, with the application process's
    /// `spaces` keys in the key ring beside the realms', and `switched` as
    /// the switch position. Returns the next generation's content keys.
    fn rekey_prepare(
        &self,
        spaces: Vec<(u32, crate::core::keys::Retiring)>,
        switched: crate::core::record::Seq,
    ) -> Result<NextContent> {
        let _hosting = self.hosting.lock().unwrap_or_else(PoisonError::into_inner);
        if self.sealed.load(Ordering::Acquire) {
            return Err(Error::Sealed);
        }
        let mut rekeying = self.rekeying.lock().unwrap_or_else(PoisonError::into_inner);
        if rekeying.take().is_some() {
            crate::auth::rekey::drop_prepared(&|f| self.each(f))?;
        }
        let ready = self
            .ready
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .take()
            .ok_or_else(|| Error::invalid("keys", "no re-key ready"))?;
        let prepared = crate::auth::rekey::prepare(
            &self.root,
            ready,
            &|f| self.each(f),
            crate::replica::KEY_LABEL,
            spaces,
            switched,
        )?;
        #[cfg(feature = "content")]
        let content = crate::core::content_keys::ContentRoot::of(prepared.next());
        #[cfg(not(feature = "content"))]
        let content = ();
        *rekeying = Some(prepared);
        Ok(content)
    }

    /// The prepared re-key's switch: the key ring, every realm's next
    /// generation's files in place, then a pass seals the stores again.
    fn rekey_switch(&self) -> Result<()> {
        let _hosting = self.hosting.lock().unwrap_or_else(PoisonError::into_inner);
        let prepared = self
            .rekeying
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .take()
            .ok_or_else(|| Error::invalid("keys", "no re-key prepared"))?;
        crate::auth::rekey::switch(
            &self.dir.join("auth"),
            &self.root,
            &self.keys,
            prepared,
            &|f| self.each(f),
        )?;
        #[cfg(feature = "content")]
        if let Some(root) = self
            .root
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .as_ref()
        {
            *self.content.write().unwrap_or_else(PoisonError::into_inner) =
                crate::core::content_keys::ContentRoot::of(root);
        }
        crash_point!();
        crate::auth::rekey::reseal(&|f| self.each(f))
    }

    /// The prepared re-key will not switch: what it prepared goes.
    fn rekey_drop(&self) -> Result<()> {
        let _hosting = self.hosting.lock().unwrap_or_else(PoisonError::into_inner);
        drop(
            self.ready
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .take(),
        );
        drop(
            self.rekeying
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .take(),
        );
        crate::auth::rekey::drop_prepared(&|f| self.each(f))
    }

    /// Retire the previous key generation when nothing is under it, in the
    /// realms and, as `spaces_ready` says, in the spaces. True when it did.
    fn retire(&self, floor: crate::core::record::Seq, spaces_ready: bool) -> Result<bool> {
        // Split auth has no replicas.
        let retired = crate::auth::rekey::retire(
            &self.dir.join("auth"),
            &self.root,
            floor,
            false,
            &|f| self.each(f),
            spaces_ready,
            // The application process counted its spaces before it asked.
            &|| Ok(false),
        )?;
        #[cfg(feature = "content")]
        if retired {
            let mut content = self.content.write().unwrap_or_else(PoisonError::into_inner);
            *content = content.without_retiring();
        }
        Ok(retired)
    }

    /// Unseal (the root key fetched again), or undo a seal that failed
    /// before its keys were dropped (the root key still held).
    fn unseal(&self) -> Result<()> {
        let _hosting = self.hosting.lock().unwrap_or_else(PoisonError::into_inner);
        let auth_dir = self.dir.join("auth");
        let held = self
            .root
            .write()
            .unwrap_or_else(PoisonError::into_inner)
            .take();
        let was_held = held.is_some();
        let root = match held {
            Some(root) => root,
            None => {
                let keys = self
                    .keys
                    .read()
                    .unwrap_or_else(PoisonError::into_inner)
                    .clone();
                keys::root_key(&keys, &auth_dir, false)?
            }
        };
        let done = self
            .each(&mut |engine| engine.unseal(&realm_keys(&root, engine.collection())))
            .and_then(|()| crate::auth::clear_sealed(&auth_dir));
        // A failed unseal keeps no key it fetched, and seals again the
        // realms it unsealed; a failed undo keeps the one it held.
        if done.is_ok() || was_held {
            *self.root.write().unwrap_or_else(PoisonError::into_inner) = Some(root);
        } else {
            let _ = self.each(&mut |engine| {
                engine.seal_finish();
                Ok(())
            });
        }
        done?;
        self.sealed.store(false, Ordering::Release);
        self.each(&mut |engine| {
            engine.resume();
            Ok(())
        })
    }
}

/// A password hash held for the application.
struct Held {
    phc: Zeroizing<String>,
    made: Instant,
}

/// What the requests share.
struct State<'h> {
    host: &'h Host,
    txs: Mutex<HashMap<u64, Arc<Mutex<AuthStaged<'h>>>>>,
    hashes: Mutex<HashMap<[u8; 16], Held>>,
    out: Mutex<Box<dyn Write + Send>>,
}

impl<'h> State<'h> {
    /// Write one response. A failed write means the application is gone;
    /// its input ends next, and the process with it.
    fn reply(&self, id: u64, status: u8, body: &[u8]) {
        write_reply(&self.out, id, status, body);
    }

    /// Serve one request. A panic ends the process: the application sees
    /// the channel close and stops writes, rather than talk to a process in
    /// an unknown state.
    fn serve(&self, id: u64, op: u16, payload: &[u8]) {
        let outcome = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let mut body = kept(|kept| std::mem::take(&mut kept.body)).unwrap_or_default();
            if body.capacity() < FRAME_BUFFER {
                body.reserve_exact(FRAME_BUFFER);
            }
            let status = self.handle(op, payload, &mut body);
            (status, body)
        }));
        match outcome {
            Ok((status, mut body)) => {
                self.reply(id, status, &body);
                wire::wipe_frame(&mut body);
                let _ = kept(move |kept| kept.body = body);
            }
            Err(_) => std::process::abort(),
        }
    }

    /// Run `op`; its result, or its error, goes into `body`.
    fn handle(&self, op: u16, payload: &[u8], body: &mut Vec<u8>) -> u8 {
        let mut r = Reader::new(payload, "a request to the auth process", 0);
        if op::is_tx(op) {
            return self.tx(op, &mut r, body);
        }
        let mut w = Writer::new(body);
        match self.request(op, &mut r, &mut w).and_then(|()| r.finish()) {
            Ok(()) => OK,
            Err(err) => {
                body.clear();
                wire::put_error(&mut Writer::new(body), &err);
                ERR
            }
        }
    }

    fn request(&self, op: u16, r: &mut Reader<'_>, w: &mut Writer<'_>) -> Result<()> {
        match op {
            op::HASH => return self.hash(r, w),
            op::FORGET_HASH => {
                let id = r.fixed::<16>()?;
                let _ = self.hashes().remove(&id);
                return Ok(());
            }
            op::TX_VALIDATE_READS => {
                let id = r.u64()?;
                let _collection = r.u32()?;
                let snapshot = r.u64()?;
                let clear = match self.txs().get(&id).cloned() {
                    Some(tx) => tx
                        .lock()
                        .unwrap_or_else(PoisonError::into_inner)
                        .validate_reads(snapshot)
                        .is_ok(),
                    None => true,
                };
                wire::put_bool(w, clear);
                return Ok(());
            }
            op::TX_SEAL => return self.seal(r, w),
            op::TX_RELEASE => {
                let id = r.u64()?;
                let _ = self.txs().remove(&id);
                return Ok(());
            }
            _ => {}
        }
        let collection = r.u32()?;
        match op {
            op::HOST => return self.host.host(collection, r.bytes32()?),
            op::SEAL_AUDIT => {
                let from = r.u64()?;
                r.finish()?;
                self.host.engine(collection)?.seal_audit_from(from);
                return Ok(());
            }
            #[cfg(feature = "audit-export")]
            op::AUDIT_KEY => {
                let engine = self.host.engine(collection)?;
                w.bytes(&crate::auth::export::public_key(
                    &engine.unsealed()?.audit_sign,
                )?);
                return Ok(());
            }
            #[cfg(feature = "audit-export")]
            op::AUDIT_EXPORT => {
                use std::ops::Bound;
                let (first, end) = (r.u64()?, r.u64()?);
                let bytes = self
                    .host
                    .engine(collection)?
                    .audit_export((Bound::Included(&first), Bound::Excluded(&end)))?
                    .to_bytes();
                // The reply must fit in one frame.
                if bytes.len() > MAX_AUDIT_EXPORT {
                    return Err(Error::invalid(
                        "audit export",
                        "over 16 MiB with split auth: export a smaller range",
                    ));
                }
                return w.bytes32(&bytes);
            }
            op::SEALED => {
                wire::put_bool(w, self.host.sealed.load(Ordering::Acquire));
                return Ok(());
            }
            op::SEAL_BEGIN => return self.host.seal_begin(),
            op::SEAL_FINISH => return self.host.seal_finish(),
            op::DROP_KEYS => {
                self.host.drop_keys();
                return Ok(());
            }
            op::UNSEAL => return self.host.unseal(),
            op::REKEY_READY => {
                let kind = r.u8()?;
                let name = if kind == 1 { None } else { Some(get_str(r)?) };
                let keys = Keys::from_wire(kind, name)?;
                r.finish()?;
                return self.host.rekey_ready(&keys);
            }
            op::REKEY => {
                #[cfg(feature = "content")]
                let spaces = crate::core::content_keys::get_retiring(r)?;
                #[cfg(not(feature = "content"))]
                let spaces = Vec::new();
                let switched = r.u64()?;
                r.finish()?;
                let next = self.host.rekey_prepare(spaces, switched)?;
                #[cfg(feature = "content")]
                next.put(w)?;
                #[cfg(not(feature = "content"))]
                let () = next;
                return Ok(());
            }
            op::REKEY_SWITCH => {
                r.finish()?;
                return self.host.rekey_switch();
            }
            op::REKEY_DROP => {
                r.finish()?;
                return self.host.rekey_drop();
            }
            op::RETIRE => {
                let floor = r.u64()?;
                let spaces_ready = get_bool(r)?;
                r.finish()?;
                wire::put_bool(w, self.host.retire(floor, spaces_ready)?);
                return Ok(());
            }
            #[cfg(feature = "content")]
            op::CONTENT_KEYS => {
                r.finish()?;
                return self
                    .host
                    .content
                    .read()
                    .unwrap_or_else(PoisonError::into_inner)
                    .put(w);
            }
            _ => {}
        }
        let engine = self.host.engine(collection)?;
        match op {
            op::APPLY => {
                let seq = r.u64()?;
                let section = Section {
                    engine: EngineId::AUTH,
                    format: r.u16()?,
                    flags: r.u8()?,
                    collection: r.u32()?,
                    body: r.bytes32()?,
                };
                let before = engine.policy();
                let mut changes = Vec::new();
                engine.apply(seq, &section, &mut changes)?;
                wire::put_bool(w, !Arc::ptr_eq(&before, &engine.policy()));
                w.u32(
                    u32::try_from(changes.len())
                        .map_err(|_| Error::invalid("changes", "too many"))?,
                );
                for change in &changes {
                    wire::put_change(w, change)?;
                }
            }
            op::DURABLE => w.u64(engine.durable_through()),
            op::STATE_FACT => w.u64(engine.state_fact().map_or(0, |(_, fact)| fact.floor)),
            op::HOLDS_STATE => w.u8(u8::from(engine.holds_state())),
            op::CHECKPOINT => w.u64(engine.checkpoint(r.u64()?)?),
            op::RECLAIM => engine.reclaim(r.u64()?),
            op::COMPACT => engine.compact()?,
            op::BACKUP => {
                let root = PathBuf::from(get_str(r)?);
                let base = PathBuf::from(get_str(r)?);
                let keys_only = get_bool(r)?;
                let dir = base.parent().map(std::path::Path::to_path_buf);
                let mut sink = crate::backup::Sink::new(&root, base, keys_only);
                sink.pass = crate::engine::KeysPass::from_byte(r.u8()?)?;
                sink.began_sealed = match r.u8()? {
                    0 => None,
                    1 => Some(false),
                    2 => Some(true),
                    _ => return Err(Error::corrupt("a backup message", 0)),
                };
                // Protocol 6: under the backup's record, a key file's new
                // digest goes ahead of it, under the key this process
                // holds.
                let (pass, base_seq, from) = (r.u64()?, r.u64()?, r.u64()?);
                #[cfg(not(feature = "content"))]
                let _ = (pass, base_seq, from);
                #[cfg(feature = "content")]
                if pass > 0 {
                    let dir = dir
                        .clone()
                        .ok_or_else(|| Error::corrupt("a backup message", 0))?;
                    let id = keys::read_id(&root.join("auth"))?;
                    let key = self
                        .host
                        .content
                        .read()
                        .unwrap_or_else(std::sync::PoisonError::into_inner)
                        .state_keys(&id)
                        .current;
                    sink.pending = Some(crate::backup_record::PendingWriter {
                        dir,
                        key: crate::backup_record::backup_key(&key),
                        base: base_seq,
                        from,
                        pass,
                    });
                }
                engine.backup(&mut sink)?;
                if collection == DEFAULT_REALM.id {
                    // The root key file, when it lives in the directory:
                    // copied here, so the application never reads it.
                    sink.file(&root.join("auth").join(keys::KEY_FILE))?;
                }
                let (items, damaged) = sink.into_items();
                w.u32(
                    u32::try_from(items.len())
                        .map_err(|_| Error::invalid("backup", "too many files"))?,
                );
                for (kind, path) in &items {
                    w.u8(*kind);
                    wire::put_str(w, path)?;
                }
                // Protocol 5: the damaged slots it found, for the
                // application's observer.
                w.u32(
                    u32::try_from(damaged.len())
                        .map_err(|_| Error::invalid("backup", "too many slots"))?,
                );
                for (path, slot, kept) in &damaged {
                    wire::put_str(w, crate::auth::split::remote::utf8(path)?)?;
                    w.u32(*slot);
                    wire::put_bool(w, *kept);
                }
            }
            op::REPORTS => {
                let mut events = Vec::new();
                engine.compaction_failures(&mut |event| events.push(event));
                w.u32(
                    u32::try_from(events.len())
                        .map_err(|_| Error::invalid("reports", "too many"))?,
                );
                for event in &events {
                    wire::put_event(w, event)?;
                }
            }
            op::BACKUP_CHECK => {
                let root = PathBuf::from(get_str(r)?);
                let base = PathBuf::from(get_str(r)?);
                engine.backup_check(&crate::backup::Sink::new(&root, base, true))?;
            }
            op::VALIDATE => {
                let (validation, decoy) = engine.validate_checked(get_str(r)?)?;
                wire::put_checked_validation(w, &validation, decoy)?;
            }
            op::CHECK => {
                let identifier = get_str(r)?;
                let password = get_str(r)?;
                wire::put_checked(w, &engine.check(identifier, password)?);
            }
            op::CLEAR_FAILURES => engine.clear_failures(r.fixed()?),
            op::COUNT_FAILURE => {
                let key = r.fixed()?;
                w.u64(engine.count_failure(key, r.u64()?).unwrap_or(0));
            }
            op::LOCKED_UNTIL => {
                let key = r.fixed()?;
                w.u64(engine.locked_until(key, r.u64()?).unwrap_or(0));
            }
            op::NEEDS_SECOND_FACTOR => {
                wire::put_bool(w, engine.needs_second_factor(wire::get_account(r)?)?);
            }
            op::ACCOUNT_VIEW => {
                let account = wire::get_account(r)?;
                let at = if get_bool(r)? { Some(r.u64()?) } else { None };
                wire::put_view(w, engine.account_view(account, at)?.as_ref())?;
            }
            op::ACCOUNT_NAMED => {
                wire::put_opt_account(w, engine.account_named(get_str(r)?)?);
            }
            op::ACCOUNT_EXTERNAL => {
                let provider = get_str(r)?;
                wire::put_opt_account(w, engine.account_external(provider, get_str(r)?)?);
            }
            op::SESSIONS => {
                wire::put_session_infos(w, &engine.session_list(wire::get_account(r)?)?)?;
            }
            op::API_KEY_CHECK => wire::put_key_check(w, &engine.api_key_check(get_str(r)?)?)?,
            op::API_KEYS => {
                wire::put_key_infos(w, &engine.api_key_list(wire::get_account(r)?)?)?;
            }
            #[cfg(feature = "passkey")]
            op::PASSKEYS => {
                wire::passkey::put_passkey_infos(w, &engine.passkey_list(wire::get_account(r)?)?)?;
            }
            #[cfg(feature = "device")]
            op::DEVICES => {
                wire::device::put_infos(w, &engine.device_list(wire::get_account(r)?)?)?;
            }
            #[cfg(feature = "device")]
            op::DEVICE_CHALLENGE => {
                let (challenge, decoy) = engine.device_challenge(get_str(r)?)?;
                wire::device::put_challenge(w, challenge.as_ref(), decoy);
            }
            #[cfg(feature = "device")]
            op::PROVE_DEVICE => {
                let token = get_str(r)?;
                let challenge = r.fixed::<32>()?;
                let signature = r.bytes32()?;
                let (validation, event) = engine.prove_device(token, &challenge, signature)?;
                wire::device::put_proof(w, &validation, event)?;
            }
            op::POLICY => {
                let policy: Arc<Policy> = engine.policy();
                w.bytes32(&policy.encode()?)?;
            }
            _ => return Err(Error::invalid("request", "not one the auth process knows")),
        }
        Ok(())
    }

    fn hashes(&self) -> std::sync::MutexGuard<'_, HashMap<[u8; 16], Held>> {
        self.hashes.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn txs(&self) -> std::sync::MutexGuard<'_, HashMap<u64, Arc<Mutex<AuthStaged<'h>>>>> {
        self.txs.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Hash a password and hold the hash under a new random handle.
    fn hash(&self, r: &mut Reader<'_>, w: &mut Writer<'_>) -> Result<()> {
        let _collection = r.u32()?;
        let password = get_str(r)?;
        let hashed = self.host.auth.hash_password(password)?;
        let phc = Zeroizing::new(hashed.phc()?.to_owned());
        let random =
            crypt_io::generate_key().map_err(|e| Error::storage("drawing random bytes", e))?;
        let mut id = [0u8; 16];
        id.copy_from_slice(&random[..16]);
        let mut hashes = self.hashes();
        if hashes.len() >= MAX_HASHES {
            hashes.retain(|_, held| held.made.elapsed() < HASH_TTL);
            if hashes.len() >= MAX_HASHES {
                return Err(Error::Busy {
                    what: "password hashing",
                });
            }
        }
        let _ = hashes.insert(
            id,
            Held {
                phc,
                made: Instant::now(),
            },
        );
        w.bytes(&id);
        Ok(())
    }

    /// The hashed password an argument names: a held hash, or one sent
    /// whole.
    fn password(&self, r: &mut Reader<'_>) -> Result<HashedPassword> {
        let phc = match r.u8()? {
            1 => get_str(r)?.to_owned(),
            2 => {
                let id = r.fixed::<16>()?;
                let mut hashes = self.hashes();
                match hashes.get(&id) {
                    Some(held) if held.made.elapsed() < HASH_TTL => held.phc.as_str().to_owned(),
                    Some(_) => {
                        let _ = hashes.remove(&id);
                        return Err(expired());
                    }
                    None => return Err(expired()),
                }
            }
            _ => return Err(Error::corrupt("a request to the auth process", 0)),
        };
        Ok(HashedPassword(Hashed::Phc(phc)))
    }

    /// Check a transaction's staged work against commits after its
    /// snapshot, seal its section for `seq`, and record its writes at
    /// `seq`.
    fn seal(&self, r: &mut Reader<'_>, w: &mut Writer<'_>) -> Result<()> {
        let id = r.u64()?;
        let _collection = r.u32()?;
        let snapshot = r.u64()?;
        let reads = get_bool(r)?;
        let seq = r.u64()?;
        let tx = self
            .txs()
            .get(&id)
            .cloned()
            .ok_or(Error::invalid("transaction", "unknown to the auth process"))?;
        let staged = tx.lock().unwrap_or_else(PoisonError::into_inner);
        if staged.validate(snapshot).is_err() || (reads && staged.validate_reads(snapshot).is_err())
        {
            return Err(Error::Conflict);
        }
        let mut sealed = Vec::with_capacity(1024);
        staged.encode(seq, &mut sealed)?;
        staged.reserve(seq);
        w.bytes32(&sealed)
    }

    /// A transaction operation. The reply leads with the staged work's
    /// flags, error or not: bit 0 nothing staged, bit 1 priority class.
    fn tx(&self, op: u16, r: &mut Reader<'_>, body: &mut Vec<u8>) -> u8 {
        let mut flags = 1u8;
        // Holds new tokens, API keys, recovery codes and TOTP secrets: wiped
        // when dropped, and large enough that none of those makes it grow
        // (growing leaves the old copy behind).
        let mut result = Zeroizing::new(Vec::with_capacity(1024));
        let outcome = (|| -> Result<()> {
            let id = r.u64()?;
            let collection = r.u32()?;
            let serializable = get_bool(r)?;
            let engine = self.host.engine(collection)?;
            let tx = {
                let mut txs = self.txs();
                match txs.get(&id) {
                    Some(tx) => Arc::clone(tx),
                    None => {
                        if txs.len() >= MAX_TXS {
                            return Err(Error::Busy {
                                what: "the auth process's transactions",
                            });
                        }
                        let tx = Arc::new(Mutex::new(
                            AuthStaged::new(engine).serializable(serializable),
                        ));
                        let _ = txs.insert(id, Arc::clone(&tx));
                        tx
                    }
                }
            };
            let mut staged = tx.lock().unwrap_or_else(PoisonError::into_inner);
            let done = self.tx_op(
                op,
                r,
                &mut LocalTx {
                    staged: &mut staged,
                },
                &mut result,
            );
            flags = u8::from(staged.is_empty()) | (u8::from(staged.priority()) << 1);
            done?;
            r.finish()
        })();
        body.push(flags);
        match outcome {
            Ok(()) => {
                body.extend_from_slice(&result);
                OK
            }
            Err(err) => {
                wire::put_error(&mut Writer::new(body), &err);
                ERR
            }
        }
    }

    fn tx_op(
        &self,
        op: u16,
        r: &mut Reader<'_>,
        tx: &mut LocalTx<'_, '_>,
        out: &mut Vec<u8>,
    ) -> Result<()> {
        let mut w = Writer::new(out);
        let w = &mut w;
        match op {
            op::CREATE_ACCOUNT => {
                let identifier = get_str(r)?;
                let password = self.password(r)?;
                wire::put_account(w, tx.create_account(identifier, &password)?);
            }
            op::ISSUE_SESSION => {
                let account = wire::get_account(r)?;
                let spec = wire::get_spec(r)?;
                wire::put_token(w, &tx.issue_session(account, spec)?)?;
            }
            op::ISSUE_SESSION_WITH_ID => {
                let account = wire::get_account(r)?;
                let spec = wire::get_spec(r)?;
                let (token, id) = tx.issue_session_with_id(account, spec)?;
                wire::put_token(w, &token)?;
                w.bytes(&id.0);
            }
            op::PLANT_DECOY => wire::put_token(w, &tx.plant_decoy()?)?,
            op::MARK_REKEYED => tx.mark_rekeyed()?,
            op::SINGLE_USE_TOKEN | op::STAGE_SINGLE_USE => {
                let purpose = wire::get_purpose(r)?;
                let account = wire::get_account(r)?;
                let ttl = wire::get_duration(r)?;
                let token = if op == op::SINGLE_USE_TOKEN {
                    tx.single_use_token(purpose, account, ttl)?
                } else {
                    tx.stage_single_use(purpose, account, ttl)?
                };
                wire::put_token(w, &token)?;
            }
            op::ISSUE_SESSION_MARKED => {
                let mark = wire::get_mark(r)?;
                let spec = wire::get_spec(r)?;
                wire::put_opt_token(w, tx.issue_session_marked(&mark, spec)?.as_ref())?;
            }
            op::STAGE_CHALLENGE_MARKED => {
                let mark = wire::get_mark(r)?;
                wire::put_opt_token(w, tx.stage_challenge_marked(&mark)?.as_ref())?;
            }
            op::REDEEM => {
                let token = get_str(r)?;
                let purpose = wire::get_purpose(r)?;
                wire::put_opt_account(w, tx.redeem(token, purpose)?);
            }
            op::REVOKE_ALL => w.u32(tx.revoke_all(wire::get_account(r)?)?),
            op::ROTATE => wire::put_token(w, &tx.rotate(get_str(r)?)?)?,
            op::REVOKE_REUSED => wire::put_opt_account(w, tx.revoke_reused(get_str(r)?)?),
            op::SET_STANDING => {
                let account = wire::get_account(r)?;
                let standing = wire::get_standing(r)?;
                let by = wire::get_opt_account(r)?;
                tx.set_standing(account, standing, by)?;
            }
            op::ERASE_ACCOUNT => tx.erase_account(wire::get_account(r)?)?,
            op::REAPPLY => {
                let seq = r.u64()?;
                let format = r.u16()?;
                let flags = r.u8()?;
                if flags & !SEALED != 0 {
                    return Err(Error::corrupt("a log section (flags)", seq));
                }
                let section = Section {
                    engine: EngineId::AUTH,
                    format,
                    flags,
                    collection: r.u32()?,
                    body: r.bytes32()?,
                };
                // The accounts whose change could not be read so far: the
                // parent refuses the open while any is left at the end.
                // Then those whose second factor was removed again so far
                // and that no later commit erases: the parent raises an
                // event for each once every commit is staged.
                let (left, removed) = tx.reapply(seq, &section)?;
                let too_long = |_| Error::invalid("reply", "too long");
                w.u16(u16::try_from(left.len()).map_err(too_long)?);
                for (account, last, live) in left {
                    wire::put_account(w, account);
                    w.u64(last);
                    w.u8(u8::from(live));
                }
                w.u16(u16::try_from(removed.len()).map_err(too_long)?);
                for account in removed {
                    wire::put_account(w, account);
                }
            }
            op::SET_PASSWORD => {
                let account = wire::get_account(r)?;
                let password = self.password(r)?;
                tx.set_password(account, &password)?;
            }
            op::ADD_IDENTIFIER => {
                let account = wire::get_account(r)?;
                tx.add_identifier(account, get_str(r)?)?;
            }
            op::REMOVE_IDENTIFIER => {
                let account = wire::get_account(r)?;
                wire::put_bool(w, tx.remove_identifier(account, get_str(r)?)?);
            }
            op::LINK_EXTERNAL => {
                let account = wire::get_account(r)?;
                let provider = get_str(r)?;
                tx.link_external(account, provider, get_str(r)?)?;
            }
            op::UNLINK_EXTERNAL => {
                let account = wire::get_account(r)?;
                let provider = get_str(r)?;
                wire::put_bool(w, tx.unlink_external(account, provider, get_str(r)?)?);
            }
            op::DEFINE_ROLE => w.u32(tx.define_role(wire::get_role(r)?)?.get()),
            op::ASSIGN_ROLES => {
                let account = wire::get_account(r)?;
                tx.assign_roles(account, &wire::get_roles(r)?)?;
            }
            op::NEW_RECOVERY_CODES => {
                wire::put_codes(w, &tx.new_recovery_codes(wire::get_account(r)?)?)?;
            }
            op::USE_RECOVERY_CODE => {
                let account = wire::get_account(r)?;
                wire::put_bool(w, tx.use_recovery_code(account, get_str(r)?)?);
            }
            op::CREATE_API_KEY => {
                let account = wire::get_account(r)?;
                let n = r.u32()? as usize;
                let mut scopes = Vec::with_capacity(n.min(64));
                for _ in 0..n {
                    scopes.push(get_str(r)?);
                }
                let expiry = wire::get_opt_time(r)?;
                wire::put_api_key(w, &tx.create_api_key(account, &scopes, expiry)?)?;
            }
            op::REVOKE_API_KEY => {
                wire::put_bool(w, tx.revoke_api_key(ApiKeyId(r.fixed()?))?);
            }
            op::REVOKE_SESSION => {
                let account = wire::get_account(r)?;
                wire::put_bool(w, tx.revoke_session(account, SessionId(r.fixed()?))?);
            }
            op::REVOKE => wire::put_bool(w, tx.revoke(get_str(r)?)?),
            op::RETIRE_DECOY => wire::put_bool(w, tx.retire_decoy(get_str(r)?)?),
            #[cfg(feature = "device")]
            op::BIND_DEVICE => {
                let account = wire::get_account(r)?;
                let key = wire::device::get_key(r)?;
                w.bytes(&tx.bind_device(account, &key)?.0);
            }
            #[cfg(feature = "device")]
            op::REMOVE_DEVICE => {
                let account = wire::get_account(r)?;
                wire::put_bool(w, tx.remove_device(account, r.fixed()?)?);
            }
            #[cfg(any(feature = "totp", feature = "passkey"))]
            _ => return mfa_op(op, r, tx, w),
            #[cfg(not(any(feature = "totp", feature = "passkey")))]
            _ => return Err(Error::invalid("request", "not one the auth process knows")),
        }
        Ok(())
    }
}

#[cfg(any(feature = "totp", feature = "passkey"))]
fn mfa_op(op: u16, r: &mut Reader<'_>, tx: &mut LocalTx<'_, '_>, w: &mut Writer<'_>) -> Result<()> {
    #[cfg(feature = "passkey")]
    use crate::auth::passkey::{PasskeyAssertion, PasskeyId, PasskeyRegistration};
    match op {
        #[cfg(feature = "totp")]
        op::ADD_TOTP => wire::totp::put_enrollment(w, &tx.add_totp(wire::get_account(r)?)?),
        #[cfg(feature = "totp")]
        op::CONFIRM_TOTP | op::CHECK_TOTP => {
            let account = wire::get_account(r)?;
            let code = get_str(r)?;
            let ok = if op == op::CONFIRM_TOTP {
                tx.confirm_totp(account, code)?
            } else {
                tx.check_totp(account, code)?
            };
            wire::put_bool(w, ok);
        }
        #[cfg(feature = "totp")]
        op::REMOVE_TOTP => wire::put_bool(w, tx.remove_totp(wire::get_account(r)?)?),
        #[cfg(feature = "passkey")]
        op::PASSKEY_REGISTRATION => {
            wire::passkey::put_challenge(w, &tx.passkey_registration(wire::get_account(r)?)?);
        }
        #[cfg(feature = "passkey")]
        op::PASSKEY_SIGN_IN => wire::passkey::put_challenge(w, &tx.passkey_sign_in()?),
        #[cfg(feature = "passkey")]
        op::ADD_PASSKEY => {
            let account = wire::get_account(r)?;
            let rp = wire::passkey::get_rp(r)?;
            let client_data_json = r.bytes32()?;
            let authenticator_data = r.bytes32()?;
            let registration = PasskeyRegistration::new(client_data_json, authenticator_data);
            w.bytes(&tx.add_passkey(account, &rp, &registration)?.0);
        }
        #[cfg(feature = "passkey")]
        op::REMOVE_PASSKEY => {
            let account = wire::get_account(r)?;
            wire::put_bool(w, tx.remove_passkey(account, PasskeyId(r.fixed()?))?);
        }
        #[cfg(feature = "passkey")]
        op::COMPLETE_PASSKEY => {
            let rp = wire::passkey::get_rp(r)?;
            let credential_id = r.bytes32()?;
            let client_data_json = r.bytes32()?;
            let authenticator_data = r.bytes32()?;
            let signature = r.bytes32()?;
            let assertion = PasskeyAssertion::new(
                credential_id,
                client_data_json,
                authenticator_data,
                signature,
            );
            let spec = wire::get_spec(r)?;
            wire::passkey::put_outcome(w, &tx.complete_passkey(&rp, &assertion, spec)?)?;
        }
        #[cfg(feature = "totp")]
        op::COMPLETE_SECOND_FACTOR => {
            let challenge = get_str(r)?;
            let code = get_str(r)?;
            let spec = wire::get_spec(r)?;
            wire::totp::put_second(w, &tx.complete_second_factor(challenge, code, spec)?)?;
        }
        _ => return Err(Error::invalid("request", "not one the auth process knows")),
    }
    Ok(())
}

fn expired() -> Error {
    Error::invalid(
        "password",
        "hashed more than ten minutes ago, or by another auth process: hash it again",
    )
}

/// A request for the pool: id, op, payload.
type Job = (u64, u16, Zeroizing<Vec<u8>>);

/// Work for the pool: requests in arrival order, and whether input ended.
#[derive(Default)]
struct Queue {
    jobs: Mutex<(VecDeque<Job>, bool)>,
    ready: Condvar,
}

impl Queue {
    fn push(&self, job: Job) {
        self.jobs
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .0
            .push_back(job);
        self.ready.notify_one();
    }

    fn close(&self) {
        self.jobs.lock().unwrap_or_else(PoisonError::into_inner).1 = true;
        self.ready.notify_all();
    }

    /// The next job, or `None` once input ended and every job is taken.
    fn next(&self) -> Option<Job> {
        let mut jobs = self.jobs.lock().unwrap_or_else(PoisonError::into_inner);
        loop {
            if let Some(job) = jobs.0.pop_front() {
                return Some(job);
            }
            if jobs.1 {
                return None;
            }
            jobs = self
                .ready
                .wait(jobs)
                .unwrap_or_else(PoisonError::into_inner);
        }
    }
}

/// Requests answered on the reading thread: memory only, never blocked.
fn inline(op: u16) -> bool {
    matches!(
        op,
        op::VALIDATE | op::RECLAIM | op::TX_RELEASE | op::FORGET_HASH
    )
}

/// Serve the channel on this process's standard input and output until
/// the input ends.
pub(crate) fn serve() -> Result<()> {
    let io = |e: std::io::Error| Error::storage("reading the auth channel", e);
    let mut input = FrameReader::new(raw_stdin());
    let out = Mutex::new(raw_stdout());
    let hello = input.next(REQUEST_HEAD, |frame| {
        let (id, op, payload) = parse(frame)?;
        if op != op::HELLO {
            return Err(Error::corrupt(HELLO, 0));
        }
        Ok((id, Host::open(payload)))
    });
    let Some(hello) = hello.map_err(io)? else {
        return Ok(());
    };
    let (id, host) = hello?;
    let host = match host {
        Ok(host) => host,
        Err(err) => {
            let mut body = Vec::new();
            wire::put_error(&mut Writer::new(&mut body), &err);
            write_reply(&out, id, ERR, &body);
            return Ok(());
        }
    };
    let state = State {
        host: &host,
        txs: Mutex::new(HashMap::new()),
        hashes: Mutex::new(HashMap::new()),
        out,
    };
    state.reply(id, OK, &hello_reply());
    let queue = Queue::default();
    // One per processor for password hashes, and spare ones that a hash
    // never takes all of (see `Hashing::for_auth_process`).
    let workers = crate::auth::processors() + crate::auth::SPARE_WORKERS;
    std::thread::scope(|scope| {
        for _ in 0..workers {
            let _ = scope.spawn(|| {
                while let Some((id, op, payload)) = queue.next() {
                    state.serve(id, op, &payload);
                }
            });
        }
        // Input that ends, fails, or does not parse ends the process: the
        // application sees its channel close.
        let handle = |frame: &[u8]| {
            let Ok((id, op, payload)) = parse(frame) else {
                return false;
            };
            if inline(op) {
                state.serve(id, op, payload);
            } else {
                queue.push((id, op, Zeroizing::new(payload.to_vec())));
            }
            true
        };
        while let Ok(Some(true)) = input.next(REQUEST_HEAD, handle) {}
        queue.close();
    });
    Ok(())
}

/// Standard input without the buffer `Stdin` adds, which could not be
/// wiped: requests carry passwords. Falls back to `Stdin`, whose buffer the
/// frame reader's large reads pass by.
fn raw_stdin() -> Box<dyn Read + Send> {
    #[cfg(windows)]
    let copied = {
        use std::os::windows::io::AsHandle;
        std::io::stdin()
            .as_handle()
            .try_clone_to_owned()
            .map(std::fs::File::from)
    };
    #[cfg(unix)]
    let copied = {
        use std::os::fd::AsFd;
        std::io::stdin()
            .as_fd()
            .try_clone_to_owned()
            .map(std::fs::File::from)
    };
    #[cfg(not(any(windows, unix)))]
    let copied: std::io::Result<std::fs::File> = Err(std::io::ErrorKind::Unsupported.into());
    match copied {
        Ok(file) => Box::new(file),
        Err(_) => Box::new(std::io::stdin()),
    }
}

/// What a thread of the auth process keeps between requests: the reply
/// body's buffer and the reply frame's. Each is empty and wiped while kept.
struct Kept {
    body: Vec<u8>,
    frame: Vec<u8>,
}

thread_local! {
    static KEPT: RefCell<Kept> = const {
        RefCell::new(Kept {
            body: Vec::new(),
            frame: Vec::new(),
        })
    };
}

/// Run `f` on this thread's [`Kept`]; `None` while the thread ends.
fn kept<T>(f: impl FnOnce(&mut Kept) -> T) -> Option<T> {
    KEPT.try_with(|kept| kept.try_borrow_mut().ok().map(|mut kept| f(&mut kept)))
        .ok()
        .flatten()
}

/// Standard output without the line buffer `Stdout` adds, so each reply
/// is one write to the pipe: a reply with a newline byte in it would
/// otherwise go out in two writes, and the application might wake twice.
/// Falls back to `Stdout` when the handle cannot be copied.
fn raw_stdout() -> Box<dyn Write + Send> {
    #[cfg(windows)]
    let copied = {
        use std::os::windows::io::AsHandle;
        std::io::stdout()
            .as_handle()
            .try_clone_to_owned()
            .map(std::fs::File::from)
    };
    #[cfg(unix)]
    let copied = {
        use std::os::fd::AsFd;
        std::io::stdout()
            .as_fd()
            .try_clone_to_owned()
            .map(std::fs::File::from)
    };
    #[cfg(not(any(windows, unix)))]
    let copied: std::io::Result<std::fs::File> = Err(std::io::ErrorKind::Unsupported.into());
    match copied {
        Ok(file) => Box::new(file),
        Err(_) => Box::new(std::io::stdout()),
    }
}

/// A request frame's id, op, and payload.
fn parse(frame: &[u8]) -> Result<(u64, u16, &[u8])> {
    let mut r = Reader::new(frame, "a request to the auth process", 0);
    let id = r.u64()?;
    let op = r.u16()?;
    Ok((id, op, &frame[REQUEST_HEAD..]))
}

/// Write one response. A failed write means the application is gone; its
/// input ends next, and the process with it. A reply too long for a frame
/// is answered with an error (before 0.8 it was not sent, and the request
/// waited out its limit, which ended the auth process).
fn write_reply(out: &Mutex<Box<dyn Write + Send>>, id: u64, status: u8, body: &[u8]) {
    if id == 0 {
        return;
    }
    let mut frame = kept(|kept| std::mem::take(&mut kept.frame)).unwrap_or_default();
    let mut too_long = Vec::new();
    let (status, body) = if wire::RESPONSE_HEAD + body.len() > MAX_FRAME {
        wire::put_error(
            &mut Writer::new(&mut too_long),
            &Error::invalid("the auth process's answer", "larger than 16 MiB"),
        );
        (ERR, &too_long[..])
    } else {
        (status, body)
    };
    // Sized up front, so writing the frame never copies it by growing.
    frame.reserve_exact(4 + wire::RESPONSE_HEAD + body.len());
    let built = wire::frame_into(
        &mut frame,
        |w| {
            w.u64(id);
            w.u8(status);
        },
        |w| {
            w.bytes(body);
            Ok(())
        },
    );
    if built.is_ok() {
        let mut out = out.lock().unwrap_or_else(PoisonError::into_inner);
        let _ = out.write_all(&frame).and_then(|()| out.flush());
    }
    wire::wipe_frame(&mut frame);
    let _ = kept(move |kept| kept.frame = frame);
}

/// The request frame parser, for fuzzing and tests.
#[cfg(any(fuzzing, test))]
pub(crate) fn parse_frame(frame: &[u8]) -> Result<(u64, u16, &[u8])> {
    parse(frame)
}

#[cfg(test)]
mod tests {
    use std::sync::{Arc, Mutex};

    use super::*;

    #[derive(Clone, Default)]
    struct Sink(Arc<Mutex<Vec<u8>>>);

    impl Write for Sink {
        fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
            self.0.lock().unwrap().extend_from_slice(bytes);
            Ok(bytes.len())
        }

        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    /// A hello as an application writes it, for a database in `dir`, with
    /// the protocol and version `version` gives (none before 0.9.47).
    fn hello(dir: &std::path::Path, version: Option<(u32, &str)>) -> Vec<u8> {
        let mut body = Vec::new();
        let mut w = Writer::new(&mut body);
        wire::put_str(&mut w, dir.to_str().unwrap()).unwrap();
        w.u8(1);
        wire::put_bool(&mut w, true);
        w.u64(16);
        if let Some((protocol, version)) = version {
            w.u32(protocol);
            wire::put_str(&mut w, version).unwrap();
            // The auth process's part of the memory budget (protocol 2).
            w.u64(16 << 20);
        }
        body
    }

    /// An application that speaks other messages, or one from before the
    /// hello named them, is refused before the auth process opens or makes
    /// a file, with an error that names both sides' messages and versions.
    /// One that speaks the same messages is served whatever its version.
    #[test]
    fn test_the_hello_is_refused_on_its_protocol_never_its_version() {
        use super::super::{PROTOCOL, VERSION};

        let dir =
            std::env::temp_dir().join(format!("nex-db-hello-{}", id_forge::ulid::Ulid::new()));
        for (version, says) in [
            (None, "before 0.9.47".to_owned()),
            (
                Some((PROTOCOL + 1, VERSION)),
                format!("messages {} (nex-db {VERSION})", PROTOCOL + 1),
            ),
            (
                Some((PROTOCOL + 1, "0.0.1")),
                format!("messages {} (nex-db 0.0.1)", PROTOCOL + 1),
            ),
        ] {
            let err = match Host::open(&hello(&dir, version)) {
                Err(err) => err,
                Ok(_) => panic!("a hello naming {version:?} was accepted"),
            };
            let text = err.to_string();
            assert!(matches!(err, Error::Storage { .. }), "{text}");
            assert!(text.contains(&says), "{text}");
            assert!(text.contains(VERSION), "{text}");
            assert!(!dir.exists(), "{text}");
        }

        // The same messages from another nex-db version: the database opens.
        std::fs::create_dir_all(&dir).unwrap();
        let host = Host::open(&hello(&dir, Some((PROTOCOL, "0.0.1")))).unwrap();
        assert!(dir.join("auth").exists());
        drop(host);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Before 0.8 a reply too long for a frame was not sent at all, so the
    /// request waited out its limit and the auth process was ended. Now
    /// the request gets an error at once.
    #[test]
    fn test_a_reply_too_long_for_a_frame_is_answered_with_an_error() {
        let sink = Sink::default();
        let out: Mutex<Box<dyn Write + Send>> = Mutex::new(Box::new(sink.clone()));
        write_reply(&out, 7, OK, &vec![1u8; MAX_FRAME]);
        let sent = sink.0.lock().unwrap().clone();
        let frame = FrameReader::new(&sent[..])
            .next(wire::RESPONSE_HEAD, <[u8]>::to_vec)
            .unwrap()
            .expect("a reply was sent");
        let mut r = Reader::new(&frame, wire::REPLY, 0);
        assert_eq!(r.u64().unwrap(), 7);
        assert_eq!(r.u8().unwrap(), ERR);
        assert!(matches!(wire::get_error(&mut r), Error::Invalid { .. }));
        // One that fits goes out whole.
        sink.0.lock().unwrap().clear();
        write_reply(&out, 8, OK, b"fits");
        let sent = sink.0.lock().unwrap().clone();
        let frame = FrameReader::new(&sent[..])
            .next(wire::RESPONSE_HEAD, <[u8]>::to_vec)
            .unwrap()
            .unwrap();
        assert_eq!(&frame[wire::RESPONSE_HEAD..], b"fits");
    }
}
