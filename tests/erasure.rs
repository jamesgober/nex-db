//! Erasing an account: its records go and its data key is destroyed.

use std::path::PathBuf;

use nex_db::{ApiKeyCheck, Database, PasswordCheck, RevokeReason, SessionSpec, SignIn, Validation};

struct TempDir(PathBuf);

impl TempDir {
    fn new(name: &str) -> Self {
        TempDir(std::env::temp_dir().join(format!(
            "nex-db-erasure-{name}-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        )))
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

const PASSWORD: &str = "correct horse battery staple";

fn copy_dir(from: &std::path::Path, to: &std::path::Path) {
    std::fs::create_dir_all(to).unwrap();
    for entry in std::fs::read_dir(from).unwrap() {
        let entry = entry.unwrap();
        let path = entry.path();
        if path.file_name().is_some_and(|n| n == "LOCK") {
            continue;
        }
        if entry.file_type().unwrap().is_dir() {
            copy_dir(&path, &to.join(entry.file_name()));
        } else {
            let _ = std::fs::copy(&path, to.join(entry.file_name())).unwrap();
        }
    }
}

#[test]
fn test_an_erased_account_is_gone_everywhere_and_stays_gone() {
    let dir = TempDir::new("erase");
    let copy = TempDir::new("erase-copy");
    let (ann, bob, key, code) = {
        let db = Database::open(&dir.0).unwrap();
        let auth = db.auth();
        let hash = auth.hash_password(PASSWORD).unwrap();
        let ann = auth.create_account("ann@example.com", &hash).unwrap();
        let bob = auth.create_account("bob@example.com", &hash).unwrap();
        auth.add_identifier(ann, "ann").unwrap();
        let SignIn::Success { token, .. } = auth
            .sign_in("ann@example.com", PASSWORD, SessionSpec::web())
            .unwrap()
        else {
            panic!("ann signs in");
        };
        let codes = auth.new_recovery_codes(ann).unwrap();
        let code = codes.codes().next().unwrap().to_owned();
        let key = auth.create_api_key(ann, &["read"], None).unwrap();

        auth.erase_account(ann).unwrap();
        assert_eq!(
            auth.validate(&token).unwrap(),
            Validation::Revoked {
                reason: RevokeReason::Erased
            }
        );
        assert!(auth.account(ann).unwrap().is_none());
        assert_eq!(
            auth.verify_password("ann@example.com", PASSWORD).unwrap(),
            PasswordCheck::Failed
        );
        assert_eq!(
            auth.verify_password("ann", PASSWORD).unwrap(),
            PasswordCheck::Failed
        );
        assert!(!matches!(
            auth.validate_api_key(key.as_str()).unwrap(),
            ApiKeyCheck::Valid { .. }
        ));
        assert!(!auth.use_recovery_code(ann, &code).unwrap_or(false));
        assert!(auth.erase_account(ann).is_err());
        // Others are untouched, and the identifiers are free again.
        assert!(matches!(
            auth.verify_password("bob@example.com", PASSWORD).unwrap(),
            PasswordCheck::Verified(a) if a == bob
        ));
        let again = auth.create_account("ann@example.com", &hash).unwrap();
        assert_ne!(again, ann);
        (ann, bob, key.as_str().to_owned(), code)
    };
    copy_dir(&dir.0, &copy.0);
    // A reopen replays the log without the destroyed key; a copy of the
    // files brings nothing back.
    for path in [&dir.0, &copy.0] {
        let db = Database::open(path).unwrap();
        let auth = db.auth();
        assert!(auth.account(ann).unwrap().is_none());
        assert!(auth.account(bob).unwrap().is_some());
        assert!(!matches!(
            auth.validate_api_key(&key).unwrap(),
            ApiKeyCheck::Valid { .. }
        ));
        assert!(!auth.use_recovery_code(ann, &code).unwrap_or(false));
        assert!(matches!(
            auth.sign_in("bob@example.com", PASSWORD, SessionSpec::web())
                .unwrap(),
            SignIn::Success { .. }
        ));
        // The new account under ann's address signs in with its own key.
        assert!(matches!(
            auth.verify_password("ann@example.com", PASSWORD).unwrap(),
            PasswordCheck::Verified(a) if a != ann
        ));
    }
}

/// One commit that erases an account and then makes a credential for it is
/// refused whole: the credential would outlive the erasure.
#[test]
fn test_nothing_is_made_for_an_account_erased_in_the_same_commit() {
    let dir = TempDir::new("erase-then-make");
    let db = Database::open(&dir.0).unwrap();
    let ann = db.auth().sign_up("ann@example.com", PASSWORD).unwrap();
    type Make<'a> = &'a dyn Fn(&mut nex_db::AuthTx<'_, '_>) -> nex_db::Result<()>;
    let make: [Make<'_>; 3] = [
        &|auth| auth.create_api_key(ann, &["read"], None).map(drop),
        &|auth| auth.issue_session(ann, SessionSpec::web()).map(drop),
        &|auth| {
            auth.single_use_token(
                nex_db::Purpose::ResetPassword,
                ann,
                std::time::Duration::from_secs(600),
            )
            .map(drop)
        },
    ];
    for make in make {
        let refused = db.commit(|tx| {
            let mut auth = tx.auth();
            auth.erase_account(ann)?;
            make(&mut auth)
        });
        assert!(
            matches!(refused, Err(nex_db::Error::Invalid { .. })),
            "{refused:?}"
        );
    }
    // Nothing of those commits landed: the account is still there.
    assert!(matches!(
        db.auth().verify_password("ann@example.com", PASSWORD).unwrap(),
        PasswordCheck::Verified(account) if account == ann
    ));
    db.auth().erase_account(ann).unwrap();
}

/// An erasure that a power cut catches before the stores are flushed. The
/// log holds the erasure and the key file has the account's slot zeroed
/// (both synced before the commit returns), while the stores are back at
/// their last flush. The open applies the account's changes and the erasure
/// again without its key.
#[cfg(all(feature = "totp", feature = "content"))]
mod power_cut {
    use std::{
        path::{Path, PathBuf},
        sync::atomic::{AtomicU32, Ordering},
    };

    use nex_db::{
        AccountId, Database, Entity, EntityId, Feature, Locale, SessionSpec, SignIn, SpaceSpec,
        Validation,
    };

    use super::{PASSWORD, TempDir, copy_dir};

    #[derive(Clone, Copy, Debug)]
    struct Case {
        sealed_audit: bool,
        /// Another account made after the erasure, which takes its slot.
        made_after: bool,
        /// Every store back at the last flush, or the auth store only.
        all_stores: bool,
        /// The erased account made after the last flush.
        late: bool,
    }

    struct Known {
        ann: AccountId,
        others: Vec<(AccountId, &'static str)>,
        ann_tokens: Vec<String>,
        other_tokens: Vec<String>,
    }

    fn find(dir: &Path, name: &str) -> Option<PathBuf> {
        for entry in std::fs::read_dir(dir).unwrap() {
            let path = entry.unwrap().path();
            if path.file_name().is_some_and(|n| n == name) {
                return Some(path);
            }
            if path.is_dir() {
                if let Some(found) = find(&path, name) {
                    return Some(found);
                }
            }
        }
        None
    }

    fn base32_decode(text: &str) -> Vec<u8> {
        let mut out = Vec::new();
        let (mut buffer, mut bits) = (0u32, 0);
        for c in text.bytes() {
            let v = match c {
                b'A'..=b'Z' => c - b'A',
                b'2'..=b'7' => c - b'2' + 26,
                _ => panic!("not base32"),
            };
            buffer = (buffer << 5) | u32::from(v);
            bits += 5;
            if bits >= 8 {
                bits -= 8;
                out.push((buffer >> bits) as u8);
            }
        }
        out
    }

    fn totp_on(db: &Database, account: AccountId) {
        let secret = base32_decode(&db.auth().add_totp(account).unwrap().secret());
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs();
        let code = format!("{:06}", crypt_io::otp::totp(&secret, now, 6).unwrap());
        assert!(db.auth().confirm_totp(account, &code).unwrap());
    }

    fn signs_in(db: &Database, who: &str) -> Result<(), String> {
        match db.auth().sign_in(who, PASSWORD, SessionSpec::web()) {
            Ok(SignIn::Success { .. } | SignIn::NeedsSecondFactor { .. }) => Ok(()),
            other => Err(format!("{who} does not sign in: {other:?}")),
        }
    }

    fn token(db: &Database, account: AccountId) -> String {
        db.auth()
            .issue_session(account, SessionSpec::web())
            .unwrap()
            .as_str()
            .to_owned()
    }

    fn make_ann(db: &Database) -> (AccountId, EntityId) {
        let hash = db.auth().hash_password(PASSWORD).unwrap();
        let ann = db.auth().create_account("ann@example.com", &hash).unwrap();
        let _ = db.auth().new_recovery_codes(ann).unwrap();
        let _ = db.auth().create_api_key(ann, &["read"], None).unwrap();
        let rid = db
            .commit(|tx| {
                let mut content = tx.content_space("pages")?;
                let rid = content.create(Entity::new("page").field("title", "ann").path("/ann"))?;
                let _ = content.publish(rid)?;
                Ok(rid)
            })
            .unwrap();
        (ann, rid)
    }

    /// Put `cut` in the state a power cut leaves: the synced files (the
    /// log and the key file) as they are in `cut`, the rest as in `base`.
    fn revert(cut: &Path, base: &Path, all_stores: bool) {
        let keys = find(cut, "account-keys").expect("a key file");
        let rel = |p: &Path| p.strip_prefix(cut).unwrap().to_path_buf();
        if all_stores {
            let state = TempDir::new("cut-state");
            copy_dir(base, &state.0);
            let log = state.0.join("core").join("log");
            std::fs::remove_dir_all(&log).unwrap();
            copy_dir(&cut.join("core").join("log"), &log);
            let _ = std::fs::copy(&keys, state.0.join(rel(&keys))).unwrap();
            std::fs::remove_dir_all(cut).unwrap();
            copy_dir(&state.0, cut);
        } else {
            for entry in std::fs::read_dir(keys.parent().unwrap()).unwrap() {
                let path = entry.unwrap().path();
                if path.is_dir() {
                    std::fs::remove_dir_all(&path).unwrap();
                    copy_dir(&base.join(rel(&path)), &path);
                }
            }
        }
    }

    fn builder(dir: &Path) -> nex_db::Builder {
        // No checkpoint while the work runs: the stores stay at the flush
        // of the clean close before it.
        Database::builder(dir).checkpoint_every(1 << 40)
    }

    fn run(case: Case) -> Result<(), String> {
        let dir = TempDir::new("cut-db");
        let flushed = TempDir::new("cut-flushed");
        let cut = TempDir::new("cut-at");

        // Accounts made, then flushed by a clean close.
        let (early, bob, cat) = {
            let db = builder(&dir.0).open().map_err(|e| format!("open: {e:?}"))?;
            if case.sealed_audit {
                db.enable(Feature::SealedAudit).unwrap();
            }
            db.define_space("pages", SpaceSpec::new(Locale::new("en").unwrap()))
                .unwrap();
            let hash = db.auth().hash_password(PASSWORD).unwrap();
            let early = (!case.late).then(|| make_ann(&db));
            let bob = db.auth().create_account("bob@example.com", &hash).unwrap();
            let cat = db.auth().create_account("cat@example.com", &hash).unwrap();
            let _ = db.auth().new_recovery_codes(bob).unwrap();
            totp_on(&db, cat);
            (early, bob, cat)
        };
        copy_dir(&dir.0, &flushed.0);

        // Changes to ann, then her erasure with her page in one commit,
        // maybe a new account; the copy is taken while the database is open.
        let known = {
            let db = builder(&dir.0)
                .open()
                .map_err(|e| format!("reopen: {e:?}"))?;
            let (ann, rid) = early.unwrap_or_else(|| make_ann(&db));
            let hash = db.auth().hash_password(PASSWORD).unwrap();
            let other = db
                .auth()
                .hash_password("another password entirely")
                .unwrap();
            db.auth().set_password(ann, &other).unwrap();
            db.auth().set_password(ann, &hash).unwrap();
            totp_on(&db, ann);
            let ann_tokens: Vec<String> = (0..3).map(|_| token(&db, ann)).collect();
            let listed = db.auth().sessions(ann).unwrap();
            let _ = db.auth().revoke_session(ann, listed[0].id()).unwrap();
            db.auth().set_password(bob, &hash).unwrap();
            let mut other_tokens = vec![token(&db, bob)];
            db.commit(|tx| {
                tx.auth().erase_account(ann)?;
                tx.content_space("pages")?.delete(rid)?;
                Ok(())
            })
            .unwrap();
            let mut others = vec![(bob, "bob@example.com"), (cat, "cat@example.com")];
            if case.made_after {
                let dan = db.auth().create_account("dan@example.com", &hash).unwrap();
                totp_on(&db, dan);
                let _ = db.auth().new_recovery_codes(dan).unwrap();
                other_tokens.push(token(&db, dan));
                others.push((dan, "dan@example.com"));
            }
            copy_dir(&dir.0, &cut.0);
            Known {
                ann,
                others,
                ann_tokens,
                other_tokens,
            }
        };
        revert(&cut.0, &flushed.0, case.all_stores);

        // The open, then the check's own writes (a new account under ann's
        // address, made and erased), cut again with the stores as the open
        // left them.
        let at_open = TempDir::new("cut-at-open");
        let cut2 = TempDir::new("cut-again");
        {
            let db = Database::open(&cut.0).map_err(|e| format!("open after the cut: {e:?}"))?;
            copy_dir(&cut.0, &at_open.0);
            check(&db, &known).map_err(|e| format!("after the cut: {e}"))?;
            copy_dir(&cut.0, &cut2.0);
        }
        revert(&cut2.0, &at_open.0, case.all_stores);
        for round in 0..2 {
            let db = Database::open(&cut2.0)
                .map_err(|e| format!("open after the second cut ({round}): {e:?}"))?;
            check(&db, &known).map_err(|e| format!("after the second cut ({round}): {e}"))?;
        }
        Ok(())
    }

    fn check(db: &Database, known: &Known) -> Result<(), String> {
        static NEXT: AtomicU32 = AtomicU32::new(0);
        let auth = db.auth();
        match auth.account(known.ann) {
            Ok(None) => {}
            other => return Err(format!("ann is not gone: {other:?}")),
        }
        if signs_in(db, "ann@example.com").is_ok() {
            return Err("ann still signs in".into());
        }
        for token in &known.ann_tokens {
            match auth.validate(token) {
                Ok(Validation::Valid { .. }) => return Err("a token of ann's is valid".into()),
                Ok(_) => {}
                Err(e) => return Err(format!("a token of ann's: {e:?}")),
            }
        }
        for (account, who) in &known.others {
            match auth.account(*account) {
                Ok(Some(_)) => {}
                other => return Err(format!("{who} does not read: {other:?}")),
            }
            signs_in(db, who)?;
            if let Err(e) = auth.sessions(*account) {
                return Err(format!("{who}'s sessions: {e:?}"));
            }
        }
        for token in &known.other_tokens {
            match auth.validate(token) {
                Ok(Validation::Valid { .. }) => {}
                other => return Err(format!("another account's token: {other:?}")),
            }
        }
        // The address is free again, for a new account with its own key.
        let hash = auth.hash_password(PASSWORD).map_err(|e| format!("{e:?}"))?;
        let again = auth
            .create_account("ann@example.com", &hash)
            .map_err(|e| format!("ann's address again: {e:?}"))?;
        totp_on(db, again);
        signs_in(db, "ann@example.com")?;
        auth.erase_account(again)
            .map_err(|e| format!("erasing the new account: {e:?}"))?;
        // A new commit goes through.
        let n = NEXT.fetch_add(1, Ordering::Relaxed);
        let _ = auth
            .create_account(&format!("new{n}@example.com"), &hash)
            .map_err(|e| format!("a new commit: {e:?}"))?;
        Ok(())
    }

    /// Every case: plain or sealed audit records, another account made
    /// after the erasure or not, every store or only the auth store back at
    /// the flush, and the erased account flushed or made after the flush.
    /// Each state is opened, checked, cut again during the check's own
    /// writes, and opened and checked twice more.
    #[test]
    fn test_an_erasure_cut_before_the_stores_flush_is_applied_again_on_open() {
        let mut failed = Vec::new();
        for n in 0..16u8 {
            let case = Case {
                sealed_audit: n & 1 != 0,
                made_after: n & 2 != 0,
                all_stores: n & 4 != 0,
                late: n & 8 != 0,
            };
            if let Err(e) = run(case) {
                failed.push(format!("{case:?}: {e}"));
            }
        }
        assert!(failed.is_empty(), "{failed:#?}");
    }
}
