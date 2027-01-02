//! Databases 0.8.1 wrote, opened by this version.
//!
//! Content 0.8.1 stored is in plaintext, which this version refuses: such a
//! database takes 0.9.56's `encrypt_content` first, then `reauthenticate`.
//! `db-0.8.1-then-0.9.56` and `db-0.8.1-stopped-then-0.9.56` are the two
//! fixtures below after 0.9.56 opened them, ran `encrypt_content` and
//! `compact`, and closed.
//!
//! The fixtures were written by 0.8.1 with every engine in use: an account
//! in the default realm and one in a realm of its own, a session, an API
//! key and a revoked one, pages published, one published twice, one with a
//! draft over its published revision, one deleted (its path answers gone),
//! and a page in a space of
//! its own. `db-0.8.1` was closed; `db-0.8.1-stopped` was stopped without
//! closing, so its log holds commits the stores have not taken yet.
//!
//! Each test accepts a copy, checks everything 0.8.1 wrote, writes, and
//! opens it again.

#![cfg(all(feature = "auth", feature = "content"))]

use std::path::{Path, PathBuf};

use nex_db::{
    AccountId, ApiKeyCheck, DEFAULT_SITE, Database, Entity, EntityId, Health, RouteKind,
    SessionSpec, SignIn, Validation, Value,
};

struct TempDir(PathBuf);

impl TempDir {
    fn new(name: &str) -> Self {
        TempDir(std::env::temp_dir().join(format!(
            "nex-db-upgrade-{name}-{}-{}",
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

/// Copy the fixture `name` to a new directory under `dir`.
fn fixture(dir: &TempDir, name: &str) -> PathBuf {
    fn copy(from: &Path, to: &Path) {
        std::fs::create_dir_all(to).unwrap();
        for entry in std::fs::read_dir(from).unwrap() {
            let path = entry.unwrap().path();
            let target = to.join(path.file_name().unwrap());
            if path.is_dir() {
                copy(&path, &target);
            } else if path.file_name().is_some_and(|name| name == "LOCK") {
                // The lock file of the process that made the fixture, which
                // ended long ago. It names that process's id, which a thread
                // of a runner can have now, and the open in a build without
                // file locks takes such a file for one in use. A stopped
                // database opens the same without it.
            } else {
                let _ = std::fs::copy(&path, &target).unwrap();
            }
        }
    }
    let at = dir.0.join("db");
    copy(
        &Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("tests/fixtures")
            .join(name),
        &at,
    );
    at
}

/// Accept a folder an older version wrote, as 0.9.57 asks once: the first
/// open refuses it, `reauthenticate` takes it as it is.
fn accept(path: &Path, keys: nex_db::Keys) {
    match Database::builder(path).keys(keys.clone()).open() {
        Err(
            nex_db::Error::Unauthenticated { .. } | nex_db::Error::WrittenByOlderVersion { .. },
        ) => {}
        other => panic!("{:?}", other.map(|_| ())),
    }
    let _ = nex_db::reauthenticate(path, keys).unwrap();
}

/// What 0.8.1 printed when it wrote a fixture.
struct Written {
    name: &'static str,
    ann: &'static str,
    bob: &'static str,
    token: &'static str,
    key: &'static str,
    revoked: &'static str,
    profile: &'static str,
    about: &'static str,
    old: &'static str,
    doc: &'static str,
}

const CLOSED: Written = Written {
    name: "db-0.8.1-then-0.9.56",
    ann: "01M9YB13DC77YR8M621NJD4Z0W",
    bob: "01M9YB13DY9YT2J80HANVB8P56",
    token: "AQAAAH9URo1efBwGNBjsqsVhdR49hOWYSmwFOeAnkeWNDYfp",
    key: "AQAAAMxp7DZh1u0M2RKVBtBWSUkB5z0yllFaff4t1IGFfe8H",
    revoked: "AQAAAAZsJlbcfwX2Gsl-jcf1KVxTJxPYs3LcYlnQtvC6Wlxk",
    profile: "01M9YB13F5N482BKRRC78102PA",
    about: "01M9YB13F6EFVG95YQHSCQW0CD",
    old: "01M9YB13F6EFVG95YQHSCQW0CE",
    doc: "01M9YB13FDFP0Z0KXD4A9FCTR2",
};

const STOPPED: Written = Written {
    name: "db-0.8.1-stopped-then-0.9.56",
    ann: "01M9YB1PVF5JGBX9XNXSXCMN9K",
    bob: "01M9YB1PW3NP1B6KVRTGGVGJ4K",
    token: "AQAAACF7CoOoJ2r0lPQodvWnvgBbhiUzvvoj_7nkocLSSwC2",
    key: "AQAAAPd4AlIflVcETiJ3lk4Bj19xZ0yE4R2U__GVPNU2LNII",
    revoked: "AQAAAD4UYE3hAuPbRHt7hluN0kP20sZSa1y_ZCVxlsN52tPi",
    profile: "01M9YB1PXAQRMGCA0XZPNVWHNZ",
    about: "01M9YB1PXAQRMGCA0XZPNVWHP0",
    old: "01M9YB1PXAQRMGCA0XZPNVWHP1",
    doc: "01M9YB1PXK1CQN6VHSEF1FH34A",
};

const ANN_PASSWORD: &str = "correct horse battery staple";
const BOB_PASSWORD: &str = "staff password one";

fn text(db: &Database, rid: EntityId, field: &str, draft: bool) -> String {
    let entry = if draft {
        db.content().draft(rid).unwrap()
    } else {
        db.content().get(rid).unwrap()
    };
    entry
        .unwrap()
        .field(field)
        .and_then(Value::as_text)
        .unwrap()
        .to_owned()
}

/// Everything 0.8.1 wrote reads back as it was written.
fn check(db: &Database, w: &Written) {
    assert_eq!(db.health(), Health::Ready);
    let ann: AccountId = w.ann.parse().unwrap();
    let bob: AccountId = w.bob.parse().unwrap();

    // Accounts and passwords, in both realms.
    match db
        .auth()
        .sign_in("ann@example.com", ANN_PASSWORD, SessionSpec::web())
        .unwrap()
    {
        SignIn::Success { account, .. } => assert_eq!(account, ann),
        other => panic!("ann's sign-in: {other:?}"),
    }
    assert!(matches!(
        db.auth()
            .sign_in("ann@example.com", "wrong", SessionSpec::web())
            .unwrap(),
        SignIn::Failed
    ));
    match db
        .auth_realm("staff")
        .unwrap()
        .sign_in("bob@example.com", BOB_PASSWORD, SessionSpec::web())
        .unwrap()
    {
        SignIn::Success { account, .. } => assert_eq!(account, bob),
        other => panic!("bob's sign-in: {other:?}"),
    }

    // The session 0.8.1 issued, for 400 days: known and ann's, or expired
    // once those have passed.
    match db.auth().validate(w.token).unwrap() {
        Validation::Valid(session) => assert_eq!(session.account(), ann),
        Validation::Expired => {}
        other => panic!("the 0.8.1 session: {other:?}"),
    }

    // API keys, live and revoked.
    match db.auth().validate_api_key(w.key).unwrap() {
        ApiKeyCheck::Valid {
            account, scopes, ..
        } => {
            assert_eq!(account, ann);
            assert_eq!(scopes, ["read"]);
        }
        other => panic!("the 0.8.1 API key: {other:?}"),
    }
    assert_eq!(
        db.auth().validate_api_key(w.revoked).unwrap(),
        ApiKeyCheck::Revoked
    );

    // Content: routes, published revisions, a draft over a published
    // revision, a deleted page, and a page in another space.
    let profile: EntityId = w.profile.parse().unwrap();
    let about: EntityId = w.about.parse().unwrap();
    let old: EntityId = w.old.parse().unwrap();
    let doc: EntityId = w.doc.parse().unwrap();
    let route = db
        .content()
        .resolve(DEFAULT_SITE, "/u/ann")
        .unwrap()
        .unwrap();
    assert_eq!(route.entity(), profile);
    assert_eq!(text(db, profile, "display_name", false), "Ann B");
    assert_eq!(db.content().revisions(profile).unwrap().len(), 2);
    let route = db
        .content()
        .resolve(DEFAULT_SITE, "/about")
        .unwrap()
        .unwrap();
    assert_eq!(route.entity(), about);
    assert_eq!(text(db, about, "title", false), "About");
    assert_eq!(text(db, about, "title", true), "About us (draft)");
    let route = db.content().resolve(DEFAULT_SITE, "/old").unwrap().unwrap();
    assert_eq!((route.entity(), route.kind()), (old, RouteKind::Gone));
    assert!(db.content().get(old).unwrap().is_none());
    assert!(db.content().draft(old).unwrap().is_none());
    let docs = db.content_space("docs").unwrap();
    assert_eq!(
        docs.resolve(DEFAULT_SITE, "/guide")
            .unwrap()
            .unwrap()
            .entity(),
        doc
    );
    assert!(
        db.content()
            .resolve(DEFAULT_SITE, "/guide")
            .unwrap()
            .is_none()
    );
}

/// Open a copy of `w`, check it, write, and check it again after reopening.
fn upgrade(w: &Written) {
    let dir = TempDir::new(w.name);
    let path = fixture(&dir, w.name);
    accept(&path, nex_db::Keys::default());
    let new = {
        let db = Database::open(&path).unwrap();
        check(&db, w);
        let new = db
            .commit(|tx| {
                let rid = tx
                    .content()
                    .create(Entity::new("page").field("title", "New").path("/new"))?;
                let _ = tx.content().publish(rid)?;
                Ok(rid)
            })
            .unwrap();
        let _ = db
            .auth()
            .sign_up("cat@example.com", "a third password")
            .unwrap();
        new
    };
    for _ in 0..2 {
        let db = Database::open(&path).unwrap();
        check(&db, w);
        assert_eq!(
            db.content()
                .resolve(DEFAULT_SITE, "/new")
                .unwrap()
                .unwrap()
                .entity(),
            new
        );
        assert!(matches!(
            db.auth()
                .sign_in("cat@example.com", "a third password", SessionSpec::web())
                .unwrap(),
            SignIn::Success { .. }
        ));
    }
}

/// A database 0.8.1 closed opens, and everything in it reads back.
#[test]
fn test_a_database_0_8_1_closed_opens() {
    upgrade(&CLOSED);
}

/// A database 0.8.1 stopped without closing opens: its log, in 0.8.1's
/// record formats, was replayed (by 0.9.56), and everything in it reads
/// back.
#[test]
fn test_a_database_0_8_1_stopped_opens() {
    upgrade(&STOPPED);
}

/// A database as 0.8.1 left it, its content in plaintext, stays closed,
/// also after `reauthenticate`: it opens once 0.9.56 seals its content.
/// Closed, its content files are not changed. Stopped, its content is in
/// its log only, found by the replay; the store is left without its sealed
/// mark (written only by a checkpoint after an open that succeeds), so
/// 0.9.56 still takes it, as checked by hand with 0.9.56: refused here,
/// sealed by 0.9.56's `encrypt_content`, then accepted here.
#[test]
fn test_a_database_0_8_1_left_needs_0_9_56_first() {
    for name in ["db-0.8.1", "db-0.8.1-stopped"] {
        let dir = TempDir::new(name);
        let path = fixture(&dir, name);
        let content = files(&path.join("content"));
        let refused = |result: Result<(), nex_db::Error>| {
            assert!(
                matches!(&result, Err(nex_db::Error::Corrupt { what, .. }) if what.contains("plaintext"))
                    || matches!(&result, Err(nex_db::Error::Unauthenticated { .. })),
                "{name}: {result:?}"
            );
        };
        refused(Database::open(&path).map(|_| ()));
        let accepted = nex_db::reauthenticate(&path, nex_db::Keys::default());
        assert!(
            matches!(&accepted, Err(nex_db::Error::Corrupt { what, .. }) if what.contains("plaintext")),
            "{name}: {accepted:?}"
        );
        refused(Database::open(&path).map(|_| ()));
        if name == "db-0.8.1" {
            assert!(
                files(&path.join("content")) == content,
                "{name}: a content file changed"
            );
        }
    }
}

/// Every file under `dir` but the lock files, with its bytes.
fn files(dir: &Path) -> Vec<(PathBuf, Vec<u8>)> {
    let mut found = Vec::new();
    for entry in std::fs::read_dir(dir).unwrap() {
        let path = entry.unwrap().path();
        if path.is_dir() {
            found.extend(files(&path));
        } else if path.file_name().is_some_and(|name| name != "LOCK") {
            let bytes = std::fs::read(&path).unwrap();
            found.push((path, bytes));
        }
    }
    found.sort();
    found
}

/// A database 0.9.55 left read-only, with the erasure of an account in its
/// log that no open could apply: an API key row of another account fails
/// its check (its last byte changed, its store checksum whole), and the
/// erasure, which reads every API key row, stopped there at each replay.
/// It opens now: the erasure lands, the row is left out and told to the
/// observer once, writes go on, and it opens again.
///
/// `erasure-0.9.55` was written by 0.9.55, built from its tag: two
/// accounts with an API key each and `compact`; the row changed through
/// lsm-db with the database closed; then the erasure of the second account
/// (the database went read-only) and the check that it no longer opened.
#[test]
fn test_an_erasure_a_bad_api_key_row_stopped_lands_at_open() {
    #[derive(Clone, Default)]
    struct Rows(std::sync::Arc<std::sync::Mutex<Vec<&'static str>>>);
    impl nex_db::Observer for Rows {
        fn on_storage_event(&self, event: &nex_db::StorageEvent) {
            if let nex_db::StorageEvent::UnreadableRecord { what, .. } = event {
                self.0.lock().unwrap().push(what);
            }
        }
    }
    const PASSWORD: &str = "correct horse battery staple";
    let t = TempDir::new("erasure-0.9.55");
    let dir = fixture(&t, "erasure-0.9.55");
    // The first answer this version gives a database 0.9.55 wrote.
    match Database::open(&dir) {
        Err(nex_db::Error::Unauthenticated { what }) => println!("first open: {what}"),
        other => panic!("{:?}", other.map(|_| ())),
    }
    accept(&dir, nex_db::Keys::default());
    let rows = Rows::default();
    let db = Database::builder(&dir)
        .observer(rows.clone())
        .open()
        .unwrap();
    assert_eq!(db.health(), Health::Ready);
    let ann = match db.auth().verify_password("ann@example.com", PASSWORD) {
        Ok(nex_db::PasswordCheck::Verified(ann)) => ann,
        other => panic!("{other:?}"),
    };
    assert!(!matches!(
        db.auth().verify_password("bob@example.com", PASSWORD),
        Ok(nex_db::PasswordCheck::Verified(_))
    ));
    assert!(db.auth().api_keys(ann).unwrap().len() <= 1);
    let _ = db.compaction_failures();
    assert_eq!(*rows.0.lock().unwrap(), ["an API key record"]);
    let carol = db.auth().sign_up("carol@example.com", PASSWORD).unwrap();
    let _ = db.auth().create_api_key(carol, &["read"], None).unwrap();
    drop(db);
    let db = Database::open(&dir).unwrap();
    assert_eq!(db.auth().api_keys(carol).unwrap().len(), 1);
    db.auth().erase_account(carol).unwrap();
    assert_eq!(db.health(), Health::Ready);
}

/// Databases 0.9.56 and 0.9.55 stopped right after a re-key's switch, then
/// opened and checkpointed under the new key, open with this version once
/// accepted, and so do a backup of each and its restore. Replay skips an
/// auth commit the store and the session checkpoint already hold, unread.
///
/// `rekey-0.9.56-stopped` was written by 0.9.56, and `rekey-0.9.55-stopped`
/// by 0.9.55, each built from its tag with `--cfg outage`: a page
/// published, then Ann signed up (password "the account's own password"),
/// under secret `[1; 32]`; a re-key to secret `[2; 32]` stopped at the
/// crash point right after its switch; then, under `[2; 32]`, opened and
/// closed, opened and checkpointed (with a test build's checkpoint, which
/// cuts the log without a commit), and opened once more.
#[test]
fn test_databases_0_9_56_and_0_9_55_stopped_after_a_rekeys_switch_open() {
    const PASSWORD: &str = "the account's own password";
    for name in ["rekey-0.9.56-stopped", "rekey-0.9.55-stopped"] {
        opens_after_a_stopped_rekey(name, PASSWORD);
    }
}

fn opens_after_a_stopped_rekey(name: &str, password: &str) {
    let t = TempDir::new(name);
    let dir = fixture(&t, name);
    let key = || nex_db::Keys::secret(&mut [2u8; 32]);
    accept(&dir, key());
    // A backup taken as it stands, with the account's commit still in its
    // log, restores and opens.
    {
        let db = Database::builder(&dir).keys(key()).open().unwrap();
        let _ = db.backup(t.0.join("backup")).unwrap();
    }
    let _ = nex_db::restore(
        t.0.join("backup"),
        t.0.join("restored"),
        nex_db::RestorePoint::Latest,
    )
    .unwrap();
    let restored = Database::builder(t.0.join("restored"))
        .keys(key())
        .open()
        .unwrap();
    assert!(matches!(
        restored.auth().verify_password("ann@example.com", password),
        Ok(nex_db::PasswordCheck::Verified(_))
    ));
    drop(restored);
    for round in 0..3 {
        let db = Database::builder(&dir)
            .keys(key())
            .open()
            .unwrap_or_else(|e| panic!("{name}, open {round}: {e:?}"));
        assert!(matches!(
            db.auth().verify_password("ann@example.com", password),
            Ok(nex_db::PasswordCheck::Verified(_))
        ));
        assert!(!db.key_status().unwrap().finishing());
        let _ = db
            .auth()
            .sign_up(&format!("u{round}@example.com"), password)
            .unwrap();
    }
}

/// Re-keys 0.9.56 and 0.9.55 left unfinished, each written by that version
/// built from its tag (see `tests/fixtures/rekey-fixtures.md`): Ann and Bob
/// signed up (password "the account's own password") and two pages under
/// secret `[1; 32]`, then a re-key to `[2; 32]` stopped right after its
/// switch (the key ring written, before the next checkpoint), as a power
/// cut leaves it (`-switched`), and the same opened again under the new key
/// and stopped in the middle of a checkpoint, once the content pass had
/// written its first batch (`-pass`). The `-finished` copies are the same
/// directories after that version finished the re-key.
///
/// This version refuses each (`RekeyUnfinished`), under `reauthenticate`
/// too, and changes no data: taken over here, the
/// content store's previous keys could go before its values were sealed
/// again. Once the version that began the re-key has finished it,
/// `reauthenticate` takes the directory and every page reads back.
#[test]
fn test_a_rekey_an_earlier_version_left_unfinished_is_refused_until_it_finishes() {
    const PASSWORD: &str = "the account's own password";
    let new_key = || nex_db::Keys::secret(&mut [2u8; 32]);
    for version in ["0.9.56", "0.9.55"] {
        for name in ["switched", "pass"] {
            let pages = 2;
            let case = format!("rekey-{version}-{name}");
            let t = TempDir::new(&case);
            let dir = fixture(&t, &case);
            // The log's synced mark is the one file a refused open writes
            // here (wal-db writes it as it reads the log; the `-switched`
            // copies were taken before their log wrote one). These copies
            // hold no torn log tail and no temporary files, which any open
            // finishes or removes first.
            let synced = dir.join("core").join("log").join("synced");
            let files = |dir: &Path| -> Vec<(PathBuf, Vec<u8>)> {
                files(dir)
                    .into_iter()
                    .filter(|(path, _)| *path != synced)
                    .collect()
            };
            let before = files(&dir);
            for _ in 0..2 {
                assert!(
                    matches!(
                        Database::builder(&dir).keys(new_key()).open(),
                        Err(nex_db::Error::RekeyUnfinished { replica: false })
                    ),
                    "{case}: open"
                );
                assert!(
                    matches!(
                        nex_db::reauthenticate(&dir, new_key()),
                        Err(nex_db::Error::RekeyUnfinished { replica: false })
                    ),
                    "{case}: reauthenticate"
                );
            }
            let after = files(&dir);
            let changed: Vec<_> = after
                .iter()
                .filter(|f| !before.contains(f))
                .map(|(path, _)| path.strip_prefix(&dir).unwrap().to_path_buf())
                .collect();
            assert!(
                before.len() == after.len() && changed.is_empty(),
                "{case}: files changed: {changed:?}, {} before, {} after",
                before.len(),
                after.len()
            );

            let done = format!("{case}-finished");
            let t = TempDir::new(&done);
            let dir = fixture(&t, &done);
            accept(&dir, new_key());
            let db = Database::builder(&dir).keys(new_key()).open().unwrap();
            assert!(!db.key_status().unwrap().finishing(), "{done}");
            for who in ["ann@example.com", "bob@example.com"] {
                assert!(matches!(
                    db.auth().verify_password(who, PASSWORD),
                    Ok(nex_db::PasswordCheck::Verified(_))
                ));
            }
            let content = db.content();
            let read = (0..pages)
                .filter(|i| {
                    content
                        .resolve_draft(DEFAULT_SITE, &format!("/{}/{}", i / 500, i % 500))
                        .unwrap()
                        .and_then(|route| content.draft(route.entity()).unwrap())
                        .is_some_and(|entry| format!("{entry:?}").contains("ok words"))
                })
                .count();
            assert_eq!(read, pages, "{done}");
        }
    }
}

/// Backups 0.9.56 and 0.9.55 took during a re-key, each version built from
/// its tag: as for the re-keys above, then a backup right after the switch
/// (`backup-..-switched`), or of the `-pass` directory above opened again
/// (`backup-..-pass`). Beside each: the directory that version restored
/// from it, and that directory after that version finished the re-key. The
/// directory restored from `-pass` holds 2,100 pages, more than one
/// checkpoint seals again (see `tests/fixtures/rekey-fixtures.md`); the
/// others hold two.
///
/// No path through this version takes such a backup before the re-key has
/// finished, and none changes a byte of the backup: `restore` refuses it
/// (no record), `restore_unauthenticated` restores it, and the restored
/// directory is refused by `open` (`BackupBeforeAuthentication`) and by
/// `reauthenticate` (`RekeyUnfinished`); the directory the earlier version
/// restored is refused by both (`RekeyUnfinished`). Refusals change no
/// data. The way out: the version that took the
/// backup restores it and finishes the re-key, then `reauthenticate`, and
/// every page and account reads back.
#[test]
fn test_a_backup_taken_during_an_earlier_versions_rekey_is_taken_once_that_version_finished_it() {
    const PASSWORD: &str = "the account's own password";
    let new_key = || nex_db::Keys::secret(&mut [2u8; 32]);
    let without_synced = |dir: &Path| -> Vec<(PathBuf, Vec<u8>)> {
        files(dir)
            .into_iter()
            .filter(|(path, _)| {
                !(path.file_name().is_some_and(|n| n == "synced")
                    && path
                        .parent()
                        .and_then(Path::file_name)
                        .is_some_and(|n| n == "log"))
            })
            .collect()
    };
    let unchanged = |dir: &Path, before: &[(PathBuf, Vec<u8>)], what: &str| {
        let after = without_synced(dir);
        assert!(before == after.as_slice(), "{what}: files changed");
    };
    for version in ["0.9.56", "0.9.55"] {
        for name in ["switched", "pass"] {
            let pages = 2;
            let case = format!("{version}-rekey-{name}");
            let t = TempDir::new(&format!("backup-{case}"));
            let backup = fixture(&t, &format!("backup-{case}"));
            let kept = files(&backup);
            let into = t.0.join("restored");
            assert!(
                matches!(
                    nex_db::restore(&backup, &into, nex_db::RestorePoint::Latest),
                    Err(nex_db::Error::BackupBeforeAuthentication)
                ),
                "{case}: restore"
            );
            let _ = nex_db::restore_unauthenticated(&backup, &into, nex_db::RestorePoint::Latest)
                .unwrap();
            assert!(kept == files(&backup), "{case}: the backup changed");
            let before = without_synced(&into);
            for _ in 0..2 {
                assert!(
                    matches!(
                        Database::builder(&into).keys(new_key()).open(),
                        Err(nex_db::Error::BackupBeforeAuthentication)
                    ),
                    "{case}: open after restore_unauthenticated"
                );
                assert!(
                    matches!(
                        nex_db::reauthenticate(&into, new_key()),
                        Err(nex_db::Error::RekeyUnfinished { replica: false })
                    ),
                    "{case}: reauthenticate after restore_unauthenticated"
                );
            }
            unchanged(&into, &before, &case);

            let t = TempDir::new(&format!("restored-{case}"));
            let dir = fixture(&t, &format!("restored-{case}"));
            let before = without_synced(&dir);
            for _ in 0..2 {
                assert!(
                    matches!(
                        Database::builder(&dir).keys(new_key()).open(),
                        Err(nex_db::Error::RekeyUnfinished { replica: false })
                    ),
                    "{case}: open of the earlier version's restore"
                );
                assert!(
                    matches!(
                        nex_db::reauthenticate(&dir, new_key()),
                        Err(nex_db::Error::RekeyUnfinished { replica: false })
                    ),
                    "{case}: reauthenticate of the earlier version's restore"
                );
            }
            unchanged(&dir, &before, &case);

            let done = format!("restored-{case}-finished");
            let t = TempDir::new(&done);
            let dir = fixture(&t, &done);
            accept(&dir, new_key());
            let db = Database::builder(&dir).keys(new_key()).open().unwrap();
            assert!(!db.key_status().unwrap().finishing(), "{done}");
            for who in ["ann@example.com", "bob@example.com"] {
                assert!(matches!(
                    db.auth().verify_password(who, PASSWORD),
                    Ok(nex_db::PasswordCheck::Verified(_))
                ));
            }
            let content = db.content();
            let read = (0..pages)
                .filter(|i| {
                    content
                        .resolve_draft(DEFAULT_SITE, &format!("/{}/{}", i / 500, i % 500))
                        .unwrap()
                        .and_then(|route| content.draft(route.entity()).unwrap())
                        .is_some_and(|entry| format!("{entry:?}").contains("ok words"))
                })
                .count();
            assert_eq!(read, pages, "{done}");
        }
    }
}

/// A backup 0.9.57 took and restored, then opened first by 0.9.56 or
/// 0.9.55 (its restore marker still in place), re-keyed there to `[2; 32]`
/// and stopped right after the switch (`-switched`), or opened again and
/// stopped in the middle of a checkpoint (`-pass`); `-pass-finished` is the
/// latter after that version finished the re-key. Ann and Bob, two pages.
///
/// The key ring shows that version began the re-key, so this version
/// refuses both (`RekeyUnfinished`), under `reauthenticate` too, whatever
/// the restore marker says, and changes no data.
/// Once that version has finished it, `reauthenticate` takes it.
#[test]
fn test_a_rekey_an_earlier_version_began_after_this_versions_restore_is_refused() {
    const PASSWORD: &str = "the account's own password";
    let new_key = || nex_db::Keys::secret(&mut [2u8; 32]);
    for version in ["0.9.56", "0.9.55"] {
        for name in ["switched", "pass"] {
            let case = format!("restored-0.9.57-then-{version}-rekey-{name}");
            let t = TempDir::new(&case);
            let dir = fixture(&t, &case);
            assert!(dir.join("auth").join("restored").exists(), "{case}: marker");
            let synced = dir.join("core").join("log").join("synced");
            let files = |dir: &Path| -> Vec<(PathBuf, Vec<u8>)> {
                files(dir)
                    .into_iter()
                    .filter(|(path, _)| *path != synced)
                    .collect()
            };
            let before = files(&dir);
            for _ in 0..2 {
                assert!(
                    matches!(
                        Database::builder(&dir).keys(new_key()).open(),
                        Err(nex_db::Error::RekeyUnfinished { replica: false })
                    ),
                    "{case}: open"
                );
                assert!(
                    matches!(
                        nex_db::reauthenticate(&dir, new_key()),
                        Err(nex_db::Error::RekeyUnfinished { replica: false })
                    ),
                    "{case}: reauthenticate"
                );
            }
            assert!(before == files(&dir), "{case}: files changed");
        }
        let done = format!("restored-0.9.57-then-{version}-rekey-pass-finished");
        let t = TempDir::new(&done);
        let dir = fixture(&t, &done);
        accept(&dir, new_key());
        let db = Database::builder(&dir).keys(new_key()).open().unwrap();
        assert!(!db.key_status().unwrap().finishing(), "{done}");
        for who in ["ann@example.com", "bob@example.com"] {
            assert!(matches!(
                db.auth().verify_password(who, PASSWORD),
                Ok(nex_db::PasswordCheck::Verified(_))
            ));
        }
        let content = db.content();
        for i in 0..2 {
            let route = content
                .resolve_draft(DEFAULT_SITE, &format!("/0/{i}"))
                .unwrap()
                .unwrap();
            assert!(content.draft(route.entity()).unwrap().is_some(), "{done}");
        }
    }
}

/// Databases 0.9.48 wrote with every one-way step taken, opened by this
/// version: `steps-0.9.48` closed, `steps-0.9.48-stopped` stopped without
/// closing, `steps-0.9.48-backup` the backup `enable_value_files` took, and
/// `steps-0.9.48-audit.bin` a signed audit export. Written by
/// `examples/write_fixture.rs`, which lists the steps; the release before
/// 1.0 writes them again.
mod steps {
    use super::{TempDir, fixture, text};
    use nex_db::{
        AccountId, ApiKeyCheck, CommitOptions, Committed, DEFAULT_SITE, Database, EntityId, Health,
        Keys, Locale, ReleaseState, RestorePoint, RouteKind, SessionSpec, SignIn, Validation,
        Value,
    };

    /// The test root key the fixtures were re-keyed to.
    const ROOT_KEY: [u8; 32] = [
        0x6e, 0x65, 0x78, 0x2d, 0x64, 0x62, 0x20, 0x66, 0x69, 0x78, 0x74, 0x75, 0x72, 0x65, 0x20,
        0x6b, 0x65, 0x79, 0x2c, 0x20, 0x74, 0x65, 0x73, 0x74, 0x73, 0x20, 0x6f, 0x6e, 0x6c, 0x79,
        0x21, 0x0a,
    ];

    /// What `write_fixture` printed.
    struct Written {
        name: &'static str,
        ann: &'static str,
        bob: &'static str,
        dan: &'static str,
        carol: &'static str,
        token: &'static str,
        bound: &'static str,
        key: &'static str,
        revoked: &'static str,
        recovery: &'static str,
        #[cfg_attr(not(feature = "totp"), allow(dead_code))]
        totp: &'static str,
        profile: &'static str,
        about: &'static str,
        old: &'static str,
        post: &'static str,
        launch: &'static str,
        later: &'static str,
        image: &'static str,
        thumb: &'static str,
        keyed: &'static str,
        guide: &'static str,
        after: &'static str,
        big: &'static str,
        #[cfg_attr(not(feature = "audit-export"), allow(dead_code))]
        audit_key: [u8; 32],
        tail: Option<&'static str>,
    }

    // Printed by `examples/write_fixture.rs` when it wrote the fixtures.
    const CLOSED: Written = Written {
        name: "steps-0.9.48",
        ann: "01MA1B46W03J7G7KMFAXREGQX6",
        bob: "01MA1B46ZF2Q0BGQRCV3JP23XW",
        dan: "01MA1B46XCJ8STVWS49RY592B2",
        carol: "01MA1B4782BS9G3QN88WSR250W",
        token: "AQAAAABXAAiabTY20YOjpFd_MMXCjxi_5nPLeDRn_m-0t7jU",
        bound: "AQAAAOoTL7gUr_BdNDuBTSFUKDpA2HiHQmPUQP-9iRcs3pPO",
        key: "AQAAAJRPomZSVnIb-THT9KQ0rzvf2CnpfKyAecxEIoESTY5B",
        revoked: "AQAAAOgrglh0cTf68ClVPIoOClu2Mw3XzNKJVpd9w_VhO453",
        recovery: "h1afg-4s54z",
        totp: "BKOK7EVGDC3FNZHAXI2WQCZR5RUSHYMV",
        profile: "01MA1B46ZQTC1MBM75W22FKBET",
        about: "01MA1B46ZX8CPYS6W6N4PDDJ6V",
        old: "01MA1B4703TF1BB7T2KMYM585E",
        post: "01MA1B4707FNHZNG154MMWHXTV",
        launch: "01MA1B470JPWNFN5N7JKCNFWA3",
        later: "01MA1B470QQ73JE7Q0KXDW3WE2",
        image: "01MA1B470XFEJNQWA1ASSFXMX5",
        thumb: "01MA1B470ZNPD8K5A2H622V1MC",
        keyed: "01MA1B4711FWS52HDGEHFHYNCX",
        guide: "01MA1B471JEJVEZ4PCR1NS3P83",
        after: "01MA1B47876FCMC075MFV2S04E",
        big: "01MA1B47W6HRABEXRDC36M2YZ3",
        audit_key: [
            143, 96, 201, 70, 234, 246, 228, 36, 129, 194, 172, 144, 98, 69, 190, 40, 48, 30, 209,
            55, 136, 74, 193, 71, 4, 55, 249, 246, 214, 84, 29, 4,
        ],
        tail: None,
    };
    const STOPPED: Written = Written {
        name: "steps-0.9.48-stopped",
        ann: "01MA1B488KQC98KCNX8236AKS8",
        bob: "01MA1B48DT2BT7D62Q8RH3P03B",
        dan: "01MA1B48AXQJ4XZ1NNZPEQ7BDZ",
        carol: "01MA1B48PDWRKQ75NSNZ1K0CT6",
        token: "AQAAAJxsm_zROEZCc3SmMq5yMi_pmbvP1LaoYft3u9cyVDYp",
        bound: "AQAAAIPFvL6v1f7ACi83MLtrVSKrL4ozRKd9twUfsp0aFfsZ",
        key: "AQAAAM7dAWay1Ps6IcjAU6mt7kEpgNdAeQ1qkBSN4uivuMQp",
        revoked: "AQAAALWdjHgOkLH6d4POgEDspOH40WY4H_kWgiq7XM6FyZEH",
        recovery: "6rgxy-v2bwb",
        totp: "GE2GSIJXQCPAMG2ECHC7F4T3FGGMIWJ4",
        profile: "01MA1B48E34RBM4R49X6ZWEP4A",
        about: "01MA1B48E94PJ9TJK6TAB3KBWG",
        old: "01MA1B48EFMQMZ2VTYVHXRWBT4",
        post: "01MA1B48EM2S9G8C08T5AKHRQS",
        launch: "01MA1B48F0QQKBTPPHZQ4CWJJD",
        later: "01MA1B48F6A95MDXRPQA2Z3T5P",
        image: "01MA1B48FBNWHG0D013FP2DQ4Z",
        thumb: "01MA1B48FDZJY3X6J0SQ1KSY6K",
        keyed: "01MA1B48FE2PE4T7Z2Q1FCVGNA",
        guide: "01MA1B48G2QXS6JSQH4P1XN6EJ",
        after: "01MA1B48PKTMPGT6XX6HMTX26H",
        big: "01MA1B49BB4NGEGB2JXC0ZHEZ3",
        audit_key: [
            100, 218, 245, 95, 12, 32, 143, 156, 152, 101, 11, 217, 98, 4, 51, 114, 133, 239, 211,
            236, 81, 74, 247, 159, 20, 242, 211, 180, 84, 150, 201, 203,
        ],
        tail: Some("01MA1B49FKQ443FBA08ESR7PHZ"),
    };

    fn open(path: &std::path::Path) -> Database {
        let mut key = ROOT_KEY;
        Database::builder(path)
            .keys(Keys::secret(&mut key))
            .open()
            .unwrap()
    }

    fn id(text: &str) -> EntityId {
        text.parse().unwrap()
    }

    fn signs_in(db: &Database, realm: &str, who: &str, password: &str) -> AccountId {
        match db
            .auth_realm(realm)
            .unwrap()
            .sign_in(who, password, SessionSpec::web())
            .unwrap()
        {
            SignIn::Success { account, .. } => account,
            other => panic!("{who}'s sign-in: {other:?}"),
        }
    }

    fn resolves(db: &Database, path: &str) -> Option<(EntityId, RouteKind)> {
        db.content()
            .resolve(DEFAULT_SITE, path)
            .unwrap()
            .map(|r| (r.entity(), r.kind()))
    }

    /// Everything the fixture holds reads back as it was written.
    fn check(db: &Database, w: &Written) {
        assert_eq!(db.health(), Health::Ready);
        let ann: AccountId = w.ann.parse().unwrap();
        let dan: AccountId = w.dan.parse().unwrap();

        // Accounts, before and after the re-key, in two realms.
        assert_eq!(
            signs_in(
                db,
                "users",
                "ann@example.com",
                "correct horse battery staple"
            ),
            ann
        );
        assert!(matches!(
            db.auth()
                .sign_in("ann@example.com", "wrong", SessionSpec::web())
                .unwrap(),
            SignIn::Failed
        ));
        assert_eq!(
            signs_in(db, "staff", "bob@example.com", "staff password one"),
            w.bob.parse().unwrap()
        );
        assert_eq!(
            signs_in(db, "users", "carol@example.com", "written after the re-key"),
            w.carol.parse().unwrap()
        );
        // A second factor is on: no session from the password alone.
        assert!(matches!(
            db.auth()
                .sign_in(
                    "dan@example.com",
                    "second factor password",
                    SessionSpec::web()
                )
                .unwrap(),
            SignIn::NeedsSecondFactor { .. }
        ));

        // The 400-day session, API keys, a role, an external identity.
        match db.auth().validate(w.token).unwrap() {
            Validation::Valid(session) => assert_eq!(session.account(), ann),
            Validation::Expired => {}
            other => panic!("the session: {other:?}"),
        }
        match db.auth().validate_api_key(w.key).unwrap() {
            ApiKeyCheck::Valid {
                account, scopes, ..
            } => {
                assert_eq!(account, ann);
                assert_eq!(scopes, ["read"]);
            }
            other => panic!("the API key: {other:?}"),
        }
        assert_eq!(
            db.auth().validate_api_key(w.revoked).unwrap(),
            ApiKeyCheck::Revoked
        );
        assert!(db.auth().allowed(ann, "publish").unwrap());
        assert!(!db.auth().allowed(dan, "publish").unwrap());
        assert_eq!(
            db.auth().find_external("github", "1234567").unwrap(),
            Some(ann)
        );

        // Content: two revisions with the draft a reference to the second,
        // a draft over a published revision, a translation, a deleted
        // page, and a type kept to two revisions.
        let profile = id(w.profile);
        assert_eq!(resolves(db, "/u/ann"), Some((profile, RouteKind::Page)));
        assert_eq!(text(db, profile, "display_name", false), "Ann B");
        assert_eq!(text(db, profile, "display_name", true), "Ann B");
        assert_eq!(db.content().revisions(profile).unwrap().len(), 2);
        let about = id(w.about);
        assert_eq!(text(db, about, "title", false), "About");
        assert_eq!(text(db, about, "title", true), "About us (draft)");
        let fr = Locale::new("fr").unwrap();
        assert_eq!(
            db.content()
                .get_in(about, fr)
                .unwrap()
                .unwrap()
                .field("title")
                .and_then(Value::as_text),
            Some("A propos")
        );
        assert_eq!(resolves(db, "/fr/about"), Some((about, RouteKind::Page)));
        let old = id(w.old);
        assert_eq!(resolves(db, "/old"), Some((old, RouteKind::Gone)));
        assert!(db.content().get(old).unwrap().is_none());
        let post = id(w.post);
        assert_eq!(text(db, post, "title", false), "v3");
        assert_eq!(db.content().revisions(post).unwrap().len(), 2);

        // Releases: one published, one still scheduled.
        assert_eq!(resolves(db, "/launch").map(|r| r.0), Some(id(w.launch)));
        assert!(resolves(db, "/later").is_none());
        let releases = db.content().releases().unwrap();
        let later = releases.iter().find(|r| r.name() == "later").unwrap();
        assert!(matches!(later.state(), ReleaseState::Scheduled { .. }));
        assert_eq!(later.items()[0].entity(), id(w.later));
        let launch = releases.iter().find(|r| r.name() == "launch").unwrap();
        assert!(matches!(launch.state(), ReleaseState::Published { .. }));

        // An asset and its variant.
        let image = db.content().draft(id(w.image)).unwrap().unwrap();
        let info = image.asset().unwrap();
        assert_eq!(
            (info.media_type(), info.size(), info.dimensions()),
            ("image/png", 4_096, Some((640, 480)))
        );
        assert_eq!(info.alt(), Some("A test image"));
        let thumb = db.content().draft(id(w.thumb)).unwrap().unwrap();
        assert_eq!(
            thumb.asset().unwrap().variant_of(),
            Some((id(w.image), "thumb"))
        );

        // The keyed commit, the second space, a page written after the
        // re-key, and one with a value in a value file.
        assert_eq!(resolves(db, "/keyed").map(|r| r.0), Some(id(w.keyed)));
        let docs = db.content_space("docs").unwrap();
        assert_eq!(
            docs.resolve(DEFAULT_SITE, "/guide")
                .unwrap()
                .unwrap()
                .entity(),
            id(w.guide)
        );
        assert!(resolves(db, "/guide").is_none());
        assert_eq!(text(db, id(w.after), "title", false), "After");
        let body = text(db, id(w.big), "body", false);
        assert_eq!(body, "nex-db value file ".repeat(1_024));
        if let Some(tail) = w.tail {
            assert_eq!(resolves(db, "/tail").map(|r| r.0), Some(id(tail)));
            let _ = signs_in(db, "users", "erin@example.com", "only in the log");
        }

        second_factors(db, w, dan);
    }

    /// Dan's passkey and bound device, and the audit export, in builds
    /// that have them.
    #[allow(unused_variables)]
    fn second_factors(db: &Database, w: &Written, dan: AccountId) {
        #[cfg(feature = "passkey")]
        assert_eq!(db.auth().passkeys(dan).unwrap().len(), 1);
        // A device-bound session needs a proof, in every build.
        assert_eq!(
            db.auth().validate(w.bound).unwrap(),
            Validation::ProofNeeded
        );
        #[cfg(feature = "device")]
        {
            assert_eq!(db.auth().devices(dan).unwrap().len(), 1);
            let signer = crypt_io::sign::Ed25519SigningKey::from_seed(&[9; 32]).unwrap();
            let challenge = db.auth().device_challenge(w.bound).unwrap().unwrap();
            let proved = db
                .auth()
                .prove_device(
                    w.bound,
                    challenge.as_bytes(),
                    &signer.sign(challenge.as_bytes()),
                )
                .unwrap();
            assert!(matches!(proved, Validation::Valid(s) if s.account() == dan));
        }
        #[cfg(feature = "audit-export")]
        {
            assert_eq!(db.auth().audit_public_key().unwrap(), w.audit_key);
            let export = db.auth().audit_export(..).unwrap();
            assert!(!export.events().is_empty());
        }
    }

    /// Dan's TOTP code for the current step completes a sign-in. The
    /// generator confirmed TOTP with the previous step's code, so this
    /// passes straight after the fixtures are written. Once per copy: a
    /// code is refused a second time within its 30 seconds.
    #[cfg(feature = "totp")]
    fn totp_signs_in(db: &Database, w: &Written, dan: AccountId) {
        let SignIn::NeedsSecondFactor { challenge } = db
            .auth()
            .sign_in(
                "dan@example.com",
                "second factor password",
                SessionSpec::web(),
            )
            .unwrap()
        else {
            panic!("dan needs a second factor");
        };
        let secret = base32_decode(w.totp);
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs();
        let code = format!("{:06}", crypt_io::otp::totp(&secret, now, 6).unwrap());
        match db
            .auth()
            .verify_totp(&challenge, &code, SessionSpec::web())
            .unwrap()
        {
            SignIn::Success { account, .. } => assert_eq!(account, dan),
            other => panic!("dan's code: {other:?}"),
        }
    }

    #[cfg(feature = "totp")]
    fn base32_decode(text: &str) -> Vec<u8> {
        let mut out = Vec::new();
        let (mut bits, mut acc) = (0u32, 0u64);
        for c in text.bytes() {
            let v = match c {
                b'A'..=b'Z' => c - b'A',
                b'2'..=b'7' => c - b'2' + 26,
                _ => continue,
            };
            acc = (acc << 5) | u64::from(v);
            bits += 5;
            if bits >= 8 {
                bits -= 8;
                out.push((acc >> bits) as u8);
            }
        }
        out
    }

    /// Open a copy of `w`, check it, take the one-time steps, write, and
    /// check it again after two reopens.
    fn upgrade(w: &Written) {
        let dir = TempDir::new(w.name);
        let path = fixture(&dir, w.name);
        let mut key = ROOT_KEY;
        super::accept(&path, Keys::secret(&mut key));
        let ann: AccountId = w.ann.parse().unwrap();
        {
            let db = open(&path);
            check(&db, w);
            // A recovery code works once.
            assert!(db.auth().use_recovery_code(ann, w.recovery).unwrap());
            assert!(!db.auth().use_recovery_code(ann, w.recovery).unwrap());
            #[cfg(feature = "totp")]
            totp_signs_in(&db, w, w.dan.parse().unwrap());
            // The idempotency keys still answer (within their window) and
            // take a new key.
            let again = db
                .commit_with(
                    CommitOptions::new().idempotency_key(b"fixture-commit-1"),
                    |_| Ok(()),
                )
                .unwrap();
            assert!(matches!(
                again,
                Committed::New(()) | Committed::Duplicate { .. }
            ));
            let new = db
                .commit_with(
                    CommitOptions::new().idempotency_key(b"after the upgrade"),
                    |tx| {
                        let rid = tx.content().create(
                            nex_db::Entity::new("page")
                                .field("title", "New")
                                .path("/new"),
                        )?;
                        let _ = tx.content().publish(rid)?;
                        Ok(rid)
                    },
                )
                .unwrap();
            assert!(matches!(new, Committed::New(_)));
            let _ = db
                .auth()
                .sign_up("fay@example.com", "a new password")
                .unwrap();
        }
        for _ in 0..2 {
            let db = open(&path);
            check(&db, w);
            assert!(resolves(&db, "/new").is_some());
            let _ = signs_in(&db, "users", "fay@example.com", "a new password");
        }
    }

    /// A database 0.9.48 closed after every one-way step opens, and
    /// everything in it reads back.
    #[test]
    fn test_a_database_with_every_step_closed_opens() {
        upgrade(&CLOSED);
    }

    /// The same, stopped without closing: the log, with commits the stores
    /// have not taken, is replayed.
    #[test]
    fn test_a_database_with_every_step_stopped_opens() {
        upgrade(&STOPPED);
    }

    /// The fixtures hold the higher format numbers the steps write, read
    /// from the files as written: catalog format 4 with every feature bit,
    /// key ring and account keys format 2 (a re-key), sessions checkpoint
    /// format 3 (a bound session lives), and lsm-db's version 2 manifest
    /// with a value file. The formats inside the sealed stores (entity
    /// head 7, types 4, space settings 2, realm policy 2) are checked by
    /// reading what they hold.
    #[test]
    fn test_the_fixtures_hold_every_higher_format() {
        let u16_at = |bytes: &[u8], at: usize| u16::from_le_bytes([bytes[at], bytes[at + 1]]);
        for name in [CLOSED.name, STOPPED.name] {
            let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
                .join("tests/fixtures")
                .join(name);
            let read = |path: &str| std::fs::read(root.join(path)).unwrap();
            let catalog = read("core/catalog.ckpt");
            assert_eq!(u16_at(&catalog, 0), 4, "{name}");
            let features = u64::from_le_bytes(catalog[2..10].try_into().unwrap());
            assert_eq!(features, 0b11_1111, "{name}: every feature bit");
            let ring = read("auth/keyring");
            assert_eq!((&ring[..8], u16_at(&ring, 8)), (&b"NXDBRING"[..], 2));
            let keys = read("auth/account-keys");
            assert_eq!((&keys[..8], u16_at(&keys, 8)), (&b"NXDBKEYS"[..], 2));
            assert_eq!(u16_at(&read("auth/sessions.ckpt"), 0), 3, "{name}");
            let manifest = read("content/store/MANIFEST");
            assert!(manifest.starts_with(b"LSMDB-MANIFEST v2\n"), "{name}");
            let value_files = std::fs::read_dir(root.join("content/store"))
                .unwrap()
                .filter(|e| {
                    e.as_ref()
                        .unwrap()
                        .file_name()
                        .to_string_lossy()
                        .ends_with(".vlog")
                })
                .count();
            assert_eq!(value_files, 1, "{name}");
        }
    }

    /// The backup `enable_value_files` took restores and opens with the
    /// caller's key: it holds no key of its own.
    #[test]
    fn test_its_backup_restores() {
        let dir = TempDir::new("steps-backup");
        let backup = fixture(&dir, "steps-0.9.48-backup");
        let into = dir.0.join("restored");
        // A backup an older version made holds no record to check it by.
        assert!(matches!(
            nex_db::restore(&backup, &into, RestorePoint::Latest),
            Err(nex_db::Error::BackupBeforeAuthentication)
        ));
        let _ = nex_db::restore_unauthenticated(&backup, &into, RestorePoint::Latest).unwrap();
        let mut key = ROOT_KEY;
        let _ = nex_db::reauthenticate(&into, Keys::secret(&mut key)).unwrap();
        let db = open(&into);
        assert_eq!(db.health(), Health::Ready);
        assert_eq!(
            signs_in(
                &db,
                "users",
                "carol@example.com",
                "written after the re-key"
            ),
            CLOSED.carol.parse().unwrap()
        );
        assert_eq!(text(&db, id(CLOSED.after), "title", false), "After");
        // Taken before the switch: no value-file page yet.
        assert!(resolves(&db, "/big").is_none());
    }

    /// The signed audit export 0.9.48 wrote verifies under its key.
    #[cfg(feature = "audit-export")]
    #[test]
    fn test_its_audit_export_verifies() {
        let bytes = std::fs::read(
            std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
                .join("tests/fixtures/steps-0.9.48-audit.bin"),
        )
        .unwrap();
        let export = nex_db::AuditExport::from_bytes(&bytes, &CLOSED.audit_key).unwrap();
        assert!(!export.events().is_empty());
        let mut tampered = bytes.clone();
        tampered[10] ^= 1;
        assert!(nex_db::AuditExport::from_bytes(&tampered, &CLOSED.audit_key).is_err());
    }
}

/// A replica shipment 0.9.49 wrote, read by this version: a replica
/// restored from `shipment-0.9.49-backup` receives `shipment-0.9.49.bin`
/// (format 2, with the data keys of the accounts it writes) and reads
/// everything in it, also once promoted. Written by
/// `examples/write_fixture.rs`.
mod shipment {
    use super::{TempDir, fixture};
    use nex_db::{
        AccountId, DEFAULT_SITE, Database, EntityId, Keys, RestorePoint, SessionSpec, SignIn,
        Validation,
    };

    /// The test root key the fixture database was made under.
    const ROOT_KEY: [u8; 32] = [
        0x6e, 0x65, 0x78, 0x2d, 0x64, 0x62, 0x20, 0x66, 0x69, 0x78, 0x74, 0x75, 0x72, 0x65, 0x20,
        0x6b, 0x65, 0x79, 0x2c, 0x20, 0x74, 0x65, 0x73, 0x74, 0x73, 0x20, 0x6f, 0x6e, 0x6c, 0x79,
        0x21, 0x0a,
    ];

    /// What `write_fixture` printed.
    struct Shipped {
        name: &'static str,
        position: u64,
        ann: &'static str,
        gil: &'static str,
        eve: &'static str,
        token: &'static str,
        recovery: &'static str,
        page: &'static str,
    }

    // Printed by `examples/write_fixture.rs` when it wrote the fixtures.
    // Written by nex-db 0.9.49.
    const SHIPPED: Shipped = Shipped {
        name: "shipment-0.9.49",
        position: 12,
        ann: "01MA1H13DQADKZC205WHJHF8FC",
        gil: "01MA1H13J1HC06XHWPH8X2BBQA",
        eve: "01MA1H13JWJT7W54T6J4Z3M0J0",
        token: "AQAAAOPdE39l_74Qj7UJKgnmoMy442CGzWckEVKF_dsSvudQ",
        recovery: "smyvs-ep170",
        page: "01MA1H13K53CY3PHM3Y90KW9WS",
    };

    fn builder(path: &std::path::Path) -> nex_db::Builder {
        let mut key = ROOT_KEY;
        Database::builder(path).keys(Keys::secret(&mut key))
    }

    fn account(text: &str) -> AccountId {
        text.parse().unwrap()
    }

    /// The shipment reaches the replica's position from the backup, and
    /// the account it creates reads there, signs in once the replica is
    /// promoted, and is the account its session and recovery codes name.
    #[test]
    fn test_a_replica_receives_it_and_reads_everything_in_it() {
        let s = &SHIPPED;
        let dir = TempDir::new("shipment");
        let fixtures = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures");
        let replica_dir = dir.0.join("replica");
        // From a copy: a restore takes the backup directory's lock.
        let _ = nex_db::restore_unauthenticated(
            fixture(&dir, &format!("{}-backup", s.name)),
            &replica_dir,
            RestorePoint::Latest,
        )
        .unwrap();
        let mut key = ROOT_KEY;
        let _ = nex_db::reauthenticate(&replica_dir, Keys::secret(&mut key)).unwrap();
        let bytes = std::fs::read(fixtures.join(format!("{}.bin", s.name))).unwrap();
        assert_eq!(&bytes[..10], b"NXDBSHIP\x02\x00");

        let replica = builder(&replica_dir).open_replica().unwrap();
        let page: EntityId = s.page.parse().unwrap();
        assert!(replica.auth().account(account(s.gil)).unwrap().is_none());
        assert!(replica.content().get(page).unwrap().is_none());
        let at = replica.receive(&mut bytes.as_slice()).unwrap();
        assert_eq!(at.get(), s.position);
        // Received again: nothing changes.
        assert!(replica.receive(&mut bytes.as_slice()).is_err());
        assert_eq!(replica.position().get(), s.position);

        assert!(replica.auth().account(account(s.ann)).unwrap().is_some());
        assert!(replica.auth().account(account(s.gil)).unwrap().is_some());
        assert!(replica.auth().account(account(s.eve)).unwrap().is_none());
        assert!(matches!(
            replica.auth().validate(s.token).unwrap(),
            Validation::Valid(session) if session.account() == account(s.gil)
        ));
        assert!(replica.content().get(page).unwrap().is_some());
        assert!(
            replica
                .content()
                .resolve(DEFAULT_SITE, "/shipped")
                .unwrap()
                .is_some()
        );
        drop(replica);

        // Promoted: the directory opens as a database that writes.
        let db = builder(&replica_dir).open().unwrap();
        assert_eq!(db.position().get(), s.position);
        let signs_in = |who: &str, password: &str| {
            matches!(
                db.auth()
                    .sign_in(who, password, SessionSpec::web())
                    .unwrap(),
                SignIn::Success { .. }
            )
        };
        assert!(signs_in("gil@example.com", "shipped to the replica"));
        assert!(signs_in("ann@example.com", "correct horse battery staple"));
        assert!(!signs_in("eve@example.com", "erased before shipping"));
        assert!(
            db.auth()
                .use_recovery_code(account(s.gil), s.recovery)
                .unwrap()
        );
    }
}
