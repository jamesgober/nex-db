//! Databases 0.8.1 wrote, opened by this version.
//!
//! The fixtures were written by 0.8.1 with every engine in use: an account
//! in the default realm and one in a realm of its own, a session, an API
//! key and a revoked one, pages published, one published twice, one with a
//! draft over its published revision, one deleted (its path answers gone),
//! and a page in a space of
//! its own. `db-0.8.1` was closed; `db-0.8.1-stopped` was stopped without
//! closing, so its log holds commits the stores have not taken yet.
//!
//! Each test opens a copy, checks everything 0.8.1 wrote, writes, and opens
//! it again.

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
    name: "db-0.8.1",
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
    name: "db-0.8.1-stopped",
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
/// record formats, is replayed, and everything in it reads back.
#[test]
fn test_a_database_0_8_1_stopped_opens() {
    upgrade(&STOPPED);
}
