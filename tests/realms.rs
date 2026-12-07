//! Named realms and spaces.

use std::{path::PathBuf, time::Duration};

use nex_db::{
    CollectionKind, DEFAULT_SITE, Database, Entity, Error, Locale, PasswordCheck, RealmPolicy,
    SessionSpec, SignIn, SpaceSpec, Standing, Validation,
};

struct TempDir(PathBuf);

impl TempDir {
    fn new(name: &str) -> Self {
        TempDir(std::env::temp_dir().join(format!(
            "nex-db-realms-{name}-{}-{}",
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

#[test]
fn test_realms_hold_their_own_accounts_sessions_and_policy() {
    let dir = TempDir::new("realms");
    let (staff_token, user_token) = {
        let db = Database::open(&dir.0).unwrap();
        let hour = Duration::from_secs(3600);
        db.define_realm(
            "staff",
            RealmPolicy::new()
                .lockout(2, Duration::from_secs(600), hour)
                .max_session(hour)
                .pending_verification(),
        )
        .unwrap();
        assert!(matches!(
            db.define_realm("staff", RealmPolicy::new()),
            Err(Error::AlreadyExists { .. })
        ));
        assert!(db.define_realm("bad name", RealmPolicy::new()).is_err());
        assert!(db.auth_realm("nobody").is_err());

        let staff = db.auth_realm("staff").unwrap();
        let password = db.auth().hash_password(PASSWORD).unwrap();
        // The same identifier in two realms: two accounts.
        let user = db
            .auth()
            .create_account("ann@example.com", &password)
            .unwrap();
        let admin = staff.create_account("ann@example.com", &password).unwrap();
        assert_ne!(user, admin);
        assert_eq!(
            staff.standing(admin).unwrap(),
            Some(Standing::PendingVerification)
        );
        assert_eq!(db.auth().standing(user).unwrap(), Some(Standing::Active));
        assert_eq!(db.auth().standing(admin).unwrap(), None);

        // A session of one realm is unknown in the other, and the realm's
        // limit cuts a longer one.
        let SignIn::Success { token, .. } = staff
            .sign_in("ann@example.com", PASSWORD, SessionSpec::web())
            .unwrap()
        else {
            panic!("staff sign-in");
        };
        let Validation::Valid(session) = staff.validate(&token).unwrap() else {
            panic!("valid in staff");
        };
        assert!(session.expires_at() <= std::time::SystemTime::now() + Duration::from_secs(3601));
        assert_eq!(db.auth().validate(&token).unwrap(), Validation::Unknown);
        let user_token = db.auth().issue_session(user, SessionSpec::web()).unwrap();
        assert_eq!(staff.validate(&user_token).unwrap(), Validation::Unknown);

        // The staff realm locks out after two failures; the default after ten.
        for _ in 0..2 {
            assert_eq!(
                staff.verify_password("ann@example.com", "wrong").unwrap(),
                PasswordCheck::Failed
            );
        }
        assert!(matches!(
            staff.verify_password("ann@example.com", PASSWORD).unwrap(),
            PasswordCheck::LockedOut { .. }
        ));
        for _ in 0..2 {
            let _ = db.auth().verify_password("ann@example.com", "wrong");
        }
        assert!(matches!(
            db.auth()
                .verify_password("ann@example.com", PASSWORD)
                .unwrap(),
            PasswordCheck::Verified(_)
        ));

        // The default realm's policy can change too.
        db.set_realm_policy("users", RealmPolicy::new().pending_verification())
            .unwrap();
        let later = db
            .auth()
            .create_account("bob@example.com", &password)
            .unwrap();
        assert_eq!(
            db.auth().standing(later).unwrap(),
            Some(Standing::PendingVerification)
        );
        assert!(db.set_realm_policy("nobody", RealmPolicy::new()).is_err());

        // Both realms in one commit.
        db.commit(|tx| {
            let _ = tx.auth().create_account("cy@example.com", &password)?;
            let _ = tx
                .auth_realm("staff")?
                .create_account("cy@example.com", &password)?;
            Ok(())
        })
        .unwrap();
        (token.as_str().to_owned(), user_token.as_str().to_owned())
    };
    // Everything survives a reopen.
    let db = Database::open(&dir.0).unwrap();
    let staff = db.auth_realm("staff").unwrap();
    // The staff lock-out blocks sign-ins only: the session it found stays,
    // and the lock-out itself survives the reopen.
    assert!(matches!(
        staff.validate(&staff_token).unwrap(),
        Validation::Valid(_)
    ));
    assert!(matches!(
        staff.verify_password("ann@example.com", PASSWORD).unwrap(),
        PasswordCheck::LockedOut { .. }
    ));
    assert!(matches!(
        db.auth().validate(&user_token).unwrap(),
        Validation::Valid(_)
    ));
    assert_eq!(
        db.auth().validate(&staff_token).unwrap(),
        Validation::Unknown
    );
    let password = db.auth().hash_password(PASSWORD).unwrap();
    let dan = db
        .auth()
        .create_account("dan@example.com", &password)
        .unwrap();
    assert_eq!(
        db.auth().standing(dan).unwrap(),
        Some(Standing::PendingVerification)
    );
    let kinds: Vec<(String, CollectionKind)> = db
        .collections()
        .iter()
        .map(|c| (c.name().to_owned(), c.kind()))
        .collect();
    assert_eq!(
        kinds,
        [
            ("users".to_owned(), CollectionKind::Realm),
            ("site".to_owned(), CollectionKind::Space),
            ("staff".to_owned(), CollectionKind::Realm),
        ]
    );
}

#[test]
fn test_spaces_hold_their_own_content() {
    let dir = TempDir::new("spaces");
    {
        let db = Database::open(&dir.0).unwrap();
        let fr = Locale::new("fr").unwrap();
        db.define_space("blog", SpaceSpec::new(fr)).unwrap();
        let blog = db.content_space("blog").unwrap();
        assert_eq!(blog.space().default_locale(), fr);
        // The same path in two spaces.
        let a = db
            .content()
            .create(Entity::new("page").field("title", "site").path("/x"))
            .unwrap();
        let b = blog
            .create(Entity::new("page").field("title", "blog").path("/x"))
            .unwrap();
        let _ = db.content().publish(a).unwrap();
        let _ = blog.publish(b).unwrap();
        let site_route = db.content().resolve(DEFAULT_SITE, "/x").unwrap().unwrap();
        assert_eq!(site_route.entity(), a);
        let blog_route = blog.resolve(DEFAULT_SITE, "/x").unwrap().unwrap();
        assert_eq!(blog_route.entity(), b);
        assert!(db.content().get(b).unwrap().is_none());
        assert_eq!(blog.get(b).unwrap().unwrap().locale(), fr);
        // In a transaction, by name.
        db.commit(|tx| {
            let _ = tx
                .content_space("blog")?
                .create(Entity::new("page").path("/y"))?;
            Ok(())
        })
        .unwrap();
        // A schedule in a named space fires.
        blog.schedule(b, nex_db::Action::Unpublish, std::time::SystemTime::now())
            .unwrap();
        let mut gone = false;
        for _ in 0..100 {
            if blog.get(b).unwrap().is_none() {
                gone = true;
                break;
            }
            std::thread::sleep(Duration::from_millis(50));
        }
        assert!(gone, "the schedule in a named space never fired");
    }
    let db = Database::open(&dir.0).unwrap();
    let blog = db.content_space("blog").unwrap();
    assert!(blog.resolve(DEFAULT_SITE, "/y").unwrap().is_none());
    assert!(blog.resolve(DEFAULT_SITE, "/x").unwrap().is_none());
    assert!(db.content().resolve(DEFAULT_SITE, "/x").unwrap().is_some());
    assert!(db.content_space("nowhere").is_err());
}

#[test]
fn test_the_memory_budget_holds_as_collections_are_added() {
    const MIB: usize = 1024 * 1024;
    let dir = TempDir::new("budget");
    let budget = 16 * MIB;
    {
        let db = Database::builder(&dir.0)
            .memory_budget(budget)
            .open()
            .unwrap();
        let memory = db.memory();
        assert_eq!(memory.budget_bytes(), budget);
        assert_eq!(memory.stores(), 2);
        // Half the budget is the block cache, a quarter the write buffers.
        assert_eq!(memory.store_buffer_bytes(), budget / 2 + budget / 4);
        // Six spaces and two realms more: the same quarter, divided by ten.
        for n in 0..6 {
            db.define_space(
                &format!("space{n}"),
                SpaceSpec::new(Locale::new("en").unwrap()),
            )
            .unwrap();
        }
        for n in 0..2 {
            db.define_realm(&format!("realm{n}"), RealmPolicy::new())
                .unwrap();
        }
        let memory = db.memory();
        assert_eq!(memory.stores(), 10);
        assert!(memory.store_buffer_bytes() <= budget / 2 + budget / 4);
        for n in 0..6 {
            let space = db.content_space(&format!("space{n}")).unwrap();
            for i in 0..50 {
                let id = space
                    .create(
                        Entity::new("page")
                            .field("body", "x".repeat(400))
                            .path(format!("/p{i}")),
                    )
                    .unwrap();
                let _ = space.publish(id).unwrap();
                let _ = space.get(id).unwrap();
                let _ = space.resolve(DEFAULT_SITE, &format!("/p{i}")).unwrap();
            }
        }
        let memory = db.memory();
        assert!(memory.entries_cached() > 0);
        assert!(memory.budget_held_bytes() <= budget);
    }
    // Reopened, the collections in the catalog share the budget from the
    // start.
    let db = Database::builder(&dir.0)
        .memory_budget(budget)
        .open()
        .unwrap();
    let memory = db.memory();
    assert_eq!(memory.stores(), 10);
    assert!(memory.store_buffer_bytes() <= budget / 2 + budget / 4);
    assert!(memory.budget_held_bytes() <= budget);
}

/// Wait for a fresh minute when this one is nearly over, so a test of the
/// per-minute listing budget is not split across two windows.
fn fresh_minute() {
    let into = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_millis()
        % 60_000;
    if into > 45_000 {
        std::thread::sleep(Duration::from_millis(60_100 - into as u64));
    }
}

fn over_budget<T: std::fmt::Debug>(result: nex_db::Result<T>) -> bool {
    matches!(result, Err(Error::Busy { what }) if what == "the admin listing budget")
}

#[derive(Clone, Default)]
struct Exhausted(std::sync::Arc<std::sync::atomic::AtomicU32>);

impl nex_db::Observer for Exhausted {
    fn on_security_event(&self, event: &nex_db::SecurityEvent) {
        if *event == nex_db::SecurityEvent::ListingBudgetExhausted {
            let _ = self.0.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        }
    }
}

#[test]
fn test_admin_listings_share_a_per_minute_budget_per_realm() {
    use std::sync::atomic::Ordering;
    let dir = TempDir::new("listing-budget");
    let events = Exhausted::default();
    let ann = {
        let db = Database::builder(&dir.0)
            .observer(events.clone())
            .open()
            .unwrap();
        db.set_realm_policy("users", RealmPolicy::new().listing_budget(5))
            .unwrap();
        db.define_realm("staff", RealmPolicy::new().listing_budget(1))
            .unwrap();
        let password = db.auth().hash_password(PASSWORD).unwrap();
        let ann = db
            .auth()
            .create_account("ann@example.com", &password)
            .unwrap();
        for _ in 0..3 {
            let _ = db.auth().issue_session(ann, SessionSpec::web()).unwrap();
        }
        let staff = db.auth_realm("staff").unwrap();
        let bob = staff.create_account("bob@example.com", &password).unwrap();

        fresh_minute();
        // Three sessions count three, no API keys count one: four of five.
        assert_eq!(db.auth().sessions(ann).unwrap().len(), 3);
        assert!(db.auth().api_keys(ann).unwrap().is_empty());
        // Still under the budget: this listing runs whole and crosses it.
        assert_eq!(db.auth().sessions(ann).unwrap().len(), 3);
        // Every admin listing of the realm is refused for the rest of the
        // minute, and each refusal raises an event.
        assert!(over_budget(db.auth().sessions(ann)));
        assert!(over_budget(db.auth().api_keys(ann)));
        #[cfg(feature = "passkey")]
        assert!(over_budget(db.auth().passkeys(ann)));
        let refused = if cfg!(feature = "passkey") { 3 } else { 2 };
        assert_eq!(events.0.load(Ordering::Relaxed), refused);
        // Sign-in and session checks are not listings.
        let token = match db
            .auth()
            .sign_in("ann@example.com", PASSWORD, SessionSpec::web())
            .unwrap()
        {
            SignIn::Success { token, .. } => token,
            other => panic!("not signed in: {other:?}"),
        };
        assert!(matches!(
            db.auth().validate(&token).unwrap(),
            Validation::Valid(_)
        ));
        assert!(db.auth().account(ann).unwrap().is_some());

        // Another realm has its own budget.
        assert!(staff.sessions(bob).unwrap().is_empty());
        assert!(over_budget(staff.sessions(bob)));

        // A realm without a limit lists freely.
        db.set_realm_policy("users", RealmPolicy::new().unlimited_listings())
            .unwrap();
        for _ in 0..20 {
            assert_eq!(db.auth().sessions(ann).unwrap().len(), 4);
        }
        assert_eq!(events.0.load(Ordering::Relaxed), refused + 1);
        db.set_realm_policy("users", RealmPolicy::new().listing_budget(2))
            .unwrap();
        ann
    };
    // The budget is kept in the realm's definition.
    let db = Database::builder(&dir.0)
        .observer(events.clone())
        .open()
        .unwrap();
    fresh_minute();
    assert_eq!(db.auth().sessions(ann).unwrap().len(), 4);
    assert!(over_budget(db.auth().sessions(ann)));
}
