//! External identities: accounts found by the subject an OpenID Connect or
//! OAuth provider vouched for.

#![cfg(feature = "auth")]

use std::path::PathBuf;

use std::sync::{Arc, Mutex};

use nex_db::{
    AccountId, Database, Error, Observer, SecurityEvent, SessionSpec, Standing, Validation,
};

const PASSWORD: &str = "correct horse battery staple";

struct TempDir(PathBuf);

impl TempDir {
    fn new(name: &str) -> Self {
        TempDir(std::env::temp_dir().join(format!(
            "nex-db-external-{name}-{}-{}",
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

fn find(db: &Database, provider: &str, subject: &str) -> Option<AccountId> {
    db.auth().find_external(provider, subject).unwrap()
}

/// A linked identity finds its account, across a reopen; another provider,
/// another subject, or another case does not; a session issued for the
/// account found validates.
#[test]
fn test_a_linked_identity_finds_its_account() {
    let dir = TempDir::new("find");
    {
        let db = Database::open(&dir.0).unwrap();
        let ann = db.auth().sign_up("ann@example.com", PASSWORD).unwrap();
        let bob = db.auth().sign_up("bob@example.com", PASSWORD).unwrap();
        db.auth()
            .link_external(ann, "google", "110169484474386276334")
            .unwrap();
        db.auth()
            .link_external(bob, "https://login.example.com", "110169484474386276334")
            .unwrap();
        assert_eq!(find(&db, "google", "110169484474386276334"), Some(ann));
        assert_eq!(
            find(&db, "https://login.example.com", "110169484474386276334"),
            Some(bob)
        );
        assert_eq!(find(&db, "google", "110169484474386276335"), None);
        assert_eq!(find(&db, "Google", "110169484474386276334"), None);
        assert_eq!(find(&db, "github", "110169484474386276334"), None);
    }
    let db = Database::open(&dir.0).unwrap();
    let ann = find(&db, "google", "110169484474386276334").unwrap();
    let token = db.auth().issue_session(ann, SessionSpec::web()).unwrap();
    assert!(matches!(
        db.auth().validate(&token).unwrap(),
        Validation::Valid(_)
    ));
}

/// An identity is linked to one account: a second link, to another account
/// or the same one, is refused; one linked in a transaction is found after
/// it.
#[test]
fn test_an_identity_links_one_account() {
    let dir = TempDir::new("once");
    let db = Database::open(&dir.0).unwrap();
    let ann = db.auth().sign_up("ann@example.com", PASSWORD).unwrap();
    let bob = db.auth().sign_up("bob@example.com", PASSWORD).unwrap();
    db.commit(|tx| tx.auth().link_external(ann, "google", "1"))
        .unwrap();
    for account in [ann, bob] {
        let result = db.auth().link_external(account, "google", "1");
        assert!(
            matches!(
                result,
                Err(Error::AlreadyExists {
                    what: "external identity"
                })
            ),
            "{result:?}"
        );
    }
    // Two links of one identity in one transaction: the second is refused.
    let result = db.commit(|tx| {
        let mut auth = tx.auth();
        auth.link_external(ann, "github", "9")?;
        auth.link_external(bob, "github", "9")
    });
    assert!(matches!(result, Err(Error::AlreadyExists { .. })));
    assert_eq!(find(&db, "github", "9"), None);
    assert_eq!(find(&db, "google", "1"), Some(ann));
}

/// No identifier an account can add has the digest of an external identity,
/// so a username shaped like one finds nothing, and an identity shaped like
/// an identifier signs nothing in.
#[test]
fn test_identifiers_and_identities_are_apart() {
    let dir = TempDir::new("apart");
    let db = Database::open(&dir.0).unwrap();
    let ann = db.auth().sign_up("ann@example.com", PASSWORD).unwrap();
    for shaped in ["google:1", "google1", "external google 1", "google\u{1f}1"] {
        let _ = db.auth().add_identifier(ann, shaped);
    }
    assert_eq!(find(&db, "google", "1"), None);
    let bob = db.auth().sign_up("bob@example.com", PASSWORD).unwrap();
    db.auth().link_external(bob, "google", "1").unwrap();
    assert_eq!(find(&db, "google", "1"), Some(bob));
    // The identity is no identifier: a password sign-in with it fails.
    // ("google:1" is one of ann's identifiers, added above.)
    for identifier in ["google", "1"] {
        assert!(matches!(
            db.auth()
                .sign_in(identifier, PASSWORD, SessionSpec::web())
                .unwrap(),
            nex_db::SignIn::Failed
        ));
    }
}

/// Names that break their rules are refused when linked or found, and
/// unlink answers `false` for them.
#[test]
fn test_names_are_checked() {
    let dir = TempDir::new("names");
    let db = Database::open(&dir.0).unwrap();
    let ann = db.auth().sign_up("ann@example.com", PASSWORD).unwrap();
    let long_provider = "p".repeat(65);
    let long_subject = "s".repeat(256);
    let bad: [(&str, &str); 6] = [
        ("", "1"),
        ("has space", "1"),
        (&long_provider, "1"),
        ("google", ""),
        ("google", &long_subject),
        ("google", "line\nbreak"),
    ];
    for (provider, subject) in bad {
        let linked = db.auth().link_external(ann, provider, subject);
        assert!(
            matches!(linked, Err(Error::Invalid { .. })),
            "{provider:?} {subject:?}: {linked:?}"
        );
        assert!(matches!(
            db.auth().find_external(provider, subject),
            Err(Error::Invalid { .. })
        ));
        assert!(!db.auth().unlink_external(ann, provider, subject).unwrap());
    }
    // The longest names are taken.
    let provider = "p".repeat(64);
    let subject = "s".repeat(255);
    db.auth().link_external(ann, &provider, &subject).unwrap();
    assert_eq!(find(&db, &provider, &subject), Some(ann));
}

/// Unlinking frees the identity for another account; an account keeps at
/// least one identifier, an external identity included; identities count
/// toward the five identifiers.
#[test]
fn test_unlink_and_the_limits() {
    let dir = TempDir::new("unlink");
    let db = Database::open(&dir.0).unwrap();
    let ann = db.auth().sign_up("ann@example.com", PASSWORD).unwrap();
    let bob = db.auth().sign_up("bob@example.com", PASSWORD).unwrap();
    db.auth().link_external(ann, "google", "1").unwrap();
    assert!(!db.auth().unlink_external(bob, "google", "1").unwrap());
    assert!(db.auth().unlink_external(ann, "google", "1").unwrap());
    assert!(!db.auth().unlink_external(ann, "google", "1").unwrap());
    assert_eq!(find(&db, "google", "1"), None);
    db.auth().link_external(bob, "google", "1").unwrap();
    assert_eq!(find(&db, "google", "1"), Some(bob));

    // With the address gone, the identity is the account's last way in.
    db.auth().link_external(ann, "github", "2").unwrap();
    assert!(db.auth().remove_identifier(ann, "ann@example.com").unwrap());
    let last = db.auth().unlink_external(ann, "github", "2");
    assert!(matches!(last, Err(Error::Invalid { .. })), "{last:?}");
    assert_eq!(find(&db, "github", "2"), Some(ann));

    // Five identifiers, identities included.
    let carol = db.auth().sign_up("carol@example.com", PASSWORD).unwrap();
    db.auth().add_identifier(carol, "carol").unwrap();
    for n in 0..3 {
        db.auth()
            .link_external(carol, "google", &format!("c{n}"))
            .unwrap();
    }
    let sixth = db.auth().link_external(carol, "google", "c3");
    assert!(matches!(sixth, Err(Error::Invalid { .. })), "{sixth:?}");
    assert_eq!(find(&db, "google", "c3"), None);
}

/// Erasing an account frees its identities.
#[test]
fn test_erase_frees_the_identities() {
    let dir = TempDir::new("erase");
    let db = Database::open(&dir.0).unwrap();
    let ann = db.auth().sign_up("ann@example.com", PASSWORD).unwrap();
    db.auth().link_external(ann, "google", "1").unwrap();
    db.auth().erase_account(ann).unwrap();
    assert_eq!(find(&db, "google", "1"), None);
    let bob = db.auth().sign_up("bob@example.com", PASSWORD).unwrap();
    db.auth().link_external(bob, "google", "1").unwrap();
    assert_eq!(find(&db, "google", "1"), Some(bob));
}

#[derive(Clone, Default)]
struct Events(Arc<Mutex<Vec<SecurityEvent>>>);

impl Observer for Events {
    fn on_security_event(&self, event: &SecurityEvent) {
        self.0.lock().unwrap().push(*event);
    }
}

impl Events {
    fn take(&self) -> Vec<SecurityEvent> {
        std::mem::take(&mut *self.0.lock().unwrap())
    }
}

/// Link and unlink raise security events once the commit lands; a refused
/// link, an unlink of nothing, and a transaction that fails after a link
/// raise none.
#[test]
fn test_link_and_unlink_raise_security_events() {
    let dir = TempDir::new("events");
    let events = Events::default();
    let db = Database::builder(&dir.0)
        .observer(events.clone())
        .open()
        .unwrap();
    let ann = db.auth().sign_up("ann@example.com", PASSWORD).unwrap();
    let bob = db.auth().sign_up("bob@example.com", PASSWORD).unwrap();
    let _ = events.take();
    db.auth().link_external(ann, "google", "1").unwrap();
    assert_eq!(
        events.take(),
        [SecurityEvent::ExternalLinked { account: ann }]
    );
    assert!(db.auth().link_external(bob, "google", "1").is_err());
    assert!(!db.auth().unlink_external(bob, "google", "1").unwrap());
    let failed: nex_db::Result<()> = db.commit(|tx| {
        tx.auth().link_external(bob, "github", "2")?;
        Err(Error::AlreadyExists { what: "test" })
    });
    assert!(failed.is_err());
    assert_eq!(events.take(), []);
    assert_eq!(find(&db, "github", "2"), None);
    assert!(db.auth().unlink_external(ann, "google", "1").unwrap());
    assert_eq!(
        events.take(),
        [SecurityEvent::ExternalUnlinked { account: ann }]
    );
}

/// The provider and the subject are stored only as a keyed digest: no file
/// of the database holds either, while the database runs or after it
/// closes.
#[test]
fn test_no_file_holds_the_provider_or_the_subject() {
    const PROVIDER: &str = "https://issuer.example.org/tenant-5d1c";
    const SUBJECT: &str = "subject-7f3a9c2e81d64b05";
    let dir = TempDir::new("raw");
    // The control: the scan finds a needle a file holds.
    std::fs::create_dir_all(&dir.0).unwrap();
    let control = dir.0.join("control");
    std::fs::write(&control, format!("..{SUBJECT}..")).unwrap();
    assert_eq!(
        holders(&dir.0, SUBJECT.as_bytes()),
        std::slice::from_ref(&control)
    );
    std::fs::remove_file(&control).unwrap();
    let db = Database::open(&dir.0).unwrap();
    let ann = db.auth().sign_up("ann@example.com", PASSWORD).unwrap();
    db.auth().link_external(ann, PROVIDER, SUBJECT).unwrap();
    db.compact().unwrap();
    for needle in [PROVIDER, SUBJECT] {
        assert!(holders(&dir.0, needle.as_bytes()).is_empty(), "{needle}");
    }
    drop(db);
    for needle in [PROVIDER, SUBJECT] {
        let held = holders(&dir.0, needle.as_bytes());
        assert!(held.is_empty(), "{needle} in {held:?}");
    }
    let db = Database::open(&dir.0).unwrap();
    assert_eq!(find(&db, PROVIDER, SUBJECT), Some(ann));
}

/// The files under `dir` that hold `needle`.
fn holders(dir: &std::path::Path, needle: &[u8]) -> Vec<PathBuf> {
    let mut found = Vec::new();
    for entry in std::fs::read_dir(dir).unwrap().flatten() {
        let path = entry.path();
        if path.is_dir() {
            found.extend(holders(&path, needle));
        } else if path.file_name().is_some_and(|n| n != "LOCK")
            && std::fs::read(&path)
                .is_ok_and(|bytes| bytes.windows(needle.len()).any(|w| w == needle))
        {
            found.push(path);
        }
    }
    found
}

/// An email address is no external identity: the account's address, given
/// as a subject, finds nothing, and the link the provider vouched for does
/// not follow the address.
#[test]
fn test_an_email_address_finds_nothing() {
    let dir = TempDir::new("email");
    let db = Database::open(&dir.0).unwrap();
    let ann = db.auth().sign_up("ann@example.com", PASSWORD).unwrap();
    db.auth().link_external(ann, "google", "1101").unwrap();
    assert_eq!(find(&db, "google", "ann@example.com"), None);
    // The address moves to another account; the identity stays with ann.
    db.auth().add_identifier(ann, "ann").unwrap();
    assert!(db.auth().remove_identifier(ann, "ann@example.com").unwrap());
    let other = db.auth().sign_up("ann@example.com", PASSWORD).unwrap();
    assert_ne!(other, ann);
    assert_eq!(find(&db, "google", "1101"), Some(ann));
}

/// A suspended or banned account is still found, so the application can
/// say why, but gets no session; lifting the standing lets it in again.
#[test]
fn test_standing_still_blocks_a_found_account() {
    let dir = TempDir::new("standing");
    let db = Database::open(&dir.0).unwrap();
    let ann = db.auth().sign_up("ann@example.com", PASSWORD).unwrap();
    db.auth().link_external(ann, "google", "1").unwrap();
    for standing in [
        Standing::Suspended {
            until: None,
            reason: 1,
        },
        Standing::Banned { reason: 2 },
    ] {
        db.auth().set_standing(ann, standing, None).unwrap();
        let found = find(&db, "google", "1").unwrap();
        let issued = db.auth().issue_session(found, SessionSpec::web());
        assert!(matches!(issued, Err(Error::Invalid { .. })), "{issued:?}");
    }
    db.auth().set_standing(ann, Standing::Active, None).unwrap();
    db.auth()
        .issue_session(find(&db, "google", "1").unwrap(), SessionSpec::web())
        .unwrap();
}
