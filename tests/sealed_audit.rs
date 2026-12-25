//! Sealed audit records: `Database::enable(Feature::SealedAudit)`.

use std::path::{Path, PathBuf};

use nex_db::{Database, Feature, SessionSpec};

struct TempDir(PathBuf);

impl TempDir {
    fn new(name: &str) -> Self {
        TempDir(std::env::temp_dir().join(format!(
            "nex-db-sealed-audit-{name}-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        )))
    }

    fn at(&self, name: &str) -> PathBuf {
        self.0.join(name)
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

const PASSWORD: &str = "correct horse battery staple";

/// The default realm's audit chain file.
fn chain(dir: &Path) -> Vec<u8> {
    std::fs::read(dir.join("auth").join("audit.chain")).unwrap()
}

fn contains(haystack: &[u8], needle: &str) -> bool {
    haystack
        .windows(needle.len())
        .any(|w| w == needle.as_bytes())
}

fn catalog_format(dir: &Path) -> u16 {
    let bytes = std::fs::read(dir.join("core").join("catalog.ckpt")).unwrap();
    u16::from_le_bytes([bytes[0], bytes[1]])
}

/// Security writes: an account, two sessions, a revocation.
fn writes(db: &Database, who: &str) -> nex_db::AccountId {
    let account = db.auth().sign_up(who, PASSWORD).unwrap();
    let token = db
        .auth()
        .issue_session(account, SessionSpec::web())
        .unwrap();
    let _ = db
        .auth()
        .issue_session(account, SessionSpec::web())
        .unwrap();
    let _ = db.auth().revoke(&token).unwrap();
    account
}

/// Records written before stay readable; every record of a later commit
/// shows neither its event nor its account, here or after a reopen.
#[test]
fn test_records_after_enabling_are_sealed() {
    let t = TempDir::new("sealed");
    let dir = t.at("db");
    let db = Database::open(&dir).unwrap();
    let ann = writes(&db, "ann@example.com");
    let before = chain(&dir);
    assert!(contains(&before, "session.issued"));
    assert!(contains(&before, &ann.to_string()));
    assert!(!db.is_enabled(Feature::SealedAudit));

    db.enable(Feature::SealedAudit).unwrap();
    db.enable(Feature::SealedAudit).unwrap();
    assert!(db.is_enabled(Feature::SealedAudit));
    assert_eq!(db.features(), vec![Feature::SealedAudit]);
    assert_eq!(catalog_format(&dir), 4);
    let bob = writes(&db, "bob@example.com");
    let after = chain(&dir);
    assert_eq!(&after[..before.len()], &before[..], "earlier records stay");
    let new = &after[before.len()..];
    assert!(contains(new, "sealed"));
    for hidden in [
        "session.",
        "account.",
        "account ",
        &bob.to_string(),
        &ann.to_string(),
    ] {
        assert!(!contains(new, hidden), "{hidden} readable");
    }
    drop(db);

    let db = Database::open(&dir).unwrap();
    assert!(db.is_enabled(Feature::SealedAudit));
    let reopened = chain(&dir);
    assert_eq!(reopened, after, "a reopen writes the same bytes");
    let cid = writes(&db, "cid@example.com");
    let later = chain(&dir);
    assert!(!contains(&later[after.len()..], &cid.to_string()));
    assert!(!contains(&later[after.len()..], "session."));

    #[cfg(feature = "audit-export")]
    {
        // An export opens every record: the auditor sees what happened.
        let export = db.auth().audit_export(..).unwrap();
        let key = db.auth().audit_public_key().unwrap();
        let checked = nex_db::AuditExport::from_bytes(&export.to_bytes(), &key).unwrap();
        let events = checked.events();
        assert!(events.iter().all(|e| e.action() != "sealed"));
        for who in [ann, bob, cid] {
            let target = format!("account {who}");
            assert!(
                events
                    .iter()
                    .any(|e| e.action() == "account.created" && e.target() == target),
                "{target}"
            );
            assert!(
                events
                    .iter()
                    .any(|e| e.action() == "session.revoked" && e.target() == target),
                "{target}"
            );
        }
    }
}

/// A sealed record changed on disk fails the chain.
#[cfg(feature = "audit-export")]
#[test]
fn test_a_changed_sealed_record_fails_the_export() {
    let t = TempDir::new("changed");
    let dir = t.at("db");
    let db = Database::open(&dir).unwrap();
    db.enable(Feature::SealedAudit).unwrap();
    let _ = writes(&db, "ann@example.com");
    drop(db);
    let path = dir.join("auth").join("audit.chain");
    let mut bytes = std::fs::read(&path).unwrap();
    // A hex digit of the last record's sealed target.
    let at = bytes.len() - 40;
    bytes[at] = if bytes[at] == b'0' { b'1' } else { b'0' };
    std::fs::write(&path, &bytes).unwrap();
    let db = Database::open(&dir).unwrap();
    assert!(matches!(
        db.auth().audit_export(..),
        Err(nex_db::Error::Unreadable { .. })
    ));
}

/// A replica seals from the same commit as its primary: its chain file is
/// the primary's, byte for byte, the records before the switch included.
#[cfg(feature = "content")]
#[test]
fn test_a_replica_writes_the_same_sealed_chain() {
    let t = TempDir::new("replica");
    let primary = Database::open(t.at("primary")).unwrap();
    let _ = writes(&primary, "seed@example.com");
    let _ = primary.backup(t.at("backup")).unwrap();
    let _ = nex_db::restore(
        t.at("backup"),
        t.at("replica"),
        nex_db::RestorePoint::Latest,
    )
    .unwrap();
    let replica = nex_db::open_replica(t.at("replica")).unwrap();
    let follow = |replica: &nex_db::Replica| loop {
        let mut shipment = Vec::new();
        let shipped = primary.ship(replica.position(), &mut shipment).unwrap();
        let at = replica.receive(&mut shipment.as_slice()).unwrap();
        assert_eq!(at, shipped);
        if at == primary.position() {
            return;
        }
    };
    // Plain records, the switch, and sealed records, in one shipment.
    let _ = writes(&primary, "ann@example.com");
    primary.enable(Feature::SealedAudit).unwrap();
    let bob = writes(&primary, "bob@example.com");
    follow(&replica);
    assert_eq!(catalog_format(&t.at("replica")), 4);
    let ours = chain(&t.at("primary"));
    assert!(!contains(&ours, &bob.to_string()));
    assert_eq!(chain(&t.at("replica")), ours);
    drop(replica);
    let replica = nex_db::open_replica(t.at("replica")).unwrap();
    let _ = writes(&primary, "cid@example.com");
    follow(&replica);
    assert_eq!(chain(&t.at("replica")), chain(&t.at("primary")));
}
