//! Databases an older version opened after a newer one: fixtures written
//! with both builds.

#![cfg(all(feature = "auth", feature = "content"))]

use std::path::{Path, PathBuf};

use nex_db::{AccountId, DEFAULT_SITE, Database};

struct TempDir(PathBuf);

impl TempDir {
    fn new(name: &str) -> Self {
        TempDir(std::env::temp_dir().join(format!(
            "nex-db-rollback-{name}-{}-{}",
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

/// A database 0.9.25 wrote without devices (an account, a session, a
/// page), then 0.9.24 opened: it validated the session, issued a second
/// one, and compacted. 0.9.25 opens the result, and both sessions are
/// valid and bound to no device. A database that never binds a device
/// keeps the session checkpoint format 0.9.24 reads.
#[test]
fn test_a_database_0_9_24_wrote_after_0_9_25_without_devices_opens() {
    let dir = TempDir::new("devices");
    let path = fixture(&dir, "auth-0.9.25-then-0.9.24");
    // Accepted as it is (0.9.57).
    let _ = nex_db::reauthenticate(&path, nex_db::Keys::default()).unwrap();
    let account: AccountId = "01M9ATYSC92601DGPE430WCCP9".parse().unwrap();
    let tokens = [
        "AQAAAPijImpSbv34xtG72mwDO5nndZOWi90MfmDm3UMM3HaS",
        "AQAAACUIEoejO8GLA5JAkes95dfVwZpBJ8oXe7tt62nkjoF5",
    ];
    for _ in 0..2 {
        let db = Database::open(&path).unwrap();
        for token in tokens {
            let session = db.auth().validate(token).unwrap().session().unwrap();
            assert_eq!(session.account(), account);
            #[cfg(feature = "device")]
            assert_eq!(session.device(), None);
        }
        assert!(db.content().resolve(DEFAULT_SITE, "/p").unwrap().is_some());
    }
}

/// A database and its backup directory 0.9.57 wrote (two accounts, a page,
/// two backups), then an earlier version opened: a third account, a page, a
/// later backup into the same directory, and `compact`. This version takes
/// the database back only through `reauthenticate`, with everything both
/// versions wrote. It refuses to add to the backup or to restore it,
/// naming the last commit the backup's record covers, and restores it
/// with `restore_unauthenticated`, to the commit the earlier version
/// added, once `reauthenticate` accepts the restored directory.
///
/// `back-0.9.57-then-0.9.56` and `back-0.9.57-then-0.9.55` were written by
/// 0.9.57 and then by that version, built from its tag.
#[test]
fn test_a_database_and_backup_0_9_56_wrote_after_0_9_57() {
    went_back("0.9.56");
}

#[test]
fn test_a_database_and_backup_0_9_55_wrote_after_0_9_57() {
    went_back("0.9.55");
}

fn went_back(version: &str) {
    const PASSWORD: &str = "a long password one";
    let dir = TempDir::new(&format!("back-{version}"));
    let root = fixture(&dir, &format!("back-0.9.57-then-{version}"));
    let (db_dir, backup) = (root.join("db"), root.join("backup"));
    let everything = |db: &Database| {
        for who in ["ann@example.com", "cy@example.com", "bob@example.com"] {
            assert!(
                matches!(
                    db.auth().verify_password(who, PASSWORD),
                    Ok(nex_db::PasswordCheck::Verified(_))
                ),
                "{who}"
            );
        }
        let by = format!("/by-{}", version.replace('.', ""));
        for page in ["/by-0957", by.as_str()] {
            assert!(
                db.content().resolve(DEFAULT_SITE, page).unwrap().is_some(),
                "{page}"
            );
        }
    };
    assert!(matches!(
        Database::open(&db_dir),
        Err(nex_db::Error::WrittenByOlderVersion { .. })
    ));
    let _ = nex_db::reauthenticate(&db_dir, nex_db::Keys::default()).unwrap();
    let db = Database::open(&db_dir).unwrap();
    everything(&db);
    let extended = |result: Result<nex_db::Position, nex_db::Error>| {
        matches!(
            result,
            Err(nex_db::Error::BackupExtendedByOlderVersion { position }) if position.get() == 5
        )
    };
    assert!(extended(db.backup(&backup).map(|info| info.position())));
    drop(db);
    assert!(extended(nex_db::restore(
        &backup,
        dir.0.join("refused"),
        nex_db::RestorePoint::Latest
    )));
    let into = dir.0.join("restored");
    let at = nex_db::restore_unauthenticated(&backup, &into, nex_db::RestorePoint::Latest).unwrap();
    assert_eq!(at.get(), 8);
    match Database::open(&into) {
        Err(nex_db::Error::BackupBeforeAuthentication) => {}
        other => panic!("{:?}", other.map(|_| ())),
    }
    let _ = nex_db::reauthenticate(&into, nex_db::Keys::default()).unwrap();
    everything(&Database::open(&into).unwrap());
}

/// A re-key 0.9.57 began (Ann, Bob and two pages under `[1; 32]`, then the
/// switch to `[2; 32]` alone), then an earlier version opened the
/// directory under the new key: it finished the re-key, and wrote Cy and a
/// third page. This version takes the directory back through
/// `reauthenticate` under the new key, with everything both versions wrote,
/// and the re-key finished; the previous key opens nothing.
///
/// `rekey-0.9.57-switched-then-0.9.56` and `-0.9.55` were written by 0.9.57
/// and then by that version, built from their tags (see
/// `rekey-fixtures.md`).
#[test]
fn test_a_rekey_0_9_57_began_and_0_9_56_finished() {
    rekey_went_back("0.9.56");
}

#[test]
fn test_a_rekey_0_9_57_began_and_0_9_55_finished() {
    rekey_went_back("0.9.55");
}

fn rekey_went_back(version: &str) {
    const PASSWORD: &str = "the account's own password";
    let dir = TempDir::new(&format!("rekey-back-{version}"));
    let at = fixture(&dir, &format!("rekey-0.9.57-switched-then-{version}"));
    let key = |k: u8| nex_db::Keys::secret(&mut [k; 32]);
    let open = |k: u8| Database::builder(&at).keys(key(k)).open();
    assert!(matches!(
        open(2),
        Err(nex_db::Error::WrittenByOlderVersion { .. })
    ));
    assert!(nex_db::reauthenticate(&at, key(1)).is_err());
    let _ = nex_db::reauthenticate(&at, key(2)).unwrap();
    let db = open(2).unwrap();
    for who in ["ann@example.com", "bob@example.com", "cy@example.com"] {
        assert!(
            matches!(
                db.auth().verify_password(who, PASSWORD),
                Ok(nex_db::PasswordCheck::Verified(_))
            ),
            "{who}"
        );
    }
    for page in ["/0/0", "/0/1", "/0/2"] {
        assert!(
            db.content()
                .resolve_draft(DEFAULT_SITE, page)
                .unwrap()
                .is_some(),
            "{page}"
        );
    }
    let status = db.key_status().unwrap();
    assert_eq!((status.generation(), status.finishing()), (1, false));
    drop(db);
    assert!(open(1).is_err());
    assert!(open(2).is_ok());
}
