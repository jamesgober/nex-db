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
