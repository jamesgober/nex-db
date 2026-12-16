//! Reopening: state survives, damage keeps the database closed.

use std::{
    fs::{self, OpenOptions},
    io::Write,
    path::{Path, PathBuf},
};

use nex_db::{Database, Entity, Error, RevokeReason, SessionSpec, SignIn, Validation};

struct TempDir(PathBuf);

impl TempDir {
    fn new(name: &str) -> Self {
        TempDir(std::env::temp_dir().join(format!(
            "nex-db-recovery-{name}-{}-{}",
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
        let _ = fs::remove_dir_all(&self.0);
    }
}

const PASSWORD: &str = "correct horse battery staple";

fn first_segment(dir: &Path) -> PathBuf {
    dir.join("core")
        .join("log")
        .join("00000000000000000000.wal")
}

/// Sign up users `start..start + n`; return their tokens.
fn populate(db: &Database, start: usize, n: usize) -> Vec<nex_db::Token> {
    let password = db.auth().hash_password(PASSWORD).unwrap();
    (start..start + n)
        .map(|i| {
            db.commit(|tx| {
                let account = tx
                    .auth()
                    .create_account(&format!("u{i}@example.com"), &password)?;
                let rid = tx.content().create(
                    Entity::new("profile")
                        .field("account", account)
                        .path(format!("/u/{i}")),
                )?;
                let _ = tx.content().publish(rid)?;
                tx.auth().issue_session(account, SessionSpec::web())
            })
            .unwrap()
        })
        .collect()
}

#[test]
fn test_reopen_keeps_accounts_sessions_revocations_and_routes() {
    let dir = TempDir::new("reopen");
    let tokens = {
        let db = Database::open(&dir.0).unwrap();
        let tokens = populate(&db, 0, 5);
        assert!(db.auth().revoke(&tokens[1]).unwrap());
        tokens
    };

    let db = Database::open(&dir.0).unwrap();
    for (i, token) in tokens.iter().enumerate() {
        let check = db.auth().validate(token).unwrap();
        if i == 1 {
            assert_eq!(
                check,
                Validation::Revoked {
                    reason: RevokeReason::Revoked
                }
            );
        } else {
            assert!(
                matches!(check, Validation::Valid(_)),
                "token {i}: {check:?}"
            );
        }
        let route = db
            .content()
            .resolve(nex_db::DEFAULT_SITE, &format!("/u/{i}"))
            .unwrap()
            .unwrap();
        assert!(db.content().get(route.entity()).unwrap().is_some());
    }
    assert!(matches!(
        db.auth()
            .sign_in("u3@example.com", PASSWORD, SessionSpec::web())
            .unwrap(),
        SignIn::Success { .. }
    ));
    // Uniqueness survives too.
    let password = db.auth().hash_password(PASSWORD).unwrap();
    assert!(matches!(
        db.auth().create_account("u0@example.com", &password),
        Err(Error::AlreadyExists { .. })
    ));
}

#[test]
fn test_reopen_three_times_is_stable() {
    let dir = TempDir::new("thrice");
    let token = {
        let db = Database::open(&dir.0).unwrap();
        populate(&db, 0, 1).remove(0)
    };
    for _ in 0..3 {
        let db = Database::open(&dir.0).unwrap();
        assert!(matches!(
            db.auth().validate(&token).unwrap(),
            Validation::Valid(_)
        ));
        let _ = populate(&db, 9, 0);
    }
}

#[test]
fn test_reopen_garbage_after_last_record_is_cut() {
    let dir = TempDir::new("torn");
    let tokens = {
        let db = Database::open(&dir.0).unwrap();
        populate(&db, 0, 3)
    };
    let mut file = OpenOptions::new()
        .append(true)
        .open(first_segment(&dir.0))
        .unwrap();
    file.write_all(&[0xA5; 37]).unwrap();
    drop(file);

    let db = Database::open(&dir.0).unwrap();
    for token in &tokens {
        assert!(matches!(
            db.auth().validate(token).unwrap(),
            Validation::Valid(_)
        ));
    }
    // New commits land after the cut.
    let more = populate(&db, 3, 1);
    drop(db);
    let db = Database::open(&dir.0).unwrap();
    assert!(matches!(
        db.auth().validate(&more[0]).unwrap(),
        Validation::Valid(_)
    ));
}

#[test]
fn test_reopen_damage_before_the_tail_stays_closed_and_leaves_the_log() {
    let dir = TempDir::new("mid-log");
    let db = Database::open(&dir.0).unwrap();
    let _ = populate(&db, 0, 5);
    drop(db);

    let segment = first_segment(&dir.0);
    let mut bytes = fs::read(&segment).unwrap();
    let middle = bytes.len() / 2;
    bytes[middle] ^= 0xff;
    fs::write(&segment, &bytes).unwrap();

    // Whole records follow the damage: named as such (0.9.40).
    assert!(matches!(
        Database::open(&dir.0),
        Err(Error::LogDamaged { .. })
    ));
    // Refused, not repaired: the records after the damage are still there.
    assert_eq!(fs::read(&segment).unwrap(), bytes);
    assert!(matches!(
        Database::open(&dir.0),
        Err(Error::LogDamaged { .. })
    ));

    // The preview, on a copy, reports the cut and leaves the log as it is.
    let scratch = dir.0.with_extension("cut");
    let cut = nex_db::preview_log_cut(&dir.0, &scratch).unwrap();
    assert!(cut.damaged_at().is_some());
    assert!(cut.cut_bytes() > 0);
    assert!(cut.kept_records() < 5);
    assert_eq!(fs::read(&segment).unwrap(), bytes);
    // An existing scratch directory is refused, not overwritten.
    assert!(matches!(
        nex_db::preview_log_cut(&dir.0, &scratch),
        Err(Error::Invalid { .. })
    ));

    // This damage dropped saved commits: the stores hold more than the cut
    // log, and an open with the cut log in place says so.
    let log = dir.0.join("core").join("log");
    let aside = dir.0.join("log.before-cut");
    fs::rename(&log, &aside).unwrap();
    fs::rename(&scratch, &log).unwrap();
    assert!(matches!(Database::open(&dir.0), Err(Error::Corrupt { .. })));
    fs::remove_dir_all(&log).unwrap();
    fs::rename(&aside, &log).unwrap();
    assert!(matches!(
        Database::open(&dir.0),
        Err(Error::LogDamaged { .. })
    ));
}

#[test]
fn test_reopen_log_shorter_than_stores_is_corrupt() {
    let dir = TempDir::new("short");
    {
        let db = Database::open(&dir.0).unwrap();
        let _ = populate(&db, 0, 3);
        // Dropping flushes the stores up to the last commit.
    }
    let segment = first_segment(&dir.0);
    let len = fs::metadata(&segment).unwrap().len();
    let file = OpenOptions::new().write(true).open(&segment).unwrap();
    file.set_len(len - 10).unwrap();
    drop(file);
    assert!(matches!(Database::open(&dir.0), Err(Error::Corrupt { .. })));
}

#[test]
fn test_reopen_missing_key_file_stays_closed() {
    let dir = TempDir::new("nokey");
    drop(Database::open(&dir.0).unwrap());
    fs::remove_file(dir.0.join("auth").join("keys")).unwrap();
    assert!(matches!(Database::open(&dir.0), Err(Error::KeyUnavailable)));
}

#[test]
fn test_reopen_damaged_catalog_stays_closed() {
    let dir = TempDir::new("catalog");
    drop(Database::open(&dir.0).unwrap());
    let path = dir.0.join("core").join("catalog.ckpt");
    let mut bytes = fs::read(&path).unwrap();
    bytes[3] ^= 0x40;
    fs::write(&path, bytes).unwrap();
    assert!(matches!(Database::open(&dir.0), Err(Error::Corrupt { .. })));
}

#[test]
fn test_reopen_missing_log_stays_closed() {
    let dir = TempDir::new("nolog");
    drop(Database::open(&dir.0).unwrap());
    fs::remove_dir_all(dir.0.join("core").join("log")).unwrap();
    assert!(matches!(Database::open(&dir.0), Err(Error::Corrupt { .. })));
}

#[test]
fn test_reopen_missing_catalog_is_rebuilt_from_log() {
    let dir = TempDir::new("rebuild");
    let token = {
        let db = Database::open(&dir.0).unwrap();
        populate(&db, 0, 1).remove(0)
    };
    fs::remove_file(dir.0.join("core").join("catalog.ckpt")).unwrap();
    let db = Database::open(&dir.0).unwrap();
    assert!(matches!(
        db.auth().validate(&token).unwrap(),
        Validation::Valid(_)
    ));
}

/// Every file under `dir`, read whole.
fn all_bytes(dir: &Path) -> Vec<u8> {
    let mut out = Vec::new();
    for entry in fs::read_dir(dir).unwrap() {
        let path = entry.unwrap().path();
        if path.is_dir() {
            out.extend(all_bytes(&path));
        } else {
            out.extend(fs::read(&path).unwrap());
        }
    }
    out
}

fn contains(haystack: &[u8], needle: &[u8]) -> bool {
    haystack.windows(needle.len()).any(|w| w == needle)
}

#[test]
fn test_files_hold_no_password_hash_or_identifier() {
    let dir = TempDir::new("sealed");
    let db = Database::open(&dir.0).unwrap();
    let _ = populate(&db, 0, 3);
    // Dropping writes the account store to its own files.
    drop(db);
    let log = all_bytes(&dir.0.join("core").join("log"));
    let accounts = all_bytes(&dir.0.join("auth").join("accounts"));
    assert!(!log.is_empty() && !accounts.is_empty());
    for bytes in [&log, &accounts] {
        assert!(!contains(bytes, b"$argon2id$"));
        assert!(!contains(bytes, b"u1@example.com"));
    }
    // Sign-in still reads the sealed record.
    let db = Database::open(&dir.0).unwrap();
    assert!(matches!(
        db.auth()
            .sign_in("u1@example.com", PASSWORD, SessionSpec::web())
            .unwrap(),
        SignIn::Success { .. }
    ));
}

#[test]
fn test_key_outside_the_directory_is_needed_to_open() {
    let dir = TempDir::new("key-file");
    let key_dir = TempDir::new("key-file-key");
    fs::create_dir_all(&key_dir.0).unwrap();
    let key = key_dir.0.join("site.key");
    {
        let db = Database::builder(&dir.0)
            .keys(nex_db::Keys::file(&key))
            .open()
            .unwrap();
        let _ = populate(&db, 0, 1);
    }
    assert!(key.exists());
    assert!(!dir.0.join("auth").join("keys").exists());
    // The directory alone does not open, and neither does another key.
    assert!(matches!(Database::open(&dir.0), Err(Error::KeyUnavailable)));
    let other = key_dir.0.join("other.key");
    assert!(matches!(
        Database::builder(&dir.0)
            .keys(nex_db::Keys::file(&other))
            .open(),
        Err(Error::KeyUnavailable)
    ));
    // The right key opens it with everything in place.
    let db = Database::builder(&dir.0)
        .keys(nex_db::Keys::file(&key))
        .open()
        .unwrap();
    assert!(matches!(
        db.auth()
            .sign_in("u0@example.com", PASSWORD, SessionSpec::web())
            .unwrap(),
        SignIn::Success { .. }
    ));
}

fn checkpointing(dir: &Path) -> Database {
    // A checkpoint, with truncation, after every commit.
    Database::builder(dir).checkpoint_every(1).open().unwrap()
}

#[test]
fn test_truncated_log_reopens_with_everything() {
    let dir = TempDir::new("truncated");
    let tokens = {
        let db = checkpointing(&dir.0);
        let tokens = populate(&db, 0, 6);
        assert!(db.auth().revoke(&tokens[1]).unwrap());
        let account = match db.auth().validate(&tokens[2]).unwrap() {
            Validation::Valid(s) => s.account(),
            other => panic!("{other:?}"),
        };
        let _ = db.auth().revoke_all(account).unwrap();
        tokens
    };
    let db = Database::open(&dir.0).unwrap();
    assert!(matches!(
        db.auth().validate(&tokens[0]).unwrap(),
        Validation::Valid(_)
    ));
    assert_eq!(
        db.auth().validate(&tokens[1]).unwrap(),
        Validation::Revoked {
            reason: RevokeReason::Revoked
        }
    );
    assert_eq!(
        db.auth().validate(&tokens[2]).unwrap(),
        Validation::Revoked {
            reason: RevokeReason::SignedOutEverywhere
        }
    );
    assert!(matches!(
        db.auth()
            .sign_in("u5@example.com", PASSWORD, SessionSpec::web())
            .unwrap(),
        SignIn::Success { .. }
    ));
    assert!(
        db.content()
            .resolve(nex_db::DEFAULT_SITE, "/u/5")
            .unwrap()
            .is_some()
    );
    drop(db);

    // The log no longer starts at the first commit: without its file, the
    // catalog cannot be rebuilt, and the database stays closed.
    fs::remove_file(dir.0.join("core").join("catalog.ckpt")).unwrap();
    assert!(matches!(Database::open(&dir.0), Err(Error::Corrupt { .. })));
}

#[test]
fn test_truncated_log_without_its_session_checkpoint_stays_closed() {
    let dir = TempDir::new("no-sessions");
    {
        let db = checkpointing(&dir.0);
        let _ = populate(&db, 0, 3);
    }
    let file = dir.0.join("auth").join("sessions.ckpt");
    let mut bytes = fs::read(&file).unwrap();
    let last = bytes.len() - 1;
    bytes[last] ^= 1;
    fs::write(&file, &bytes).unwrap();
    assert!(matches!(Database::open(&dir.0), Err(Error::Corrupt { .. })));
    fs::remove_file(&file).unwrap();
    assert!(matches!(Database::open(&dir.0), Err(Error::Corrupt { .. })));
}

#[test]
fn test_session_payload_survives_a_checkpoint() {
    let dir = TempDir::new("payload-ckpt");
    let token = {
        let db = checkpointing(&dir.0);
        let password = db.auth().hash_password(PASSWORD).unwrap();
        let ann = db
            .auth()
            .create_account("ann@example.com", &password)
            .unwrap();
        let spec = SessionSpec::web().payload(b"perm=admin").unwrap();
        let token = db.auth().issue_session(ann, spec).unwrap();
        // One more commit, so the checkpoint after it holds the session.
        let _ = populate(&db, 0, 1);
        token
    };
    let db = Database::open(&dir.0).unwrap();
    match db.auth().validate(&token).unwrap() {
        Validation::Valid(session) => assert_eq!(session.payload(), b"perm=admin"),
        other => panic!("{other:?}"),
    }
}

/// Every directory under `dir` that holds a store manifest.
fn stores(dir: &Path) -> Vec<PathBuf> {
    let mut out = Vec::new();
    for entry in fs::read_dir(dir).unwrap() {
        let path = entry.unwrap().path();
        if path.is_dir() {
            if path.join("MANIFEST").exists() {
                out.push(path.clone());
            }
            out.extend(stores(&path));
        }
    }
    out
}

fn runs(store: &Path) -> Vec<(String, u64)> {
    let mut out: Vec<(String, u64)> = fs::read_dir(store)
        .unwrap()
        .map(|e| e.unwrap())
        .filter(|e| {
            let name = e.file_name().to_string_lossy().into_owned();
            name.starts_with("run-") && name.ends_with(".sst")
        })
        .map(|e| {
            (
                e.file_name().to_string_lossy().into_owned(),
                e.metadata().unwrap().len(),
            )
        })
        .collect();
    out.sort();
    out
}

fn copy_dir(from: &Path, to: &Path) {
    fs::create_dir_all(to).unwrap();
    for entry in fs::read_dir(from).unwrap() {
        let entry = entry.unwrap();
        let target = to.join(entry.file_name());
        if entry.path().is_dir() {
            copy_dir(&entry.path(), &target);
        } else {
            let _ = fs::copy(entry.path(), &target).unwrap();
        }
    }
}

/// A run that starts or ends with zeros: one an open wiped.
fn wiped(path: &Path) -> bool {
    let bytes = fs::read(path).unwrap();
    let edge = bytes.len().min(8);
    bytes[..edge].iter().all(|&b| b == 0) || bytes[bytes.len() - edge..].iter().all(|&b| b == 0)
}

/// The state lsm-db 1.12 and 1.13.0 can leave (fixed in 1.13.1): a
/// compaction installs its manifest by a rename, the process stops before
/// the directory sync, the next open wipes the runs the compaction replaced,
/// and a power cut brings back the old manifest naming them. Built here
/// with the files the power cut leaves. lsm-db 1.13.2 refuses the store
/// with the damaged runs named and removes nothing (`StoreDamaged`); the
/// recovery steps in
/// `docs/RECOVERY.md` then bring every acknowledged commit back from the
/// compaction's output, and a deleted entity stays deleted.
#[test]
fn test_a_store_whose_old_manifest_names_wiped_runs_is_recovered() {
    let dir = TempDir::new("wiped-runs");
    let mut kept = Vec::new();
    let gone;
    {
        let db = Database::open(&dir.0).unwrap();
        for i in 0..20 {
            kept.push(
                db.content()
                    .create(Entity::new("note").field("body", format!("first {i}")))
                    .unwrap(),
            );
        }
    }
    {
        // A second run, and a delete in it.
        let db = Database::open(&dir.0).unwrap();
        for i in 0..20 {
            kept.push(
                db.content()
                    .create(Entity::new("note").field("body", format!("second {i}")))
                    .unwrap(),
            );
        }
        gone = kept.remove(0);
        db.content().delete(gone).unwrap();
    }
    let store = stores(&dir.0)
        .into_iter()
        .find(|s| s.components().any(|c| c.as_os_str() == "content") && runs(s).len() >= 2)
        .expect("a content store with two runs");
    let old_manifest = fs::read(store.join("MANIFEST")).unwrap();
    let old_runs = runs(&store);
    {
        // The compaction: one run in place of the others.
        let db = Database::open(&dir.0).unwrap();
        db.compact().unwrap();
    }
    let new_runs = runs(&store);
    assert!(
        new_runs.iter().all(|r| !old_runs.contains(r)),
        "{new_runs:?}"
    );

    // What the power cut leaves: the old manifest, and the runs it names
    // back under their names, zeroed.
    fs::write(store.join("MANIFEST"), &old_manifest).unwrap();
    for (name, len) in &old_runs {
        fs::write(store.join(name), vec![0; usize::try_from(*len).unwrap()]).unwrap();
    }
    // lsm-db 1.13.2 finds the compaction's output whole beside the damaged
    // runs, refuses, and removes nothing.
    let before = runs(&store);
    match Database::open(&dir.0).unwrap_err() {
        Error::StoreDamaged {
            store: at, reason, ..
        } => {
            assert_eq!(at, store);
            for (name, _) in &old_runs {
                assert!(reason.contains(name.as_str()), "{reason}");
            }
        }
        other => panic!("{other:?}"),
    }
    assert_eq!(runs(&store), before);

    // The steps, on a copy.
    let copy = dir.0.with_extension("copy");
    copy_dir(&dir.0, &copy);
    let copied = copy.join(store.strip_prefix(&dir.0).unwrap());
    let aside = copy.with_extension("wiped");
    fs::create_dir_all(&aside).unwrap();
    for (name, _) in runs(&copied) {
        if wiped(&copied.join(&name)) {
            fs::rename(copied.join(&name), aside.join(&name)).unwrap();
        }
    }
    assert_eq!(runs(&aside).len(), old_runs.len());
    assert_eq!(
        lsm_db::Lsm::rebuild_manifest(&copied).unwrap(),
        new_runs.len()
    );
    let db = Database::open(&copy).unwrap();
    for rid in &kept {
        assert!(db.content().draft(*rid).unwrap().is_some(), "{rid:?}");
    }
    // A deleted entity does not come back.
    assert!(db.content().draft(gone).unwrap().is_none());
    drop(db);
    // The damaged database itself is left as it was.
    assert!(matches!(
        Database::open(&dir.0),
        Err(Error::StoreDamaged { .. })
    ));
    assert_eq!(runs(&store), before);
    let _ = fs::remove_dir_all(&copy);
    let _ = fs::remove_dir_all(&aside);
}

/// Every file in `store`, by name, with its bytes.
fn files(store: &Path) -> Vec<(String, Vec<u8>)> {
    let mut out: Vec<_> = fs::read_dir(store)
        .unwrap()
        .map(|e| e.unwrap())
        .filter(|e| e.path().is_file())
        .map(|e| {
            (
                e.file_name().to_string_lossy().into_owned(),
                fs::read(e.path()).unwrap(),
            )
        })
        .collect();
    out.sort();
    out
}

/// A content database closed with its data in runs: the store that holds
/// them, and the entities written.
fn closed_with_runs(dir: &Path) -> (PathBuf, Vec<nex_db::EntityId>) {
    let mut ids = Vec::new();
    {
        let db = Database::open(dir).unwrap();
        for i in 0..20 {
            ids.push(
                db.content()
                    .create(Entity::new("note").field("body", format!("note {i}")))
                    .unwrap(),
            );
        }
    }
    let store = stores(dir)
        .into_iter()
        .find(|s| s.components().any(|c| c.as_os_str() == "content") && !runs(s).is_empty())
        .expect("a content store with a run");
    (store, ids)
}

/// The open refuses `dir` with `StoreDamaged` naming `store`, and leaves
/// every file in the store as it was.
fn refused_as_damaged(dir: &Path, store: &Path) {
    let before = files(store);
    for _ in 0..2 {
        match Database::open(dir).unwrap_err() {
            err @ Error::StoreDamaged { .. } => {
                assert_eq!(err.code(), "NEX-1018");
                let Error::StoreDamaged { store: at, reason } = &err else {
                    unreachable!()
                };
                assert_eq!(at, store);
                assert!(!reason.is_empty());
                assert!(
                    err.to_string()
                        .contains("Copy the whole database directory")
                );
            }
            other => panic!("{other:?}"),
        }
        assert!(files(store) == before, "the open changed the store");
    }
}

/// Every run zeroed and no other run file beside them: no copy of the data
/// is left for lsm-db to name, and the open is still `StoreDamaged`, not
/// `Storage` (0.9.42).
#[test]
fn test_a_store_whose_every_run_is_zeroed_is_store_damaged() {
    let dir = TempDir::new("all-runs-zeroed");
    let (store, _) = closed_with_runs(&dir.0);
    for (name, len) in runs(&store) {
        fs::write(store.join(name), vec![0; usize::try_from(len).unwrap()]).unwrap();
    }
    refused_as_damaged(&dir.0, &store);
}

/// A store whose manifest is gone while its runs are there is
/// `StoreDamaged` too (0.9.42): the steps rebuild the manifest on a copy.
#[test]
fn test_a_store_whose_manifest_is_missing_is_store_damaged() {
    let dir = TempDir::new("manifest-missing");
    let (store, ids) = closed_with_runs(&dir.0);
    fs::remove_file(store.join("MANIFEST")).unwrap();
    refused_as_damaged(&dir.0, &store);

    let copy = dir.0.with_extension("copy");
    copy_dir(&dir.0, &copy);
    let copied = copy.join(store.strip_prefix(&dir.0).unwrap());
    assert_eq!(
        lsm_db::Lsm::rebuild_manifest(&copied).unwrap(),
        runs(&store).len()
    );
    let db = Database::open(&copy).unwrap();
    for rid in &ids {
        assert!(db.content().draft(*rid).unwrap().is_some(), "{rid:?}");
    }
    drop(db);
    let _ = fs::remove_dir_all(&copy);
}
