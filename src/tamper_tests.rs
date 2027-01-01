//! Changes to a database's files by someone without its key: each one must
//! keep the database closed, never take effect.

use std::path::{Path, PathBuf};

use crate::Error;

use crate::{
    AccountId, Database, Role, Standing,
    core::{
        catalog::DEFAULT_REALM,
        codec::Writer,
        record::{Class, Kind, RecordWriter},
    },
    engine::EngineId,
};

/// The names and codes on disk, as anyone reading the format finds them.
const META_APPLIED: &[u8] = b"\0meta/applied";
const META_SEALED: &[u8] = b"\0meta/sealed";
const OP_CREATE_ACCOUNT: u8 = 1;
const FORMAT_PLAIN: u16 = 1;

const PASSWORD: &str = "the account's own password";
const PLANTED: &str = "a password chosen by whoever changed the files";
const ANN: &str = "ann@example.com";

struct Dir(PathBuf);

impl Drop for Dir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn dir(name: &str) -> Dir {
    Dir(std::env::temp_dir().join(format!(
        "nex-db-tamper-{name}-{}-{}",
        std::process::id(),
        id_forge::ulid::Ulid::new()
    )))
}

fn accounts(dir: &Path) -> PathBuf {
    dir.join("auth").join("accounts")
}

/// A key of the default realm's account store.
fn store_key(tag: u8, id: &[u8]) -> Vec<u8> {
    let mut key = DEFAULT_REALM.id.to_be_bytes().to_vec();
    key.push(tag);
    key.extend_from_slice(id);
    key
}

/// Change the files of the store at `dir` while the database is closed.
fn edit(dir: &Path, change: impl FnOnce(&lsm_db::Lsm)) {
    let lsm = lsm_db::Lsm::open(dir).unwrap();
    change(&lsm);
    lsm.flush().unwrap();
    drop(lsm);
}

fn get(dir: &Path, key: &[u8]) -> Option<Vec<u8>> {
    let lsm = lsm_db::Lsm::open(dir).unwrap();
    let value = lsm.get(key).unwrap();
    drop(lsm);
    value
}

/// The identifier digest `account` was made with, as anyone reading the
/// store's keys finds it.
fn digest_of(dir: &Path, account: AccountId) -> [u8; 32] {
    let lsm = lsm_db::Lsm::open(accounts(dir)).unwrap();
    let mut prefix = DEFAULT_REALM.id.to_be_bytes().to_vec();
    prefix.push(b'i');
    let found = lsm
        .scan_prefix(&prefix)
        .unwrap()
        .find(|(_, value)| value == account.as_bytes())
        .map(|(key, _)| <[u8; 32]>::try_from(&key[5..37]).unwrap());
    drop(lsm);
    found.expect("the account's identifier row")
}

/// Copy a closed database's files as they are. An open database renames
/// and removes files while the copy runs: copy it with [`image_of`].
fn copy_dir(from: &Path, to: &Path) {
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

/// Copy an open database's files as they are at one moment. A file the
/// database renames or removes while the copy runs makes the copy start
/// again, so the image holds every file one moment held.
fn image_of(from: &Path, to: &Path) {
    fn copy(from: &Path, to: &Path) -> std::io::Result<()> {
        std::fs::create_dir_all(to)?;
        for entry in std::fs::read_dir(from)? {
            let entry = entry?;
            let path = entry.path();
            if path.file_name().is_some_and(|n| n == "LOCK") {
                continue;
            }
            if entry.file_type()?.is_dir() {
                copy(&path, &to.join(entry.file_name()))?;
            } else {
                let _ = std::fs::copy(&path, to.join(entry.file_name()))?;
            }
        }
        Ok(())
    }
    for _ in 0..20 {
        match copy(from, to) {
            Ok(()) => return,
            Err(_) => {
                let _ = std::fs::remove_dir_all(to);
            }
        }
    }
    panic!("no copy of {} in 20 tries", from.display());
}

/// The database at `dir` must stay closed. When it opens, `effect` says
/// what the change did, for the failure message.
/// A refused open changes no data: every file's bytes are compared
/// before and after (the lock files and a log's synced mark aside; these
/// directories hold no torn log tail and no temporary files, which any
/// open finishes or removes first).
fn refused(dir: &Path, effect: impl FnOnce(&Database) -> String) {
    let before = files_of(dir);
    match Database::open(dir) {
        Err(err) => println!("refused: {err}"),
        Ok(db) => {
            let effect = effect(&db);
            panic!("the database opened after the change: {effect}");
        }
    }
    same_files(&before, &files_of(dir), "a refused open");
}

/// Every file under `dir` with its bytes, but the lock files and a log's
/// synced mark, which opening the log writes (the same bytes past the mark
/// written again, then the mark).
fn files_of(dir: &Path) -> std::collections::BTreeMap<PathBuf, Vec<u8>> {
    fn walk(at: &Path, out: &mut std::collections::BTreeMap<PathBuf, Vec<u8>>) {
        let Ok(entries) = std::fs::read_dir(at) else {
            return;
        };
        for entry in entries.flatten() {
            let path = entry.path();
            if path.is_dir() {
                walk(&path, out);
            } else if path.file_name().is_some_and(|n| n != "LOCK")
                && !(path.file_name().is_some_and(|n| n == "synced")
                    && at.file_name().is_some_and(|n| n == "log"))
            {
                let _ = out.insert(path.clone(), std::fs::read(&path).unwrap());
            }
        }
    }
    let mut out = std::collections::BTreeMap::new();
    walk(dir, &mut out);
    out
}

fn same_files(
    before: &std::collections::BTreeMap<PathBuf, Vec<u8>>,
    after: &std::collections::BTreeMap<PathBuf, Vec<u8>>,
    what: &str,
) {
    let changed: Vec<_> = before
        .keys()
        .chain(after.keys())
        .filter(|path| before.get(*path) != after.get(*path))
        .collect();
    assert!(changed.is_empty(), "{what} changed {changed:?}");
}

fn with_ann(dir: &Path) -> AccountId {
    let db = Database::open(dir).unwrap();
    db.auth().sign_up(ANN, PASSWORD).unwrap()
}

#[cfg(feature = "totp")]
fn base32_decode(text: &str) -> Vec<u8> {
    let mut out = Vec::new();
    let (mut buffer, mut bits) = (0u32, 0u32);
    for c in text.bytes().filter(|c| *c != b'=') {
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
            buffer &= (1 << bits) - 1;
        }
    }
    out
}

#[cfg(feature = "totp")]
fn now_s() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

#[test]
fn test_a_plain_auth_section_added_to_the_log_keeps_the_database_closed() {
    let d = dir("plain-section");
    let ann = with_ann(&d.0);
    let (last, theirs) = {
        let db = Database::open(&d.0).unwrap();
        // A hash made anywhere: Argon2id needs no key of the database.
        let theirs = db.auth().hash_password(PLANTED).unwrap();
        (db.position().get(), theirs)
    };
    let digest = digest_of(&d.0, ann);
    let mut body = Vec::new();
    let mut w = Writer::new(&mut body);
    w.u8(OP_CREATE_ACCOUNT);
    w.bytes(ann.as_bytes());
    w.bytes(&digest);
    w.u64(0);
    w.str16(theirs.phc().unwrap()).unwrap();
    let seq = last + 1;
    let mut record = RecordWriter::new(
        seq,
        Kind::Commit,
        Class::Durable,
        &[EngineId::AUTH],
        0,
        Vec::new(),
    )
    .unwrap();
    record
        .begin_section(EngineId::AUTH, 0, FORMAT_PLAIN, DEFAULT_REALM.id)
        .unwrap()
        .extend_from_slice(&body);
    record.end_section().unwrap();
    let bytes = record.finish().unwrap();
    {
        let log = crate::core::log::CommitLog::open(&d.0.join("core").join("log")).unwrap();
        log.append(&bytes).unwrap();
        log.sync().unwrap();
    }
    refused(&d.0, |db| {
        format!(
            "the planted password: {:?}, the account's own: {:?}",
            db.auth().verify_password(ANN, PLANTED),
            db.auth().verify_password(ANN, PASSWORD)
        )
    });
}

#[test]
fn test_plain_account_rows_written_into_the_store_keep_the_database_closed() {
    let d = dir("plain-rows");
    let ann = with_ann(&d.0);
    let theirs = Database::open(&d.0)
        .unwrap()
        .auth()
        .hash_password(PLANTED)
        .unwrap();
    let digest = digest_of(&d.0, ann);
    edit(&accounts(&d.0), |lsm| {
        let mut record = Vec::new();
        let mut w = Writer::new(&mut record);
        w.u8(1);
        w.u64(0);
        w.bytes(&digest);
        w.u8(1);
        w.u32(0);
        lsm.put(store_key(b'a', ann.as_bytes()), record).unwrap();
        let mut credential = Vec::new();
        let mut w = Writer::new(&mut credential);
        w.u8(1);
        w.str16(theirs.phc().unwrap()).unwrap();
        lsm.put(store_key(b'c', ann.as_bytes()), credential)
            .unwrap();
    });
    refused(&d.0, |db| {
        format!(
            "the planted password: {:?}",
            db.auth().verify_password(ANN, PLANTED)
        )
    });
    // Not even when the folder is accepted as it is.
    let accepted = crate::reauthenticate(&d.0, crate::Keys::default());
    assert!(
        accepted.as_ref().is_err_and(Error::is_corrupt),
        "{accepted:?}"
    );
}

#[test]
fn test_an_older_account_record_put_back_keeps_the_database_closed() {
    for later in ["password", "ban"] {
        let d = dir("older-account");
        let ann = with_ann(&d.0);
        let key = store_key(b'a', ann.as_bytes());
        let before = get(&accounts(&d.0), &key).unwrap();
        {
            let db = Database::open(&d.0).unwrap();
            if later == "password" {
                let hash = db.auth().hash_password(PLANTED).unwrap();
                db.auth().set_password(ann, &hash).unwrap();
            } else {
                db.auth()
                    .set_standing(ann, Standing::Banned { reason: 7 }, None)
                    .unwrap();
            }
        }
        edit(&accounts(&d.0), |lsm| lsm.put(&key, &before).unwrap());
        refused(&d.0, |db| {
            format!(
                "after the {later} change, the old password: {:?}",
                db.auth().verify_password(ANN, PASSWORD)
            )
        });
    }
}

#[test]
fn test_a_rewritten_role_policy_keeps_the_database_closed() {
    let d = dir("policy");
    let ann = with_ann(&d.0);
    {
        let db = Database::open(&d.0).unwrap();
        let member = db
            .auth()
            .define_role(Role::new("member").permission("posts:read"))
            .unwrap();
        db.auth().assign_roles(ann, &[member]).unwrap();
        assert!(!db.auth().allowed(ann, "site:admin").unwrap());
    }
    let key = store_key(b'p', &[]);
    let mut policy = get(&accounts(&d.0), &key).expect("the policy row");
    let at = policy
        .windows(10)
        .position(|w| w == b"posts:read")
        .expect("the permission, in the clear");
    policy[at..at + 10].copy_from_slice(b"site:admin");
    edit(&accounts(&d.0), |lsm| lsm.put(&key, &policy).unwrap());
    refused(&d.0, |db| {
        format!(
            "the member may act as site admin: {:?}",
            db.auth().allowed(ann, "site:admin")
        )
    });
}

#[cfg(feature = "totp")]
#[test]
fn test_a_removed_second_factor_row_keeps_the_database_closed() {
    let d = dir("totp");
    let ann = with_ann(&d.0);
    {
        let db = Database::open(&d.0).unwrap();
        let secret = base32_decode(&db.auth().add_totp(ann).unwrap().secret());
        let code = format!("{:06}", crypt_io::otp::totp(&secret, now_s(), 6).unwrap());
        assert!(db.auth().confirm_totp(ann, &code).unwrap());
    }
    edit(&accounts(&d.0), |lsm| {
        lsm.delete(store_key(b't', ann.as_bytes())).unwrap();
    });
    refused(&d.0, |db| {
        match db.auth().sign_in(ANN, PASSWORD, crate::SessionSpec::web()) {
            Ok(crate::SignIn::Success { .. }) => "the password alone signed in".to_owned(),
            other => format!("sign-in: {other:?}"),
        }
    });
}

#[test]
fn test_a_redirected_api_key_index_keeps_the_database_closed() {
    let d = dir("api-key-index");
    let ann = with_ann(&d.0);
    let (x, y) = {
        let db = Database::open(&d.0).unwrap();
        (
            db.auth().create_api_key(ann, &["read"], None).unwrap(),
            db.auth().create_api_key(ann, &["write"], None).unwrap(),
        )
    };
    let x_index = store_key(b'K', &x.id().0);
    let y_digest = get(&accounts(&d.0), &store_key(b'K', &y.id().0)).unwrap();
    edit(&accounts(&d.0), |lsm| lsm.put(&x_index, &y_digest).unwrap());
    refused(&d.0, |db| {
        let revoked = db.auth().revoke_api_key(x.id());
        format!(
            "revoking X: {revoked:?}; X now {:?}; Y now {:?}",
            db.auth().validate_api_key(x.as_str()),
            db.auth().validate_api_key(y.as_str())
        )
    });
}

#[test]
fn test_a_removed_identifier_row_keeps_the_database_closed() {
    let d = dir("identifier");
    let ann = with_ann(&d.0);
    let digest = digest_of(&d.0, ann);
    edit(&accounts(&d.0), |lsm| {
        lsm.delete(store_key(b'i', &digest)).unwrap();
    });
    refused(&d.0, |db| {
        format!(
            "sign-up with the same address: {:?}",
            db.auth().sign_up(ANN, PLANTED)
        )
    });
}

#[test]
fn test_a_raised_applied_mark_keeps_the_database_closed() {
    let d = dir("applied");
    let copy = dir("applied-copy");
    let ann = with_ann(&d.0);
    let last = {
        let db = Database::open(&d.0).unwrap();
        db.checkpoint_now().unwrap();
        // In the log only: the store holds it in memory until its next
        // flush.
        db.auth()
            .set_standing(ann, Standing::Banned { reason: 7 }, None)
            .unwrap();
        image_of(&d.0, &copy.0);
        db.position().get()
    };
    edit(&accounts(&copy.0), |lsm| {
        lsm.put(META_APPLIED, last.to_le_bytes()).unwrap();
    });
    refused(&copy.0, |db| {
        format!(
            "the banned account's password: {:?}",
            db.auth().verify_password(ANN, PASSWORD)
        )
    });
}

#[test]
fn test_an_erasure_undone_from_older_files_keeps_the_database_closed() {
    let d = dir("erasure");
    let ann = with_ann(&d.0);
    let digest = digest_of(&d.0, ann);
    let account = store_key(b'a', ann.as_bytes());
    let identifier = store_key(b'i', &digest);
    let record = get(&accounts(&d.0), &account).unwrap();
    let slots = d.0.join("auth").join("account-keys");
    let saved = std::fs::read(&slots).unwrap();
    {
        let db = Database::open(&d.0).unwrap();
        db.auth().erase_account(ann).unwrap();
    }
    std::fs::write(&slots, &saved).unwrap();
    edit(&accounts(&d.0), |lsm| {
        lsm.put(&account, &record).unwrap();
        lsm.put(&identifier, ann.as_bytes()).unwrap();
    });
    refused(&d.0, |db| {
        format!(
            "the erased account's password: {:?}",
            db.auth().verify_password(ANN, PASSWORD)
        )
    });
}

#[test]
fn test_a_content_store_without_its_sealed_mark_keeps_the_database_closed() {
    let d = dir("content-mark");
    let rid = {
        let db = Database::open(&d.0).unwrap();
        let rid = db
            .content()
            .create(crate::Entity::new("page").field("body", "text").path("/a"))
            .unwrap();
        let _ = db.content().publish(rid).unwrap();
        db.checkpoint_now().unwrap();
        rid
    };
    let store = d.0.join("content").join("store");
    assert!(
        get(&store, META_SEALED).is_some(),
        "the store is marked sealed once nothing is left to seal"
    );
    // The mark alone removed: the store holds no plaintext, so the open
    // marks it again and reads it as before.
    edit(&store, |lsm| {
        lsm.delete(META_SEALED).unwrap();
    });
    {
        let db = Database::open(&d.0).unwrap();
        assert!(db.content().get(rid).unwrap().is_some());
    }
    assert!(get(&store, META_SEALED).is_some(), "marked again at open");
    // The mark removed and a sealed value replaced by plaintext.
    edit(&store, |lsm| {
        let (key, _) = lsm
            .scan(..)
            .unwrap()
            .find(|(key, value)| {
                !key.starts_with(b"\0meta/") && crate::content::seal::is_sealed(value)
            })
            .expect("a sealed value");
        lsm.put(&key, b"{\"body\":\"planted\"}").unwrap();
        lsm.delete(META_SEALED).unwrap();
    });
    refused(&d.0, |_| {
        "opened a store holding plaintext as one never sealed".to_owned()
    });
}

#[test]
fn test_a_database_without_its_state_record_opens_only_after_reauthenticate() {
    let d = dir("no-record");
    let _ann = with_ann(&d.0);
    std::fs::remove_file(d.0.join("auth").join("state")).unwrap();
    // Its account store holds authenticated state, which only a database
    // with a record writes: the record was removed.
    for _ in 0..2 {
        assert!(matches!(
            Database::open(&d.0),
            Err(Error::WrittenByOlderVersion { what }) if what.contains("state record (missing")
        ));
    }
    let accepted = crate::reauthenticate(&d.0, crate::Keys::default()).unwrap();
    assert!(
        accepted
            .stores
            .iter()
            .any(|s| s.engine == "auth" && s.position.get() > 0)
    );
    assert!(
        accepted
            .stores
            .iter()
            .any(|s| s.engine == "content" && s.sealed)
    );
    {
        let db = Database::open(&d.0).unwrap();
        assert!(db.auth().verify_password(ANN, PASSWORD).is_ok());
    }
    assert!(matches!(
        crate::reauthenticate(&d.0, crate::Keys::default()),
        Err(Error::AlreadyAuthenticated)
    ));
}

#[test]
fn test_an_account_store_without_its_state_row_opens_only_after_reauthenticate() {
    let d = dir("no-state-row");
    let _ann = with_ann(&d.0);
    edit(&accounts(&d.0), |lsm| {
        lsm.delete(b"\0meta/state").unwrap();
    });
    assert!(matches!(
        Database::open(&d.0),
        Err(Error::Unauthenticated { .. })
    ));
    let _ = crate::reauthenticate(&d.0, crate::Keys::default()).unwrap();
    let db = Database::open(&d.0).unwrap();
    assert!(db.auth().verify_password(ANN, PASSWORD).is_ok());
}

/// What `reauthenticate` documents: it takes the folder as it stands,
/// an older record put back included.
#[test]
fn test_reauthenticate_accepts_an_older_record_as_documented() {
    let d = dir("accepts-older");
    let ann = with_ann(&d.0);
    let key = store_key(b'a', ann.as_bytes());
    let before = get(&accounts(&d.0), &key).unwrap();
    Database::open(&d.0)
        .unwrap()
        .auth()
        .set_standing(ann, Standing::Banned { reason: 7 }, None)
        .unwrap();
    edit(&accounts(&d.0), |lsm| lsm.put(&key, &before).unwrap());
    assert!(matches!(
        Database::open(&d.0),
        Err(Error::WrittenByOlderVersion { .. })
    ));
    let _ = crate::reauthenticate(&d.0, crate::Keys::default()).unwrap();
    let db = Database::open(&d.0).unwrap();
    assert!(db.auth().verify_password(ANN, PASSWORD).is_ok());
}

/// A copy of the log in `dir` with each record passed through `keep`
/// (`None` drops it), its checksums whole: what someone without the key
/// can write.
fn rewrite_log(dir: &Path, mut keep: impl FnMut(&[u8]) -> Option<Vec<u8>>) {
    let next = dir.with_extension("rewritten");
    {
        let old = crate::core::log::CommitLog::open(dir).unwrap();
        let new = crate::core::log::CommitLog::open(&next).unwrap();
        old.replay(|_, bytes| {
            if let Some(bytes) = keep(bytes) {
                new.append(&bytes).unwrap();
            }
            Ok(())
        })
        .unwrap();
        new.sync().unwrap();
    }
    std::fs::remove_dir_all(dir).unwrap();
    std::fs::rename(&next, dir).unwrap();
}

/// A backup of a database where ann changed her password after `before`,
/// her account row as it was then.
fn backed_up(d: &Path) -> (AccountId, Vec<u8>, PathBuf) {
    let ann = with_ann(d);
    let key = store_key(b'a', ann.as_bytes());
    let before = get(&accounts(d), &key).unwrap();
    let backup = d.join("backup");
    {
        let db = Database::open(d).unwrap();
        let hash = db.auth().hash_password(PLANTED).unwrap();
        db.auth().set_password(ann, &hash).unwrap();
        db.checkpoint_now().unwrap();
        let _ = db.backup(&backup).unwrap();
    }
    (ann, before, backup)
}

fn restore_refused(backup: &Path, into: &Path) {
    let restored = crate::restore(backup, into, crate::RestorePoint::Latest);
    let opened = restored.as_ref().ok().map(|_| Database::open(into));
    assert!(
        restored.as_ref().is_err_and(Error::is_corrupt)
            || opened
                .as_ref()
                .is_some_and(|o| o.as_ref().is_err_and(Error::is_corrupt)),
        "restored and opened: {restored:?} {:?}",
        opened.map(|o| o.map(|_| ()))
    );
}

#[test]
fn test_an_older_account_row_put_into_a_backup_dump_is_refused() {
    let d = dir("backup-dump");
    let (ann, before, backup) = backed_up(&d.0);
    let key = store_key(b'a', ann.as_bytes());
    let dump = backup.join("base").join("auth").join("accounts.dump");
    let mut found = false;
    rewrite_log(&dump, |bytes| {
        let mut r = crate::core::codec::Reader::new(bytes, "pair", 0);
        let (k, _) = (r.bytes32().unwrap(), r.bytes32().unwrap());
        if k != key.as_slice() {
            return Some(bytes.to_vec());
        }
        found = true;
        let mut out = Vec::new();
        let mut w = Writer::new(&mut out);
        w.bytes32(&key).unwrap();
        w.bytes32(&before).unwrap();
        Some(out)
    });
    assert!(found);
    restore_refused(&backup, &d.0.join("restored"));
}

#[test]
fn test_a_backup_log_cut_short_is_refused() {
    let d = dir("backup-log");
    let (_, _, backup) = backed_up(&d.0);
    let mut records = 0;
    crate::core::log::CommitLog::open(&backup.join("log"))
        .unwrap()
        .replay(|_, _| {
            records += 1;
            Ok(())
        })
        .unwrap();
    let mut n = 0;
    rewrite_log(&backup.join("log"), |bytes| {
        n += 1;
        (n < records).then(|| bytes.to_vec())
    });
    restore_refused(&backup, &d.0.join("restored"));
}

#[test]
fn test_a_backup_record_rewritten_without_the_key_is_refused_at_the_first_open() {
    let d = dir("backup-record");
    let (_, _, backup) = backed_up(&d.0);
    // The key file's copy changed, and the record's digest of it made to
    // match: only the MAC tells.
    let rel = "auth/account-keys";
    let copy = backup.join("base").join(rel);
    let mut bytes = std::fs::read(&copy).unwrap();
    let last = bytes.len() - 1;
    bytes[last] ^= 1;
    std::fs::write(&copy, &bytes).unwrap();
    let (mut record, _) = crate::backup_record::Record::read(&backup)
        .unwrap()
        .unwrap();
    for item in &mut record.items {
        if item.1 == rel {
            item.2 = crate::backup_record::file_digest(&bytes);
        }
    }
    record.write(&backup, &[0; 32]).unwrap();
    let into = d.0.join("restored");
    let _ = crate::restore(&backup, &into, crate::RestorePoint::Latest).unwrap();
    for _ in 0..2 {
        let opened = Database::open(&into);
        assert!(
            opened.as_ref().is_err_and(Error::is_corrupt),
            "{:?}",
            opened.map(|_| ())
        );
    }
}

#[test]
fn test_a_backup_without_its_record_restores_only_unauthenticated() {
    let d = dir("backup-no-record");
    let (_, _, backup) = backed_up(&d.0);
    std::fs::remove_file(backup.join("AUTH")).unwrap();
    let into = d.0.join("restored");
    assert!(matches!(
        crate::restore(&backup, &into, crate::RestorePoint::Latest),
        Err(Error::BackupBeforeAuthentication)
    ));
    // Nothing written where it would have restored.
    assert!(!into.exists() || std::fs::read_dir(&into).unwrap().next().is_none());
    let _ = crate::restore_unauthenticated(&backup, &into, crate::RestorePoint::Latest).unwrap();
    assert!(matches!(
        Database::open(&into),
        Err(Error::BackupBeforeAuthentication)
    ));
    let _ = crate::reauthenticate(&into, crate::Keys::default()).unwrap();
    let db = Database::open(&into).unwrap();
    assert!(db.auth().verify_password(ANN, PLANTED).is_ok());
}

#[test]
fn test_a_restored_database_without_what_its_restore_read_stays_closed() {
    let d = dir("restored-file");
    let (_, _, backup) = backed_up(&d.0);
    let into = d.0.join("restored");
    let _ = crate::restore(&backup, &into, crate::RestorePoint::Latest).unwrap();
    std::fs::remove_file(into.join("auth").join("restored")).unwrap();
    assert!(matches!(
        Database::open(&into),
        Err(Error::WrittenByOlderVersion { what }) if what.contains("state record (missing")
    ));
}

#[test]
fn test_a_restored_database_checks_once_and_then_opens_as_any_other() {
    let d = dir("restored-twice");
    let (_, _, backup) = backed_up(&d.0);
    let into = d.0.join("restored");
    let _ = crate::restore(&backup, &into, crate::RestorePoint::Latest).unwrap();
    drop(Database::open(&into).unwrap());
    assert!(!into.join("auth").join("restored").exists());
    assert!(into.join("auth").join("state").exists());
    let db = Database::open(&into).unwrap();
    assert!(matches!(
        db.auth().verify_password(ANN, PLANTED),
        Ok(crate::PasswordCheck::Verified(_))
    ));
}

/// What whoever holds `root` derives for the database at `dir`: its state
/// record's key, and the default realm's keys. An older root key opens no
/// key ring written after it, so its holder derives its own generation's.
fn keys_of(
    dir: &Path,
    root: [u8; 32],
) -> (crypt_io::Zeroizing<[u8; 32]>, crate::core::keys::RealmKeys) {
    use crate::core::keys::{Root, RootKey, read_id, read_ring};
    let auth = dir.join("auth");
    let key = RootKey::from_bytes(root);
    let ring = read_ring(&auth, &key).ok().flatten();
    let root = Root {
        key,
        ring,
        id: read_id(&auth).unwrap(),
    };
    let state = root.state_keys(&root.id).current;
    (state, crate::db::realm_keys(&root, DEFAULT_REALM.id))
}

/// A state record written under `key` (the catalog digest is made up: a
/// record under a key that counts says so).
fn forge_record(dir: &Path, key: crypt_io::Zeroizing<[u8; 32]>) {
    let auth = dir.join("auth");
    std::fs::remove_file(auth.join("state")).unwrap();
    crate::core::state::StateRecord::new(&auth, key)
        .catalog_written([1; 32])
        .unwrap();
}

/// Ann's identifier row removed, and a state row written under `realm`'s
/// keys for the store as it then is.
fn forge_store(dir: &Path, ann: AccountId, realm: &crate::core::keys::RealmKeys) {
    let identifier = store_key(b'i', &digest_of(dir, ann));
    edit(&accounts(dir), |lsm| {
        lsm.delete(&identifier).unwrap();
        let row = crate::auth::forged_state_row(lsm, realm, DEFAULT_REALM.id);
        lsm.put(b"\0meta/state", &row).unwrap();
    });
}

/// The three records forged with `old` after a re-key from it to `new`:
/// each refused, where the same forgery under the new key is not, so only
/// the key tells them apart.
fn forging_refused(name: &str, from: crate::Keys, old: impl Fn(&Path) -> [u8; 32], new: [u8; 32]) {
    let d = dir(name);
    let ann = {
        let db = Database::builder(&d.0).keys(from.clone()).open().unwrap();
        db.auth().sign_up(ANN, PASSWORD).unwrap()
    };
    let old = old(&d.0);
    let to = crate::Keys::secret(&mut new.clone());
    let backup = d.0.with_extension("backup");
    let _backup = Dir(backup.clone());
    {
        let db = Database::builder(&d.0).keys(from).open().unwrap();
        db.rekey(to.clone()).unwrap();
        assert!(!db.key_status().unwrap().finishing());
        let _ = db.backup(&backup).unwrap();
    }
    let open = |at: &Path| Database::builder(at).keys(to.clone()).open();
    let mut cases = Vec::new();
    let mut case = |n: &str| {
        let at = d.0.with_extension(n);
        copy_dir(&d.0, &at);
        cases.push(Dir(at.clone()));
        at
    };
    let (old_state, old_realm) = keys_of(&d.0, old);
    let (new_state, new_realm) = keys_of(&d.0, new);

    // The state record.
    let at = case("record-old");
    forge_record(&at, old_state.clone());
    assert!(matches!(
        open(&at),
        Err(Error::WrittenByOlderVersion { what }) if what.contains("state record")
    ));
    let at = case("record-new");
    forge_record(&at, new_state.clone());
    assert!(matches!(
        open(&at),
        Err(Error::WrittenByOlderVersion { what }) if what.contains("catalog")
    ));

    // The account store's state row.
    let at = case("store-old");
    forge_store(&at, ann, &old_realm);
    assert!(matches!(
        open(&at),
        Err(Error::WrittenByOlderVersion { what }) if what == "the account store"
    ));
    let at = case("store-new");
    forge_store(&at, ann, &new_realm);
    let db = open(&at).unwrap();
    assert!(!matches!(
        db.auth().verify_password(ANN, PASSWORD),
        Ok(crate::PasswordCheck::Verified(_))
    ));
    drop(db);

    // The backup's record: a key file's copy changed, and the record made
    // to name it.
    let copy = backup.join("base").join("auth").join("account-keys");
    let mut bytes = std::fs::read(&copy).unwrap();
    let last = bytes.len() - 1;
    bytes[last] ^= 1;
    std::fs::write(&copy, &bytes).unwrap();
    let (mut record, _) = crate::backup_record::Record::read(&backup)
        .unwrap()
        .unwrap();
    for item in &mut record.items {
        if item.1 == "auth/account-keys" {
            item.2 = crate::backup_record::file_digest(&bytes);
        }
    }
    record
        .write(&backup, &crate::backup_record::backup_key(&old_state))
        .unwrap();
    let into = d.0.with_extension("restored");
    let _into = Dir(into.clone());
    let _ = crate::restore(&backup, &into, crate::RestorePoint::Latest).unwrap();
    let opened = open(&into);
    assert!(
        opened.as_ref().is_err_and(Error::is_corrupt),
        "{:?}",
        opened.map(|_| ())
    );
}

#[test]
fn test_records_forged_with_the_old_key_file_after_a_rekey_are_refused() {
    forging_refused(
        "forge-dir",
        crate::Keys::in_directory(),
        |d| {
            *crate::core::keys::load_file(&d.join("auth").join(crate::core::keys::KEY_FILE))
                .unwrap()
                .secret()
        },
        [7; 32],
    );
}

#[test]
fn test_records_forged_with_the_old_secret_after_a_rekey_are_refused() {
    forging_refused(
        "forge-secret",
        crate::Keys::secret(&mut [5; 32]),
        |_| [5; 32],
        [9; 32],
    );
}

#[test]
fn test_records_forged_with_a_key_two_generations_back_are_refused_during_a_rekey() {
    let d = dir("forge-cut");
    let (a, b, c) = ([3u8; 32], [4u8; 32], [6u8; 32]);
    let ann = {
        let db = Database::builder(&d.0)
            .keys(crate::Keys::secret(&mut a.clone()))
            .open()
            .unwrap();
        let ann = db.auth().sign_up(ANN, PASSWORD).unwrap();
        db.rekey(crate::Keys::secret(&mut b.clone())).unwrap();
        // The next re-key stops right after its switch: the key ring holds
        // the previous generation's keys (b's) and nothing older.
        db.rekey_switch_only(&crate::Keys::secret(&mut c.clone()))
            .unwrap();
        image_of(&d.0, &d.0.with_extension("cut"));
        ann
    };
    let cut = d.0.with_extension("cut");
    let _cleanup = Dir(cut.clone());
    let to = crate::Keys::secret(&mut c.clone());
    let case = |n: &str| {
        let at = d.0.with_extension(n);
        copy_dir(&cut, &at);
        Dir(at)
    };
    let (old_state, old_realm) = keys_of(&cut, a);
    let at = case("cut-record");
    forge_record(&at.0, old_state);
    assert!(matches!(
        Database::builder(&at.0).keys(to.clone()).open(),
        Err(Error::WrittenByOlderVersion { what }) if what.contains("state record")
    ));
    let at = case("cut-store");
    forge_store(&at.0, ann, &old_realm);
    assert!(matches!(
        Database::builder(&at.0).keys(to.clone()).open(),
        Err(Error::WrittenByOlderVersion { what }) if what == "the account store"
    ));
    // Untouched, the cut-short re-key opens and finishes under c.
    let at = case("cut-plain");
    let db = Database::builder(&at.0).keys(to).open().unwrap();
    assert!(matches!(
        db.auth().verify_password(ANN, PASSWORD),
        Ok(crate::PasswordCheck::Verified(_))
    ));
}

/// A database under secret `a` with a published page and then Ann,
/// re-keyed to `b` with a stop right after the switch: the log's last
/// record, Ann's commit, below every mark, is under the keys the re-key
/// retires once it finishes.
fn stopped_after_the_switch(at: &Path, a: [u8; 32], b: [u8; 32]) -> crate::EntityId {
    let db = Database::builder(at)
        .keys(crate::Keys::secret(&mut a.clone()))
        .open()
        .unwrap();
    let rid = db
        .content()
        .create(crate::Entity::new("page").field("body", "text").path("/a"))
        .unwrap();
    let _ = db.content().publish(rid).unwrap();
    let _ = db.auth().sign_up(ANN, PASSWORD).unwrap();
    db.rekey_switch_only(&crate::Keys::secret(&mut b.clone()))
        .unwrap();
    rid
}

fn opened_with_ann(at: &Path, key: [u8; 32], rid: crate::EntityId, what: &str) -> Database {
    let db = Database::builder(at)
        .keys(crate::Keys::secret(&mut key.clone()))
        .open()
        .unwrap_or_else(|e| panic!("{what}: {e:?}"));
    assert!(verified(&db, ANN), "{what}");
    assert!(db.content().get(rid).unwrap().is_some(), "{what}");
    db
}

/// A re-key stopped right after its switch finishes at the next open and
/// checkpoint; every open after that opens, with what was written before
/// the re-key.
#[test]
fn test_a_rekey_stopped_after_its_switch_opens_after_it_has_finished() {
    let d = dir("cut-finished");
    let (a, b) = ([19u8; 32], [20u8; 32]);
    let rid = stopped_after_the_switch(&d.0, a, b);
    for round in 0..3 {
        let db = opened_with_ann(&d.0, b, rid, &format!("open {round}"));
        db.checkpoint_now().unwrap();
        assert!(!db.key_status().unwrap().finishing(), "round {round}");
    }
}

/// Such a database backs up, and each pass restores and opens, to the
/// latest commit and to the first pass's; sealed, it opens sealed and
/// unseals.
#[test]
fn test_a_finished_rekey_stopped_after_its_switch_backs_up_restores_and_unseals() {
    let d = dir("cut-backup");
    let (a, b) = ([27u8; 32], [28u8; 32]);
    let rid = stopped_after_the_switch(&d.0, a, b);
    let backup = Dir(d.0.with_extension("backup"));
    let first = {
        let db = opened_with_ann(&d.0, b, rid, "first open");
        db.checkpoint_now().unwrap();
        assert!(!db.key_status().unwrap().finishing());
        let _ = db.backup(&backup.0).unwrap();
        db.position()
    };
    {
        let db = opened_with_ann(&d.0, b, rid, "second open");
        let _ = db.auth().sign_up(BOB, PASSWORD).unwrap();
        let _ = db.backup(&backup.0).unwrap();
    }
    for (n, point) in [
        crate::RestorePoint::Latest,
        crate::RestorePoint::Position(first),
    ]
    .into_iter()
    .enumerate()
    {
        let into = Dir(d.0.with_extension(format!("restored-{n}")));
        let _ = crate::restore(&backup.0, &into.0, point).unwrap();
        for round in 0..2 {
            let db = opened_with_ann(&into.0, b, rid, &format!("restore {n}, open {round}"));
            assert_eq!(verified(&db, BOB), n == 0, "restore {n}");
            db.checkpoint_now().unwrap();
        }
    }
    opened_with_ann(&d.0, b, rid, "before the seal")
        .seal()
        .unwrap();
    {
        let db = Database::builder(&d.0)
            .keys(crate::Keys::secret(&mut b.clone()))
            .open()
            .unwrap();
        db.unseal().unwrap();
        assert!(verified(&db, ANN));
    }
    drop(opened_with_ann(&d.0, b, rid, "after the unseal"));
}

/// A replica re-keyed first follows such a primary through its stop, the
/// re-key's end, and restarts of both, and a replica restored from it
/// after follows too. A replica retires the previous keys only after it
/// applied a commit under the new ones, so its own log never ends under
/// the keys it retired.
#[test]
fn test_replicas_follow_a_primary_whose_rekey_stopped_after_its_switch() {
    let d = dir("cut-replica");
    let (a, b) = ([29u8; 32], [30u8; 32]);
    let key = |k: [u8; 32]| crate::Keys::secret(&mut k.clone());
    let ship = |primary: &Database, replica: &crate::Replica| {
        let mut shipment = Vec::new();
        let _ = primary.ship(replica.position(), &mut shipment).unwrap();
        replica.receive(&mut shipment.as_slice())
    };
    let backup = Dir(d.0.with_extension("backup"));
    let at = Dir(d.0.with_extension("replica"));
    let rid = {
        let db = Database::builder(&d.0).keys(key(a)).open().unwrap();
        let _ = db.auth().sign_up(BOB, PASSWORD).unwrap();
        let _ = db.backup(&backup.0).unwrap();
        let _ = crate::restore(&backup.0, &at.0, crate::RestorePoint::Latest).unwrap();
        let replica = Database::builder(&at.0)
            .keys(key(a))
            .open_replica()
            .unwrap();
        let _ = ship(&db, &replica).unwrap();
        replica.rekey(key(b)).unwrap();
        // As `stopped_after_the_switch`, with the replica shipped every
        // commit before the stop.
        let rid = db
            .content()
            .create(crate::Entity::new("page").field("body", "text").path("/a"))
            .unwrap();
        let _ = db.content().publish(rid).unwrap();
        let _ = db.auth().sign_up(ANN, PASSWORD).unwrap();
        assert_eq!(ship(&db, &replica).unwrap(), db.position());
        db.rekey_switch_only(&key(b)).unwrap();
        rid
    };
    for round in 0..3 {
        let db = opened_with_ann(&d.0, b, rid, &format!("primary {round}"));
        let replica = Database::builder(&at.0)
            .keys(key(b))
            .checkpoint_every(1)
            .open_replica()
            .unwrap_or_else(|e| panic!("replica {round}: {e:?}"));
        let _ = ship(&db, &replica).unwrap();
        let _ = db
            .auth()
            .sign_up(&format!("r{round}@example.com"), PASSWORD)
            .unwrap();
        let _ = db
            .content()
            .create(crate::Entity::new("page").path(format!("/r{round}")))
            .unwrap();
        let _ = ship(&db, &replica).unwrap();
        db.checkpoint_now().unwrap();
        assert!(!db.key_status().unwrap().finishing());
        assert_eq!(ship(&db, &replica).unwrap(), db.position());
        assert!(replica.content().draft(rid).unwrap().is_some());
        // Retired at its first restart after a commit under the new keys
        // in each collection; restarted twice more after that.
        // Retired in the first round (a checkpoint after every commit),
        // then restarted and still following.
        assert!(!replica.key_status().unwrap().finishing(), "round {round}");
    }
    // A replica restored from the primary after the re-key finished.
    let later = Dir(d.0.with_extension("backup-later"));
    let fresh = Dir(d.0.with_extension("replica-later"));
    let db = opened_with_ann(&d.0, b, rid, "primary for the later backup");
    let _ = db.backup(&later.0).unwrap();
    let _ = crate::restore(&later.0, &fresh.0, crate::RestorePoint::Latest).unwrap();
    let replica = Database::builder(&fresh.0)
        .keys(key(b))
        .open_replica()
        .unwrap();
    let _ = db.auth().sign_up(CAROL, PASSWORD).unwrap();
    assert_eq!(ship(&db, &replica).unwrap(), db.position());
}

#[test]
fn test_a_plaintext_section_in_the_log_tail_keeps_an_unmarked_empty_store_closed() {
    let d = dir("plain-tail");
    let last = {
        let db = Database::open(&d.0).unwrap();
        db.checkpoint_now().unwrap();
        db.position().get()
    };
    let store = d.0.join("content").join("store");
    // The mark removed from a store that holds nothing, and a content
    // section in plaintext added to the log after it.
    edit(&store, |lsm| {
        lsm.delete(META_SEALED).unwrap();
    });
    let mut record = RecordWriter::new(
        last + 1,
        Kind::Commit,
        Class::Durable,
        &[EngineId::CONTENT],
        0,
        Vec::new(),
    )
    .unwrap();
    let _ = record
        .begin_section(
            EngineId::CONTENT,
            0,
            2,
            crate::core::catalog::DEFAULT_SPACE.id,
        )
        .unwrap();
    record.end_section().unwrap();
    let bytes = record.finish().unwrap();
    {
        let log = crate::core::log::CommitLog::open(&d.0.join("core").join("log")).unwrap();
        log.append(&bytes).unwrap();
        log.sync().unwrap();
    }
    refused(&d.0, |_| {
        "opened with a plaintext section in its log".to_owned()
    });
    // Accepting the files as they are does not take it either, and the
    // store's mark is not written by the refused open.
    let before = files_of(&d.0);
    let accepted = crate::reauthenticate(&d.0, crate::Keys::default());
    assert!(
        accepted.as_ref().is_err_and(Error::is_corrupt),
        "{accepted:?}"
    );
    same_files(&before, &files_of(&d.0), "a refused reauthenticate");
    assert!(get(&store, META_SEALED).is_none());
    refused(&d.0, |_| {
        "opened with a plaintext section in its log".to_owned()
    });
}

/// A long random run of account changes, erasures, re-keys, compactions,
/// restores and stops. Debug builds count the account store's set hash
/// again from every row at each checkpoint, so the checkpoint after every
/// step compares the running hash with a full recount; every open, and the
/// backup's dump, checks it against the state row as well.
/// `NEX_RANDOM_STEPS` and `NEX_RANDOM_SEED` change the run.
#[test]
fn test_the_running_set_hash_matches_a_recount_through_a_random_run() {
    let steps: usize = std::env::var("NEX_RANDOM_STEPS")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(120);
    let mut seed: u64 = std::env::var("NEX_RANDOM_SEED")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(0x9e37_79b9_7f4a_7c15);
    println!("random run: {steps} steps, seed {seed}");
    let mut next = move |n: u64| {
        seed ^= seed << 13;
        seed ^= seed >> 7;
        seed ^= seed << 17;
        seed % n
    };
    let root = dir("random");
    let _ = std::fs::create_dir_all(&root.0);
    let mut secret = [11u8; 32];
    let keys = |s: [u8; 32]| crate::Keys::secret(&mut s.clone());
    let mut at = root.0.join("db-0");
    let mut db = Database::builder(&at).keys(keys(secret)).open().unwrap();
    let hash = db.auth().hash_password(PASSWORD).unwrap();
    let other = db.auth().hash_password(PLANTED).unwrap();
    let mut live: Vec<(AccountId, String)> = Vec::new();
    let mut made = 0usize;
    let mut dirs = 0usize;
    let mut fresh = |name: &str| {
        dirs += 1;
        root.0.join(format!("{name}-{dirs}"))
    };
    for step in 0..steps {
        let pick = next(100);
        let what = match pick {
            0..=29 => {
                made += 1;
                let id = format!("user{made}@example.com");
                let account = db.auth().create_account(&id, &hash).unwrap();
                live.push((account, id));
                "create"
            }
            30..=44 if !live.is_empty() => {
                let (account, _) = &live[next(live.len() as u64) as usize];
                db.auth().set_password(*account, &other).unwrap();
                "password"
            }
            45..=54 if !live.is_empty() => {
                let (account, _) = live.remove(next(live.len() as u64) as usize);
                db.auth().erase_account(account).unwrap();
                "erase"
            }
            55..=62 if !live.is_empty() => {
                let i = next(live.len() as u64) as usize;
                let extra = format!("extra{step}@example.com");
                db.auth().add_identifier(live[i].0, &extra).unwrap();
                if next(2) == 0 {
                    assert!(db.auth().remove_identifier(live[i].0, &extra).unwrap());
                }
                "identifier"
            }
            63..=72 if !live.is_empty() => {
                let (account, _) = &live[next(live.len() as u64) as usize];
                let _ = db
                    .auth()
                    .issue_session(*account, crate::SessionSpec::web())
                    .unwrap();
                if next(3) == 0 {
                    let _ = db.auth().revoke_all(*account).unwrap();
                }
                "session"
            }
            73..=78 => {
                db.compact().unwrap();
                "compact"
            }
            79..=84 => {
                secret[0] = secret[0].wrapping_add(1);
                db.rekey(keys(secret)).unwrap();
                "rekey"
            }
            85..=90 => {
                let backup = fresh("backup");
                let _ = db.backup(&backup).unwrap();
                drop(db);
                at = fresh("restored");
                let _ = crate::restore(&backup, &at, crate::RestorePoint::Latest).unwrap();
                db = Database::builder(&at).keys(keys(secret)).open().unwrap();
                "restore"
            }
            91..=95 => {
                // Stopped: the files as they are at this moment, open.
                let image = fresh("stopped");
                image_of(&at, &image);
                drop(db);
                at = image;
                db = Database::builder(&at).keys(keys(secret)).open().unwrap();
                "stop"
            }
            _ => {
                drop(db);
                db = Database::builder(&at).keys(keys(secret)).open().unwrap();
                "reopen"
            }
        };
        if let Err(err) = db.checkpoint_now() {
            panic!("step {step} ({what}): {err}");
        }
    }
    for (account, id) in &live {
        assert!(db.auth().account(*account).unwrap().is_some(), "{id}");
    }
    drop(db);
    drop(Database::builder(&at).keys(keys(secret)).open().unwrap());
}

fn locked_after(db: &Database, tries: usize) -> bool {
    (0..tries).any(|_| {
        matches!(
            db.auth().verify_password(ANN, "not the password at all"),
            Ok(crate::PasswordCheck::LockedOut { .. })
        )
    })
}

#[test]
fn test_a_restore_file_planted_beside_changed_files_is_refused() {
    use std::time::Duration;
    let d = dir("planted-restored");
    std::fs::create_dir_all(&d.0).unwrap();
    let live = d.0.join("live");
    let backup = d.0.join("backup");
    let _ann = with_ann(&live);
    let ckpt = live.join("core").join("catalog.ckpt");
    let old_catalog = {
        let db = Database::open(&live).unwrap();
        db.checkpoint_now().unwrap();
        let _ = db.backup(&backup).unwrap();
        let old = std::fs::read(&ckpt).unwrap();
        db.set_realm_policy(
            "users",
            crate::RealmPolicy::new().lockout(
                2,
                Duration::from_secs(600),
                Duration::from_secs(3600),
            ),
        )
        .unwrap();
        db.checkpoint_now().unwrap();
        old
    };
    {
        let db = Database::open(&live).unwrap();
        assert!(locked_after(&db, 4));
    }
    // The catalog checkpoint from before the policy put back, the state
    // record removed, and what a restore of this database's own backup
    // would have written planted: with no digests, and with the record's.
    std::fs::write(&ckpt, &old_catalog).unwrap();
    std::fs::remove_file(live.join("auth").join("state")).unwrap();
    let auth_bytes = std::fs::read(backup.join("AUTH")).unwrap();
    let record = crate::backup_record::Record::decode(&auth_bytes).unwrap();
    let named: Vec<(String, [u8; 32])> = record
        .items
        .iter()
        .map(|(_, rel, digest)| (rel.clone(), *digest))
        .collect();
    for items in [Vec::new(), named] {
        let forged = crate::backup_record::Restored {
            record: auth_bytes.clone(),
            pending: Vec::new(),
            manifest: record.manifest,
            items,
            end: record.end,
            chain: record.chain,
        };
        std::fs::write(live.join("auth").join("restored"), forged.encode().unwrap()).unwrap();
        for _ in 0..2 {
            match Database::open(&live) {
                Err(err) => assert!(err.is_corrupt(), "{err}"),
                Ok(db) => panic!(
                    "opened with the older catalog; locked after 4: {}",
                    locked_after(&db, 4)
                ),
            }
        }
        assert!(!live.join("auth").join("state").exists());
    }
}

#[test]
fn test_a_catalog_checkpoint_left_as_next_by_a_stop_is_recorded_at_the_next_open() {
    use std::time::Duration;
    let d = dir("catalog-next");
    let live = d.0.clone();
    let _ann = with_ann(&live);
    let auth = live.join("auth");
    let ckpt = live.join("core").join("catalog.ckpt");
    let before = std::fs::read(auth.join("state")).unwrap();
    {
        let db = Database::open(&live).unwrap();
        db.set_realm_policy(
            "users",
            crate::RealmPolicy::new().lockout(
                2,
                Duration::from_secs(600),
                Duration::from_secs(3600),
            ),
        )
        .unwrap();
    }
    let written = crate::core::state::catalog_digest(&std::fs::read(&ckpt).unwrap());
    let keys = {
        let root = crate::core::keys::root_key(&crate::Keys::default(), &auth, false).unwrap();
        root.state_keys(&root.id)
    };
    // As a stop between writing the checkpoint and recording it leaves the
    // record: the older checkpoint current, the written one next.
    std::fs::write(auth.join("state"), &before).unwrap();
    crate::core::state::StateRecord::open(&auth, &keys)
        .unwrap()
        .unwrap()
        .catalog_next(written)
        .unwrap();
    drop(Database::open(&live).unwrap());
    let record = crate::core::state::StateRecord::open(&auth, &keys)
        .unwrap()
        .unwrap();
    assert!(!record.is_catalog_next(written));
    assert!(record.allows_catalog(Some(written)));
    // The next catalog change stopped before its checkpoint was written:
    // the file still holds the one now recorded.
    record.catalog_next([9; 32]).unwrap();
    drop(record);
    let db = Database::open(&live).unwrap();
    assert!(locked_after(&db, 4));
}

/// The set hash under `realm`'s row key of every row of the default
/// realm's account store.
fn set_hash_under(dir: &Path, realm: &crate::core::keys::RealmKeys) -> [u8; 32] {
    let mut hash = [0u8; 32];
    let lsm = lsm_db::Lsm::open(accounts(dir)).unwrap();
    let rows: Vec<_> = lsm.scan(..).unwrap().collect();
    drop(lsm);
    for (row, value) in rows {
        if !row.starts_with(b"\0meta/") {
            let part = crate::auth::forged_row_digest(realm, DEFAULT_REALM.id, &row, &value);
            hash.iter_mut().zip(part).for_each(|(h, p)| *h ^= p);
        }
    }
    hash
}

/// Ann's identifier row removed, and rows of junk planted whose digests
/// under `realm`'s row key make up for it: the set hash under that key is
/// as it was. Found by elimination over GF(2): a set hash is an XOR, so
/// whoever knows the row key can do this.
fn plant_keeping_the_set_hash(dir: &Path, ann: AccountId, realm: &crate::core::keys::RealmKeys) {
    let identifier = store_key(b'i', &digest_of(dir, ann));
    let value = get(&accounts(dir), &identifier).unwrap();
    let digest = |row: &[u8], value: &[u8]| {
        crate::auth::forged_row_digest(realm, DEFAULT_REALM.id, row, value)
    };
    let target = digest(&identifier, &value);
    let junk: Vec<(Vec<u8>, Vec<u8>)> = (0u32..320)
        .map(|i| (store_key(b'z', &i.to_be_bytes()), i.to_le_bytes().repeat(3)))
        .collect();
    // Each basis entry: a vector, and the junk rows that make it.
    let mut basis: Vec<([u8; 32], Vec<bool>)> = Vec::new();
    let reduce = |basis: &[([u8; 32], Vec<bool>)], mut v: [u8; 32], mut made: Vec<bool>| {
        for (b, m) in basis {
            let pivot = (0..256).find(|&i| (b[i / 8] >> (i % 8)) & 1 == 1).unwrap();
            if (v[pivot / 8] >> (pivot % 8)) & 1 == 1 {
                v.iter_mut().zip(b).for_each(|(x, y)| *x ^= y);
                made.iter_mut().zip(m).for_each(|(x, y)| *x ^= y);
            }
        }
        (v, made)
    };
    for (i, (row, value)) in junk.iter().enumerate() {
        let mut made = vec![false; junk.len()];
        made[i] = true;
        let (v, made) = reduce(&basis, digest(row, value), made);
        if v != [0; 32] {
            basis.push((v, made));
        }
    }
    let (rest, made) = reduce(&basis, target, vec![false; junk.len()]);
    assert_eq!(rest, [0; 32], "the junk rows span the target");
    edit(&accounts(dir), |lsm| {
        lsm.delete(&identifier).unwrap();
        for ((row, value), planted) in junk.iter().zip(&made) {
            if *planted {
                lsm.put(row, value).unwrap();
            }
        }
    });
}

#[test]
fn test_rows_chosen_to_keep_the_old_keys_set_hash_are_refused_after_a_rekey() {
    let (a, b) = ([5u8; 32], [9u8; 32]);
    let d = dir("xor-old-key");
    let ann = {
        let db = Database::builder(&d.0)
            .keys(crate::Keys::secret(&mut a.clone()))
            .open()
            .unwrap();
        db.auth().sign_up(ANN, PASSWORD).unwrap()
    };
    {
        let db = Database::builder(&d.0)
            .keys(crate::Keys::secret(&mut a.clone()))
            .open()
            .unwrap();
        db.rekey(crate::Keys::secret(&mut b.clone())).unwrap();
        assert!(!db.key_status().unwrap().finishing());
        db.checkpoint_now().unwrap();
    }
    let open = |at: &Path| {
        Database::builder(at)
            .keys(crate::Keys::secret(&mut b.clone()))
            .open()
    };
    // With the old key: the set hash under its row key kept, and refused.
    let old = d.0.with_extension("old");
    let _old = Dir(old.clone());
    copy_dir(&d.0, &old);
    let (_, old_realm) = keys_of(&old, a);
    let before = set_hash_under(&old, &old_realm);
    plant_keeping_the_set_hash(&old, ann, &old_realm);
    assert_eq!(set_hash_under(&old, &old_realm), before);
    assert!(
        matches!(
            open(&old),
            Err(Error::WrittenByOlderVersion {
                what: "the account store"
            })
        ),
        "rows chosen with the old key were taken"
    );
    // The same with the current key gets past the store's state check:
    // only the key tells the two apart.
    let new = d.0.with_extension("new");
    let _new = Dir(new.clone());
    copy_dir(&d.0, &new);
    let (_, new_realm) = keys_of(&new, b);
    plant_keeping_the_set_hash(&new, ann, &new_realm);
    assert!(!matches!(
        open(&new),
        Err(Error::WrittenByOlderVersion {
            what: "the account store"
        })
    ));
}

#[test]
fn test_a_restore_changes_no_file_of_the_backup_it_reads() {
    let d = dir("restore-reads-only");
    let (_, _, backup) = backed_up(&d.0);
    let before = files_of(&backup);
    let into = d.0.join("restored");
    let _ = crate::restore(&backup, &into, crate::RestorePoint::Latest).unwrap();
    same_files(&before, &files_of(&backup), "a restore");
    // A refused restore neither.
    let _ = std::fs::remove_file(backup.join("AUTH"));
    let before = files_of(&backup);
    assert!(matches!(
        crate::restore(&backup, d.0.join("refused"), crate::RestorePoint::Latest),
        Err(Error::BackupBeforeAuthentication)
    ));
    same_files(&before, &files_of(&backup), "a refused restore");
    let _ = crate::restore_unauthenticated(&backup, d.0.join("plain"), crate::RestorePoint::Latest)
        .unwrap();
    same_files(&before, &files_of(&backup), "restore_unauthenticated");
}

// A key ring put back after a re-key (0.9.57). After the switch a previous
// key opens only values already at rest, never anything that adds or
// changes state; once the re-key finished, a ring that still holds the
// previous keys keeps the database closed.

const BOB: &str = "bob@example.com";
const CAROL: &str = "carol@example.com";

/// A database under secret `a` with Ann, Bob locked out, and a published
/// page reading "ok words", re-keyed to `b` with a stop right after the
/// switch: the re-key has not finished.
struct Mid {
    d: Dir,
    a: [u8; 32],
    b: [u8; 32],
    ann: AccountId,
    rid: crate::EntityId,
    /// The last commit: the switch position.
    last: u64,
}

impl Mid {
    fn new(name: &str, a: [u8; 32], b: [u8; 32]) -> Mid {
        let d = dir(name);
        let db = Database::builder(&d.0)
            .keys(crate::Keys::secret(&mut a.clone()))
            .checkpoint_every(1 << 40)
            .open()
            .unwrap();
        let ann = db.auth().sign_up(ANN, PASSWORD).unwrap();
        let _ = db.auth().sign_up(BOB, PASSWORD).unwrap();
        lock_out(&db, BOB);
        let rid = db
            .content()
            .create(
                crate::Entity::new("page")
                    .field("body", "ok words")
                    .path("/a"),
            )
            .unwrap();
        let _ = db.content().publish(rid).unwrap();
        db.rekey_switch_only(&crate::Keys::secret(&mut b.clone()))
            .unwrap();
        let last = db.position().get();
        // Closing checkpoints without cutting the log: the re-key stays
        // unfinished.
        drop(db);
        Mid {
            d,
            a,
            b,
            ann,
            rid,
            last,
        }
    }

    fn to(&self) -> crate::Keys {
        crate::Keys::secret(&mut self.b.clone())
    }

    /// A copy of the files as they are, under `name`.
    fn copy(&self, name: &str) -> Dir {
        let at = Dir(self.d.0.with_extension(name));
        copy_dir(&self.d.0, &at.0);
        at
    }

    /// A copy opened under `b` with Carol signed up and a checkpoint: the
    /// re-key finished.
    fn finished(&self, name: &str) -> Dir {
        let at = self.copy(name);
        let db = Database::builder(&at.0).keys(self.to()).open().unwrap();
        let _ = db.auth().sign_up(CAROL, PASSWORD).unwrap();
        db.checkpoint_now().unwrap();
        assert!(!db.key_status().unwrap().finishing());
        drop(db);
        at
    }

    fn open(&self, at: &Path) -> crate::Result<Database> {
        Database::builder(at).keys(self.to()).open()
    }

    /// The default space's keys under `root`, without a ring: what the
    /// holder of an older root key derives.
    fn old_space(&self) -> crate::content::seal::SpaceKeys {
        use crate::core::{
            catalog::DEFAULT_SPACE,
            content_keys::ContentRoot,
            keys::{Root, RootKey, read_id},
        };
        let root = Root {
            key: RootKey::from_bytes(self.a),
            ring: None,
            id: read_id(&self.d.0.join("auth")).unwrap(),
        };
        crate::content::seal::space_keys(&ContentRoot::of(&root), DEFAULT_SPACE.id)
    }

    /// The default space's current keys, from the ring under `b` in `at`.
    fn new_space(&self, at: &Path) -> crate::content::seal::SpaceKeys {
        use crate::core::{
            catalog::DEFAULT_SPACE,
            content_keys::ContentRoot,
            keys::{Root, RootKey, read_id, read_ring},
        };
        let auth = at.join("auth");
        let key = RootKey::from_bytes(self.b);
        let root = Root {
            ring: read_ring(&auth, &key).unwrap(),
            key,
            id: read_id(&auth).unwrap(),
        };
        crate::content::seal::space_keys(&ContentRoot::of(&root), DEFAULT_SPACE.id).retired()
    }

    /// Every sealed content value in `at` sealed again under the old space
    /// key, with "ok" changed to "no".
    fn forge_content_values(&self, at: &Path) {
        let (old, new) = (self.old_space(), self.new_space(at));
        edit(&at.join("content").join("store"), |lsm| {
            let mut changed = 0;
            for (key, value) in lsm.scan(..).unwrap() {
                if value.first() != Some(&0xE0) {
                    continue;
                }
                let mut plain = new
                    .open_value(&key, &value)
                    .or_else(|_| old.open_value(&key, &value))
                    .unwrap();
                if let Some(at) = plain.windows(8).position(|w| w == b"ok words") {
                    plain[at..at + 2].copy_from_slice(b"no");
                    changed += 1;
                }
                lsm.put(&key, old.seal_value(&key, &plain).unwrap())
                    .unwrap();
            }
            assert!(changed > 0);
        });
    }

    /// The page's body as the database in `at` reads it.
    fn body(&self, at: &Path) -> std::result::Result<Option<String>, String> {
        let db = self.open(at).map_err(|e| format!("open: {e:?}"))?;
        let entry = db
            .content()
            .get(self.rid)
            .map_err(|e| format!("get: {e:?}"))?;
        Ok(entry.and_then(|e| e.field("body").and_then(|v| v.as_text().map(str::to_owned))))
    }

    /// A commit at `seq` of one section, sealed under the old keys: Ann's
    /// identifier removed (auth), or bytes that never decode (content).
    fn forge_section(&self, at: &Path, seq: u64, engine: EngineId) {
        use crate::core::record::SEALED;
        let mut record =
            RecordWriter::new(seq, Kind::Commit, Class::Durable, &[engine], 0, Vec::new()).unwrap();
        if engine == EngineId::AUTH {
            let (_, old_realm) = keys_of(at, self.a);
            let digest = digest_of(at, self.ann);
            record
                .begin_section(EngineId::AUTH, SEALED, 2, DEFAULT_REALM.id)
                .unwrap()
                .extend_from_slice(&crate::auth::forged_identifier_removal(
                    &old_realm,
                    seq,
                    DEFAULT_REALM.id,
                    digest,
                ));
        } else {
            let space = crate::core::catalog::DEFAULT_SPACE.id;
            let mut body = Vec::new();
            self.old_space()
                .seal_section(
                    seq,
                    space,
                    2,
                    b"whatever the old key's holder chose",
                    &mut body,
                )
                .unwrap();
            record
                .begin_section(EngineId::CONTENT, SEALED, 2, space)
                .unwrap()
                .extend_from_slice(&body);
        }
        record.end_section().unwrap();
        let bytes = record.finish().unwrap();
        let log = crate::core::log::CommitLog::open(&at.join("core").join("log")).unwrap();
        log.append(&bytes).unwrap();
        log.sync().unwrap();
    }
}

fn lock_out(db: &Database, who: &str) {
    let locked = (0..200).any(|_| {
        matches!(
            db.auth().verify_password(who, "not the password"),
            Ok(crate::PasswordCheck::LockedOut { .. })
        )
    });
    assert!(locked, "no lock-out");
}

fn verified(db: &Database, who: &str) -> bool {
    matches!(
        db.auth().verify_password(who, PASSWORD),
        Ok(crate::PasswordCheck::Verified(_))
    )
}

fn old_key_section(opened: &crate::Result<Database>) -> bool {
    matches!(opened, Err(Error::Corrupt { what, .. }) if *what == crate::core::state::OLD_KEY_SECTION)
}

fn ring_refused(opened: &crate::Result<Database>) -> bool {
    matches!(opened, Err(Error::WrittenByOlderVersion { what }) if what.starts_with("the key ring"))
}

/// While a re-key finishes, the key ring holds the previous keys, and the
/// old root key's holder who can write the files tries each place that
/// takes them: only content values at rest are still read (a documented
/// limit until the content store is authenticated); everything that adds
/// or changes state is refused.
#[test]
fn test_while_a_rekey_finishes_a_previous_key_changes_no_state() {
    let mid = Mid::new("unfinished", [21; 32], [22; 32]);
    let (old_state, old_realm) = keys_of(&mid.d.0, mid.a);
    let (_, new_realm) = keys_of(&mid.d.0, mid.b);
    let catalog = crate::core::state::catalog_digest(
        &std::fs::read(mid.d.0.join("core").join("catalog.ckpt")).unwrap(),
    );

    // The state record under the old state base, every floor dropped.
    let at = mid.copy("record");
    std::fs::remove_file(at.0.join("auth").join("state")).unwrap();
    crate::core::state::StateRecord::new(&at.0.join("auth"), old_state)
        .catalog_written(catalog)
        .unwrap();
    assert!(matches!(
        mid.open(&at.0),
        Err(Error::WrittenByOlderVersion { what }) if what.contains("state record")
    ));

    // An account row removed, the state row under the old realm keys.
    let at = mid.copy("store");
    forge_store(&at.0, mid.ann, &old_realm);
    assert!(matches!(
        mid.open(&at.0),
        Err(Error::WrittenByOlderVersion { what }) if what == "the account store"
    ));

    // The session checkpoint without Bob's lock-out, under the old file
    // key.
    let at = mid.copy("sessions");
    crate::auth::forged_sessions_without_lockouts(
        &at.0.join("auth").join("sessions.ckpt"),
        &new_realm,
        &old_realm,
    );
    assert!(mid.open(&at.0).is_err());

    // A log section under the old keys above the switch: auth and content.
    for engine in [EngineId::AUTH, EngineId::CONTENT] {
        let at = mid.copy(&format!("section-{}", engine.0));
        mid.forge_section(&at.0, mid.last + 1, engine);
        let opened = mid.open(&at.0);
        assert!(old_key_section(&opened), "{:?}", opened.map(|_| ()));
    }

    // Content values at rest under the old key: still read until the
    // content pass seals them again (the documented limit).
    let at = mid.copy("values");
    mid.forge_content_values(&at.0);
    assert_eq!(mid.body(&at.0), Ok(Some("no words".to_owned())));

    // Untouched, it opens: Ann signs in, Bob is still locked out.
    let at = mid.copy("plain");
    let db = mid.open(&at.0).unwrap();
    assert!(verified(&db, ANN));
    assert!(matches!(
        db.auth().verify_password(BOB, PASSWORD),
        Ok(crate::PasswordCheck::LockedOut { .. })
    ));
    drop(db);
    assert_eq!(mid.body(&at.0), Ok(Some("ok words".to_owned())));
}

/// Once the re-key finished, the ring from before put back keeps the
/// database closed, alone and with each forgery that needs it, and with the
/// older session checkpoint, state record, account store or data key file
/// one at a time. Put back together with the state record and every
/// account store from that time, it opens (the documented limit), with the
/// account changes made since only as far as the log still holds them.
#[test]
fn test_a_ring_put_back_after_a_rekey_finished_keeps_the_database_closed() {
    let mid = Mid::new("finished", [23; 32], [24; 32]);
    let fin = mid.finished("fin");
    let ring = std::fs::read(mid.d.0.join("auth").join("keyring")).unwrap();
    assert_ne!(
        std::fs::read(fin.0.join("auth").join("keyring")).unwrap(),
        ring
    );
    let case = |name: &str, from_mid: &[&str]| {
        let at = Dir(fin.0.with_extension(name));
        copy_dir(&fin.0, &at.0);
        std::fs::write(at.0.join("auth").join("keyring"), &ring).unwrap();
        for part in from_mid {
            let (from, to) = (mid.d.0.join(part), at.0.join(part));
            if from.is_dir() {
                std::fs::remove_dir_all(&to).unwrap();
                copy_dir(&from, &to);
            } else {
                let _ = std::fs::copy(&from, &to).unwrap();
            }
        }
        at
    };
    let (old_state, old_realm) = keys_of(&mid.d.0, mid.a);
    let (_, new_realm) = keys_of(&fin.0, mid.b);

    let at = case("alone", &[]);
    assert!(ring_refused(&mid.open(&at.0)));
    for parts in [
        &["auth/sessions.ckpt"][..],
        &["auth/state"],
        &["auth/accounts"],
        &["auth/account-keys"],
    ] {
        let at = case(&parts[0].replace('/', "-"), parts);
        let opened = mid.open(&at.0);
        assert!(opened.is_err(), "{parts:?}: opened");
    }

    // Each forgery of the unfinished window, with the ring put back.
    let at = case("record", &[]);
    forge_record(&at.0, old_state);
    assert!(mid.open(&at.0).is_err());
    let at = case("store", &[]);
    forge_store(&at.0, mid.ann, &old_realm);
    assert!(mid.open(&at.0).is_err());
    let at = case("sessions", &[]);
    crate::auth::forged_sessions_without_lockouts(
        &at.0.join("auth").join("sessions.ckpt"),
        &new_realm,
        &old_realm,
    );
    assert!(mid.open(&at.0).is_err());
    let last = {
        let db = mid.open(&fin.0).unwrap();
        db.checkpoint_now().unwrap();
        db.position().get()
    };
    for engine in [EngineId::AUTH, EngineId::CONTENT] {
        let at = case(&format!("section-{}", engine.0), &[]);
        mid.forge_section(&at.0, last + 1, engine);
        assert!(mid.open(&at.0).is_err());
    }
    // Content values sealed under the old key: refused with the ring put
    // back, as without it.
    let at = case("values", &[]);
    mid.forge_content_values(&at.0);
    assert!(mid.body(&at.0).is_err());
    let at = Dir(fin.0.with_extension("values-ring-as-is"));
    copy_dir(&fin.0, &at.0);
    mid.forge_content_values(&at.0);
    assert!(mid.body(&at.0).is_err());

    // Everything the finished mark is in (the state record and every
    // account store) put back from the middle of the re-key with the ring:
    // the documented limit while the log still holds every commit since
    // those files. Here the finishing open committed the re-key's marks in
    // every collection (the stop came before them), so the log was cut past
    // the saved files' marks, and they are refused.
    let at = case("together", &["auth/state", "auth/accounts"]);
    mid.forge_content_values(&at.0);
    assert!(matches!(
        mid.open(&at.0),
        Err(Error::Corrupt { what, .. }) if what.contains("records missing")
    ));
}

/// A re-key stopped at each of its steps, as a crash stops it, opens
/// under the key the files then need, twice with a checkpoint between:
/// before the ring under the old key (the next generation's files gone,
/// and a re-key then goes through), from the ring on under the new one.
#[test]
fn test_a_rekey_stopped_at_each_step_opens_under_the_right_key() {
    use std::panic::{AssertUnwindSafe, catch_unwind};
    const BEFORE_RING: &[&str] = &[
        "rekey.ready",
        "rekey.flushed",
        "rekey.rows",
        "rekey.sessions",
        "rekey.record",
    ];
    const FROM_RING: &[&str] = &[
        "rekey.ring",
        "rekey.row-in-place",
        "rekey.switched",
        "retire.ring",
        "retire.row",
        "retire.record",
    ];
    let (a, b) = ([25u8; 32], [26u8; 32]);
    let key = |k: [u8; 32]| crate::Keys::secret(&mut k.clone());
    for &step in BEFORE_RING.iter().chain(FROM_RING) {
        let d = dir(&format!("stop-{step}"));
        let rid = {
            let db = Database::builder(&d.0)
                .keys(key(a))
                .checkpoint_every(1 << 40)
                .open()
                .unwrap();
            let _ = db.auth().sign_up(ANN, PASSWORD).unwrap();
            let rid = db
                .content()
                .create(
                    crate::Entity::new("page")
                        .field("body", "ok words")
                        .path("/a"),
                )
                .unwrap();
            let _ = db.content().publish(rid).unwrap();
            crate::stop::set(step);
            let run = catch_unwind(AssertUnwindSafe(|| {
                db.rekey(key(b))?;
                db.checkpoint_now()?;
                db.checkpoint_now()
            }));
            assert!(run.is_err(), "{step}: not reached");
            db.halt_for_test();
            rid
        };
        let before = BEFORE_RING.contains(&step);
        let now = if before { a } else { b };
        assert!(
            Database::builder(&d.0)
                .keys(key(if before { b } else { a }))
                .open()
                .is_err(),
            "{step}: opened under the other key"
        );
        for round in 0..2 {
            let db = Database::builder(&d.0)
                .keys(key(now))
                .open()
                .unwrap_or_else(|e| panic!("{step}, open {round}: {e:?}"));
            assert!(verified(&db, ANN), "{step}, open {round}");
            assert!(
                db.content().get(rid).unwrap().is_some(),
                "{step}, open {round}"
            );
            let status = db.key_status().unwrap();
            assert_eq!(status.generation(), u32::from(!before), "{step}");
            db.checkpoint_now().unwrap();
            assert!(
                !db.key_status().unwrap().finishing(),
                "{step}, open {round}"
            );
            let auth = d.0.join("auth");
            assert!(!auth.join("state.rekeyed").exists(), "{step}");
            assert!(!auth.join("sessions.ckpt.rekeyed").exists(), "{step}");
            assert!(!auth.join("account-keys.rekeyed").exists(), "{step}");
            if before && round == 1 {
                db.rekey(key(b)).unwrap();
                assert_eq!(db.key_status().unwrap().generation(), 1);
            }
        }
        assert!(
            get(&accounts(&d.0), b"\0meta/state-rekeyed").is_none(),
            "{step}"
        );
    }
}

/// A replica behind such a primary is told it is behind, as for any
/// replica the log has moved past: the primary's log starts at its last
/// record, which is under the retired keys, and never opens it to ship.
#[test]
fn test_a_replica_behind_a_primary_whose_rekey_stopped_after_its_switch_is_behind() {
    let d = dir("cut-behind");
    let (a, b) = ([31u8; 32], [32u8; 32]);
    let key = |k: [u8; 32]| crate::Keys::secret(&mut k.clone());
    let backup = Dir(d.0.with_extension("backup"));
    let at = Dir(d.0.with_extension("replica"));
    {
        let db = Database::builder(&d.0).keys(key(a)).open().unwrap();
        let _ = db.auth().sign_up(BOB, PASSWORD).unwrap();
        let _ = db.backup(&backup.0).unwrap();
    }
    let _ = crate::restore(&backup.0, &at.0, crate::RestorePoint::Latest).unwrap();
    let replica = Database::builder(&at.0)
        .keys(key(a))
        .open_replica()
        .unwrap();
    replica.rekey(key(b)).unwrap();
    let _ = stopped_after_the_switch(&d.0, a, b);
    for round in 0..2 {
        let db = Database::builder(&d.0).keys(key(b)).open().unwrap();
        db.checkpoint_now().unwrap();
        assert!(!db.key_status().unwrap().finishing());
        let mut shipment = Vec::new();
        let shipped = db.ship(replica.position(), &mut shipment);
        assert!(
            matches!(shipped, Err(Error::ReplicaBehind { .. })),
            "round {round}: {shipped:?}"
        );
    }
}

/// A re-key from `a` to `b` that finished, the key ring as it was right
/// after the switch, and what happened after: Ann banned.
fn rekeyed_then_banned(d: &Path, a: [u8; 32], b: [u8; 32]) -> (AccountId, Vec<u8>) {
    let ring = d.join("auth").join("keyring");
    let ann;
    let mid;
    {
        let db = open_with(d, a).unwrap();
        ann = db.auth().sign_up(ANN, PASSWORD).unwrap();
        db.checkpoint_now().unwrap();
        db.rekey_switch_only(&crate::Keys::secret(&mut b.clone()))
            .unwrap();
        mid = std::fs::read(&ring).unwrap();
        // A first backup taken before the re-key finished keeps it too.
        let kept = Dir(d.with_extension("kept"));
        let _ = db.backup(&kept.0).unwrap();
        let copy = kept.0.join("base").join("auth").join("keyring");
        assert_eq!(std::fs::read(copy).unwrap(), mid);
        let _ = db.auth().sign_up(BOB, PASSWORD).unwrap();
        db.checkpoint_now().unwrap();
        db.checkpoint_now().unwrap();
    }
    for _ in 0..3 {
        let db = open_with(d, b).unwrap();
        db.checkpoint_now().unwrap();
    }
    let db = open_with(d, b).unwrap();
    assert!(!db.key_status().unwrap().finishing(), "the re-key finished");
    assert_ne!(std::fs::read(&ring).unwrap(), mid);
    db.auth()
        .set_standing(ann, Standing::Banned { reason: 7 }, None)
        .unwrap();
    db.checkpoint_now().unwrap();
    drop(db);
    (ann, mid)
}

fn open_with(d: &Path, key: [u8; 32]) -> crate::Result<Database> {
    Database::builder(d)
        .keys(crate::Keys::secret(&mut key.clone()))
        .open()
}

fn banned(db: &Database, who: AccountId) -> bool {
    matches!(
        db.auth().account(who).unwrap().map(|a| a.standing()),
        Some(Standing::Banned { .. })
    )
}

/// After a re-key finished, the account store changed under the previous
/// root key is refused, with or without the key ring saved during the
/// re-key put back; the ring put back alone is refused as well.
#[test]
fn test_old_key_changes_with_a_ring_from_during_a_rekey_are_refused_after_it_finished() {
    let (a, b) = ([21u8; 32], [22u8; 32]);
    let d = dir("ring-mid-store");
    let (ann, mid) = rekeyed_then_banned(&d.0, a, b);
    assert!(banned(&open_with(&d.0, b).unwrap(), ann));
    let (_, old_realm) = keys_of(&d.0, a);
    let control = Dir(d.0.with_extension("control"));
    copy_dir(&d.0, &control.0);
    forge_store(&control.0, ann, &old_realm);
    assert!(open_with(&control.0, b).is_err());
    let alone = Dir(d.0.with_extension("alone"));
    copy_dir(&d.0, &alone.0);
    std::fs::write(alone.0.join("auth").join("keyring"), &mid).unwrap();
    assert!(ring_refused(&open_with(&alone.0, b)));
    std::fs::write(d.0.join("auth").join("keyring"), &mid).unwrap();
    forge_store(&d.0, ann, &old_realm);
    assert!(open_with(&d.0, b).is_err());
}

/// What a newer version writes and this one does not know, an auth
/// operation in the log or a session checkpoint format, is refused as a
/// newer format, not as damage: the database is whole, and a backup
/// restored over it would lose data. The highest operation this version
/// knows still opens, and an unknown number below it is still damage.
#[test]
fn test_an_auth_operation_or_session_checkpoint_from_a_newer_version_is_a_newer_format() {
    let a = [25u8; 32];
    let d = dir("newer-op");
    {
        let db = open_with(&d.0, a).unwrap();
        let _ = db.auth().sign_up(ANN, PASSWORD).unwrap();
    }
    let (_, realm) = keys_of(&d.0, a);
    let with_ops = |name: &str, ops: &[u8]| {
        let copy = Dir(d.0.with_extension(name));
        copy_dir(&d.0, &copy.0);
        let next = last_of(&copy.0) + 1;
        let body = crate::auth::sealed_ops(&realm, DEFAULT_REALM.id, next, ops);
        append_record(&copy.0, &auth_record(next, DEFAULT_REALM.id, &body));
        copy
    };
    // A made-up operation 22, past the last one this version knows.
    let newer = with_ops("op-22", &[22, 1, 2, 3]);
    assert!(
        matches!(
            open_with(&newer.0, a),
            Err(Error::NewerFormat {
                what: "an auth operation",
                format: 22
            })
        ),
        "{:?}",
        open_with(&newer.0, a).err()
    );
    // An operation number no version wrote: damage, as before.
    let unknown = with_ops("op-0", &[0, 1, 2, 3]);
    assert!(matches!(
        open_with(&unknown.0, a),
        Err(Error::Corrupt { .. } | Error::Unreadable { .. })
    ));
    // A session checkpoint in a made-up format 4.
    let file = d.0.join("auth").join("sessions.ckpt");
    let mut bytes = std::fs::read(&file).unwrap();
    let format = [bytes[0], bytes[1]];
    bytes[..2].copy_from_slice(&4u16.to_le_bytes());
    std::fs::write(&file, &bytes).unwrap();
    assert!(matches!(
        open_with(&d.0, a),
        Err(Error::NewerFormat {
            what: "the session checkpoint",
            format: 4
        })
    ));
    bytes[..2].copy_from_slice(&format);
    std::fs::write(&file, &bytes).unwrap();
    drop(open_with(&d.0, a).unwrap());
}

/// After a re-key finished, a log section sealed under the previous root
/// key and added at the log's end is refused, with or without the ring
/// saved during the re-key.
#[test]
fn test_an_old_key_log_section_is_refused_after_a_rekey_with_or_without_the_ring() {
    let (a, b) = ([23u8; 32], [24u8; 32]);
    let d = dir("ring-mid-section");
    let (_, mid) = rekeyed_then_banned(&d.0, a, b);
    let (last, bob) = {
        let db = open_with(&d.0, b).unwrap();
        let Ok(crate::PasswordCheck::Verified(v)) = db.auth().verify_password(BOB, PASSWORD) else {
            panic!("bob signs in");
        };
        (db.position().get(), v)
    };
    let (_, old_realm) = keys_of(&d.0, a);
    let (_, body) = crate::auth::forged_session(&old_realm, DEFAULT_REALM.id, last + 1, bob);
    let mut record = RecordWriter::new(
        last + 1,
        Kind::Commit,
        Class::Durable,
        &[EngineId::AUTH],
        0,
        Vec::new(),
    )
    .unwrap();
    record
        .begin_section(
            EngineId::AUTH,
            crate::core::record::SEALED,
            2,
            DEFAULT_REALM.id,
        )
        .unwrap()
        .extend_from_slice(&body);
    record.end_section().unwrap();
    let bytes = record.finish().unwrap();
    for ring in [false, true] {
        let at = Dir(d.0.with_extension(if ring { "with" } else { "without" }));
        copy_dir(&d.0, &at.0);
        if ring {
            std::fs::write(at.0.join("auth").join("keyring"), &mid).unwrap();
        }
        {
            let log = crate::core::log::CommitLog::open(&at.0.join("core").join("log")).unwrap();
            log.append(&bytes).unwrap();
            log.sync().unwrap();
        }
        assert!(open_with(&at.0, b).is_err(), "ring {ring}");
    }
}

/// Commits and checkpoints between a re-key's switch and the end of its
/// call leave a database that opens under the new key, after a power cut
/// there and after a clean close.
#[test]
fn test_checkpoints_between_a_rekeys_switch_and_its_end_leave_a_database_that_opens() {
    let (a, b) = ([25u8; 32], [26u8; 32]);
    let d = dir("switch-checkpoints");
    let db = open_with(&d.0, a).unwrap();
    let _ = db.auth().sign_up(ANN, PASSWORD).unwrap();
    db.checkpoint_now().unwrap();
    db.rekey_switch_only(&crate::Keys::secret(&mut b.clone()))
        .unwrap();
    for i in 0..4 {
        let hash = db.auth().hash_password(PASSWORD).unwrap();
        let _ = db
            .auth()
            .create_account(&format!("c{i}@example.com"), &hash)
            .unwrap();
        let _ = db
            .content()
            .create(crate::Entity::new("page").path(format!("/p{i}")))
            .unwrap();
        db.checkpoint_now().unwrap();
    }
    let image = Dir(d.0.with_extension("image"));
    image_of(&d.0, &image.0);
    assert!(open_with(&image.0, b).is_ok());
    drop(db);
    let db = open_with(&d.0, b).unwrap();
    assert!(verified(&db, ANN));
    assert!(verified(&db, "c3@example.com"));
}

fn without_auth(bytes: &[u8]) -> Vec<u8> {
    let view = crate::core::record::decode(bytes, 0).unwrap();
    RecordWriter::new(
        view.seq,
        Kind::Commit,
        view.class,
        &[],
        view.time_ms,
        Vec::new(),
    )
    .unwrap()
    .finish()
    .unwrap()
}

fn records_in(log: &Path) -> usize {
    let mut n = 0;
    crate::core::log::CommitLog::open(log)
        .unwrap()
        .replay(|_, _| {
            n += 1;
            Ok(())
        })
        .unwrap();
    n
}

/// Without any key: an older copy of the directory, the later log with one
/// record emptied, and the later data key file. It opens without that one
/// change and with every later one (a documented limit: a log record is
/// not tied to the one before it).
#[test]
fn test_an_older_copy_rolled_forward_with_one_record_emptied_opens_as_documented() {
    let d = dir("older-rolled");
    let ann = with_ann(&d.0);
    let older = Dir(d.0.with_extension("older"));
    copy_dir(&d.0, &older.0);
    let log = Dir(d.0.with_extension("log"));
    {
        let db = Database::open(&d.0).unwrap();
        let _ = db.auth().sign_up(BOB, PASSWORD).unwrap();
        db.auth()
            .set_standing(ann, Standing::Banned { reason: 7 }, None)
            .unwrap();
        let _ = db.auth().sign_up(CAROL, PASSWORD).unwrap();
        image_of(&d.0.join("core").join("log"), &log.0);
        let keys = Path::new("auth").join("account-keys");
        let _ = std::fs::copy(d.0.join(&keys), older.0.join(&keys)).unwrap();
    }
    let into = older.0.join("core").join("log");
    std::fs::remove_dir_all(&into).unwrap();
    copy_dir(&log.0, &into);
    let total = records_in(&into);
    let mut n = 0;
    rewrite_log(&into, |bytes| {
        n += 1;
        Some(if n == total - 1 {
            without_auth(bytes)
        } else {
            bytes.to_vec()
        })
    });
    let db = Database::open(&older.0).unwrap();
    assert!(!banned(&db, ann));
    assert!(verified(&db, BOB));
    assert!(verified(&db, CAROL));
}

/// A copy restored from the live database's backup keeps its id and key:
/// its account files put into the live directory open there (a
/// documented limit), with a password set in the copy.
#[test]
fn test_account_files_of_a_restored_copy_put_into_the_live_database_open_as_documented() {
    let d = dir("copy-into-live");
    std::fs::create_dir_all(&d.0).unwrap();
    let (live, copy, backup) = (d.0.join("live"), d.0.join("copy"), d.0.join("backup"));
    let ann = with_ann(&live);
    let _ = Database::open(&live).unwrap().backup(&backup).unwrap();
    let _ = crate::restore(&backup, &copy, crate::RestorePoint::Latest).unwrap();
    {
        let db = Database::open(&copy).unwrap();
        let hash = db.auth().hash_password(PLANTED).unwrap();
        db.auth().set_password(ann, &hash).unwrap();
        for i in 0..4 {
            let _ = db
                .auth()
                .create_account(&format!("t{i}@example.com"), &hash)
                .unwrap();
        }
        db.checkpoint_now().unwrap();
    }
    {
        let db = Database::open(&live).unwrap();
        for i in 0..5 {
            let _ = db
                .auth()
                .sign_up(&format!("live{i}@example.com"), PASSWORD)
                .unwrap();
        }
        db.checkpoint_now().unwrap();
    }
    for name in ["accounts", "account-keys", "sessions.ckpt", "audit.chain"] {
        let (from, to) = (copy.join("auth").join(name), live.join("auth").join(name));
        if from.is_dir() {
            std::fs::remove_dir_all(&to).unwrap();
            copy_dir(&from, &to);
        } else if from.exists() {
            let _ = std::fs::copy(&from, &to).unwrap();
        }
    }
    let db = Database::open(&live).unwrap();
    assert!(matches!(
        db.auth().verify_password(ANN, PLANTED),
        Ok(crate::PasswordCheck::Verified(_))
    ));
}

/// A database restored to the latest point of a backup with two passes,
/// a ban in the second.
fn restored_with_a_ban(d: &Path) -> (PathBuf, AccountId, u64) {
    std::fs::create_dir_all(d).unwrap();
    let (live, back, backup) = (d.join("live"), d.join("back"), d.join("backup"));
    let ann = with_ann(&live);
    let banned_at = {
        let db = Database::open(&live).unwrap();
        let _ = db.backup(&backup).unwrap();
        db.auth()
            .set_standing(ann, Standing::Banned { reason: 7 }, None)
            .unwrap();
        let _ = db.backup(&backup).unwrap();
        db.position().get()
    };
    let _ = crate::restore(&backup, &back, crate::RestorePoint::Latest).unwrap();
    (back, ann, banned_at)
}

fn restored_log_refused(opened: &crate::Result<Database>) -> bool {
    matches!(opened, Err(Error::Corrupt { what, .. }) if what.starts_with("the restored database's log"))
}

/// At the first open after a restore to the latest point, the log the
/// restore wrote is checked against the backup's record: a record emptied
/// or added is refused, before and after a stop. Cut short, it reads as a
/// restore to an earlier point, which the record does not cover record by
/// record (a documented limit). Untouched, it opens with the ban.
#[test]
fn test_a_restored_directorys_log_changed_before_its_first_open_is_refused() {
    let d = dir("restored-log");
    let (back, ann, banned_at) = restored_with_a_ban(&d.0);
    let log = Path::new("core").join("log");

    let at = Dir(back.with_extension("emptied"));
    copy_dir(&back, &at.0);
    rewrite_log(&at.0.join(&log), |bytes| {
        let seq = crate::core::record::decode(bytes, 0).unwrap().seq;
        Some(if seq == banned_at {
            without_auth(bytes)
        } else {
            bytes.to_vec()
        })
    });
    for round in 0..2 {
        let opened = Database::open(&at.0);
        assert!(
            restored_log_refused(&opened),
            "round {round}: {:?}",
            opened.map(|_| ())
        );
    }

    let at = Dir(back.with_extension("added"));
    copy_dir(&back, &at.0);
    {
        let bytes = RecordWriter::new(
            banned_at + 1,
            Kind::Commit,
            Class::Durable,
            &[],
            0,
            Vec::new(),
        )
        .unwrap()
        .finish()
        .unwrap();
        let log = crate::core::log::CommitLog::open(&at.0.join(&log)).unwrap();
        log.append(&bytes).unwrap();
        log.sync().unwrap();
    }
    assert!(restored_log_refused(&Database::open(&at.0)));

    let at = Dir(back.with_extension("cut"));
    copy_dir(&back, &at.0);
    rewrite_log(&at.0.join(&log), |bytes| {
        let seq = crate::core::record::decode(bytes, 0).unwrap().seq;
        (seq != banned_at).then(|| bytes.to_vec())
    });
    assert!(!banned(&Database::open(&at.0).unwrap(), ann));

    for round in 0..2 {
        let db = Database::open(&back).unwrap();
        assert!(banned(&db, ann), "round {round}");
    }
}

/// `reauthenticate` on a database 0.9.55 wrote, stopped after the id or
/// after the stores' state rows, as a crash stops it: the directory does
/// not open until a second call accepts it, and the record then says it
/// was accepted.
#[test]
fn test_a_reauthenticate_stopped_before_its_record_is_needed_again() {
    use std::panic::{AssertUnwindSafe, catch_unwind};
    let fixture = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests")
        .join("fixtures")
        .join("erasure-0.9.55");
    for step in ["accept.id", "accept.rows"] {
        let d = dir(&format!("reauth-{step}"));
        copy_dir(&fixture, &d.0);
        crate::stop::set(step);
        let run = catch_unwind(AssertUnwindSafe(|| {
            crate::reauthenticate(&d.0, crate::Keys::default())
        }));
        assert!(run.is_err(), "{step}: not reached");
        assert!(Database::open(&d.0).is_err(), "{step}: opened");
        let _ = crate::reauthenticate(&d.0, crate::Keys::default()).unwrap();
        let db = Database::open(&d.0).unwrap();
        assert!(verified_as(
            &db,
            "ann@example.com",
            "correct horse battery staple"
        ));
        drop(db);
        let auth = d.0.join("auth");
        let root = crate::core::keys::root_key(&crate::Keys::default(), &auth, false).unwrap();
        let record = crate::core::state::StateRecord::open(&auth, &root.state_keys(&root.id))
            .unwrap()
            .unwrap();
        assert!(record.accepted().is_some(), "{step}");
    }
}

fn verified_as(db: &Database, who: &str, password: &str) -> bool {
    matches!(
        db.auth().verify_password(who, password),
        Ok(crate::PasswordCheck::Verified(_))
    )
}

/// After a re-key the key ring removed, alone and with the session
/// checkpoint and the data key file: the database stays closed.
#[test]
fn test_a_key_ring_removed_after_a_rekey_keeps_the_database_closed() {
    let (a, b) = ([41u8; 32], [42u8; 32]);
    let d = dir("ring-removed");
    {
        let db = open_with(&d.0, a).unwrap();
        let _ = db.auth().sign_up(ANN, PASSWORD).unwrap();
        db.rekey(crate::Keys::secret(&mut b.clone())).unwrap();
        assert!(!db.key_status().unwrap().finishing());
    }
    std::fs::remove_file(d.0.join("auth").join("keyring")).unwrap();
    for also in ["nothing", "sessions.ckpt", "account-keys"] {
        let _ = std::fs::remove_file(d.0.join("auth").join(also));
        assert!(open_with(&d.0, b).is_err(), "without {also}");
    }
}

/// The audit chain written again from its start under the previous root
/// key (a re-key keeps the chain's key): refused when read.
#[cfg(feature = "audit-export")]
#[test]
fn test_an_audit_chain_written_again_under_the_old_key_is_refused() {
    let (a, b) = ([43u8; 32], [44u8; 32]);
    let d = dir("audit-old-key");
    {
        let db = open_with(&d.0, a).unwrap();
        let ann = db.auth().sign_up(ANN, PASSWORD).unwrap();
        db.auth()
            .set_standing(ann, Standing::Banned { reason: 7 }, None)
            .unwrap();
        db.rekey(crate::Keys::secret(&mut b.clone())).unwrap();
    }
    let (_, old_realm) = keys_of(&d.0, a);
    let _ = crate::auth::forge_audit_chain(&d.0.join("auth"), &old_realm);
    if let Ok(db) = open_with(&d.0, b) {
        let read = crate::auth::audit_actions(&db);
        assert!(
            matches!(
                read,
                Err(Error::Unreadable {
                    what: "the audit chain (its end)",
                    ..
                })
            ),
            "{read:?}"
        );
    }
}

/// The audit chain's file cut to its header while the database runs: it
/// gives no records where the chain has an end, and is refused when read.
#[cfg(feature = "audit-export")]
#[test]
fn test_an_audit_chain_emptied_while_the_database_runs_is_refused() {
    let d = dir("audit-emptied");
    let db = Database::open(&d.0).unwrap();
    let ann = db.auth().sign_up(ANN, PASSWORD).unwrap();
    db.auth()
        .set_standing(ann, Standing::Banned { reason: 7 }, None)
        .unwrap();
    db.checkpoint_now().unwrap();
    assert!(!crate::auth::audit_actions(&db).unwrap().is_empty());
    let file = std::fs::OpenOptions::new()
        .write(true)
        .open(d.0.join("auth").join("audit.chain"))
        .unwrap();
    file.set_len(audit_trail::codec::FILE_HEADER_LEN as u64)
        .unwrap();
    file.sync_all().unwrap();
    drop(file);
    let read = crate::auth::audit_actions(&db);
    assert!(
        matches!(
            read,
            Err(Error::Unreadable {
                what: "the audit chain (its end)",
                ..
            })
        ),
        "{read:?}"
    );
}

/// Audit records written after the last checkpoint and left by a crash
/// are cut at the first write after the open, and written again by
/// replay: each event is in the chain once, and the chain verifies.
#[cfg(feature = "audit-export")]
#[test]
fn test_audit_records_a_crash_left_past_the_checkpoint_are_cut_at_the_first_write() {
    let d = dir("audit-cut");
    let db = Database::builder(&d.0)
        .checkpoint_every(1 << 40)
        .open()
        .unwrap();
    let ann = db.auth().sign_up(ANN, PASSWORD).unwrap();
    db.checkpoint_now().unwrap();
    db.auth()
        .set_standing(ann, Standing::Banned { reason: 7 }, None)
        .unwrap();
    let _ = db.auth().sign_up(BOB, PASSWORD).unwrap();
    let image = Dir(d.0.with_extension("image"));
    image_of(&d.0, &image.0);
    drop(db);
    let db = Database::open(&image.0).unwrap();
    let _ = db.auth().sign_up(CAROL, PASSWORD).unwrap();
    db.checkpoint_now().unwrap();
    let actions = crate::auth::audit_actions(&db).unwrap();
    let mut unique = actions.clone();
    unique.sort();
    unique.dedup();
    assert_eq!(unique.len(), actions.len(), "{actions:?}");
    drop(db);
    let db = Database::open(&image.0).unwrap();
    assert_eq!(crate::auth::audit_actions(&db).unwrap(), actions);
}

/// An account row removed from the running database's store: a re-key
/// refuses before it writes anything, and the files a stop leaves stay
/// refused under the key they were left under.
#[test]
fn test_a_rekey_refuses_an_account_store_changed_while_the_database_runs() {
    for rekey in [false, true] {
        let (a, b) = ([45u8; 32], [46u8; 32]);
        let d = dir(&format!("changed-running-{rekey}"));
        {
            let db = open_with(&d.0, a).unwrap();
            let _ = db.auth().sign_up(ANN, PASSWORD).unwrap();
            db.checkpoint_now().unwrap();
            assert_eq!(crate::auth::drop_identifier_rows(&db), 1);
            // The re-key's own count of the store finds it.
            if rekey {
                let rekeyed = db.rekey(crate::Keys::secret(&mut b.clone()));
                assert!(
                    matches!(
                        rekeyed,
                        Err(Error::Unreadable { what, .. })
                            if what == crate::auth::STORE_CHANGED_RUNNING
                    ),
                    "{rekeyed:?}"
                );
            }
            // As a machine that stops.
            std::mem::forget(db);
        }
        let image = Dir(d.0.with_extension("image"));
        image_of(&d.0, &image.0);
        assert!(open_with(&image.0, a).is_err(), "rekey {rekey}");
        assert!(open_with(&image.0, b).is_err(), "rekey {rekey}");
    }
}

#[test]
fn test_a_backup_refuses_an_account_store_changed_while_the_database_runs() {
    let d = dir("backup-changed-running");
    let db = open_with(&d.0, [47; 32]).unwrap();
    let _ = db.auth().sign_up(ANN, PASSWORD).unwrap();
    db.checkpoint_now().unwrap();
    assert_eq!(crate::auth::drop_identifier_rows(&db), 1);
    let kept = Dir(d.0.with_extension("kept"));
    assert!(db.backup(&kept.0).is_err());
    std::mem::forget(db);
}

/// Two backup passes, a ban in the second.
fn backed_up_with_a_ban(d: &Path) -> (PathBuf, PathBuf, u64) {
    std::fs::create_dir_all(d).unwrap();
    let (live, backup) = (d.join("live"), d.join("backup"));
    let ann = with_ann(&live);
    let db = Database::open(&live).unwrap();
    let _ = db.backup(&backup).unwrap();
    db.auth()
        .set_standing(ann, Standing::Banned { reason: 7 }, None)
        .unwrap();
    let banned_at = db.position().get();
    let _ = db.auth().sign_up(BOB, PASSWORD).unwrap();
    let _ = db.backup(&backup).unwrap();
    (live, backup, banned_at)
}

#[test]
fn test_a_record_emptied_in_a_backups_log_is_refused_at_restore() {
    let d = dir("backup-log-emptied");
    let (_, backup, banned_at) = backed_up_with_a_ban(&d.0);
    rewrite_log(&backup.join("log"), |bytes| {
        let seq = crate::core::record::decode(bytes, 0).unwrap().seq;
        Some(if seq == banned_at {
            without_auth(bytes)
        } else {
            bytes.to_vec()
        })
    });
    assert!(crate::restore(&backup, d.0.join("back"), crate::RestorePoint::Latest).is_err());
}

#[test]
fn test_a_later_backup_refuses_a_backup_record_changed_without_the_key() {
    let d = dir("backup-record-changed");
    let (live, backup, _) = backed_up_with_a_ban(&d.0);
    let mut bytes = std::fs::read(backup.join("AUTH")).unwrap();
    *bytes.last_mut().unwrap() ^= 1;
    std::fs::write(backup.join("AUTH"), &bytes).unwrap();
    assert!(Database::open(&live).unwrap().backup(&backup).is_err());
    assert_eq!(std::fs::read(backup.join("AUTH")).unwrap(), bytes);
}

/// Records past the backup record's end are taken by a later backup only
/// as the live log's own: one that differs is refused, and the directory
/// is left as it was; the live log's own record there is taken.
#[test]
fn test_a_later_backup_takes_records_past_its_record_only_as_the_live_logs_own() {
    for same in [false, true] {
        let d = dir(&format!("past-record-{same}"));
        std::fs::create_dir_all(&d.0).unwrap();
        let (live, backup) = (d.0.join("live"), d.0.join("backup"));
        let ann = with_ann(&live);
        let db = Database::builder(&live)
            .checkpoint_every(1 << 40)
            .open()
            .unwrap();
        let _ = db.backup(&backup).unwrap();
        db.auth()
            .set_standing(ann, Standing::Banned { reason: 7 }, None)
            .unwrap();
        let next = db.position().get();
        let mut live_record = None;
        db.records_for_test(&mut |bytes| {
            if crate::core::record::decode(bytes, 0).unwrap().seq == next {
                live_record = Some(bytes.to_vec());
            }
        });
        let live_record = live_record.unwrap();
        let planted = if same {
            live_record
        } else {
            without_auth(&live_record)
        };
        {
            let log = crate::core::log::CommitLog::open(&backup.join("log")).unwrap();
            log.append(&planted).unwrap();
            log.sync().unwrap();
        }
        let before = files_of(&backup);
        let r = db.backup(&backup);
        if same {
            assert!(r.is_ok(), "{r:?}");
        } else {
            assert!(
                matches!(r, Err(Error::BackupExtendedByOlderVersion { .. })),
                "{r:?}"
            );
            same_files(&before, &files_of(&backup), "the backup");
        }
    }
}

/// A new database's state record is on disk once its first open returns:
/// a crash before any checkpoint leaves one that opens, and without the
/// record it would not.
#[test]
fn test_a_new_database_writes_its_state_record_at_its_first_open() {
    let d = dir("new-record");
    let db = Database::builder(&d.0)
        .checkpoint_every(1 << 40)
        .open()
        .unwrap();
    assert!(d.0.join("auth").join("state").exists());
    let image = Dir(d.0.with_extension("image"));
    image_of(&d.0, &image.0);
    drop(db);
    assert!(Database::open(&image.0).is_ok());
}

/// A re-key whose write fails after the key ring was written: no later
/// write in that process (a checkpoint, a commit, the close) puts the
/// state record under the previous key, and the files open under the new
/// key only.
#[test]
fn test_a_rekey_that_fails_after_its_key_ring_opens_under_the_new_key_only() {
    for point in [
        "rekey.sessions-in-place",
        "rekey.keys-in-place",
        "rekey.record-in-place",
    ] {
        let (a, b) = ([48u8; 32], [49u8; 32]);
        let d = dir(&format!("fail-{point}"));
        let rid = {
            let db = open_with(&d.0, a).unwrap();
            let _ = db.auth().sign_up(ANN, PASSWORD).unwrap();
            let rid = db
                .content()
                .create(
                    crate::Entity::new("page")
                        .field("body", "ok words")
                        .path("/a"),
                )
                .unwrap();
            crate::stop::fail(point);
            let r = db.rekey(crate::Keys::secret(&mut b.clone()));
            assert!(matches!(r, Err(Error::Storage { .. })), "{point}: {r:?}");
            assert!(db.checkpoint_now().is_err(), "{point}");
            assert!(db.auth().sign_up(BOB, PASSWORD).is_err(), "{point}");
            assert!(db.checkpoint_now().is_err(), "{point}");
            rid
        };
        // A failed write marks the directory, as any does; the mark
        // removed, as docs/RECOVERY.md says.
        assert!(
            matches!(open_with(&d.0, b), Err(Error::SyncFailed)),
            "{point}"
        );
        std::fs::remove_file(d.0.join("core").join("SYNC_FAILED")).unwrap();
        assert!(
            open_with(&d.0, a).is_err(),
            "{point}: opened under the old key"
        );
        for round in 0..2 {
            let db = open_with(&d.0, b).unwrap_or_else(|e| panic!("{point}, {round}: {e:?}"));
            assert!(verified(&db, ANN), "{point}");
            assert!(db.content().draft(rid).unwrap().is_some(), "{point}");
            db.checkpoint_now().unwrap();
            assert!(!db.key_status().unwrap().finishing(), "{point}");
        }
    }
}

/// Two re-keys in a row, and back to the first secret: each opens under
/// the last secret only, and a file saved under an earlier generation
/// (the account store, the state record, the key ring) is refused, also
/// where the secret is the same again.
/// A re-key's content pass goes on after a restart from where the last
/// checkpoint left it, not from the first key: the position is on disk with
/// the values it sealed, the next open takes it, and the pass still ends
/// with every value under the new key and the previous key retired. (A
/// re-key runs the pass whole before it returns; the checkpoints run it
/// after a stop right after the switch, as here.)
#[test]
fn test_a_rekeys_content_pass_goes_on_after_a_restart() {
    let (a, b) = ([71u8; 32], [72u8; 32]);
    let d = dir("pass-goes-on");
    // Enough values that one checkpoint, and the close's, do not finish
    // a round (each takes about 4,000 keys).
    let pages = 6_000;
    let opened = |key: [u8; 32]| {
        Database::builder(&d.0)
            .keys(crate::Keys::secret(&mut key.clone()))
            .checkpoint_every(1 << 40)
            .open()
            .unwrap()
    };
    let read = |db: &Database| {
        (0..pages)
            .filter(|i| {
                let c = db.content();
                c.resolve_draft(crate::DEFAULT_SITE, &format!("/{}/{}", i / 500, i % 500))
                    .ok()
                    .flatten()
                    .and_then(|r| c.draft(r.entity).ok().flatten())
                    .is_some()
            })
            .count()
    };
    let first = {
        let db = opened(a);
        for i in 0..pages / 500 {
            db.commit(|tx| {
                for j in 0..500 {
                    let _ = tx.content().create(
                        crate::Entity::new("page")
                            .field("body", "ok words")
                            .path(format!("/{i}/{j}")),
                    )?;
                }
                Ok(())
            })
            .unwrap();
        }
        // The first round under the first key finds nothing and ends.
        while db.content_pass_position() != (None, None) {
            db.checkpoint_now().unwrap();
        }
        db.rekey_switch_only(&crate::Keys::secret(&mut b.clone()))
            .unwrap();
        db.checkpoint_now().unwrap();
        let (held, kept) = db.content_pass_position();
        assert!(held.as_ref().is_some_and(|p| p.len() > 5), "{held:?}");
        assert_eq!(held, kept);
        let held = held.unwrap();
        assert_eq!(held[..4], 1u32.to_le_bytes());
        held
    };
    // The open takes the position the last checkpoint wrote (the close's
    // own checkpoint may have moved it on, never back).
    let db = opened(b);
    let (held, kept) = db.content_pass_position();
    assert_eq!(held, kept);
    let held = held.expect("the pass goes on");
    assert_eq!(held[..4], first[..4]);
    assert!(held[5..] >= first[5..] || held.len() == 5);
    let mut rounds = 0;
    while db.key_status().unwrap().finishing() {
        db.checkpoint_now().unwrap();
        rounds += 1;
        assert!(rounds < 100);
    }
    assert_eq!(db.content_pass_position(), (None, None));
    assert_eq!(read(&db), pages);
    drop(db);
    assert!(open_with(&d.0, a).is_err());
    let db = opened(b);
    assert!(!db.key_status().unwrap().finishing());
    assert_eq!(read(&db), pages);
}

#[test]
fn test_two_rekeys_in_a_row_and_back_to_the_first_secret() {
    let (a, b, c) = ([51u8; 32], [52u8; 32], [53u8; 32]);
    for last in [c, a] {
        let d = dir(&format!("twice-{}", last[0]));
        let saved = Dir(d.0.with_extension("gen0"));
        let ring1 = {
            let db = open_with(&d.0, a).unwrap();
            let _ = db.auth().sign_up(ANN, PASSWORD).unwrap();
            db.checkpoint_now().unwrap();
            image_of(&d.0, &saved.0);
            db.rekey(crate::Keys::secret(&mut b.clone())).unwrap();
            db.checkpoint_now().unwrap();
            assert!(!db.key_status().unwrap().finishing());
            let ring1 = std::fs::read(d.0.join("auth").join("keyring")).unwrap();
            db.rekey(crate::Keys::secret(&mut last.clone())).unwrap();
            db.checkpoint_now().unwrap();
            let _ = db.auth().sign_up(BOB, PASSWORD).unwrap();
            ring1
        };
        for other in [a, b, c].into_iter().filter(|k| *k != last) {
            assert!(open_with(&d.0, other).is_err());
        }
        {
            let db = open_with(&d.0, last).unwrap();
            assert_eq!(db.key_status().unwrap().generation(), 2);
            assert!(verified(&db, ANN));
            assert!(verified(&db, BOB));
        }
        for part in ["auth/accounts", "auth/state", "auth/sessions.ckpt"] {
            let at = Dir(d.0.with_extension(part.replace('/', "-")));
            copy_dir(&d.0, &at.0);
            let (from, to) = (saved.0.join(part), at.0.join(part));
            if from.is_dir() {
                std::fs::remove_dir_all(&to).unwrap();
                copy_dir(&from, &to);
            } else {
                let _ = std::fs::copy(&from, &to).unwrap();
            }
            assert!(open_with(&at.0, last).is_err(), "{part}");
        }
        let at = Dir(d.0.with_extension("ring1"));
        copy_dir(&d.0, &at.0);
        std::fs::write(at.0.join("auth").join("keyring"), &ring1).unwrap();
        assert!(open_with(&at.0, last).is_err());
        assert!(open_with(&at.0, b).is_err());
    }
}

/// Each file saved during a re-key put back alone once it finished: the
/// database stays closed, or opens with everything since and with no
/// value under the previous key read. All of them together are a copy
/// of the directory as the re-key then stood, which opens and finishes
/// it again.
#[test]
fn test_each_file_saved_during_a_rekey_put_back_alone_after_it_finished() {
    let mid = Mid::new("saved-alone", [55; 32], [56; 32]);
    let fin = mid.finished("saved-alone-fin");
    for part in [
        "auth/state",
        "auth/accounts",
        "auth/account-keys",
        "auth/sessions.ckpt",
        "auth/audit.chain",
        "core/catalog.ckpt",
        "core/log",
        "content/store",
    ] {
        let at = Dir(fin.0.with_extension(part.replace('/', "-")));
        copy_dir(&fin.0, &at.0);
        let (from, to) = (mid.d.0.join(part), at.0.join(part));
        if from.is_dir() {
            std::fs::remove_dir_all(&to).unwrap();
            copy_dir(&from, &to);
        } else {
            let _ = std::fs::copy(&from, &to).unwrap();
        }
        if let Ok(db) = mid.open(&at.0) {
            assert!(verified(&db, ANN), "{part}");
            if part == "auth/account-keys" {
                // The data key file is in no record: put back from earlier,
                // an account made since cannot be read, and its checks
                // fail (a documented limit).
                let carol = db.auth().verify_password(CAROL, PASSWORD);
                assert!(carol.is_err(), "{carol:?}");
                continue;
            }
            assert!(verified(&db, CAROL), "{part}");
            assert!(!db.key_status().unwrap().finishing(), "{part}");
            drop(db);
            assert!(
                matches!(mid.body(&at.0), Ok(Some(ref b)) if b == "ok words")
                    || mid.body(&at.0).is_err(),
                "{part}: {:?}",
                mid.body(&at.0)
            );
        }
    }
    // All together, with a content value changed under the old key: the
    // documented limit of a re-key that has not finished.
    let at = mid.copy("saved-together");
    mid.forge_content_values(&at.0);
    assert_eq!(mid.body(&at.0), Ok(Some("no words".to_owned())));
    let db = mid.open(&at.0).unwrap();
    db.checkpoint_now().unwrap();
    assert!(!db.key_status().unwrap().finishing());
}

/// A primary of a version before 0.9.59 keeps its shipment key at a
/// re-key. A replica re-keyed with it keeps that key too, takes the one a
/// later primary would take beside it, and goes on following: through the
/// end of its re-key and a restart. (The primary is this version with its
/// key ring as such a version writes it.)
#[test]
fn test_a_replica_keeps_the_shipment_key_of_a_primary_that_kept_it() {
    use crate::core::keys::{RootKey, SHIP_LABEL_NEXT, read_ring};
    let d = dir("kept-ship-key");
    let (a, b) = ([81u8; 32], [82u8; 32]);
    let key = |k: [u8; 32]| crate::Keys::secret(&mut k.clone());
    let ship = |primary: &Database, replica: &crate::Replica| {
        let mut shipment = Vec::new();
        let _ = primary.ship(replica.position(), &mut shipment).unwrap();
        replica.receive(&mut shipment.as_slice())
    };
    let backup = Dir(d.0.with_extension("backup"));
    let at = Dir(d.0.with_extension("replica"));
    let open_replica = |k: [u8; 32]| {
        Database::builder(&at.0)
            .keys(key(k))
            .open_replica()
            .unwrap()
    };
    let first = RootKey::from_bytes(a).derive(crate::replica::KEY_LABEL);
    let db = Database::builder(&d.0)
        .keys(key(a))
        .checkpoint_every(1 << 40)
        .open()
        .unwrap();
    let _ = db.auth().sign_up(BOB, PASSWORD).unwrap();
    let _ = db.backup(&backup.0).unwrap();
    let _ = crate::restore(&backup.0, &at.0, crate::RestorePoint::Latest).unwrap();
    let replica = open_replica(a);
    // The primary keeps what it commits from the first shipment on.
    let _ = ship(&db, &replica).unwrap();
    let _ = db.auth().sign_up(ANN, PASSWORD).unwrap();
    let _ = ship(&db, &replica).unwrap();
    db.rekey(key(b)).unwrap();
    // This version took a new shipment key.
    let keys = db.ship_keys().unwrap();
    assert!(keys.taken_at_rekey && keys.next.is_none());
    assert_eq!(
        keys.current[..],
        RootKey::from_bytes(b).derive(SHIP_LABEL_NEXT)[..]
    );
    // As a version before it leaves the ring: the first key kept.
    db.set_ship_key_for_test(first.clone());
    let keys = db.ship_keys().unwrap();
    assert!(!keys.taken_at_rekey);
    assert_eq!(keys.current[..], first[..]);
    let ring = read_ring(&d.0.join("auth"), &RootKey::from_bytes(b))
        .unwrap()
        .unwrap();
    assert_eq!(ring.ship[..], first[..]);
    replica.rekey(key(b)).unwrap();
    let follow = |replica: &crate::Replica| {
        let _ = db
            .auth()
            .sign_up(&format!("{}@example.com", db.position().get()), PASSWORD)
            .unwrap();
        assert_eq!(ship(&db, replica).unwrap(), db.position());
        let keys = replica.database().ship_keys().unwrap();
        assert_eq!(keys.current[..], first[..]);
        assert!(keys.next.is_some());
    };
    for _ in 0..3 {
        follow(&replica);
    }
    let mut rounds = 0;
    while replica.database().key_status().unwrap().finishing() {
        follow(&replica);
        replica.database().checkpoint_now().unwrap();
        rounds += 1;
        assert!(rounds < 20);
    }
    follow(&replica);
    drop(replica);
    let replica = open_replica(b);
    follow(&replica);
    assert!(
        Database::builder(&at.0)
            .keys(key(a))
            .open_replica()
            .is_err()
    );
}

/// A replica that received the first section under its primary's new
/// keys keeps where it did on disk at once: restarted, it still refuses
/// a section under the previous keys past it.
#[test]
fn test_a_replica_restarted_during_a_rekey_refuses_old_key_sections_past_the_switch() {
    let d = dir("replica-restart");
    let (a, b) = ([57u8; 32], [58u8; 32]);
    let key = |k: [u8; 32]| crate::Keys::secret(&mut k.clone());
    let ship = |primary: &Database, replica: &crate::Replica| {
        let mut shipment = Vec::new();
        let _ = primary.ship(replica.position(), &mut shipment).unwrap();
        replica.receive(&mut shipment.as_slice())
    };
    let backup = Dir(d.0.with_extension("backup"));
    let at = Dir(d.0.with_extension("replica"));
    let db = Database::builder(&d.0)
        .keys(key(a))
        .checkpoint_every(1 << 40)
        .open()
        .unwrap();
    let _ = db.auth().sign_up(BOB, PASSWORD).unwrap();
    let _ = db.backup(&backup.0).unwrap();
    let _ = crate::restore(&backup.0, &at.0, crate::RestorePoint::Latest).unwrap();
    {
        let replica = Database::builder(&at.0)
            .keys(key(a))
            .checkpoint_every(1 << 40)
            .open_replica()
            .unwrap();
        let _ = ship(&db, &replica).unwrap();
        replica.rekey(key(b)).unwrap();
        db.rekey_switch_only(&key(b)).unwrap();
        let _ = db.auth().sign_up(ANN, PASSWORD).unwrap();
        assert_eq!(ship(&db, &replica).unwrap(), db.position());
        // As a machine that stops: no closing checkpoint.
        let image = Dir(at.0.with_extension("image"));
        image_of(&at.0, &image.0);
        drop(replica);
        std::fs::remove_dir_all(&at.0).unwrap();
        copy_dir(&image.0, &at.0);
    }
    let auth = at.0.join("auth");
    let root = crate::core::keys::root_key(&key(b), &auth, false).unwrap();
    let record = crate::core::state::StateRecord::open(&auth, &root.state_keys(&root.id))
        .unwrap()
        .unwrap();
    assert_ne!(record.switched(), crate::core::state::NOT_SWITCHED);
    let replica = Database::builder(&at.0)
        .keys(key(b))
        .checkpoint_every(1 << 40)
        .open_replica()
        .unwrap();
    let next = replica.position().get() + 1;
    let (_, old_realm) = keys_of(&d.0, a);
    let mut record = RecordWriter::new(
        next,
        Kind::Commit,
        Class::Durable,
        &[EngineId::AUTH],
        0,
        Vec::new(),
    )
    .unwrap();
    let bob = {
        let Ok(crate::PasswordCheck::Verified(v)) = db.auth().verify_password(BOB, PASSWORD) else {
            panic!("bob signs in");
        };
        v
    };
    let (_, body) = crate::auth::forged_session(&old_realm, DEFAULT_REALM.id, next, bob);
    record
        .begin_section(
            EngineId::AUTH,
            crate::core::record::SEALED,
            2,
            DEFAULT_REALM.id,
        )
        .unwrap()
        .extend_from_slice(&body);
    record.end_section().unwrap();
    let bytes: std::sync::Arc<[u8]> = record.finish().unwrap().into();
    assert!(replica.database().receive(vec![bytes]).is_err());
    assert_eq!(replica.position().get(), next - 1);
}

/// A filter file planted beside an account store's or the content store's
/// tables, named for a table the store holds (in any case: a file system
/// that ignores case opens it as the filter), is removed at the open: the
/// store is read without it. The store itself removes only filter files
/// of tables it does not hold.
#[test]
fn test_a_planted_filter_file_beside_a_store_is_removed_at_open() {
    let d = dir("planted-bloom");
    let _ = with_ann(&d.0);
    let table = |store: &Path| {
        std::fs::read_dir(store)
            .unwrap()
            .flatten()
            .map(|e| e.path())
            .find(|p| p.extension().is_some_and(|e| e == "sst"))
            .unwrap()
    };
    let named = |run: &Path, ending: &str| {
        let mut name = run.as_os_str().to_owned();
        name.push(ending);
        PathBuf::from(name)
    };
    let (accounts_run, content_run) = (
        table(&accounts(&d.0)),
        table(&d.0.join("content").join("store")),
    );
    let planted = [
        named(&accounts_run, ".bloom"),
        named(&content_run, ".BLOOM"),
        named(&accounts_run, ".Bloom.TMP"),
    ];
    for file in &planted {
        std::fs::write(file, [0xFFu8; 64]).unwrap();
    }
    let db = Database::open(&d.0).unwrap();
    for file in &planted {
        assert!(!file.exists(), "{}", file.display());
    }
    assert!(verified(&db, ANN));
}

fn ship_to(primary: &Database, replica: &crate::Replica) -> crate::Result<crate::Position> {
    let mut shipment = Vec::new();
    let _ = primary.ship(replica.position(), &mut shipment)?;
    replica.receive(&mut shipment.as_slice())
}

/// One record at `seq` holding an auth section of realm `collection`
/// sealed as `body` is.
fn auth_record(seq: u64, collection: u32, body: &[u8]) -> Vec<u8> {
    let mut record = RecordWriter::new(
        seq,
        Kind::Commit,
        Class::Durable,
        &[EngineId::AUTH],
        0,
        Vec::new(),
    )
    .unwrap();
    record
        .begin_section(EngineId::AUTH, crate::core::record::SEALED, 2, collection)
        .unwrap()
        .extend_from_slice(body);
    record.end_section().unwrap();
    record.finish().unwrap()
}

/// `record` appended to the log in `dir`.
fn append_record(dir: &Path, record: &[u8]) {
    let log = crate::core::log::CommitLog::open(&dir.join("core").join("log")).unwrap();
    log.append(record).unwrap();
    log.sync().unwrap();
}

/// The last position in the log in `dir`.
fn last_of(dir: &Path) -> u64 {
    let mut last = 0;
    rewrite_log(&dir.join("core").join("log"), |bytes| {
        last = crate::core::record::decode(bytes, 0).unwrap().seq;
        Some(bytes.to_vec())
    });
    last
}

/// Records in the log in `dir` above `above` with an auth section of
/// realm `collection`.
///
/// Read from a copy of the log: the database may still be open, and on a
/// file system without POSIX delete semantics (exFAT) its log cannot be
/// replaced under it.
fn realm_records_above(dir: &Path, above: u64, collection: u32) -> usize {
    let copy = dir.with_extension("log-copy");
    let _ = std::fs::remove_dir_all(&copy);
    std::fs::create_dir_all(&copy).unwrap();
    for entry in std::fs::read_dir(dir.join("core").join("log")).unwrap() {
        let entry = entry.unwrap();
        if entry.file_type().unwrap().is_file() {
            let _ = std::fs::copy(entry.path(), copy.join(entry.file_name())).unwrap();
        }
    }
    let mut found = 0;
    crate::core::log::CommitLog::open(&copy)
        .unwrap()
        .replay(|_, bytes| {
            let record = crate::core::record::decode(bytes, 0).unwrap();
            if record.seq > above
                && record
                    .sections
                    .iter()
                    .any(|s| s.engine == EngineId::AUTH && s.collection == collection)
            {
                found += 1;
            }
            Ok(())
        })
        .unwrap();
    std::fs::remove_dir_all(&copy).unwrap();
    found
}

/// The collection id of the one realm besides the default in `dir`.
fn realm_id(dir: &Path) -> u32 {
    let mut realms = std::fs::read_dir(dir.join("auth").join("realms")).unwrap();
    let name = realms.next().unwrap().unwrap().file_name();
    assert!(realms.next().is_none());
    name.to_str().unwrap().parse().unwrap()
}

/// The switch position the state record in `dir` holds, under `key`.
fn switched_on_disk(dir: &Path, key: [u8; 32]) -> u64 {
    let auth = dir.join("auth");
    let root =
        crate::core::keys::root_key(&crate::Keys::secret(&mut key.clone()), &auth, false).unwrap();
    crate::core::state::StateRecord::open(&auth, &root.state_keys(&root.id))
        .unwrap()
        .unwrap()
        .switched()
}

/// A replica's directory saved during its own re-key, before it learned
/// where its primary switched (its key ring says so, under the new key),
/// is refused as a primary's and changes no data. It still opens as a
/// replica; `reauthenticate` makes it a primary's, which drops the
/// previous seal keys: a section sealed under them is refused after, and
/// the re-key finishes.
#[test]
fn test_a_replicas_directory_saved_during_its_rekey_opens_as_a_primary_only_by_reauthenticate() {
    let d = dir("replica-saved");
    let (a, b) = ([61u8; 32], [62u8; 32]);
    let key = |k: [u8; 32]| crate::Keys::secret(&mut k.clone());
    std::fs::create_dir_all(&d.0).unwrap();
    let (live, rep, saved) = (d.0.join("live"), d.0.join("rep"), d.0.join("saved"));
    let bob = {
        let db = Database::builder(&live)
            .keys(key(a))
            .checkpoint_every(1 << 40)
            .open()
            .unwrap();
        let _ = db.auth().sign_up(ANN, PASSWORD).unwrap();
        let bob = db.auth().sign_up(BOB, PASSWORD).unwrap();
        let _ = db.backup(d.0.join("backup")).unwrap();
        let _ = crate::restore(d.0.join("backup"), &rep, crate::RestorePoint::Latest).unwrap();
        let replica = Database::builder(&rep)
            .keys(key(a))
            .checkpoint_every(1 << 40)
            .open_replica()
            .unwrap();
        let _ = db.auth().sign_up(CAROL, PASSWORD).unwrap();
        let _ = ship_to(&db, &replica).unwrap();
        replica.rekey(key(b)).unwrap();
        image_of(&rep, &saved);
        bob
    };
    let before = files_of(&saved);
    for _ in 0..2 {
        assert!(matches!(
            open_with(&saved, b),
            Err(Error::RekeyUnfinished { replica: true })
        ));
    }
    same_files(&before, &files_of(&saved), "a refused open");
    {
        let copy = Dir(d.0.join("as-replica"));
        copy_dir(&saved, &copy.0);
        let replica = Database::builder(&copy.0)
            .keys(key(b))
            .open_replica()
            .unwrap();
        assert!(verified(replica.database(), CAROL));
    }
    let promoted = Dir(d.0.join("promoted"));
    copy_dir(&saved, &promoted.0);
    let _ = crate::reauthenticate(&promoted.0, key(b)).unwrap();
    let ring = crate::core::keys::read_ring(
        &promoted.0.join("auth"),
        &crate::core::keys::RootKey::from_bytes(b),
    )
    .unwrap()
    .unwrap();
    assert!(!ring.replica);
    let forged = Dir(d.0.join("forged"));
    copy_dir(&promoted.0, &forged.0);
    let last = last_of(&forged.0);
    let (_, old) = keys_of(&forged.0, a);
    let (token, body) = crate::auth::forged_session(&old, DEFAULT_REALM.id, last + 1, bob);
    append_record(&forged.0, &auth_record(last + 1, DEFAULT_REALM.id, &body));
    // No key opens it now.
    match open_with(&forged.0, b) {
        Err(Error::KeyUnavailable) => {}
        Err(err) => panic!("refused as {err:?}"),
        Ok(db) => panic!(
            "a section under the previous seal key opened: {:?}",
            db.auth().validate(&token).is_ok()
        ),
    }
    let db = open_with(&promoted.0, b).unwrap();
    assert!(verified(&db, ANN) && verified(&db, CAROL));
    let mut rounds = 0;
    while db.key_status().unwrap().finishing() {
        let _ = db
            .auth()
            .sign_up(&format!("r{rounds}@example.com"), PASSWORD)
            .unwrap();
        db.checkpoint_now().unwrap();
        rounds += 1;
        assert!(rounds < 10, "the re-key does not finish");
    }
}

/// A primary stopped after its re-key's switch, before the commit that
/// marks every collection: its next open commits the marks a realm lacks,
/// so a replica learns the switch in each one, and a section sealed under
/// the previous keys for a realm nothing else was written to is refused
/// there.
#[test]
fn test_a_primary_reopened_after_its_switch_marks_every_realm_for_its_replicas() {
    let d = dir("marks-at-open");
    let (a, b) = ([91u8; 32], [92u8; 32]);
    let key = |k: [u8; 32]| crate::Keys::secret(&mut k.clone());
    std::fs::create_dir_all(&d.0).unwrap();
    let (live, rep) = (d.0.join("live"), d.0.join("rep"));
    let (staff, staff_id, switched) = {
        let db = Database::builder(&live)
            .keys(key(a))
            .checkpoint_every(1 << 40)
            .open()
            .unwrap();
        db.define_realm("staff", crate::RealmPolicy::new()).unwrap();
        let staff = db
            .auth_realm("staff")
            .unwrap()
            .sign_up(BOB, PASSWORD)
            .unwrap();
        let staff_id = realm_id(&live);
        let _ = db.auth().sign_up(ANN, PASSWORD).unwrap();
        let _ = db.backup(d.0.join("backup")).unwrap();
        let _ = crate::restore(d.0.join("backup"), &rep, crate::RestorePoint::Latest).unwrap();
        let replica = Database::builder(&rep)
            .keys(key(a))
            .checkpoint_every(1 << 40)
            .open_replica()
            .unwrap();
        let _ = ship_to(&db, &replica).unwrap();
        replica.rekey(key(b)).unwrap();
        db.rekey_switch_only(&key(b)).unwrap();
        let switched = db.position().get();
        db.halt_for_test();
        (staff, staff_id, switched)
    };
    assert_eq!(realm_records_above(&live, switched, staff_id), 0);
    let db = Database::builder(&live)
        .keys(key(b))
        .checkpoint_every(1 << 40)
        .open()
        .unwrap();
    assert_eq!(realm_records_above(&live, switched, staff_id), 1);
    let _ = db.auth().sign_up(CAROL, PASSWORD).unwrap();
    {
        let replica = Database::builder(&rep)
            .keys(key(b))
            .checkpoint_every(1 << 40)
            .open_replica()
            .unwrap();
        assert_eq!(ship_to(&db, &replica).unwrap(), db.position());
    }
    let last = last_of(&rep);
    let old = crate::db::realm_keys(
        &crate::core::keys::Root {
            key: crate::core::keys::RootKey::from_bytes(a),
            ring: None,
            id: crate::core::keys::read_id(&rep.join("auth")).unwrap(),
        },
        staff_id,
    );
    let (_, body) = crate::auth::forged_session(&old, staff_id, last + 1, staff);
    append_record(&rep, &auth_record(last + 1, staff_id, &body));
    // The replica finished its re-key once every collection knew the
    // switch: no key opens the section now.
    assert!(matches!(
        Database::builder(&rep).keys(key(b)).open_replica(),
        Err(Error::KeyUnavailable)
    ));
}

/// A replica during its own re-key learns where its primary switched from
/// the first section under the new keys, in any one realm: it counts for
/// every realm and space, and is in its state record before the next
/// section is applied. A section under the previous keys for another
/// realm, next, is refused.
#[test]
fn test_a_replica_learns_the_switch_in_one_realm_for_all_of_them() {
    let d = dir("learn-for-all");
    let (a, b) = ([93u8; 32], [94u8; 32]);
    let key = |k: [u8; 32]| crate::Keys::secret(&mut k.clone());
    std::fs::create_dir_all(&d.0).unwrap();
    let (live, rep) = (d.0.join("live"), d.0.join("rep"));
    let db = Database::builder(&live)
        .keys(key(a))
        .checkpoint_every(1 << 40)
        .open()
        .unwrap();
    db.define_realm("staff", crate::RealmPolicy::new()).unwrap();
    let staff = db
        .auth_realm("staff")
        .unwrap()
        .sign_up(BOB, PASSWORD)
        .unwrap();
    let staff_id = realm_id(&live);
    let ann = db.auth().sign_up(ANN, PASSWORD).unwrap();
    let _ = db.backup(d.0.join("backup")).unwrap();
    let _ = crate::restore(d.0.join("backup"), &rep, crate::RestorePoint::Latest).unwrap();
    let replica = Database::builder(&rep)
        .keys(key(a))
        .checkpoint_every(1 << 40)
        .open_replica()
        .unwrap();
    assert_eq!(ship_to(&db, &replica).unwrap(), db.position());
    replica.rekey(key(b)).unwrap();
    let root = |k: [u8; 32], ring| crate::core::keys::Root {
        key: crate::core::keys::RootKey::from_bytes(k),
        ring,
        id: crate::core::keys::read_id(&rep.join("auth")).unwrap(),
    };
    let ring = crate::core::keys::read_ring(
        &rep.join("auth"),
        &crate::core::keys::RootKey::from_bytes(b),
    )
    .unwrap();
    let new_default = crate::db::realm_keys(&root(b, ring), DEFAULT_REALM.id);
    let old_staff = crate::db::realm_keys(&root(a, None), staff_id);
    assert_eq!(switched_on_disk(&rep, b), crate::core::state::NOT_SWITCHED);
    let next = replica.position().get() + 1;
    let (_, body) = crate::auth::forged_session(&new_default, DEFAULT_REALM.id, next, ann);
    let first: std::sync::Arc<[u8]> = auth_record(next, DEFAULT_REALM.id, &body).into();
    let (_, body) = crate::auth::forged_session(&old_staff, staff_id, next + 1, staff);
    let second: std::sync::Arc<[u8]> = auth_record(next + 1, staff_id, &body).into();
    // In one shipment: the first commits, the second is refused.
    assert!(replica.database().receive(vec![first, second]).is_err());
    assert_eq!(replica.position().get(), next);
    assert_eq!(switched_on_disk(&rep, b), next);
}

/// After a re-key's switch the previous log seal keys are gone, from the
/// key ring and from the engines, while the previous file keys stay for
/// values at rest until the re-key finishes.
/// A re-key this version began, found without its state record: a backup
/// taken while it was finishing, restored with `restore_unauthenticated`,
/// and the directory with its state record lost. The key ring shows the
/// re-key is this version's (its previous seal keys are zero), so neither
/// is refused as an earlier version's: `reauthenticate` takes both, and the
/// re-key finishes with every account and page.
#[test]
fn test_a_rekey_this_version_began_is_taken_without_its_state_record() {
    let d = dir("own-rekey");
    let (a, b) = ([65u8; 32], [66u8; 32]);
    let key = |k: [u8; 32]| crate::Keys::secret(&mut k.clone());
    std::fs::create_dir_all(&d.0).unwrap();
    let live = d.0.join("live");
    let lost = d.0.join("state-lost");
    let db = Database::builder(&live)
        .keys(key(a))
        .checkpoint_every(1 << 40)
        .open()
        .unwrap();
    let _ = db.auth().sign_up(ANN, PASSWORD).unwrap();
    db.commit(|tx| {
        for i in 0..20 {
            let _ = tx.content().create(
                crate::Entity::new("page")
                    .field("body", "ok words")
                    .path(format!("/p/{i}")),
            )?;
        }
        Ok(())
    })
    .unwrap();
    db.checkpoint_now().unwrap();
    db.rekey_switch_only(&key(b)).unwrap();
    let _ = db.backup(d.0.join("backup")).unwrap();
    image_of(&live, &lost);
    drop(db);
    for name in [
        crate::core::state::STATE_FILE,
        crate::core::state::STATE_REKEYED,
    ] {
        let _ = std::fs::remove_file(lost.join("auth").join(name));
    }
    let restored = d.0.join("restored");
    let _ =
        crate::restore_unauthenticated(d.0.join("backup"), &restored, crate::RestorePoint::Latest)
            .unwrap();
    for (case, path) in [("restored", &restored), ("state lost", &lost)] {
        let ring = crate::core::keys::read_ring(
            &path.join("auth"),
            &crate::core::keys::RootKey::from_bytes(b),
        )
        .unwrap()
        .unwrap();
        assert!(
            !ring.retiring.is_empty(),
            "{case}: the re-key is unfinished"
        );
        match open_with(path, b) {
            Err(Error::RekeyUnfinished { .. }) => panic!("{case}: refused as unfinished"),
            Err(_) => {}
            Ok(_) => panic!("{case}: opened without reauthenticate"),
        }
        let _ = crate::reauthenticate(path, key(b)).unwrap();
        let db = open_with(path, b).unwrap();
        let mut rounds = 0;
        while db.key_status().unwrap().finishing() {
            db.checkpoint_now().unwrap();
            rounds += 1;
            assert!(rounds < 10, "{case}: the re-key does not finish");
        }
        assert!(verified(&db, ANN), "{case}");
        let content = db.content();
        for i in 0..20 {
            let route = content
                .resolve_draft(crate::DEFAULT_SITE, &format!("/p/{i}"))
                .unwrap()
                .unwrap();
            assert!(content.draft(route.entity()).unwrap().is_some(), "{case}");
        }
    }
}

/// The count before the previous keys go, on its own. A directory 0.9.56
/// or 0.9.55 restored from a backup taken during its re-key (the content
/// pass had not finished) is opened past the check for such a re-key, and
/// every space's pass is made to say it is done, with its sealed mark
/// written although values are still under the previous key. The count of
/// each store still finds them, so the ring keeps it, the pass runs again,
/// and every page reads once the re-key has finished.
#[test]
fn test_the_previous_keys_stay_while_a_store_still_holds_values_under_them() {
    const PAGES: usize = 2100;
    let fixtures = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures");
    for version in ["0.9.56", "0.9.55"] {
        let d = dir(&format!("count-{version}"));
        copy_dir(
            &fixtures.join(format!("restored-{version}-rekey-pass")),
            &d.0,
        );
        let db =
            Database::open_accepting_unchecked(&d.0, crate::Keys::secret(&mut [2u8; 32])).unwrap();
        db.pretend_content_passes_done();
        let mut rounds = 0;
        while db.key_status().unwrap().finishing() {
            db.checkpoint_now().unwrap();
            rounds += 1;
            assert!(rounds < 50, "{version}: the re-key does not finish");
        }
        let content = db.content();
        let read = (0..PAGES)
            .filter(|i| {
                content
                    .resolve_draft(crate::DEFAULT_SITE, &format!("/{}/{}", i / 500, i % 500))
                    .unwrap()
                    .and_then(|route| content.draft(route.entity()).unwrap())
                    .is_some_and(|entry| format!("{entry:?}").contains("ok words"))
            })
            .count();
        assert_eq!(read, PAGES, "{version}");
    }
}

#[test]
fn test_the_previous_seal_keys_leave_at_the_switch() {
    let d = dir("seal-at-switch");
    let (a, b) = ([95u8; 32], [96u8; 32]);
    let db = Database::builder(&d.0)
        .keys(crate::Keys::secret(&mut a.clone()))
        .checkpoint_every(1 << 40)
        .open()
        .unwrap();
    db.define_realm("staff", crate::RealmPolicy::new()).unwrap();
    let _ = db.auth().sign_up(ANN, PASSWORD).unwrap();
    db.rekey_switch_only(&crate::Keys::secret(&mut b.clone()))
        .unwrap();
    let ring = crate::core::keys::read_ring(
        &d.0.join("auth"),
        &crate::core::keys::RootKey::from_bytes(b),
    )
    .unwrap()
    .unwrap();
    assert!(!ring.retiring.is_empty());
    for (collection, keys) in &ring.retiring {
        assert!(keys.seal_key().is_none(), "ring, collection {collection}");
        assert!(keys.file.iter().any(|b| *b != 0), "collection {collection}");
    }
    assert!(!db.previous_seal_key_held());
}

/// During a re-key, after its switch, the data key file from before the
/// switch put back is refused, and so is one slot of it put into the
/// current file: only the current file key opens a slot from then on.
#[test]
fn test_a_data_key_file_or_slot_from_before_the_switch_is_refused() {
    let d = dir("keys-file-before-switch");
    let (a, b) = ([97u8; 32], [98u8; 32]);
    let file = d.0.join("auth").join("account-keys");
    let saved = {
        let db = Database::builder(&d.0)
            .keys(crate::Keys::secret(&mut a.clone()))
            .checkpoint_every(1 << 40)
            .open()
            .unwrap();
        let _ = db.auth().sign_up(ANN, PASSWORD).unwrap();
        db.checkpoint_now().unwrap();
        let saved = std::fs::read(&file).unwrap();
        db.rekey_switch_only(&crate::Keys::secret(&mut b.clone()))
            .unwrap();
        db.halt_for_test();
        saved
    };
    let now = std::fs::read(&file).unwrap();
    assert_eq!(saved.len(), now.len());
    assert_ne!(saved[..16], now[..16]);
    // The whole file.
    let whole = Dir(d.0.with_extension("whole"));
    copy_dir(&d.0, &whole.0);
    std::fs::write(whole.0.join("auth").join("account-keys"), &saved).unwrap();
    assert!(matches!(
        open_with(&whole.0, b),
        Err(Error::WrittenByOlderVersion { what }) if what.starts_with("the data key file")
    ));
    // Ann's slot alone, in the current file.
    let slot = Dir(d.0.with_extension("slot"));
    copy_dir(&d.0, &slot.0);
    let mut spliced = now.clone();
    spliced[16..].copy_from_slice(&saved[16..]);
    std::fs::write(slot.0.join("auth").join("account-keys"), &spliced).unwrap();
    match open_with(&slot.0, b) {
        Err(err) => println!("refused: {err:?}"),
        Ok(db) => assert!(
            !verified(&db, ANN),
            "a slot under the previous file key opened"
        ),
    }
    // As left, it opens.
    assert!(verified(&open_with(&d.0, b).unwrap(), ANN));
}

/// A re-key stopped after its key ring lost the previous keys, before the
/// account store's row said the re-key finished: the next open completes
/// the mark, so a ring saved during the re-key and put back after is
/// refused, with the state record from then or without it.
#[test]
fn test_a_finished_mark_a_stop_left_out_is_completed_at_the_next_open() {
    use std::panic::{AssertUnwindSafe, catch_unwind};
    let d = dir("finished-at-open");
    let (a, b) = ([99u8; 32], [100u8; 32]);
    let key = |k: [u8; 32]| crate::Keys::secret(&mut k.clone());
    let ring = d.0.join("auth").join("keyring");
    {
        let db = Database::builder(&d.0)
            .keys(key(a))
            .checkpoint_every(1 << 40)
            .open()
            .unwrap();
        let _ = db.auth().sign_up(ANN, PASSWORD).unwrap();
        crate::stop::set("rekey.switched");
        let run = catch_unwind(AssertUnwindSafe(|| db.rekey(key(b))));
        assert!(run.is_err(), "the switch not reached");
        db.halt_for_test();
    }
    let during = std::fs::read(&ring).unwrap();
    let record = d.0.join("auth").join("state");
    let record_during = std::fs::read(&record).unwrap();
    {
        let db = Database::builder(&d.0)
            .keys(key(b))
            .checkpoint_every(1 << 40)
            .open()
            .unwrap();
        crate::stop::set("retire.ring");
        let run = catch_unwind(AssertUnwindSafe(|| {
            db.checkpoint_now()?;
            db.checkpoint_now()
        }));
        assert!(
            run.is_err(),
            "the ring without the previous keys not reached"
        );
        db.halt_for_test();
    }
    assert_ne!(std::fs::read(&ring).unwrap(), during);
    assert!(
        get(&accounts(&d.0), b"\0meta/state").is_some(),
        "the row is there"
    );
    {
        let db = open_with(&d.0, b).unwrap();
        assert!(verified(&db, ANN));
        assert!(!db.key_status().unwrap().finishing());
        let _ = db.auth().sign_up(CAROL, PASSWORD).unwrap();
        db.checkpoint_now().unwrap();
    }
    std::fs::write(&ring, &during).unwrap();
    assert!(ring_refused(&open_with(&d.0, b)));
    // With the state record from then too, the account store's row says it.
    std::fs::write(&record, &record_during).unwrap();
    let opened = open_with(&d.0, b);
    assert!(ring_refused(&opened), "{:?}", opened.map(|_| ()));
}

/// A replica during its own re-key whose first record under the new keys
/// holds only a content section learns the switch from it, for its realms
/// as well: a section under the previous keys for the default realm,
/// next, is refused.
#[test]
fn test_a_replica_learns_the_switch_from_a_content_section() {
    let d = dir("learn-from-content");
    let (a, b) = ([101u8; 32], [102u8; 32]);
    let key = |k: [u8; 32]| crate::Keys::secret(&mut k.clone());
    std::fs::create_dir_all(&d.0).unwrap();
    let (live, rep) = (d.0.join("live"), d.0.join("rep"));
    let db = Database::builder(&live)
        .keys(key(a))
        .checkpoint_every(1 << 40)
        .open()
        .unwrap();
    let ann = db.auth().sign_up(ANN, PASSWORD).unwrap();
    let _ = db.backup(d.0.join("backup")).unwrap();
    let _ = crate::restore(d.0.join("backup"), &rep, crate::RestorePoint::Latest).unwrap();
    let replica = Database::builder(&rep)
        .keys(key(a))
        .checkpoint_every(1 << 40)
        .open_replica()
        .unwrap();
    assert_eq!(ship_to(&db, &replica).unwrap(), db.position());
    replica.rekey(key(b)).unwrap();
    db.rekey_switch_only(&key(b)).unwrap();
    let _ = db
        .content()
        .create(
            crate::Entity::new("page")
                .field("body", "ok words")
                .path("/a"),
        )
        .unwrap();
    let next = db.position().get();
    assert_eq!(ship_to(&db, &replica).unwrap(), db.position());
    assert_eq!(switched_on_disk(&rep, b), next);
    let old = crate::db::realm_keys(
        &crate::core::keys::Root {
            key: crate::core::keys::RootKey::from_bytes(a),
            ring: None,
            id: crate::core::keys::read_id(&rep.join("auth")).unwrap(),
        },
        DEFAULT_REALM.id,
    );
    let (_, body) = crate::auth::forged_session(&old, DEFAULT_REALM.id, next + 1, ann);
    let forged: std::sync::Arc<[u8]> = auth_record(next + 1, DEFAULT_REALM.id, &body).into();
    assert!(replica.database().receive(vec![forged]).is_err());
    assert_eq!(replica.position().get(), next);
}
