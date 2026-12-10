//! `Keys::vault`: the root key from the operating system's credential
//! store. Windows stores the test key with `cmdkey`; on Linux the test runs
//! itself again with `$CREDENTIALS_DIRECTORY` set to a directory of its own,
//! as systemd sets it for a service. On macOS a Keychain item another
//! program stored (the `security` tool) needs approval before this one
//! reads it, which no one gives in a test: there the test checks that such
//! an item, a missing name, and refused names keep the database closed at
//! once. key-vault's own tests read the Keychain with an item they store.

#![cfg(feature = "vault")]

use std::path::PathBuf;
use std::process::Command;

use nex_db::{Database, Error, Keys};

struct TempDir(PathBuf);

impl TempDir {
    fn new(name: &str) -> Self {
        let dir = TempDir(std::env::temp_dir().join(format!(
            "nex-db-vault-{name}-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        )));
        std::fs::create_dir_all(&dir.0).unwrap();
        dir
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// A secret stored under `name` in this platform's store, removed on drop.
#[cfg(not(target_os = "macos"))]
struct Stored {
    name: String,
}

#[cfg(not(target_os = "macos"))]
impl Stored {
    fn new(name: &str, secret: &str) -> Stored {
        store(name, secret);
        Stored { name: name.into() }
    }
}

#[cfg(not(target_os = "macos"))]
impl Drop for Stored {
    fn drop(&mut self) {
        remove(&self.name);
    }
}

#[cfg(windows)]
fn store(name: &str, secret: &str) {
    let status = Command::new("cmdkey")
        .arg(format!("/generic:{name}"))
        .arg("/user:nex-db-test")
        .arg(format!("/pass:{secret}"))
        .output()
        .unwrap()
        .status;
    assert!(status.success(), "cmdkey could not store {name}");
}

#[cfg(windows)]
fn remove(name: &str) {
    let _ = Command::new("cmdkey")
        .arg(format!("/delete:{name}"))
        .output();
}

/// A systemd credential: a file in `$CREDENTIALS_DIRECTORY`, with the
/// trailing newline a file written by hand usually has.
#[cfg(all(unix, not(target_os = "macos")))]
fn store(name: &str, secret: &str) {
    let dir = std::env::var_os("CREDENTIALS_DIRECTORY").unwrap();
    std::fs::write(PathBuf::from(dir).join(name), format!("{secret}\n")).unwrap();
}

#[cfg(all(unix, not(target_os = "macos")))]
fn remove(name: &str) {
    if let Some(dir) = std::env::var_os("CREDENTIALS_DIRECTORY") {
        let _ = std::fs::remove_file(PathBuf::from(dir).join(name));
    }
}

/// A database created with a key in the store opens with that key again,
/// and with nothing else: another stored key, a missing name, a name the
/// store cannot hold, a secret that is not 64 hexadecimal characters, or
/// the key file the default would look for.
#[cfg(not(target_os = "macos"))]
fn opens_with_its_key_only() {
    let t = TempDir::new("opens");
    let id = std::process::id();
    let name = format!("nex-db-test-{id}.site");
    let _key = Stored::new(&name, &"3a".repeat(32));
    let other = format!("nex-db-test-{id}.other");
    let _other = Stored::new(&other, &"5c".repeat(32));
    let short = format!("nex-db-test-{id}.short");
    let _short = Stored::new(&short, &"5c".repeat(31));

    let db = Database::builder(&t.0)
        .keys(Keys::vault(&name))
        .open()
        .unwrap();
    drop(db);
    let db = Database::builder(&t.0)
        .keys(Keys::vault(&name))
        .open()
        .unwrap();
    drop(db);

    let refused = |keys: Keys| {
        let opened = Database::builder(&t.0).keys(keys.clone()).open();
        assert!(
            matches!(opened, Err(Error::KeyUnavailable)),
            "{keys:?} opened the database or failed otherwise"
        );
    };
    refused(Keys::vault(&other));
    refused(Keys::vault(format!("nex-db-test-{id}.missing")));
    refused(Keys::vault("nex-db/site"));
    refused(Keys::vault(""));
    refused(Keys::vault(&short));
    refused(Keys::in_directory());

    // Still opens with its own key afterwards.
    drop(
        Database::builder(&t.0)
            .keys(Keys::vault(&name))
            .open()
            .unwrap(),
    );
    assert_eq!(format!("{:?}", Keys::vault("a.b")), "Keys::vault(a.b)");
}

/// With split auth the auth process reads the store itself: the
/// application process loads no key, and the wrong name keeps the database
/// closed.
#[cfg(all(feature = "split-auth", not(target_os = "macos")))]
fn split_auth_reads_the_store_in_the_auth_process() {
    use nex_db::AuthMode;
    let t = TempDir::new("split");
    let id = std::process::id();
    let name = format!("nex-db-test-{id}.split");
    let _key = Stored::new(&name, &"6d".repeat(32));
    let before = nex_db::root_keys_loaded();
    for _ in 0..2 {
        drop(
            Database::builder(&t.0)
                .keys(Keys::vault(&name))
                .auth(AuthMode::separate_process())
                .open()
                .unwrap(),
        );
    }
    assert_eq!(nex_db::root_keys_loaded(), before);
    assert!(matches!(
        Database::builder(&t.0)
            .keys(Keys::vault(format!("nex-db-test-{id}.missing")))
            .auth(AuthMode::separate_process())
            .open(),
        Err(Error::KeyUnavailable)
    ));
    // The same key opens it embedded.
    drop(
        Database::builder(&t.0)
            .keys(Keys::vault(&name))
            .open()
            .unwrap(),
    );
}

/// The tests, run in a process that can reach the store.
#[cfg(not(target_os = "macos"))]
fn run_all() {
    opens_with_its_key_only();
    eprintln!("test a vault key opens its database and nothing else does ... ok");
    #[cfg(feature = "split-auth")]
    {
        split_auth_reads_the_store_in_the_auth_process();
        eprintln!("test split auth reads the store in the auth process ... ok");
    }
}

/// Its own `main` (no test harness): with split auth this binary is also
/// the auth process.
fn main() {
    #[cfg(feature = "split-auth")]
    if nex_db::serve_auth_process().unwrap() {
        return;
    }
    // A store that waits for an answer no one gives (a Keychain prompt on
    // a machine with no one at it) fails the test in minutes instead of
    // holding it until the job's own limit.
    let _ = std::thread::spawn(|| {
        std::thread::sleep(std::time::Duration::from_secs(300));
        eprintln!("keys_vault: no result in 5 minutes; the credential store is waiting");
        std::process::exit(2);
    });
    run();
}

#[cfg(windows)]
fn run() {
    run_all();
}

/// What needs no stored item: a name the Keychain does not hold, and names
/// refused before the Keychain is asked, keep the database closed.
#[cfg(target_os = "macos")]
fn run() {
    let t = TempDir::new("macos");
    let missing = format!("nex-db-test-{}.missing", std::process::id());
    for keys in [
        Keys::vault(missing),
        Keys::vault(""),
        Keys::vault("nex-db/site"),
    ] {
        let opened = Database::builder(&t.0).keys(keys.clone()).open();
        assert!(
            matches!(opened, Err(Error::KeyUnavailable)),
            "{keys:?} opened the database or failed otherwise"
        );
    }
    eprintln!("test a name the Keychain does not hold is KeyUnavailable ... ok");

    // An item the `security` tool stored trusts only that tool: the read
    // needs approval, and is refused at once instead of waiting for it.
    let name = format!("nex-db-test-{}.approval", std::process::id());
    let stored = Command::new("security")
        .args([
            "add-generic-password",
            "-s",
            &name,
            "-a",
            "nex-db-test",
            "-w",
            &"ab".repeat(32),
        ])
        .output()
        .unwrap()
        .status;
    assert!(stored.success(), "security could not store {name}");
    let opened = Database::builder(&t.0)
        .keys(Keys::vault(name.clone()))
        .open();
    let _ = Command::new("security")
        .args(["delete-generic-password", "-s", &name])
        .output();
    assert!(
        matches!(opened, Err(Error::KeyUnavailable)),
        "an item that needs approval opened the database or failed otherwise"
    );
    eprintln!("test an item that needs approval is KeyUnavailable at once ... ok");
}

/// On Linux the tests run again in a child with `$CREDENTIALS_DIRECTORY`
/// set, as a service started by systemd has it.
#[cfg(all(unix, not(target_os = "macos")))]
fn run() {
    if std::env::var_os("NEX_VAULT_CHILD").is_some() {
        run_all();
        return;
    }
    let creds = TempDir::new("credentials");
    let output = Command::new(std::env::current_exe().unwrap())
        .env("NEX_VAULT_CHILD", "1")
        .env("CREDENTIALS_DIRECTORY", &creds.0)
        .output()
        .unwrap();
    eprint!("{}", String::from_utf8_lossy(&output.stderr));
    assert!(output.status.success(), "the tests failed");
    // Without the variable the store cannot be reached: the key is
    // unavailable, not a panic.
    if std::env::var_os("CREDENTIALS_DIRECTORY").is_none() {
        let t = TempDir::new("unset");
        assert!(matches!(
            Database::builder(&t.0)
                .keys(Keys::vault("nex-db-test.unset"))
                .open(),
            Err(Error::KeyUnavailable)
        ));
        eprintln!("test an unset credential directory is KeyUnavailable ... ok");
    }
}
