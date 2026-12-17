//! Read hits allocate nothing: a session check, a route lookup, and a read
//! of a published entry already read once, counted by a counting allocator.
//! With `split-auth`, a session check through the auth process allocates
//! nothing in the application either.
//!
//! Runs without the test harness, so nothing else in the process allocates
//! while it counts.

use mod_alloc::{ModAlloc, Profiler};
use nex_db::{DEFAULT_SITE, Database, Entity, SessionSpec, Validation};

#[global_allocator]
static GLOBAL: ModAlloc = ModAlloc::new();

const ROUNDS: u64 = 1_000;

/// Allocations `f` makes over [`ROUNDS`] calls, after one call to warm up:
/// the fewest of three windows. The count is of the whole process, so a
/// background thread that runs during one window (a scheduler, a busy
/// machine's late wake-up) adds to it; an allocation per call shows in
/// every window.
fn allocations(mut f: impl FnMut()) -> u64 {
    f();
    (0..3)
        .map(|_| {
            let profiler = Profiler::start();
            for _ in 0..ROUNDS {
                f();
            }
            profiler.stop().alloc_count
        })
        .min()
        .unwrap_or(u64::MAX)
}

fn temp_dir(name: &str) -> std::path::PathBuf {
    std::env::temp_dir().join(format!(
        "nex-db-alloc-{name}-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ))
}

/// Before 0.8 each split check made 4 allocations in the application (the
/// request frame, its growth, the slot it waited in, and the reply's
/// buffer), all freed unwiped. Now a thread reuses them.
#[cfg(feature = "split-auth")]
fn split() {
    let dir = temp_dir("split");
    {
        let db = Database::builder(&dir)
            .auth(nex_db::AuthMode::separate_process())
            .open()
            .unwrap();
        let password = db.auth().hash_password("alloc password").unwrap();
        let account = db
            .auth()
            .create_account("alloc@example.com", &password)
            .unwrap();
        let token = db
            .auth()
            .issue_session(account, SessionSpec::web())
            .unwrap();
        // 1,000 round trips give the watchdog and the scheduler time to
        // run, which the fewest of three windows leaves out.
        let validate = allocations(|| {
            let v = db.auth().validate(token.as_str()).unwrap();
            assert!(matches!(v, Validation::Valid(_)));
        });
        println!("allocations per {ROUNDS} split reads: validate {validate}");
        assert_eq!(validate, 0, "a split validate allocates");
    }
    let _ = std::fs::remove_dir_all(&dir);
}

/// `Memory::session_bytes` (0.9.38) follows the heap the session table
/// takes: sessions issued, then half of them revoked (their tombstones
/// stay), against what the counting allocator says the database holds
/// after it, less the tokens, which are the caller's.
fn session_bytes() {
    const N: usize = 20_000;
    let dir = temp_dir("session-bytes");
    {
        let db = Database::open(&dir).unwrap();
        let password = db.auth().hash_password("alloc password").unwrap();
        let accounts: Vec<_> = (0..20)
            .map(|i| {
                db.auth()
                    .create_account(&format!("held{i}@example.com"), &password)
                    .unwrap()
            })
            .collect();
        // Compactions before and after: the stores' write buffers are empty
        // at both ends, so what the heap holds more is the session table's
        // and the log's.
        db.compact().unwrap();
        let before = db.memory().session_bytes();
        // The allocator's own figures at both ends: what the heap holds
        // more, from every thread.
        let start = GLOBAL.snapshot().current_bytes;
        let mut tokens = Vec::with_capacity(N);
        for chunk in 0..N / 1_000 {
            let account = accounts[chunk % accounts.len()];
            let issued = db
                .commit(|tx| {
                    (0..1_000)
                        .map(|_| tx.auth().issue_session(account, SessionSpec::web()))
                        .collect::<nex_db::Result<Vec<_>>>()
                })
                .unwrap();
            tokens.extend(issued);
        }
        for token in tokens.iter().step_by(2) {
            assert!(db.auth().revoke(token).unwrap());
        }
        db.compact().unwrap();
        let held = GLOBAL.snapshot().current_bytes.saturating_sub(start);
        let tokens_bytes =
            (tokens.capacity() * std::mem::size_of::<nex_db::Token>() + tokens.len() * 48) as u64;
        let heap = held.saturating_sub(tokens_bytes);
        let memory = db.memory();
        assert_eq!(memory.sessions(), N);
        let counted = (memory.session_bytes() - before) as u64;
        println!(
            "session_bytes: {N} sessions, half revoked: {} bytes counted, {} bytes of heap held ({} and {} per entry)",
            counted,
            heap,
            counted / N as u64,
            heap / N as u64
        );
        let start = std::time::Instant::now();
        for _ in 0..100 {
            let _ = std::hint::black_box(db.memory());
        }
        println!(
            "Database::memory with {N} session entries: {:?} a reading",
            start.elapsed() / 100
        );
        // The rest of the heap held is the log's and the stores' indexes.
        assert!(
            counted <= heap && counted >= heap / 2,
            "session_bytes {counted} against {heap} held"
        );
    }
    let _ = std::fs::remove_dir_all(&dir);
}

fn main() {
    #[cfg(feature = "split-auth")]
    if nex_db::serve_auth_process().unwrap() {
        return;
    }
    let dir = temp_dir("embedded");
    {
        let db = Database::open(&dir).unwrap();
        let password = db.auth().hash_password("alloc password").unwrap();
        let account = db
            .auth()
            .create_account("alloc@example.com", &password)
            .unwrap();
        let token = db
            .auth()
            .issue_session(account, SessionSpec::web())
            .unwrap();
        let rid = db
            .content()
            .create(Entity::new("page").field("title", "Hello").path("/hello"))
            .unwrap();
        let _ = db.content().publish(rid).unwrap();

        let validate = allocations(|| {
            let v = db.auth().validate(token.as_str()).unwrap();
            assert!(matches!(v, Validation::Valid(_)));
        });
        let resolve = allocations(|| {
            let route = db.content().resolve(DEFAULT_SITE, "/hello").unwrap();
            assert!(route.is_some());
        });
        let get = allocations(|| {
            let entry = db.content().get(rid).unwrap();
            assert!(entry.is_some());
        });
        // Version 1, every other byte zero: well formed, never issued.
        let stranger = format!("AQAA{}", "A".repeat(44));
        let unknown = allocations(|| {
            let v = db.auth().validate(stranger.as_str()).unwrap();
            assert!(matches!(v, Validation::Unknown));
        });
        println!(
            "allocations per {ROUNDS} reads: validate {validate}, unknown token {unknown}, \
             resolve {resolve}, get {get}"
        );
        assert_eq!(validate, 0, "validate allocates");
        assert_eq!(unknown, 0, "validate of an unknown token allocates");
        assert_eq!(resolve, 0, "resolve allocates");
        assert_eq!(get, 0, "a cached get allocates");
    }
    let _ = std::fs::remove_dir_all(&dir);
    session_bytes();
    #[cfg(feature = "split-auth")]
    split();
    println!("alloc: ok");
}
