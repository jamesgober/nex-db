//! How many changes after a restore point make the first open's pass
//! larger than one commit may be (16 MiB), and what that open answers.
#![cfg(all(feature = "auth", feature = "content"))]

use nex_db::{AccountId, Database, RestorePoint, SessionSpec, Validation};

const MIB: u64 = 1 << 20;

fn setup(name: &str) -> (std::path::PathBuf, Database) {
    let root = std::env::temp_dir().join(format!("nex-pass-size-{name}"));
    let _ = std::fs::remove_dir_all(&root);
    let db = Database::builder(root.join("db"))
        .checkpoint_every(16 * 1024 * MIB)
        .open()
        .unwrap();
    (root, db)
}

fn accounts(db: &Database, n: usize) -> Vec<AccountId> {
    let hash = db.auth().hash_password("a long password").unwrap();
    let mut ids = Vec::with_capacity(n);
    for start in (0..n).step_by(5000) {
        let end = (start + 5000).min(n);
        ids.extend(
            db.commit(|tx| {
                (start..end)
                    .map(|k| tx.auth().create_account(&format!("u{k}"), &hash))
                    .collect::<nex_db::Result<Vec<_>>>()
            })
            .unwrap(),
        );
    }
    ids
}

fn restore_and_open(root: &std::path::Path, db: Database, point: nex_db::Position, what: &str) {
    if let Err(e) = db.backup(root.join("backup")) {
        println!("PASSSIZE {what}: later backup refused: {e}");
        return;
    }
    drop(db);
    let into = root.join("into");
    let _ = nex_db::restore(root.join("backup"), &into, RestorePoint::Position(point)).unwrap();
    let kept: u64 = std::fs::read_dir(into.join("core").join("reapply"))
        .map(|d| d.flatten().filter_map(|e| e.metadata().ok()).map(|m| m.len()).sum())
        .unwrap_or(0);
    let started = std::time::Instant::now();
    let opened = Database::open(&into);
    let took = started.elapsed().as_secs_f64();
    match opened {
        Ok(db) => {
            println!("PASSSIZE {what}: kept aside {} MiB, open ok in {took:.2} s", kept / MIB);
            drop(db);
        }
        Err(e) => {
            println!("PASSSIZE {what}: kept aside {} MiB, open refused in {took:.2} s: {e:?}", kept / MIB);
            // The way back: a restore to the latest point applies nothing.
            let latest = root.join("latest");
            let _ = nex_db::restore(root.join("backup"), &latest, RestorePoint::Latest).unwrap();
            let again = Database::open(&latest).map(|_| ());
            println!("PASSSIZE {what}: a restore to the latest point opens: {again:?}");
        }
    }
    let _ = std::fs::remove_dir_all(root);
}

fn password_changes(n: usize) {
    let (root, db) = setup(&format!("pw-{n}"));
    let ids = accounts(&db, n);
    let point = db.backup(root.join("backup")).unwrap().position();
    let other = db.auth().hash_password("another long password").unwrap();
    for chunk in ids.chunks(5000) {
        db.commit(|tx| {
            for id in chunk {
                tx.auth().set_password(*id, &other)?;
            }
            Ok(())
        })
        .unwrap();
    }
    restore_and_open(&root, db, point, &format!("{n} accounts, one password change each"));
}

fn sign_outs(n: usize) {
    let (root, db) = setup(&format!("so-{n}"));
    let per = 4;
    let ids = accounts(&db, n / per);
    let mut sessions = Vec::with_capacity(n);
    for chunk in ids.chunks(1000) {
        let tokens = db
            .commit(|tx| {
                let mut out = Vec::new();
                for id in chunk {
                    for _ in 0..per {
                        out.push((*id, tx.auth().issue_session(*id, SessionSpec::web())?));
                    }
                }
                Ok(out)
            })
            .unwrap();
        for (id, token) in tokens {
            match db.auth().validate(&token).unwrap() {
                Validation::Valid(s) => sessions.push((id, s.id())),
                other => panic!("{other:?}"),
            }
        }
    }
    let point = db.backup(root.join("backup")).unwrap().position();
    for chunk in sessions.chunks(1000) {
        db.commit(|tx| {
            for (id, session) in chunk {
                let _ = tx.auth().revoke_session(*id, *session)?;
            }
            Ok(())
        })
        .unwrap();
    }
    restore_and_open(&root, db, point, &format!("{n} sign-outs of sessions from before the point"));
}

#[test]
fn diag_pass_size() {
    for n in [50_000, 60_000, 70_000, 80_000, 90_000] {
        password_changes(n);
    }
    for n in [250_000, 300_000, 350_000] {
        sign_outs(n);
    }
}
