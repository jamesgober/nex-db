//! Times a restore's pass: accounts whose password changed after the
//! restore point, applied again when the restored database opens.
#![cfg(all(feature = "auth", feature = "content"))]

use std::time::Instant;

use nex_db::{AccountId, Database, RestorePoint};

fn pass_seconds(accounts: usize, rounds: usize) -> f64 {
    let root = std::env::temp_dir().join(format!("nex-pass-time-{accounts}-{rounds}"));
    let _ = std::fs::remove_dir_all(&root);
    let (dir, backup, into) = (root.join("db"), root.join("backup"), root.join("into"));
    let point = {
        let db = Database::builder(&dir).open().unwrap();
        let hash = db.auth().hash_password("a long password").unwrap();
        let ids: Vec<AccountId> = db
            .commit(|tx| {
                (0..accounts)
                    .map(|n| tx.auth().create_account(&format!("u{n}"), &hash))
                    .collect()
            })
            .unwrap();
        let point = db.backup(&backup).unwrap().position();
        let other = db.auth().hash_password("another long password").unwrap();
        for _ in 0..rounds {
            db.commit(|tx| {
                for id in &ids {
                    tx.auth().set_password(*id, &other)?;
                }
                Ok(())
            })
            .unwrap();
        }
        let _ = db.backup(&backup).unwrap();
        point
    };
    let _ = nex_db::restore(&backup, &into, RestorePoint::Position(point)).unwrap();
    let started = Instant::now();
    let opened = Database::open(&into);
    let took = started.elapsed().as_secs_f64();
    match opened {
        Ok(db) => drop(db),
        Err(e) => println!("PASSTIME refused: {e}"),
    }
    let _ = std::fs::remove_dir_all(&root);
    took
}

#[test]
fn diag_pass_time() {
    for (accounts, rounds) in [(1000, 110), (1000, 440), (10_000, 110), (1000, 1760)] {
        let s = pass_seconds(accounts, rounds);
        println!(
            "PASSTIME accounts {accounts} rounds {rounds} records {}: open {s:.2} s",
            accounts * rounds
        );
    }
}
