//! Times a restore's pass: accounts whose password changed after the
//! restore point, applied again when the restored database opens.
#![cfg(all(feature = "auth", feature = "content"))]

use std::time::Instant;

use nex_db::{AccountId, Database, RestorePoint};

fn pass_seconds(accounts: usize, rounds: usize, every: u64) -> f64 {
    let root = std::env::temp_dir().join(format!("nex-pass-time-{accounts}-{rounds}"));
    let _ = std::fs::remove_dir_all(&root);
    let (dir, backup, into) = (root.join("db"), root.join("backup"), root.join("into"));
    let point = {
        let db = Database::builder(&dir).checkpoint_every(every).open().unwrap();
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
        // A backup every 40 rounds: a later backup follows only while the
        // log still holds what came after the one before.
        for round in 0..rounds {
            if round > 0 && round % 40 == 0 {
                if let Err(e) = db.backup(&backup) {
                    println!("PASSTIME backup at round {round}: {e}");
                    return f64::NAN;
                }
            }
            db.commit(|tx| {
                for id in &ids {
                    tx.auth().set_password(*id, &other)?;
                }
                Ok(())
            })
            .unwrap();
        }
        if let Err(e) = db.backup(&backup) {
            println!("PASSTIME last backup: {e}");
            return f64::NAN;
        }
        point
    };
    let _ = nex_db::restore(&backup, &into, RestorePoint::Position(point)).unwrap();
    let kept: u64 = std::fs::read_dir(into.join("core").join("reapply"))
        .map(|d| d.flatten().filter_map(|e| e.metadata().ok()).map(|m| m.len()).sum())
        .unwrap_or(0);
    println!("PASSTIME kept aside {} MiB", kept >> 20);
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
    // The default interval first, as far as a backup directory follows it;
    // then a long interval, for passes past what the default keeps.
    let mib = 1u64 << 20;
    for (accounts, rounds, every) in [
        (1000, 110, 64 * mib),
        (1000, 200, 64 * mib),
        (1000, 440, 16 * 1024 * mib),
        (1000, 1760, 16 * 1024 * mib),
        (10_000, 110, 16 * 1024 * mib),
    ] {
        let s = pass_seconds(accounts, rounds, every);
        println!(
            "PASSTIME accounts {accounts} rounds {rounds} records {} interval {} MiB: open {s:.2} s",
            accounts * rounds,
            every / mib
        );
    }
}
