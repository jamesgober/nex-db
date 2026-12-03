//! Readers see a commit whole or not at all.
//!
//! One writer replaces the entity at a path in one commit (delete the old
//! entity, create a new one at the same path) while readers resolve the
//! path and read what it points to. A route must never point at an entity
//! the same read cannot find.

use std::{
    path::PathBuf,
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicUsize, Ordering},
    },
    thread,
};

use nex_db::{DEFAULT_SITE, Database, Entity};

struct TempDir(PathBuf);

impl TempDir {
    fn new(name: &str) -> Self {
        TempDir(std::env::temp_dir().join(format!(
            "nex-db-visibility-{name}-{}-{}",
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

const PATH: &str = "/conversation";
const REWRITES: usize = 400;
const READERS: usize = 4;

#[test]
fn test_a_path_rewritten_in_one_commit_is_never_seen_half_applied() {
    let dir = TempDir::new("rewrite");
    let db = Arc::new(Database::open(&dir.0).unwrap());
    let first = db
        .content()
        .create(Entity::new("page").field("title", "0").path(PATH))
        .unwrap();
    let _ = db.content().publish(first).unwrap();
    let done = Arc::new(AtomicBool::new(false));
    let reads = Arc::new(AtomicUsize::new(0));
    let readers: Vec<_> = (0..READERS)
        .map(|_| {
            let db = Arc::clone(&db);
            let done = Arc::clone(&done);
            let reads = Arc::clone(&reads);
            thread::spawn(move || {
                let mut broken = Vec::new();
                while !done.load(Ordering::Acquire) {
                    let seen = db
                        .read(|r| {
                            let content = r.content();
                            Ok(match content.resolve(DEFAULT_SITE, PATH)? {
                                Some(route) => {
                                    Some((route.entity(), content.get(route.entity())?.is_some()))
                                }
                                None => None,
                            })
                        })
                        .unwrap();
                    let _ = reads.fetch_add(1, Ordering::Relaxed);
                    match seen {
                        Some((_, true)) => {}
                        Some((entity, false)) => broken.push(format!("route to {entity}")),
                        None => broken.push("no route".to_owned()),
                    }
                }
                broken
            })
        })
        .collect();
    let mut current = first;
    for n in 1..=REWRITES {
        let old = current;
        current = db
            .commit(|tx| {
                let mut content = tx.content();
                content.delete(old)?;
                let new = content.create(
                    Entity::new("page")
                        .field("title", n.to_string().as_str())
                        .path(PATH),
                )?;
                let _ = content.publish(new)?;
                Ok(new)
            })
            .unwrap();
    }
    done.store(true, Ordering::Release);
    let broken: Vec<String> = readers
        .into_iter()
        .flat_map(|reader| reader.join().unwrap())
        .collect();
    let reads = reads.load(Ordering::Relaxed);
    assert!(reads > 0);
    assert!(
        broken.is_empty(),
        "{} of {reads} reads saw a commit half applied, first: {}",
        broken.len(),
        broken[0]
    );
    // The last commit, whole.
    let route = db.content().resolve(DEFAULT_SITE, PATH).unwrap().unwrap();
    assert_eq!(route.entity(), current);
    assert!(db.content().get(current).unwrap().is_some());
}
