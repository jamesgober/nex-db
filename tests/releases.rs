//! Content releases: `create_release`, `add_to_release`, `publish_release`,
//! `schedule_release`, and the feature that enables them.

use std::{
    path::PathBuf,
    sync::{Arc, Mutex},
    time::{Duration, SystemTime},
};

use nex_db::{
    Action, DEFAULT_SITE, Database, Entity, EntityId, Error, Feature, Locale, Observer, Patch,
    ReleaseEvent, ReleaseId, ReleaseState, RestorePoint,
};

struct TempDir(PathBuf);

impl TempDir {
    fn new(name: &str) -> Self {
        TempDir(std::env::temp_dir().join(format!(
            "nex-db-releases-{name}-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(SystemTime::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        )))
    }

    fn at(&self, name: &str) -> PathBuf {
        self.0.join(name)
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// Collects the release runs the observer reports.
#[derive(Default, Clone)]
struct Runs(Arc<Mutex<Vec<ReleaseEvent>>>);

impl Observer for Runs {
    fn on_release(&self, event: &ReleaseEvent) {
        self.0.lock().unwrap().push(event.clone());
    }
}

impl Runs {
    fn all(&self) -> Vec<ReleaseEvent> {
        self.0.lock().unwrap().clone()
    }

    /// The runs reported, once there are at least `n` or after 10 s. A run
    /// is reported after its commit lands, so a release can read as run or
    /// failed a moment before its report arrives.
    fn wait(&self, n: usize) -> Vec<ReleaseEvent> {
        for _ in 0..200 {
            let all = self.all();
            if all.len() >= n {
                return all;
            }
            std::thread::sleep(Duration::from_millis(50));
        }
        self.all()
    }
}

fn open(path: &std::path::Path, runs: &Runs) -> Database {
    let db = Database::builder(path)
        .observer(runs.clone())
        .open()
        .unwrap();
    db.enable(Feature::Releases).unwrap();
    db
}

/// A draft page at `path`, not published.
fn draft(db: &Database, path: &str) -> EntityId {
    db.content()
        .create(Entity::new("page").field("title", path).path(path))
        .unwrap()
}

fn served(db: &Database, path: &str) -> bool {
    db.content().resolve(DEFAULT_SITE, path).unwrap().is_some()
}

fn state(db: &Database, id: ReleaseId) -> ReleaseState {
    db.content().release(id).unwrap().unwrap().state().clone()
}

/// The state of release `id` once it is no longer scheduled, waiting up to
/// a minute: a run of several MiB of drafts in a debug build on a busy
/// machine can take most of ten seconds.
fn settled(db: &Database, id: ReleaseId) -> ReleaseState {
    for _ in 0..1_200 {
        let now = state(db, id);
        if !matches!(now, ReleaseState::Scheduled { .. }) {
            return now;
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    state(db, id)
}

fn catalog_format(db: &std::path::Path) -> u16 {
    let bytes = std::fs::read(db.join("core").join("catalog.ckpt")).unwrap();
    u16::from_le_bytes([bytes[0], bytes[1]])
}

/// Releases are refused until enabled; enabling is reported, moves the
/// catalog to format 4, and survives a reopen.
#[test]
fn test_releases_are_refused_until_enabled() {
    let dir = TempDir::new("off");
    let path = dir.at("db");
    {
        let db = Database::open(&path).unwrap();
        assert!(!db.is_enabled(Feature::Releases));
        assert!(db.features().is_empty());
        let refused = db.content().create_release("launch");
        assert!(
            matches!(
                &refused,
                Err(Error::Invalid {
                    field: "releases",
                    ..
                })
            ),
            "{refused:?}"
        );
        assert_eq!(catalog_format(&path), 2);
        db.enable(Feature::Releases).unwrap();
        db.enable(Feature::Releases).unwrap();
        assert_eq!(catalog_format(&path), 4);
        assert_eq!(db.features(), vec![Feature::Releases]);
        db.enable(Feature::CommitKeys).unwrap();
        assert_eq!(db.features(), vec![Feature::CommitKeys, Feature::Releases]);
        assert!(db.commit_keys_enabled());
        assert_eq!(catalog_format(&path), 4);
    }
    let db = Database::open(&path).unwrap();
    assert!(db.is_enabled(Feature::Releases) && db.is_enabled(Feature::CommitKeys));
    assert!(db.content().create_release("launch").is_ok());
}

/// A release publishes and unpublishes its items in one commit, and is
/// then published: it cannot be changed or published again.
#[test]
fn test_a_release_publishes_its_items_in_one_commit() {
    let dir = TempDir::new("publish");
    let runs = Runs::default();
    let db = open(&dir.at("db"), &runs);
    let a = draft(&db, "/a");
    let b = draft(&db, "/b");
    let old = draft(&db, "/old");
    db.content().publish(old).unwrap();
    let id = db.content().create_release("spring").unwrap();
    let content = db.content();
    content
        .add_to_release(id, a, &[Locale::EN], Action::Publish)
        .unwrap();
    content
        .add_to_release(id, b, &[Locale::EN, Locale::EN], Action::Publish)
        .unwrap();
    content
        .add_to_release(id, old, &[Locale::EN], Action::Unpublish)
        .unwrap();
    let release = content.release(id).unwrap().unwrap();
    assert_eq!(release.name(), "spring");
    assert_eq!(release.items().len(), 3);
    assert_eq!(release.items()[1].locales(), &[Locale::EN][..]);
    assert_eq!(*release.state(), ReleaseState::Open);
    assert!(!served(&db, "/a") && served(&db, "/old"));

    let before = db.position();
    let released = content.publish_release(id).unwrap();
    assert_eq!(db.position().get(), before.get() + 1, "one commit");
    let mut ran = released.published().to_vec();
    ran.sort();
    let mut all = vec![a, b, old];
    all.sort();
    assert_eq!(ran, all);
    assert!(released.skipped().is_empty());
    assert!(served(&db, "/a") && served(&db, "/b") && !served(&db, "/old"));
    assert!(matches!(state(&db, id), ReleaseState::Published { .. }));

    for refused in [
        content.publish_release(id).map(|_| ()),
        content.add_to_release(id, a, &[Locale::EN], Action::Unpublish),
        content.schedule_release(id, SystemTime::now()),
    ] {
        assert!(matches!(refused, Err(Error::Invalid { .. })), "{refused:?}");
    }
    assert_eq!(content.releases().unwrap().len(), 1);
    assert!(content.delete_release(id).unwrap());
    assert!(content.release(id).unwrap().is_none());
    assert!(!content.delete_release(id).unwrap());
    assert!(served(&db, "/a"), "deleting a release leaves its entities");
    assert!(
        runs.all().is_empty(),
        "a release published now is not a run"
    );
}

/// A release publishes each draft as it is when it runs, not as it was
/// when it was added.
#[test]
fn test_a_release_publishes_the_draft_as_it_is_when_it_runs() {
    let dir = TempDir::new("draft");
    let db = open(&dir.at("db"), &Runs::default());
    let a = draft(&db, "/a");
    let id = db.content().create_release("r").unwrap();
    db.content()
        .add_to_release(id, a, &[Locale::EN], Action::Publish)
        .unwrap();
    db.content()
        .save_draft(a, Patch::new().set("title", "changed after"))
        .unwrap();
    let _ = db.content().publish_release(id).unwrap();
    let entry = db.content().get(a).unwrap().unwrap();
    assert_eq!(
        entry.field("title").and_then(|v| v.as_text()),
        Some("changed after")
    );
}

/// One item that cannot run fails the whole release: nothing is
/// published, and the release can be fixed and published.
#[test]
fn test_one_failing_item_publishes_nothing() {
    let dir = TempDir::new("all-or-nothing");
    let db = open(&dir.at("db"), &Runs::default());
    let a = draft(&db, "/a");
    let clash = draft(&db, "/taken");
    let holder = draft(&db, "/holder");
    let id = db.content().create_release("r").unwrap();
    for rid in [a, clash] {
        db.content()
            .add_to_release(id, rid, &[Locale::EN], Action::Publish)
            .unwrap();
    }
    // Another entity takes the path before the release runs.
    db.content().set_path(holder, "/taken").unwrap();
    db.content().publish(holder).unwrap();
    let failed = db.content().publish_release(id);
    assert!(failed.is_err(), "{failed:?}");
    assert!(!served(&db, "/a"), "nothing published");
    assert_eq!(state(&db, id), ReleaseState::Open);
    assert!(db.content().remove_from_release(id, clash).unwrap());
    assert!(!db.content().remove_from_release(id, clash).unwrap());
    let released = db.content().publish_release(id).unwrap();
    assert_eq!(released.published(), &[a][..]);
    assert!(served(&db, "/a"));
}

/// Items whose entity was trashed or deleted are skipped and named.
#[test]
fn test_gone_entities_are_skipped() {
    let dir = TempDir::new("skipped");
    let db = open(&dir.at("db"), &Runs::default());
    let (a, trashed, deleted) = (draft(&db, "/a"), draft(&db, "/t"), draft(&db, "/d"));
    let id = db.content().create_release("r").unwrap();
    for rid in [a, trashed, deleted] {
        db.content()
            .add_to_release(id, rid, &[Locale::EN], Action::Publish)
            .unwrap();
    }
    db.content().trash(trashed).unwrap();
    db.content().delete(deleted).unwrap();
    let released = db.content().publish_release(id).unwrap();
    assert_eq!(released.published(), &[a][..]);
    let mut skipped = released.skipped().to_vec();
    skipped.sort();
    let mut gone = vec![trashed, deleted];
    gone.sort();
    assert_eq!(skipped, gone);
    // Adding a trashed entity, or a translation it lacks, is refused.
    let next = db.content().create_release("next").unwrap();
    let fr = Locale::new("fr").unwrap();
    for refused in [
        db.content()
            .add_to_release(next, trashed, &[Locale::EN], Action::Publish),
        db.content().add_to_release(next, a, &[fr], Action::Publish),
        db.content().add_to_release(next, a, &[], Action::Publish),
    ] {
        assert!(matches!(refused, Err(Error::Invalid { .. })), "{refused:?}");
    }
}

/// A scheduled release runs on its own, once, and the observer hears of
/// it; cancelling a schedule keeps a release from running.
#[test]
fn test_a_scheduled_release_runs_once() {
    let dir = TempDir::new("scheduled");
    let runs = Runs::default();
    let db = open(&dir.at("db"), &runs);
    let a = draft(&db, "/a");
    let b = draft(&db, "/b");
    let soon = db.content().create_release("soon").unwrap();
    let cancelled = db.content().create_release("cancelled").unwrap();
    db.content()
        .add_to_release(soon, a, &[Locale::EN], Action::Publish)
        .unwrap();
    db.content()
        .add_to_release(cancelled, b, &[Locale::EN], Action::Publish)
        .unwrap();
    let at = SystemTime::now() + Duration::from_millis(500);
    let later = SystemTime::now() + Duration::from_secs(2);
    db.content().schedule_release(soon, at).unwrap();
    db.content().schedule_release(cancelled, later).unwrap();
    // Read before `at` on all but a very slow machine.
    let now = state(&db, soon);
    assert!(
        now == ReleaseState::Scheduled { at: trim(at) }
            || matches!(now, ReleaseState::Published { .. }),
        "{now:?}"
    );
    assert!(db.content().cancel_release_schedule(cancelled).unwrap());
    assert!(!db.content().cancel_release_schedule(cancelled).unwrap());
    assert!(matches!(settled(&db, soon), ReleaseState::Published { .. }));
    assert!(served(&db, "/a"));
    // Past the cancelled release's time, it has not run.
    std::thread::sleep(
        later.duration_since(SystemTime::now()).unwrap_or_default() + Duration::from_millis(300),
    );
    assert_eq!(state(&db, cancelled), ReleaseState::Open);
    assert!(!served(&db, "/b"));
    let all = runs.wait(1);
    assert_eq!(all.len(), 1, "{all:?}");
    assert_eq!(all[0].release, soon);
    assert_eq!(all[0].published, 1);
    assert!(all[0].failed.is_none());
    assert!(all[0].fired >= all[0].scheduled);
}

/// A release whose time passed while the database was closed runs at the
/// next open, and is reported late by at least the time it was closed.
#[test]
fn test_a_missed_release_runs_at_the_next_open_and_is_reported_late() {
    let dir = TempDir::new("missed");
    let path = dir.at("db");
    let first = Runs::default();
    let (id, at) = {
        let db = open(&path, &first);
        let a = draft(&db, "/a");
        let id = db.content().create_release("r").unwrap();
        db.content()
            .add_to_release(id, a, &[Locale::EN], Action::Publish)
            .unwrap();
        db.content()
            .schedule_release(id, SystemTime::now() + Duration::from_secs(60))
            .unwrap();
        // Moved to a time that comes while the database is closed.
        let at = SystemTime::now() + Duration::from_secs(1);
        db.content().schedule_release(id, at).unwrap();
        (id, at)
    };
    std::thread::sleep(
        at.duration_since(SystemTime::now()).unwrap_or_default() + Duration::from_millis(700),
    );
    let runs = Runs::default();
    let db = open(&path, &runs);
    assert!(matches!(settled(&db, id), ReleaseState::Published { .. }));
    assert!(served(&db, "/a"));
    // The first handle is closed, so its reports are all in.
    let before = first.all();
    let after = runs.wait(1 - before.len().min(1));
    assert_eq!(before.len() + after.len(), 1, "{before:?} {after:?}");
    // Unless closing took longer than the second before its time, it ran
    // at the open, late by the time it waited.
    if let Some(event) = after.first() {
        assert!(event.late() >= Duration::from_millis(500), "{event:?}");
    }
    drop(db);
    // It does not run again.
    let again = Runs::default();
    let db = open(&path, &again);
    std::thread::sleep(Duration::from_millis(300));
    assert!(again.all().is_empty());
    assert!(matches!(state(&db, id), ReleaseState::Published { .. }));
}

/// A scheduled release that cannot run publishes nothing, is marked
/// failed with the reason, and is reported; it can be fixed and scheduled
/// again.
#[test]
fn test_a_failed_scheduled_release_is_kept_and_reported() {
    let dir = TempDir::new("failed");
    let runs = Runs::default();
    let db = open(&dir.at("db"), &runs);
    let a = draft(&db, "/a");
    let clash = draft(&db, "/taken");
    let holder = draft(&db, "/holder");
    db.content().set_path(holder, "/taken").unwrap();
    db.content().publish(holder).unwrap();
    let id = db.content().create_release("r").unwrap();
    for rid in [a, clash] {
        db.content()
            .add_to_release(id, rid, &[Locale::EN], Action::Publish)
            .unwrap();
    }
    db.content()
        .schedule_release(id, SystemTime::now() - Duration::from_secs(5))
        .unwrap();
    let ReleaseState::Failed { reason, .. } = settled(&db, id) else {
        panic!("not failed: {:?}", state(&db, id));
    };
    assert!(!reason.is_empty());
    assert!(!served(&db, "/a"));
    let all = runs.wait(1);
    assert_eq!(all.len(), 1, "{all:?}");
    assert_eq!(all[0].failed.as_deref(), Some(reason.as_str()));
    // The report names the item that failed.
    assert_eq!(all[0].item, Some(clash), "{all:?}");
    assert!(reason.contains(&clash.to_string()), "{reason}");
    assert!(all[0].late() >= Duration::from_secs(5));
    // Fixed and scheduled again, it runs.
    assert!(db.content().remove_from_release(id, clash).unwrap());
    db.content()
        .schedule_release(id, SystemTime::now())
        .unwrap();
    assert!(matches!(settled(&db, id), ReleaseState::Published { .. }));
    assert!(served(&db, "/a"));
    assert_eq!(runs.wait(2).len(), 2);
}

/// The size limits: 1,000 items at most, and items counted at about twice
/// their size against one commit, refused when added (or scheduled), not
/// when the release runs. A full release of small entities publishes in
/// one commit.
#[test]
fn test_release_sizes_are_checked_when_items_are_added() {
    let dir = TempDir::new("size");
    let db = open(&dir.at("db"), &Runs::default());
    let rids: Vec<EntityId> = db
        .commit(|tx| {
            let mut content = tx.content();
            (0..=nex_db::MAX_RELEASE_ITEMS)
                .map(|i| content.create(Entity::new("page").path(format!("/n/{i}"))))
                .collect()
        })
        .unwrap();
    let id = db.content().create_release("full").unwrap();
    db.commit(|tx| {
        let mut content = tx.content();
        for rid in &rids[..nex_db::MAX_RELEASE_ITEMS] {
            content.add_to_release(id, *rid, &[Locale::EN], Action::Publish)?;
        }
        Ok(())
    })
    .unwrap();
    let over = db.content().add_to_release(
        id,
        rids[nex_db::MAX_RELEASE_ITEMS],
        &[Locale::EN],
        Action::Publish,
    );
    assert!(matches!(over, Err(Error::Invalid { .. })), "{over:?}");
    let released = db.content().publish_release(id).unwrap();
    assert_eq!(released.published().len(), nex_db::MAX_RELEASE_ITEMS);
    assert!(served(&db, "/n/0") && served(&db, "/n/999"));

    // Large entities: each about 1 MiB, counted at about 2 MiB.
    let text = "x".repeat(1 << 20);
    let big: Vec<EntityId> = (0..8)
        .map(|i| {
            db.content()
                .create(
                    Entity::new("page")
                        .field("body", text.as_str())
                        .path(format!("/big/{i}")),
                )
                .unwrap()
        })
        .collect();
    let large = db.content().create_release("large").unwrap();
    let mut added = 0;
    let mut refused = None;
    for rid in &big {
        match db
            .content()
            .add_to_release(large, *rid, &[Locale::EN], Action::Publish)
        {
            Ok(()) => added += 1,
            Err(err) => {
                refused = Some(err);
                break;
            }
        }
    }
    assert!(
        matches!(
            refused,
            Some(Error::Invalid {
                field: "release",
                ..
            })
        ),
        "{refused:?}"
    );
    assert!((5..8).contains(&added), "{added}");
    // What was taken fits one commit.
    let released = db.content().publish_release(large).unwrap();
    assert_eq!(released.published().len(), added);

    // A draft grown after it was added is counted again when scheduled.
    let small = draft(&db, "/grows");
    let grows = db.content().create_release("grows").unwrap();
    db.content()
        .add_to_release(grows, small, &[Locale::EN], Action::Publish)
        .unwrap();
    for rid in &big[..7] {
        if db
            .content()
            .add_to_release(grows, *rid, &[Locale::EN], Action::Publish)
            .is_err()
        {
            break;
        }
    }
    db.content()
        .save_draft(small, Patch::new().set("body", text.as_str()))
        .unwrap();
    let late = db
        .content()
        .schedule_release(grows, SystemTime::now() + Duration::from_secs(3600));
    assert!(
        matches!(
            late,
            Err(Error::Invalid {
                field: "release",
                ..
            })
        ),
        "{late:?}"
    );
}

/// A draft that grows after its release was scheduled, so the release no
/// longer fits one commit, fails the run, and the report names it.
#[test]
fn test_a_draft_grown_after_scheduling_is_named_when_the_run_fails() {
    let dir = TempDir::new("grown");
    let runs = Runs::default();
    let db = open(&dir.at("db"), &runs);
    let text = "x".repeat(1 << 20);
    let grows = draft(&db, "/grows");
    let id = db.content().create_release("r").unwrap();
    db.content()
        .add_to_release(id, grows, &[Locale::EN], Action::Publish)
        .unwrap();
    // Fill the release with large drafts until one more is refused.
    for i in 0..16 {
        let big = db
            .content()
            .create(
                Entity::new("page")
                    .field("body", text.as_str())
                    .path(format!("/big/{i}")),
            )
            .unwrap();
        if db
            .content()
            .add_to_release(id, big, &[Locale::EN], Action::Publish)
            .is_err()
        {
            break;
        }
    }
    db.content()
        .schedule_release(id, SystemTime::now() + Duration::from_secs(2))
        .unwrap();
    // Now the small draft grows past every other item.
    db.content()
        .save_draft(
            grows,
            Patch::new()
                .set("body", text.as_str())
                .set("more", text.as_str()),
        )
        .unwrap();
    let ReleaseState::Failed { reason, .. } = settled(&db, id) else {
        panic!("not failed: {:?}", state(&db, id));
    };
    assert!(reason.contains(&grows.to_string()), "{reason}");
    let all = runs.wait(1);
    assert_eq!(all.len(), 1, "{all:?}");
    assert_eq!(all[0].item, Some(grows));
    assert!(!served(&db, "/grows") && !served(&db, "/big/0"));
}

/// A release's rows are committed with the transaction that made them:
/// created, filled, and published in one commit, or dropped with it.
#[test]
fn test_releases_follow_their_transaction() {
    let dir = TempDir::new("tx");
    let db = open(&dir.at("db"), &Runs::default());
    let a = draft(&db, "/a");
    let refused: nex_db::Result<()> = db.commit(|tx| {
        let mut content = tx.content();
        let id = content.create_release("dropped")?;
        content.add_to_release(id, a, &[Locale::EN], Action::Publish)?;
        Err(Error::Conflict)
    });
    assert!(refused.is_err());
    assert!(db.content().releases().unwrap().is_empty());
    let id = db
        .commit(|tx| {
            let mut content = tx.content();
            let id = content.create_release("one commit")?;
            content.add_to_release(id, a, &[Locale::EN], Action::Publish)?;
            let _ = content.publish_release(id)?;
            Ok(id)
        })
        .unwrap();
    assert!(served(&db, "/a"));
    assert!(matches!(state(&db, id), ReleaseState::Published { .. }));
    // Created and deleted in one transaction: nothing is left.
    db.commit(|tx| {
        let mut content = tx.content();
        let gone = content.create_release("gone")?;
        content.add_to_release(gone, a, &[Locale::EN], Action::Unpublish)?;
        let _ = content.delete_release(gone)?;
        Ok(())
    })
    .unwrap();
    assert_eq!(db.content().releases().unwrap().len(), 1);
}

/// Releases survive a reopen and a restore, schedule included.
#[test]
fn test_releases_survive_a_reopen_and_a_restore() {
    let dir = TempDir::new("restore");
    let (live, backup, restored) = (dir.at("live"), dir.at("backup"), dir.at("restored"));
    let id = {
        let db = open(&live, &Runs::default());
        let a = draft(&db, "/a");
        let id = db.content().create_release("kept").unwrap();
        db.content()
            .add_to_release(id, a, &[Locale::EN], Action::Publish)
            .unwrap();
        db.content()
            .schedule_release(id, SystemTime::now() + Duration::from_secs(3600))
            .unwrap();
        let _ = db.backup(&backup).unwrap();
        id
    };
    let db = Database::open(&live).unwrap();
    let release = db.content().release(id).unwrap().unwrap();
    assert_eq!(release.name(), "kept");
    assert!(matches!(release.state(), ReleaseState::Scheduled { .. }));
    drop(db);
    let _ = nex_db::restore(&backup, &restored, RestorePoint::Latest).unwrap();
    let db = Database::open(&restored).unwrap();
    assert!(db.is_enabled(Feature::Releases));
    let release = db.content().release(id).unwrap().unwrap();
    assert_eq!(release.items().len(), 1);
    assert!(matches!(release.state(), ReleaseState::Scheduled { .. }));
}

/// The time a schedule keeps: whole milliseconds.
fn trim(at: SystemTime) -> SystemTime {
    let ms = at
        .duration_since(SystemTime::UNIX_EPOCH)
        .unwrap()
        .as_millis();
    SystemTime::UNIX_EPOCH + Duration::from_millis(u64::try_from(ms).unwrap())
}
