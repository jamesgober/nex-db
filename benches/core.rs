//! Benchmarks for the hot paths.
//!
//! ```text
//! cargo bench --bench core
//! NEX_BENCH_LARGE=1 cargo bench --bench core   # also 10 million sessions
//! ```

use std::{
    hint::black_box,
    path::PathBuf,
    sync::atomic::{AtomicU64, Ordering},
    time::Instant,
};

use criterion::{BatchSize, Criterion, criterion_group};
use nex_db::{Database, Entity, HashedPassword, RealmPolicy, SessionSpec};

struct TempDb {
    db: Option<Database>,
    dir: PathBuf,
}

impl TempDb {
    fn new(name: &str) -> Self {
        Self::with(name, |b| b)
    }

    fn with(name: &str, f: impl FnOnce(nex_db::Builder) -> nex_db::Builder) -> Self {
        let dir = std::env::temp_dir().join(format!(
            "nex-db-bench-{name}-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        TempDb {
            db: Some(f(Database::builder(&dir)).open().unwrap()),
            dir,
        }
    }

    fn db(&self) -> &Database {
        self.db.as_ref().unwrap()
    }

    /// Close and open the database again, as a restarted service does.
    fn reopen(&mut self) {
        drop(self.db.take());
        self.db = Some(Database::open(&self.dir).unwrap());
    }
}

impl Drop for TempDb {
    fn drop(&mut self) {
        drop(self.db.take());
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

static COUNTER: AtomicU64 = AtomicU64::new(0);

fn unique() -> u64 {
    COUNTER.fetch_add(1, Ordering::Relaxed)
}

/// `n` sessions, over accounts of 1,000 each (an account's most).
fn issue_many(db: &Database, name: &str, n: usize) -> Vec<nex_db::Token> {
    let password = db.auth().hash_password("bench password").unwrap();
    let ids: Vec<usize> = (0..n.div_ceil(1_000)).collect();
    let accounts: Vec<nex_db::AccountId> = ids
        .chunks(100)
        .flat_map(|chunk| {
            db.commit(|tx| {
                chunk
                    .iter()
                    .map(|i| {
                        tx.auth()
                            .create_account(&format!("{name}{i}@example.com"), &password)
                    })
                    .collect::<nex_db::Result<Vec<_>>>()
            })
            .unwrap()
        })
        .collect();
    let mut tokens = Vec::with_capacity(n);
    for &account in &accounts {
        let batch = (n - tokens.len()).min(1_000);
        let issued = db
            .commit(|tx| {
                (0..batch)
                    .map(|_| tx.auth().issue_session(account, SessionSpec::web()))
                    .collect::<nex_db::Result<Vec<_>>>()
            })
            .unwrap();
        tokens.extend(issued);
    }
    tokens
}

fn auth(c: &mut Criterion) {
    let t = TempDb::new("auth");
    let db = t.db();
    let password = db.auth().hash_password("bench password").unwrap();
    let account = db
        .auth()
        .create_account("bench@example.com", &password)
        .unwrap();
    let token = db
        .auth()
        .issue_session(account, SessionSpec::web())
        .unwrap();

    let mut group = c.benchmark_group("auth/validate_hit");
    let _ = group.bench_function("1", |b| {
        b.iter(|| db.auth().validate(black_box(token.as_str())).unwrap());
    });
    group.finish();
    // A permission check after the session check: the account's roles
    // (one read and open of its record), then the policy.
    let member = db
        .auth()
        .define_role(nex_db::Role::new("member").permission("post.read"))
        .unwrap();
    let editor = db
        .auth()
        .define_role(
            nex_db::Role::new("editor")
                .permission("post.publish")
                .inherits(member),
        )
        .unwrap();
    db.auth().assign_roles(account, &[editor]).unwrap();
    c.bench_function("auth/allowed", |b| {
        b.iter(|| {
            db.auth()
                .allowed(black_box(account), black_box("post.read"))
                .unwrap()
        });
    });
    #[cfg(feature = "device")]
    device(c, db, account);
    validate_threads(c, db, account);
    validate_many(c);
    // A sign-in through an OpenID Connect or OAuth provider: one keyed
    // digest and one read of the account store, as for an identifier.
    db.auth()
        .link_external(account, "google", "110169484474386276334")
        .unwrap();
    c.bench_function("auth/find_external", |b| {
        b.iter(|| {
            db.auth()
                .find_external(black_box("google"), black_box("110169484474386276334"))
                .unwrap()
        });
    });
    c.bench_function("auth/find_external_missing", |b| {
        b.iter(|| {
            db.auth()
                .find_external(black_box("google"), black_box("110169484474386276335"))
                .unwrap()
        });
    });
    c.bench_function("auth/issue_durable", |b| {
        b.iter(|| {
            db.auth()
                .issue_session(account, SessionSpec::web())
                .unwrap()
        });
    });
    // The same with sealed audit records: each session's record is sealed
    // (AES-256-GCM-SIV over 64 bytes, then hex) before it is appended.
    let sealed = TempDb::new("auth-sealed-audit");
    let sdb = sealed.db();
    sdb.enable(nex_db::Feature::SealedAudit).unwrap();
    let sealed_account = sdb
        .auth()
        .create_account("bench@example.com", &password)
        .unwrap();
    c.bench_function("auth/issue_durable_sealed_audit", |b| {
        b.iter(|| {
            sdb.auth()
                .issue_session(sealed_account, SessionSpec::web())
                .unwrap()
        });
    });
    // The seal alone, as the audit chain makes it for one record.
    let siv = crypt_io::aead::AesGcmSiv::new(&[7; 32]);
    let plain = [b'x'; 64];
    c.bench_function("auth/audit_seal_record", |b| {
        b.iter(|| {
            let sealed = siv
                .seal(
                    black_box(&[1; 12]),
                    black_box(b"aad 0123456789"),
                    black_box(&plain),
                )
                .unwrap();
            black_box(sealed.len())
        });
    });
    c.bench_function("auth/revoke_durable", |b| {
        b.iter_batched(
            || {
                db.auth()
                    .issue_session(account, SessionSpec::web())
                    .unwrap()
            },
            |token| db.auth().revoke(&token).unwrap(),
            BatchSize::SmallInput,
        );
    });
    let mut group = c.benchmark_group("auth");
    let _ = group.sample_size(10);
    let _ = group.bench_function("sign_in", |b| {
        b.iter(|| {
            db.auth()
                .sign_in("bench@example.com", "bench password", SessionSpec::web())
                .unwrap()
        });
    });
    group.finish();
    list_sessions(c, db, &password);
    stage_issue(c, db, &password);
}

/// `auth/stage_issue`: a session staged in a commit that is then dropped
/// (nothing reaches the log), for an account holding 5 sessions: without a
/// limit, and with `max_per_account(5)`, which finds the oldest to revoke
/// each time. The difference is the cost of the limit.
fn stage_issue(c: &mut Criterion, db: &Database, password: &HashedPassword) {
    let account = db
        .auth()
        .create_account("staged@example.com", password)
        .unwrap();
    for _ in 0..5 {
        let _ = db
            .auth()
            .issue_session(account, SessionSpec::web())
            .unwrap();
    }
    let mut group = c.benchmark_group("auth/stage_issue");
    for (name, spec) in [
        ("plain", SessionSpec::web()),
        ("capped", SessionSpec::web().max_per_account(5)),
    ] {
        let _ = group.bench_function(name, |b| {
            b.iter(|| {
                let dropped: nex_db::Result<()> = db.commit(|tx| {
                    let _ = black_box(tx.auth().issue_session(account, spec)?);
                    Err(nex_db::Error::Conflict)
                });
                assert!(dropped.is_err());
            });
        });
    }
    group.finish();
}

/// `auth/list_sessions`: an admin listing of an account with one session,
/// in a realm with no listing limit and in one with a budget it never
/// reaches. The difference is the cost of the budget check.
fn list_sessions(c: &mut Criterion, db: &Database, password: &HashedPassword) {
    let mut group = c.benchmark_group("auth/list_sessions");
    for (name, policy) in [
        ("unlimited", RealmPolicy::new().unlimited_listings()),
        ("budgeted", RealmPolicy::new().listing_budget(u32::MAX)),
    ] {
        db.define_realm(name, policy).unwrap();
        let realm = db.auth_realm(name).unwrap();
        let account = realm.create_account("list@example.com", password).unwrap();
        let _ = realm.issue_session(account, SessionSpec::web()).unwrap();
        let _ = group.bench_function(name, |b| {
            b.iter(|| realm.sessions(black_box(account)).unwrap());
        });
    }
    group.finish();
}

/// `auth/validate_threads_8`: session checks from 8 threads at once, each
/// on a token of its own, as a busy server makes them. The time is per
/// check on each thread (each thread makes as many checks as an iteration
/// counts), so it rises above `validate_hit/1` with contention.
fn validate_threads(c: &mut Criterion, db: &Database, account: nex_db::AccountId) {
    const THREADS: usize = 8;
    let tokens: Vec<_> = (0..THREADS)
        .map(|_| {
            db.auth()
                .issue_session(account, SessionSpec::web())
                .unwrap()
        })
        .collect();
    let _ = c.bench_function("auth/validate_threads_8", |b| {
        b.iter_custom(|iters| {
            let started = Instant::now();
            std::thread::scope(|s| {
                for token in &tokens {
                    let _ = s.spawn(move || {
                        for _ in 0..iters {
                            let _ =
                                black_box(db.auth().validate(black_box(token.as_str())).unwrap());
                        }
                    });
                }
            });
            started.elapsed()
        });
    });
}

/// `auth/validate_hit` over a table of one and ten million sessions, each
/// iteration a different token in a scattered order, so most reads miss the
/// CPU cache as they would on a busy site.
fn validate_many(c: &mut Criterion) {
    let mut sizes = vec![1_000_000usize];
    if std::env::var_os("NEX_BENCH_LARGE").is_some() {
        sizes.push(10_000_000);
    }
    for n in sizes {
        let t = TempDb::with("validate", |b| b.max_sessions(n + 1));
        let db = t.db();
        let tokens = issue_many(db, "many", n);
        let mut group = c.benchmark_group("auth/validate_hit");
        let mut i = 0usize;
        let _ = group.bench_function(format!("{n}"), |b| {
            b.iter(|| {
                // A step coprime with n visits every token once per n reads.
                i = (i + 7_919) % n;
                db.auth().validate(black_box(tokens[i].as_str())).unwrap()
            });
        });
        group.finish();
    }
}

fn content(c: &mut Criterion) {
    let t = TempDb::new("content");
    let db = t.db();
    db.content()
        .define(
            nex_db::Type::new("page")
                .field("title", nex_db::FieldType::Text)
                .searchable(3),
        )
        .unwrap();
    const WORDS: [&str; 8] = [
        "garden", "river", "stone", "light", "winter", "harbor", "forest", "market",
    ];
    for i in 0..1_000 {
        let title = format!("Hello {} {}", WORDS[i % 8], WORDS[(i / 8) % 8]);
        let _ = db
            .commit(|tx| {
                let rid = tx.content().create(
                    Entity::new("page")
                        .field("title", title.as_str())
                        .path(format!("/p/{i}")),
                )?;
                tx.content().publish(rid)
            })
            .unwrap();
    }
    let route = db
        .content()
        .resolve(nex_db::DEFAULT_SITE, "/p/500")
        .unwrap()
        .unwrap();

    c.bench_function("content/resolve_exact", |b| {
        b.iter(|| {
            db.content()
                .resolve(black_box(nex_db::DEFAULT_SITE), black_box("/p/500"))
                .unwrap()
        });
    });
    // A preview: the published page's head, read to check its draft keeps
    // the path.
    c.bench_function("content/resolve_draft_page", |b| {
        b.iter(|| {
            db.content()
                .resolve_draft(black_box(nex_db::DEFAULT_SITE), black_box("/p/500"))
                .unwrap()
        });
    });
    // A draft only: the draft route rows, then its head.
    let _ = db
        .content()
        .create(Entity::new("page").path("/draft/only"))
        .unwrap();
    c.bench_function("content/resolve_draft_only", |b| {
        b.iter(|| {
            db.content()
                .resolve_draft(black_box(nex_db::DEFAULT_SITE), black_box("/draft/only"))
                .unwrap()
        });
    });
    // Assets found by the hash of their media: one range of the hash
    // index, then the head. 1,000 assets, each its own file.
    db.commit(|tx| {
        let mut content = tx.content();
        for i in 0..1_000u32 {
            let mut hash = [0; 32];
            hash[..4].copy_from_slice(&i.to_le_bytes());
            let _ = content.create(nex_db::Asset::new("image/png", 4_096, hash).into())?;
        }
        Ok(())
    })
    .unwrap();
    let mut stored = [0; 32];
    stored[..4].copy_from_slice(&500u32.to_le_bytes());
    c.bench_function("content/assets_with_hash", |b| {
        b.iter(|| {
            let found = db.content().assets_with_hash(black_box(&stored)).unwrap();
            assert_eq!(found.len(), 1);
        });
    });
    c.bench_function("content/assets_with_hash_missing", |b| {
        b.iter(|| {
            let found = db
                .content()
                .assets_with_hash(black_box(&[0xEE; 32]))
                .unwrap();
            assert!(found.is_empty());
        });
    });
    // 1,000 posts, each with three of 20 tags (about 150 posts per tag); a
    // post declaring two and sharing three tags with the rest.
    db.content()
        .define(nex_db::Type::new("post").terms("tags", "tag"))
        .unwrap();
    let tags: Vec<nex_db::EntityId> = db
        .commit(|tx| {
            (0..20)
                .map(|_| tx.content().create(Entity::new("tag")))
                .collect()
        })
        .unwrap();
    let posts: Vec<nex_db::EntityId> = db
        .commit(|tx| {
            let mut content = tx.content();
            (0..1_000usize)
                .map(|i| {
                    let own = [tags[i % 20], tags[(i / 20) % 20], tags[(i * 7 + 3) % 20]];
                    content.put(Entity::new("post").field("tags", nex_db::Value::from(&own[..])))
                })
                .collect()
        })
        .unwrap();
    let source = db
        .content()
        .put(
            Entity::new("post")
                .field(
                    "tags",
                    nex_db::Value::from(&[tags[1], tags[2], tags[3]][..]),
                )
                .field("related", nex_db::Value::from(&[posts[10], posts[20]][..])),
        )
        .unwrap();
    c.bench_function("content/related_10", |b| {
        b.iter(|| {
            let found = db.content().related(black_box(source), 10).unwrap();
            assert_eq!(found.len(), 10);
        });
    });
    let route_entity = route.entity();
    draft_reads(c);
    revision_policy(c);
    c.bench_function("content/get_warm", |b| {
        b.iter(|| db.content().get(black_box(route.entity())).unwrap());
    });
    let latest = nex_db::Listing::latest("page").limit(10);
    c.bench_function("content/list_latest", |b| {
        b.iter(|| db.content().list(black_box(&latest)).unwrap());
    });
    // Ten thousand entities read in turn: more than the cache keeps, so
    // most reads decode from the store.
    let many: Vec<nex_db::EntityId> = (0..10_000)
        .map(|i| {
            db.commit(|tx| {
                let rid = tx.content().create(
                    Entity::new("page")
                        .field("title", "many")
                        .path(format!("/m/{i}")),
                )?;
                let _ = tx.content().publish(rid)?;
                Ok(rid)
            })
            .unwrap()
        })
        .collect();
    let mut i = 0usize;
    c.bench_function("content/get_rotating_10k", |b| {
        b.iter(|| {
            i = (i + 7_919) % many.len();
            db.content().get(black_box(many[i])).unwrap()
        });
    });
    // A route and its entity read together at one snapshot.
    c.bench_function("content/read_resolve_get", |b| {
        b.iter(|| {
            db.read(|r| {
                let route = r
                    .content()
                    .resolve(nex_db::DEFAULT_SITE, black_box("/p/500"))?;
                r.content().get(route.map_or(route_entity, |r| r.entity()))
            })
            .unwrap()
        });
    });
    // Replace the entity at a path in one commit: delete the old one,
    // create and publish a new one there.
    let mut current = db
        .commit(|tx| {
            let rid = tx
                .content()
                .create(Entity::new("page").field("title", "0").path("/replaced"))?;
            let _ = tx.content().publish(rid)?;
            Ok(rid)
        })
        .unwrap();
    c.bench_function("content/replace_at_path", |b| {
        b.iter(|| {
            let old = current;
            current = db
                .commit(|tx| {
                    let mut content = tx.content();
                    content.delete(old)?;
                    let rid = content
                        .create(Entity::new("page").field("title", "n").path("/replaced"))?;
                    let _ = content.publish(rid)?;
                    Ok(rid)
                })
                .unwrap();
        });
    });
    let query = nex_db::Search::new("river garden");
    c.bench_function("content/search", |b| {
        b.iter(|| {
            db.content()
                .search(nex_db::Locale::EN, black_box(&query))
                .unwrap()
        });
    });
}

/// Routes read after a restart, from a space with more routes than are kept
/// decoded in memory.
fn routes(c: &mut Criterion) {
    const PAGES: usize = 100_000;
    let mut t = TempDb::new("routes");
    for chunk in 0..PAGES / 1_000 {
        t.db()
            .commit(|tx| {
                let mut content = tx.content();
                for i in chunk * 1_000..(chunk + 1) * 1_000 {
                    let rid = content.create(Entity::new("page").path(format!("/r/{i}")))?;
                    let _ = content.publish(rid)?;
                }
                Ok(())
            })
            .unwrap();
    }
    t.reopen();
    let db = t.db();
    let paths: Vec<String> = (0..PAGES).map(|i| format!("/r/{i}")).collect();
    let mut i = 0usize;
    // Every path in turn, a stride apart: more paths than the cache keeps.
    c.bench_function("content/resolve_rotating_100k", |b| {
        b.iter(|| {
            i = (i + 7_919) % PAGES;
            db.content()
                .resolve(nex_db::DEFAULT_SITE, black_box(&paths[i]))
                .unwrap()
        });
    });
    c.bench_function("content/resolve_missing", |b| {
        b.iter(|| {
            db.content()
                .resolve(nex_db::DEFAULT_SITE, black_box("/r/missing"))
                .unwrap()
        });
    });
}

/// Reads of the indexes derived from heads: the holder of a unique value,
/// and the children of a page.
fn indexes(c: &mut Criterion) {
    let t = TempDb::new("indexes");
    let db = t.db();
    db.content()
        .define(
            nex_db::Type::new("post")
                .field("slug", nex_db::FieldType::Text)
                .unique(),
        )
        .unwrap();
    for chunk in 0..10 {
        db.commit(|tx| {
            let mut content = tx.content();
            for i in chunk * 1_000..(chunk + 1) * 1_000 {
                let rid = content.create(Entity::new("post").field("slug", format!("slug-{i}")))?;
                let _ = content.publish(rid)?;
            }
            Ok(())
        })
        .unwrap();
    }
    let parent = db.content().create(Entity::new("page")).unwrap();
    db.commit(|tx| {
        let mut content = tx.content();
        for i in 0..20 {
            let _ = content.create(Entity::new("page").parent(parent).order(i))?;
        }
        Ok(())
    })
    .unwrap();
    // A publish refused because another entity holds the value: the
    // holder's lookup and the staging, with no write.
    let taken = db
        .content()
        .create(Entity::new("post").field("slug", "slug-500"))
        .unwrap();
    c.bench_function("content/unique_taken", |b| {
        b.iter(|| {
            let refused = db.commit(|tx| tx.content().publish(black_box(taken)));
            assert!(refused.is_err());
        });
    });
    // Ten drafts published: by a release in one commit, and one commit
    // each. Each iteration creates its drafts first, outside the timing.
    let t = TempDb::new("release");
    let rdb = t.db();
    rdb.enable(nex_db::Feature::Releases).unwrap();
    let drafts = |db: &nex_db::Database| -> Vec<nex_db::EntityId> {
        db.commit(|tx| {
            let mut content = tx.content();
            (0..10)
                .map(|_| content.create(Entity::new("page").path(format!("/rel/{}", unique()))))
                .collect()
        })
        .unwrap()
    };
    c.bench_function("content/release_publish_10", |b| {
        b.iter_batched(
            || {
                let rids = drafts(rdb);
                rdb.commit(|tx| {
                    let mut content = tx.content();
                    let id = content.create_release("bench")?;
                    for rid in &rids {
                        content.add_to_release(
                            id,
                            *rid,
                            &[nex_db::Locale::EN],
                            nex_db::Action::Publish,
                        )?;
                    }
                    Ok(id)
                })
                .unwrap()
            },
            |id| rdb.content().publish_release(id).unwrap(),
            criterion::BatchSize::PerIteration,
        );
    });
    c.bench_function("content/publish_10_separately", |b| {
        b.iter_batched(
            || drafts(rdb),
            |rids| {
                for rid in rids {
                    let _ = rdb.content().publish(rid).unwrap();
                }
            },
            criterion::BatchSize::PerIteration,
        );
    });

    c.bench_function("content/children_20", |b| {
        b.iter(|| db.content().try_children(black_box(parent)).unwrap());
    });
}

fn core(c: &mut Criterion) {
    let t = TempDb::new("core");
    let db = t.db();
    let password = db.auth().hash_password("bench password").unwrap();
    c.bench_function("core/commit_cross_engine", |b| {
        b.iter(|| {
            let i = unique();
            db.commit(|tx| {
                let account = tx
                    .auth()
                    .create_account(&format!("x{i}@example.com"), &password)?;
                let rid = tx.content().create(
                    Entity::new("profile")
                        .field("account", account)
                        .path(format!("/u/{i}")),
                )?;
                tx.content().publish(rid)
            })
            .unwrap()
        });
    });

    // A one-entity commit, plain and with a new idempotency key each time
    // (one point read before the closure, one more section and row).
    let t = TempDb::new("keyed");
    let db = t.db();
    db.enable_commit_keys().unwrap();
    let put = |tx: &mut nex_db::Transaction<'_>, i: u64| {
        tx.content()
            .put(Entity::new("page").path(format!("/k/{i}")))
    };
    c.bench_function("core/commit_plain", |b| {
        b.iter(|| {
            let i = unique();
            db.commit(|tx| put(tx, i)).unwrap()
        });
    });
    c.bench_function("core/commit_keyed", |b| {
        b.iter(|| {
            let i = unique();
            let key = i.to_le_bytes();
            db.commit_with(nex_db::CommitOptions::new().idempotency_key(&key), |tx| {
                put(tx, i)
            })
            .unwrap()
        });
    });
    // A request seen before: no closure, no commit.
    let seen = nex_db::CommitOptions::new().idempotency_key(b"seen");
    let _ = db
        .commit_with(seen.clone(), |tx| put(tx, unique()))
        .unwrap();
    c.bench_function("core/commit_keyed_duplicate", |b| {
        b.iter(|| db.commit_with(seen.clone(), |tx| put(tx, 0)).unwrap());
    });

    // Commits per second with 1 to 64 writers: each iteration runs one
    // commit on every writer at once, so group commit can share syncs.
    let t = TempDb::new("throughput");
    let db = t.db();
    let mut group = c.benchmark_group("core/commit_throughput");
    for writers in [1u64, 4, 16, 64] {
        let _ = group.throughput(criterion::Throughput::Elements(writers));
        let _ = group.bench_function(format!("{writers}"), |b| {
            b.iter(|| {
                std::thread::scope(|s| {
                    for _ in 0..writers {
                        s.spawn(|| {
                            let i = unique();
                            db.commit(|tx| {
                                let rid = tx
                                    .content()
                                    .create(Entity::new("note").path(format!("/n/{i}")))?;
                                tx.content().publish(rid)
                            })
                            .unwrap()
                        });
                    }
                });
            });
        });
    }
    group.finish();
}

/// `auth/validate_split`: a session check with the auth engine in its own
/// process (feature `split-auth`), one round trip over the pipe.
#[cfg(feature = "split-auth")]
fn split(c: &mut Criterion) {
    let t = TempDb::with("split", |b| b.auth(nex_db::AuthMode::separate_process()));
    let db = t.db();
    let password = db.auth().hash_password("bench password").unwrap();
    let account = db
        .auth()
        .create_account("bench@example.com", &password)
        .unwrap();
    let token = db
        .auth()
        .issue_session(account, SessionSpec::web())
        .unwrap();
    c.bench_function("auth/validate_split", |b| {
        b.iter(|| db.auth().validate(black_box(token.as_str())).unwrap());
    });
    c.bench_function("auth/issue_durable_split", |b| {
        b.iter(|| {
            db.auth()
                .issue_session(account, SessionSpec::web())
                .unwrap()
        });
    });
}

#[cfg(not(feature = "split-auth"))]
fn split(_: &mut Criterion) {}

/// `core/recovery`: closing and opening a database that holds 100,000
/// sessions (a million with `NEX_BENCH_LARGE`) and 1,000 published
/// entities, checkpointed as the default log size triggers it: replay of
/// the last checkpoint and the log after it.
fn recovery(c: &mut Criterion) {
    let n: usize = if std::env::var_os("NEX_BENCH_LARGE").is_some() {
        1_000_000
    } else {
        100_000
    };
    let mut t = TempDb::with("recovery", |b| b.max_sessions(n + 1));
    {
        let db = t.db();
        for i in 0..1_000 {
            let _ = db
                .commit(|tx| {
                    let rid = tx
                        .content()
                        .create(Entity::new("page").path(format!("/r/{i}")))?;
                    tx.content().publish(rid)
                })
                .unwrap();
        }
        let _ = issue_many(db, "recover", n);
    }
    let mut group = c.benchmark_group("core/recovery");
    let _ = group.sample_size(10);
    let _ = group.bench_function(format!("{n}"), |b| {
        b.iter(|| {
            drop(t.db.take());
            t.db = Some(
                Database::builder(&t.dir)
                    .max_sessions(n + 1)
                    .open()
                    .unwrap(),
            );
        });
    });
    group.finish();
}

/// `core/checkpoint`: a session issue that crosses the checkpoint mark, in
/// a database holding 100,000 sessions (a million with `NEX_BENCH_LARGE`):
/// the commit, then a checkpoint, which writes the whole sealed session
/// table and flushes every store. Less `auth/issue_durable`, it is what a
/// checkpoint costs at that size. With a mark of one byte every commit is
/// far past it, so the commit checkpoints on its own thread instead of
/// waking the checkpoint thread (D-211): the figure is the checkpoint's.
fn checkpoint(c: &mut Criterion) {
    let n: usize = if std::env::var_os("NEX_BENCH_LARGE").is_some() {
        1_000_000
    } else {
        100_000
    };
    let mut t = TempDb::with("checkpoint", |b| b.max_sessions(2 * n));
    let account = {
        let db = t.db();
        let _ = issue_many(db, "checkpoint", n);
        let password = db.auth().hash_password("bench password").unwrap();
        db.auth()
            .create_account("checkpoint@example.com", &password)
            .unwrap()
    };
    drop(t.db.take());
    t.db = Some(
        Database::builder(&t.dir)
            .max_sessions(2 * n)
            .checkpoint_every(1)
            .open()
            .unwrap(),
    );
    let db = t.db();
    let mut group = c.benchmark_group("core/checkpoint");
    let _ = group.sample_size(10);
    let _ = group.bench_function(format!("{n}"), |b| {
        b.iter(|| {
            db.auth()
                .issue_session(account, SessionSpec::web())
                .unwrap()
        });
    });
    group.finish();
}

/// `replica/*`: a read replica following its primary. `ship_receive_100`
/// seals 100 commits of one page each on the primary, and opens and commits
/// them on the replica (both on this machine, so each side's syncs count).
/// `ship_receive_100_auth` is the same with 100 auth commits that each
/// write recovery codes, sealed under the account's data key.
/// `commit_not_shipping` and `commit_while_shipping` are one `content().put`
/// before and after the primary first ships: after it, each commit also
/// keeps its record for the next shipment.
fn replica(c: &mut Criterion) {
    let dir = std::env::temp_dir().join(format!(
        "nex-db-bench-replica-{}-{}",
        std::process::id(),
        unique()
    ));
    let primary = Database::open(dir.join("primary")).unwrap();
    let _ = primary
        .content()
        .put(Entity::new("page").path("/seed"))
        .unwrap();
    let _ = primary.backup(dir.join("backup")).unwrap();
    let _ = nex_db::restore(
        dir.join("backup"),
        dir.join("replica"),
        nex_db::RestorePoint::Latest,
    )
    .unwrap();
    let replica = nex_db::open_replica(dir.join("replica")).unwrap();
    c.bench_function("replica/commit_not_shipping", |b| {
        b.iter(|| {
            let i = unique();
            primary
                .content()
                .put(
                    Entity::new("page")
                        .field("n", i as i64)
                        .path(format!("/b/{i}")),
                )
                .unwrap()
        });
    });
    let mut shipment = Vec::new();
    c.bench_function("replica/ship_receive_100", |b| {
        b.iter_batched(
            || {
                for _ in 0..100 {
                    let i = unique();
                    let _ = primary
                        .content()
                        .put(
                            Entity::new("page")
                                .field("n", i as i64)
                                .path(format!("/r/{i}")),
                        )
                        .unwrap();
                }
            },
            |()| {
                shipment.clear();
                let _ = primary.ship(replica.position(), &mut shipment).unwrap();
                black_box(replica.receive(&mut shipment.as_slice()).unwrap())
            },
            BatchSize::PerIteration,
        );
    });
    // Auth commits that write a private record under the account's data
    // key: the shipment carries that key, found by opening each record's
    // auth section on the primary.
    let account = primary
        .auth()
        .sign_up("bench@example.com", "a bench password")
        .unwrap();
    c.bench_function("replica/ship_receive_100_auth", |b| {
        b.iter_batched(
            || {
                for _ in 0..100 {
                    let _ = primary.auth().new_recovery_codes(account).unwrap();
                }
            },
            |()| {
                shipment.clear();
                let _ = primary.ship(replica.position(), &mut shipment).unwrap();
                black_box(replica.receive(&mut shipment.as_slice()).unwrap())
            },
            BatchSize::PerIteration,
        );
    });
    c.bench_function("replica/commit_while_shipping", |b| {
        b.iter(|| {
            let i = unique();
            primary
                .content()
                .put(
                    Entity::new("page")
                        .field("n", i as i64)
                        .path(format!("/s/{i}")),
                )
                .unwrap()
        });
    });
    drop(replica);
    drop(primary);
    let _ = std::fs::remove_dir_all(&dir);
}

/// A working draft read of a published entity with a 4 KiB body, its draft
/// unchanged since the publish: held whole in the head, and with draft
/// references on, read from the published revision the head marks.
fn draft_reads(c: &mut Criterion) {
    for (name, references) in [
        ("content/draft_read", false),
        ("content/draft_read_references", true),
    ] {
        let t = TempDb::new(name.trim_start_matches("content/"));
        let db = t.db();
        if references {
            db.enable(nex_db::Feature::DraftReferences).unwrap();
        }
        let rid = db
            .content()
            .create(
                Entity::new("page")
                    .field("title", "Draft")
                    .field("body", "x".repeat(4096))
                    .path("/d"),
            )
            .unwrap();
        let _ = db.content().publish(rid).unwrap();
        c.bench_function(name, |b| {
            b.iter(|| db.content().draft(black_box(rid)).unwrap());
        });
    }
}

/// A recorded revision (a draft save and `save_revision` in one commit),
/// keeping every revision and keeping the newest two: the second also
/// lists the revisions past the policy and removes one per commit.
fn revision_policy(c: &mut Criterion) {
    use nex_db::{FieldType, Patch, Revisions, Type};
    for (name, keep) in [
        ("content/save_revision", None),
        ("content/save_revision_keep", Some(Revisions::Keep(2))),
    ] {
        let t = TempDb::new(name.trim_start_matches("content/"));
        let db = t.db();
        let mut ty = Type::new("note").field("title", FieldType::Text);
        if let Some(policy) = keep {
            db.enable(nex_db::Feature::RevisionPolicy).unwrap();
            ty = ty.revisions(policy);
        }
        db.content().define(ty).unwrap();
        let rid = db
            .content()
            .create(Entity::new("note").field("title", "0").path("/n"))
            .unwrap();
        let _ = db.content().publish(rid).unwrap();
        let mut i = 0u64;
        c.bench_function(name, |b| {
            b.iter(|| {
                i += 1;
                db.commit(|tx| {
                    let mut content = tx.content();
                    content.save_draft(rid, Patch::new().set("title", i.to_string()))?;
                    content.save_revision(black_box(rid), "")
                })
                .unwrap()
            });
        });
    }
}

criterion_group!(
    benches, auth, split, content, routes, indexes, core, recovery, checkpoint, replica
);

// The bench program is also the auth process of `auth/validate_split`.
fn main() {
    #[cfg(feature = "split-auth")]
    if nex_db::serve_auth_process().unwrap() {
        return;
    }
    benches();
    Criterion::default().configure_from_args().final_summary();
}

/// Device-bound sessions: a validation of a bound session whose proof
/// holds, and a proof with each algorithm (the challenge and the device's
/// signature made outside the timed part).
#[cfg(feature = "device")]
fn device(c: &mut Criterion, db: &Database, account: nex_db::AccountId) {
    use std::time::Duration;

    use crypt_io::sign::{EcdsaP256SigningKey, Ed25519SigningKey};
    use nex_db::DeviceKey;

    let ed = Ed25519SigningKey::from_seed(&[9; 32]).unwrap();
    let p256 = EcdsaP256SigningKey::generate().unwrap();
    let ed_device = db
        .auth()
        .bind_device(account, &DeviceKey::ed25519(&ed.public_key()).unwrap())
        .unwrap();
    let p256_device = db
        .auth()
        .bind_device(account, &DeviceKey::p256(&p256.public_key_sec1()).unwrap())
        .unwrap();
    let spec = |device| {
        SessionSpec::web()
            .device(device)
            .prove_every(Duration::from_secs(24 * 60 * 60))
            .unwrap()
    };
    /// Signs a challenge with a device's key.
    type Sign<'a> = &'a dyn Fn(&[u8; 32]) -> [u8; 64];
    let prove = |token: &nex_db::Token, sign: Sign<'_>| {
        let challenge = db.auth().device_challenge(token).unwrap().unwrap();
        let signature = sign(challenge.as_bytes());
        let started = Instant::now();
        let valid = db
            .auth()
            .prove_device(token, challenge.as_bytes(), &signature)
            .unwrap();
        let took = started.elapsed();
        assert!(valid.session().is_some());
        took
    };
    let token = db.auth().issue_session(account, spec(ed_device)).unwrap();
    let _ = prove(&token, &|m| ed.sign(m));
    c.bench_function("auth/validate_bound", |b| {
        b.iter(|| db.auth().validate(black_box(token.as_str())).unwrap());
    });
    // A challenge works once per session, each newer than the last: a
    // round over many sessions takes more than a millisecond.
    let ed_sign = |m: &[u8; 32]| ed.sign(m);
    let p256_sign = |m: &[u8; 32]| p256.sign_sha256_fixed(m);
    let cases: [(&str, nex_db::DeviceId, Sign<'_>); 2] = [
        ("auth/prove_device_ed25519", ed_device, &ed_sign),
        ("auth/prove_device_p256", p256_device, &p256_sign),
    ];
    for (name, device, sign) in cases {
        let tokens: Vec<nex_db::Token> = (0..200)
            .map(|_| db.auth().issue_session(account, spec(device)).unwrap())
            .collect();
        let mut i = 0usize;
        let mut group = c.benchmark_group(name);
        let _ = group.sample_size(20);
        let _ = group.bench_function("1", |b| {
            b.iter_custom(|iters| {
                let mut total = Duration::ZERO;
                for _ in 0..iters {
                    i = (i + 1) % tokens.len();
                    total += prove(&tokens[i], sign);
                }
                total
            });
        });
        group.finish();
    }
}
