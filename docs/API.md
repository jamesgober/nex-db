<h1 align="center">
        <img width="99" alt="Rust logo" src="https://raw.githubusercontent.com/jamesgober/rust-collection/72baabd71f00e14aa9184efcb16fa3deddda3a0a/assets/rust-logo.svg">
    <br><b>nex-db</b><br>
    <sub><sup>API REFERENCE</sup></sub>
</h1>
<div align="center">
    <sup>
        <a href="../README.md" title="Project Home"><b>HOME</b></a>
        <span>&nbsp;│&nbsp;</span>
        <a href="./README.md" title="Documentation"><b>DOCS</b></a>
        <span>&nbsp;│&nbsp;</span>
        <span>API</span>
        <span>&nbsp;│&nbsp;</span>
        <a href="./LOG_FORMAT.md" title="Log format"><b>LOG FORMAT</b></a>
        <span>&nbsp;│&nbsp;</span>
        <a href="./FILE_FORMATS.md" title="File formats"><b>FILE FORMATS</b></a>
    </sup>
</div>
<br>

This is the whole public API planned for 1.0, in the order most applications
meet it: the everyday calls first (Tier 1), then configuration and the wider
operations (Tier 2), then the parts few applications need (Tier 3).

Every item carries the version it arrived in, or **planned** when it is not
built yet ([`dev/ROADMAP.md`](../dev/ROADMAP.md) says when). The examples of
built items are compiled and run as doctests; planned items are shown as
signatures. Changing a name or shape needs a recorded decision, and the
changelog says how to migrate. Until 0.8 these were called `Rid` and `Login`
and the entry and hit accessors `rid()`: see the 0.8.0 changelog.

Grades say how much an item matters: **P0** required, **P1** expected, **P2**
high value, **P3** nice to have. Every P0 and P1 item exists by 1.0.

- [Setup](#setup)
- [Tier 1](#tier-1)
- [The database](#the-database)
- [Transactions](#transactions)
- [The auth engine](#the-auth-engine)
- [The content engine](#the-content-engine)
- [The change feed](#the-change-feed)
- [Health and observers](#health-and-observers)
- [Backup and restore](#backup-and-restore)
- [Read replica](#read-replica)
- [When a database does not open](#when-a-database-does-not-open)
- [Errors](#errors)
- [Limits](#limits)
- [What the API never offers](#what-the-api-never-offers)
- [Examples in the repository](#examples-in-the-repository)

## Setup

nex-db is not published. Depend on it from its repository:

```toml
[dependencies]
nex-db = { git = "https://github.com/jamesgober/nex-db", tag = "v0.9.56" }
# or pick engines:
# nex-db = { git = "...", tag = "v0.9.56", default-features = false, features = ["auth"] }
```

| Feature | Default | Adds |
|---|---|---|
| `auth` | yes | the auth engine: accounts, passwords, sessions |
| `content` | yes | the content engine: entities, routes |
| `split-auth` (0.5) | no | the auth engine in its own process (see [Split auth](#split-auth-05)) |
| `metrics` (0.4) | no | an observer that reports into metrics-lib |
| `totp` (0.9) | no | TOTP second factors, in pure Rust: no C compiler, so it builds for musl |
| `passkey` (0.9) | no | passkeys, through crypt-io's AWS-LC backend: needs a C compiler; on Windows x86-64 no NASM |
| `mfa` (0.4.1) | no | `totp` and `passkey` |
| `audit-export` (0.8) | no | signed audit exports (`Auth::audit_export`), through crypt-io's Ed25519 on the same backend as `passkey` |
| `device` (0.9.25) | no | device-bound sessions (see [Device-bound sessions](#device-bound-sessions-0925)), through crypt-io's pure-Rust P-256 and Ed25519: no C compiler. Needs Rust 1.87; the rest of nex-db builds with 1.85 |
| `vault` (0.9.34) | no | `Keys::vault(name)`: the root key from the OS credential store, through key-vault's `OsFetch` (no other crate) |

The core (commit log, catalog, recovery) is always built. A database that uses
an engine the build leaves out refuses to open with `Error::Invalid`.

The minimum supported Rust version is 1.85. nex-db has no async runtime. A
commit blocks until the log sync that covers it; `hash_password`,
`sign_up`, `verify_password`, and `sign_in` block for one password hash; a feed read
blocks until the next change. From 0.4 the database runs one thread of its
own (with the `content` feature), which sleeps until a scheduled publish or
unpublish is due; expiry and checkpoints run on the threads that commit.

## Tier 1

Open a database, put a page and get it back, sign a user up and in, and
serve a request. Each is one line.

```rust
use nex_db::{Entity, SessionSpec, SignIn, Validation};

# let dir = std::env::temp_dir().join(format!("nex-db-api-tier1a-{}", std::process::id()));
# let _ = std::fs::remove_dir_all(&dir);
let db = nex_db::open(&dir)?; // creates the database on first use

let id = db.content().put(Entity::new("page").field("title", "Hello").path("/hello"))?;
let page = db.content().get(id)?.expect("published");

let account = db.auth().sign_up("ann@example.com", "correct horse battery staple")?;
let signed_in = db.auth().sign_in("ann@example.com", "correct horse battery staple", SessionSpec::web())?;

// Each request: check the session cookie, then find the page at the path.
if let SignIn::Success { token, .. } = signed_in {
    assert!(matches!(db.auth().validate(&token)?, Validation::Valid(s) if s.account() == account));
}
let route = db.content().resolve(nex_db::DEFAULT_SITE, "/hello")?.expect("served");
assert_eq!(route.entity(), page.id());
# drop(db);
# std::fs::remove_dir_all(&dir).unwrap();
# Ok::<(), nex_db::Error>(())
```

The longer flow: sign a user up across two engines in one commit, sign in,
validate the session on each request, and resolve a page.

```rust
use nex_db::{Entity, SessionSpec, SignIn, Validation};

# let dir = std::env::temp_dir().join(format!("nex-db-api-tier1-{}", std::process::id()));
# let _ = std::fs::remove_dir_all(&dir);
let db = nex_db::open(&dir)?;

// Sign up: an account (auth) and a profile page (content), both or neither.
let password = db.auth().hash_password("correct horse battery staple")?;
let account = db.commit(|tx| {
    let account = tx.auth().create_account("ann@example.com", &password)?;
    tx.content().put(
        Entity::new("profile")
            .field("account", account)
            .site("example.com")
            .path("/u/ann"),
    )?; // put = create and publish; create alone makes a draft
    Ok(account)
})?;

// Sign in: the password is checked inside the auth engine.
let SignIn::Success { token, .. } =
    db.auth().sign_in("ann@example.com", "correct horse battery staple", SessionSpec::web())?
else {
    return Ok(()); // wrong identifier or password: show the sign-in form again
};
// token.as_str() is the cookie value.

// Every signed-in request: validate the cookie.
match db.auth().validate(token.as_str())? {
    Validation::Valid(session) => assert_eq!(session.account(), account),
    _ => { /* not signed in: treat as a guest */ }
}

// Every content request: resolve the path, then read the published entity.
let route = db.content().resolve("example.com", "/u/ann")?.expect("published");
let page = db.content().get(route.entity())?.expect("exists");
assert_eq!(page.field("account").and_then(|v| v.as_account()), Some(account));

db.auth().revoke(token.as_str())?; // sign out
# drop(db);
# std::fs::remove_dir_all(&dir).unwrap();
# Ok::<(), nex_db::Error>(())
```

| Call | Since | Grade |
|---|---|---|
| `nex_db::open(path) -> Result<Database>` | 0.1 | P0 |
| `db.content().put(Entity) -> Result<EntityId>`: create and publish in one commit (also in a transaction) | 0.8 | P0 |
| `db.content().get(id) -> Result<Option<Entry>>` | 0.1 | P0 |
| `db.auth().sign_up(identifier, password) -> Result<AccountId>`: hash the password and create the account in one commit | 0.8 | P0 |
| `db.auth().validate(&token) -> Result<Validation>` | 0.1 | P0 |
| `db.auth().hash_password(password) -> Result<HashedPassword>` | 0.1 | P0 |
| `db.auth().sign_in(identifier, password, spec) -> Result<SignIn>` | 0.1 | P1 |
| `db.auth().revoke(&token) -> Result<bool>` | 0.1 | P0 |
| `db.auth().revoke_all(account) -> Result<u32>` | 0.3 | P0 |
| `db.content().resolve(site, path) -> Result<Option<RouteEntry>>` | 0.1 | P0 |
| `db.commit(\|tx\| ..) -> Result<T>` | 0.1 | P0 |

`sign_in` checks the password and issues a session in one call; applications
with their own session handling use `verify_password` (0.3) instead.

## The database

### Opening

`nex_db::open(path)` opens the directory, creating a new database when it is
empty. Opening an existing database replays its commit log, so every commit
that returned `Ok` before a crash is back and none that did not return appears
in part. Nothing is served until that has finished.

One process owns a directory at a time. A second `open` of the same directory,
from this process or another, fails with `Error::Locked`.

```rust
# let dir = std::env::temp_dir().join(format!("nex-db-api-open-{}", std::process::id()));
# let _ = std::fs::remove_dir_all(&dir);
let db = nex_db::open(&dir)?;
assert!(matches!(nex_db::open(&dir), Err(nex_db::Error::Locked)));
assert_eq!(db.path(), dir.as_path());
# drop(db);
# std::fs::remove_dir_all(&dir).unwrap();
# Ok::<(), nex_db::Error>(())
```

From 0.3 the builder configures what `open` takes by default:

| Builder call | Since | Default |
|---|---|---|
| `Database::builder(dir)` | 0.3 | |
| `.keys(Keys::file(path))`, `Keys::env(var)`, `Keys::in_directory()` | 0.3 | `Keys::in_directory()` |
| `.keys(Keys::secret(&mut [u8; 32]))`: key bytes the application holds; nex-db keeps its own copy and zeroes the buffer | 0.9.17 | |
| `.keys(Keys::vault(name))`: the root key in the OS credential store (feature `vault`) | 0.9.34 | |
| `.auth(AuthMode::embedded())`, `AuthMode::separate_process()`, `AuthMode::separate_process_program(path)` (feature `split-auth`) | 0.5 | embedded |
| `.max_snapshot_age(Duration)` | fixed at the default through 1.0 (D-207) | 60 s |
| `.checkpoint_every(bytes)`: log written between checkpoints, which bound the log and the time an open takes; since 0.9.50 a checkpoint runs on the database's own thread (`nex-db-checkpoint`), not on the commit that crosses the mark, unless the log is four marks past the last one | 0.3 | 64 MiB |
| `.max_sessions(n)`: sessions and revocations held at once (a revocation a day at most, since 0.9.37); past it `issue_session` fails with `Busy` (and since 0.9.55 `rotate`); since 0.8 one account holds at most 1,000 live sessions and 16 live single-use tokens (a new one evicts its oldest; since 0.9.55, 16 for each purpose); since 0.9.55 one account keeps at most a sixty-fourth of it in revocations (at least 128, at most 1,000; a new one removes its oldest that no session keeps from its rotations); a session that rotates keeps up to 64 entries, so size it for those (about 16 per active session that rotates every four minutes) | 0.3 | 1,000,000 |
| `.commit_queue(n)`, `.hashing_slots(n)` | fixed at the defaults through 1.0 (D-207) | 4,096; one per CPU |
| `.idempotency_window(Duration)`: how long an idempotency key of `commit_with` is kept; at least 1 second | 0.9.29 | 24 hours |
| `.memory_budget(bytes)`: one figure for the caches and write buffers, split across the realms and spaces this process hosts (below); at least 4 MiB | 0.9.11 | 64 MiB |
| `.observer(impl Observer)` | 0.4 | none |
| `.open() -> Result<Database>` | 0.3 | |

The memory budget is split as follows, and set again whenever a realm or
space is added, so it holds however many there are:

- Half is one block cache, shared by every store (a realm's accounts, a
  space's content), so a busy store takes the room an idle one leaves.
- A quarter is the stores' write buffers, divided evenly, at most 4 MiB and
  at least 256 KiB each (so 32 stores at the smallest budget take 8 MiB).
- An eighth is the spaces' entry caches and an eighth their route caches,
  divided evenly and bounded in bytes.

Outside the budget, each bounded on its own and reported by `db.memory()`:
the versions kept for snapshots (64 MiB), the change feed (4 MiB), sessions
(`max_sessions`), and a compaction's buffers. Since 0.9.12 the stores' block
indexes are read through the block cache in parts of 64 entries, so the
budget bounds them; only each run's top level stays in memory
(`store_index_bytes`, about a 64th of the index, 2.4 MiB at 10,000,000
entities). The search index (with searchable fields) grows with the data.
With split auth (since 0.9.51) the auth process takes a quarter of the
budget, divided there the same way: half its block cache, a quarter its
realms' write buffers (it has no entry or route caches). The application
process keeps the other three quarters, and `budget_bytes` still reports the
whole budget. At the default 64 MiB the auth process has a block cache of
8 MiB and a 4 MiB write buffer for one realm, the sizes it had before. Each
process raises its part to the 4 MiB least on its own. `db.memory()` reports
the application process only.

Keys are named, or (0.9.17) given as bytes by the application, never
written in configuration. A key the database needs and cannot get keeps it
closed (`Error::KeyUnavailable`).

`Keys::vault(name)` (0.9.34, feature `vault`) reads the root key, 64
hexadecimal characters, from the operating system's credential store under
`name`:

| Platform | Store | Storing the key |
|---|---|---|
| Windows | Credential Manager, a generic credential | `cmdkey /generic:nex-db.site /user:nex-db /pass:<hex>` |
| macOS | the Keychain, a generic password whose service is `name` | `security add-generic-password -s nex-db.site -a nex-db -w <hex>`, then allow the program (below) |
| Linux and other Unix | systemd credentials, `$CREDENTIALS_DIRECTORY/name` | `LoadCredential=nex-db.site:/path` or `LoadCredentialEncrypted=` (from `systemd-creds encrypt`, which can seal it to the TPM) in the unit |

On macOS the Keychain asks before a program reads an item another program
stored, such as the `security` tool. Allow the program that opens the
database once, where someone can answer: run it and choose Always Allow. A
service started where no one can answer gets `Error::KeyUnavailable` at
once (since 0.9.35, through key-vault 1.3.1; before, the read waited for an
answer that never came).

The name is all the configuration holds. Names that mean different things on
different platforms are refused: empty, over 255 bytes, with a control
character, `/` or `\`, `.` and `..`. A missing secret, a refused name, or a
secret that is not 64 hexadecimal characters is `Error::KeyUnavailable`. The
secret is read once per open (a re-key reads the new one) into memory that is
wiped when dropped. With split auth the auth process reads the store itself:
the application passes only the name.

`Keys::secret` is for a key the application derives from a secret of its own
or fetches from a key service. nex-db never writes it to disk, so the same
bytes must be given at every open, and nothing else opens the database. A
key of 32 zero bytes is refused as a buffer that was never filled.

What a backup holds of the key depends on its source: `Keys::in_directory`
keeps the key file in the directory, and a backup copies it; with
`Keys::file` outside the directory, `Keys::env`, `Keys::vault`, or `Keys::secret`, neither
the directory nor a backup holds key material. To move an existing
database off the key in its directory, re-key it (`db.rekey(Keys::secret(&mut
key))`): the key file is overwritten and deleted, and backups taken from
then on hold no key. Backups taken before still hold the old key; destroy
them. A restored backup opens with the key the database had when the
backup was taken, from any source that gives the same bytes.

Commits never wait for a timer: a commit is written and synced as soon as no
other batch is being written, and commits that arrive meanwhile share the next
sync.

### Collections: realms and spaces

Data lives in collections, each bound to one engine when it is created. Auth
collections are **realms** (one namespace of accounts and sessions); content
collections are **spaces** (one or more sites). A new database has the realm
`users` and the space `site`, which `db.auth()` and `db.content()` use.

| Call | Since | Grade |
|---|---|---|
| `db.auth() -> Auth` (default realm) | 0.1 | P0 |
| `db.content() -> Content` (default space) | 0.1 | P0 |
| `db.define_realm(name, RealmPolicy) -> Result<()>` | 0.4 | P1 |
| `db.auth_realm(name) -> Result<Auth>` | 0.4 | P1 |
| `db.define_space(name, SpaceSpec) -> Result<()>` | 0.4 | P1 |
| `db.content_space(name) -> Result<Content>` | 0.4 | P1 |
| `db.collections() -> Vec<CollectionInfo>` (`name()`, `kind()`: `CollectionKind::Realm`, `Space`) | 0.4 | P2 |
| `db.set_realm_policy(name, RealmPolicy) -> Result<()>` (the default realm is `"users"`) | 0.4 | P1 |
| `tx.auth_realm(name) -> Result<AuthTx>`, `tx.content_space(name) -> Result<ContentTx>` | 0.4 | P1 |

A `RealmPolicy` sets a realm's lockout threshold and window
(`.lockout(failures, window, duration)`, default 10 within 15 minutes, for 15
minutes), absolute and idle session limits (`.max_session(d)`, at most and by
default 400 days; `.max_idle(d)`, none by default; a longer session asked for
is cut to them), whether new accounts start as `PendingVerification`
(`.pending_verification()`), and, since 0.9.14, the realm's listing budget
(see below). A changed policy applies to sign-ins and sessions from then on. A `SpaceSpec` sets a space's default locale and
fallback chains (the settings it starts with; `set_space` changes them).
Each realm has its own accounts, sessions, and keys: a token or identifier of
one realm means nothing in another. One commit may span realms and spaces.
A database holds up to 15 realms and 15 spaces besides the defaults; names
are 1 to 64 ASCII letters, digits, `-`, or `_`.

The listing budget bounds the admin listings of a realm: `sessions`,
`api_keys`, `passkeys`, and `devices` of one account together may return
`.listing_budget(items)` items a minute (default 10,000; an empty listing
counts one), and as many accounts as that may be listed in a minute. Since
0.9.55 the budget holds per account: before, one budget counted every
account's listings, so one account that listed its own items often enough
made every account's listings wait. The listing that crosses the budget is
answered whole; after it, that account's listings, or a listing of an
account not yet listed in the minute once the minute's accounts are used
up, return `Error::Busy { what: "the admin listing budget" }` until the next
minute, and each refusal raises `SecurityEvent::ListingBudgetExhausted`. `.unlimited_listings()` removes the
limit. Sign-in, session checks, and `account(id)` are not listings and are
never refused by it. The count is kept in memory by the process that hosts
the realm (the auth process with split auth), so it starts again at a
restart. The budget slows code in the process that walks every account to
copy out its sessions and keys; it does not stop it.

A collection never changes engine. Dropping one (`db.drop_collection(name)`,
planned, P2) will mark it and reclaim it in the background.

### Reading at one snapshot

Single reads (`validate`, `resolve`, `get`) see the latest committed state. To
read several things as of one moment, use `db.read`:

| Call | Since | Grade |
|---|---|---|
| `db.read(\|r\| ..) -> Result<T>` | 0.3 | P0 |
| `r.auth() -> AuthRead`: `validate(token)` (latest), `standing(account)` | 0.3 | P0 |
| `r.content() -> ContentRead`: `get(id)`, `resolve(site, path)` | 0.3 | P0 |

Every read inside the closure sees the same commit. A snapshot held longer
than the configured maximum fails with `Error::SnapshotTooOld`, so a forgotten
reader cannot hold memory without limit. Since 0.9.5 the versions kept for
running snapshots are also capped at 64 MiB together: past it, the oldest
snapshots end early and fail the same way, so a burst of writes under a long
read cannot grow memory without limit either. Session state is the exception: a
revoked session is revoked for every snapshot at once.

## Transactions

`db.commit(|tx| ..)` runs the closure, then commits everything it staged as
one atomic write across every engine it touched. When `commit` returns `Ok`,
the commit survives a crash.

```rust
use nex_db::{Entity, Error};

# let dir = std::env::temp_dir().join(format!("nex-db-api-tx-{}", std::process::id()));
# let _ = std::fs::remove_dir_all(&dir);
# let db = nex_db::open(&dir)?;
let password = db.auth().hash_password("pw for bo")?;
db.commit(|tx| {
    let account = tx.auth().create_account("bo@example.com", &password)?;
    let profile =
        tx.content().create(Entity::new("profile").field("account", account).path("/u/bo"))?;
    tx.content().publish(profile)?;
    Ok(())
})?;

// The path is taken: the whole commit is refused, so no account is created.
let again = db.commit(|tx| {
    let account = tx.auth().create_account("bo2@example.com", &password)?;
    tx.content().create(Entity::new("profile").field("account", account).path("/u/bo"))?;
    Ok(())
});
assert!(matches!(again, Err(Error::AlreadyExists { what: "path" })));
assert!(matches!(db.auth().sign_in("bo2@example.com", "pw for bo", nex_db::SessionSpec::web())?, nex_db::SignIn::Failed));
# drop(db);
# std::fs::remove_dir_all(&dir).unwrap();
# Ok::<(), nex_db::Error>(())
```

Rules:

- Nothing is written until the closure returns `Ok`. An `Err` from the closure
  is returned unchanged and nothing is written.
- Reads inside the closure see the latest committed state, not one fixed
  snapshot: two reads can straddle another commit. Writes are first-committer
  wins: a commit conflicts when a key it writes was committed by someone else
  after it started. On a conflict the closure runs again, up to four times in
  all, then `commit` returns `Error::Conflict`. The closure must therefore have
  no side effects outside `tx`. When a write is derived from what the closure
  read (a total, a counter, an index page), use `commit_serializable`, which
  also conflicts when a key the closure read was committed after it started.
  (Before 0.8 this said "snapshot isolation", which the reads did not give.)
- Do slow work (hashing a password) before `commit`, not inside it.
- Return what the commit made (an `AccountId`, a `Token`, a `EntityId`) from the
  closure. A value kept from an attempt that was retried never becomes valid.
- The 16 MiB limit is for the whole commit across engines; a larger one is
  refused with `Error::Invalid { field: "commit", .. }`. Split large bodies
  and large releases into several commits.
- The snapshot age limit (60 s) also limits how long a closure may run.
- If the log write or sync fails, the database stops accepting commits
  (`Error::Storage`); reads continue. Restart the process.

| Call | Since | Grade |
|---|---|---|
| `db.commit(\|tx\| ..) -> Result<T>` | 0.1 | P0 |
| `tx.auth() -> AuthTx`, `tx.content() -> ContentTx` | 0.1 | P0 |
| `db.commit_serializable(\|tx\| ..) -> Result<T>` (also checks what the closure read: entities, routes, types and settings, references to an entity, accounts, identifiers, sessions, the roles policy; not listings or other index reads); `tx.content().draft(id)` reads inside a transaction | 0.4 | P1 |
| `db.commit_with(CommitOptions, \|tx\| ..) -> Result<Committed<T>>`; `CommitOptions::new().idempotency_key(&[u8]).attempts(n).serializable(bool)` | 0.9.29 | P2 |
| `db.enable_commit_keys() -> Result<()>`, `db.commit_keys_enabled() -> bool` | 0.9.29 | P2 |
| `db.enable(Feature) -> Result<()>`, `db.features() -> Vec<Feature>`, `db.is_enabled(Feature) -> bool`; `Feature::CommitKeys`, `Feature::Releases`, from 0.9.31 `Feature::SealedAudit`, from 0.9.39 `Feature::DraftReferences`, from 0.9.40 `Feature::RevisionPolicy`, from 0.9.44 `Feature::ValueFiles` (refused by `enable`: see `enable_value_files`) | 0.9.30 | P2 |
| `db.enable_value_files(backup_dir) -> Result<Option<BackupInfo>>`, `db.value_files_backup() -> Option<(PathBuf, Position)>` | 0.9.44 | P2 |

An idempotency key makes a retried request commit at most once. A commit with
a key already used within the idempotency window (24 hours by default) writes
nothing and returns `Committed::Duplicate { position }`, the position of the
commit that used it; a new one returns `Committed::New(value)`.

- The key (1 to 128 bytes, such as a request id) is recorded in the same log
  record as the commit's writes, so both land or neither does. Only a BLAKE3
  digest of it is stored.
- Keys are one space for the whole database. Put in the key what the request
  acts for, such as the account and the request id: a key one user can
  choose must never match a request of another user's, which would then
  answer `Duplicate` and commit nothing.
- Two commits racing with one key: one commits; the other conflicts, runs
  again, and finds the key used.
- A closure that fails or stages nothing records no key.
- `attempts(n)` (1 to 16, default 4) is how many times the closure runs when
  commits conflict; `serializable(true)` checks what it read, as
  `commit_serializable` does.
- Keys need `enable_commit_keys()` first. Until then a keyed `commit_with` is
  refused (`Error::Invalid`, field `commit keys`) and runs nothing; one
  without a key commits as `commit` does.
- `enable_commit_keys()` is a one-way step for older versions. A database
  where it has not run opens in any version. Once it has run, the catalog is
  written in format 3, and versions before 0.9.29 refuse to open the
  database, so no older version commits without recording keys. nex-db
  never runs it on its own.
- After `enable_commit_keys()`, 0.9.28 and older report the database as
  corrupt (`NEX-1007`, "the catalog checkpoint failed a check"). It is not
  corrupt: it needs 0.9.29 or later. Do not restore it from a backup; open
  it with 0.9.29 or later. From 0.9.29 on, a catalog format newer than the
  version knows is reported as `NewerFormat` (NEX-1015) instead.
- `enable(Feature::CommitKeys)` is `enable_commit_keys()`.
- Keys are kept in a store of their own (`keys/store/`), backed up, restored,
  and shipped to replicas with everything else. A checkpoint drops the keys
  older than the window; a compaction wipes them from the files.

## The auth engine

The auth engine keeps accounts, password hashes, and sessions. It has typed
operations only: no query, scan, list, or export of credentials, session
tokens, or identifiers exists at any tier. Its files and its parts of the log
are encrypted with its own keys (0.3), and from 0.5 it can run in its own
process.

### Sessions

A session token is 48 characters of URL-safe base64, ready for a cookie. The
plaintext exists once, in the value `issue_session` or `sign_in` returns; the
database keeps only a keyed digest of it, so a copy of the database files
holds no usable token. `Token` shows nothing in `Debug` and is wiped from
memory when dropped.

```rust
use nex_db::{RevokeReason, SessionSpec, Validation};

# let dir = std::env::temp_dir().join(format!("nex-db-api-sessions-{}", std::process::id()));
# let _ = std::fs::remove_dir_all(&dir);
# let db = nex_db::open(&dir)?;
# let password = db.auth().hash_password("pw")?;
# let account = db.auth().create_account("cy@example.com", &password)?;
let token = db.auth().issue_session(account, SessionSpec::web())?; // 30 days
assert_eq!(format!("{token:?}"), "Token(..)");
assert!(matches!(db.auth().validate(token.as_str())?, Validation::Valid(_)));

assert!(db.auth().revoke(token.as_str())?);
assert_eq!(
    db.auth().validate(token.as_str())?,
    Validation::Revoked { reason: RevokeReason::Revoked }
);
assert_eq!(db.auth().validate("not a token")?, Validation::Malformed);
# drop(db);
# std::fs::remove_dir_all(&dir).unwrap();
# Ok::<(), nex_db::Error>(())
```

`Validation` (non-exhaustive) is one of:

| Variant | Meaning |
|---|---|
| `Valid(Session)` | a live session; `Session` is a small `Copy` value |
| `Expired` | its absolute lifetime, or (0.3) its idle limit, has passed |
| `Revoked { reason }` | revoked; `RevokeReason` (non-exhaustive): `Revoked`, and from 0.3 `Rotated`, `SignedOutEverywhere`, `Erased`, and from 0.9.16 `Displaced` (a newer session took its place under `max_per_account`) |
| `Unknown` | well formed, but no such session |
| `Malformed` | not a token: wrong length, alphabet, or version |
| `ProofNeeded` (0.9.25) | a live session bound to a device, with no proof of the device's key fresh in this process (see [Device-bound sessions](#device-bound-sessions-0925)) |

Every outcome except `Valid` means the caller is a guest. The reason is there
so an application can score suspicious traffic.

A revoked token reads as `Revoked { reason }` for a day after the revocation
(never past its session's expiry) and as `Unknown` after; its entry in the
session table goes then. Since 0.9.37 this holds for every reason; before,
only a rotated token's entry ended after a day, and a sign-out, a sign-out
everywhere, an erasure, or a displaced session held its entry until the
session's absolute expiry, past its idle limit and counted against
`max_sessions`. The entry only says why the token stopped working: tokens are
random and a revocation is always applied after the issue it ends, so no
replay, restore, or replica can bring the session back once the entry is gone.

Since 0.9.55 one account keeps at most a sixty-fourth of `max_sessions` in
revoked entries (at least 128, at most 1,000): past it, its oldest revoked
entry that no live session keeps from its rotations goes, and that token
reads as `Unknown`. One account that signs in and
out without end then cannot fill the table every account shares. An entry
already in the log never fails to apply for lack of room: every call that
adds an entry checks `max_sessions` first, and the table has room for four
times that, allocated only as entries arrive; a checkpoint from a larger
`max_sessions` opens with the entries past the room left out.

`Session` gives `account()`, `created_at()`, `expires_at()`, from 0.3
`idle_limit()`, `recheck_at()`, and `payload() -> &[u8]`, and from 0.9 `id()`:
the `SessionInfo::id()` that `sessions(account)` lists for it, to mark "this
device" or to sign out the others. The payload is up to
256 bytes the application stored with the session (permissions, attributes),
opaque to nex-db.

`SessionSpec` builds what `issue_session` stores:

| Call | Since |
|---|---|
| `SessionSpec::web()` (30 days), `SessionSpec::new(ttl)` (up to 400 days) | 0.1 |
| `.idle(Duration)`, `.recheck_after(Duration)`, `.payload(bytes) -> Result<SessionSpec>` (at most 256 bytes) | 0.3 |
| `.max_per_account(n)`, `.per_account() -> Option<u32>` | 0.9.16 |
| `.device(DeviceId)`, `.prove_every(Duration) -> Result<SessionSpec>` (1 minute to 24 hours, default 10 minutes), `.bound_device()`, `.proof_interval()` (feature `device`) | 0.9.25 |

| Operation | Since | Grade | Notes |
|---|---|---|---|
| `validate(token) -> Result<Validation>` | 0.1 | P0 | read only |
| `issue_session(account, spec) -> Result<Token>` | 0.1 | P0 | durable; since 0.9 refused (`Invalid`, `reason = "may not sign in"`) for an account whose standing blocks sign-in now (locked out, suspended, banned), a standing changed earlier in the same transaction included |
| `revoke(token) -> Result<bool>` | 0.1 | P0 | takes effect ahead of ordinary commits; `false` when the token names no session or one already revoked; on a decoy (0.8), `false`, `SecurityEvent::DecoyPresented`, and the decoy stays planted |
| `retire_decoy(token) -> Result<bool>` | 0.8 | defence | removes a planted decoy; `false` when the token is not one; also in a transaction |
| `rotate(token) -> Result<Token>` | 0.3 | P0 | the old token becomes `Revoked { Rotated }`; since 0.9.35 a session keeps only the two tokens it replaced last (for a day at most), and one presented after its successor was used revokes the session (see below); since 0.9.55 it also keeps every token it replaced in the last hour, up to 64, and a sixty-fifth rotation within the hour fails with `Busy { what: "session rotation" }`, leaving the token it was given working, so go on with that one; since 0.9.55 a full table fails it with `Busy`, as for an issue; since 0.9.58 a session bound to a device keeps the tokens past the last two for an hour after their rotation, or as long as a proof of it holds if that is longer (at most 64; past that the oldest goes), and a session that ends keeps only the two it replaced last (see below) |
| `revoke_all(account) -> Result<u32>` | 0.3 | P0 | signs the account out everywhere; returns how many sessions ended |
| `sessions(account) -> Result<Vec<SessionInfo>>` | 0.4 | P2 | newest first; `SessionInfo`: `id()`, `created_at()`, `expires_at()`, `last_used_at()`, `idle_limit()`; never tokens or digests; single-use tokens are not listed |
| `revoke_session(account, SessionId) -> Result<bool>` | 0.4 | P2 | for "sign out that device"; a `SessionId` (32 hex digits as text) is a keyed digest of the session's digest: random to anyone without the keys and no way to the token; also in a transaction |
| `plant_decoy() -> Result<Token>` | 0.7 | defence | a token that names no session, for places only an attacker would use it; `validate` answers `Unknown`, as for any token never issued, and raises `SecurityEvent::DecoyPresented`; never reclaimed; `retire_decoy` removes it (0.8; before, `revoke` did); also in a transaction |

### Accounts and passwords

```rust
use nex_db::{SessionSpec, SignIn};

# let dir = std::env::temp_dir().join(format!("nex-db-api-accounts-{}", std::process::id()));
# let _ = std::fs::remove_dir_all(&dir);
# let db = nex_db::open(&dir)?;
let password = db.auth().hash_password("hunter2 hunter2")?;
let account = db.auth().create_account("Dee@Example.com ", &password)?;

// Identifiers are trimmed and compared without case.
assert!(matches!(
    db.auth().sign_in("dee@example.com", "hunter2 hunter2", SessionSpec::web())?,
    SignIn::Success { account: a, .. } if a == account
));
assert!(matches!(
    db.auth().sign_in("dee@example.com", "wrong", SessionSpec::web())?,
    SignIn::Failed
));
assert!(matches!(
    db.auth().create_account("dee@example.com", &password),
    Err(nex_db::Error::AlreadyExists { what: "identifier" })
));
# drop(db);
# std::fs::remove_dir_all(&dir).unwrap();
# Ok::<(), nex_db::Error>(())
```

Passwords are hashed with Argon2id inside the auth engine; the hash never
leaves it. `HashedPassword` is opaque and wiped on drop. Hashing takes tens of
milliseconds by design, and only as many hashes run at once as there are
hashing slots; past that a call waits up to 250 ms for a slot, behind at most
two waiting per slot (since 0.9.56), then gets `Error::Busy`. An unknown
identifier costs the same
work as a wrong password, and both give `SignIn::Failed`, so the outcome does
not reveal which accounts exist.

Identifiers are stored only as keyed digests and cannot be read back: keep the
email address in the application's own profile if it needs to show or send to
it.

| Operation | Since | Grade | Notes |
|---|---|---|---|
| `hash_password(password) -> Result<HashedPassword>` | 0.1 | P0 | before `commit` |
| `create_account(identifier, &HashedPassword) -> Result<AccountId>` | 0.1 | P0 | unique by identifier |
| `sign_up(identifier, password) -> Result<AccountId>` | 0.8 | P0 | `hash_password` and `create_account` in one call and its own commit; in a transaction, hash first and use `create_account` |
| `sign_in(identifier, password, spec) -> Result<SignIn>` | 0.1 | P0 | check and issue in one call |
| `verify_password(identifier, password) -> Result<PasswordCheck>` | 0.3 | P1 | check only; ten failures within fifteen minutes lock sign-in out for fifteen minutes (set per realm from `RealmPolicy`); see below |
| `account(id) -> Result<Option<Account>>` | 0.4 | P0 | standing, created, roles; never the hash, never identifiers; since 0.9.55 an error when the account's data key slot is damaged (`Unreadable` since 0.9.56, `Corrupt` in 0.9.55; before, `None`): a loop over accounts should skip and report such an account |
| `standing(account) -> Result<Option<Standing>>` | 0.3 | P0 | the read a request makes when a session's `recheck_at` has passed |
| `set_standing(account, Standing, by: Option<AccountId>) -> Result<()>` | 0.3 | P0 | a ban, suspension, or lock-out set here ends every session at once; `by` names who set it |
| `set_password(account, &HashedPassword) -> Result<()>` | 0.4 | P1 | ends the account's other sessions |
| `add_identifier(account, identifier)`, `remove_identifier(account, identifier) -> Result<bool>` | 0.4 | P1 | a second email, a username; at most five per account, and never fewer than one |
| `erase_account(account) -> Result<()>` (also in a transaction) | 0.5 | P2 | removes the account's records (record and password hash, identifiers, TOTP, recovery codes, passkeys, API keys) and destroys its data key, so no copy of its private records in the log, a store file, or a backup restored by nex-db can be read; its sessions end as `Revoked { Erased }`; its identifiers are free again; commits ahead of ordinary commits. Content referring to the account is the application's |

`SignIn` (non-exhaustive): `Success { account, token }` and `Failed` (0.1);
`LockedOut { until: Option<SystemTime> }` (0.3) and
`NeedsSecondFactor { challenge }` (0.4.1). `LockedOut` covers a lock-out, and
before 0.9.55 a suspension and a ban too (see below); `until` is `None` when
only an administrator can lift it.

Since 0.8, while sign-in is locked out no password is checked: every password
answers `LockedOut`, after the same work as a check, so a guess made during a
lock-out learns nothing (before 0.8 only the right password answered
`LockedOut`, which named it). The lock-out after repeated failures counts
failures per account, and per identifier for one that names no account, so a
known and an unknown identifier lock out after the same failures and answer
alike. It is held in memory and kept in the session checkpoint, so it
survives a clean restart (not a crash); it commits nothing and ends no
session: someone who never had the password cannot sign the owner out of
their devices. A ban, a suspension, or a lock-out an administrator sets with
`set_standing` is durable and does end the account's sessions. Second-factor
checks (`verify_totp`, `check_totp`) count toward the same lock-out. When the
failure table holds 100,000 live windows, the oldest go first; counting never
stops.

Since 0.9.55 wrong second-factor codes also have a count of their own, per
account, that only an accepted code clears; the right password does not, on
any challenge. As many wrong codes in a row as the realm's lock-out allows
(`lockout_failures`, ten by default) lock the account out for the realm's
lock-out time, and thirty in a day lock it out until that day is over, however
they were spread. Both are held in memory like the failure count; a lock-out
they set is kept in the session checkpoint, as a lock-out of the account
(after a restart it answers as below for a lock-out by wrong passwords).
Since 0.9.56 wrong recovery codes count toward the same lock-out, and each
raises `SecurityEvent::RecoveryCodeFailed`; a new password ends a lock-out
by codes, the day's too, but keeps the day's count, so past thirty wrong
codes in a day each reset gives one more guess: thirty a day, and one more
for each reset. A form that takes a recovery code must therefore ask for
the account's password first, so a reset by email alone (someone who holds
the mailbox) buys no guesses at the codes.

Since 0.9.55 a lock-out by wrong passwords answers `LockedOut` only for the
identifier whose failures reached it; another identifier of the same account
answers `Failed`, still without a password check, so a lock-out never shows
that two identifiers are one account. A lock-out by wrong codes answers
`LockedOut` for every identifier.

Since 0.9.55 a standing that takes access away (a ban, a suspension, a
lock-out set with `set_standing`) answers `Failed` to every password, the
right one too, and no password is checked (the same work runs, so it costs what a
check costs). Telling it to the right password would tell a guesser that
the password is right. It counts as a failure, as a wrong password does, so
the account locks out after the same failures as any other. An application
that wants to tell a banned or suspended person why they cannot sign in does
so another way: by mail, or by reading `standing(account)` for a session
they still have. `standing`, `account`, and the `SignInBlocked` event still
show it. A passkey sign-in, which proves the passkey, still answers
`LockedOut`.

Since 0.9.55 a new password, set by `set_password` after a reset or by an
administrator, ends the account's lock-outs, by wrong codes too, so someone
who holds the old password cannot keep the owner out once the owner has a
new one. A lock-out by wrong codes, like one by wrong passwords, ends no
session and stops no API key.

Since 0.9.55 `sign_in` issues the session, or the second-factor challenge,
only while the account's password hash and its sign-out epoch are those its
check read: a password changed, or a sign-out everywhere, a ban, or an
erasure, landing while the check runs (about 30 ms) gives `Failed`. An
application that checks the password itself and issues its own session uses
`verify_password_marked` and `AuthTx::issue_session_marked` for the same.

`PasswordCheck` is `SignIn` without the session: `Verified(AccountId)`, `Failed`,
`LockedOut { until }`, `NeedsSecondFactor { account }` (0.4.1: the password
matched and the account has TOTP on; it is not signed in until
`check_totp` accepts a code; a wrong code counts as a failure, and while the
account is locked out `check_totp` answers `false` for every code).

`verify_password_marked(identifier, password) -> Result<(PasswordCheck,
Option<PasswordMark>)>` (0.9.55) is `verify_password` with a `PasswordMark` when
the password matched. `AuthTx::issue_session_marked(&mark, spec) ->
Result<Option<Token>>` issues the session only while the mark stands, and
gives `None` when the password was set again or the account was signed out
everywhere (a ban and an erasure do that too) since the check: treat `None`
as a failed sign-in. `PasswordMark::account()` names the account; the mark
holds no secret and prints none.

An account with TOTP on never signs in on its password alone, in any build:
one without the `totp` feature answers `NeedsSecondFactor` too, and cannot
complete it.

`Standing` (non-exhaustive): `Active`, `PendingVerification`,
`LockedOut { until }`, `Suspended { until: Option<SystemTime>, reason }`,
`Banned { reason }`. A reason is an application-defined `u32` code. A lock-out
or suspension whose `until` has passed reads as `Active`. Who set a standing
is in the audit log. A change of standing that takes access away revokes
every session of the account in the same commit.

### Second factors, tokens, keys, roles (0.4)

| Operation | Grade | Notes |
|---|---|---|
| `add_totp(account) -> Result<TotpEnrollment>`, `confirm_totp(account, code) -> Result<bool>`, `remove_totp(account) -> Result<bool>` (0.4.1, feature `totp`; also in a transaction) | P1 | a 160-bit secret, sealed; `TotpEnrollment::secret()` (base32) and `uri(issuer, label)` (`otpauth://`, SHA1, six digits, 30 s) shown once; TOTP is on once a code is confirmed; before then `add_totp` again replaces the unconfirmed secret; since 0.9 `add_totp` on an account with TOTP on is refused (`Invalid`, `field = "totp"`): turn it off with `remove_totp` first, and `confirm_totp` then returns `false` |
| `verify_totp(challenge, code, spec) -> Result<SignIn>` (0.4.1, feature `totp`) | P1 | completes `SignIn::NeedsSecondFactor`: the challenge is a single-use token that lasts five minutes; a wrong code counts toward lock-out and leaves the challenge for another try; a code works once (one step of drift either way) |
| `check_totp(account, code) -> Result<bool>` (0.4.1, feature `totp`; also in a transaction) | P1 | after `PasswordCheck::NeedsSecondFactor`, for an application that issues its own sessions; since 0.8 a wrong code counts toward the account's lock-out, and while it is locked out every code answers `false` |
| `new_recovery_codes(account) -> Result<RecoveryCodes>` (tx) | P1 | ten codes, `xxxxx-xxxxx` (Crockford base32, 50 bits each); replaces any earlier codes; shown once (`codes()`); stored as keyed digests |
| `use_recovery_code(account, code) -> Result<bool>` (tx) | P1 | `true` once per code; dashes, spaces, and case ignored; two uses at once give `true` to one; since 0.9.55 a use stays a use after a restore to an earlier point |
| `passkey_registration(account) -> Result<PasskeyChallenge>`, `add_passkey(account, &RelyingParty, &PasskeyRegistration) -> Result<PasskeyId>` (0.4.1, feature `passkey`; also in a transaction) | P2 | the challenge's bytes go to `navigator.credentials.create` (`as_bytes()`, `to_base64url()`), the account's id as the user id; checks the client data (type, challenge, origin, not cross-origin), the RP ID hash, user presence (and verification with `RelyingParty::require_user_verification`), and that the key is `ES256`, `EdDSA`, or `RS256`; attestation is not checked; `PasskeyRegistration::new(client_data_json, authenticator_data)` |
| `passkey_sign_in() -> Result<PasskeyChallenge>`, `verify_passkey(&RelyingParty, &PasskeyAssertion, spec) -> Result<SignIn>` (0.4.1, feature `passkey`) | P2 | a sign-in of its own (no password, no TOTP); the same checks, the signature, and a rising signature counter (an authenticator that keeps it at zero is allowed); `PasskeyAssertion::new(credential_id, client_data_json, authenticator_data, signature)`; challenges work once, within five minutes; since 0.9.56 a sign-in challenge is not stored (it carries its time and a tag), so asking for many fills nothing, and its use is recorded when a sign-in redeems it (a full session table answers that sign-in `Error::Busy`) |
| `passkeys(account) -> Result<Vec<PasskeyInfo>>`, `remove_passkey(account, PasskeyId) -> Result<bool>` (0.4.1, feature `passkey`) | P2 | `PasskeyInfo`: `id()`, `created_at()`, `last_used_at()` |
| `single_use_token(purpose, account, ttl) -> Result<Token>` | P1 | email verification, magic link, preview; `Purpose` (non-exhaustive): `VerifyEmail`, `ResetPassword`, `SignInLink`, `Preview`, `Custom(u16)`; `ttl` at most 30 days; never validates as a session; also in a transaction |
| `single_use_token_for(identifier, purpose, ttl) -> Result<Option<Token>>` | P1 | password reset by email address; the same work whether the identifier exists or not, so answer the same either way; since 0.8 a request for an unknown identifier takes no room in the session table; rate-limit the requests (each is a commit and an email) |
| `redeem(token, purpose) -> Result<Option<AccountId>>` | P1 | works once, for the purpose it was issued for; two redeems at once give the account to one; also in a transaction |
| `create_api_key(account, scopes: &[&str], expiry: Option<SystemTime>) -> Result<ApiKey>` | P1 | the key text (`as_str()`) is shown once; `id()` to revoke it; at most 32 scopes of 1 to 64 bytes without spaces, stored and returned as given; also in a transaction |
| `api_keys(account) -> Result<Vec<ApiKeyInfo>>` (0.9) | P1 | oldest first, revoked and expired keys included; `ApiKeyInfo`: `id()`, `created_at()`, `expires_at()`, `revoked_at()`, `scopes()`; never the text, which is not stored (only a keyed BLAKE3 digest of it is); reads every key record of the realm (an estimated 1 to 2 us each) |
| `validate_api_key(text) -> Result<ApiKeyCheck>`, `revoke_api_key(id) -> Result<bool>` | P1 | `ApiKeyCheck` (non-exhaustive): `Valid { account, id, scopes }`, `Expired`, `Revoked`, `Unknown`, `Malformed`, and since 0.9.55 `Blocked`: a live key whose account is suspended or banned, which works again once the standing lifts; a key of an account that no longer exists answers `Revoked`; a lock-out does not stop a key, whether by failed sign-ins, by wrong codes, or set with `set_standing`, since other people's wrong passwords can cause one and must not be able to stop an account's programs; two reads of the account store (one before 0.9.55); a session token is never a key, nor a key a session; since 0.9.55 an API key or a passkey made while its account is erased lands with the erasure's commit refused or not at all |
| `define_role(Role) -> Result<RoleId>`, `assign_roles(account, &[RoleId])`, `roles(account)`, `role(id)`, `role_named(name)` | P1 | `Role::new(name).permission(p).inherits(id)`, read back with `permissions()` and `inherited()`; `RoleId::get()` and `RoleId::from_u32` store an id as a number; a role inherits only roles already defined; roles are never removed; at most 256 per realm and 16 per account |
| `allowed(account, permission) -> Result<bool>` | P1 | checks the account's roles against the current policy |
| `link_external(account, provider, subject)`, `unlink_external(account, provider, subject) -> Result<bool>` (also in a transaction), `find_external(provider, subject) -> Result<Option<AccountId>>` (0.9.28) | P2 | OAuth and OpenID Connect sign-in: the application checks the provider's token, then finds the account by the subject (`sub`) it vouched for; `provider` is the application's own name for it (1 to 64 printable ASCII bytes), `subject` 1 to 255 bytes, both compared exactly; stored only as a keyed digest like an identifier, in a domain no identifier reaches, and counted among the account's five identifiers; an identity is linked to one account and a second link is refused, never moved (`AlreadyExists { what: "external identity" }`); an email address is no part of an identity; link and unlink raise `SecurityEvent::ExternalLinked`/`ExternalUnlinked` once the commit lands; a found account's standing still decides whether it gets a session; an account keeps at least one identifier or identity; nothing lists them; erasing the account frees them |
| `bind_device`, `devices`, `remove_device` (0.9.25, feature `device`) | P2 | see [Device-bound sessions](#device-bound-sessions-0925) |

`TotpEnrollment`, `RecoveryCodes`, `ApiKey`, and `Token` show nothing in
`Debug` and are wiped from memory when dropped.

### Audit (0.3)

Every security write a commit applies (an account created or erased, a
session issued, rotated, revoked, or evicted, a sign-out everywhere, a
password, identifier, role, or standing changed, a decoy planted, from
0.9.15 a re-key, and from 0.9.16 a session displaced) adds an
event to the realm's hash-chained audit log in the same commit. A failed
sign-in commits nothing, so it is not in the log; failures are counted in
memory for the lock-out (see `verify_password`). The chain is keyed (BLAKE3
under a key derived from the root key), so checking it takes the key.

Until sealed audit records are enabled, the chain is not encrypted: anyone
who reads the directory sees each event's kind, time, and account id (not
identifiers, passwords, or tokens), including when decoys were planted, and
an erased account's history stays.

**Sealed audit records** (0.9.31): `db.enable(Feature::SealedAudit)` seals
the records of every later commit, in every realm.

- Each record's action and target (`session.issued`, `account <id>`) are
  sealed together with AES-256-GCM-SIV under a key derived from the
  realm's audit key, padded to 64 bytes, so every event seals to the same
  size. The record holds the action `sealed` and the ciphertext in hex.
- The nonce is the record's id and the associated data its id, time, and
  actor, so the same record seals to the same bytes. That is what lets a
  replay after a crash, and a replica, write the chain exactly as it was
  first written. GCM-SIV keeps that safe: a repeated nonce shows only that
  two equal records are equal.
- Still readable: each record's time, its commit (`commit <seq>.<n>`), and
  the number of records. Records written before the switch stay as they
  were; the chain links them all as before.
- The switch is at the commit that enabled it, recorded in the catalog, so
  a replay and a replica seal exactly the same records. With split auth
  the auth process seals.
- An audit export opens the sealed records: an auditor sees the events as
  before.
- A one-way step for older versions: the catalog is written in format 4
  with a feature bit they do not know. 0.9.29 and 0.9.30 report the
  database as made by a newer nex-db (`NewerFormat`, NEX-1015); 0.9.28 and
  older report it as corrupt (NEX-1007). It is not corrupt: it needs 0.9.31
  or later. nex-db never enables it on its own.
- Cost: about 0.43 us to seal a record (`auth/audit_seal_record`), inside
  the commit's apply; `auth/issue_durable` went from 2.33 ms to 2.41 ms
  with it (`auth/issue_durable_sealed_audit`), within the noise of the
  sync. Each sealed record takes about 120 bytes more of the chain file.

With the `audit-export` feature (0.8, P3), `db.auth().audit_export(ids) ->
Result<AuditExport>` verifies the whole chain and signs the records with ids
in `ids` (any range of `u64`) with the realm's Ed25519 key, derived from the
root key. An auditor checks the export with the realm's public key alone
(`db.auth().audit_public_key()`, published out of band):

| Call | Since | Grade |
|---|---|---|
| `audit_export(ids) -> Result<AuditExport>`, `audit_public_key() -> Result<[u8; 32]>` | 0.8 | P3 |
| `AuditExport::from_bytes(bytes, &public_key) -> Result<AuditExport>`, `to_bytes()` | 0.8 | P3 |
| `export.events() -> &[AuditEvent]` (`id()`, `at()`, `commit()`, `action()`, `target()`), `range()`, `chain_len()` | 0.8 | P3 |
| `later.continues(&earlier) -> bool`: the ranges join with nothing left out | 0.8 | P3 |

A valid export proves that the chain verified when it was made and that
these are its records with consecutive ids over the range, unchanged and
none left out. Events carry ids, kinds, and times only. Each export carries
the chain's link before and after its range, so exports of consecutive
ranges join (`continues`). With split auth (since 0.9.51) the auth process
verifies the chain and signs the export, which crosses to the application in
one message, and the application checks the signature before returning it;
an export over 16 MiB (about 200,000 events) is refused there, so export a
long chain in ranges and join them with `continues`.

### Sealed mode (0.9.13)

An operator who suspects an intrusion seals the database: every auth key
leaves memory, and every auth call is refused with `Error::Sealed` until the
operator unseals it. Content calls go on.

| Call | Since | Grade |
|---|---|---|
| `db.seal() -> Result<()>` | 0.9.13 | defence |
| `db.unseal() -> Result<()>` | 0.9.13 | defence |
| `db.is_sealed() -> bool` | 0.9.13 | defence |

A seal refuses new auth commits, waits for the ones under way, checkpoints,
waits for another checkpoint under way, writes the file `auth/sealed`, and
drops every realm's keys, data keys, and audit chain, and the root key. So a
seal may take two checkpoints, each writing what the stores took in since
the last one: after 64 MiB of log (the default interval) a seal took 0.03 s
on a GitHub-hosted Linux runner and 0.8 s on a Windows one. The mark
outlives the process: the database opens sealed (it still checks its root
key) until it is unsealed. An unseal fetches the root key again from its
source (`Builder::keys`), checks it, loads every realm's keys and sessions,
removes the mark, and serves auth calls again; sessions issued before the
seal are valid again until they expire. Both raise a security event
(`Sealed`, `Unsealed`) and both are idempotent. While sealed, `define_realm`
is refused, commits that touch only content go through, checkpoints still
truncate the log, and a primary still ships to its replicas. Content keeps
its keys while sealed (since 0.9.18): they come from a content root key that
derives no auth key, so content is read, written, and sealed as before, and
spaces can be defined. With split auth the auth process does the same, and
the application process still never loads the key.

A seal from inside a commit's closure is refused with `Error::Invalid` (it
would wait for itself); a replica refuses it with `Error::ReadOnlyReplica`.

What it does not do: code already running in the process can call
`unseal` itself when the key source is still there to read, so the key
source needs its own protection (a key file the operator takes offline, an
environment the process no longer has). Sessions stay in memory while
sealed (they hold no secret), and so do the account record versions kept
for running snapshots, which are sealed values. The cost: a session check
reads the keys under a read lock of its thread's own stripe (32 stripes per
realm, each on its own cache line), about 18 ns more per check on one
thread and within the machine's spread on eight.

### Re-keying (0.9.15)

`db.rekey(keys)` moves the database to a new root key while it serves
calls. From the call on it opens only with the new key; give the same
source to `Builder::keys` at the next open.

| Call | Since | Grade |
|---|---|---|
| `db.rekey(keys: Keys) -> Result<()>` | 0.9.15 | defence |
| `replica.rekey(keys: Keys) -> Result<()>` | 0.9.15 | defence |
| `db.key_status() -> Option<KeyStatus>`, `replica.key_status()`: `generation()` (the number of re-keys), `finishing()` (the previous keys are still held), `resealed()` (values the re-key under way has sealed again in this process); since 0.9.18 `content_sealing()` (content is still being sealed under the current keys) and `content_resealed()` (content values sealed in this process); `None` while sealed and with split auth | 0.9.15 | defence |

What changes: every realm's encryption keys, which seal the auth parts of
the log, the account store's values, the session checkpoint, and the
accounts' data keys; and since 0.9.18 every space's keys, which seal the
content parts of the log and the content stores' values. What does not: the keyed digests of tokens, API keys,
recovery codes, passkey credential ids, and identifiers (nex-db keeps only
the digests, so it cannot compute them again under a new key), the audit
chain's keys and the audit export signing key (an auditor's public key stays
valid). The shipment key of read replicas changes since 0.9.59, to one
derived from the new root key; before, it stayed. A replica not re-keyed
yet answers `KeyUnavailable` at the first shipment after the primary's
re-key. One re-keyed with the same key takes both its previous shipment
key and the new one, and the first shipment under the new one makes it
the only one: a replica can be re-keyed before or after its primary. A
replica follows a primary of an earlier version, which keeps the shipment
key at a re-key, with the key that primary keeps.

Before every re-key of the primary, re-key each replica with the
primary's current key and let it receive a shipment. A replica that
misses a whole re-key (its primary re-keyed twice and it received nothing
in between) holds neither shipment key the primary now uses and cannot
take the newer one while its own re-key is unfinished, which only its
primary's commits finish: it answers `KeyUnavailable` at every shipment
and must be seeded again. Up to 0.9.58 such a replica followed, as the
shipment key did not change. A replica promoted to primary before it took
its new shipment key goes on shipping under its previous one, which the
previous root key derives, until its own next re-key.

The steps, each one safe to crash after:

1. The new key is read from `keys`. A `Keys::file` that does not exist yet
   is created with a new random key; `Keys::secret` is never written.
   Since 0.9.55 every slot of every realm's data key file is read too: a
   damaged one fails the re-key with `Unreadable` (`Corrupt` before
   0.9.56) before anything changes
   (before, writes stopped after the switch). Since 0.9.56 a damaged slot
   that belongs to no account (no stored account, and no account being
   created, names it or lacks its own slot) is cleared instead, and the
   re-key goes on. See `docs/RECOVERY.md`,
   "A damaged slot in the data key file": never copy an older data key
   file over the live one. Since 0.9.56 `repair_data_key_slot(account,
   backup)` puts back one damaged slot from a backup, and `erase_account`
   erases an account whose key is lost, by its id.
2. (0.9.57) A checkpoint. While writes go on, each realm's data key file
   is written again under the next key generation beside the current one,
   and each account store is counted from a snapshot under the next
   generation's row key and under the current one. A count under the
   current key that differs from the one the database holds means the
   store was changed while the database ran: the re-key is refused
   (`Unreadable`) before anything is written. Then writes are held while
   every store is written to disk up to the last commit (a failure refuses
   the re-key and stops writes, as any failed flush does), only what
   changed since the snapshot is counted again, and the switch position,
   the next generation's state record, each account store's state row,
   and each realm's session checkpoint and data key file are written
   under the new keys beside the current ones. A stop here opens with the
   previous key, as if the re-key had not started.
3. The key ring `auth/keyring` is written, sealed under the new key. It
   holds what the new key does not give: the keys that do not change and,
   until the re-key finishes, the previous keys of values at rest (the
   stores' values and the data key file). Since 0.9.57 it does not hold
   the previous keys that seal the session checkpoint or the records that
   authenticate the files, nor, on a primary, those that seal the log (a
   replica keeps those until it learns the switch, below). From here only the new key opens
   the database.
4. The next generation's files take the place of the current ones, every
   realm takes its new keys, and writes go on. A key file inside the
   directory (`Keys::in_directory`) that is no longer the source is
   overwritten with zeros, synced, and deleted.
5. One commit adds a `keys.rekeyed` event to every realm's audit chain
   and marks every realm and space as under the new keys. A stop before
   it: the next open makes it for each realm and space with no commit
   under the new keys since that open, so a realm can hold the event
   twice when the stop came after the commit and before a checkpoint
   (0.9.57).
6. The account store's values are sealed again under the new keys, a
   page of 256 at a time, and the data key file is written again whole
   beside the old one and renamed over it; so are the content stores'
   values (0.9.18); then a checkpoint. Since 0.9.57 a content store's
   sealed mark is written under the new keys only by a pass that went
   through the whole store and found nothing left to seal; a missing
   mark never counts as done, and none is written or believed while the
   previous keys are held.
7. Once nothing the database may read again is under the previous keys
   (usually at that checkpoint), the ring is written without them. Since
   0.9.57 this is counted from the stores, not taken from the passes'
   marks: every value of every account store and content store is read
   once more, and one still under the previous keys keeps them, and the
   pass runs again at the next checkpoint. Cost: one read of every store
   at the checkpoint that ends a re-key, with writes going on (an
   estimate: about as long as the open's own read of the account store,
   0.1 to 0.2 s at 100,000 accounts). Each account store's state row and
   then the state record note that the re-key finished; a stop between
   the two is completed at the next open.

`rekey` returns when step 6 is done; another thread can follow it with
`key_status`. After a crash or a restart the database opens with the new
key and finishes at its next checkpoint: the pass skips what is already
under the new keys. The keys a re-key retires are dropped from memory
(they are zeroed when dropped) and from the ring.

Work staged before a re-key and committed after it runs its closure again
(a conflict), so the log never holds a commit under the previous keys after
one under the new keys.

Refusals: `Error::Invalid` for the current key again, for
`Keys::in_directory` when that is already the source, while the previous
re-key is still finishing (retry after a checkpoint), from inside a
commit's closure, and (0.9.56) on a restored database whose removals made
after the restore point are not applied yet (an unseal applies them);
`Error::Sealed` while sealed; `Error::KeyUnavailable` when
the new key cannot be read. With split auth the auth process reads the new
key, so `Keys::env` is refused as at open. Raises `SecurityEvent::Rekeyed`.

A read replica refuses the first commit under keys it does not hold with
`Error::KeyUnavailable`, after committing the ones before it; re-key it with
the primary's new key and receive again. A replica re-keyed before its
primary keeps following too. Both need the same keys in the same order.
Since 0.9.57 a replica re-keyed first takes the switch position from the
first commit it receives with a part under the new keys, in any realm or
space: it counts for every realm and space, and is written to disk (a
checkpoint) before the next commit is applied. From then on it refuses a
part under the previous keys past it, as the primary does, after a restart
too. Until then it keeps the previous keys that open the log, as it may
still receive commits made under them, and its key ring says so (format
3): such a directory opens only as a replica (`open_replica`), and a
normal open answers `Error::RekeyUnfinished { replica: true }` (NEX-1026)
before any store is opened (no data is changed; see the error's entry).

**Failover during a re-key.** To make such a replica the primary before
it has received a commit under the new keys, run
`nex_db::reauthenticate(path, new_keys)` on it, only when its files are
known to be intact (as for any use of `reauthenticate`). It drops the
previous keys that open the log, so commits the old primary made before
its switch and the replica had not received are never read; then open it
as usual, and the re-key finishes at its next checkpoints. A primary
stopped after its switch, before the commit of step 5, makes that commit
when it next opens, so its replicas learn the switch in every realm.

**Re-keys an earlier version began.** On a primary, 0.9.57 drops the
previous keys that open the log at the switch; versions before it keep
them in the key ring. Since 0.9.57 a database whose key ring holds such a
re-key, not finished (one 0.9.56 or earlier began, also after going back
to one), is refused by `open` and by `reauthenticate` with
`Error::RekeyUnfinished { replica: false }` (NEX-1026), before any store is
opened. Finish it with the version that began it: open the database under
the new key and call `encrypt_content` once (`compact` without the
`content` feature), then upgrade (`docs/RECOVERY.md`). A re-key 0.9.57
began is taken over also without its state record.

Upgrade the primary and every replica before a re-key: a 0.9.57 replica
of a 0.9.56 primary can stop at the primary's re-key, when a content
commit under the previous keys follows one under the new keys
(`Unreadable`, "past the re-key's switch"), and must then be seeded again
from a new backup. A 0.9.57 primary holds writes during its switch, so its
replicas are not affected.

What it does not do:

- Old versions of the values sealed again stay in the account store's older
  files until compaction rewrites them, and freed file blocks keep what they
  held until the disk reuses them.
- A backup taken before a re-key still opens with the previous key, and an
  incremental backup into its directory is refused, also after a re-key
  back to the key it was taken under: back up into a new one.
  Whoever holds the previous key can still read such a backup.
- Since 0.9.57 the records that authenticate the files (the state record,
  each account store's state row, the session checkpoint, and a backup's
  record) are keyed from the current key generation only, and a re-key
  writes the next generation's before its switch. On a primary, from the
  switch on, the previous keys open only values already at rest, never
  anything that adds or changes state: a state record, state row, or
  session checkpoint under them is not read, and a part of the log under
  them past the switch position keeps the database closed (`Corrupt`). A
  replica keeps the previous keys that open the log until it learns the
  switch (above). Once the re-key has
  finished, a key ring that still holds the previous keys keeps the
  database closed too (`WrittenByOlderVersion`), and `reauthenticate`
  refuses it as well. Those records are keyed from the generation number
  too, so a re-key back to a secret used before does not make files from
  that time count again.
- Until the content pass of step 6 has sealed them again, content values
  under the previous keys are still read as stored: someone who holds the
  previous key and can write the files can change them in that time.
- Someone who holds the previous key, can write the files, and saved
  copies of them during a re-key can still put back the key ring, the
  state record, and every realm's account store from that time together.
  The database then opens as it stood then: account changes made since,
  beyond what the log still holds, are lost, and content values they
  sealed under the previous key are read until the content pass seals
  them again. Every database with auth has at least the default realm's
  account store, so this needs those three always. Versions before 0.9.57
  have the same limit, with fewer files to put back.
- A replica's own directory saved before it learned the switch still
  holds the previous keys that open the log. Put back as that replica's
  directory, it accepts parts of the log under them from someone who holds
  the previous key and can write its files, until it next learns the
  switch from its primary.
- A re-keyed replica takes the previous shipment key until the first
  shipment under its primary's new one arrives (and for good when its
  primary is of a version before 0.9.59, which keeps the key): until then
  someone between primary and replica who holds the previous root key can
  send it commits under the previous keys, if it has not learned the switch
  yet. Up to 0.9.58 the shipment key did not change at a re-key at all.
- The digest keys and audit keys stay as they were. So
  does the audit export signing key: whoever holds a previous root key can
  still derive it and sign an export that verifies with the same public
  key. Treat exports signed after a root key may have leaked as
  unverified. An audit chain they write again from its start is refused
  when it is read (`Unreadable`), as its end is kept in the session
  checkpoint under the current keys.
- Overwriting the old key file with zeros does not reliably erase it on
  SSDs (wear levelling), copy-on-write filesystems, or disks with
  snapshots, and backups of the machine may hold copies of it.

**After a root key may have leaked,** a re-key alone is not enough.

A re-key replaces the root key and the keys derived from it. It does not
replace each account's data key: it seals the same one again. Someone who
has the old root key and an old copy of `auth/account-keys` can still open
the password hashes, second-factor secrets, and recovery codes of those
accounts in any copy of the files made later. If they can write the files,
they can also change them.

1. Stop the leak first: move the database to a place the old key's holder
   cannot reach, with new credentials for the machine and for its backups.
2. Re-key. Use a source outside the database's directory.
3. Sign everyone out and revoke API keys.
4. Have every user set a new password, set up the second factor again, and
   make new recovery codes.
5. Start a new backup in a new directory. Destroy backups made under the old
   key, or keep them as if they held the key.
6. Keep every later copy of the files as secret as the key itself.

The cost on the hot paths: an auth commit reads one more atomic value, and a
replica reads one key id per auth part of a shipped commit. Since 0.9.57
writes wait while step 2 holds them: on a store of 100,000 accounts,
measured on Windows with a release build, the longest commit during a
re-key was 153 to 257 ms over five runs (26 to 35 ms before the re-key),
and a re-key took 1.2 to 1.4 s. The re-key
itself runs beside other calls: its pass holds the lock that applies
account changes for at most 256 values at a time, and the data key file's
lock only to seal again the slots written while it was copied and to swap
the file. On a store of 1,000,000 accounts, measured on Windows with a
release build, a re-key took 6.6 s. During it, the p99 of an account read
rose from 22.5 µs to 59.4 µs and of a session check from 288 ns to 400 ns;
a commit's did not change.

### Content at rest (0.9.18)

From 0.9.18 content is stored sealed. Every content part of the log and the
values of entity heads, revisions, routes, a space's settings, and its types
in the content stores are encrypted with XChaCha20-Poly1305 under keys of
each space's own, derived from the root key (`docs/FILE_FORMATS.md`, Content
keys). Backups copy them as stored. A re-key seals content again under new
keys, as it does auth data.

| Call | Since | Grade |
|---|---|---|
| `db.encrypt_content() -> Result<()>`: seal every space's content still in plaintext (or under the previous keys after a re-key) now, then checkpoint | 0.9.18 | defence |

A database written before 0.9.18 converts in place at its first open with
0.9.18: from then on every new log record and store value is sealed, and a
pass seals the values already stored, 16 batches of 256 at each checkpoint,
or all at once from `encrypt_content`. Readers and writers go on throughout:
the pass holds a space's write lock for at most 256 values. A crash at any
point leaves a database that opens and finishes the pass later. Once a
space holds no plaintext value and the log no plaintext record of it, its
store records it, and from then on plaintext where a sealed value or record
belongs is damage (`Error::Unreadable`), so a value or record planted in
plaintext is refused. `key_status().content_sealing()` is true until then.

What stays readable:

- Some parts of store keys: entity ids, revision numbers, a listing row's
  publication time, a schedule row's time, locale, and action, and a page
  tree row's order. From 0.9.20 routes, unique values, and listing groups
  are keyed by keyed digests (Keyed store keys, below); before, every key
  was readable.
- The sizes of values and log records (they are not padded), and the number
  of rows.
- The catalog: collection names and space settings (sites, locales).
- Plaintext written before the conversion stays in the stores' older files
  until compaction rewrites them and in the log until a checkpoint drops it.
  `db.compact()` after `encrypt_content` does both at once and overwrites
  what it replaces (Secure deletion, below). Backups taken before the
  conversion keep it.

Cost, measured against 0.9.17 (`docs/release/v0.9.18.md`): a value read
from the store and opened costs about 1.2 µs more; cached reads open
nothing; a commit's sealing stays within its fsync's spread; a sealed value
is 45 bytes longer and a content log section 44 bytes. A conversion of
300,000 values took 6.5 to 9.3 s on one machine, with read p99 about twice
its value after the conversion while it ran.

With split auth the auth process derives the content root key from the root
key and hands it, with the spaces' previous keys while a re-key finishes, to
the application process at the open and at each re-key. The content root
derives no auth key (`docs/FILE_FORMATS.md`, Content keys), so content is
sealed in both modes and a directory opens in either, while the application
process still holds no auth key. `key_status` is `None` with split auth;
`encrypt_content` returning is the sign that a conversion is done.

### Secure deletion (0.9.19)

From 0.9.19 every file nex-db drops is overwritten with zeros, and the zeros
flushed, before it is removed: store files replaced by a compaction (the
background one and `compact`), store files left by an interrupted
compaction (wiped at the next open), and the parts of the commit log a
checkpoint drops, including the start of the segment the log now starts in.
It is always on.

| Call | Since | Grade |
|---|---|---|
| `db.compact() -> Result<()>`: checkpoint, then merge each store's files into one; afterwards no store file and no part of the log below its first record holds a value deleted or overwritten before the call. With split auth the auth process compacts its own stores. Since 0.9.52 it waits for a first backup that is copying the log (as does `encrypt_content`), since that backup keeps the log's records until it is done. | 0.9.19 | defence |

Use `compact` after deleting data that must not stay readable on disk, and
after `encrypt_content`, so no file keeps content written before it was
sealed. Commits and reads go on while it runs. A store file that a read in
another thread still uses when the merge ends is overwritten as soon as that
read finishes.

What it cannot reach:

- Copies the disk or file system keeps on its own: a copy-on-write file
  system, a disk that remaps blocks (SSD wear levelling), a snapshot.
- The small files nex-db replaces whole by writing a new file and renaming
  it (the catalog, the session checkpoint, the key ring, the data key file):
  their earlier blocks go back to the file system as they are. Auth data in
  them is sealed.
- Anything in backups.

Encryption under the root key, with `rekey` to retire old keys, is what
makes such leftovers unreadable; secure deletion removes the copies it can
reach on disks that write in place.

Cost: a compaction writes each replaced file once more (zeros) and flushes
it; a checkpoint writes the dropped part of the log once more. Measured on
one Windows machine (NVMe): `compact` on a database of 49 MiB holding 20,000
deleted pages took 328 ms, against 246 ms without the overwrite; a
background merge of four runs (lsm-db's `compact_4_runs`) 38 ms plain, 48 ms
with it; dropping 1 MiB of log (wal-db's `truncate_before`, 256 KiB
segments) 13 ms plain, 66 ms with it. Commits and reads do not change.

### Keyed store keys (0.9.20)

From 0.9.20 the content stores key route, unique value, and listing rows by
a keyed BLAKE3 digest of the names they were keyed by before: a route's site
and path, a unique field's type, field, and value, and a listing group's
site, type, and filter (author, referenced entity, or outdated locale). A
copy of the files shows which rows share a route, a value, or a group, and
none of the names. There is no new call: it is always on.

Every lookup by these names was an exact match, and a listing reads one
group in the order of the publication time and entity id that follow the
group in the key, so lookups and listings work as before. No range scan
runs over a digested part. The parts scans order by stay readable: entity
ids, revision numbers, listing and schedule times, schedule locales and
actions, and page tree order.

The digests are taken under each space's index key, which comes from a
content index key. That key is the same in every key generation: `rekey`
changes the keys that seal values and log records and leaves the digests as
they are, and the key ring keeps the index key from the first re-key on.
Whoever holds the root key and the files can check a guessed path or value
against the digests; without the key, nobody can.

A store written before 0.9.20 moves to keyed digests at its first open with
0.9.20: its routes are moved a page at a time and its listing and unique
value rows are written again from the entities. A crash at any point leaves
a store the next open finishes. The open takes longer that once (below).
Run `compact` afterwards so the stores' older files keep no copy of the
names. Versions before 0.9.20 refuse a database once 0.9.20 has opened it
(they report the content store mark as damage) rather than open it with its
routes missing.

Cost, measured against 0.9.19 on one Windows machine (release build,
criterion): a route key is a fixed 37 bytes instead of the site and path,
which makes store lookups cheaper and pays for the digest. A read the route
cache answers builds no key and takes the same time (about 37 ns); a route
read from the store took 2.1 µs against 2.5 µs (100,000 routes, past the
cache); a path that does not exist 212 ns against 430 ns; listings, unique
value checks, and commits that change a route did not change (1.8 µs,
4.5 µs, 2.2 ms). The first open with 0.9.20 of a database holding 20,000
pages took 1.6 s, against 0.16 s for each open after it.

### Compaction due (0.9.23)

| Call | Since | Grade |
|---|---|---|
| `db.compact_due() -> CompactDue`: `sealed()` (content was sealed from plaintext, or still is to be), `keyed()` (rows moved to keyed digests), `any()`; each means the old values or names may still be in the stores' older files until `compact` | 0.9.23 | defence |

Each space's store records the reasons in the same write as the first change
that converts something, and an open writes them before it returns, so the
answer holds right after `open`, after a crash, and in a backup taken before
the compaction. `compact` clears them after its merge, and `sealed` only
once no plaintext is left: run `encrypt_content` first. A store that no
version from 0.9.23 on has opened carries no record, so at its first open
one holding content reports `keyed` when it is under keyed digests and
`sealed` when it is stored under keys, compacted or not. A new or empty
database reports neither. It reads one atomic per space, and works while the
database is sealed and with split auth (the application process holds the
content stores).

### Device-bound sessions (0.9.25)

With the `device` feature a session can be bound to a key its device
holds, so its token alone stops working once the proof window passes: a
token copied off the device needs the device's private key as well.

| Operation | Grade | Notes |
|---|---|---|
| `DeviceKey::p256(&[u8]) -> Result<DeviceKey>`, `DeviceKey::ed25519(&[u8; 32]) -> Result<DeviceKey>` | P2 | a public key: a P-256 point as 65 uncompressed SEC1 bytes (WebCrypto `exportKey("raw")` of an ECDSA P-256 key), or an Ed25519 key; checked when made |
| `bind_device(account, &DeviceKey) -> Result<DeviceId>` | P2 | durable; also in a transaction; at most 32 devices per account; the key is stored sealed in the account store |
| `devices(account) -> Result<Vec<DeviceInfo>>` | P2 | oldest first; `DeviceInfo`: `id()`, `created_at()`, `algorithm()` (`DeviceAlgorithm::P256`, `Ed25519`) |
| `remove_device(account, DeviceId) -> Result<bool>` | P2 | also in a transaction; ends every session bound to the device (`Revoked { Revoked }`) in the same commit |
| `device_challenge(token) -> Result<Option<DeviceChallenge>>` | P2 | `None` unless the token names a live bound session; writes nothing; `as_bytes()`, `to_base64url()` |
| `prove_device(token, &[u8; 32], signature) -> Result<Validation>` | P2 | the device signs the 32 challenge bytes (P-256: ECDSA with SHA-256, the 64-byte `r || s` WebCrypto gives; Ed25519: the plain signature); `Valid` on success, `ProofNeeded` and `SecurityEvent::DeviceProofFailed` on a failed proof, and the outcomes of `validate` for a token that names no live session |

`SessionSpec::device(id)` binds a session to one of its account's devices;
`issue_session` refuses another account's device. `validate` answers
`ProofNeeded` for a bound session until a proof is accepted, and again once
`prove_every` (default 10 minutes) has passed since it. `Session::device()`
names the device. Unbound sessions are not affected.

A challenge is its time and a keyed BLAKE3 MAC of the session, that time,
and an id the process makes at open. It works once per session, within five
minutes, never after a newer one, and only in the process that made it: a
proof captured on one node, or before a restart, is refused on another.
Proofs are held in memory by the process that checks them, never logged or
checkpointed, so a restart, a read replica, or another node asks for a new
proof; under split auth the auth process holds them. `rotate` keeps the
binding and the proof, and refuses a bound session with no fresh proof.

Rotating after every proof (0.9.35, 0.9.55, 0.9.58): a session keeps
itself, the two tokens it replaced last, and every other token it replaced
in the last hour, up to 64. A bound session's tokens past the last two end
an hour after their rotation, or as long as a proof of the session holds
if that is longer, up to 64 (past that the oldest goes, even within its
time); an unbound session's go at its next rotation
an hour or more after their own, or after a day. When a session ends
(revoked, signed out everywhere, evicted for a newer one, or past its expiry
or idle limit) only the two tokens it replaced last stay, for a day at most.
A page that proves every four minutes holds 16 entries in the session table
while it proves and 3 an hour after it stops. Before 0.9.35 every rotation
left a tombstone until the session's expiry, and a full table refuses new
sessions (`Busy`). A replaced token reads as `Revoked { Rotated }` while
kept and as `Unknown` after. A kept token presented after its successor was
used revokes the session (`Revoked { Revoked }`) and raises
`SecurityEvent::RotatedTokenReused { account }`: the token replaced last
gets a minute after its rotation for a request already in flight, the one
before it gets none, because its successor was presented to rotate.

For a bound session, a copy of a token presented after that time (past the
last two) is not found: a bound session is rotated only while a proof of
its device holds, and a copy rotated under that proof works only until the
proof ends, so a copy without the device key cannot use the session past
that time. A token already replaced keeps the longer of the proof time it
was replaced under and the one when it passes the last two, so a proof time
changed between opens never shortens it. When a session ends, a thief who
rotated a stolen token three times and then signed out leaves the owner's
copy reading `Unknown`, with no event. This rests on rotating a bound
session only right after a proof. A proof holds for its `every` time and
carries over to the new token, so an application that rotates at other
times lets a copy taken while the proof holds be rotated as well. The links
between a session's tokens are kept in memory and rebuilt from the log at
open; a restart from a checkpoint leaves the tokens replaced before it
unlinked (refused, not counted as reuse), each gone at its own time, within
a day.

A session not bound to a device has no proof to rely on: a stolen copy of
its token is noticed only if its owner comes back within about an hour of
the thief's last burst of rotations. After a few quick rotations and one
more an hour later, the owner's token reads as `Unknown`, with no event, and
the session stays with whoever holds the newest token. Bind sessions to a
device key where that matters. Without one, a shorter idle limit
(`SessionSpec::idle`) and lifetime bound how long a stolen session can be
used.

Once a device is bound, versions before 0.9.25 do not open the database
(see `docs/release/v0.9.25.md`). A database that binds no device keeps the
formats 0.9.24 reads.

### Transactions

Inside `db.commit`, `tx.auth()` stages:

| Operation | Since |
|---|---|
| `create_account(identifier, &HashedPassword) -> Result<AccountId>` | 0.1 |
| `issue_session(account, spec) -> Result<Token>` | 0.1 |
| `issue_session_with_id(account, spec) -> Result<(Token, SessionId)>` | 0.9.54 |
| `revoke(token) -> Result<bool>` | 0.1 |
| `plant_decoy() -> Result<Token>` | 0.7 |
| `revoke_all`, `set_standing`, `rotate` | 0.3 |
| `add_identifier`, `remove_identifier`, `define_role` | 0.4 |
| `set_password`, `assign_roles`, `new_recovery_codes`, `use_recovery_code`, `create_api_key`, `revoke_api_key`, `revoke_session` | 0.4 |

A token staged with `tx.auth().issue_session` is valid only once the commit
returns `Ok`.

`issue_session_with_id` returns the session's id with the token: the id
`Auth::sessions` lists, `validate` returns, and `revoke_session` takes. A
record of the session can then be stored under its id in the same commit.
The id cannot be turned into the token.

```rust
use nex_db::{Entity, SessionSpec, Validation};

# let dir = std::env::temp_dir().join(format!("nex-db-api-session-id-{}", std::process::id()));
# let _ = std::fs::remove_dir_all(&dir);
# let db = nex_db::open(&dir)?;
# let password = db.auth().hash_password("pw")?;
# let account = db.auth().create_account("di@example.com", &password)?;
let (token, id) = db.commit(|tx| {
    let (token, id) = tx.auth().issue_session_with_id(account, SessionSpec::web())?;
    let _ = tx
        .content()
        .create(Entity::new("session").path(format!("/s/{id}")))?;
    Ok((token, id))
})?;
assert!(matches!(db.auth().validate(&token)?, Validation::Valid(s) if s.id() == id));
# drop(db);
# let _ = std::fs::remove_dir_all(&dir);
# Ok::<(), nex_db::Error>(())
```

Since 0.9.53 `assign_roles` and `set_standing` also act on an account
created earlier in the same transaction: the account is created with the
roles and standing, so a sign-up commits as one unit. A refused role ends
the commit when the closure returns the error, and nothing of it lands.
Other changes to such an account (identifiers, password, erasure) are
still refused with `Invalid`.

### Split auth (0.5)

Split auth is not yet ready for production use.

With the `split-auth` feature, `Database::builder(dir).auth(AuthMode::separate_process())`
runs the auth engines in a process of their own, started from the running
program (or from `AuthMode::separate_process_program(path)`, which must
speak the same messages: see "Auth messages" below). That process
loads the root key, holds the sessions, the account stores, and the password
hashes, and seals and opens the auth parts of the log. The application
process keeps the commit log, the catalog, and the content engine, and holds
no auth key: it stores the auth parts of each commit as they come sealed.
Since 0.9.18 it holds the content keys, which the auth process derives and
hands over; no auth key can be derived from them. A
commit across auth and content is still one record of one log, so it stays
atomic. Split auth takes the key from a file (`Keys::file`, or
`Keys::in_directory`) or, since 0.9.34, the OS credential store
(`Keys::vault`), which the auth process reads itself; since 0.8 it refuses `Keys::env`, because the auth
process inherits its environment from the application, which would then hold
the key in its environment for its whole life, and since 0.9.17
`Keys::secret`, whose bytes the application holds.

What the split defends against: a bug in the application that discloses its
memory (a buffer over-read, a leaked core dump) shows no auth key, no
password hash, and no decrypted auth record. What it does not: the auth
process runs as the same OS user, so an attacker who runs code in the
application can read the auth process's memory (ptrace on Linux unless
restricted, `ReadProcessMemory` on Windows) and can drive every auth operation
over the channel. Running the auth process as another user, with its key file
readable by that user only, would add protection against a compromised
application; nex-db does not do that itself.

The application process writes the state record (since 0.9.57; see
`reauthenticate`) under a key derived from the content keys. A build with
`split-auth` and without `content` gives it none, so a database run with
split auth in such a build has no state record, and its backups no record
(`AUTH`): its restores take a backup without one as earlier versions did.
Each account store still checks its own rows against its state row, which
the auth process writes. What such a build does not detect: a catalog
checkpoint put back from an older copy, a whole store put back from an
older copy at a consistent point, the state record removed, and a backup's
files changed without the key. Builds with `content` (the default, and
every set CI tests with split auth) keep both records.

A core dump of the auth process holds its keys, password hashes, and
decrypted records. Turn core dumps off for the service that runs it: on
Linux `LimitCORE=0` in the systemd unit (or `ulimit -c 0` before it starts)
and no crash collector that keeps dumps of it; on Windows no full dump
under Windows Error Reporting's `LocalDumps` for the program.

`serve_auth_process` does not belong in a program that runs with raised
privileges (setuid or setgid, or started by a service with rights the user
does not have): the auth process takes its instructions from the process
that started it.

| Call | Since | Grade |
|---|---|---|
| `nex_db::serve_auth_process() -> Result<bool>`: call first thing in `main`; `Ok(true)` in the auth process once the database closes (return from `main`), `Ok(false)` at once anywhere else | 0.5 | P1 |

```rust,ignore
fn main() -> nex_db::Result<()> {
    if nex_db::serve_auth_process()? {
        return Ok(());
    }
    let db = nex_db::Database::builder("data/site")
        .auth(nex_db::AuthMode::separate_process())
        .open()?;
    # let _ = db;
    Ok(())
}
```

Every auth call is the same in both modes, with the same results. Each one
crosses a pipe to the auth process (the child's standard input and output,
which nothing else can reach): a session check is one round trip, a commit
that touches auth one round trip per staged operation and two more. Since
0.8 a session check allocates nothing in the application once its thread has
made one, as in embedded mode, and both processes wipe every frame (which
carries passwords, tokens, and secrets) once it is sent or handled. A request
waits at most two minutes for its answer, and one whose time grows with the
data one hour: opening the auth stores, a checkpoint, backup, compaction
(since 0.9.56), seal,
unseal, re-key, or audit export. Past that the auth process is ended and
writes stop, as below. Since 0.9.56 a request carries no value longer than
the auth process accepts for it (it sends one the auth process answers the
same way), and the request that reads the answers hands that turn only to a
request it has sent whole. An answer too
long for one frame (16 MiB) returns `Error::Invalid`. In split
mode `hash_password` returns a handle to a hash the auth process keeps; it
works with the database that made it for ten minutes, then gives
`Error::Invalid { field: "password", .. }`: hash again. A database opens in
either mode, and can change modes between opens.

When the auth process ends or sends what does not parse, every auth call
returns `Error::Storage` and the database stops writes, as after a failed log
sync (`health()` is `ReadOnly`); reads of other engines go on. Restart the
process to recover. Split mode keeps auth keys and state out of the
application's memory; it does not keep files from a process running as the
same user, so a key file in the directory (`Keys::in_directory`) stays as
readable as before.

#### Auth messages

The two processes exchange messages that carry no version of their own.
Since 0.9.47 the hello and its reply carry a protocol number, the number of
the message set, with the nex-db version beside it. Each side refuses the
other when the numbers differ, before the auth process opens anything: the
open fails with `Error::Storage`, and the text names both sides' numbers and
versions. Builds with the same number work together whatever their versions,
so one side can be restarted on a patch release without the other. The
number is raised only when a message changes.

A program from before 0.9.47 names no number. A 0.9.47 or later
application reports one as a mismatch, and a 0.9.47 or later auth program
refuses an application from before 0.9.47. Restart both sides from builds
of 0.9.47 or later together. With `AuthMode::separate_process()` the auth
process is the running program itself, so the two always match.

| protocol | nex-db | messages |
|---|---|---|
| 1 | 0.9.47 | the messages as of 0.9.47, unchanged from 0.9.46 |
| 2 | 0.9.51 | the hello ends with the auth process's part of the memory budget; audit export and its public key (two new messages) |
| 3 | 0.9.54 | a session issued with its id (one new message) |
| 4 | 0.9.55 | a password check's reply carries its mark and the identifier's own failure count; a session or challenge issued only while a mark stands (two new messages); an API key check can answer `Blocked` |
| 5 | 0.9.56 | a later backup's key check before it writes anything (one new message), and each of its key copies says which pass it is and the damaged slots come back with the reply; the reply to a restore's removals names the accounts whose change could not be read, each with the last commit holding one and whether it is there at the restore point (`RestoreRefused`); a short message fetches the auth process's storage events (`UnreadableRecord`, `CompactionFailed`) for the application's observer, at most once a second, after a checkpoint or at `health`; a record found damaged on a running database is reported as `Unreadable` (the same tag as `Corrupt` before, which a protocol 4 side reads as `Corrupt`) |
| 6 | 0.9.57 | a backup pass carries its pass number and base, and the auth process announces each key file it rewrites in the backup's `AUTH.pending` before it writes it; the tags of `Unauthenticated`, `WrittenByOlderVersion`, `BackupBeforeAuthentication`, `AlreadyAuthenticated`, `BackupExtendedByOlderVersion`, and `RekeyUnfinished`; a re-key is prepared with the switch position and switched or dropped later (two new messages) |
| 7 | 0.9.59 | whether a realm's account store holds a state row (one new message), so an open whose state record is missing gives the same error with split auth as without; the reply to a restore's removals also names the accounts whose TOTP secret or passkey was removed again, for `RestoreRemovedSecondFactor`; a message that drops every key from memory without a write, for a restore pass that did not end well when a seal cannot be written |

When the number changes, an auth program deployed apart from the
application (`AuthMode::separate_process_program`) is upgraded with it, as
no old and new pairing opens: stop the application, which ends its auth
program; replace both builds; start the application.

## The content engine

The content engine keeps a site's entities (pages, posts, profiles, terms,
assets), their revisions and translations, and the routes that point at them.

### Entities

An entity is created from an `Entity` builder and read back as an `Entry`.
Its id, the `EntityId`, never changes and is never reused, whatever happens to its
path or locale.

```rust
use nex_db::{Entity, Value};

# let dir = std::env::temp_dir().join(format!("nex-db-api-entities-{}", std::process::id()));
# let _ = std::fs::remove_dir_all(&dir);
# let db = nex_db::open(&dir)?;
let id = db.content().create(
    Entity::new("post")
        .field("title", "Hello")
        .field("words", 120)
        .field("draft", false)
        .site("example.com")
        .path("/blog/hello"),
)?;
assert!(db.content().get(id)?.is_none()); // a draft until published
db.content().publish(id)?;
let entry = db.content().get(id)?.expect("published");
assert_eq!(entry.kind(), "post");
assert_eq!(entry.revision(), 1);
assert_eq!(entry.field("title"), Some(&Value::Text("Hello".into())));
assert_eq!(entry.route(), Some(("example.com", "/blog/hello")));
# drop(db);
# std::fs::remove_dir_all(&dir).unwrap();
# Ok::<(), nex_db::Error>(())
```

`Value` (non-exhaustive): `Text`, `Int`, `Bool`, `Account(AccountId)`,
`Entity(EntityId)` (0.1); `List(Vec<Value>)` (0.4: at most 1,000 values, none a
list; `Value::from([id, ..])` makes a list of references); `Time`, `Float`,
`Bytes`, `Blob(BlobRef)` (0.4, to come). A term is an entity, so a term
value is `Value::Entity` in a list. `as_text()`, `as_int()`, `as_bool()`,
`as_entity()`, and `as_list()` read a value of that kind, and `None` for any
other.

`Entry` gives `id()`, `kind()`, `revision()`, `created_at()`, `route()`,
`field(name)`, `fields()` (0.1), and from 0.4 `locale()`, `fallback()` (the
locale asked for, when another one was served), `status()`, `visibility()`,
`updated_at()`, `published_at()`, `first_published_at()`, `authors()`,
`parent()`, and `terms()`, and from 0.9.32 `asset()` (below). Planned: `display_date()`, `created_by()`,
`updated_by()`, `published_by()`, `body() -> &[u8]`, and `alternates()`
(every locale with its path).

### Types (0.4)

A space declares its types. Undeclared fields are stored but not indexed.

| Declaration | Meaning |
|---|---|
| `Type::new("post")` | a type; `.singleton()` for one-per-space settings and navigation |
| `.field(name, FieldType)` | `Text`, `Int`, `Float`, `Bool`, `Time`, `Account`, `Entity`, `Terms(taxonomy)`, `Blob`, `List(..)` |
| `.translatable()` | one value per locale |
| `.indexed()`, `.unique()` | listed and filtered; unique within the space |
| `.reference(name, Rule::Restrict \| Rule::Detach \| Rule::Cascade)` | what deleting the target does |
| `.searchable(weight)` | part of the text index, with a weight |
| `.copied_from(reference, field)` | a copy of a field of the entity an `Entity` reference points at, kept current by the engine |
| `.revisions(Revisions::All \| Revisions::Keep(n))` | 0.9.40, with `Feature::RevisionPolicy`: how many revisions its entities keep, in place of the space's default; a redefinition that sets none keeps the type's |

`db.content().define(Type) -> Result<()>` (P0), and `type_named(name)` to
read one back. Changing a type adds fields or flags; a redefinition that drops
a field, a kind, or a flag is refused, so stored values always stay readable.

Built so far: `Type::new`, `.singleton()` (a second entity of the type is
`AlreadyExists { what: "singleton" }`), `.field(name, FieldType)` with
`FieldType::Text`, `Int`, `Bool`, `Account`, `Entity`, and `List` (a value
of another kind is refused when saved), `.terms(name, taxonomy)` (a
`FieldType::Terms` field: a list of references to entities of type
`taxonomy`, each checked when added; its rule is `Detach`, so deleting a term
takes it out of the list; `Type::taxonomy(name)` reads it back), and
`.unique()` on the field declared last, not a list (a
second published entity with the same value is
`AlreadyExists { what: "field value" }`; drafts may share it), and
`.reference(name, Rule)` (a `FieldType::Entity` field; `Type::rule(name)`
reads the rule back; a redefinition may change a rule). The other
declarations arrive with what gives them meaning: `Float`, `Time`, and
`Blob` with their values, `.indexed`
with filtered listings, `.translatable` with shared fields, and `.copied_from`
with denormalised fields (all planned); `.revisions` arrived in 0.9.40
(below). `.searchable(weight)` (0.5) puts the field declared
last, a text or a list, in the text index with a weight of 1 to 10;
`Type::weight(name)` reads it back, and a redefinition may change it.

### Drafts, revisions, and publishing (0.4)

Each entity has one working draft, which saves (and autosaves) over itself
without making revisions. Saving a revision, or publishing, records a fixed
revision with who, when, and a message. Readers of the public site see only
the published revision: `get` and `resolve` read only that, and `draft`
reads the working draft.

```rust
use nex_db::{Entity, Patch};

# let dir = std::env::temp_dir().join(format!("nex-db-api-drafts-{}", std::process::id()));
# let _ = std::fs::remove_dir_all(&dir);
# let db = nex_db::open(&dir)?;
let id = db.content().create(Entity::new("post").field("title", "First").path("/p/first"))?;
assert_eq!(db.content().publish(id)?, 1);

// Edit the draft: readers still see revision 1.
db.content().save_draft(id, Patch::new().set("title", "Second"))?;
assert_eq!(db.content().get(id)?.unwrap().field("title").unwrap().as_text(), Some("First"));
assert_eq!(db.content().draft(id)?.unwrap().field("title").unwrap().as_text(), Some("Second"));

assert_eq!(db.content().publish(id)?, 2);
assert_eq!(db.content().get(id)?.unwrap().field("title").unwrap().as_text(), Some("Second"));
assert_eq!(db.content().revisions(id)?.len(), 2);
# drop(db);
# std::fs::remove_dir_all(&dir).unwrap();
# Ok::<(), nex_db::Error>(())
```

| Operation (in `tx.content()` unless noted) | Grade | Notes |
|---|---|---|
| `create(Entity) -> Result<EntityId>` | P0 | 0.1; starts as a draft from 0.4 |
| `put(Entity) -> Result<EntityId>` | P0 | 0.8; `create` and `publish` in one step: the entity is served once the commit returns |
| `save_draft(id, Patch) -> Result<()>` | P0 | no revision; `Patch::new().set(name, value)`, `.path(path)` or `.no_path()` for where the draft is served once published |
| `save_revision(id, message) -> Result<u32>` | P0 | |
| `publish(id) -> Result<u32>` | P0 | publishes the draft; returns the revision (a new one only when the draft changed) in the entity's own locale; `publish_in(id, locales)` for others |
| `unpublish(id) -> Result<bool>` | P0 | every locale; the paths stop resolving; drafts and revisions stay; `unpublish_in(id, locales)` for some |
| `schedule(id, Action::Publish \| Action::Unpublish, at)` | P1 | fired by the database within moments of `at` (at once when past), in its own commit; `schedule_in(id, locale, ..)`, `cancel_schedule(id)`, `cancel_schedule_in`; one schedule per locale, replaced by a new one; `Entry::scheduled()`; a publish takes the draft as it is then; one that cannot run (its path taken) is dropped and reported to the observer; trashing drops them |
| `set_status(id, Status)`, `set_visibility(id, Visibility)` | P1 | |
| `trash(id)`, `restore(id)`, `delete(id)` | P1 | `trash` takes every locale down and leaves its paths `Gone` (410); `restore` brings it back as a draft and frees them; `delete` removes the entity and its revisions for good, its paths `Gone` until another entity takes them; with references, `delete` applies their rules |
| `revert(id, revision) -> Result<()>` | P2 | 0.9.26; copies the revision's fields and path into the working draft of the locale it was recorded in; records no revision, and readers see no change until a publish, which records a new revision with the same contents; refused for an entity in the trash or a revision it does not have |
| `db.content().revisions(id)`, `revision(id, n)` | P1 | read; with a revision policy, only the revisions it keeps |

**Draft references** (0.9.39): `db.enable(Feature::DraftReferences)` stores
a draft that has not changed since it was published as a mark naming its
published revision, in place of a second copy of its fields.

- A publish writes the draft's fields once, in the revision. Without the
  feature the head written with it holds them again. A save and a publish
  of a 267 KiB field write 535 KiB to the log in two commits or 267 KiB in
  one, against 802 KiB and 535 KiB without it (`tests/write_cost.rs`).
- A head carries only the drafts that differ from what their locale
  publishes: an entity with several published locales and one edited
  draft holds that one draft's fields.
- A change to a draft's fields stores them again in the head. A change of
  its path alone does not. After an unpublish the head holds the fields
  again.
- Cost: reading a marked draft reads its revision too. `draft` of a 4 KiB
  page took 8.9 us against 5.9 us (`content/draft_read_references`,
  `content/draft_read`), and a write to the entity reads each marked draft
  it loads the same way. Published reads (`get`, `resolve`) do not read
  drafts and are unchanged.
- A one-way step for older versions: heads are written in a format they
  cannot read, and the catalog with a feature bit they do not know. 0.9.29
  to 0.9.38 report the database as made by a newer nex-db (`NewerFormat`,
  NEX-1015); 0.9.28 and older report it as corrupt (NEX-1007). It is not
  corrupt: it needs 0.9.39 or later. Heads written before it was enabled
  stay as they are until the entity is next written. nex-db never enables
  it on its own.

**Revision policies** (0.9.40): `db.enable(Feature::RevisionPolicy)` lets
a type, or the space as a default, keep only its newest revisions.

- `Type::revisions(Revisions::Keep(n))` for a type, and
  `set_default_revisions(policy)` (on `ContentTx`, and on `Content` in a
  commit of its own) for entities whose type sets none.
  `SpaceSpec::default_revisions()` reads the default; `set_space` keeps it.
  `Revisions::All`, keeping every revision, is the default for both.
- `Keep(n)` keeps the newest `n` revisions (`n` at least 1) and any older
  revision a locale publishes. The commit that records a revision (a save,
  a publish, a translation), or that stops publishing one (an unpublish, or
  a publish of another revision), removes the others. A revision
  that commit records itself and would remove at once is never written. A
  policy set on entities with many revisions removes them at the next such
  commit of each, not before.
- Removed revisions are gone: `revisions` no longer lists them,
  `revision` returns `None`, and `revert` to one is refused. A read
  started before the removal still reads them. Replicas and restores
  remove the same ones.
- Cost: under `Keep(n)` such a commit checks by key (without reading
  values) the few revisions that can have left the policy: those past the
  previous cutoff and those that were published. The first one after a
  policy is set or narrowed lists the entity's revision keys once. Under
  `All` nothing changes. A save and a recorded revision in one commit took 2.34 ms, and 2.44 ms under `Keep(2)` (`content/save_revision`, `content/save_revision_keep`).
- A one-way step for older versions once a policy is set: types and space
  settings are written in formats they cannot read, and commits that
  remove revisions hold an operation they do not know. The catalog bit
  makes 0.9.29 to 0.9.39 report the database as made by a newer nex-db
  (`NewerFormat`, NEX-1015) from the moment the feature is enabled; 0.9.28
  and older report it as corrupt (NEX-1007). It is not corrupt: it needs
  0.9.40 or later.

**Value files** (0.9.44): `db.enable_value_files(backup_dir)` backs the
database up, then makes content stores keep each value of 8 KiB or more
(as stored, sealed) in a value file of its own, with a small pointer in
the runs. A compaction moves the pointer and leaves the value where it
is, so a large value is written once instead of at every compaction.

**Not for production yet.** Power-cut runs against value files on ext4
and XFS, with nex-db's settings, have not been done. Do not enable it on a
database whose data you need until they pass; the release notes of the
version that clears it will say so.

- Off by default, and `db.enable(Feature::ValueFiles)` is refused: the only
  way to turn it on is `enable_value_files`. It returns `None`, and does
  nothing, when value files are already on. Otherwise, in order, and a
  failure at any step enables nothing and returns the error that says what
  failed:
  1. A full backup into `backup_dir`, which must be empty or not exist, so
     a new backup chain starts there. Every file of it is synced.
  2. A read-back of that backup: the manifest, every file, and every record
     of the store dumps and the log archive against its checksum, and the
     archive's commits without a gap from the base to the last.
  3. A `SWITCH` file in `backup_dir`, then the commit that enables value
     files and records the backup's absolute path and last commit.
- `db.value_files_backup()` gives that path and commit once value files
  are on: the backup to restore to go back.
- A crash before the commit leaves the database as it was. Calling
  `enable_value_files` again with the same `backup_dir` then works: a
  directory holding a backup and its `SWITCH` file is brought up to date,
  read back, and used. A directory a crash left with a partial backup and
  no `SWITCH` file is refused; give a new one. Earlier backups stay valid
  and restore the database as it was before.
- Content stores take it up at the next open of the database; a space
  defined after the call has value files from the start. Values already
  stored move to value files as compactions rewrite them; `db.compact()`
  moves them all at once. Auth and commit-key stores never use them.
- One way. The catalog bit makes 0.9.29 to 0.9.43 report the database as
  made by a newer nex-db (`NewerFormat`, NEX-1015) and 0.9.28 and older as
  corrupt (NEX-1007); each content store that opened with value files keeps
  lsm-db's version 2 manifest for good. Going back means restoring the
  backup the switch took, and losing every commit since.
- Cost: the backup and its read-back, once. Then a read of a value in a
  value file costs one more file read, and a store flush that moves values
  costs one more sync.
- Write cost, measured with `tests/write_cost.rs`
  (`write_cost_large_values`): 240 saves and publishes of 267 KB bodies in
  one commit each, over 24 pages, with draft references, `Keep(2)`, and an
  8 MiB memory budget. Bytes written per save and publish, the log
  included:

  | | value files off | value files on |
  |---|---|---|
  | Linux (ext4), bytes passed to write calls | 3.31 MB | 1.10 MB |
  | Linux (ext4), bytes that reached the disk | 3.32 MB | 1.10 MB |
  | Windows (NTFS), bytes passed to write calls | 3.87 to 4.09 MB | 1.08 to 1.09 MB |

  Split by file on Linux (a trace of the write calls), with value files
  on: 536 KB to the commit log, 527 KB to value files, 5 KB to store runs.
  Each takes about twice the 270 KB a save and publish stores: the log
  writes the record and, with secure deletion, overwrites it when a
  checkpoint truncates it; a value is written to a value file once, and
  copied once more when a file holding replaced revisions is rewritten.
  With value files off, store runs take 2.55 MB. The estimate before
  these measurements was 0.6 to 0.8 MB.
- Secure deletion: a deleted or replaced value stays in its value file
  until the file is rewritten, which happens once half its bytes are dead,
  or at `db.compact()`, which rewrites every value file holding one.
  Content values are sealed, so what stays until then is ciphertext under
  the space's keys.

`Status`: `Draft`, `Review`, `Published`, `Archived`, `Trashed`. Workflow
stages beyond these are an application field. `Visibility`: `Public`,
`Members`, `Private`. The application decides who may see `Members` and
`Private` pages; nex-db stores no page password. Publishing is per locale:
each locale has its own published revision and its own schedule.

A **release** (0.9.30, P2) publishes or unpublishes many entities at one
time, in one commit. On `ContentTx`, and on `Content` in a commit of its own:

| Call | Notes |
|---|---|
| `create_release(name) -> Result<ReleaseId>` | name 1 to 256 bytes; starts `ReleaseState::Open` and empty |
| `add_to_release(release, id, locales, action)` | `Action::Publish` or `Action::Unpublish` on `locales` (at least one, each a translation the entity has); an entity is in a release once, a second add replaces its item |
| `remove_from_release(release, id) -> Result<bool>` | |
| `schedule_release(release, at)`, `cancel_release_schedule(release) -> Result<bool>` | `ReleaseState::Scheduled { at }`; cancelling makes it `Open` again |
| `publish_release(release) -> Result<Released>` | now, in this commit; `Released::published()` and `skipped()` |
| `delete_release(release) -> Result<bool>` | removes the release and its schedule, not its entities |
| `db.content().release(id) -> Result<Option<Release>>`, `releases() -> Result<Vec<Release>>` | name, `created()`, `state()`, `items()` |

- **Releases must be enabled** with `db.enable(Feature::Releases)`.
  Until then `create_release` is refused (`Error::Invalid`, field
  `releases`). Enabling is a one-way step for older versions: the catalog
  is then written in format 4. 0.9.29 reports such a database as made by a
  newer nex-db (`NewerFormat`, NEX-1015). 0.9.28 and older report it as
  corrupt (NEX-1007). It is not corrupt: it needs 0.9.30 or later. nex-db
  never enables a feature on its own.
- **One commit, all or nothing.** Every item runs in the one commit that
  marks the release `Published`. An item that cannot run (its path is
  taken, its translation is gone) fails the whole release, and nothing is
  published. Items whose entity was deleted or is in the trash are skipped
  and listed in `Released::skipped()`.
- **Drafts as they are when the release runs.** A release publishes each
  locale's working draft at the time it runs, not as it was when the item
  was added.
- **Size.** At most 1,000 items (`MAX_RELEASE_ITEMS`). Each item is counted
  at about twice its entity's encoded size plus 1 KiB. The total must stay
  under the 16 MiB commit limit, less 1 MiB kept for the release's own
  rows. An add past either limit is refused, and `schedule_release` counts
  the items again from the entities as they are then. A draft that grows
  after that can still make the run fail; the release is then `Failed`, as
  below.
- **Scheduled runs.** The database runs a scheduled release in a commit of
  its own, within moments of `at` (at once for a time already past). A time
  that passed while the database was closed runs at the next open. Each
  run is reported to `Observer::on_release(&ReleaseEvent)`, with `late()`:
  how long after `at` it ran.
- **Once.** The release's state and its items are in the same commit, so
  after a crash it either ran or did not, and the next open runs it if it
  did not. It runs only while it is still scheduled for that time and the
  clock has reached it, so a clock that goes back never runs it early or
  twice.
- **Failure.** A scheduled run that fails publishes nothing and leaves the
  release `ReleaseState::Failed { at, reason }`. The failure goes to the
  observer (`ReleaseEvent::failed`, and `on_error`). The report names the
  item that failed (`ReleaseEvent::item`, and in `failed`): the one whose
  publish or unpublish failed, or, when a draft grew after scheduling so
  the items no longer fit one commit (counted again before the run), the
  largest. The release can be changed and scheduled or published again. A published release cannot be
  changed; it stays until `delete_release`.

### Locales (0.4)

A locale is a `Locale`, a small `Copy` tag such as `fr-CA`
(`Locale::new("fr-CA")?`, `Locale::EN`). Each space has a default locale and
fallback chains (`fr-CA` to `fr`), set with
`db.content().set_space(SpaceSpec::new(en).fallback(fr_ca, &[fr])?)` and read
with `space()` (`SpaceSpec::default_locale()` reads the default); a space
that sets none uses `en`. An entity is written in one
locale (`Entity::locale`, default the space's), and each translation has its
own draft, published revision, and path. A read that finds nothing published
in the locale asked for, or along its chain, gets the entity's own locale.

```rust
use nex_db::{Entity, Locale, Patch, SpaceSpec};

# let dir = std::env::temp_dir().join(format!("nex-db-api-locales-{}", std::process::id()));
# let _ = std::fs::remove_dir_all(&dir);
# let db = nex_db::open(&dir)?;
let (en, fr) = (Locale::new("en")?, Locale::new("fr")?);
let id = db.content().create(Entity::new("page").field("title", "Hello").path("/hello"))?;
db.commit(|tx| {
    tx.content().publish(id)?;
    tx.content().translate(id, fr, Patch::new().set("title", "Bonjour").path("/fr/bonjour"))?;
    tx.content().publish_in(id, &[fr])
})?;
let page = db.content().get_in(id, fr)?.expect("published");
assert_eq!(page.field("title").and_then(|v| v.as_text()), Some("Bonjour"));
let route = db.content().resolve(nex_db::DEFAULT_SITE, "/fr/bonjour")?.expect("routed");
assert_eq!(route.locale(), fr);
assert_eq!(db.content().get(id)?.expect("published").locale(), en);
# let _ = SpaceSpec::new(en);
# drop(db);
# std::fs::remove_dir_all(&dir).unwrap();
# Ok::<(), nex_db::Error>(())
```

| Operation | Grade | Notes |
|---|---|---|
| `get(id) -> Result<Option<Entry>>` | P0 | 0.1; the published revision in the space's default locale (by its chain, then the entity's own), or `None` when nothing is published |
| `draft(id)`, `draft_in(id, locale) -> Result<Option<Entry>>` | P0 | the working draft, for editors |
| `get_in(id, locale) -> Result<Option<Entry>>` | P0 | follows the fallback chain; `Entry::fallback()` says when it did |
| `publish_in(id, &[Locale])`, `unpublish_in(id, &[Locale])`, `set_path_in(id, locale, path)` (tx) | P0 | per locale; `publish`, `unpublish`, and `set_path` act on the entity's own locale (`unpublish`: every locale) |
| `get_many(&[EntityId], locale) -> Result<Vec<Option<Entry>>>` | P1 | 0.5; one snapshot, in order, at most 1,000 |
| `translate(id, locale, Patch)` (tx) | P0 | starts a translation from the entity's own fields (without a path); each call records the published revision of the entity's own locale as the one it was translated from |
| `list(Listing::outdated(locale))` | P1 | 0.5; entities of every type whose translation into `locale` was made from an older revision than their own locale publishes, newest source first; the entries are the translations' drafts, in any status |

Each locale has its own path; all of them point at the same `EntityId`.

### Routes

`resolve(site, path)` finds what a path points at. The site is the host name
the application serves; the path is normalized by the application before the
call. Routes are created with entities (`Entity::path`) and change with them.
Routes are stored with the content. Up to 65,536 per space are kept decoded
in memory, those resolved again since the cache last made room, so a path in
use is answered without the store. Other paths, and paths that do not exist,
are read from the store.

```rust
use nex_db::{Entity, RouteKind};

# let dir = std::env::temp_dir().join(format!("nex-db-api-routes-{}", std::process::id()));
# let _ = std::fs::remove_dir_all(&dir);
# let db = nex_db::open(&dir)?;
let id = db.content().create(Entity::new("page").site("example.com").path("/about"))?;
assert!(db.content().resolve("example.com", "/about")?.is_none()); // drafts are not routed
db.content().publish(id)?;
let route = db.content().resolve("example.com", "/about")?.expect("routed");
assert_eq!((route.entity(), route.kind(), route.revision()), (id, RouteKind::Page, 1));

// Moving a published page leaves a 301 at the old path.
db.content().set_path(id, "/about-us")?;
let old = db.content().resolve("example.com", "/about")?.expect("redirect");
assert_eq!(old.kind(), RouteKind::Redirect { to: id, status: 301 });
assert_eq!(db.content().get(id)?.expect("published").route(), Some(("example.com", "/about-us")));
assert!(db.content().resolve("example.com", "/missing")?.is_none());
assert!(db.content().resolve("other.example", "/about")?.is_none());
# drop(db);
# std::fs::remove_dir_all(&dir).unwrap();
# Ok::<(), nex_db::Error>(())
```

`RouteEntry` is a small `Copy` value: `entity()`, `revision()`, `kind()`
(0.1), and `locale()` (the locale the path serves) and `visibility()` (0.4). `RouteKind` (non-exhaustive):

| Kind | Since | Answer |
|---|---|---|
| `Page` | 0.1 | serve the entity |
| `Redirect { to, status }` | 0.4 | 301, 302, 307, or 308 to the entity `to` (its current path is `get(to)?.route()`) |
| `Gone` | 0.4 | 410 |
| `Alias { canonical }` | 0.4 | serve the entity; link to the canonical path |
| `Term` | 0.4 | a taxonomy archive page |

Changing an entity's path makes the old path a 301 redirect to the new one,
and the paths of its descendants follow. A redirect to a path that later
redirects again is shortened, so a chain is never followed.

| Operation | Grade | Notes |
|---|---|---|
| `resolve(site, path) -> Result<Option<RouteEntry>>` | P0 | 0.1 |
| `set_path(id, path)`, `set_path_in(id, locale, path)` (tx) | P0 | the old path redirects with 301 |
| `add_redirect(site, from, to: EntityId, status) -> Result<()>` (tx), `remove_route(site, path) -> Result<bool>` (tx) | P1 | 0.5; a redirect to an entity, never over a page; it stays when its target is deleted; `remove_route` takes away a redirect, gone marker, or canary, not a page. Redirects to other sites are the application's |
| `add_canary(site, path) -> Result<()>` (tx) | defence | 0.6; a path nothing is served at: `resolve` answers `None` for it, as for any unknown path, and raises `SecurityEvent::CanaryRequested`; never over a page; a page published there later takes it over |
| `routes(id) -> Result<Vec<(String, String, RouteEntry)>>` | P2 | 0.9.27; every route that names the entity, as `(site, path, route)` sorted by site and path: its pages in each locale, the redirects to it (the 301s its moves left and those added with `add_redirect`), and the paths its trash or delete left gone; never a canary, a draft path, or a path another entity has taken since. After a version before 0.9.27 wrote, the rows are rebuilt at open from the paths entities and their revisions hold; redirects added with `add_redirect` by a version before 0.9.27, and the 301 left at a path that version served only between two moves with no publish between, are not listed (the redirects still work) |
| `resolve_draft(site, path) -> Result<Option<RouteEntry>>` | P2 | 0.9.24; the route a preview serves, as if every entity being written, waiting for review, or published were published from its drafts: a page stays its entity's while a draft of it keeps the path, a draft takes the place of a redirect, gone marker, or canary, a page whose entity's drafts moved away redirects with 301, and among drafts of several entities at one path the entity created first answers; archived and trashed entities are left out; a draft page's `revision()` is the entity's newest. For editors only: `resolve` never answers a draft |

Only published entities are routed. `RouteEntry::visibility()` tells the
application when it must check the session before serving a page. For a
preview link, the application redeems a single-use token
(`db.auth().redeem(token, Purpose::Preview)`) and then reads the draft
(`resolve_draft`, then `draft_in(id, locale)`);
the content engine never checks auth data itself.

### Page tree and authors (0.4)

An entity has an optional parent and an order among its parent's children,
set with `Entity::parent(id)` and `Entity::order(i64)`, or later with
`set_parent(id, Option<EntityId>)` and `set_order(id, i64)` (tx).
`try_children(id)` lists the children in any status, lowest order first, ties
by record id, with one store scan;
`ancestors(id)` gives the parent first and the root last. A parent is a
reference that restricts: it cannot be deleted while it has children. A
parent that would make a cycle, or a tree deeper than 64, is `Invalid`.

A path change (`set_path`, `set_path_in`) moves, in the same locale, every
descendant's path that lies under the entity's old path (0.9.27): `/docs`
to `/guide` takes `/docs/intro` to `/guide/intro`, and each published path
that moves leaves a 301 as the entity's own does. A draft path and a
published path move each on its own, so a draft moved elsewhere keeps its
place; a descendant whose path lies elsewhere keeps it. When another page is
served at a descendant's new path, the whole change is refused with
`AlreadyExists` and nothing moves. Only descendants follow: an entity whose
path lies under the old path but that is not in the subtree keeps it.

Authors are an ordered list of up to 16 accounts shared by every locale:
`Entity::author(account)`, `set_authors(id, &[AccountId])` (tx), and
`Entry::authors()`. The tree and the authors take effect at once, published
or not.

### Taxonomies, references, assets (0.4)

- **Terms:** a term is an entity of its taxonomy's type (`Entity::new("tag")`)
  with its name, path, description, translations, parent, and order like any
  entity, and its own route. A type's `.terms(field, taxonomy)` declares
  the field that holds a post's terms.
- **References:** every `Entity`, `Account`, and `Terms` field is indexed both
  ways in the same commit, so "what links here" is one read. References found
  inside a body, which nex-db never parses, are passed with
  `Entity::references(&[EntityId])` (planned) and indexed the same way.

  Built so far: `Entity` fields, in drafts and published bodies of every
  locale. Saving a reference to an entity that does not exist is
  `Invalid`. `delete` applies the rule of each referring field:
  `Rule::Restrict` (also the rule of a field none is declared for) refuses
  with `Restricted { what: "entity" }`, `Rule::Detach` removes the field
  (a published body by a new published revision without it), and
  `Rule::Cascade` deletes the referring entity by the same rules, at most
  1,000 entities per delete. A reference added while its target is deleted
  conflicts with the delete, so one of the two commits lands and the other
  retries against it.
- **Assets** (0.9.32): an entity of type `asset`, made with the `Asset`
  builder and read with `Entry::asset()`. Media bytes are stored by the
  application (by the blob engine after 1.0); the asset holds the hash of
  them. See [Assets](#assets-0932).

#### Assets (0.9.32)

```rust
use nex_db::{Asset, Entity};

# let dir = std::env::temp_dir().join(format!("nex-db-api-assets-{}", std::process::id()));
# let _ = std::fs::remove_dir_all(&dir);
# let db = nex_db::open(&dir)?;
let hash = [7; 32]; // the SHA-256 of the file, computed by the application
let photo = match db.content().assets_with_hash(&hash)?.first() {
    Some(&stored) => stored, // the same file is stored already
    None => db.content().put(
        Entity::from(
            Asset::new("image/jpeg", 48_213, hash)
                .dimensions(1600, 900)
                .focal_point(500, 400)
                .alt("The harbour at dawn"),
        )
        .path("/media/harbour.jpg"),
    )?,
};
let thumb = db.content().put(
    Asset::new("image/webp", 6_120, [8; 32])
        .dimensions(320, 180)
        .variant_of(photo, "thumb")
        .into(),
)?;
assert_eq!(db.content().variants(photo)?, vec![("thumb".to_owned(), thumb)]);
let info = db.content().get(photo)?.unwrap().asset().unwrap();
assert_eq!((info.media_type(), info.dimensions()), ("image/jpeg", Some((1600, 900))));
# drop(db);
# std::fs::remove_dir_all(&dir).unwrap();
# Ok::<(), nex_db::Error>(())
```

An asset is an entity like any other: drafts, revisions, publishing, a
path, locales, references, the trash. Its body holds these fields, checked
at every write (`Invalid { field: "asset" }` otherwise); other fields are
the application's.

| Field | `Asset` | Value |
|---|---|---|
| `media_type` | `Asset::new` | text, `type/subtype` in lowercase (the builder lowercases it), at most 127 bytes; needed |
| `size` | `Asset::new` | int, bytes, not negative; needed |
| `hash` | `Asset::new` | text, 64 lowercase hex digits: the 32-byte hash of the media (SHA-256 is usual; nex-db only compares it); needed |
| `width`, `height` | `.dimensions(w, h)` | ints, both or neither, each at least 1 |
| `duration_ms` | `.duration(d)` | int, milliseconds, not negative |
| `focal_x`, `focal_y` | `.focal_point(x, y)` | ints, both or neither, 0 to 1000: thousandths of the width and height from the top left |
| `alt`, `caption`, `credit` | `.alt`, `.caption`, `.credit` | text; other locales through `translate` |
| `variant_of`, `variant` | `.variant_of(original, name)` | an entity reference to an asset, not itself, and the variant's name (1 to 64 printable ASCII bytes, no spaces); both or neither |

| Operation | Since | Grade | Notes |
|---|---|---|---|
| `Asset::new(media_type, size, hash)`, `.dimensions`, `.duration`, `.focal_point`, `.alt`, `.caption`, `.credit`, `.variant_of`; `Entity::from(Asset)` | 0.9.32 | P2 | then `.path`, `.site`, `.locale`, `.field` as for any entity |
| `Entry::asset() -> Option<AssetInfo>` | 0.9.32 | P2 | `media_type()`, `size()`, `hash()`, `dimensions()`, `duration()`, `focal_point()`, `alt()`, `caption()`, `credit()` (in the entry's locale), `variant_of()`; `None` for another type, or an `asset` entity a version before 0.9.32 stored without these fields |
| `assets_with_hash(&[u8; 32]) -> Result<Vec<EntityId>>` | 0.9.32 | P2 | the assets whose working drafts hold the hash, in any locale and status (the trash too), oldest first, at most 64: to find a file already stored |
| `variants(id) -> Result<Vec<(String, EntityId)>>` | 0.9.32 | P2 | the assets whose `variant_of`, in their own locale, is `id`, with their names; sorted by record id |

- **Variants.** A variant (a thumbnail, another size or format) is an asset
  of its own. Its `variant_of` reference has the rule `Rule::Cascade`
  whatever the type declares: deleting the original deletes its variants
  in the same commit. Any other entity that refers to the original keeps
  its own rule.
- **The hash index.** One row per distinct hash an asset's drafts hold,
  written with the asset in the same batch: a commit that changes the hash
  moves the row. Under the space's index key the row holds a keyed digest
  of the hash, not the hash, so a copy of the files cannot be searched for
  a known file; they show which assets share one. A store a version before
  0.9.32 wrote to has its rows built from the entities at the next open.
- **Locales.** Each locale's body is its own: a translation usually sets
  only `alt`, `caption`, and `credit`, and keeps the rest it was made from.
  A translation holding another file is found by that file's hash too.
- **Older entities of type `asset`.** An entity of the type stored by an
  earlier version without these fields reads as before; `Entry::asset()`
  is `None` for it, and its next write must give them.
- **Cost:** a write of an asset computes one keyed BLAKE3 of its hash per
  locale and writes or deletes a row only when a hash changes; a lookup is
  one range of the hash index and one head per asset found (measured in
  `docs/release/v0.9.32.md`).

### Listings, search, hierarchy (0.4 to 0.5)

| Operation | Since | Grade |
|---|---|---|
| `list(&Listing) -> Result<Page<Entry>>`, `next_page(&Cursor)` | 0.4 | P0 |
| `Listing::latest(kind)`, `.updated()`, `.site(s)`, `.limit(n)` | 0.4 | P0 |
| `.by_author(a)` | 0.4 | P0 |
| `.term(t)` | 0.4 | P0 |
| `.sticky_first()`: sticky entities (`Entity::sticky()`, `set_sticky(id, bool)`, `Entry::sticky()`) first, then the others, each in the listing's order | 0.5 | P0 |
| `try_children(id) -> Result<Vec<EntityId>>` (0.9.9), `ancestors(id) -> Result<Vec<EntityId>>` | 0.4 | P1 |
| `referenced_by(id) -> Result<Vec<EntityId>>` | 0.4 | P1 |
| `stream(Listing) -> Stream`, an iterator of `Result<Entry>` reading page by page, for sitemaps and feeds | 0.5 | P1 |
| `search(locale, &Search) -> Result<Hits>` | 0.5 | P1 |
| `related(id, limit) -> Result<Vec<EntityId>>` | 0.9.33 | P2 |

`search` finds the published entities of a locale holding every word of the
query in a field their type declares `.searchable(weight)` (text, or a list of
texts), ranked by BM25 over the weighted fields. Words are runs of letters and
digits without case; each CJK ideograph is a word. English locales (`en`,
`en-*`) also match word forms (Porter stemming) and skip common words; other
locales match words as they are. `Search::new(text)` (at most 1,024 bytes and
16 words) with `.kind(k)`, `.site(s)`, `.term(t)`, `.limit(n)` (1 to 1,000,
default 10), and `.offset(n)`; `Hits` gives `items()` (each `Hit` has `id()`
and `score()`), `into_items()`, and `total()`. Read the entries with
`get_many`. A listing's `Page` also gives `into_items()`.

`related(id, limit)` (1 to 100) returns the published entities related to
`id`, for a "related posts" block; read them with `get_many`, and check
`visibility()` as for a listing:

1. The entities the published body declares in its `related` field (an
   entity, or a list of them), in that order, those published.
2. Then the published entities of its type and site that share the most
   terms with it (`Type::terms`), ties to the most recently first
   published. Terms count from the first 16 in field order, and per term
   from its 200 most recently first published entities.

Each entity comes once, never `id` itself; the result is empty when `id` is
not published. The body is the one `get` reads. A deleted entity drops out
of a `related` field (`Rule::Detach`, publishing a new revision of a
published body) unless the type declares a rule for the field. Nothing is
stored for it: shared terms are read from the listing rows each term already
has, one range read per term, then each entity returned is read as `get`
does (measured in `docs/release/v0.9.33.md`).

Listings return pages of at most 1,000 (default 100) with an opaque `Cursor`;
its text form (`to_string()`, `Cursor::parse`) can travel in a URL.
`by_author(a)` keeps the entities `a` is an author of, and `term(t)` those
whose published body refers to `t` (a term in a terms field, or any
reference); one filter at a time, the last one set. Every
listing is answered from an index, never by scanning. `latest` orders by
first publication, newest first; `updated()` by the last publish. Only
published entities are listed. Since 0.9.6 the index is kept in the content
store, written with each change in the same batch, so listings hold no memory;
a page reads its rows with one bounded scan from its cursor (about 1.7 µs for a
page of ten on the development machine, against 0.65 µs from memory before).

## The change feed

`db.feed(from: Position) -> Result<Feed>` (0.4, P1) reads committed changes in
order, each with the `Position` of its commit (`Position::get()` and
`Position::from_u64` store one as a number). `Change` (non-exhaustive):
`EntityChanged { entity, revision }` (the published revision after the commit, 0
for none), `RouteChanged { site, path }`, `AccountCreated { account }`,
`SessionRevoked { account: Option<AccountId> }` (one session, or every
session of the account), `StandingChanged { account }`, and
`AccountChanged { account }` (roles, identifiers, or password), and (0.5)
`AccountErased { account }`. Auth changes
carry ids and kinds only.

A `Feed` is an iterator that blocks for the next change; `next_timeout(d)` and
`try_next()` return `None` when nothing came. `db.position()` returns the
position of the last visible commit, to start a feed from now. The feed keeps
the changes of the last 65,536 commits that changed something, and since 0.9.7
at most about 4 MiB of them, since the database opened; resuming from an older position fails with
`Error::FeedBehind`, and the consumer drops what it built and starts again from
`db.position()`. Typical use: drop cached pages when an entity they were built
from changes. Locales and the paths of an entity join `EntityChanged` with
locales.

```rust
use std::time::Duration;
use nex_db::{Change, Entity};

# let dir = std::env::temp_dir().join(format!("nex-db-api-feed-{}", std::process::id()));
# let _ = std::fs::remove_dir_all(&dir);
# let db = nex_db::open(&dir)?;
let mut feed = db.feed(db.position())?;
let id = db.content().create(Entity::new("page").path("/hello"))?;
db.content().publish(id)?;
let mut changed = Vec::new();
while let Some((_, change)) = feed.next_timeout(Duration::from_millis(10))? {
    if let Change::EntityChanged { entity, revision } = change {
        changed.push((entity, revision));
    }
}
assert_eq!(changed, [(id, 0), (id, 1)]);
# drop(feed);
# drop(db);
# std::fs::remove_dir_all(&dir).unwrap();
# Ok::<(), nex_db::Error>(())
```

## Health and observers

| Call | Since | Grade |
|---|---|---|
| `db.health() -> Health` (`Ready`, `Recovering`, `ReadOnly { reason }`); since 0.9.50 each call also reports background compactions that failed since the last look to the observer, without changing the health | 0.4 | P1 |
| `db.compaction_failures() -> u64`: background compactions that failed since the open, over every store this process opens, reporting any not reported yet first; alert on any count above 0 | 0.9.50 | P2 |
| `db.memory() -> Memory`: what the database holds in memory now, by structure, summed over the realms and spaces this process hosts: `routes_cached`, `entries_cached`, `search_documents`, `search_words`, `snapshot_keys`, `snapshot_bytes`, `sessions`, `stores`, `store_buffer_bytes` (a bound); since 0.9.7 what the stores hold now, from lsm-db: `store_held_bytes` (the sum of the next four), `store_write_buffer_bytes`, `store_cache_bytes`, `store_index_bytes`, `store_compaction_bytes`, with `store_runs` and `store_retired_runs`; and `ship_buffer_bytes`, `feed_commits`, `feed_bytes`; since 0.9.11 `budget_bytes`, `budget_held_bytes` (what the parts in the budget hold now), `entry_cache_bytes`, and `route_cache_bytes`; since 0.9.38 `session_bytes` (the heap the session tables hold: sessions and revocation entries, their index, timers, per-account index, device bindings, and rotation links; it follows the most entries held at once, as the heap does, since freed cells are kept for reuse); counts are exact, byte figures are heap estimates, bounded structures say their bound in their docs; for a metrics loop, not for each request | 0.9.5 | P2 |
| `Observer` trait: `on_commit(&CommitInfo)` (position, attempts, time taken), `on_error(&Error)`, `on_security_event(&SecurityEvent)`, from 0.9.30 `on_release(&ReleaseEvent)` (a scheduled release ran or failed: `release`, `scheduled`, `fired`, `published`, `skipped`, `failed`, `item`, `late()`), from 0.9.50 `on_storage_event(&StorageEvent)` (`CompactionFailed { store, failures, error }`: a store's background compaction failed, its `failures` since the open counting this one; nothing is lost and reads and writes go on, the next flush that reaches the trigger tries again, and one that keeps failing lets `Memory::store_runs` and the cost of a read grow; reported by `health()` and by the commit that makes a checkpoint, once per failure; stores of an auth process report nothing); every method has an empty default; set with `Builder::observer`; not called when none is set | 0.4 | P1 |
| `nex_db::metrics::Recorder` (feature `metrics`): `Recorder::new(&metrics_lib::Registry)`, an `Observer` for `Builder::observer`; counters `nex_db_commits_total`, `nex_db_commit_retries_total`, `nex_db_errors_total { code }`, `nex_db_security_events_total { kind }`, and the timer `nex_db_commit_seconds`; from 0.9.50 `nex_db_compaction_failures_total`; labels carry codes and kinds only; from 0.9.13 every code is counted (NEX-1013 and NEX-1014 were not before) | 0.4 | P2 |

Security events (repeated failures, a lock-out, a revoked session presented
again) always reach the observer, with ids and kinds only, never an
identifier; nex-db never keeps one to itself. `SecurityEvent`
(non-exhaustive): `SignInFailed { account: Option<AccountId> }` (`None` for an
identifier no account has), `LockedOut { account }`, `SignInBlocked`,
`RevokedSessionPresented`, `CanaryRequested` (a canary path was resolved; the
path is the one the application resolved on that thread), and
`DecoyPresented` (a decoy token was validated, revoked, rotated, or
redeemed), since 0.9.13 `Sealed` and `Unsealed`, since 0.9.14
`ListingBudgetExhausted` (an admin listing was refused by its realm's
listing budget), since 0.9.15 `Rekeyed` (the database was re-keyed), and since 0.9.25 `DeviceProofFailed` (a proof of a bound session's device key was refused: a forged, replayed, stale, or foreign challenge, or a wrong signature; with split auth it is raised in the application's process), and since 0.9.28 `ExternalLinked { account }` and `ExternalUnlinked { account }` (an external identity was linked or unlinked; raised once the commit lands, in the application's process with split auth), and since 0.9.35 `RotatedTokenReused { account }` (a token `rotate` replaced was presented after its successor was used, and the session was revoked; see [Device-bound sessions](#device-bound-sessions-0925)), and since 0.9.59 `RestoreRemovedSecondFactor { account }` (the first open of a database restored to an earlier point removed a TOTP secret or passkey of the account again; see [Backup and restore](#backup-and-restore)). Observers run on the calling thread, so they hand
slow work to another thread. `Recovering` is not seen through this API in
0.4, since `open` returns once recovery is done; it is for split auth.

## Backup and restore

| Call | Since | Grade |
|---|---|---|
| `db.backup(to_dir) -> Result<BackupInfo>` | 0.5 | P1 |
| `nex_db::restore(backup_dir, into_dir, RestorePoint::Latest \| At(SystemTime) \| Position(p)) -> Result<Position>` | 0.5 | P1 |
| `nex_db::restore_unauthenticated(backup_dir, into_dir, point) -> Result<Position>` | 0.9.57 | P1 |

Since 0.9.57 each backup holds a record, `AUTH`, authenticated under a key
derived from the database's keys: the digest of every file the backup
wrote and of its log up to the last finished pass. A later backup checks it
before it writes anything, and `restore` checks every file it reads
against it, restores up to the last commit it covers, and leaves what it
found for the restored database's first open, which checks it before it
opens. A file changed without the key is `Corrupt` at the restore, or at
that first open. A backup that cannot be checked, made before 0.9.57 or
with its record removed, is `BackupBeforeAuthentication`: start new
backups in an empty directory, and restore such a backup only from a copy
you trust, with `restore_unauthenticated`, then `reauthenticate` the
restored directory. A backup an earlier version added to after going back
is `BackupExtendedByOlderVersion`. Open a restored database right after
restoring it: until that first open the directory holds nothing that
authenticates changes made to it. A single damaged byte in a backup's copy
of a key file refuses the whole restore (0.9.56 refused only the account
whose slot held it).

A backup is taken while the database runs. Since 0.9.52 the first one into
an empty directory also copies while writes go on: it copies the files the
last checkpoint wrote, takes the last commit as the backup's base, copies
each store as it was at the base, and copies the commit log from the oldest
record the database keeps. Writes wait only for a moment at the base, and
at the end while it adds the commits made meanwhile and copies the key
files. While a store is copied, each write to it first keeps what its keys
held at the base, so the copy reads them as they were: one store read per
key, the first time the key is written during the copy, and memory for the
values kept, at most 64 MiB for the whole backup. Past that the backup
starts again and copies every store with writes waiting, as a first backup
did before 0.9.52; so does the part of a split auth engine, whose stores
are in its own process, and a store another first backup is copying at
the same time (a store takes one copy at a time): such a store is copied
in the backup's last step, with writes waiting. Since 0.9.53 the copy
writes at up to 128 MiB/s while writes go on, and at full speed once the
values kept pass half of the 64 MiB. A checkpoint during the copy runs, and
keeps the log records the copy still needs. `BackupInfo::held()` says how long
writes waited. Each later backup into the same directory
adds the commits made since, so a restore can reach any commit from the
first backup to the last. Since 0.9.36 it copies the commits already made
while writes go on, and writes wait only for the commits made meanwhile and
for the key files; before, they waited while the whole backup log was read
again, which grows with every backup. One backup at a time goes into a
directory: a second one, from any process, fails with `Error::Locked`
until the first is done.

A backup directory's log holds every commit since its base and is never
shortened, so it grows with every commit the database makes. Each later
backup opens it, which reads and checks it whole: since 0.9.36 while writes go
on, but the read still takes longer as the history grows (and the directory
takes more space). Only a new base bounds it: back up into a new directory
from time to time (each one starts with a full backup) and remove an old
one once its restore points are no longer needed. A first backup's log
starts with the records the database still kept, up to `checkpoint_every`
of log before the base; a restore reaches the base or any commit after it. nex-db does not rotate backup directories itself. If a checkpoint has dropped log records the backup lacks, the
call fails (since 0.9.52 before writes wait) and a new directory is needed: back up more often than the log
fills `checkpoint_every`. Auth data stays sealed as the database stores it;
content is copied as stored. The root key is in the backup only for a
database whose key lives in its own directory (`BackupInfo::holds_key()`);
the key ring of a re-keyed database is copied, and a backup and a re-key
wait for each other.
`BackupInfo` also gives `position()`, `base()`, `incremental()`, since
0.9.52 `held()`, and since 0.9.54 `held_steps()`: how the hold divides
between fixing a first backup's base, the commits in flight finishing, the
key and seal checks, adding the last log records, syncing the backup's log,
copying the engines' key files, and, for a first backup that copied every
store with writes held, that copy. On a busy disk the sync is the step that
stretches: it waits for the disk like any write. The steps are for finding
out where the hold goes; how it is split may change between versions.
Since 0.9.57 `HoldSteps::in_flight()` gives the part of the base and
freeze steps spent waiting for a commit in flight to be synced, which
writes wait for with no backup running. A first backup 0.9.52 writes has manifest format 2 (its log
starts below its base): earlier versions refuse to restore it or add to it.
Backups earlier versions wrote restore and take later backups as before.

While a first backup copies, the database keeps every log record from
where the backup started, so the log grows with the commits made
meanwhile. Back up to another disk than the database's, or check first that
the backup's disk has room for the whole database: a commit that meets a
full disk stops writes. Since 0.9.53 a first backup that fails removes what
it wrote, so the directory takes a backup again, and a later backup keeps
the log from its archive's last commit for as long as it runs, so a
checkpoint meanwhile does not make it fail.

A backup of a sealed database restores to a database that opens sealed;
unseal it as the original (0.9.53; earlier backups taken sealed, after a
checkpoint, restore to a database that does not open). A backup fails
when the database is sealed or unsealed while it runs: take it again.
Since 0.9.56 a seal or unseal never waits for a backup (before, it waited
for a later backup to end). A later backup into a directory whose first
backup was taken sealed fails once auth changes were committed since: back
up into a new directory.

Since 0.9.56 a later backup copies the data key files before each part of
the log they cover: it takes three steps while writes go on, each reading
the last commit, copying the key files where they changed, and adding the
log up to that commit, then one more with writes held. A key file the
directory's manifest does not name yet (a realm made since its last
backup) is named before the log that needs it is appended. So whatever
stops it (a crash, a full disk, a seal), its directory restores to its last
finished step with the key of every account in it. Keep backup directories
on a file system with a journal (not exFAT or FAT): after a power cut
there, an older key file can come back beside the longer log. The first
step also
checks every account's data key slot (`DataKeySlotDamaged` below); with
writes held only the slots changed since are looked at. Measured on
Windows with 10,000 accounts, release build: the hold of a later backup
went from a median of 3.4 to 5.3 ms down to 0.43 to 0.75 ms, and the check
adds 17 ms to the first step (227 ms with 100,000 accounts), while writes
go on.

Since 0.9.56 a later backup compares each data key file with the
directory's copy. Where a slot that changed since does not open and the
directory's copy of it names the same account, the backup keeps the
directory's copy of that slot, the one `repair_data_key_slot` takes the
slot from, and raises `StorageEvent::DataKeySlotDamaged` (`kept: true`);
the rest of the file is copied as usual. Where the live slot is now another
account's whole slot (an account made since the file lost its end took its
number), the old slot is kept at the end of the copy instead. A first backup copies the file as
it is (`kept: false`). While the database is sealed a later backup cannot
check the slots: where a slot in use changed since, it fails with `Invalid`
("unseal first, or back up into a new directory and keep this one"). It
checks this before it writes anything, so the refused directory stays byte
for byte as it was. A backup that began unsealed stops with `Invalid` at
its next step once the database is sealed, before it copies a key file
again: it may have added finished steps already, and the directory
restores whole, to its last finished step. If you take a first backup into
a new directory instead, keep the refused one until the damage is
repaired: it may hold the only good copy of the slot. See
`docs/RECOVERY.md`.

`compact` and `encrypt_content` cut the log, so the next later backup into
an existing directory fails with `Invalid` ("backup directory", "the log no
longer holds the commits after this backup") before writes wait, as does
any later backup once a checkpoint cut the log past it; after `rekey` a
later backup fails with `Invalid` ("backup directory", "... from before a
re-key"). An erasure does not cut the log: its records stay in the log
until a checkpoint cuts past them (`checkpoint_every` of log at most) or
`compact` runs, unreadable once the erasure has destroyed the account's
data key.
A backup job that runs unattended starts a new base in a new directory and
keeps the old one; it never renames or removes a directory, so a wrong path
can only lead to a new, empty one, not to someone else's being moved:

```rust,ignore
use nex_db::Error;

// The job's own record of the directory it backs up into.
let current = read_current_dir()?; // e.g. /backups/nightly-2026-12-01
match db.backup(&current) {
    Ok(info) => log_backup(&info),
    Err(Error::Invalid { field: "backup directory", reason }) => {
        // The log moved past it, a re-key came between, or it is not this
        // database's backup: a new base in a new directory, the old kept.
        log_refused(&current, reason);
        let next = current.with_file_name(format!("nightly-{}", today()));
        log_backup(&db.backup(&next)?);
        write_current_dir(&next)?;
    }
    Err(other) => return Err(other.into()),
}
```

Remove an old directory by hand once its restore points are no longer
needed, and never while a `DataKeySlotDamaged` event is not yet dealt with:
a new base copies a damaged slot as it is, and the old directory may hold
the only good copy (`docs/RECOVERY.md`).

The sealed refusal above has another field (`backup`): unseal and take the
backup again rather than starting a new base, which would copy the
damaged slot.

`restore` builds a new database in an empty directory, opened with the same
key source. `At(time)` restores the commits up to the last one before the
first commit made after `time`. Revocations survive a restore: sessions
ended, sign-outs everywhere, blocking standings, password changes, revoked
API keys, removed identifiers (0.9.53), and erasures committed after the
restore point are applied again, in one commit, when the restored database
first opens. Since 0.9.55 so are roles taken away (a role given later is
never given back), passkeys and devices removed, and recovery codes used or
replaced (the codes left are those both the restored and the later set
hold), and since 0.9.59 TOTP secrets removed. This holds for changes made by
0.9.55 or later (0.9.59 or later for TOTP): a commit from an earlier version
that removed one is not applied again, so after a restore to a point from
before the upgrade, check the restored accounts' roles, passkeys, devices,
recovery codes, and TOTP by hand. A TOTP secret or passkey enrolled after
the restore point is not given back, so an account whose second factor was
replaced after the point has none after the restore: the first open raises
`SecurityEvent::RestoreRemovedSecondFactor { account }` (0.9.59) for each
account it removed a TOTP secret or passkey of again, except one a later
commit erased. Register the observer before that open, and ask those
accounts to enrol a second factor again before giving them access that
needs one. A crash right after that open's commit loses the events, and
the next open does not raise them again. A TOTP secret and a passkey are
removed again by their stored rows, and a revoked API key found by the key
its commit names, so they are removed for an account erased later too,
whose data key the erasure destroyed. A restored database opened sealed
applies all this at its unseal. Since 0.9.59 auth calls answer `Sealed`
from the open until it is applied, a backup is refused until then (it
would hold the restore point's state without the removals), and after
any error of that pass the database is sealed again; when the sealed mark
cannot be written either (writes stopped, for one), every key is dropped
from memory without a write, and the next open applies the removals
before it serves anyone. Nobody is served before the pass's commit and
the mark that it is applied are both synced; what is left of the removals
after that is never read again, and a removal of it that cannot finish (a
file another program holds) is reported as `StorageEvent::LeftoverKept`
and finished by a later open. A session or single-use token
evicted for a newer one of its account (the per-account limits) is not
ended again: an eviction makes room, it takes no access away. Realm
policies (`set_realm_policy`) are as at the restore point, stricter or not:
set them again after the restore, before the database serves anyone. Role
definitions are only ever added, so none in use is lost. Since 0.9.53 an erasure is applied again even when the restored
stores still hold the account (erased after the restore point, or while a
first backup copied): its sessions, API keys, single-use tokens, recovery
codes, passkeys, and devices give no access, and its identifiers are free.

Since 0.9.55 `restore` reads only what the backup holds: a link (a junction
on Windows) below the backup's directory, on a path it reads or inside a
directory it reads, is refused with `Error::Invalid` before anything is read
or written; the backup's directory itself may be a link. A manifest path
with a part that ends in a dot or a space, or that Windows reads as a device
(`CON`, `NUL`, `COM1`, ...), fails the backup's checks. nex-db writes no such
path.

## Read replica

A read replica (0.8, P1) is a copy of a database that follows its primary's
commits and serves reads. It starts from a backup of the primary, restored
once; from then on the primary writes the commits the replica lacks as a
*shipment*, and the replica commits them in order. The application carries
the bytes: a socket, a pipe, a file.

```rust
use nex_db::{Entity, RestorePoint};

# let dir = std::env::temp_dir().join(format!("nex-db-api-replica-{}", std::process::id()));
# let _ = std::fs::remove_dir_all(&dir);
let primary = nex_db::open(dir.join("primary"))?;
let _ = primary.auth().sign_up("ann@example.com", "correct horse battery staple")?;

// Seed the replica once: a backup of the primary, restored where it runs.
primary.backup(dir.join("backup"))?;
nex_db::restore(dir.join("backup"), dir.join("replica"), RestorePoint::Latest)?;
let replica = nex_db::open_replica(dir.join("replica"))?;

// Each round: the replica's position goes to the primary, the shipment
// comes back.
let id = primary.content().put(Entity::new("page").field("title", "Hello").path("/hello"))?;
let mut shipment = Vec::new();
primary.ship(replica.position(), &mut shipment)?;
replica.receive(&mut shipment.as_slice())?;
assert_eq!(replica.position(), primary.position());
assert!(replica.content().get(id)?.is_some());
# drop(replica);
# drop(primary);
# std::fs::remove_dir_all(&dir).unwrap();
# Ok::<(), nex_db::Error>(())
```

| Call | Since | Grade |
|---|---|---|
| `db.ship(after: Position, out: &mut impl Write) -> Result<Position>`: the commits after `after`, at most about 16 MiB per shipment | 0.8 | P1 |
| `nex_db::open_replica(dir) -> Result<Replica>`, `Builder::open_replica()` | 0.8 | P1 |
| `replica.receive(from: &mut impl Read) -> Result<Position>` | 0.8 | P1 |
| `replica.position()`, `auth()`, `content()`, `read(..)`, `feed(after)`, `health()`, `path()` | 0.8 | P1 |
| `replica.rekey(keys)`: see [Re-keying](#re-keying-0915) | 0.9.15 | defence |

- **Sealed end to end.** Every frame of a shipment is encrypted and
  authenticated (XChaCha20-Poly1305) under a key both databases derive from
  their root key, so a shipment may travel over any transport. A replica
  refuses a frame that was changed, reordered, or taken from another
  shipment (`Error::Unreadable`), and a shipment from another database, from
  another position, or for a different history (`Error::Invalid`).
- **Same commits, same path.** The replica commits each shipped record
  through the path a local commit takes after it is encoded: durable in its
  own log, applied from the bytes in order, then visible. Its log and stores
  hold exactly the primary's commits; its change feed reports them.
  Receiving a shipment twice is harmless; one cut short commits the records
  that arrived whole.
- **Account keys (0.9.49).** Each account's private records are sealed
  under a key of its own that the log never carries, so a shipment carries
  the key of each account whose private records its commits write, sealed
  with the rest. The replica keeps only the keys of commits it does not
  hold yet. Keep shipments no longer than the log: one kept after an
  account is erased still opens what it holds of that account, for whoever
  holds the root key. Shipments are format 2 from 0.9.49, which older
  replicas refuse: upgrade replicas before their primary.
- **Reads only.** Every write on a replica fails with
  `Error::ReadOnlyReplica`; scheduled publishing fires on the primary,
  whose commits the replica receives.
- **Behind a checkpoint.** A primary keeps its recent records in memory once
  it has shipped (up to 32 MiB) and reads older ones from its log while writes
  wait. When a checkpoint has dropped the commits a replica needs, `ship`
  fails with `Error::ReplicaBehind`: seed the replica again from a new backup.
- **Promotion.** A replica's directory is a complete database: to promote it
  after losing the primary, drop the replica and `nex_db::open` the
  directory.
- **In 0.8:** revocations arrive in commit order with everything else (a
  priority stream comes with replica groups), and neither side may run the
  auth engine in its own process.

## When a database does not open

The steps for each error that keeps a database closed are in
[`RECOVERY.md`](./RECOVERY.md).

| Item | Since | Notes |
|---|---|---|
| `nex_db::preview_log_cut(database, scratch) -> Result<LogCut>` | 0.9.40 | copies the commit log to `scratch` (which must not exist), cuts the copy at its first damaged record, and reports what the cut drops; the database's files are only read |
| `LogCut::damaged_at() -> Option<u64>` | 0.9.40 | byte offset of the first damaged record; `None` when the log has none |
| `LogCut::kept_records() -> u64` | 0.9.40 | records the cut log keeps |
| `LogCut::last_kept() -> Option<Position>` | 0.9.40 | the last commit the cut log keeps; compare it with the last position known to be saved |
| `LogCut::cut_bytes() -> u64` | 0.9.40 | bytes of log the cut removes |
| `nex_db::reauthenticate(path, keys) -> Result<Reauthenticated>` | 0.9.57 | accepts the directory as it stands, once: for a database an earlier version wrote (`Unauthenticated`), one an earlier version changed after going back (`WrittenByOlderVersion`), or one `restore_unauthenticated` restored (`BackupBeforeAuthentication`). It accepts any change made to the files without the key that is not plaintext, so run it only on a directory known to be intact; otherwise restore a backup. It answers `AlreadyAuthenticated` when the directory opens without it (nothing written), `Sealed` for a sealed database, `Corrupt` for plaintext, which it never accepts, and `RekeyUnfinished` for a re-key 0.9.56 or earlier began and did not finish (nothing written). On a read replica's directory during a re-key it makes the directory a primary's and drops the previous keys that open the log (see "Failover during a re-key"). It raises `SecurityEvent::Reauthenticated` |
| `Reauthenticated::stores -> Vec<AcceptedStore>` | 0.9.57 | each store accepted: `engine`, `collection`, `position` (the commit its files hold), `sealed` |

### What the checks do not detect

Since 0.9.57 an open checks the files against records kept under the key.
These changes, made by someone who can write the files but does not hold
the key, are not detected:

- **The whole directory put back from an older copy.** The database cannot
  tell an older copy of itself from the current one: it opens as it stood
  then, and every change since is gone, bans, revoked sessions and changed
  passwords among them. What you can do: keep the directory writable only
  by the application's account.
- **Content put back at an older value.** One content value, or a whole
  content store, put back from an older copy opens: content values are
  sealed one by one, with nothing over the whole store. What you can do:
  keep the directory writable only by the application's account, and keep
  backups outside it.
- **One recent change undone.** A single change, such as a ban, a revoked
  session or a changed password, can be made to disappear while every
  change after it stays. Records of the log are not yet tied to the one
  before them. What you can do: keep the directory writable only by the
  application's account.
- **Files from another copy of the same database.** A restored backup, a
  staging copy, or any other copy of the directory shares this database's
  id and key, so its account files count as this database's own: a
  password set in that copy works here once its files are put in. What you
  can do: re-key every copy that is used apart from the database; a re-key
  gives it keys of its own.
- **A restored directory's log shortened before its first open.** It opens
  as a restore to that earlier point, without the later changes; any other
  change to that log is refused at the first open. What you can do: open a
  restored database right after restoring it.
- **An older data key file.** The database opens, and the accounts created
  since cannot be read (their checks fail). What you can do: keep backups
  outside the database's directory, so you can restore.
- **Catalog changes in the recent log.** A catalog change, such as a
  realm's policy, added to the log since the last checkpoint opens. What
  you can do: keep the directory writable only by the application's
  account.

During a re-key, more is possible for someone who also holds the previous
key; see Re-keying, "What it does not do".

A change made with the current key is not detected either: whoever holds
it can write anything the database can. What you can do: keep the key
outside the database's directory, and re-key if it may have leaked.

## File permissions

The database directory holds the key file (with the default
`Keys::directory`), the sealed account records, and the session checkpoint.
Who can read it is decided by the operating system.

- **Unix.** Since 0.9.56 every directory the database makes (a new database
  directory included) is owner-only (0700), and the files it writes whole
  (the key file, the key check, the key ring, the catalog, the session
  checkpoint) are 0600. At open, `auth` is narrowed to 0700 when an earlier
  release left it wider. A database directory, or a key file named with
  `Keys::file`, that group or others can read is reported once at open as
  `StorageEvent::OpenToOthers` and left as it is: run `chmod 700` on the
  directory (and `chmod 600` on the key file). Store files keep the modes
  their crates give them, inside directories only the owner can enter.
- **Windows.** A new directory takes the access list of the one it is made
  in, and nex-db sets none of its own yet (it forbids unsafe code and has no
  Windows bindings; the call is to come through a building block). Keep the
  database directory under a folder only the service account can read, not
  under a shared root such as `C:\data`, or narrow it once with `icacls`,
  naming the account the service runs as (not `%USERNAME%`, which is the
  account running the command):

  ```text
  icacls D:\db /inheritance:r /grant:r "<the account the service runs as>:(OI)(CI)F" "SYSTEM:(OI)(CI)F" "Administrators:(OI)(CI)F"
  ```

  Better still, keep the root key out of the directory: `Keys::vault`
  (Credential Manager), `Keys::env`, or `Keys::secret`. No event is
  reported on Windows.

## Errors

Every fallible call returns `nex_db::Result<T>` with `nex_db::Error`, which is
non-exhaustive. Absence is `Option`, never an error. Each variant has a stable
code and a message that says what to do. No error, `Debug` output, or log line
ever contains a token, password, hash, or key.

| Variant | Code | Since | When | What to do |
|---|---|---|---|---|
| `AlreadyExists { what }` | NEX-1001 | 0.1 | a unique value is taken (`identifier`, `path`, `collection`) | choose another; for a sign-up, answer as if it succeeded |
| `Conflict` | NEX-1002 | 0.1 | retries ran out under contention | retry later |
| `Busy { what }` | NEX-1003 | 0.1 | a bounded resource is full: hashing slots, the session table; from 0.3 the commit queue; from 0.9.14 a realm's listing budget | back off |
| `Invalid { field, reason }` | NEX-1004 | 0.1 | a value breaks its rule | fix the input |
| `KeyUnavailable` | NEX-1005 | 0.1 | a key cannot be read, or is not the database's; from 0.9.15 also a replica received a commit under keys of a re-key it has not had, and from 0.9.59 a shipment under a shipment key it does not hold | give the database the key it was made with, or put the key file back from where it is kept (a backup brings a key back only when it holds one); re-key the replica with its primary's current key; a replica that missed a whole re-key of its primary (two re-keys with no shipment received in between) is seeded again |
| `Locked` | NEX-1006 | 0.1 | another owner holds the directory: a process with the database open, or (since 0.9.36) a backup into the backup directory | stop it, wait for the backup, or use another directory |
| `Corrupt { what, at }` | NEX-1007 | 0.1 | stored data failed a check while the database, a replica, or a backup being restored or previewed was opened (from 0.9.56; before, also on an open database); the database was not opened and nothing in it was changed, but a `restore` that fails part way leaves its target directory half filled: remove it before you try again. A backup's copy of a store that ends in a damaged or cut-short record is refused, naming the store, before anything is written into the target, and is left as it was (from 0.9.56) | the database stays closed: copy the whole directory first, then follow `docs/RECOVERY.md` on the copy |
| `Storage { what, source }` | NEX-1008 | 0.1 | the operating system refused, or a write could not be made durable | check the disk; restart |
| `SnapshotTooOld` | NEX-1009 | 0.3 | a `db.read` outlived its age limit, or was ended early to keep snapshot memory under its cap | read again |
| `Restricted { what }` | NEX-1010 | 0.4 | a reference rule refuses a delete | remove the references first |
| `Sealed` | NEX-1011 | 0.9.13 | the database is sealed: auth calls are refused (content calls go on) | an operator unseals it (`db.unseal()`) |
| `FeedBehind { oldest }` | NEX-1012 | 0.4 | a change feed was asked for changes older than it keeps | drop what was built from the feed; start again from `db.position()` |
| `ReadOnlyReplica` | NEX-1013 | 0.8 | a write was asked of a read replica | send it to the primary |
| `ReplicaBehind { oldest }` | NEX-1014 | 0.8 | the primary no longer holds the commits a replica needs | seed the replica again from a new backup |
| `NewerFormat { what, format }` | NEX-1015 | 0.9.29 | the catalog was written by a newer nex-db, in a format this version does not know (from 0.9.59 also an auth operation in the log, `format` its number, or the session checkpoint); the data is not damaged | open the database with that version or a later one |
| `SyncFailed` | NEX-1017 | 0.9.40 | a write or sync to disk failed while the database was open; writes stopped, and `core/SYNC_FAILED` keeps every later open out, since a failed sync can pass the next time without the data | copy the whole directory first, then follow `docs/RECOVERY.md`; removing `core/SYNC_FAILED` and `core/SYNC_FAILED.next` opens it again |
| `StoreDamaged { store, reason }` | NEX-1018 | 0.9.41 | a store failed a check when it was opened: a run or its manifest is missing or damaged (from 0.9.42 every such check; in 0.9.41 only when another run file may hold the same data). A power cut can leave this after lsm-db 1.12 to 1.13.0 wiped runs an older manifest named; nothing was removed | copy the whole directory first, then follow `docs/RECOVERY.md` on the copy: move out the damaged runs and rebuild that store's manifest, or restore a backup |
| `Unreadable { what, at }` | NEX-1019 | 0.9.56 | stored data failed a check on an open database: a record, a data key slot, or a backup directory it read (before 0.9.56, `Corrupt`) | the database keeps running: answer that call as failed, and other calls go on (`health()` says whether writes do); do not restore a backup or copy files over the database because of this; `docs/RECOVERY.md` has the steps for each case |
| `RestoreRefused { account, position }` | NEX-1020 | 0.9.56 | a restored database, at its first open (or the unseal of one opened sealed), cannot apply a change made to `account` after the restore point: its data key slot in the backup's copy is damaged or missing, and the change may have been a ban, a new password, or a role taken away. `position` is the last commit holding such a change, of any account. Nothing was applied and the backup is not changed; opening again gives the same answer; a database opened sealed is sealed again. An account erased after the point causes it only when the backup's log does not hold the erasure but its key file copy already has the slot cleared: a later backup into the directory stopped after copying the key file and before adding the log. A later backup into it that finishes ends that | restore again into a new directory, to `RestorePoint::Position(position)` or later (`RestorePoint::Latest` is never refused), or from another backup with that slot whole (`docs/RECOVERY.md`) |
| `Unauthenticated { what }` | NEX-1021 | 0.9.57 | the directory holds no authenticated state this version can check: written by 0.9.56 or earlier, or its state record or an account store's digest is gone | if the directory is known to be intact, run `nex_db::reauthenticate` once; otherwise restore a backup |
| `WrittenByOlderVersion { what }` | NEX-1022 | 0.9.57 | files changed in a way only a write without the key explains: by an earlier version after going back, or by someone else (a row of an account store, a store behind its last checkpoint, the catalog checkpoint) | as for `Unauthenticated`: `reauthenticate` only a directory known to be intact |
| `BackupBeforeAuthentication` | NEX-1023 | 0.9.57 | a backup with no record to check it by (made before 0.9.57, or the record removed), or a directory `restore_unauthenticated` restored, until `reauthenticate` | back up into an empty directory; restore such a backup only from a copy you trust, with `restore_unauthenticated` |
| `AlreadyAuthenticated` | NEX-1024 | 0.9.57 | `reauthenticate` on a directory that opens without it; it was opened and closed, as by an open, and nothing was accepted | open it |
| `RekeyUnfinished { replica }` | NEX-1026 | 0.9.57 | the key ring holds the previous keys of a re-key this version does not take over: one 0.9.56 or earlier began and did not finish (`replica: false`), or a read replica's that has not learned where its primary switched, opened as a primary (`replica: true`); given before any store is opened: no data was changed; like any open, it first finished what a stop left in the log (a torn tail cut, unsynced bytes written again, its synced mark), removed temporary files and a stale lock file, and can have completed a key check a stop left unfinished | with the version that began the re-key, open the database under the new key and call `encrypt_content` once (`compact` without the `content` feature), then open with this one; a replica's: open it as a replica, or run `reauthenticate` on it to make it a primary (`docs/RECOVERY.md`) |
| `BackupExtendedByOlderVersion { position }` | NEX-1025 | 0.9.57 | a backup's files go past what its record covers: an earlier version added to it after going back, or it was changed without the key | back up into an empty directory; a restore reaches `position` at most |
| `LogDamaged { at }` | NEX-1016 | 0.9.40 | the commit log stops at a damaged record with whole records after it: a power cut during a group of commits (nothing acknowledged lost) or damage to the files (saved commits after it) | follow `docs/RECOVERY.md`: preview the cut on a copy, compare positions, then cut or restore a backup |

`error.code()` returns the code. `Display` gives the message; `source()` gives
the operating-system error for `Storage`.

## Limits

| Limit | Value |
|---|---|
| one commit | 16 MiB |
| identifier | 320 bytes |
| password | 1,024 bytes |
| sessions per database (0.1) | 1,000,000 |
| session payload (0.3) | 256 bytes |
| session lifetime | 400 days |
| type and field names | 64 bytes |
| site | 253 bytes |
| path | 2,048 bytes |
| fields per entity | 256 |
| one text value | 1 MiB |
| collection name | 64 bytes |
| listing page | 1,000 entries |

Of these, sessions per database is set in the builder (`max_sessions`). The
others are fixed: most bound what a record's encoding holds, and the rest
stay fixed through 1.0. A builder setting for one of them would be additive
after 1.0 (`dev/PLAN.md` D-207).

## What the API never offers

- A query language, or any string-built query.
- A scan, list, or export of credentials, session tokens or digests, or
  identifiers.
- Raw key-value access to any engine's data.
- Moving a collection to another engine.
- Opening one directory from two processes.

## Examples in the repository

| Example | Shows |
|---|---|
| `site` | sign up across two engines, sign in, validate, resolve, reopen after a crash |

Run it with `cargo run --example site`.
