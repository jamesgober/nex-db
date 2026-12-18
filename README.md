<h1 align="center">
    <b>nex-db</b>
    <br>
    <sub><sup>EMBEDDED DATABASE</sup></sub>
</h1>

<div align="center">
    <a href="https://github.com/jamesgober/nex-db/actions"><img alt="CI" src="https://github.com/jamesgober/nex-db/actions/workflows/ci.yml/badge.svg"></a>
</div>

<br>

**nex-db** is an embedded database for Rust. Engines run side by side on one core: one commit log, one catalog, and one sequence of commits shared by every engine, so a commit that touches several engines is atomic. Every operation is typed; there is no query string to build or inject.

The engines in this version are an auth engine (accounts, password hashing, sessions), which stores tokens and identifiers only as keyed digests and passwords only as Argon2id hashes, and a content engine (entities and the routes they are served at).

MSRV is 1.85 (Rust 2024 edition). `#![forbid(unsafe_code)]`.

## Example

```rust,no_run
use nex_db::{Entity, SessionSpec, SignIn, Validation};

fn main() -> nex_db::Result<()> {
    let db = nex_db::open("data/site")?;

    // Put a page and get it back.
    let id = db.content().put(Entity::new("page").field("title", "Hello").path("/hello"))?;
    let page = db.content().get(id)?;

    // Sign a user up and in.
    let account = db.auth().sign_up("ann@example.com", "correct horse battery staple")?;
    let signed_in = db.auth().sign_in("ann@example.com", "correct horse battery staple", SessionSpec::web())?;

    // On each request: check the session cookie, then find the page at the path.
    if let SignIn::Success { token, .. } = signed_in {
        assert!(matches!(db.auth().validate(&token)?, Validation::Valid(s) if s.account() == account));
    }
    if let Some(route) = db.content().resolve(nex_db::DEFAULT_SITE, "/hello")? {
        assert_eq!(route.entity(), id);
    }
    let _ = page;
    Ok(())
}
```

A commit can change several engines at once: an account and its profile page are both stored or neither.

```rust,no_run
fn sign_up(db: &nex_db::Database) -> nex_db::Result<()> {
    let password = db.auth().hash_password("correct horse battery staple")?;
    db.commit(|tx| {
        let account = tx.auth().create_account("ann@example.com", &password)?;
        tx.content().put(nex_db::Entity::new("profile").field("account", account).path("/u/ann"))?;
        Ok(())
    })
}
```

`examples/site.rs` runs the same flow, reopens the database, and can stop without closing it to show that everything comes back:

```text
cargo run --example site
cargo run --example site -- --crash
cargo run --example site
```

## Guarantees

- A commit that returned `Ok` survives a crash of the process at any point; a commit that did not return never appears in part. `tests/kill.rs` kills a writing process at random points and checks every reopen.
- Every state change is applied from the bytes written to the log, by the same code after a commit and during recovery.
- A failed log write or sync stops all further commits; it is never retried.
- A missing key file or a damaged log keeps the database closed. Only an unfinished last record, which never returned `Ok`, is cut.
- A revoked session never validates again.

## Status

Version 0.9, before 1.0: file formats and the API may still change, each change recorded in [`CHANGELOG.md`](./CHANGELOG.md) with how to migrate. The API through 1.0 is in [`docs/API.md`](./docs/API.md). The plan is in [`dev/PLAN.md`](./dev/PLAN.md) and the schedule in [`dev/ROADMAP.md`](./dev/ROADMAP.md).

After `Database::enable_commit_keys()` (0.9.29), versions 0.9.28 and older report the database as corrupt ("NEX-1007: the catalog checkpoint failed a check"). It is not corrupt, and should not be restored from a backup: it needs 0.9.29 or later. A database where `enable_commit_keys()` has not run still opens in older versions.

After `Database::enable(Feature::Releases)` (0.9.30), version 0.9.29 reports the database as made by a newer nex-db ("NEX-1015: the catalog checkpoint was made by a newer nex-db (format 4)"), and 0.9.28 and older report it as corrupt ("NEX-1007: the catalog checkpoint failed a check"). It is not corrupt, and should not be restored from a backup: it needs 0.9.30 or later. A database where no feature was enabled still opens in older versions.

After `Database::enable(Feature::SealedAudit)` (0.9.31), versions 0.9.29 and 0.9.30 report the database as made by a newer nex-db ("NEX-1015: ... made by a newer nex-db (format 4)"), and 0.9.28 and older report it as corrupt ("NEX-1007: the catalog checkpoint failed a check"). It is not corrupt, and should not be restored from a backup: it needs 0.9.31 or later.

One gap after an upgrade to 0.9.27, or a return to it after running an older version: `routes(id)` finds a route through rows written with it, and rebuilds them at open from the paths entities hold now and the paths their revisions were published at. A redirect an older version added with `add_redirect`, or the 301 it left at a path served only between two moves with no publish between, is in neither, so `routes(id)` does not list it; the redirect itself still works. The route rows hold a digest of the path, not the path, so it cannot be read back from them.

## Documentation

- [`docs/API.md`](./docs/API.md): the public API through 1.0, with the version each item arrives in.
- [`docs/LOG_FORMAT.md`](./docs/LOG_FORMAT.md): the bytes of a commit log record.
- [`docs/FILE_FORMATS.md`](./docs/FILE_FORMATS.md): the database directory and its files.
- [`docs/RECOVERY.md`](./docs/RECOVERY.md): what to do when a database does not open.

## License

Licensed under either of

- Apache License, Version 2.0: [LICENSE-APACHE](./LICENSE-APACHE)
- MIT License: [LICENSE-MIT](./LICENSE-MIT)

at your option.

<div align="center">
  <h2></h2>
  <sup>COPYRIGHT <small>&copy;</small> 2026 <strong>James Gober.</strong></sup>
</div>
