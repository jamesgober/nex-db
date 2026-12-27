//! # nex_db
//!
//! An embedded database. Engines run side by side on one core: one commit
//! log, one catalog, and one sequence of commits shared by every engine, so a
//! commit that touches several engines is atomic. Every operation is typed;
//! there is no query string to build or inject.
//!
//! The engines in this version are an auth engine (accounts, password
//! hashing, sessions), whose credentials and session tokens are stored only
//! as hashes and digests, and a content engine (entities and the routes they
//! are served at).
//!
//! ## Tier 1
//!
//! ```no_run
//! # #[cfg(all(feature = "auth", feature = "content"))]
//! # fn main() -> nex_db::Result<()> {
//! use nex_db::{Entity, SessionSpec, SignIn, Validation};
//!
//! let db = nex_db::open("data/site")?;
//!
//! // Put a page and get it back.
//! let id = db.content().put(Entity::new("page").field("title", "Hello").path("/hello"))?;
//! let page = db.content().get(id)?;
//!
//! // Sign a user up and in.
//! let account = db.auth().sign_up("ann@example.com", "correct horse battery staple")?;
//! let signed_in = db.auth().sign_in("ann@example.com", "correct horse battery staple", SessionSpec::web())?;
//!
//! // On each request: check the session cookie, then find the page at the path.
//! if let SignIn::Success { token, .. } = signed_in {
//!     assert!(matches!(db.auth().validate(&token)?, Validation::Valid(s) if s.account() == account));
//! }
//! if let Some(route) = db.content().resolve(nex_db::DEFAULT_SITE, "/hello")? {
//!     assert_eq!(route.entity(), id);
//! }
//! # let _ = page;
//! # Ok(())
//! # }
//! # #[cfg(not(all(feature = "auth", feature = "content")))]
//! # fn main() {}
//! ```
//!
//! ## One commit across engines
//!
//! ```no_run
//! # #[cfg(all(feature = "auth", feature = "content"))]
//! # fn main() -> nex_db::Result<()> {
//! use nex_db::Entity;
//!
//! let db = nex_db::open("data/site")?;
//!
//! // An account (auth) and its profile page (content): both or neither.
//! let password = db.auth().hash_password("correct horse battery staple")?;
//! db.commit(|tx| {
//!     let account = tx.auth().create_account("ann@example.com", &password)?;
//!     tx.content().put(
//!         Entity::new("profile")
//!             .field("account", account)
//!             .site("example.com")
//!             .path("/u/ann"),
//!     )?;
//!     Ok(())
//! })?;
//! # Ok(())
//! # }
//! # #[cfg(not(all(feature = "auth", feature = "content")))]
//! # fn main() {}
//! ```
//!
//! ## Guarantees
//!
//! - A commit that returned `Ok` survives a crash of the process at any
//!   point; a commit that did not return never appears in part.
//! - Every state change is applied from the bytes written to the log, by the
//!   same code after a commit and during recovery.
//! - A failed log write or sync stops all further commits; it is never
//!   retried.
//! - A missing key or a damaged log keeps the database closed.
//! - A revoked session never validates again.
//!
//! ## Features
//!
//! | Feature | Default | Enables |
//! |---|---|---|
//! | `auth` | yes | the auth engine |
//! | `content` | yes | the content engine |
//! | `split-auth` | no | the auth engine in a process of its own (`AuthMode::separate_process`) |
//! | `audit-export` | no | signed audit exports (`Auth::audit_export`) |
//! | `device` | no | device-bound sessions (`Auth::bind_device`, `SessionSpec::device`); needs Rust 1.87 |
//!
//! ## Status
//!
//! Version 0.8, before 1.0: the file formats and the API may still change,
//! each change recorded in the changelog with how to migrate. The API
//! through 1.0 is in `docs/API.md`.

#![doc(html_root_url = "https://docs.rs/nex-db")]
#![cfg_attr(docsrs, feature(doc_cfg))]
#![forbid(unsafe_code)]
#![deny(missing_docs)]
#![cfg_attr(
    not(test),
    deny(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::panic,
        clippy::todo,
        clippy::unimplemented,
        clippy::unreachable,
        clippy::dbg_macro,
        clippy::print_stdout,
        clippy::print_stderr
    )
)]

/// A point where the crash tests stop the process, as a kill would: the
/// `nex.crash` failpoint of the `outage` crate. Built only with
/// `RUSTFLAGS="--cfg outage"`; a release build has nothing here.
macro_rules! crash_point {
    () => {
        #[cfg(outage)]
        {
            if outage::failpoint::hit("nex.crash").is_err() {
                panic!("crash point `nex.crash`");
            }
        }
    };
}

/// A crash point with a name: tests stop a call there, as a crash would
/// ([`stop::at`]).
macro_rules! stop_point {
    ($name:expr) => {
        crash_point!();
        #[cfg(test)]
        crate::stop::at($name);
    };
}

/// A named point where tests make a call fail as a full disk would
/// ([`stop::fail`]): an [`Error::Storage`](crate::Error::Storage) returned
/// from there. Nothing in other builds.
macro_rules! fail_point {
    ($name:expr) => {
        #[cfg(test)]
        if crate::stop::fails($name) {
            return Err(crate::Error::storage("a write a test made fail", $name));
        }
    };
}

/// Tests only: stop the next call on this thread that reaches a named
/// crash point ([`stop_point!`]), by a panic, as a crash would stop it;
/// or make it fail at a named failure point ([`fail_point!`]).
#[cfg(test)]
pub(crate) mod stop {
    use std::cell::Cell;

    thread_local! {
        static AT: Cell<Option<&'static str>> = const { Cell::new(None) };
        static FAIL: Cell<Option<&'static str>> = const { Cell::new(None) };
    }

    /// Fail at `name` the next time this thread reaches it.
    #[cfg_attr(not(all(feature = "auth", feature = "content")), allow(dead_code))]
    pub(crate) fn fail(name: &'static str) {
        FAIL.with(|at| at.set(Some(name)));
    }

    /// Reached failure point `name`: true when asked to fail there.
    pub(crate) fn fails(name: &'static str) -> bool {
        if FAIL.with(Cell::get) == Some(name) {
            FAIL.with(|at| at.set(None));
            return true;
        }
        false
    }

    /// Stop at `name` the next time this thread reaches it.
    #[cfg_attr(not(all(feature = "auth", feature = "content")), allow(dead_code))]
    pub(crate) fn set(name: &'static str) {
        AT.with(|at| at.set(Some(name)));
    }

    /// Reached `name`: stop there if asked.
    #[allow(clippy::panic)]
    pub(crate) fn at(name: &'static str) {
        if AT.with(|at| at.get()) == Some(name) {
            AT.with(|at| at.set(None));
            panic!("stopped at `{name}`");
        }
    }
}

/// Tests only: record the time from here to the end of the block as a
/// span named `$name` (see `trace`). A release build has nothing here.
macro_rules! span {
    ($name:expr) => {
        #[cfg(test)]
        let _span = crate::trace::Open::new($name);
    };
}

#[cfg(test)]
// Read only by the measurements (`--cfg nex_measure`).
#[cfg_attr(not(nex_measure), allow(dead_code))]
mod trace;

#[cfg(feature = "auth")]
mod auth;
mod backup;
mod backup_record;
#[cfg(any(feature = "auth", feature = "content"))]
mod budget;
#[cfg(any(feature = "auth", feature = "content"))]
mod commit_keys;
#[cfg(feature = "content")]
mod content;
mod core;
mod db;
mod engine;
mod error;
mod feed;
#[cfg(any(fuzzing, test))]
#[doc(hidden)]
pub mod fuzz;
mod ids;
#[cfg(feature = "auth")]
#[cfg(feature = "metrics")]
#[cfg_attr(docsrs, doc(cfg(feature = "metrics")))]
pub mod metrics;
mod observe;
mod replica;
#[cfg(feature = "auth")]
mod table;
#[cfg(all(test, feature = "auth", feature = "content"))]
mod tamper_tests;
mod wheel;

#[cfg(feature = "device")]
#[cfg_attr(docsrs, doc(cfg(feature = "device")))]
pub use crate::auth::device::{DeviceAlgorithm, DeviceChallenge, DeviceId, DeviceInfo, DeviceKey};
#[cfg(feature = "audit-export")]
#[cfg_attr(docsrs, doc(cfg(feature = "audit-export")))]
pub use crate::auth::export::{AuditEvent, AuditExport};
#[cfg(feature = "passkey")]
#[cfg_attr(docsrs, doc(cfg(feature = "passkey")))]
pub use crate::auth::passkey::{
    PasskeyAssertion, PasskeyChallenge, PasskeyId, PasskeyInfo, PasskeyRegistration, RelyingParty,
};
#[cfg(feature = "split-auth")]
#[cfg_attr(docsrs, doc(cfg(feature = "split-auth")))]
pub use crate::auth::split::serve_auth_process;
#[cfg(feature = "totp")]
#[cfg_attr(docsrs, doc(cfg(feature = "totp")))]
pub use crate::auth::totp::TotpEnrollment;
#[cfg(feature = "auth")]
#[cfg_attr(docsrs, doc(cfg(feature = "auth")))]
pub use crate::auth::{
    Auth, AuthRead, AuthTx,
    keys::{ApiKey, ApiKeyCheck, ApiKeyId, ApiKeyInfo},
    mode::AuthMode,
    realm::RealmPolicy,
    recovery::RecoveryCodes,
    rekey::KeyStatus,
    roles::{Account, Role, RoleId},
    token::Token,
    types::{
        HashedPassword, PasswordCheck, PasswordMark, Purpose, RevokeReason, Session, SessionId,
        SessionInfo, SessionSpec, SignIn, Standing, Validation,
    },
};
#[cfg(feature = "content")]
#[cfg_attr(docsrs, doc(cfg(feature = "content")))]
pub use crate::content::{
    CompactDue, Content, ContentRead, ContentTx, Stream,
    assets::{Asset, AssetInfo},
    entity::{
        Action, DEFAULT_SITE, Entity, Entry, Patch, RevisionInfo, RouteEntry, RouteKind, Status,
        Value, Visibility,
    },
    lists::{Cursor, Listing, Page},
    locale::{Locale, SpaceSpec},
    releases::{MAX_ITEMS as MAX_RELEASE_ITEMS, Release, ReleaseItem, ReleaseState, Released},
    search::{Hit, Hits, Search},
    types::{FieldType, Revisions, Rule, Type},
};
#[cfg(feature = "split-auth")]
#[doc(hidden)]
pub use crate::core::keys::root_keys_loaded;
pub use crate::{
    backup::{BackupInfo, HoldSteps, RestorePoint, restore, restore_unauthenticated},
    core::keys::Keys,
    core::log::{LogCut, preview_log_cut},
    db::{
        AcceptedStore, Builder, CollectionInfo, CollectionKind, CommitOptions, Committed, Database,
        Feature, Read, Reauthenticated, Transaction, open, reauthenticate,
    },
    error::{Error, Result},
    feed::{Change, Feed, Position},
    ids::{AccountId, EntityId, ReleaseId},
    observe::{CommitInfo, Health, Memory, Observer, ReleaseEvent, SecurityEvent, StorageEvent},
    replica::{Replica, open_replica},
};

// Every Rust example in docs/API.md runs as a doctest.
#[cfg(all(doctest, feature = "auth", feature = "content"))]
#[doc = include_str!("../docs/API.md")]
struct ApiDoc;

// The README's examples compile as doctests.
#[cfg(all(doctest, feature = "auth", feature = "content"))]
#[doc = include_str!("../README.md")]
struct ReadmeDoc;

/// Crate version string, populated by Cargo at build time.
pub const VERSION: &str = env!("CARGO_PKG_VERSION");

#[cfg(test)]
mod tests {
    use super::VERSION;

    #[test]
    fn test_version_has_three_numeric_parts() {
        let parts: Vec<&str> = VERSION.split('.').collect();
        assert_eq!(parts.len(), 3);
        assert!(parts.iter().all(|p| p.parse::<u64>().is_ok()));
    }

    #[test]
    fn test_version_matches_cargo_manifest() {
        assert_eq!(VERSION, env!("CARGO_PKG_VERSION"));
    }
}
