//! The error type.
//!
//! One error type for the whole crate. Every variant carries a stable code
//! (`NEX-1001` and up) and a message that says what to do. Absence is never an
//! error: lookups return `Option`. No variant ever holds a secret: no token,
//! password, hash, digest, or key reaches an error or its message.

use std::{error::Error as StdError, fmt};

/// A specialised [`Result`](std::result::Result) whose error is [`Error`].
pub type Result<T, E = Error> = std::result::Result<T, E>;

/// Everything that can go wrong in nex-db.
///
/// The type is `#[non_exhaustive]`: later versions add variants without a
/// major version bump, so a `match` needs a wildcard arm.
///
/// ```
/// let err = nex_db::Error::AlreadyExists { what: "path" };
/// assert_eq!(err.code(), "NEX-1001");
/// assert!(err.to_string().contains("choose another"));
/// ```
#[non_exhaustive]
#[derive(Debug)]
pub enum Error {
    /// A unique value is taken: an identifier (`what = "identifier"`) or a
    /// route path (`what = "path"`). Choose another; for a sign-up, answer as
    /// if it succeeded so the response does not reveal which accounts exist.
    AlreadyExists {
        /// Which unique value is taken.
        what: &'static str,
    },
    /// The commit lost to concurrent commits on every retry. Retry later.
    Conflict,
    /// A bounded resource is full (for example the password-hashing slots).
    /// Back off and retry.
    Busy {
        /// The resource that is full.
        what: &'static str,
    },
    /// A value fails its rule. Fix the input.
    Invalid {
        /// The input that was refused.
        field: &'static str,
        /// Why it was refused.
        reason: &'static str,
    },
    /// A key the database needs cannot be read. The database stays closed.
    /// Restore the key file, or restore the database from a backup.
    KeyUnavailable,
    /// Another owner holds the directory: another process has the database
    /// open (stop it, or open a different directory), or another backup
    /// into the backup directory is running (wait for it to finish).
    Locked,
    /// A write or sync to disk failed while the database was open (0.9.40),
    /// and the database was marked: no open takes it until the mark is
    /// removed. A sync that failed once can pass the next time without the
    /// data it was to make durable, so what the database reported as saved
    /// may not be on disk. Copy the whole directory first, then follow
    /// `docs/RECOVERY.md`; removing `core/SYNC_FAILED` opens it again.
    SyncFailed,
    /// The commit log stops at a damaged record and whole records follow
    /// it (0.9.40). A power cut while a group of commits was being written
    /// can leave this, with nothing the database acknowledged past the
    /// damage; damage on disk can leave the same, with commits past it. The
    /// database stays closed. Follow the recovery steps in
    /// `docs/RECOVERY.md`: [`preview_log_cut`](crate::preview_log_cut) shows
    /// what cutting the log there would drop, on a copy.
    LogDamaged {
        /// Byte offset of the damaged record in the log.
        at: u64,
    },
    /// Stored data failed a check. The database stays closed. Restore it from
    /// a backup.
    Corrupt {
        /// What failed the check.
        what: &'static str,
        /// The log sequence number or byte offset where it was found, when
        /// known.
        at: u64,
    },
    /// The operating system refused an operation, or a write could not be
    /// made durable. After a failed write the database refuses further
    /// commits; reads continue. Check the disk, then restart the process:
    /// recovery decides what is durable.
    Storage {
        /// What the database was doing.
        what: &'static str,
        /// The underlying error.
        source: Box<dyn StdError + Send + Sync + 'static>,
    },
    /// A [`Database::read`](crate::Database::read) ran longer than the
    /// snapshot age limit (60 seconds). Read again.
    SnapshotTooOld,
    /// A reference rule (`Rule::Restrict`, the
    /// rule of a field none is declared for) refuses deleting an entity
    /// other entities refer to. Remove the references first (see
    /// `Content::referenced_by`).
    Restricted {
        /// What is referred to.
        what: &'static str,
    },
    /// The database is sealed (0.9.13): its auth keys are out of memory and
    /// every auth call is refused. An operator unseals it
    /// ([`Database::unseal`](crate::Database::unseal)); content calls go on.
    Sealed,
    /// A change feed was asked for changes older than it keeps (or than the
    /// last open). Drop what was built from the feed and start again from
    /// [`Database::position`](crate::Database::position).
    FeedBehind {
        /// The oldest position the feed can resume after.
        oldest: u64,
    },
    /// A write was asked of a read replica (0.8). A replica serves reads
    /// only and changes only by following its primary's log: send the write
    /// to the primary.
    ReadOnlyReplica,
    /// A primary was asked to ship commits to a replica that it no longer
    /// holds (0.8): a checkpoint has dropped them from its log. Seed the
    /// replica again from a new backup of the primary.
    ReplicaBehind {
        /// The oldest position the primary can ship after.
        oldest: u64,
    },
    /// The database was written by a newer nex-db, in a format this version
    /// does not know (0.9.29). The data is not damaged: open it with that
    /// version or a later one. The database stays closed.
    NewerFormat {
        /// What is in the newer format.
        what: &'static str,
        /// The format number found.
        format: u16,
    },
    /// A store failed a check when it was opened: a run or its manifest is
    /// missing or damaged (0.9.41; from 0.9.42 every such check, before
    /// only the case where another run file may hold the same data). A
    /// power cut can leave this after lsm-db 1.12 to 1.13.0 wiped runs an
    /// older manifest still named, and so can damage on disk. Nothing was
    /// removed and the database stays closed. Copy the whole database
    /// directory first, then follow `docs/RECOVERY.md` on the copy.
    StoreDamaged {
        /// The store's directory.
        store: std::path::PathBuf,
        /// lsm-db's account of what failed, and the steps when it names
        /// them.
        reason: &'static str,
    },
}

impl Error {
    /// The stable code of this error, for logs and support.
    ///
    /// ```
    /// assert_eq!(nex_db::Error::Conflict.code(), "NEX-1002");
    /// ```
    #[must_use]
    pub const fn code(&self) -> &'static str {
        match self {
            Error::AlreadyExists { .. } => "NEX-1001",
            Error::Conflict => "NEX-1002",
            Error::Busy { .. } => "NEX-1003",
            Error::Invalid { .. } => "NEX-1004",
            Error::KeyUnavailable => "NEX-1005",
            Error::Locked => "NEX-1006",
            Error::Corrupt { .. } => "NEX-1007",
            Error::Storage { .. } => "NEX-1008",
            Error::SnapshotTooOld => "NEX-1009",
            Error::Restricted { .. } => "NEX-1010",
            Error::Sealed => "NEX-1011",
            Error::FeedBehind { .. } => "NEX-1012",
            Error::ReadOnlyReplica => "NEX-1013",
            Error::ReplicaBehind { .. } => "NEX-1014",
            Error::NewerFormat { .. } => "NEX-1015",
            Error::LogDamaged { .. } => "NEX-1016",
            Error::SyncFailed => "NEX-1017",
            Error::StoreDamaged { .. } => "NEX-1018",
        }
    }

    pub(crate) fn storage(
        what: &'static str,
        source: impl Into<Box<dyn StdError + Send + Sync + 'static>>,
    ) -> Self {
        Error::Storage {
            what,
            source: source.into(),
        }
    }

    pub(crate) const fn invalid(field: &'static str, reason: &'static str) -> Self {
        Error::Invalid { field, reason }
    }

    pub(crate) const fn corrupt(what: &'static str, at: u64) -> Self {
        Error::Corrupt { what, at }
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let code = self.code();
        match self {
            Error::AlreadyExists { what } => {
                write!(f, "{code}: the {what} is taken; choose another")
            }
            Error::Conflict => write!(
                f,
                "{code}: the commit conflicted with concurrent commits on every retry; retry later"
            ),
            Error::Busy { what } => write!(f, "{code}: {what} is full; back off and retry"),
            Error::Invalid { field, reason } => {
                write!(f, "{code}: invalid {field}: {reason}")
            }
            Error::KeyUnavailable => write!(
                f,
                "{code}: a database key cannot be read; the database stays closed. Restore the \
                 key file or restore the database from a backup"
            ),
            Error::Locked => write!(
                f,
                "{code}: another owner holds the directory (another process with the database \
                 open, or a backup into it running); stop it, wait for it, or use another directory"
            ),
            Error::SyncFailed => write!(
                f,
                "{code}: a write or sync to disk failed while the database was open, so data it \
                 reported as saved may not be on disk; the database stays closed. Copy the whole \
                 database directory before anything else, then follow the recovery steps; remove \
                 core/SYNC_FAILED to open it again"
            ),
            Error::LogDamaged { at } => write!(
                f,
                "{code}: the commit log stops at a damaged record at byte {at}, with whole \
                 records after it; the database stays closed. A power cut during a group of \
                 commits can leave this, and so can damage on disk: follow the recovery \
                 steps (preview_log_cut on a copy) before cutting the log or restoring a backup"
            ),
            Error::StoreDamaged { store, reason } => write!(
                f,
                "{code}: the store at {} failed a check when it was opened (a run or its \
                 manifest is missing or damaged); nothing was removed and the database stays \
                 closed. Copy the whole database directory before anything else, then follow the \
                 recovery steps on the copy. lsm-db reports: {reason}",
                store.display()
            ),
            Error::Corrupt { what, at } => write!(
                f,
                "{code}: {what} failed a check at {at}; the database stays closed. Restore it \
                 from a backup"
            ),
            Error::Storage { what, source } => write!(
                f,
                "{code}: storage failed while {what}: {source}. Check the disk, then restart the \
                 process"
            ),
            Error::SnapshotTooOld => write!(
                f,
                "{code}: the read ran past the snapshot age limit; read again"
            ),
            Error::Restricted { what } => write!(
                f,
                "{code}: other entities refer to the {what} and a reference rule keeps it; \
                 remove the references first"
            ),
            Error::FeedBehind { oldest } => write!(
                f,
                "{code}: the change feed no longer holds changes before position {oldest}; drop \
                 what was built from it and start again from the current position"
            ),
            Error::Sealed => write!(
                f,
                "{code}: the database is sealed and refuses auth calls; an operator must unseal it"
            ),
            Error::ReadOnlyReplica => write!(
                f,
                "{code}: a read replica takes no writes; send the write to the primary"
            ),
            Error::ReplicaBehind { oldest } => write!(
                f,
                "{code}: the primary no longer holds the commits this replica needs (it can                  ship after position {oldest}); seed the replica again from a new backup"
            ),
            Error::NewerFormat { what, format } => write!(
                f,
                "{code}: {what} was made by a newer nex-db (format {format}); it is not \
                 damaged. The database stays closed: open it with that version or a later one"
            ),
        }
    }
}

impl StdError for Error {
    fn source(&self) -> Option<&(dyn StdError + 'static)> {
        match self {
            Error::Storage { source, .. } => Some(source.as_ref()),
            _ => None,
        }
    }
}

impl From<wal_db::WalError> for Error {
    fn from(err: wal_db::WalError) -> Self {
        match err {
            // The strict open's refusal when whole records follow the
            // damage (wal-db's reason text, part of its 1.x behaviour).
            wal_db::WalError::Corruption {
                offset,
                reason: "intact data follows a damaged record",
            } => Error::LogDamaged { at: offset },
            wal_db::WalError::Corruption { offset, .. } => Error::corrupt("the commit log", offset),
            other => Error::storage("writing the commit log", other),
        }
    }
}

#[cfg(any(feature = "auth", feature = "content"))]
impl From<lsm_db::Error> for Error {
    fn from(err: lsm_db::Error) -> Self {
        Error::storage("using an engine store", err)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_code_every_variant_is_unique() {
        let all = [
            Error::AlreadyExists { what: "path" },
            Error::Conflict,
            Error::Busy { what: "x" },
            Error::invalid("f", "r"),
            Error::KeyUnavailable,
            Error::Locked,
            Error::corrupt("x", 0),
            Error::storage("x", "y"),
            Error::SnapshotTooOld,
            Error::Restricted { what: "entity" },
            Error::Sealed,
            Error::FeedBehind { oldest: 0 },
            Error::ReadOnlyReplica,
            Error::ReplicaBehind { oldest: 0 },
            Error::NewerFormat {
                what: "x",
                format: 1,
            },
            Error::LogDamaged { at: 0 },
            Error::SyncFailed,
            Error::StoreDamaged {
                store: "s".into(),
                reason: "r",
            },
        ];
        let mut codes: Vec<&str> = all.iter().map(Error::code).collect();
        codes.sort_unstable();
        codes.dedup();
        assert_eq!(codes.len(), all.len());
    }

    #[test]
    fn test_display_storage_includes_source_and_code() {
        let err = Error::storage("syncing", "disk gone");
        let text = err.to_string();
        assert!(text.starts_with("NEX-1008"));
        assert!(text.contains("disk gone"));
        assert!(err.source().is_some());
    }

    #[test]
    fn test_from_wal_corruption_maps_to_corrupt() {
        let err: Error = wal_db::WalError::Corruption {
            offset: 7,
            reason: "x",
        }
        .into();
        assert!(matches!(err, Error::Corrupt { at: 7, .. }));
    }
}
