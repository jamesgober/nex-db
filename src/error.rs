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
    /// A key the database needs cannot be read: the root key given is not
    /// the one the database was made with, a key file is missing or
    /// damaged, or the data is under a key generation a re-key retired. At
    /// open the database stays closed; on an open database only what needs
    /// that key fails. Give the database the key it was made with, or put
    /// the key file back from where it is kept. A backup brings a key back
    /// only when it holds one ([`BackupInfo::holds_key`]).
    ///
    /// [`BackupInfo::holds_key`]: crate::BackupInfo::holds_key
    KeyUnavailable,
    /// Another owner holds the directory: another process has the database
    /// open (stop it, or open a different directory), or another backup
    /// into the backup directory, or a restore from it, is running (wait
    /// for it to finish). A backup refused this way changed nothing.
    Locked,
    /// A write or sync to disk failed while the database was open (0.9.40),
    /// and the database was marked: no open takes it until the mark is
    /// removed. A sync that failed once can pass the next time without the
    /// data it was to make durable, so what the database reported as saved
    /// may not be on disk. Copy the whole directory first, then follow
    /// `docs/RECOVERY.md`; removing `core/SYNC_FAILED` (and
    /// `core/SYNC_FAILED.next`, which a crash can leave alone) opens it
    /// again.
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
    /// Stored data failed a check while the database, or a backup being
    /// restored, was opened. Nothing was opened or changed, and the
    /// database stays closed. Copy the whole directory before anything
    /// else, then follow `docs/RECOVERY.md` on the copy. The same failure
    /// on an open database is [`Error::Unreadable`].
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
    /// (`Database::unseal`); content calls go on.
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
    /// does not know (0.9.29): its catalog, or from 0.9.59 an auth operation
    /// in the log (`format` is the operation's number) or the session
    /// checkpoint. The data is not damaged: open it with that version or a
    /// later one. The database stays closed.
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
    /// Stored data failed a check on an open database: a record, a key
    /// slot, or a backup directory it read (0.9.56; before, this was
    /// [`Error::Corrupt`]). The database keeps running: only the calls that
    /// need that data fail, and the application answers them as failed
    /// while everything else goes on. [`Database::health`] says whether
    /// writes go on. Do not restore a backup or copy files over the
    /// database because of this; `docs/RECOVERY.md` has the steps for each
    /// case.
    ///
    /// [`Database::health`]: crate::Database::health
    Unreadable {
        /// What failed the check.
        what: &'static str,
        /// The log sequence number or byte offset where it was found, when
        /// known.
        at: u64,
    },
    /// A restored database was opened (or unsealed), and a change made to
    /// `account` after the restore point cannot be applied again: its data
    /// key slot in the backup's copy of the key file is damaged or missing
    /// (0.9.56). The change may have been a block, a new password, or a
    /// lost role, so the database stays closed rather than give the account
    /// back as it was at the restore point. The replay wrote nothing, and
    /// the backup is not changed: opening again gives the same answer.
    /// Restore again, into a new directory, from another backup or to
    /// `position` or a later point (see `docs/RECOVERY.md`). An account
    /// erased after the restore point, in the commits the backup holds,
    /// never causes this.
    RestoreRefused {
        /// The first account whose change cannot be applied. It may be an
        /// account erased in the database backed up, when a later backup
        /// into the directory stopped after copying the key file and before
        /// adding the erasure to its log: restore to `position` or later.
        account: crate::AccountId,
        /// The last commit holding a change that cannot be applied, of
        /// this account or another: a restore to it
        /// ([`RestorePoint::Position`](crate::RestorePoint::Position)) or
        /// later applies none of them again.
        position: crate::Position,
    },
    /// The database's files carry no authenticated state this version can
    /// check (0.9.57): no state record, or a damaged one. A database made
    /// before 0.9.57 has none; so has one whose record was removed. Run
    /// [`reauthenticate`](crate::reauthenticate) once, only when the
    /// directory is known to be intact, or restore from a backup.
    Unauthenticated {
        /// What has no authenticated state.
        what: &'static str,
    },
    /// Files changed since the database's last authenticated point (0.9.57)
    /// in a way only a write without the key explains: by a version before
    /// 0.9.57, after going back to it, or by someone else. Run
    /// [`reauthenticate`](crate::reauthenticate) only when the directory is
    /// known to be intact (it accepts the files as they are); otherwise
    /// restore from a backup.
    WrittenByOlderVersion {
        /// What changed.
        what: &'static str,
    },
    /// A backup without a record (0.9.57): started by a version before
    /// 0.9.57, or its record removed by someone without the key; the two
    /// look the same. It carries nothing a restore can authenticate. A
    /// backup pass refuses to add to
    /// it: start a new backup in an empty directory. A restore takes it only
    /// through [`restore_unauthenticated`](crate::restore_unauthenticated),
    /// and only a copy you trust.
    BackupBeforeAuthentication,
    /// [`reauthenticate`](crate::reauthenticate) found a database that
    /// opens without it (0.9.57). It was opened and closed, as by an open,
    /// and nothing was accepted.
    AlreadyAuthenticated,
    /// A backup's files go past what its record vouches for (0.9.57): a
    /// version before 0.9.57 added to it after going back, or someone
    /// changed it without the key. A file changed in a backup whose last
    /// pass stopped before it rewrote any file gives this error too: the
    /// files cannot tell the two apart. A backup pass refuses to add to it:
    /// start a new backup in an empty directory. A restore to a point after
    /// `position` is refused; one to `position` or earlier, and
    /// [`RestorePoint::Latest`](crate::RestorePoint::Latest), restore up to
    /// `position` at most, as the position a restore returns shows. For
    /// the commits after it, restore with
    /// [`restore_unauthenticated`](crate::restore_unauthenticated) from a
    /// copy you trust.
    BackupExtendedByOlderVersion {
        /// The last commit the record vouches for.
        position: crate::Position,
    },
    /// A re-key that has not finished, which this open does not take over
    /// (0.9.57). Given before any store is opened: no data was changed.
    /// Like any open, it first finished what a stop left in the log (a torn
    /// tail cut, unsynced bytes written again, its synced mark) and removed
    /// temporary files and a stale lock file, and it can have completed a
    /// key check a stop left unfinished.
    ///
    /// With `replica` false, the key ring holds the previous keys of a
    /// re-key a version before 0.9.57 began (or one after going back to
    /// it), which has not finished: with that version, open the database
    /// under the new key and call `encrypt_content` once (`compact` without
    /// the `content` feature), so that `key_status().finishing()` is false,
    /// then run [`reauthenticate`](crate::reauthenticate) on it with this
    /// one, as after any write by an earlier version.
    ///
    /// With `replica` true, the directory is a read replica's whose re-key
    /// has not finished: open it as a replica, which finishes it once its
    /// primary's commits under the new key arrive. To make it a primary
    /// before that (a failover), run [`reauthenticate`](crate::reauthenticate)
    /// on it, only when its files are known to be intact.
    RekeyUnfinished {
        /// The directory is a read replica's.
        replica: bool,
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
            Error::Unreadable { .. } => "NEX-1019",
            Error::RestoreRefused { .. } => "NEX-1020",
            Error::Unauthenticated { .. } => "NEX-1021",
            Error::WrittenByOlderVersion { .. } => "NEX-1022",
            Error::BackupBeforeAuthentication => "NEX-1023",
            Error::AlreadyAuthenticated => "NEX-1024",
            Error::BackupExtendedByOlderVersion { .. } => "NEX-1025",
            Error::RekeyUnfinished { .. } => "NEX-1026",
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
        Error::Unreadable { what, at }
    }

    /// Whether stored data failed a check, at open or later.
    #[cfg_attr(not(feature = "auth"), allow(dead_code))]
    pub(crate) const fn is_corrupt(&self) -> bool {
        matches!(self, Error::Corrupt { .. } | Error::Unreadable { .. })
    }

    /// This error as returned by an open, a restore, or a preview: stored
    /// data that failed a check keeps what was being opened closed, so it
    /// is [`Error::Corrupt`] there.
    pub(crate) fn at_open(self) -> Self {
        match self {
            Error::Unreadable { what, at } => Error::Corrupt { what, at },
            other => other,
        }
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
                "{code}: a key the database needs cannot be read (a root key other than the one \
                 it was made with, a missing or damaged key file, or data under a key generation \
                 a re-key retired). Give the database the key it was made with, or put the key \
                 file back from where it is kept; a backup brings a key back only when it holds \
                 one"
            ),
            Error::Locked => write!(
                f,
                "{code}: another owner holds the directory (another process with the database \
                 open, or a backup into it or a restore from it running); stop it, wait for it, \
                 or use another directory"
            ),
            Error::SyncFailed => write!(
                f,
                "{code}: a write or sync to disk failed while the database was open, so data it \
                 reported as saved may not be on disk; the database stays closed. Copy the whole \
                 database directory before anything else, then follow the recovery steps; remove \
                 core/SYNC_FAILED and core/SYNC_FAILED.next to open it again"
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
                "{code}: {what} failed a check at {at} while it was opened; nothing was opened, \
                 nothing it holds was changed, and the database stays closed. Copy the whole \
                 directory before anything else, then follow docs/RECOVERY.md on the copy"
            ),
            Error::Unreadable { what, at } => write!(
                f,
                "{code}: {what} failed a check at {at}. The database keeps running: answer this \
                 call as failed, and other calls go on (health() says whether writes do). Do not \
                 restore a backup or copy files over the database because of this; see \
                 docs/RECOVERY.md"
            ),
            Error::RestoreRefused { account, position } => write!(
                f,
                "{code}: a change made to account {account} after the restore point cannot be \
                 applied again, as its data key slot in the backup is damaged or missing (or \
                 cleared by an erasure the backup's log does not hold yet, after a later backup \
                 into it stopped part way); the database stays closed and nothing was applied. \
                 Restore again into a new directory, to position {} or later (the latest point \
                 is never refused), or from another backup; see docs/RECOVERY.md",
                position.get()
            ),
            Error::Unauthenticated { what } => write!(
                f,
                "{code}: {what} has no authenticated state: the database was made before 0.9.57, \
                 or its state record was removed or damaged. If the directory is known to be \
                 intact, run nex_db::reauthenticate once; otherwise restore from a backup"
            ),
            Error::WrittenByOlderVersion { what } => write!(
                f,
                "{code}: {what} changed since the last authenticated point: written by a version \
                 before 0.9.57, or changed by someone without the key. If the directory is known \
                 to be intact, run nex_db::reauthenticate once; otherwise restore from a backup"
            ),
            Error::BackupBeforeAuthentication => write!(
                f,
                "{code}: the backup holds no record a restore can authenticate: written by a \
                 version before 0.9.57, or its record removed by someone without the key. Start \
                 new backups in an empty directory; restore this one only from a copy you trust, \
                 with nex_db::restore_unauthenticated"
            ),
            Error::AlreadyAuthenticated => write!(
                f,
                "{code}: the database opens as it is; reauthenticate opened and closed it, as \
                 an open does, and accepted nothing"
            ),
            Error::BackupExtendedByOlderVersion { position } => write!(
                f,
                "{code}: the backup holds more than its record vouches for (position {}): \
                 written by a version before 0.9.57, or changed by someone without the key. Start \
                 new backups in an empty directory",
                position.get()
            ),
            Error::RekeyUnfinished { replica: false } => write!(
                f,
                "{code}: the key ring holds the previous keys of a re-key a version before 0.9.57 \
                 began, which has not finished. With that version, open the database under the \
                 new key and call encrypt_content() once (compact() without the content \
                 feature), then run nex_db::reauthenticate on it with this one \
                 (docs/RECOVERY.md). No data was changed; \
                 like any open, this one first finished what a stop left in the log (a torn tail \
                 cut, unsynced bytes written again, its synced mark), removed temporary files and \
                 a stale lock file, and can have completed a key check a stop left unfinished"
            ),
            Error::RekeyUnfinished { replica: true } => write!(
                f,
                "{code}: the directory is a replica's whose re-key has not finished. Open it as a \
                 replica; to make it a primary before then, run nex_db::reauthenticate on it, \
                 only if its files are known to be intact. No data was changed; like any open, \
                 this one first finished what a stop left in the log (a torn tail cut, unsynced \
                 bytes written again, its synced mark), removed temporary files and a stale lock \
                 file, and can have completed a key check a stop left unfinished"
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
                "{code}: the primary no longer holds the commits this replica needs (it can ship \
                 after position {oldest}); seed the replica again from a new backup"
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
            Error::Corrupt { what: "x", at: 0 },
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
            Error::Unreadable { what: "x", at: 0 },
            Error::RestoreRefused {
                account: crate::AccountId::from_bytes([1; 16]),
                position: crate::Position::from_u64(1),
            },
            Error::Unauthenticated { what: "x" },
            Error::WrittenByOlderVersion { what: "x" },
            Error::BackupBeforeAuthentication,
            Error::AlreadyAuthenticated,
            Error::BackupExtendedByOlderVersion {
                position: crate::Position::from_u64(1),
            },
            Error::RekeyUnfinished { replica: false },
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
        // A running database reads it as `Unreadable`; an open as `Corrupt`.
        assert!(matches!(err, Error::Unreadable { at: 7, .. }));
        assert!(matches!(err.at_open(), Error::Corrupt { at: 7, .. }));
    }
}
