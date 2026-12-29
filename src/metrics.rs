//! An observer that reports into metrics-lib (feature `metrics`).
//!
//! Every metric is registered when the [`Recorder`] is made, so recording a
//! commit, an error, a security event, or a failed compaction is a few
//! atomic adds with no lookup.

use std::sync::Arc;

use metrics_lib::{Counter, LabelSet, Registry, Timer};

use crate::{
    error::Error,
    observe::{CommitInfo, Observer, SecurityEvent, StorageEvent},
};

/// Commits that landed.
const COMMITS: &str = "nex_db_commits_total";
/// Closure runs beyond the first, from conflicts.
const RETRIES: &str = "nex_db_commit_retries_total";
/// Time a commit took, from its first attempt until durable and visible.
const COMMIT_TIME: &str = "nex_db_commit_seconds";
/// Errors returned, by code.
const ERRORS: &str = "nex_db_errors_total";
/// Security events, by kind.
const SECURITY: &str = "nex_db_security_events_total";
/// Background compactions that failed (0.9.50).
const COMPACTION_FAILURES: &str = "nex_db_compaction_failures_total";

/// Every error code, in the order of [`Error::code`]'s numbers.
const CODES: [&str; 26] = [
    "NEX-1001", "NEX-1002", "NEX-1003", "NEX-1004", "NEX-1005", "NEX-1006", "NEX-1007", "NEX-1008",
    "NEX-1009", "NEX-1010", "NEX-1011", "NEX-1012", "NEX-1013", "NEX-1014", "NEX-1015", "NEX-1016",
    "NEX-1017", "NEX-1018", "NEX-1019", "NEX-1020", "NEX-1021", "NEX-1022", "NEX-1023", "NEX-1024",
    "NEX-1025", "NEX-1026",
];

/// Security event kinds, as labels.
const KINDS: [&str; 18] = [
    "sign_in_failed",
    "locked_out",
    "sign_in_blocked",
    "revoked_session_presented",
    "canary_requested",
    "decoy_presented",
    "sealed",
    "unsealed",
    "listing_budget_exhausted",
    "rekeyed",
    "device_proof_failed",
    "external_linked",
    "external_unlinked",
    "rotated_token_reused",
    "recovery_code_failed",
    "identifier_mismatch",
    "reauthenticated",
    "restore_removed_second_factor",
];

/// Reports a database's commits, errors, and security events into a
/// metrics-lib [`Registry`], for [`Builder::observer`](crate::Builder::observer):
///
/// | Metric | Kind | Labels |
/// |---|---|---|
/// | `nex_db_commits_total` | counter | |
/// | `nex_db_commit_retries_total` | counter | |
/// | `nex_db_commit_seconds` | timer | |
/// | `nex_db_errors_total` | counter | `code` (`NEX-1001` and up) |
/// | `nex_db_security_events_total` | counter | `kind` |
/// | `nex_db_compaction_failures_total` (0.9.50) | counter | |
///
/// Labels carry codes and kinds only, never an account or identifier.
///
/// ```no_run
/// # fn main() -> nex_db::Result<()> {
/// use std::sync::Arc;
/// let registry = Arc::new(metrics_lib::Registry::new());
/// let db = nex_db::Database::builder("data/site")
///     .observer(nex_db::metrics::Recorder::new(&registry))
///     .open()?;
/// # let _ = db;
/// # Ok(())
/// # }
/// ```
#[derive(Debug)]
pub struct Recorder {
    commits: Arc<Counter>,
    retries: Arc<Counter>,
    commit_time: Arc<Timer>,
    errors: Vec<Arc<Counter>>,
    security: Vec<Arc<Counter>>,
    compaction_failures: Arc<Counter>,
}

impl Recorder {
    /// A recorder reporting into `registry`.
    #[must_use]
    pub fn new(registry: &Registry) -> Recorder {
        let labelled = |name: &'static str, key: &'static str, value: &'static str| {
            registry.counter_with(name, &LabelSet::from([(key, value)]))
        };
        Recorder {
            commits: registry.counter(COMMITS),
            retries: registry.counter(RETRIES),
            commit_time: registry.timer(COMMIT_TIME),
            errors: CODES.iter().map(|c| labelled(ERRORS, "code", c)).collect(),
            security: KINDS
                .iter()
                .map(|k| labelled(SECURITY, "kind", k))
                .collect(),
            compaction_failures: registry.counter(COMPACTION_FAILURES),
        }
    }
}

impl Observer for Recorder {
    fn on_commit(&self, commit: &CommitInfo) {
        self.commits.inc();
        self.retries
            .add(u64::from(commit.attempts().saturating_sub(1)));
        self.commit_time.record(commit.took());
    }

    fn on_error(&self, error: &Error) {
        let number: usize = error
            .code()
            .strip_prefix("NEX-")
            .and_then(|n| n.parse().ok())
            .unwrap_or(0);
        if let Some(counter) = number.checked_sub(1001).and_then(|i| self.errors.get(i)) {
            counter.inc();
        }
    }

    fn on_security_event(&self, event: &SecurityEvent) {
        let kind = match event {
            SecurityEvent::SignInFailed { .. } => 0,
            SecurityEvent::LockedOut { .. } => 1,
            SecurityEvent::SignInBlocked => 2,
            SecurityEvent::RevokedSessionPresented => 3,
            SecurityEvent::CanaryRequested => 4,
            SecurityEvent::DecoyPresented => 5,
            SecurityEvent::Sealed => 6,
            SecurityEvent::Unsealed => 7,
            SecurityEvent::ListingBudgetExhausted => 8,
            SecurityEvent::Rekeyed => 9,
            SecurityEvent::DeviceProofFailed => 10,
            SecurityEvent::ExternalLinked { .. } => 11,
            SecurityEvent::ExternalUnlinked { .. } => 12,
            SecurityEvent::RotatedTokenReused { .. } => 13,
            SecurityEvent::RecoveryCodeFailed { .. } => 14,
            SecurityEvent::IdentifierMismatch => 15,
            SecurityEvent::Reauthenticated => 16,
            SecurityEvent::RestoreRemovedSecondFactor { .. } => 17,
        };
        if let Some(counter) = self.security.get(kind) {
            counter.inc();
        }
    }

    fn on_storage_event(&self, event: &StorageEvent) {
        match event {
            StorageEvent::CompactionFailed { .. } => self.compaction_failures.inc(),
            StorageEvent::OpenToOthers { .. }
            | StorageEvent::DataKeySlotDamaged { .. }
            | StorageEvent::UnreadableRecord { .. }
            | StorageEvent::LeftoverKept { .. } => {}
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{feed::Position, ids::AccountId};

    #[test]
    fn test_recorder_counts_commits_errors_and_events() {
        let registry = Registry::new();
        let recorder = Recorder::new(&registry);
        recorder.on_commit(&CommitInfo {
            position: Position(1),
            attempts: 3,
            took: std::time::Duration::from_millis(2),
        });
        recorder.on_error(&Error::Conflict);
        recorder.on_security_event(&SecurityEvent::LockedOut {
            account: AccountId::from_bytes([1; 16]),
        });
        assert_eq!(registry.counter(COMMITS).get(), 1);
        assert_eq!(registry.counter(RETRIES).get(), 2);
        let conflict = LabelSet::from([("code", "NEX-1002")]);
        assert_eq!(registry.counter_with(ERRORS, &conflict).get(), 1);
        let locked = LabelSet::from([("kind", "locked_out")]);
        assert_eq!(registry.counter_with(SECURITY, &locked).get(), 1);
        assert_eq!(registry.timer(COMMIT_TIME).count(), 1);
        recorder.on_storage_event(&StorageEvent::CompactionFailed {
            store: std::path::PathBuf::from("content/store"),
            failures: 1,
            error: Error::storage("compacting", std::io::Error::other("full")),
        });
        assert_eq!(registry.counter(COMPACTION_FAILURES).get(), 1);
    }

    #[test]
    fn test_recorder_counts_every_error_code_and_event_kind() {
        let registry = Registry::new();
        let recorder = Recorder::new(&registry);
        for err in [
            Error::Sealed,
            Error::ReadOnlyReplica,
            Error::ReplicaBehind { oldest: 2 },
            Error::NewerFormat {
                what: "the catalog checkpoint",
                format: 4,
            },
            Error::LogDamaged { at: 7 },
            Error::SyncFailed,
            Error::StoreDamaged {
                store: std::path::PathBuf::from("auth/accounts"),
                reason: "a block failed its check",
            },
            Error::corrupt("an account record", 0),
            Error::RestoreRefused {
                account: crate::AccountId::from_bytes([1; 16]),
                position: crate::Position::from_u64(1),
            },
        ] {
            recorder.on_error(&err);
            let code = LabelSet::from([("code", err.code())]);
            assert_eq!(
                registry.counter_with(ERRORS, &code).get(),
                1,
                "{}",
                err.code()
            );
        }
        for (event, kind) in [
            (SecurityEvent::Sealed, "sealed"),
            (SecurityEvent::Unsealed, "unsealed"),
            (
                SecurityEvent::ListingBudgetExhausted,
                "listing_budget_exhausted",
            ),
            (SecurityEvent::Rekeyed, "rekeyed"),
            (SecurityEvent::DeviceProofFailed, "device_proof_failed"),
            (
                SecurityEvent::ExternalLinked {
                    account: crate::AccountId::from_bytes([1; 16]),
                },
                "external_linked",
            ),
            (
                SecurityEvent::ExternalUnlinked {
                    account: crate::AccountId::from_bytes([1; 16]),
                },
                "external_unlinked",
            ),
            (
                SecurityEvent::RotatedTokenReused {
                    account: crate::AccountId::from_bytes([1; 16]),
                },
                "rotated_token_reused",
            ),
            (
                SecurityEvent::RecoveryCodeFailed {
                    account: crate::AccountId::from_bytes([1; 16]),
                },
                "recovery_code_failed",
            ),
            (SecurityEvent::IdentifierMismatch, "identifier_mismatch"),
            (SecurityEvent::Reauthenticated, "reauthenticated"),
            (
                SecurityEvent::RestoreRemovedSecondFactor {
                    account: crate::AccountId::from_bytes([1; 16]),
                },
                "restore_removed_second_factor",
            ),
        ] {
            recorder.on_security_event(&event);
            let kind = LabelSet::from([("kind", kind)]);
            assert_eq!(registry.counter_with(SECURITY, &kind).get(), 1);
        }
    }
}
