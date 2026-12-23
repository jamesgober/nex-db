//! A realm's policy: lock-out, session limits, and how accounts start.

use std::time::Duration;

use crate::{
    core::codec::{Reader, Writer},
    error::{Error, Result},
};

/// Format of an encoded policy (a realm's catalog definition). Format 2
/// (0.9.14) adds the listing budget; a policy with the default budget is
/// still written as format 1, which every version reads.
const FORMAT: u8 = 1;
const FORMAT_BUDGET: u8 = 2;

/// The default listing budget: items per minute.
pub(crate) const DEFAULT_LISTING_BUDGET: u32 = 10_000;

const MAX_SESSION_MS: u64 = 400 * 24 * 60 * 60 * 1000;

fn ms(d: Duration) -> u64 {
    u64::try_from(d.as_millis()).unwrap_or(u64::MAX)
}

/// A realm's policy, for [`Database::define_realm`](crate::Database::define_realm)
/// and [`Database::set_realm_policy`](crate::Database::set_realm_policy).
///
/// ```
/// use std::time::Duration;
/// use nex_db::RealmPolicy;
/// let staff = RealmPolicy::new()
///     .lockout(5, Duration::from_secs(600), Duration::from_secs(3600))
///     .max_session(Duration::from_secs(8 * 3600))
///     .max_idle(Duration::from_secs(1800))
///     .pending_verification()
///     .listing_budget(2_000);
/// # let _ = staff;
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[must_use]
pub struct RealmPolicy {
    pub(crate) lockout_failures: u32,
    pub(crate) lockout_window_ms: u64,
    pub(crate) lockout_ms: u64,
    pub(crate) max_session_ms: u64,
    /// 0 for none.
    pub(crate) max_idle_ms: u64,
    pub(crate) pending_verification: bool,
    /// Items the admin listings may return per minute; 0 for no limit.
    pub(crate) listing_budget: u32,
}

impl Default for RealmPolicy {
    fn default() -> Self {
        RealmPolicy::new()
    }
}

impl RealmPolicy {
    /// The default policy: ten failed sign-ins within fifteen minutes lock
    /// an account out for fifteen minutes; sessions last at most 400 days
    /// with no idle limit; new accounts start [`Active`](crate::Standing::Active);
    /// the admin listings return at most 10,000 items a minute.
    pub const fn new() -> RealmPolicy {
        RealmPolicy {
            lockout_failures: 10,
            lockout_window_ms: 15 * 60 * 1000,
            lockout_ms: 15 * 60 * 1000,
            max_session_ms: MAX_SESSION_MS,
            max_idle_ms: 0,
            pending_verification: false,
            listing_budget: DEFAULT_LISTING_BUDGET,
        }
    }

    /// `failures` failed sign-ins within `window` lock an account out for
    /// `duration` (`failures` at least 1, both times at least a second).
    pub fn lockout(mut self, failures: u32, window: Duration, duration: Duration) -> RealmPolicy {
        self.lockout_failures = failures.max(1);
        self.lockout_window_ms = ms(window).max(1000);
        self.lockout_ms = ms(duration).max(1000);
        self
    }

    /// The longest a session lasts (at most 400 days): a longer one asked
    /// for is cut to it.
    pub fn max_session(mut self, limit: Duration) -> RealmPolicy {
        self.max_session_ms = ms(limit).clamp(1000, MAX_SESSION_MS);
        self
    }

    /// The longest a session may go unused: a session asked for with no
    /// idle limit, or a longer one, gets this one.
    pub fn max_idle(mut self, limit: Duration) -> RealmPolicy {
        self.max_idle_ms = ms(limit).max(1000);
        self
    }

    /// The admin listings of one account ([`Auth::sessions`](crate::Auth::sessions),
    /// [`Auth::api_keys`](crate::Auth::api_keys), `Auth::passkeys`, and
    /// `Auth::devices`) return at most `items` items a minute between them
    /// (at least 1), and at most `items` accounts may be listed a minute. A
    /// call past either is refused with [`Error::Busy`](crate::Error::Busy)
    /// and raises
    /// [`SecurityEvent::ListingBudgetExhausted`](crate::SecurityEvent::ListingBudgetExhausted);
    /// a call that starts within the budget returns all its items. One
    /// account that lists its own items often uses up only its own budget.
    /// The budget slows an application that is made to list every
    /// account's sessions and keys. The default is 10,000.
    pub fn listing_budget(mut self, items: u32) -> RealmPolicy {
        self.listing_budget = items.max(1);
        self
    }

    /// No limit on the admin listings.
    pub fn unlimited_listings(mut self) -> RealmPolicy {
        self.listing_budget = 0;
        self
    }

    /// New accounts start [`PendingVerification`](crate::Standing::PendingVerification).
    pub fn pending_verification(mut self) -> RealmPolicy {
        self.pending_verification = true;
        self
    }

    /// The session lifetime and idle limit a session asked for with `ttl_ms`
    /// and `idle_ms` (0 for none) gets in this realm.
    pub(crate) fn limit(&self, ttl_ms: u64, idle_ms: u64) -> (u64, u64) {
        let idle = match (idle_ms, self.max_idle_ms) {
            (0, max) => max,
            (asked, 0) => asked,
            (asked, max) => asked.min(max),
        };
        (ttl_ms.min(self.max_session_ms), idle)
    }

    pub(crate) fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(42);
        let mut w = Writer::new(&mut out);
        let budget = self.listing_budget != DEFAULT_LISTING_BUDGET;
        w.u8(if budget { FORMAT_BUDGET } else { FORMAT });
        w.u32(self.lockout_failures);
        w.u64(self.lockout_window_ms);
        w.u64(self.lockout_ms);
        w.u64(self.max_session_ms);
        w.u64(self.max_idle_ms);
        w.u8(u8::from(self.pending_verification));
        if budget {
            w.u32(self.listing_budget);
        }
        out
    }

    /// The policy a realm definition holds; the default for an empty one.
    pub(crate) fn decode(bytes: &[u8]) -> Result<RealmPolicy> {
        if bytes.is_empty() {
            return Ok(RealmPolicy::new());
        }
        let bad = || Error::invalid("realm definition", "not a realm policy");
        let mut r = Reader::new(bytes, "a realm policy", 0);
        let format = r.u8().map_err(|_| bad())?;
        if format != FORMAT && format != FORMAT_BUDGET {
            return Err(bad());
        }
        let mut policy = RealmPolicy {
            lockout_failures: r.u32().map_err(|_| bad())?,
            lockout_window_ms: r.u64().map_err(|_| bad())?,
            lockout_ms: r.u64().map_err(|_| bad())?,
            max_session_ms: r.u64().map_err(|_| bad())?,
            max_idle_ms: r.u64().map_err(|_| bad())?,
            pending_verification: match r.u8().map_err(|_| bad())? {
                0 => false,
                1 => true,
                _ => return Err(bad()),
            },
            listing_budget: DEFAULT_LISTING_BUDGET,
        };
        if format == FORMAT_BUDGET {
            policy.listing_budget = r.u32().map_err(|_| bad())?;
        }
        r.finish().map_err(|_| bad())?;
        if policy.lockout_failures == 0 || policy.max_session_ms > MAX_SESSION_MS {
            return Err(bad());
        }
        Ok(policy)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_policy_round_trips_and_limits_sessions() {
        let policy = RealmPolicy::new()
            .lockout(3, Duration::from_secs(60), Duration::from_secs(120))
            .max_session(Duration::from_secs(3600))
            .max_idle(Duration::from_secs(600))
            .pending_verification();
        assert_eq!(RealmPolicy::decode(&policy.encode()).unwrap(), policy);
        assert_eq!(RealmPolicy::decode(&[]).unwrap(), RealmPolicy::new());
        // The default budget keeps format 1, which 0.9.13 and earlier read.
        assert_eq!(policy.encode()[0], FORMAT);
        assert_eq!(policy.encode().len(), 38);
        for budgeted in [policy.listing_budget(5), policy.unlimited_listings()] {
            let bytes = budgeted.encode();
            assert_eq!(bytes[0], FORMAT_BUDGET);
            assert_eq!(RealmPolicy::decode(&bytes).unwrap(), budgeted);
        }
        assert_eq!(RealmPolicy::new().listing_budget(0).listing_budget, 1);
        assert!(RealmPolicy::decode(&[9]).is_err());
        assert_eq!(policy.limit(10_000_000, 0), (3_600_000, 600_000));
        assert_eq!(policy.limit(1000, 60_000), (1000, 60_000));
        assert_eq!(RealmPolicy::new().limit(5, 0), (5, 0));
    }
}
