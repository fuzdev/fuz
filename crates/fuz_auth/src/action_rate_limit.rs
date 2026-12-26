//! Per-method rate-limit class declared on an action spec entry.
//!
//! Surfaces declare a `rate_limit: Option<RateLimitClass>` field on
//! every entry; the dispatcher consults it before the handler runs,
//! gating per-method scraping pressure. Borne by the crate's one
//! canonical entry type, [`crate::auth_action_entry::AuthActionEntry`],
//! which every action-spec surface here declares its rows with.
//!
//! A method with side effects, or one callable without an account, declares
//! a class; the rate census (`fuz_testing`'s `assert_rate_limit_census`)
//! holds the spine's specs to it. Of this crate's reads that need an account,
//! the ones that would let a caller enumerate accounts or walk a whole table
//! declare one (the admin finds, `actor_lookup`, `actor_search`), and the
//! others are `None` (`account_token_find`).
//!
//! The `fuz_actions` auth adapter copies an entry's class onto the
//! `ActionSpec::rate_limit` it builds, and `fuz_actions::perform_action`
//! gates it there (through `check_action_rate_limit`) with the deployment's
//! one set of limiters — a single cap per class across the whole action
//! surface (matching TS `default_action_account_rate_limit`).
//!
//! [`RateLimitClass::Mutation`] is the write budget: content writes a person
//! makes in bursts (a drag-reorder, a map-pin move) charge a third per-account
//! limiter of their own, sized for that rate, so they neither starve nor are
//! starved by the account class's administrative budget.
//!
//! Mirrors TS `RateLimitKey = literals(['ip', 'account', 'both', 'mutation'])`
//! in `fuz_app/src/lib/rate_limiter.ts`. `None` on an entry skips
//! the gate entirely (no limiter consulted).

/// Per-method rate-limit class. See module docs.
///
/// - [`Self::Ip`]: check the IP limiter only.
/// - [`Self::Account`]: check the account limiter only.
/// - [`Self::Both`]: check both; either rejection blocks.
/// - [`Self::Mutation`]: check the mutation limiter only — per account, a
///   budget of its own (`DEFAULT_ACTION_MUTATION_RATE_LIMIT`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RateLimitClass {
    Ip,
    Account,
    Both,
    Mutation,
}

impl RateLimitClass {
    /// Wire-format name matching `fuz_app`'s `RateLimitKey` enum
    /// (`'ip' | 'account' | 'both' | 'mutation'`).
    #[inline]
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Ip => "ip",
            Self::Account => "account",
            Self::Both => "both",
            Self::Mutation => "mutation",
        }
    }

    /// Whether the class keys a bucket on the caller's account — every class
    /// but [`Self::Ip`]. Such a class needs a guaranteed account, which the
    /// action registry checks at compile.
    #[inline]
    #[must_use]
    pub const fn keys_account(self) -> bool {
        !matches!(self, Self::Ip)
    }
}

#[cfg(test)]
mod tests {
    use super::RateLimitClass;

    #[test]
    fn names_match_the_twin_wire_strings() {
        assert_eq!(RateLimitClass::Ip.name(), "ip");
        assert_eq!(RateLimitClass::Account.name(), "account");
        assert_eq!(RateLimitClass::Both.name(), "both");
        assert_eq!(RateLimitClass::Mutation.name(), "mutation");
    }

    #[test]
    fn every_class_but_ip_keys_the_account() {
        assert!(!RateLimitClass::Ip.keys_account());
        for class in [
            RateLimitClass::Account,
            RateLimitClass::Both,
            RateLimitClass::Mutation,
        ] {
            assert!(class.keys_account(), "{class:?}");
        }
    }
}
