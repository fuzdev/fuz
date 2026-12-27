//! Per-action rate-limit gate, and the limiters it charges
//! ([`ActionRateLimits`]).
//!
//! Consults the IP, account and mutation limiters per the [`RateLimitClass`] a spec
//! declares on [`crate::ActionSpec::rate_limit`], plus the method's own budget
//! when the server declared one ([`ActionRateLimits::with_method`]), surfacing
//! `rate_limited` on rejection. Mirrors the rate-limit step of TS
//! `perform_action.ts` with the same atomic-per-request semantics: a request
//! rejected on one axis doesn't burn budget on another.
//!
//! [`fn@crate::perform_action`] is the one caller on the dispatch path — every
//! spec, the auth-family specs [`crate::auth_adapter`] builds included, is
//! gated there, after authorization and ahead of params validation. One
//! shared set of limiters per deployment caps the whole action surface
//! (matches TS `default_action_account_rate_limit`).

use std::sync::Arc;

use fuz_auth::{
    RateLimitClass, RateLimiter, RateLimiterMode, RateLimiterOptions, try_reserve_optional,
};
use fuz_http::{JsonrpcError, rate_limited};
use serde_json::json;

use crate::ActionRegistry;

/// The per-account, per-IP and per-account mutation action limiters, built
/// once, and the per-method budgets the server declares beside them.
///
/// A server shares them across the dispatcher on both transports
/// ([`crate::ActionDispatch`]), which charges every
/// spec declaring `ActionSpec::rate_limit` through [`check_action_rate_limit`]
/// — consumer specs and the spine's auth spec set alike. One budget per caller
/// and class across all of them — the twin of `fuz_app`'s `create_app_server`
/// threading one `action_account_rate_limiter` / `action_ip_rate_limiter` /
/// `action_mutation_rate_limiter` set into every transport.
///
/// Built only through a [`RateLimiterMode`], so every axis is present or every
/// one is absent: a registered spec's rate class can never name an axis left
/// `None` while the rest of the process enforces, and a disabled set
/// announces itself through the mode's banner.
#[derive(Clone, Debug)]
pub struct ActionRateLimits {
    mode: RateLimiterMode,
    account: Option<Arc<RateLimiter>>,
    ip: Option<Arc<RateLimiter>>,
    mutation: Option<Arc<RateLimiter>>,
    /// The declared per-method budgets in declaration order, each with its
    /// limiter (`None` when disabled for testing). Behind an `Arc` so the
    /// per-transport clone stays cheap.
    methods: Arc<Vec<MethodBudget>>,
}

/// One [`ActionRateLimits::with_method`] declaration.
#[derive(Clone, Debug)]
struct MethodBudget {
    method: &'static str,
    limiter: Option<Arc<RateLimiter>>,
}

impl ActionRateLimits {
    /// Every limiter at the spine defaults
    /// ([`fuz_auth::DEFAULT_ACTION_ACCOUNT_RATE_LIMIT`],
    /// [`fuz_auth::DEFAULT_ACTION_IP_RATE_LIMIT`],
    /// [`fuz_auth::DEFAULT_ACTION_MUTATION_RATE_LIMIT`]), the bounds
    /// `fuz_app`'s defaults carry.
    #[must_use]
    pub fn defaults(mode: RateLimiterMode) -> Self {
        Self::new(
            mode,
            fuz_auth::DEFAULT_ACTION_ACCOUNT_RATE_LIMIT,
            fuz_auth::DEFAULT_ACTION_IP_RATE_LIMIT,
            fuz_auth::DEFAULT_ACTION_MUTATION_RATE_LIMIT,
        )
    }

    /// Every limiter at the given bounds — for a server that tunes them, or a
    /// test binary that caps them so a suite reaches the throttle quickly.
    #[must_use]
    pub fn new(
        mode: RateLimiterMode,
        account: RateLimiterOptions,
        ip: RateLimiterOptions,
        mutation: RateLimiterOptions,
    ) -> Self {
        Self {
            mode,
            account: mode.limiter(account),
            ip: mode.limiter(ip),
            mutation: mode.limiter(mutation),
            methods: Arc::default(),
        }
    }

    /// Add a budget of `method`'s own, charged in addition to its spec's
    /// class budget, never instead of it — a tight cap on one method that
    /// shares a generous class bucket with others (a public write beside the
    /// public reads).
    ///
    /// The budget keys what the spec's class keys: the client IP's bucket for
    /// [`RateLimitClass::Ip`], the account id for [`RateLimitClass::Account`]
    /// and [`RateLimitClass::Mutation`]. The limiter is built through the
    /// set's mode, so none is built when limiting is disabled for testing, but
    /// the declaration is kept either way: [`Self::check_methods`] refuses a
    /// budget on an unmounted method, a classless spec or one classed
    /// [`RateLimitClass::Both`] in every mode, at assembly
    /// ([`crate::server::AppBackend::action_dispatch`]).
    #[must_use]
    pub fn with_method(mut self, method: &'static str, options: RateLimiterOptions) -> Self {
        Arc::make_mut(&mut self.methods).push(MethodBudget {
            method,
            limiter: self.mode.limiter(options),
        });
        self
    }

    /// The per-account limiter, `None` when disabled for testing.
    #[must_use]
    pub fn account(&self) -> Option<Arc<RateLimiter>> {
        self.account.clone()
    }

    /// The per-IP limiter, `None` when disabled for testing.
    #[must_use]
    pub fn ip(&self) -> Option<Arc<RateLimiter>> {
        self.ip.clone()
    }

    /// The per-account mutation limiter, `None` when disabled for testing.
    #[must_use]
    pub fn mutation(&self) -> Option<Arc<RateLimiter>> {
        self.mutation.clone()
    }

    /// `method`'s own limiter ([`Self::with_method`]), `None` when it has no
    /// budget or limiting is disabled for testing.
    #[must_use]
    pub fn method(&self, method: &str) -> Option<Arc<RateLimiter>> {
        self.method_budget(method)
            .and_then(|budget| budget.limiter.clone())
    }

    fn method_budget(&self, method: &str) -> Option<&MethodBudget> {
        self.methods.iter().find(|budget| budget.method == method)
    }

    /// Every limiter a call to `method` is charged against, borrowed for one
    /// [`check_action_rate_limit`] call: the class limiters, and the method's
    /// own when it has one.
    #[must_use]
    pub fn limiters(&self, method: &str) -> ActionLimiters<'_> {
        ActionLimiters {
            account: self.account.as_deref(),
            ip: self.ip.as_deref(),
            mutation: self.mutation.as_deref(),
            method: self
                .method_budget(method)
                .and_then(|budget| budget.limiter.as_deref()),
        }
    }

    /// Check every [`Self::with_method`] declaration against the mounted
    /// `registry`, in declaration order.
    ///
    /// Runs in every mode, so a testing binary whose limiters are disabled
    /// still refuses a stale name.
    ///
    /// # Errors
    ///
    /// The first declaration that names a method `registry` does not mount,
    /// a spec with no rate class (nothing to key the budget), a spec classed
    /// [`RateLimitClass::Both`] (two keys, so no single one), or a method
    /// declared twice.
    pub fn check_methods(&self, registry: &ActionRegistry) -> Result<(), MethodRateLimitError> {
        for (i, budget) in self.methods.iter().enumerate() {
            let method = budget.method;
            if self.methods[..i].iter().any(|b| b.method == method) {
                return Err(MethodRateLimitError::Duplicate(method));
            }
            let Some(spec) = registry.get(method) else {
                return Err(MethodRateLimitError::Unmounted(method));
            };
            match spec.rate_limit {
                None => return Err(MethodRateLimitError::NoClass(method)),
                Some(RateLimitClass::Both) => return Err(MethodRateLimitError::BothClass(method)),
                Some(RateLimitClass::Ip | RateLimitClass::Account | RateLimitClass::Mutation) => {}
            }
        }
        Ok(())
    }
}

/// Why [`ActionRateLimits::check_methods`] refused a per-method budget — a
/// build defect the server refuses to boot on, rather than leaving a budget
/// that silently charges nothing.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum MethodRateLimitError {
    /// The budget names a method the registry does not mount — a stale or
    /// misspelled name.
    #[error("method rate limit names '{0}', which the action registry does not mount")]
    Unmounted(&'static str),
    /// The method's spec declares no rate class, so nothing keys the budget.
    #[error(
        "method rate limit on '{0}' needs a rate-limit class on its spec to key the budget (ip, account or mutation)"
    )]
    NoClass(&'static str),
    /// The method's spec is classed [`RateLimitClass::Both`], which keys two
    /// buckets, so the budget has no single key.
    #[error(
        "method rate limit on '{0}': the spec's class 'both' keys two buckets, so the budget has no single key (use ip, account or mutation)"
    )]
    BothClass(&'static str),
    /// [`ActionRateLimits::with_method`] was called twice for the method.
    #[error("method rate limit on '{0}' is declared twice")]
    Duplicate(&'static str),
}

/// The limiters [`check_action_rate_limit`] consults, borrowed for one call.
///
/// The dispatcher takes them from [`ActionRateLimits::limiters`]; a direct
/// caller (a handler gating a second axis of its own) names only the ones it
/// charges, the rest `Default`.
#[derive(Clone, Copy, Debug, Default)]
pub struct ActionLimiters<'a> {
    /// Charged, keyed by account id, for [`RateLimitClass::Account`] and
    /// [`RateLimitClass::Both`]; `None` skips that axis.
    pub account: Option<&'a RateLimiter>,
    /// Charged, keyed by the client IP's bucket, for [`RateLimitClass::Ip`] and
    /// [`RateLimitClass::Both`]; `None` skips that axis.
    pub ip: Option<&'a RateLimiter>,
    /// Charged, keyed by account id, for [`RateLimitClass::Mutation`]; `None`
    /// skips it.
    pub mutation: Option<&'a RateLimiter>,
    /// The method's own limiter ([`ActionRateLimits::with_method`]), charged
    /// last, after the class axes, keyed by the class's key: the client IP's
    /// bucket for [`RateLimitClass::Ip`], the account id for
    /// [`RateLimitClass::Account`] and [`RateLimitClass::Mutation`]. The
    /// assembly check refuses one on a [`RateLimitClass::Both`] spec; a direct
    /// caller that passes one anyway gets it keyed by the IP bucket. `None`
    /// skips it, and so does a call with no class.
    pub method: Option<&'a RateLimiter>,
}

/// Per-action rate-limit gate.
///
/// Consults the IP / account / mutation limiters per
/// the declared [`RateLimitClass`], then the method's own limiter, and
/// surfaces [`rate_limited`] on rejection. Throttle-requests semantics (record
/// on every successful pass) — mirrors the rate-limit step of TS
/// `perform_action.ts`.
///
/// Returns `Ok(())` when:
/// - `class` is `None` (no gate, the method limiter included),
/// - the relevant limiter arg is `None` (consumer chose to skip).
///
/// Order: the class IP axis, the class account-keyed axis, then the method
/// budget. Each is reserved in turn; a refusal releases the reservations
/// before it, so a refused call charges no budget, and the refusal is the
/// same `rate_limited` whichever axis refused. When every axis admits, each
/// records.
///
/// The IP axis keys [`fuz_http::rate_limit_ip_key`] of `ip_key` — an IPv6
/// client buckets with its whole `/64` — while the caller keeps the full
/// address for everything else.
///
/// An unresolved `ip_key` does **not** skip the IP axis — it buckets under
/// [`fuz_http::UNRESOLVED_CLIENT_IP`], the same literal the twin's
/// `get_client_ip` substitutes, so a caller whose address the middleware could
/// not produce is throttled rather than exempt.
///
/// [`RateLimitClass::Mutation`] keys the account id like
/// [`RateLimitClass::Account`], on the mutation limiter instead, and refuses
/// with the same `rate_limited` error.
///
/// A missing `account_id` does not skip the account axis either — it buckets
/// under the empty key, one bucket shared by every accountless caller. No
/// compiled spec gets here that way: [`crate::ActionRegistry::compile`]
/// refuses an account-keyed class on an account axis that is not `Required`,
/// and the dispatcher's 401 answers an accountless caller of a
/// required-account spec before this gate. The shared bucket is what a direct
/// caller that passes `None` anyway gets — throttled together, never exempt.
/// The twin's `perform_action.ts` skips the account axis there instead, behind
/// the same registration check.
///
/// Returns `Err(rate_limited(...))` when any consulted limiter rejects.
///
/// # Errors
///
/// Returns the `rate_limited` JSON-RPC error with a `retry_after`
/// `data` payload when any consulted limiter rejects.
pub fn check_action_rate_limit(
    class: Option<RateLimitClass>,
    account_id: Option<&uuid::Uuid>,
    ip_key: Option<&str>,
    limiters: ActionLimiters<'_>,
) -> Result<(), JsonrpcError> {
    let Some(class) = class else { return Ok(()) };

    // The account key is the id's canonical rendering, formatted zero-alloc
    // into a stack buffer and only once a class is declared — the dispatchers
    // call this gate on every message, and most specs carry no class at all.
    // A missing account keys the empty string: the shared bucket the doc
    // describes, unreachable through a compiled spec.
    let mut account_key_buf = uuid::Uuid::encode_buffer();
    let account_key: &str =
        account_id.map_or("", |id| id.hyphenated().encode_lower(&mut account_key_buf));

    // The IP bucket, built only once an IP-keyed class meets a limiter that
    // keys it — the class IP limiter or the method's own.
    let keys_ip = matches!(class, RateLimitClass::Ip | RateLimitClass::Both);
    let ip_bucket: Option<String> = (keys_ip
        && (limiters.ip.is_some() || limiters.method.is_some()))
    .then(|| fuz_http::rate_limit_ip_key(ip_key.unwrap_or(fuz_http::UNRESOLVED_CLIENT_IP)));
    let ip_bucket: &str = ip_bucket.as_deref().unwrap_or_default();

    // Materialize the active limiter per axis. `None` means "this axis isn't
    // checked" — either the class skips it or the limiter wasn't configured.
    let ip_axis: Option<&RateLimiter> = if keys_ip { limiters.ip } else { None };
    // The account-keyed axis: the account limiter, or for a mutation the
    // mutation limiter — one budget per class, the same key.
    let account_axis: Option<&RateLimiter> = match class {
        RateLimitClass::Account | RateLimitClass::Both => limiters.account,
        RateLimitClass::Mutation => limiters.mutation,
        RateLimitClass::Ip => None,
    };
    // The method budget keys what the class keys; `Both` (refused at
    // assembly, so only a direct caller) keys the IP bucket.
    let method_key: &str = if keys_ip { ip_bucket } else { account_key };

    // Phase 1: reserve each axis in order — class IP, class account, method —
    // surfacing the first rejection. Matches the TS rate-limit step, which
    // records nothing on a rejection. Reserving rather than checking admits
    // and counts the request in one locked step per axis, so concurrent
    // dispatches on other threads can't all pass a check before any records
    // (the TS step runs synchronously, so it has no such gap). A rejection
    // drops — releases — the reservations before it.
    // Never waits (`try_reserve`): the gate settles in the same step, so a
    // refusal is only ever a real one.
    let ip_reservation = try_reserve_optional(ip_axis, ip_bucket)
        .map_err(|limited| rate_limited_err(limited.retry_after))?;
    let account_reservation = try_reserve_optional(account_axis, account_key)
        .map_err(|limited| rate_limited_err(limited.retry_after))?;
    let method_reservation = try_reserve_optional(limiters.method, method_key)
        .map_err(|limited| rate_limited_err(limited.retry_after))?;

    // Phase 2: every axis admitted — record on each. Atomic-per-request
    // semantics: a request rejected on one axis doesn't burn budget on
    // another (matches the TS rate-limit step's record phase).
    ip_reservation.record();
    account_reservation.record();
    method_reservation.record();
    Ok(())
}

fn rate_limited_err(retry_after: u64) -> JsonrpcError {
    rate_limited("rate limited", Some(json!({"retry_after": retry_after})))
}

#[cfg(test)]
mod tests {
    use super::*;
    use fuz_http::JsonrpcErrorCode;

    // Distinct account-id fixtures (the gate takes the account id and
    // formats the key itself).
    fn alice() -> uuid::Uuid {
        uuid::Uuid::from_u128(0xA)
    }
    fn bob() -> uuid::Uuid {
        uuid::Uuid::from_u128(0xB)
    }

    fn limiter(max: u32) -> RateLimiter {
        RateLimiter::new(RateLimiterOptions {
            max_attempts: max,
            window_ms: 60_000,
            max_keys: None,
        })
    }

    #[test]
    fn no_class_is_noop() {
        let acct = limiter(3);
        let ip = limiter(3);
        // Even with limiters present, None class bypasses entirely.
        assert!(
            check_action_rate_limit(
                None,
                Some(&alice()),
                Some("1.1.1.1"),
                ActionLimiters {
                    account: Some(&acct),
                    ip: Some(&ip),
                    ..Default::default()
                }
            )
            .is_ok()
        );
    }

    #[test]
    fn account_class_blocks_after_max() {
        let acct = limiter(3);
        for _ in 0..3 {
            check_action_rate_limit(
                Some(RateLimitClass::Account),
                Some(&alice()),
                None,
                ActionLimiters {
                    account: Some(&acct),
                    ..Default::default()
                },
            )
            .expect("first 3 calls allowed");
        }
        let err = check_action_rate_limit(
            Some(RateLimitClass::Account),
            Some(&alice()),
            None,
            ActionLimiters {
                account: Some(&acct),
                ..Default::default()
            },
        )
        .expect_err("4th call rejected");
        assert_eq!(err.code, JsonrpcErrorCode::RateLimited);
        assert_eq!(err.message, "rate limited");
        let data = err.data.expect("data carries retry_after");
        let retry_after = data["retry_after"].as_u64().expect("retry_after is u64");
        assert!(retry_after > 0, "retry_after must be positive");
    }

    #[test]
    fn account_class_isolates_keys() {
        let acct = limiter(2);
        for _ in 0..2 {
            check_action_rate_limit(
                Some(RateLimitClass::Account),
                Some(&alice()),
                None,
                ActionLimiters {
                    account: Some(&acct),
                    ..Default::default()
                },
            )
            .expect("alice allowed");
        }
        check_action_rate_limit(
            Some(RateLimitClass::Account),
            Some(&alice()),
            None,
            ActionLimiters {
                account: Some(&acct),
                ..Default::default()
            },
        )
        .expect_err("alice now blocked");
        check_action_rate_limit(
            Some(RateLimitClass::Account),
            Some(&bob()),
            None,
            ActionLimiters {
                account: Some(&acct),
                ..Default::default()
            },
        )
        .expect("bob still allowed (independent key)");
    }

    /// A missing account is a shared bucket, not an exemption: the registry
    /// keeps a compiled spec from getting here, and a direct caller that does
    /// is throttled with every other accountless one.
    #[test]
    fn account_class_buckets_a_missing_account_together() {
        let acct = limiter(2);
        for _ in 0..2 {
            check_action_rate_limit(
                Some(RateLimitClass::Account),
                None,
                None,
                ActionLimiters {
                    account: Some(&acct),
                    ..Default::default()
                },
            )
            .expect("first 2 calls allowed");
        }
        let err = check_action_rate_limit(
            Some(RateLimitClass::Both),
            None,
            None,
            ActionLimiters {
                account: Some(&acct),
                ..Default::default()
            },
        )
        .expect_err("a third accountless call shares the exhausted bucket");
        assert_eq!(err.code, JsonrpcErrorCode::RateLimited);
        check_action_rate_limit(
            Some(RateLimitClass::Account),
            Some(&alice()),
            None,
            ActionLimiters {
                account: Some(&acct),
                ..Default::default()
            },
        )
        .expect("an account keeps its own bucket");
    }

    #[test]
    fn ip_class_blocks_after_max() {
        let ip = limiter(2);
        for _ in 0..2 {
            check_action_rate_limit(
                Some(RateLimitClass::Ip),
                Some(&alice()),
                Some("1.1.1.1"),
                ActionLimiters {
                    ip: Some(&ip),
                    ..Default::default()
                },
            )
            .expect("first 2 calls allowed");
        }
        let err = check_action_rate_limit(
            Some(RateLimitClass::Ip),
            Some(&alice()),
            Some("1.1.1.1"),
            ActionLimiters {
                ip: Some(&ip),
                ..Default::default()
            },
        )
        .expect_err("3rd call rejected on IP axis");
        assert_eq!(err.code, JsonrpcErrorCode::RateLimited);
    }

    /// IPv6 clients bucket by their `/64`: another address in the same `/64`
    /// shares the budget, one in the next `/64` has its own.
    #[test]
    fn ip_class_buckets_ipv6_by_64() {
        let ip = limiter(1);
        let gate = |addr: &str| {
            check_action_rate_limit(
                Some(RateLimitClass::Ip),
                Some(&alice()),
                Some(addr),
                ActionLimiters {
                    ip: Some(&ip),
                    ..Default::default()
                },
            )
        };
        gate("2001:db8:1:2::1").expect("first call allowed");
        let err = gate("2001:db8:1:2:8000::5").expect_err("same /64, same bucket");
        assert_eq!(err.code, JsonrpcErrorCode::RateLimited);
        gate("2001:db8:1:3::1").expect("the next /64 has its own bucket");
        assert!(!ip.check("2001:db8:1:2::/64").is_allowed());
    }

    /// An unresolved IP is a bucket, not an exemption. The twin's
    /// `get_client_ip` substitutes `'unknown'` and throttles under it, so a
    /// caller whose address the middleware could not produce is held to the
    /// same budget rather than passing the gate unbounded.
    #[test]
    fn ip_class_buckets_an_unresolved_key_under_the_sentinel() {
        let ip = limiter(2);
        for _ in 0..2 {
            check_action_rate_limit(
                Some(RateLimitClass::Ip),
                Some(&alice()),
                None, // no client_ip resolved
                ActionLimiters {
                    ip: Some(&ip),
                    ..Default::default()
                },
            )
            .expect("first 2 calls allowed");
        }
        let err = check_action_rate_limit(
            Some(RateLimitClass::Ip),
            Some(&alice()),
            None,
            ActionLimiters {
                ip: Some(&ip),
                ..Default::default()
            },
        )
        .expect_err("3rd call rejected on the IP axis");
        assert_eq!(err.code, JsonrpcErrorCode::RateLimited);
    }

    /// The sentinel is one shared bucket, so an unresolved caller and an
    /// explicit `"unknown"` land together — which is what the twin does too,
    /// its `client_ip` being an ordinary string.
    #[test]
    fn the_unresolved_sentinel_is_the_same_bucket_as_its_literal() {
        let ip = limiter(1);
        check_action_rate_limit(
            Some(RateLimitClass::Ip),
            Some(&alice()),
            Some(fuz_http::UNRESOLVED_CLIENT_IP),
            ActionLimiters {
                ip: Some(&ip),
                ..Default::default()
            },
        )
        .expect("first call allowed");
        let err = check_action_rate_limit(
            Some(RateLimitClass::Ip),
            Some(&alice()),
            None,
            ActionLimiters {
                ip: Some(&ip),
                ..Default::default()
            },
        )
        .expect_err("the unresolved caller shares the sentinel's budget");
        assert_eq!(err.code, JsonrpcErrorCode::RateLimited);
    }

    /// An unset limiter is still the consumer's opt-out — the sentinel closes
    /// the missing-key hole, not the missing-limiter one.
    #[test]
    fn ip_class_skips_when_no_ip_limiter() {
        for _ in 0..5 {
            check_action_rate_limit(
                Some(RateLimitClass::Ip),
                Some(&alice()),
                None,
                ActionLimiters::default(),
            )
            .expect("no limiter wired — no gate");
        }
    }

    #[test]
    fn both_class_either_axis_can_reject() {
        let acct = limiter(10);
        let ip = limiter(2);
        for _ in 0..2 {
            check_action_rate_limit(
                Some(RateLimitClass::Both),
                Some(&alice()),
                Some("1.1.1.1"),
                ActionLimiters {
                    account: Some(&acct),
                    ip: Some(&ip),
                    ..Default::default()
                },
            )
            .expect("first 2 allowed (under both caps)");
        }
        // IP cap hits first (2 < 10).
        let err = check_action_rate_limit(
            Some(RateLimitClass::Both),
            Some(&alice()),
            Some("1.1.1.1"),
            ActionLimiters {
                account: Some(&acct),
                ip: Some(&ip),
                ..Default::default()
            },
        )
        .expect_err("3rd call rejected by IP axis");
        assert_eq!(err.code, JsonrpcErrorCode::RateLimited);
    }

    #[test]
    fn missing_limiter_arg_skips_axis() {
        // class = Account but no account limiter → no gating happens.
        for _ in 0..10 {
            check_action_rate_limit(
                Some(RateLimitClass::Account),
                Some(&alice()),
                None,
                ActionLimiters::default(),
            )
            .expect("no limiter → no gate");
        }
    }

    fn mutation(limiter: &RateLimiter, account: &uuid::Uuid) -> Result<(), JsonrpcError> {
        check_action_rate_limit(
            Some(RateLimitClass::Mutation),
            Some(account),
            Some("1.1.1.1"),
            ActionLimiters {
                mutation: Some(limiter),
                ..Default::default()
            },
        )
    }

    /// The mutation class charges its own limiter per account and sheds past
    /// the limit with the account class's refusal.
    #[test]
    fn mutation_class_charges_per_account_and_sheds_past_the_limit() {
        let mutation_limiter = limiter(3);
        for _ in 0..3 {
            mutation(&mutation_limiter, &alice()).expect("under the limit");
        }
        let err = mutation(&mutation_limiter, &alice()).expect_err("past the limit");
        let account_limiter = limiter(0);
        let account_err = check_action_rate_limit(
            Some(RateLimitClass::Account),
            Some(&alice()),
            None,
            ActionLimiters {
                account: Some(&account_limiter),
                ..Default::default()
            },
        )
        .expect_err("a zero budget refuses");
        assert_eq!(err.code, JsonrpcErrorCode::RateLimited);
        assert_eq!(err.code, account_err.code);
        assert_eq!(err.message, account_err.message);
        assert!(err.data.expect("retry_after")["retry_after"].as_u64() > Some(0));
        mutation(&mutation_limiter, &bob()).expect("bob keeps his own bucket");
    }

    /// The mutation class spends neither the account nor the IP budget, and
    /// the account class spends none of the mutation budget.
    #[test]
    fn mutation_class_is_a_budget_of_its_own() {
        let account = limiter(1);
        let ip = limiter(1);
        let mutation_limiter = limiter(2);
        let limiters = ActionLimiters {
            account: Some(&account),
            ip: Some(&ip),
            mutation: Some(&mutation_limiter),
            method: None,
        };
        let gate = |class| check_action_rate_limit(Some(class), Some(&alice()), None, limiters);
        gate(RateLimitClass::Mutation).expect("first mutation");
        gate(RateLimitClass::Mutation).expect("second mutation");
        gate(RateLimitClass::Account).expect("the account budget is untouched");
        gate(RateLimitClass::Ip).expect("the IP budget is untouched");
        gate(RateLimitClass::Mutation).expect_err("the mutation budget is spent");
        assert!(!account.check(&alice().to_string()).is_allowed());
    }

    /// A drag-sized burst — a map-pin drag at ~3 writes a second for a
    /// minute — passes well under the default mutation budget.
    #[test]
    fn a_drag_sized_burst_passes_the_default_mutation_budget() {
        let limits = ActionRateLimits::defaults(RateLimiterMode::Enforced);
        let mutation_limiter = limits.mutation().expect("enforced");
        for i in 0..180 {
            mutation(&mutation_limiter, &alice())
                .unwrap_or_else(|e| panic!("write {i} refused: {e:?}"));
        }
    }

    #[test]
    fn every_axis_follows_the_mode() {
        let enforced = ActionRateLimits::defaults(RateLimiterMode::Enforced);
        assert!(
            enforced.account().is_some()
                && enforced.ip().is_some()
                && enforced.mutation().is_some()
        );
        let disabled = ActionRateLimits::defaults(RateLimiterMode::DisabledForTesting);
        assert!(
            disabled.account().is_none()
                && disabled.ip().is_none()
                && disabled.mutation().is_none()
        );
    }

    // -- Per-method budgets ------------------------------------------------

    fn spec(method: &'static str, class: Option<RateLimitClass>) -> crate::ActionSpec {
        let mut spec = crate::public_no_db_spec(method, fuz_http::InputShape::Object, |_p, _c| {
            Box::pin(async { Ok(serde_json::Value::Null) })
        });
        spec.rate_limit = class;
        if class.is_some_and(RateLimitClass::keys_account) {
            spec.auth = fuz_auth::AuthSpec::account_grain(fuz_auth::CredentialGate::Any);
        }
        spec
    }

    fn registry() -> ActionRegistry {
        ActionRegistry::compile([
            spec("ip_write", Some(RateLimitClass::Ip)),
            spec("account_write", Some(RateLimitClass::Account)),
            spec("mutation_write", Some(RateLimitClass::Mutation)),
            spec("both_write", Some(RateLimitClass::Both)),
            spec("classless", None),
        ])
        .expect("the fixture specs compile")
    }

    fn budget(max: u32) -> RateLimiterOptions {
        RateLimiterOptions {
            max_attempts: max,
            window_ms: 60_000,
            max_keys: None,
        }
    }

    #[test]
    fn with_method_builds_through_the_mode() {
        let enforced = ActionRateLimits::defaults(RateLimiterMode::Enforced)
            .with_method("ip_write", budget(1));
        assert!(enforced.method("ip_write").is_some());
        assert!(
            enforced.method("account_write").is_none(),
            "no budget declared"
        );
        assert!(enforced.limiters("ip_write").method.is_some());
        assert!(enforced.limiters("account_write").method.is_none());

        let disabled = ActionRateLimits::defaults(RateLimiterMode::DisabledForTesting)
            .with_method("ip_write", budget(1));
        assert!(disabled.method("ip_write").is_none());
        assert!(disabled.limiters("ip_write").method.is_none());
    }

    #[test]
    fn check_methods_accepts_a_budget_on_each_single_key_class() {
        for mode in [
            RateLimiterMode::Enforced,
            RateLimiterMode::DisabledForTesting,
        ] {
            ActionRateLimits::defaults(mode)
                .with_method("ip_write", budget(1))
                .with_method("account_write", budget(1))
                .with_method("mutation_write", budget(1))
                .check_methods(&registry())
                .expect("ip, account and mutation each key one bucket");
        }
    }

    /// Every refusal holds in both modes: a testing binary, whose limiters
    /// are disabled, still refuses a stale or unkeyable budget.
    #[test]
    fn check_methods_refuses_what_the_budget_cannot_key() {
        let cases = [
            (
                "missing",
                MethodRateLimitError::Unmounted("missing"),
                "method rate limit names 'missing', which the action registry does not mount",
            ),
            (
                "classless",
                MethodRateLimitError::NoClass("classless"),
                "method rate limit on 'classless' needs a rate-limit class on its spec to key the budget (ip, account or mutation)",
            ),
            (
                "both_write",
                MethodRateLimitError::BothClass("both_write"),
                "method rate limit on 'both_write': the spec's class 'both' keys two buckets, so the budget has no single key (use ip, account or mutation)",
            ),
        ];
        for mode in [
            RateLimiterMode::Enforced,
            RateLimiterMode::DisabledForTesting,
        ] {
            for (method, expected, text) in &cases {
                let err = ActionRateLimits::defaults(mode)
                    .with_method("ip_write", budget(1))
                    .with_method(method, budget(1))
                    .check_methods(&registry())
                    .expect_err("refused");
                assert_eq!(&err, expected, "{mode:?}");
                assert_eq!(err.to_string(), *text);
            }
            let err = ActionRateLimits::defaults(mode)
                .with_method("ip_write", budget(1))
                .with_method("ip_write", budget(2))
                .check_methods(&registry())
                .expect_err("a second declaration is refused");
            assert_eq!(err, MethodRateLimitError::Duplicate("ip_write"));
            assert_eq!(
                err.to_string(),
                "method rate limit on 'ip_write' is declared twice"
            );
        }
    }

    fn gate_method(
        limits: &ActionRateLimits,
        method: &str,
        class: RateLimitClass,
        account: &uuid::Uuid,
        ip: &str,
    ) -> Result<(), JsonrpcError> {
        check_action_rate_limit(
            Some(class),
            Some(account),
            Some(ip),
            limits.limiters(method),
        )
    }

    /// An IP-classed method's budget keys the client's bucket: an address in
    /// the same `/64` shares it, the next `/64` has its own, and the account
    /// doesn't matter.
    #[test]
    fn an_ip_method_budget_keys_the_64() {
        let limits = ActionRateLimits::defaults(RateLimiterMode::Enforced)
            .with_method("ip_write", budget(2));
        let gate = |account: uuid::Uuid, ip| {
            gate_method(&limits, "ip_write", RateLimitClass::Ip, &account, ip)
        };
        gate(alice(), "2001:db8:1:2::1").expect("first");
        gate(bob(), "2001:db8:1:2:8000::5").expect("second, same /64");
        let err = gate(alice(), "2001:db8:1:2::9").expect_err("the /64's budget is spent");
        assert_eq!(err.code, JsonrpcErrorCode::RateLimited);
        gate(alice(), "2001:db8:1:3::1").expect("the next /64 has its own budget");
        gate(alice(), "1.1.1.1").expect("an IPv4 address has its own budget");
    }

    /// An account- or mutation-classed method's budget keys the account,
    /// whatever address the call comes from.
    #[test]
    fn an_account_keyed_method_budget_keys_the_account() {
        for (method, class) in [
            ("account_write", RateLimitClass::Account),
            ("mutation_write", RateLimitClass::Mutation),
        ] {
            let limits = ActionRateLimits::defaults(RateLimiterMode::Enforced)
                .with_method(method, budget(1));
            gate_method(&limits, method, class, &alice(), "1.1.1.1").expect("first");
            gate_method(&limits, method, class, &alice(), "2.2.2.2")
                .expect_err("another address, same account: spent");
            gate_method(&limits, method, class, &bob(), "1.1.1.1")
                .expect("another account has its own budget");
        }
    }

    /// The budget stacks on the class budget, and only the declared method
    /// is charged against it.
    #[test]
    fn the_method_budget_stacks_on_the_class_budget() {
        let limits =
            ActionRateLimits::new(RateLimiterMode::Enforced, budget(10), budget(3), budget(10))
                .with_method("ip_write", budget(10));
        for _ in 0..3 {
            gate_method(&limits, "ip_write", RateLimitClass::Ip, &alice(), "1.1.1.1")
                .expect("under both budgets");
        }
        gate_method(&limits, "ip_write", RateLimitClass::Ip, &alice(), "1.1.1.1")
            .expect_err("the class budget still refuses under a looser method budget");
        let method = limits.method("ip_write").expect("enforced");
        assert!(
            method.check("1.1.1.1").is_allowed(),
            "only charged calls count"
        );
    }

    /// A class pass followed by a method refusal releases the class
    /// reservation: the refused call costs the class bucket nothing.
    #[test]
    fn a_method_refusal_releases_the_class_reservations() {
        let account = limiter(2);
        let ip = limiter(2);
        let method = limiter(1);
        let limiters = ActionLimiters {
            account: Some(&account),
            ip: Some(&ip),
            method: Some(&method),
            ..Default::default()
        };
        let gate = |limiters| {
            check_action_rate_limit(
                Some(RateLimitClass::Both),
                Some(&alice()),
                Some("1.1.1.1"),
                limiters,
            )
        };
        gate(limiters).expect("first call passes every axis");
        for _ in 0..3 {
            gate(limiters).expect_err("the method budget refuses");
        }
        // Had a refusal charged the class buckets, both would be spent.
        let class_only = ActionLimiters {
            method: None,
            ..limiters
        };
        gate(class_only).expect("the class buckets were charged once");
        gate(class_only).expect_err("and are spent now");
    }

    /// A class refusal never reaches the method budget.
    #[test]
    fn a_class_refusal_charges_no_method_budget() {
        let ip = limiter(1);
        let method = limiter(2);
        let gate = |ip_limiter| {
            check_action_rate_limit(
                Some(RateLimitClass::Ip),
                Some(&alice()),
                Some("1.1.1.1"),
                ActionLimiters {
                    ip: ip_limiter,
                    method: Some(&method),
                    ..Default::default()
                },
            )
        };
        gate(Some(&ip)).expect("first call");
        for _ in 0..3 {
            gate(Some(&ip)).expect_err("the class budget refuses");
        }
        gate(None).expect("the method budget was charged once");
        gate(None).expect_err("and is spent now");
    }

    /// A method refusal is the class refusal's `rate_limited`: the same code,
    /// message and `data` shape, so nothing says which budget refused.
    #[test]
    fn a_method_refusal_is_shaped_like_a_class_refusal() {
        let class_limits =
            ActionRateLimits::new(RateLimiterMode::Enforced, budget(1), budget(1), budget(1));
        let method_limits = ActionRateLimits::defaults(RateLimiterMode::Enforced)
            .with_method("ip_write", budget(1));
        let refuse = |limits: &ActionRateLimits| {
            gate_method(limits, "ip_write", RateLimitClass::Ip, &alice(), "1.1.1.1")
                .expect("first call");
            gate_method(limits, "ip_write", RateLimitClass::Ip, &alice(), "1.1.1.1")
                .expect_err("second call refused")
        };
        let class_err = refuse(&class_limits);
        let method_err = refuse(&method_limits);
        assert_eq!(method_err.code, class_err.code);
        assert_eq!(method_err.message, class_err.message);
        let keys = |err: &JsonrpcError| {
            let data = err.data.as_ref().expect("data");
            let object = data.as_object().expect("an object");
            assert!(object["retry_after"].as_u64() > Some(0));
            object.keys().cloned().collect::<Vec<_>>()
        };
        assert_eq!(keys(&method_err), keys(&class_err));
        assert_eq!(
            fuz_http::jsonrpc_error_code_to_http_status(method_err.code),
            axum::http::StatusCode::TOO_MANY_REQUESTS
        );
    }

    /// No class, no gate — a method limiter included.
    #[test]
    fn no_class_skips_the_method_budget() {
        let method = limiter(0);
        check_action_rate_limit(
            None,
            Some(&alice()),
            Some("1.1.1.1"),
            ActionLimiters {
                method: Some(&method),
                ..Default::default()
            },
        )
        .expect("no class, no gate");
    }

    #[test]
    fn clones_share_one_budget() {
        let limits = ActionRateLimits::defaults(RateLimiterMode::Enforced);
        let copy = limits.clone();
        assert!(Arc::ptr_eq(
            &limits.account().expect("enforced"),
            &copy.account().expect("enforced"),
        ));
    }
}
