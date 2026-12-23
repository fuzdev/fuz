//! The rate census: every side-effecting or anonymously callable action spec
//! carries a rate class, or an exemption that says why not.
//!
//! The overview is the crate doc § The rate census. Twin of `fuz_app`'s
//! `testing/cross_backend/rate_limit_census.ts`: the same names, rule, offense
//! lines and order, so the two spines' failures read alike.

use std::collections::HashSet;

use fuz_actions::ActionSpec;
use fuz_auth::AuthAxis;

use crate::testing_action_manifest::auth_axis_name;

/// The spine's own exemptions, inherited by every consumer's census.
///
/// Its side-effecting or anonymously callable specs that carry no rate class,
/// `(method, reason)`. Empty: every one is classed. Twin of `fuz_app`'s
/// `SPINE_RATE_LIMIT_EXEMPTIONS`, which holds the same entries.
pub const SPINE_RATE_LIMIT_EXEMPTIONS: &[(&str, &str)] = &[];

/// The method-name prefix of the keeper-only testing backdoors, which a
/// `testing_*` binary mounts and no deployment does: the census skips them.
pub const RATE_LIMIT_CENSUS_SKIPPED_PREFIX: &str = "_testing_";

/// Whether the census requires `spec` to carry a rate class.
///
/// It does unless it is a testing backdoor, when it writes (`side_effects`)
/// or is callable without an account (any account axis but `Required` —
/// `Optional` is anonymously callable too).
#[must_use]
pub fn rate_limit_census_requires_class(spec: &ActionSpec) -> bool {
    !spec.method.starts_with(RATE_LIMIT_CENSUS_SKIPPED_PREFIX)
        && (spec.side_effects || !matches!(spec.auth.account, AuthAxis::Required))
}

/// Whether an exemption or skip gives a reason, the rule every census here
/// holds its tables to.
pub fn has_reason(reason: &str) -> bool {
    !reason.trim().is_empty()
}

/// The census's pure half: one line per offense, every offense listed, empty
/// when the census holds. `exemptions` is the consumer's own
/// `(method, reason)` rows; [`SPINE_RATE_LIMIT_EXEMPTIONS`] is inherited.
#[must_use]
pub fn check_rate_limit_census(specs: &[ActionSpec], exemptions: &[(&str, &str)]) -> Vec<String> {
    census_problems(specs, exemptions, SPINE_RATE_LIMIT_EXEMPTIONS)
}

/// The census over an explicit inherited table, so its rules test against a
/// non-empty one.
///
/// The lines, in order: each consumer entry without a reason, repeating an
/// inherited entry, or (Rust-only — a TS `Record` can't hold one) repeating
/// an earlier consumer entry; each inherited entry without a reason; each
/// spec that needs a class and has neither one nor an exemption; then each
/// stale consumer entry (its method unmounted, needing no exemption, or
/// classed) and each stale inherited entry the consumer table doesn't repeat
/// (only when its method is mounted — a consumer may leave a spine method
/// unmounted).
fn census_problems(
    specs: &[ActionSpec],
    exemptions: &[(&str, &str)],
    inherited: &[(&str, &str)],
) -> Vec<String> {
    let mut problems = Vec::new();
    let in_table = |table: &[(&str, &str)], method: &str| table.iter().any(|(m, _)| *m == method);
    let mut seen: HashSet<&str> = HashSet::new();
    let mut own: Vec<&str> = Vec::new();
    for (method, reason) in exemptions {
        if !seen.insert(method) {
            problems.push(format!(
                "duplicate exemption: {method} — name each method once"
            ));
            continue;
        }
        own.push(method);
        if !has_reason(reason) {
            problems.push(format!("exemption without a reason: {method}"));
        }
        if in_table(inherited, method) {
            problems.push(format!(
                "exemption already inherited: {method} — the spine's table exempts it, pass only your own"
            ));
        }
    }
    for (method, reason) in inherited {
        if !has_reason(reason) {
            problems.push(format!("inherited exemption without a reason: {method}"));
        }
    }
    for spec in specs {
        if !rate_limit_census_requires_class(spec) || spec.rate_limit.is_some() {
            continue;
        }
        if in_table(exemptions, spec.method) || in_table(inherited, spec.method) {
            continue;
        }
        let why = if spec.side_effects {
            "side_effects".to_owned()
        } else {
            format!("account: {}", auth_axis_name(spec.auth.account))
        };
        problems.push(format!(
            "no rate class: {} ({why}) — declare a rate_limit or an exemption with its reason",
            spec.method
        ));
    }
    let mut stale =
        |method: &str, inherited: bool| match specs.iter().find(|spec| spec.method == method) {
            None => {
                if !inherited {
                    problems.push(format!(
                        "stale exemption: {method} — no such method is mounted"
                    ));
                }
            }
            Some(spec) if !rate_limit_census_requires_class(spec) => problems.push(format!(
                "stale exemption: {method} — neither side-effecting nor callable without an account"
            )),
            Some(spec) => {
                if let Some(class) = spec.rate_limit {
                    problems.push(format!(
                        "stale exemption: {method} — it declares rate_limit '{}'",
                        class.name()
                    ));
                }
            }
        };
    for method in &own {
        stale(method, false);
    }
    for (method, _) in inherited {
        if !in_table(exemptions, method) {
            stale(method, true);
        }
    }
    problems
}

/// Assert the rate census over `specs`, listing every offense.
///
/// Every spec with side effects or callable without an account, a `_testing_`
/// backdoor aside, carries a rate class or appears in
/// [`SPINE_RATE_LIMIT_EXEMPTIONS`] or the consumer's own `exemptions` with a
/// non-empty reason, and no exemption is stale ([`check_rate_limit_census`]).
///
/// # Panics
///
/// On any offense, with `rate limit census failed:` and one line per offense.
pub fn assert_rate_limit_census(specs: &[ActionSpec], exemptions: &[(&str, &str)]) {
    let problems = check_rate_limit_census(specs, exemptions);
    assert!(
        problems.is_empty(),
        "rate limit census failed:\n  {}",
        problems.join("\n  ")
    );
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use fuz_actions::ActionSpec;
    use fuz_auth::{AuthAxis, AuthSpec, CredentialGate, RateLimitClass};
    use fuz_http::InputShape;
    use serde_json::Value;

    use super::{census_problems, check_rate_limit_census, rate_limit_census_requires_class};

    fn spec(method: &'static str, auth: AuthSpec, side_effects: bool) -> ActionSpec {
        ActionSpec::no_db(
            method,
            auth,
            InputShape::Object,
            side_effects,
            Arc::new(|_params, _ctx| Box::pin(async { Ok(Value::Null) })),
        )
    }

    fn authenticated() -> AuthSpec {
        AuthSpec::authenticated(CredentialGate::Any)
    }

    #[test]
    fn classed_writes_and_authenticated_reads_pass() {
        let specs = [
            spec("write", authenticated(), true).with_rate_limit(RateLimitClass::Mutation),
            spec("public_read", AuthSpec::public(), false).with_rate_limit(RateLimitClass::Ip),
            spec("read", authenticated(), false),
        ];
        assert!(check_rate_limit_census(&specs, &[]).is_empty());
    }

    #[test]
    fn an_unclassed_write_or_public_spec_fails_and_every_one_is_listed() {
        let specs = [
            spec("write", authenticated(), true),
            spec("public_read", AuthSpec::public(), false),
        ];
        assert_eq!(
            check_rate_limit_census(&specs, &[]),
            [
                "no rate class: write (side_effects) — declare a rate_limit or an exemption with its reason",
                "no rate class: public_read (account: none) — declare a rate_limit or an exemption with its reason",
            ]
        );
    }

    /// An `Optional` account is anonymously callable, so it needs a class.
    #[test]
    fn an_optional_account_read_needs_a_class() {
        let optional = AuthSpec::optional_identity(CredentialGate::Any);
        assert_eq!(optional.account, AuthAxis::Optional);
        let specs = [spec("optional_read", optional, false)];
        assert_eq!(
            check_rate_limit_census(&specs, &[]),
            [
                "no rate class: optional_read (account: optional) — declare a rate_limit or an exemption with its reason"
            ]
        );
    }

    #[test]
    fn testing_backdoors_need_no_class() {
        let backdoor = spec("_testing_write", authenticated(), true);
        assert!(!rate_limit_census_requires_class(&backdoor));
        assert!(check_rate_limit_census(&[backdoor], &[]).is_empty());
    }

    /// The prefix is part of the predicate, so an exemption naming a mounted
    /// side-effecting backdoor is stale like any other that isn't needed.
    #[test]
    fn an_exemption_for_a_testing_backdoor_is_stale() {
        let specs = [spec("_testing_write", authenticated(), true)];
        assert_eq!(
            check_rate_limit_census(&specs, &[("_testing_write", "a backdoor")]),
            [
                "stale exemption: _testing_write — neither side-effecting nor callable without an account"
            ]
        );
    }

    #[test]
    fn an_exemption_with_a_reason_admits_an_unclassed_spec() {
        let specs = [spec("write", authenticated(), true)];
        assert!(check_rate_limit_census(&specs, &[("write", "bounded elsewhere")]).is_empty());
    }

    #[test]
    fn an_empty_reason_fails() {
        let specs = [spec("write", authenticated(), true)];
        assert_eq!(
            check_rate_limit_census(&specs, &[("write", " ")]),
            ["exemption without a reason: write"]
        );
    }

    #[test]
    fn a_duplicated_exemption_fails() {
        let specs = [spec("write", authenticated(), true)];
        assert_eq!(
            check_rate_limit_census(&specs, &[("write", "one"), ("write", "two")]),
            ["duplicate exemption: write — name each method once"]
        );
    }

    #[test]
    fn a_stale_exemption_fails() {
        let specs = [
            spec("write", authenticated(), true).with_rate_limit(RateLimitClass::Account),
            spec("read", authenticated(), false),
        ];
        assert_eq!(
            check_rate_limit_census(
                &specs,
                &[
                    ("write", "was unclassed"),
                    ("read", "was a write"),
                    ("gone", "removed"),
                ],
            ),
            [
                "stale exemption: write — it declares rate_limit 'account'",
                "stale exemption: read — neither side-effecting nor callable without an account",
                "stale exemption: gone — no such method is mounted",
            ]
        );
    }

    /// An inherited entry covers a mounted spec, is fine unmounted, and is
    /// stale once its mounted spec no longer needs it; a consumer entry
    /// repeating it is refused, its own stale check running in place of the
    /// inherited one's.
    #[test]
    fn inherited_entries() {
        let inherited = [("spine_write", "bounded elsewhere")];
        let unclassed = [spec("spine_write", authenticated(), true)];
        assert!(census_problems(&unclassed, &[], &inherited).is_empty());
        assert!(census_problems(&[], &[], &inherited).is_empty());
        assert_eq!(
            census_problems(&[], &[], &[("spine_write", "")]),
            ["inherited exemption without a reason: spine_write"]
        );
        let classed = [
            spec("spine_write", authenticated(), true).with_rate_limit(RateLimitClass::Mutation)
        ];
        assert_eq!(
            census_problems(&classed, &[], &inherited),
            ["stale exemption: spine_write — it declares rate_limit 'mutation'"]
        );
        assert_eq!(
            census_problems(&unclassed, &[("spine_write", "mine too")], &inherited),
            [
                "exemption already inherited: spine_write — the spine's table exempts it, pass only your own"
            ]
        );
        assert_eq!(
            census_problems(&classed, &[("spine_write", "mine too")], &inherited),
            [
                "exemption already inherited: spine_write — the spine's table exempts it, pass only your own",
                "stale exemption: spine_write — it declares rate_limit 'mutation'",
            ]
        );
    }

    #[test]
    #[should_panic(expected = "rate limit census failed:")]
    fn the_assert_panics_on_an_offense() {
        super::assert_rate_limit_census(&[spec("write", authenticated(), true)], &[]);
    }
}
