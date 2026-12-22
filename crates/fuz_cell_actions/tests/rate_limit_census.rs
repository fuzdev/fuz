//! The rate census over the spine's own action specs (`common::spine_specs`).
//! Every spec with side effects or callable without an account carries a rate
//! class or an entry in `fuz_testing::SPINE_RATE_LIMIT_EXEMPTIONS`. Twin of
//! `fuz_app`'s census over its spine, whose `SPINE_RATE_LIMIT_EXEMPTIONS`
//! holds the same entries.

use crate::common;

use std::sync::Arc;

use fuz_actions::ActionSpec;
use fuz_auth::{AuditEmitter, AuthSpec, ConnectionCloser, CredentialGate, NoopConnectionCloser};
use fuz_http::InputShape;
use fuz_realtime::ConnectionRegistry;
use fuz_testing::{
    RATE_LIMIT_CENSUS_SKIPPED_PREFIX, SPINE_RATE_LIMIT_EXEMPTIONS, assert_rate_limit_census,
    check_rate_limit_census, unreachable_pool,
};
use serde_json::Value;

/// Every spec the spine ships, built over an unreachable pool — the census
/// reads the specs and dispatches nothing.
fn spine_specs() -> Vec<ActionSpec> {
    let audit = Arc::new(AuditEmitter::new(unreachable_pool(), Arc::default()));
    let closer: Arc<dyn ConnectionCloser> = Arc::new(NoopConnectionCloser);
    common::spine_specs(audit, closer, Arc::new(ConnectionRegistry::new()))
}

#[test]
fn the_spine_passes_the_rate_census() {
    assert_rate_limit_census(&spine_specs(), &[]);
}

/// The `_testing_*` backdoors the census skips are a `testing_*` binary's
/// alone: no spine spec takes the prefix.
#[test]
fn no_spine_spec_is_named_as_a_testing_backdoor() {
    let named: Vec<&str> = spine_specs()
        .iter()
        .map(|spec| spec.method)
        .filter(|method| method.starts_with(RATE_LIMIT_CENSUS_SKIPPED_PREFIX))
        .collect();
    assert!(named.is_empty(), "{named:?}");
}

/// A consumer may leave a spine spec unmounted, so the census lets an
/// inherited entry name a method it doesn't see; the spine mounts all of its
/// own, so here every entry must name one.
#[test]
fn every_spine_exemption_names_a_spine_spec() {
    let specs = spine_specs();
    for (method, _) in SPINE_RATE_LIMIT_EXEMPTIONS {
        assert!(
            specs.iter().any(|spec| spec.method == *method),
            "stale spine exemption: {method}"
        );
    }
}

#[test]
fn a_planted_unclassed_write_fails_the_census() {
    let mut specs = spine_specs();
    specs.push(ActionSpec::no_db(
        "planted_write",
        AuthSpec::authenticated(CredentialGate::Any),
        InputShape::Object,
        true,
        Arc::new(|_params, _ctx| Box::pin(async { Ok(Value::Null) })),
    ));
    assert_eq!(
        check_rate_limit_census(&specs, &[]),
        [
            "no rate class: planted_write (side_effects) — declare a rate_limit or an exemption with its reason"
        ]
    );
}

#[test]
fn a_stale_exemption_fails_the_census() {
    let exemptions = [
        ("cell_update", "drag-reorder rate"),
        ("no_such_method", "gone"),
    ];
    assert_eq!(
        check_rate_limit_census(&spine_specs(), &exemptions),
        [
            "stale exemption: cell_update — it declares rate_limit 'mutation'",
            "stale exemption: no_such_method — no such method is mounted",
        ]
    );
}
