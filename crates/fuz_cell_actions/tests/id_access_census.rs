//! The id-access census over the spine's own action specs
//! (`common::spine_specs`). Twin of `fuz_app`'s in-process census over its
//! spine; the manifest parity test holds the two spines' declarations equal.

use crate::common;

use std::sync::Arc;

use fuz_actions::ActionSpec;
use fuz_auth::{AuthSpec, CredentialGate, IdAccess, IdAccessAdminGate};
use fuz_http::InputShape;
use fuz_testing::{assert_id_access_census, check_id_access_census};
use serde_json::Value;

#[test]
fn the_spine_passes_the_id_access_census() {
    assert_id_access_census(&common::detached_spine_specs());
}

/// A `delegated` field's kind is the mounting's predicate's, so `fuz_app`'s
/// census asks every consumer to restate it: a new one is a deliberate act
/// that reaches every consumer, and this list names the spine's.
#[test]
fn the_spine_delegates_only_the_known_fields() {
    let mut delegated: Vec<String> = common::detached_spine_specs()
        .iter()
        .flat_map(|spec| {
            spec.id_access
                .iter()
                .filter(|(_, access)| *access == IdAccess::Delegated)
                .map(|(path, _)| format!("{}.{path}", spec.method))
        })
        .collect();
    delegated.sort();
    assert_eq!(
        delegated,
        [
            "presence_hold.set_ids[]",
            "presence_watch.set_ids[]",
            "role_grant_assign.scope_id",
            "role_grant_offer_create.scope_id",
            "room_join.room_id",
            "room_watch.room_id",
        ]
    );
}

#[test]
fn planted_offenders_fail_the_census() {
    let mut specs = common::detached_spine_specs();
    specs.push(
        ActionSpec::no_db(
            "planted_get",
            AuthSpec::authenticated(CredentialGate::Any),
            InputShape::Object,
            false,
            Arc::new(|_params, _ctx| Box::pin(async { Ok(Value::Null) })),
        )
        .with_id_access(&[
            ("thing_id", IdAccess::Admin(IdAccessAdminGate::Role)),
            ("other_id", IdAccess::Bound { to: "missing_id" }),
        ]),
    );
    assert_eq!(
        check_id_access_census(&specs),
        [
            "bound to an undeclared field: planted_get.other_id → missing_id",
            "admin:role without an admin role gate: planted_get.thing_id — the method's roles are not all admin or keeper; a handler-level gate declares admin:field",
        ]
    );
}
