//! The spine's own action specs, shared by its census tests: the protocol
//! actions, the auth registries (account, admin, role-grant offer, actor
//! lookup and search, self-service role), the cell verbs and the room verbs.

#![expect(
    clippy::expect_used,
    reason = "the spec-set builder is a test fixture outside a `#[test]` fn"
)]

use std::sync::Arc;

use futures::future::BoxFuture;
use fuz_actions::ActionSpec;
use fuz_actions::auth_adapter::{
    build_actor_lookup_specs, build_actor_search_specs, build_auth_spec_set,
    build_self_service_role_specs,
};
use fuz_actions::room::{
    RoomAuthorize, RoomAuthorizeInput, RoomSpecSetOptions, RoomVerdict, build_room_spec_set,
};
use fuz_auth::{AdminOfferAuthorize, AuditEmitter, ConnectionCloser, RoleRegistry, RoleSpec};
use fuz_cell_actions::{CellSpecSetOptions, build_cell_spec_set};
use fuz_db::ActionDb;
use fuz_http::JsonrpcError;
use fuz_realtime::{ConnectionRegistry, RoomRegistry, RoomRegistryOptions};

struct DenyAll;

impl RoomAuthorize for DenyAll {
    fn authorize<'a>(
        &'a self,
        _input: &'a RoomAuthorizeInput<'a>,
        _db: &'a ActionDb<'a>,
    ) -> BoxFuture<'a, Result<RoomVerdict, JsonrpcError>> {
        Box::pin(async { Ok(RoomVerdict::Deny) })
    }
}

/// Every spec the spine ships, over `audit`, `closer`, and the rooms'
/// `connections`.
pub fn spine_specs(
    audit: Arc<AuditEmitter>,
    closer: Arc<dyn ConnectionCloser>,
    connections: Arc<ConnectionRegistry>,
) -> Vec<ActionSpec> {
    let roles = Arc::new(
        RoleRegistry::new(vec![RoleSpec::new("cell_editor", vec![])]).expect("the roles build"),
    );
    let mut specs = fuz_actions::PROTOCOL_ACTION_SPECS();
    specs.extend(build_auth_spec_set(
        Arc::clone(&audit),
        Arc::clone(&closer),
        Arc::new(AdminOfferAuthorize),
        Arc::clone(&roles),
        None,
    ));
    specs.extend(build_actor_lookup_specs(
        Arc::clone(&audit),
        Arc::clone(&closer),
    ));
    specs.extend(build_actor_search_specs(
        Arc::clone(&audit),
        Arc::clone(&closer),
    ));
    specs.extend(build_self_service_role_specs(
        audit,
        closer,
        vec!["cell_editor".to_owned()],
        Arc::new(AdminOfferAuthorize),
        Arc::clone(&roles),
    ));
    specs.extend(build_cell_spec_set(CellSpecSetOptions::new(roles, None)));
    specs.extend(
        build_room_spec_set(RoomSpecSetOptions {
            registry: Arc::new(RoomRegistry::new(
                connections,
                RoomRegistryOptions::default(),
            )),
            authorizer: Arc::new(DenyAll),
            limiter: None,
            join_extra: None,
            admit_credentials: fuz_auth::CredentialGate::Any,
        })
        .expect("the room verbs build"),
    );
    specs
}
