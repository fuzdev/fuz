//! The spine's own action specs, shared by its census tests: the protocol
//! actions, the auth registries (account, admin, role-grant offer, actor
//! lookup and search, self-service role), the cell verbs, the room verbs, and
//! the presence verbs.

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
use fuz_actions::presence::{
    PresenceAuthorize, PresenceAuthorizeInput, PresenceSpecSetOptions, PresenceVerdict,
    build_presence_spec_set,
};
use fuz_actions::room::{
    RoomAuthorize, RoomAuthorizeInput, RoomSpecSetOptions, RoomVerdict, build_room_spec_set,
};
use fuz_auth::{
    AdminOfferAuthorize, AuditEmitter, ConnectionCloser, GrantPath, NoopConnectionCloser,
    RoleRegistry, RoleSpec,
};
use fuz_cell_actions::{CellSpecSetOptions, build_cell_spec_set};
use fuz_db::ActionDb;
use fuz_http::JsonrpcError;
use fuz_realtime::{
    ConnectionRegistry, PresenceRegistry, PresenceRegistryOptions, RoomRegistry,
    RoomRegistryOptions,
};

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

struct DenyAllPresence;

impl PresenceAuthorize for DenyAllPresence {
    fn authorize<'a>(
        &'a self,
        input: &'a PresenceAuthorizeInput<'a>,
        _db: &'a ActionDb<'a>,
    ) -> BoxFuture<'a, Result<Vec<PresenceVerdict>, JsonrpcError>> {
        let denied = vec![PresenceVerdict::Deny; input.set_ids.len()];
        Box::pin(async { Ok(denied) })
    }
}

/// Every spec the spine ships, over `audit`, `closer`, and the rooms' and
/// presence sets' `connections`.
pub fn spine_specs(
    audit: Arc<AuditEmitter>,
    closer: Arc<dyn ConnectionCloser>,
    connections: Arc<ConnectionRegistry>,
) -> Vec<ActionSpec> {
    let roles = Arc::new(
        RoleRegistry::new(vec![RoleSpec::new(
            "cell_editor",
            vec![GrantPath::SelfService],
        )])
        .expect("the roles build"),
    );
    let mut specs = fuz_actions::protocol_action_specs();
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
        Arc::new(AdminOfferAuthorize),
        Arc::clone(&roles),
    ));
    specs.extend(build_cell_spec_set(CellSpecSetOptions::new(roles, None)));
    specs.extend(
        build_room_spec_set(RoomSpecSetOptions::new(
            Arc::new(RoomRegistry::new(
                Arc::clone(&connections),
                RoomRegistryOptions::default(),
            )),
            Arc::new(DenyAll),
        ))
        .expect("the room verbs build"),
    );
    specs.extend(build_presence_spec_set(PresenceSpecSetOptions::new(
        Arc::new(PresenceRegistry::new(
            connections,
            PresenceRegistryOptions::default(),
        )),
        Arc::new(DenyAllPresence),
    )));
    specs
}

/// [`spine_specs`] over an unreachable pool, for a census that reads the specs
/// and dispatches nothing.
pub fn detached_spine_specs() -> Vec<ActionSpec> {
    let audit = Arc::new(AuditEmitter::new(
        fuz_testing::unreachable_pool(),
        Arc::default(),
    ));
    spine_specs(
        audit,
        Arc::new(NoopConnectionCloser),
        Arc::new(ConnectionRegistry::new()),
    )
}
