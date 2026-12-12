//! The room backdoors, built together.
//!
//! The overview is on [`create_testing_room_action_specs`].

use std::sync::Arc;

use fuz_actions::ActionSpec;
use fuz_realtime::RoomRegistry;

use crate::testing_room_evict::create_testing_room_evict_action_spec;

/// Build the room backdoors over `registry`, the one the binary's room verbs
/// run on: `_testing_room_evict` alone.
///
/// They let the cross suites drive what a consumer does to a room registry
/// after its own writes commit (evict seats and watches) on both spines
/// without a consumer's domain to drive it. A test binary mounting the room
/// verbs (`fuz_actions::room`) mounts these beside them; a binary without
/// rooms has no registry to drive and mounts none. Mirrors
/// `fuz_app`'s TS `create_testing_room_actions`, in the order of its
/// `ROOM_TESTING_BACKDOOR_METHODS`.
#[must_use]
pub fn create_testing_room_action_specs(registry: Arc<RoomRegistry>) -> Vec<ActionSpec> {
    vec![create_testing_room_evict_action_spec(registry)]
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_room_backdoors_in_order() {
        let registry = Arc::new(RoomRegistry::new(
            Arc::new(fuz_realtime::ConnectionRegistry::new()),
            fuz_realtime::RoomRegistryOptions::default(),
        ));
        let methods: Vec<_> = create_testing_room_action_specs(registry)
            .iter()
            .map(|spec| spec.method)
            .collect();
        assert_eq!(methods, ["_testing_room_evict"]);
    }
}
