//! What an eviction names: an actor, a key (a room or a presence set), a
//! scope, or an actor within one of those — and whether it names a holding
//! (a seat, a hold, a watch) of an actor, admitted under a scope, at a key.
//!
//! A registry's public target converts into [`EvictTarget`] borrowing its
//! parts, so the watchers ([`super::watchers::Watchers::matching`]) and the
//! registry's own holdings match it the same way. The work in flight has its
//! own rules ([`super::flight::Flight::evict`]).

use uuid::Uuid;

use crate::realtime_scope::RealtimeScope;

/// What an eviction removes, over a registry's key `K`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EvictTarget<'a, K> {
    /// Every holding of an actor.
    Actor(Uuid),
    /// An actor's holdings admitted under one scope.
    ActorInScope {
        actor_id: Uuid,
        scope: &'a RealtimeScope,
    },
    /// An actor's holdings at one key, whatever their scope.
    ActorInKey { actor_id: Uuid, key: &'a K },
    /// Every holding at a key.
    Key(&'a K),
    /// Every holding admitted under a scope.
    Scope(&'a RealtimeScope),
}

impl<K: PartialEq> EvictTarget<'_, K> {
    /// Whether the target names a holding of `actor_id`, admitted under
    /// `scope`, at `key`.
    pub fn matches(&self, actor_id: Uuid, scope: Option<&RealtimeScope>, key: &K) -> bool {
        match *self {
            Self::Actor(target_actor) => actor_id == target_actor,
            Self::ActorInScope {
                actor_id: target_actor,
                scope: target_scope,
            } => actor_id == target_actor && scope == Some(target_scope),
            Self::ActorInKey {
                actor_id: target_actor,
                key: target_key,
            } => actor_id == target_actor && key == target_key,
            Self::Key(target_key) => key == target_key,
            Self::Scope(target_scope) => scope == Some(target_scope),
        }
    }

    /// The one key the target names, or `None` when it names none.
    pub const fn key(&self) -> Option<&K> {
        match *self {
            Self::ActorInKey { key, .. } | Self::Key(key) => Some(key),
            Self::Actor(_) | Self::ActorInScope { .. } | Self::Scope(_) => None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn matches_by_actor_key_and_scope() {
        let actor = Uuid::new_v4();
        let other = Uuid::new_v4();
        let scope = RealtimeScope::new("group");
        let elsewhere = RealtimeScope::new("elsewhere");
        let key = "a";
        let target = EvictTarget::ActorInScope {
            actor_id: actor,
            scope: &scope,
        };
        assert!(target.matches(actor, Some(&scope), &key));
        assert!(!target.matches(actor, Some(&elsewhere), &key));
        assert!(!target.matches(actor, None, &key));
        assert!(!target.matches(other, Some(&scope), &key));
        assert!(EvictTarget::Scope(&scope).matches(other, Some(&scope), &"b"));
        assert!(!EvictTarget::Scope(&scope).matches(other, None, &key));
        assert!(EvictTarget::Key(&key).matches(other, None, &key));
        assert!(!EvictTarget::Key(&key).matches(other, None, &"b"));
        let in_key = EvictTarget::ActorInKey {
            actor_id: actor,
            key: &key,
        };
        assert!(in_key.matches(actor, Some(&elsewhere), &key));
        assert!(!in_key.matches(actor, None, &"b"));
        assert!(!in_key.matches(other, None, &key));
        assert!(EvictTarget::<&str>::Actor(actor).matches(actor, None, &key));
    }

    #[test]
    fn key_is_the_one_key_named() {
        let scope = RealtimeScope::new("group");
        let key = "a";
        assert_eq!(EvictTarget::Key(&key).key(), Some(&key));
        let in_key = EvictTarget::ActorInKey {
            actor_id: Uuid::new_v4(),
            key: &key,
        };
        assert_eq!(in_key.key(), Some(&key));
        assert_eq!(EvictTarget::<&str>::Actor(Uuid::new_v4()).key(), None);
        assert_eq!(EvictTarget::<&str>::Scope(&scope).key(), None);
    }
}
