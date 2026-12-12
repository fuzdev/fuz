//! The fan-out: notifications queued on the connection registry's
//! non-blocking sends, under the calling registry's lock (the lock order is
//! that registry, then the connection registry, which never calls back).
//! Nothing here waits: a recipient that cannot take a frame is closed for
//! the overflow by the connection registry.

use serde::Serialize;

use crate::connection::ConnectionId;
use crate::connection_registry::ConnectionRegistry;

/// Queues notifications for connections, never waiting.
#[derive(Clone, Copy)]
pub struct Fanout<'a>(pub &'a ConnectionRegistry);

impl Fanout<'_> {
    /// Queue `method` with `params` for each of `ids`. A frame that fails to
    /// serialize is logged by `fuz_http` and sent to no one.
    pub fn send<T: Serialize>(self, ids: &[ConnectionId], method: &str, params: &T) {
        if ids.is_empty() {
            return;
        }
        let frame = fuz_http::notification(method, params);
        if !frame.is_empty() {
            self.0.send_to_each(ids, frame);
        }
    }

    /// Queue a serialized `frame` for each of `ids`. Returns how many took it.
    pub fn send_frame(self, ids: &[ConnectionId], frame: String) -> usize {
        if ids.is_empty() {
            return 0;
        }
        self.0.send_to_each(ids, frame)
    }
}

/// `ids` sorted, each once: the connection registry sends an id listed twice
/// the frame twice.
pub fn recipients(ids: impl IntoIterator<Item = ConnectionId>) -> Vec<ConnectionId> {
    let mut ids: Vec<ConnectionId> = ids.into_iter().collect();
    ids.sort_unstable();
    ids.dedup();
    ids
}

/// Why a consumer's published frame can't be sent.
#[derive(Debug)]
pub enum FrameError {
    /// The method takes the registry's reserved prefix.
    ReservedMethod,
    /// The params failed to serialize.
    Serialize(serde_json::Error),
}

/// A consumer's published frame, `method` with `params`, refused when the
/// method starts with any of `reserved_prefixes` (the spine's own
/// notifications'), so a client never reads a published frame as one of the
/// spine's events.
pub fn publish_frame(
    reserved_prefixes: &[&str],
    method: &str,
    params: &impl Serialize,
) -> Result<String, FrameError> {
    if reserved_prefixes
        .iter()
        .any(|prefix| method.starts_with(prefix))
    {
        return Err(FrameError::ReservedMethod);
    }
    serde_json::to_string(&fuz_http::JsonrpcNotification {
        jsonrpc: fuz_http::JSONRPC_VERSION,
        method,
        params,
    })
    .map_err(FrameError::Serialize)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn recipients_sorts_and_dedupes() {
        let ids = [3, 1, 3, 2, 1].map(ConnectionId::new);
        assert_eq!(recipients(ids), [1, 2, 3].map(ConnectionId::new));
    }

    #[test]
    fn publish_frame_refuses_every_reserved_prefix() {
        let reserved = ["presence_", "room_"];
        for method in ["room_member_left", "presence_joined"] {
            assert!(
                matches!(
                    publish_frame(&reserved, method, &serde_json::json!({})),
                    Err(FrameError::ReservedMethod)
                ),
                "{method}"
            );
        }
        let frame = publish_frame(&reserved, "cord_event", &serde_json::json!({"a": 1}));
        assert_eq!(
            frame.ok().as_deref(),
            Some(r#"{"jsonrpc":"2.0","method":"cord_event","params":{"a":1}}"#)
        );
    }
}
