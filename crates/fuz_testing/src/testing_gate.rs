//! The test authorizers' gate, and the `_testing_room_gate` and
//! `_testing_presence_gate` action specs that drive it.
//!
//! The overview is on [`TestingGate`].

use std::collections::HashMap;
use std::sync::Arc;
use std::time::Duration;

use futures::channel::oneshot;
use fuz_actions::{ActionSpec, action_handler};
use fuz_http::{InputShape, JsonrpcError, invalid_input_params};
use parking_lot::Mutex;
use serde_json::{Value, json};

/// The key prefix that parks a test authorizer.
pub const TESTING_GATE_PREFIX: &str = "gate:";

/// How long a gate's `wait` waits for a request to park before it refuses.
/// Twin of `fuz_app`'s TS `TESTING_GATE_WAIT_TIMEOUT_MS`.
pub const TESTING_GATE_WAIT_TIMEOUT: Duration = Duration::from_millis(10_000);

/// The reason a gate's `wait` refuses with, as a `timeout`, when nothing
/// parked within [`TESTING_GATE_WAIT_TIMEOUT`]. Twin of `fuz_app`'s TS
/// `ERROR_TESTING_GATE_WAIT_TIMEOUT`.
pub const ERROR_TESTING_GATE_WAIT_TIMEOUT: &str = "testing_gate_wait_timeout";

/// The room gate's wire method.
const TESTING_ROOM_GATE_METHOD: &str = "_testing_room_gate";

/// The presence gate's wire method.
const TESTING_PRESENCE_GATE_METHOD: &str = "_testing_presence_gate";

/// Declared input keys — a strict object.
const TESTING_GATE_KEYS: &[&str] = &["gate", "op"];

/// Whether `name` names a gate: non-empty, without a `:`.
#[must_use]
pub fn is_testing_gate_name(name: &str) -> bool {
    !name.is_empty() && !name.contains(':')
}

/// Split a gated key, `gate:<name>:<rest>`, into its gate's name and the
/// rest, which the authorizer's other rules decide.
///
/// `None` for a key that isn't gated: a `gate:` key with an empty name or no
/// `:` after it is no gate, and its authorizer denies it. Twin of `fuz_app`'s
/// TS `split_testing_gate_key`.
#[must_use]
pub fn split_testing_gate_key(key: &str) -> Option<(&str, &str)> {
    key.strip_prefix(TESTING_GATE_PREFIX)?
        .split_once(':')
        .filter(|(name, _)| !name.is_empty())
}

/// One gate's parked requests, each by its id, and the `wait`s watching for
/// one.
#[derive(Default)]
struct GateEntry {
    parked: Vec<(u64, oneshot::Sender<()>)>,
    waiters: Vec<oneshot::Sender<()>>,
}

#[derive(Default)]
struct GateState {
    gates: HashMap<String, GateEntry>,
    next_id: u64,
}

impl GateState {
    fn prune(&mut self, name: &str) {
        if self
            .gates
            .get(name)
            .is_some_and(|entry| entry.parked.is_empty() && entry.waiters.is_empty())
        {
            self.gates.remove(name);
        }
    }
}

/// The gates of one registry's test authorizer. Twin of `fuz_app`'s TS
/// `TestingGate`.
///
/// A key `gate:<name>:<rest>` parks the authorizer that reads it until a
/// test releases `<name>`, so a cross case can land an eviction, a leave, a
/// move, or a close while a join, watch, or hold is in flight — between the
/// registry's reserve and its admit — on both spines.
///
/// A reference spine builds one gate per registry and hands it to both the
/// registry's test authorizer and its backdoor (`_testing_room_gate` from
/// [`crate::create_testing_room_action_specs`], `_testing_presence_gate`
/// from [`crate::create_testing_presence_action_specs`], `{gate, op}`): `wait`
/// answers `{parked}` once at least one request is parked on the gate,
/// refusing past [`TESTING_GATE_WAIT_TIMEOUT`] (`timeout`, reason
/// [`ERROR_TESTING_GATE_WAIT_TIMEOUT`]); `release` releases every request
/// parked on it at that moment and answers `{released}`.
///
/// A parked request holds its pooled client and no transaction. Its future
/// dropped — its socket closed, so the request with it — it stops counting
/// as parked, where a TS request parked when its socket closes stays parked
/// until released; a case reads no release count after a close.
#[derive(Default)]
pub struct TestingGate {
    state: Mutex<GateState>,
}

impl std::fmt::Debug for TestingGate {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TestingGate").finish_non_exhaustive()
    }
}

/// Un-parks a request whose future is dropped before its release.
struct ParkGuard<'a> {
    gate: &'a TestingGate,
    name: &'a str,
    id: u64,
}

impl Drop for ParkGuard<'_> {
    fn drop(&mut self) {
        let mut state = self.gate.state.lock();
        if let Some(entry) = state.gates.get_mut(self.name) {
            entry.parked.retain(|(id, _)| *id != self.id);
        }
        state.prune(self.name);
    }
}

impl TestingGate {
    /// A gate with nothing parked.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Park until `name` is released. Dropped before then, the request stops
    /// counting as parked.
    pub async fn park(&self, name: &str) {
        let (sender, receiver) = oneshot::channel();
        let id = {
            let mut state = self.state.lock();
            let id = state.next_id;
            state.next_id += 1;
            let entry = state.gates.entry(name.to_owned()).or_default();
            entry.parked.push((id, sender));
            for waiter in entry.waiters.drain(..) {
                let _ = waiter.send(());
            }
            id
        };
        let _guard = ParkGuard {
            gate: self,
            name,
            id,
        };
        // a release sends; a reset that drops the sender releases too
        let _ = receiver.await;
    }

    /// How many requests are parked on `name` now.
    #[must_use]
    pub fn parked(&self, name: &str) -> usize {
        self.state
            .lock()
            .gates
            .get(name)
            .map_or(0, |entry| entry.parked.len())
    }

    /// Answer once at least one request is parked on `name`, with how many
    /// are parked then.
    ///
    /// # Errors
    ///
    /// `timeout` with [`ERROR_TESTING_GATE_WAIT_TIMEOUT`] when none parks
    /// within [`TESTING_GATE_WAIT_TIMEOUT`].
    pub async fn wait(&self, name: &str) -> Result<usize, JsonrpcError> {
        let deadline = tokio::time::Instant::now() + TESTING_GATE_WAIT_TIMEOUT;
        loop {
            let receiver = {
                let mut state = self.state.lock();
                let entry = state.gates.entry(name.to_owned()).or_default();
                if !entry.parked.is_empty() {
                    return Ok(entry.parked.len());
                }
                entry.waiters.retain(|waiter| !waiter.is_canceled());
                let (sender, receiver) = oneshot::channel();
                entry.waiters.push(sender);
                receiver
            };
            if tokio::time::timeout_at(deadline, receiver).await.is_err() {
                let mut state = self.state.lock();
                if let Some(entry) = state.gates.get_mut(name) {
                    entry.waiters.retain(|waiter| !waiter.is_canceled());
                }
                state.prune(name);
                drop(state);
                return Err(JsonrpcError {
                    data: Some(json!({ "reason": ERROR_TESTING_GATE_WAIT_TIMEOUT })),
                    ..fuz_http::timeout(&format!("nothing parked on gate {name}"))
                });
            }
            // woken by a park; loop, since that request may be gone already
        }
    }

    /// Release every request parked on `name` now; one parking later waits
    /// for the next release. Returns how many it released.
    pub fn release(&self, name: &str) -> usize {
        let parked = {
            let mut state = self.state.lock();
            let parked = state
                .gates
                .get_mut(name)
                .map_or_else(Vec::new, |entry| std::mem::take(&mut entry.parked));
            state.prune(name);
            parked
        };
        parked
            .into_iter()
            .filter_map(|(_, sender)| sender.send(()).ok())
            .count()
    }

    /// Release every gate, for `_testing_reset`, so no request stays parked
    /// past its test.
    pub fn release_all(&self) {
        let names: Vec<String> = self.state.lock().gates.keys().cloned().collect();
        for name in names {
            self.release(&name);
        }
    }
}

/// What a gate backdoor does.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum GateOp {
    Wait,
    Release,
}

/// Read `params` as the twin's `TestingGateInput` reads it: a strict
/// `{gate, op}`, `gate` a gate's name, `op` `"wait"` or `"release"`.
fn parse_input(params: &Value) -> Result<(String, GateOp), JsonrpcError> {
    if !params.is_object() {
        return Err(invalid_input_params("params must be an object", None));
    }
    fuz_http::reject_unknown_keys(params, TESTING_GATE_KEYS)?;
    let gate = fuz_http::parse_str_param(params, "gate")?;
    if !is_testing_gate_name(gate) {
        return Err(invalid_input_params(
            "gate must be non-empty without a \":\"",
            None,
        ));
    }
    let op = match params.get("op").and_then(Value::as_str) {
        Some("wait") => GateOp::Wait,
        Some("release") => GateOp::Release,
        _ => {
            return Err(invalid_input_params(
                "op must be \"wait\" or \"release\"",
                None,
            ));
        }
    };
    Ok((gate.to_owned(), op))
}

/// A gate backdoor named `method` over `gate`.
fn create_testing_gate_action_spec(method: &'static str, gate: Arc<TestingGate>) -> ActionSpec {
    let handler = action_handler(move |params, _ctx| {
        let gate = Arc::clone(&gate);
        Box::pin(async move {
            let (name, op) = parse_input(&params)?;
            Ok(match op {
                GateOp::Wait => json!({ "parked": gate.wait(&name).await? }),
                GateOp::Release => json!({ "released": gate.release(&name) }),
            })
        })
    });

    ActionSpec::read_only(
        method,
        crate::TESTING_ACTION_AUTH,
        InputShape::Object,
        handler,
    )
}

/// Build the `_testing_room_gate` action spec over `gate`, the one the
/// binary's test room authorizer parks a `gate:<name>:<rest>` room on.
///
/// `wait` answers `{parked}` once a join or watch is parked on the named
/// gate; `release` releases every one parked on it now and answers
/// `{released}` ([`TestingGate`]). So the rooms suite lands an eviction, a
/// leave, a move, or a close while a join is in flight on both spines. Built
/// only by [`crate::create_testing_room_action_specs`], with the other room
/// backdoors.
///
/// ## Wire
///
/// Params, a strict object `{gate, op}`: `gate` a gate's name (non-empty, no
/// `:`), `op` `"wait"` or `"release"`. Anything else is `invalid_params` with
/// no reason, as the TS twin's input schema refuses it.
///
/// Without side effects: the gate is memory. Gated on the daemon-token
/// credential, matching `_testing_reset`. Mirrors `fuz_app`'s TS
/// `_testing_room_gate`.
#[must_use]
pub fn create_testing_room_gate_action_spec(gate: Arc<TestingGate>) -> ActionSpec {
    create_testing_gate_action_spec(TESTING_ROOM_GATE_METHOD, gate)
}

/// Build the `_testing_presence_gate` action spec over `gate`, the one the
/// binary's test presence authorizer parks a batch naming a
/// `gate:<name>:<rest>` set on — [`create_testing_room_gate_action_spec`]'s
/// wire, for the presence suite. Built only by
/// [`crate::create_testing_presence_action_specs`]. Mirrors `fuz_app`'s TS
/// `_testing_presence_gate`.
#[must_use]
pub fn create_testing_presence_gate_action_spec(gate: Arc<TestingGate>) -> ActionSpec {
    create_testing_gate_action_spec(TESTING_PRESENCE_GATE_METHOD, gate)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_gated_key_splits_into_its_name_and_its_rest() {
        for (key, expected) in [
            ("gate:g1:open:a", Some(("g1", "open:a"))),
            ("gate:g1:", Some(("g1", ""))),
            ("gate:g1:gate:g2:open:a", Some(("g1", "gate:g2:open:a"))),
            ("gate::open:a", None),
            ("gate:g1", None),
            ("gate:", None),
            ("open:a", None),
            ("gates:g1:open:a", None),
        ] {
            assert_eq!(split_testing_gate_key(key), expected, "{key}");
        }
    }

    #[test]
    fn the_gate_input_is_strict() {
        assert_eq!(
            parse_input(&json!({"gate": "g1", "op": "wait"})).unwrap(),
            ("g1".to_owned(), GateOp::Wait)
        );
        assert_eq!(
            parse_input(&json!({"gate": "g1", "op": "release"})).unwrap(),
            ("g1".to_owned(), GateOp::Release)
        );
        for params in [
            json!({"gate": "", "op": "wait"}),
            json!({"gate": "a:b", "op": "wait"}),
            json!({"gate": "g1", "op": "open"}),
            json!({"gate": "g1"}),
            json!({"op": "wait"}),
            json!({"gate": "g1", "op": "wait", "x": 1}),
            json!({"gate": 1, "op": "wait"}),
            json!(null),
        ] {
            assert!(parse_input(&params).is_err(), "{params}");
        }
    }

    #[tokio::test]
    async fn a_release_frees_what_is_parked_then_and_a_wait_answers_once_one_parks() {
        let gate = Arc::new(TestingGate::new());
        let waited = {
            let gate = Arc::clone(&gate);
            tokio::spawn(async move { gate.wait("g1").await })
        };
        let first = {
            let gate = Arc::clone(&gate);
            tokio::spawn(async move { gate.park("g1").await })
        };
        assert_eq!(waited.await.unwrap().unwrap(), 1);
        assert_eq!(gate.wait("g1").await.unwrap(), 1);
        let second = {
            let gate = Arc::clone(&gate);
            tokio::spawn(async move { gate.park("g1").await })
        };
        let other = {
            let gate = Arc::clone(&gate);
            tokio::spawn(async move { gate.park("g2").await })
        };
        while gate.parked("g1") < 2 || gate.parked("g2") < 1 {
            tokio::task::yield_now().await;
        }
        assert_eq!(gate.release("g1"), 2);
        first.await.unwrap();
        second.await.unwrap();
        assert_eq!(gate.parked("g1"), 0);
        assert_eq!(gate.release("g1"), 0);
        assert_eq!(gate.parked("g2"), 1);
        gate.release_all();
        other.await.unwrap();
        assert_eq!(gate.parked("g2"), 0);
    }

    #[tokio::test]
    async fn a_dropped_park_stops_counting() {
        let gate = Arc::new(TestingGate::new());
        let parked = {
            let gate = Arc::clone(&gate);
            tokio::spawn(async move { gate.park("g1").await })
        };
        assert_eq!(gate.wait("g1").await.unwrap(), 1);
        parked.abort();
        let _ = parked.await;
        assert_eq!(gate.parked("g1"), 0);
        assert_eq!(gate.release("g1"), 0);
    }

    #[tokio::test(start_paused = true)]
    async fn a_wait_with_nothing_parked_refuses_as_a_timeout() {
        let gate = TestingGate::new();
        let error = gate.wait("g1").await.unwrap_err();
        assert_eq!(error.code, fuz_http::JsonrpcErrorCode::Timeout);
        assert_eq!(
            error.data,
            Some(json!({"reason": ERROR_TESTING_GATE_WAIT_TIMEOUT}))
        );
        // the timed-out wait is forgotten
        assert!(gate.state.lock().gates.is_empty());
    }
}
