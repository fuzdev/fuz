//! Pins that a write the client is not taking freezes nothing else on its
//! connection: handlers finish, cancels are read, responses wait in the byte
//! budget, and none is lost or reordered.

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use axum::extract::ws::Message;
use futures::channel::mpsc;
use futures_util::{Sink, StreamExt};
use serde_json::{Value, json};
use tokio_util::sync::CancellationToken;

use super::shutdown::StalledSink;
use crate::connection::{CloseReason, Connection};
use crate::connection_registry::ConnectionRegistry;
use crate::peer::PendingPeerRequests;
use crate::ws_close_codes::WS_CLOSE_SESSION_REVOKED;
use crate::ws_endpoint::{
    OWED_REPLY_BYTES, WS_CLOSE_WRITE_TIMEOUT, WS_WRITE_STALL_TIMEOUT, WsDispatchFn, WsLoopOptions,
    run_ws_loop,
};

/// A sink that takes frames but flushes none until `open` is cancelled.
struct GateSink {
    written: mpsc::UnboundedSender<Message>,
    taken: Vec<Message>,
    open: CancellationToken,
    wait: Option<std::pin::Pin<Box<tokio_util::sync::WaitForCancellationFutureOwned>>>,
}

impl Sink<Message> for GateSink {
    type Error = axum::Error;
    fn poll_ready(
        self: std::pin::Pin<&mut Self>,
        _cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Result<(), Self::Error>> {
        std::task::Poll::Ready(Ok(()))
    }
    fn start_send(mut self: std::pin::Pin<&mut Self>, item: Message) -> Result<(), Self::Error> {
        self.taken.push(item);
        Ok(())
    }
    fn poll_flush(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Result<(), Self::Error>> {
        let open = self.open.clone();
        let wait = self
            .wait
            .get_or_insert_with(|| Box::pin(open.cancelled_owned()));
        std::task::ready!(wait.as_mut().poll(cx));
        self.wait = None;
        for frame in std::mem::take(&mut self.taken) {
            self.written.unbounded_send(frame).expect("test reads");
        }
        std::task::Poll::Ready(Ok(()))
    }
    fn poll_close(
        self: std::pin::Pin<&mut Self>,
        _cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Result<(), Self::Error>> {
        std::task::Poll::Ready(Ok(()))
    }
}

struct Harness {
    registry: Arc<ConnectionRegistry>,
    conn: Connection,
    client_tx: mpsc::UnboundedSender<Result<Message, axum::Error>>,
    task: tokio::task::JoinHandle<()>,
    finished: Arc<AtomicUsize>,
}

/// `work` answers `reply_bytes` of text after 10 ms, `stream` queues a frame to
/// its own connection first, `burst` a run of them, `now` answers at once,
/// `hold` runs until cancelled, `stay` until dropped.
fn start<S>(sink: S, budget: usize, reply_bytes: usize) -> Harness
where
    S: Sink<Message> + Unpin + Send + 'static,
{
    start_with(
        sink,
        budget,
        reply_bytes,
        WsLoopOptions::new(Arc::default(), fuz_http::InboundBytesBudget::new()),
    )
}

/// [`start`] with the loop's options.
fn start_with<S>(sink: S, budget: usize, reply_bytes: usize, options: WsLoopOptions) -> Harness
where
    S: Sink<Message> + Unpin + Send + 'static,
{
    let registry = Arc::new(ConnectionRegistry::new());
    let (notify_tx, notify_rx) = crate::connection_channel(budget);
    let conn = registry.add_connection(
        notify_tx,
        crate::ConnectionIdentity::default(),
        CancellationToken::new(),
    );
    let finished = Arc::new(AtomicUsize::new(0));
    let dispatch: WsDispatchFn = Arc::new({
        let finished = Arc::clone(&finished);
        move |input| {
            let finished = Arc::clone(&finished);
            Box::pin(async move {
                if input.method == "stay" {
                    tokio::time::sleep(Duration::from_millis(300)).await;
                } else if input.method == "hold" {
                    input.signal.cancelled().await;
                } else if input.method != "now" && input.method != "burst" {
                    tokio::time::sleep(Duration::from_millis(10)).await;
                }
                if input.method == "stream" {
                    (input.notify)("progress", input.request_id);
                }
                if input.method == "burst" {
                    for _ in 0..3 {
                        (input.notify)("progress", &json!("x".repeat(200)));
                    }
                }
                input.reply_owed.mark();
                finished.fetch_add(1, Ordering::SeqCst);
                Some(json!({"id": input.request_id, "result": "r".repeat(reply_bytes)}).to_string())
            })
        }
    });
    let (client_tx, server_rx) = mpsc::unbounded();
    let task = tokio::spawn(run_ws_loop(
        sink,
        server_rx,
        Arc::clone(&registry),
        conn.clone(),
        notify_rx,
        Arc::new(PendingPeerRequests::new(8)),
        dispatch,
        options,
    ));
    Harness {
        registry,
        conn,
        client_tx,
        task,
        finished,
    }
}

impl Harness {
    fn send(&self, frame: &Value) {
        self.client_tx
            .unbounded_send(Ok(Message::Text(frame.to_string().into())))
            .expect("loop reads");
    }
    fn request(&self, method: &str, id: u64) {
        self.send(&json!({"jsonrpc": "2.0", "id": id, "method": method}));
    }
    fn finished(&self) -> usize {
        self.finished.load(Ordering::SeqCst)
    }
}

fn gate() -> (
    GateSink,
    CancellationToken,
    mpsc::UnboundedReceiver<Message>,
) {
    let (written, rx) = mpsc::unbounded();
    let open = CancellationToken::new();
    let sink = GateSink {
        written,
        taken: Vec::new(),
        open: open.clone(),
        wait: None,
    };
    (sink, open, rx)
}

async fn next(rx: &mut mpsc::UnboundedReceiver<Message>) -> Option<Value> {
    match tokio::time::timeout(Duration::from_secs(1), rx.next())
        .await
        .ok()??
    {
        Message::Text(text) => Some(serde_json::from_str(&text).expect("JSON")),
        Message::Close(frame) => Some(json!({"close": frame.map(|f| f.code)})),
        other => panic!("unexpected {other:?}"),
    }
}

const ROOMY: usize = 1 << 20;

#[tokio::test(start_paused = true)]
async fn handlers_finish_and_cancels_are_read_behind_a_stalled_write() {
    let harness = start(StalledSink::default(), ROOMY, 1);
    harness.request("work", 1);
    harness.request("hold", 2);
    tokio::time::sleep(Duration::from_millis(1)).await;
    assert!(harness.registry.send_to(harness.conn.id, "stalls"));
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert_eq!(harness.finished(), 1, "the handler in flight finished");
    // read while the write is pending
    harness.request("work", 3);
    harness.send(&json!({"jsonrpc": "2.0", "method": "cancel", "params": {"request_id": 2}}));
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert_eq!(harness.finished(), 3);
    assert!(!harness.task.is_finished());
}

#[tokio::test(start_paused = true)]
async fn responses_behind_a_stalled_write_are_held_to_the_byte_budget() {
    let harness = start(StalledSink::default(), 1024, 400);
    assert!(harness.registry.send_to(harness.conn.id, "stalls"));
    tokio::time::sleep(Duration::from_millis(1)).await;
    harness.request("work", 1);
    harness.request("work", 2);
    tokio::time::sleep(Duration::from_millis(50)).await;
    assert!(harness.registry.is_registered(harness.conn.id), "both fit");
    harness.request("work", 3);
    tokio::time::sleep(Duration::from_millis(50)).await;
    assert_eq!(
        harness.conn.close_reason.get(),
        Some(&CloseReason::OutboundOverflow)
    );
    tokio::time::timeout(Duration::from_secs(2), harness.task)
        .await
        .expect("cut at the close bound")
        .expect("loop");
}

#[tokio::test(start_paused = true)]
async fn refusals_behind_a_stalled_write_are_held_to_the_byte_budget() {
    let harness = start(StalledSink::default(), 1024, 1);
    assert!(harness.registry.send_to(harness.conn.id, "stalls"));
    tokio::time::sleep(Duration::from_millis(1)).await;
    for _ in 0..64 {
        harness
            .client_tx
            .unbounded_send(Ok(Message::Text("not json".into())))
            .expect("loop reads");
    }
    tokio::time::sleep(Duration::from_millis(50)).await;
    assert_eq!(
        harness.conn.close_reason.get(),
        Some(&CloseReason::OutboundOverflow)
    );
}

#[tokio::test(start_paused = true)]
async fn responses_keep_their_order_behind_a_stalled_write() {
    let (sink, open, mut rx) = gate();
    let harness = start(sink, ROOMY, 1);
    assert!(harness.registry.send_to(harness.conn.id, r#""first""#));
    tokio::time::sleep(Duration::from_millis(1)).await;
    for id in 1..=3 {
        harness.request("stream", id);
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    open.cancel();
    assert_eq!(next(&mut rx).await, Some(json!("first")));
    for id in 1..=3 {
        assert_eq!(next(&mut rx).await.expect("progress")["method"], "progress");
        assert_eq!(next(&mut rx).await.expect("response")["id"], id);
    }
}

/// A burst of responses past the budget, on a socket that takes them: nothing
/// waits, so nothing overflows.
#[tokio::test]
async fn a_burst_on_a_writable_socket_is_not_an_overflow() {
    for _ in 0..50 {
        let (tx, mut rx) = mpsc::unbounded();
        let harness = start(tx, 1024, 400);
        for id in 0..100 {
            harness.request("now", id);
        }
        for _ in 0..100 {
            assert!(next(&mut rx).await.expect("response")["id"].is_u64());
        }
        assert!(harness.conn.close_reason.get().is_none());
    }
}

/// The same for refusals, which are queued from the read arm.
#[tokio::test]
async fn a_burst_of_refusals_on_a_writable_socket_is_not_an_overflow() {
    for _ in 0..50 {
        let (tx, mut rx) = mpsc::unbounded();
        let harness = start(tx, 1024, 1);
        for _ in 0..200 {
            harness
                .client_tx
                .unbounded_send(Ok(Message::Text("not json".into())))
                .expect("loop reads");
        }
        for _ in 0..200 {
            assert!(next(&mut rx).await.expect("refusal")["error"].is_object());
        }
        assert!(harness.conn.close_reason.get().is_none());
    }
}

/// A finished response waiting behind a slow write is owed: a revocation
/// discards the queue, and it is still written ahead of the 4001.
#[tokio::test(start_paused = true)]
async fn an_owed_response_queued_behind_a_write_survives_a_revocation() {
    let (sink, open, mut rx) = gate();
    let harness = start(sink, ROOMY, 1);
    assert!(harness.registry.send_to(harness.conn.id, r#""first""#));
    tokio::time::sleep(Duration::from_millis(1)).await;
    harness.request("stream", 1);
    tokio::time::sleep(Duration::from_millis(50)).await;
    harness.registry.remove_connection(harness.conn.id);
    tokio::time::sleep(Duration::from_millis(100)).await;
    open.cancel();
    assert_eq!(next(&mut rx).await, Some(json!("first")));
    assert_eq!(next(&mut rx).await.expect("the response")["id"], 1);
    assert_eq!(
        next(&mut rx).await,
        Some(json!({"close": WS_CLOSE_SESSION_REVOKED}))
    );
}

/// The write's deadline is its own, not the wait's: a client that keeps talking
/// while it takes nothing turns the loop many times and is still cut at 10 s,
/// with what was queued behind the write never offered.
#[tokio::test(start_paused = true)]
async fn a_chatty_client_does_not_extend_the_write_deadline() {
    let sink = StalledSink::default();
    let offered = Arc::clone(&sink.offered);
    let mut harness = start(sink, ROOMY, 1);
    let started = tokio::time::Instant::now();
    assert!(harness.registry.send_to(harness.conn.id, "stalls"));
    assert!(harness.registry.send_to(harness.conn.id, "behind it"));
    for id in 0..3 {
        tokio::time::sleep(Duration::from_secs(3)).await;
        harness.request("work", id);
    }
    tokio::time::timeout(Duration::from_secs(60), &mut harness.task)
        .await
        .expect("the deadline ends it")
        .expect("loop");
    assert_eq!(started.elapsed(), WS_WRITE_STALL_TIMEOUT);
    assert_eq!(offered.lock().expect("offered").len(), 1);
}

/// A close mid-write stops the handlers at once, and a client that keeps
/// talking does not extend its bound.
#[tokio::test(start_paused = true)]
async fn a_close_mid_write_stops_the_handlers_and_keeps_its_bound() {
    let mut harness = start(StalledSink::default(), ROOMY, 1);
    assert!(harness.registry.send_to(harness.conn.id, "stalls"));
    harness.request("stay", 1);
    tokio::time::sleep(Duration::from_millis(50)).await;
    let closed = tokio::time::Instant::now();
    fuz_http::ShutdownCloser::close_all_connections(&*harness.registry);
    // silent past the handler's end, so only the close can have stopped it
    tokio::time::sleep(Duration::from_millis(400)).await;
    assert_eq!(harness.finished(), 0, "no handler ran on past the close");
    for id in 2..6 {
        let frame = json!({"jsonrpc": "2.0", "id": id, "method": "now"});
        let _ = harness
            .client_tx
            .unbounded_send(Ok(Message::Text(frame.to_string().into())));
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert_eq!(harness.finished(), 0, "nothing read after the close runs");
    tokio::time::timeout(Duration::from_secs(60), &mut harness.task)
        .await
        .expect("the close bound ends it")
        .expect("loop");
    assert_eq!(closed.elapsed(), WS_CLOSE_WRITE_TIMEOUT);
}

/// A response already written is owed nothing at a revocation.
#[tokio::test(start_paused = true)]
async fn a_written_response_is_not_written_again_at_a_revocation() {
    let (tx, mut rx) = mpsc::unbounded();
    let harness = start(tx, ROOMY, 1);
    for id in 1..=2 {
        harness.request("stream", id);
        assert_eq!(next(&mut rx).await.expect("progress")["method"], "progress");
        assert_eq!(next(&mut rx).await.expect("response")["id"], id);
    }
    harness.registry.remove_connection(harness.conn.id);
    assert_eq!(
        next(&mut rx).await,
        Some(json!({"close": WS_CLOSE_SESSION_REVOKED}))
    );
}

/// Owed responses behind a write go out once each, oldest first, held to the
/// newest [`OWED_REPLY_BYTES`].
#[tokio::test(start_paused = true)]
async fn owed_responses_keep_their_order_and_their_byte_bound() {
    for (reply_bytes, kept) in [
        (1, vec![1, 2, 3]),
        (OWED_REPLY_BYTES / 2 - 100, vec![2, 3]),
        (OWED_REPLY_BYTES * 2, vec![3]),
    ] {
        let (sink, open, mut rx) = gate();
        let harness = start(sink, 1 << 22, reply_bytes);
        assert!(harness.registry.send_to(harness.conn.id, r#""first""#));
        tokio::time::sleep(Duration::from_millis(1)).await;
        for id in 1..=3 {
            harness.request("work", id);
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        harness.registry.remove_connection(harness.conn.id);
        tokio::time::sleep(Duration::from_millis(50)).await;
        open.cancel();
        assert_eq!(next(&mut rx).await, Some(json!("first")));
        for id in kept {
            assert_eq!(next(&mut rx).await.expect("response")["id"], id);
        }
        assert_eq!(
            next(&mut rx).await,
            Some(json!({"close": WS_CLOSE_SESSION_REVOKED})),
            "{reply_bytes}"
        );
    }
}

/// What a handler queued in the poll that finished it is written before its
/// response is charged.
#[tokio::test]
async fn a_burst_and_its_response_are_not_charged_together() {
    for _ in 0..50 {
        let (tx, mut rx) = mpsc::unbounded();
        let harness = start(tx, 1024, 400);
        harness.request("burst", 1);
        for _ in 0..3 {
            assert_eq!(next(&mut rx).await.expect("progress")["method"], "progress");
        }
        assert_eq!(next(&mut rx).await.expect("response")["id"], 1);
        assert!(harness.conn.close_reason.get().is_none());
    }
}

/// A loop that ends itself mid-write finishes the frame, then closes.
#[tokio::test(start_paused = true)]
async fn a_receive_timeout_mid_write_finishes_the_write_then_closes() {
    let (sink, open, mut rx) = gate();
    let mut options = WsLoopOptions::new(Arc::default(), fuz_http::InboundBytesBudget::new());
    options.receive_timeout = Some(Duration::from_secs(2));
    let harness = start_with(sink, ROOMY, 1, options);
    assert!(harness.registry.send_to(harness.conn.id, r#""first""#));
    tokio::time::sleep(Duration::from_millis(2500)).await;
    open.cancel();
    assert_eq!(next(&mut rx).await, Some(json!("first")));
    assert_eq!(
        next(&mut rx).await,
        Some(json!({"close": crate::WS_CLOSE_SERVER_HEARTBEAT_TIMEOUT}))
    );
}
