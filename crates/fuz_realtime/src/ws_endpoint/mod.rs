//! WS upgrade + dispatch loop primitive.
//!
//! The transport "bones" — origin / auth resolution happens in the
//! consumer's axum handler (before calling [`run_ws_connection`]);
//! parsing, classification, the `select!` loop, and revocation-aware
//! close are owned here. The per-request `perform_action` dispatch
//! body lives in `fuz_actions` — this crate exposes a
//! callback hook so the realtime crate stays free of action-spec
//! knowledge.
//!
//! An upgrade the consumer's handler refuses at admission is closed here
//! too: [`refuse_upgrade`] writes the [`UpgradeRefusal`]'s close frame (4001,
//! 4006, 1001, or 1011) and lingers briefly, so the client reads the code, not
//! a reset.
//!
//! Three shape decisions:
//!
//! 1. **Connection state owned by [`ConnectionRegistry`]**, not by the
//!    consumer's app struct.
//! 2. **Dispatch via consumer-supplied [`WsDispatchFn`]** — closure
//!    over the consumer's action registry; the WS loop only knows
//!    "give me wire text for this classified request, please."
//! 3. **`signal` cancellation propagated through the registry** so
//!    audit-driven revocation cancels streaming handlers without the
//!    WS loop needing to observe revocation directly (already wired
//!    through the `ConnectionRegistry::close_connections` path via the per-
//!    connection token stored in `ConnectionInfo.signal`).

use std::collections::VecDeque;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, OnceLock};
use std::task::{Context, Poll, ready};
use std::time::Duration;

use axum::extract::ws::{CloseFrame, Message, Utf8Bytes};
use futures::future::BoxFuture;
use futures::stream::FuturesUnordered;
use futures_util::{Sink, SinkExt, Stream, StreamExt};
use serde::Deserialize;
use serde_json::Value;
use tokio_util::sync::CancellationToken;

use fuz_http::{
    BackgroundWrites, Classified, INBOUND_BYTES_BUDGET_PER_CONNECTION_MIN, InboundBytesBudget,
    SHUTDOWN_CLOSE_TIMEOUT, classify, count_json_tokens, error_response, inbound_charge,
    jsonrpc_error,
};

use crate::connection::{CloseReason, Connection, ConnectionReceiver, NotAdmitted};
use crate::connection_registry::ConnectionRegistry;
use crate::credential_deadline::credential_deadline_reached;
use crate::notify::ws_notify_for_connection;
use crate::peer::{DEFAULT_PEER_REQUEST_TIMEOUT, PendingPeerRequests, log_unmatched_response};
use crate::ws_close_codes::{
    WS_CLOSE_CONNECTION_LIMIT, WS_CLOSE_CONNECTION_LIMIT_REASON,
    WS_CLOSE_CONNECTION_UNREGISTERED_REASON, WS_CLOSE_CREDENTIAL_EXPIRED_REASON,
    WS_CLOSE_GOING_AWAY, WS_CLOSE_GOING_AWAY_REASON, WS_CLOSE_INTERNAL_ERROR,
    WS_CLOSE_INTERNAL_ERROR_REASON, WS_CLOSE_MESSAGE_TOO_BIG, WS_CLOSE_MESSAGE_TOO_BIG_REASON,
    WS_CLOSE_OUTBOUND_OVERFLOW, WS_CLOSE_OUTBOUND_OVERFLOW_REASON, WS_CLOSE_PERMISSION_REVOKED,
    WS_CLOSE_PERMISSION_REVOKED_REASON, WS_CLOSE_SERVER_HEARTBEAT_TIMEOUT,
    WS_CLOSE_SERVER_HEARTBEAT_TIMEOUT_REASON, WS_CLOSE_SESSION_REVOKED,
    WS_CLOSE_SESSION_REVOKED_REASON,
};
use crate::ws_signals::PendingRequestSignals;
use crate::ws_socket::WsSocket;

/// The `cancel` protocol method's wire name.
///
/// The frontend sends `{jsonrpc, method: "cancel", params: {request_id}}` — a
/// JSON-RPC **notification**, no `id` — to abort an in-flight request on the
/// same socket. Mirrors `fuz_app/src/lib/actions/cancel.ts`.
///
/// `cancel` is owned by the read loop, not by a handler: the
/// `{request_id → cancellation token}` map lives here
/// ([`run_ws_connection`]), which intercepts the notification and fires only
/// the named request's child token. An unknown / already-completed id and
/// malformed params are silent no-ops, and no frame is ever written back — a
/// notification has no id to answer on.
///
/// So the method is deliberately **absent from every action registry**, the
/// dispatch map on both transports: a `cancel` carrying an `id` is a client
/// error and answers `method_not_found`, on WS and over HTTP POST alike. The
/// twin lands in the same place from the other direction: the TS
/// `cancel_action_spec` is `kind: 'remote_notification'`, and
/// `compile_action_registry` admits only `request_response` specs into
/// `action_map`.
pub const CANCEL_METHOD: &str = "cancel";

/// Params of a `cancel` notification — `{request_id: <string|number>}`.
///
/// Twin of the TS `CancelNotificationParams`, an
/// `object({request_id: JsonrpcRequestId})`, so the strictness
/// matches on both halves: `deny_unknown_fields` refuses an extra key the
/// way `object` does, a missing `request_id` refuses outright, and
/// the id's own string|number shape is checked when it is keyed (see
/// `PendingRequestSignals::cancel`). A frame that fails any of these names
/// no request and is dropped, exactly as the twin's parse failure
/// path does.
#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct CancelParams {
    request_id: Value,
}

/// Apply an inbound client **notification** (a frame with a `method` and no
/// `id`), returning whether it cancelled an in-flight request.
///
/// The whole notification surface is one rule: `cancel` aborts the request
/// named by `params.request_id`, everything else is silence. No arm writes
/// a frame — a notification has no id to answer on, so a miss (unknown or
/// already-completed target, junk `params`, an unrecognized method) is
/// indistinguishable on the wire from a hit. Twin of the interception block
/// in `fuz_app`'s `actions/register_action_ws.ts`, which aborts the
/// matching pending `AbortController` and silences every other
/// notification.
///
/// The return value exists for the unit tests + the `trace!` line; the
/// read loop ignores it.
fn apply_client_notification(
    method: &str,
    params: &Value,
    signals: &PendingRequestSignals,
) -> bool {
    if method != CANCEL_METHOD {
        return false;
    }
    let Ok(parsed) = CancelParams::deserialize(params) else {
        return false;
    };
    signals.cancel(&parsed.request_id)
}

/// Cap on concurrently-running inbound client dispatches for a single socket.
///
/// Dispatch is concurrent (see [`run_ws_connection`]), not a
/// one-at-a-time inline await, so without a ceiling a flooding client could
/// grow the in-flight set (and its pooled DB checkouts)
/// unbounded. Past the cap, **new requests are shed** with a `QueueOverflow`
/// error rather than blocking `rx` — the read loop keeps demuxing inbound
/// `Response` frames, so an in-flight server-initiated request's reply is never
/// starved (blocking `rx` at the cap would deadlock that case). Generous so
/// legitimate pipelining never trips it; only an abusive flood does.
///
/// The opposite direction — server-initiated requests awaiting a client
/// reply — is bounded separately by
/// [`crate::DEFAULT_MAX_IN_FLIGHT_PEER_REQUESTS_PER_CONNECTION`].
///
/// Counted are the requests dispatched and not yet finished — the entries of
/// `inflight`; a finished one's response waits in the outbound queue, under its
/// byte budget. Twin of `fuz_app`'s `MAX_INBOUND_DISPATCHES_PER_CONNECTION`:
/// same value, same `queue_overflow` message
/// ([`WS_INBOUND_DISPATCH_OVERFLOW_MESSAGE`]), and the same order against the
/// duplicate-id refusal (that one first).
pub const MAX_INBOUND_DISPATCHES_PER_CONNECTION: usize = 128;

/// The `queue_overflow` message a request gets past
/// [`MAX_INBOUND_DISPATCHES_PER_CONNECTION`]. Same text as the `fuz_app` twin's
/// `WS_INBOUND_DISPATCH_OVERFLOW_MESSAGE`.
pub const WS_INBOUND_DISPATCH_OVERFLOW_MESSAGE: &str =
    "too many concurrent requests on this connection";

/// The `queue_overflow` message past a socket's in-flight byte budget.
///
/// A request gets it when its charge ([`fuz_http::inbound_charge`]) would put
/// its socket's bytes in flight past
/// [`WsLoopOptions::inbound_bytes_budget_per_connection`]. Wire text: the TS twin
/// answers the same `queue_overflow` with this exact message.
pub const WS_INBOUND_CONNECTION_BYTES_OVERFLOW_MESSAGE: &str =
    "too many request bytes in flight on this connection";

/// The `queue_overflow` message past the server's in-flight budget.
///
/// A request gets it when [`WsLoopOptions::inbound_budget`] can't hold its
/// charge. Wire text: the TS twin answers the same `queue_overflow` with this
/// exact message.
pub const WS_INBOUND_PROCESS_BYTES_OVERFLOW_MESSAGE: &str =
    "too many request bytes in flight on this server";

/// The `data.reason` of the `invalid_request` a request gets when its id
/// names a request still in flight on the same socket.
///
/// The duplicate is not dispatched. The running request keeps the id — its
/// cancellation entry (see `PendingRequestSignals`) and its reply stay its
/// own — and the id is free again once that request has been answered. Same
/// literal as the `fuz_app` twin's `ERROR_DUPLICATE_REQUEST_ID`.
pub const ERROR_DUPLICATE_REQUEST_ID: &str = "duplicate_request_id";

/// The error a request reusing a live id gets: `invalid_request` with
/// `data.reason` [`ERROR_DUPLICATE_REQUEST_ID`].
fn duplicate_request_id_error() -> fuz_http::JsonrpcError {
    jsonrpc_error::invalid_request(Some(ERROR_DUPLICATE_REQUEST_ID))
}

/// Queue one JSON-RPC error response for `id`.
///
/// A refusal is not an error here: the connection is closed, and the loop reads
/// that off its queue. An envelope that fails to serialize queues nothing.
fn queue_error_frame(
    registry: &ConnectionRegistry,
    conn_id: crate::connection::ConnectionId,
    id: Value,
    error: fuz_http::JsonrpcError,
) {
    if let Ok(json) = serde_json::to_string(&error_response(id, error)) {
        registry.send_frame(conn_id, json.into());
    }
}

/// How many pongs a socket may hold unwritten before the loop stops reading it.
///
/// tungstenite answers each ping it reads by adding a pong to its own write
/// buffer, outside the outbound queue and its byte budget, and it goes on reading
/// while that buffer can't be written. So the loop is what bounds them: at this
/// many it reads nothing more until they have left, and a socket whose pongs don't
/// leave is dropped at [`WS_WRITE_STALL_TIMEOUT`]. A pong is at most 127 bytes on
/// the wire, so a socket holds under 8 KiB of them.
///
/// The same number as the default limit of `ws` on Node, which cuts the socket
/// there instead.
const MAX_PENDING_PONGS: usize = 60;

/// The socket's write half, the one write in progress on it, and the pongs
/// waiting to leave.
///
/// The write's state lives here, not in a future, so the loop can drop the wait
/// ([`Self::finish`]) to run its other arms and pick the write up where it was.
///
/// Two facts keep the count of pongs right, and a change to how a frame reaches
/// the sink has to keep both:
///
/// - **A completed flush means every pong has left.** The sink's flush writes
///   the pongs it holds with everything else, so [`Self::poll_write`] sets the
///   count to zero when its flush completes, and nowhere else.
/// - **A pong waiting means a write is in progress.** [`Self::ping_received`]
///   starts a flush when there is none, so a loop that has stopped reading always
///   has a write to wait on, under a deadline.
struct SocketWriter<S> {
    tx: S,
    current: Option<FrameWrite>,
    /// Pings read since a write last completed, each of which put a pong in the
    /// sink: no fewer than still wait there, since a read can send some too.
    pending_pongs: usize,
}

/// A write in progress: a frame and its flush, or a flush alone.
struct FrameWrite {
    /// The frame, until the sink has taken it; then, or from the start for the
    /// pongs of [`SocketWriter::ping_received`], the sink is being flushed.
    frame: Option<Message>,
    /// The write's own deadline.
    deadline: tokio::time::Instant,
}

impl<S: Sink<Message> + Unpin> SocketWriter<S> {
    const fn new(tx: S) -> Self {
        Self {
            tx,
            current: None,
            pending_pongs: 0,
        }
    }

    /// Whether a write is in progress.
    const fn is_busy(&self) -> bool {
        self.current.is_some()
    }

    /// Start writing `frame`. Only when not busy.
    fn begin(&mut self, frame: Message) {
        debug_assert!(!self.is_busy());
        self.current = Some(FrameWrite {
            frame: Some(frame),
            deadline: tokio::time::Instant::now() + WS_WRITE_STALL_TIMEOUT,
        });
    }

    /// A ping was read, so the sink holds a pong to write.
    ///
    /// Starts a flush unless a write is in progress, whose own flush takes the
    /// pong with it. That write keeps the deadline it has: pings can't extend one.
    fn ping_received(&mut self) {
        self.pending_pongs += 1;
        if !self.is_busy() {
            self.current = Some(FrameWrite {
                frame: None,
                deadline: tokio::time::Instant::now() + WS_WRITE_STALL_TIMEOUT,
            });
        }
    }

    /// Whether the client may be read: fewer than [`MAX_PENDING_PONGS`] wait.
    fn takes_pings(&self) -> bool {
        debug_assert!(self.pending_pongs == 0 || self.is_busy());
        self.pending_pongs < MAX_PENDING_PONGS
    }

    /// Drive the write in progress; ready when there is none left.
    fn poll_write(&mut self, cx: &mut Context<'_>) -> Poll<Result<(), WriteError>> {
        let Some(write) = self.current.as_mut() else {
            return Poll::Ready(Ok(()));
        };
        if write.frame.is_some() {
            ready!(self.tx.poll_ready_unpin(cx)).map_err(|_| WriteError::Failed)?;
            if let Some(frame) = write.frame.take() {
                self.tx
                    .start_send_unpin(frame)
                    .map_err(|_| WriteError::Failed)?;
            }
        }
        ready!(self.tx.poll_flush_unpin(cx)).map_err(|_| WriteError::Failed)?;
        self.current = None;
        self.pending_pongs = 0;
        Poll::Ready(Ok(()))
    }

    /// Wait for the write in progress, under its own deadline and the budget's
    /// bounds. Cancel-safe: a dropped call leaves the write where it was.
    async fn finish(&mut self, budget: &mut WriteBudget<'_>) -> Result<(), WriteError> {
        let Some(deadline) = self.current.as_ref().map(|write| write.deadline) else {
            return Ok(());
        };
        budget
            .run_until(deadline, std::future::poll_fn(|cx| self.poll_write(cx)))
            .await?
    }

    /// Write one frame to completion.
    async fn send(
        &mut self,
        frame: Message,
        budget: &mut WriteBudget<'_>,
    ) -> Result<(), WriteError> {
        self.finish(budget).await?;
        self.begin(frame);
        self.finish(budget).await
    }

    /// Write queued frames for as long as the socket takes them, waiting for
    /// nothing: until the queue is empty or a write is pending.
    ///
    /// Run ahead of each turn of the loop, so a response joins a queue that
    /// holds only what the socket would not take. Bounded by the queue's length
    /// at the start, so a busy producer can't hold the loop here.
    async fn pump(
        &mut self,
        queue: &mut ConnectionReceiver,
        owed: &mut OwedReplies,
    ) -> Result<(), WriteError> {
        let turns = queue.len();
        for turn in 0..=turns {
            let mut pending = false;
            std::future::poll_fn(|cx| match self.poll_write(cx) {
                Poll::Pending => {
                    pending = true;
                    Poll::Ready(Ok(()))
                }
                Poll::Ready(result) => Poll::Ready(result),
            })
            .await?;
            if pending || turn == turns {
                return Ok(());
            }
            let Ok(frame) = queue.try_recv() else {
                return Ok(());
            };
            owed.taken(&frame);
            self.begin(Message::Text(frame));
        }
        Ok(())
    }
}

/// The responses owed past a revocation close ([`ReplyOwed`]).
#[derive(Default)]
struct OwedReplies {
    /// The claims of the dispatches still in flight.
    claims: Vec<Arc<ReplyOwed>>,
    /// Finished and marked, not yet taken for writing: a handle to the frame
    /// the queue holds, so a close that discards the queue doesn't lose it.
    unsent: VecDeque<Utf8Bytes>,
}

impl OwedReplies {
    /// A dispatch finished with `response`.
    fn finished(&mut self, claim: &Arc<ReplyOwed>, response: Option<&Utf8Bytes>) {
        self.claims.retain(|other| !Arc::ptr_eq(other, claim));
        if claim.is_marked()
            && let Some(frame) = response
        {
            self.unsent.push_back(frame.clone());
        }
    }

    /// The loop took `frame` off the queue to write it. Both hold the same
    /// frames in the same order, so only the oldest can be it; the handle held
    /// here keeps its buffer's address from being reused.
    fn taken(&mut self, frame: &Utf8Bytes) {
        if self
            .unsent
            .front()
            .is_some_and(|owed| owed.as_str().as_ptr() == frame.as_str().as_ptr())
        {
            self.unsent.pop_front();
        }
    }

    /// Drop all but the newest responses that fit [`OWED_REPLY_BYTES`], and
    /// always keep the newest: the one that revoked its own connection.
    fn trim(&mut self) {
        let mut kept = 0;
        let mut bytes = 0_usize;
        for frame in self.unsent.iter().rev() {
            bytes = bytes.saturating_add(frame.as_str().len());
            if kept > 0 && bytes > OWED_REPLY_BYTES {
                break;
            }
            kept += 1;
        }
        self.unsent.drain(..self.unsent.len() - kept);
    }

    /// Whether a dispatch still in flight is owed its response.
    fn is_waiting(&self) -> bool {
        self.claims.iter().any(|claim| claim.is_marked())
    }
}

/// Why [`run_ws_loop`] ended — the one value its cleanup reads to pick the
/// close frame.
///
/// Every exit `break`s with one of these, so the teardown below the loop is
/// written once and the close frame can't disagree with the reason.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum LoopExit {
    /// The client went away, a write failed or was cut off at the shutdown
    /// bound, or a read failed for a reason other than size — no close frame.
    Ended,
    /// A write did not complete within [`WS_WRITE_STALL_TIMEOUT`] — the
    /// client stopped reading. No close frame: the abandoned write leaves
    /// nothing a frame could follow, and the client is not reading anyway.
    Stalled,
    /// The registry closed the connection while a write was in progress,
    /// and that write was still pending at the close bound ([`WriteBudget`]).
    /// No close frame, for the same reason as [`Self::Stalled`] — the client
    /// does not learn why it was closed.
    CloseCut,
    /// The client sent a close frame — flush the reply tungstenite queued
    /// when it read it (echoing the client's code), bounded by
    /// [`CLOSE_REPLY_TIMEOUT`].
    ClosedByClient,
    /// A revocation path dropped the connection's sender — close with
    /// [`WS_CLOSE_SESSION_REVOKED`].
    Revoked,
    /// The per-account connection cap dropped the connection's sender to
    /// admit a newer one — close with [`WS_CLOSE_CONNECTION_LIMIT`].
    Superseded,
    /// An inbound message or frame exceeded the upgrade's size cap — close
    /// with [`WS_CLOSE_MESSAGE_TOO_BIG`], then hold the socket for
    /// [`MESSAGE_TOO_BIG_CLOSE_LINGER`].
    MessageTooBig,
    /// The server is shutting down — the registry's close-all dropped the
    /// connection's sender. Close with [`WS_CLOSE_GOING_AWAY`], the write
    /// inside the loop's shutdown bound ([`WriteBudget`]).
    ShuttingDown,
    /// A frame did not fit the connection's outbound queue and the registry
    /// closed it — close with [`WS_CLOSE_OUTBOUND_OVERFLOW`].
    OutboundOverflow,
    /// The account lost a role the connection's endpoint requires and the
    /// registry closed it — close with [`WS_CLOSE_PERMISSION_REVOKED`].
    PermissionRevoked,
    /// The credential the socket was opened with expired
    /// ([`WsLoopOptions::credential_deadline`]) — close with
    /// [`WS_CLOSE_SESSION_REVOKED`] and [`WS_CLOSE_CREDENTIAL_EXPIRED_REASON`].
    CredentialExpired,
    /// Nothing was read from the client for the receive timeout
    /// ([`WsLoopOptions::receive_timeout`]) — close with
    /// [`WS_CLOSE_SERVER_HEARTBEAT_TIMEOUT`].
    ReceiveTimeout,
    /// The registry removed the connection without a close
    /// ([`CloseReason::Unregistered`]) — close with [`WS_CLOSE_INTERNAL_ERROR`]
    /// and [`WS_CLOSE_CONNECTION_UNREGISTERED_REASON`].
    Unregistered,
}

/// How long a socket closed with an **unread inbound tail** is held open
/// after its close frame is written, before it's dropped.
///
/// Dropping a TCP socket that still has unread inbound bytes makes Linux
/// answer with a RST — and a client whose write fails on that RST before it
/// has read the close frame (Node's `ws` destroys the socket on the write
/// error) reports an abnormal 1006 instead of the code it was sent. Holding
/// the socket lets the client read the frame first; the eventual RST no
/// longer matters once it has. Bounded, and applied only to the two closes
/// that leave a tail behind ([`MESSAGE_TOO_BIG_CLOSE_LINGER`],
/// [`REFUSED_UPGRADE_CLOSE_LINGER`]) — a revocation of a running socket and
/// the normal paths close a socket the loop has been reading all along, or one
/// whose client was not reading its pongs ([`MAX_PENDING_PONGS`]).
const UNREAD_TAIL_CLOSE_LINGER: Duration = Duration::from_secs(1);

/// How long the socket is held open after the 1009 close frame is written
/// ([`UNREAD_TAIL_CLOSE_LINGER`]).
///
/// tungstenite refuses an over-cap message at its frame header, while most
/// of the payload is still arriving, and the stream reads nothing after that
/// error — so the rest of the message is an unread tail.
const MESSAGE_TOO_BIG_CLOSE_LINGER: Duration = UNREAD_TAIL_CLOSE_LINGER;

/// How long a socket refused at admission is held open after its close frame
/// is written ([`UNREAD_TAIL_CLOSE_LINGER`]).
///
/// A refused upgrade is never read at all, and clients routinely send a
/// first frame the moment the handshake completes — so it usually has an
/// unread tail. Without the linger such a client sees 1006 rather than the
/// 4001 that tells it to stop, and reconnects in a loop.
const REFUSED_UPGRADE_CLOSE_LINGER: Duration = UNREAD_TAIL_CLOSE_LINGER;

/// How long the teardown waits to write the reply to a client's close frame.
///
/// tungstenite answers a client's close itself — it queues a reply echoing
/// the client's code when it reads the frame — but only writes it on the next
/// write or flush, so the teardown flushes it; without that the client sees
/// the connection drop mid-handshake (1006). Bounded so a client that stops
/// reading can't hold the connection open.
const CLOSE_REPLY_TIMEOUT: Duration = Duration::from_secs(1);

/// How long one write to a connection's socket may take before the loop
/// gives the socket up.
///
/// A write is a frame with its flush, or the flush that sends the pongs answering
/// a client's pings. It is one arm of the loop, so while one is pending the
/// connection's handlers run, its client is read (until `MAX_PENDING_PONGS` pongs
/// wait too), and its frames wait in the queue, under its byte budget; only a
/// close frame waits behind it. A client that stops
/// reading fills its receive window and leaves the write pending for as long as
/// it likes; this is the bound on that. A write still pending when it elapses ends the loop — the socket is
/// dropped with no close frame (the client sees an abnormal close, 1006 in a
/// browser), the connection leaves the registry, its in-flight handlers are
/// cancelled, and its pending server-initiated requests fail as
/// `ConnectionGone`. One `warn` line names the connection.
///
/// The deadline is per write and total, not a progress check: a frame the
/// client is taking, but too slowly to finish inside it, ends the connection
/// the same way, and the client reconnects.
///
/// Shorter than `fuz_http::WRITE_PROGRESS_TIMEOUT`, the progress deadline the
/// serve loop keeps under every socket, so this one is what a stalled
/// WebSocket write meets.
///
/// Equal to [`DEFAULT_PEER_REQUEST_TIMEOUT`]: a server-initiated request that cannot
/// even be written within its own reply deadline has already failed. Once
/// the registry has closed the connection, or the server is shutting down,
/// the shorter `SHUTDOWN_CLOSE_TIMEOUT` applies as well
/// ([`run_ws_connection`], "The close bound" and "The shutdown bound").
pub const WS_WRITE_STALL_TIMEOUT: Duration = DEFAULT_PEER_REQUEST_TIMEOUT;

// The serve loop's write-progress deadline sits under every socket, this
// loop's included; it has to stay the longer one, or it would fail a frame
// before this deadline could report the stall.
const _: () =
    assert!(WS_WRITE_STALL_TIMEOUT.as_millis() < fuz_http::WRITE_PROGRESS_TIMEOUT.as_millis());

/// How long the loop waits to write the close frame a server-side close owes
/// the client, whatever its code, before dropping the socket without it.
///
/// A close frame is a few bytes following frames that were each flushed, so a
/// client that is reading takes it at once; one that is not must not hold a
/// closed connection's socket. Equal to [`SHUTDOWN_CLOSE_TIMEOUT`], the bound
/// the shutdown puts on the same write. A refused upgrade's close
/// ([`refuse_upgrade`]) is held to it too.
const WS_CLOSE_WRITE_TIMEOUT: Duration = SHUTDOWN_CLOSE_TIMEOUT;

/// How long a loop closed for a revocation waits for the responses it still
/// owes ([`ReplyOwed`]) before writing the close without them.
///
/// The revoking request closes its own connection from its post-commit drain,
/// so its response can still be finishing that drain when the loop sees the
/// close. Short: the drain's remaining work (the audit fan-out) is quick, and a
/// response that misses the wait is dropped, the client seeing the close alone.
const SELF_CLOSE_REPLY_WAIT: Duration = Duration::from_millis(500);

// The wait sits inside the close bound, so an owed reply and the close frame
// still share the one `WS_CLOSE_WRITE_TIMEOUT` counted from the close.
const _: () = assert!(SELF_CLOSE_REPLY_WAIT.as_millis() < WS_CLOSE_WRITE_TIMEOUT.as_millis());

/// How many bytes of already finished responses a revocation close writes ahead
/// of itself, the newest first to be kept.
///
/// A revocation's close frame waits behind them inside one
/// `WS_CLOSE_WRITE_TIMEOUT`, so a backlog of them must not cost a slow client
/// the code. The TS twin's `WS_WRITE_HIGH_WATER_BYTES`.
const OWED_REPLY_BYTES: usize = 64 * 1024;

/// A request's claim to have its response written after its own connection
/// closes.
///
/// A handler that revokes the credential of the connection it runs on — its
/// own session, its own token, its account, a role the endpoint requires —
/// closes that connection from its post-commit drain, before its response
/// reaches the loop, and the close discards whatever was queued. The
/// dispatcher marks the request ([`Self::mark`]) after the handler settles and
/// before the drain runs, while the connection is still open; a loop closed for
/// a revocation (`Revoked` / `PermissionRevoked` — not a credential expiry,
/// which closes with 4001 too) then writes each marked request's response
/// ahead of the close frame — the TS twin's order — and drops everything else.
/// The mark is gated on the request's own token, so a request already closing,
/// or one its client cancelled, is not owed.
#[derive(Debug, Default)]
pub struct ReplyOwed(AtomicBool);

impl ReplyOwed {
    /// Claim this request's response past a revocation close of its own
    /// connection.
    pub fn mark(&self) {
        self.0.store(true, Ordering::Release);
    }

    fn is_marked(&self) -> bool {
        self.0.load(Ordering::Acquire)
    }
}

/// Why a write the loop started did not complete.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum WriteError {
    /// The sink refused it — the peer is gone.
    Failed,
    /// It was still pending at its own deadline — the client is not reading.
    Stalled,
    /// It was still pending at the shutdown bound.
    ShutdownCut,
    /// It was still pending at the close bound — the registry closed the
    /// connection while it was in progress.
    CloseCut,
}

impl WriteError {
    /// The loop exit a failed write of an ordinary frame forces. Every
    /// variant leaves the socket taking nothing more: a refused write has no
    /// peer, and a write abandoned part-way leaves nothing a frame could
    /// follow.
    const fn loop_exit(self) -> LoopExit {
        match self {
            Self::Failed | Self::ShutdownCut => LoopExit::Ended,
            Self::Stalled => LoopExit::Stalled,
            Self::CloseCut => LoopExit::CloseCut,
        }
    }
}

/// The deadlines on a connection loop's writes.
///
/// Every write the loop waits on — a frame, a flush of pongs, the close and the
/// reply to a client's close — runs through [`Self::run_until`] under three bounds:
///
/// - **Its own deadline**, always: the `timeout` the caller passes, counted
///   from the start of that write ([`WS_WRITE_STALL_TIMEOUT`] for a frame
///   or pongs, `WS_CLOSE_WRITE_TIMEOUT` for a close). A client that stopped reading
///   keeps its connection for one such deadline.
/// - **The shutdown bound**, once the registry's close-all fires. The
///   shutdown waits for every loop to finish closing, so one socket whose
///   client stopped reading must not hold the whole shutdown to its drain
///   timeout. One bound, [`SHUTDOWN_CLOSE_TIMEOUT`] (shared with the HTTP
///   connections `fuz_http::serve_with_shutdown` cuts), covers the whole
///   tail, not one per frame: a write already in progress when the shutdown
///   fires and the close frame (the close-all discards what was queued).
///   The moment the close-all fires (observed mid-write, or before a write
///   starts) a deadline that far out is fixed, and that one deadline bounds
///   every write from then on. It watches the registry's signal, not the
///   connection's close reason, so a loop closing for any cause is held to
///   it.
/// - **The close bound**, once this connection's socket signal is cancelled
///   — by a registry-side close (a revocation, the per-account cap, an
///   outbound overflow, the shutdown), each of which cancels it, or by the
///   loop's own teardown. A write in progress at that moment would otherwise
///   keep the closed connection, its in-flight handlers included, for the rest
///   of its own deadline. So the first time the signal is seen cancelled one
///   deadline `WS_CLOSE_WRITE_TIMEOUT` out is fixed, and the write in progress
///   and the close frame after it share it.
///
/// A write takes whichever bound comes first. Past any of them, the write is
/// abandoned wherever it was and the socket must take nothing more — no
/// close frame after a cut-off write, since a frame abandoned part-way
/// leaves nothing a close could follow. A refused upgrade's close
/// ([`refuse_upgrade`]) runs no loop and is under none of them; its write has
/// a bound of its own, `WS_CLOSE_WRITE_TIMEOUT`.
#[derive(Debug)]
struct WriteBudget<'a> {
    closing: &'a CancellationToken,
    shutdown_deadline: Option<tokio::time::Instant>,
    /// The connection's socket signal.
    closed: &'a CancellationToken,
    close_deadline: Option<tokio::time::Instant>,
}

impl<'a> WriteBudget<'a> {
    /// `closing` is the registry's shutdown signal, `closed` the
    /// connection's socket signal.
    const fn new(closing: &'a CancellationToken, closed: &'a CancellationToken) -> Self {
        Self {
            closing,
            shutdown_deadline: None,
            closed,
            close_deadline: None,
        }
    }

    /// The shutdown deadline, fixed on first sight of the shutdown; `None`
    /// while the server is not shutting down.
    fn shutdown_deadline(&mut self) -> Option<tokio::time::Instant> {
        if self.shutdown_deadline.is_none() && self.closing.is_cancelled() {
            self.shutdown_deadline = Some(tokio::time::Instant::now() + SHUTDOWN_CLOSE_TIMEOUT);
        }
        self.shutdown_deadline
    }

    /// The close deadline, fixed on first sight of the connection's close;
    /// `None` while the connection is open.
    fn close_deadline(&mut self) -> Option<tokio::time::Instant> {
        if self.close_deadline.is_none() && self.closed.is_cancelled() {
            self.close_deadline = Some(tokio::time::Instant::now() + WS_CLOSE_WRITE_TIMEOUT);
        }
        self.close_deadline
    }

    /// Run `write` to completion, or to the earliest of its own deadline —
    /// `timeout` from now — the shutdown bound, and the close bound. `Err`
    /// names the bound that cut it off; the write is abandoned wherever it
    /// was.
    async fn run<F: Future>(
        &mut self,
        timeout: Duration,
        write: F,
    ) -> Result<F::Output, WriteError> {
        self.run_until(tokio::time::Instant::now() + timeout, write)
            .await
    }

    /// [`Self::run`] to a deadline fixed earlier.
    async fn run_until<F: Future>(
        &mut self,
        own_deadline: tokio::time::Instant,
        write: F,
    ) -> Result<F::Output, WriteError> {
        let mut write = std::pin::pin!(write);
        let (closing, closed) = (self.closing, self.closed);
        loop {
            // each bound is fixed the first time its signal is seen fired;
            // the earliest deadline cuts, a tie going to the bound over the
            // write's own deadline, and to the shutdown's over the close's
            let shutdown_deadline = self.shutdown_deadline();
            let close_deadline = self.close_deadline();
            let (mut deadline, mut cut) = (own_deadline, WriteError::Stalled);
            for (bound, error) in [
                (close_deadline, WriteError::CloseCut),
                (shutdown_deadline, WriteError::ShutdownCut),
            ] {
                if let Some(bound) = bound
                    && bound <= deadline
                {
                    (deadline, cut) = (bound, error);
                }
            }
            tokio::select! {
                biased;
                out = &mut write => return Ok(out),
                // a signal firing fixes its deadline on the next pass
                () = closing.cancelled(), if shutdown_deadline.is_none() => {}
                () = closed.cancelled(), if close_deadline.is_none() => {}
                () = tokio::time::sleep_until(deadline) => {
                    if cut == WriteError::ShutdownCut {
                        tracing::debug!("ws: write abandoned at the shutdown bound");
                    }
                    return Err(cut);
                }
            }
        }
    }

    /// Hold the socket for `linger` after a close frame — cut short only by
    /// the shutdown bound.
    async fn linger(&mut self, linger: Duration) {
        let mut sleep = std::pin::pin!(tokio::time::sleep(linger));
        if self.shutdown_deadline().is_none() {
            let closing = self.closing;
            tokio::select! {
                biased;
                () = &mut sleep => return,
                () = closing.cancelled() => {}
            }
        }
        if let Some(deadline) = self.shutdown_deadline() {
            let _ = tokio::time::timeout_at(deadline, sleep).await;
        }
    }
}

impl LoopExit {
    /// The close frame this exit owes the client, if any.
    fn close_frame(self) -> Option<CloseFrame> {
        match self {
            Self::Ended | Self::Stalled | Self::CloseCut | Self::ClosedByClient => None,
            Self::Revoked => Some(revoked_close_frame()),
            Self::Superseded => Some(CloseFrame {
                code: WS_CLOSE_CONNECTION_LIMIT,
                reason: WS_CLOSE_CONNECTION_LIMIT_REASON.into(),
            }),
            Self::MessageTooBig => Some(CloseFrame {
                code: WS_CLOSE_MESSAGE_TOO_BIG,
                reason: WS_CLOSE_MESSAGE_TOO_BIG_REASON.into(),
            }),
            Self::ShuttingDown => Some(going_away_close_frame()),
            Self::OutboundOverflow => Some(CloseFrame {
                code: WS_CLOSE_OUTBOUND_OVERFLOW,
                reason: WS_CLOSE_OUTBOUND_OVERFLOW_REASON.into(),
            }),
            Self::PermissionRevoked => Some(permission_revoked_close_frame()),
            Self::CredentialExpired => Some(CloseFrame {
                code: WS_CLOSE_SESSION_REVOKED,
                reason: WS_CLOSE_CREDENTIAL_EXPIRED_REASON.into(),
            }),
            Self::ReceiveTimeout => Some(CloseFrame {
                code: WS_CLOSE_SERVER_HEARTBEAT_TIMEOUT,
                reason: WS_CLOSE_SERVER_HEARTBEAT_TIMEOUT_REASON.into(),
            }),
            Self::Unregistered => Some(CloseFrame {
                code: WS_CLOSE_INTERNAL_ERROR,
                reason: WS_CLOSE_CONNECTION_UNREGISTERED_REASON.into(),
            }),
        }
    }

    /// How long to hold the socket after this exit's close frame is written.
    const fn close_linger(self) -> Option<Duration> {
        match self {
            Self::Ended
            | Self::Stalled
            | Self::CloseCut
            | Self::ClosedByClient
            | Self::Revoked
            | Self::Superseded
            | Self::ShuttingDown
            | Self::OutboundOverflow
            | Self::PermissionRevoked
            | Self::CredentialExpired
            | Self::ReceiveTimeout
            | Self::Unregistered => None,
            Self::MessageTooBig => Some(MESSAGE_TOO_BIG_CLOSE_LINGER),
        }
    }
}

/// The 4001 close frame — one definition, so a socket revoked mid-life
/// ([`LoopExit::Revoked`]) and an upgrade refused at admission
/// ([`UpgradeRefusal::Revoked`]) are indistinguishable on the wire.
fn revoked_close_frame() -> CloseFrame {
    CloseFrame {
        code: WS_CLOSE_SESSION_REVOKED,
        reason: WS_CLOSE_SESSION_REVOKED_REASON.into(),
    }
}

/// The 4006 close frame — one definition, so a socket whose account lost a
/// gating role mid-life ([`LoopExit::PermissionRevoked`]) and an upgrade
/// refused at admission for it ([`UpgradeRefusal::PermissionRevoked`]) are
/// indistinguishable on the wire.
fn permission_revoked_close_frame() -> CloseFrame {
    CloseFrame {
        code: WS_CLOSE_PERMISSION_REVOKED,
        reason: WS_CLOSE_PERMISSION_REVOKED_REASON.into(),
    }
}

/// The 1001 close frame — one definition, so a socket closed by the shutdown
/// ([`LoopExit::ShuttingDown`]) and an upgrade refused because of it
/// ([`UpgradeRefusal::ShuttingDown`]) are indistinguishable on the wire.
fn going_away_close_frame() -> CloseFrame {
    CloseFrame {
        code: WS_CLOSE_GOING_AWAY,
        reason: WS_CLOSE_GOING_AWAY_REASON.into(),
    }
}

/// Why an upgraded socket is closed at admission, before its loop starts.
///
/// The upgrade handler registers the connection pending, re-checks its
/// credential, and admits it (`ConnectionRegistry`'s "Two-phase
/// registration"); by then the handshake has answered `101`, so a refusal can
/// only be a close frame. [`refuse_upgrade`] writes it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UpgradeRefusal {
    /// The credential no longer authenticates — its session or token was
    /// revoked, expired, or its account deleted while the upgrade was in
    /// flight — or the acting actor was soft-deleted meanwhile, or a
    /// revocation closed the pending registration. Closes with
    /// [`WS_CLOSE_SESSION_REVOKED`], the frame a socket revoked a moment
    /// later would get.
    Revoked,
    /// The credential is good but the account no longer holds a role the
    /// endpoint requires — a global grant was revoked while the upgrade was
    /// in flight (the admission role re-read refused, or a role close closed
    /// the pending registration). Closes with [`WS_CLOSE_PERMISSION_REVOKED`],
    /// the frame a socket that lost the role a moment later would get.
    PermissionRevoked,
    /// The re-check could not run (pool checkout or query failure) — refused
    /// rather than admitted unchecked. Closes with
    /// [`WS_CLOSE_INTERNAL_ERROR`].
    Unavailable,
    /// The server is shutting down — its close-all closed the pending
    /// registration, or the registration came after it and was born closed.
    /// Closes with [`WS_CLOSE_GOING_AWAY`], the frame an admitted socket gets
    /// from the same shutdown.
    ShuttingDown,
}

impl UpgradeRefusal {
    /// The close code this refusal sends.
    #[must_use]
    pub const fn close_code(self) -> u16 {
        match self {
            Self::Revoked => WS_CLOSE_SESSION_REVOKED,
            Self::PermissionRevoked => WS_CLOSE_PERMISSION_REVOKED,
            Self::Unavailable => WS_CLOSE_INTERNAL_ERROR,
            Self::ShuttingDown => WS_CLOSE_GOING_AWAY,
        }
    }

    /// The close frame this refusal sends.
    fn close_frame(self) -> CloseFrame {
        match self {
            Self::Revoked => revoked_close_frame(),
            Self::PermissionRevoked => permission_revoked_close_frame(),
            Self::Unavailable => CloseFrame {
                code: WS_CLOSE_INTERNAL_ERROR,
                reason: WS_CLOSE_INTERNAL_ERROR_REASON.into(),
            },
            Self::ShuttingDown => going_away_close_frame(),
        }
    }
}

/// A registration [`ConnectionRegistry::admit`] refused is closed for the
/// same reason it was refused: revoked → 4001, permission revoked → 4006,
/// shutting down → 1001.
impl From<NotAdmitted> for UpgradeRefusal {
    fn from(not_admitted: NotAdmitted) -> Self {
        match not_admitted {
            NotAdmitted::Revoked => Self::Revoked,
            NotAdmitted::PermissionRevoked => Self::PermissionRevoked,
            NotAdmitted::ShuttingDown => Self::ShuttingDown,
        }
    }
}

/// Close an upgraded socket that was refused at admission.
///
/// Writes the refusal's close frame, holds the socket for a short bounded
/// linger (`REFUSED_UPGRADE_CLOSE_LINGER`) so the client can read it — a refused
/// socket was never read, and a client that sent a frame on open would
/// otherwise see the connection reset (1006) instead of the refusal — and
/// returns; the caller then drops the socket. Nothing else is ever written
/// to it: no loop ran, and nothing was delivered to its pending registration.
/// The registration itself is already gone, so the linger holds a socket,
/// not a slot.
///
/// The close write is bounded, shutdown or not, by the bound on a loop's
/// close (`WS_CLOSE_WRITE_TIMEOUT`, which is `SHUTDOWN_CLOSE_TIMEOUT`): a
/// write that cannot complete (a client whose receive window is closed) is
/// abandoned there and the socket dropped without the frame or the linger, so
/// a refused socket holds its [`ConnectionRegistry::hold_upgrade`], and a
/// shutdown's drain, for at most that bound and the linger.
///
/// Generic over the sink so it takes the upgraded [`WsSocket`] directly and a
/// channel in tests.
pub async fn refuse_upgrade<S>(mut socket: S, refusal: UpgradeRefusal)
where
    S: Sink<Message> + Unpin,
{
    // `send` flushes, so a written frame is in the kernel's send buffer; a
    // failed write (the peer already gone) leaves nothing to linger for
    let close = socket.send(Message::Close(Some(refusal.close_frame())));
    match tokio::time::timeout(WS_CLOSE_WRITE_TIMEOUT, close).await {
        Ok(Ok(())) => tokio::time::sleep(REFUSED_UPGRADE_CLOSE_LINGER).await,
        Ok(Err(_)) => {}
        Err(_) => tracing::debug!(
            code = refusal.close_code(),
            "a refused upgrade's close write was cut at its bound; socket dropped without it"
        ),
    }
}

/// The exit for a connection whose sender the registry dropped.
///
/// The channel closing says only *that* the registry let go, so the loop
/// reads the reason the registry recorded before the drop: superseded by the
/// per-account cap, closed by the shutdown, closed for an outbound overflow,
/// closed for a lost gating role, or — the cell unset — revoked.
fn sender_dropped_exit(close_reason: &OnceLock<CloseReason>) -> LoopExit {
    match close_reason.get() {
        Some(CloseReason::Superseded) => LoopExit::Superseded,
        Some(CloseReason::ShuttingDown) => LoopExit::ShuttingDown,
        Some(CloseReason::OutboundOverflow) => LoopExit::OutboundOverflow,
        Some(CloseReason::PermissionRevoked) => LoopExit::PermissionRevoked,
        Some(CloseReason::Unregistered) => LoopExit::Unregistered,
        None => LoopExit::Revoked,
    }
}

/// Classify a failed socket read into the loop's exit.
///
/// An over-cap message surfaces as tungstenite's
/// `Error::Capacity(CapacityError::MessageTooLong)` — for both the socket's
/// message limit and its frame limit — boxed inside the `axum::Error`
/// ([`WsSocket`] boxes it as axum's own socket does), which exposes no
/// accessor for it, so this downcasts the boxed source. Every other read failure (protocol violation, transport
/// error) ends the connection without a close frame, as before.
fn classify_read_error(error: axum::Error) -> LoopExit {
    let inner = error.into_inner();
    let too_big = matches!(
        inner.downcast_ref::<tungstenite::Error>(),
        Some(tungstenite::Error::Capacity(
            tungstenite::error::CapacityError::MessageTooLong { .. }
        ))
    );
    if too_big {
        tracing::warn!(
            error = %fuz_sys::cli::format_error_chain(&*inner),
            "ws: closing socket, message exceeds the size cap"
        );
        LoopExit::MessageTooBig
    } else {
        tracing::debug!(
            error = %fuz_sys::cli::format_error_chain(&*inner),
            "ws: read failed, closing"
        );
        LoopExit::Ended
    }
}

/// Per-message dispatch callback shape.
///
/// The WS loop calls this with the classified request and the borrowed
/// `notify` closure; the callback returns the JSON wire text of the
/// response (success or error). Implementations live in `fuz_actions`
/// (`ws_dispatch.rs`) where they call into `perform_action`
/// with the consumer's `ActionRegistry`.
///
/// Returns `None` to silence a response (e.g. notification handling).
pub type WsDispatchFn =
    Arc<dyn for<'a> Fn(WsDispatchInput<'a>) -> BoxFuture<'a, Option<String>> + Send + Sync>;

/// Dispatch input handed to the consumer's [`WsDispatchFn`].
///
/// The lifetime ties to the request's future (the borrows stay valid until
/// the loop sends the response). `params` is owned: the read loop moves it
/// out of the classified frame and the dispatcher moves it on into the
/// handler, so a request holds one copy of its params, never a clone.
pub struct WsDispatchInput<'a> {
    pub method: &'a str,
    pub params: Value,
    pub request_id: &'a Value,
    /// Borrowed `notify` reference for per-request dispatch sites.
    /// The owning closure lives in the WS loop frame.
    pub notify: &'a (dyn Fn(&str, &Value) + Send + Sync),
    /// Per-**request** cancellation token — a child of the socket-scoped
    /// token, fired by a `cancel` message naming this request's id, or by
    /// teardown / revocation (which cancels the socket parent and so every
    /// child). Handlers observe via `.is_cancelled()` / `.cancelled().await`.
    /// Scoped per request so one `cancel` (or a sibling's cancel) never
    /// poisons another request — or any future request — on the socket.
    pub signal: &'a CancellationToken,
    /// The request's claim to its response past a revocation close of its own
    /// connection — the dispatcher marks it between the handler settling and
    /// the post-commit drain, while `signal` is not yet cancelled.
    pub reply_owed: &'a ReplyOwed,
}

impl std::fmt::Debug for WsDispatchInput<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("WsDispatchInput")
            .field("method", &self.method)
            .field("params", &self.params)
            .field("request_id", &self.request_id)
            .field("signal_cancelled", &self.signal.is_cancelled())
            .finish_non_exhaustive()
    }
}

/// What ends one connection's loop besides its client and the registry —
/// the per-connection argument to [`run_ws_connection`].
///
/// The tracker is required — a dispatch let go past its commit finishes on
/// it, so it must be the one the server drains. [`Self::new`] ends the loop on
/// neither of the others: no credential deadline and no receive timeout.
/// `fuz_actions::register_action_ws` builds one per socket, with the router's
/// receive timeout (60 s unless the consumer sets its own) and the server's
/// tracker.
#[derive(Debug, Clone)]
pub struct WsLoopOptions {
    /// When the credential the socket was opened with expires
    /// ([`fuz_auth::ResolvedAuth::credential_deadline`]). The loop closes the
    /// socket then with [`WS_CLOSE_SESSION_REVOKED`] (4001) and
    /// [`WS_CLOSE_CREDENTIAL_EXPIRED_REASON`], as a revocation closes it:
    /// expiry writes nothing a revocation listener could hear, so the loop
    /// watches the clock itself. The wait sleeps in bounded steps
    /// ([`crate::CREDENTIAL_DEADLINE_SLEEP_CAP`]), so a deadline years out
    /// never meets tokio's sleep ceiling, and ends at the wall-clock deadline
    /// too, so a host suspend does not extend it (see
    /// [`crate::credential_deadline`]). `None` (a daemon token, an eternal API
    /// token) never fires.
    pub credential_deadline: Option<std::time::Instant>,
    /// Receive silence past which the loop closes the socket with
    /// [`WS_CLOSE_SERVER_HEARTBEAT_TIMEOUT`] (4003) and
    /// [`WS_CLOSE_SERVER_HEARTBEAT_TIMEOUT_REASON`] — the twin of `fuz_app`'s
    /// server heartbeat (`register_action_ws`'s `receive_timeout`), and the
    /// same rules: the silence is counted from admission (the loop's start)
    /// and from every text or binary frame read since, so a chatty client never
    /// trips it and the first window is grace; control frames (ping, pong) do
    /// not count, as they never reach the twin's handler; and it is checked
    /// on a tick of half the timeout (at least 100 ms), so a silent socket
    /// closes between one and one and a half timeouts in. `None` never closes.
    pub receive_timeout: Option<Duration>,
    /// The server's tracker of detached writes. Each dispatch runs wrapped
    /// over it ([`BackgroundWrites::finish_past_commit`]), so a dispatch the
    /// loop lets go of once its commit has started — the loop ending for any
    /// reason — finishes on it instead: its post-commit effects run and the
    /// shutdown drain waits for them. One dropped before its first commit
    /// rolls back.
    pub background_writes: Arc<BackgroundWrites>,
    /// The server's in-flight budget on inbound JSON, shared with every other
    /// socket and the HTTP RPC handlers. Each request admitted to dispatch
    /// holds its [`fuz_http::inbound_charge`] against it until the dispatch is
    /// dropped — finished, cancelled, let go with the socket, or, past its
    /// commit, finished on [`Self::background_writes`]. A request it can't hold
    /// is answered `queue_overflow` with
    /// [`WS_INBOUND_PROCESS_BYTES_OVERFLOW_MESSAGE`].
    pub inbound_budget: InboundBytesBudget,
    /// The charge this socket may hold in flight
    /// ([`fuz_http::inbound_bytes_budget_per_connection`] of its message cap,
    /// computed where the options are built); a request past it is answered
    /// `queue_overflow` with [`WS_INBOUND_CONNECTION_BYTES_OVERFLOW_MESSAGE`].
    /// [`Self::new`] sets [`INBOUND_BYTES_BUDGET_PER_CONNECTION_MIN`].
    pub inbound_bytes_budget_per_connection: usize,
}

impl WsLoopOptions {
    /// Options over the server's tracker and in-flight budget, with no
    /// credential deadline and no receive timeout.
    #[must_use]
    pub const fn new(
        background_writes: Arc<BackgroundWrites>,
        inbound_budget: InboundBytesBudget,
    ) -> Self {
        Self {
            credential_deadline: None,
            receive_timeout: None,
            background_writes,
            inbound_budget,
            inbound_bytes_budget_per_connection: INBOUND_BYTES_BUDGET_PER_CONNECTION_MIN,
        }
    }
}

/// The receive-silence check of [`WsLoopOptions::receive_timeout`]: when the
/// client was last heard from, and the tick that looks.
struct ReceiveSilence {
    timeout: Duration,
    last_receive: tokio::time::Instant,
    tick: tokio::time::Interval,
}

impl ReceiveSilence {
    /// The floor on the check's tick, as on the twin.
    const MIN_TICK: Duration = Duration::from_millis(100);

    fn start(timeout: Duration) -> Self {
        let period = (timeout / 2).max(Self::MIN_TICK);
        let now = tokio::time::Instant::now();
        let mut tick = tokio::time::interval_at(now + period, period);
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        Self {
            timeout,
            last_receive: now,
            tick,
        }
    }

    /// A frame was read from the client.
    fn heard(&mut self) {
        self.last_receive = tokio::time::Instant::now();
    }

    /// Resolve on the next tick at which the silence has reached the timeout.
    /// Cancel-safe: a dropped call loses at most one tick.
    async fn expired(&mut self) {
        loop {
            self.tick.tick().await;
            if self.last_receive.elapsed() >= self.timeout {
                return;
            }
        }
    }
}

/// Resolve when `silence` has expired; never, when there is no timeout.
async fn receive_silence_expired(silence: &mut Option<ReceiveSilence>) {
    match silence {
        Some(silence) => silence.expired().await,
        None => std::future::pending().await,
    }
}

/// Run the WS message loop for one upgraded connection.
///
/// Caller is responsible for:
///
/// 1. Authenticating the upgrade request (origin + cookie / bearer /
///    daemon-token resolution via `fuz_auth::resolve_auth_from_headers`).
/// 2. Building the connection's outbound channel
///    ([`connection_channel`](crate::connection_channel), with the byte
///    budget its queue is held to) and registering the
///    connection in two phases (`ConnectionRegistry`'s "Two-phase
///    registration"):
///    [`ConnectionRegistry::register_pending`] with the auth metadata
///    (its [`ConnectionIdentity`](crate::ConnectionIdentity) and the
///    socket-scoped `CancellationToken`), a re-check of the credential, then
///    [`ConnectionRegistry::admit`] — which enforces the per-account
///    connection cap, so it must run only after every gate in step 1 and the
///    re-check — holding the [`crate::ConnectionGuard`] it returns for the
///    socket's lifetime, and dropped only once this future returns, since it
///    also holds the registry's shutdown wait open until the loop has written
///    its close, or given up at the shutdown bound. A refusal is closed
///    with [`refuse_upgrade`] instead of reaching this loop, under a
///    [`ConnectionRegistry::hold_upgrade`] taken before the handshake so
///    the shutdown waits for that frame, or its bound, too.
///    (`fuz_actions::admit_upgrade` is this step.)
/// 3. Spawning this future on the upgraded socket with the admitted
///    [`Connection`].
///
/// The loop owns:
///
/// - The `select!` between server-pushed notifications
///   (`notify_rx.recv()`), completed dispatches, and client messages
///   (`rx.next()`).
/// - **One outbound queue** — every frame the loop writes but a close waits in
///   the connection's queue: what the registry sends, each response, each error
///   frame. So a dispatch's response follows the frames its handler queued to
///   this connection before completing (e.g. streaming `completion_progress`
///   chunks sent via `notify`), and a client that makes its responses or
///   refusals pile up past the byte budget is closed with 4005, as on the twin.
///   Frames go to the socket for as long as it takes them before the loop turns
///   to anything else, so on a socket that is being read nothing waits. Frames
///   queued *after* completion (a task the handler spawned and left running)
///   carry no ordering guarantee.
/// - **Pongs** — tungstenite answers a ping itself, in a buffer of its own that
///   no byte budget covers. The loop flushes it after each ping, and while
///   `MAX_PENDING_PONGS` wait it stops reading the client, whose `cancel`s and
///   replies wait too. Pongs that don't leave within the write deadline below end
///   the connection; while they do, no number of pings does.
/// - JSON parse-error handling with a wire envelope.
/// - JSON-RPC classification + delegation to `dispatch`.
/// - **Per-request cancellation** — each dispatched request gets a child
///   of the socket token as its `ctx.signal` (see `PendingRequestSignals`).
///   A `cancel` **notification** (method == [`CANCEL_METHOD`], no `id`) is
///   handled **here**, not dispatched: it cancels only the child named by
///   its `params.request_id` (a no-op for an unknown / completed id) and
///   answers no frame. A `cancel` carrying an `id` is not a cancel at all —
///   it falls through to dispatch and gets `method_not_found`, since the
///   method is notification-only. The socket-scoped token is reserved
///   for teardown / revocation, so one `cancel` never poisons the
///   connection.
/// - **Duplicate live ids** — a request whose id names a request still in
///   flight on this socket is answered `invalid_request` with `data.reason`
///   [`ERROR_DUPLICATE_REQUEST_ID`] and not dispatched; the running request
///   keeps its token and its cancellation entry.
/// - **The in-flight ceiling** — past [`MAX_INBOUND_DISPATCHES_PER_CONNECTION`]
///   running requests a new one is answered `queue_overflow` and not
///   dispatched; the socket stays open. The duplicate check runs first.
/// - **The in-flight bytes** — a frame past [`fuz_http::MAX_JSON_TOKENS`] is
///   answered `parse_error` unparsed. A request is charged
///   [`fuz_http::inbound_charge`] after the ceiling above, against
///   [`WsLoopOptions::inbound_bytes_budget_per_connection`] and then the server's
///   [`WsLoopOptions::inbound_budget`]; past either it is answered
///   `queue_overflow` ([`WS_INBOUND_CONNECTION_BYTES_OVERFLOW_MESSAGE`],
///   [`WS_INBOUND_PROCESS_BYTES_OVERFLOW_MESSAGE`]) and not dispatched, the
///   socket staying open. Both are credited when the dispatch completes or is
///   dropped.
/// - **Inbound `Response` demux** — an `{id, result|error}` reply to a
///   server-initiated request is routed to `pending` for *this*
///   connection; a reply whose id isn't pending here is dropped + logged
///   (never resolves anything — the unsolicited-response invariant).
/// - 4001 close frame on revocation (sender dropped by
///   `ConnectionRegistry::close_connections`), a
///   [`WS_CLOSE_CONNECTION_LIMIT`] (4004) close frame when the per-account
///   cap superseded the connection (sender dropped by a newer
///   admission for the same account), a [`WS_CLOSE_GOING_AWAY`] (1001)
///   close frame when the server shuts down (sender dropped by the
///   registry's close-all), a [`WS_CLOSE_OUTBOUND_OVERFLOW`] (4005) close
///   frame when a frame did not fit the connection's outbound queue (sender
///   dropped by the send that overflowed it), and a
///   [`WS_CLOSE_MESSAGE_TOO_BIG`] (1009) close frame when a read fails on
///   the upgrade's size cap ([`crate::WsUpgrade::on_upgrade`]'s) — twin
///   of `fuz_app`'s `register_action_ws` size check — after which the socket
///   is held for a short bounded linger so the frame outruns the reset an
///   unread inbound tail provokes. Other read failures end the connection
///   without a frame. A client's own close frame is answered with one
///   echoing its code (the reply tungstenite queues, flushed on exit), so
///   the closing handshake completes.
/// - **A closed connection's backlog is discarded** — whatever closes the
///   connection from the registry's side (a revocation, the cap, an outbound
///   overflow, the shutdown) discards the frames still queued for it, and
///   the loop, once it sees the close, writes only the close frame: no
///   queued frame, no response of a dispatch still in flight, no answer to
///   a client frame it reads after the close (which it does not dispatch
///   either). A close therefore does not wait behind a backlog. The one
///   exception is a revocation's owed responses: a request that settled with
///   post-commit effects before the close ([`ReplyOwed`]) — the one that
///   revoked its own connection's credential above all — gets its response
///   written just ahead of the 4001 / 4006 close, inside the close bound,
///   whether it was still in flight or already waiting in the queue (of those,
///   the newest `OWED_REPLY_BYTES`). A frame whose write was already
///   in progress goes first, inside the close bound below.
/// - **The write deadline** — every write is bounded, shutdown or not: a
///   frame, or the pongs waiting, by [`WS_WRITE_STALL_TIMEOUT`], a server-side close frame by
///   `SHUTDOWN_CLOSE_TIMEOUT`. A write still pending at its deadline ends
///   the loop with no close frame, the socket dropped as it stands (a
///   browser reports 1006), with one `warn` line naming the connection, its
///   account, and what was queued for it. So a client that stops reading is
///   dropped one write deadline later, its handlers having run meanwhile.
///   The deadline is per write, not a throughput floor: a client that takes
///   each frame just inside it is not dropped.
/// - **The close bound** — once the registry closes the connection (a
///   revocation, the cap, an outbound overflow), a write already in progress
///   and the close frame after it share one `SHUTDOWN_CLOSE_TIMEOUT` counted
///   from the close, so a closed connection whose client stopped reading
///   gives up its in-flight handlers then, not at the write's own deadline. A write still pending at that bound ends the
///   loop with no close frame — the client sees an abnormal close, not the
///   code — and one `info` line saying a close cut a stalled write.
/// - **The shutdown bound** — once the registry's close-all fires, every
///   write the loop has left (one already in progress, the close) shares one
///   `SHUTDOWN_CLOSE_TIMEOUT` as well, whatever the loop is closing for, so
///   a client that stopped reading cannot hold the shutdown past it. A write
///   cut off at the bound ends the loop without a close frame. A refusal's
///   close ([`refuse_upgrade`]) is outside all three, under a bound of its
///   own, the same `SHUTDOWN_CLOSE_TIMEOUT`.
/// - Final `signal.cancel()` + `remove_connection` + `drain_connection`
///   on exit, on every path — any still-pending server-initiated request on
///   this socket resolves `PeerError::ConnectionGone`, and the in-flight
///   dispatches are let go before the close frame is written: one before its
///   first commit is dropped and rolls back, one whose commit has started
///   finishes on [`WsLoopOptions::background_writes`].
/// - **The credential deadline** ([`WsLoopOptions::credential_deadline`]) —
///   when it passes, the loop ends and closes the socket with 4001 and
///   [`WS_CLOSE_CREDENTIAL_EXPIRED_REASON`]; the teardown above runs as for
///   any other exit.
/// - **The receive timeout** ([`WsLoopOptions::receive_timeout`]) — a client
///   silent that long is closed with [`WS_CLOSE_SERVER_HEARTBEAT_TIMEOUT`]
///   (4003); every text or binary frame read resets it.
pub async fn run_ws_connection(
    socket: WsSocket,
    registry: Arc<ConnectionRegistry>,
    conn: Connection,
    notify_rx: ConnectionReceiver,
    pending: Arc<PendingPeerRequests>,
    dispatch: WsDispatchFn,
    options: WsLoopOptions,
) {
    let (tx, rx) = socket.split();
    run_ws_loop(
        tx, rx, registry, conn, notify_rx, pending, dispatch, options,
    )
    .await;
}

/// One finished dispatch: its request id (to drop its cancellation entry), its
/// response text, if any, its [`ReplyOwed`] claim, and its in-flight charge.
struct DispatchDone {
    request_id: Value,
    response: Option<String>,
    reply_owed: Arc<ReplyOwed>,
    /// The request's charge against the socket's in-flight bytes, credited
    /// back when it completes.
    charge: usize,
}

/// Write the responses a loop closed for a revocation still owes, then hand
/// back the exit.
///
/// Only [`LoopExit::Revoked`] and [`LoopExit::PermissionRevoked`] owe
/// anything — the two closes a request's own post-commit drain can cause
/// ([`ReplyOwed`]); every other exit is returned as it is. First the marked
/// responses already finished, in order. Then, while any dispatch still in
/// flight is marked, the loop waits — at most [`SELF_CLOSE_REPLY_WAIT`], and
/// never past the shutdown bound — writing each marked response as it lands and
/// dropping every unmarked one. Nothing else queued is written: the close
/// already discarded the queue. A failed write ends the loop as any failed write does,
/// with no close frame after it.
async fn write_owed_replies<S>(
    exit: LoopExit,
    inflight: &mut FuturesUnordered<BoxFuture<'static, DispatchDone>>,
    owed: &mut OwedReplies,
    writer: &mut SocketWriter<S>,
    budget: &mut WriteBudget<'_>,
) -> LoopExit
where
    S: Sink<Message> + Unpin,
{
    if !matches!(exit, LoopExit::Revoked | LoopExit::PermissionRevoked) {
        return exit;
    }
    owed.trim();
    let mut wait_until = tokio::time::Instant::now() + SELF_CLOSE_REPLY_WAIT;
    // the close bound starts at the close, not at the first owed write
    for bound in [budget.close_deadline(), budget.shutdown_deadline()]
        .into_iter()
        .flatten()
    {
        wait_until = wait_until.min(bound);
    }
    loop {
        while let Some(frame) = owed.unsent.pop_front() {
            if let Err(error) = writer.send(Message::Text(frame), budget).await {
                return error.loop_exit();
            }
        }
        if !owed.is_waiting() {
            return exit;
        }
        let Ok(Some(done)) = tokio::time::timeout_at(wait_until, inflight.next()).await else {
            tracing::debug!("ws: closing without a reply still owed past the wait");
            return exit;
        };
        let response = done.response.map(Utf8Bytes::from);
        owed.finished(&done.reply_owed, response.as_ref());
    }
}

/// The [`run_ws_connection`] loop over the socket's split halves.
///
/// Generic over the sink/stream so the unit tests can drive it with
/// in-memory channels instead of a live upgraded [`WsSocket`].
#[expect(
    clippy::too_many_arguments,
    reason = "the split socket halves plus the connection's parts, each owned by a different layer: the registry and its entry, the notification receiver and pending peer requests, the dispatch, and the loop options"
)]
async fn run_ws_loop<S, R>(
    tx: S,
    mut rx: R,
    registry: Arc<ConnectionRegistry>,
    conn: Connection,
    mut notify_rx: ConnectionReceiver,
    pending: Arc<PendingPeerRequests>,
    dispatch: WsDispatchFn,
    options: WsLoopOptions,
) where
    S: Sink<Message> + Unpin,
    R: Stream<Item = Result<Message, axum::Error>> + Unpin,
{
    let Connection {
        id: conn_id,
        account_id,
        signal,
        close_reason,
    } = conn;

    // Per-request cancellation map, parented by the socket-scoped `signal`.
    // Each dispatched request gets a child token here; a `cancel` message
    // fires only the matching child. `signal` itself stays reserved for
    // teardown / revocation (the final `signal.cancel()` below).
    let mut signals = PendingRequestSignals::new(signal.clone());

    // In-flight per-message dispatches. A request handler is **not** awaited
    // inline in the `rx` arm — a handler that initiates a server→client
    // request (`ctx.request_client`) must await the client's reply, which
    // requires the loop to keep flushing `notify_rx` (to send the outbound
    // request) and reading `rx` (to demux the inbound reply). Awaiting
    // inline would self-deadlock. Instead each dispatch becomes an owned
    // future pushed here and polled as a third `select!` arm, so dispatches
    // run concurrently per socket — the natural interleaving the TS event
    // loop already gives the twin. The set is dropped on loop exit, so an
    // in-flight handler is cancelled with the socket and its transaction
    // rolls back — at shutdown too, where the TS twin instead waits for an
    // in-flight WS handler and refuses its reply. A dispatch whose commit has
    // started is the exception: each runs wrapped over the server's tracker
    // (`BackgroundWrites::finish_past_commit`), so dropping it there hands it
    // to the tracker to finish, its post-commit effects included.
    //
    // Each future yields a [`DispatchDone`] — the id lets the completion arm
    // drop the request's entry from `signals` (so a late `cancel` for a
    // finished id is a silent no-op, and the map can't grow unbounded), and
    // the claim says whether its response is owed past a revocation close.
    let mut inflight: FuturesUnordered<BoxFuture<'static, DispatchDone>> = FuturesUnordered::new();
    let mut owed = OwedReplies::default();
    let mut writer = SocketWriter::new(tx);
    // The in-flight dispatches' charges (`fuz_http::inbound_charge`), against
    // `options.inbound_bytes_budget_per_connection`: charged at admission, credited at
    // completion — a cancelled request completes too — and gone with the loop.
    let mut inflight_bytes = 0usize;

    // Every write below is waited on through the budget: each under its own
    // deadline, and once the registry has closed this connection or the
    // server is shutting down, the rest of this socket's writes — the one in
    // progress, the close — under one bound.
    let mut budget = WriteBudget::new(registry.closing_signal(), &signal);

    // Pinned once, so each pass of the loop polls the same wait rather than
    // starting a new one.
    let credential_expiry = credential_deadline_reached(options.credential_deadline);
    tokio::pin!(credential_expiry);
    // Counted from now — the connection was admitted just before the loop
    // started — so the first window is the twin's cold-start grace.
    let mut silence = options.receive_timeout.map(ReceiveSilence::start);

    // The registry closed the connection (its sender dropped): the exit its
    // recorded reason names, after the replies still owed. One definition for
    // every arm that can meet the close; a macro rather than a fn, which would
    // take each `&mut` it borrows.
    macro_rules! registry_closed {
        () => {
            write_owed_replies(
                sender_dropped_exit(&close_reason),
                &mut inflight,
                &mut owed,
                &mut writer,
                &mut budget,
            )
            .await
        };
    }

    let exit = loop {
        if let Err(error) = writer.pump(&mut notify_rx, &mut owed).await {
            break error.loop_exit();
        }
        tokio::select! {
            // The write in progress. While there is one, the queue is not taken
            // from; every other arm keeps running, in-flight handlers above all,
            // but the client's once too many pongs wait.
            written = writer.finish(&mut budget), if writer.is_busy() => {
                if let Err(error) = written {
                    break error.loop_exit();
                }
            }
            // The credential the socket was opened with expired. Nothing
            // closed the connection from the registry's side, so the loop
            // ends it as a revocation would — unless the registry's close
            // landed on the same poll (`select!` may pick this arm first):
            // its code is the one the client must see (4004 stays closed,
            // where this exit's says reconnect), as on the twin, whose close
            // stops both timers.
            () = &mut credential_expiry => {
                if notify_rx.is_closed() {
                    break registry_closed!();
                }
                break LoopExit::CredentialExpired;
            }
            // The client has been silent for the receive timeout (deferring,
            // as above, to a registry close that already landed).
            () = receive_silence_expired(&mut silence) => {
                if notify_rx.is_closed() {
                    break registry_closed!();
                }
                break LoopExit::ReceiveTimeout;
            }
            // The registry closed the connection mid-write, which the queue arm
            // below can't say while it waits: handlers stop here, and the write
            // in progress is finished, or cut, under the close bound.
            () = signal.cancelled(), if writer.is_busy() => {
                break registry_closed!();
            }
            // The next frame to write (a broadcast, a `send_to`, a server-
            // initiated request, a response, an error frame). `None` means the
            // registry dropped the sender — a revocation (4001), the
            // per-account cap (4004), an outbound overflow (4005), a lost role
            // (4006), the shutdown (1001), a removal (1011); `close_reason`
            // says which. The drop discarded whatever was still queued.
            notify_msg = notify_rx.recv(), if !writer.is_busy() => {
                let Some(msg) = notify_msg else {
                    break registry_closed!();
                };
                owed.taken(&msg);
                writer.begin(Message::Text(msg));
            }
            // A per-message dispatch completed: queue its response behind the
            // frames its handler queued, which is the ordering guarantee. A
            // response that does not fit closes the connection as any other
            // frame does; one refused because the connection is already closed
            // is dropped unless it is owed.
            Some(done) = inflight.next(), if !inflight.is_empty() => {
                signals.complete(&done.request_id);
                inflight_bytes -= done.charge;
                let response = done.response.map(Utf8Bytes::from);
                owed.finished(&done.reply_owed, response.as_ref());
                if let Some(frame) = response {
                    // what its handler just queued goes first, so a burst the
                    // socket takes isn't charged beside its response
                    if let Err(error) = writer.pump(&mut notify_rx, &mut owed).await {
                        break error.loop_exit();
                    }
                    registry.send_frame(conn_id, frame);
                }
            }
            // Client message. Not while too many pongs wait: each ping read adds
            // one, and a write is in progress then, so the first arm ends the
            // wait, when they have left or at its deadline.
            msg = rx.next(), if writer.takes_pings() => {
                let msg = match msg {
                    Some(Ok(msg)) => msg,
                    // a message over the upgrade's size cap (close 1009), or a
                    // protocol violation / transport failure (no close frame) —
                    // the socket is done either way
                    Some(Err(e)) => break classify_read_error(e),
                    None => break LoopExit::Ended,
                };
                // A connection the registry closed takes nothing more from
                // its client: `select!` can pick this arm ahead of the
                // closed channel, and a frame read then is neither
                // dispatched nor answered.
                if notify_rx.is_closed() {
                    break registry_closed!();
                }
                let text = match msg {
                    Message::Text(t) => {
                        if let Some(silence) = silence.as_mut() {
                            silence.heard();
                        }
                        t
                    }
                    Message::Close(_) => break LoopExit::ClosedByClient,
                    Message::Binary(_) => {
                        // a data frame the client sent, as on the twin, whose
                        // handler hears binary messages too
                        if let Some(silence) = silence.as_mut() {
                            silence.heard();
                        }
                        tracing::debug!("ws: ignored binary frame (expected text)");
                        continue;
                    }
                    // reading it put its pong in the sink
                    Message::Ping(_) => {
                        writer.ping_received();
                        continue;
                    }
                    Message::Pong(_) => continue,
                };

                // 1. Count the tokens, then parse. Past the token cap, or on a
                //    parse failure, send the parse_error envelope (matches
                //    fuz_app + zzz wire shape).
                let Some(tokens) = count_json_tokens(text.as_bytes()) else {
                    tracing::debug!("ws: JSON past the token cap");
                    queue_error_frame(&registry, conn_id, Value::Null, jsonrpc_error::parse_error());
                    continue;
                };
                // Parsed before it is charged, unlike over HTTP: an overflow is
                // answered on the request's id, which only classification
                // reads. The tree built here is bounded by the token cap, and
                // the loop builds one at a time per socket; only a request
                // admitted below keeps its tree past this arm.
                let charge = inbound_charge(text.len(), tokens);
                let Ok(value) = serde_json::from_str::<Value>(&text) else {
                    tracing::debug!("ws: JSON parse error");
                    queue_error_frame(&registry, conn_id, Value::Null, jsonrpc_error::parse_error());
                    continue;
                };

                // 2. Classify. Requests dispatch concurrently (pushed to
                //    `inflight`); responses demux synchronously; errors are
                //    queued.
                match classify(value) {
                    Classified::Request { method, id, params } => {
                        // `cancel` is NOT special-cased here — it is a
                        // notification-kind action, so a `cancel` carrying an
                        // `id` is a client error and falls through to dispatch,
                        // where the registry (which does not mount it) answers
                        // `method_not_found`. The twin does the same: the TS
                        // `cancel_action_spec` is `kind: 'remote_notification'`,
                        // so it never reaches `action_map`.
                        //
                        // A request is live from here until its response is
                        // queued. One reusing a live id is refused, not
                        // dispatched: two requests under one id would share a
                        // cancel entry and a reply id, and the first to finish
                        // would clear the other's. Checked before the cap — a
                        // duplicate is the client's error whatever the load,
                        // and retrying it cannot succeed while the first runs.
                        // Neither refusal reaches the dispatcher, so neither
                        // charges the action rate limiters (as on the twin).
                        if signals.is_live(&id) {
                            queue_error_frame(&registry, conn_id, id, duplicate_request_id_error());
                            continue;
                        }
                        // Backpressure: shed new requests past the per-socket
                        // cap instead of growing the in-flight set unbounded.
                        // Responses + control frames keep flowing (this cap
                        // doesn't stop reading `rx`), so an in-flight elicitation's reply
                        // still demuxes — only fresh dispatches are refused.
                        if inflight.len() >= MAX_INBOUND_DISPATCHES_PER_CONNECTION {
                            let error =
                                jsonrpc_error::queue_overflow(WS_INBOUND_DISPATCH_OVERFLOW_MESSAGE);
                            queue_error_frame(&registry, conn_id, id, error);
                            continue;
                        }
                        // The bytes in flight, the socket's then the server's:
                        // shed past either, the socket staying open.
                        if inflight_bytes.saturating_add(charge) > options.inbound_bytes_budget_per_connection {
                            let error =
                                jsonrpc_error::queue_overflow(WS_INBOUND_CONNECTION_BYTES_OVERFLOW_MESSAGE);
                            queue_error_frame(&registry, conn_id, id, error);
                            continue;
                        }
                        let Some(process_charge) = options.inbound_budget.try_charge(charge) else {
                            let error = jsonrpc_error::queue_overflow(
                                WS_INBOUND_PROCESS_BYTES_OVERFLOW_MESSAGE,
                            );
                            queue_error_frame(&registry, conn_id, id, error);
                            continue;
                        };
                        // Mint this request's child token — `cancel` fires it
                        // by id, teardown fires it via the parent. The handler
                        // sees it as `ctx.signal` (per-request, never the
                        // shared socket token). `None` only for a live id, which
                        // the check above already refused.
                        let Some(req_token) = signals.begin(&id) else {
                            queue_error_frame(&registry, conn_id, id, duplicate_request_id_error());
                            continue;
                        };
                        // Move the frame's fields into an owned future so it
                        // can outlive this `rx` iteration — `params` moves on
                        // into the handler, never cloned. The notify closure
                        // is rebuilt per request (cheap — one Arc clone) so
                        // the future owns everything (`'static`). The future
                        // yields `id` back so the completion arm can drop
                        // this request's `signals` entry.
                        let dispatch = Arc::clone(&dispatch);
                        let registry = Arc::clone(&registry);
                        let reply_owed = Arc::new(ReplyOwed::default());
                        owed.claims.push(Arc::clone(&reply_owed));
                        inflight_bytes += charge;
                        inflight.push(Box::pin(options.background_writes.finish_past_commit(async move {
                            let notify_closure = ws_notify_for_connection(registry, conn_id);
                            let input = WsDispatchInput {
                                method: &method,
                                params,
                                request_id: &id,
                                notify: &notify_closure,
                                signal: &req_token,
                                reply_owed: &reply_owed,
                            };
                            let response = dispatch(input).await;
                            // the server's charge goes with the dispatch: here,
                            // or wherever the future is dropped
                            drop(process_charge);
                            DispatchDone { request_id: id, response, reply_owed, charge }
                        })));
                    }
                    Classified::Response { id, outcome } => {
                        // Inbound reply to a server-initiated request.
                        // Resolve it against the pending registry for THIS
                        // connection; an id not pending here (unsolicited,
                        // cross-connection, or already settled) is dropped
                        // + logged and resolves nothing.
                        if !pending.resolve(conn_id, &id, outcome) {
                            log_unmatched_response(conn_id, &id);
                        }
                    }
                    Classified::Invalid { id, error } => {
                        queue_error_frame(&registry, conn_id, id, error);
                    }
                    Classified::Notification { method, params } => {
                        // Silent by contract — no arm here writes a frame.
                        // `cancel` fires only the child token of the request
                        // named by `params.request_id`, never the socket
                        // parent, so one cancel can't poison the connection;
                        // an unknown / already-completed target and junk
                        // params are no-ops, and every other notification is
                        // dropped.
                        let cancelled =
                            apply_client_notification(&method, &params, &signals);
                        tracing::trace!(
                            method = method.as_str(),
                            cancelled,
                            "ws: client notification"
                        );
                    }
                }
            }
        }
    };

    // Disconnect: cancel any in-flight streaming, drop the connection, and
    // resolve any still-pending server-initiated requests on this socket as
    // `ConnectionGone` (dropping their one-shot senders). `signal` is the
    // socket-scoped parent, so cancelling it cancels every per-request child
    // still in `signals` (and aborts an in-flight `request` await via its
    // `select!` arm) — belt-and-suspenders with the drain.
    if exit == LoopExit::Stalled {
        // read before `remove_connection` below discards the queue
        tracing::warn!(
            conn_id = conn_id.get(),
            account_id = account_id.map(tracing::field::display),
            queued_bytes = notify_rx.queued_bytes(),
            queued_frames = notify_rx.len(),
            "ws: write stalled, dropping the connection"
        );
    }
    let log_close_cut = || {
        // the registry recorded why it closed the connection; an unset cell
        // is a revocation or a plain removal
        tracing::info!(
            conn_id = conn_id.get(),
            account_id = account_id.map(tracing::field::display),
            close_reason = ?close_reason.get(),
            "ws: a close cut a stalled write, dropping the connection without its close frame"
        );
    };
    if exit == LoopExit::CloseCut {
        log_close_cut();
    }
    signal.cancel();
    registry.remove_connection(conn_id);
    pending.drain_connection(conn_id);
    // The in-flight dispatches go now, not when this function returns: none
    // is polled again, and what one holds (a pooled client) must not wait
    // out the close write and its linger. One before its first commit is
    // cancelled and rolls back; one whose commit has started finishes on the
    // server's tracker (`WsLoopOptions::background_writes`).
    drop(inflight);
    // best-effort, both — the client may already be gone, and past a
    // deadline the socket drops without the frame
    if exit == LoopExit::ClosedByClient {
        let _ = budget.run(CLOSE_REPLY_TIMEOUT, writer.tx.close()).await;
    }
    // an exit can land mid-write: the write in progress goes first, under the
    // close bound
    let mut frame = exit.close_frame();
    if frame.is_some()
        && let Err(error) = writer.finish(&mut budget).await
    {
        if error == WriteError::CloseCut {
            log_close_cut();
        }
        frame = None;
    }
    if let Some(frame) = frame {
        let written = matches!(
            budget
                .run(
                    WS_CLOSE_WRITE_TIMEOUT,
                    writer.tx.send(Message::Close(Some(frame)))
                )
                .await,
            Ok(Ok(()))
        );
        if written && let Some(linger) = exit.close_linger() {
            budget.linger(linger).await;
        }
    }
    tracing::debug!(conn_id = conn_id.get(), "ws: connection closed");
}

#[cfg(test)]
mod tests;
