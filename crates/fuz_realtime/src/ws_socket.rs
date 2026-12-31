//! [`WsUpgrade`] and [`WsSocket`] — the upgraded WebSocket the connection loop
//! runs over, which sends a large message as fragments.
//!
//! What a socket keeps while it is open is `tungstenite`'s write buffer, which
//! grows to hold a whole frame and is never shrunk: after one 4 MiB answer in
//! one frame, 4 MiB stays for the socket's life. axum's `WebSocket` sends every
//! message as one frame and gives out no stream to send frames on. So
//! [`WsSocket`] owns the `tokio-tungstenite` stream itself and sends a text or
//! binary message over [`WS_FRAGMENT_BYTES`] as frames of that size, each
//! flushed before the next is written, so for a caller that flushes each
//! message, as the loop does, the buffer holds one fragment and what control
//! frames queued beside it. A client still reads one message.
//!
//! [`WsSocket`] speaks axum's own [`Message`] and [`axum::Error`], so the
//! connection loop reads and writes it as it would axum's socket, and a read
//! error still boxes the `tungstenite::Error` the loop classifies.
//!
//! The handshake stays axum's. [`WsUpgrade`] takes the connection's
//! [`OnUpgrade`] out of the request, leaves in its place one that fails when
//! awaited, and runs axum's `WebSocketUpgrade` extractor over that: axum
//! validates the request, refuses it with its own rejection, and builds the
//! `101` with its accept key, while the task it spawns for its socket ends at
//! once. The real upgrade is awaited here.

use std::pin::Pin;
use std::task::{Context, Poll, ready};

use axum::body::Bytes;
use axum::extract::FromRequestParts;
use axum::extract::ws::rejection::WebSocketUpgradeRejection;
use axum::extract::ws::{CloseFrame, Message, Utf8Bytes, WebSocketUpgrade};
use axum::http::Request;
use axum::http::request::Parts;
use axum::response::Response;
use futures_util::{Sink, Stream};
use hyper::upgrade::{OnUpgrade, Upgraded};
use hyper_util::rt::TokioIo;
use tokio::io::{AsyncRead, AsyncWrite};
use tokio_tungstenite::WebSocketStream;
use tungstenite::protocol::frame::Frame;
use tungstenite::protocol::frame::coding::{Data, OpCode};
use tungstenite::protocol::{Role, WebSocketConfig};

/// The most payload one frame of a sent message carries (64 KiB). A message
/// over it leaves as fragments of this size, the last one shorter.
pub const WS_FRAGMENT_BYTES: usize = 64 * 1024;

/// The socket's read buffer (16 KiB), which is also the most one read asks the
/// connection for. `tungstenite`'s default is 128 KiB, kept by every socket.
pub const WS_READ_BUFFER_BYTES: usize = 16 * 1024;

/// A WebSocket upgrade request, validated by axum's `WebSocketUpgrade`.
///
/// Extracting it refuses what axum refuses, with axum's rejection.
/// [`on_upgrade`](Self::on_upgrade) answers the `101` and runs a callback over
/// the upgraded [`WsSocket`].
#[derive(Debug)]
pub struct WsUpgrade {
    handshake: WebSocketUpgrade,
    on_upgrade: OnUpgrade,
}

/// An upgrade that never comes: awaiting it fails at once.
fn no_upgrade() -> OnUpgrade {
    hyper::upgrade::on(Request::new(()))
}

impl<S: Send + Sync> FromRequestParts<S> for WsUpgrade {
    type Rejection = WebSocketUpgradeRejection;

    async fn from_request_parts(parts: &mut Parts, state: &S) -> Result<Self, Self::Rejection> {
        // axum's extractor takes the `OnUpgrade` it finds. Keep the
        // connection's own and leave it one that never comes; with none there,
        // axum refuses the request as it would have.
        let on_upgrade = match parts.extensions.remove::<OnUpgrade>() {
            Some(on_upgrade) => {
                parts.extensions.insert(no_upgrade());
                on_upgrade
            }
            None => no_upgrade(),
        };
        let handshake = WebSocketUpgrade::from_request_parts(parts, state).await?;
        Ok(Self {
            handshake,
            on_upgrade,
        })
    }
}

impl WsUpgrade {
    /// Answer the handshake, and run `callback` over the socket once the
    /// connection has upgraded.
    ///
    /// A received message or frame over `max_message_bytes` is a read error
    /// the loop closes with 1009. If the connection never upgrades (the
    /// client went away after its request), `callback` isn't run.
    #[must_use = "to set up the WebSocket connection, this response must be returned"]
    pub fn on_upgrade<C, F>(self, max_message_bytes: usize, callback: C) -> Response
    where
        C: FnOnce(WsSocket) -> F + Send + 'static,
        F: Future<Output = ()> + Send + 'static,
    {
        let Self {
            handshake,
            on_upgrade,
        } = self;
        tokio::spawn(async move {
            let Ok(upgraded) = on_upgrade.await else {
                return;
            };
            let config = WebSocketConfig::default()
                .read_buffer_size(WS_READ_BUFFER_BYTES)
                .max_message_size(Some(max_message_bytes))
                .max_frame_size(Some(max_message_bytes));
            let stream = WebSocketStream::from_raw_socket(
                TokioIo::new(upgraded),
                Role::Server,
                Some(config),
            )
            .await;
            callback(WsSocket::new(stream)).await;
        });
        // axum's 101, its accept key included; the socket it would hand over
        // never arrives, so its callback never runs
        handshake.on_upgrade(|_| async {})
    }
}

/// A server WebSocket that sends a large message as fragments.
///
/// A [`Sink`] and [`Stream`] of axum's [`Message`]. `start_send` writes a
/// message's first frame, and the rest of a message over
/// [`WS_FRAGMENT_BYTES`] leaves in `poll_flush`, one flushed frame at a time,
/// so a message is sent once its flush has completed, as with axum's socket.
/// `poll_ready` finishes a message in progress before it admits another.
#[expect(
    missing_debug_implementations,
    reason = "a derive would print the message bytes still to send"
)]
pub struct WsSocket<T = TokioIo<Upgraded>> {
    stream: WebSocketStream<T>,
    /// What is still to send of a message whose first fragment has gone.
    rest: Option<Bytes>,
}

fn to_axum_error(error: tungstenite::Error) -> axum::Error {
    axum::Error::new(error)
}

impl<T: AsyncRead + AsyncWrite + Unpin> WsSocket<T> {
    /// A socket over an established WebSocket stream.
    #[must_use]
    pub const fn new(stream: WebSocketStream<T>) -> Self {
        Self { stream, rest: None }
    }

    /// Write the next frame of a message: up to [`WS_FRAGMENT_BYTES`] of
    /// `data`, final when that is all of it, the remainder kept for the flush.
    fn start_fragment(&mut self, mut data: Bytes, opcode: Data) -> Result<(), axum::Error> {
        // a split shares the allocation: no copy of the message is made
        let fragment = data.split_to(data.len().min(WS_FRAGMENT_BYTES));
        let is_final = data.is_empty();
        self.rest = (!is_final).then_some(data);
        let frame = Frame::message(fragment, OpCode::Data(opcode), is_final);
        Pin::new(&mut self.stream)
            .start_send(tungstenite::Message::Frame(frame))
            .map_err(to_axum_error)
    }
}

impl<T: AsyncRead + AsyncWrite + Unpin> Sink<Message> for WsSocket<T> {
    type Error = axum::Error;

    fn poll_ready(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        // a message in progress goes out whole before another may start:
        // another frame between its fragments would corrupt it
        if self.rest.is_some() {
            return self.poll_flush(cx);
        }
        Pin::new(&mut self.stream)
            .poll_ready(cx)
            .map_err(to_axum_error)
    }

    fn start_send(mut self: Pin<&mut Self>, message: Message) -> Result<(), Self::Error> {
        debug_assert!(
            self.rest.is_none(),
            "start_send while a message is in progress: poll_ready wasn't awaited"
        );
        let message = match message {
            Message::Text(text) => return self.start_fragment(text.into(), Data::Text),
            Message::Binary(data) => return self.start_fragment(data, Data::Binary),
            Message::Ping(data) => tungstenite::Message::Ping(data),
            Message::Pong(data) => tungstenite::Message::Pong(data),
            Message::Close(frame) => {
                tungstenite::Message::Close(frame.map(|frame| tungstenite::protocol::CloseFrame {
                    code: frame.code.into(),
                    reason: frame.reason.as_str().into(),
                }))
            }
        };
        Pin::new(&mut self.stream)
            .start_send(message)
            .map_err(to_axum_error)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        loop {
            // each fragment leaves the write buffer before the next enters it
            ready!(Pin::new(&mut self.stream).poll_flush(cx)).map_err(to_axum_error)?;
            let Some(rest) = self.rest.take() else {
                return Poll::Ready(Ok(()));
            };
            self.start_fragment(rest, Data::Continue)?;
        }
    }

    fn poll_close(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        self.rest = None;
        Pin::new(&mut self.stream)
            .poll_close(cx)
            .map_err(to_axum_error)
    }
}

impl<T: AsyncRead + AsyncWrite + Unpin> Stream for WsSocket<T> {
    type Item = Result<Message, axum::Error>;

    fn poll_next(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        loop {
            let message = match ready!(Pin::new(&mut self.stream).poll_next(cx)) {
                None => return Poll::Ready(None),
                Some(Err(error)) => return Poll::Ready(Some(Err(to_axum_error(error)))),
                Some(Ok(message)) => message,
            };
            let message = match message {
                tungstenite::Message::Text(text) => match Utf8Bytes::try_from(Bytes::from(text)) {
                    Ok(text) => Message::Text(text),
                    Err(error) => return Poll::Ready(Some(Err(axum::Error::new(error)))),
                },
                tungstenite::Message::Binary(data) => Message::Binary(data),
                tungstenite::Message::Ping(data) => Message::Ping(data),
                tungstenite::Message::Pong(data) => Message::Pong(data),
                tungstenite::Message::Close(frame) => {
                    Message::Close(frame.map(|frame| CloseFrame {
                        code: frame.code.into(),
                        reason: frame.reason.as_str().into(),
                    }))
                }
                // a read never yields a raw frame: the stream reassembles
                tungstenite::Message::Frame(_) => continue,
            };
            return Poll::Ready(Some(Ok(message)));
        }
    }
}

#[cfg(test)]
mod tests {
    //! [`WsSocket`] on the wire, over an in-memory pipe whose other end is
    //! read and written as raw frames: what a message becomes, and what goes
    //! between its fragments. The pipe is small, so a large send waits on the
    //! reader, and the test decides what the server reads meanwhile.

    use futures_util::{SinkExt as _, StreamExt as _};
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _, DuplexStream};

    use super::*;

    const TEXT: u8 = 0x1;
    const CONTINUE: u8 = 0x0;
    const CLOSE: u8 = 0x8;
    const PING: u8 = 0x9;
    const PONG: u8 = 0xA;

    /// One frame as the server wrote it.
    #[derive(Debug)]
    struct WireFrame {
        is_final: bool,
        opcode: u8,
        payload: Vec<u8>,
    }

    /// A server socket over one end of a pipe of `pipe_bytes`, and the other
    /// end.
    async fn pair(pipe_bytes: usize) -> (WsSocket<DuplexStream>, DuplexStream) {
        let (server, client) = tokio::io::duplex(pipe_bytes);
        let stream = WebSocketStream::from_raw_socket(server, Role::Server, None).await;
        (WsSocket::new(stream), client)
    }

    /// Read one server frame, or `None` at the end of the stream. A server
    /// frame is unmasked, which this asserts.
    async fn read_frame(client: &mut DuplexStream) -> Option<WireFrame> {
        let mut head = [0_u8; 2];
        if client.read_exact(&mut head).await.is_err() {
            return None;
        }
        assert_eq!(head[1] & 0x80, 0, "a server frame is unmasked");
        let len = match head[1] & 0x7f {
            126 => usize::from(client.read_u16().await.expect("a 16-bit length")),
            127 => usize::try_from(client.read_u64().await.expect("a 64-bit length"))
                .expect("a length that fits"),
            short => usize::from(short),
        };
        let mut payload = vec![0_u8; len];
        client.read_exact(&mut payload).await.expect("the payload");
        Some(WireFrame {
            is_final: head[0] & 0x80 != 0,
            opcode: head[0] & 0x0f,
            payload,
        })
    }

    /// Read frames until a data message's final frame: every frame read, in
    /// order.
    async fn read_message(client: &mut DuplexStream) -> Vec<WireFrame> {
        let mut frames = Vec::new();
        loop {
            let frame = read_frame(client).await.expect("the message's next frame");
            let done = frame.is_final && matches!(frame.opcode, TEXT | CONTINUE);
            frames.push(frame);
            if done {
                return frames;
            }
        }
    }

    /// A client control frame with no payload, masked as a client's must be.
    fn client_control(opcode: u8) -> [u8; 6] {
        [0x80 | opcode, 0x80, 1, 2, 3, 4]
    }

    fn shape(frames: &[WireFrame]) -> Vec<(u8, bool, usize)> {
        frames
            .iter()
            .map(|f| (f.opcode, f.is_final, f.payload.len()))
            .collect()
    }

    /// Send `text` whole, and read what it became.
    async fn frames_of(text: String) -> Vec<WireFrame> {
        let (mut socket, mut client) = pair(8 * 1024).await;
        let sent = tokio::spawn(async move {
            socket
                .send(Message::Text(text.into()))
                .await
                .expect("the send");
            socket
        });
        let frames = read_message(&mut client).await;
        sent.await.expect("the sender");
        frames
    }

    #[tokio::test]
    async fn a_message_up_to_the_fragment_size_is_one_frame() {
        for len in [0, 1, WS_FRAGMENT_BYTES] {
            assert_eq!(
                shape(&frames_of("a".repeat(len)).await),
                [(TEXT, true, len)],
                "{len} bytes"
            );
        }
    }

    #[tokio::test]
    async fn a_message_past_the_fragment_size_leaves_in_frames_of_that_size() {
        assert_eq!(
            shape(&frames_of("a".repeat(WS_FRAGMENT_BYTES + 1)).await),
            [(TEXT, false, WS_FRAGMENT_BYTES), (CONTINUE, true, 1)],
        );
        assert_eq!(
            shape(&frames_of("a".repeat(3 * WS_FRAGMENT_BYTES)).await),
            [
                (TEXT, false, WS_FRAGMENT_BYTES),
                (CONTINUE, false, WS_FRAGMENT_BYTES),
                (CONTINUE, true, WS_FRAGMENT_BYTES),
            ],
        );
    }

    /// The fragments are the message's own bytes in order, a character cut by
    /// a frame's end included: the size isn't a multiple of this text's
    /// three-byte characters.
    #[tokio::test]
    async fn the_fragments_reassemble_to_the_message() {
        let text = "\u{20ac}".repeat(WS_FRAGMENT_BYTES);
        assert_ne!(WS_FRAGMENT_BYTES % 3, 0);
        let frames = frames_of(text.clone()).await;
        assert_eq!(frames.len(), 3);
        assert!(frames.iter().all(|f| f.payload.len() <= WS_FRAGMENT_BYTES));
        let bytes: Vec<u8> = frames.into_iter().flat_map(|f| f.payload).collect();
        assert_eq!(String::from_utf8(bytes).expect("utf-8, reassembled"), text);
    }

    /// A binary message fragments the same way, and a second message starts
    /// only after the first has gone whole.
    #[tokio::test]
    async fn one_message_ends_before_the_next_begins() {
        const BINARY: u8 = 0x2;
        let (mut socket, mut client) = pair(8 * 1024).await;
        let sent = tokio::spawn(async move {
            let big = Bytes::from(vec![7_u8; WS_FRAGMENT_BYTES + 5]);
            socket.feed(Message::Binary(big)).await.expect("the first");
            socket
                .feed(Message::Text("next".into()))
                .await
                .expect("the second");
            socket.flush().await.expect("the flush");
            socket
        });
        let mut frames = Vec::new();
        while frames.len() < 3 {
            frames.push(read_frame(&mut client).await.expect("a frame"));
        }
        sent.await.expect("the sender");
        assert_eq!(
            shape(&frames),
            [
                (BINARY, false, WS_FRAGMENT_BYTES),
                (CONTINUE, true, 5),
                (TEXT, true, 4),
            ],
        );
    }

    /// A ping read while a message is going out is answered between two of
    /// its fragments, ahead of the last one.
    #[tokio::test]
    async fn a_ping_mid_message_is_answered_before_the_message_ends() {
        let (socket, mut client) = pair(8 * 1024).await;
        let (mut tx, mut rx) = socket.split();
        let server = tokio::spawn(async move {
            let text = "a".repeat(6 * WS_FRAGMENT_BYTES);
            let (sent, read) = tokio::join!(tx.send(Message::Text(text.into())), rx.next());
            sent.expect("the send");
            assert!(matches!(read, Some(Ok(Message::Ping(_)))), "{read:?}");
        });
        // the message has begun, and waits on this reader
        let first = read_frame(&mut client).await.expect("the first fragment");
        assert_eq!((first.opcode, first.is_final), (TEXT, false));
        client
            .write_all(&client_control(PING))
            .await
            .expect("the ping");
        let rest = read_message(&mut client).await;
        server.await.expect("the server");
        let pong = rest
            .iter()
            .position(|f| f.opcode == PONG)
            .expect("a pong among the fragments");
        assert!(
            pong < rest.len() - 1,
            "ahead of the last: {:?}",
            shape(&rest)
        );
        // and the message is whole around it
        let data: usize = rest
            .iter()
            .filter(|f| f.opcode == CONTINUE)
            .map(|f| f.payload.len())
            .sum();
        assert_eq!(first.payload.len() + data, 6 * WS_FRAGMENT_BYTES);
    }

    /// A close read while a message is going out ends it: the close is
    /// answered after the fragment in hand, the send fails, and no fragment
    /// follows the close.
    #[tokio::test]
    async fn a_close_mid_message_ends_it() {
        let (socket, mut client) = pair(8 * 1024).await;
        let (mut tx, mut rx) = socket.split();
        let server = tokio::spawn(async move {
            let text = "a".repeat(6 * WS_FRAGMENT_BYTES);
            let (sent, read) = tokio::join!(tx.send(Message::Text(text.into())), rx.next());
            assert!(matches!(read, Some(Ok(Message::Close(_)))), "{read:?}");
            sent.expect_err("a send cut off by the client's close");
        });
        let first = read_frame(&mut client).await.expect("the first fragment");
        assert_eq!((first.opcode, first.is_final), (TEXT, false));
        client
            .write_all(&client_control(CLOSE))
            .await
            .expect("the close");
        let mut after = Vec::new();
        while let Some(frame) = read_frame(&mut client).await {
            after.push(frame);
        }
        server.await.expect("the server");
        let last = after.last().expect("the close's answer");
        assert_eq!(last.opcode, CLOSE, "{:?}", shape(&after));
        assert!(
            after.iter().all(|f| !(f.is_final && f.opcode == CONTINUE)),
            "the message never completes: {:?}",
            shape(&after)
        );
    }

    /// A three-fragment send dropped once the pipe is full, its first
    /// fragment written.
    async fn cut_mid_message(socket: &mut WsSocket<DuplexStream>) {
        let text = "a".repeat(3 * WS_FRAGMENT_BYTES);
        let send = socket.send(Message::Text(text.into()));
        tokio::time::timeout(std::time::Duration::from_millis(20), send)
            .await
            .expect_err("the pipe is full");
    }

    /// Every frame up to and including the close, as opcode and final bit.
    async fn read_to_close(client: &mut DuplexStream) -> Vec<(u8, bool)> {
        let mut frames = Vec::new();
        loop {
            let frame = read_frame(client).await.expect("a frame");
            frames.push((frame.opcode, frame.is_final));
            if frame.opcode == CLOSE {
                return frames;
            }
        }
    }

    /// Closing mid-message drops what was still to send, and a later flush
    /// has nothing left of it.
    #[tokio::test]
    async fn closing_mid_message_drops_the_rest() {
        let (mut socket, mut client) = pair(8 * 1024).await;
        cut_mid_message(&mut socket).await;
        let server = tokio::spawn(async move {
            socket.close().await.expect("the close");
            socket.flush().await.expect("nothing left to send");
            socket
        });
        assert_eq!(
            read_to_close(&mut client).await,
            [(TEXT, false), (CLOSE, true)]
        );
        let _socket = server.await.expect("the server");
    }

    /// A send dropped mid-message is finished before the frame that follows,
    /// a close included.
    #[tokio::test]
    async fn a_dropped_send_is_finished_before_the_next_frame() {
        let (mut socket, mut client) = pair(8 * 1024).await;
        cut_mid_message(&mut socket).await;
        let server = tokio::spawn(async move {
            socket.send(Message::Close(None)).await.expect("the close");
            socket
        });
        assert_eq!(
            read_to_close(&mut client).await,
            [
                (TEXT, false),
                (CONTINUE, false),
                (CONTINUE, true),
                (CLOSE, true)
            ]
        );
        let _socket = server.await.expect("the server");
    }

    /// A received message converts to axum's own, and a frame over the limit
    /// is the read error the loop classifies.
    #[tokio::test]
    async fn a_read_yields_axum_messages_and_tungstenite_errors() {
        let (server, mut client) = tokio::io::duplex(8 * 1024);
        let config = WebSocketConfig::default()
            .max_message_size(Some(16))
            .max_frame_size(Some(16));
        let stream = WebSocketStream::from_raw_socket(server, Role::Server, Some(config)).await;
        let mut socket = WsSocket::new(stream);
        // a masked text frame "hi", then one that declares 17 bytes (0x11)
        let mask = [1_u8, 2, 3, 4];
        let masked: Vec<u8> = b"hi".iter().zip(mask).map(|(b, m)| b ^ m).collect();
        client
            .write_all(&[&[0x80 | TEXT, 0x80 | 0x02][..], &mask[..], &masked[..]].concat())
            .await
            .expect("the text");
        let read = socket.next().await.expect("a message").expect("a text");
        assert_eq!(read, Message::Text("hi".into()));
        client
            .write_all(&[&[0x80 | TEXT, 0x80 | 0x11][..], &mask[..]].concat())
            .await
            .expect("the oversized head");
        let error = socket
            .next()
            .await
            .expect("an item")
            .expect_err("over the limit");
        let source = std::error::Error::source(&error).expect("a boxed cause");
        assert!(
            matches!(
                source.downcast_ref::<tungstenite::Error>(),
                Some(tungstenite::Error::Capacity(_))
            ),
            "{source:?}"
        );
    }
}
