//! A large message through the real upgrade ([`WsUpgrade`](crate::WsUpgrade))
//! and [`run_ws_connection`](crate::run_ws_connection), read off the TCP
//! stream as raw frames: it leaves as fragments of at most
//! [`WS_FRAGMENT_BYTES`], and they are the message. The adapter's own module
//! pins the fragmenting over an in-memory pipe; this pins that the served
//! socket is that adapter.

use std::io::Read as _;
use std::sync::Arc;
use std::time::Duration;

use super::read_error::{serve, upgrade};
use crate::connection_registry::ConnectionRegistry;
use crate::ws_socket::WS_FRAGMENT_BYTES;

const TEXT: u8 = 0x1;
const CONTINUE: u8 = 0x0;

/// Read one server frame: its final bit and opcode, its payload appended to
/// `message`, and the payload's length.
fn read_frame(stream: &mut std::net::TcpStream, message: &mut Vec<u8>) -> (bool, u8, usize) {
    let mut head = [0_u8; 2];
    stream.read_exact(&mut head).expect("a frame head");
    assert_eq!(head[1] & 0x80, 0, "a server frame is unmasked");
    let len = match head[1] & 0x7f {
        126 => {
            let mut len = [0_u8; 2];
            stream.read_exact(&mut len).expect("a 16-bit length");
            usize::from(u16::from_be_bytes(len))
        }
        127 => {
            let mut len = [0_u8; 8];
            stream.read_exact(&mut len).expect("a 64-bit length");
            usize::try_from(u64::from_be_bytes(len)).expect("a length that fits")
        }
        short => usize::from(short),
    };
    let start = message.len();
    message.resize(start + len, 0);
    stream
        .read_exact(&mut message[start..])
        .expect("the payload");
    (head[0] & 0x80 != 0, head[0] & 0x0f, len)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_large_message_reaches_a_real_socket_as_fragments() {
    let account = uuid::Uuid::new_v4();
    let registry = Arc::new(ConnectionRegistry::new());
    let (addr, server) = serve(Arc::clone(&registry), 1024, Some(account)).await;
    let mut stream = tokio::task::spawn_blocking(move || upgrade(addr))
        .await
        .expect("the client");
    tokio::time::timeout(Duration::from_secs(5), async {
        while registry.connection_count_for_account(account) != 1 {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .expect("the connection registers");

    // three-byte characters, so a frame's end cuts one
    let text = "\u{20ac}".repeat(70_000);
    assert_eq!(registry.send_to_account(account, &text), 1);

    let (frames, message) = tokio::task::spawn_blocking(move || {
        let mut message = Vec::new();
        let mut frames = Vec::new();
        loop {
            let frame = read_frame(&mut stream, &mut message);
            frames.push(frame);
            if frame.0 {
                return (frames, message);
            }
        }
    })
    .await
    .expect("the reader");

    assert_eq!(
        frames,
        [
            (false, TEXT, WS_FRAGMENT_BYTES),
            (false, CONTINUE, WS_FRAGMENT_BYTES),
            (false, CONTINUE, WS_FRAGMENT_BYTES),
            (true, CONTINUE, text.len() - 3 * WS_FRAGMENT_BYTES),
        ]
    );
    assert_eq!(
        String::from_utf8(message).expect("utf-8, reassembled"),
        text
    );
    server.abort();
}
