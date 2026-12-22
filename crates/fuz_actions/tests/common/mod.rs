//! What this suite's WebSocket tests share: serving an endpoint on loopback
//! and a client that speaks its frames by hand.

#![expect(
    clippy::unwrap_used,
    clippy::expect_used,
    reason = "test helpers panic on a failed setup or check"
)]

use std::net::SocketAddr;
use std::time::Duration;

use fuz_auth::SESSION_COOKIE_NAME;
use fuz_auth::token_scope::TokenScopeDocument;
use fuz_db::Pool;
use fuz_testing::{mint_api_token, mint_session_cookie, seed_account_actor, testing_keyring};
use serde_json::{Value, json};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use uuid::Uuid;

/// Bound on every wait a broken case could otherwise turn into a hang.
pub const STEP_TIMEOUT: Duration = Duration::from_secs(10);

/// Serve `app` on a loopback port of its own until the test's runtime ends.
pub async fn serve_app(app: axum::Router) -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });
    addr
}

/// Write one masked text frame (an all-zero mask leaves the payload as it
/// is).
pub async fn write_text_frame(stream: &mut TcpStream, text: &str) {
    let len = text.len();
    let mut frame = vec![0x81];
    if len < 126 {
        frame.push(0x80 | u8::try_from(len).unwrap());
    } else if let Ok(len) = u16::try_from(len) {
        frame.push(0x80 | 0x7e);
        frame.extend_from_slice(&len.to_be_bytes());
    } else {
        frame.push(0x80 | 0x7f);
        frame.extend_from_slice(&u64::try_from(len).unwrap().to_be_bytes());
    }
    frame.extend_from_slice(&[0, 0, 0, 0]);
    frame.extend_from_slice(text.as_bytes());
    stream.write_all(&frame).await.unwrap();
}

/// One client socket, speaking JSON-RPC frames by hand.
pub struct Socket {
    pub stream: TcpStream,
    pub actor_id: Uuid,
    next_id: u64,
}

impl Socket {
    /// Seed an account and open an upgraded socket under its session.
    pub async fn open(pool: &Pool, addr: SocketAddr, username: &str) -> Self {
        let (account_id, actor_id) = seed_account_actor(pool, username).await;
        Self::open_as(pool, addr, account_id, actor_id).await
    }

    /// Open an upgraded socket under a fresh session of `account_id`.
    pub async fn open_as(pool: &Pool, addr: SocketAddr, account_id: Uuid, actor_id: Uuid) -> Self {
        let cookie =
            mint_session_cookie(pool, &testing_keyring(), account_id, SESSION_COOKIE_NAME).await;
        Self::upgrade(addr, actor_id, &format!("Cookie: {cookie}")).await
    }

    /// Seed an account and open an upgraded socket under a bearer API token
    /// of its own.
    pub async fn open_bearer(pool: &Pool, addr: SocketAddr, username: &str) -> Self {
        let (account_id, actor_id) = seed_account_actor(pool, username).await;
        let minted = mint_api_token(pool, account_id, &TokenScopeDocument::full()).await;
        Self::upgrade(
            addr,
            actor_id,
            &format!("Authorization: Bearer {}", minted.token),
        )
        .await
    }

    /// Upgrade a socket whose request carries the credential header `auth`.
    pub async fn upgrade(addr: SocketAddr, actor_id: Uuid, auth: &str) -> Self {
        let mut stream = TcpStream::connect(addr).await.unwrap();
        let request = format!(
            "GET /ws HTTP/1.1\r\nHost: {addr}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\
             Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\
             {auth}\r\n\r\n"
        );
        stream.write_all(request.as_bytes()).await.unwrap();
        let mut head = Vec::new();
        let mut byte = [0u8; 1];
        while !head.ends_with(b"\r\n\r\n") {
            stream.read_exact(&mut byte).await.unwrap();
            head.push(byte[0]);
        }
        assert!(
            head.starts_with(b"HTTP/1.1 101"),
            "{}",
            String::from_utf8_lossy(&head)
        );
        Self {
            stream,
            actor_id,
            next_id: 0,
        }
    }

    /// Write one text frame.
    pub async fn write(&mut self, message: &Value) {
        write_text_frame(&mut self.stream, &message.to_string()).await;
    }

    /// Read one text frame, parsed.
    pub async fn read(&mut self) -> Value {
        let read = async {
            let mut header = [0u8; 2];
            self.stream.read_exact(&mut header).await.unwrap();
            assert_eq!(header[0] & 0x0f, 0x1, "a text frame");
            let len = match header[1] & 0x7f {
                126 => {
                    let mut extended = [0u8; 2];
                    self.stream.read_exact(&mut extended).await.unwrap();
                    usize::from(u16::from_be_bytes(extended))
                }
                127 => {
                    let mut extended = [0u8; 8];
                    self.stream.read_exact(&mut extended).await.unwrap();
                    usize::try_from(u64::from_be_bytes(extended)).unwrap()
                }
                short => usize::from(short),
            };
            let mut payload = vec![0u8; len];
            self.stream.read_exact(&mut payload).await.unwrap();
            serde_json::from_slice(&payload).unwrap()
        };
        tokio::time::timeout(STEP_TIMEOUT, read)
            .await
            .expect("the server writes a frame")
    }

    /// Send a request, returning its id.
    pub async fn send(&mut self, method: &str, params: Value) -> u64 {
        self.next_id += 1;
        let id = self.next_id;
        self.write(&json!({"jsonrpc": "2.0", "id": id, "method": method, "params": params}))
            .await;
        id
    }

    /// Read until the response to `id`, failing on any notification first.
    pub async fn response(&mut self, id: u64) -> Value {
        let message = self.read().await;
        assert_eq!(
            message["id"],
            json!(id),
            "the answer comes first: {message}"
        );
        message
    }

    /// A request's result, failing on an error.
    pub async fn call(&mut self, method: &str, params: Value) -> Value {
        let id = self.send(method, params).await;
        let response = self.response(id).await;
        assert!(response.get("error").is_none(), "{method}: {response}");
        response["result"].clone()
    }

    /// A request's error.
    pub async fn refused(&mut self, method: &str, params: Value) -> Value {
        let id = self.send(method, params).await;
        let response = self.response(id).await;
        assert!(
            response.get("error").is_some(),
            "{method} answered {response}"
        );
        response["error"].clone()
    }

    /// The next frame, a notification of `method`; its params.
    pub async fn heard(&mut self, method: &str) -> Value {
        let message = self.read().await;
        assert_eq!(message["method"], json!(method), "{message}");
        assert!(message.get("id").is_none());
        message["params"].clone()
    }
}

pub fn reason(error: &Value) -> &str {
    error["data"]["reason"].as_str().unwrap_or_default()
}
