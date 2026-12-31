//! [`InboundBody`] — a JSON request body, charged to the server's in-flight
//! budget as it arrives.
//!
//! A handler that takes its body as `Bytes` holds all of it before anything
//! counts it, so requests could hold bodies up to their route's cap each,
//! outside the budget ([`crate::InboundBytesBudget`]). This extractor charges
//! each piece the connection hands over before it keeps the piece. Nothing is
//! reserved, so a request is charged what it has sent and no more: a head
//! whose body never comes holds nothing, and a small body with no declared
//! length needs only its own size free. The pieces are copied into one buffer
//! that grows by doubling, so while a body is being read the buffer can be up
//! to twice what is charged, and both sizes exist for the length of a copy; a
//! body read to its end is cut to its size.
//!
//! The first piece the budget can't hold ends the read, what was held given
//! back and the rest left unread. A body that declares a length the budget
//! can't hold at that moment is refused before any of it is read. Either way
//! the extractor still succeeds: the refusal is carried to the handler
//! ([`InboundBody::admit`]), which answers it in its own shape and at its own
//! place among its checks, as it does a body past the token cap. So a
//! handler's earlier answers — a wrong content type, a missing credential —
//! come first, as the TS twin's do, which reads a body after them.
//!
//! The read has a deadline, [`INBOUND_BODY_READ_TIMEOUT`], in all: it bounds
//! how long a body that stalls or trickles holds the bytes it did send.

use std::time::Duration;

use axum::RequestExt as _;
use axum::body::{Body, Bytes, HttpBody as _};
use axum::extract::{FromRef, FromRequest, Request};
use axum::http::StatusCode;
use axum::response::{IntoResponse as _, Response};
use http_body_util::{BodyExt as _, LengthLimitError};

use crate::inbound_budget::{InboundBytesBudget, InboundBytesCharge};

/// How long a request body has to arrive, in all.
pub const INBOUND_BODY_READ_TIMEOUT: Duration = Duration::from_secs(30);

/// A request body read under the server's in-flight budget, or the fact that
/// the budget couldn't hold it.
///
/// Extract it last, in place of `Bytes`, in a handler whose state gives an
/// [`InboundBytesBudget`] ([`FromRef`]). The extractor's own rejections are
/// the read's, as `Bytes` answers them: `413` for a body past the route's cap,
/// `400` for a body that broke off, and that `400` for one the deadline cut
/// short.
///
/// A test that calls a handler directly builds one from a request in memory,
/// the budget itself serving as the state:
/// `InboundBody::from_request(Request::new(Body::from(bytes)), &budget)`.
#[must_use = "a body's charge is released when it is dropped"]
pub struct InboundBody(Option<(Bytes, InboundBytesCharge)>);

impl std::fmt::Debug for InboundBody {
    /// The size alone: a body can hold a password.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_tuple("InboundBody")
            .field(&self.0.as_ref().map(|(bytes, _)| bytes.len()))
            .finish()
    }
}

/// Why an [`InboundBody`] isn't admitted.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InboundBodyRefusal {
    /// The body holds more than [`crate::MAX_JSON_TOKENS`] tokens.
    TokenCap,
    /// The server's in-flight budget can't hold the body now, or its tokens.
    BudgetExhausted,
}

impl InboundBody {
    /// The body and its charge, the charge grown by the body's tokens
    /// ([`crate::inbound_charge`]), so what is held is what the parsed body
    /// costs. Hold the charge until the response.
    ///
    /// # Errors
    ///
    /// [`InboundBodyRefusal::BudgetExhausted`] when the budget couldn't hold
    /// the body, which then wasn't read to its end, or can't hold its tokens;
    /// [`InboundBodyRefusal::TokenCap`] when the body, read, holds too many.
    pub fn admit(self) -> Result<(Bytes, InboundBytesCharge), InboundBodyRefusal> {
        let (bytes, mut charge) = self.0.ok_or(InboundBodyRefusal::BudgetExhausted)?;
        let tokens = crate::count_json_tokens(&bytes).ok_or(InboundBodyRefusal::TokenCap)?;
        if !charge.try_grow(crate::inbound_charge(0, tokens)) {
            return Err(InboundBodyRefusal::BudgetExhausted);
        }
        Ok((bytes, charge))
    }
}

impl<S> FromRequest<S> for InboundBody
where
    InboundBytesBudget: FromRef<S>,
    S: Send + Sync,
{
    type Rejection = Response;

    async fn from_request(request: Request, state: &S) -> Result<Self, Self::Rejection> {
        let budget = InboundBytesBudget::from_ref(state);
        // counted against the route's cap, as `Bytes` reads it
        let body = request.into_limited_body();
        // the declared length, and 0 for a body with none
        let declared = usize::try_from(body.size_hint().lower()).unwrap_or(usize::MAX);
        if declared > budget.available() {
            return Ok(Self(None));
        }
        match tokio::time::timeout(INBOUND_BODY_READ_TIMEOUT, read_charged(body, &budget)).await {
            Ok(Ok(read)) => Ok(Self(read)),
            Ok(Err(error)) => Err(read_failed_response(&error)),
            Err(_elapsed) => Err(read_refused_response(StatusCode::BAD_REQUEST, "timed out")),
        }
    }
}

/// Read `body` to its end, each piece charged to `budget` before it is kept,
/// or `None` at the first piece the budget can't hold.
async fn read_charged(
    mut body: Body,
    budget: &InboundBytesBudget,
) -> Result<Option<(Bytes, InboundBytesCharge)>, axum::Error> {
    let Some(mut charge) = budget.try_charge(0) else {
        return Ok(None);
    };
    // copied out of the pieces: each is a view that keeps the connection's
    // whole read buffer alive, so many small ones would hold far more than
    // they are charged
    let mut bytes = Vec::new();
    while let Some(frame) = body.frame().await {
        // trailers aren't the body's
        let Ok(piece) = frame?.into_data() else {
            continue;
        };
        if !charge.try_grow(piece.len()) {
            return Ok(None);
        }
        bytes.extend_from_slice(&piece);
    }
    // the handler holds the body until its response, so not the spare capacity
    // the read grew
    bytes.shrink_to_fit();
    Ok(Some((bytes.into(), charge)))
}

/// What `Bytes` answers a read that failed with `error`: `413` past the
/// route's cap, `400` otherwise. axum keeps its own classifier private.
fn read_failed_response(error: &axum::Error) -> Response {
    let error: &(dyn std::error::Error + 'static) = error;
    let past_cap = std::iter::successors(Some(error), |link| link.source())
        .any(<dyn std::error::Error>::is::<LengthLimitError>);
    let status = if past_cap {
        StatusCode::PAYLOAD_TOO_LARGE
    } else {
        StatusCode::BAD_REQUEST
    };
    read_refused_response(status, &error.to_string())
}

/// The plain text axum gives a body it couldn't read.
fn read_refused_response(status: StatusCode, why: &str) -> Response {
    (status, format!("Failed to buffer the request body: {why}")).into_response()
}

#[cfg(test)]
mod tests {
    //! The extractor over real connections, behind the two limit layers a
    //! `compose_stack` group mounts: what each framing of a body holds, that a
    //! stalled one holds only what it sent, that the read's own refusals are
    //! `Bytes`', and that every way out gives the charge back.

    use std::net::SocketAddr;

    use axum::Router;
    use axum::extract::{DefaultBodyLimit, State};
    use axum::routing::post;
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
    use tokio::net::TcpStream;

    use super::*;
    use crate::INBOUND_BYTES_BUDGET_PER_PROCESS as FULL;
    use crate::body_limit::body_limit_layer;

    /// The route's body cap.
    const CAP: usize = 1024 * 1024;

    /// Longer than any answer here takes, so a lost one fails, not hangs.
    const PATIENCE: Duration = Duration::from_secs(10);

    #[derive(Clone)]
    struct TestState {
        budget: InboundBytesBudget,
    }

    impl FromRef<TestState> for InboundBytesBudget {
        fn from_ref(state: &TestState) -> Self {
            state.budget.clone()
        }
    }

    /// Answers what the handler was handed: the body's length and the bytes
    /// charged while it runs, or the refusal.
    async fn handler(State(state): State<TestState>, body: InboundBody) -> String {
        match body.admit() {
            Ok((bytes, _charge)) => {
                format!("read {} held {}", bytes.len(), charged(&state.budget))
            }
            Err(refusal) => format!("{refusal:?}"),
        }
    }

    /// The same read by the extractor this one stands in for.
    async fn plain_handler(body: Bytes) -> String {
        format!("read {}", body.len())
    }

    fn charged(budget: &InboundBytesBudget) -> usize {
        FULL - budget.available()
    }

    /// Serve the two handlers at `/` and `/bytes` behind the limits, over
    /// `budget`.
    async fn serve(budget: &InboundBytesBudget) -> SocketAddr {
        let router = Router::new()
            .route("/", post(handler))
            .route("/bytes", post(plain_handler))
            .with_state(TestState {
                budget: budget.clone(),
            })
            .layer(DefaultBodyLimit::max(CAP))
            .layer(body_limit_layer(CAP));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind");
        let addr = listener.local_addr().expect("local addr");
        tokio::spawn(async move { axum::serve(listener, router).await.expect("serve") });
        addr
    }

    /// A `POST /` head carrying `framing`'s header lines.
    fn head(framing: &str) -> String {
        format!("POST / HTTP/1.1\r\nhost: test\r\n{framing}\r\n")
    }

    /// Connect and send `text`.
    async fn open(addr: SocketAddr, text: &str) -> TcpStream {
        let mut stream = TcpStream::connect(addr).await.expect("connect");
        stream.write_all(text.as_bytes()).await.expect("write");
        stream
    }

    /// Read one answer: its head, the `date` left out, and its body.
    async fn answer(stream: &mut TcpStream) -> (String, String) {
        let mut received = Vec::new();
        let mut buffer = [0_u8; 4096];
        loop {
            let n = tokio::time::timeout(PATIENCE, stream.read(&mut buffer))
                .await
                .expect("an answer")
                .expect("read");
            received.extend_from_slice(&buffer[..n]);
            let text = String::from_utf8_lossy(&received);
            if n == 0 || is_whole(&text) {
                let (head, body) = text.split_once("\r\n\r\n").unwrap_or((&text, ""));
                let head: Vec<_> = head.lines().filter(|l| !l.starts_with("date: ")).collect();
                return (head.join("\n"), body.to_owned());
            }
        }
    }

    /// Whether `text` holds a response head and the body its length declares.
    fn is_whole(text: &str) -> bool {
        let Some((head, body)) = text.split_once("\r\n\r\n") else {
            return false;
        };
        head.lines()
            .find_map(|line| line.strip_prefix("content-length: ")?.parse().ok())
            .is_some_and(|len: usize| body.len() >= len)
    }

    /// Send `request` and read the answer's body, held to a `200`.
    async fn ok(addr: SocketAddr, request: &str) -> String {
        let (head, body) = answer(&mut open(addr, request).await).await;
        assert!(head.starts_with("HTTP/1.1 200 OK"), "{head}");
        body
    }

    /// Wait until `budget` has exactly `bytes` charged.
    async fn until_charged(budget: &InboundBytesBudget, bytes: usize) {
        let started = std::time::Instant::now();
        while charged(budget) != bytes {
            assert!(
                started.elapsed() < PATIENCE,
                "{} charged, not {bytes}",
                charged(budget)
            );
            // no timer: under a paused clock an idle wait would end at the deadline
            tokio::task::yield_now().await;
        }
    }

    const BODY: &str = r#"{"a":1}"#;

    fn declared(body: &str) -> String {
        format!(
            "{}{body}",
            head(&format!("content-length: {}\r\n", body.len()))
        )
    }

    const CHUNKED: &str = "transfer-encoding: chunked\r\n";

    fn chunk(text: &str) -> String {
        format!("{:x}\r\n{text}\r\n", text.len())
    }

    fn chunked(body: &str) -> String {
        format!("{}{}0\r\n\r\n", head(CHUNKED), chunk(body))
    }

    /// What the handler holds for [`BODY`] once admitted: its text and tokens.
    fn held() -> usize {
        crate::inbound_charge(
            BODY.len(),
            crate::count_json_tokens(BODY.as_bytes()).expect("under the cap"),
        )
    }

    #[tokio::test]
    async fn each_framing_is_held_at_the_parsed_bodys_cost() {
        let budget = InboundBytesBudget::new();
        let addr = serve(&budget).await;
        let read = format!("read {} held {}", BODY.len(), held());
        let both = chunked(BODY).replace(CHUNKED, &format!("content-length: 3\r\n{CHUNKED}"));
        let in_pieces = format!(
            "{}{}{}0\r\n\r\n",
            head(CHUNKED),
            chunk(&BODY[..2]),
            chunk(&BODY[2..])
        );
        for request in [declared(BODY), chunked(BODY), both, in_pieces] {
            assert_eq!(ok(addr, &request).await, read, "{request}");
        }
        // neither header is no body: nothing to charge, and nothing to parse
        assert_eq!(ok(addr, &head("")).await, "read 0 held 0");
        assert_eq!(charged(&budget), 0, "every charge came back");
    }

    /// Any framing needs its own size free, and not the route's cap.
    #[tokio::test]
    async fn a_body_that_just_fits_is_read() {
        let budget = InboundBytesBudget::new();
        let addr = serve(&budget).await;
        let hog = budget.try_charge(FULL - held()).expect("room");
        for request in [declared(BODY), chunked(BODY)] {
            assert_eq!(ok(addr, &request).await, format!("read 7 held {FULL}"));
        }
        drop(hog);
    }

    /// A declared length the budget can't hold is refused with nothing read:
    /// the answer comes with none of the body sent.
    #[tokio::test]
    async fn a_declared_body_the_budget_cant_hold_is_not_read() {
        let budget = InboundBytesBudget::new();
        let addr = serve(&budget).await;
        let hog = budget.try_charge(FULL - (BODY.len() - 1)).expect("room");
        assert_eq!(
            ok(addr, &head("content-length: 7\r\n")).await,
            "BudgetExhausted"
        );
        drop(hog);
        let hog = budget.try_charge(FULL).expect("the whole budget");
        // no body is charged nothing, so it is read beside the budget's holder
        assert_eq!(ok(addr, &head("")).await, format!("read 0 held {FULL}"));
        drop(hog);
        assert_eq!(charged(&budget), 0);
    }

    /// A body with no declared length is refused at the piece that doesn't
    /// fit, its end never sent, having held only the pieces that did.
    #[tokio::test]
    async fn a_chunked_body_is_refused_at_the_piece_that_doesnt_fit() {
        let budget = InboundBytesBudget::new();
        let addr = serve(&budget).await;
        let hog = budget.try_charge(FULL - 10).expect("room");
        let mut stream = open(addr, &format!("{}{}", head(CHUNKED), chunk("123456"))).await;
        until_charged(&budget, FULL - 4).await;
        stream
            .write_all(chunk("789abc").as_bytes())
            .await
            .expect("write");
        assert_eq!(answer(&mut stream).await.1, "BudgetExhausted");
        assert_eq!(charged(&budget), FULL - 10, "what it held came back");
        drop(hog);
    }

    /// A declared length the budget could hold when the read began reserves
    /// nothing: with the room taken since, the piece that doesn't fit is
    /// refused, and what the body held comes back.
    #[tokio::test]
    async fn a_declared_body_is_refused_at_the_piece_that_doesnt_fit() {
        let budget = InboundBytesBudget::new();
        let addr = serve(&budget).await;
        let hog = budget.try_charge(FULL - 12).expect("room");
        let request = format!("{}123456", head("content-length: 12\r\n"));
        let mut stream = open(addr, &request).await;
        until_charged(&budget, FULL - 6).await;
        let taken_since = budget.try_charge(6).expect("room");
        stream.write_all(b"789abc").await.expect("write");
        assert_eq!(answer(&mut stream).await.1, "BudgetExhausted");
        assert_eq!(charged(&budget), FULL - 6, "what it held came back");
        drop((hog, taken_since));
    }

    /// Requests whose body never comes hold nothing, however much they
    /// declare. `Expect` shows each is being read: hyper asks for the body
    /// once the extractor polls it.
    #[tokio::test]
    async fn stalled_heads_hold_nothing() {
        let budget = InboundBytesBudget::new();
        let addr = serve(&budget).await;
        let mut stalled = Vec::new();
        for framing in [format!("content-length: {CAP}\r\n"), CHUNKED.to_owned()] {
            // as many as would fill the budget at the cap each
            for _ in 0..FULL / CAP {
                let request = head(&format!("{framing}expect: 100-continue\r\n"));
                let mut stream = open(addr, &request).await;
                let mut asked = [0; 25];
                tokio::time::timeout(PATIENCE, stream.read_exact(&mut asked))
                    .await
                    .expect("asked for the body")
                    .expect("read");
                assert_eq!(&asked, b"HTTP/1.1 100 Continue\r\n\r\n");
                stalled.push(stream);
            }
        }
        assert_eq!(charged(&budget), 0, "{} stalled", stalled.len());
        assert_eq!(
            ok(addr, &declared(BODY)).await,
            format!("read 7 held {}", held())
        );
    }

    /// A body that stalls holds the bytes it sent until the deadline, then
    /// answers the `400` and gives them back.
    #[tokio::test(start_paused = true)]
    async fn a_stalled_body_holds_what_it_sent_until_the_deadline() {
        let budget = InboundBytesBudget::new();
        let addr = serve(&budget).await;
        for partial in [
            format!("{}{}", head("content-length: 1000\r\n"), "x".repeat(300)),
            format!("{}{}", head(CHUNKED), chunk(&"x".repeat(300))),
        ] {
            let started = tokio::time::Instant::now();
            let mut stream = open(addr, &partial).await;
            until_charged(&budget, 300).await;
            // read with no timer of this test's own, which would fire first
            let mut received = String::new();
            stream.read_to_string(&mut received).await.expect("read");
            assert!(
                received.starts_with("HTTP/1.1 400 Bad Request"),
                "{received}"
            );
            assert!(
                received.ends_with("\r\n\r\nFailed to buffer the request body: timed out"),
                "{received}"
            );
            assert!(started.elapsed() >= INBOUND_BODY_READ_TIMEOUT);
            assert_eq!(charged(&budget), 0);
        }
    }

    /// The deadline is the whole body's: a piece that arrives late doesn't
    /// start it again.
    #[tokio::test(start_paused = true)]
    async fn a_later_piece_doesnt_move_the_deadline() {
        let budget = InboundBytesBudget::new();
        let addr = serve(&budget).await;
        let piece = "x".repeat(300);
        let started = tokio::time::Instant::now();
        let mut stream = open(addr, &format!("{}{}", head(CHUNKED), chunk(&piece))).await;
        until_charged(&budget, 300).await;
        tokio::time::sleep(INBOUND_BODY_READ_TIMEOUT * 2 / 3).await;
        stream
            .write_all(chunk(&piece).as_bytes())
            .await
            .expect("write");
        until_charged(&budget, 600).await;
        let mut received = String::new();
        stream.read_to_string(&mut received).await.expect("read");
        assert!(
            received.starts_with("HTTP/1.1 400 Bad Request"),
            "{received}"
        );
        assert!(started.elapsed() >= INBOUND_BODY_READ_TIMEOUT);
        assert!(started.elapsed() < INBOUND_BODY_READ_TIMEOUT * 4 / 3);
        assert_eq!(charged(&budget), 0);
    }

    /// A body past the cap and one that breaks off are answered as a handler
    /// taking `Bytes` answers them, head and body, each with its charge given
    /// back.
    #[tokio::test]
    async fn the_reads_own_refusals_are_those_of_bytes() {
        let budget = InboundBytesBudget::new();
        let addr = serve(&budget).await;
        let over = "x".repeat(CAP + 1);
        let refusals = [
            (head(&format!("content-length: {}\r\n", CAP + 1)), "413"),
            (chunked(&over), "413"),
            (format!("{}{}", head("content-length: 7\r\n"), "ab"), "400"),
            (format!("{}{}", head(CHUNKED), chunk("ab")), "400"),
            (format!("{}zz\r\n", head(CHUNKED)), "400"),
        ];
        for (request, status) in refusals {
            let mut answers = Vec::new();
            for path in ["/", "/bytes"] {
                let request = request.replacen("POST / ", &format!("POST {path} "), 1);
                let mut stream = open(addr, &request).await;
                // half-closed, so a body short of its length has broken off
                stream.shutdown().await.expect("half-close");
                answers.push(answer(&mut stream).await);
            }
            assert_eq!(answers[0], answers[1]);
            let (head, _) = &answers[0];
            assert!(head.starts_with(&format!("HTTP/1.1 {status} ")), "{head}");
        }
        assert_eq!(charged(&budget), 0);
    }

    /// With neither limit mounted, axum's own 2 MiB default holds, as it does
    /// for `Bytes`.
    #[tokio::test]
    async fn with_no_limit_mounted_axums_default_holds() {
        let budget = InboundBytesBudget::new();
        for (len, fits) in [(2 * 1024 * 1024, true), (2 * 1024 * 1024 + 1, false)] {
            let request = Request::new(Body::from(vec![b' '; len]));
            let refused = InboundBody::from_request(request, &budget).await.err();
            let status = refused.map(|response| response.status());
            assert_eq!(status, (!fits).then_some(StatusCode::PAYLOAD_TOO_LARGE));
        }
        assert_eq!(charged(&budget), 0);
    }

    /// A client that goes away mid-body leaves nothing charged.
    #[tokio::test]
    async fn a_dropped_request_gives_its_charge_back() {
        let budget = InboundBytesBudget::new();
        let addr = serve(&budget).await;
        let stream = open(addr, &format!("{}{BODY}", head("content-length: 700\r\n"))).await;
        until_charged(&budget, BODY.len()).await;
        drop(stream);
        until_charged(&budget, 0).await;
    }

    /// A body in memory, the budget itself as the state: what a test that
    /// calls a handler directly hands it.
    #[tokio::test]
    async fn a_body_in_memory_is_charged_its_length() {
        let budget = InboundBytesBudget::new();
        let read = async || {
            InboundBody::from_request(Request::new(Body::from(BODY)), &budget)
                .await
                .expect("the body reads")
        };
        let body = read().await;
        assert_eq!(charged(&budget), BODY.len());
        assert_eq!(format!("{body:?}"), "InboundBody(Some(7))");
        let (bytes, charge) = body.admit().expect("admitted");
        assert_eq!((bytes.len(), charge.bytes()), (BODY.len(), held()));
        drop(charge);
        let hog = budget.try_charge(FULL).expect("the whole budget");
        assert_eq!(
            read().await.admit().err(),
            Some(InboundBodyRefusal::BudgetExhausted)
        );
        drop(hog);
    }
}
