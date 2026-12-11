//! ICE servers for a room's peers: the env that lists them, the TURN REST
//! credential each seat gets, and a [`RoomJoinExtra`] answering them as the
//! join's `extra`.
//!
//! A mesh room's peers connect to each other directly; the server relays only
//! their signals. To find a path across NATs a browser needs STUN servers, and
//! where no direct path exists, a TURN relay. The join answers both as
//! `extra: {ice_servers: [...]}`, an `RTCIceServer` list the client passes
//! straight to `RTCPeerConnection`. A seat's credentials are minted at its
//! join, so a rejoin gets fresh ones.
//!
//! ## The env ([`IceEnv::from_vars`])
//!
//! Read beside [`fuz_http::BaseServerEnv`], through the same lookup:
//!
//! - `FUZ_ICE_URLS` — comma-separated `stun:`, `turn:`, or `turns:` URLs.
//!   Unset is no ICE servers (`ice_servers: []`, host candidates only). A
//!   blank value, a blank entry (`a,,b`, a trailing comma), any other scheme,
//!   and an entry `RTCPeerConnection` would throw on are refused: whitespace
//!   or a control character inside, a `/`, `@`, or `#` after the scheme, no
//!   host (`turn:?transport=udp`), any query on a `stun:` URL, and a `turn:`
//!   or `turns:` query other than exactly `transport=udp` or `transport=tcp`.
//!   A refused entry is quoted with [`quote_entry`]'s escapes, the TS twin's
//!   to the character.
//! - `SECRET_FUZ_TURN_SECRET` — the relay's shared secret (coturn's
//!   `static-auth-secret`, under `use-auth-secret`). Required when any URL is
//!   `turn:` or `turns:`, refused when none is, so a secret never sits unused
//!   and a relay is never listed without credentials. At least
//!   [`TURN_SECRET_MIN_BYTES`] bytes, without whitespace at either end (a
//!   templating slip the relay's config would not share).
//! - `FUZ_TURN_TTL_SECONDS` — how long a credential lives, default
//!   [`DEFAULT_TURN_TTL_SECONDS`], from [`TURN_TTL_SECONDS_MIN`] to
//!   [`TURN_TTL_SECONDS_MAX`]. Refused when set
//!   without a TURN URL, as the secret is.
//!
//! Each refusal is a [`ServerEnvError`] naming the var; none quotes the
//! secret.
//!
//! ## The credential ([`turn_credential`])
//!
//! The TURN REST scheme coturn's `use-auth-secret` checks: the username is
//! `<expiry>:<user>`, the expiry in Unix seconds, and the credential is
//! `base64(HMAC-SHA1(secret, username))`, standard alphabet, padded. The relay
//! recomputes it and refuses a username whose expiry has passed. The room's
//! `<user>` is the member's id in the room (by default one per seat), opaque,
//! so the relay's logs name no account.
//!
//! ## The answer ([`IceEnv::ice_servers`])
//!
//! At most two entries: every STUN URL in one, without credentials, then every
//! TURN URL in one, with the seat's username and credential. One entry per
//! kind because `RTCIceServer.urls` is a list for exactly this — the URLs of
//! one relay share a credential — so a seat mints one, however many
//! transports the operator lists. The entries keep the env's URL order within
//! each kind.

use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64;
use fuz_http::ServerEnvError;
use hmac::{Hmac, Mac};
use serde::Serialize;
use serde_json::{Value, json};
use sha1::Sha1;

use super::{RoomJoinExtra, RoomJoinExtraInput};

/// The env var listing the ICE servers' URLs ([`IceEnv`]).
pub const ICE_URLS_VAR: &str = "FUZ_ICE_URLS";
/// The env var holding the TURN relay's shared secret ([`TurnSecret`]).
pub const TURN_SECRET_VAR: &str = "SECRET_FUZ_TURN_SECRET";
/// The env var bounding a TURN credential's life ([`TurnRelay::ttl_seconds`]).
pub const TURN_TTL_SECONDS_VAR: &str = "FUZ_TURN_TTL_SECONDS";

/// The shortest secret [`TURN_SECRET_VAR`] admits, in bytes.
///
/// The floor the spine sets for its cookie keys (`SECRET_FUZ_COOKIE_KEYS`), since this
/// secret is as strong a key — anyone holding it mints relay credentials.
pub const TURN_SECRET_MIN_BYTES: usize = 32;

/// A credential's life when [`TURN_TTL_SECONDS_VAR`] is unset: 12 hours.
///
/// Longer than a call, so a seat's relay outlives the conversation it carries
/// (the relay re-checks the credential when the client refreshes its
/// allocation, so an expired one ends the relay mid-call).
pub const DEFAULT_TURN_TTL_SECONDS: u64 = 12 * 60 * 60;
/// The shortest life admitted: 10 minutes, coturn's default allocation
/// lifetime, so a credential outlives at least the first refresh.
pub const TURN_TTL_SECONDS_MIN: u64 = 10 * 60;
/// The longest life admitted: 7 days. A leaked credential relays until it
/// expires, so the bound keeps that finite while leaving room for a room
/// held open for days.
pub const TURN_TTL_SECONDS_MAX: u64 = 7 * 24 * 60 * 60;

/// A TURN relay's shared secret. `Debug` never shows it.
#[derive(Clone)]
pub struct TurnSecret(String);

impl TurnSecret {
    /// Wrap `secret`, unchecked: the env reader checks what it reads, and a
    /// test or a consumer with its own source owns its value.
    #[must_use]
    pub const fn new(secret: String) -> Self {
        Self(secret)
    }
}

impl std::fmt::Debug for TurnSecret {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("TurnSecret(<redacted>)")
    }
}

/// A TURN REST credential, as `RTCIceServer` takes it.
#[derive(Clone, PartialEq, Eq)]
pub struct TurnCredential {
    /// `<expiry>:<user>`, the expiry in Unix seconds.
    pub username: String,
    /// `base64(HMAC-SHA1(secret, username))`.
    pub credential: String,
}

impl std::fmt::Debug for TurnCredential {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TurnCredential")
            .field("username", &self.username)
            .field("credential", &"<redacted>")
            .finish()
    }
}

/// The TURN REST credential for `user`, valid until `expires_at` (Unix
/// seconds): coturn's `use-auth-secret` scheme (module doc).
///
/// # Panics
///
/// Cannot panic: `Hmac<Sha1>` accepts a key of any length, so its
/// `new_from_slice` never refuses one.
#[must_use]
pub fn turn_credential(secret: &TurnSecret, expires_at: u64, user: &str) -> TurnCredential {
    let username = format!("{expires_at}:{user}");
    #[expect(
        clippy::expect_used,
        reason = "invariant enforced by `Hmac<Sha1>`: it accepts any key length"
    )]
    let mut mac = Hmac::<Sha1>::new_from_slice(secret.0.as_bytes())
        .expect("HMAC-SHA1 accepts any key length");
    mac.update(username.as_bytes());
    let credential = BASE64.encode(mac.finalize().into_bytes());
    TurnCredential {
        username,
        credential,
    }
}

/// The TURN half of [`IceEnv`]: its URLs, the secret, and a credential's life.
#[derive(Debug, Clone)]
pub struct TurnRelay {
    /// The `turn:` and `turns:` URLs, in the env's order, never empty.
    pub urls: Vec<String>,
    pub secret: TurnSecret,
    /// How long a credential minted at a join lives.
    pub ttl_seconds: u64,
}

/// The ICE servers a room's joins answer (module doc). The default lists none.
#[derive(Debug, Clone, Default)]
pub struct IceEnv {
    /// The `stun:` URLs, in the env's order.
    pub stun_urls: Vec<String>,
    /// The relay, when any URL is `turn:` or `turns:`.
    pub turn: Option<TurnRelay>,
}

/// One `RTCIceServer`.
#[derive(Serialize)]
struct IceServer<'a> {
    urls: &'a [String],
    #[serde(skip_serializing_if = "Option::is_none")]
    username: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    credential: Option<String>,
}

impl IceEnv {
    /// Read and validate from `get`, a var lookup (an
    /// [`fuz_http::EnvLookup`]'s `get` in production; a map in tests).
    ///
    /// # Errors
    ///
    /// [`ServerEnvError`] naming the var (module doc): a malformed
    /// [`ICE_URLS_VAR`]; a TURN URL without [`TURN_SECRET_VAR`], or the secret
    /// or [`TURN_TTL_SECONDS_VAR`] set without one; a secret that is short or
    /// has whitespace at either end; a TTL that isn't a whole number of
    /// seconds within the bounds.
    pub fn from_vars(get: &impl Fn(&str) -> Option<String>) -> Result<Self, ServerEnvError> {
        let mut stun_urls = Vec::new();
        let mut turn_urls = Vec::new();
        if let Some(value) = get(ICE_URLS_VAR) {
            if value.trim().is_empty() {
                return Err(ServerEnvError(format!(
                    "{ICE_URLS_VAR}: blank: set a value or leave it unset"
                )));
            }
            for entry in value.split(',') {
                let url = parse_ice_url(entry.trim())
                    .map_err(|reason| ServerEnvError(format!("{ICE_URLS_VAR}: {reason}")))?;
                match url {
                    IceUrl::Stun(url) => stun_urls.push(url),
                    IceUrl::Turn(url) => turn_urls.push(url),
                }
            }
        }
        let secret = get(TURN_SECRET_VAR);
        let ttl = get(TURN_TTL_SECONDS_VAR);
        if turn_urls.is_empty() {
            for (var, value) in [(TURN_SECRET_VAR, &secret), (TURN_TTL_SECONDS_VAR, &ttl)] {
                if value.is_some() {
                    return Err(ServerEnvError(format!(
                        "{var}: set, but {ICE_URLS_VAR} lists no turn: or turns: URL to use it"
                    )));
                }
            }
            return Ok(Self {
                stun_urls,
                turn: None,
            });
        }
        let Some(secret) = secret else {
            return Err(ServerEnvError(format!(
                "{TURN_SECRET_VAR}: required: {ICE_URLS_VAR} lists a turn: or turns: URL, whose \
                 credentials are minted from the relay's shared secret"
            )));
        };
        if secret.trim() != secret {
            return Err(ServerEnvError(format!(
                "{TURN_SECRET_VAR}: has whitespace at its start or end"
            )));
        }
        if secret.len() < TURN_SECRET_MIN_BYTES {
            return Err(ServerEnvError(format!(
                "{TURN_SECRET_VAR}: must be at least {TURN_SECRET_MIN_BYTES} bytes, got {}",
                secret.len()
            )));
        }
        let ttl_seconds = ttl.map_or(Ok(DEFAULT_TURN_TTL_SECONDS), |value| parse_ttl(&value))?;
        Ok(Self {
            stun_urls,
            turn: Some(TurnRelay {
                urls: turn_urls,
                secret: TurnSecret::new(secret),
                ttl_seconds,
            }),
        })
    }

    /// The `ice_servers` list for `user` at `now` (Unix seconds): the STUN
    /// entry, then the TURN entry with a credential expiring at `now` plus
    /// the relay's TTL; a kind with no URLs has no entry.
    #[must_use]
    pub fn ice_servers(&self, user: &str, now: u64) -> Value {
        let mut servers = Vec::with_capacity(2);
        if !self.stun_urls.is_empty() {
            servers.push(IceServer {
                urls: &self.stun_urls,
                username: None,
                credential: None,
            });
        }
        if let Some(turn) = &self.turn {
            let TurnCredential {
                username,
                credential,
            } = turn_credential(&turn.secret, now.saturating_add(turn.ttl_seconds), user);
            servers.push(IceServer {
                urls: &turn.urls,
                username: Some(username),
                credential: Some(credential),
            });
        }
        json!(servers)
    }

    /// The join's `extra` for each admitted seat: `{ice_servers}`, the
    /// member's id in the room as the TURN user, at the system clock. An env
    /// with no URLs answers `{ice_servers: []}`.
    #[must_use]
    pub fn join_extra(self) -> RoomJoinExtra {
        Arc::new(move |input: &RoomJoinExtraInput<'_>| {
            let now = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map_or(0, |elapsed| elapsed.as_secs());
            json!({ "ice_servers": self.ice_servers(&input.member_id.to_string(), now) })
        })
    }
}

/// An [`ICE_URLS_VAR`] entry, by kind.
enum IceUrl {
    Stun(String),
    Turn(String),
}

/// One trimmed [`ICE_URLS_VAR`] entry, or why it's refused.
fn parse_ice_url(entry: &str) -> Result<IceUrl, String> {
    if entry.is_empty() {
        return Err("blank entry: list URLs separated by single commas".to_owned());
    }
    let quoted = quote_entry(entry);
    if entry.chars().any(|c| c.is_whitespace() || c.is_control()) {
        return Err(format!("{quoted}: has whitespace or a control character"));
    }
    let (rest, is_turn) = if let Some(rest) = entry.strip_prefix("stun:") {
        (rest, false)
    } else if let Some(rest) = entry
        .strip_prefix("turn:")
        .or_else(|| entry.strip_prefix("turns:"))
    {
        (rest, true)
    } else {
        return Err(format!("{quoted}: must start with stun:, turn:, or turns:"));
    };
    // the shape `RTCPeerConnection` validates, refused here so a URL every
    // browser would throw on fails the boot instead of every call
    if rest.contains(['/', '@', '#']) {
        return Err(format!("{quoted}: has a '/', '@', or '#'"));
    }
    let (host, query) = rest
        .split_once('?')
        .map_or((rest, None), |(host, query)| (host, Some(query)));
    if host.is_empty() {
        return Err(format!("{quoted}: names no host"));
    }
    match (is_turn, query) {
        (_, None) | (true, Some("transport=udp" | "transport=tcp")) => {}
        (false, Some(_)) => return Err(format!("{quoted}: a stun: URL takes no query")),
        (true, Some(_)) => {
            return Err(format!(
                "{quoted}: a turn: or turns: URL's only query is transport=udp or transport=tcp"
            ));
        }
    }
    let url = entry.to_owned();
    Ok(if is_turn {
        IceUrl::Turn(url)
    } else {
        IceUrl::Stun(url)
    })
}

/// `entry` in double quotes, for a refusal: `"` and `\` backslash-escaped,
/// and every whitespace or control character but the space as `\u{<hex>}`,
/// so an operator sees what the value holds. The TS twin's `quote_entry`,
/// to the character (not `{entry:?}`, whose escapes JSON's don't match).
fn quote_entry(entry: &str) -> String {
    use std::fmt::Write as _;
    let mut quoted = String::with_capacity(entry.len() + 2);
    quoted.push('"');
    for c in entry.chars() {
        match c {
            '"' => quoted.push_str("\\\""),
            '\\' => quoted.push_str("\\\\"),
            ' ' => quoted.push(' '),
            c if c.is_whitespace() || c.is_control() => {
                let _ = write!(quoted, "\\u{{{:x}}}", u32::from(c));
            }
            c => quoted.push(c),
        }
    }
    quoted.push('"');
    quoted
}

/// A [`TURN_TTL_SECONDS_VAR`] value: trimmed, then a whole number of seconds
/// within the bounds. One refusal for every failure, the TS twin's text.
fn parse_ttl(value: &str) -> Result<u64, ServerEnvError> {
    value
        .trim()
        .parse::<u64>()
        .ok()
        .filter(|seconds| (TURN_TTL_SECONDS_MIN..=TURN_TTL_SECONDS_MAX).contains(seconds))
        .ok_or_else(|| {
            ServerEnvError(format!(
                "{TURN_TTL_SECONDS_VAR}: must be a whole number of seconds between \
                 {TURN_TTL_SECONDS_MIN} and {TURN_TTL_SECONDS_MAX}"
            ))
        })
}

#[cfg(test)]
mod tests {
    use std::collections::HashMap;

    use super::*;

    const SECRET: &str = "coturn-test-secret-at-least-32-bytes";
    const MEMBER: &str = "0f3b5c2e-8a41-4d6b-9e27-3c5d1a7f9b08";

    fn read(pairs: &[(&str, &str)]) -> Result<IceEnv, ServerEnvError> {
        let map: HashMap<String, String> = pairs
            .iter()
            .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
            .collect();
        IceEnv::from_vars(&|k| map.get(k).cloned())
    }

    fn refusal(pairs: &[(&str, &str)]) -> String {
        read(pairs).unwrap_err().0
    }

    /// Derived outside this code, with
    /// `printf %s "$username" | openssl dgst -sha1 -hmac "$secret" -binary | base64`
    /// (and Python's `hmac` agreeing); the TS twin pins the same vector.
    #[test]
    fn the_credential_matches_the_known_answer() {
        let credential =
            turn_credential(&TurnSecret::new(SECRET.to_owned()), 1_767_225_600, MEMBER);
        assert_eq!(
            credential.username,
            "1767225600:0f3b5c2e-8a41-4d6b-9e27-3c5d1a7f9b08"
        );
        assert_eq!(credential.credential, "o0RT3y2zH4QGup5TckXe4/F2iME=");
    }

    #[test]
    fn unset_lists_no_servers() {
        let env = read(&[]).unwrap();
        assert_eq!(env.ice_servers(MEMBER, 0), json!([]));
    }

    #[test]
    fn stun_only_answers_one_entry_without_credentials() {
        let env = read(&[(ICE_URLS_VAR, " stun:a.test:3478 , stun:b.test ")]).unwrap();
        assert_eq!(
            env.ice_servers(MEMBER, 0),
            json!([{"urls": ["stun:a.test:3478", "stun:b.test"]}])
        );
    }

    #[test]
    fn turn_urls_share_one_entry_with_the_seat_credential() {
        let env = read(&[
            (
                ICE_URLS_VAR,
                "turn:r.test:3478?transport=udp,stun:r.test:3478,turns:r.test:5349?transport=tcp",
            ),
            (TURN_SECRET_VAR, SECRET),
            (TURN_TTL_SECONDS_VAR, "3600"),
        ])
        .unwrap();
        assert_eq!(
            env.ice_servers(MEMBER, 1_767_222_000),
            json!([
                {"urls": ["stun:r.test:3478"]},
                {
                    "urls": ["turn:r.test:3478?transport=udp", "turns:r.test:5349?transport=tcp"],
                    "username": "1767225600:0f3b5c2e-8a41-4d6b-9e27-3c5d1a7f9b08",
                    "credential": "o0RT3y2zH4QGup5TckXe4/F2iME="
                }
            ])
        );
    }

    #[test]
    fn join_extra_mints_for_the_seat_at_the_system_clock() {
        let env = read(&[
            (ICE_URLS_VAR, "stun:r.test,turn:r.test"),
            (TURN_SECRET_VAR, SECRET),
            (TURN_TTL_SECONDS_VAR, "3600"),
        ])
        .unwrap();
        let extra = env.join_extra();
        let member_id = fuz_realtime::MemberId::random();
        let room_id = fuz_realtime::RoomId::parse("r").unwrap();
        let before = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs();
        let value = extra(&RoomJoinExtraInput {
            room_id: &room_id,
            member_id,
        });
        let after = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs();
        let servers = value["ice_servers"].as_array().unwrap();
        assert_eq!(servers[0], json!({"urls": ["stun:r.test"]}));
        let username = servers[1]["username"].as_str().unwrap();
        let (expiry, user) = username.split_once(':').unwrap();
        assert_eq!(user, member_id.to_string());
        let expiry: u64 = expiry.parse().unwrap();
        assert!((before + 3600..=after + 3600).contains(&expiry), "{expiry}");
        let expected = turn_credential(&TurnSecret::new(SECRET.to_owned()), expiry, user);
        assert_eq!(servers[1]["credential"], json!(expected.credential));
    }

    #[test]
    fn the_ttl_defaults_to_twelve_hours() {
        let env = read(&[(ICE_URLS_VAR, "turn:r.test"), (TURN_SECRET_VAR, SECRET)]).unwrap();
        assert_eq!(env.turn.unwrap().ttl_seconds, 43_200);
    }

    #[test]
    fn malformed_urls_are_refused_naming_the_var() {
        for value in [
            "",
            "  ",
            "stun:a,,stun:b",
            "stun:a,",
            "http://a",
            "STUN:a",
            "stun:",
            "turns:",
            "stun:a b",
            "stun:a?transport=udp",
            "turn:?transport=udp",
            "turn:a?",
            "turn:a?transport=sctp",
            "turn:a?transport=udp&x=1",
            "turn://a",
            "turn:a/b",
            "turn:user@a",
            "stun:a#f",
        ] {
            let message = refusal(&[(ICE_URLS_VAR, value)]);
            assert!(
                message.starts_with("FUZ_ICE_URLS: "),
                "{value:?}: {message}"
            );
        }
    }

    #[test]
    fn the_url_shapes_a_browser_takes_are_admitted() {
        let env = read(&[
            (
                ICE_URLS_VAR,
                "stun:[::1]:3478,turn:host?transport=tcp,turns:[::1]:5349?transport=udp",
            ),
            (TURN_SECRET_VAR, SECRET),
        ])
        .unwrap();
        assert_eq!(env.stun_urls, ["stun:[::1]:3478"]);
        assert_eq!(
            env.turn.unwrap().urls,
            ["turn:host?transport=tcp", "turns:[::1]:5349?transport=udp"]
        );
    }

    /// The TS twin pins the same texts.
    #[test]
    fn refusals_quote_the_entry_escaped() {
        for (value, expected) in [
            (
                "turn:a?transport=sctp",
                r#"FUZ_ICE_URLS: "turn:a?transport=sctp": a turn: or turns: URL's only query is transport=udp or transport=tcp"#,
            ),
            (
                "stun:a\tb\u{85}\"\\",
                r#"FUZ_ICE_URLS: "stun:a\u{9}b\u{85}\"\\": has whitespace or a control character"#,
            ),
            (
                "stun:a\u{7f} b",
                r#"FUZ_ICE_URLS: "stun:a\u{7f} b": has whitespace or a control character"#,
            ),
        ] {
            assert_eq!(refusal(&[(ICE_URLS_VAR, value)]), expected);
        }
        assert_eq!(
            refusal(&[
                (ICE_URLS_VAR, "turn:r.test"),
                (TURN_SECRET_VAR, SECRET),
                (TURN_TTL_SECONDS_VAR, "12h"),
            ]),
            "FUZ_TURN_TTL_SECONDS: must be a whole number of seconds between 600 and 604800"
        );
    }

    #[test]
    fn a_turn_url_requires_the_secret() {
        let message = refusal(&[(ICE_URLS_VAR, "turn:r.test")]);
        assert!(
            message.starts_with("SECRET_FUZ_TURN_SECRET: required"),
            "{message}"
        );
    }

    #[test]
    fn the_secret_and_ttl_are_refused_without_a_turn_url() {
        for (var, value) in [(TURN_SECRET_VAR, SECRET), (TURN_TTL_SECONDS_VAR, "3600")] {
            for urls in [None, Some("stun:a.test")] {
                let mut pairs = vec![(var, value)];
                pairs.extend(urls.map(|urls| (ICE_URLS_VAR, urls)));
                let message = refusal(&pairs);
                assert!(
                    message.starts_with(&format!("{var}: set, but")),
                    "{message}"
                );
            }
        }
    }

    #[test]
    fn a_weak_secret_is_refused_without_quoting_it() {
        let short = &SECRET[..TURN_SECRET_MIN_BYTES - 1];
        for secret in [short, " coturn-test-secret-at-least-32-bytes", "   "] {
            let message = refusal(&[(ICE_URLS_VAR, "turn:r.test"), (TURN_SECRET_VAR, secret)]);
            assert!(message.starts_with("SECRET_FUZ_TURN_SECRET: "), "{message}");
            assert!(
                !message.contains(secret.trim()) || secret.trim().is_empty(),
                "{message}"
            );
        }
        assert!(
            read(&[
                (ICE_URLS_VAR, "turn:r.test"),
                (TURN_SECRET_VAR, &SECRET[..TURN_SECRET_MIN_BYTES])
            ])
            .is_ok()
        );
    }

    #[test]
    fn the_ttl_is_bounded() {
        let turn = [(ICE_URLS_VAR, "turn:r.test"), (TURN_SECRET_VAR, SECRET)];
        for (value, ok) in [
            ("599", false),
            ("600", true),
            ("604800", true),
            ("604801", false),
            ("", false),
            ("12h", false),
            ("-1", false),
            (" 3600 ", true),
        ] {
            let mut pairs = turn.to_vec();
            pairs.push((TURN_TTL_SECONDS_VAR, value));
            match read(&pairs) {
                Ok(_) => assert!(ok, "{value:?} admitted"),
                Err(e) => {
                    assert!(!ok, "{value:?} refused: {e}");
                    assert!(e.0.starts_with("FUZ_TURN_TTL_SECONDS: "), "{e}");
                }
            }
        }
    }

    #[test]
    fn debug_never_shows_the_secret_or_a_credential() {
        let env = read(&[(ICE_URLS_VAR, "turn:r.test"), (TURN_SECRET_VAR, SECRET)]).unwrap();
        let debug = format!("{env:?}");
        assert!(!debug.contains(SECRET), "{debug}");
        assert!(debug.contains("turn:r.test"), "{debug}");
        let credential =
            turn_credential(&TurnSecret::new(SECRET.to_owned()), 1_767_225_600, MEMBER);
        let debug = format!("{credential:?}");
        assert!(!debug.contains("o0RT3y2zH4QGup5TckXe4"), "{debug}");
        assert!(debug.contains(MEMBER), "{debug}");
    }
}
