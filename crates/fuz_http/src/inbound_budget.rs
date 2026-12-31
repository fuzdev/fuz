//! The in-flight budgets on inbound JSON: per socket and per process.
//!
//! The body cap bounds one message's text, not what the server holds while
//! messages run: a WS socket may hold
//! `MAX_INBOUND_DISPATCHES_PER_CONNECTION` requests at once, and every socket
//! and HTTP request shares one heap. So each HTTP request's JSON and each WS
//! request is charged [`inbound_charge`] — its text bytes plus
//! [`JSON_TOKEN_HEAP_BYTES`] per token ([`crate::count_json_tokens`]), an
//! estimate of the parsed tree — and shed past a budget. An HTTP body's bytes
//! are charged as they arrive ([`crate::InboundBody`]) and its tokens once it
//! is read. HTTP's counts against the process budget only, a WS request's
//! against both:
//!
//! - [`inbound_bytes_budget_per_connection`], a plain counter the WS loop owns,
//!   charged when a request is admitted and credited when it finishes, is
//!   cancelled, or the socket ends;
//! - [`INBOUND_BYTES_BUDGET_PER_PROCESS`], one [`InboundBytesBudget`] per server,
//!   shared by the WS loop and the HTTP RPC handlers, whose
//!   [`InboundBytesCharge`] rides with the dispatch and is released when it is
//!   dropped — a finished, cancelled, or abandoned dispatch, or one handed to
//!   the background tracker once that finishes.
//!
//! It never waits: a refused charge is shed at once — `queue_overflow` on a
//! WS frame, 503 over HTTP: the JSON-RPC `service_unavailable` on `/rpc`
//! ([`crate::inbound_budget_exhausted`]), the flat
//! `{"error": "service_unavailable"}` on a REST body
//! ([`crate::inbound_budget_exhausted_response`]).
//!
//! The budgets are fixed, not tunable, and each exceeds the worst charge of one
//! message at the default body cap ([`inbound_charge_max`]), checked at
//! compile time below.

use std::sync::Arc;

use tokio::sync::{OwnedSemaphorePermit, Semaphore};

use crate::DEFAULT_BODY_LIMIT_BYTES;
use crate::json_scan::MAX_JSON_TOKENS;

/// The heap a parsed message is charged per token, in bytes.
///
/// An estimate of one `serde_json::Value` node and its share of the map or
/// vector holding it. Wire contract: the TS twin charges the same per token, so both shed at the
/// same load.
pub const JSON_TOKEN_HEAP_BYTES: usize = 256;

/// The charge one WS socket may hold in flight, in bytes: 16 MiB.
///
/// Or one message's worst charge where that is more
/// ([`inbound_bytes_budget_per_connection`]). Wire contract: the TS twin
/// holds a socket to the same budget, derived the same way.
pub const INBOUND_BYTES_BUDGET_PER_CONNECTION_MIN: usize = 16 * 1024 * 1024;

/// The charge one server process may hold in flight across every socket and
/// HTTP request, in bytes: 128 MiB. Wire contract: the TS twin holds a process
/// to the same budget.
pub const INBOUND_BYTES_BUDGET_PER_PROCESS: usize = 128 * 1024 * 1024;

/// What a message of `text_bytes` holding `tokens` tokens is charged: its text
/// plus [`JSON_TOKEN_HEAP_BYTES`] per token. Saturates.
#[must_use]
pub const fn inbound_charge(text_bytes: usize, tokens: usize) -> usize {
    text_bytes.saturating_add(tokens.saturating_mul(JSON_TOKEN_HEAP_BYTES))
}

/// The most one message of at most `max_message_bytes` can be charged: every
/// token takes a byte, so it holds at most `max_message_bytes` of them, and at
/// most [`MAX_JSON_TOKENS`].
#[must_use]
pub const fn inbound_charge_max(max_message_bytes: usize) -> usize {
    let tokens = if max_message_bytes < MAX_JSON_TOKENS {
        max_message_bytes
    } else {
        MAX_JSON_TOKENS
    };
    inbound_charge(max_message_bytes, tokens)
}

/// The in-flight budget of one WS socket whose messages are capped at
/// `max_message_bytes`.
///
/// [`INBOUND_BYTES_BUDGET_PER_CONNECTION_MIN`], or the worst charge of one message
/// at the cap ([`inbound_charge_max`]) where that is more, so a message the
/// cap admits always fits a socket with nothing else in flight. Derived, not
/// tunable.
#[must_use]
pub const fn inbound_bytes_budget_per_connection(max_message_bytes: usize) -> usize {
    let worst = inbound_charge_max(max_message_bytes);
    if worst > INBOUND_BYTES_BUDGET_PER_CONNECTION_MIN {
        worst
    } else {
        INBOUND_BYTES_BUDGET_PER_CONNECTION_MIN
    }
}

// A message at the default cap always fits an idle socket, and a socket's whole
// budget fits the process's.
const _: () = assert!(
    inbound_charge_max(DEFAULT_BODY_LIMIT_BYTES) <= INBOUND_BYTES_BUDGET_PER_CONNECTION_MIN
);
const _: () = assert!(INBOUND_BYTES_BUDGET_PER_CONNECTION_MIN <= INBOUND_BYTES_BUDGET_PER_PROCESS);
const _: () = assert!(INBOUND_BYTES_BUDGET_PER_PROCESS <= Semaphore::MAX_PERMITS);
const _: () = assert!(INBOUND_BYTES_BUDGET_PER_PROCESS <= u32::MAX as usize);

/// The process's in-flight budget, [`INBOUND_BYTES_BUDGET_PER_PROCESS`] bytes
/// of [`inbound_charge`] — one per server, built with its backend and cloned
/// to every transport. Clones share the budget.
#[derive(Debug, Clone)]
pub struct InboundBytesBudget {
    permits: Arc<Semaphore>,
}

impl InboundBytesBudget {
    /// A fresh, full budget. A server builds one, at boot.
    #[must_use]
    pub fn new() -> Self {
        Self {
            permits: Arc::new(Semaphore::new(INBOUND_BYTES_BUDGET_PER_PROCESS)),
        }
    }

    /// Charge `charge` bytes, or `None` when the budget can't hold it now. Never
    /// waits.
    #[must_use]
    pub fn try_charge(&self, charge: usize) -> Option<InboundBytesCharge> {
        let charge = u32::try_from(charge).ok()?;
        Arc::clone(&self.permits)
            .try_acquire_many_owned(charge)
            .ok()
            .map(|permit| InboundBytesCharge { permit })
    }

    /// The bytes not charged now.
    #[must_use]
    pub fn available(&self) -> usize {
        self.permits.available_permits()
    }
}

impl Default for InboundBytesBudget {
    fn default() -> Self {
        Self::new()
    }
}

/// A charge held against an [`InboundBytesBudget`], released when dropped.
#[derive(Debug)]
#[must_use = "the charge is released when dropped"]
pub struct InboundBytesCharge {
    permit: OwnedSemaphorePermit,
}

impl InboundBytesCharge {
    /// The bytes this charge holds.
    #[cfg(test)]
    pub(crate) fn bytes(&self) -> usize {
        self.permit.num_permits()
    }

    /// Charge `bytes` more against the same budget, or `false` when it can't
    /// hold them now, the charge unchanged. Never waits.
    pub(crate) fn try_grow(&mut self, bytes: usize) -> bool {
        let Ok(more) = u32::try_from(bytes) else {
            return false;
        };
        match Arc::clone(self.permit.semaphore()).try_acquire_many_owned(more) {
            Ok(more) => {
                self.permit.merge(more);
                true
            }
            Err(_) => false,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn charges_and_releases_on_drop() {
        let budget = InboundBytesBudget::new();
        let held = budget
            .try_charge(INBOUND_BYTES_BUDGET_PER_PROCESS - 10)
            .expect("fits");
        let clone = budget.clone();
        assert_eq!(clone.available(), 10);
        assert!(clone.try_charge(11).is_none());
        let small = clone.try_charge(10).expect("fits exactly");
        assert_eq!(budget.available(), 0);
        assert!(budget.try_charge(1).is_none());
        // a zero charge always fits
        assert!(budget.try_charge(0).is_some());
        drop(small);
        drop(held);
        assert_eq!(budget.available(), INBOUND_BYTES_BUDGET_PER_PROCESS);
        // past the whole budget, and past a permit count, never fits
        assert!(
            budget
                .try_charge(INBOUND_BYTES_BUDGET_PER_PROCESS + 1)
                .is_none()
        );
        assert!(budget.try_charge(usize::MAX).is_none());
    }

    #[test]
    fn the_charge_is_text_plus_the_token_estimate() {
        assert_eq!(inbound_charge(10, 3), 10 + 3 * 256);
        assert_eq!(inbound_charge(usize::MAX, 1), usize::MAX);
        assert_eq!(inbound_charge_max(100), 100 + 100 * 256);
        assert_eq!(
            inbound_charge_max(DEFAULT_BODY_LIMIT_BYTES),
            1024 * 1024 + MAX_JSON_TOKENS * 256
        );
    }

    /// The socket's budget is the constant up to the cap whose worst charge
    /// reaches it, and that worst charge past it.
    #[test]
    fn the_socket_budget_grows_to_fit_one_message_at_a_large_cap() {
        assert_eq!(
            inbound_bytes_budget_per_connection(DEFAULT_BODY_LIMIT_BYTES),
            INBOUND_BYTES_BUDGET_PER_CONNECTION_MIN
        );
        let large = 16 * 1024 * 1024;
        assert_eq!(
            inbound_bytes_budget_per_connection(large),
            large + MAX_JSON_TOKENS * JSON_TOKEN_HEAP_BYTES
        );
        assert!(
            inbound_bytes_budget_per_connection(large) > INBOUND_BYTES_BUDGET_PER_CONNECTION_MIN
        );
        assert!(inbound_bytes_budget_per_connection(large) <= INBOUND_BYTES_BUDGET_PER_PROCESS);
    }
}
