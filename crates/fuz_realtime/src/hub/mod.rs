//! The building blocks of a registry over the WebSocket connection registry:
//! what a registry that admits connections into keyed sets on a consumer's
//! authority needs whatever those sets hold. [`crate::RoomRegistry`] and
//! [`crate::PresenceRegistry`] are composed of them.
//!
//! - [`flight`] — work in flight between a reserve and its admit: the ticket
//!   table, the per-connection index, the refusals and scope marks an
//!   eviction leaves on an entry, and the ticket whose drop withdraws it.
//! - [`target`] — what an eviction names, by actor, key, and scope, and
//!   whether it names a given holding.
//! - [`waiter`] — the one disconnect waiter per connection, which releases
//!   what the connection holds once its socket's token fires.
//! - [`watchers`] — a key's watchers, one per connection.
//! - [`batch`] — a batch's two phases: the bound on what a connection holds
//!   as a batch reserves and admits, and which entries its admit may admit.
//! - [`key`] — the bounds of a registry's key.
//! - [`fanout`] — queueing notifications on the connection registry, never
//!   waiting, and a consumer's published frame.
//!
//! None of them locks or orders anything: a registry holds them in its own
//! state, under its own lock, and calls them there. They know no wire names
//! (a method, a param, an error's words): the registry passes its own.

pub mod batch;
pub mod fanout;
pub mod flight;
pub mod key;
pub mod target;
pub mod waiter;
pub mod watchers;
