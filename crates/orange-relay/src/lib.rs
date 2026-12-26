//! The relayer of messages between two orange chains (spec 26 §10).
//!
//! It follows both chains over JSON-RPC and sends, from a key of its own on
//! each, the transactions anyone may send: the key handoffs and state roots
//! that keep each chain's light client of the other current, the deliveries,
//! timeouts and confirmations of messages, and the clock and waiting times
//! those need. It holds no authority: what it says is proven to the
//! contracts, and a relayer that stops, lies or is replaced delays messages
//! and does nothing worse.
//!
//! All it knows comes from the chains, so it can be stopped and started at
//! any point; [`cache`] only saves looking things up again. What nodes say
//! is checked where money depends on it: proofs are verified before gas is
//! paid for the root they rest on, every transaction is tried by the node
//! first, and [`wallet::Budget`] bounds what a day can cost whatever the
//! nodes say.
//!
//! [`Relayer::step`] does one round and never sleeps, so that tests drive it
//! with any clock and any [`rpc::Transport`]; `orange relay` runs it.

#![forbid(unsafe_code)]

pub mod cache;
pub mod chain;
pub mod config;
pub mod link;
pub mod relayer;
pub mod rpc;
pub mod stream;
pub mod wallet;

// The tests against two chains are built with the unit tests, not as a crate
// of their own: the coverage gate wants each function covered within one
// build of it, and the two kinds of test cover the link's together.
#[cfg(test)]
extern crate self as orange_relay;
#[cfg(test)]
#[path = "../tests/relay.rs"]
mod two_chains;

pub use config::Config;
pub use relayer::{Relayer, Step};
