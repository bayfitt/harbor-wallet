//! A pure Rust implementation of the Tailscale DERP v2 stream protocol.
//!
//! The caller supplies an already TLS-protected stream. This crate never binds
//! a host socket or performs TLS itself.

#![forbid(unsafe_code)]

mod client;
mod crypto;
mod frame;
mod http_upgrade;
mod relay;

pub use client::{Client, Event, Packet};
pub use crypto::{CryptoError, PublicKey, SecretKey};
pub use relay::Relay;

/// DERP's protocol version carried in the encrypted info messages.
pub const PROTOCOL_VERSION: u8 = 2;
/// Maximum packet payload accepted by DERP, excluding frame framing.
pub const MAX_PACKET_SIZE: usize = 64 * 1024;
/// Maximum number of client peers allowed alongside the hub.
pub const MAX_ALLOWED_CLIENTS: usize = 253;
