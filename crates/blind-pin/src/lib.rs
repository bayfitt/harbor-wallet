//! Experimental Blockstream Jade Blind PIN relay and optional oracle logic.
//!
//! The default build exposes no Jade protocol support. Enable
//! `experimental-jade` to relay Jade's opaque, encrypted PIN-server payloads;
//! enable `experimental-server` only for the Rust v2 oracle implementation.
//! Neither feature should be treated as production-ready or used with a Jade
//! holding funds without independent protocol review and hardware testing.

#![forbid(unsafe_code)]

#[cfg(feature = "experimental-jade")]
mod relay;

#[cfg(feature = "experimental-jade")]
pub use relay::{
    JadeOperation, OracleRequest, PinRelayError, apply_oracle_response, cancellation_message,
    prepare_oracle_request,
};

#[cfg(feature = "experimental-server")]
pub mod oracle;

#[cfg(feature = "experimental-server")]
pub mod http_server;
