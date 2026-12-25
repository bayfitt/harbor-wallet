//! Hybrid TLS 1.3 for Harbor's broker. This crate adapts RustCrypto to
//! rustls. It implements no field arithmetic, KEM, signature, or TLS engine.
#![forbid(unsafe_code)]

mod kx;
pub mod proof;

use rustls::{CipherSuite, NamedGroup, crypto::CryptoProvider};

pub const GROUP: NamedGroup = NamedGroup::X25519MLKEM768;

/// The phone and companion must both support RFC 10024. No retry with a
/// classical group, 0-RTT or older protocol is appropriate for this channel.
pub fn required_provider() -> CryptoProvider {
    let mut provider = rustls_rustcrypto::provider();
    provider.kx_groups = vec![&kx::Hybrid];
    provider.cipher_suites.retain(|suite| {
        matches!(
            suite.suite(),
            CipherSuite::TLS13_CHACHA20_POLY1305_SHA256 | CipherSuite::TLS13_AES_256_GCM_SHA384
        )
    });
    provider
}

/// For third-party TLS, keep classical interoperability and reject
/// non-contributory X25519 inputs on every path. A remote peer can select a
/// classical group. Never advertise this as enforced hybrid protection.
pub fn compatible_provider() -> CryptoProvider {
    let mut provider = rustls_rustcrypto::provider();
    for group in &mut provider.kx_groups {
        if group.name() == NamedGroup::X25519 {
            *group = &kx::CheckedX25519;
        }
    }
    provider.kx_groups.insert(0, &kx::Hybrid);
    provider
}

#[cfg(test)]
mod tests;
