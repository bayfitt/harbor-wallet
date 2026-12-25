//! Public, validated descriptions of a manually authorized Bitcoin route.
//! Private WireGuard material travels only inside a consumed [`Dial`].

use serde::{Deserialize, Serialize};
use std::{fmt, io, net::Ipv4Addr};
use x25519_dalek::{PublicKey, StaticSecret};
use zeroize::Zeroizing;

fn invalid() -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidInput,
        "Invalid personal Bitcoin route",
    )
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Network {
    Testnet4,
    Signet,
    Regtest,
    Mainnet,
}
impl Network {
    pub const fn active() -> Self {
        match harbor_net::Profile::active() {
            harbor_net::Profile::Testnet4 => Self::Testnet4,
            harbor_net::Profile::Signet => Self::Signet,
            harbor_net::Profile::Regtest => Self::Regtest,
            harbor_net::Profile::Mainnet => Self::Mainnet,
        }
    }

    pub const fn port(self) -> u16 {
        match self {
            Self::Testnet4 => 48_333,
            Self::Signet => 38_333,
            Self::Regtest => 18_444,
            Self::Mainnet => 8_333,
        }
    }

    pub const fn is_active(self) -> bool {
        matches!(self, Self::Testnet4)
            && matches!(harbor_net::Profile::active(), harbor_net::Profile::Testnet4)
            || matches!(self, Self::Signet)
                && matches!(harbor_net::Profile::active(), harbor_net::Profile::Signet)
            || matches!(self, Self::Regtest)
                && matches!(harbor_net::Profile::active(), harbor_net::Profile::Regtest)
            || matches!(self, Self::Mainnet)
                && matches!(harbor_net::Profile::active(), harbor_net::Profile::Mainnet)
    }
}

/// Explicit route context for a literal IPv4 address.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Ipv4Path {
    PublicInternet,
    WifiLan,
}

/// A literal IPv4 socket endpoint and the user-selected path class.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Ipv4Endpoint {
    pub address: Ipv4Addr,
    pub port: u16,
    pub path: Ipv4Path,
}

/// Public WireGuard parameters. The local private key and PSK are absent.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WireGuardProfile {
    pub outer: Ipv4Endpoint,
    pub local_ip: Ipv4Addr,
    pub local_public_key: [u8; 32],
    pub peer_public_key: [u8; 32],
    pub bitcoin_ip: Ipv4Addr,
    pub bitcoin_port: u16,
}

/// One direct Bitcoin peer, one canonical I2P B32 destination, or one
/// single-peer standard WireGuard connection.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum Endpoint {
    BitcoinIpv4(Ipv4Endpoint),
    I2pB32 { address: String },
    WireGuard(WireGuardProfile),
}

/// The public sharing/display projection of one sealed connection profile.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PublicProfile {
    pub id: [u8; 16],
    pub network: Network,
    pub endpoint: Endpoint,
}
impl PublicProfile {
    pub fn validate(&self) -> io::Result<()> {
        if !self.network.is_active() {
            return Err(invalid());
        }
        match &self.endpoint {
            Endpoint::BitcoinIpv4(endpoint) => {
                validate_ipv4(endpoint)?;
                if endpoint.port != self.network.port() {
                    return Err(invalid());
                }
            }
            Endpoint::I2pB32 { address } => {
                let routes = super::Routes {
                    i2p: Some(address.clone()),
                    ..Default::default()
                };
                routes.validate()?;
            }
            Endpoint::WireGuard(wg) => {
                validate_ipv4(&wg.outer)?;
                if wg.outer.port < 1024
                    || !valid_tunnel_ip(wg.local_ip)
                    || !valid_tunnel_ip(wg.bitcoin_ip)
                    || wg.local_ip == wg.bitcoin_ip
                    || wg.bitcoin_port != self.network.port()
                    || wg.local_public_key == [0; 32]
                    || wg.peer_public_key == [0; 32]
                {
                    return Err(invalid());
                }
            }
        }
        Ok(())
    }

    pub fn digest(&self) -> io::Result<[u8; 32]> {
        use sha2::{Digest, Sha256};
        let encoded = serde_json::to_vec(self).map_err(|_| invalid())?;
        let mut digest = Sha256::new();
        digest.update(b"Harbor personal Bitcoin profile v1\0");
        digest.update(encoded);
        Ok(digest.finalize().into())
    }

    /// True when the chosen endpoint needs the device's WiFi route gate.
    pub fn requires_wifi(&self) -> bool {
        match &self.endpoint {
            Endpoint::BitcoinIpv4(endpoint) => endpoint.path == Ipv4Path::WifiLan,
            Endpoint::I2pB32 { .. } => false,
            Endpoint::WireGuard(wg) => wg.outer.path == Ipv4Path::WifiLan,
        }
    }
}

fn validate_ipv4(endpoint: &Ipv4Endpoint) -> io::Result<()> {
    if endpoint.port == 0 {
        return Err(invalid());
    }
    match endpoint.path {
        Ipv4Path::PublicInternet if super::public_v4(endpoint.address) => Ok(()),
        Ipv4Path::WifiLan => super::validate_lan(endpoint.address),
        _ => Err(invalid()),
    }
}

fn valid_tunnel_ip(ip: Ipv4Addr) -> bool {
    !ip.is_unspecified()
        && !ip.is_multicast()
        && !ip.is_broadcast()
        && !ip.is_link_local()
        && !ip.is_loopback()
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ScanSource {
    Blocks,
}

/// Exact worker authorization context. The source is currently deliberately
/// limited to full Bitcoin block scans.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DialContext {
    pub profile_id: [u8; 16],
    pub profile_digest: [u8; 32],
    pub watch_generation: [u8; 16],
    pub sequence: u64,
    pub source: ScanSource,
    pub network: Network,
    pub issued_at: u64,
    pub expires_at: u64,
}

/// Secrets required only by the standard WireGuard endpoint.
///
/// This type deliberately has no `Debug`, `Clone`, or text conversion.
pub struct DialSecrets {
    wireguard_private_key: Option<Zeroizing<[u8; 32]>>,
    preshared_key: Option<Zeroizing<[u8; 32]>>,
}
impl DialSecrets {
    pub fn new(
        wireguard_private_key: Option<Zeroizing<[u8; 32]>>,
        preshared_key: Option<Zeroizing<[u8; 32]>>,
    ) -> Self {
        Self {
            wireguard_private_key,
            preshared_key,
        }
    }

    pub fn wireguard_private_key(&self) -> Option<&[u8; 32]> {
        self.wireguard_private_key.as_deref()
    }

    pub fn preshared_key(&self) -> Option<&[u8; 32]> {
        self.preshared_key.as_deref()
    }
}

/// Consumable connection authorization passed from wallet-state to the
/// transport worker. It is intentionally non-Clone and does not implement
/// `Debug`; secret fields zeroize when the value is dropped.
pub struct Dial {
    context: DialContext,
    profile: PublicProfile,
    secrets: DialSecrets,
}
impl Dial {
    /// Constructs a dial only after wallet-state has authenticated and
    /// consumed its one-use ticket.
    pub fn from_verified_parts(
        context: DialContext,
        profile: PublicProfile,
        secrets: DialSecrets,
    ) -> io::Result<Self> {
        profile.validate()?;
        if context.profile_id != profile.id
            || context.profile_digest != profile.digest()?
            || context.network != profile.network
            || context.source != ScanSource::Blocks
            || context.expires_at < context.issued_at
        {
            return Err(invalid());
        }
        match &profile.endpoint {
            Endpoint::WireGuard(wg) => {
                let private = secrets.wireguard_private_key().ok_or_else(invalid)?;
                let public = PublicKey::from(&StaticSecret::from(*private)).to_bytes();
                if public != wg.local_public_key
                    || wg.peer_public_key == [0; 32]
                    || !StaticSecret::from(*private)
                        .diffie_hellman(&PublicKey::from(wg.peer_public_key))
                        .was_contributory()
                    || secrets
                        .preshared_key()
                        .is_some_and(|psk| psk.iter().all(|byte| *byte == 0))
                {
                    return Err(invalid());
                }
            }
            Endpoint::BitcoinIpv4(_) | Endpoint::I2pB32 { .. } => {
                if secrets.wireguard_private_key().is_some() || secrets.preshared_key().is_some() {
                    return Err(invalid());
                }
            }
        }
        Ok(Self {
            context,
            profile,
            secrets,
        })
    }

    pub fn context(&self) -> &DialContext {
        &self.context
    }

    pub fn profile(&self) -> &PublicProfile {
        &self.profile
    }

    /// Moves the connection details and zeroizing credentials to the caller.
    pub fn into_parts(self) -> (DialContext, PublicProfile, DialSecrets) {
        (self.context, self.profile, self.secrets)
    }
}

impl fmt::Debug for Dial {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Dial(<consumable; details redacted>)")
    }
}
