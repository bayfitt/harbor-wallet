//! A single device, tower, role and chain. Access keys are distinct from
//! wallet keys and from the one-time enrollment claim. A network worker can
//! authenticate a channel, but cannot sign a tenant request or spend bitcoin.
#![forbid(unsafe_code)]

pub mod archive;
mod permissions;
pub mod personal;
use hkdf::Hkdf;
use hmac::{Hmac, KeyInit, Mac};
pub use permissions::{Grants, Permission, Policy};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha384};
use std::{fmt, io, net::Ipv4Addr};
use x25519_dalek::{PublicKey, StaticSecret};
use zeroize::{ZeroizeOnDrop, Zeroizing};

type Result<T> = io::Result<T>;
fn invalid() -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidInput,
        "Invalid Harbor broker credentials",
    )
}
fn check(ok: bool) -> Result<()> {
    if ok { Ok(()) } else { Err(invalid()) }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum Mode {
    /// Direct userspace WireGuard, then DERP, then Arti.
    Automatic,
    /// Skip direct WireGuard and only try DERP and Arti.
    Relay,
    /// Keep exactly the same pinned end-to-end channel on the onion path.
    #[default]
    Tor,
    /// Only a pinned, literal public IPv4 endpoint. No fallback.
    Clearnet,
    /// An explicit WireGuard path to the advertised public peer. No relay.
    Peer,
    /// Only a full canonical destination hash. No address book.
    I2p,
}
impl Mode {
    pub fn allows_onion_fallback(self) -> bool {
        matches!(self, Self::Tor | Self::Automatic | Self::Relay)
    }
}

/// Optional operator-advertised routes. No names resolved through DNS.
/// Socket ports are separate constants per network and tower role.
#[derive(Default, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Routes {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub clearnet: Option<Ipv4Addr>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub wireguard: Option<Ipv4Addr>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub i2p: Option<String>,
}
pub fn public_v4(ip: Ipv4Addr) -> bool {
    !ip.is_private()
        && !ip.is_documentation()
        && !ip.is_loopback()
        && !ip.is_link_local()
        && !matches!(
            ip.octets(),
            [0 | 224..=255, _, _, _]
                | [100, 64..=127, _, _]
                | [192, 0, 0, _]
                | [192, 88, 99, _]
                | [198, 18 | 19, _, _]
        )
}
impl Routes {
    pub fn empty(&self) -> bool {
        self.clearnet.is_none() && self.wireguard.is_none() && self.i2p.is_none()
    }
    pub fn validate(&self) -> Result<()> {
        for ip in [self.clearnet, self.wireguard].into_iter().flatten() {
            check(public_v4(ip))?;
        }
        if let Some(name) = &self.i2p {
            let hash = name.strip_suffix(".b32.i2p").ok_or_else(invalid)?;
            // 256 bits as 52 symbols. The last four bits are padding.
            check(
                hash.len() == 52
                    && hash
                        .bytes()
                        .all(|b| b.is_ascii_lowercase() || (b'2'..=b'7').contains(&b))
                    && hash.ends_with(['a', 'q']),
            )?;
        }
        Ok(())
    }
}
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Tower {
    Recovery,
    Clawback,
}
impl Tower {
    pub fn name(self) -> &'static str {
        match self {
            Self::Recovery => "recovery",
            Self::Clawback => "clawback",
        }
    }
    pub fn parse(name: &str) -> Result<Self> {
        match name {
            "recovery" => Ok(Self::Recovery),
            "clawback" => Ok(Self::Clawback),
            _ => Err(invalid()),
        }
    }
}

/// Persist only this public assignment in the owner-only registry. Slots are
/// unique within a tower. A different person's secrets are never sent.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Member {
    pub role: Tower,
    pub onion: String,
    pub tenant: String,
    pub slot: u8,
    /// Authoritative on the server. Invitation copies are informational.
    #[serde(default)]
    pub policy: Policy,
    pub server: String,
    pub observer: String,
}
impl fmt::Debug for Member {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Member(<redacted>)")
    }
}
impl Member {
    pub fn validate(&self) -> Result<()> {
        let name = self.onion.strip_suffix(".onion").ok_or_else(invalid)?;
        check(
            name.len() == 56
                && name
                    .bytes()
                    .all(|b| b.is_ascii_lowercase() || (b'2'..=b'7').contains(&b)),
        )?;
        check(
            (2..=254).contains(&self.slot)
                && (1..=64).contains(&self.tenant.len())
                && self
                    .tenant
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
                && self.server != self.observer,
        )?;
        for key in [&self.server, &self.observer] {
            check(
                key.len() == 66
                    && matches!(key.as_bytes().get(..2), Some(b"02" | b"03"))
                    && key
                        .bytes()
                        .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase()),
            )?;
        }
        Ok(())
    }
    /// Prefix-free context, including the full genesis and application pins.
    pub fn context(&self) -> [u8; 48] {
        let mut h = Sha384::new();
        h.update(b"Harbor app hub member v2\0");
        for item in [
            harbor_net::GENESIS,
            self.role.name(),
            &self.onion,
            &self.tenant,
            &self.server,
            &self.observer,
        ] {
            h.update((item.len() as u64).to_be_bytes());
            h.update(item.as_bytes());
        }
        h.update([self.slot]);
        h.finalize().into()
    }
    pub fn ip(&self) -> Ipv4Addr {
        Ipv4Addr::new(100, 64, 0, self.slot)
    }
}

/// Untrusted invitations cannot cause a connection to arbitrary hosts,
/// ports, public services, loopback, link-local targets or the OS VPN.
pub fn validate_lan(ip: Ipv4Addr) -> Result<()> {
    check(ip.is_private() && !matches!(ip.octets()[3], 0 | 255))
}

#[derive(Clone, PartialEq, Eq, ZeroizeOnDrop)]
struct DeviceKey([u8; 32]);
impl Serialize for DeviceKey {
    fn serialize<S: serde::Serializer>(&self, s: S) -> std::result::Result<S::Ok, S::Error> {
        let v = Zeroizing::new(hex::encode(self.0));
        s.serialize_str(&v)
    }
}
impl<'de> Deserialize<'de> for DeviceKey {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> std::result::Result<Self, D::Error> {
        let v = Zeroizing::new(String::deserialize(d)?);
        let mut k = Self([0; 32]);
        hex::decode_to_slice(v.as_bytes(), &mut k.0)
            .map_err(|_| serde::de::Error::custom("Invalid app key"))?;
        Ok(k)
    }
}
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Pins {
    pub ed25519: String,
    pub ml_dsa_65: String,
    pub wireguard: String,
    pub relay: String,
    pub relay_hub: String,
    /// Separate Headscale Mini lease authority. Legacy invitations can still use Tor.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mini_lease: Option<String>,
}
fn decode<const N: usize>(text: &str) -> Result<[u8; N]> {
    let mut out = [0; N];
    hex::decode_to_slice(text, &mut out).map_err(|_| invalid())?;
    check(text == hex::encode(out) && out != [0; N])?;
    Ok(out)
}
fn validate_dh(bytes: [u8; 32]) -> Result<()> {
    let point = PublicKey::from(bytes);
    check(
        StaticSecret::from([42; 32])
            .diffie_hellman(&point)
            .was_contributory(),
    )
}
impl Pins {
    pub fn lease_signer(&self) -> Result<[u8; 32]> {
        let key = decode(self.mini_lease.as_deref().ok_or_else(invalid)?)?;
        let ed = ed25519_dalek::VerifyingKey::from_bytes(&key).map_err(|_| invalid())?;
        check(!ed.is_weak() && key != self.ed()?)?;
        Ok(key)
    }
    pub fn ed(&self) -> Result<[u8; 32]> {
        decode(&self.ed25519)
    }
    pub fn pq(&self) -> Result<[u8; 48]> {
        decode(&self.ml_dsa_65)
    }
    pub fn hub(&self) -> Result<[u8; 32]> {
        decode(&self.wireguard)
    }
    pub fn derp(&self) -> Result<[u8; 32]> {
        decode(&self.relay)
    }
    pub fn destination(&self) -> Result<[u8; 32]> {
        decode(&self.relay_hub)
    }
    pub fn validate(&self) -> Result<()> {
        let ed = ed25519_dalek::VerifyingKey::from_bytes(&self.ed()?).map_err(|_| invalid())?;
        check(!ed.is_weak())?;
        self.pq()?;
        if self.mini_lease.is_some() {
            self.lease_signer()?;
        }
        let keys = [self.hub()?, self.derp()?, self.destination()?];
        for (i, key) in keys.iter().enumerate() {
            validate_dh(*key)?;
            check(!keys[..i].contains(key))?;
        }
        Ok(())
    }
}
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Access {
    version: u8,
    network: String,
    pub member: Member,
    pub pins: Pins,
    pub lan: Option<Ipv4Addr>,
    #[serde(default, skip_serializing_if = "Routes::empty")]
    pub routes: Routes,
    device: DeviceKey,
}
impl fmt::Debug for Access {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Access(<redacted>)")
    }
}

pub fn derive(seed: &[u8; 32], scope: &[u8], label: &[u8]) -> Result<Zeroizing<[u8; 32]>> {
    let mut out = Zeroizing::new([0; 32]);
    Hkdf::<Sha384>::new(Some(scope), seed)
        .expand(label, &mut *out)
        .map_err(|_| invalid())?;
    Ok(out)
}

pub fn public(key: &[u8; 32]) -> [u8; 32] {
    PublicKey::from(&StaticSecret::from(*key)).to_bytes()
}
impl Access {
    /// The broker is trusted with network credentials. It has no access to
    /// the independently generated phone login or any wallet signing key.
    pub fn issue(
        master: &[u8; 32],
        member: Member,
        pins: Pins,
        lan: Option<Ipv4Addr>,
    ) -> Result<Self> {
        check(*master != [0; 32])?;
        member.validate()?;
        let device = DeviceKey(*derive(
            master,
            &member.context(),
            b"Harbor device access v2",
        )?);
        let access = Self {
            version: 2,
            network: harbor_net::NAME.into(),
            member,
            pins,
            lan,
            routes: Routes::default(),
            device,
        };
        access.validate()?;
        Ok(access)
    }
    pub fn validate(&self) -> Result<()> {
        check(self.version == 2 && self.network == harbor_net::NAME && self.device.0 != [0; 32])?;
        self.member.validate()?;
        self.pins.validate()?;
        self.routes.validate()?;
        if let Some(ip) = self.lan {
            validate_lan(ip)?;
        }
        Ok(())
    }
    pub fn supports(&self, mode: Mode) -> bool {
        if matches!(mode, Mode::Automatic | Mode::Relay | Mode::Peer)
            && self.pins.mini_lease.is_none()
        {
            return false;
        }
        let has = |p| self.member.policy.grants.has(p);
        match mode {
            Mode::Tor => true,
            Mode::Automatic => {
                self.lan.is_some() && (has(Permission::Direct) || has(Permission::Derp))
            }
            Mode::Relay => self.lan.is_some() && has(Permission::Derp),
            Mode::Clearnet => self.routes.clearnet.is_some() && has(Permission::Clearnet),
            Mode::Peer => self.routes.wireguard.is_some() && has(Permission::WideWireguard),
            Mode::I2p => self.routes.i2p.is_some() && has(Permission::I2p),
        }
    }
    /// Compare this fingerprint through a second trusted channel. Omit the
    /// bearer secret from all display/log output, including Debug.
    pub fn fingerprint(&self) -> String {
        let mut h = Sha384::new();
        h.update(b"Harbor hub invitation v2\0");
        h.update(self.member.context());
        for item in [
            &self.pins.ed25519,
            &self.pins.ml_dsa_65,
            &self.pins.wireguard,
            &self.pins.relay,
            &self.pins.relay_hub,
        ] {
            h.update(item.as_bytes());
            h.update([0]);
        }
        if let Some(key) = &self.pins.mini_lease {
            h.update(b"Harbor Headscale Mini lease authority v1\0");
            h.update(key.as_bytes());
        }
        h.update(self.lan.unwrap_or(Ipv4Addr::UNSPECIFIED).octets());
        if !self.routes.empty() {
            h.update(b"Harbor routes v1\0");
            h.update(
                self.routes
                    .clearnet
                    .unwrap_or(Ipv4Addr::UNSPECIFIED)
                    .octets(),
            );
            h.update(
                self.routes
                    .wireguard
                    .unwrap_or(Ipv4Addr::UNSPECIFIED)
                    .octets(),
            );
            h.update(self.routes.i2p.as_deref().unwrap_or("").as_bytes());
        }
        h.update(self.device.0);
        hex::encode(&h.finalize()[..32])
    }
    fn key(&self, label: &[u8]) -> Result<Zeroizing<[u8; 32]>> {
        derive(&self.device.0, &self.member.context(), label)
    }
    /// Scoped network identity. Never use the wallet signer for Mini registration.
    pub fn mini_machine(&self, path: Permission) -> Result<Zeroizing<[u8; 32]>> {
        let root = self.key(b"Harbor Headscale Mini machine v1")?;
        derive(&root, &self.member.context(), path.name().as_bytes())
    }
    pub fn wireguard(&self) -> Result<Zeroizing<[u8; 32]>> {
        self.key(b"Harbor phone WireGuard v2")
    }
    pub fn derp(&self) -> Result<Zeroizing<[u8; 32]>> {
        self.key(b"Harbor phone DERP v2")
    }
    pub fn psk(&self) -> Result<Zeroizing<[u8; 32]>> {
        self.key(b"Harbor WireGuard IKpsk2 v2")
    }
    pub fn datagram_key(&self) -> Result<Zeroizing<[u8; 32]>> {
        self.key(b"Harbor datagram MAC v2")
    }
    fn channel(&self, server: bool, exporter: &[u8; 48]) -> Result<Hmac<Sha384>> {
        let key = self.key(b"Harbor device channel proof v2")?;
        let mut mac = Hmac::<Sha384>::new_from_slice(&*key).map_err(|_| invalid())?;
        mac.update(b"Harbor proof of possession v2\0");
        mac.update(&[u8::from(server)]);
        mac.update(&self.member.context());
        mac.update(exporter);
        Ok(mac)
    }
    pub fn authenticate(&self, server: bool, exporter: &[u8; 48]) -> Result<[u8; 48]> {
        Ok(self
            .channel(server, exporter)?
            .finalize()
            .into_bytes()
            .into())
    }
    pub fn verify(&self, server: bool, exporter: &[u8; 48], tag: &[u8]) -> Result<()> {
        self.channel(server, exporter)?
            .verify_slice(tag)
            .map_err(|_| invalid())
    }
}
