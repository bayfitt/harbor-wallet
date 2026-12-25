//! Private Reader's signed Headscale Mini registration, scoped to one Harbor
//! device. A short-lived bootstrap tunnel carries only the bounded PRC1 frame.
//! The wallet stream uses a new WireGuard handshake with the X-Wing-delivered
//! key and then the same pinned hybrid TLS authentication as every other path.
use super::*;
use control_proto::{RegisterRequest, public};
use harbor_control::Permission;
use reader_kem::Offer;
use std::net::SocketAddr;
use zeroize::Zeroizing;

pub(super) fn endpoint(a: &Access, path: Permission) -> io::Result<SocketAddr> {
    a.validate()?;
    if !a.member.policy.grants.has(path) {
        return Err(denied());
    }
    let role = a.member.role;
    let (ip, port) = match path {
        Permission::Direct | Permission::Derp => (a.lan.ok_or_else(denied)?, port(role)),
        Permission::WideWireguard => (a.routes.wireguard.ok_or_else(denied)?, public_port(role)),
        _ => return Err(denied()),
    };
    Ok((ip, port).into())
}

fn registration(a: &Access, path: Permission) -> io::Result<RegisterRequest> {
    Ok(RegisterRequest {
        machine: public(&*a.mini_machine(path)?),
        node: harbor_control::public(&*a.wireguard()?),
        hub: a.pins.hub()?,
        // Reader replaces this with the commitment to a fresh X-Wing key.
        nonce: [0; 32],
        // Only devices already admitted by Harbor may use this broker.
        // No application credential or wallet secret enters the Mini offer.
        invite: None,
    })
}

pub(super) struct Pending {
    offer: Offer,
    request: RegisterRequest,
    pin: [u8; 32],
    endpoint: SocketAddr,
    assigned: [u8; 4],
}

pub(super) struct Keys {
    pub(super) psk: Zeroizing<[u8; 32]>,
    pub(super) expires: u64,
}

impl Pending {
    pub(super) fn start(a: &Access, path: Permission) -> io::Result<(Self, Vec<u8>)> {
        let endpoint = endpoint(a, path)?;
        let pin = a.pins.lease_signer()?;
        let request = registration(a, path)?;
        let (offer, wire) = Offer::start(request, &*a.mini_machine(path)?).map_err(|_| denied())?;
        Ok((
            Self {
                offer,
                request,
                pin,
                endpoint,
                assigned: a.member.ip().octets(),
            },
            wire,
        ))
    }

    pub(super) fn finish(self, reply: &[u8], now: u64) -> io::Result<Keys> {
        let result = self
            .offer
            .finish_at(reply, &self.pin, self.request, now, self.endpoint)
            .map_err(|_| denied())?;
        // A signed rendezvous claim is still not permission to redirect this
        // phone. The owner-selected outer endpoint and the /32 are exact.
        if result.coordinated()
            || result.lease.assigned != self.assigned
            || result.lease.expires.saturating_sub(result.lease.issued)
                > wallet_policy::LEASE_SECONDS
        {
            return Err(denied());
        }
        Ok(Keys {
            psk: result.psk,
            expires: result.lease.expires,
        })
    }
}

#[cfg(feature = "onion-host")]
pub(super) fn issue(
    a: &Access,
    path: Permission,
    wire: &[u8],
    signer: &[u8; 32],
    master: &[u8; 32],
    now: u64,
) -> io::Result<(Keys, Vec<u8>)> {
    use control_proto::{EndpointLease, peer_wire};
    use reader_kem::VerifiedOffer;
    let endpoint = endpoint(a, path)?;
    if a.pins.lease_signer()? != public(signer) {
        return Err(denied());
    }
    // No endpoint claims or invites are accepted on this renewal channel.
    let offer = VerifiedOffer::parse(wire).map_err(|_| denied())?;
    let req = offer.request();
    let mut expected = registration(a, path)?;
    expected.nonce = req.nonce;
    if req != expected {
        return Err(denied());
    }
    let expires = now
        .checked_add(wallet_policy::LEASE_SECONDS)
        .ok_or_else(denied)?;
    let lease = EndpointLease {
        machine: req.machine,
        node: req.node,
        hub: req.hub,
        nonce: req.nonce,
        assigned: a.member.ip().octets(),
        endpoint,
        issued: now,
        expires,
    };
    // Refresh the Reader PSK root for every registration. The broker's device
    // table remains authoritative if grants change while a lease is live.
    let mut scope = a.member.context().to_vec();
    scope.extend_from_slice(&a.member.policy.revision.to_be_bytes());
    scope.extend_from_slice(&req.nonce);
    scope.extend_from_slice(path.name().as_bytes());
    let root = harbor_control::derive(master, &scope, b"Harbor Headscale Mini PSK root v1")?;
    let psk =
        Zeroizing::new(peer_wire::device_psk(&root, &req.hub, &req.node).map_err(|_| denied())?);
    let reply = offer
        .respond_at(lease, signer, &root, endpoint)
        .map_err(|_| denied())?;
    Ok((Keys { psk, expires }, reply))
}
