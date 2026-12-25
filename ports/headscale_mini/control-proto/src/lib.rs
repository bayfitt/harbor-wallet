//! The canonical envelope is postcard((version, purpose, value)) || Ed25519 signature.
//! Each purpose has a separate domain. Never encode private keys in a rotation record.
#![no_std]
extern crate alloc;
use alloc::vec::Vec;
use core::net::SocketAddr;
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
pub use peer_wire::{self, HUB_IP};
use serde::{de::DeserializeOwned, Deserialize, Serialize};
pub type Key = [u8; 32];
pub const MAX_FRAME: usize = 2048;
pub const MAX_LEASE: u64 = 86400;

#[derive(Serialize, Deserialize, Clone, Copy, PartialEq, Eq)]
pub struct RegisterRequest {
    pub machine: Key,
    pub node: Key,
    pub hub: Key,
    pub nonce: Key,
    pub invite: Option<Key>,
}

#[derive(Serialize, Deserialize, Clone, Copy, PartialEq, Eq)]
pub struct EndpointLease {
    pub machine: Key,
    pub node: Key,
    pub hub: Key,
    pub nonce: Key,
    pub assigned: [u8; 4],
    pub endpoint: SocketAddr,
    pub issued: u64,
    pub expires: u64,
}

#[derive(Serialize, Deserialize, Clone, Copy, PartialEq, Eq)]
pub struct Site {
    pub onion_id: Key,
    pub lease_key: Key,
}
#[derive(Serialize, Deserialize, Clone, Copy, PartialEq, Eq)]
pub struct Bootstrap {
    pub epoch: u64,
    pub expires: u64,
    pub hub: Key,
    pub primary: Site,
    pub standby: Option<Site>,
}

/// Signed response for an authenticated registration offer whose invite was
/// rejected. The nonce commits to the offer's X-Wing encapsulation key.
#[derive(Serialize, Deserialize, Clone, Copy, PartialEq, Eq)]
pub struct InviteRejected {
    pub hub: Key,
    pub machine: Key,
    pub node: Key,
    pub nonce: Key,
}

#[derive(Debug, PartialEq, Eq)]
pub enum Error {
    Format,
    Signature,
    Identity,
    Expired,
}

pub fn public(seed: &Key) -> Key {
    SigningKey::from_bytes(seed).verifying_key().to_bytes()
}

pub trait Message: Serialize + DeserializeOwned {
    const PURPOSE: u8;
    fn sign(&self, seed: &Key) -> Result<Vec<u8>, Error> {
        let mut bytes =
            postcard::to_allocvec(&(*b"PRC1", Self::PURPOSE, self)).map_err(|_| Error::Format)?;
        let sig = SigningKey::from_bytes(seed).sign(&bytes);
        bytes.extend_from_slice(&sig.to_bytes());
        if bytes.len() > MAX_FRAME {
            return Err(Error::Format);
        }
        Ok(bytes)
    }
    fn verify(data: &[u8], signer: &Key) -> Result<Self, Error> {
        decode_envelope(data, signer, authenticate)
    }
}

fn authenticate(body: &[u8], signature: &[u8], signer: &Key) -> Result<(), Error> {
    let pk = VerifyingKey::from_bytes(signer).map_err(|_| Error::Signature)?;
    let signature = Signature::from_slice(signature).map_err(|_| Error::Signature)?;
    pk.verify_strict(body, &signature)
        .map_err(|_| Error::Signature)
}

// Private so production callers cannot select another verification policy.
fn decode_envelope<M: Message>(
    data: &[u8],
    signer: &Key,
    check: impl FnOnce(&[u8], &[u8], &Key) -> Result<(), Error>,
) -> Result<M, Error> {
    if !(69..=MAX_FRAME).contains(&data.len()) {
        return Err(Error::Format);
    }
    let (body, signature) = data.split_at(data.len() - 64);
    check(body, signature, signer)?;
    let ((magic, kind, m), rest) =
        postcard::take_from_bytes::<([u8; 4], u8, M)>(body).map_err(|_| Error::Format)?;
    if magic != *b"PRC1" || kind != M::PURPOSE || !rest.is_empty() {
        return Err(Error::Format);
    }
    Ok(m)
}
impl Message for RegisterRequest {
    const PURPOSE: u8 = 1;
}
impl Message for EndpointLease {
    const PURPOSE: u8 = 2;
}
impl Message for Bootstrap {
    const PURPOSE: u8 = 3;
}
impl Message for InviteRejected {
    const PURPOSE: u8 = 21;
}

impl RegisterRequest {
    pub fn parse(data: &[u8]) -> Result<Self, Error> {
        // Fixed header and machine ID are covered by the signature itself.
        let machine = data
            .get(5..37)
            .ok_or(Error::Format)?
            .try_into()
            .map_err(|_| Error::Format)?;
        let m = Self::verify(data, &machine)?;
        if m.machine != machine || m.node == m.hub || m.nonce == [0; 32] {
            return Err(Error::Identity);
        }
        Ok(m)
    }
}
impl EndpointLease {
    pub fn check(&self, request: &RegisterRequest, now: u64) -> Result<(), Error> {
        self.check_common(request, now)?;
        if self.endpoint.port() != 51820 {
            return Err(Error::Identity);
        }
        Ok(())
    }

    /// Validate a lease for a Harbor-coordinated endpoint.
    ///
    /// Unlike `check`, this accepts a port other than 51820 only when the
    /// signed lease endpoint exactly matches the caller's expected socket.
    pub fn check_at(
        &self,
        request: &RegisterRequest,
        now: u64,
        expected: SocketAddr,
    ) -> Result<(), Error> {
        self.check_common(request, now)?;
        if self.endpoint != expected
            || expected.port() < 1024
            || matches!(expected.ip(), core::net::IpAddr::V4(ip) if ip.is_broadcast())
        {
            return Err(Error::Identity);
        }
        Ok(())
    }

    fn check_common(&self, request: &RegisterRequest, now: u64) -> Result<(), Error> {
        if self.expires <= now
            || self.issued > now.saturating_add(60)
            || self.expires <= self.issued
            || self.expires - self.issued > MAX_LEASE
        {
            return Err(Error::Expired);
        }
        if self.nonce != request.nonce
            || self.node != request.node
            || self.machine != request.machine
            || self.hub != request.hub
            || self.assigned[..3] != HUB_IP[..3]
            || !(2..=254).contains(&self.assigned[3])
            || self.endpoint.ip().is_unspecified()
            || self.endpoint.ip().is_multicast()
        {
            return Err(Error::Identity);
        }
        Ok(())
    }
}
impl Bootstrap {
    pub fn rotate(
        data: &[u8],
        root: &Key,
        hub: &Key,
        accepted_epoch: u64,
        now: u64,
    ) -> Result<Self, Error> {
        let b = Self::verify(data, root)?;
        if b.epoch <= accepted_epoch || b.expires <= now {
            return Err(Error::Expired);
        }
        if b.hub != *hub || b.standby.is_some_and(|s| s.onion_id == b.primary.onion_id) {
            return Err(Error::Identity);
        }
        Ok(b)
    }
}
pub mod admin;
pub mod hub_frame;
pub mod punch;
pub mod relay;
pub mod stun;
pub mod update;

#[cfg(test)]
mod endpoint_lease_tests {
    use super::*;

    fn request() -> RegisterRequest {
        RegisterRequest {
            machine: [1; 32],
            node: [2; 32],
            hub: [3; 32],
            nonce: [4; 32],
            invite: None,
        }
    }

    fn lease(request: &RegisterRequest, endpoint: &str) -> EndpointLease {
        EndpointLease {
            machine: request.machine,
            node: request.node,
            hub: request.hub,
            nonce: request.nonce,
            assigned: [100, 64, 0, 2],
            endpoint: endpoint.parse().unwrap(),
            issued: 100,
            expires: 200,
        }
    }

    #[test]
    fn original_check_remains_pinned_to_port_51820() {
        let request = request();
        assert!(lease(&request, "192.0.2.8:51820")
            .check(&request, 100)
            .is_ok());
        let alternate = lease(&request, "192.0.2.8:52777");
        assert!(alternate.check(&request, 100).is_err());
        assert!(alternate
            .check_at(&request, 100, "192.0.2.8:52777".parse().unwrap())
            .is_ok());
    }

    #[test]
    fn check_at_requires_the_exact_address_and_port() {
        let request = request();
        let endpoint = "192.0.2.8:52777".parse().unwrap();
        let lease = lease(&request, "192.0.2.8:52777");
        assert!(lease.check_at(&request, 100, endpoint).is_ok());
        assert!(lease
            .check_at(&request, 100, "192.0.2.9:52777".parse().unwrap())
            .is_err());
        assert!(lease
            .check_at(&request, 100, "192.0.2.8:52778".parse().unwrap())
            .is_err());
    }

    #[test]
    fn check_at_rejects_unsafe_addresses_and_privileged_ports() {
        let request = request();
        for address in [
            "0.0.0.0:2000",
            "224.0.0.1:2000",
            "255.255.255.255:2000",
            "[::]:2000",
            "[ff02::1]:2000",
            "192.0.2.8:1023",
            "192.0.2.8:0",
        ] {
            let lease = lease(&request, address);
            let expected = address.parse().unwrap();
            assert!(
                lease.check_at(&request, 100, expected).is_err(),
                "{address}"
            );
        }
    }

    #[test]
    fn check_at_preserves_time_and_identity_validation_on_alternate_ports() {
        let request = request();
        let endpoint = "192.0.2.8:52777".parse().unwrap();

        let mut expired = lease(&request, "192.0.2.8:52777");
        expired.expires = 100;
        assert_eq!(
            expired.check_at(&request, 100, endpoint).err(),
            Some(Error::Expired)
        );

        let mut wrong_assignment = lease(&request, "192.0.2.8:52777");
        wrong_assignment.assigned = [100, 64, 0, 1];
        assert_eq!(
            wrong_assignment.check_at(&request, 100, endpoint).err(),
            Some(Error::Identity)
        );

        let mut wrong_request = request;
        wrong_request.machine = [9; 32];
        assert_eq!(
            lease(&request, "192.0.2.8:52777")
                .check_at(&wrong_request, 100, endpoint)
                .err(),
            Some(Error::Identity)
        );
    }
}
