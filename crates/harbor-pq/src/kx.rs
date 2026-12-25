//! RFC 10024, X25519MLKEM768 (0x11ec). The ML-KEM component
//! comes first in BOTH key shares and the concatenated shared secret.
use crate::GROUP;
use ml_kem::{
    Decapsulate, KeyExport, Seed,
    ml_kem_768::{Ciphertext, DecapsulationKey, EncapsulationKey},
};
use rustls::{
    Error, NamedGroup, PeerMisbehaved, ProtocolVersion,
    crypto::{ActiveKeyExchange, CompletedKeyExchange, SharedSecret, SupportedKxGroup},
};
use x25519_dalek::{PublicKey, StaticSecret};
use zeroize::Zeroizing;

const EK: usize = 1184;
const CT: usize = 1088;
const X: usize = 32;
const INVALID: Error = Error::PeerMisbehaved(PeerMisbehaved::InvalidKeyShare);

#[derive(Debug)]
pub(crate) struct Hybrid;
#[derive(Debug)]
pub(crate) struct CheckedX25519;

/// A fresh secret per invocation. Never cache an exchange across connections.
fn ephemeral() -> Result<StaticSecret, Error> {
    let mut secret = Zeroizing::new([0u8; X]);
    getrandom::fill(&mut secret[..]).map_err(|_| Error::FailedToGetRandomBytes)?;
    Ok(StaticSecret::from(*secret))
}

fn x25519(secret: StaticSecret, peer: &[u8]) -> Result<x25519_dalek::SharedSecret, Error> {
    let peer: [u8; X] = peer.try_into().map_err(|_| INVALID)?;
    let shared = secret.diffie_hellman(&PublicKey::from(peer));
    if !shared.was_contributory() {
        return Err(INVALID);
    }
    Ok(shared)
}

fn combine(kem: &ml_kem::SharedKey, dh: x25519_dalek::SharedSecret) -> SharedSecret {
    let mut bytes = Zeroizing::new([0u8; 64]);
    bytes[..32].copy_from_slice(kem);
    bytes[32..].copy_from_slice(dh.as_bytes());
    SharedSecret::from(bytes.as_slice())
}

struct Client {
    dh: StaticSecret,
    kem: DecapsulationKey,
    share: Vec<u8>,
}

impl SupportedKxGroup for Hybrid {
    fn name(&self) -> NamedGroup {
        GROUP
    }

    fn usable_for_version(&self, version: ProtocolVersion) -> bool {
        version == ProtocolVersion::TLSv1_3
    }

    fn start(&self) -> Result<Box<dyn ActiveKeyExchange>, Error> {
        let dh = ephemeral()?;
        let mut seed = Zeroizing::new(Seed::default());
        getrandom::fill(seed.as_mut_slice()).map_err(|_| Error::FailedToGetRandomBytes)?;
        let kem = DecapsulationKey::from_seed(*seed);
        let mut share = kem.encapsulation_key().to_bytes().to_vec();
        share.extend_from_slice(PublicKey::from(&dh).as_bytes());
        Ok(Box::new(Client { dh, kem, share }))
    }

    fn start_and_complete(&self, peer: &[u8]) -> Result<CompletedKeyExchange, Error> {
        if peer.len() != EK + X {
            return Err(INVALID);
        }
        let (encoded, point) = peer.split_at(EK);
        // FIPS 203 §7.2: reject non-canonical coefficients, not just bad lengths.
        let ek =
            EncapsulationKey::new(encoded.try_into().map_err(|_| INVALID)?).map_err(|_| INVALID)?;
        let dh = ephemeral()?;
        let public = PublicKey::from(&dh);
        let shared = x25519(dh, point)?;
        // RustCrypto's encapsulate_with_rng requires an infallible RNG.
        // Supply exactly the same fresh, uniform m, but fail on OS RNG error.
        let mut m = Zeroizing::new(ml_kem::B32::default());
        getrandom::fill(m.as_mut_slice()).map_err(|_| Error::FailedToGetRandomBytes)?;
        let (ct, key) = ek.encapsulate_deterministic(&m);
        let key = Zeroizing::new(key);
        let mut pub_key = ct.to_vec();
        pub_key.extend_from_slice(public.as_bytes());
        Ok(CompletedKeyExchange {
            group: GROUP,
            pub_key,
            secret: combine(&key, shared),
        })
    }
}

impl ActiveKeyExchange for Client {
    fn pub_key(&self) -> &[u8] {
        &self.share
    }
    fn group(&self) -> NamedGroup {
        GROUP
    }

    fn complete(self: Box<Self>, peer: &[u8]) -> Result<SharedSecret, Error> {
        if peer.len() != CT + X {
            return Err(INVALID);
        }
        let (ct, point) = peer.split_at(CT);
        let ciphertext: &Ciphertext = ct.try_into().map_err(|_| INVALID)?;
        let shared = x25519(self.dh, point)?;
        // ML-KEM's implicit rejection produces another secret for invalid
        // ciphertext. The TLS Finished check must succeed before any I/O.
        let key = Zeroizing::new(self.kem.decapsulate(ciphertext));
        Ok(combine(&key, shared))
    }
    // Deliberately omit hybrid_component: this exchange never doubles as
    // an unprotected X25519-only offer. A separate group uses its own key.
}

struct Traditional {
    secret: StaticSecret,
    public: PublicKey,
}

impl SupportedKxGroup for CheckedX25519 {
    fn name(&self) -> NamedGroup {
        NamedGroup::X25519
    }
    fn start(&self) -> Result<Box<dyn ActiveKeyExchange>, Error> {
        let secret = ephemeral()?;
        let public = PublicKey::from(&secret);
        Ok(Box::new(Traditional { secret, public }))
    }
}
impl ActiveKeyExchange for Traditional {
    fn pub_key(&self) -> &[u8] {
        self.public.as_bytes()
    }
    fn group(&self) -> NamedGroup {
        NamedGroup::X25519
    }
    fn complete(self: Box<Self>, peer: &[u8]) -> Result<SharedSecret, Error> {
        Ok(SharedSecret::from(
            x25519(self.secret, peer)?.as_bytes().as_slice(),
        ))
    }
}
