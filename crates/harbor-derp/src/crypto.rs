use std::fmt;

use crypto_secretbox::{
    Kdf, Key, Nonce, XSalsa20Poly1305,
    aead::{Aead, KeyInit, generic_array::GenericArray},
};
use rand_core::{OsRng, RngCore};
use x25519_dalek::{PublicKey as XPublicKey, SharedSecret, StaticSecret};
use zeroize::Zeroizing;

/// A 32-byte X25519 public key used as a DERP address.
#[derive(Clone, Copy, Eq, Hash, PartialEq)]
pub struct PublicKey([u8; 32]);

impl PublicKey {
    /// Parses the raw wire representation. Low-order keys are rejected when
    /// used in an authenticated crypto_box operation.
    pub const fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }

    /// Returns the raw wire representation.
    pub const fn to_bytes(self) -> [u8; 32] {
        self.0
    }

    /// Borrows the raw wire representation.
    pub const fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }
}

impl From<[u8; 32]> for PublicKey {
    fn from(bytes: [u8; 32]) -> Self {
        Self::from_bytes(bytes)
    }
}

impl fmt::Debug for PublicKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "DERP public key {:02x?}", self.0)
    }
}

/// An X25519 private key. It has no `Debug` implementation and is zeroized
/// when dropped by `x25519-dalek`'s `zeroize` feature.
pub struct SecretKey(StaticSecret);

impl SecretKey {
    /// Constructs a secret key from raw X25519 bytes.
    pub fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(StaticSecret::from(bytes))
    }

    /// Generates a new secret key using the operating system CSPRNG.
    pub fn generate() -> Result<Self, CryptoError> {
        let mut bytes = Zeroizing::new([0u8; 32]);
        OsRng
            .try_fill_bytes(&mut *bytes)
            .map_err(|_| CryptoError::Random)?;
        Ok(Self::from_bytes(*bytes))
    }

    /// Returns the public key for this secret.
    pub fn public_key(&self) -> PublicKey {
        PublicKey(XPublicKey::from(&self.0).to_bytes())
    }

    pub(crate) fn seal(
        &self,
        recipient: PublicKey,
        plaintext: &[u8],
    ) -> Result<Vec<u8>, CryptoError> {
        let shared = self.shared(recipient)?;
        let cipher = cipher_from_shared(&shared);
        let mut nonce = [0u8; 24];
        OsRng
            .try_fill_bytes(&mut nonce)
            .map_err(|_| CryptoError::Random)?;
        let ciphertext = cipher
            .encrypt(Nonce::from_slice(&nonce), plaintext)
            .map_err(|_| CryptoError::Authentication)?;
        let mut sealed = Vec::with_capacity(nonce.len() + ciphertext.len());
        sealed.extend_from_slice(&nonce);
        sealed.extend_from_slice(&ciphertext);
        nonce.fill(0);
        Ok(sealed)
    }

    pub(crate) fn open(&self, sender: PublicKey, sealed: &[u8]) -> Result<Vec<u8>, CryptoError> {
        if sealed.len() < 24 + 16 {
            return Err(CryptoError::Authentication);
        }
        let nonce = Nonce::from_slice(&sealed[..24]);
        let shared = self.shared(sender)?;
        cipher_from_shared(&shared)
            .decrypt(nonce, &sealed[24..])
            .map_err(|_| CryptoError::Authentication)
    }

    fn shared(&self, peer: PublicKey) -> Result<SharedSecret, CryptoError> {
        let peer = XPublicKey::from(peer.0);
        let shared = self.0.diffie_hellman(&peer);
        if shared.was_contributory() {
            Ok(shared)
        } else {
            Err(CryptoError::LowOrderKey)
        }
    }
}

fn cipher_from_shared(shared: &SharedSecret) -> XSalsa20Poly1305 {
    // NaCl crypto_box derives its secretbox key with HSalsa20(shared, zero).
    // crypto_secretbox's Kdf implementation is the same RustCrypto primitive
    // used by crypto_box::SalsaBox, without retaining an unzeroized raw key.
    let shared_key = Zeroizing::new(Key::clone_from_slice(shared.as_bytes()));
    let zero_nonce = GenericArray::default();
    let key = Zeroizing::new(XSalsa20Poly1305::kdf(&shared_key, &zero_nonce));
    XSalsa20Poly1305::new(&key)
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CryptoError {
    Random,
    LowOrderKey,
    Authentication,
}

impl fmt::Display for CryptoError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Random => f.write_str("operating system random source failed"),
            Self::LowOrderKey => f.write_str("non-contributory X25519 public key"),
            Self::Authentication => f.write_str("NaCl crypto_box authentication failed"),
        }
    }
}

impl std::error::Error for CryptoError {}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sealed_box_round_trip_and_authentication() {
        let alice = SecretKey::from_bytes([7; 32]);
        let bob = SecretKey::from_bytes([9; 32]);
        let sealed = alice
            .seal(bob.public_key(), b"DERP v2 client info")
            .unwrap();
        assert_eq!(
            bob.open(alice.public_key(), &sealed).unwrap(),
            b"DERP v2 client info"
        );
        let mut tampered = sealed;
        *tampered.last_mut().unwrap() ^= 1;
        assert_eq!(
            bob.open(alice.public_key(), &tampered),
            Err(CryptoError::Authentication)
        );
        assert!(bob.open(PublicKey::from_bytes([0; 32]), &tampered).is_err());
    }
}
