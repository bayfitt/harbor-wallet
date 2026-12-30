//! Device-local HWDK v1 encrypted wallet-key envelope for the P4 prototype.
//!
//! HWDK is intentionally distinct from Harbor phone-local NWSE v1, whose 64 MiB
//! Argon2id workspace does not fit the P4's 32 MiB PSRAM. This fixed HWDK profile
//! uses 19,456 KiB, two passes, and one lane. It still needs physical-device timing,
//! memory, recovery, and independent security review before use with valuable keys.

use alloc::vec::Vec;
use argon2::{Algorithm, Argon2, Params, Version};
use chacha20poly1305::{
    XChaCha20Poly1305, XNonce,
    aead::{Aead, KeyInit, Payload},
};
use zeroize::Zeroizing;

pub(super) const MAGIC: &[u8; 4] = b"HWDK";
const VERSION: u8 = 1;
pub(super) const MEMORY_KIB: u32 = 19_456;
pub(super) const PASSES: u32 = 2;
pub(super) const LANES: u32 = 1;
const SALT_LEN: usize = 16;
const NONCE_LEN: usize = 24;
const KEY_LEN: usize = 32;
pub(super) const TAG_LEN: usize = 16;
pub(super) const HEADER_LEN: usize = 4 + 1 + 4 + 4 + 4 + SALT_LEN + NONCE_LEN;
pub(super) const MAX_SECRET_LEN: usize = 1_024;

/// Errors at the device-local envelope boundary.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HarborKeyEnvelopeError {
    InvalidEnvelope,
    EmptySecret,
    OutOfMemory,
    KeyDerivation,
    Encryption,
    AuthenticationFailed,
}

/// Serialized HWDK v1 ciphertext. Its bytes are cleared when this wrapper is dropped.
#[must_use]
pub struct HarborKeyEnvelope(Zeroizing<Vec<u8>>);

impl HarborKeyEnvelope {
    /// Returns the complete versioned envelope bytes.
    pub fn as_bytes(&self) -> &[u8] {
        self.0.as_slice()
    }
}

/// Encrypts a device-local wallet secret using Harbor's exact 32-byte QR password.
///
/// The caller must provide fresh salt and nonce bytes from an approved P4 entropy
/// source. This API fixes all KDF parameters to the HWDK v1 profile. It does not
/// create a seed or establish persistence, backup, or recovery.
pub fn seal_harbor_key(
    secret: &[u8],
    password: &[u8; 32],
    salt: &[u8; SALT_LEN],
    nonce: &[u8; NONCE_LEN],
) -> Result<HarborKeyEnvelope, HarborKeyEnvelopeError> {
    if secret.is_empty() {
        return Err(HarborKeyEnvelopeError::EmptySecret);
    }
    if secret.len() > MAX_SECRET_LEN {
        return Err(HarborKeyEnvelopeError::InvalidEnvelope);
    }

    let total_len = HEADER_LEN
        .checked_add(secret.len())
        .and_then(|length| length.checked_add(TAG_LEN))
        .ok_or(HarborKeyEnvelopeError::InvalidEnvelope)?;
    let mut envelope = Vec::new();
    envelope
        .try_reserve(total_len)
        .map_err(|_| HarborKeyEnvelopeError::OutOfMemory)?;
    envelope.extend_from_slice(MAGIC);
    envelope.push(VERSION);
    envelope.extend_from_slice(&MEMORY_KIB.to_le_bytes());
    envelope.extend_from_slice(&PASSES.to_le_bytes());
    envelope.extend_from_slice(&LANES.to_le_bytes());
    envelope.extend_from_slice(salt);
    envelope.extend_from_slice(nonce);

    let key = derive_key(password, salt)?;
    let cipher =
        XChaCha20Poly1305::new_from_slice(&*key).map_err(|_| HarborKeyEnvelopeError::Encryption)?;
    let nonce = XNonce::try_from(&nonce[..]).map_err(|_| HarborKeyEnvelopeError::Encryption)?;
    let ciphertext = cipher
        .encrypt(
            &nonce,
            Payload {
                msg: secret,
                aad: &envelope,
            },
        )
        .map_err(|_| HarborKeyEnvelopeError::Encryption)?;
    envelope.extend_from_slice(&ciphertext);
    Ok(HarborKeyEnvelope(Zeroizing::new(envelope)))
}

/// Opens HWDK v1 and zeroizes the returned plaintext when it is dropped.
pub fn open_harbor_key(
    envelope: &[u8],
    password: &[u8; 32],
) -> Result<Zeroizing<Vec<u8>>, HarborKeyEnvelopeError> {
    if envelope.len() < HEADER_LEN + TAG_LEN
        || envelope.len() > HEADER_LEN + MAX_SECRET_LEN + TAG_LEN
        || &envelope[..4] != MAGIC
        || envelope[4] != VERSION
    {
        return Err(HarborKeyEnvelopeError::InvalidEnvelope);
    }

    let memory = u32::from_le_bytes(envelope[5..9].try_into().expect("fixed header"));
    let passes = u32::from_le_bytes(envelope[9..13].try_into().expect("fixed header"));
    let lanes = u32::from_le_bytes(envelope[13..17].try_into().expect("fixed header"));
    if (memory, passes, lanes) != (MEMORY_KIB, PASSES, LANES) {
        return Err(HarborKeyEnvelopeError::InvalidEnvelope);
    }

    let salt: [u8; SALT_LEN] = envelope[17..17 + SALT_LEN].try_into().expect("fixed salt");
    let nonce: [u8; NONCE_LEN] = envelope[17 + SALT_LEN..HEADER_LEN]
        .try_into()
        .expect("fixed nonce");
    let key = derive_key(password, &salt)?;
    let cipher =
        XChaCha20Poly1305::new_from_slice(&*key).map_err(|_| HarborKeyEnvelopeError::Encryption)?;
    let nonce =
        XNonce::try_from(&nonce[..]).map_err(|_| HarborKeyEnvelopeError::InvalidEnvelope)?;
    let plaintext = Zeroizing::new(
        cipher
            .decrypt(
                &nonce,
                Payload {
                    msg: &envelope[HEADER_LEN..],
                    aad: &envelope[..HEADER_LEN],
                },
            )
            .map_err(|_| HarborKeyEnvelopeError::AuthenticationFailed)?,
    );
    if plaintext.is_empty() || plaintext.len() > MAX_SECRET_LEN {
        return Err(HarborKeyEnvelopeError::InvalidEnvelope);
    }
    Ok(plaintext)
}

fn derive_key(
    password: &[u8; 32],
    salt: &[u8; SALT_LEN],
) -> Result<Zeroizing<[u8; KEY_LEN]>, HarborKeyEnvelopeError> {
    let params = Params::new(MEMORY_KIB, PASSES, LANES, Some(KEY_LEN))
        .map_err(|_| HarborKeyEnvelopeError::KeyDerivation)?;
    let argon = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
    let mut key = Zeroizing::new([0_u8; KEY_LEN]);
    argon
        .hash_password_into(password, salt, &mut *key)
        .map_err(|_| HarborKeyEnvelopeError::KeyDerivation)?;
    Ok(key)
}
