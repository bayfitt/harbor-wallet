use crate::{Result, WalletError};
use argon2::{Algorithm, Argon2, Params, Version};
use chacha20poly1305::{
    XChaCha20Poly1305, XNonce,
    aead::{Aead, KeyInit, Payload},
};
use zeroize::Zeroizing;

const MAGIC: &[u8; 4] = b"NWSE";
const VERSION: u8 = 1;
const MEMORY_KIB: u32 = 65_536;
const PASSES: u32 = 3;
const LANES: u32 = 4;
const SALT_LEN: usize = 16;
const NONCE_LEN: usize = 24;
const KEY_LEN: usize = 32;
const HEADER_LEN: usize = 4 + 1 + 4 + 4 + 4 + SALT_LEN + NONCE_LEN;
const MAX_SECRET_LEN: usize = 1_048_576;
/// Largest password supported by the authenticated wallet and Android grant formats.
pub const MAX_WALLET_PASSWORD_BYTES: usize = u16::MAX as usize;

/// Encrypts wallet secret bytes with Argon2id v19 (64 MiB, three passes, four lanes)
/// and XChaCha20-Poly1305. The format is versioned and authenticates its whole header.
pub fn encrypt_secret(secret: &[u8], password: &str) -> Result<Vec<u8>> {
    if secret.is_empty()
        || secret.len() > MAX_SECRET_LEN
        || password.is_empty()
        || password.len() > MAX_WALLET_PASSWORD_BYTES
    {
        return Err(WalletError::InvalidEnvelope);
    }
    let mut salt = Zeroizing::new([0u8; SALT_LEN]);
    let mut nonce = Zeroizing::new([0u8; NONCE_LEN]);
    getrandom::fill(&mut *salt).map_err(|_| WalletError::RandomFailure)?;
    getrandom::fill(&mut *nonce).map_err(|_| WalletError::RandomFailure)?;
    let mut header = Vec::with_capacity(HEADER_LEN);
    header.extend_from_slice(MAGIC);
    header.push(VERSION);
    header.extend_from_slice(&MEMORY_KIB.to_le_bytes());
    header.extend_from_slice(&PASSES.to_le_bytes());
    header.extend_from_slice(&LANES.to_le_bytes());
    header.extend_from_slice(&*salt);
    header.extend_from_slice(&*nonce);

    let key = derive_key(password.as_bytes(), &salt)?;
    let cipher =
        XChaCha20Poly1305::new_from_slice(&*key).map_err(|_| WalletError::CryptoFailure)?;
    let nonce_value = XNonce::try_from(&nonce[..]).map_err(|_| WalletError::CryptoFailure)?;
    let ciphertext = cipher
        .encrypt(
            &nonce_value,
            Payload {
                msg: secret,
                aad: &header,
            },
        )
        .map_err(|_| WalletError::CryptoFailure)?;
    header.extend_from_slice(&ciphertext);
    Ok(header)
}

/// Decrypts an authenticated envelope. The plaintext buffer is zeroized on drop.
pub fn decrypt_secret(envelope: &[u8], password: &str) -> Result<Zeroizing<Vec<u8>>> {
    if password.is_empty()
        || password.len() > MAX_WALLET_PASSWORD_BYTES
        || envelope.len() < HEADER_LEN + 16
        || envelope.len() > HEADER_LEN + MAX_SECRET_LEN + 16
    {
        return Err(WalletError::InvalidEnvelope);
    }
    if &envelope[..4] != MAGIC || envelope[4] != VERSION {
        return Err(WalletError::InvalidEnvelope);
    }
    let memory = u32::from_le_bytes(envelope[5..9].try_into().expect("four bytes"));
    let passes = u32::from_le_bytes(envelope[9..13].try_into().expect("four bytes"));
    let lanes = u32::from_le_bytes(envelope[13..17].try_into().expect("four bytes"));
    if (memory, passes, lanes) != (MEMORY_KIB, PASSES, LANES) {
        return Err(WalletError::InvalidEnvelope);
    }
    let salt: [u8; SALT_LEN] = envelope[17..17 + SALT_LEN]
        .try_into()
        .expect("salt has fixed length");
    let nonce: [u8; NONCE_LEN] = envelope[17 + SALT_LEN..HEADER_LEN]
        .try_into()
        .expect("nonce has fixed length");
    let key = derive_key(password.as_bytes(), &salt)?;
    let cipher =
        XChaCha20Poly1305::new_from_slice(&*key).map_err(|_| WalletError::CryptoFailure)?;
    let nonce_value = XNonce::try_from(&nonce[..]).map_err(|_| WalletError::InvalidEnvelope)?;
    let plaintext = cipher
        .decrypt(
            &nonce_value,
            Payload {
                msg: &envelope[HEADER_LEN..],
                aad: &envelope[..HEADER_LEN],
            },
        )
        .map_err(|_| WalletError::AuthenticationFailed)?;
    if plaintext.is_empty() || plaintext.len() > MAX_SECRET_LEN {
        return Err(WalletError::InvalidEnvelope);
    }
    Ok(Zeroizing::new(plaintext))
}

fn derive_key(password: &[u8], salt: &[u8; SALT_LEN]) -> Result<Zeroizing<[u8; KEY_LEN]>> {
    let params = Params::new(MEMORY_KIB, PASSES, LANES, Some(KEY_LEN))
        .map_err(|_| WalletError::CryptoFailure)?;
    let argon = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
    let mut key = Zeroizing::new([0u8; KEY_LEN]);
    argon
        .hash_password_into(password, salt, &mut *key)
        .map_err(|_| WalletError::CryptoFailure)?;
    Ok(key)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn envelope_round_trips_and_rejects_tampering_and_wrong_password() {
        let secret = b"test-only wallet seed bytes";
        let envelope = encrypt_secret(secret, "test password").unwrap();
        assert_eq!(
            &*decrypt_secret(&envelope, "test password").unwrap(),
            secret
        );
        assert!(matches!(
            decrypt_secret(&envelope, "wrong password"),
            Err(WalletError::AuthenticationFailed)
        ));

        let mut changed = envelope.clone();
        *changed.last_mut().unwrap() ^= 1;
        assert!(matches!(
            decrypt_secret(&changed, "test password"),
            Err(WalletError::AuthenticationFailed)
        ));

        let mut changed_header = envelope;
        changed_header[8] ^= 1;
        assert!(matches!(
            decrypt_secret(&changed_header, "test password"),
            Err(WalletError::InvalidEnvelope)
        ));
    }

    #[test]
    fn long_wallet_password_limit_matches_the_grant_length_field() {
        let secret = b"synthetic encrypted wallet secret";
        let password = "x".repeat(MAX_WALLET_PASSWORD_BYTES);
        let envelope = encrypt_secret(secret, &password).unwrap();
        assert_eq!(&*decrypt_secret(&envelope, &password).unwrap(), secret);

        let too_long = format!("{password}x");
        assert!(matches!(
            encrypt_secret(secret, &too_long),
            Err(WalletError::InvalidEnvelope)
        ));
        assert!(matches!(
            decrypt_secret(&envelope, &too_long),
            Err(WalletError::InvalidEnvelope)
        ));
    }
}
