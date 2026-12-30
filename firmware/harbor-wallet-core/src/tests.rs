use alloc::{vec, vec::Vec};

use super::{
    HarborKeyEnvelopeError, HarborUnlockPassword, UnlockQrError,
    key_envelope::{HEADER_LEN, LANES, MAGIC, MAX_SECRET_LEN, MEMORY_KIB, PASSES, TAG_LEN},
    open_harbor_key, seal_harbor_key,
    unlock_qr::HARBOR_UNLOCK_PREFIX,
};

const PASSWORD: [u8; 32] = *b"0123456789abcdef0123456789abcdef";
const SALT: [u8; 16] = [0x42; 16];
const NONCE: [u8; 24] = [0x24; 24];

fn unlock_frame(password: &[u8]) -> Vec<u8> {
    let mut frame = HARBOR_UNLOCK_PREFIX.to_vec();
    frame.extend_from_slice(password);
    frame
}

#[test]
fn unlock_qr_accepts_only_canonical_password_and_clears_frame() {
    let mut frame = unlock_frame(&PASSWORD);
    let parsed = HarborUnlockPassword::parse_and_clear(&mut frame).unwrap();
    assert_eq!(parsed.as_password_bytes(), &PASSWORD);
    assert!(frame.iter().all(|byte| *byte == 0));
}

#[test]
fn unlock_qr_rejects_bad_length_prefix_and_hex_and_clears_each_frame() {
    let mut short = unlock_frame(&PASSWORD);
    short.pop();
    assert_eq!(
        HarborUnlockPassword::parse_and_clear(&mut short).err(),
        Some(UnlockQrError::WrongLength)
    );
    assert!(short.iter().all(|byte| *byte == 0));

    let mut wrong_prefix = unlock_frame(&PASSWORD);
    wrong_prefix[0] ^= 1;
    assert_eq!(
        HarborUnlockPassword::parse_and_clear(&mut wrong_prefix).err(),
        Some(UnlockQrError::WrongPrefix)
    );
    assert!(wrong_prefix.iter().all(|byte| *byte == 0));

    for invalid in *b"Ag" {
        let mut noncanonical = unlock_frame(&PASSWORD);
        *noncanonical.last_mut().unwrap() = invalid;
        assert_eq!(
            HarborUnlockPassword::parse_and_clear(&mut noncanonical).err(),
            Some(UnlockQrError::NonCanonicalHex)
        );
        assert!(noncanonical.iter().all(|byte| *byte == 0));
    }
}

#[test]
fn unlock_password_debug_output_redacts_the_password() {
    let mut frame = unlock_frame(&PASSWORD);
    let parsed = HarborUnlockPassword::parse_and_clear(&mut frame).unwrap();
    let debug = alloc::format!("{parsed:?}");
    assert_eq!(debug, "HarborUnlockPassword([REDACTED])");
    assert!(!debug.contains(core::str::from_utf8(&PASSWORD).unwrap()));
}

#[test]
fn envelope_round_trips_and_serializes_the_fixed_profile() {
    let secret = b"test-only wallet secret bytes";
    let envelope = seal_harbor_key(secret, &PASSWORD, &SALT, &NONCE).unwrap();
    let bytes = envelope.as_bytes();

    assert_eq!(&bytes[..MAGIC.len()], MAGIC);
    assert_eq!(bytes[4], 1);
    assert_eq!(
        u32::from_le_bytes(bytes[5..9].try_into().unwrap()),
        MEMORY_KIB
    );
    assert_eq!(u32::from_le_bytes(bytes[9..13].try_into().unwrap()), PASSES);
    assert_eq!(u32::from_le_bytes(bytes[13..17].try_into().unwrap()), LANES);
    assert_eq!(bytes.len(), HEADER_LEN + secret.len() + TAG_LEN);

    let opened = open_harbor_key(bytes, &PASSWORD).unwrap();
    assert_eq!(opened.as_slice(), secret);
}

#[test]
fn envelope_rejects_wrong_password_and_ciphertext_tampering() {
    let secret = b"test-only wallet secret bytes";
    let envelope = seal_harbor_key(secret, &PASSWORD, &SALT, &NONCE).unwrap();
    let mut wrong_password = PASSWORD;
    wrong_password[0] ^= 1;
    assert_eq!(
        open_harbor_key(envelope.as_bytes(), &wrong_password).err(),
        Some(HarborKeyEnvelopeError::AuthenticationFailed)
    );

    let mut tampered = envelope.as_bytes().to_vec();
    *tampered.last_mut().unwrap() ^= 1;
    assert_eq!(
        open_harbor_key(&tampered, &PASSWORD).err(),
        Some(HarborKeyEnvelopeError::AuthenticationFailed)
    );
}

#[test]
fn envelope_rejects_invalid_lengths_headers_and_kdf_parameters() {
    let secret = b"test-only wallet secret bytes";
    let envelope = seal_harbor_key(secret, &PASSWORD, &SALT, &NONCE).unwrap();
    let mut cases = Vec::new();

    let mut wrong_magic = envelope.as_bytes().to_vec();
    wrong_magic[0] ^= 1;
    cases.push(wrong_magic);

    let mut wrong_version = envelope.as_bytes().to_vec();
    wrong_version[4] = 2;
    cases.push(wrong_version);

    let mut wrong_memory = envelope.as_bytes().to_vec();
    wrong_memory[5] ^= 1;
    cases.push(wrong_memory);

    let mut truncated = envelope.as_bytes().to_vec();
    truncated.truncate(HEADER_LEN + TAG_LEN - 1);
    cases.push(truncated);
    cases.push(vec![0; HEADER_LEN + MAX_SECRET_LEN + TAG_LEN + 1]);

    for invalid in cases {
        assert_eq!(
            open_harbor_key(&invalid, &PASSWORD).err(),
            Some(HarborKeyEnvelopeError::InvalidEnvelope)
        );
    }

    let mut truncated_ciphertext = envelope.as_bytes().to_vec();
    truncated_ciphertext.pop();
    assert_eq!(
        open_harbor_key(&truncated_ciphertext, &PASSWORD).err(),
        Some(HarborKeyEnvelopeError::AuthenticationFailed)
    );
}

#[test]
fn envelope_rejects_empty_and_over_limit_secrets() {
    assert_eq!(
        seal_harbor_key(b"", &PASSWORD, &SALT, &NONCE).err(),
        Some(HarborKeyEnvelopeError::EmptySecret)
    );
    assert_eq!(
        seal_harbor_key(&vec![7; MAX_SECRET_LEN + 1], &PASSWORD, &SALT, &NONCE).err(),
        Some(HarborKeyEnvelopeError::InvalidEnvelope)
    );
}
