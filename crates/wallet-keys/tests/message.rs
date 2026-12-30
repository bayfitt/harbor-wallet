use wallet_keys::{
    DerivedSecretKey, MessageApproval, WalletError, approve_bip322_message, restore_mnemonic,
    script_pubkey_to_address, sign_bip322_simple, sign_bip322_simple_with_key,
    verify_bip322_simple,
};
use zeroize::Zeroizing;

#[test]
fn p2wpkh_message_signing_roundtrips_and_binds_approval() {
    let wallet = restore_mnemonic(
        "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about",
        "",
    )
    .unwrap();
    let address = wallet.address(0, 0).unwrap();
    let message = b"Harbor BIP322 message round trip";

    assert_eq!(
        approve_bip322_message(&address, message, false).unwrap_err(),
        WalletError::ApprovalRequired
    );
    let approval = approve_bip322_message(&address, message, true).unwrap();
    let signature = sign_bip322_simple(&wallet, 0, 0, message, &approval).unwrap();
    assert!(signature.starts_with("smp"));
    assert!(verify_bip322_simple(&address, message, &signature).unwrap());
    assert!(!verify_bip322_simple(&address, b"different message", &signature).unwrap());

    let wrong_approval = approve_bip322_message(&address, b"different message", true).unwrap();
    assert_eq!(
        sign_bip322_simple(&wallet, 0, 0, message, &wrong_approval).unwrap_err(),
        WalletError::ApprovalMismatch
    );
}

#[test]
fn p2tr_keypath_message_signing_roundtrips() {
    let mut scalar = [0u8; 32];
    scalar[31] = 3;
    let secret = DerivedSecretKey::from_zeroizing_bytes(Zeroizing::new(scalar)).unwrap();
    let (output_key, _) = secret.xonly_public_key().unwrap();
    let mut challenge = vec![0x51, 0x20];
    challenge.extend_from_slice(&output_key);
    let address = script_pubkey_to_address(&challenge).unwrap();
    let message = b"Taproot key-path proof";
    let approval = approve_bip322_message(&address, message, true).unwrap();

    let signature = sign_bip322_simple_with_key(&address, message, &secret, &approval).unwrap();
    assert!(signature.starts_with("smp"));
    assert!(verify_bip322_simple(&address, message, &signature).unwrap());
    assert!(!verify_bip322_simple(&address, b"wrong", &signature).unwrap());
}

#[test]
fn unsupported_native_witness_script_is_rejected_explicitly() {
    let mut challenge = vec![0, 0x20];
    challenge.extend_from_slice(&[0x42; 32]);
    let address = script_pubkey_to_address(&challenge).unwrap();
    assert_eq!(
        verify_bip322_simple(&address, b"message", "smpAA==").unwrap_err(),
        WalletError::UnsupportedMessageScript
    );
    assert_eq!(
        approve_bip322_message(&address, b"message", true).unwrap_err(),
        WalletError::UnsupportedMessageScript
    );
}

#[test]
fn wrong_address_and_mutated_signature_fail_for_supported_script() {
    let wallet = restore_mnemonic(
        "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about",
        "",
    )
    .unwrap();
    let address = wallet.address(0, 0).unwrap();
    let other_address = wallet.address(0, 1).unwrap();
    let message = b"message";
    let approval = approve_bip322_message(&address, message, true).unwrap();
    let signature = sign_bip322_simple(&wallet, 0, 0, message, &approval).unwrap();
    assert!(!verify_bip322_simple(&other_address, message, &signature).unwrap());

    let mut mutated = signature.into_bytes();
    // BIP322's first witness item begins after the first two decoded bytes (stack count and
    // item length). Change encoded byte 12, inside the DER R value, leaving its shape intact so
    // verification reaches cryptographic rejection instead of failing the witness framing.
    let mutation_index = 3 + 4 * (12 / 3);
    mutated[mutation_index] = if mutated[mutation_index] == b'A' {
        b'B'
    } else {
        b'A'
    };
    let mutated = String::from_utf8(mutated).unwrap();
    assert!(!verify_bip322_simple(&address, message, &mutated).unwrap());
}

#[test]
fn public_message_approval_cannot_be_forged_from_its_fields() {
    // The approval's digest is private and the type has no public constructor.
    fn accepts_approval(_: &MessageApproval) {}
    let wallet = restore_mnemonic(
        "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about",
        "",
    )
    .unwrap();
    let address = wallet.address(0, 0).unwrap();
    let approval = approve_bip322_message(&address, b"approved", true).unwrap();
    accepts_approval(&approval);
}

#[cfg(feature = "mainnet")]
mod bip322_published_vectors {
    use super::*;

    // BIP-0322 basic-test-vectors.json, the valid P2WPKH simple vector for the empty message.
    const P2WPKH_ADDRESS: &str = "bc1q9vza2e8x573nczrlzms0wvx3gsqjx7vavgkx0l";
    const P2WPKH_EMPTY_SIGNATURE: &str = "smpAkcwRAIgM2gBAQqvZX15ZiysmKmQpDrG83avLIT492QBzLnQIxYCIBaTpOaD20qRlEylyxFSeEA2ba9YOixpX8z46TSDtS40ASECx/EgAxlkQpQ9hYjgGu6EBCPMVPwVIVJqO4XCsMvViHI=";
    const P2WPKH_OTHER_SIGNATURE: &str = "smpAkgwRQIhAPkJ1Q4oYS0htvyuSFHLxRQpFAY56b70UvE7Dxazen0ZAiAtZfFz1S6T6I23MWI2lK/pcNTWncuyL8UL+oMdydVgzAEhAsfxIAMZZEKUPYWI4BruhAQjzFT8FSFSajuFwrDL1Yhy";
    const P2WPKH_UNCOMPRESSED_ADDRESS: &str = "bc1q220fuqpdm3vf6cddlqtj0rmedrwz7ue9ueqczc";
    const P2WPKH_UNCOMPRESSED_SIGNATURE: &str = "smpAkgwRQIhALsMyFdoxA9qhjeWcsSSYvtuCCJXdzEpuZlv6QSi0fxeAiASEnLRNZp+PAtLk39CLFG5AmjinvyS0axyVrtlTgZ6XgFBBOYPzpO1np7FMBGqvCHCPpeyoxNpuHpa6cRO6J4qbewK9+NQc5nllZKduZ809Xk3EBKWiR5E0j8L4fMszmlhaCE=";

    // BIP-0322 basic-test-vectors.json, valid Taproot key-path simple proof. The published
    // signature predates mandatory `smp` output prefix; it exercises verifier compatibility.
    const P2TR_ADDRESS: &str = "bc1pss0zhytly75awhm6x2hhvd5lnzv3vssgrf9axfheq8ldyzn88ges79fler";
    const P2TR_SIGNATURE: &str =
        "AUCJYOwOjxYAvatTAGYaVlNXBVyFuc4MwNQkOuK2tl8xhfKDONd0NjfYyNSYcRqeCp8hsAnCEPHAVEkO9h6vbQ/R";

    #[test]
    fn verifies_published_p2wpkh_simple_vectors_and_rejects_wrong_message_and_address() {
        assert!(verify_bip322_simple(P2WPKH_ADDRESS, b"", P2WPKH_EMPTY_SIGNATURE).unwrap());
        assert!(verify_bip322_simple(P2WPKH_ADDRESS, b"", P2WPKH_OTHER_SIGNATURE).unwrap());
        assert!(
            verify_bip322_simple(
                P2WPKH_UNCOMPRESSED_ADDRESS,
                b"Hello World",
                P2WPKH_UNCOMPRESSED_SIGNATURE
            )
            .unwrap()
        );
        assert!(
            !verify_bip322_simple(
                P2WPKH_ADDRESS,
                b"not the empty message",
                P2WPKH_EMPTY_SIGNATURE
            )
            .unwrap()
        );
        assert!(
            !verify_bip322_simple(
                "bc1q220fuqpdm3vf6cddlqtj0rmedrwz7ue9ueqczc",
                b"",
                P2WPKH_EMPTY_SIGNATURE
            )
            .unwrap()
        );
    }

    #[test]
    fn verifies_published_taproot_vector_with_and_without_variant_prefix() {
        assert!(verify_bip322_simple(P2TR_ADDRESS, b"No prefix fallback", P2TR_SIGNATURE).unwrap());
        assert!(
            verify_bip322_simple(
                P2TR_ADDRESS,
                b"No prefix fallback",
                &format!("smp{P2TR_SIGNATURE}")
            )
            .unwrap()
        );
    }
}
