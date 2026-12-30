//! Narrow BIP322 `simple` message signing and verification.
//!
//! This module handles native P2WPKH and Taproot key-path challenges only. It is not a general
//! Bitcoin Script interpreter and does not verify legacy, multisig, script-path, or timelocked
//! message proofs.

use k256::ecdsa::{RecoveryId, Signature as EcdsaSignature, VerifyingKey as EcdsaVerifyingKey};
use k256::schnorr::signature::hazmat::PrehashVerifier;
use k256::schnorr::{Signature as SchnorrSignature, VerifyingKey as SchnorrVerifyingKey};
use sha2::{Digest, Sha256};

use crate::encoding::{active_address_script, hash160, sha256, sha256d};
use crate::{DerivedSecretKey, ElectrumMultisigKeystore, Result, SigningWallet, WalletError};

const MAX_MESSAGE_BYTES: usize = 1_048_576;
const MAX_ENCODED_SIGNATURE_BYTES: usize = 8_192;
const SIGHASH_ALL: u8 = 1;

/// An explicit approval bound to one active-profile address and the exact message bytes.
///
/// The UI should create this value only after displaying the address and message and receiving
/// confirmation. It is intentionally not cloneable or serializable.
#[derive(Debug)]
pub struct MessageApproval {
    digest: [u8; 32],
}

/// Creates an approval token for the exact address and message after explicit user confirmation.
pub fn approve_bip322_message(
    address: &str,
    message: &[u8],
    user_confirmed: bool,
) -> Result<MessageApproval> {
    if !user_confirmed {
        return Err(WalletError::ApprovalRequired);
    }
    let script = supported_challenge(address)?;
    check_message_size(message)?;
    Ok(MessageApproval {
        digest: approval_digest(address, &script, message),
    })
}

/// Signs a BIP322 `simple` proof for a native P2WPKH address from this wallet.
pub fn sign_bip322_simple(
    wallet: &SigningWallet,
    branch: u32,
    index: u32,
    message: &[u8],
    approval: &MessageApproval,
) -> Result<String> {
    let address = wallet.address(branch, index)?;
    let mut path = wallet.account().derivation_path().to_vec();
    path.extend_from_slice(&[branch, index]);
    let secret = wallet.derive_secret_path(&path)?;
    sign_bip322_simple_with_key(&address, message, &secret, approval)
}

/// Signs a BIP322 `simple` proof using a private key already matched to the challenge address.
///
/// For Taproot, `secret` must be the key-path secret corresponding to the output key in the
/// address. Wallets that use a Taproot tweak must apply that tweak before calling this function.
pub fn sign_bip322_simple_with_key(
    address: &str,
    message: &[u8],
    secret: &DerivedSecretKey,
    approval: &MessageApproval,
) -> Result<String> {
    check_message_size(message)?;
    let script = supported_challenge(address)?;
    if approval.digest != approval_digest(address, &script, message) {
        return Err(WalletError::ApprovalMismatch);
    }

    let message_hash = bip322_message_hash(message);
    let to_spend_txid = to_spend_txid(&message_hash, &script);
    let witness = if let Some(program) = p2wpkh_program(&script) {
        let public_key = secret.public_key_sec1()?;
        if hash160(&public_key) != program {
            return Err(WalletError::InputNotOwned);
        }
        let sighash = p2wpkh_message_sighash(&to_spend_txid, &program);
        let compact = secret.sign_digest(sighash)?;
        let signature = EcdsaSignature::from_slice(&compact)
            .map_err(|_| WalletError::CryptoFailure)?
            .to_der();
        let mut encoded_signature = signature.as_bytes().to_vec();
        encoded_signature.push(SIGHASH_ALL);
        vec![encoded_signature, public_key.to_vec()]
    } else if let Some(output_key) = p2tr_program(&script) {
        if secret.xonly_public_key()?.0 != output_key {
            return Err(WalletError::InputNotOwned);
        }
        let sighash = taproot_message_sighash(&to_spend_txid, &script, 0);
        vec![secret.sign_schnorr_digest(sighash)?.to_vec()]
    } else {
        return Err(WalletError::UnsupportedMessageScript);
    };

    let mut encoded = String::from("smp");
    encoded.push_str(&base64_encode(&serialize_witness(&witness)));
    Ok(encoded)
}

/// Signs a BIP-322 `simple` proof for the account public key of a native multisig cosigner.
///
/// The proof is bound to a P2WPKH challenge made from the account xpub's own compressed public
/// key. The caller must have displayed the exact key record message and received confirmation.
pub fn sign_bip322_simple_multisig_account(
    signer: &ElectrumMultisigKeystore,
    message: &[u8],
    user_confirmed: bool,
) -> Result<String> {
    let public_key = signer.account().public_key_sec1();
    let address = p2wpkh_address_for_key(&public_key)?;
    let approval = approve_bip322_message(&address, message, user_confirmed)?;
    let secret = signer.bsms_account_secret();
    sign_bip322_simple_with_key(&address, message, &secret, &approval)
}

/// Verifies a BIP-322 `simple` proof against the account public key carried in a key record.
pub fn verify_bip322_simple_for_key(
    public_key: &[u8; 33],
    message: &[u8],
    signature: &str,
) -> Result<bool> {
    verify_bip322_simple(&p2wpkh_address_for_key(public_key)?, message, signature)
}

/// Verifies the BIP-322 legacy compact-message form against a compressed public key.
///
/// BIP129 1.0 test vectors use this older BIP-322 variant. New Harbor records use the `smp`
/// variant above. The legacy signature proves control of exactly the supplied compressed key.
pub fn verify_bip322_legacy_for_key(
    public_key: &[u8; 33],
    message: &[u8],
    signature: &str,
) -> Result<bool> {
    check_message_size(message)?;
    if signature.starts_with("smp") || signature.starts_with("ful") || signature.starts_with("pof")
    {
        return Ok(false);
    }
    if signature.len() > MAX_ENCODED_SIGNATURE_BYTES || !signature.is_ascii() {
        return Ok(false);
    }
    let Some(encoded) = base64_decode(signature) else {
        return Ok(false);
    };
    if encoded.len() != 65 || !(31..=34).contains(&encoded[0]) {
        return Ok(false);
    }
    let recovery_id =
        RecoveryId::try_from(encoded[0] - 31).map_err(|_| WalletError::InvalidSignature)?;
    let Ok(signature) = EcdsaSignature::from_slice(&encoded[1..]) else {
        return Ok(false);
    };
    let digest = legacy_message_hash(message);
    let Ok(recovered) = EcdsaVerifyingKey::recover_from_prehash(&digest, &signature, recovery_id)
    else {
        return Ok(false);
    };
    Ok(recovered.to_sec1_bytes().as_ref() == public_key.as_slice())
}

fn p2wpkh_address_for_key(public_key: &[u8; 33]) -> Result<String> {
    let mut script = Vec::with_capacity(22);
    script.extend_from_slice(&[0x00, 0x14]);
    script.extend_from_slice(&hash160(public_key));
    crate::script_pubkey_to_address(&script)
}

fn legacy_message_hash(message: &[u8]) -> [u8; 32] {
    fn compact_size(out: &mut Vec<u8>, value: usize) {
        if value < 253 {
            out.push(value as u8);
        } else if value <= u16::MAX as usize {
            out.push(253);
            out.extend_from_slice(&(value as u16).to_le_bytes());
        } else {
            out.push(254);
            out.extend_from_slice(&(value as u32).to_le_bytes());
        }
    }
    const MAGIC: &[u8] = b"Bitcoin Signed Message:\n";
    let mut payload = Vec::with_capacity(MAGIC.len() + message.len() + 10);
    compact_size(&mut payload, MAGIC.len());
    payload.extend_from_slice(MAGIC);
    compact_size(&mut payload, message.len());
    payload.extend_from_slice(message);
    sha256d(&payload)
}

/// Verifies a BIP322 `simple` proof for the active profile's P2WPKH or Taproot key-path address.
///
/// `Ok(false)` means the signature encoding or cryptographic proof is invalid. Unsupported
/// address script types return [`WalletError::UnsupportedMessageScript`] explicitly.
pub fn verify_bip322_simple(address: &str, message: &[u8], signature: &str) -> Result<bool> {
    check_message_size(message)?;
    let script = supported_challenge(address)?;
    let Some(encoded_witness) = decode_signature_variant(signature)? else {
        return Ok(false);
    };
    let Some(witness) = parse_witness(&encoded_witness) else {
        return Ok(false);
    };
    let message_hash = bip322_message_hash(message);
    let to_spend = to_spend_txid(&message_hash, &script);

    if let Some(program) = p2wpkh_program(&script) {
        verify_p2wpkh_witness(&witness, &program, &to_spend)
    } else if let Some(output_key) = p2tr_program(&script) {
        verify_p2tr_witness(&witness, &output_key, &to_spend, &script)
    } else {
        Err(WalletError::UnsupportedMessageScript)
    }
}

fn check_message_size(message: &[u8]) -> Result<()> {
    if message.len() > MAX_MESSAGE_BYTES {
        Err(WalletError::MessageTooLarge)
    } else {
        Ok(())
    }
}

fn supported_challenge(address: &str) -> Result<Vec<u8>> {
    let script = active_address_script(address).ok_or(WalletError::InvalidAddress)?;
    if p2wpkh_program(&script).is_some() || p2tr_program(&script).is_some() {
        Ok(script)
    } else {
        Err(WalletError::UnsupportedMessageScript)
    }
}

fn approval_digest(address: &str, script: &[u8], message: &[u8]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(b"wallet-keys/");
    hasher.update(harbor_net::NAME.as_bytes());
    hasher.update(b"/bip322-message-approval/v1");
    hasher.update((address.len() as u64).to_le_bytes());
    hasher.update(address.as_bytes());
    hasher.update((script.len() as u64).to_le_bytes());
    hasher.update(script);
    hasher.update((message.len() as u64).to_le_bytes());
    hasher.update(message);
    hasher.finalize().into()
}

fn bip322_message_hash(message: &[u8]) -> [u8; 32] {
    let tag_hash = sha256(b"BIP0322-signed-message");
    let mut hasher = Sha256::new();
    hasher.update(tag_hash);
    hasher.update(tag_hash);
    hasher.update(message);
    hasher.finalize().into()
}

fn to_spend_txid(message_hash: &[u8; 32], challenge: &[u8]) -> [u8; 32] {
    // BIP322's virtual transaction has one coinbase-like input and one zero-value challenge
    // output. Its txid is the SHA256d of the normal, non-witness wire serialization.
    let mut tx = Vec::with_capacity(96 + challenge.len());
    tx.extend_from_slice(&0i32.to_le_bytes());
    tx.push(1); // one input
    tx.extend_from_slice(&[0; 32]);
    tx.extend_from_slice(&u32::MAX.to_le_bytes());
    tx.push(34); // OP_0 PUSH32 <message_hash>
    tx.extend_from_slice(&[0x00, 0x20]);
    tx.extend_from_slice(message_hash);
    tx.extend_from_slice(&0u32.to_le_bytes());
    tx.push(1); // one output
    tx.extend_from_slice(&0u64.to_le_bytes());
    write_var_bytes(&mut tx, challenge);
    tx.extend_from_slice(&0u32.to_le_bytes());
    sha256d(&tx)
}

fn p2wpkh_message_sighash(to_spend_txid: &[u8; 32], program: &[u8; 20]) -> [u8; 32] {
    let mut prevout = Vec::with_capacity(36);
    prevout.extend_from_slice(to_spend_txid);
    prevout.extend_from_slice(&0u32.to_le_bytes());
    let hash_prevouts = sha256d(&prevout);
    let hash_sequences = sha256d(&0u32.to_le_bytes());

    let mut script_code = Vec::with_capacity(25);
    script_code.extend_from_slice(&[0x76, 0xa9, 0x14]);
    script_code.extend_from_slice(program);
    script_code.extend_from_slice(&[0x88, 0xac]);

    let mut output = Vec::with_capacity(9);
    output.extend_from_slice(&0u64.to_le_bytes());
    output.extend_from_slice(&[1, 0x6a]);
    let hash_outputs = sha256d(&output);

    let mut preimage = Vec::with_capacity(156);
    preimage.extend_from_slice(&0i32.to_le_bytes());
    preimage.extend_from_slice(&hash_prevouts);
    preimage.extend_from_slice(&hash_sequences);
    preimage.extend_from_slice(to_spend_txid);
    preimage.extend_from_slice(&0u32.to_le_bytes());
    write_var_bytes(&mut preimage, &script_code);
    preimage.extend_from_slice(&0u64.to_le_bytes());
    preimage.extend_from_slice(&0u32.to_le_bytes());
    preimage.extend_from_slice(&hash_outputs);
    preimage.extend_from_slice(&0u32.to_le_bytes());
    preimage.extend_from_slice(&(SIGHASH_ALL as u32).to_le_bytes());
    sha256d(&preimage)
}

fn taproot_message_sighash(to_spend_txid: &[u8; 32], challenge: &[u8], hash_type: u8) -> [u8; 32] {
    let mut prevouts = Vec::with_capacity(36);
    prevouts.extend_from_slice(to_spend_txid);
    prevouts.extend_from_slice(&0u32.to_le_bytes());
    let mut amounts = Vec::with_capacity(8);
    amounts.extend_from_slice(&0u64.to_le_bytes());
    let mut script_pubkeys = Vec::new();
    write_var_bytes(&mut script_pubkeys, challenge);
    let mut sequences = Vec::with_capacity(4);
    sequences.extend_from_slice(&0u32.to_le_bytes());
    let mut outputs = Vec::with_capacity(9);
    outputs.extend_from_slice(&0u64.to_le_bytes());
    outputs.extend_from_slice(&[1, 0x6a]);

    // BIP341 SIGHASH_DEFAULT, one input, no annex, key-path spend, and all outputs committed.
    let mut message = Vec::with_capacity(175);
    message.push(0); // epoch
    message.push(hash_type);
    message.extend_from_slice(&0i32.to_le_bytes());
    message.extend_from_slice(&0u32.to_le_bytes());
    message.extend_from_slice(&sha256(&prevouts));
    message.extend_from_slice(&sha256(&amounts));
    message.extend_from_slice(&sha256(&script_pubkeys));
    message.extend_from_slice(&sha256(&sequences));
    message.extend_from_slice(&sha256(&outputs));
    message.push(0); // ext_flag * 2 + annex_present
    message.extend_from_slice(&0u32.to_le_bytes()); // input index
    tagged_hash(b"TapSighash", &message)
}

fn tagged_hash(tag: &[u8], message: &[u8]) -> [u8; 32] {
    let tag_hash = sha256(tag);
    let mut hasher = Sha256::new();
    hasher.update(tag_hash);
    hasher.update(tag_hash);
    hasher.update(message);
    hasher.finalize().into()
}

fn verify_p2wpkh_witness(
    witness: &[Vec<u8>],
    expected_program: &[u8; 20],
    to_spend_txid: &[u8; 32],
) -> Result<bool> {
    if witness.len() != 2
        || witness[0].len() < 2
        || (witness[1].len() != 33 && witness[1].len() != 65)
    {
        return Ok(false);
    }
    if witness[0].last() != Some(&SIGHASH_ALL) || hash160(&witness[1]) != *expected_program {
        return Ok(false);
    }
    let Ok(verifying_key) = EcdsaVerifyingKey::from_sec1_bytes(&witness[1]) else {
        return Ok(false);
    };
    let Ok(signature) = EcdsaSignature::from_der(&witness[0][..witness[0].len() - 1]) else {
        return Ok(false);
    };
    if signature.normalize_s() != signature
        || signature.to_der().as_bytes() != &witness[0][..witness[0].len() - 1]
    {
        return Ok(false);
    }
    let sighash = p2wpkh_message_sighash(to_spend_txid, expected_program);
    Ok(verifying_key.verify_prehash(&sighash, &signature).is_ok())
}

fn verify_p2tr_witness(
    witness: &[Vec<u8>],
    output_key: &[u8; 32],
    to_spend_txid: &[u8; 32],
    challenge: &[u8],
) -> Result<bool> {
    if witness.len() != 1 {
        return Ok(false);
    }
    let encoded = &witness[0];
    let (signature_bytes, hash_type): (&[u8], u8) = match encoded.len() {
        64 => (encoded, 0),
        65 if encoded[64] == SIGHASH_ALL => (&encoded[..64], SIGHASH_ALL),
        _ => return Ok(false),
    };
    let Ok(verifying_key) = SchnorrVerifyingKey::from_slice(output_key) else {
        return Ok(false);
    };
    let Ok(signature) = SchnorrSignature::try_from(signature_bytes) else {
        return Ok(false);
    };
    let sighash = taproot_message_sighash(to_spend_txid, challenge, hash_type);
    Ok(verifying_key.verify_prehash(&sighash, &signature).is_ok())
}

fn p2wpkh_program(script: &[u8]) -> Option<[u8; 20]> {
    if script.len() == 22 && script[..2] == [0x00, 0x14] {
        script[2..].try_into().ok()
    } else {
        None
    }
}

fn p2tr_program(script: &[u8]) -> Option<[u8; 32]> {
    if script.len() == 34 && script[..2] == [0x51, 0x20] {
        let key: [u8; 32] = script[2..].try_into().ok()?;
        SchnorrVerifyingKey::from_slice(&key).ok()?;
        Some(key)
    } else {
        None
    }
}

fn serialize_witness(witness: &[Vec<u8>]) -> Vec<u8> {
    let mut encoded = Vec::new();
    write_compact_size(&mut encoded, witness.len() as u64);
    for item in witness {
        write_var_bytes(&mut encoded, item);
    }
    encoded
}

fn parse_witness(encoded: &[u8]) -> Option<Vec<Vec<u8>>> {
    let mut cursor = Cursor::new(encoded);
    let count = usize::try_from(cursor.compact_size()?).ok()?;
    if count > 2 {
        return None;
    }
    let mut witness = Vec::with_capacity(count);
    for _ in 0..count {
        witness.push(cursor.var_bytes()?);
    }
    cursor.is_empty().then_some(witness)
}

fn write_compact_size(out: &mut Vec<u8>, value: u64) {
    match value {
        0..=252 => out.push(value as u8),
        253..=0xffff => {
            out.push(253);
            out.extend_from_slice(&(value as u16).to_le_bytes());
        }
        0x1_0000..=0xffff_ffff => {
            out.push(254);
            out.extend_from_slice(&(value as u32).to_le_bytes());
        }
        _ => {
            out.push(255);
            out.extend_from_slice(&value.to_le_bytes());
        }
    }
}

fn write_var_bytes(out: &mut Vec<u8>, bytes: &[u8]) {
    write_compact_size(out, bytes.len() as u64);
    out.extend_from_slice(bytes);
}

struct Cursor<'a> {
    input: &'a [u8],
    position: usize,
}

impl<'a> Cursor<'a> {
    fn new(input: &'a [u8]) -> Self {
        Self { input, position: 0 }
    }

    fn byte(&mut self) -> Option<u8> {
        let byte = *self.input.get(self.position)?;
        self.position += 1;
        Some(byte)
    }

    fn read(&mut self, len: usize) -> Option<&'a [u8]> {
        let end = self.position.checked_add(len)?;
        let value = self.input.get(self.position..end)?;
        self.position = end;
        Some(value)
    }

    fn compact_size(&mut self) -> Option<u64> {
        match self.byte()? {
            value @ 0..=252 => Some(value as u64),
            253 => {
                let value = u16::from_le_bytes(self.read(2)?.try_into().ok()?) as u64;
                (value >= 253).then_some(value)
            }
            254 => {
                let value = u32::from_le_bytes(self.read(4)?.try_into().ok()?) as u64;
                (value > 0xffff).then_some(value)
            }
            255 => {
                let value = u64::from_le_bytes(self.read(8)?.try_into().ok()?);
                (value > 0xffff_ffff).then_some(value)
            }
        }
    }

    fn var_bytes(&mut self) -> Option<Vec<u8>> {
        let len = usize::try_from(self.compact_size()?).ok()?;
        if len > MAX_ENCODED_SIGNATURE_BYTES {
            return None;
        }
        Some(self.read(len)?.to_vec())
    }

    fn is_empty(&self) -> bool {
        self.position == self.input.len()
    }
}

fn decode_signature_variant(signature: &str) -> Result<Option<Vec<u8>>> {
    let body = if let Some(body) = signature.strip_prefix("smp") {
        body
    } else if signature.starts_with("ful") || signature.starts_with("pof") {
        return Err(WalletError::UnsupportedMessageVariant);
    } else {
        // Older BIP322 implementations emitted the simple payload without `smp`.
        signature
    };
    if body.len() > MAX_ENCODED_SIGNATURE_BYTES || !body.is_ascii() {
        return Ok(None);
    }
    Ok(base64_decode(body))
}

const BASE64: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

fn base64_encode(input: &[u8]) -> String {
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    for chunk in input.chunks(3) {
        let a = chunk[0];
        let b = chunk.get(1).copied().unwrap_or(0);
        let c = chunk.get(2).copied().unwrap_or(0);
        out.push(BASE64[(a >> 2) as usize] as char);
        out.push(BASE64[(((a & 0x03) << 4) | (b >> 4)) as usize] as char);
        if chunk.len() > 1 {
            out.push(BASE64[(((b & 0x0f) << 2) | (c >> 6)) as usize] as char);
        } else {
            out.push('=');
        }
        if chunk.len() > 2 {
            out.push(BASE64[(c & 0x3f) as usize] as char);
        } else {
            out.push('=');
        }
    }
    out
}

fn base64_decode(input: &str) -> Option<Vec<u8>> {
    let bytes = input.as_bytes();
    if bytes.len() % 4 == 1 || bytes.iter().any(|byte| byte.is_ascii_whitespace()) {
        return None;
    }
    let padding = bytes.iter().rev().take_while(|&&byte| byte == b'=').count();
    if padding > 2 || (padding > 0 && !bytes.len().is_multiple_of(4)) {
        return None;
    }
    let data_len = bytes.len().checked_sub(padding)?;
    if bytes[..data_len].contains(&b'=') {
        return None;
    }
    let rem = data_len % 4;
    if (padding == 1 && rem != 3) || (padding == 2 && rem != 2) {
        return None;
    }
    let mut out = Vec::with_capacity(data_len * 3 / 4 + 2);
    let mut acc = 0u32;
    let mut bits = 0u8;
    for &byte in &bytes[..data_len] {
        let value = BASE64.iter().position(|&candidate| candidate == byte)? as u32;
        acc = (acc << 6) | value;
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push((acc >> bits) as u8);
        }
    }
    if bits > 0 && (acc & ((1u32 << bits) - 1)) != 0 {
        return None;
    }
    Some(out)
}
