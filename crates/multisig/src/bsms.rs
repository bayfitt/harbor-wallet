//! BIP129 BSMS 1.0 Round 1 cosigner records and encrypted `.dat` transport.
//!
//! BIP129's AES-CTR/HMAC construction is implemented here only for wire compatibility. It is a
//! temporary setup transport, not a wallet-secret storage format. New Harbor records use BIP-322
//! `simple` signatures; import also accepts the legacy signatures published in BIP129 vectors.

use aes::Aes256;
use ctr::cipher::{KeyIvInit, StreamCipher};
use hmac::{Hmac, KeyInit as HmacKeyInit, Mac};
use sha2::{Digest, Sha256, Sha512};
use std::fmt;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::{Account, Error, Result, Signer};

type Aes256Ctr = ctr::Ctr128BE<Aes256>;
const MAX_RECORD_BYTES: usize = 4096;
const MAX_DESCRIPTION_CHARS: usize = 80;
const PBKDF2_ROUNDS: u32 = 2048;

/// Session-only BIP129 TOKEN. The bytes are wiped when the token is dropped.
#[derive(Clone, PartialEq, Eq, Zeroize, ZeroizeOnDrop)]
pub struct BsmsToken {
    bytes: [u8; 16],
    len: u8,
}

impl fmt::Debug for BsmsToken {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("BsmsToken([REDACTED])")
    }
}

impl BsmsToken {
    /// BIP129 NO_ENCRYPTION token (`00`).
    pub fn no_encryption() -> Self {
        Self {
            bytes: [0; 16],
            len: 1,
        }
    }

    /// Creates a STANDARD 64-bit BIP129 token from its wire-order bytes.
    pub fn standard(bytes: [u8; 8]) -> Self {
        let mut token = [0; 16];
        token[..8].copy_from_slice(&bytes);
        Self {
            bytes: token,
            len: 8,
        }
    }

    /// Creates an EXTENDED 128-bit BIP129 token from its wire-order bytes.
    pub fn extended(bytes: [u8; 16]) -> Self {
        Self { bytes, len: 16 }
    }

    /// Generates a fresh EXTENDED token from the operating system CSPRNG.
    pub fn generate_extended() -> Result<Self> {
        let mut bytes = [0u8; 16];
        getrandom::fill(&mut bytes)
            .map_err(|_| Error::Key(wallet_keys::WalletError::RandomFailure))?;
        Ok(Self::extended(bytes))
    }

    /// Parses BIP129's `00`, 64-bit, or 128-bit hexadecimal token encodings.
    pub fn parse_hex(text: &str) -> Result<Self> {
        if text == "00" {
            return Ok(Self::no_encryption());
        }
        if text.len() != 16 && text.len() != 32 {
            return Err(Error::Policy);
        }
        if !text.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(Error::Policy);
        }
        let decoded = Zeroizing::new(hex::decode(text).map_err(|_| Error::Policy)?);
        match decoded.len() {
            8 => {
                let mut bytes: [u8; 8] = decoded[..].try_into().map_err(|_| Error::Policy)?;
                let token = Self::standard(bytes);
                bytes.zeroize();
                Ok(token)
            }
            16 => {
                let mut bytes: [u8; 16] = decoded[..].try_into().map_err(|_| Error::Policy)?;
                let token = Self::extended(bytes);
                bytes.zeroize();
                Ok(token)
            }
            _ => Err(Error::Policy),
        }
    }

    /// Lowercase hexadecimal encoding used by BIP129 records.
    pub fn to_hex(&self) -> String {
        hex::encode(&self.bytes[..usize::from(self.len)])
    }

    fn as_bytes(&self) -> &[u8] {
        &self.bytes[..usize::from(self.len)]
    }

    fn encrypted(&self) -> bool {
        self.len != 1
    }
}

/// A verified BIP129 BSMS 1.0 Round 1 signer record.
pub struct BsmsKeyRecord {
    token: BsmsToken,
    key: String,
    description: String,
    signature: String,
}

impl fmt::Debug for BsmsKeyRecord {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("BsmsKeyRecord")
            .field("token", &"[REDACTED]")
            .field("key", &self.key)
            .field("description", &self.description)
            .field("signature", &self.signature)
            .finish()
    }
}

impl BsmsKeyRecord {
    /// Creates a record for the local account xpub after explicit user approval.
    pub fn create(
        signer: &Signer,
        token: &BsmsToken,
        description: &str,
        user_confirmed: bool,
    ) -> Result<Self> {
        if !user_confirmed {
            return Err(Error::Key(wallet_keys::WalletError::ApprovalRequired));
        }
        validate_description(description)?;
        let key = format!(
            "{}{}",
            super::origin(signer.account()),
            signer.account_xpub()
        );
        let token_hex = Zeroizing::new(token.to_hex());
        let unsigned = Zeroizing::new(format!(
            "BSMS 1.0\n{}\n{}\n{}",
            token_hex.as_str(),
            key,
            description
        ));
        let signature =
            wallet_keys::sign_bip322_simple_multisig_account(signer, unsigned.as_bytes(), true)?;
        let record = Self {
            token: token.clone(),
            key,
            description: description.to_owned(),
            signature,
        };
        record.verify()?;
        Ok(record)
    }

    /// Parses and verifies an unencrypted Round 1 `.bsms` text record.
    pub fn parse(text: &str) -> Result<Self> {
        let record = Self::parse_record(text)?;
        if record.token.encrypted() {
            return Err(Error::Policy);
        }
        record.verify()?;
        Ok(record)
    }

    fn parse_record(text: &str) -> Result<Self> {
        if text.len() > MAX_RECORD_BYTES || text.contains('\r') {
            return Err(Error::Policy);
        }
        let text = text.strip_suffix('\n').unwrap_or(text);
        let lines = text.split('\n').collect::<Vec<_>>();
        if lines.len() != 5
            || lines[0] != "BSMS 1.0"
            || lines[1].is_empty()
            || lines[2].is_empty()
            || lines[4].is_empty()
        {
            return Err(Error::Policy);
        }
        let token = BsmsToken::parse_hex(lines[1])?;
        let token_hex = Zeroizing::new(token.to_hex());
        if token_hex.as_str() != lines[1] {
            return Err(Error::Policy);
        }
        validate_key_field(lines[2])?;
        validate_description(lines[3])?;
        if lines[4].len() > 256 || !lines[4].is_ascii() {
            return Err(Error::Signature);
        }
        Ok(Self {
            token,
            key: lines[2].to_owned(),
            description: lines[3].to_owned(),
            signature: lines[4].to_owned(),
        })
    }

    /// Verifies the signature over the exact first four lines and the key origin.
    pub fn verify(&self) -> Result<()> {
        let token_hex = Zeroizing::new(self.token.to_hex());
        let unsigned = Zeroizing::new(format!(
            "BSMS 1.0\n{}\n{}\n{}",
            token_hex.as_str(),
            self.key,
            self.description
        ));
        let public_key = key_public_key(&self.key)?;
        let valid = if self.signature.starts_with("smp") {
            wallet_keys::verify_bip322_simple_for_key(
                &public_key,
                unsigned.as_bytes(),
                &self.signature,
            )?
        } else if self.signature.starts_with("ful") || self.signature.starts_with("pof") {
            false
        } else {
            // BIP-322 permits simple signatures without the newer `smp` marker. Try that
            // canonical witness form before the BIP129 legacy compact-message form.
            wallet_keys::verify_bip322_simple_for_key(
                &public_key,
                unsigned.as_bytes(),
                &self.signature,
            )? || wallet_keys::verify_bip322_legacy_for_key(
                &public_key,
                unsigned.as_bytes(),
                &self.signature,
            )?
        };
        if valid { Ok(()) } else { Err(Error::Signature) }
    }

    /// The descriptor-compatible key-origin field signed by the cosigner.
    pub fn key(&self) -> &str {
        &self.key
    }

    /// Returns the public account represented by this record, if it is an XPUB record.
    ///
    /// BIP129 also permits a fixed public key. Harbor's current multisig policy engine needs a
    /// ranged account key, so a fixed public key is verified but cannot be added as a cosigner.
    pub fn account(&self) -> Result<Account> {
        super::parse_account(&self.key)
    }

    /// Serializes this record as `.bsms` text when encryption is disabled or `.dat` hex otherwise.
    pub fn export(&self) -> Result<String> {
        self.verify()?;
        if self.token.encrypted() {
            self.encrypt_dat()
        } else {
            self.serialize_unencrypted()
        }
    }

    /// Serializes an unencrypted `.bsms` record without a final newline.
    pub fn serialize_unencrypted(&self) -> Result<String> {
        if self.token.encrypted() {
            return Err(Error::Policy);
        }
        Ok(self.plaintext_record())
    }

    fn plaintext_record(&self) -> String {
        let token_hex = Zeroizing::new(self.token.to_hex());
        format!(
            "BSMS 1.0\n{}\n{}\n{}\n{}",
            token_hex.as_str(),
            self.key,
            self.description,
            self.signature
        )
    }

    /// Encrypts the record using the BIP129 `.dat` construction (MAC || AES-256-CTR ciphertext).
    pub fn encrypt_dat(&self) -> Result<String> {
        if !self.token.encrypted() {
            return Err(Error::Policy);
        }
        let plaintext = Zeroizing::new(self.plaintext_record());
        let key = encryption_key(&self.token);
        let mac = record_mac(&key, &self.token, plaintext.as_bytes());
        let mut ciphertext = Zeroizing::new(plaintext.as_bytes().to_vec());
        let mut cipher =
            Aes256Ctr::new_from_slices(&key[..], &mac[..16]).map_err(|_| Error::Policy)?;
        cipher.apply_keystream(&mut ciphertext);
        let mut data = Vec::with_capacity(mac.len() + ciphertext.len());
        data.extend_from_slice(&mac);
        data.extend_from_slice(&ciphertext);
        Ok(hex::encode(data))
    }

    /// Decrypts a BIP129 `.dat` payload, checks its MAC and key signature, then returns the record.
    pub fn decrypt_dat(token: &BsmsToken, encoded: &str) -> Result<Self> {
        if !token.encrypted()
            || encoded.len() > (MAX_RECORD_BYTES + 32) * 2
            || encoded.len() < 96
            || !encoded.bytes().all(|b| b.is_ascii_hexdigit())
        {
            return Err(Error::Policy);
        }
        let bytes = hex::decode(encoded).map_err(|_| Error::Policy)?;
        if bytes.len() < 48 || bytes.len() > MAX_RECORD_BYTES + 32 {
            return Err(Error::Policy);
        }
        let (received_mac, ciphertext) = bytes.split_at(32);
        let key = encryption_key(token);
        let mut plaintext = Zeroizing::new(ciphertext.to_vec());
        let mut cipher =
            Aes256Ctr::new_from_slices(&key[..], &received_mac[..16]).map_err(|_| Error::Policy)?;
        cipher.apply_keystream(&mut plaintext);
        let mac = record_hmac(&key, token, &plaintext);
        if mac.verify_slice(received_mac).is_err() {
            return Err(Error::Signature);
        }
        let text =
            Zeroizing::new(String::from_utf8(plaintext.to_vec()).map_err(|_| Error::Policy)?);
        let record = Self::parse_record(&text)?;
        if record.token != *token {
            return Err(Error::Signature);
        }
        record.verify()?;
        Ok(record)
    }
}

fn validate_description(description: &str) -> Result<()> {
    if description.chars().count() > MAX_DESCRIPTION_CHARS
        || description.chars().any(|c| c.is_control())
    {
        return Err(Error::Policy);
    }
    Ok(())
}

fn validate_key_field(field: &str) -> Result<()> {
    let (_, material) = parse_origin_field(field)?;
    if super::parse_account(field).is_ok() {
        return Ok(());
    }
    let bytes = hex::decode(material).map_err(|_| Error::Origin)?;
    if bytes.len() != 33 || k256::ecdsa::VerifyingKey::from_sec1_bytes(&bytes).is_err() {
        return Err(Error::Origin);
    }
    Ok(())
}

fn parse_origin_field(field: &str) -> Result<((&str, &str), &str)> {
    if field.len() > 512 || !field.is_ascii() {
        return Err(Error::Origin);
    }
    let rest = field.strip_prefix('[').ok_or(Error::Origin)?;
    let (origin, material) = rest.split_once(']').ok_or(Error::Origin)?;
    if material.is_empty() || material.contains(']') {
        return Err(Error::Origin);
    }
    let (fingerprint, path) = origin.split_once('/').ok_or(Error::Origin)?;
    if fingerprint.len() != 8
        || !fingerprint.bytes().all(|b| b.is_ascii_hexdigit())
        || path.is_empty()
    {
        return Err(Error::Origin);
    }
    for element in path.split('/') {
        let digits = element
            .strip_suffix('\'')
            .or_else(|| element.strip_suffix('h'))
            .or_else(|| element.strip_suffix('H'))
            .unwrap_or(element);
        if digits.is_empty()
            || digits.len() > 10
            || !digits.bytes().all(|b| b.is_ascii_digit())
            || digits.parse::<u32>().ok().is_none_or(|n| n >= 0x8000_0000)
        {
            return Err(Error::Origin);
        }
    }
    Ok(((fingerprint, path), material))
}

fn key_public_key(field: &str) -> Result<[u8; 33]> {
    let (_, material) = parse_origin_field(field)?;
    if let Ok(account) = super::parse_account(field) {
        return Ok(account.public_key_sec1());
    }
    let bytes: [u8; 33] = hex::decode(material)
        .map_err(|_| Error::Origin)?
        .try_into()
        .map_err(|_| Error::Origin)?;
    k256::ecdsa::VerifyingKey::from_sec1_bytes(&bytes).map_err(|_| Error::Origin)?;
    Ok(bytes)
}

fn encryption_key(token: &BsmsToken) -> Zeroizing<[u8; 32]> {
    let mut key = Zeroizing::new([0u8; 32]);
    pbkdf2::pbkdf2_hmac::<Sha512>(b"No SPOF", token.as_bytes(), PBKDF2_ROUNDS, &mut *key);
    key
}

fn mac_key(key: &[u8; 32]) -> [u8; 32] {
    Sha256::digest(key).into()
}

fn record_mac(key: &[u8; 32], token: &BsmsToken, plaintext: &[u8]) -> [u8; 32] {
    let mac = record_hmac(key, token, plaintext);
    mac.finalize().into_bytes().into()
}

fn record_hmac(key: &[u8; 32], token: &BsmsToken, plaintext: &[u8]) -> Hmac<Sha256> {
    let derived = Zeroizing::new(mac_key(key));
    let mut mac =
        Hmac::<Sha256>::new_from_slice(&*derived).expect("HMAC accepts a fixed 32-byte key");
    let token_hex = Zeroizing::new(token.to_hex());
    mac.update(token_hex.as_bytes());
    mac.update(plaintext);
    mac
}
