//! Experimental Rust implementation of Blockstream Jade's Blind PIN v2
//! oracle protocol. The oracle sees a derived PIN public key, an encrypted
//! PIN secret, and an encrypted server reply. It never receives a PIN or a
//! wallet key.
//!
//! This module intentionally exposes a storage trait instead of a web server.
//! A server adapter must serialize access to a `PinStore` and durably commit
//! writes before returning responses, so restarts and concurrent requests do
//! not reset PIN-attempt or replay protections.

use aes::{
    Aes256,
    cipher::{Array, BlockCipherDecrypt, BlockCipherEncrypt, KeyInit},
};
use base64::{Engine as _, engine::general_purpose::STANDARD};
use hmac::{Hmac, Mac};
use k256::{
    AffinePoint, FieldBytes, ProjectivePoint, PublicKey, Scalar, SecretKey,
    ecdsa::{RecoveryId, Signature, VerifyingKey},
    elliptic_curve::{ff::PrimeField, group::Group, sec1::ToSec1Point},
};
use serde::Deserialize;
use sha2::{Digest, Sha256, Sha512};
#[cfg(unix)]
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt};
use std::{
    collections::BTreeMap,
    fmt, fs,
    io::{Read, Write},
    path::{Path, PathBuf},
};
use subtle::ConstantTimeEq;
use zeroize::{Zeroize, Zeroizing};

const PIN_LEN: usize = 32;
const ENTROPY_LEN: usize = 32;
const COMPRESSED_KEY_LEN: usize = 33;
const SIGNATURE_LEN: usize = 65;
const REPLAY_COUNTER_LEN: usize = 4;
const REQUEST_PREFIX_LEN: usize = COMPRESSED_KEY_LEN + REPLAY_COUNTER_LEN;
const MIN_ENCRYPTED_LEN: usize = 16 + 16 + 32;
const RECORD_VERSION: u8 = 1;
const RECORD_PLAINTEXT_LEN: usize = 32 + 32 + 1 + 4;
const RECORD_LEN: usize = 1 + 32 + 16 + 80;
const LABEL_REQUEST: &[u8] = b"blind_oracle_request";
const LABEL_RESPONSE: &[u8] = b"blind_oracle_response";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PinOperation {
    GetPin,
    SetPin,
}

impl PinOperation {
    fn from_path(path: &str) -> Result<Self, OracleError> {
        match path {
            "/get_pin" => Ok(Self::GetPin),
            "/set_pin" => Ok(Self::SetPin),
            _ => Err(OracleError::InvalidRequest),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum OracleError {
    InvalidKey,
    InvalidRequest,
    InvalidRecord,
    Crypto,
    Store,
}

impl fmt::Display for OracleError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let message = match self {
            Self::InvalidKey => "invalid oracle key",
            Self::InvalidRequest => "invalid Jade PIN request",
            Self::InvalidRecord => "invalid encrypted PIN record",
            Self::Crypto => "oracle cryptographic operation failed",
            Self::Store => "PIN record storage failed",
        };
        formatter.write_str(message)
    }
}

impl std::error::Error for OracleError {}

/// Opaque encrypted records keyed by `SHA256(client_pin_public_key)`.
/// Implementations must make each method atomic with respect to other
/// requests and persist successful writes before the caller sends a reply.
pub trait PinStore {
    fn get(&self, key: &[u8; 32]) -> Result<Option<Vec<u8>>, OracleError>;
    fn set(&mut self, key: [u8; 32], value: Vec<u8>) -> Result<(), OracleError>;
    fn remove(&mut self, key: &[u8; 32]) -> Result<(), OracleError>;
}

/// Process-local storage for tests and single-process experiments. It does
/// not survive restart and must not be used as a deployed oracle database.
#[derive(Default)]
pub struct MemoryPinStore {
    records: BTreeMap<[u8; 32], Vec<u8>>,
}

impl PinStore for MemoryPinStore {
    fn get(&self, key: &[u8; 32]) -> Result<Option<Vec<u8>>, OracleError> {
        Ok(self.records.get(key).cloned())
    }

    fn set(&mut self, key: [u8; 32], value: Vec<u8>) -> Result<(), OracleError> {
        self.records.insert(key, value);
        Ok(())
    }

    fn remove(&mut self, key: &[u8; 32]) -> Result<(), OracleError> {
        self.records.remove(key);
        Ok(())
    }
}

/// Private, file-per-device storage compatible with the reference server's
/// encrypted record layout. This store does not serialize multiple processes;
/// a listener must keep a single writer or provide an external process lock.
#[cfg(unix)]
pub struct FilePinStore {
    root: PathBuf,
}

#[cfg(unix)]
impl FilePinStore {
    pub fn open(root: impl AsRef<Path>) -> Result<Self, OracleError> {
        let root = root.as_ref();
        match fs::symlink_metadata(root) {
            Ok(metadata) => validate_private_directory(&metadata)?,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                let mut builder = fs::DirBuilder::new();
                builder.mode(0o700);
                builder.create(root).map_err(|_| OracleError::Store)?;
                let metadata = fs::symlink_metadata(root).map_err(|_| OracleError::Store)?;
                validate_private_directory(&metadata)?;
            }
            Err(_) => return Err(OracleError::Store),
        }
        Ok(Self {
            root: root.to_path_buf(),
        })
    }

    fn record_path(&self, key: &[u8; 32]) -> PathBuf {
        self.root.join(format!("{}.pin", hex_encode(key)))
    }

    fn validate_record_path(&self, path: &Path) -> Result<bool, OracleError> {
        match fs::symlink_metadata(path) {
            Ok(metadata) => {
                if metadata.file_type().is_symlink()
                    || !metadata.is_file()
                    || metadata.permissions().mode() & 0o077 != 0
                {
                    return Err(OracleError::Store);
                }
                Ok(true)
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(false),
            Err(_) => Err(OracleError::Store),
        }
    }
}

#[cfg(unix)]
impl PinStore for FilePinStore {
    fn get(&self, key: &[u8; 32]) -> Result<Option<Vec<u8>>, OracleError> {
        let path = self.record_path(key);
        if !self.validate_record_path(&path)? {
            return Ok(None);
        }
        let file = fs::File::open(path).map_err(|_| OracleError::Store)?;
        let mut value = Vec::new();
        file.take((RECORD_LEN + 1) as u64)
            .read_to_end(&mut value)
            .map_err(|_| OracleError::Store)?;
        if value.len() > RECORD_LEN {
            return Err(OracleError::Store);
        }
        Ok(Some(value))
    }

    fn set(&mut self, key: [u8; 32], value: Vec<u8>) -> Result<(), OracleError> {
        if value.len() != RECORD_LEN {
            return Err(OracleError::Store);
        }
        let destination = self.record_path(&key);
        self.validate_record_path(&destination)?;
        let temp_name = format!(".{}.tmp", hex_encode(&random_bytes()?));
        let temp_path = self.root.join(temp_name);
        let mut file = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&temp_path)
            .map_err(|_| OracleError::Store)?;
        let write_result = file.write_all(&value).and_then(|()| file.sync_all());
        if write_result.is_err() {
            let _ = fs::remove_file(&temp_path);
            return Err(OracleError::Store);
        }
        drop(file);
        if fs::rename(&temp_path, &destination).is_err() {
            let _ = fs::remove_file(&temp_path);
            return Err(OracleError::Store);
        }
        fs::File::open(&self.root)
            .and_then(|directory| directory.sync_all())
            .map_err(|_| OracleError::Store)
    }

    fn remove(&mut self, key: &[u8; 32]) -> Result<(), OracleError> {
        let path = self.record_path(key);
        if !self.validate_record_path(&path)? {
            return Ok(());
        }
        fs::remove_file(path).map_err(|_| OracleError::Store)?;
        fs::File::open(&self.root)
            .and_then(|directory| directory.sync_all())
            .map_err(|_| OracleError::Store)
    }
}

#[cfg(unix)]
fn validate_private_directory(metadata: &fs::Metadata) -> Result<(), OracleError> {
    if metadata.file_type().is_symlink()
        || !metadata.is_dir()
        || metadata.permissions().mode() & 0o077 != 0
    {
        return Err(OracleError::Store);
    }
    Ok(())
}

/// Reads an owner-only 32-byte static oracle private key file.
#[cfg(unix)]
pub fn read_private_key_file(path: impl AsRef<Path>) -> Result<[u8; 32], OracleError> {
    let path = path.as_ref();
    let metadata = fs::symlink_metadata(path).map_err(|_| OracleError::Store)?;
    if metadata.file_type().is_symlink()
        || !metadata.is_file()
        || metadata.permissions().mode() & 0o077 != 0
        || metadata.len() != 32
    {
        return Err(OracleError::Store);
    }
    let bytes = fs::read(path).map_err(|_| OracleError::Store)?;
    let secret: [u8; 32] = bytes.try_into().map_err(|_| OracleError::Store)?;
    secret_key(secret)?;
    Ok(secret)
}

/// Creates a new owner-only static oracle private key file. It never replaces
/// an existing path and syncs both the key and its parent directory.
#[cfg(unix)]
pub fn write_private_key_file(path: impl AsRef<Path>, key: &[u8; 32]) -> Result<(), OracleError> {
    secret_key(*key)?;
    let path = path.as_ref();
    let mut file = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)
        .map_err(|_| OracleError::Store)?;
    if file.write_all(key).and_then(|()| file.sync_all()).is_err() {
        let _ = fs::remove_file(path);
        return Err(OracleError::Store);
    }
    let parent = path
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    fs::File::open(parent)
        .and_then(|directory| directory.sync_all())
        .map_err(|_| OracleError::Store)?;
    Ok(())
}

#[cfg(unix)]
impl Oracle<FilePinStore> {
    pub fn initialize(
        private_key_path: impl AsRef<Path>,
        records_directory: impl AsRef<Path>,
    ) -> Result<Self, OracleError> {
        let store = FilePinStore::open(records_directory)?;
        let private_key = Zeroizing::new(generate_secret_bytes()?);
        write_private_key_file(private_key_path, &private_key)?;
        Self::with_store(*private_key, store)
    }

    pub fn open_from_files(
        private_key_path: impl AsRef<Path>,
        records_directory: impl AsRef<Path>,
    ) -> Result<Self, OracleError> {
        let key = read_private_key_file(private_key_path)?;
        let store = FilePinStore::open(records_directory)?;
        Self::with_store(key, store)
    }
}

/// Blockstream-compatible Jade v2 oracle state. The static private key must
/// stay on the oracle host and be protected with restrictive OS permissions.
pub struct Oracle<S = MemoryPinStore> {
    static_private_key: Zeroizing<[u8; 32]>,
    static_public_key: [u8; COMPRESSED_KEY_LEN],
    pin_data_key: Zeroizing<[u8; 32]>,
    store: S,
}

impl Oracle<MemoryPinStore> {
    pub fn from_private_key(private_key: [u8; 32]) -> Result<Self, OracleError> {
        Self::with_store(private_key, MemoryPinStore::default())
    }
}

impl<S: PinStore> Oracle<S> {
    pub fn with_store(private_key: [u8; 32], store: S) -> Result<Self, OracleError> {
        let static_private_key = Zeroizing::new(private_key);
        let secret = secret_key(*static_private_key)?;
        let public = secret.public_key().to_sec1_point(true);
        let static_public_key: [u8; COMPRESSED_KEY_LEN] = public
            .as_bytes()
            .try_into()
            .map_err(|_| OracleError::InvalidKey)?;
        let pin_data_key = hmac_sha256(&static_private_key[..], b"pin_data");
        Ok(Self {
            static_private_key,
            static_public_key,
            pin_data_key: Zeroizing::new(pin_data_key),
            store,
        })
    }

    pub fn public_key(&self) -> &[u8; COMPRESSED_KEY_LEN] {
        &self.static_public_key
    }

    pub fn public_key_hex(&self) -> String {
        hex_encode(&self.static_public_key)
    }

    pub fn store(&self) -> &S {
        &self.store
    }

    pub fn store_mut(&mut self) -> &mut S {
        &mut self.store
    }

    pub fn into_store(self) -> S {
        let Self { store, .. } = self;
        store
    }

    /// Accepts the JSON body used by Jade's `/get_pin` or `/set_pin` request
    /// and returns the exact Blockstream v2 `{ "data": "..." }` response.
    pub fn handle_http(&mut self, path: &str, body: &[u8]) -> Result<Vec<u8>, OracleError> {
        if body.len() > 16 * 1024 {
            return Err(OracleError::InvalidRequest);
        }
        let operation = PinOperation::from_path(path)?;
        let request: V2Request =
            serde_json::from_slice(body).map_err(|_| OracleError::InvalidRequest)?;
        let decoded = STANDARD
            .decode(request.data.as_bytes())
            .map_err(|_| OracleError::InvalidRequest)?;
        let response = self.handle_v2(operation, &decoded)?;
        serde_json::to_vec(&V2Response {
            data: STANDARD.encode(response),
        })
        .map_err(|_| OracleError::Crypto)
    }

    /// Processes a decoded v2 envelope: `cke || replay_counter_le ||
    /// encrypted_payload`. The result is an encrypted v2 server reply.
    pub fn handle_v2(
        &mut self,
        operation: PinOperation,
        request: &[u8],
    ) -> Result<Vec<u8>, OracleError> {
        if request.len() < REQUEST_PREFIX_LEN + MIN_ENCRYPTED_LEN || request.len() > 8 * 1024 {
            return Err(OracleError::InvalidRequest);
        }
        let cke: [u8; COMPRESSED_KEY_LEN] = request[..COMPRESSED_KEY_LEN]
            .try_into()
            .map_err(|_| OracleError::InvalidRequest)?;
        let client_public =
            PublicKey::from_sec1_bytes(&cke).map_err(|_| OracleError::InvalidRequest)?;
        let counter: [u8; REPLAY_COUNTER_LEN] = request[COMPRESSED_KEY_LEN..REQUEST_PREFIX_LEN]
            .try_into()
            .map_err(|_| OracleError::InvalidRequest)?;
        let encrypted = &request[REQUEST_PREFIX_LEN..];
        if encrypted.len() < MIN_ENCRYPTED_LEN || !(encrypted.len() - 16 - 32).is_multiple_of(16) {
            return Err(OracleError::InvalidRequest);
        }
        let session_key = derive_server_session_key(&self.static_private_key, &cke, &counter)?;
        let request_plaintext = Zeroizing::new(aes_cbc_ecdh_decrypt(
            &session_key,
            &cke,
            LABEL_REQUEST,
            encrypted,
        )?);
        let reply_plaintext =
            Zeroizing::new(self.process_payload(operation, &cke, &counter, &request_plaintext)?);
        let encrypted_reply =
            aes_cbc_ecdh_encrypt(&session_key, &cke, LABEL_RESPONSE, &reply_plaintext[..])?;
        if encrypted_reply.len() != 96 {
            return Err(OracleError::Crypto);
        }
        let _ = client_public;
        Ok(encrypted_reply)
    }

    fn process_payload(
        &mut self,
        operation: PinOperation,
        cke: &[u8; COMPRESSED_KEY_LEN],
        counter: &[u8; REPLAY_COUNTER_LEN],
        payload: &[u8],
    ) -> Result<[u8; PIN_LEN], OracleError> {
        let expected = match operation {
            PinOperation::GetPin => PIN_LEN + SIGNATURE_LEN,
            PinOperation::SetPin => PIN_LEN + ENTROPY_LEN + SIGNATURE_LEN,
        };
        if payload.len() != expected {
            return Err(OracleError::InvalidRequest);
        }
        let pin_secret = &payload[..PIN_LEN];
        let (entropy, signature) = match operation {
            PinOperation::GetPin => (None, &payload[PIN_LEN..]),
            PinOperation::SetPin => (
                Some(&payload[PIN_LEN..PIN_LEN + ENTROPY_LEN]),
                &payload[PIN_LEN + ENTROPY_LEN..],
            ),
        };
        let pin_public_key = recover_pin_public_key(cke, counter, pin_secret, entropy, signature)?;
        let pin_key_hash: [u8; 32] = Sha256::digest(pin_public_key).into();
        match operation {
            PinOperation::GetPin => {
                self.get_pin(&pin_key_hash, &pin_public_key, pin_secret, counter)
            }
            PinOperation::SetPin => self.set_pin(
                &pin_key_hash,
                &pin_public_key,
                pin_secret,
                entropy.ok_or(OracleError::InvalidRequest)?,
                counter,
            ),
        }
    }

    fn get_pin(
        &mut self,
        key_hash: &[u8; 32],
        pin_public_key: &[u8; COMPRESSED_KEY_LEN],
        pin_secret: &[u8],
        counter: &[u8; REPLAY_COUNTER_LEN],
    ) -> Result<[u8; PIN_LEN], OracleError> {
        let loaded = self
            .store
            .get(key_hash)?
            .and_then(|record| self.decode_record(key_hash, pin_public_key, &record).ok());
        let Some(mut record) = loaded else {
            let junk_key = Zeroizing::new(random_bytes()?);
            return client_aes_key(&junk_key, pin_secret);
        };
        if !counter_is_newer(counter, &record.replay_counter) {
            let junk_key = Zeroizing::new(random_bytes()?);
            return client_aes_key(&junk_key, pin_secret);
        }
        let supplied_hash: [u8; 32] = Sha256::digest(pin_secret).into();
        if bool::from(supplied_hash.ct_eq(&record.pin_secret_hash)) {
            record.failure_count = 0;
            record.replay_counter = *counter;
            self.save_record(key_hash, pin_public_key, &record)?;
            return client_aes_key(&record.saved_key, pin_secret);
        }

        if record.failure_count >= 2 {
            self.store.remove(key_hash)?;
        } else {
            record.failure_count += 1;
            record.replay_counter = *counter;
            self.save_record(key_hash, pin_public_key, &record)?;
        }
        let junk_key = Zeroizing::new(random_bytes()?);
        client_aes_key(&junk_key, pin_secret)
    }

    fn set_pin(
        &mut self,
        key_hash: &[u8; 32],
        pin_public_key: &[u8; COMPRESSED_KEY_LEN],
        pin_secret: &[u8],
        entropy: &[u8],
        counter: &[u8; REPLAY_COUNTER_LEN],
    ) -> Result<[u8; PIN_LEN], OracleError> {
        if let Some(raw) = self.store.get(key_hash)? {
            let existing = self.decode_record(key_hash, pin_public_key, &raw)?;
            if !counter_is_newer(counter, &existing.replay_counter) {
                return Err(OracleError::InvalidRequest);
            }
        }
        let random = Zeroizing::new(random_bytes()?);
        let saved_key = hmac_sha256(&*random, entropy);
        let pin_secret_hash = Sha256::digest(pin_secret).into();
        let record = StoredPin {
            pin_secret_hash,
            saved_key,
            failure_count: 0,
            replay_counter: *counter,
        };
        self.save_record(key_hash, pin_public_key, &record)?;
        client_aes_key(&record.saved_key, pin_secret)
    }

    fn save_record(
        &mut self,
        key_hash: &[u8; 32],
        pin_public_key: &[u8; COMPRESSED_KEY_LEN],
        record: &StoredPin,
    ) -> Result<(), OracleError> {
        let mut plaintext = Zeroizing::new(Vec::with_capacity(RECORD_PLAINTEXT_LEN));
        plaintext.extend_from_slice(&record.pin_secret_hash);
        plaintext.extend_from_slice(&record.saved_key);
        plaintext.push(record.failure_count);
        plaintext.extend_from_slice(&record.replay_counter);
        let storage_key = hmac_sha256(&self.pin_data_key[..], pin_public_key);
        let mut encrypted = cbc_encrypt(&storage_key, &plaintext)?;
        let auth_key = hmac_sha256(&self.pin_data_key[..], key_hash);
        let mut authenticated = Vec::with_capacity(1 + encrypted.len());
        authenticated.push(RECORD_VERSION);
        authenticated.extend_from_slice(&encrypted);
        let tag = hmac_sha256(&auth_key, &authenticated);
        let mut bytes = Vec::with_capacity(RECORD_LEN);
        bytes.push(RECORD_VERSION);
        bytes.extend_from_slice(&tag);
        bytes.append(&mut encrypted);
        if bytes.len() != RECORD_LEN {
            return Err(OracleError::Crypto);
        }
        self.store.set(*key_hash, bytes)
    }

    fn decode_record(
        &self,
        key_hash: &[u8; 32],
        pin_public_key: &[u8; COMPRESSED_KEY_LEN],
        encoded: &[u8],
    ) -> Result<StoredPin, OracleError> {
        if encoded.len() != RECORD_LEN || encoded[0] != RECORD_VERSION {
            return Err(OracleError::InvalidRecord);
        }
        let (tag, encrypted) = encoded[1..].split_at(32);
        let auth_key = hmac_sha256(&self.pin_data_key[..], key_hash);
        let mut authenticated = Vec::with_capacity(1 + encrypted.len());
        authenticated.push(encoded[0]);
        authenticated.extend_from_slice(encrypted);
        verify_hmac(&auth_key, &authenticated, tag).map_err(|_| OracleError::InvalidRecord)?;
        let storage_key = hmac_sha256(&self.pin_data_key[..], pin_public_key);
        let plaintext = Zeroizing::new(cbc_decrypt(&storage_key, encrypted)?);
        if plaintext.len() != RECORD_PLAINTEXT_LEN {
            return Err(OracleError::InvalidRecord);
        }
        Ok(StoredPin {
            pin_secret_hash: plaintext[..32]
                .try_into()
                .map_err(|_| OracleError::InvalidRecord)?,
            saved_key: plaintext[32..64]
                .try_into()
                .map_err(|_| OracleError::InvalidRecord)?,
            failure_count: plaintext[64],
            replay_counter: plaintext[65..69]
                .try_into()
                .map_err(|_| OracleError::InvalidRecord)?,
        })
    }
}

#[derive(Zeroize)]
#[zeroize(drop)]
struct StoredPin {
    pin_secret_hash: [u8; 32],
    saved_key: [u8; 32],
    failure_count: u8,
    replay_counter: [u8; REPLAY_COUNTER_LEN],
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct V2Request {
    data: String,
}

#[derive(serde::Serialize)]
struct V2Response {
    data: String,
}

fn recover_pin_public_key(
    cke: &[u8; COMPRESSED_KEY_LEN],
    counter: &[u8; REPLAY_COUNTER_LEN],
    pin_secret: &[u8],
    entropy: Option<&[u8]>,
    recoverable_signature: &[u8],
) -> Result<[u8; COMPRESSED_KEY_LEN], OracleError> {
    if recoverable_signature.len() != SIGNATURE_LEN {
        return Err(OracleError::InvalidRequest);
    }
    let mut message = Vec::with_capacity(REQUEST_PREFIX_LEN + PIN_LEN + ENTROPY_LEN);
    message.extend_from_slice(cke);
    message.extend_from_slice(counter);
    message.extend_from_slice(pin_secret);
    if let Some(entropy) = entropy {
        message.extend_from_slice(entropy);
    }
    let digest: [u8; 32] = Sha256::digest(message).into();
    let signature = Signature::from_slice(&recoverable_signature[..64])
        .map_err(|_| OracleError::InvalidRequest)?;
    let recovery_id =
        RecoveryId::try_from(recoverable_signature[64]).map_err(|_| OracleError::InvalidRequest)?;
    let verifying_key = VerifyingKey::recover_from_prehash(&digest, &signature, recovery_id)
        .map_err(|_| OracleError::InvalidRequest)?;
    verifying_key
        .to_sec1_point(true)
        .as_bytes()
        .try_into()
        .map_err(|_| OracleError::InvalidRequest)
}

fn derive_server_session_key(
    static_private_key: &[u8; 32],
    cke: &[u8; COMPRESSED_KEY_LEN],
    counter: &[u8; REPLAY_COUNTER_LEN],
) -> Result<SecretKey, OracleError> {
    let static_secret = secret_key(*static_private_key)?;
    let static_public = static_secret.public_key().to_sec1_point(true);
    let mut static_scalar = scalar_from_bytes(static_private_key)?;
    if static_public.as_bytes()[0] == 3 {
        static_scalar = -static_scalar;
    }
    let hmac_tweak = hmac_sha256(cke, counter);
    let merkle_root = Sha256::digest(hmac_tweak);
    let mut tweak_message = Vec::with_capacity(64);
    tweak_message.extend_from_slice(&static_public.as_bytes()[1..33]);
    tweak_message.extend_from_slice(&merkle_root);
    let tweak = tagged_hash(b"TapTweak", &tweak_message);
    let tweak_scalar = scalar_from_bytes(&tweak)?;
    let session_scalar = static_scalar + tweak_scalar;
    if bool::from(session_scalar.is_zero()) {
        return Err(OracleError::Crypto);
    }
    let bytes: FieldBytes = session_scalar.to_bytes();
    SecretKey::from_bytes(&bytes).map_err(|_| OracleError::Crypto)
}

fn scalar_from_bytes(bytes: &[u8; 32]) -> Result<Scalar, OracleError> {
    Option::<Scalar>::from(Scalar::from_repr(FieldBytes::from(*bytes))).ok_or(OracleError::Crypto)
}

fn secret_key(bytes: [u8; 32]) -> Result<SecretKey, OracleError> {
    SecretKey::from_bytes(&FieldBytes::from(bytes)).map_err(|_| OracleError::InvalidKey)
}

fn ecdh_hash(private_key: &SecretKey, public_key: &PublicKey) -> Result<[u8; 32], OracleError> {
    let private_bytes: [u8; 32] = private_key.to_bytes().into();
    let scalar = scalar_from_bytes(&private_bytes)?;
    let point = ProjectivePoint::from(*public_key.as_affine()) * scalar;
    if bool::from(point.is_identity()) {
        return Err(OracleError::Crypto);
    }
    let compressed = AffinePoint::from(point).to_sec1_point(true);
    Ok(Sha256::digest(compressed.as_bytes()).into())
}

fn aes_cbc_ecdh_encrypt(
    private_key: &SecretKey,
    peer_public_key: &[u8; COMPRESSED_KEY_LEN],
    label: &[u8],
    plaintext: &[u8],
) -> Result<Vec<u8>, OracleError> {
    let peer = PublicKey::from_sec1_bytes(peer_public_key).map_err(|_| OracleError::Crypto)?;
    let shared = ecdh_hash(private_key, &peer)?;
    let keys = hmac_sha512(&shared, label);
    let mut encrypted = cbc_encrypt(
        (&keys[..32]).try_into().map_err(|_| OracleError::Crypto)?,
        plaintext,
    )?;
    let tag = hmac_sha256(&keys[32..], &encrypted);
    encrypted.extend_from_slice(&tag);
    Ok(encrypted)
}

fn aes_cbc_ecdh_decrypt(
    private_key: &SecretKey,
    peer_public_key: &[u8; COMPRESSED_KEY_LEN],
    label: &[u8],
    encrypted: &[u8],
) -> Result<Vec<u8>, OracleError> {
    if encrypted.len() < MIN_ENCRYPTED_LEN || !(encrypted.len() - 16 - 32).is_multiple_of(16) {
        return Err(OracleError::InvalidRequest);
    }
    let peer = PublicKey::from_sec1_bytes(peer_public_key).map_err(|_| OracleError::Crypto)?;
    let shared = ecdh_hash(private_key, &peer)?;
    let keys = hmac_sha512(&shared, label);
    let (ciphertext, tag) = encrypted.split_at(encrypted.len() - 32);
    verify_hmac(&keys[32..], ciphertext, tag).map_err(|_| OracleError::InvalidRequest)?;
    cbc_decrypt(
        (&keys[..32]).try_into().map_err(|_| OracleError::Crypto)?,
        ciphertext,
    )
}

fn cbc_encrypt(key: &[u8; 32], plaintext: &[u8]) -> Result<Vec<u8>, OracleError> {
    let cipher = Aes256::new(&Array::from(*key));
    let padding = 16 - plaintext.len() % 16;
    let mut padded = Zeroizing::new(plaintext.to_vec());
    padded.extend(std::iter::repeat_n(padding as u8, padding));
    let mut iv = [0u8; 16];
    getrandom::fill(&mut iv).map_err(|_| OracleError::Crypto)?;
    let mut output = Vec::with_capacity(16 + padded.len());
    output.extend_from_slice(&iv);
    let mut previous = iv;
    let (blocks, remainder) = padded.as_slice().as_chunks::<16>();
    debug_assert!(remainder.is_empty());
    for bytes in blocks {
        let mut block = [0u8; 16];
        for (dst, (left, right)) in block.iter_mut().zip(bytes.iter().zip(previous)) {
            *dst = *left ^ right;
        }
        let mut block = Array::from(block);
        cipher.encrypt_block(&mut block);
        previous.copy_from_slice(&block);
        output.extend_from_slice(&block);
    }
    Ok(output)
}

fn cbc_decrypt(key: &[u8; 32], ciphertext: &[u8]) -> Result<Vec<u8>, OracleError> {
    if ciphertext.len() < 32 || !(ciphertext.len() - 16).is_multiple_of(16) {
        return Err(OracleError::InvalidRecord);
    }
    let cipher = Aes256::new(&Array::from(*key));
    let mut previous: [u8; 16] = ciphertext[..16]
        .try_into()
        .map_err(|_| OracleError::InvalidRecord)?;
    let mut plaintext = Zeroizing::new(Vec::with_capacity(ciphertext.len() - 16));
    let (blocks, remainder) = ciphertext[16..].as_chunks::<16>();
    debug_assert!(remainder.is_empty());
    for bytes in blocks {
        let block_copy = *bytes;
        let mut block = Array::from(block_copy);
        cipher.decrypt_block(&mut block);
        for (byte, prior) in block.iter_mut().zip(previous) {
            *byte ^= prior;
        }
        plaintext.extend_from_slice(&block);
        previous = block_copy;
    }
    let padding = *plaintext.last().ok_or(OracleError::InvalidRecord)? as usize;
    if padding == 0 || padding > 16 || padding > plaintext.len() {
        return Err(OracleError::InvalidRecord);
    }
    let mut mismatch = 0u8;
    for index in 0..16 {
        let selected = u8::from(index < padding);
        mismatch |=
            (plaintext[plaintext.len() - 1 - index] ^ padding as u8) & 0u8.wrapping_sub(selected);
    }
    if mismatch != 0 {
        return Err(OracleError::InvalidRecord);
    }
    let unpadded_len = plaintext.len() - padding;
    plaintext.truncate(unpadded_len);
    Ok(std::mem::take(&mut *plaintext))
}

fn client_aes_key(saved_key: &[u8; 32], pin_secret: &[u8]) -> Result<[u8; 32], OracleError> {
    if pin_secret.len() != PIN_LEN {
        return Err(OracleError::InvalidRequest);
    }
    Ok(hmac_sha256(saved_key, pin_secret))
}

fn counter_is_newer(candidate: &[u8; 4], previous: &[u8; 4]) -> bool {
    u32::from_le_bytes(*candidate) > u32::from_le_bytes(*previous)
}

fn hmac_sha256(key: &[u8], bytes: &[u8]) -> [u8; 32] {
    let mut mac =
        <Hmac<Sha256> as hmac::KeyInit>::new_from_slice(key).expect("HMAC accepts any key length");
    mac.update(bytes);
    mac.finalize().into_bytes().into()
}

fn hmac_sha512(key: &[u8], bytes: &[u8]) -> [u8; 64] {
    let mut mac =
        <Hmac<Sha512> as hmac::KeyInit>::new_from_slice(key).expect("HMAC accepts any key length");
    mac.update(bytes);
    mac.finalize().into_bytes().into()
}

fn verify_hmac(key: &[u8], bytes: &[u8], tag: &[u8]) -> Result<(), OracleError> {
    let mut mac =
        <Hmac<Sha256> as hmac::KeyInit>::new_from_slice(key).map_err(|_| OracleError::Crypto)?;
    mac.update(bytes);
    mac.verify_slice(tag).map_err(|_| OracleError::Crypto)
}

fn tagged_hash(tag: &[u8], bytes: &[u8]) -> [u8; 32] {
    let tag_hash = Sha256::digest(tag);
    let mut hash = Sha256::new();
    hash.update(tag_hash);
    hash.update(tag_hash);
    hash.update(bytes);
    hash.finalize().into()
}

fn random_bytes() -> Result<[u8; 32], OracleError> {
    let mut bytes = [0u8; 32];
    getrandom::fill(&mut bytes).map_err(|_| OracleError::Crypto)?;
    Ok(bytes)
}

fn generate_secret_bytes() -> Result<[u8; 32], OracleError> {
    for _ in 0..8 {
        let bytes = random_bytes()?;
        if SecretKey::from_bytes(&FieldBytes::from(bytes)).is_ok() {
            return Ok(bytes);
        }
    }
    Err(OracleError::Crypto)
}

fn hex_encode(bytes: &[u8]) -> String {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        out.push(DIGITS[(byte >> 4) as usize] as char);
        out.push(DIGITS[(byte & 0x0f) as usize] as char);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use k256::{ecdsa::SigningKey, elliptic_curve::sec1::ToSec1Point};
    use std::{
        io::{Read, Write},
        net::{Ipv4Addr, SocketAddrV4, TcpListener, TcpStream},
        thread,
    };

    fn jade_client_session_public(
        static_public: &[u8; 33],
        cke: &[u8; 33],
        counter: &[u8; 4],
    ) -> [u8; 33] {
        // Independent public-key form of Jade's pinclient.c sequence:
        // sha256(hmac_sha256(cke, counter)), then the BIP341 TapTweak.
        let tweak_input = hmac_sha256(cke, counter);
        let merkle_root = Sha256::digest(tweak_input);
        let internal = PublicKey::from_sec1_bytes(static_public).unwrap();
        let mut point = ProjectivePoint::from(*internal.as_affine());
        if static_public[0] == 3 {
            point = -point;
        }
        let mut tweak_preimage = Vec::with_capacity(64);
        tweak_preimage.extend_from_slice(&static_public[1..]);
        tweak_preimage.extend_from_slice(&merkle_root);
        let tag_hash = Sha256::digest(b"TapTweak");
        let mut tagged = Sha256::new();
        tagged.update(tag_hash);
        tagged.update(tag_hash);
        tagged.update(tweak_preimage);
        let tweak_bytes: [u8; 32] = tagged.finalize().into();
        let tweak = Option::<Scalar>::from(Scalar::from_repr(FieldBytes::from(tweak_bytes)))
            .expect("valid deterministic TapTweak scalar");
        point += ProjectivePoint::GENERATOR * tweak;
        AffinePoint::from(point)
            .to_sec1_point(true)
            .as_bytes()
            .try_into()
            .unwrap()
    }

    fn jade_v2_request(
        oracle: &Oracle,
        pin_signer: &SigningKey,
        counter: u32,
        pin_secret: &[u8; 32],
        entropy: Option<&[u8; 32]>,
    ) -> (SecretKey, [u8; 33], Vec<u8>) {
        let counter = counter.to_le_bytes();
        let client_secret = secret_key([0x31; 32]).unwrap();
        let cke: [u8; 33] = client_secret
            .public_key()
            .to_sec1_point(true)
            .as_bytes()
            .try_into()
            .unwrap();
        let server_session_public = jade_client_session_public(oracle.public_key(), &cke, &counter);
        let mut signed = Vec::new();
        signed.extend_from_slice(&cke);
        signed.extend_from_slice(&counter);
        signed.extend_from_slice(pin_secret);
        let mut payload = pin_secret.to_vec();
        if let Some(entropy) = entropy {
            signed.extend_from_slice(entropy);
            payload.extend_from_slice(entropy);
        }
        let digest: [u8; 32] = Sha256::digest(signed).into();
        let (signature, recovery_id) = pin_signer.sign_prehash_recoverable(&digest);
        payload.extend_from_slice(&signature.to_bytes());
        payload.push(recovery_id.to_byte());
        let encrypted = aes_cbc_ecdh_encrypt(
            &client_secret,
            &server_session_public,
            LABEL_REQUEST,
            &payload,
        )
        .unwrap();
        let mut envelope = Vec::new();
        envelope.extend_from_slice(&cke);
        envelope.extend_from_slice(&counter);
        envelope.extend_from_slice(&encrypted);
        (client_secret, server_session_public, envelope)
    }

    fn send_http(address: std::net::SocketAddr, path: &str, body: &[u8]) -> Vec<u8> {
        let mut stream = TcpStream::connect(address).unwrap();
        let header = format!(
            "POST {path} HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            body.len()
        );
        stream.write_all(header.as_bytes()).unwrap();
        stream.write_all(body).unwrap();
        stream.shutdown(std::net::Shutdown::Write).unwrap();
        let mut response = Vec::new();
        stream.read_to_end(&mut response).unwrap();
        let end = response
            .windows(4)
            .position(|window| window == b"\r\n\r\n")
            .unwrap()
            + 4;
        assert!(response.starts_with(b"HTTP/1.1 200 OK\r\n"));
        response[end..].to_vec()
    }

    fn jade_request(
        oracle: &Oracle,
        pin_signer: &SigningKey,
        counter: u32,
        pin_secret: &[u8; 32],
        entropy: Option<&[u8; 32]>,
    ) -> (SecretKey, [u8; 33], [u8; 4], Vec<u8>) {
        let counter = counter.to_le_bytes();
        let client_secret = secret_key([0x31; 32]).unwrap();
        let cke: [u8; 33] = client_secret
            .public_key()
            .to_sec1_point(true)
            .as_bytes()
            .try_into()
            .unwrap();
        let server_session =
            derive_server_session_key(&oracle.static_private_key, &cke, &counter).unwrap();
        let server_session_public: [u8; 33] = server_session
            .public_key()
            .to_sec1_point(true)
            .as_bytes()
            .try_into()
            .unwrap();
        let mut signed = Vec::new();
        signed.extend_from_slice(&cke);
        signed.extend_from_slice(&counter);
        signed.extend_from_slice(pin_secret);
        let mut payload = pin_secret.to_vec();
        if let Some(entropy) = entropy {
            signed.extend_from_slice(entropy);
            payload.extend_from_slice(entropy);
        }
        let digest: [u8; 32] = Sha256::digest(signed).into();
        let (signature, recovery_id) = pin_signer.sign_prehash_recoverable(&digest);
        payload.extend_from_slice(&signature.to_bytes());
        payload.push(recovery_id.to_byte());
        let encrypted = aes_cbc_ecdh_encrypt(
            &client_secret,
            &server_session_public,
            LABEL_REQUEST,
            &payload,
        )
        .unwrap();
        let mut envelope = Vec::new();
        envelope.extend_from_slice(&cke);
        envelope.extend_from_slice(&counter);
        envelope.extend_from_slice(&encrypted);
        (client_secret, server_session_public, counter, envelope)
    }

    fn jade_oracle_call(
        oracle: &mut Oracle,
        pin_signer: &SigningKey,
        operation: PinOperation,
        counter: u32,
        pin_secret: &[u8; 32],
        entropy: Option<&[u8; 32]>,
    ) -> Vec<u8> {
        let (client_secret, server_session_public, _, request) =
            jade_request(oracle, pin_signer, counter, pin_secret, entropy);
        let response = oracle.handle_v2(operation, &request).unwrap();
        aes_cbc_ecdh_decrypt(
            &client_secret,
            &server_session_public,
            LABEL_RESPONSE,
            &response,
        )
        .unwrap()
    }

    fn jade_http_call(
        address: std::net::SocketAddr,
        oracle: &Oracle,
        pin_signer: &SigningKey,
        operation: PinOperation,
        counter: u32,
        pin_secret: &[u8; 32],
        entropy: Option<&[u8; 32]>,
    ) -> Vec<u8> {
        let (client_secret, server_session_public, envelope) =
            jade_v2_request(oracle, pin_signer, counter, pin_secret, entropy);
        let path = match operation {
            PinOperation::GetPin => "/get_pin",
            PinOperation::SetPin => "/set_pin",
        };
        let body = serde_json::to_vec(&serde_json::json!({
            "data": STANDARD.encode(envelope)
        }))
        .unwrap();
        let response_body = send_http(address, path, &body);
        let response: serde_json::Value = serde_json::from_slice(&response_body).unwrap();
        let encrypted = STANDARD
            .decode(response["data"].as_str().unwrap().as_bytes())
            .unwrap();
        aes_cbc_ecdh_decrypt(
            &client_secret,
            &server_session_public,
            LABEL_RESPONSE,
            &encrypted,
        )
        .unwrap()
    }

    #[test]
    fn jade_v2_client_reference_roundtrips_over_ipv4_loopback() {
        let listener = TcpListener::bind(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0)).unwrap();
        let address = listener.local_addr().unwrap();
        assert!(matches!(address, std::net::SocketAddr::V4(socket) if socket.ip().is_loopback()));
        let static_key = [0x55; 32];
        let client_oracle = Oracle::from_private_key(static_key).unwrap();
        let server = thread::spawn(move || {
            let mut server_oracle = Oracle::from_private_key(static_key).unwrap();
            for _ in 0..3 {
                let (stream, peer) = listener.accept().unwrap();
                assert!(
                    matches!(peer, std::net::SocketAddr::V4(socket) if socket.ip().is_loopback())
                );
                crate::http_server::serve_connection(stream, &mut server_oracle).unwrap();
            }
        });
        let signer = SigningKey::from_slice(&[0x21; 32]).unwrap();
        let pin = [0x42; 32];
        let entropy = [0x66; 32];
        let wrong_pin = [0x43; 32];
        let set_key = jade_http_call(
            address,
            &client_oracle,
            &signer,
            PinOperation::SetPin,
            0,
            &pin,
            Some(&entropy),
        );
        assert_eq!(set_key.len(), 32);
        let get_key = jade_http_call(
            address,
            &client_oracle,
            &signer,
            PinOperation::GetPin,
            1,
            &pin,
            None,
        );
        assert_eq!(get_key, set_key);
        let wrong_key = jade_http_call(
            address,
            &client_oracle,
            &signer,
            PinOperation::GetPin,
            2,
            &wrong_pin,
            None,
        );
        assert_ne!(wrong_key, set_key);
        server.join().unwrap();
    }

    #[test]
    fn blockstream_oracle_enforces_key_and_endpoint_protocol_shape() {
        assert!(matches!(
            Oracle::from_private_key([0; 32]),
            Err(OracleError::InvalidKey)
        ));
        let oracle = Oracle::from_private_key([7; 32]).unwrap();
        assert_eq!(oracle.public_key().len(), 33);
        assert!(
            oracle.public_key_hex().starts_with("02") || oracle.public_key_hex().starts_with("03")
        );
    }

    #[test]
    fn storage_cbc_roundtrips_and_authentication_rejects_tampering() {
        let key = [0x42; 32];
        let plaintext = [0x11; RECORD_PLAINTEXT_LEN];
        let ciphertext = cbc_encrypt(&key, &plaintext).unwrap();
        assert_eq!(cbc_decrypt(&key, &ciphertext).unwrap(), plaintext);
        let tag = hmac_sha256(&key, &ciphertext);
        verify_hmac(&key, &ciphertext, &tag).unwrap();
        let mut corrupted = ciphertext;
        corrupted[20] ^= 1;
        assert!(verify_hmac(&key, &corrupted, &tag).is_err());
    }

    #[test]
    fn jade_request_errors_are_generic_and_opaque() {
        let mut oracle = Oracle::from_private_key([9; 32]).unwrap();
        assert_eq!(
            oracle.handle_http("/get_pin", br#"{"data":"bad"}"#),
            Err(OracleError::InvalidRequest)
        );
        assert!(
            oracle
                .handle_http("/delete_pin", br#"{"data":"AA=="}"#)
                .is_err()
        );
    }

    #[test]
    fn jade_v2_set_get_replay_and_three_attempt_lockout_match_oracle_rules() {
        let mut oracle = Oracle::from_private_key([0x55; 32]).unwrap();
        let pin_signer = SigningKey::from_slice(&[0x21; 32]).unwrap();
        let pin_secret = [0x42; 32];
        let wrong_pin = [0x43; 32];
        let entropy = [0x66; 32];

        let set_key = jade_oracle_call(
            &mut oracle,
            &pin_signer,
            PinOperation::SetPin,
            0,
            &pin_secret,
            Some(&entropy),
        );
        assert_eq!(set_key.len(), 32);
        let correct = jade_oracle_call(
            &mut oracle,
            &pin_signer,
            PinOperation::GetPin,
            1,
            &pin_secret,
            None,
        );
        assert_eq!(correct, set_key);

        let replayed = jade_oracle_call(
            &mut oracle,
            &pin_signer,
            PinOperation::GetPin,
            1,
            &pin_secret,
            None,
        );
        assert_ne!(replayed, set_key);

        for attempt in 2..=4 {
            let wrong = jade_oracle_call(
                &mut oracle,
                &pin_signer,
                PinOperation::GetPin,
                attempt,
                &wrong_pin,
                None,
            );
            assert_ne!(wrong, set_key);
        }
        let after_lockout = jade_oracle_call(
            &mut oracle,
            &pin_signer,
            PinOperation::GetPin,
            5,
            &pin_secret,
            None,
        );
        assert_ne!(after_lockout, set_key);
        assert!(oracle.store().records.is_empty());
    }

    #[cfg(unix)]
    #[test]
    fn file_store_and_static_key_survive_restart_with_owner_only_modes() {
        use std::os::unix::fs::PermissionsExt;

        let root = std::env::temp_dir().join(format!(
            "blind-pin-{}-{}",
            std::process::id(),
            hex_encode(&random_bytes().unwrap())
        ));
        fs::create_dir(&root).unwrap();
        fs::set_permissions(&root, fs::Permissions::from_mode(0o700)).unwrap();
        let key_file = root.join("oracle.key");
        let record_dir = root.join("pins");

        let oracle = Oracle::initialize(&key_file, &record_dir).unwrap();
        let public_key = *oracle.public_key();
        assert_eq!(
            fs::metadata(&key_file).unwrap().permissions().mode() & 0o777,
            0o600
        );
        assert_eq!(
            fs::metadata(&record_dir).unwrap().permissions().mode() & 0o777,
            0o700
        );
        drop(oracle);

        let reopened = Oracle::open_from_files(&key_file, &record_dir).unwrap();
        assert_eq!(reopened.public_key(), &public_key);
        let key_hash = [0x19; 32];
        let mut store = FilePinStore::open(&record_dir).unwrap();
        let record = vec![0x27; RECORD_LEN];
        store.set(key_hash, record.clone()).unwrap();
        drop(store);
        let store = FilePinStore::open(&record_dir).unwrap();
        assert_eq!(store.get(&key_hash).unwrap(), Some(record));
        drop(reopened);
        fs::remove_dir_all(root).unwrap();
    }
}
