//! Password-gated personal Bitcoin routes and one-use worker dials.
//!
//! The public profile is safe to display. Its WireGuard secrets are encrypted
//! with the password-protected tower key, and worker tickets are separately
//! encrypted under a random one-use token.

use crate::{Error, Result, Session, Source, Watch, files};
use chacha20poly1305::{
    XChaCha20Poly1305, XNonce,
    aead::{Aead, KeyInit, Payload},
};
use harbor_control::personal::{
    Dial, DialContext, DialSecrets, Endpoint, Network, PublicProfile, ScanSource,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    fs::{self, File, OpenOptions},
    io::{self, Read},
    os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt},
    path::{Path, PathBuf},
};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

const PROFILE_SCOPE: &[u8] = b"Harbor/personal-profile-secrets/v1\0";
const DIAL_SCOPE: &[u8] = b"Harbor/personal-bitcoin-blocks/v1\0";
const TASK: &str = "personal-bitcoin-blocks";
const DIAL_DIR: &str = "personal-dials";
const LOCK_FILE: &str = "personal-profile.lck";
const MAX_SEALED: usize = 16 * 1024;
const TTL: u64 = wallet_policy::LEASE_SECONDS;

fn mismatch() -> Error {
    Error::Mismatch
}

/// Input to profile creation. `network` is explicit so the wallet can reject
/// a profile copied from another Harbor build profile before it is persisted.
/// Secrets are consumed and zeroized when this value is dropped.
pub struct ProfileInput {
    pub network: Network,
    pub endpoint: Endpoint,
    pub wireguard_private_key: Option<Zeroizing<[u8; 32]>>,
    pub preshared_key: Option<Zeroizing<[u8; 32]>>,
}

impl ProfileInput {
    pub fn new(network: Network, endpoint: Endpoint) -> Self {
        Self {
            network,
            endpoint,
            wireguard_private_key: None,
            preshared_key: None,
        }
    }

    pub fn with_wireguard_keys(
        mut self,
        private_key: Zeroizing<[u8; 32]>,
        preshared_key: Option<Zeroizing<[u8; 32]>>,
    ) -> Self {
        self.wireguard_private_key = Some(private_key);
        self.preshared_key = preshared_key;
        self
    }
}

#[derive(Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
#[serde(deny_unknown_fields)]
struct StoredSecrets {
    wireguard_private_key: Option<[u8; 32]>,
    preshared_key: Option<[u8; 32]>,
}

/// Encrypted private material stored inside the wallet's encrypted ledger.
/// The timestamp is retained for diagnostics and clock-rollback checks.
#[derive(Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct SealedProfile {
    pub profile: PublicProfile,
    #[serde(default)]
    configured_at: u64,
    sealed: Vec<u8>,
}

impl std::fmt::Debug for SealedProfile {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("SealedProfile(<secrets redacted>)")
    }
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct DialTicket {
    context: DialContext,
    profile: PublicProfile,
    secrets: StoredSecrets,
}

fn aad(scope: &[u8], profile: &PublicProfile) -> Result<Vec<u8>> {
    let digest = profile.digest().map_err(|_| mismatch())?;
    let mut value = Vec::with_capacity(scope.len() + digest.len());
    value.extend_from_slice(scope);
    value.extend_from_slice(&digest);
    Ok(value)
}

fn seal(key: &[u8; 32], associated: &[u8], plaintext: &[u8]) -> Result<Vec<u8>> {
    let nonce = crate::vault::random::<24>()?;
    let cipher = XChaCha20Poly1305::new_from_slice(key).map_err(|_| Error::Corrupt)?;
    let ciphertext = cipher
        .encrypt(
            &XNonce::from(nonce),
            Payload {
                msg: plaintext,
                aad: associated,
            },
        )
        .map_err(|_| Error::Corrupt)?;
    let mut result = Vec::with_capacity(24 + ciphertext.len());
    result.extend_from_slice(&nonce);
    result.extend_from_slice(&ciphertext);
    if result.len() > MAX_SEALED {
        return Err(Error::Size);
    }
    Ok(result)
}

fn open(key: &[u8; 32], associated: &[u8], ciphertext: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
    if !(40..=MAX_SEALED).contains(&ciphertext.len()) {
        return Err(Error::Corrupt);
    }
    let nonce = XNonce::try_from(&ciphertext[..24]).map_err(|_| Error::Corrupt)?;
    let cipher = XChaCha20Poly1305::new_from_slice(key).map_err(|_| Error::Corrupt)?;
    cipher
        .decrypt(
            &nonce,
            Payload {
                msg: &ciphertext[24..],
                aad: associated,
            },
        )
        .map(Zeroizing::new)
        .map_err(|_| Error::Corrupt)
}

fn validate_input(profile: &PublicProfile, secrets: &StoredSecrets) -> Result<()> {
    profile.validate().map_err(|_| mismatch())?;
    match &profile.endpoint {
        Endpoint::WireGuard(wg) => {
            let private = secrets
                .wireguard_private_key
                .as_ref()
                .ok_or_else(mismatch)?;
            let secret = x25519_dalek::StaticSecret::from(*private);
            let public = x25519_dalek::PublicKey::from(&secret).to_bytes();
            if public != wg.local_public_key
                || !secret
                    .diffie_hellman(&x25519_dalek::PublicKey::from(wg.peer_public_key))
                    .was_contributory()
                || secrets
                    .preshared_key
                    .as_ref()
                    .is_some_and(|key| key.iter().all(|byte| *byte == 0))
            {
                return Err(mismatch());
            }
        }
        Endpoint::BitcoinIpv4(_) | Endpoint::I2pB32 { .. } => {
            if secrets.wireguard_private_key.is_some() || secrets.preshared_key.is_some() {
                return Err(mismatch());
            }
        }
    }
    Ok(())
}

fn profile_key(password: &str, session: &Session) -> Result<Zeroizing<[u8; 32]>> {
    session.tower_key(password)
}

fn dial_dir(root: &Path) -> PathBuf {
    root.join(DIAL_DIR)
}

fn ensure_dial_dir(root: &Path) -> Result<PathBuf> {
    let root_metadata = fs::symlink_metadata(root)?;
    if !root_metadata.is_dir() {
        return Err(mismatch());
    }
    let dir = dial_dir(root);
    fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(&dir)?;
    let metadata = fs::symlink_metadata(&dir)?;
    if !metadata.is_dir() || metadata.permissions().mode() & 0o077 != 0 {
        return Err(mismatch());
    }
    Ok(dir)
}

/// Serializes profile changes, ticket creation and ticket consumption. A
/// profile rotation cannot race a worker while it is claiming an old ticket.
fn profile_lock(root: &Path) -> Result<File> {
    let path = root.join(LOCK_FILE);
    let mut options = OpenOptions::new();
    options
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .mode(0o600);
    #[cfg(any(target_os = "linux", target_os = "android"))]
    options.custom_flags(rustix::fs::OFlags::NOFOLLOW.bits() as i32);
    let file = options.open(&path)?;
    let metadata = file.metadata()?;
    if !metadata.is_file() || metadata.permissions().mode() & 0o077 != 0 {
        return Err(mismatch());
    }
    file.try_lock().map_err(|_| Error::Busy)?;
    Ok(file)
}

fn ticket_path(root: &Path, token: &[u8; 32]) -> Result<PathBuf> {
    let digest = Sha256::digest(token);
    Ok(ensure_dial_dir(root)?.join(format!("{}.ticket", hex::encode(digest))))
}

fn invalidate_tickets(root: &Path) -> Result<()> {
    let dir = dial_dir(root);
    let metadata = match fs::symlink_metadata(&dir) {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(error) => return Err(error.into()),
    };
    if !metadata.is_dir() || metadata.permissions().mode() & 0o077 != 0 {
        return Err(mismatch());
    }
    for entry in fs::read_dir(&dir)? {
        let entry = entry?;
        let kind = entry.file_type()?;
        if kind.is_file() || kind.is_symlink() {
            fs::remove_file(entry.path())?;
        }
    }
    File::open(&dir)?.sync_all()?;
    Ok(())
}

fn write_ticket(root: &Path, token: &[u8; 32], ticket: &DialTicket) -> Result<()> {
    let mut plaintext = Zeroizing::new(serde_json::to_vec(ticket).map_err(|_| Error::Corrupt)?);
    if plaintext.len() > MAX_SEALED - 40 {
        return Err(Error::Size);
    }
    let path = ticket_path(root, token)?;
    let digest = Sha256::digest(token);
    let mut associated = DIAL_SCOPE.to_vec();
    associated.extend_from_slice(&digest);
    let blob = seal(token, &associated, &plaintext)?;
    plaintext.zeroize();
    files::atomic(&path, &blob, false)
}

fn claim_ticket(root: &Path, token: &[u8; 32]) -> Result<Vec<u8>> {
    let path = ticket_path(root, token)?;
    let metadata = fs::symlink_metadata(&path).map_err(|error| {
        if error.kind() == io::ErrorKind::NotFound {
            Error::Stale
        } else {
            error.into()
        }
    })?;
    if !metadata.is_file()
        || metadata.permissions().mode() & 0o077 != 0
        || !(40..=MAX_SEALED as u64).contains(&metadata.len())
    {
        return Err(Error::Corrupt);
    }

    // Rename is the atomic one-use claim. A second worker cannot read the same
    // ticket, even if both arrive before either decrypts it.
    let claim = path.with_extension(format!(
        "claim-{}",
        hex::encode(crate::vault::random::<8>()?)
    ));
    fs::rename(&path, &claim).map_err(|error| {
        if error.kind() == io::ErrorKind::NotFound {
            Error::Stale
        } else {
            error.into()
        }
    })?;
    let result = read_private_ticket(&claim);
    let remove = fs::remove_file(&claim);
    match (result, remove) {
        (Ok(bytes), Ok(())) => Ok(bytes),
        (Err(error), _) => Err(error),
        (Ok(_), Err(error)) => Err(error.into()),
    }
}

fn read_private_ticket(path: &Path) -> Result<Vec<u8>> {
    let mut options = OpenOptions::new();
    options.read(true);
    #[cfg(any(target_os = "linux", target_os = "android"))]
    options.custom_flags(rustix::fs::OFlags::NOFOLLOW.bits() as i32);
    let file = options.open(path)?;
    let metadata = file.metadata()?;
    if !metadata.is_file()
        || metadata.permissions().mode() & 0o077 != 0
        || !(40..=MAX_SEALED as u64).contains(&metadata.len())
    {
        return Err(Error::Corrupt);
    }
    let mut bytes = Vec::with_capacity(metadata.len() as usize);
    file.take(MAX_SEALED as u64 + 1).read_to_end(&mut bytes)?;
    if bytes.len() > MAX_SEALED {
        return Err(Error::Size);
    }
    Ok(bytes)
}

impl Session {
    /// Returns the public projection without exposing the sealed WireGuard keys.
    pub fn personal_profile(&self) -> Option<PublicProfile> {
        self.book()
            .personal
            .as_ref()
            .map(|sealed| sealed.profile.clone())
    }

    /// Replaces the optional personal route after checking the wallet password.
    /// Any unconsumed dial from the prior profile is invalidated first.
    pub fn set_personal_profile(
        &mut self,
        password: &str,
        config: ProfileInput,
        now: u64,
    ) -> Result<PublicProfile> {
        if config.network != Network::active() {
            return Err(mismatch());
        }
        let key = profile_key(password, self)?;
        let profile = PublicProfile {
            id: crate::vault::random::<16>()?,
            network: config.network,
            endpoint: config.endpoint,
        };
        let secrets = StoredSecrets {
            wireguard_private_key: config.wireguard_private_key.as_deref().copied(),
            preshared_key: config.preshared_key.as_deref().copied(),
        };
        validate_input(&profile, &secrets)?;
        let bytes = Zeroizing::new(serde_json::to_vec(&secrets).map_err(|_| Error::Corrupt)?);
        let sealed = seal(&key, &aad(PROFILE_SCOPE, &profile)?, &bytes)?;
        let record = SealedProfile {
            profile: profile.clone(),
            configured_at: now,
            sealed,
        };

        let _lock = profile_lock(self.root())?;
        invalidate_tickets(self.root())?;
        self.edit(|book| {
            book.personal = Some(record);
            Ok(())
        })?;
        Ok(profile)
    }

    /// Removes the route and invalidates every outstanding worker ticket.
    pub fn clear_personal_profile(&mut self, password: &str) -> Result<()> {
        let _key = profile_key(password, self)?;
        let _lock = profile_lock(self.root())?;
        invalidate_tickets(self.root())?;
        self.edit(|book| {
            book.personal = None;
            Ok(())
        })
    }

    /// Issues a short-lived, one-use token for the current exact Blocks watch.
    /// The file contains only authenticated ciphertext and is mode 0600.
    pub fn authorize_personal_dial(&self, password: &str, now: u64) -> Result<Zeroizing<String>> {
        let _lock = profile_lock(self.root())?;
        let profile = self.book().personal.as_ref().ok_or_else(mismatch)?;
        if profile.configured_at > now.saturating_add(30) {
            return Err(Error::Stale);
        }
        profile.profile.validate().map_err(|_| mismatch())?;
        let key = profile_key(password, self)?;
        let plaintext = open(
            &key,
            &aad(PROFILE_SCOPE, &profile.profile)?,
            &profile.sealed,
        )?;
        let secrets: StoredSecrets =
            serde_json::from_slice(&plaintext).map_err(|_| Error::Corrupt)?;
        validate_input(&profile.profile, &secrets)?;
        let watch = self.watch()?;
        if watch.source != Source::Blocks {
            return Err(Error::Stale);
        }
        let expires_at = now.checked_add(TTL).ok_or(Error::Stale)?;
        let ticket = DialTicket {
            context: DialContext {
                profile_id: profile.profile.id,
                profile_digest: profile.profile.digest().map_err(|_| mismatch())?,
                watch_generation: watch.generation,
                sequence: watch.sequence,
                source: ScanSource::Blocks,
                network: profile.profile.network,
                issued_at: now,
                expires_at,
            },
            profile: profile.profile.clone(),
            secrets,
        };
        let token = Zeroizing::new(crate::vault::random::<32>()?);
        write_ticket(self.root(), &token, &ticket)?;
        Ok(Zeroizing::new(hex::encode(*token)))
    }
}

/// Atomically consumes and validates one personal Bitcoin worker ticket.
pub fn take_dial(root: &Path, task: &str, argument: &str, watch: &Watch, now: u64) -> Result<Dial> {
    if task != TASK {
        return Err(mismatch());
    }
    if argument.len() != 64 || !argument.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return Err(Error::Corrupt);
    }
    let mut token = Zeroizing::new([0u8; 32]);
    hex::decode_to_slice(argument, &mut *token).map_err(|_| Error::Corrupt)?;
    let _lock = profile_lock(root)?;
    let blob = claim_ticket(root, &token)?;
    let digest = Sha256::digest(*token);
    let mut associated = DIAL_SCOPE.to_vec();
    associated.extend_from_slice(&digest);
    let plaintext = open(&token, &associated, &blob)?;
    let ticket: DialTicket = serde_json::from_slice(&plaintext).map_err(|_| Error::Corrupt)?;

    let context = &ticket.context;
    if watch.source != Source::Blocks
        || context.source != ScanSource::Blocks
        || watch.generation != context.watch_generation
        || watch.sequence != context.sequence
        || context.issued_at > now.saturating_add(30)
        || context.expires_at <= now
        || context.expires_at <= context.issued_at
        || context.expires_at - context.issued_at > TTL
    {
        return Err(Error::Stale);
    }
    if context.profile_id != ticket.profile.id
        || context.network != ticket.profile.network
        || ticket.profile.network != Network::active()
    {
        return Err(mismatch());
    }
    validate_input(&ticket.profile, &ticket.secrets)?;
    let secrets = DialSecrets::new(
        ticket
            .secrets
            .wireguard_private_key
            .as_ref()
            .copied()
            .map(Zeroizing::new),
        ticket
            .secrets
            .preshared_key
            .as_ref()
            .copied()
            .map(Zeroizing::new),
    );
    Dial::from_verified_parts(ticket.context, ticket.profile, secrets).map_err(|_| mismatch())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Creation;
    use harbor_control::personal::{Ipv4Endpoint, Ipv4Path};
    use std::os::unix::fs::PermissionsExt;

    const PASSWORD: &str = "correct horse battery staple";
    const WORDS: &str = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";

    fn session(root: &Path) -> Session {
        let mut session = if crate::EXTERNAL_MAINNET_SIGNER_ONLY {
            let signer = wallet_keys::restore_mnemonic(WORDS, "").unwrap();
            let descriptor = signer.account().descriptor(0).unwrap();
            Session::create(
                root,
                Creation::Watch {
                    descriptor_or_tpub: &descriptor,
                },
                PASSWORD,
            )
            .unwrap()
        } else {
            Session::create(
                root,
                Creation::Software {
                    words: WORDS,
                    passphrase: "",
                },
                PASSWORD,
            )
            .unwrap()
        };
        session
            .edit(|book| {
                book.source = Source::Blocks;
                Ok(())
            })
            .unwrap();
        session
    }

    fn config(endpoint: Ipv4Endpoint) -> ProfileInput {
        ProfileInput::new(Network::active(), Endpoint::BitcoinIpv4(endpoint))
    }

    fn endpoint(address: &str) -> Ipv4Endpoint {
        Ipv4Endpoint {
            address: address.parse().unwrap(),
            port: Network::active().port(),
            path: Ipv4Path::PublicInternet,
        }
    }

    fn blocks_watch(session: &Session) -> Watch {
        session.watch().unwrap()
    }

    #[test]
    fn profile_round_trip_and_worker_token_are_private_one_use_and_expire() {
        let root = tempfile::tempdir().unwrap();
        let mut session = session(root.path());
        let profile = session
            .set_personal_profile(PASSWORD, config(endpoint("1.1.1.1")), 100)
            .unwrap();
        assert_eq!(session.personal_profile(), Some(profile.clone()));
        assert!(session.personal_profile().unwrap().validate().is_ok());

        let watch = blocks_watch(&session);
        let token = session.authorize_personal_dial(PASSWORD, 101).unwrap();
        let mut ticket_key = [0; 32];
        hex::decode_to_slice(&*token, &mut ticket_key).unwrap();
        let ticket = ticket_path(root.path(), &ticket_key).unwrap();
        assert_eq!(
            fs::metadata(ticket).unwrap().permissions().mode() & 0o777,
            0o600
        );
        let dial = take_dial(root.path(), TASK, &token, &watch, 102).unwrap();
        assert_eq!(dial.profile(), &profile);
        assert!(take_dial(root.path(), TASK, &token, &watch, 102).is_err());

        let token = session.authorize_personal_dial(PASSWORD, 200).unwrap();
        let stale_watch = blocks_watch(&session);
        assert!(matches!(
            take_dial(root.path(), TASK, &token, &stale_watch, 1100),
            Err(Error::Stale)
        ));
        assert!(take_dial(root.path(), TASK, &token, &stale_watch, 201).is_err());
    }

    #[test]
    fn wrong_network_password_task_and_stale_watch_are_rejected() {
        let root = tempfile::tempdir().unwrap();
        let mut session = session(root.path());
        let wrong = if Network::active() == Network::Mainnet {
            Network::Signet
        } else {
            Network::Mainnet
        };
        let err = session.set_personal_profile(
            PASSWORD,
            ProfileInput::new(wrong, Endpoint::BitcoinIpv4(endpoint("1.1.1.1"))),
            100,
        );
        assert!(matches!(err, Err(Error::Mismatch)));
        assert!(session.personal_profile().is_none());
        assert!(matches!(
            session.set_personal_profile("wrong password", config(endpoint("1.1.1.1")), 100),
            Err(Error::Unlock)
        ));

        session
            .set_personal_profile(PASSWORD, config(endpoint("1.1.1.1")), 100)
            .unwrap();
        let token = session.authorize_personal_dial(PASSWORD, 101).unwrap();
        let mut watch = blocks_watch(&session);
        watch.sequence = watch.sequence.saturating_add(1);
        assert!(matches!(
            take_dial(root.path(), TASK, &token, &watch, 102),
            Err(Error::Stale)
        ));

        let token = session.authorize_personal_dial(PASSWORD, 103).unwrap();
        let watch = blocks_watch(&session);
        assert!(matches!(
            take_dial(root.path(), "other-task", &token, &watch, 104),
            Err(Error::Mismatch)
        ));
        assert!(take_dial(root.path(), TASK, &token, &watch, 104).is_ok());

        let token = session.authorize_personal_dial(PASSWORD, 105).unwrap();
        let mut watch = blocks_watch(&session);
        watch.generation[0] ^= 1;
        assert!(matches!(
            take_dial(root.path(), TASK, &token, &watch, 106),
            Err(Error::Stale)
        ));
    }

    #[test]
    fn only_blocks_watch_can_receive_a_dial_and_rotation_or_clear_revokes_pending_tokens() {
        let root = tempfile::tempdir().unwrap();
        let mut session = session(root.path());
        let first = session
            .set_personal_profile(PASSWORD, config(endpoint("1.1.1.1")), 100)
            .unwrap();
        let old = session.authorize_personal_dial(PASSWORD, 101).unwrap();
        let mut filters_watch = session.watch().unwrap();
        filters_watch.source = Source::Filters;
        assert!(matches!(
            take_dial(root.path(), TASK, &old, &filters_watch, 102),
            Err(Error::Stale)
        ));

        let old = session.authorize_personal_dial(PASSWORD, 103).unwrap();
        let rotated = session
            .set_personal_profile(PASSWORD, config(endpoint("8.8.8.8")), 104)
            .unwrap();
        assert_ne!(first.id, rotated.id);
        assert_eq!(rotated, session.personal_profile().unwrap());
        let watch = blocks_watch(&session);
        assert!(take_dial(root.path(), TASK, &old, &watch, 105).is_err());

        let pending = session.authorize_personal_dial(PASSWORD, 106).unwrap();
        session.clear_personal_profile(PASSWORD).unwrap();
        assert!(session.personal_profile().is_none());
        assert!(take_dial(root.path(), TASK, &pending, &watch, 107).is_err());
        assert!(matches!(
            session.clear_personal_profile("wrong password"),
            Err(Error::Unlock)
        ));
    }

    #[test]
    fn wireguard_private_material_must_match_public_profile_and_is_only_released_in_dial() {
        let root = tempfile::tempdir().unwrap();
        let mut session = session(root.path());
        let private = Zeroizing::new([7u8; 32]);
        let public =
            x25519_dalek::PublicKey::from(&x25519_dalek::StaticSecret::from(*private)).to_bytes();
        let profile = harbor_control::personal::WireGuardProfile {
            outer: Ipv4Endpoint {
                address: "8.8.4.4".parse().unwrap(),
                port: 51820,
                path: Ipv4Path::PublicInternet,
            },
            local_ip: "10.20.0.1".parse().unwrap(),
            local_public_key: public,
            peer_public_key: x25519_dalek::PublicKey::from(&x25519_dalek::StaticSecret::from(
                [9u8; 32],
            ))
            .to_bytes(),
            bitcoin_ip: "10.20.0.2".parse().unwrap(),
            bitcoin_port: Network::active().port(),
        };
        let config = ProfileInput::new(Network::active(), Endpoint::WireGuard(profile))
            .with_wireguard_keys(private, Some(Zeroizing::new([3u8; 32])));
        session.set_personal_profile(PASSWORD, config, 100).unwrap();
        let token = session.authorize_personal_dial(PASSWORD, 101).unwrap();
        let dial = take_dial(root.path(), TASK, &token, &blocks_watch(&session), 102).unwrap();
        let (_, _, secrets) = dial.into_parts();
        assert_eq!(secrets.wireguard_private_key().unwrap(), &[7u8; 32]);
        assert_eq!(secrets.preshared_key().unwrap(), &[3u8; 32]);
    }
}
