//! Private multi-tenant storage and enrollment for hosted watchtower use.

use std::{
    collections::BTreeMap,
    fs,
    path::{Path, PathBuf},
};

use k256::ecdsa::SigningKey;
use serde::{Deserialize, Serialize};
use zeroize::{Zeroize, Zeroizing};

use crate::{
    CompanionError, EnrollmentClaimRequest, EnrollmentReceipt, Network, Result, Store, WriterLock,
    decode_nonce, enrollment_digest_with_owner, random_hex, random_signing_key, read_secure_file,
    restrict_directory, tenant_request_digest, validate_id, validate_pubkey, verify_signature,
    write_json_atomic, write_private_file,
};

pub const MAX_TENANTS: usize = 256;

#[derive(Debug, Clone)]
pub struct ObserverTenantSnapshot {
    pub tenant_id: String,
    pub event_pubkey_hex: String,
    pub last_height: u32,
    pub last_block_hash: Option<String>,
    pub next_sequence: u64,
    pub pending_reorg: Option<crate::PendingReorg>,
    pub watched: Vec<crate::WatchedOutpoint>,
    pub vaults: Vec<crate::VaultConfig>,
}

/// Public-safe tenant metadata. Invitation verifiers are never included.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TenantInfo {
    pub network: Network,
    pub tenant_id: String,
    pub label: String,
    pub active: bool,
    pub enrolled: bool,
    #[serde(default)]
    pub owner: bool,
    pub auth_pubkey_hex: Option<String>,
    pub event_pubkey_hex: Option<String>,
    pub server_pubkey_hex: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TenantStatus {
    pub tenant_id: String,
    pub label: String,
    pub network: Network,
    pub active: bool,
    pub enrolled: bool,
    #[serde(default)]
    pub owner: bool,
    pub server_pubkey_hex: String,
    pub auth_pubkey_hex: Option<String>,
    pub event_pubkey_hex: Option<String>,
    pub sequence: u64,
    pub height: u32,
    /// A non-empty value means confirmations and recovery height are being
    /// replayed after a chain reorganization and are not final yet.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pending_reorg: Option<crate::PendingReorg>,
    /// Recovery countdown anchors need operator review after any reorganization.
    #[serde(default)]
    pub recovery_watch_recheck_required: bool,
    pub vault_count: usize,
}

#[derive(Clone, Serialize, Deserialize)]
pub struct InvitationReceipt {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub broker: Option<harbor_control::Access>,
    /// Chain profile this invitation can enroll against.
    pub network: Network,
    pub tenant_id: String,
    #[serde(default)]
    pub owner: bool,
    /// Display once to the authorized local operator, then discard.
    pub claim_token_hex: String,
    /// Pin this key before using the client API.
    pub server_pubkey_hex: String,
}

impl std::fmt::Debug for InvitationReceipt {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("InvitationReceipt")
            .field("network", &self.network)
            .field("tenant_id", &self.tenant_id)
            .field("owner", &self.owner)
            .field("claim_token_hex", &"<redacted>")
            .field("server_pubkey_hex", &self.server_pubkey_hex)
            .finish()
    }
}

impl Drop for InvitationReceipt {
    fn drop(&mut self) {
        self.claim_token_hex.zeroize();
    }
}

/// A one-time friend invitation returned only to an authenticated owner.
/// Its claim token is a bearer secret and is redacted from debug output.
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PeerInvitation {
    pub network: Network,
    pub service: harbor_control::Tower,
    pub onion: String,
    pub tenant_id: String,
    pub label: String,
    pub owner: bool,
    pub claim_token_hex: String,
    pub server_pubkey_hex: String,
    pub event_pubkey_hex: String,
    pub broker: harbor_control::Access,
}

impl std::fmt::Debug for PeerInvitation {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PeerInvitation")
            .field("network", &self.network)
            .field("service", &self.service)
            .field("onion", &self.onion)
            .field("tenant_id", &self.tenant_id)
            .field("label", &self.label)
            .field("owner", &self.owner)
            .field("claim_token_hex", &"<redacted>")
            .field("server_pubkey_hex", &self.server_pubkey_hex)
            .field("event_pubkey_hex", &self.event_pubkey_hex)
            .field("broker", &self.broker)
            .finish()
    }
}

impl Drop for PeerInvitation {
    fn drop(&mut self) {
        self.claim_token_hex.zeroize();
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PeerInfo {
    pub tenant_id: String,
    pub label: String,
    pub active: bool,
    pub enrolled: bool,
    pub invited: bool,
    pub owner: bool,
    pub auth_pubkey_hex: Option<String>,
    pub event_pubkey_hex: Option<String>,
    pub policy: harbor_control::Policy,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LegacyMigrationReceipt {
    pub network: Network,
    pub tenant_id: String,
    /// One-time invitation. It is never persisted in plaintext.
    pub claim_token_hex: String,
    pub server_pubkey_hex: String,
    pub event_pubkey_hex: String,
    pub archived_state_dir: PathBuf,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct TenantRecord {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    member: Option<harbor_control::Member>,
    tenant_id: String,
    #[serde(default)]
    owner: bool,
    /// Owner tenant that may manage this peer; owners point to themselves.
    #[serde(default)]
    owner_scope: Option<String>,
    /// True only when this service generated and installed the tenant's
    /// observer key itself. Imported operator keys are never removed by revoke.
    #[serde(default)]
    observer_key_owned: bool,
    label: String,
    active: bool,
    enrolled: bool,
    auth_pubkey_hex: Option<String>,
    event_pubkey_hex: Option<String>,
    server_pubkey_hex: String,
    claim_token_hash_hex: Option<String>,
}

#[derive(Clone, Copy)]
struct InvitationPrivileges<'a> {
    owner: bool,
    owner_scope: Option<&'a str>,
    observer_key_owned: bool,
}

impl TenantRecord {
    fn public_info(&self) -> TenantInfo {
        TenantInfo {
            network: Network::active(),
            tenant_id: self.tenant_id.clone(),
            label: self.label.clone(),
            active: self.active,
            enrolled: self.enrolled,
            owner: self.owner,
            auth_pubkey_hex: self.auth_pubkey_hex.clone(),
            event_pubkey_hex: self.event_pubkey_hex.clone(),
            server_pubkey_hex: self.server_pubkey_hex.clone(),
        }
    }
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct AdminState {
    schema_version: u32,
    /// Legacy hosted directories were Testnet4-only and had no profile field.
    #[serde(default)]
    network: Network,
    tenants: BTreeMap<String, TenantRecord>,
}

#[derive(Debug)]
struct TenantRuntime {
    member: Option<harbor_control::Member>,
    owner: bool,
    owner_scope: Option<String>,
    observer_key_owned: bool,
    info: TenantInfo,
    claim_token_hash_hex: Option<String>,
    server_key: SigningKey,
    store: Option<Store>,
}

#[derive(Debug)]
pub struct HostedStore {
    #[cfg(feature = "broker")]
    broker: Option<transport::broker::Hub>,
    root: PathBuf,
    admin_token: String,
    tenants: BTreeMap<String, TenantRuntime>,
    _writer_lock: Option<WriterLock>,
    writable: bool,
}

impl HostedStore {
    /// Creates a fresh private hosted data directory and local admin credential.
    pub fn initialize(root: impl AsRef<Path>) -> Result<Self> {
        let root = root.as_ref();
        match fs::symlink_metadata(root) {
            Ok(metadata) => {
                if !metadata.file_type().is_dir() || fs::read_dir(root)?.next().is_some() {
                    return Err(CompanionError::Invalid(
                        "hosted data directory must be new, empty, and not a symlink".into(),
                    ));
                }
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                fs::create_dir_all(root)?;
            }
            Err(error) => return Err(error.into()),
        }
        restrict_directory(root)?;
        let tenants_path = root.join("tenants");
        fs::create_dir(&tenants_path)?;
        restrict_directory(&tenants_path)?;
        let observer_key_path = root.join("observer-keys");
        fs::create_dir(&observer_key_path)?;
        restrict_directory(&observer_key_path)?;
        let writer_lock = WriterLock::acquire(root)?;
        let admin_token = random_hex(32)?;
        write_private_file(&root.join("admin.token"), admin_token.as_bytes())?;
        let admin_state = AdminState {
            schema_version: 1,
            network: Network::active(),
            tenants: BTreeMap::new(),
        };
        write_json_atomic(&root.join("admin.json"), &admin_state)?;
        Ok(Self {
            root: root.to_path_buf(),
            admin_token,
            tenants: BTreeMap::new(),
            #[cfg(feature = "broker")]
            broker: None,
            _writer_lock: Some(writer_lock),
            writable: true,
        })
    }

    pub fn open(root: impl AsRef<Path>) -> Result<Self> {
        Self::load(root.as_ref(), true)
    }

    pub fn open_readonly(root: impl AsRef<Path>) -> Result<Self> {
        Self::load(root.as_ref(), false)
    }

    /// Safely wraps an old single-tenant Testnet4 Store in the hosted format.
    /// The original files remain untouched as a rollback copy; the new tenant
    /// receives byte-for-byte copies and stays inactive until its one-time
    /// invitation is claimed with a new phone authentication key.
    pub fn migrate_legacy_testnet4(root: impl AsRef<Path>) -> Result<LegacyMigrationReceipt> {
        if Network::active() != Network::Testnet4 {
            return Err(CompanionError::Invalid(
                "legacy single-tenant migration is permitted only in the Testnet4 build".into(),
            ));
        }
        let root = root.as_ref();
        crate::check_private_directory(root)?;
        for name in ["admin.json", "admin.token"] {
            if root.join(name).exists() {
                return Err(CompanionError::Invalid(
                    "hosted data already exists; migration will not overwrite it".into(),
                ));
            }
        }
        let _root_lock = WriterLock::acquire(root)?;
        let legacy_store = Store::open_readonly(root)?;
        if legacy_store.state().network != Network::Testnet4 {
            return Err(CompanionError::Invalid(
                "legacy store is not Testnet4; migration stopped without changing it".into(),
            ));
        }
        let server_pubkey_hex = legacy_store.server_pubkey_hex();
        let event_pubkey_hex = legacy_store.state().event_signer_pubkey_hex.clone();
        drop(legacy_store);

        for name in ["state.json", "server.key", "api.token"] {
            let path = root.join(name);
            if !path.exists() {
                return Err(CompanionError::Invalid(format!(
                    "legacy store is missing {name}"
                )));
            }
            let limit = if name == "state.json" {
                crate::MAX_STATE_FILE_BYTES
            } else {
                128
            };
            read_secure_file(&path, limit)?;
        }
        for entry in fs::read_dir(root)? {
            let entry = entry?;
            let name = entry.file_name();
            let name = name.to_string_lossy();
            if !matches!(
                name.as_ref(),
                "state.json"
                    | "server.key"
                    | "api.token"
                    | "writer.lock"
                    | "tenants"
                    | "observer-keys"
            ) {
                return Err(CompanionError::Invalid(format!(
                    "legacy data directory contains unexpected entry {name}; migration stopped"
                )));
            }
        }

        let tenants_path = root.join("tenants");
        match fs::symlink_metadata(&tenants_path) {
            Ok(metadata) if metadata.file_type().is_dir() => {
                crate::check_private_directory(&tenants_path)?
            }
            Ok(_) => {
                return Err(CompanionError::Invalid(
                    "tenants path must be a real directory".into(),
                ));
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                fs::create_dir(&tenants_path)?;
                crate::restrict_directory(&tenants_path)?;
            }
            Err(error) => return Err(error.into()),
        }
        let observer_path = root.join("observer-keys");
        match fs::symlink_metadata(&observer_path) {
            Ok(metadata) if metadata.file_type().is_dir() => {
                crate::check_private_directory(&observer_path)?
            }
            Ok(_) => {
                return Err(CompanionError::Invalid(
                    "observer-keys path must be a real directory".into(),
                ));
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                fs::create_dir(&observer_path)?;
                crate::restrict_directory(&observer_path)?;
            }
            Err(error) => return Err(error.into()),
        }

        let tenant_id = "legacy";
        let tenant_root = tenant_path(root, tenant_id);
        if fs::symlink_metadata(&tenant_root).is_ok() {
            return Err(CompanionError::Invalid(
                "tenants/legacy already exists; migration will not overwrite it".into(),
            ));
        }
        fs::create_dir(&tenant_root)?;
        crate::restrict_directory(&tenant_root)?;
        let copy_result = (|| -> Result<()> {
            for name in ["state.json", "server.key", "api.token"] {
                let limit = if name == "state.json" {
                    crate::MAX_STATE_FILE_BYTES
                } else {
                    128
                };
                let bytes = read_secure_file(&root.join(name), limit)?;
                write_private_file(&tenant_root.join(name), &bytes)?;
            }
            let migrated = Store::open_readonly(&tenant_root)?;
            if migrated.state().network != Network::Testnet4
                || migrated.server_pubkey_hex() != server_pubkey_hex
                || migrated.state().event_signer_pubkey_hex != event_pubkey_hex
            {
                return Err(CompanionError::Invalid(
                    "copied legacy state failed profile/key verification".into(),
                ));
            }
            Ok(())
        })();
        if let Err(error) = copy_result {
            let _ = fs::remove_dir_all(&tenant_root);
            return Err(error);
        }

        let claim_token_hex = random_hex(32)?;
        let record = TenantRecord {
            member: None,
            tenant_id: tenant_id.into(),
            owner: false,
            owner_scope: None,
            observer_key_owned: false,
            label: "Migrated Testnet4 wallet".into(),
            active: false,
            enrolled: false,
            auth_pubkey_hex: None,
            event_pubkey_hex: Some(event_pubkey_hex.clone()),
            server_pubkey_hex: server_pubkey_hex.clone(),
            claim_token_hash_hex: Some(invitation_hash(&claim_token_hex)?),
        };
        let admin_state = AdminState {
            schema_version: 1,
            network: Network::Testnet4,
            tenants: BTreeMap::from([(tenant_id.to_owned(), record)]),
        };
        let admin_token = random_hex(32)?;
        if let Err(error) = write_private_file(&root.join("admin.token"), admin_token.as_bytes()) {
            let _ = fs::remove_dir_all(&tenant_root);
            return Err(error);
        }
        if let Err(error) = write_json_atomic(&root.join("admin.json"), &admin_state) {
            let _ = fs::remove_file(root.join("admin.token"));
            let _ = fs::remove_dir_all(&tenant_root);
            return Err(error);
        }

        Ok(LegacyMigrationReceipt {
            network: Network::Testnet4,
            tenant_id: tenant_id.into(),
            claim_token_hex,
            server_pubkey_hex,
            event_pubkey_hex,
            archived_state_dir: root.to_path_buf(),
        })
    }

    fn load(root: &Path, writer: bool) -> Result<Self> {
        let metadata = fs::symlink_metadata(root)?;
        if !metadata.file_type().is_dir() {
            return Err(CompanionError::Invalid(
                "hosted data directory must be a real directory".into(),
            ));
        }
        crate::check_private_directory(root)?;
        let tenants_path = root.join("tenants");
        crate::check_private_directory(&tenants_path)?;
        let writer_lock = if writer {
            Some(WriterLock::acquire(root)?)
        } else {
            None
        };
        let admin_state: AdminState = serde_json::from_slice(&read_secure_file(
            &root.join("admin.json"),
            crate::MAX_STATE_FILE_BYTES,
        )?)?;
        if admin_state.schema_version != 1 || admin_state.tenants.len() > MAX_TENANTS {
            return Err(CompanionError::Invalid(
                "unsupported admin state or tenant count limit reached".into(),
            ));
        }
        if admin_state.network != Network::active() {
            return Err(CompanionError::Invalid(format!(
                "hosted data belongs to {}, companion build is {}",
                admin_state.network.name(),
                Network::active().name()
            )));
        }
        let admin_token = String::from_utf8(read_secure_file(&root.join("admin.token"), 128)?)
            .map_err(|_| CompanionError::Invalid("invalid admin token file".into()))?
            .trim()
            .to_owned();
        validate_admin_token(&admin_token)?;

        let mut tenants = BTreeMap::new();
        for (id, record) in &admin_state.tenants {
            validate_id(id)?;
            if id != &record.tenant_id
                || record.label.is_empty()
                || record.label.len() > 96
                || record.label.chars().any(char::is_control)
            {
                return Err(CompanionError::Invalid("invalid tenant metadata".into()));
            }
            if record.owner != (record.owner_scope.as_deref() == Some(id.as_str()))
                || record.owner_scope.as_deref().is_some_and(|owner_id| {
                    validate_id(owner_id).is_err()
                        || admin_state
                            .tenants
                            .get(owner_id)
                            .is_none_or(|owner| !owner.owner || owner.tenant_id != owner_id)
                })
            {
                return Err(CompanionError::Invalid("invalid owner assignment".into()));
            }
            validate_pubkey(&record.server_pubkey_hex)?;
            for key in [&record.auth_pubkey_hex, &record.event_pubkey_hex]
                .into_iter()
                .flatten()
            {
                validate_pubkey(key)?;
            }
            if (record.active && !record.enrolled)
                || (record.enrolled
                    && (record.auth_pubkey_hex.is_none()
                        || record.event_pubkey_hex.is_none()
                        || record.claim_token_hash_hex.is_some()))
                || (!record.enrolled
                    && record.claim_token_hash_hex.is_none()
                    && record.auth_pubkey_hex.is_some())
            {
                return Err(CompanionError::Invalid("inconsistent tenant state".into()));
            }
            if let Some(m) = &record.member {
                m.validate()?;
                if m.tenant != record.tenant_id
                    || m.server != record.server_pubkey_hex
                    || Some(&m.observer) != record.event_pubkey_hex.as_ref()
                {
                    return Err(CompanionError::Invalid(
                        "app assignment does not match tenant".into(),
                    ));
                }
                if let Some(owner_id) = record.owner_scope.as_deref()
                    && owner_id != id
                {
                    let owner = &admin_state.tenants[owner_id];
                    let owner_member = owner.member.as_ref().ok_or_else(|| {
                        CompanionError::Invalid("owner app assignment missing".into())
                    })?;
                    if m.role != owner_member.role || m.onion != owner_member.onion {
                        return Err(CompanionError::Invalid(
                            "peer app assignment differs from its owner".into(),
                        ));
                    }
                }
            } else if record.owner || record.owner_scope.is_some() {
                return Err(CompanionError::Invalid(
                    "owner scope requires an app assignment".into(),
                ));
            }
            if let Some(hash) = &record.claim_token_hash_hex {
                validate_hash(hash)?;
            }
            let tenant_root = tenant_path(root, id);
            crate::check_private_directory(&tenant_root)?;
            let server_secret = hex::decode(
                String::from_utf8(read_secure_file(&tenant_root.join("server.key"), 128)?)
                    .map_err(|_| CompanionError::Invalid("invalid tenant server key".into()))?
                    .trim(),
            )
            .map_err(|_| CompanionError::Invalid("invalid tenant server key".into()))?;
            let server_key = SigningKey::from_slice(&server_secret)
                .map_err(|_| CompanionError::Invalid("invalid tenant server key".into()))?;
            let server_pubkey_hex =
                hex::encode(server_key.verifying_key().to_sec1_point(true).as_bytes());
            if server_pubkey_hex != record.server_pubkey_hex.to_ascii_lowercase() {
                return Err(CompanionError::Invalid(
                    "tenant server key does not match invitation metadata".into(),
                ));
            }
            let store = if record.active {
                let store = if writer {
                    Store::open(&tenant_root)?
                } else {
                    Store::open_readonly(&tenant_root)?
                };
                if store.server_pubkey_hex() != server_pubkey_hex
                    || Some(&store.state().event_signer_pubkey_hex)
                        != record.event_pubkey_hex.as_ref()
                {
                    return Err(CompanionError::Invalid(
                        "tenant state does not match enrollment metadata".into(),
                    ));
                }
                Some(store)
            } else {
                None
            };
            tenants.insert(
                id.clone(),
                TenantRuntime {
                    info: record.public_info(),
                    member: record.member.clone(),
                    owner: record.owner,
                    owner_scope: record.owner_scope.clone(),
                    observer_key_owned: record.observer_key_owned,
                    claim_token_hash_hex: record.claim_token_hash_hex.clone(),
                    server_key,
                    store,
                },
            );
        }
        Ok(Self {
            root: root.to_path_buf(),
            admin_token,
            tenants,
            #[cfg(feature = "broker")]
            broker: None,
            _writer_lock: writer_lock,
            writable: writer,
        })
    }

    /// Start the application-only network in this process. No daemon login
    /// or operating-system VPN is involved. The private master is independent
    /// of the administration, tenant-signing and observer keys.
    #[cfg(feature = "broker")]
    pub fn enable_app_hub(
        &mut self,
        role: harbor_control::Tower,
        lan: Option<std::net::Ipv4Addr>,
    ) -> Result<()> {
        use zeroize::Zeroizing;
        self.require_writable()?;
        let path = self.root.join("broker.key");
        if self.broker.is_some() {
            return Err(CompanionError::Invalid("app hub is already running".into()));
        }
        if !path.try_exists()? {
            if self.tenants.values().any(|t| t.member.is_some()) {
                return Err(CompanionError::Invalid(
                    "missing app hub key; restore the protected server backup".into(),
                ));
            }
            let mut seed = Zeroizing::new([0u8; 32]);
            getrandom::fill(&mut seed[..]).map_err(|_| CompanionError::Crypto)?;
            write_private_file(&path, &seed[..])?;
        }
        let secret = Zeroizing::new(read_secure_file(&path, 32)?);
        let key: &[u8; 32] = secret
            .as_slice()
            .try_into()
            .map_err(|_| CompanionError::Crypto)?;
        let members = self
            .tenants
            .values()
            .filter(|t| t.info.active || t.claim_token_hash_hex.is_some())
            .filter_map(|t| t.member.clone())
            .collect();
        let mut hub = transport::broker::Hub::start_with_archive(
            role,
            key,
            lan,
            members,
            &self.root.join("public-chain"),
        )?;
        for tenant in self
            .tenants
            .values()
            .filter(|tenant| tenant.info.active && tenant.info.enrolled)
        {
            let auth_key = tenant
                .info
                .auth_pubkey_hex
                .as_deref()
                .ok_or_else(|| CompanionError::Invalid("active owner key missing".into()))?;
            hub.enrolled(&tenant.info.tenant_id, auth_key)?;
        }
        write_json_atomic(&self.root.join("broker.pins"), hub.pins())?;
        self.broker = Some(hub);
        Ok(())
    }

    pub fn admin_token(&self) -> &str {
        &self.admin_token
    }

    pub fn tenant_path(&self, id: &str) -> PathBuf {
        tenant_path(&self.root, id)
    }

    pub fn root(&self) -> &Path {
        &self.root
    }

    pub fn observer_snapshots(&self) -> Result<Vec<ObserverTenantSnapshot>> {
        self.tenants
            .values()
            .filter(|runtime| runtime.info.active && runtime.info.enrolled)
            .map(|runtime| {
                let store = runtime.store.as_ref().ok_or_else(|| {
                    CompanionError::Invalid("active tenant has no observer state".into())
                })?;
                Ok(ObserverTenantSnapshot {
                    tenant_id: runtime.info.tenant_id.clone(),
                    event_pubkey_hex: runtime.info.event_pubkey_hex.clone().ok_or_else(|| {
                        CompanionError::Invalid("tenant event key is missing".into())
                    })?,
                    last_height: store.state().current_height,
                    last_block_hash: store.state().last_block_hash.clone(),
                    next_sequence: store.state().sequence.checked_add(1).ok_or_else(|| {
                        CompanionError::Invalid("observer sequence exhausted".into())
                    })?,
                    pending_reorg: store.state().pending_reorg.clone(),
                    watched: store.watched_outpoints(),
                    vaults: store.state().vaults.values().cloned().collect(),
                })
            })
            .collect()
    }

    /// Installs an independent observer signer key after checking that it
    /// matches the tenant's invitation-pinned event public key. The source
    /// file must already be owner-only; key material is never accepted in an
    /// HTTP or command-line argument.
    pub fn import_observer_key(
        root: impl AsRef<Path>,
        tenant_id: &str,
        source_file: impl AsRef<Path>,
    ) -> Result<PathBuf> {
        validate_id(tenant_id)?;
        let hosted = Self::open_readonly(root.as_ref())?;
        let runtime = hosted
            .tenants
            .get(tenant_id)
            .ok_or_else(|| CompanionError::Invalid("unknown tenant".into()))?;
        let expected = runtime.info.event_pubkey_hex.as_deref().ok_or_else(|| {
            CompanionError::Invalid("tenant has no pinned observer event key".into())
        })?;
        if let Some(parent) = source_file.as_ref().parent() {
            crate::check_private_directory(parent)?;
        }
        let source = read_secure_file(source_file.as_ref(), 128)?;
        let source = String::from_utf8(source)
            .map_err(|_| CompanionError::Invalid("observer key file must contain hex".into()))?;
        let secret = hex::decode(source.trim())
            .map_err(|_| CompanionError::Invalid("observer key file must contain hex".into()))?;
        let key = SigningKey::from_slice(&secret)
            .map_err(|_| CompanionError::Invalid("invalid observer signing key".into()))?;
        let actual = hex::encode(key.verifying_key().to_sec1_point(true).as_bytes());
        if actual != crate::canonical_pubkey_hex(expected)? {
            return Err(CompanionError::Invalid(
                "observer signing key does not match the invitation-pinned event key".into(),
            ));
        }
        let key_dir = hosted.root.join("observer-keys");
        match fs::symlink_metadata(&key_dir) {
            Ok(metadata) if metadata.file_type().is_dir() => {}
            Ok(_) => {
                return Err(CompanionError::Invalid(
                    "observer key directory must be a real directory".into(),
                ));
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                fs::create_dir(&key_dir)?;
                restrict_directory(&key_dir)?;
            }
            Err(error) => return Err(error.into()),
        }
        crate::check_private_directory(&key_dir)?;
        let _lock = WriterLock::acquire(&key_dir)?;
        let destination = key_dir.join(format!("{tenant_id}.key"));
        if fs::symlink_metadata(&destination).is_ok() {
            return Err(CompanionError::Invalid(
                "observer key already exists for this tenant".into(),
            ));
        }
        write_private_file(&destination, hex::encode(secret).as_bytes())?;
        Ok(destination)
    }

    pub fn create_invitation(&mut self, tenant_id: &str, label: &str) -> Result<InvitationReceipt> {
        self.create_invitation_with_event_key(tenant_id, label, None)
    }

    pub fn create_invitation_with_event_key(
        &mut self,
        tenant_id: &str,
        label: &str,
        event_pubkey_hex: Option<&str>,
    ) -> Result<InvitationReceipt> {
        self.create_invitation_for_app(tenant_id, label, event_pubkey_hex, None)
    }

    pub(crate) fn create_invitation_for_app(
        &mut self,
        tenant_id: &str,
        label: &str,
        event_pubkey_hex: Option<&str>,
        route: Option<(harbor_control::Tower, &str, harbor_control::Grants)>,
    ) -> Result<InvitationReceipt> {
        self.create_invitation_scoped(
            tenant_id,
            label,
            event_pubkey_hex,
            route,
            InvitationPrivileges {
                owner: false,
                owner_scope: None,
                observer_key_owned: false,
            },
        )
    }

    pub(crate) fn create_admin_invitation(
        &mut self,
        tenant_id: &str,
        label: &str,
        event_pubkey_hex: Option<&str>,
        route: Option<(harbor_control::Tower, &str, harbor_control::Grants)>,
        owner: bool,
    ) -> Result<InvitationReceipt> {
        if owner && route.is_none() {
            return Err(CompanionError::Invalid(
                "owner invitations require an app hub assignment".into(),
            ));
        }
        let owner_scope = owner.then_some(tenant_id);
        self.create_invitation_scoped(
            tenant_id,
            label,
            event_pubkey_hex,
            route,
            InvitationPrivileges {
                owner,
                owner_scope,
                observer_key_owned: false,
            },
        )
    }

    fn create_invitation_scoped(
        &mut self,
        tenant_id: &str,
        label: &str,
        event_pubkey_hex: Option<&str>,
        route: Option<(harbor_control::Tower, &str, harbor_control::Grants)>,
        privileges: InvitationPrivileges<'_>,
    ) -> Result<InvitationReceipt> {
        let InvitationPrivileges {
            owner,
            owner_scope,
            observer_key_owned,
        } = privileges;
        self.require_writable()?;
        validate_id(tenant_id)?;
        if label.is_empty() || label.len() > 96 || label.chars().any(char::is_control) {
            return Err(CompanionError::Invalid("invalid tenant label".into()));
        }
        if self.tenants.len() >= MAX_TENANTS {
            return Err(CompanionError::Invalid("tenant limit reached".into()));
        }
        if self.tenants.contains_key(tenant_id) {
            return Err(CompanionError::Invalid("tenant id already exists".into()));
        }
        if let Some(event_pubkey) = event_pubkey_hex {
            validate_pubkey(event_pubkey)?;
        }
        let server_key = random_signing_key()?;
        let server_pubkey_hex =
            hex::encode(server_key.verifying_key().to_sec1_point(true).as_bytes());
        let broker: Option<harbor_control::Access> = if let Some((role, onion, grants)) = route {
            #[cfg(feature = "broker")]
            {
                let hub = self
                    .broker
                    .as_ref()
                    .ok_or_else(|| CompanionError::Invalid("app hub is disabled".into()))?;
                let observer = event_pubkey_hex
                    .ok_or_else(|| CompanionError::Invalid("missing observer".into()))?;
                let slot = (2..=254)
                    .find(|slot| {
                        !self
                            .tenants
                            .values()
                            .filter(|t| t.info.active || t.claim_token_hash_hex.is_some())
                            .any(|t| t.member.as_ref().is_some_and(|m| m.slot == *slot))
                    })
                    .ok_or_else(|| CompanionError::Invalid("app hub has no free slots".into()))?;
                Some(hub.issue(harbor_control::Member {
                    role,
                    onion: onion.to_string(),
                    slot,
                    policy: harbor_control::Policy {
                        revision: 1,
                        grants,
                    },
                    tenant: tenant_id.to_string(),
                    server: server_pubkey_hex.clone(),
                    observer: observer.to_ascii_lowercase(),
                })?)
            }
            #[cfg(not(feature = "broker"))]
            {
                let _ = (role, onion, grants);
                return Err(CompanionError::Invalid(
                    "build companion with broker support".into(),
                ));
            }
        } else {
            None
        };
        let tenant_root = tenant_path(&self.root, tenant_id);
        fs::create_dir(&tenant_root)?;
        restrict_directory(&tenant_root)?;
        write_private_file(
            &tenant_root.join("server.key"),
            hex::encode(server_key.to_bytes()).as_bytes(),
        )?;
        let claim_token_hex = random_hex(32)?;
        let claim_token_hash_hex = invitation_hash(&claim_token_hex)?;
        let runtime = TenantRuntime {
            member: broker.as_ref().map(|access| access.member.clone()),
            owner,
            owner_scope: owner_scope.map(str::to_owned),
            observer_key_owned,
            info: TenantInfo {
                network: Network::active(),
                tenant_id: tenant_id.to_owned(),
                label: label.to_owned(),
                active: false,
                enrolled: false,
                owner,
                auth_pubkey_hex: None,
                event_pubkey_hex: event_pubkey_hex.map(str::to_ascii_lowercase),
                server_pubkey_hex: server_pubkey_hex.clone(),
            },
            claim_token_hash_hex: Some(claim_token_hash_hex),
            server_key,
            store: None,
        };
        self.tenants.insert(tenant_id.to_owned(), runtime);
        if let Err(error) = self.persist_admin() {
            self.tenants.remove(tenant_id);
            let _ = fs::remove_dir_all(&tenant_root);
            return Err(error);
        }
        #[cfg(feature = "broker")]
        if let (Some(hub), Some(access)) = (&mut self.broker, &broker) {
            hub.admit(access.clone())?;
        }
        Ok(InvitationReceipt {
            broker,
            network: Network::active(),
            tenant_id: tenant_id.to_owned(),
            owner,
            claim_token_hex,
            server_pubkey_hex,
        })
    }

    pub fn claim_tenant(&mut self, request: EnrollmentClaimRequest) -> Result<EnrollmentReceipt> {
        self.require_writable()?;
        if request.network != Network::active() {
            return Err(CompanionError::Invalid(format!(
                "enrollment belongs to {}, active profile is {}",
                request.network.name(),
                Network::active().name()
            )));
        }
        let id = request.tenant_id.as_str();
        validate_id(id)?;
        let (expected_hash, active, enrolled, existing_auth, existing_event, owner) = {
            let runtime = self
                .tenants
                .get(id)
                .ok_or_else(|| CompanionError::Invalid("unknown invitation".into()))?;
            (
                runtime.claim_token_hash_hex.clone(),
                runtime.info.active,
                runtime.info.enrolled,
                runtime.info.auth_pubkey_hex.clone(),
                runtime.info.event_pubkey_hex.clone(),
                runtime.owner,
            )
        };
        if active || enrolled {
            return Err(CompanionError::Invalid(
                "invitation has already been claimed or revoked".into(),
            ));
        }
        let expected_hash = expected_hash.as_deref().ok_or_else(|| {
            CompanionError::Invalid("invitation has already been consumed".into())
        })?;
        let actual_hash = invitation_hash(&request.claim_token_hex)?;
        if !constant_time_equal(expected_hash.as_bytes(), actual_hash.as_bytes()) {
            return Err(CompanionError::Unauthorized);
        }
        if request.owner != owner {
            return Err(CompanionError::Unauthorized);
        }
        validate_pubkey(&request.auth_pubkey_hex)?;
        validate_pubkey(&request.event_pubkey_hex)?;
        let auth_key = request.auth_pubkey_hex.to_ascii_lowercase();
        let event_key = request.event_pubkey_hex.to_ascii_lowercase();
        if existing_auth.as_ref().is_some_and(|key| key != &auth_key)
            || existing_event.as_ref().is_some_and(|key| key != &event_key)
        {
            return Err(CompanionError::Unauthorized);
        }
        let digest = enrollment_digest_with_owner(
            id,
            &request.claim_token_hex,
            &auth_key,
            &event_key,
            &request.nonce_hex,
            request.owner,
        )?;
        verify_signature(&auth_key, &request.signature_hex, &digest)?;

        // Pin the claimant keys before creating tenant state. A crash can be
        // retried only with this same key pair and the same still-live token.
        {
            let runtime = self.tenants.get_mut(id).expect("checked above");
            runtime.info.auth_pubkey_hex = Some(auth_key.clone());
            runtime.info.event_pubkey_hex = Some(event_key.clone());
        }
        self.persist_admin()?;

        let tenant_root = tenant_path(&self.root, id);
        let store = if tenant_root.join("state.json").exists() {
            Store::open(&tenant_root)?
        } else {
            Store::initialize_with_existing_server_key(&tenant_root, &event_key)?
        };
        let server_pubkey_hex = self
            .tenants
            .get(id)
            .expect("checked above")
            .info
            .server_pubkey_hex
            .clone();
        if store.server_pubkey_hex() != server_pubkey_hex
            || store.state().event_signer_pubkey_hex != event_key
        {
            return Err(CompanionError::Invalid(
                "tenant enrollment state failed key verification".into(),
            ));
        }
        {
            let runtime = self.tenants.get_mut(id).expect("checked above");
            runtime.info.active = true;
            runtime.info.enrolled = true;
            runtime.claim_token_hash_hex = None;
        }
        if let Err(error) = self.persist_admin() {
            let runtime = self.tenants.get_mut(id).expect("checked above");
            runtime.info.active = false;
            runtime.info.enrolled = false;
            runtime.claim_token_hash_hex = Some(invitation_hash(&request.claim_token_hex)?);
            return Err(error);
        }
        self.tenants.get_mut(id).expect("checked above").store = Some(store);
        #[cfg(feature = "broker")]
        if let Some(hub) = &mut self.broker
            && let Err(error) = hub.enrolled(id, &auth_key)
        {
            let runtime = self.tenants.get_mut(id).expect("checked above");
            runtime.info.active = false;
            runtime.info.enrolled = false;
            runtime.claim_token_hash_hex = Some(expected_hash.to_owned());
            runtime.store = None;
            self.persist_admin()?;
            return Err(error.into());
        }
        Ok(EnrollmentReceipt {
            tenant_id: id.to_owned(),
            network: Network::active(),
            owner: self.tenants.get(id).is_some_and(|runtime| runtime.owner),
            server_pubkey_hex,
            auth_pubkey_hex: auth_key,
            event_pubkey_hex: event_key,
            nonce_hex: hex::encode(decode_nonce(&request.nonce_hex)?),
        })
    }

    pub fn peer_policy(&self, tenant: &str) -> Result<&harbor_control::Policy> {
        self.tenants
            .get(tenant)
            .filter(|r| r.info.active || r.claim_token_hash_hex.is_some())
            .and_then(|r| r.member.as_ref())
            .map(|m| &m.policy)
            .ok_or(CompanionError::Unauthorized)
    }

    fn require_owner(&self, owner_tenant: &str) -> Result<&TenantRuntime> {
        let owner = self
            .tenants
            .get(owner_tenant)
            .filter(|runtime| {
                runtime.info.active
                    && runtime.info.enrolled
                    && runtime.owner
                    && runtime.owner_scope.as_deref() == Some(owner_tenant)
            })
            .ok_or(CompanionError::Unauthorized)?;
        if owner.member.is_none() {
            return Err(CompanionError::Unauthorized);
        }
        Ok(owner)
    }

    /// Returns metadata for only this owner device's non-owner friends.
    pub fn owner_peers(&self, owner_tenant: &str) -> Result<Vec<PeerInfo>> {
        self.require_owner(owner_tenant)?;
        self.tenants
            .values()
            .filter(|runtime| {
                !runtime.owner && runtime.owner_scope.as_deref() == Some(owner_tenant)
            })
            .map(|runtime| {
                let member = runtime
                    .member
                    .as_ref()
                    .ok_or(CompanionError::Unauthorized)?;
                Ok(PeerInfo {
                    tenant_id: runtime.info.tenant_id.clone(),
                    label: runtime.info.label.clone(),
                    active: runtime.info.active,
                    enrolled: runtime.info.enrolled,
                    invited: runtime.claim_token_hash_hex.is_some(),
                    owner: runtime.owner,
                    auth_pubkey_hex: runtime.info.auth_pubkey_hex.clone(),
                    event_pubkey_hex: runtime.info.event_pubkey_hex.clone(),
                    policy: member.policy.clone(),
                })
            })
            .collect()
    }

    /// Creates a same-operator invitation with an independent local observer
    /// key. The owner scope and owner bit are server metadata; the request
    /// cannot promote a peer or name another owner.
    pub fn invite_owner_peer(
        &mut self,
        owner_tenant: &str,
        tenant_id: &str,
        label: &str,
        grants: harbor_control::Grants,
    ) -> Result<PeerInvitation> {
        let owner_member = self
            .require_owner(owner_tenant)?
            .member
            .as_ref()
            .expect("checked owner member")
            .clone();
        #[cfg(feature = "broker")]
        {
            if self.broker.is_none() {
                return Err(CompanionError::Invalid("app hub is disabled".into()));
            }
            validate_id(tenant_id)?;
            let observer_key = random_signing_key()?;
            let event_pubkey_hex =
                hex::encode(observer_key.verifying_key().to_sec1_point(true).as_bytes());
            let key_path = self
                .root
                .join("observer-keys")
                .join(format!("{tenant_id}.key"));
            if fs::symlink_metadata(&key_path).is_ok() {
                return Err(CompanionError::Invalid(
                    "observer key already exists for this tenant".into(),
                ));
            }
            write_private_file(&key_path, hex::encode(observer_key.to_bytes()).as_bytes())?;
            let invitation = self.create_invitation_scoped(
                tenant_id,
                label,
                Some(&event_pubkey_hex),
                Some((owner_member.role, &owner_member.onion, grants)),
                InvitationPrivileges {
                    owner: false,
                    owner_scope: Some(owner_tenant),
                    observer_key_owned: true,
                },
            );
            let receipt = match invitation {
                Ok(receipt) => receipt,
                Err(error) => {
                    let _ = fs::remove_file(&key_path);
                    return Err(error);
                }
            };
            let broker = receipt
                .broker
                .clone()
                .ok_or_else(|| CompanionError::Invalid("app credentials are missing".into()))?;
            Ok(PeerInvitation {
                network: receipt.network,
                service: owner_member.role,
                onion: owner_member.onion,
                tenant_id: receipt.tenant_id.clone(),
                label: label.to_owned(),
                owner: false,
                claim_token_hex: receipt.claim_token_hex.clone(),
                server_pubkey_hex: receipt.server_pubkey_hex.clone(),
                event_pubkey_hex,
                broker,
            })
        }
        #[cfg(not(feature = "broker"))]
        {
            let _ = (tenant_id, label, grants, owner_member);
            Err(CompanionError::Invalid(
                "build companion with broker support".into(),
            ))
        }
    }

    pub fn replace_owner_peer_policy(
        &mut self,
        owner_tenant: &str,
        peer_tenant: &str,
        expected: u64,
        grants: harbor_control::Grants,
    ) -> Result<harbor_control::Policy> {
        self.require_owner(owner_tenant)?;
        let peer = self
            .tenants
            .get(peer_tenant)
            .filter(|runtime| {
                !runtime.owner && runtime.owner_scope.as_deref() == Some(owner_tenant)
            })
            .ok_or(CompanionError::Unauthorized)?;
        if peer.member.is_none() {
            return Err(CompanionError::Unauthorized);
        }
        self.replace_peer_policy(peer_tenant, expected, grants)
    }

    pub fn revoke_owner_peer(&mut self, owner_tenant: &str, peer_tenant: &str) -> Result<()> {
        self.require_owner(owner_tenant)?;
        if !self.tenants.get(peer_tenant).is_some_and(|runtime| {
            !runtime.owner && runtime.owner_scope.as_deref() == Some(owner_tenant)
        }) {
            return Err(CompanionError::Unauthorized);
        }
        self.revoke_tenant(peer_tenant)
    }

    /// Called with the hosted-store lock held. Write one complete replacement
    /// to the journal before publishing it to live WireGuard and DERP sessions.
    pub fn replace_peer_policy(
        &mut self,
        tenant: &str,
        expected: u64,
        grants: harbor_control::Grants,
    ) -> Result<harbor_control::Policy> {
        self.require_writable()?;
        let old = self.peer_policy(tenant)?.clone();
        let next = old
            .replace(expected, grants)
            .ok_or_else(|| CompanionError::Policy("outdated permission revision".into()))?;
        let member = self
            .tenants
            .get_mut(tenant)
            .and_then(|r| r.member.as_mut())
            .ok_or(CompanionError::Unauthorized)?;
        member.policy = next.clone();
        if let Err(error) = self.persist_admin() {
            self.tenants
                .get_mut(tenant)
                .expect("tenant exists")
                .member
                .as_mut()
                .expect("app member")
                .policy = old;
            return Err(error);
        }
        #[cfg(feature = "broker")]
        if let Some(hub) = &mut self.broker {
            hub.update(tenant, &next);
        }
        Ok(next)
    }

    /// Original pre-broker clients are restricted to the loopback legacy
    /// API. App peers must have the exact requested grant even on loopback.
    pub(crate) fn require_permission(
        &self,
        tenant: &str,
        p: harbor_control::Permission,
    ) -> Result<()> {
        let runtime = self
            .tenants
            .get(tenant)
            .filter(|t| t.info.active)
            .ok_or(CompanionError::Unauthorized)?;
        match &runtime.member {
            Some(member) if member.policy.grants.has(p) => Ok(()),
            Some(_) => Err(CompanionError::Unauthorized),
            // Owner app records and standalone operator-issued legacy
            // invitations predate app-broker grants. The latter are scoped to
            // their own tenant and are not owner-managed peers. App-managed
            // peers must always have a member policy; never infer grants for
            // a memberless record attached to an owner.
            None if runtime.owner => Ok(()),
            None if runtime.owner_scope.is_none() => Ok(()),
            None => Err(CompanionError::Unauthorized),
        }
    }

    pub fn revoke_tenant(&mut self, tenant_id: &str) -> Result<()> {
        self.require_writable()?;
        let runtime = self
            .tenants
            .get_mut(tenant_id)
            .ok_or_else(|| CompanionError::Invalid("unknown tenant".into()))?;
        if !runtime.info.active && runtime.claim_token_hash_hex.is_none() {
            return Err(CompanionError::Invalid("tenant is already inactive".into()));
        }
        let prior_active = runtime.info.active;
        let observer_key_to_remove =
            (runtime.observer_key_owned && !runtime.owner && runtime.owner_scope.is_some())
                .then(|| runtime.info.event_pubkey_hex.clone())
                .flatten();
        let prior_claim = runtime.claim_token_hash_hex.take();
        runtime.info.active = false;
        if let Err(error) = self.persist_admin() {
            let runtime = self.tenants.get_mut(tenant_id).expect("tenant exists");
            runtime.info.active = prior_active;
            runtime.claim_token_hash_hex = prior_claim;
            return Err(error);
        }
        #[cfg(feature = "broker")]
        if let Some(hub) = &mut self.broker {
            hub.revoke(tenant_id);
        }
        self.tenants
            .get_mut(tenant_id)
            .expect("tenant exists")
            .store = None;
        if let Some(expected_pubkey) = observer_key_to_remove {
            match remove_owned_observer_key(&self.root, tenant_id, &expected_pubkey) {
                Ok(true) => {}
                Ok(false) => {}
                Err(error) => {
                    eprintln!("revoked tenant observer key retained tenant={tenant_id}: {error}")
                }
            }
        }
        Ok(())
    }

    pub fn list_clients(&self) -> Vec<TenantInfo> {
        self.tenants
            .values()
            .map(|tenant| tenant.info.clone())
            .collect()
    }

    pub fn tenant_status(&self, tenant_id: &str) -> Result<TenantStatus> {
        let runtime = self
            .tenants
            .get(tenant_id)
            .ok_or_else(|| CompanionError::Invalid("unknown tenant".into()))?;
        let store = runtime
            .store
            .as_ref()
            .filter(|_| runtime.info.active)
            .ok_or(CompanionError::Unauthorized)?;
        Ok(TenantStatus {
            tenant_id: tenant_id.to_owned(),
            label: runtime.info.label.clone(),
            network: Network::active(),
            active: runtime.info.active,
            enrolled: runtime.info.enrolled,
            owner: runtime.owner,
            server_pubkey_hex: runtime.info.server_pubkey_hex.clone(),
            auth_pubkey_hex: runtime.info.auth_pubkey_hex.clone(),
            event_pubkey_hex: runtime.info.event_pubkey_hex.clone(),
            sequence: store.state().sequence,
            height: store.state().current_height,
            pending_reorg: store.state().pending_reorg.clone(),
            recovery_watch_recheck_required: store.state().recovery_watch_recheck_required,
            vault_count: store.state().vaults.len(),
        })
    }

    /// Verifies a request and durably consumes its nonce before route handling.
    pub fn authenticate_request(
        &mut self,
        tenant_id: &str,
        method: &str,
        path: &str,
        body: &[u8],
        nonce_hex: &str,
        signature_hex: &str,
    ) -> Result<()> {
        self.require_writable()?;
        let runtime = self
            .tenants
            .get_mut(tenant_id)
            .ok_or(CompanionError::Unauthorized)?;
        if !runtime.info.active || !runtime.info.enrolled {
            return Err(CompanionError::Unauthorized);
        }
        let auth_pubkey = runtime
            .info
            .auth_pubkey_hex
            .as_deref()
            .ok_or(CompanionError::Unauthorized)?;
        let nonce = decode_nonce(nonce_hex)?;
        let canonical_nonce = hex::encode(&nonce);
        let digest = tenant_request_digest(tenant_id, method, path, body, &canonical_nonce)?;
        verify_signature(auth_pubkey, signature_hex, &digest)?;
        let store = runtime.store.as_mut().ok_or(CompanionError::Unauthorized)?;
        if store.state().used_api_nonces.contains(&canonical_nonce) {
            return Err(CompanionError::Replay);
        }
        if store.state().used_api_nonces.len() >= crate::MAX_USED_NONCES {
            return Err(CompanionError::Policy(
                "tenant API replay store reached its hard limit".into(),
            ));
        }
        store.state.used_api_nonces.insert(canonical_nonce.clone());
        if let Err(error) = store.persist() {
            store.state.used_api_nonces.remove(&canonical_nonce);
            return Err(error);
        }
        Ok(())
    }

    pub fn tenant_store(&mut self, tenant_id: &str) -> Result<&mut Store> {
        let runtime = self
            .tenants
            .get_mut(tenant_id)
            .ok_or(CompanionError::Unauthorized)?;
        if !runtime.info.active || !runtime.info.enrolled {
            return Err(CompanionError::Unauthorized);
        }
        runtime.store.as_mut().ok_or(CompanionError::Unauthorized)
    }

    pub fn server_signing_key(&self, tenant_id: &str) -> Result<&SigningKey> {
        let runtime = self
            .tenants
            .get(tenant_id)
            .filter(|tenant| tenant.info.active && tenant.info.enrolled)
            .ok_or(CompanionError::Unauthorized)?;
        Ok(&runtime.server_key)
    }

    pub fn verify_admin_token(&self, supplied: Option<&str>) -> bool {
        let Some(token) = supplied.and_then(|value| value.strip_prefix("Bearer ")) else {
            return false;
        };
        constant_time_equal(token.as_bytes(), self.admin_token.as_bytes())
    }

    fn persist_admin(&self) -> Result<()> {
        self.require_writable()?;
        let state = AdminState {
            schema_version: 1,
            network: Network::active(),
            tenants: self
                .tenants
                .iter()
                .map(|(id, runtime)| {
                    (
                        id.clone(),
                        TenantRecord {
                            member: runtime.member.clone(),
                            tenant_id: runtime.info.tenant_id.clone(),
                            owner: runtime.owner,
                            owner_scope: runtime.owner_scope.clone(),
                            observer_key_owned: runtime.observer_key_owned,
                            label: runtime.info.label.clone(),
                            active: runtime.info.active,
                            enrolled: runtime.info.enrolled,
                            auth_pubkey_hex: runtime.info.auth_pubkey_hex.clone(),
                            event_pubkey_hex: runtime.info.event_pubkey_hex.clone(),
                            server_pubkey_hex: runtime.info.server_pubkey_hex.clone(),
                            claim_token_hash_hex: runtime.claim_token_hash_hex.clone(),
                        },
                    )
                })
                .collect(),
        };
        write_json_atomic(&self.root.join("admin.json"), &state)
    }

    fn require_writable(&self) -> Result<()> {
        if self.writable {
            Ok(())
        } else {
            Err(CompanionError::Invalid(
                "read-only hosted store cannot perform writes".into(),
            ))
        }
    }
}

pub fn invitation_hash(token_hex: &str) -> Result<String> {
    let token = hex::decode(token_hex)
        .map_err(|_| CompanionError::Invalid("claim token must be hex".into()))?;
    if token.len() != 32 {
        return Err(CompanionError::Invalid(
            "claim token must be 32 bytes".into(),
        ));
    }
    use sha2::{Digest, Sha256};
    let mut hash = Sha256::new();
    hash.update(b"netac-companion-invite-v1\0");
    hash.update(token);
    Ok(hex::encode(hash.finalize()))
}

fn validate_admin_token(token: &str) -> Result<()> {
    if token.len() != 64 || !token.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return Err(CompanionError::Invalid("invalid admin token file".into()));
    }
    Ok(())
}

/// Removes only observer keys explicitly marked as generated by this service,
/// and only while their private key still matches the tenant's pinned public
/// key. Operator-imported keys and replaced files are retained.
fn remove_owned_observer_key(root: &Path, tenant_id: &str, expected_pubkey: &str) -> Result<bool> {
    validate_id(tenant_id)?;
    let key_dir = root.join("observer-keys");
    crate::check_private_directory(&key_dir)?;
    let path = key_dir.join(format!("{tenant_id}.key"));
    match fs::symlink_metadata(&path) {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(false),
        Err(error) => return Err(error.into()),
        Ok(metadata) if !metadata.file_type().is_file() => return Ok(false),
        Ok(_) => {}
    }
    let source = Zeroizing::new(
        String::from_utf8(read_secure_file(&path, 128)?)
            .map_err(|_| CompanionError::Invalid("observer key file must contain hex".into()))?,
    );
    let secret = Zeroizing::new(
        hex::decode(source.trim())
            .map_err(|_| CompanionError::Invalid("observer key file must contain hex".into()))?,
    );
    let key = SigningKey::from_slice(&secret)
        .map_err(|_| CompanionError::Invalid("invalid observer signing key".into()))?;
    let actual = hex::encode(key.verifying_key().to_sec1_point(true).as_bytes());
    if actual != crate::canonical_pubkey_hex(expected_pubkey)? {
        return Ok(false);
    }
    fs::remove_file(&path)?;
    fs::File::open(&key_dir)?.sync_all()?;
    Ok(true)
}

/// Reads the local-only admin credential for the CLI. This does not create a
/// store writer lock and never returns the token through the tenant API.
pub fn read_admin_token(root: impl AsRef<Path>) -> Result<String> {
    let root = root.as_ref();
    crate::check_private_directory(root)?;
    let token = String::from_utf8(read_secure_file(&root.join("admin.token"), 128)?)
        .map_err(|_| CompanionError::Invalid("invalid admin token file".into()))?
        .trim()
        .to_owned();
    validate_admin_token(&token)?;
    Ok(token)
}

fn validate_hash(hash: &str) -> Result<()> {
    if hash.len() != 64 || !hash.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return Err(CompanionError::Invalid(
            "invalid invitation verifier".into(),
        ));
    }
    Ok(())
}

fn tenant_path(root: &Path, tenant_id: &str) -> PathBuf {
    root.join("tenants").join(tenant_id)
}

fn constant_time_equal(left: &[u8], right: &[u8]) -> bool {
    if left.len() != right.len() {
        return false;
    }
    left.iter()
        .zip(right)
        .fold(0u8, |diff, (a, b)| diff | (a ^ b))
        == 0
}

#[cfg(test)]
mod tests {
    use k256::ecdsa::{Signature, signature::hazmat::PrehashSigner};

    use super::*;
    use crate::{
        ChainEvent, ClientSigner, EventKind, SignedChainEvent, sign_enrollment_claim, sign_event,
        sign_tenant_request, sign_tenant_response, verify_tenant_response,
    };

    struct TestSigner(SigningKey);

    impl ClientSigner for TestSigner {
        fn public_key_sec1(&self) -> Vec<u8> {
            self.0
                .verifying_key()
                .to_sec1_point(true)
                .as_bytes()
                .to_vec()
        }

        fn sign_digest(&self, digest: [u8; 32]) -> Result<[u8; 64]> {
            let signature: Signature = self
                .0
                .sign_prehash(&digest)
                .map_err(|_| CompanionError::Crypto)?;
            Ok(signature.to_bytes().into())
        }
    }

    fn test_signer(byte: u8) -> TestSigner {
        TestSigner(SigningKey::from_slice(&[byte; 32]).unwrap())
    }

    fn pubkey(signer: &TestSigner) -> String {
        hex::encode(signer.0.verifying_key().to_sec1_point(true).as_bytes())
    }

    fn temp_root() -> PathBuf {
        std::env::temp_dir().join(format!(
            "companion-hosted-{}-{}",
            std::process::id(),
            random_hex(8).unwrap()
        ))
    }

    fn signed_event(key: &SigningKey, sequence: u64, height: u32) -> SignedChainEvent {
        let event = ChainEvent {
            network: Network::active(),
            sequence,
            kind: EventKind::Block,
            height: Some(height),
            block_hash: Some(format!("{:02x}", height % 255).repeat(32)),
            txids: Vec::new(),
            spends: Vec::new(),
            reorg: None,
            observed_at: 1_800_000_000,
        };
        sign_event(&event, &hex::encode(key.to_bytes())).unwrap()
    }

    fn claim(
        signer: &TestSigner,
        invite: &InvitationReceipt,
        event_signer: &TestSigner,
        nonce: u8,
    ) -> EnrollmentClaimRequest {
        sign_enrollment_claim(
            signer,
            &invite.tenant_id,
            &invite.claim_token_hex,
            &pubkey(event_signer),
            &hex::encode([nonce; 16]),
        )
        .unwrap()
    }

    fn insert_test_member(
        store: &mut HostedStore,
        tenant_id: &str,
        owner: bool,
        owner_scope: &str,
        slot: u8,
        grants: harbor_control::Grants,
    ) {
        let server = test_signer(slot.wrapping_add(10));
        let auth = test_signer(slot.wrapping_add(20));
        let observer = test_signer(slot.wrapping_add(30));
        let server_pubkey_hex = pubkey(&server);
        let auth_pubkey_hex = pubkey(&auth);
        let observer_pubkey_hex = pubkey(&observer);
        let member = harbor_control::Member {
            role: harbor_control::Tower::Recovery,
            onion: "mempoolhqx4isw62xs7abwphsq7ldayuidyx2v2oethdhhj6mlo2r6ad.onion".into(),
            tenant: tenant_id.into(),
            slot,
            policy: harbor_control::Policy {
                revision: 1,
                grants,
            },
            server: server_pubkey_hex.clone(),
            observer: observer_pubkey_hex.clone(),
        };
        store.tenants.insert(
            tenant_id.into(),
            TenantRuntime {
                member: Some(member),
                owner,
                owner_scope: Some(owner_scope.into()),
                observer_key_owned: false,
                info: TenantInfo {
                    network: Network::active(),
                    tenant_id: tenant_id.into(),
                    label: tenant_id.into(),
                    active: true,
                    enrolled: true,
                    owner,
                    auth_pubkey_hex: Some(auth_pubkey_hex),
                    event_pubkey_hex: Some(observer_pubkey_hex),
                    server_pubkey_hex,
                },
                claim_token_hash_hex: None,
                server_key: server.0,
                store: None,
            },
        );
    }

    #[test]
    fn owner_peer_management_is_scoped_cas_and_per_action() {
        let root = tempfile::tempdir().unwrap();
        let mut hosted = HostedStore::initialize(root.path()).unwrap();
        insert_test_member(
            &mut hosted,
            "owner-a",
            true,
            "owner-a",
            2,
            harbor_control::Grants::default(),
        );
        insert_test_member(
            &mut hosted,
            "friend-a",
            false,
            "owner-a",
            3,
            "status".parse().unwrap(),
        );
        insert_test_member(
            &mut hosted,
            "owner-b",
            true,
            "owner-b",
            4,
            harbor_control::Grants::default(),
        );
        insert_test_member(
            &mut hosted,
            "friend-b",
            false,
            "owner-b",
            5,
            "blocks".parse().unwrap(),
        );

        let peers = hosted.owner_peers("owner-a").unwrap();
        assert_eq!(peers.len(), 1);
        assert_eq!(peers[0].tenant_id, "friend-a");
        assert!(!peers[0].owner);
        assert!(hosted.owner_peers("friend-a").is_err());
        assert!(
            hosted
                .replace_owner_peer_policy("owner-a", "owner-b", 1, "blocks".parse().unwrap(),)
                .is_err()
        );
        assert!(hosted.revoke_owner_peer("owner-a", "friend-b").is_err());

        hosted
            .require_permission("friend-a", harbor_control::Permission::Status)
            .unwrap();
        assert!(
            hosted
                .require_permission("friend-a", harbor_control::Permission::Blocks)
                .is_err()
        );
        assert!(
            hosted
                .replace_owner_peer_policy("owner-a", "friend-a", 0, "blocks".parse().unwrap(),)
                .is_err()
        );
        let policy = hosted
            .replace_owner_peer_policy("owner-a", "friend-a", 1, "blocks,filters".parse().unwrap())
            .unwrap();
        assert_eq!(policy.revision, 2);
        assert!(
            hosted
                .replace_owner_peer_policy("owner-a", "friend-a", 1, "status".parse().unwrap(),)
                .is_err()
        );
        hosted
            .require_permission("friend-a", harbor_control::Permission::Blocks)
            .unwrap();
        assert!(
            hosted
                .require_permission("friend-a", harbor_control::Permission::Status)
                .is_err()
        );
        assert!(
            hosted
                .require_permission("friend-b", harbor_control::Permission::Blocks)
                .is_ok()
        );

        let persisted: AdminState =
            serde_json::from_slice(&fs::read(root.path().join("admin.json")).unwrap()).unwrap();
        assert_eq!(
            persisted.tenants["friend-a"]
                .member
                .as_ref()
                .unwrap()
                .policy
                .revision,
            2
        );
        assert_eq!(
            persisted.tenants["friend-b"]
                .member
                .as_ref()
                .unwrap()
                .policy
                .grants
                .names(),
            "blocks"
        );

        hosted.revoke_owner_peer("owner-a", "friend-a").unwrap();
        assert!(!hosted.owner_peers("owner-a").unwrap()[0].active);
    }

    #[test]
    fn enrollment_claim_binds_the_server_issued_owner_capability() {
        let root = tempfile::tempdir().unwrap();
        let mut hosted = HostedStore::initialize(root.path()).unwrap();
        let auth = test_signer(41);
        let event = test_signer(42);
        // Exercise the signed owner bit without requiring the broker feature;
        // production owner invitations additionally require a local app route.
        let invite = hosted
            .create_invitation_scoped(
                "owner-device",
                "Owner device",
                Some(&pubkey(&event)),
                None,
                InvitationPrivileges {
                    owner: true,
                    owner_scope: Some("owner-device"),
                    observer_key_owned: false,
                },
            )
            .unwrap();

        let mut downgraded = crate::sign_enrollment_claim_with_owner(
            &auth,
            &invite.tenant_id,
            &invite.claim_token_hex,
            &pubkey(&event),
            &hex::encode([43; 16]),
            true,
        )
        .unwrap();
        downgraded.owner = false;
        assert!(hosted.claim_tenant(downgraded).is_err());

        let unsigned_capability = sign_enrollment_claim(
            &auth,
            &invite.tenant_id,
            &invite.claim_token_hex,
            &pubkey(&event),
            &hex::encode([44; 16]),
        )
        .unwrap();
        assert!(hosted.claim_tenant(unsigned_capability).is_err());

        let valid = crate::sign_enrollment_claim_with_owner(
            &auth,
            &invite.tenant_id,
            &invite.claim_token_hex,
            &pubkey(&event),
            &hex::encode([45; 16]),
            true,
        )
        .unwrap();
        assert!(hosted.claim_tenant(valid).unwrap().owner);
        assert!(
            hosted
                .require_permission("owner-device", harbor_control::Permission::Status)
                .is_ok()
        );
    }

    #[test]
    fn revocation_before_and_after_auto_cancel_claim_has_a_clear_boundary() {
        let root = tempfile::tempdir().unwrap();
        let mut hosted = HostedStore::initialize(root.path()).unwrap();
        let auth = test_signer(51);
        let event = test_signer(52);
        let action_before = "a1".repeat(32);
        let action_after = "b2".repeat(32);

        let before = hosted
            .create_invitation("revoke-before", "Before claim")
            .unwrap();
        hosted
            .claim_tenant(claim(&auth, &before, &event, 53))
            .unwrap();
        hosted.revoke_tenant("revoke-before").unwrap();
        assert!(hosted.tenant_store("revoke-before").is_err());
        let before_state = Store::open_readonly(hosted.tenant_path("revoke-before")).unwrap();
        assert!(
            !before_state
                .state()
                .claimed_auto_cancel_actions
                .contains(&action_before)
        );

        let after = hosted
            .create_invitation("revoke-after", "After claim")
            .unwrap();
        hosted
            .claim_tenant(claim(&auth, &after, &event, 54))
            .unwrap();
        assert!(
            hosted
                .tenant_store("revoke-after")
                .unwrap()
                .claim_auto_cancel_action(&action_after)
                .unwrap()
        );
        hosted.revoke_tenant("revoke-after").unwrap();
        assert!(hosted.tenant_store("revoke-after").is_err());
        let after_state = Store::open_readonly(hosted.tenant_path("revoke-after")).unwrap();
        assert!(
            after_state
                .state()
                .claimed_auto_cancel_actions
                .contains(&action_after)
        );
    }

    #[test]
    fn revoke_deletes_only_service_owned_matching_observer_keys() {
        let root = tempfile::tempdir().unwrap();
        let mut hosted = HostedStore::initialize(root.path()).unwrap();
        let key_dir = root.path().join("observer-keys");

        let owned = test_signer(61);
        let owned_pubkey = pubkey(&owned);
        hosted
            .create_invitation_scoped(
                "managed-peer",
                "Managed peer",
                Some(&owned_pubkey),
                None,
                InvitationPrivileges {
                    owner: false,
                    owner_scope: Some("owner-device"),
                    observer_key_owned: true,
                },
            )
            .unwrap();
        write_private_file(
            &key_dir.join("managed-peer.key"),
            hex::encode(owned.0.to_bytes()).as_bytes(),
        )
        .unwrap();
        hosted.revoke_tenant("managed-peer").unwrap();
        assert!(!key_dir.join("managed-peer.key").exists());

        let replaced = test_signer(62);
        let mismatch = hosted
            .create_invitation_scoped(
                "replaced-peer",
                "Replaced peer",
                Some(&owned_pubkey),
                None,
                InvitationPrivileges {
                    owner: false,
                    owner_scope: Some("owner-device"),
                    observer_key_owned: true,
                },
            )
            .unwrap();
        // A mismatched replacement file is not treated as a server-owned key.
        write_private_file(
            &key_dir.join("replaced-peer.key"),
            hex::encode(replaced.0.to_bytes()).as_bytes(),
        )
        .unwrap();
        hosted.revoke_tenant(&mismatch.tenant_id).unwrap();
        assert!(key_dir.join("replaced-peer.key").exists());

        let imported = test_signer(63);
        let imported_pubkey = pubkey(&imported);
        let receipt = hosted
            .create_invitation_with_event_key(
                "operator-key",
                "Imported key",
                Some(&imported_pubkey),
            )
            .unwrap();
        write_private_file(
            &key_dir.join("operator-key.key"),
            hex::encode(imported.0.to_bytes()).as_bytes(),
        )
        .unwrap();
        hosted.revoke_tenant(&receipt.tenant_id).unwrap();
        assert!(key_dir.join("operator-key.key").exists());
    }

    #[test]
    fn revoke_unused_invitation_survives_restart() {
        let root = tempfile::tempdir().unwrap();
        let mut store = HostedStore::initialize(root.path()).unwrap();
        let invite = store.create_invitation("unclaimed", "Spare phone").unwrap();
        let signed = claim(&test_signer(12), &invite, &test_signer(13), 23);
        store.revoke_tenant("unclaimed").unwrap();
        assert!(store.revoke_tenant("unclaimed").is_err());
        assert!(store.claim_tenant(signed.clone()).is_err());
        drop(store);
        let mut store = HostedStore::open(root.path()).unwrap();
        assert!(store.claim_tenant(signed).is_err());
        assert!(!store.list_clients()[0].active);
    }

    #[test]
    fn invitation_has_one_time_token_and_pinned_tenant_server_key() {
        let root = temp_root();
        let mut hosted = HostedStore::initialize(&root).unwrap();
        let invite = hosted.create_invitation("alice", "Alice wallet").unwrap();
        assert_eq!(invite.claim_token_hex.len(), 64);
        assert_eq!(invite.server_pubkey_hex.len(), 66);
        let persisted = fs::read_to_string(root.join("admin.json")).unwrap();
        assert!(!persisted.contains(&invite.claim_token_hex));
        let public = serde_json::to_string(&hosted.list_clients()).unwrap();
        assert!(!public.contains("claim_token_hash_hex"));
        assert!(hosted.create_invitation("alice", "second").is_err());
        drop(hosted);
        let reopened = HostedStore::open_readonly(&root).unwrap();
        assert_eq!(
            reopened.list_clients()[0].server_pubkey_hex,
            invite.server_pubkey_hex
        );
        drop(reopened);
        let _ = fs::remove_dir_all(root);
    }

    #[test]
    fn observer_key_import_matches_the_invitation_pin_and_stays_private() {
        let root = temp_root();
        let event_signer = test_signer(33);
        let mut hosted = HostedStore::initialize(&root).unwrap();
        hosted
            .create_invitation_with_event_key("alice", "Alice", Some(&pubkey(&event_signer)))
            .unwrap();
        let source = root.join("source-event.key");
        write_private_file(&source, hex::encode(event_signer.0.to_bytes()).as_bytes()).unwrap();

        let installed = HostedStore::import_observer_key(&root, "alice", &source).unwrap();
        assert_eq!(installed, root.join("observer-keys/alice.key"));
        assert_eq!(
            fs::read_to_string(&installed).unwrap(),
            hex::encode(event_signer.0.to_bytes())
        );
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(
                fs::metadata(&installed).unwrap().permissions().mode() & 0o777,
                0o600
            );
            assert_eq!(
                fs::metadata(installed.parent().unwrap())
                    .unwrap()
                    .permissions()
                    .mode()
                    & 0o777,
                0o700
            );
        }
        drop(hosted);
        let _ = fs::remove_dir_all(root);
    }

    #[test]
    fn tenants_enroll_isolate_requests_and_survive_restart_and_revocation() {
        let root = temp_root();
        let phone_a = test_signer(11);
        let phone_b = test_signer(12);
        let event_a = test_signer(21);
        let event_b = test_signer(22);
        let mut hosted = HostedStore::initialize(&root).unwrap();
        let invite_a = hosted
            .create_invitation_with_event_key("alice", "Alice", Some(&pubkey(&event_a)))
            .unwrap();
        let invite_b = hosted
            .create_invitation_with_event_key("bob", "Bob", Some(&pubkey(&event_b)))
            .unwrap();
        assert_ne!(invite_a.server_pubkey_hex, invite_b.server_pubkey_hex);

        let wrong_event_claim = claim(&phone_a, &invite_a, &event_b, 1);
        assert!(hosted.claim_tenant(wrong_event_claim).is_err());
        let claim_a = claim(&phone_a, &invite_a, &event_a, 1);
        let claim_b = claim(&phone_b, &invite_b, &event_b, 2);
        let receipt_a = hosted.claim_tenant(claim_a.clone()).unwrap();
        hosted.claim_tenant(claim_b).unwrap();
        assert!(hosted.claim_tenant(claim_a).is_err());
        assert_eq!(receipt_a.server_pubkey_hex, invite_a.server_pubkey_hex);

        hosted
            .tenant_store("alice")
            .unwrap()
            .accept_event(signed_event(&event_a.0, 1, 201))
            .unwrap();
        hosted
            .tenant_store("bob")
            .unwrap()
            .accept_event(signed_event(&event_b.0, 1, 777))
            .unwrap();
        assert_eq!(hosted.tenant_status("alice").unwrap().height, 201);
        assert_eq!(hosted.tenant_status("bob").unwrap().height, 777);

        let nonce = hex::encode([42u8; 16]);
        let body = b"";
        let signature_a =
            sign_tenant_request(&phone_a, "alice", "GET", "/v1/tenant/status", body, &nonce)
                .unwrap();
        hosted
            .authenticate_request(
                "alice",
                "GET",
                "/v1/tenant/status",
                body,
                &nonce,
                &signature_a,
            )
            .unwrap();
        assert!(
            hosted
                .authenticate_request(
                    "bob",
                    "GET",
                    "/v1/tenant/status",
                    body,
                    &nonce,
                    &signature_a,
                )
                .is_err()
        );
        assert!(matches!(
            hosted.authenticate_request(
                "alice",
                "GET",
                "/v1/tenant/status",
                body,
                &nonce,
                &signature_a,
            ),
            Err(CompanionError::Replay)
        ));

        let response_body = br#"{"ok":true}"#;
        let response_signature = sign_tenant_response(
            hosted.server_signing_key("alice").unwrap(),
            "alice",
            "GET",
            "/v1/tenant/status",
            &nonce,
            200,
            response_body,
        )
        .unwrap();
        verify_tenant_response(
            &invite_a.server_pubkey_hex,
            "alice",
            "GET",
            "/v1/tenant/status",
            &nonce,
            200,
            response_body,
            &response_signature,
        )
        .unwrap();

        drop(hosted);
        let mut reopened = HostedStore::open(&root).unwrap();
        assert!(matches!(
            reopened.authenticate_request(
                "alice",
                "GET",
                "/v1/tenant/status",
                body,
                &nonce,
                &signature_a,
            ),
            Err(CompanionError::Replay)
        ));
        assert_eq!(reopened.tenant_status("alice").unwrap().height, 201);
        assert_eq!(reopened.tenant_status("bob").unwrap().height, 777);
        let nonce_b = nonce.clone();
        let signature_b =
            sign_tenant_request(&phone_b, "bob", "GET", "/v1/tenant/status", body, &nonce_b)
                .unwrap();
        reopened
            .authenticate_request(
                "bob",
                "GET",
                "/v1/tenant/status",
                body,
                &nonce_b,
                &signature_b,
            )
            .unwrap();
        reopened.revoke_tenant("alice").unwrap();
        assert!(reopened.tenant_status("alice").is_err());
        drop(reopened);

        let mut after_revoke = HostedStore::open(&root).unwrap();
        let alice = after_revoke
            .list_clients()
            .into_iter()
            .find(|tenant| tenant.tenant_id == "alice")
            .unwrap();
        assert!(!alice.active);
        assert!(alice.enrolled);
        assert_eq!(after_revoke.tenant_status("bob").unwrap().height, 777);
        assert!(matches!(
            after_revoke.authenticate_request(
                "alice",
                "GET",
                "/v1/tenant/status",
                body,
                &hex::encode([43u8; 16]),
                &signature_a,
            ),
            Err(CompanionError::Unauthorized)
        ));
        drop(after_revoke);
        let _ = fs::remove_dir_all(root);
    }
}
