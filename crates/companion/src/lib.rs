//! Local companion service primitives bound to one `harbor-net` build profile.
//!
//! The companion verifies signed operator events and exact transaction
//! authorizations. It deliberately does not broadcast transactions or claim to
//! validate Bitcoin script execution. Vault templates must be independently
//! verified before import.

use std::{
    collections::{BTreeMap, BTreeSet},
    fs, io,
    path::{Path, PathBuf},
};

use chain::Transaction;
use k256::ecdsa::{
    Signature, SigningKey, VerifyingKey,
    signature::hazmat::{PrehashSigner, PrehashVerifier},
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use thiserror::Error;
use zeroize::Zeroize;

pub const MAX_RAW_TX_BYTES: usize = 100_000;
pub const MAX_EVENT_TXIDS: usize = 500;
pub const MAX_EVENT_SPENDS: usize = 500;
/// The observer scans the complete per-tenant set in each bounded pass.
pub const MAX_WATCHED_OUTPOINTS: usize = 256;
pub const MAX_EVENT_ALERTS: usize = 5_000;
pub const MAX_JSON_BODY_BYTES: usize = 512_000;
pub const MAX_VAULTS: usize = 256;
pub const MAX_USED_NONCES: usize = 100_000;
pub const MAX_AUTO_CANCEL_ACTIONS: usize = 50_000;
pub const MAX_STATE_FILE_BYTES: u64 = 128 * 1024 * 1024;
const DOMAIN_AUTH: &[u8] = b"netac-companion-auth-v1\0";
const DOMAIN_EVENT: &[u8] = b"netac-companion-event-v1\0";

#[derive(Debug, Error)]
pub enum CompanionError {
    #[error("invalid data: {0}")]
    Invalid(String),
    #[error("unauthorized")]
    Unauthorized,
    #[error("transaction policy rejected: {0}")]
    Policy(String),
    #[error(
        "cancellation {cancellation_txid} was accepted by the broadcaster, but accepted-state persistence failed: {reason}"
    )]
    AutoCancelAcceptedNotPersisted {
        cancellation_txid: String,
        reason: String,
    },
    #[error("replayed authorization nonce")]
    Replay,
    #[error("cryptographic verification failed")]
    Crypto,
    #[error("storage error: {0}")]
    Io(#[from] io::Error),
    #[error("serialization error: {0}")]
    Json(#[from] serde_json::Error),
}

pub type Result<T> = std::result::Result<T, CompanionError>;

#[cfg(feature = "checkout")]
pub mod checkout;
pub mod client;
pub mod hosted;
#[cfg(feature = "observer")]
pub mod observer;
pub mod psbt;
pub mod server;
pub use hosted::{
    HostedStore, InvitationReceipt, PeerInfo, PeerInvitation, TenantInfo, TenantStatus,
    read_admin_token,
};
pub use psbt::validate_psbt_for_transaction;

const DOMAIN_ENROLL: &[u8] = b"netac-companion-enroll-v1\0";
const DOMAIN_HTTP: &[u8] = b"netac-companion-http-v1\0";
const DOMAIN_RESPONSE: &[u8] = b"netac-companion-response-v1\0";

pub(crate) fn update_profile_domain(hash: &mut Sha256) {
    hash.update(Network::active().name().as_bytes());
    hash.update(b"\0");
}

/// Client-side signing boundary for enrollment and authenticated HTTP requests.
pub trait ClientSigner {
    fn public_key_sec1(&self) -> Vec<u8>;
    fn sign_digest(&self, digest: [u8; 32]) -> Result<[u8; 64]>;
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EnrollmentClaimRequest {
    pub network: Network,
    /// True only for a local CLI-issued owner invitation. Included in the
    /// enrollment prehash only when true to preserve existing peer signatures.
    #[serde(default)]
    pub owner: bool,
    pub tenant_id: String,
    pub claim_token_hex: String,
    pub auth_pubkey_hex: String,
    pub event_pubkey_hex: String,
    pub nonce_hex: String,
    pub signature_hex: String,
}

impl Drop for EnrollmentClaimRequest {
    fn drop(&mut self) {
        self.claim_token_hex.zeroize();
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EnrollmentReceipt {
    pub tenant_id: String,
    pub network: Network,
    /// Server-authoritative local owner capability from the one-time invite.
    #[serde(default)]
    pub owner: bool,
    pub server_pubkey_hex: String,
    pub auth_pubkey_hex: String,
    pub event_pubkey_hex: String,
    pub nonce_hex: String,
}

/// Builds and signs the one-time enrollment claim sent to `POST /v1/enroll`.
pub fn sign_enrollment_claim(
    signer: &impl ClientSigner,
    tenant_id: &str,
    claim_token_hex: &str,
    event_pubkey_hex: &str,
    nonce_hex: &str,
) -> Result<EnrollmentClaimRequest> {
    sign_enrollment_claim_with_owner(
        signer,
        tenant_id,
        claim_token_hex,
        event_pubkey_hex,
        nonce_hex,
        false,
    )
}

pub fn sign_enrollment_claim_with_owner(
    signer: &impl ClientSigner,
    tenant_id: &str,
    claim_token_hex: &str,
    event_pubkey_hex: &str,
    nonce_hex: &str,
    owner: bool,
) -> Result<EnrollmentClaimRequest> {
    let auth_pubkey_hex = hex::encode(signer.public_key_sec1());
    let digest = enrollment_digest_with_owner(
        tenant_id,
        claim_token_hex,
        &auth_pubkey_hex,
        event_pubkey_hex,
        nonce_hex,
        owner,
    )?;
    let signature = signer.sign_digest(digest)?;
    Ok(EnrollmentClaimRequest {
        network: Network::active(),
        owner,
        tenant_id: tenant_id.to_owned(),
        claim_token_hex: claim_token_hex.to_ascii_lowercase(),
        auth_pubkey_hex,
        event_pubkey_hex: event_pubkey_hex.to_ascii_lowercase(),
        nonce_hex: nonce_hex.to_ascii_lowercase(),
        signature_hex: hex::encode(signature),
    })
}

/// Exact enrollment prehash committed to the claim token, both client keys,
/// tenant ID, and fresh request nonce.
pub fn enrollment_digest(
    tenant_id: &str,
    claim_token_hex: &str,
    auth_pubkey_hex: &str,
    event_pubkey_hex: &str,
    nonce_hex: &str,
) -> Result<[u8; 32]> {
    enrollment_digest_with_owner(
        tenant_id,
        claim_token_hex,
        auth_pubkey_hex,
        event_pubkey_hex,
        nonce_hex,
        false,
    )
}

/// Enrollment prehash including the owner capability marker when this is a
/// local CLI-issued owner invitation. False retains the original digest for
/// existing invitations and clients.
pub fn enrollment_digest_with_owner(
    tenant_id: &str,
    claim_token_hex: &str,
    auth_pubkey_hex: &str,
    event_pubkey_hex: &str,
    nonce_hex: &str,
    owner: bool,
) -> Result<[u8; 32]> {
    validate_id(tenant_id)?;
    let token = hex::decode(claim_token_hex)
        .map_err(|_| CompanionError::Invalid("claim token must be hex".into()))?;
    if token.len() != 32 {
        return Err(CompanionError::Invalid(
            "claim token must be 32 bytes".into(),
        ));
    }
    validate_pubkey(auth_pubkey_hex)?;
    validate_pubkey(event_pubkey_hex)?;
    let nonce = decode_nonce(nonce_hex)?;
    let token_hash = Sha256::digest([b"netac-companion-invite-v1\0".as_slice(), &token].concat());
    let auth_pubkey = hex::decode(auth_pubkey_hex)
        .map_err(|_| CompanionError::Invalid("auth public key must be hex".into()))?;
    let event_pubkey = hex::decode(event_pubkey_hex)
        .map_err(|_| CompanionError::Invalid("event public key must be hex".into()))?;
    let mut hash = Sha256::new();
    hash.update(DOMAIN_ENROLL);
    update_profile_domain(&mut hash);
    if owner {
        hash.update(b"owner-device-v1\0");
    }
    hash.update((tenant_id.len() as u32).to_be_bytes());
    hash.update(tenant_id.as_bytes());
    hash.update(token_hash);
    hash.update((auth_pubkey.len() as u16).to_be_bytes());
    hash.update(auth_pubkey);
    hash.update((event_pubkey.len() as u16).to_be_bytes());
    hash.update(event_pubkey);
    hash.update((nonce.len() as u16).to_be_bytes());
    hash.update(nonce);
    Ok(hash.finalize().into())
}

/// Builds the exact per-tenant request digest used by the HTTP authentication
/// headers. Method and path are case-sensitive; body bytes are hashed as sent.
pub fn tenant_request_digest(
    tenant_id: &str,
    method: &str,
    path: &str,
    body: &[u8],
    nonce_hex: &str,
) -> Result<[u8; 32]> {
    validate_id(tenant_id)?;
    validate_http_binding(method, path, body.len())?;
    let nonce = decode_nonce(nonce_hex)?;
    let body_hash = hex::encode(Sha256::digest(body));
    let message = format!(
        "{}{}\n{}\n{}\n{}\n{}\n{}",
        std::str::from_utf8(DOMAIN_HTTP).map_err(|_| CompanionError::Crypto)?,
        Network::active().name(),
        method,
        path,
        body_hash,
        tenant_id,
        hex::encode(nonce)
    );
    Ok(Sha256::digest(message.as_bytes()).into())
}

/// Signs a tenant HTTP request. Return the nonce and signature in the three
/// `X-Companion-*` headers documented in `README.md`.
pub fn sign_tenant_request(
    signer: &impl ClientSigner,
    tenant_id: &str,
    method: &str,
    path: &str,
    body: &[u8],
    nonce_hex: &str,
) -> Result<String> {
    let digest = tenant_request_digest(tenant_id, method, path, body, nonce_hex)?;
    Ok(hex::encode(signer.sign_digest(digest)?))
}

/// Signature prehash for an authenticated tenant response.
pub fn tenant_response_digest(
    tenant_id: &str,
    method: &str,
    path: &str,
    nonce_hex: &str,
    status: u16,
    body: &[u8],
) -> Result<[u8; 32]> {
    validate_id(tenant_id)?;
    validate_http_binding(method, path, body.len())?;
    if !(200..=599).contains(&status) {
        return Err(CompanionError::Invalid(
            "invalid HTTP response status".into(),
        ));
    }
    let nonce = decode_nonce(nonce_hex)?;
    let body_hash = hex::encode(Sha256::digest(body));
    let mut hash = Sha256::new();
    hash.update(DOMAIN_RESPONSE);
    update_profile_domain(&mut hash);
    hash.update(status.to_be_bytes());
    hash.update((tenant_id.len() as u32).to_be_bytes());
    hash.update(tenant_id.as_bytes());
    hash.update((method.len() as u16).to_be_bytes());
    hash.update(method.as_bytes());
    hash.update((path.len() as u16).to_be_bytes());
    hash.update(path.as_bytes());
    hash.update((nonce.len() as u16).to_be_bytes());
    hash.update(nonce);
    hash.update(body_hash.as_bytes());
    Ok(hash.finalize().into())
}

/// Verifies a tenant response signature using the server public key delivered
/// by the one-time local invitation receipt.
#[allow(clippy::too_many_arguments)]
pub fn verify_tenant_response(
    server_pubkey_hex: &str,
    tenant_id: &str,
    method: &str,
    path: &str,
    nonce_hex: &str,
    status: u16,
    body: &[u8],
    signature_hex: &str,
) -> Result<()> {
    let digest = tenant_response_digest(tenant_id, method, path, nonce_hex, status, body)?;
    verify_signature(server_pubkey_hex, signature_hex, &digest)
}

pub fn sign_tenant_response(
    server_key: &SigningKey,
    tenant_id: &str,
    method: &str,
    path: &str,
    nonce_hex: &str,
    status: u16,
    body: &[u8],
) -> Result<String> {
    let digest = tenant_response_digest(tenant_id, method, path, nonce_hex, status, body)?;
    let signature: Signature = server_key
        .sign_prehash(&digest)
        .map_err(|_| CompanionError::Crypto)?;
    Ok(hex::encode(signature.to_bytes()))
}

pub fn decode_nonce(nonce_hex: &str) -> Result<Vec<u8>> {
    let nonce =
        hex::decode(nonce_hex).map_err(|_| CompanionError::Invalid("nonce must be hex".into()))?;
    if !(16..=64).contains(&nonce.len()) {
        return Err(CompanionError::Invalid(
            "nonce must be 16..=64 bytes".into(),
        ));
    }
    Ok(nonce)
}

fn validate_http_binding(method: &str, path: &str, body_len: usize) -> Result<()> {
    if !matches!(method, "GET" | "POST")
        || path.is_empty()
        || path.len() > 128
        || !path.starts_with('/')
        || !path.is_ascii()
        || path.contains(['?', '#', '\\'])
        || path.bytes().any(|byte| byte.is_ascii_control())
        || body_len > MAX_JSON_BODY_BYTES
    {
        return Err(CompanionError::Invalid(
            "invalid HTTP method, path, or body length".into(),
        ));
    }
    Ok(())
}

/// The chain profile selected by the `harbor-net` build features.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Network {
    Testnet4,
    Regtest,
    Signet,
    Mainnet,
}

impl Network {
    pub const fn active() -> Self {
        match harbor_net::ACTIVE {
            harbor_net::Profile::Testnet4 => Self::Testnet4,
            harbor_net::Profile::Regtest => Self::Regtest,
            harbor_net::Profile::Signet => Self::Signet,
            harbor_net::Profile::Mainnet => Self::Mainnet,
        }
    }

    pub const fn name(self) -> &'static str {
        match self {
            Self::Testnet4 => "testnet4",
            Self::Regtest => "regtest",
            Self::Signet => "signet",
            Self::Mainnet => "mainnet",
        }
    }

    pub const fn label(self) -> &'static str {
        match self {
            Self::Testnet4 => "Testnet4",
            Self::Regtest => "Regtest",
            Self::Signet => "Signet",
            Self::Mainnet => "Mainnet",
        }
    }

    pub const fn badge(self) -> &'static str {
        match self {
            Self::Testnet4 => "TESTNET4",
            Self::Regtest => "REGTEST",
            Self::Signet => "SIGNET",
            Self::Mainnet => "MAINNET",
        }
    }

    pub fn relay_acknowledgement(self) -> String {
        match self {
            Self::Mainnet => {
                "MAINNET AUTO-CANCEL DISABLED UNTIL VALIDATING NODE MEMPOOL CHECK".into()
            }
            _ => format!("BROADCAST PRE-SIGNED CANCELLATIONS ON {}", self.badge()),
        }
    }

    pub const fn is_active(self) -> bool {
        matches!(
            (self, Self::active()),
            (Self::Testnet4, Self::Testnet4)
                | (Self::Regtest, Self::Regtest)
                | (Self::Signet, Self::Signet)
                | (Self::Mainnet, Self::Mainnet)
        )
    }

    pub const fn is_mainnet(self) -> bool {
        matches!(self, Self::Mainnet)
    }
}

impl Default for Network {
    /// Legacy companion state predates profile selection and was Testnet4.
    /// Keep that migration default fixed so a missing field can never enable
    /// another chain.
    fn default() -> Self {
        Self::Testnet4
    }
}

/// Resolves a CLI base directory to an active-profile-specific data root.
/// Historical Testnet4 data at the base path remains readable for an explicit
/// migration; new profiles always use separate sibling directories.
pub fn profile_data_dir(base: &Path) -> Result<PathBuf> {
    let profile_name = Network::active().name();
    if base.file_name().and_then(|name| name.to_str()) == Some(profile_name) {
        return Ok(base.to_path_buf());
    }
    let direct_state = base.join("admin.json").exists() || base.join("state.json").exists();
    let profiled = base.join(profile_name);
    let profile_state =
        profiled.join("admin.json").exists() || profiled.join("state.json").exists();
    if Network::active() == Network::Testnet4 && direct_state {
        if profile_state {
            return Err(CompanionError::Invalid(format!(
                "both legacy and profile-scoped Testnet4 data exist; resolve {} and {} manually",
                base.display(),
                profiled.display()
            )));
        }
        return Ok(base.to_path_buf());
    }
    Ok(profiled)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AuthorizationPolicy {
    PhoneHardware,
    PhoneServer,
    All,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SpendKind {
    Spend,
    CancelToCold,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SpendTemplate {
    pub id: String,
    pub kind: SpendKind,
    /// Conventional displayed txid, checked against `raw_tx_hex` on import.
    pub txid: String,
    /// Optional PSBT v0 to cross-check against the pinned final transaction.
    #[serde(default)]
    pub psbt_hex: Option<String>,
    /// Exact, fully signed Bitcoin transaction bytes, encoded as hex.
    pub raw_tx_hex: String,
    /// Sum of prevout values, independently established by the operator.
    pub input_value_sats: u64,
    /// Virtual size from the offline signer. Used for fee caps only.
    pub vsize: u32,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RecoveryWatch {
    /// Height where the CSV delay began, from the operator's verified record.
    pub confirmation_height: u32,
    pub delay_blocks: u32,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VaultConfig {
    pub id: String,
    pub label: String,
    pub network: Network,
    pub authorization: AuthorizationPolicy,
    pub phone_pubkey_hex: String,
    pub hardware_pubkey_hex: Option<String>,
    /// Must match the companion's local server signing key.
    pub server_pubkey_hex: String,
    /// Cancellation templates are accepted only when every output is this script.
    pub cold_script_pubkey_hex: String,
    /// Destinations accepted by ordinary pre-signed spend templates.
    pub allowed_script_pubkeys_hex: Vec<String>,
    pub max_amount_sats: u64,
    pub max_fee_sats: u64,
    pub max_fee_rate_sat_vb: u64,
    pub max_cpfp_fee_sats: u64,
    pub templates: Vec<SpendTemplate>,
    /// Optional native-P2WSH recovery policy. Required for cryptographic
    /// validation before observer-assisted cancellation; omitted for watch-only
    /// templates that will never be auto-relayed.
    #[serde(default)]
    pub script_policy: Option<VaultScriptPolicy>,
    pub recovery_watch: Option<RecoveryWatch>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VaultScriptPolicy {
    pub hot_pubkey_hex: String,
    pub unvault_pubkey_hex: String,
    pub cold_pubkey_hex: String,
    pub delay_blocks: u16,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ChainEvent {
    pub network: Network,
    /// Must increase by exactly one; this makes event replay/order explicit.
    pub sequence: u64,
    pub kind: EventKind,
    pub height: Option<u32>,
    pub block_hash: Option<String>,
    pub txids: Vec<String>,
    /// Input spends reported by the signed adapter for watchtower matching.
    #[serde(default)]
    pub spends: Vec<ObservedSpend>,
    /// Present only for the staged, signed reorganization protocol. Omitting
    /// this field preserves the original event encoding and signature domain.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reorg: Option<ReorgAnchors>,
    /// Unix seconds supplied by the source; retained for audit only.
    pub observed_at: u64,
}

/// Versioned anchors for a canonical-chain rollback and replay. The old
/// cursor binds the transition to the tenant's persisted branch state; the
/// fork and target identify the replacement branch selected by the observer.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReorgAnchors {
    pub version: u8,
    pub old_cursor_height: u32,
    pub old_cursor_hash: String,
    pub fork_height: u32,
    pub fork_hash: String,
    pub target_height: u32,
    pub target_hash: String,
}

/// Durable replay marker. `ServiceState.current_height` is the replay cursor;
/// it must never be treated as a completed tip until this marker is cleared.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PendingReorg {
    pub anchors: ReorgAnchors,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ObservedSpend {
    pub previous_txid: String,
    pub previous_vout: u32,
    pub spending_txid: String,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EventKind {
    Mempool,
    Block,
    ReorgStart,
    ReorgCommit,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SignedChainEvent {
    pub event: ChainEvent,
    pub signature_hex: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AuthorizationRequest {
    pub network: Network,
    pub vault_id: String,
    pub template_id: String,
    pub nonce_hex: String,
    pub phone_signature_hex: String,
    pub hardware_signature_hex: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ChallengeRequest {
    pub network: Network,
    pub vault_id: String,
    pub template_id: String,
    pub nonce_hex: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ChallengeReceipt {
    pub network: Network,
    pub vault_id: String,
    pub template_id: String,
    pub nonce_hex: String,
    pub digest_hex: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CpfpBudgetRequest {
    pub network: Network,
    pub vault_id: String,
    pub parent_fee_sats: u64,
    pub parent_vsize: u32,
    pub child_vsize: u32,
    pub target_sat_vb: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CpfpBudgetReceipt {
    pub network: Network,
    pub child_fee_sats: u64,
    pub broadcast: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuthorizationReceipt {
    pub network: Network,
    pub vault_id: String,
    pub template_id: String,
    pub txid: String,
    pub authorization_digest_hex: String,
    pub server_signature_hex: Option<String>,
    /// A manual broadcast/export artifact. The service never broadcasts it.
    pub raw_tx_hex: String,
    pub broadcast: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RecoveryCountdown {
    pub vault_id: String,
    pub current_height: u32,
    pub target_height: u32,
    pub blocks_remaining: u32,
    pub advisory_only: bool,
    /// A chain reorganization occurred after this operator-supplied anchor.
    /// The countdown is informational until the operator rechecks the anchor.
    #[serde(default)]
    pub reorganization_recheck_required: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EventOutcome {
    pub network: Network,
    pub accepted_sequence: u64,
    pub height: Option<u32>,
    pub matching_template_alerts: Vec<String>,
    pub watched_outpoint_alerts: Vec<String>,
    pub recovery_countdowns: Vec<RecoveryCountdown>,
    /// True until a signed `reorg_commit` proves the replay reached its target.
    #[serde(default)]
    pub chain_reorg_pending: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ServiceState {
    pub schema_version: u32,
    /// Pre-profile state omitted this field and is safely interpreted as the
    /// only previously supported network, Testnet4.
    #[serde(default)]
    pub network: Network,
    pub event_signer_pubkey_hex: String,
    pub sequence: u64,
    pub current_height: u32,
    pub last_block_hash: Option<String>,
    /// A durable rollback/replay is in progress. Readers must surface this as
    /// stale until the signed commit event clears it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pending_reorg: Option<PendingReorg>,
    /// RecoveryWatch has no transaction/block identity, so a reorganization
    /// permanently invalidates its old confirmation-height assertion until an
    /// operator explicitly reimports a verified watch.
    #[serde(default)]
    pub recovery_watch_recheck_required: bool,
    pub vaults: BTreeMap<String, VaultConfig>,
    pub used_nonces: BTreeSet<String>,
    pub used_api_nonces: BTreeSet<String>,
    /// Durable auto-cancel actions that were authorized for broadcast but do
    /// not yet have a positive exact-txid acceptance response. Entries written
    /// by older versions also mean pending, so they remain retryable.
    #[serde(default)]
    pub claimed_auto_cancel_actions: BTreeSet<String>,
    /// Actions for which the broadcaster returned the exact pinned txid.
    #[serde(default)]
    pub accepted_auto_cancel_actions: BTreeSet<String>,
    pub last_event: Option<EventOutcome>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WatchedOutpoint {
    pub previous_txid: String,
    pub previous_vout: u32,
    /// Vault IDs and the pinned transactions expected to spend this outpoint.
    pub expected_spends: BTreeMap<String, Vec<String>>,
}

impl Default for ServiceState {
    fn default() -> Self {
        Self {
            schema_version: 1,
            network: Network::active(),
            event_signer_pubkey_hex: String::new(),
            sequence: 0,
            current_height: 0,
            last_block_hash: None,
            pending_reorg: None,
            recovery_watch_recheck_required: false,
            vaults: BTreeMap::new(),
            used_nonces: BTreeSet::new(),
            used_api_nonces: BTreeSet::new(),
            claimed_auto_cancel_actions: BTreeSet::new(),
            accepted_auto_cancel_actions: BTreeSet::new(),
            last_event: None,
        }
    }
}

#[derive(Debug)]
pub struct Store {
    root: PathBuf,
    state: ServiceState,
    api_token: String,
    server_key: SigningKey,
    _writer_lock: Option<WriterLock>,
    writable: bool,
    watched_outpoints: BTreeMap<(String, u32), BTreeMap<String, BTreeSet<String>>>,
}

#[derive(Debug)]
pub(crate) struct WriterLock {
    _file: fs::File,
}

impl WriterLock {
    pub(crate) fn acquire(root: &Path) -> Result<Self> {
        check_private_directory(root)?;
        let path = root.join("writer.lock");
        match fs::symlink_metadata(&path) {
            Ok(metadata) if metadata.file_type().is_file() => {
                #[cfg(unix)]
                {
                    use std::os::unix::fs::PermissionsExt;
                    if metadata.permissions().mode() & 0o777 != 0o600 {
                        return Err(CompanionError::Invalid(
                            "writer lock file must be owner-only (mode 0600)".into(),
                        ));
                    }
                }
            }
            Ok(_) => {
                return Err(CompanionError::Invalid(
                    "writer lock path must be a regular file, not a symlink".into(),
                ));
            }
            Err(error) if error.kind() == io::ErrorKind::NotFound => {}
            Err(error) => return Err(error.into()),
        }
        let mut options = fs::OpenOptions::new();
        options.read(true).write(true).create(true).truncate(false);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        let file = options.open(&path)?;
        let opened_metadata = file.metadata()?;
        let linked_metadata = fs::symlink_metadata(&path)?;
        if !opened_metadata.file_type().is_file() || !linked_metadata.file_type().is_file() {
            return Err(CompanionError::Invalid(
                "writer lock path must be a regular file, not a symlink".into(),
            ));
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::{MetadataExt, PermissionsExt};
            if opened_metadata.permissions().mode() & 0o777 != 0o600 {
                return Err(CompanionError::Invalid(
                    "writer lock file must be owner-only (mode 0600)".into(),
                ));
            }
            if opened_metadata.dev() != linked_metadata.dev()
                || opened_metadata.ino() != linked_metadata.ino()
            {
                return Err(CompanionError::Invalid(
                    "writer lock path changed while it was opened".into(),
                ));
            }
        }
        match file.try_lock() {
            Ok(()) => Ok(Self { _file: file }),
            Err(std::fs::TryLockError::WouldBlock) => Err(CompanionError::Invalid(
                "another writer holds writer.lock".into(),
            )),
            Err(std::fs::TryLockError::Error(error)) => Err(error.into()),
        }
    }
}

impl Store {
    pub fn initialize(root: impl AsRef<Path>, event_signer_pubkey_hex: &str) -> Result<Self> {
        let root = root.as_ref();
        match fs::symlink_metadata(root) {
            Ok(metadata) => {
                if !metadata.file_type().is_dir() {
                    return Err(CompanionError::Invalid(
                        "data directory must be a real directory, not a symlink".into(),
                    ));
                }
                if fs::read_dir(root)?.next().is_some() {
                    return Err(CompanionError::Invalid(
                        "initialization requires a new or empty data directory".into(),
                    ));
                }
            }
            Err(error) if error.kind() == io::ErrorKind::NotFound => fs::create_dir_all(root)?,
            Err(error) => return Err(error.into()),
        }
        restrict_directory(root)?;
        validate_pubkey(event_signer_pubkey_hex)?;
        let writer_lock = WriterLock::acquire(root)?;
        if root.join("state.json").exists()
            || root.join("server.key").exists()
            || root.join("api.token").exists()
        {
            return Err(CompanionError::Invalid(
                "data directory already initialized".into(),
            ));
        }
        let server_key = random_signing_key()?;
        let api_token = random_hex(32)?;
        let state = ServiceState {
            event_signer_pubkey_hex: event_signer_pubkey_hex.to_ascii_lowercase(),
            ..ServiceState::default()
        };
        write_private_file(
            &root.join("server.key"),
            hex::encode(server_key.to_bytes()).as_bytes(),
        )?;
        write_private_file(&root.join("api.token"), api_token.as_bytes())?;
        let state_path = root.join("state.json");
        write_json_atomic(&state_path, &state)?;
        restrict_file(&state_path)?;
        Ok(Self {
            root: root.to_path_buf(),
            state,
            api_token,
            server_key,
            _writer_lock: Some(writer_lock),
            writable: true,
            watched_outpoints: BTreeMap::new(),
        })
    }

    /// Completes tenant provisioning from a server key created at invite time.
    pub(crate) fn initialize_with_existing_server_key(
        root: impl AsRef<Path>,
        event_signer_pubkey_hex: &str,
    ) -> Result<Self> {
        let root = root.as_ref();
        let metadata = fs::symlink_metadata(root)?;
        if !metadata.file_type().is_dir() {
            return Err(CompanionError::Invalid(
                "tenant directory must be a real directory".into(),
            ));
        }
        check_private_directory(root)?;
        validate_pubkey(event_signer_pubkey_hex)?;
        for entry in fs::read_dir(root)? {
            let path = entry?.path();
            if path
                .file_name()
                .is_none_or(|name| name != "server.key" && name != "writer.lock")
            {
                return Err(CompanionError::Invalid(
                    "unclaimed tenant directory contains unexpected files".into(),
                ));
            }
        }
        let writer_lock = WriterLock::acquire(root)?;
        if root.join("state.json").exists() || root.join("api.token").exists() {
            return Err(CompanionError::Invalid(
                "tenant directory is already initialized".into(),
            ));
        }
        let secret = hex::decode(
            String::from_utf8(read_secure_file(&root.join("server.key"), 128)?)
                .map_err(|_| CompanionError::Invalid("invalid tenant server key".into()))?
                .trim(),
        )
        .map_err(|_| CompanionError::Invalid("invalid tenant server key".into()))?;
        let server_key = SigningKey::from_slice(&secret)
            .map_err(|_| CompanionError::Invalid("invalid tenant server key".into()))?;
        let api_token = random_hex(32)?;
        let state = ServiceState {
            event_signer_pubkey_hex: event_signer_pubkey_hex.to_ascii_lowercase(),
            ..ServiceState::default()
        };
        let state_path = root.join("state.json");
        write_private_file(&root.join("api.token"), api_token.as_bytes())?;
        write_json_atomic(&state_path, &state)?;
        restrict_file(&state_path)?;
        Ok(Self {
            root: root.to_path_buf(),
            state,
            api_token,
            server_key,
            _writer_lock: Some(writer_lock),
            writable: true,
            watched_outpoints: BTreeMap::new(),
        })
    }

    pub fn open(root: impl AsRef<Path>) -> Result<Self> {
        Self::load(root.as_ref(), true)
    }

    /// Opens a read-only snapshot without taking the writer lock.
    pub fn open_readonly(root: impl AsRef<Path>) -> Result<Self> {
        Self::load(root.as_ref(), false)
    }

    fn load(root: &Path, writer: bool) -> Result<Self> {
        let metadata = fs::symlink_metadata(root)?;
        if !metadata.file_type().is_dir() {
            return Err(CompanionError::Invalid(
                "data directory must be a real directory, not a symlink".into(),
            ));
        }
        check_private_directory(root)?;
        let writer_lock = if writer {
            Some(WriterLock::acquire(root)?)
        } else {
            None
        };
        let state: ServiceState = serde_json::from_slice(&read_secure_file(
            &root.join("state.json"),
            MAX_STATE_FILE_BYTES,
        )?)?;
        if state.schema_version != 1 || state.network != Network::active() {
            return Err(CompanionError::Invalid(format!(
                "unsupported state schema or profile; companion build is {}",
                Network::active().name()
            )));
        }
        if state.vaults.len() > MAX_VAULTS || state.used_nonces.len() > MAX_USED_NONCES {
            return Err(CompanionError::Invalid(
                "state exceeds configured vault or replay limits".into(),
            ));
        }
        if state.used_api_nonces.len() > MAX_USED_NONCES {
            return Err(CompanionError::Invalid(
                "tenant request replay store exceeds its limit".into(),
            ));
        }
        let auto_cancel_action_count = state
            .claimed_auto_cancel_actions
            .len()
            .saturating_add(state.accepted_auto_cancel_actions.len());
        if auto_cancel_action_count > MAX_AUTO_CANCEL_ACTIONS
            || state
                .claimed_auto_cancel_actions
                .iter()
                .any(|action_id| !is_lowercase_sha256_hex(action_id))
            || state
                .accepted_auto_cancel_actions
                .iter()
                .any(|action_id| !is_lowercase_sha256_hex(action_id))
            || state
                .claimed_auto_cancel_actions
                .iter()
                .any(|action_id| state.accepted_auto_cancel_actions.contains(action_id))
        {
            return Err(CompanionError::Invalid(
                "persisted auto-cancel action state is invalid or exceeds its limit".into(),
            ));
        }
        for (id, vault) in &state.vaults {
            if id != &vault.id {
                return Err(CompanionError::Invalid(
                    "vault storage key does not match vault id".into(),
                ));
            }
        }
        for nonce in &state.used_nonces {
            let bytes = hex::decode(nonce)
                .map_err(|_| CompanionError::Invalid("invalid nonce in state".into()))?;
            if !(16..=64).contains(&bytes.len()) {
                return Err(CompanionError::Invalid(
                    "invalid nonce length in state".into(),
                ));
            }
        }
        for nonce in &state.used_api_nonces {
            let bytes = hex::decode(nonce)
                .map_err(|_| CompanionError::Invalid("invalid API nonce in state".into()))?;
            if !(16..=64).contains(&bytes.len()) {
                return Err(CompanionError::Invalid(
                    "invalid API nonce length in state".into(),
                ));
            }
        }
        if let Some(hash) = &state.last_block_hash {
            validate_txid(hash)?;
        }
        if let Some(pending) = &state.pending_reorg {
            validate_reorg_anchors(&pending.anchors)?;
            if pending.anchors.version != 1
                || state.current_height < pending.anchors.fork_height
                || state.current_height > pending.anchors.target_height
                || (state.current_height == pending.anchors.fork_height
                    && state
                        .last_block_hash
                        .as_deref()
                        .is_none_or(|hash| !hash.eq_ignore_ascii_case(&pending.anchors.fork_hash)))
            {
                return Err(CompanionError::Invalid(
                    "persisted reorganization cursor is outside its validated anchors".into(),
                ));
            }
        }
        if let Some(event) = &state.last_event {
            if event.accepted_sequence != state.sequence
                || event.height != Some(state.current_height)
                || event.chain_reorg_pending != state.pending_reorg.is_some()
            {
                return Err(CompanionError::Invalid(
                    "last event does not match persisted sequence or height".into(),
                ));
            }
        } else if state.sequence != 0 {
            return Err(CompanionError::Invalid(
                "persisted event sequence has no last event".into(),
            ));
        }
        let secret = hex::decode(
            String::from_utf8(read_secure_file(&root.join("server.key"), 128)?)
                .map_err(|_| CompanionError::Invalid("invalid server key file".into()))?
                .trim(),
        )
        .map_err(|_| CompanionError::Invalid("invalid server key file".into()))?;
        let server_key = SigningKey::from_slice(&secret)
            .map_err(|_| CompanionError::Invalid("invalid server key file".into()))?;
        let api_token = String::from_utf8(read_secure_file(&root.join("api.token"), 128)?)
            .map_err(|_| CompanionError::Invalid("invalid API token file".into()))?
            .trim()
            .to_owned();
        if api_token.len() != 64 || !api_token.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(CompanionError::Invalid("invalid API token file".into()));
        }
        validate_pubkey(&state.event_signer_pubkey_hex)?;
        let mut store = Self {
            root: root.to_path_buf(),
            state,
            api_token,
            server_key,
            _writer_lock: writer_lock,
            writable: writer,
            watched_outpoints: BTreeMap::new(),
        };
        for vault in store.state.vaults.values() {
            store.validate_vault(vault)?;
        }
        store.rebuild_watchpoints()?;
        Ok(store)
    }

    pub fn api_token(&self) -> &str {
        &self.api_token
    }
    pub fn state(&self) -> &ServiceState {
        &self.state
    }

    /// Durably records an auto-cancel action before broadcast. Pending actions
    /// remain retryable, including legacy claims whose broadcast result may
    /// have been interrupted or ambiguous. Only an action with a persisted
    /// exact-txid acceptance record is suppressed.
    pub fn claim_auto_cancel_action(&mut self, action_id: &str) -> Result<bool> {
        self.require_writable()?;
        if !is_lowercase_sha256_hex(action_id) {
            return Err(CompanionError::Invalid(
                "auto-cancel action ID must be a lowercase SHA-256 digest".into(),
            ));
        }
        if self.state.accepted_auto_cancel_actions.contains(action_id) {
            return Ok(false);
        }
        if self.state.claimed_auto_cancel_actions.contains(action_id) {
            return Ok(true);
        }
        if self
            .state
            .claimed_auto_cancel_actions
            .len()
            .saturating_add(self.state.accepted_auto_cancel_actions.len())
            >= MAX_AUTO_CANCEL_ACTIONS
        {
            return Err(CompanionError::Policy(
                "auto-cancel action store reached its hard limit".into(),
            ));
        }
        self.state
            .claimed_auto_cancel_actions
            .insert(action_id.to_owned());
        if let Err(error) = self.persist() {
            self.state.claimed_auto_cancel_actions.remove(action_id);
            return Err(error);
        }
        Ok(true)
    }

    /// Records a broadcaster's exact-txid acceptance after the cancellation
    /// transaction has passed all local checks and the Electrum reply matched
    /// its pinned txid. On write failure, the action remains pending so a later
    /// poll can safely retry the same signed transaction.
    pub fn accept_auto_cancel_action(&mut self, action_id: &str) -> Result<()> {
        self.require_writable()?;
        if !is_lowercase_sha256_hex(action_id) {
            return Err(CompanionError::Invalid(
                "auto-cancel action ID must be a lowercase SHA-256 digest".into(),
            ));
        }
        if self.state.accepted_auto_cancel_actions.contains(action_id) {
            return Ok(());
        }
        if !self.state.claimed_auto_cancel_actions.remove(action_id) {
            return Err(CompanionError::Invalid(
                "cannot accept an auto-cancel action without a pending claim".into(),
            ));
        }
        self.state
            .accepted_auto_cancel_actions
            .insert(action_id.to_owned());
        if let Err(error) = self.persist() {
            self.state.accepted_auto_cancel_actions.remove(action_id);
            self.state
                .claimed_auto_cancel_actions
                .insert(action_id.to_owned());
            return Err(error);
        }
        Ok(())
    }
    pub fn server_pubkey_hex(&self) -> String {
        hex::encode(
            self.server_key
                .verifying_key()
                .to_sec1_point(true)
                .as_bytes(),
        )
    }
    pub fn root(&self) -> &Path {
        &self.root
    }

    pub fn watched_outpoints(&self) -> Vec<WatchedOutpoint> {
        self.watched_outpoints
            .iter()
            .map(|((previous_txid, previous_vout), vaults)| WatchedOutpoint {
                previous_txid: previous_txid.clone(),
                previous_vout: *previous_vout,
                expected_spends: vaults
                    .iter()
                    .map(|(vault_id, txids)| (vault_id.clone(), txids.iter().cloned().collect()))
                    .collect(),
            })
            .collect()
    }

    pub fn add_vault(&mut self, vault: VaultConfig) -> Result<()> {
        self.require_writable()?;
        self.validate_vault(&vault)?;
        if self.state.vaults.len() >= MAX_VAULTS {
            return Err(CompanionError::Invalid("vault count limit reached".into()));
        }
        if self.state.vaults.contains_key(&vault.id) {
            return Err(CompanionError::Invalid("vault id already exists".into()));
        }
        let id = vault.id.clone();
        self.state.vaults.insert(id.clone(), vault);
        if let Err(error) = self.rebuild_watchpoints() {
            self.state.vaults.remove(&id);
            return Err(error);
        }
        if let Err(error) = self.persist() {
            self.state.vaults.remove(&id);
            self.rebuild_watchpoints()?;
            return Err(error);
        }
        Ok(())
    }

    fn validate_vault(&self, vault: &VaultConfig) -> Result<()> {
        validate_vault_config(vault, &self.server_pubkey_hex())
    }

    pub fn authorize(&mut self, request: AuthorizationRequest) -> Result<AuthorizationReceipt> {
        self.require_writable()?;
        if request.network != Network::active() {
            return Err(CompanionError::Invalid(format!(
                "authorization belongs to {}, active profile is {}",
                request.network.name(),
                Network::active().name()
            )));
        }
        let vault = self
            .state
            .vaults
            .get(&request.vault_id)
            .ok_or_else(|| CompanionError::Invalid("unknown vault".into()))?
            .clone();
        let template = vault
            .templates
            .iter()
            .find(|t| t.id == request.template_id)
            .ok_or_else(|| CompanionError::Invalid("unknown pinned transaction template".into()))?
            .clone();
        let nonce = hex::decode(&request.nonce_hex)
            .map_err(|_| CompanionError::Invalid("nonce must be hex".into()))?;
        if nonce.len() < 16 || nonce.len() > 64 {
            return Err(CompanionError::Invalid(
                "nonce must be 16..=64 bytes".into(),
            ));
        }
        let nonce_hex = hex::encode(&nonce);
        if self.state.used_nonces.contains(&nonce_hex) {
            return Err(CompanionError::Replay);
        }
        if self.state.used_nonces.len() >= MAX_USED_NONCES {
            return Err(CompanionError::Policy(
                "authorization replay store reached its hard limit; refusing new authorizations"
                    .into(),
            ));
        }
        let digest = authorization_digest(&vault, &template, &nonce)?;
        verify_signature(
            &vault.phone_pubkey_hex,
            &request.phone_signature_hex,
            &digest,
        )?;
        match vault.authorization {
            AuthorizationPolicy::PhoneHardware => verify_hardware(&vault, &request, &digest)?,
            AuthorizationPolicy::PhoneServer => {}
            AuthorizationPolicy::All => verify_hardware(&vault, &request, &digest)?,
        }
        let server_signature_hex = match vault.authorization {
            AuthorizationPolicy::PhoneHardware => None,
            AuthorizationPolicy::PhoneServer | AuthorizationPolicy::All => {
                let sig: Signature = self
                    .server_key
                    .sign_prehash(&digest)
                    .map_err(|_| CompanionError::Crypto)?;
                Some(hex::encode(sig.to_bytes()))
            }
        };
        self.state.used_nonces.insert(nonce_hex.clone());
        if let Err(error) = self.persist() {
            self.state.used_nonces.remove(&nonce_hex);
            return Err(error);
        }
        let txid = template.txid.to_ascii_lowercase();
        Ok(AuthorizationReceipt {
            network: Network::active(),
            vault_id: vault.id,
            template_id: template.id,
            txid,
            authorization_digest_hex: hex::encode(digest),
            server_signature_hex,
            raw_tx_hex: template.raw_tx_hex,
            broadcast: false,
        })
    }

    pub fn accept_event(&mut self, signed: SignedChainEvent) -> Result<EventOutcome> {
        self.require_writable()?;
        verify_event_signature(&self.state.event_signer_pubkey_hex, &signed)?;
        let event = signed.event;
        if event.network != Network::active() {
            return Err(CompanionError::Invalid(format!(
                "event is not for active {} profile",
                Network::active().name()
            )));
        }
        if event.sequence
            != self
                .state
                .sequence
                .checked_add(1)
                .ok_or_else(|| CompanionError::Invalid("event sequence exhausted".into()))?
        {
            return Err(CompanionError::Replay);
        }
        if event.txids.len() > MAX_EVENT_TXIDS {
            return Err(CompanionError::Invalid("too many txids in event".into()));
        }
        if event.spends.len() > MAX_EVENT_SPENDS {
            return Err(CompanionError::Invalid(
                "too many input spends in event".into(),
            ));
        }
        let mut unique = BTreeSet::new();
        for txid in &event.txids {
            validate_txid(txid)?;
            if !unique.insert(txid.to_ascii_lowercase()) {
                return Err(CompanionError::Invalid("duplicate txid in event".into()));
            }
        }
        let mut unique_spends = BTreeSet::new();
        for spend in &event.spends {
            validate_txid(&spend.previous_txid)?;
            validate_txid(&spend.spending_txid)?;
            if !event
                .txids
                .iter()
                .any(|txid| txid.eq_ignore_ascii_case(&spend.spending_txid))
            {
                return Err(CompanionError::Invalid(
                    "spending txid must also appear in event txids".into(),
                ));
            }
            let key = (
                spend.previous_txid.to_ascii_lowercase(),
                spend.previous_vout,
                spend.spending_txid.to_ascii_lowercase(),
            );
            if !unique_spends.insert(key) {
                return Err(CompanionError::Invalid(
                    "duplicate input spend in event".into(),
                ));
            }
        }
        let mut next_height = self.state.current_height;
        let mut next_block_hash = self.state.last_block_hash.clone();
        let mut next_pending_reorg = self.state.pending_reorg.clone();
        match event.kind {
            EventKind::Block => {
                let height = event
                    .height
                    .ok_or_else(|| CompanionError::Invalid("block event requires height".into()))?;
                let hash = event.block_hash.as_deref().ok_or_else(|| {
                    CompanionError::Invalid("block event requires block hash".into())
                })?;
                validate_txid(hash)?;
                if height <= self.state.current_height {
                    return Err(CompanionError::Replay);
                }
                if let Some(pending) = &self.state.pending_reorg {
                    if event.reorg.as_ref() != Some(&pending.anchors)
                        || height > pending.anchors.target_height
                        || (height == pending.anchors.target_height
                            && !hash.eq_ignore_ascii_case(&pending.anchors.target_hash))
                    {
                        return Err(CompanionError::Invalid(
                            "reorganization replay block is not bound to its signed target".into(),
                        ));
                    }
                } else if event.reorg.is_some() {
                    return Err(CompanionError::Invalid(
                        "block event must not carry reorganization anchors".into(),
                    ));
                }
                next_height = height;
                next_block_hash = Some(hash.to_ascii_lowercase());
            }
            EventKind::Mempool => {
                if self.state.pending_reorg.is_some() {
                    return Err(CompanionError::Invalid(
                        "mempool events are paused during reorganization replay".into(),
                    ));
                }
                if event.reorg.is_some() {
                    return Err(CompanionError::Invalid(
                        "mempool event must not carry reorganization anchors".into(),
                    ));
                }
                if event.height.is_some() || event.block_hash.is_some() {
                    return Err(CompanionError::Invalid(
                        "mempool event must not claim a block".into(),
                    ));
                }
            }
            EventKind::ReorgStart => {
                let anchors = event.reorg.as_ref().ok_or_else(|| {
                    CompanionError::Invalid("reorg start requires signed anchors".into())
                })?;
                validate_reorg_anchors(anchors)?;
                if !event.txids.is_empty() || !event.spends.is_empty() {
                    return Err(CompanionError::Invalid(
                        "reorg start must not report transactions or spends".into(),
                    ));
                }
                let persisted_cursor_hash = match self.state.last_block_hash.as_deref() {
                    Some(hash) => hash.to_owned(),
                    None if self.state.current_height == 0 => {
                        chain::headers::BlockHeader::active_genesis()
                            .hash()
                            .to_display_hex()
                    }
                    None => {
                        return Err(CompanionError::Invalid(
                            "persisted tenant cursor has no block hash".into(),
                        ));
                    }
                };
                if anchors.old_cursor_height != self.state.current_height
                    || !persisted_cursor_hash.eq_ignore_ascii_case(&anchors.old_cursor_hash)
                    || anchors.fork_height > self.state.current_height
                    || (anchors.fork_height == self.state.current_height
                        && !anchors
                            .fork_hash
                            .eq_ignore_ascii_case(&persisted_cursor_hash))
                {
                    return Err(CompanionError::Invalid(
                        "reorg start does not match the persisted tenant cursor".into(),
                    ));
                }
                let rollback_height = self.state.current_height.min(anchors.fork_height);
                let rollback_hash = if self.state.current_height > anchors.fork_height {
                    anchors.fork_hash.as_str()
                } else {
                    persisted_cursor_hash.as_str()
                };
                if event.height != Some(rollback_height)
                    || event
                        .block_hash
                        .as_deref()
                        .is_none_or(|hash| !hash.eq_ignore_ascii_case(rollback_hash))
                {
                    return Err(CompanionError::Invalid(
                        "reorg start event does not name its rollback cursor".into(),
                    ));
                }
                next_height = rollback_height;
                next_block_hash = Some(rollback_hash.to_ascii_lowercase());
                next_pending_reorg = Some(PendingReorg {
                    anchors: anchors.clone(),
                });
            }
            EventKind::ReorgCommit => {
                let anchors = event.reorg.as_ref().ok_or_else(|| {
                    CompanionError::Invalid("reorg commit requires signed anchors".into())
                })?;
                validate_reorg_anchors(anchors)?;
                let Some(pending) = &self.state.pending_reorg else {
                    return Err(CompanionError::Invalid(
                        "reorg commit has no pending reorganization".into(),
                    ));
                };
                if &pending.anchors != anchors
                    || self.state.current_height != anchors.target_height
                    || self
                        .state
                        .last_block_hash
                        .as_deref()
                        .is_none_or(|hash| !hash.eq_ignore_ascii_case(&anchors.target_hash))
                    || event.height != Some(anchors.target_height)
                    || event
                        .block_hash
                        .as_deref()
                        .is_none_or(|hash| !hash.eq_ignore_ascii_case(&anchors.target_hash))
                    || !event.txids.is_empty()
                    || !event.spends.is_empty()
                {
                    return Err(CompanionError::Invalid(
                        "reorg commit does not match the completed replay target".into(),
                    ));
                }
                next_pending_reorg = None;
            }
        }
        let mut alerts = Vec::new();
        for (vault_id, vault) in &self.state.vaults {
            for template in &vault.templates {
                if event
                    .txids
                    .iter()
                    .any(|seen| seen.eq_ignore_ascii_case(&template.txid))
                {
                    let txid = template.txid.to_ascii_lowercase();
                    if alerts.len() >= MAX_EVENT_ALERTS {
                        return Err(CompanionError::Invalid(
                            "event alert count exceeds limit".into(),
                        ));
                    }
                    alerts.push(format!(
                        "vault={vault_id};template={};kind={:?};txid={txid}",
                        template.id, template.kind
                    ));
                }
            }
        }
        let mut watched_outpoint_alerts = Vec::new();
        for spend in &event.spends {
            let outpoint = (
                spend.previous_txid.to_ascii_lowercase(),
                spend.previous_vout,
            );
            if let Some(vaults) = self.watched_outpoints.get(&outpoint) {
                for (vault_id, expected_txids) in vaults {
                    let expected =
                        expected_txids.contains(&spend.spending_txid.to_ascii_lowercase());
                    if watched_outpoint_alerts.len() >= MAX_EVENT_ALERTS {
                        return Err(CompanionError::Invalid(
                            "watched outpoint alert count exceeds limit".into(),
                        ));
                    }
                    watched_outpoint_alerts.push(format!(
                        "vault={vault_id};outpoint={}:{};spending_txid={};expected_template={expected}",
                        outpoint.0,
                        outpoint.1,
                        spend.spending_txid.to_ascii_lowercase()
                    ));
                }
            }
        }
        let old_height = self.state.current_height;
        let old_block_hash = self.state.last_block_hash.clone();
        let old_sequence = self.state.sequence;
        let old_last_event = self.state.last_event.clone();
        let old_pending_reorg = self.state.pending_reorg.clone();
        let old_recovery_watch_recheck_required = self.state.recovery_watch_recheck_required;
        self.state.current_height = next_height;
        self.state.last_block_hash = next_block_hash;
        self.state.sequence = event.sequence;
        self.state.pending_reorg = next_pending_reorg.clone();
        if matches!(event.kind, EventKind::ReorgStart) {
            self.state.recovery_watch_recheck_required = true;
        }
        let recovery_countdowns = self.recovery_countdowns_at(next_height);
        let outcome = EventOutcome {
            network: Network::active(),
            accepted_sequence: event.sequence,
            height: Some(next_height),
            matching_template_alerts: alerts,
            watched_outpoint_alerts,
            recovery_countdowns,
            chain_reorg_pending: next_pending_reorg.is_some(),
        };
        self.state.last_event = Some(outcome.clone());
        if let Err(error) = self.persist() {
            self.state.current_height = old_height;
            self.state.last_block_hash = old_block_hash;
            self.state.sequence = old_sequence;
            self.state.last_event = old_last_event;
            self.state.pending_reorg = old_pending_reorg;
            self.state.recovery_watch_recheck_required = old_recovery_watch_recheck_required;
            return Err(error);
        }
        Ok(outcome)
    }

    pub fn recovery_countdowns(&self) -> Vec<RecoveryCountdown> {
        self.recovery_countdowns_at(self.state.current_height)
    }

    fn recovery_countdowns_at(&self, current_height: u32) -> Vec<RecoveryCountdown> {
        self.state
            .vaults
            .values()
            .filter_map(|vault| {
                vault.recovery_watch.as_ref().map(|watch| {
                    let target = watch.confirmation_height.saturating_add(watch.delay_blocks);
                    RecoveryCountdown {
                        vault_id: vault.id.clone(),
                        current_height,
                        target_height: target,
                        blocks_remaining: target.saturating_sub(current_height),
                        advisory_only: true,
                        reorganization_recheck_required: self.state.recovery_watch_recheck_required,
                    }
                })
            })
            .collect()
    }

    pub(crate) fn persist(&self) -> Result<()> {
        self.require_writable()?;
        write_json_atomic(&self.root.join("state.json"), &self.state)?;
        restrict_file(&self.root.join("state.json"))?;
        Ok(())
    }

    fn require_writable(&self) -> Result<()> {
        if self.writable {
            Ok(())
        } else {
            Err(CompanionError::Invalid(
                "read-only store cannot perform writes".into(),
            ))
        }
    }

    fn rebuild_watchpoints(&mut self) -> Result<()> {
        let mut watchpoints: BTreeMap<(String, u32), BTreeMap<String, BTreeSet<String>>> =
            BTreeMap::new();
        for (vault_id, vault) in &self.state.vaults {
            for template in &vault.templates {
                let raw = hex::decode(&template.raw_tx_hex).map_err(|_| {
                    CompanionError::Invalid("template transaction must be hex".into())
                })?;
                let tx = Transaction::parse(&raw)
                    .map_err(|e| CompanionError::Invalid(format!("invalid transaction: {e}")))?;
                let expected_txid = template.txid.to_ascii_lowercase();
                for input in &tx.inputs {
                    let outpoint = (
                        input.previous_output.txid.to_display_hex(),
                        input.previous_output.vout,
                    );
                    watchpoints
                        .entry(outpoint)
                        .or_default()
                        .entry(vault_id.clone())
                        .or_default()
                        .insert(expected_txid.clone());
                    if watchpoints.len() > MAX_WATCHED_OUTPOINTS {
                        return Err(CompanionError::Invalid(
                            "watched outpoint count exceeds limit".into(),
                        ));
                    }
                }
            }
        }
        self.watched_outpoints = watchpoints;
        Ok(())
    }
}

pub fn authorization_digest(
    vault: &VaultConfig,
    template: &SpendTemplate,
    nonce: &[u8],
) -> Result<[u8; 32]> {
    if vault.network != Network::active() {
        return Err(CompanionError::Invalid(format!(
            "vault belongs to {}, active profile is {}",
            vault.network.name(),
            Network::active().name()
        )));
    }
    validate_txid(&template.txid)?;
    let mut h = Sha256::new();
    h.update(DOMAIN_AUTH);
    update_profile_domain(&mut h);
    h.update((vault.id.len() as u32).to_be_bytes());
    h.update(vault.id.as_bytes());
    h.update((template.id.len() as u32).to_be_bytes());
    h.update(template.id.as_bytes());
    h.update([match template.kind {
        SpendKind::Spend => 1,
        SpendKind::CancelToCold => 2,
    }]);
    h.update(hex::decode(&template.txid).map_err(|_| CompanionError::Crypto)?);
    h.update(Sha256::digest(hex::decode(&template.raw_tx_hex).map_err(
        |_| CompanionError::Invalid("template tx is not hex".into()),
    )?));
    h.update(template.input_value_sats.to_be_bytes());
    h.update(template.vsize.to_be_bytes());
    h.update((nonce.len() as u16).to_be_bytes());
    h.update(nonce);
    Ok(h.finalize().into())
}

pub fn event_digest(event: &ChainEvent) -> Result<[u8; 32]> {
    if event.network != Network::active() {
        return Err(CompanionError::Invalid(format!(
            "only the active {} profile is accepted",
            Network::active().name()
        )));
    }
    let bytes = serde_json::to_vec(event)?;
    let mut h = Sha256::new();
    h.update(DOMAIN_EVENT);
    update_profile_domain(&mut h);
    h.update(bytes);
    Ok(h.finalize().into())
}

pub fn sign_event(event: &ChainEvent, signing_key_hex: &str) -> Result<SignedChainEvent> {
    let raw = hex::decode(signing_key_hex)
        .map_err(|_| CompanionError::Invalid("event signing key must be hex".into()))?;
    let key = SigningKey::from_slice(&raw)
        .map_err(|_| CompanionError::Invalid("invalid event signing key".into()))?;
    let digest = event_digest(event)?;
    let signature: Signature = key
        .sign_prehash(&digest)
        .map_err(|_| CompanionError::Crypto)?;
    Ok(SignedChainEvent {
        event: event.clone(),
        signature_hex: hex::encode(signature.to_bytes()),
    })
}

pub fn sign_event_with_client_signer(
    event: &ChainEvent,
    signer: &impl ClientSigner,
) -> Result<SignedChainEvent> {
    let digest = event_digest(event)?;
    let signature_hex = hex::encode(signer.sign_digest(digest)?);
    let public_key_hex = hex::encode(signer.public_key_sec1());
    verify_signature(&public_key_hex, &signature_hex, &digest)?;
    Ok(SignedChainEvent {
        event: event.clone(),
        signature_hex,
    })
}

pub fn verify_event_signature(pubkey_hex: &str, signed: &SignedChainEvent) -> Result<()> {
    let digest = event_digest(&signed.event)?;
    verify_signature(pubkey_hex, &signed.signature_hex, &digest)
}

pub fn cpfp_child_fee(
    parent_fee_sats: u64,
    parent_vsize: u32,
    child_vsize: u32,
    target_sat_vb: u64,
    max_rate_sat_vb: u64,
    max_cpfp_fee_sats: u64,
) -> Result<u64> {
    if child_vsize == 0 || parent_vsize == 0 || target_sat_vb == 0 {
        return Err(CompanionError::Invalid(
            "package sizes and target rate must be positive".into(),
        ));
    }
    if target_sat_vb > max_rate_sat_vb {
        return Err(CompanionError::Policy(
            "CPFP target exceeds configured fee-rate cap".into(),
        ));
    }
    let package_vsize = u128::from(parent_vsize) + u128::from(child_vsize);
    let required = package_vsize
        .checked_mul(u128::from(target_sat_vb))
        .ok_or_else(|| CompanionError::Invalid("CPFP fee overflow".into()))?;
    let child_fee = required.saturating_sub(u128::from(parent_fee_sats));
    let child_fee = u64::try_from(child_fee)
        .map_err(|_| CompanionError::Policy("CPFP fee does not fit policy range".into()))?;
    if child_fee > max_cpfp_fee_sats {
        return Err(CompanionError::Policy(
            "CPFP fee exceeds configured absolute cap".into(),
        ));
    }
    Ok(child_fee)
}

/// Performs the same pure policy and transaction-template checks used by
/// [`Store::add_vault`], without creating a store or writing any files.
/// `server_pubkey_hex` is the per-tenant server key pinned by the invitation.
pub fn validate_vault_config(vault: &VaultConfig, server_pubkey_hex: &str) -> Result<()> {
    validate_id(&vault.id)?;
    if vault.network != Network::active() {
        return Err(CompanionError::Invalid(format!(
            "vault network must match the active {} profile",
            Network::active().name()
        )));
    }
    if vault.label.is_empty() || vault.label.len() > 96 || vault.label.chars().any(char::is_control)
    {
        return Err(CompanionError::Invalid("invalid vault label".into()));
    }
    let expected_server_key = canonical_pubkey_hex(server_pubkey_hex)?;
    let phone_key = canonical_pubkey_hex(&vault.phone_pubkey_hex)?;
    let vault_server_key = canonical_pubkey_hex(&vault.server_pubkey_hex)?;
    if vault_server_key != expected_server_key {
        return Err(CompanionError::Invalid(
            "vault server key does not match invited tenant key".into(),
        ));
    }
    if phone_key == expected_server_key {
        return Err(CompanionError::Invalid(
            "phone and server authorization keys must be distinct".into(),
        ));
    }
    let hardware_key = match vault.hardware_pubkey_hex.as_deref() {
        Some(hardware_key) => {
            let normalized = canonical_pubkey_hex(hardware_key)?;
            if normalized == phone_key || normalized == expected_server_key {
                return Err(CompanionError::Invalid(
                    "phone, hardware, and server keys must be distinct".into(),
                ));
            }
            Some(normalized)
        }
        None => None,
    };
    if matches!(
        vault.authorization,
        AuthorizationPolicy::PhoneHardware | AuthorizationPolicy::All
    ) && hardware_key.is_none()
    {
        return Err(CompanionError::Invalid(
            "hardware key required by authorization policy".into(),
        ));
    }
    let cold = decode_script(&vault.cold_script_pubkey_hex)?;
    if cold.is_empty() || cold.len() > 10_000 {
        return Err(CompanionError::Invalid("invalid cold script".into()));
    }
    if vault.max_amount_sats == 0
        || vault.max_fee_sats == 0
        || vault.max_fee_rate_sat_vb == 0
        || vault.max_cpfp_fee_sats > vault.max_fee_sats
    {
        return Err(CompanionError::Invalid(
            "invalid or inconsistent vault fee/amount caps".into(),
        ));
    }
    if vault.templates.is_empty() || vault.templates.len() > 256 {
        return Err(CompanionError::Invalid(
            "vault requires 1..=256 pinned templates".into(),
        ));
    }
    if let Some(script_policy) = &vault.script_policy {
        let hot = canonical_pubkey_hex(&script_policy.hot_pubkey_hex)?;
        let unvault = canonical_pubkey_hex(&script_policy.unvault_pubkey_hex)?;
        let cold_key = canonical_pubkey_hex(&script_policy.cold_pubkey_hex)?;
        if hot == unvault || hot == cold_key || unvault == cold_key {
            return Err(CompanionError::Invalid(
                "vault script hot, unvault, and cold keys must be distinct".into(),
            ));
        }
        let hot: [u8; 33] = hex::decode(hot)
            .map_err(|_| CompanionError::Invalid("invalid vault hot key".into()))?
            .try_into()
            .map_err(|_| CompanionError::Invalid("invalid vault hot key length".into()))?;
        let unvault: [u8; 33] = hex::decode(unvault)
            .map_err(|_| CompanionError::Invalid("invalid vault unvault key".into()))?
            .try_into()
            .map_err(|_| CompanionError::Invalid("invalid vault unvault key length".into()))?;
        let cold_key: [u8; 33] = hex::decode(cold_key)
            .map_err(|_| CompanionError::Invalid("invalid vault cold key".into()))?
            .try_into()
            .map_err(|_| CompanionError::Invalid("invalid vault cold key length".into()))?;
        let cold_script = decode_script(&vault.cold_script_pubkey_hex)?;
        let destinations = vault
            .allowed_script_pubkeys_hex
            .iter()
            .map(|script| decode_script(script))
            .collect::<Result<Vec<_>>>()?;
        vault::RecoveryVaultPolicy::new(
            hot,
            unvault,
            cold_key,
            script_policy.delay_blocks,
            cold_script,
            destinations,
            vault.max_amount_sats,
            vault.max_fee_sats,
            vault.max_fee_rate_sat_vb,
        )
        .map_err(|error| {
            CompanionError::Invalid(format!("invalid vault script policy: {error}"))
        })?;
    }
    let mut ids = BTreeSet::new();
    for template in &vault.templates {
        validate_id(&template.id)?;
        if !ids.insert(template.id.as_str()) {
            return Err(CompanionError::Invalid("duplicate template id".into()));
        }
        validate_template(vault, template)?;
    }
    if let Some(watch) = &vault.recovery_watch
        && (watch.delay_blocks == 0
            || watch
                .confirmation_height
                .checked_add(watch.delay_blocks)
                .is_none())
    {
        return Err(CompanionError::Invalid("invalid recovery delay".into()));
    }
    if let (Some(watch), Some(script_policy)) = (&vault.recovery_watch, &vault.script_policy)
        && watch.delay_blocks != u32::from(script_policy.delay_blocks)
    {
        return Err(CompanionError::Invalid(
            "recovery countdown delay must match the native-P2WSH CSV delay".into(),
        ));
    }
    Ok(())
}

pub fn verify_signature(pubkey_hex: &str, signature_hex: &str, digest: &[u8; 32]) -> Result<()> {
    let pubkey = hex::decode(pubkey_hex)
        .map_err(|_| CompanionError::Invalid("public key must be hex".into()))?;
    let key = VerifyingKey::from_sec1_bytes(&pubkey)
        .map_err(|_| CompanionError::Invalid("invalid secp256k1 public key".into()))?;
    let raw = hex::decode(signature_hex)
        .map_err(|_| CompanionError::Invalid("signature must be hex".into()))?;
    let signature = Signature::from_slice(&raw)
        .map_err(|_| CompanionError::Invalid("invalid ECDSA signature".into()))?;
    if signature.normalize_s() != signature {
        return Err(CompanionError::Invalid(
            "ECDSA signature must use canonical low-S form".into(),
        ));
    }
    key.verify_prehash(digest, &signature)
        .map_err(|_| CompanionError::Crypto)
}

pub fn canonical_pubkey_hex(value: &str) -> Result<String> {
    let raw =
        hex::decode(value).map_err(|_| CompanionError::Invalid("public key must be hex".into()))?;
    let key = VerifyingKey::from_sec1_bytes(&raw)
        .map_err(|_| CompanionError::Invalid("invalid secp256k1 public key".into()))?;
    Ok(hex::encode(key.to_sec1_point(true).as_bytes()))
}

fn verify_hardware(
    vault: &VaultConfig,
    request: &AuthorizationRequest,
    digest: &[u8; 32],
) -> Result<()> {
    let pubkey = vault
        .hardware_pubkey_hex
        .as_deref()
        .ok_or_else(|| CompanionError::Invalid("hardware key is not configured".into()))?;
    let signature = request
        .hardware_signature_hex
        .as_deref()
        .ok_or(CompanionError::Unauthorized)?;
    verify_signature(pubkey, signature, digest)
}

fn validate_template(vault: &VaultConfig, template: &SpendTemplate) -> Result<()> {
    if template.raw_tx_hex.len() > MAX_RAW_TX_BYTES * 2 || template.vsize == 0 {
        return Err(CompanionError::Invalid(
            "template transaction exceeds limits or has zero vsize".into(),
        ));
    }
    let raw = hex::decode(&template.raw_tx_hex)
        .map_err(|_| CompanionError::Invalid("template transaction must be hex".into()))?;
    if raw.is_empty() || raw.len() > MAX_RAW_TX_BYTES {
        return Err(CompanionError::Invalid(
            "template transaction exceeds size limit".into(),
        ));
    }
    let tx = Transaction::parse(&raw)
        .map_err(|e| CompanionError::Invalid(format!("invalid transaction: {e}")))?;
    let mut seen_inputs = BTreeSet::new();
    for input in &tx.inputs {
        let outpoint = (
            input.previous_output.txid.to_display_hex(),
            input.previous_output.vout,
        );
        if outpoint.0 == "00".repeat(32) && outpoint.1 == u32::MAX {
            return Err(CompanionError::Invalid(
                "vault template cannot spend a coinbase input".into(),
            ));
        }
        if !seen_inputs.insert(outpoint) {
            return Err(CompanionError::Invalid(
                "transaction contains a duplicate input".into(),
            ));
        }
    }
    validate_txid(&template.txid)?;
    if !tx
        .txid
        .to_display_hex()
        .eq_ignore_ascii_case(&template.txid)
    {
        return Err(CompanionError::Invalid(
            "template txid does not match transaction bytes".into(),
        ));
    }
    if let Some(psbt_hex) = &template.psbt_hex {
        validate_psbt_for_transaction(psbt_hex, &template.raw_tx_hex)?;
    }
    let mut output_total = 0u64;
    let cold = decode_script(&vault.cold_script_pubkey_hex)?;
    let allowed: Vec<Vec<u8>> = vault
        .allowed_script_pubkeys_hex
        .iter()
        .map(|s| decode_script(s))
        .collect::<Result<_>>()?;
    if allowed.is_empty() || allowed.len() > 32 {
        return Err(CompanionError::Invalid(
            "vault requires 1..=32 destination scripts".into(),
        ));
    }
    for output in &tx.outputs {
        output_total = output_total
            .checked_add(output.value_sats)
            .ok_or_else(|| CompanionError::Policy("output total overflow".into()))?;
        if output.value_sats > vault.max_amount_sats {
            return Err(CompanionError::Policy(
                "single output exceeds amount cap".into(),
            ));
        }
        match template.kind {
            SpendKind::Spend if !allowed.iter().any(|script| script == &output.script_pubkey) => {
                return Err(CompanionError::Policy(
                    "spend output script is not on the allowlist".into(),
                ));
            }
            SpendKind::CancelToCold if output.script_pubkey != cold => {
                return Err(CompanionError::Policy(
                    "cancellation may pay only the fixed cold script".into(),
                ));
            }
            _ => {}
        }
    }
    if output_total > vault.max_amount_sats || output_total > template.input_value_sats {
        return Err(CompanionError::Policy(
            "amount exceeds vault cap or declared prevout total".into(),
        ));
    }
    let fee = template.input_value_sats - output_total;
    if fee > vault.max_fee_sats
        || fee > u64::from(template.vsize).saturating_mul(vault.max_fee_rate_sat_vb)
    {
        return Err(CompanionError::Policy(
            "transaction fee exceeds configured cap".into(),
        ));
    }
    if template.kind == SpendKind::CancelToCold && tx.outputs.is_empty() {
        return Err(CompanionError::Policy(
            "cancellation transaction has no cold output".into(),
        ));
    }
    Ok(())
}

pub fn transaction_id(raw_tx_hex: &str) -> Result<String> {
    if raw_tx_hex.len() > MAX_RAW_TX_BYTES * 2 {
        return Err(CompanionError::Invalid(
            "transaction exceeds size limit".into(),
        ));
    }
    let raw = hex::decode(raw_tx_hex)
        .map_err(|_| CompanionError::Invalid("transaction must be hex".into()))?;
    let tx = Transaction::parse(&raw)
        .map_err(|e| CompanionError::Invalid(format!("invalid transaction: {e}")))?;
    Ok(tx.txid.to_string().to_ascii_lowercase())
}

pub fn validate_id(value: &str) -> Result<()> {
    if value.is_empty()
        || value.len() > 64
        || !value
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || c == b'-' || c == b'_')
    {
        return Err(CompanionError::Invalid(
            "id must be 1..=64 ASCII letters, digits, '-' or '_'".into(),
        ));
    }
    Ok(())
}

pub fn validate_pubkey(value: &str) -> Result<()> {
    let raw =
        hex::decode(value).map_err(|_| CompanionError::Invalid("public key must be hex".into()))?;
    VerifyingKey::from_sec1_bytes(&raw)
        .map_err(|_| CompanionError::Invalid("invalid secp256k1 public key".into()))?;
    Ok(())
}

fn validate_txid(value: &str) -> Result<()> {
    if value.len() != 64 || !value.bytes().all(|c| c.is_ascii_hexdigit()) {
        return Err(CompanionError::Invalid(
            "txid/block hash must be 32-byte hex".into(),
        ));
    }
    Ok(())
}

fn validate_reorg_anchors(anchors: &ReorgAnchors) -> Result<()> {
    if anchors.version != 1 {
        return Err(CompanionError::Invalid(
            "unsupported reorganization protocol version".into(),
        ));
    }
    validate_txid(&anchors.old_cursor_hash)?;
    validate_txid(&anchors.fork_hash)?;
    validate_txid(&anchors.target_hash)?;
    if anchors.fork_height > anchors.old_cursor_height
        || anchors.fork_height > anchors.target_height
    {
        return Err(CompanionError::Invalid(
            "reorganization fork must not exceed its old cursor or target".into(),
        ));
    }
    Ok(())
}

fn is_lowercase_sha256_hex(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

fn decode_script(value: &str) -> Result<Vec<u8>> {
    let script = hex::decode(value)
        .map_err(|_| CompanionError::Invalid("scriptPubKey must be hex".into()))?;
    if script.is_empty() || script.len() > 10_000 {
        return Err(CompanionError::Invalid(
            "scriptPubKey size is invalid".into(),
        ));
    }
    Ok(script)
}

pub(crate) fn random_signing_key() -> Result<SigningKey> {
    loop {
        let bytes = random_bytes::<32>()?;
        if let Ok(key) = SigningKey::from_slice(&bytes) {
            return Ok(key);
        }
    }
}

pub fn random_hex(byte_count: usize) -> Result<String> {
    if byte_count == 0 || byte_count > 1024 {
        return Err(CompanionError::Invalid(
            "random byte count outside bounds".into(),
        ));
    }
    Ok(hex::encode(random_bytes_vec(byte_count)?))
}

/// Generates an independent event-signing key in a new owner-only file under
/// an owner-only parent directory, returning only its compressed public key.
pub fn generate_observer_key_file(path: impl AsRef<Path>) -> Result<String> {
    use std::io::Write;

    let path = path.as_ref();
    let parent = path.parent().ok_or_else(|| {
        CompanionError::Invalid("observer key file requires a private parent directory".into())
    })?;
    check_private_directory(parent)?;
    if path.file_name().is_none() || fs::symlink_metadata(path).is_ok() {
        return Err(CompanionError::Invalid(
            "observer key path must name a new regular file".into(),
        ));
    }
    let key = random_signing_key()?;
    let mut options = fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut file = options.open(path)?;
    if let Err(error) = file
        .write_all(hex::encode(key.to_bytes()).as_bytes())
        .and_then(|()| file.sync_all())
    {
        drop(file);
        let _ = fs::remove_file(path);
        return Err(error.into());
    }
    restrict_file(path)?;
    sync_parent(path)?;
    Ok(hex::encode(
        key.verifying_key().to_sec1_point(true).as_bytes(),
    ))
}

fn random_bytes<const N: usize>() -> Result<[u8; N]> {
    let mut bytes = [0u8; N];
    use std::io::Read;
    fs::File::open("/dev/urandom")?.read_exact(&mut bytes)?;
    Ok(bytes)
}

fn random_bytes_vec(size: usize) -> Result<Vec<u8>> {
    let mut bytes = vec![0u8; size];
    use std::io::Read;
    fs::File::open("/dev/urandom")?.read_exact(&mut bytes)?;
    Ok(bytes)
}

pub(crate) fn write_private_file(path: &Path, bytes: &[u8]) -> Result<()> {
    use std::io::Write;
    // A fixed `<name>.tmp` can survive a crash and permanently prevent the
    // next process from creating this private file. Use an unpredictable,
    // create-new path and remove it on ordinary errors instead.
    let temp = path.with_extension(format!("tmp.{}", random_hex(8)?));
    let mut options = fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut cleanup = TempFileCleanup::new(temp.clone());
    let mut file = options.open(&temp)?;
    cleanup.armed = true;
    file.write_all(bytes)?;
    file.sync_all()?;
    drop(file);
    fs::rename(&temp, path)?;
    cleanup.armed = false;
    restrict_file(path)?;
    // Remove the deterministic temporary name used by older releases. The
    // writer lock makes this safe for a store being opened by the new version.
    let legacy_temp = path.with_extension("tmp");
    if legacy_temp != temp {
        match fs::remove_file(legacy_temp) {
            Ok(()) => {}
            Err(error) if error.kind() == io::ErrorKind::NotFound => {}
            Err(_) => {}
        }
    }
    sync_parent(path)?;
    Ok(())
}

struct TempFileCleanup {
    path: PathBuf,
    armed: bool,
}

impl TempFileCleanup {
    fn new(path: PathBuf) -> Self {
        Self { path, armed: false }
    }
}

impl Drop for TempFileCleanup {
    fn drop(&mut self) {
        if self.armed {
            let _ = fs::remove_file(&self.path);
        }
    }
}

pub(crate) fn write_json_atomic(path: &Path, value: &impl Serialize) -> Result<()> {
    use std::io::Write;
    let bytes = serde_json::to_vec_pretty(value)?;
    if bytes.len() as u64 > MAX_STATE_FILE_BYTES {
        return Err(CompanionError::Invalid(
            "state file exceeds its size limit".into(),
        ));
    }
    let suffix = random_hex(8)?;
    let temp = path.with_extension(format!("json.tmp.{suffix}"));
    let mut options = fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut file = options.open(&temp)?;
    file.write_all(&bytes)?;
    file.sync_all()?;
    fs::rename(temp, path)?;
    sync_parent(path)?;
    Ok(())
}

fn sync_parent(path: &Path) -> Result<()> {
    if let Some(parent) = path.parent() {
        fs::File::open(parent)?.sync_all()?;
    }
    Ok(())
}

pub(crate) fn read_secure_file(path: &Path, max_len: u64) -> Result<Vec<u8>> {
    let metadata = fs::symlink_metadata(path)?;
    if !metadata.file_type().is_file() || metadata.len() > max_len {
        return Err(CompanionError::Invalid(
            "state file is not regular or exceeds its size limit".into(),
        ));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if metadata.permissions().mode() & 0o777 != 0o600 {
            return Err(CompanionError::Invalid(
                "state files must be owner-only (mode 0600)".into(),
            ));
        }
    }
    Ok(fs::read(path)?)
}

#[cfg(unix)]
pub(crate) fn check_private_directory(path: &Path) -> Result<()> {
    use std::os::unix::fs::PermissionsExt;
    let metadata = fs::symlink_metadata(path)?;
    if !metadata.file_type().is_dir() {
        return Err(CompanionError::Invalid(
            "data path must be a real directory, not a symlink".into(),
        ));
    }
    if metadata.permissions().mode() & 0o077 != 0 {
        return Err(CompanionError::Invalid(
            "data directory must be owner-only (mode 0700)".into(),
        ));
    }
    Ok(())
}
#[cfg(not(unix))]
pub(crate) fn check_private_directory(_path: &Path) -> Result<()> {
    Ok(())
}

#[cfg(unix)]
pub(crate) fn restrict_file(path: &Path) -> Result<()> {
    use std::os::unix::fs::PermissionsExt;
    fs::set_permissions(path, fs::Permissions::from_mode(0o600))?;
    Ok(())
}
#[cfg(not(unix))]
pub(crate) fn restrict_file(_path: &Path) -> Result<()> {
    Ok(())
}
#[cfg(unix)]
pub(crate) fn restrict_directory(path: &Path) -> Result<()> {
    use std::os::unix::fs::PermissionsExt;
    fs::set_permissions(path, fs::Permissions::from_mode(0o700))?;
    Ok(())
}
#[cfg(not(unix))]
pub(crate) fn restrict_directory(_path: &Path) -> Result<()> {
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use k256::ecdsa::signature::hazmat::PrehashSigner;

    fn signing_key(value: u8) -> SigningKey {
        SigningKey::from_slice(&[value; 32]).unwrap()
    }
    fn pubkey(value: u8) -> String {
        hex::encode(
            signing_key(value)
                .verifying_key()
                .to_sec1_point(true)
                .as_bytes(),
        )
    }
    fn sign(key: &SigningKey, digest: &[u8; 32]) -> String {
        let signature: Signature = key.sign_prehash(digest).unwrap();
        hex::encode(signature.to_bytes())
    }
    fn raw_tx(output_value: u64, script: u8) -> Vec<u8> {
        let mut raw = Vec::new();
        raw.extend_from_slice(&1i32.to_le_bytes());
        raw.push(1);
        raw.extend_from_slice(&[1; 32]);
        raw.extend_from_slice(&0u32.to_le_bytes());
        raw.push(0);
        raw.extend_from_slice(&u32::MAX.to_le_bytes());
        raw.push(1);
        raw.extend_from_slice(&output_value.to_le_bytes());
        raw.push(1);
        raw.push(script);
        raw.extend_from_slice(&0u32.to_le_bytes());
        raw
    }
    fn data_dir() -> PathBuf {
        std::env::temp_dir().join(format!(
            "companion-{}-{}",
            std::process::id(),
            random_hex(8).unwrap()
        ))
    }

    #[test]
    fn private_file_write_recovers_from_legacy_stale_temp() {
        let root = data_dir();
        fs::create_dir(&root).unwrap();
        restrict_directory(&root).unwrap();
        let path = root.join("broker.key");
        let legacy_temp = path.with_extension("tmp");
        fs::write(&legacy_temp, b"interrupted private write").unwrap();

        write_private_file(&path, b"new private key").unwrap();

        assert_eq!(fs::read(&path).unwrap(), b"new private key");
        assert!(!legacy_temp.exists());
        fs::remove_dir_all(root).unwrap();
    }

    fn vault(server_pubkey_hex: String, kind: SpendKind) -> VaultConfig {
        let raw = raw_tx(9_000, if kind == SpendKind::Spend { 0x51 } else { 0x52 });
        let raw_tx_hex = hex::encode(raw);
        let txid = transaction_id(&raw_tx_hex).unwrap();
        VaultConfig {
            id: "vault-a".into(),
            label: "fixture vault".into(),
            network: Network::active(),
            authorization: AuthorizationPolicy::PhoneHardware,
            phone_pubkey_hex: pubkey(1),
            hardware_pubkey_hex: Some(pubkey(2)),
            server_pubkey_hex,
            cold_script_pubkey_hex: "52".into(),
            allowed_script_pubkeys_hex: vec!["51".into()],
            max_amount_sats: 10_000,
            max_fee_sats: 2_000,
            max_fee_rate_sat_vb: 20,
            max_cpfp_fee_sats: 1_500,
            templates: vec![SpendTemplate {
                id: "tx-a".into(),
                kind,
                txid,
                psbt_hex: None,
                raw_tx_hex,
                input_value_sats: 10_000,
                vsize: 100,
            }],
            script_policy: None,
            recovery_watch: Some(RecoveryWatch {
                confirmation_height: 90,
                delay_blocks: 20,
            }),
        }
    }

    #[test]
    fn cp_f_p_is_bounded_and_checked() {
        assert_eq!(cpfp_child_fee(500, 200, 100, 5, 10, 1_000).unwrap(), 1_000);
        assert!(cpfp_child_fee(0, 200, 100, 50, 10, 100_000).is_err());
        assert!(cpfp_child_fee(0, 200, 100, 5, 10, 1_499).is_err());
    }

    #[test]
    fn network_enum_accepts_only_declared_profiles_and_selects_the_build_profile() {
        assert_eq!(
            serde_json::from_str::<Network>("\"mainnet\"").unwrap(),
            Network::Mainnet
        );
        assert_eq!(
            serde_json::from_str::<Network>("\"regtest\"").unwrap(),
            Network::Regtest
        );
        assert_eq!(
            serde_json::from_str::<Network>("\"signet\"").unwrap(),
            Network::Signet
        );
        assert!(serde_json::from_str::<Network>("\"testnet3\"").is_err());
        assert_eq!(
            serde_json::from_str::<Network>("\"testnet4\"").unwrap(),
            Network::Testnet4
        );
        assert!(Network::active().is_active());
        assert_eq!(Network::active().name(), harbor_net::NAME);
    }

    #[test]
    fn profile_data_directory_isolated_from_legacy_and_sibling_profiles() {
        let root = data_dir();
        fs::create_dir_all(&root).unwrap();
        let selected = profile_data_dir(&root).unwrap();
        assert_eq!(selected, root.join(Network::active().name()));
        assert_eq!(profile_data_dir(&selected).unwrap(), selected);

        let legacy = root.join("legacy");
        fs::create_dir_all(&legacy).unwrap();
        fs::write(legacy.join("state.json"), b"{}").unwrap();
        let legacy_resolution = profile_data_dir(&legacy).unwrap();
        if Network::active() == Network::Testnet4 {
            assert_eq!(legacy_resolution, legacy);
        } else {
            assert_eq!(legacy_resolution, legacy.join(Network::active().name()));
        }

        if Network::active() == Network::Testnet4 {
            fs::write(root.join("state.json"), b"{}").unwrap();
            fs::create_dir_all(root.join("testnet4")).unwrap();
            fs::write(root.join("testnet4/state.json"), b"{}").unwrap();
            assert!(profile_data_dir(&root).is_err());
        }
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn authorization_is_exact_tx_bound_and_replay_safe() {
        let root = data_dir();
        let mut store = Store::initialize(&root, &pubkey(4)).unwrap();
        let vault = vault(store.server_pubkey_hex(), SpendKind::Spend);
        store.add_vault(vault.clone()).unwrap();
        let template = &vault.templates[0];
        let nonce = [7u8; 32];
        let digest = authorization_digest(&vault, template, &nonce).unwrap();
        let request = AuthorizationRequest {
            network: Network::active(),
            vault_id: vault.id.clone(),
            template_id: template.id.clone(),
            nonce_hex: hex::encode(nonce),
            phone_signature_hex: sign(&signing_key(1), &digest),
            hardware_signature_hex: Some(sign(&signing_key(2), &digest)),
        };
        let receipt = store.authorize(request.clone()).unwrap();
        assert_eq!(receipt.network, Network::active());
        assert_eq!(receipt.txid, transaction_id(&template.raw_tx_hex).unwrap());
        assert_eq!(receipt.raw_tx_hex, template.raw_tx_hex);
        assert!(!receipt.broadcast);
        assert!(matches!(
            store.authorize(request),
            Err(CompanionError::Replay)
        ));

        let other_nonce = [8u8; 32];
        let wrong_digest = authorization_digest(&vault, template, &other_nonce).unwrap();
        let wrong_request = AuthorizationRequest {
            network: Network::active(),
            vault_id: vault.id.clone(),
            template_id: template.id.clone(),
            nonce_hex: hex::encode(other_nonce),
            phone_signature_hex: sign(&signing_key(1), &wrong_digest),
            hardware_signature_hex: Some(sign(&signing_key(2), &digest)),
        };
        assert!(store.authorize(wrong_request).is_err());

        let _ = fs::remove_dir_all(root);
    }

    #[test]
    fn all_policy_verifies_both_user_keys_before_server_signing() {
        let root = data_dir();
        let mut store = Store::initialize(&root, &pubkey(4)).unwrap();
        let mut vault = vault(store.server_pubkey_hex(), SpendKind::Spend);
        vault.authorization = AuthorizationPolicy::All;
        store.add_vault(vault.clone()).unwrap();
        let template = &vault.templates[0];
        let nonce = [12u8; 24];
        let digest = authorization_digest(&vault, template, &nonce).unwrap();
        let request = AuthorizationRequest {
            network: Network::active(),
            vault_id: vault.id.clone(),
            template_id: template.id.clone(),
            nonce_hex: hex::encode(nonce),
            phone_signature_hex: sign(&signing_key(1), &digest),
            hardware_signature_hex: Some(sign(&signing_key(2), &digest)),
        };
        let receipt = store.authorize(request).unwrap();
        let server_signature = receipt.server_signature_hex.unwrap();
        verify_signature(&vault.server_pubkey_hex, &server_signature, &digest).unwrap();
        let _ = fs::remove_dir_all(root);
    }

    #[test]
    fn cancellation_only_allows_the_fixed_cold_script() {
        let root = data_dir();
        let mut store = Store::initialize(&root, &pubkey(4)).unwrap();
        let valid = vault(store.server_pubkey_hex(), SpendKind::CancelToCold);
        store.add_vault(valid.clone()).unwrap();
        let mut invalid = valid.clone();
        invalid.id = "vault-b".into();
        invalid.templates[0].raw_tx_hex = hex::encode(raw_tx(9_000, 0x51));
        assert!(store.add_vault(invalid).is_err());
        let _ = fs::remove_dir_all(root);
    }

    #[test]
    fn signed_event_matches_template_and_updates_advisory_countdown() {
        let root = data_dir();
        let event_key = signing_key(4);
        let mut store = Store::initialize(&root, &pubkey(4)).unwrap();
        let vault = vault(store.server_pubkey_hex(), SpendKind::Spend);
        let txid = transaction_id(&vault.templates[0].raw_tx_hex).unwrap();
        store.add_vault(vault).unwrap();
        let event = ChainEvent {
            network: Network::active(),
            sequence: 1,
            kind: EventKind::Block,
            height: Some(100),
            block_hash: Some("11".repeat(32)),
            txids: vec![txid],
            spends: Vec::new(),
            reorg: None,
            observed_at: 1_700_000_000,
        };
        let signed = sign_event(&event, &hex::encode(event_key.to_bytes())).unwrap();
        let outcome = store.accept_event(signed.clone()).unwrap();
        assert_eq!(outcome.accepted_sequence, 1);
        assert_eq!(outcome.matching_template_alerts.len(), 1);
        assert_eq!(outcome.recovery_countdowns[0].blocks_remaining, 10);
        assert!(outcome.recovery_countdowns[0].advisory_only);
        assert!(matches!(
            store.accept_event(signed),
            Err(CompanionError::Replay)
        ));
        drop(store);
        let reopened = Store::open(&root).unwrap();
        assert_eq!(reopened.state().sequence, 1);
        drop(reopened);
        let _ = fs::remove_dir_all(root);
    }

    #[test]
    fn signed_reorg_replay_is_bound_and_resumes_from_durable_cursor() {
        let root = data_dir();
        let event_key = signing_key(5);
        let mut store = Store::initialize(&root, &pubkey(5)).unwrap();
        let server_pubkey = store.server_pubkey_hex();
        let recovery_vault = vault(server_pubkey, SpendKind::Spend);
        store.add_vault(recovery_vault).unwrap();
        let sign =
            |event: ChainEvent| sign_event(&event, &hex::encode(event_key.to_bytes())).unwrap();

        let old_tip_hash = "11".repeat(32);
        let fork_hash = "22".repeat(32);
        let target_hash = "33".repeat(32);
        let old_tip = ChainEvent {
            network: Network::active(),
            sequence: 1,
            kind: EventKind::Block,
            height: Some(100),
            block_hash: Some(old_tip_hash.clone()),
            txids: Vec::new(),
            spends: Vec::new(),
            reorg: None,
            observed_at: 1_800_000_000,
        };
        store.accept_event(sign(old_tip)).unwrap();

        let anchors = ReorgAnchors {
            version: 1,
            old_cursor_height: 100,
            old_cursor_hash: old_tip_hash,
            fork_height: 80,
            fork_hash: fork_hash.clone(),
            target_height: 110,
            target_hash: target_hash.clone(),
        };
        let start = ChainEvent {
            network: Network::active(),
            sequence: 2,
            kind: EventKind::ReorgStart,
            height: Some(80),
            block_hash: Some(fork_hash.clone()),
            txids: Vec::new(),
            spends: Vec::new(),
            reorg: Some(anchors.clone()),
            observed_at: 1_800_000_001,
        };
        let start_outcome = store.accept_event(sign(start)).unwrap();
        assert!(start_outcome.chain_reorg_pending);
        assert!(start_outcome.recovery_countdowns[0].reorganization_recheck_required);
        assert_eq!(store.state().current_height, 80);
        assert_eq!(
            store.state().last_block_hash.as_deref(),
            Some(fork_hash.as_str())
        );
        drop(store);

        let mut store = Store::open(&root).unwrap();
        assert_eq!(
            store.state().pending_reorg.as_ref().unwrap().anchors,
            anchors
        );
        let ordinary_block = ChainEvent {
            network: Network::active(),
            sequence: 3,
            kind: EventKind::Block,
            height: Some(90),
            block_hash: Some("44".repeat(32)),
            txids: Vec::new(),
            spends: Vec::new(),
            reorg: None,
            observed_at: 1_800_000_002,
        };
        assert!(store.accept_event(sign(ordinary_block)).is_err());
        assert_eq!(store.state().sequence, 2);

        let replay_block = ChainEvent {
            network: Network::active(),
            sequence: 3,
            kind: EventKind::Block,
            height: Some(90),
            block_hash: Some("44".repeat(32)),
            txids: Vec::new(),
            spends: Vec::new(),
            reorg: Some(anchors.clone()),
            observed_at: 1_800_000_003,
        };
        assert!(
            store
                .accept_event(sign(replay_block))
                .unwrap()
                .chain_reorg_pending
        );
        drop(store);

        let mut store = Store::open(&root).unwrap();
        let target_block = ChainEvent {
            network: Network::active(),
            sequence: 4,
            kind: EventKind::Block,
            height: Some(110),
            block_hash: Some(target_hash.clone()),
            txids: Vec::new(),
            spends: Vec::new(),
            reorg: Some(anchors.clone()),
            observed_at: 1_800_000_004,
        };
        assert!(
            store
                .accept_event(sign(target_block))
                .unwrap()
                .chain_reorg_pending
        );
        let commit = ChainEvent {
            network: Network::active(),
            sequence: 5,
            kind: EventKind::ReorgCommit,
            height: Some(110),
            block_hash: Some(target_hash),
            txids: Vec::new(),
            spends: Vec::new(),
            reorg: Some(anchors),
            observed_at: 1_800_000_005,
        };
        let committed = store.accept_event(sign(commit)).unwrap();
        assert!(!committed.chain_reorg_pending);
        assert!(committed.recovery_countdowns[0].reorganization_recheck_required);
        assert!(store.state().recovery_watch_recheck_required);
        assert_eq!(store.state().pending_reorg, None);
        assert_eq!(store.state().current_height, 110);
        assert_eq!(store.state().sequence, 5);
        drop(store);

        let reopened = Store::open(&root).unwrap();
        assert_eq!(reopened.state().pending_reorg, None);
        assert!(reopened.state().recovery_watch_recheck_required);
        assert_eq!(reopened.state().current_height, 110);
        assert_eq!(reopened.state().sequence, 5);
        drop(reopened);
        let _ = fs::remove_dir_all(root);
    }

    #[test]
    fn reorg_start_rejects_equal_height_fork_with_different_cursor_hash() {
        let root = data_dir();
        let event_key = signing_key(6);
        let mut store = Store::initialize(&root, &pubkey(6)).unwrap();
        let old_hash = "51".repeat(32);
        let block = ChainEvent {
            network: Network::active(),
            sequence: 1,
            kind: EventKind::Block,
            height: Some(100),
            block_hash: Some(old_hash.clone()),
            txids: Vec::new(),
            spends: Vec::new(),
            reorg: None,
            observed_at: 1_800_000_000,
        };
        store
            .accept_event(sign_event(&block, &hex::encode(event_key.to_bytes())).unwrap())
            .unwrap();

        let conflicting_fork_hash = "52".repeat(32);
        let anchors = ReorgAnchors {
            version: 1,
            old_cursor_height: 100,
            old_cursor_hash: old_hash.clone(),
            fork_height: 100,
            fork_hash: conflicting_fork_hash,
            target_height: 110,
            target_hash: "53".repeat(32),
        };
        let invalid_start = ChainEvent {
            network: Network::active(),
            sequence: 2,
            kind: EventKind::ReorgStart,
            height: Some(100),
            block_hash: Some(old_hash.clone()),
            txids: Vec::new(),
            spends: Vec::new(),
            reorg: Some(anchors),
            observed_at: 1_800_000_001,
        };
        let signed = sign_event(&invalid_start, &hex::encode(event_key.to_bytes())).unwrap();
        assert!(store.accept_event(signed).is_err());
        assert_eq!(store.state().sequence, 1);
        assert_eq!(store.state().current_height, 100);
        drop(store);

        let reopened = Store::open(&root).unwrap();
        assert_eq!(reopened.state().sequence, 1);
        assert_eq!(
            reopened.state().last_block_hash.as_deref(),
            Some(old_hash.as_str())
        );
        assert_eq!(reopened.state().pending_reorg, None);
        drop(reopened);
        let _ = fs::remove_dir_all(root);
    }

    #[test]
    fn signed_event_alerts_on_unexpected_spends_of_template_inputs() {
        let root = data_dir();
        let event_key = signing_key(4);
        let mut store = Store::initialize(&root, &pubkey(4)).unwrap();
        let vault = vault(store.server_pubkey_hex(), SpendKind::Spend);
        store.add_vault(vault).unwrap();
        let spending_txid = "22".repeat(32);
        let event = ChainEvent {
            network: Network::active(),
            sequence: 1,
            kind: EventKind::Mempool,
            height: None,
            block_hash: None,
            txids: vec![spending_txid.clone()],
            spends: vec![ObservedSpend {
                previous_txid: "01".repeat(32),
                previous_vout: 0,
                spending_txid,
            }],
            reorg: None,
            observed_at: 1_700_000_000,
        };
        let signed = sign_event(&event, &hex::encode(event_key.to_bytes())).unwrap();
        let outcome = store.accept_event(signed).unwrap();
        assert_eq!(outcome.watched_outpoint_alerts.len(), 1);
        assert!(outcome.watched_outpoint_alerts[0].contains("expected_template=false"));
        assert!(outcome.matching_template_alerts.is_empty());
        let _ = fs::remove_dir_all(root);
    }

    #[test]
    fn writer_lock_prevents_parallel_replay_stores() {
        let root = data_dir();
        let writer = Store::initialize(&root, &pubkey(4)).unwrap();
        let lock_path = root.join("writer.lock");
        assert!(lock_path.is_file());
        assert!(Store::open(&root).is_err());
        let mut readonly = Store::open_readonly(&root).unwrap();
        let vault = vault(writer.server_pubkey_hex(), SpendKind::Spend);
        assert!(readonly.add_vault(vault).is_err());
        drop(readonly);
        drop(writer);
        assert!(lock_path.is_file());
        let reopened = Store::open(&root).unwrap();
        drop(reopened);
        let _ = fs::remove_dir_all(root);
    }

    #[test]
    fn legacy_auto_cancel_claim_retries_until_acceptance_is_persisted() {
        let root = data_dir();
        let mut store = Store::initialize(&root, &pubkey(4)).unwrap();
        let action_id = "ab".repeat(32);
        assert!(store.claim_auto_cancel_action(&action_id).unwrap());
        assert!(store.claim_auto_cancel_action(&action_id).unwrap());
        drop(store);

        // A pre-change state.json has the claimed set but no accepted set.
        let state_path = root.join("state.json");
        let mut legacy_state: serde_json::Value =
            serde_json::from_slice(&fs::read(&state_path).unwrap()).unwrap();
        legacy_state
            .as_object_mut()
            .unwrap()
            .remove("accepted_auto_cancel_actions");
        fs::write(&state_path, serde_json::to_vec(&legacy_state).unwrap()).unwrap();

        let mut reopened = Store::open(&root).unwrap();
        assert!(reopened.claim_auto_cancel_action(&action_id).unwrap());
        reopened.accept_auto_cancel_action(&action_id).unwrap();
        assert!(!reopened.claim_auto_cancel_action(&action_id).unwrap());
        assert!(reopened.claim_auto_cancel_action("bad-id").is_err());
        assert!(
            !reopened
                .state()
                .claimed_auto_cancel_actions
                .contains(&action_id)
        );
        assert!(
            reopened
                .state()
                .accepted_auto_cancel_actions
                .contains(&action_id)
        );
        drop(reopened);

        let mut accepted_after_restart = Store::open(&root).unwrap();
        assert!(
            !accepted_after_restart
                .claim_auto_cancel_action(&action_id)
                .unwrap()
        );
        drop(accepted_after_restart);
        let _ = fs::remove_dir_all(root);
    }

    #[test]
    fn imported_vault_checks_actual_transaction_outputs_and_caps() {
        let root = data_dir();
        let mut store = Store::initialize(&root, &pubkey(4)).unwrap();
        let mut vault = vault(store.server_pubkey_hex(), SpendKind::Spend);
        vault.templates[0].input_value_sats = 12_001;
        assert!(store.add_vault(vault).is_err());
        let _ = fs::remove_dir_all(root);
    }

    #[test]
    fn public_vault_preflight_matches_store_checks_and_separates_keys() {
        let server = pubkey(3);
        let valid = vault(server.clone(), SpendKind::Spend);
        assert!(validate_vault_config(&valid, &server).is_ok());

        let mut phone_is_server = valid.clone();
        phone_is_server.phone_pubkey_hex = server.clone();
        assert!(validate_vault_config(&phone_is_server, &server).is_err());

        let mut hardware_is_phone = valid.clone();
        hardware_is_phone.hardware_pubkey_hex = Some(hardware_is_phone.phone_pubkey_hex.clone());
        assert!(validate_vault_config(&hardware_is_phone, &server).is_err());

        let mut hardware_is_server = valid.clone();
        hardware_is_server.hardware_pubkey_hex = Some(server.clone());
        assert!(validate_vault_config(&hardware_is_server, &server).is_err());

        let mut wrong_server = valid;
        wrong_server.server_pubkey_hex = pubkey(4);
        assert!(validate_vault_config(&wrong_server, &server).is_err());
    }
}
