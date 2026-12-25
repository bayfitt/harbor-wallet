//! Profile-bound companion enrollment. A new random root, independent of the
//! Bitcoin seed and metadata keys, is sealed with the wallet password. HMAC
//! binds each login credential to a service, onion, tenant and signing key.
//! The worker receives the signed request and a separate app-network credential.
//! It does not receive the login key or any Bitcoin signing key.
#![forbid(unsafe_code)]
use companion::{
    AuthorizationRequest, ClientSigner, EnrollmentReceipt, Network, TenantStatus,
    client::{self, ClientRequest, TenantClient},
};
pub use harbor_control::{Access, Mode as RouteMode, Tower as HubRole};
use hmac::{Hmac, KeyInit, Mac};
use k256::ecdsa::{Signature, SigningKey, signature::hazmat::PrehashSigner};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use sha3::Sha3_256;
use std::collections::BTreeSet;
use zeroize::{Zeroize, Zeroizing};

pub const MAX_INVITE: usize = 4096;
pub const MAX_RESPONSE: usize =
    client::MAX_CLIENT_HTTP_HEADER_BYTES + client::MAX_CLIENT_HTTP_BODY_BYTES;
pub const MAX_TOWERS: usize = 8;

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error(
        "Use a private active-profile invitation with a valid v3 onion and separate public keys"
    )]
    Invite,
    #[error("Invalid or expired watchtower response. Check status before retrying enrollment.")]
    Response,
    #[error("The selected watchtower rejected this request")]
    Denied,
    #[error("Watchtower keys or destination changed")]
    Mismatch,
    #[error("Watchtower signing is unavailable")]
    Credentials,
    #[error("Invalid watchtower request")]
    Request,
}
pub type Result<T> = std::result::Result<T, Error>;
#[derive(Serialize, Deserialize, Debug, Clone, Copy, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum Service {
    Recovery,
    Clawback,
}
impl Service {
    pub fn hub_role(self) -> HubRole {
        match self {
            Self::Recovery => HubRole::Recovery,
            Self::Clawback => HubRole::Clawback,
        }
    }
    pub fn name(self) -> &'static str {
        match self {
            Self::Recovery => "Recovery",
            Self::Clawback => "Clawback",
        }
    }
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Invitation {
    network: Network,
    pub service: Service,
    pub onion: String,
    #[serde(default)]
    pub label: String,
    #[serde(default)]
    pub owner: bool,
    pub tenant_id: String,
    pub server_pubkey_hex: String,
    pub event_pubkey_hex: String,
    claim_token_hex: String,
    #[serde(default)]
    pub broker: Option<Access>,
}
impl Drop for Invitation {
    fn drop(&mut self) {
        self.claim_token_hex.zeroize()
    }
}
pub fn validate_onion(onion: &str) -> Result<()> {
    let base = onion.strip_suffix(".onion").ok_or(Error::Invite)?;
    if base.len() != 56 || base != base.to_ascii_lowercase() {
        return Err(Error::Invite);
    }
    let bytes = data_encoding::BASE32_NOPAD
        .decode(base.to_ascii_uppercase().as_bytes())
        .map_err(|_| Error::Invite)?;
    if bytes.len() != 35 || bytes[34] != 3 {
        return Err(Error::Invite);
    }
    let sum = Sha3_256::new()
        .chain_update(b".onion checksum")
        .chain_update(&bytes[..32])
        .chain_update([3])
        .finalize();
    if sum[..2] != bytes[32..34] {
        return Err(Error::Invite);
    }
    Ok(())
}
impl Invitation {
    pub fn parse(bytes: &[u8]) -> Result<Self> {
        if bytes.len() > MAX_INVITE {
            return Err(Error::Invite);
        }
        let invite: Self = serde_json::from_slice(bytes).map_err(|_| Error::Invite)?;
        if invite.network != Network::active()
            || invite.claim_token_hex.len() != 64
            || !invite
                .claim_token_hex
                .bytes()
                .all(|b| b.is_ascii_hexdigit())
            || invite
                .server_pubkey_hex
                .eq_ignore_ascii_case(&invite.event_pubkey_hex)
            || (invite.owner && invite.broker.is_none())
            || (!invite.label.is_empty()
                && (invite.label.len() > 96 || invite.label.chars().any(char::is_control)))
        {
            return Err(Error::Invite);
        }
        for key in [&invite.server_pubkey_hex, &invite.event_pubkey_hex] {
            if key.len() != 66 || !(key.starts_with("02") || key.starts_with("03")) {
                return Err(Error::Invite);
            }
            companion::validate_pubkey(key).map_err(|_| Error::Invite)?;
        }
        companion::validate_id(&invite.tenant_id).map_err(|_| Error::Invite)?;
        validate_onion(&invite.onion)?;
        if let Some(access) = &invite.broker {
            access.validate().map_err(|_| Error::Invite)?;
            let m = &access.member;
            if m.role != invite.service.hub_role()
                || m.onion != invite.onion
                || m.tenant != invite.tenant_id
                || m.server != invite.server_pubkey_hex
                || m.observer != invite.event_pubkey_hex
            {
                return Err(Error::Invite);
            }
        }
        Ok(invite)
    }
}

struct Login(SigningKey);
impl ClientSigner for Login {
    fn public_key_sec1(&self) -> Vec<u8> {
        self.0
            .verifying_key()
            .to_sec1_point(true)
            .as_bytes()
            .to_vec()
    }
    fn sign_digest(&self, digest: [u8; 32]) -> companion::Result<[u8; 64]> {
        let signature: Signature = self
            .0
            .sign_prehash(&digest)
            .map_err(|_| companion::CompanionError::Crypto)?;
        Ok(signature.normalize_s().to_bytes().into())
    }
}

#[derive(Serialize, Deserialize, Debug, Clone, Copy, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
enum Operation {
    Enroll,
    Status,
    Register,
    Challenge,
    Authorize,
    Cancel,
    RefreshPermissions,
    ListPeers,
    InvitePeer,
    ReplacePeerPermissions,
    RevokePeer,
}
impl Operation {
    fn route(self) -> (&'static str, &'static str) {
        match self {
            Self::Enroll => ("POST", "/v1/enroll"),
            Self::Status => ("GET", "/v1/tenant/status"),
            Self::Register => ("POST", "/v1/vaults"),
            Self::Challenge => ("POST", "/v1/challenge"),
            Self::Authorize | Self::Cancel => ("POST", "/v1/authorize"),
            Self::RefreshPermissions => ("GET", "/v1/permissions"),
            Self::ListPeers => ("GET", "/v1/peers"),
            Self::InvitePeer => ("POST", "/v1/peers/invite"),
            Self::ReplacePeerPermissions => ("POST", "/v1/peers/permissions"),
            Self::RevokePeer => ("POST", "/v1/peers/revoke"),
        }
    }
}

#[derive(Serialize, Deserialize, Debug, Clone, PartialEq, Eq)]
struct PendingContext {
    vault_id: String,
    template_id: String,
    spend_nonce_hex: String,
    digest_hex: String,
    expected_txid: String,
    expected_raw_tx_hash: String,
}

#[derive(Serialize, Deserialize, Debug, Clone, PartialEq, Eq)]
struct PeerContext {
    tenant_id: String,
    label: Option<String>,
    expected_revision: Option<u64>,
    grants: Option<harbor_control::Grants>,
}

#[derive(Serialize, Deserialize, Debug, Clone, PartialEq, Eq)]
pub struct Pending {
    pub nonce: [u8; 32],
    pub issued: u64,
    operation: Operation,
    #[serde(default)]
    context: Option<PendingContext>,
    #[serde(default)]
    peer_context: Option<PeerContext>,
}
#[derive(Serialize, Deserialize, Debug, Clone, PartialEq, Eq)]
pub struct Link {
    /// Missing in older encrypted Testnet4 link state; other profiles reject it.
    #[serde(default)]
    pub network: Network,
    /// This device was explicitly marked owner by the local CLI-issued invite.
    #[serde(default)]
    pub owner: bool,
    pub service: Service,
    pub onion: String,
    /// Optional caller-selected private-network route. It does not affect
    /// identity, request signatures, or the signed onion Host header.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mesh: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub broker: Option<Access>,
    #[serde(default)]
    pub route_mode: RouteMode,
    pub tenant_id: String,
    pub server_pubkey_hex: String,
    pub event_pubkey_hex: String,
    pub auth_pubkey_hex: String,
    pub enrolled: bool,
    pub verified_at: u64,
    pub observed_height: u32,
    pub sequence: u64,
    pub vault_count: usize,
    pub pending: Option<Pending>,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Dispatch {
    pub service: Service,
    pub onion: String,
    /// Optional caller-selected private-network route. The transport must
    /// still authenticate the v3 onion identity and signed request.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mesh: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub broker: Option<Access>,
    #[serde(default)]
    pub route_mode: RouteMode,
    pub nonce: [u8; 32],
    pub issued: u64,
    pub wire: Vec<u8>,
}

/// The kind of a response after the matching signed request has been checked.
/// Callers can route challenge and authorization results without inspecting
/// private pending-operation state or parsing untrusted response bytes.
#[derive(Debug, Clone)]
pub enum LinkResponse {
    Accepted,
    Challenge(ChallengeReceipt),
    Authorization(AuthorizationReceipt),
    Cancellation(AuthorizationReceipt),
    OwnPermissions(harbor_control::Policy),
    Peers(Vec<companion::PeerInfo>),
    FriendInvitation(Box<companion::PeerInvitation>),
    PeerPermissions(harbor_control::Policy),
    PeerRevoked(String),
}

impl Drop for Dispatch {
    fn drop(&mut self) {
        self.wire.zeroize()
    }
}
fn nonce() -> Result<[u8; 32]> {
    let mut n = [0; 32];
    getrandom::fill(&mut n).map_err(|_| Error::Credentials)?;
    Ok(n)
}
impl Link {
    pub fn identity(&self) -> [u8; 32] {
        // Bounded ASCII strings cannot contain NUL; include role and the
        // observer public key in this identifier and login scope.
        let mut digest = Sha256::new();
        digest.update(b"harbor/identity/v1\0");
        digest.update(self.network.name());
        digest.update([0]);
        digest.update(self.service.name());
        digest.update([0]);
        digest.update(&self.onion);
        digest.update([0]);
        digest.update(&self.tenant_id);
        digest.update([0]);
        digest.update(&self.server_pubkey_hex);
        digest.update(&self.event_pubkey_hex);
        if self.owner {
            digest.update(b"\0owner-device-v1");
        }
        digest.finalize().into()
    }
    fn key(&self, root: &[u8; 32]) -> Result<Login> {
        if self.network != Network::active() {
            return Err(Error::Mismatch);
        }
        let mut mac = Hmac::<Sha256>::new_from_slice(root).map_err(|_| Error::Credentials)?;
        mac.update(b"harbor/login-key/v1\0");
        mac.update(self.network.name().as_bytes());
        mac.update(&[0]);
        mac.update(&self.identity());
        let material = Zeroizing::new(<[u8; 32]>::from(mac.finalize().into_bytes()));
        let signer = Login(SigningKey::from_slice(&*material).map_err(|_| Error::Credentials)?);
        let actual = hex::encode(signer.public_key_sec1());
        if (!self.auth_pubkey_hex.is_empty() && self.auth_pubkey_hex != actual)
            || actual == self.server_pubkey_hex
            || actual == self.event_pubkey_hex
        {
            return Err(Error::Mismatch);
        }
        Ok(signer)
    }
    fn dispatch(
        &mut self,
        operation: Operation,
        mut req: ClientRequest,
        n: [u8; 32],
        now: u64,
        context: Option<PendingContext>,
    ) -> Result<Dispatch> {
        let route = operation.route();
        if route != (req.method.as_str(), req.path.as_str()) {
            return Err(Error::Request);
        }
        let wire = req
            .encode_http1(Some(&self.onion))
            .map_err(|_| Error::Request);
        req.body.zeroize();
        let wire = wire?;
        self.pending = Some(Pending {
            nonce: n,
            issued: now,
            operation,
            context,
            peer_context: None,
        });
        Ok(Dispatch {
            service: self.service,
            onion: self.onion.clone(),
            mesh: self.mesh.clone(),
            broker: self.broker.clone(),
            route_mode: self.route_mode,
            wire,
            issued: now,
            nonce: n,
        })
    }
    pub fn enroll(invite: &Invitation, root: &[u8; 32], now: u64) -> Result<(Self, Dispatch)> {
        let mut link = Self {
            network: invite.network,
            owner: invite.owner,
            service: invite.service,
            onion: invite.onion.clone(),
            mesh: None,
            broker: invite.broker.clone(),
            // Enrollment never reveals an IP. Private routes need a separate opt-in.
            route_mode: RouteMode::Tor,
            tenant_id: invite.tenant_id.clone(),
            server_pubkey_hex: invite.server_pubkey_hex.to_ascii_lowercase(),
            event_pubkey_hex: invite.event_pubkey_hex.to_ascii_lowercase(),
            auth_pubkey_hex: String::new(),
            enrolled: false,
            verified_at: 0,
            sequence: 0,
            observed_height: 0,
            vault_count: 0,
            pending: None,
        };
        let signer = link.key(root)?;
        link.auth_pubkey_hex = hex::encode(signer.public_key_sec1());
        let n = nonce()?;
        let request = client::enrollment_request_with_owner(
            &signer,
            &link.tenant_id,
            &invite.claim_token_hex,
            &link.event_pubkey_hex,
            &hex::encode(n),
            Some(&link.onion),
            link.owner,
        )
        .map_err(|_| Error::Invite)?;
        let dispatch = link.dispatch(Operation::Enroll, request, n, now, None)?;
        Ok((link, dispatch))
    }
    fn client(&self, root: &[u8; 32]) -> Result<TenantClient<Login>> {
        if self.network != Network::active() {
            return Err(Error::Mismatch);
        }
        TenantClient::new(&self.tenant_id, &self.server_pubkey_hex, self.key(root)?)
            .map_err(|_| Error::Credentials)
    }
    pub fn status(&mut self, root: &[u8; 32], now: u64) -> Result<Dispatch> {
        // Status is read-only and can recover an enrollment acknowledgement
        // lost after the server consumed the invitation. Require the auth key
        // that was pinned before dispatching enrollment; `client()` verifies
        // that it matches the wallet-root-derived key.
        if self.auth_pubkey_hex.is_empty() {
            return Err(Error::Mismatch);
        }
        let n = nonce()?;
        let request = self
            .client(root)?
            .get_status(&hex::encode(n))
            .map_err(|_| Error::Credentials)?;
        self.dispatch(Operation::Status, request, n, now, None)
    }

    fn checked_member(&self) -> Result<&harbor_control::Member> {
        if self.network != Network::active() {
            return Err(Error::Mismatch);
        }
        let broker = self.broker.as_ref().ok_or(Error::Mismatch)?;
        broker.validate().map_err(|_| Error::Mismatch)?;
        let member = &broker.member;
        if member.tenant != self.tenant_id
            || member.role != self.service.hub_role()
            || member.onion != self.onion
            || member.server != self.server_pubkey_hex
            || member.observer != self.event_pubkey_hex
        {
            return Err(Error::Mismatch);
        }
        Ok(member)
    }

    fn owner_ready(&self) -> Result<()> {
        if !self.owner || !self.enrolled {
            return Err(Error::Denied);
        }
        self.checked_member().map(|_| ())
    }

    fn peer_dispatch(
        &mut self,
        operation: Operation,
        request: ClientRequest,
        request_nonce: [u8; 32],
        now: u64,
        context: PeerContext,
    ) -> Result<Dispatch> {
        let dispatch = self.dispatch(operation, request, request_nonce, now, None)?;
        self.pending.as_mut().ok_or(Error::Response)?.peer_context = Some(context);
        Ok(dispatch)
    }

    /// Refreshes this device's own app grants; the verified result is stored
    /// back in the encrypted broker assignment by `accept_pending`.
    pub fn refresh_permissions(&mut self, root: &[u8; 32], now: u64) -> Result<Dispatch> {
        if !self.enrolled {
            return Err(Error::Mismatch);
        }
        self.checked_member()?;
        let n = nonce()?;
        let request = self
            .client(root)?
            .get_permissions(&hex::encode(n))
            .map_err(|_| Error::Credentials)?;
        self.dispatch(Operation::RefreshPermissions, request, n, now, None)
    }

    pub fn list_peers(&mut self, root: &[u8; 32], now: u64) -> Result<Dispatch> {
        self.owner_ready()?;
        let n = nonce()?;
        let request = self
            .client(root)?
            .list_peers(&hex::encode(n))
            .map_err(|_| Error::Credentials)?;
        self.dispatch(Operation::ListPeers, request, n, now, None)
    }

    pub fn invite_peer(
        &mut self,
        root: &[u8; 32],
        now: u64,
        tenant_id: &str,
        label: &str,
        grants: harbor_control::Grants,
    ) -> Result<Dispatch> {
        self.owner_ready()?;
        let n = nonce()?;
        let request = self
            .client(root)?
            .invite_peer(tenant_id, label, grants.clone(), &hex::encode(n))
            .map_err(|_| Error::Request)?;
        self.peer_dispatch(
            Operation::InvitePeer,
            request,
            n,
            now,
            PeerContext {
                tenant_id: tenant_id.to_owned(),
                label: Some(label.to_owned()),
                expected_revision: None,
                grants: Some(grants),
            },
        )
    }

    pub fn replace_peer_permissions(
        &mut self,
        root: &[u8; 32],
        now: u64,
        tenant_id: &str,
        expected_revision: u64,
        grants: harbor_control::Grants,
    ) -> Result<Dispatch> {
        self.owner_ready()?;
        let n = nonce()?;
        let request = self
            .client(root)?
            .replace_peer_permissions(
                tenant_id,
                expected_revision,
                grants.clone(),
                &hex::encode(n),
            )
            .map_err(|_| Error::Request)?;
        self.peer_dispatch(
            Operation::ReplacePeerPermissions,
            request,
            n,
            now,
            PeerContext {
                tenant_id: tenant_id.to_owned(),
                label: None,
                expected_revision: Some(expected_revision),
                grants: Some(grants),
            },
        )
    }

    pub fn revoke_peer(&mut self, root: &[u8; 32], now: u64, tenant_id: &str) -> Result<Dispatch> {
        self.owner_ready()?;
        let n = nonce()?;
        let request = self
            .client(root)?
            .revoke_peer(tenant_id, &hex::encode(n))
            .map_err(|_| Error::Request)?;
        self.peer_dispatch(
            Operation::RevokePeer,
            request,
            n,
            now,
            PeerContext {
                tenant_id: tenant_id.to_owned(),
                label: None,
                expected_revision: None,
                grants: None,
            },
        )
    }

    /// Signs a short-lived read lease for the requested public-chain assets.
    /// The digest from `Lease::sign` is passed directly to the local
    /// secp256k1 prehash signer; this method does not hash it again.
    pub fn read_lease(
        &self,
        root: &[u8; 32],
        assets: &[harbor_control::archive::Asset],
        now: u64,
    ) -> Result<harbor_control::archive::Lease> {
        if !self.enrolled || self.network != Network::active() {
            return Err(Error::Mismatch);
        }
        let member = self.checked_member()?;
        let login = self.key(root)?;
        harbor_control::archive::Lease::sign(member, assets, now, |digest| {
            login
                .sign_digest(digest)
                .map_err(|_| std::io::Error::other("Cannot sign lease"))
        })
        .map_err(|_| Error::Denied)
    }
    pub fn register(
        &mut self,
        root: &[u8; 32],
        now: u64,
        config: &companion::VaultConfig,
    ) -> Result<Dispatch> {
        if !self.enrolled
            || self.network != Network::active()
            || config.network != self.network
            || config.server_pubkey_hex != self.server_pubkey_hex
            || config.phone_pubkey_hex != self.auth_pubkey_hex
            || config.recovery_watch.is_some() != (self.service == Service::Recovery)
        {
            return Err(Error::Mismatch);
        }
        companion::validate_vault_config(config, &self.server_pubkey_hex)
            .map_err(|_| Error::Request)?;
        let n = nonce()?;
        let request = self
            .client(root)?
            .add_vault(config, &hex::encode(n))
            .map_err(|_| Error::Request)?;
        self.dispatch(Operation::Register, request, n, now, None)
    }

    /// Requests the server's transaction-bound digest for a registered vault
    /// template. The result is checked against the same digest computed from
    /// the wallet's local template before it can be used for phone/Jade signing.
    pub fn challenge(
        &mut self,
        root: &[u8; 32],
        now: u64,
        vault: &VaultConfig,
        template_id: &str,
        spend_nonce_hex: &str,
    ) -> Result<Dispatch> {
        if !self.enrolled {
            return Err(Error::Mismatch);
        }
        let context = self.context_for(vault, template_id, spend_nonce_hex)?;
        let api_nonce = nonce()?;
        let request = self
            .client(root)?
            .challenge(
                &vault.id,
                template_id,
                spend_nonce_hex,
                &hex::encode(api_nonce),
            )
            .map_err(|_| Error::Request)?;
        self.dispatch(Operation::Challenge, request, api_nonce, now, Some(context))
    }

    /// Requests server authorization for a template after the phone and any
    /// configured hardware signer have signed the locally checked digest.
    pub fn authorize(
        &mut self,
        root: &[u8; 32],
        now: u64,
        vault: &VaultConfig,
        authorization: &AuthorizationRequest,
    ) -> Result<Dispatch> {
        if !self.enrolled || authorization.network != self.network {
            return Err(Error::Mismatch);
        }
        let context =
            self.context_for(vault, &authorization.template_id, &authorization.nonce_hex)?;
        if authorization.vault_id != vault.id {
            return Err(Error::Mismatch);
        }
        let api_nonce = nonce()?;
        let request = self
            .client(root)?
            .authorize(authorization, &hex::encode(api_nonce))
            .map_err(|_| Error::Request)?;
        self.dispatch(Operation::Authorize, request, api_nonce, now, Some(context))
    }

    /// Same authorization exchange, restricted to a pre-signed `cancel_to_cold`
    /// template. The companion returns the exact pinned transaction with
    /// `broadcast: false`; a separate explicitly enabled observer relay is a
    /// distinct operation.
    pub fn cancel(
        &mut self,
        root: &[u8; 32],
        now: u64,
        vault: &VaultConfig,
        authorization: &AuthorizationRequest,
    ) -> Result<Dispatch> {
        if !self.enrolled || authorization.network != self.network {
            return Err(Error::Mismatch);
        }
        let template = vault
            .templates
            .iter()
            .find(|template| template.id == authorization.template_id)
            .ok_or(Error::Request)?;
        if template.kind != SpendKind::CancelToCold {
            return Err(Error::Mismatch);
        }
        let context =
            self.context_for(vault, &authorization.template_id, &authorization.nonce_hex)?;
        if authorization.vault_id != vault.id {
            return Err(Error::Mismatch);
        }
        let api_nonce = nonce()?;
        let request = self
            .client(root)?
            .authorize(authorization, &hex::encode(api_nonce))
            .map_err(|_| Error::Request)?;
        self.dispatch(Operation::Cancel, request, api_nonce, now, Some(context))
    }

    /// Builds a phone authorization for a challenge returned by
    /// `accept_challenge`. The receipt must still match this local vault and
    /// template; the phone signature is produced by the profile-bound login
    /// key derived from `root`.
    pub fn sign_authorization(
        &self,
        root: &[u8; 32],
        vault: &VaultConfig,
        challenge: &ChallengeReceipt,
        hardware_signature_hex: Option<String>,
    ) -> Result<AuthorizationRequest> {
        if !self.enrolled
            || challenge.network != self.network
            || challenge.network != Network::active()
            || challenge.vault_id != vault.id
        {
            return Err(Error::Mismatch);
        }
        let context = self.context_for(vault, &challenge.template_id, &challenge.nonce_hex)?;
        if challenge.digest_hex.to_ascii_lowercase() != context.digest_hex {
            return Err(Error::Mismatch);
        }
        let digest: [u8; 32] = hex::decode(&context.digest_hex)
            .map_err(|_| Error::Request)?
            .try_into()
            .map_err(|_| Error::Request)?;
        match (&vault.hardware_pubkey_hex, &hardware_signature_hex) {
            (Some(public_key), Some(signature)) => {
                companion::verify_signature(public_key, signature, &digest)
                    .map_err(|_| Error::Request)?
            }
            (None, Some(_)) => return Err(Error::Mismatch),
            (Some(_), None)
                if matches!(
                    vault.authorization,
                    companion::AuthorizationPolicy::PhoneHardware
                        | companion::AuthorizationPolicy::All
                ) =>
            {
                return Err(Error::Request);
            }
            _ => {}
        }
        let phone_signature = self
            .key(root)?
            .sign_digest(digest)
            .map_err(|_| Error::Credentials)?;
        Ok(AuthorizationRequest {
            network: self.network,
            vault_id: vault.id.clone(),
            template_id: context.template_id,
            nonce_hex: context.spend_nonce_hex,
            phone_signature_hex: hex::encode(phone_signature),
            hardware_signature_hex,
        })
    }

    fn context_for(
        &self,
        vault: &VaultConfig,
        template_id: &str,
        spend_nonce_hex: &str,
    ) -> Result<PendingContext> {
        if vault.network != self.network
            || self.network != Network::active()
            || vault.server_pubkey_hex != self.server_pubkey_hex
            || vault.phone_pubkey_hex != self.auth_pubkey_hex
        {
            return Err(Error::Mismatch);
        }
        companion::validate_vault_config(vault, &self.server_pubkey_hex)
            .map_err(|_| Error::Request)?;
        let template = vault
            .templates
            .iter()
            .find(|template| template.id == template_id)
            .ok_or(Error::Request)?;
        let spend_nonce = companion::decode_nonce(spend_nonce_hex).map_err(|_| Error::Request)?;
        let digest = companion::authorization_digest(vault, template, &spend_nonce)
            .map_err(|_| Error::Request)?;
        let raw_tx = hex::decode(&template.raw_tx_hex).map_err(|_| Error::Request)?;
        Ok(PendingContext {
            vault_id: vault.id.clone(),
            template_id: template.id.clone(),
            spend_nonce_hex: hex::encode(spend_nonce),
            digest_hex: hex::encode(digest),
            expected_txid: template.txid.to_ascii_lowercase(),
            expected_raw_tx_hash: hex::encode(Sha256::digest(raw_tx)),
        })
    }

    fn checked_response(
        &self,
        raw: &[u8],
        now: u64,
        expected_operation: Operation,
    ) -> Result<(Pending, client::ClientResponse)> {
        let pending = self.pending.clone().ok_or(Error::Response)?;
        if pending.operation != expected_operation
            || pending.issued > now.saturating_add(60)
            || now.saturating_sub(pending.issued) > 3600
        {
            return Err(Error::Response);
        }
        let response = client::parse_http1_response(raw).map_err(|_| Error::Response)?;
        let signature = response
            .headers
            .get("x-companion-response-signature")
            .ok_or(Error::Response)?;
        let (method, path) = pending.operation.route();
        companion::verify_tenant_response(
            &self.server_pubkey_hex,
            &self.tenant_id,
            method,
            path,
            &hex::encode(pending.nonce),
            response.status,
            &response.body,
            signature,
        )
        .map_err(|_| Error::Response)?;
        let expected_status = if matches!(
            pending.operation,
            Operation::Register | Operation::InvitePeer
        ) {
            201
        } else {
            200
        };
        if response.status != expected_status {
            return Err(Error::Denied);
        }
        Ok((pending, response))
    }

    fn complete_response(&mut self, now: u64) {
        self.pending = None;
        self.verified_at = now;
        self.enrolled = true;
    }

    /// Verifies a challenge response against the invitation pin and local
    /// template digest. The returned digest is safe to present to a Jade or
    /// other hardware signer only after this method succeeds.
    pub fn accept_challenge(&mut self, raw: &[u8], now: u64) -> Result<ChallengeReceipt> {
        let (pending, response) = self.checked_response(raw, now, Operation::Challenge)?;
        let context = pending.context.ok_or(Error::Response)?;
        let receipt: ChallengeReceipt =
            serde_json::from_slice(&response.body).map_err(|_| Error::Response)?;
        if receipt.network != self.network
            || receipt.network != Network::active()
            || receipt.vault_id != context.vault_id
            || receipt.template_id != context.template_id
            || receipt.nonce_hex.to_ascii_lowercase() != context.spend_nonce_hex
            || receipt.digest_hex.to_ascii_lowercase() != context.digest_hex
        {
            return Err(Error::Mismatch);
        }
        self.complete_response(now);
        Ok(receipt)
    }

    fn accept_authorization_kind(
        &mut self,
        raw: &[u8],
        now: u64,
        operation: Operation,
    ) -> Result<AuthorizationReceipt> {
        let (pending, response) = self.checked_response(raw, now, operation)?;
        let context = pending.context.ok_or(Error::Response)?;
        let receipt: AuthorizationReceipt =
            serde_json::from_slice(&response.body).map_err(|_| Error::Response)?;
        let raw_tx = hex::decode(&receipt.raw_tx_hex).map_err(|_| Error::Response)?;
        let actual_txid =
            companion::transaction_id(&receipt.raw_tx_hex).map_err(|_| Error::Response)?;
        if receipt.network != self.network
            || receipt.network != Network::active()
            || receipt.vault_id != context.vault_id
            || receipt.template_id != context.template_id
            || receipt.txid.to_ascii_lowercase() != context.expected_txid
            || actual_txid != context.expected_txid
            || hex::encode(Sha256::digest(raw_tx)) != context.expected_raw_tx_hash
            || receipt.authorization_digest_hex.to_ascii_lowercase() != context.digest_hex
            || receipt.broadcast
        {
            return Err(Error::Mismatch);
        }
        self.complete_response(now);
        Ok(receipt)
    }

    pub fn accept_authorization(&mut self, raw: &[u8], now: u64) -> Result<AuthorizationReceipt> {
        self.accept_authorization_kind(raw, now, Operation::Authorize)
    }

    /// Accepts the separately named cold-cancellation authorization and
    /// verifies that the returned transaction is the exact locally pinned
    /// cancellation template. This does not broadcast it.
    pub fn accept_cancel(&mut self, raw: &[u8], now: u64) -> Result<AuthorizationReceipt> {
        self.accept_authorization_kind(raw, now, Operation::Cancel)
    }

    /// Dispatches a response to the matching checked acceptor. Registration,
    /// enrollment, and status produce `Accepted`; spend operations return a
    /// typed receipt only after full signature and local-template binding.
    pub fn accept_pending(&mut self, raw: &[u8], now: u64) -> Result<LinkResponse> {
        let operation = self.pending.as_ref().ok_or(Error::Response)?.operation;
        match operation {
            Operation::Enroll | Operation::Status | Operation::Register => {
                self.accept(raw, now)?;
                Ok(LinkResponse::Accepted)
            }
            Operation::RefreshPermissions => {
                let (_, response) = self.checked_response(raw, now, operation)?;
                let policy: harbor_control::Policy =
                    serde_json::from_slice(&response.body).map_err(|_| Error::Response)?;
                let current_revision = self.checked_member()?.policy.revision;
                if policy.revision < current_revision {
                    return Err(Error::Mismatch);
                }
                self.broker.as_mut().ok_or(Error::Mismatch)?.member.policy = policy.clone();
                self.complete_response(now);
                Ok(LinkResponse::OwnPermissions(policy))
            }
            Operation::ListPeers => {
                let (_, response) = self.checked_response(raw, now, operation)?;
                let peers: Vec<companion::PeerInfo> =
                    serde_json::from_slice(&response.body).map_err(|_| Error::Response)?;
                let mut seen = BTreeSet::new();
                for peer in &peers {
                    companion::validate_id(&peer.tenant_id).map_err(|_| Error::Response)?;
                    if peer.owner
                        || peer.label.is_empty()
                        || peer.label.len() > 96
                        || peer.label.chars().any(char::is_control)
                        || (peer.active && !peer.enrolled)
                        || (peer.enrolled && peer.invited)
                        || (peer.enrolled
                            && (peer.auth_pubkey_hex.is_none() || peer.event_pubkey_hex.is_none()))
                        || !seen.insert(peer.tenant_id.as_str())
                    {
                        return Err(Error::Mismatch);
                    }
                    for key in [&peer.auth_pubkey_hex, &peer.event_pubkey_hex]
                        .into_iter()
                        .flatten()
                    {
                        companion::validate_pubkey(key).map_err(|_| Error::Response)?;
                    }
                }
                self.complete_response(now);
                Ok(LinkResponse::Peers(peers))
            }
            Operation::InvitePeer => {
                let (pending, response) = self.checked_response(raw, now, operation)?;
                let expected = pending.peer_context.ok_or(Error::Response)?;
                let response_body = Zeroizing::new(response.body);
                let invitation: companion::PeerInvitation =
                    serde_json::from_slice(&response_body).map_err(|_| Error::Response)?;
                let member = &invitation.broker.member;
                invitation.broker.validate().map_err(|_| Error::Response)?;
                if invitation.network != self.network
                    || invitation.service != self.service.hub_role()
                    || invitation.onion != self.onion
                    || invitation.owner
                    || invitation.tenant_id != expected.tenant_id
                    || expected.label.as_deref() != Some(&invitation.label)
                    || invitation.label.is_empty()
                    || invitation.label.len() > 96
                    || invitation.label.chars().any(char::is_control)
                    || invitation.claim_token_hex.len() != 64
                    || !invitation
                        .claim_token_hex
                        .bytes()
                        .all(|byte| byte.is_ascii_hexdigit())
                    || member.tenant != invitation.tenant_id
                    || member.role != invitation.service
                    || member.onion != invitation.onion
                    || member.server != invitation.server_pubkey_hex
                    || member.observer != invitation.event_pubkey_hex
                    || member.policy.revision != 1
                    || Some(&member.policy.grants) != expected.grants.as_ref()
                {
                    return Err(Error::Mismatch);
                }
                companion::validate_id(&invitation.tenant_id).map_err(|_| Error::Response)?;
                companion::validate_pubkey(&invitation.server_pubkey_hex)
                    .map_err(|_| Error::Response)?;
                companion::validate_pubkey(&invitation.event_pubkey_hex)
                    .map_err(|_| Error::Response)?;
                self.complete_response(now);
                Ok(LinkResponse::FriendInvitation(Box::new(invitation)))
            }
            Operation::ReplacePeerPermissions => {
                let (pending, response) = self.checked_response(raw, now, operation)?;
                let expected = pending.peer_context.ok_or(Error::Response)?;
                let policy: harbor_control::Policy =
                    serde_json::from_slice(&response.body).map_err(|_| Error::Response)?;
                if expected
                    .expected_revision
                    .and_then(|revision| revision.checked_add(1))
                    != Some(policy.revision)
                    || expected.grants.as_ref() != Some(&policy.grants)
                {
                    return Err(Error::Mismatch);
                }
                self.complete_response(now);
                Ok(LinkResponse::PeerPermissions(policy))
            }
            Operation::RevokePeer => {
                let (pending, response) = self.checked_response(raw, now, operation)?;
                let context = pending.peer_context.ok_or(Error::Response)?;
                #[derive(Deserialize)]
                #[serde(deny_unknown_fields)]
                struct Revoked {
                    revoked: bool,
                }
                let result: Revoked =
                    serde_json::from_slice(&response.body).map_err(|_| Error::Response)?;
                if !result.revoked {
                    return Err(Error::Mismatch);
                }
                self.complete_response(now);
                Ok(LinkResponse::PeerRevoked(context.tenant_id))
            }
            Operation::Challenge => self.accept_challenge(raw, now).map(LinkResponse::Challenge),
            Operation::Authorize => self
                .accept_authorization(raw, now)
                .map(LinkResponse::Authorization),
            Operation::Cancel => self.accept_cancel(raw, now).map(LinkResponse::Cancellation),
        }
    }

    /// A response checked in the worker would still be untrusted here.
    /// Authenticate again with the enrollment pin and encrypted local nonce.
    pub fn accept(&mut self, raw: &[u8], now: u64) -> Result<()> {
        let operation = self.pending.as_ref().ok_or(Error::Response)?.operation;
        if matches!(
            operation,
            Operation::Challenge
                | Operation::Authorize
                | Operation::Cancel
                | Operation::RefreshPermissions
                | Operation::ListPeers
                | Operation::InvitePeer
                | Operation::ReplacePeerPermissions
                | Operation::RevokePeer
        ) {
            return Err(Error::Response);
        }
        let (pending, response) = self.checked_response(raw, now, operation)?;
        let nonce = hex::encode(pending.nonce);
        match operation {
            Operation::Enroll => {
                let r: EnrollmentReceipt =
                    serde_json::from_slice(&response.body).map_err(|_| Error::Response)?;
                if r.network != self.network
                    || r.network != Network::active()
                    || r.owner != self.owner
                    || r.nonce_hex != nonce
                    || r.server_pubkey_hex != self.server_pubkey_hex
                    || r.auth_pubkey_hex != self.auth_pubkey_hex
                    || r.event_pubkey_hex != self.event_pubkey_hex
                    || r.tenant_id != self.tenant_id
                {
                    return Err(Error::Mismatch);
                }
            }
            Operation::Status => {
                let r: TenantStatus =
                    serde_json::from_slice(&response.body).map_err(|_| Error::Response)?;
                if r.network != self.network
                    || r.network != Network::active()
                    || r.owner != self.owner
                    || r.server_pubkey_hex != self.server_pubkey_hex
                    || r.auth_pubkey_hex.as_ref() != Some(&self.auth_pubkey_hex)
                    || r.event_pubkey_hex.as_ref() != Some(&self.event_pubkey_hex)
                    || r.tenant_id != self.tenant_id
                    || !r.active
                    || !r.enrolled
                    || r.sequence < self.sequence
                    || r.vault_count > companion::MAX_VAULTS
                {
                    return Err(Error::Mismatch);
                }
                self.observed_height = r.height;
                self.sequence = r.sequence;
                self.vault_count = r.vault_count;
            }
            Operation::Register => {
                #[derive(Deserialize)]
                struct RegisterResponse {
                    network: Network,
                    created: bool,
                }
                let r: RegisterResponse =
                    serde_json::from_slice(&response.body).map_err(|_| Error::Response)?;
                if r.network != self.network || r.network != Network::active() || !r.created {
                    return Err(Error::Response);
                }
                self.vault_count = self.vault_count.saturating_add(1);
            }
            Operation::Challenge | Operation::Authorize | Operation::Cancel => {
                return Err(Error::Response);
            }
            Operation::RefreshPermissions
            | Operation::ListPeers
            | Operation::InvitePeer
            | Operation::ReplacePeerPermissions
            | Operation::RevokePeer => return Err(Error::Response),
        }
        self.complete_response(now);
        Ok(())
    }
}

pub use companion::{
    AuthorizationPolicy, AuthorizationReceipt, ChallengeReceipt, PeerInfo, PeerInvitation,
    SpendKind, VaultConfig, validate_vault_config,
};
#[cfg(test)]
mod tests;
