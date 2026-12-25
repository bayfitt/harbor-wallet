//! One-use envelopes for the unprivileged network process. This process can
//! forward the authorized request, but cannot sign the next one. The phone
//! accepts a reply only after checking it with the independently pinned key.
use super::{Error, Result, Secret, Session, files, inbox, random};
use chacha20poly1305::{
    XChaCha20Poly1305, XNonce,
    aead::{Aead, KeyInit, Payload},
};
use sha2::{Digest, Sha256};
use std::{
    fs,
    path::{Path, PathBuf},
};
pub use tower_link::{
    AuthorizationPolicy, AuthorizationReceipt, ChallengeReceipt, Dispatch, Invitation, Link,
    LinkResponse, MAX_INVITE, MAX_RESPONSE, MAX_TOWERS, PeerInfo, PeerInvitation, Service,
    SpendKind, VaultConfig,
};
pub use tower_link::{RouteMode, validate_vault_config};
use zeroize::Zeroizing;
const MAX_SEALED: usize = MAX_RESPONSE * 5 + 4096;
const SCOPE: &[u8] = harbor_net::scoped!("Harbor/", "/tower-delivery/v1").as_bytes();
const TTL: u64 = 15 * 60;
const OWNER_INVITATIONS_FILE: &str = "owner-invitations.enc";
const MAX_OWNER_INVITATIONS_BYTES: usize = 4 * 1024 * 1024;
const MAX_OWNER_INVITATIONS: usize = 256;
const OWNER_INVITATIONS_SCOPE: &[u8] =
    harbor_net::scoped!("Harbor/", "/owner-invitations/v1").as_bytes();

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize, PartialEq, Eq)]
pub struct PendingPeerInvitationInfo {
    pub tower_id: [u8; 32],
    pub tenant_id: String,
    pub label: String,
    pub received_at: u64,
    pub token_available: bool,
}

#[derive(serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct StoredPeerInvitation {
    info: PendingPeerInvitationInfo,
    invitation: Option<PeerInvitation>,
}

#[derive(Debug, Clone)]
pub enum TowerOperation {
    Accepted,
    Challenge(ChallengeReceipt),
    Authorization(AuthorizationReceipt),
    Cancellation(AuthorizationReceipt),
    OwnPermissions(harbor_control::Policy),
    Peers(Vec<PeerInfo>),
    FriendInvitation(PendingPeerInvitationInfo),
    PeerPermissions(harbor_control::Policy),
    PeerRevoked(String),
}

#[derive(Debug, Clone)]
pub struct TowerResponse {
    pub tower_id: [u8; 32],
    pub operation: TowerOperation,
}

#[derive(Debug, Clone)]
pub(crate) struct VerifiedChallenge {
    receipt: ChallengeReceipt,
    accepted_at: u64,
}

impl VerifiedChallenge {
    fn matches(&self, candidate: &ChallengeReceipt, now: u64) -> bool {
        now.saturating_sub(self.accepted_at) <= TTL
            && self.receipt.network == candidate.network
            && self.receipt.vault_id == candidate.vault_id
            && self.receipt.template_id == candidate.template_id
            && self.receipt.nonce_hex == candidate.nonce_hex
            && self.receipt.digest_hex == candidate.digest_hex
    }
}

fn ticket_path(root: &Path, key: &[u8; 32]) -> PathBuf {
    let id = hex::encode(Sha256::digest(key));
    root.join("deliveries").join(format!("{id}.job"))
}
pub fn reply_path(root: &Path, nonce: &[u8; 32]) -> PathBuf {
    root.join("deliveries")
        .join(format!("{}.reply", hex::encode(nonce)))
}

pub struct Delivery {
    pub request: Dispatch,
    recipient: ReplyRecipient,
}

enum ReplyRecipient {
    XWing(Vec<u8>),
    Legacy([u8; 32]),
}

#[derive(serde::Serialize, serde::Deserialize)]
struct TicketV2 {
    version: u8,
    recipient_xwing: Vec<u8>,
    request: Dispatch,
}
#[derive(serde::Serialize)]
struct TicketV2Ref<'a> {
    version: u8,
    recipient_xwing: &'a [u8],
    request: &'a Dispatch,
}
impl Delivery {
    pub(crate) fn prepare(
        root: &Path,
        recipient_xwing: Vec<u8>,
        request: &Dispatch,
    ) -> Result<Zeroizing<String>> {
        let key = Zeroizing::new(random::<32>()?);
        let ticket = TicketV2Ref {
            version: 2,
            recipient_xwing: &recipient_xwing,
            request,
        };
        let mut bytes = Zeroizing::new(serde_json::to_vec(&ticket).map_err(|_| Error::Corrupt)?);
        if bytes.len() > MAX_SEALED - 40 {
            return Err(Error::Size);
        }
        let cipher = XChaCha20Poly1305::new_from_slice(&*key).map_err(|_| Error::Corrupt)?;
        let nonce = random::<24>()?;
        let mut blob = nonce.to_vec();
        blob.extend(
            cipher
                .encrypt(
                    &XNonce::from(nonce),
                    Payload {
                        msg: bytes.as_mut_slice(),
                        aad: SCOPE,
                    },
                )
                .map_err(|_| Error::Corrupt)?,
        );
        let file = ticket_path(root, &key);
        if let Some(parent) = file.parent()
            && let Ok(entries) = fs::read_dir(parent)
        {
            for entry in entries.flatten().take(128) {
                if let Ok(modified) = entry.metadata().and_then(|m| m.modified())
                    && modified.elapsed().is_ok_and(|d| d.as_secs() > 3600)
                {
                    let _ = fs::remove_file(entry.path());
                }
            }
        }
        files::atomic(&file, &blob, false)?;
        Ok(Zeroizing::new(hex::encode(*key)))
    }
    pub fn take(root: &Path, ticket: &str, now: u64) -> Result<Self> {
        let mut key = Zeroizing::new([0u8; 32]);
        hex::decode_to_slice(ticket, &mut *key).map_err(|_| Error::Corrupt)?;
        let file = ticket_path(root, &key);
        // The deletion is the one-use claim. Concurrent readers cannot both
        // remove the same envelope. No plaintext hits disk, even on failure.
        let blob = files::read(&file, MAX_SEALED)?;
        fs::remove_file(&file)?;
        if blob.len() < 40 {
            return Err(Error::Corrupt);
        }
        let nonce = XNonce::try_from(&blob[..24]).map_err(|_| Error::Corrupt)?;
        let cipher = XChaCha20Poly1305::new_from_slice(&*key).map_err(|_| Error::Corrupt)?;
        let plain = Zeroizing::new(
            cipher
                .decrypt(
                    &nonce,
                    Payload {
                        msg: &blob[24..],
                        aad: SCOPE,
                    },
                )
                .map_err(|_| Error::Corrupt)?,
        );
        let (recipient, request) = match serde_json::from_slice::<TicketV2>(&plain) {
            Ok(ticket) if ticket.version == 2 => (
                ReplyRecipient::XWing(ticket.recipient_xwing),
                ticket.request,
            ),
            Ok(_) => return Err(Error::Corrupt),
            Err(_) => {
                let (recipient, request): ([u8; 32], Dispatch) =
                    serde_json::from_slice(&plain).map_err(|_| Error::Corrupt)?;
                (ReplyRecipient::Legacy(recipient), request)
            }
        };
        if request.issued > now.saturating_add(60) || now.saturating_sub(request.issued) > TTL {
            return Err(Error::Stale);
        }
        if request.wire.len() > MAX_RESPONSE {
            return Err(Error::Size);
        }
        tower_link::validate_onion(&request.onion)?;
        Ok(Self { request, recipient })
    }
    pub fn deliver(self, root: &Path, reply: &[u8]) -> Result<()> {
        if reply.is_empty() || reply.len() > MAX_RESPONSE {
            return Err(Error::Size);
        }
        let wire = match self.recipient {
            ReplyRecipient::XWing(recipient) => {
                inbox::seal_xwing(&recipient, reply, inbox::Purpose::TowerReply)?
            }
            ReplyRecipient::Legacy(recipient) => inbox::seal_legacy(&recipient, reply)?,
        };
        files::atomic(&reply_path(root, &self.request.nonce), &wire, false)
    }
}

impl Session {
    pub(crate) fn tower_key(&self, password: &str) -> Result<Zeroizing<[u8; 32]>> {
        let secret = Secret::decrypt(&self.wrapped, password)?;
        if *self.key != secret.metadata || *self.inbox_seed != secret.inbox {
            return Err(Error::Mismatch);
        }
        Ok(Zeroizing::new(secret.tower_key.ok_or(Error::Corrupt)?))
    }
    fn stage_tower(&mut self, link: Link, dispatch: Dispatch) -> Result<Zeroizing<String>> {
        let id = link.identity();
        let ticket = Delivery::prepare(
            &self.root,
            inbox::public_xwing(&self.inbox_seed)?,
            &dispatch,
        )?;
        let result = self.edit(|book| {
            if let Some(prior) = book.towers.iter_mut().find(|t| t.identity() == id) {
                if prior.auth_pubkey_hex != link.auth_pubkey_hex
                    || (prior.enrolled && !link.enrolled)
                {
                    return Err(Error::Mismatch);
                }
                *prior = link;
            } else {
                if book.towers.len() >= MAX_TOWERS {
                    return Err(Error::Size);
                }
                if book
                    .towers
                    .iter()
                    .any(|t| t.onion == link.onion && t.tenant_id == link.tenant_id)
                {
                    return Err(Error::Mismatch);
                }
                book.towers.push(link);
            }
            Ok(())
        });
        if result.is_err()
            && let Ok(key) = hex::decode(ticket.as_str())
            && let Ok(key) = key.try_into()
        {
            let _ = fs::remove_file(ticket_path(&self.root, &key));
        }
        result?;
        Ok(ticket)
    }
    pub fn join_tower(
        &mut self,
        invitation: &Invitation,
        password: &str,
        now: u64,
    ) -> Result<Zeroizing<String>> {
        let (link, request) = Link::enroll(invitation, &*self.tower_key(password)?, now)?;
        self.stage_tower(link, request)
    }
    pub fn refresh_tower(
        &mut self,
        id: [u8; 32],
        password: &str,
        now: u64,
    ) -> Result<Zeroizing<String>> {
        self.verified_tower_challenges.remove(&id);
        let mut link = self.tower(&id)?.clone();
        let request = link.status(&*self.tower_key(password)?, now)?;
        self.stage_tower(link, request)
    }

    pub fn refresh_permissions(
        &mut self,
        id: [u8; 32],
        password: &str,
        now: u64,
    ) -> Result<Zeroizing<String>> {
        self.verified_tower_challenges.remove(&id);
        let mut link = self.tower(&id)?.clone();
        let request = link.refresh_permissions(&*self.tower_key(password)?, now)?;
        self.stage_tower(link, request)
    }

    pub fn list_peers(
        &mut self,
        id: [u8; 32],
        password: &str,
        now: u64,
    ) -> Result<Zeroizing<String>> {
        self.verified_tower_challenges.remove(&id);
        let mut link = self.tower(&id)?.clone();
        let request = link.list_peers(&*self.tower_key(password)?, now)?;
        self.stage_tower(link, request)
    }

    pub fn invite_peer(
        &mut self,
        id: [u8; 32],
        password: &str,
        now: u64,
        tenant_id: &str,
        label: &str,
        grants: harbor_control::Grants,
    ) -> Result<Zeroizing<String>> {
        self.verified_tower_challenges.remove(&id);
        let mut link = self.tower(&id)?.clone();
        let request =
            link.invite_peer(&*self.tower_key(password)?, now, tenant_id, label, grants)?;
        self.stage_tower(link, request)
    }

    pub fn replace_peer_permissions(
        &mut self,
        id: [u8; 32],
        password: &str,
        now: u64,
        tenant_id: &str,
        expected_revision: u64,
        grants: harbor_control::Grants,
    ) -> Result<Zeroizing<String>> {
        self.verified_tower_challenges.remove(&id);
        let mut link = self.tower(&id)?.clone();
        let request = link.replace_peer_permissions(
            &*self.tower_key(password)?,
            now,
            tenant_id,
            expected_revision,
            grants,
        )?;
        self.stage_tower(link, request)
    }

    pub fn revoke_peer(
        &mut self,
        id: [u8; 32],
        password: &str,
        now: u64,
        tenant_id: &str,
    ) -> Result<Zeroizing<String>> {
        self.verified_tower_challenges.remove(&id);
        let mut link = self.tower(&id)?.clone();
        let request = link.revoke_peer(&*self.tower_key(password)?, now, tenant_id)?;
        self.stage_tower(link, request)
    }

    /// Lists safe metadata for owner invitations waiting for an explicit
    /// display or deletion action. No claim token is returned here.
    pub fn pending_peer_invitations(&self) -> Result<Vec<PendingPeerInvitationInfo>> {
        Ok(self
            .read_owner_invitations()?
            .into_iter()
            .map(|pending| pending.info)
            .collect())
    }

    /// One-shot release for an explicit QR/display action. The encrypted copy
    /// is erased before returning, so auto-lock or receipt loss cannot make a
    /// token silently reusable.
    pub fn take_peer_invitation_for_display(
        &mut self,
        id: [u8; 32],
        password: &str,
        tenant_id: &str,
    ) -> Result<PeerInvitation> {
        let _key = self.tower_key(password)?;
        if !self.tower(&id)?.owner {
            return Err(Error::Mismatch);
        }
        let mut invitations = self.read_owner_invitations()?;
        let pending = invitations
            .iter_mut()
            .find(|pending| pending.info.tower_id == id && pending.info.tenant_id == tenant_id)
            .ok_or(Error::Mismatch)?;
        let invitation = pending.invitation.take().ok_or(Error::Mismatch)?;
        pending.info.token_available = false;
        self.write_owner_invitations(&invitations)?;
        Ok(invitation)
    }

    /// Explicitly erases a stored one-use token while retaining its safe
    /// tenant ID/label in the recovery list for an eventual server-side revoke.
    pub fn erase_peer_invitation_secret(
        &mut self,
        id: [u8; 32],
        password: &str,
        tenant_id: &str,
    ) -> Result<()> {
        let _key = self.tower_key(password)?;
        if !self.tower(&id)?.owner {
            return Err(Error::Mismatch);
        }
        let mut invitations = self.read_owner_invitations()?;
        let pending = invitations
            .iter_mut()
            .find(|pending| pending.info.tower_id == id && pending.info.tenant_id == tenant_id)
            .ok_or(Error::Mismatch)?;
        pending.invitation = None;
        pending.info.token_available = false;
        self.write_owner_invitations(&invitations)
    }

    fn read_owner_invitations(&self) -> Result<Vec<StoredPeerInvitation>> {
        let path = self.root.join(OWNER_INVITATIONS_FILE);
        if !path.try_exists()? {
            return Ok(Vec::new());
        }
        let blob = files::read(&path, MAX_OWNER_INVITATIONS_BYTES)?;
        if blob.len() < 24 + 16 {
            return Err(Error::Corrupt);
        }
        let nonce = XNonce::try_from(&blob[..24]).map_err(|_| Error::Corrupt)?;
        let cipher =
            XChaCha20Poly1305::new_from_slice(self.key.as_ref()).map_err(|_| Error::Corrupt)?;
        let plaintext = Zeroizing::new(
            cipher
                .decrypt(
                    &nonce,
                    Payload {
                        msg: &blob[24..],
                        aad: OWNER_INVITATIONS_SCOPE,
                    },
                )
                .map_err(|_| Error::Corrupt)?,
        );
        let invitations: Vec<StoredPeerInvitation> =
            serde_json::from_slice(&plaintext).map_err(|_| Error::Corrupt)?;
        if invitations.len() > MAX_OWNER_INVITATIONS {
            return Err(Error::Corrupt);
        }
        let mut seen = std::collections::BTreeSet::new();
        for pending in &invitations {
            if pending.info.token_available != pending.invitation.is_some()
                || !seen.insert((pending.info.tower_id, pending.info.tenant_id.as_str()))
            {
                return Err(Error::Corrupt);
            }
            if let Some(invitation) = &pending.invitation
                && (invitation.tenant_id != pending.info.tenant_id
                    || invitation.label != pending.info.label
                    || invitation.owner)
            {
                return Err(Error::Corrupt);
            }
        }
        Ok(invitations)
    }

    fn write_owner_invitations(&self, invitations: &[StoredPeerInvitation]) -> Result<()> {
        if invitations.len() > MAX_OWNER_INVITATIONS {
            return Err(Error::Size);
        }
        let plaintext =
            Zeroizing::new(serde_json::to_vec(invitations).map_err(|_| Error::Corrupt)?);
        if plaintext.len() > MAX_OWNER_INVITATIONS_BYTES - 40 {
            return Err(Error::Size);
        }
        let nonce_bytes = random::<24>()?;
        let cipher =
            XChaCha20Poly1305::new_from_slice(self.key.as_ref()).map_err(|_| Error::Corrupt)?;
        let mut blob = nonce_bytes.to_vec();
        blob.extend(
            cipher
                .encrypt(
                    &XNonce::from(nonce_bytes),
                    Payload {
                        msg: &plaintext,
                        aad: OWNER_INVITATIONS_SCOPE,
                    },
                )
                .map_err(|_| Error::Corrupt)?,
        );
        files::atomic(&self.root.join(OWNER_INVITATIONS_FILE), &blob, true)
    }

    fn store_peer_invitation(
        &self,
        tower_id: [u8; 32],
        invitation: PeerInvitation,
        received_at: u64,
    ) -> Result<PendingPeerInvitationInfo> {
        let link = self.tower(&tower_id)?;
        if !link.owner
            || invitation.owner
            || invitation.network != link.network
            || invitation.service != link.service.hub_role()
            || invitation.onion != link.onion
        {
            return Err(Error::Mismatch);
        }
        let mut invitations = self.read_owner_invitations()?;
        if let Some(existing) = invitations.iter().find(|pending| {
            pending.info.tower_id == tower_id && pending.info.tenant_id == invitation.tenant_id
        }) {
            if existing.invitation.as_ref().is_some_and(|prior| {
                prior.claim_token_hex == invitation.claim_token_hex
                    && prior.server_pubkey_hex == invitation.server_pubkey_hex
                    && prior.event_pubkey_hex == invitation.event_pubkey_hex
            }) {
                return Ok(existing.info.clone());
            }
            return Err(Error::Mismatch);
        }
        if invitations.len() >= MAX_OWNER_INVITATIONS {
            return Err(Error::Size);
        }
        let info = PendingPeerInvitationInfo {
            tower_id,
            tenant_id: invitation.tenant_id.clone(),
            label: invitation.label.clone(),
            received_at,
            token_available: true,
        };
        invitations.push(StoredPeerInvitation {
            info: info.clone(),
            invitation: Some(invitation),
        });
        self.write_owner_invitations(&invitations)?;
        Ok(info)
    }

    fn remove_peer_invitation(&self, tower_id: [u8; 32], tenant_id: &str) -> Result<()> {
        let mut invitations = self.read_owner_invitations()?;
        let old_len = invitations.len();
        invitations.retain(|pending| {
            pending.info.tower_id != tower_id || pending.info.tenant_id != tenant_id
        });
        if invitations.len() != old_len {
            self.write_owner_invitations(&invitations)?;
        }
        Ok(())
    }

    fn reconcile_peer_invitations(&self, tower_id: [u8; 32], peers: &[PeerInfo]) -> Result<()> {
        let mut invitations = self.read_owner_invitations()?;
        let old_len = invitations.len();
        invitations.retain(|pending| {
            if pending.info.tower_id != tower_id {
                return true;
            }
            let Some(peer) = peers
                .iter()
                .find(|peer| peer.tenant_id == pending.info.tenant_id)
            else {
                return true;
            };
            !peer.enrolled && peer.invited
        });
        if invitations.len() != old_len {
            self.write_owner_invitations(&invitations)?;
        }
        Ok(())
    }
    pub fn register_vault(
        &mut self,
        id: [u8; 32],
        vault: &VaultConfig,
        password: &str,
        now: u64,
    ) -> Result<Zeroizing<String>> {
        self.verified_tower_challenges.remove(&id);
        let mut link = self.tower(&id)?.clone();
        let request = link.register(&*self.tower_key(password)?, now, vault)?;
        self.stage_tower(link, request)
    }

    /// Requests a signed, transaction-bound challenge for a local pinned
    /// template. The spend nonce is random and appears in the verified receipt.
    pub fn challenge_vault(
        &mut self,
        id: [u8; 32],
        vault: &VaultConfig,
        template_id: &str,
        password: &str,
        now: u64,
    ) -> Result<Zeroizing<String>> {
        self.verified_tower_challenges.remove(&id);
        let mut link = self.tower(&id)?.clone();
        let spend_nonce = hex::encode(random::<32>()?);
        let request = link.challenge(
            &*self.tower_key(password)?,
            now,
            vault,
            template_id,
            &spend_nonce,
        )?;
        self.stage_tower(link, request)
    }

    /// Signs the verified challenge with the phone login key and submits the
    /// exact local transaction. A hardware signature is required when the
    /// policy says so. The challenge is one-use and session-only.
    pub fn authorize_vault(
        &mut self,
        id: [u8; 32],
        vault: &VaultConfig,
        challenge: &ChallengeReceipt,
        hardware_signature_hex: Option<String>,
        password: &str,
        now: u64,
    ) -> Result<Zeroizing<String>> {
        self.require_verified_challenge(id, challenge, now)?;
        let mut link = self.tower(&id)?.clone();
        let root = self.tower_key(password)?;
        let authorization =
            link.sign_authorization(&root, vault, challenge, hardware_signature_hex)?;
        let request = link.authorize(&root, now, vault, &authorization)?;
        let ticket = self.stage_tower(link, request)?;
        self.verified_tower_challenges.remove(&id);
        Ok(ticket)
    }

    /// Same one-use challenge path, restricted to the pinned cold-cancel
    /// template by `Link::cancel`. This obtains authorization only; it never
    /// broadcasts the returned transaction.
    pub fn cancel_vault(
        &mut self,
        id: [u8; 32],
        vault: &VaultConfig,
        challenge: &ChallengeReceipt,
        hardware_signature_hex: Option<String>,
        password: &str,
        now: u64,
    ) -> Result<Zeroizing<String>> {
        self.require_verified_challenge(id, challenge, now)?;
        let mut link = self.tower(&id)?.clone();
        let root = self.tower_key(password)?;
        let authorization =
            link.sign_authorization(&root, vault, challenge, hardware_signature_hex)?;
        let request = link.cancel(&root, now, vault, &authorization)?;
        let ticket = self.stage_tower(link, request)?;
        self.verified_tower_challenges.remove(&id);
        Ok(ticket)
    }

    fn require_verified_challenge(
        &self,
        id: [u8; 32],
        challenge: &ChallengeReceipt,
        now: u64,
    ) -> Result<()> {
        if self
            .verified_tower_challenges
            .get(&id)
            .is_some_and(|verified| verified.matches(challenge, now))
        {
            Ok(())
        } else {
            Err(Error::Consent)
        }
    }
    pub fn tower(&self, id: &[u8; 32]) -> Result<&Link> {
        self.book
            .towers
            .iter()
            .find(|t| t.identity() == *id)
            .ok_or(Error::Mismatch)
    }
    pub fn forget_tower(&mut self, id: [u8; 32], password: &str) -> Result<()> {
        let _key = self.tower_key(password)?;
        self.tower(&id)?;
        self.verified_tower_challenges.remove(&id);
        self.edit(|book| {
            book.towers.retain(|t| t.identity() != id);
            Ok(())
        })
    }

    pub fn set_app_route(&mut self, id: [u8; 32], mode: RouteMode, password: &str) -> Result<()> {
        let _key = self.tower_key(password)?;
        self.edit(|book| {
            let link = book
                .towers
                .iter_mut()
                .find(|t| t.identity() == id)
                .ok_or(Error::Mismatch)?;
            let broker = link.broker.as_ref().ok_or(Error::Mismatch)?;
            broker.validate().map_err(|_| Error::Mismatch)?;
            if broker.member.tenant != link.tenant_id
                || broker.member.role != link.service.hub_role()
                || broker.member.onion != link.onion
                || broker.member.server != link.server_pubkey_hex
                || broker.member.observer != link.event_pubkey_hex
                || !broker.supports(mode)
            {
                return Err(Error::Mismatch);
            }
            link.mesh = None;
            link.route_mode = mode;
            Ok(())
        })
    }

    /// Stores the operator-approved private-network route inside the
    /// encrypted wallet. Route syntax and tailnet identity are also checked by
    /// the UI and transport before a request is sent.
    pub fn set_tower_route(
        &mut self,
        id: [u8; 32],
        mesh: Option<String>,
        password: &str,
    ) -> Result<()> {
        let _key = self.tower_key(password)?;
        if let Some(route) = &mesh {
            if route.is_empty()
                || !route.is_ascii()
                || route.bytes().any(|byte| byte.is_ascii_control())
            {
                return Err(Error::Mismatch);
            }
            if route.len() > 384 {
                return Err(Error::Size);
            }
        }
        self.edit(|book| {
            let link = book
                .towers
                .iter_mut()
                .find(|link| link.identity() == id)
                .ok_or(Error::Mismatch)?;
            if link.broker.is_some() {
                return Err(Error::Mismatch);
            }
            link.mesh = mesh;
            Ok(())
        })
    }
    /// A network process can forge an HPKE envelope. Inner signatures and the
    /// request nonce are authoritative. Never mark enrollment active on I/O alone.
    pub fn consume_tower_responses(&mut self, now: u64) -> Result<Vec<TowerResponse>> {
        let mut accepted = Vec::new();
        let mut rejected = None;
        for index in 0..self.book.towers.len() {
            let Some(pending) = self.book.towers[index].pending.as_ref() else {
                continue;
            };
            let file = reply_path(&self.root, &pending.nonce);
            if !file.try_exists()? {
                continue;
            }
            let mut link = self.book.towers[index].clone();
            let verified = (|| -> Result<LinkResponse> {
                let wire = files::read(&file, inbox::max_envelope(MAX_RESPONSE))?;
                let bytes = inbox::open_for(&self.inbox_seed, &wire, inbox::Purpose::TowerReply)?;
                Ok(link.accept_pending(&bytes, now)?)
            })();
            match verified {
                Ok(response) => {
                    let id = link.identity();
                    let operation = match response {
                        LinkResponse::Accepted => TowerOperation::Accepted,
                        LinkResponse::Challenge(receipt) => {
                            self.verified_tower_challenges.insert(
                                id,
                                VerifiedChallenge {
                                    receipt: receipt.clone(),
                                    accepted_at: now,
                                },
                            );
                            TowerOperation::Challenge(receipt)
                        }
                        LinkResponse::Authorization(receipt) => {
                            self.verified_tower_challenges.remove(&id);
                            TowerOperation::Authorization(receipt)
                        }
                        LinkResponse::Cancellation(receipt) => {
                            self.verified_tower_challenges.remove(&id);
                            TowerOperation::Cancellation(receipt)
                        }
                        LinkResponse::OwnPermissions(policy) => {
                            TowerOperation::OwnPermissions(policy)
                        }
                        LinkResponse::Peers(peers) => {
                            self.reconcile_peer_invitations(id, &peers)?;
                            TowerOperation::Peers(peers)
                        }
                        LinkResponse::FriendInvitation(invitation) => {
                            TowerOperation::FriendInvitation(self.store_peer_invitation(
                                id,
                                *invitation,
                                now,
                            )?)
                        }
                        LinkResponse::PeerPermissions(policy) => {
                            TowerOperation::PeerPermissions(policy)
                        }
                        LinkResponse::PeerRevoked(tenant_id) => {
                            self.remove_peer_invitation(id, &tenant_id)?;
                            TowerOperation::PeerRevoked(tenant_id)
                        }
                    };
                    self.edit(|b| {
                        b.towers[index] = link;
                        Ok(())
                    })?;
                    accepted.push(TowerResponse {
                        tower_id: id,
                        operation,
                    });
                }
                Err(err) => {
                    rejected = Some(err);
                }
            }
            fs::remove_file(file)?;
        }
        match rejected {
            Some(err) => Err(err),
            None => Ok(accepted),
        }
    }

    /// Compatibility wrapper for callers that only need an accepted count.
    pub fn consume_towers(&mut self, now: u64) -> Result<usize> {
        Ok(self.consume_tower_responses(now)?.len())
    }
}

#[cfg(test)]
mod migration_tests {
    use super::*;
    use chacha20poly1305::{KeyInit, aead::Aead};
    use k256::ecdsa::SigningKey;

    const ONION: &str = "mempoolhqx4isw62xs7abwphsq7ldayuidyx2v2oethdhhj6mlo2r6ad.onion";

    #[test]
    fn old_tower_ticket_can_finish_with_a_legacy_reply() {
        let root = tempfile::tempdir().expect("temp root");
        let seed = [23; 32];
        let recipient = inbox::public(&seed);
        let request = Dispatch {
            service: Service::Recovery,
            onion: ONION.into(),
            mesh: None,
            broker: None,
            route_mode: RouteMode::Tor,
            nonce: [41; 32],
            issued: 1_790_000_000,
            wire: vec![1, 2, 3],
        };

        // Recreate the prior on-disk ticket format: encrypted JSON tuple
        // `(legacy recipient, Dispatch)` under the one-use local ticket key.
        let key = Zeroizing::new(random::<32>().expect("ticket key"));
        let plain =
            Zeroizing::new(serde_json::to_vec(&(recipient, &request)).expect("legacy ticket JSON"));
        let nonce_bytes = random::<24>().expect("ticket nonce");
        let cipher = XChaCha20Poly1305::new_from_slice(&*key).expect("ticket cipher");
        let mut blob = nonce_bytes.to_vec();
        blob.extend(
            cipher
                .encrypt(
                    &XNonce::from(nonce_bytes),
                    Payload {
                        msg: &plain,
                        aad: SCOPE,
                    },
                )
                .expect("ticket encryption"),
        );
        let path = ticket_path(root.path(), &key);
        fs::create_dir_all(path.parent().expect("ticket directory")).expect("create directory");
        files::atomic(&path, &blob, false).expect("store old ticket");

        let ticket = hex::encode(*key);
        let delivery = Delivery::take(root.path(), &ticket, request.issued).expect("take old");
        delivery
            .deliver(root.path(), b"legacy tower reply")
            .expect("complete old ticket");
        let wire = files::read(
            &reply_path(root.path(), &request.nonce),
            inbox::max_envelope(MAX_RESPONSE),
        )
        .expect("read reply");
        assert_eq!(
            inbox::open_for(&seed, &wire, inbox::Purpose::TowerReply)
                .expect("open legacy reply")
                .as_slice(),
            b"legacy tower reply"
        );
    }

    fn test_friend_invitation(tenant: &str, slot: u8, token: &str) -> PeerInvitation {
        let server = SigningKey::from_slice(&[slot.wrapping_add(40); 32]).unwrap();
        let event = SigningKey::from_slice(&[slot.wrapping_add(60); 32]).unwrap();
        let sec1 =
            |key: &SigningKey| hex::encode(key.verifying_key().to_sec1_point(true).as_bytes());
        let server_pub = sec1(&server);
        let event_pub = sec1(&event);
        let member = harbor_control::Member {
            role: harbor_control::Tower::Recovery,
            onion: ONION.into(),
            tenant: tenant.into(),
            slot,
            policy: harbor_control::Policy {
                revision: 1,
                grants: harbor_control::Grants::default(),
            },
            server: server_pub.clone(),
            observer: event_pub.clone(),
        };
        let pins = harbor_control::Pins {
            ed25519: "5866666666666666666666666666666666666666666666666666666666666666".into(),
            ml_dsa_65: "01".repeat(48),
            mini_lease: None,
            wireguard: hex::encode(harbor_control::public(&[71; 32])),
            relay: hex::encode(harbor_control::public(&[72; 32])),
            relay_hub: hex::encode(harbor_control::public(&[73; 32])),
        };
        let broker = harbor_control::Access::issue(&[74; 32], member, pins, None).unwrap();
        PeerInvitation {
            network: companion::Network::active(),
            service: harbor_control::Tower::Recovery,
            onion: ONION.into(),
            tenant_id: tenant.into(),
            label: tenant.into(),
            owner: false,
            claim_token_hex: token.into(),
            server_pubkey_hex: server_pub,
            event_pubkey_hex: event_pub,
            broker,
        }
    }

    #[test]
    fn owner_invitation_token_is_encrypted_persisted_and_one_shot() {
        let root = tempfile::tempdir().unwrap();
        let signer = wallet_keys::restore_mnemonic(
            "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about",
            "",
        )
        .unwrap();
        let descriptor = signer.descriptors().unwrap().0;
        let password = "correct horse battery staple";
        let mut session = crate::Session::create(
            root.path(),
            crate::Creation::Watch {
                descriptor_or_tpub: &descriptor,
            },
            password,
        )
        .unwrap();
        let owner_link = Link {
            network: companion::Network::active(),
            owner: true,
            service: Service::Recovery,
            onion: ONION.into(),
            mesh: None,
            broker: None,
            route_mode: RouteMode::Tor,
            tenant_id: "owner".into(),
            server_pubkey_hex: "02".to_owned() + &"11".repeat(32),
            event_pubkey_hex: "02".to_owned() + &"22".repeat(32),
            auth_pubkey_hex: "02".to_owned() + &"33".repeat(32),
            enrolled: true,
            verified_at: 1,
            observed_height: 0,
            sequence: 0,
            vault_count: 0,
            pending: None,
        };
        let tower_id = owner_link.identity();
        session
            .edit(|book| {
                book.towers.push(owner_link);
                Ok(())
            })
            .unwrap();

        let token = "a5".repeat(32);
        let info = session
            .store_peer_invitation(
                tower_id,
                test_friend_invitation("friend-one", 2, &token),
                99,
            )
            .unwrap();
        assert!(info.token_available);
        assert_eq!(
            session.pending_peer_invitations().unwrap().as_slice(),
            std::slice::from_ref(&info)
        );
        let invite_path = root.path().join(OWNER_INVITATIONS_FILE);
        let ciphertext = files::read(&invite_path, MAX_OWNER_INVITATIONS_BYTES).unwrap();
        assert!(
            !ciphertext
                .windows(token.len())
                .any(|window| window == token.as_bytes())
        );

        let shown = session
            .take_peer_invitation_for_display(tower_id, password, "friend-one")
            .unwrap();
        assert_eq!(shown.claim_token_hex, token);
        drop(shown);
        assert!(!session.pending_peer_invitations().unwrap()[0].token_available);
        assert!(
            session
                .take_peer_invitation_for_display(tower_id, password, "friend-one")
                .is_err()
        );

        let second_token = "b6".repeat(32);
        session
            .store_peer_invitation(
                tower_id,
                test_friend_invitation("friend-two", 3, &second_token),
                100,
            )
            .unwrap();
        session
            .erase_peer_invitation_secret(tower_id, password, "friend-two")
            .unwrap();
        let metadata = session.pending_peer_invitations().unwrap();
        assert_eq!(metadata.len(), 2);
        assert!(metadata.iter().all(|entry| !entry.token_available));
        drop(session);

        let mut session = crate::Session::open(root.path(), password).unwrap();
        assert_eq!(session.pending_peer_invitations().unwrap(), metadata);
        assert!(
            session
                .take_peer_invitation_for_display(tower_id, password, "friend-two")
                .is_err()
        );
    }
}
