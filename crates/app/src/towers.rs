//! The invite is never a page field, clipboard export, or status message.
//! Only the public pins are shown and only a password can authorize delivery.
use crate::{
    model::{Controller, Effect, Import, Invalid, Prompt, Result, Screen},
    pages::{heading, short},
};
use sync_engine::time;
use wallet_state::towers::{
    self, AuthorizationPolicy, AuthorizationReceipt, ChallengeReceipt, Invitation, Service,
    SpendKind, TowerOperation, TowerResponse, VaultConfig,
};
use wallet_view::{Icon as I, Mode, Page};
use zeroize::Zeroizing;

#[derive(Default)]
pub(crate) struct Towers {
    pub(crate) invite: Option<Invitation>,
    target: Option<[u8; 32]>,
    pub(crate) vault: Option<VaultConfig>,
    selected_template: Option<String>,
    approval_kind: Option<ApprovalKind>,
    challenge: Option<ChallengeReceipt>,
    challenge_expires_at: Option<u64>,
    hardware_signature_hex: Option<String>,
    completed: Option<CompletedApproval>,
    pending_approval: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ApprovalKind {
    Spend,
    Cancellation,
}

#[derive(Clone, Debug)]
enum CompletedApproval {
    Spend(AuthorizationReceipt),
    Cancellation(AuthorizationReceipt),
}
impl Controller {
    /// Accepts only responses already verified by `wallet-state`. Challenge
    /// details remain transient and expire locally after the session TTL.
    pub(crate) fn accept_tower_receipts(&mut self, responses: Vec<TowerResponse>) {
        let target = self.towers.target;
        for response in responses {
            if Some(response.tower_id) != target {
                continue;
            }
            match response.operation {
                TowerOperation::Accepted => {
                    self.message = "The watchtower verified the request.".into();
                    if self.towers.pending_approval {
                        self.towers.pending_approval = false;
                        self.go(Screen::TowerInfo);
                    }
                }
                TowerOperation::Challenge(receipt) => {
                    let Some(vault) = self.towers.vault.as_ref() else {
                        self.warning = "The verified challenge has no open vault review.".into();
                        continue;
                    };
                    let Some(template) = vault
                        .templates
                        .iter()
                        .find(|template| template.id == receipt.template_id)
                    else {
                        self.warning = "The challenge does not match a reviewed template.".into();
                        continue;
                    };
                    if receipt.vault_id != vault.id || receipt.network != vault.network {
                        self.warning = "The challenge does not match the reviewed vault.".into();
                        continue;
                    }
                    self.towers.selected_template = Some(template.id.clone());
                    self.towers.approval_kind = Some(if template.kind == SpendKind::CancelToCold {
                        ApprovalKind::Cancellation
                    } else {
                        ApprovalKind::Spend
                    });
                    self.towers.challenge_expires_at = Some(time().saturating_add(15 * 60));
                    self.towers.challenge = Some(receipt);
                    self.towers.completed = None;
                    self.towers.pending_approval = false;
                    self.go(Screen::TowerApproval);
                }
                TowerOperation::Authorization(receipt) => {
                    self.accept_completion(receipt, false);
                }
                TowerOperation::Cancellation(receipt) => {
                    self.accept_completion(receipt, true);
                }
                other => self.accept_friend_receipt(other),
            }
        }
    }

    fn accept_completion(&mut self, receipt: AuthorizationReceipt, cancellation: bool) {
        let matches_review = self.towers.vault.as_ref().is_some_and(|vault| {
            receipt.network == vault.network
                && receipt.vault_id == vault.id
                && vault.templates.iter().any(|template| {
                    template.id == receipt.template_id
                        && template.txid == receipt.txid
                        && template
                            .raw_tx_hex
                            .eq_ignore_ascii_case(&receipt.raw_tx_hex)
                })
        });
        if !matches_review || receipt.broadcast {
            self.warning =
                "The receipt does not match the reviewed transaction or reports a broadcast."
                    .into();
            return;
        }
        self.towers.selected_template = Some(receipt.template_id.clone());
        self.towers.approval_kind = Some(if cancellation {
            ApprovalKind::Cancellation
        } else {
            ApprovalKind::Spend
        });
        self.towers.challenge = None;
        self.towers.challenge_expires_at = None;
        self.towers.completed = Some(if cancellation {
            CompletedApproval::Cancellation(receipt)
        } else {
            CompletedApproval::Spend(receipt)
        });
        self.towers.pending_approval = false;
        self.go(Screen::TowerApproval);
    }

    pub(crate) fn clear_approval(&mut self) {
        self.towers.selected_template = None;
        self.towers.approval_kind = None;
        self.towers.challenge = None;
        self.towers.challenge_expires_at = None;
        self.towers.hardware_signature_hex = None;
        self.towers.completed = None;
        self.towers.pending_approval = false;
    }

    pub(crate) fn tower_id(&self) -> Result<[u8; 32]> {
        self.towers.target.ok_or(Invalid("Choose a watchtower."))
    }
    pub(crate) fn available_for_tower(&self) -> Result<()> {
        if !self.prefs.online {
            return Err(Invalid(
                "Enable networking under Network and privacy. The invitation stays offline until you confirm.",
            ));
        }
        if self.running() {
            return Err(Invalid("Wait for the current network task to finish."));
        }
        Ok(())
    }
    pub(crate) fn tower_page(&self) -> Result<Page> {
        let session = self.session()?;
        let book = session.book();
        use Screen::*;
        Ok(match self.screen {
            Towers => {
                let mut p = heading("Watchtowers");
                p.intro =
                    "Join someone’s tower with a private invitation, or run your own companion."
                        .into();
                p.caption="Each account gets a different login key. Back up the encrypted wallet after joining. Your recovery words alone won’t restore these logins.".into();
                p.banner="A tower can see the vault records you send. A signed status report cannot prove the server will act in time.".into();
                p.primary = "Open invitation".into();
                p.primary_icon = Some(I::Folder);
                p.secondary = "Paste invitation".into();
                p.secondary_icon = Some(I::Copy);
                p.row(
                    286,
                    I::Scan,
                    "Scan invitation",
                    "Scan a friend’s private animated QR code",
                    "",
                    0,
                );
                if !book.towers.is_empty() {
                    p.section = "Your connections".into();
                }
                for (i, t) in book.towers.iter().enumerate() {
                    p.row(
                        1000 + i as i32,
                        I::Tower,
                        format!("{} · {}", t.service.name(), t.tenant_id),
                        short(&t.onion),
                        if t.pending.is_some() {
                            "Pending"
                        } else if t.enrolled {
                            "Joined"
                        } else {
                            "Unverified"
                        },
                        0,
                    );
                }
                p.row(
                    181,
                    I::Wifi,
                    "Network and privacy",
                    if self.prefs.online {
                        "Tor by default"
                    } else {
                        "Offline"
                    },
                    "",
                    0,
                );
                p
            }
            TowerReview => {
                let inv = self
                    .towers
                    .invite
                    .as_ref()
                    .ok_or(Invalid("Open the invitation again."))?;
                let mut p = heading("Check invitation");
                p.intro = format!(
                    "{} · {} · {}",
                    inv.service.name(),
                    inv.tenant_id,
                    harbor_net::BADGE
                );
                p.value = format!(
                    "Onion address\n{}\n\nServer key\n{}\n\nObserver key\n{}",
                    inv.onion, inv.server_pubkey_hex, inv.event_pubkey_hex
                );
                p.banner="Compare these details with the operator over a second channel. A substituted invitation can send your vault to someone else.".into();
                if let Some(access) = &inv.broker {
                    p.value.push_str(&format!(
                        "\n\nApp connection fingerprint\n{}",
                        access.fingerprint()
                    ));
                    let role = if inv.owner {
                        "OWNER · May invite and revoke peers"
                    } else {
                        "Friend account"
                    };
                    let names = access.member.policy.grants.names();
                    p.value.push_str(&format!(
                        "\n\n{role}\nPermissions\n{}",
                        if names.is_empty() { "None" } else { &names }
                    ));
                    p.caption="Enrollment uses Tor and hybrid TLS. You can opt into other available routes after pairing. Verify the fingerprint with the operator.".into();
                } else {
                    p.caption = "This legacy invitation has no hybrid identity.".into();
                }
                p.primary = "I verified the keys".into();
                p.primary_icon = Some(I::Shield);
                p
            }
            TowerInfo => {
                let link = session.tower(&self.tower_id()?)?;
                let mut p = heading(link.service.name());
                p.intro = format!("{} · {}", link.tenant_id, short(&link.onion));
                if let Some(wait) = &link.pending {
                    p.banner = if time().saturating_sub(wait.issued) > 900 {
                        "Request timed out. Check status to see if the server received it.".into()
                    } else {
                        "Waiting for a verified receipt. If delivery fails, check status before retrying.".into()
                    };
                }
                if link.enrolled {
                    p.value = format!(
                        "{} vaults · Last reported block {}",
                        link.vault_count, link.observed_height
                    );
                    p.caption = if link.verified_at == 0 {
                        "Restored account. Verify its current status.".into()
                    } else {
                        format!(
                            "Last signed reply {} min ago. Back up the wallet after changes.",
                            time().saturating_sub(link.verified_at) / 60
                        )
                    };
                } else {
                    p.value = "Enrollment unverified".into();
                }
                if self.status.error {
                    p.message = self.status.stage.clone()
                }
                p.primary = "Check status".into();
                p.primary_icon = Some(I::Search);
                if link.enrolled {
                    p.secondary = "Review a vault file".into();
                    p.secondary_icon = Some(I::FolderPlus);
                }
                if link.enrolled && link.broker.is_some() {
                    if link.owner {
                        p.row(
                            291,
                            I::People,
                            "Manage friends",
                            "Invite, change individual permissions or revoke",
                            "",
                            0,
                        );
                    } else {
                        p.row(
                            291,
                            I::People,
                            "My permissions",
                            "Review or refresh your access",
                            "",
                            0,
                        );
                    }
                    p.row(
                        287,
                        I::Block,
                        "Peer data",
                        "Blocks, proofs, filters and signed checkpoints",
                        "",
                        0,
                    );
                }
                p.section = "Public connection details".into();
                p.row(
                    182,
                    I::Copy,
                    "Copy phone login key",
                    &link.auth_pubkey_hex,
                    "",
                    0,
                );
                p.row(
                    183,
                    I::Copy,
                    "Copy server key",
                    &link.server_pubkey_hex,
                    "",
                    0,
                );
                p.row(
                    184,
                    I::Copy,
                    "Copy observer key",
                    &link.event_pubkey_hex,
                    "",
                    0,
                );
                p.row(185, I::Copy, "Copy onion address", &link.onion, "", 0);
                p.row(
                    282,
                    I::Wifi,
                    if link.broker.is_some() {
                        "App connection"
                    } else {
                        "Legacy private route"
                    },
                    if link.broker.is_some() {
                        crate::mesh::route_name(link.route_mode)
                    } else if link.mesh.is_some() {
                        "System VPN · legacy"
                    } else {
                        "Tor · legacy"
                    },
                    "",
                    0,
                );
                p.row(
                    186,
                    I::Alert,
                    "Forget connection",
                    "The server keeps its copy and any active jobs.",
                    "",
                    2,
                );
                p
            }
            TowerIntent => {
                let vault = self
                    .towers
                    .vault
                    .as_ref()
                    .ok_or(Invalid("Open a vault policy first."))?;
                let link = session.tower(&self.tower_id()?)?;
                let mut p = heading("Choose a template");
                p.mode = Mode::Warning;
                p.intro = format!(
                    "{} · {} · {}",
                    link.tenant_id,
                    vault.id,
                    vault.network.name()
                );
                p.banner = "The phone will request a signed, short lived challenge for this exact pre-signed transaction. Review its transaction ID and digest before approving.".into();
                p.section = "Pinned transactions".into();
                for (index, template) in vault.templates.iter().enumerate() {
                    let is_cancel = template.kind == SpendKind::CancelToCold;
                    p.row(
                        1200 + index as i32,
                        if is_cancel { I::Shield } else { I::Send },
                        if is_cancel {
                            "Cancel to cold"
                        } else {
                            "Authorize spend"
                        },
                        format!("{} · {}", template.id, template.txid),
                        "Request challenge",
                        0,
                    );
                }
                p
            }
            TowerApproval => {
                let vault = self
                    .towers
                    .vault
                    .as_ref()
                    .ok_or(Invalid("Open a vault policy first."))?;
                let mut p = heading("Review approval");
                p.mode = Mode::Warning;
                if let Some(challenge) = self.towers.challenge.as_ref() {
                    let expires = self
                        .towers
                        .challenge_expires_at
                        .unwrap_or_default()
                        .saturating_sub(time());
                    let template = vault
                        .templates
                        .iter()
                        .find(|template| template.id == challenge.template_id)
                        .ok_or(Invalid(
                            "The challenged transaction is no longer available.",
                        ))?;
                    p.intro = format!(
                        "{} · {} · {}",
                        challenge.network.name(),
                        challenge.vault_id,
                        challenge.template_id
                    );
                    p.value = format!(
                        "Transaction ID\n{}\n\nLocal transaction digest\n{}\n\nInput value · virtual size\n{} · {} vbytes",
                        template.txid,
                        challenge.digest_hex,
                        self.money(template.input_value_sats),
                        template.vsize
                    );
                    p.banner = if expires == 0 {
                        "This verified challenge expired. Return and request a fresh challenge before authorizing.".into()
                    } else {
                        format!(
                            "Verified server challenge · expires in {expires} seconds. Approval signs only the displayed local template."
                        )
                    };
                    p.caption = "The companion returns a signed transaction for manual export. It does not broadcast.".into();
                    if expires > 0 {
                        p.primary = match self.towers.approval_kind {
                            Some(ApprovalKind::Cancellation) => "Review and cancel".into(),
                            _ => "Review and authorize".into(),
                        };
                        p.primary_icon = Some(I::Shield);
                    }
                } else if let Some(completed) = self.towers.completed.as_ref() {
                    let receipt = match completed {
                        CompletedApproval::Spend(receipt)
                        | CompletedApproval::Cancellation(receipt) => receipt,
                    };
                    p.intro = format!(
                        "{} · {} · {}",
                        receipt.network.name(),
                        receipt.vault_id,
                        receipt.template_id
                    );
                    p.value = format!(
                        "Transaction ID\n{}\n\nAuthorization digest\n{}",
                        receipt.txid, receipt.authorization_digest_hex
                    );
                    p.banner = if receipt.broadcast {
                        "The receipt reports a broadcast. Do not reuse this transaction; verify network history.".into()
                    } else {
                        "Signed transaction ready for manual export. Harbor has not broadcast it."
                            .into()
                    };
                    p.caption = "Only export this transaction after verifying the destination and amount with your offline signer.".into();
                    p.primary = "Copy signed transaction".into();
                    p.primary_icon = Some(I::Copy);
                } else if self.towers.pending_approval {
                    p.intro = format!("{} · {}", vault.id, harbor_net::BADGE);
                    p.value = "Waiting for the matching signed reply. The request does not broadcast a transaction.".into();
                    p.banner = "Check the connection status if delivery times out. Do not repeat the approval until you know whether the server received it.".into();
                } else {
                    p.intro = format!("{} · {}", vault.id, harbor_net::BADGE);
                    p.value = "No active approval. Return to choose a template and request a fresh challenge.".into();
                }
                p
            }
            VaultReview => {
                let v = self
                    .towers
                    .vault
                    .as_ref()
                    .ok_or(Invalid("Open a vault policy first."))?;
                let t = session.tower(&self.tower_id()?)?;
                let mut p = heading("Review vault");
                p.mode = Mode::Warning;
                p.intro = format!("{} · {} · {}", t.service.name(), t.tenant_id, v.id);
                p.value = format!(
                    "Maximum {}\nFee up to {} · {}\nChild fee up to {}\n\nCold output script\n{}",
                    self.money(v.max_amount_sats),
                    self.money(v.max_fee_sats),
                    self.money_rate(v.max_fee_rate_sat_vb),
                    self.money(v.max_cpfp_fee_sats),
                    v.cold_script_pubkey_hex
                );
                if let Some(r) = &v.recovery_watch {
                    p.caption = format!(
                        "Recovery delay {} blocks, starting at block {}.",
                        r.delay_blocks, r.confirmation_height
                    );
                }
                p.banner="This sends signed transactions. Verify scripts, values and transaction IDs with the offline signer. Anyone holding these transactions can submit them once valid.".into();
                p.section = "Signed transactions".into();
                for tx in &v.templates {
                    p.row(
                        0,
                        I::Block,
                        format!("{} · {:?}", tx.id, tx.kind),
                        &tx.txid,
                        "",
                        0,
                    );
                }
                for dest in &v.allowed_script_pubkeys_hex {
                    p.row(0, I::Eye, "Allowed script", dest, "", 0);
                }
                if let Some(hw) = &v.hardware_pubkey_hex {
                    p.row(0, I::Card, "Hardware approval key", hw, "", 0);
                }
                p.row(
                    187,
                    I::Shield,
                    "Upload signed policy",
                    "Confirm with your wallet password.",
                    "",
                    2,
                );
                p.row(
                    188,
                    I::Shield,
                    "Authorize or cancel a template",
                    "Requires a fresh signed challenge and your review.",
                    "",
                    0,
                );
                p
            }
            _ => return Err(Invalid("Select a watchtower.")),
        })
    }
    pub(crate) fn preview_invite(&mut self, bytes: &[u8]) -> Result<Effect> {
        self.session()?;
        let invite = Invitation::parse(bytes).map_err(wallet_state::Error::from)?;
        if invite.broker.is_none() {
            return Err(Invalid(
                "This invitation has no hybrid server identity. Ask the operator for a new Harbor app invitation.",
            ));
        }
        self.towers.invite = Some(invite);
        self.go(Screen::TowerReview);
        Ok(Effect::None)
    }
    pub(crate) fn preview_vault(&mut self, bytes: &[u8]) -> Result<Effect> {
        if bytes.len() > towers::MAX_RESPONSE {
            return Err(Invalid("Vault file is too large."));
        }
        let v: VaultConfig = serde_json::from_slice(bytes)
            .map_err(|_| Invalid("Choose a companion vault JSON file."))?;
        let t = self
            .session()?
            .book()
            .towers
            .iter()
            .find(|t| {
                t.enrolled
                    && t.auth_pubkey_hex == v.phone_pubkey_hex
                    && t.server_pubkey_hex == v.server_pubkey_hex
                    && (t.service == Service::Recovery) == v.recovery_watch.is_some()
            })
            .ok_or(Invalid(
                "The login key, server or vault type does not match a joined watchtower.",
            ))?;
        towers::validate_vault_config(&v, &t.server_pubkey_hex).map_err(|_| {
            Invalid("Vault validation failed. Check all scripts, keys, template IDs and fees.")
        })?;
        self.towers.target = Some(t.identity());
        self.towers.vault = Some(v);
        self.go(Screen::VaultReview);
        Ok(Effect::None)
    }
    pub(crate) fn tower_action(&mut self, id: i32) -> Result<Effect> {
        use Screen::*;
        match (self.screen,id) {
            (Towers,286)=>return Ok(self.scan(airgap::Kind::Invitation)),
            (Towers,3)=>return Ok(self.load(Import::Invitation)),
            (Towers,4)=>return Ok(self.ask(Prompt::TowerPaste,"Private invitation","Paste the single-use JSON. The clipboard may be readable by your keyboard. A local file is safer.","invitation","")),
            (Towers,181)=>self.go(Network),
            (Towers,x) if x>=1000=>{
                let t=self.session()?.book().towers.get((x-1000)as usize).ok_or(Invalid("Unknown connection."))?;
                self.towers.target=Some(t.identity());
                self.go(TowerInfo);
            }
            (TowerReview,3)=>{
                self.available_for_tower()?;
                return Ok(self.ask(Prompt::TowerJoin,"Join watchtower","Use your wallet password to sign the private enrollment request.","password",""))
            }
            (TowerInfo,3)=>{
                self.available_for_tower()?;
                return Ok(self.ask(Prompt::TowerStatus,"Check status","Use your wallet password to sign one status request.","password",""))
            }
            (TowerInfo,4)=>return Ok(self.load(Import::Vault)),
            (TowerInfo,182..=185)=>{
                let t=self.session()?.tower(&self.tower_id()?)?;
                return Ok(Effect::Copy{value:match id{182=>&t.auth_pubkey_hex,183=>&t.server_pubkey_hex,184=>&t.event_pubkey_hex,_=>&t.onion}.clone()})
            }
            (TowerInfo,186)=>return Ok(self.ask(Prompt::TowerRemove,"Forget this watchtower?","This removes local access. The operator must revoke the account and stop active jobs separately. Enter your password to continue.","password","")),
            (TowerInfo,282)=>return self.review_route(),
            (TowerInfo,287)=>self.go(PeerData),
            (TowerInfo,291)=>self.open_friends()?,
            (VaultReview,188) => self.go(TowerIntent),
            (TowerIntent, index) if index >= 1200 => {
                self.available_for_tower()?;
                let vault = self
                    .towers
                    .vault
                    .as_ref()
                    .ok_or(Invalid("Open a vault policy first."))?;
                let template = vault
                    .templates
                    .get((index - 1200) as usize)
                    .ok_or(Invalid("Choose a listed transaction template."))?;
                self.towers.selected_template = Some(template.id.clone());
                self.towers.approval_kind = Some(if template.kind == SpendKind::CancelToCold {
                    ApprovalKind::Cancellation
                } else {
                    ApprovalKind::Spend
                });
                self.towers.challenge = None;
                self.towers.challenge_expires_at = None;
                self.towers.hardware_signature_hex = None;
                self.towers.completed = None;
                self.towers.pending_approval = false;
                return Ok(self.ask(
                    Prompt::TowerChallenge,
                    "Request signed challenge",
                    "Use your wallet password to request a profile-bound, single-use challenge for the reviewed template. This does not authorize a transaction.",
                    "password",
                    "",
                ));
            }
            (TowerApproval, 3) => {
                if let Some(completed) = self.towers.completed.as_ref() {
                    let receipt = match completed {
                        CompletedApproval::Spend(receipt)
                        | CompletedApproval::Cancellation(receipt) => receipt,
                    };
                    return Ok(Effect::Copy {
                        value: receipt.raw_tx_hex.clone(),
                    });
                }
                let challenge = self
                    .towers
                    .challenge
                    .as_ref()
                    .ok_or(Invalid("Request a fresh signed challenge first."))?;
                if self
                    .towers
                    .challenge_expires_at
                    .is_none_or(|deadline| time() >= deadline)
                {
                    return Err(Invalid("This challenge expired. Request a fresh one."));
                }
                let vault = self
                    .towers
                    .vault
                    .as_ref()
                    .ok_or(Invalid("Open a vault policy first."))?;
                let requires_hardware = matches!(
                    vault.authorization,
                    AuthorizationPolicy::PhoneHardware | AuthorizationPolicy::All
                );
                if requires_hardware {
                    return Ok(self.ask(
                        Prompt::TowerHardwareSignature,
                        "Hardware signature",
                        &format!(
                            "On your hardware signer, review the {} transaction digest for {} and enter its 64-byte compact low-S ECDSA signature as 128 hex characters. No request is sent until you enter your wallet password.",
                            challenge.network.name(),
                            challenge.digest_hex
                        ),
                        "hardware signature hex",
                        "",
                    ));
                }
                let prompt = if self.towers.approval_kind == Some(ApprovalKind::Cancellation) {
                    Prompt::TowerCancel
                } else {
                    Prompt::TowerAuthorize
                };
                return Ok(self.ask(
                    prompt,
                    "Approve exact template",
                    &format!(
                        "Enter your wallet password to sign the reviewed {} challenge. The returned transaction is for manual export and will not be broadcast.",
                        challenge.network.name()
                    ),
                    "password",
                    "",
                ));
            }
            (VaultReview,187)=>{
                self.available_for_tower()?;
                return Ok(self.ask(Prompt::VaultRegister,"Upload signed vault","Confirm the policy and send signed transactions to the pinned watchtower.","password",""))
            }
            _=>()
        }
        Ok(Effect::None)
    }
    pub(crate) fn tower_input(&mut self, p: Prompt, value: &str) -> Result<Effect> {
        if p == Prompt::TowerPaste {
            return self.preview_invite(value.trim().as_bytes());
        }
        if p == Prompt::TowerRemove {
            let id = self.tower_id()?;
            self.session_mut()?.forget_tower(id, value)?;
            self.towers.target = None;
            self.go(Screen::Towers);
            return Ok(Effect::None);
        }
        self.available_for_tower()?;
        if p == Prompt::TowerHardwareSignature {
            let signature = value.trim();
            if signature.len() != 128
                || !signature.is_ascii()
                || !signature.bytes().all(|byte| byte.is_ascii_hexdigit())
            {
                return Err(Invalid(
                    "Enter a 64-byte compact signature as exactly 128 hexadecimal characters.",
                ));
            }
            let challenge = self
                .towers
                .challenge
                .as_ref()
                .ok_or(Invalid("Request a fresh signed challenge first."))?;
            if self
                .towers
                .challenge_expires_at
                .is_none_or(|deadline| time() >= deadline)
            {
                return Err(Invalid("This challenge expired. Request a fresh one."));
            }
            self.towers.hardware_signature_hex = Some(signature.to_owned());
            let prompt = if self.towers.approval_kind == Some(ApprovalKind::Cancellation) {
                Prompt::TowerCancel
            } else {
                Prompt::TowerAuthorize
            };
            let detail = format!(
                "Enter your wallet password to add your phone signature to the reviewed {} challenge. The returned transaction is for manual export and will not be broadcast.",
                challenge.network.name()
            );
            return Ok(self.ask(prompt, "Approve exact template", &detail, "password", ""));
        }
        let job: Zeroizing<String> = match p {
            Prompt::TowerJoin => {
                let inv = self
                    .towers
                    .invite
                    .as_ref()
                    .ok_or(Invalid("Open an invitation."))?;
                let session = self.wallet.as_mut().ok_or(Invalid("Unlock the wallet."))?;
                let job = session.join_tower(inv, value, time())?;
                self.towers.target = session
                    .book()
                    .towers
                    .iter()
                    .find(|t| t.onion == inv.onion && t.tenant_id == inv.tenant_id)
                    .map(|t| t.identity());
                job
            }
            Prompt::TowerStatus => {
                let id = self.tower_id()?;
                self.session_mut()?.refresh_tower(id, value, time())?
            }
            Prompt::VaultRegister => {
                let id = self.tower_id()?;
                let v = self
                    .towers
                    .vault
                    .as_ref()
                    .ok_or(Invalid("Open a vault policy."))?;
                self.wallet
                    .as_mut()
                    .ok_or(Invalid("Unlock the wallet."))?
                    .register_vault(id, v, value, time())?
            }
            Prompt::TowerChallenge => {
                let id = self.tower_id()?;
                let vault = self
                    .towers
                    .vault
                    .clone()
                    .ok_or(Invalid("Open a vault policy first."))?;
                let template_id = self
                    .towers
                    .selected_template
                    .clone()
                    .ok_or(Invalid("Choose a transaction template."))?;
                self.session_mut()?
                    .challenge_vault(id, &vault, &template_id, value, time())?
            }
            Prompt::TowerAuthorize | Prompt::TowerCancel => {
                let id = self.tower_id()?;
                let vault = self
                    .towers
                    .vault
                    .clone()
                    .ok_or(Invalid("Open a vault policy first."))?;
                let challenge = self
                    .towers
                    .challenge
                    .clone()
                    .ok_or(Invalid("Request a fresh signed challenge first."))?;
                let hardware_signature = self.towers.hardware_signature_hex.clone();
                let session = self.session_mut()?;
                if p == Prompt::TowerCancel {
                    session.cancel_vault(
                        id,
                        &vault,
                        &challenge,
                        hardware_signature,
                        value,
                        time(),
                    )?
                } else {
                    session.authorize_vault(
                        id,
                        &vault,
                        &challenge,
                        hardware_signature,
                        value,
                        time(),
                    )?
                }
            }
            _ => return Err(Invalid("Select a watchtower action.")),
        };
        if matches!(
            p,
            Prompt::TowerChallenge | Prompt::TowerAuthorize | Prompt::TowerCancel
        ) {
            self.towers.challenge = None;
            self.towers.challenge_expires_at = None;
            self.towers.hardware_signature_hex = None;
            self.towers.pending_approval = true;
            self.go(Screen::TowerApproval);
        } else {
            self.go(Screen::TowerInfo);
        }
        Ok(Effect::Run {
            job: "tower".into(),
            data: job.as_str().to_owned(),
        })
    }
}
