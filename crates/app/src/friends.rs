//! Only a local operator invitation can make an owner. Every change is a
//! separately signed operation and the server applies the whole replacement
//! at the revision the owner reviewed. No wildcard or peer-to-peer delegation.
use crate::{
    model::*,
    pages::{heading, paginate, short},
};
use harbor_control::{Grants, Permission as P, Policy};
use std::collections::BTreeSet;
use sync_engine::time;
use wallet_state::towers::{Invitation, PeerInfo, PendingPeerInvitationInfo, TowerOperation};
use wallet_view::{Icon as I, Page};
use zeroize::Zeroizing;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum Confirm {
    Name,
    Refresh,
    List,
    Save,
    Revoke,
    Display,
    Erase,
}
#[derive(Default)]
pub(crate) struct Friends {
    listed: Option<Vec<PeerInfo>>,
    pub(crate) edit: Option<Draft>,
}
pub(crate) struct Draft {
    id: String,
    label: String,
    /// None means that no server revision has been reviewed.
    policy: Option<Policy>,
    new: bool,
    selected: BTreeSet<P>,
}
impl Draft {
    fn grants(&self) -> Result<Grants> {
        Grants::new(self.selected.iter().copied()).map_err(Invalid)
    }
}
fn names(grants: &Grants) -> String {
    let text = grants.names();
    if text.is_empty() { "None".into() } else { text }
}
fn describe(p: P) -> (I, &'static str, &'static str) {
    match p {
        P::Direct => (I::Wifi, "Wi-Fi WireGuard", "Use the private LAN endpoint"),
        P::Derp => (I::Wifi, "Private DERP", "Relay WireGuard through this hub"),
        P::Clearnet => (
            I::Wifi,
            "Clearnet",
            "Direct TLS if the server advertises it",
        ),
        P::WideWireguard => (
            I::Shield,
            "Internet WireGuard",
            "Reach only this service over UDP",
        ),
        P::I2p => (I::Lock, "I2P", "Use a published I2P destination"),
        P::Status => (
            I::Info,
            "Account status",
            "Read this account’s signed status",
        ),
        P::ListVaults => (I::Folder, "List vaults", "Read this account’s vaults"),
        P::RegisterVault => (
            I::FolderPlus,
            "Register vaults",
            "Store new monitoring policies",
        ),
        P::Challenge => (
            I::Key,
            "Request challenges",
            "Start an approval for this account",
        ),
        P::AuthorizeSpend => (
            I::Alert,
            "Authorize spending",
            "Approve this peer’s eligible vault templates",
        ),
        P::CancelToCold => (
            I::Alert,
            "Cancel to cold storage",
            "Request an eligible recovery transaction",
        ),
        P::SubmitEvent => (
            I::Tower,
            "Submit events",
            "Observer signatures are still required",
        ),
        P::CpfpBudget => (
            I::Coins,
            "CPFP budget",
            "Access the account’s fee-bump budget",
        ),
        P::Headers => (
            I::Block,
            "Block headers",
            "Download the published header chain",
        ),
        P::Blocks => (I::Block, "Blocks", "Download full blocks · heavy traffic"),
        P::FilterHeaders => (
            I::Block,
            "Filter headers",
            "Check the published filter chain",
        ),
        P::Filters => (I::Search, "Compact filters", "Download BIP158 filters"),
        P::Proofs => (I::Shield, "Utreexo proofs", "Download accumulator evidence"),
        P::Checkpoint => (
            I::Key,
            "Signed checkpoint",
            "Download the operator’s signed file",
        ),
        P::Coins => (
            I::Alert,
            "UTXO snapshot",
            "Download the entire published coin set",
        ),
    }
}
fn picked(grants: &Grants) -> BTreeSet<P> {
    P::ALL.iter().copied().filter(|p| grants.has(*p)).collect()
}
fn cannot() -> Failure {
    Invalid("Select a current friend on this owner account.")
}
fn peer_status(p: &PeerInfo) -> &'static str {
    if p.invited {
        "Awaiting enrollment"
    } else if !p.active {
        "Revoked"
    } else if p.enrolled {
        "Enrolled"
    } else {
        "Pending"
    }
}
const ITEM: i32 = 1000;
const LOCAL: i32 = 2000;
const FLAG: i32 = 3000;
impl Controller {
    fn owner_check(&self) -> Result<()> {
        let link = self.session()?.tower(&self.tower_id()?)?;
        if !link.owner || !link.enrolled || link.broker.is_none() {
            return Err(cannot());
        }
        Ok(())
    }
    pub(crate) fn open_friends(&mut self) -> Result<()> {
        let link = self.session()?.tower(&self.tower_id()?)?;
        if !link.enrolled || link.broker.is_none() {
            return Err(cannot());
        }
        self.friends = Friends::default();
        self.go(Screen::Friends);
        Ok(())
    }
    pub(crate) fn accept_friend_receipt(&mut self, result: TowerOperation) {
        let active = matches!(self.screen, Screen::Friends | Screen::FriendEdit);
        let text = match result {
            TowerOperation::OwnPermissions(p) => {
                format!("Verified permissions at revision {}.", p.revision)
            }
            TowerOperation::Peers(peers) => {
                let n = peers.len();
                if active {
                    self.friends.listed = Some(peers);
                }
                format!("Verified {n} friend records.")
            }
            TowerOperation::FriendInvitation(inv) => {
                self.friends.listed = None;
                format!(
                    "Private invitation ready for {}. Show it once in Manage friends.",
                    inv.label
                )
            }
            TowerOperation::PeerPermissions(p) => {
                self.friends.listed = None;
                format!(
                    "Saved revision {}. Refresh the list before further changes.",
                    p.revision
                )
            }
            TowerOperation::PeerRevoked(id) => {
                self.friends.listed = None;
                format!("Access revoked for {}.", short(&id))
            }
            _ => return,
        };
        if active {
            self.go(Screen::Friends);
        }
        self.message = text;
    }
    fn pending_friends(&self) -> Result<Vec<PendingPeerInvitationInfo>> {
        let id = self.tower_id()?;
        Ok(self
            .session()?
            .pending_peer_invitations()?
            .into_iter()
            .filter(|item| item.tower_id == id)
            .collect())
    }
    fn edit_peer(&self) -> Result<&Draft> {
        self.friends.edit.as_ref().ok_or_else(cannot)
    }
    pub(crate) fn friends_page(&self) -> Result<Page> {
        let link = self.session()?.tower(&self.tower_id()?)?;
        let access = link.broker.as_ref().ok_or_else(cannot)?;
        if !link.enrolled {
            return Err(cannot());
        }
        if self.screen == Screen::FriendEdit {
            return self.peer_editor();
        }
        let mut p = heading(if link.owner {
            "Manage friends"
        } else {
            "My permissions"
        });
        p.intro = format!(
            "{} · {} · {}",
            link.service.name(),
            link.tenant_id,
            harbor_net::BADGE
        );
        p.value = format!(
            "My access · revision {}\n{}",
            access.member.policy.revision,
            names(&access.member.policy.grants)
        );
        p.caption="Tor carries authenticated enrollment and requests. Routes grant no access to your wallet, other accounts, home network or phone.".into();
        p.row(
            340,
            I::Shield,
            "Refresh my permissions",
            "Verify a signed reply from the server",
            "",
            0,
        );
        if link.owner {
            p.primary = "Invite a friend".into();
            p.primary_icon = Some(I::Plus);
            p.secondary = "Refresh friend list".into();
            p.secondary_icon = Some(I::People);
            p.section = "Private invitations and accounts".into();
            let pending = self.pending_friends()?;
            let peers = self.friends.listed.as_deref().unwrap_or(&[]);
            let mut entries = Vec::new();
            for (i, item) in pending.iter().enumerate() {
                if item.token_available || !peers.iter().any(|p| p.tenant_id == item.tenant_id) {
                    entries.push((
                        LOCAL + i as i32,
                        I::Scan,
                        item.label.as_str(),
                        if item.token_available {
                            "Show private QR once"
                        } else {
                            "Code erased · refresh or revoke"
                        },
                        short(&item.tenant_id),
                    ));
                }
            }
            for (i, peer) in peers.iter().enumerate() {
                if !peer.owner
                    && !pending
                        .iter()
                        .any(|p| p.tenant_id == peer.tenant_id && p.token_available)
                {
                    entries.push((
                        ITEM + i as i32,
                        I::People,
                        peer.label.as_str(),
                        peer_status(peer),
                        short(&peer.tenant_id),
                    ));
                }
            }
            for (id, icon, label, note, tail) in entries
                .iter()
                .skip(self.page_number.saturating_mul(20))
                .take(20)
            {
                p.row(*id, *icon, label, *note, tail, 0)
            }
            paginate(&mut p, self.page_number, entries.len());
            if self.friends.listed.is_none() {
                p.banner="Refresh the signed list to see server accounts, including invitations interrupted by a lock or lost reply.".into()
            }
        }
        if self.status.error {
            p.message = self.status.stage.clone();
        }
        Ok(p)
    }
    fn peer_editor(&self) -> Result<Page> {
        self.owner_check()?;
        let draft = self.edit_peer()?;
        let mut p = heading(if draft.new {
            "Invite a friend"
        } else {
            "Friend access"
        });
        p.intro = format!("{} · {}", draft.label, harbor_net::BADGE);
        p.value = draft.id.clone();
        if !draft.new {
            let has_token = self
                .pending_friends()?
                .iter()
                .any(|r| r.tenant_id == draft.id && r.token_available);
            if has_token {
                p.row(
                    341,
                    I::Scan,
                    "Show private QR once",
                    "The saved code is erased before display",
                    "",
                    0,
                );
                p.row(
                    342,
                    I::Lock,
                    "Erase local code",
                    "This leaves the server invitation valid",
                    "",
                    0,
                );
            }
            p.row(
                343,
                I::Alert,
                "Revoke this account",
                "Stops access and invalidates unclaimed codes",
                "",
                0,
            );
            if draft.policy.is_none() {
                p.banner="A private invitation is a bearer secret. Only show it to the intended friend. If it was copied or lost, revoke it and issue a new one.".into();
                return Ok(p);
            }
            if let Some(current) = &draft.policy {
                p.value.push_str(&format!(
                    "\n\nCurrent · revision {}\n{}",
                    current.revision,
                    names(&current.grants)
                ));
            }
        }
        p.section = "Individual permissions".into();
        p.primary = if draft.new {
            "Review invitation"
        } else {
            "Review changes"
        }
        .into();
        p.primary_icon = Some(I::Shield);
        p.secondary = "Clear all permissions".into();
        p.value.push_str(&format!(
            "\n\nSelected · {} of {}",
            draft.selected.len(),
            P::ALL.len()
        ));
        p.caption="Only this friend’s records are in scope. Routes depend on the server configuration. The friend cannot grant access to others.".into();
        if draft.selected.iter().any(|p| {
            matches!(
                p,
                P::AuthorizeSpend | P::CancelToCold | P::SubmitEvent | P::CpfpBudget
            )
        }) {
            p.banner="These permissions can affect vault transactions or fees. Existing signature and policy requirements still apply.".into();
        }
        for (i, perm) in P::ALL.iter().enumerate() {
            let (icon, name, note) = describe(*perm);
            let yes = draft.selected.contains(perm);
            p.row(
                FLAG + i as i32,
                icon,
                name,
                note,
                if yes { "Allow" } else { "Off" },
                i32::from(yes),
            );
        }
        Ok(p)
    }

    fn confirm_friend(&mut self, c: Confirm, title: &str, detail: &str) -> Result<Effect> {
        if !matches!(c, Confirm::Display | Confirm::Erase) {
            self.available_for_tower()?;
        }
        Ok(self.ask(Prompt::Friend(c), title, detail, "password", ""))
    }
    pub(crate) fn friend_action(&mut self, id: i32) -> Result<Effect> {
        if self.running() {
            return Err(Invalid("Wait for the current network task to finish."));
        }
        if self.screen == Screen::Friends && id == 340 {
            return self.confirm_friend(
                Confirm::Refresh,
                "Refresh my permissions",
                "Sign one request for your own access list with your wallet password.",
            );
        }
        self.owner_check()?;
        match (self.screen,id){
            (Screen::Friends,3)=>return Ok(self.ask(Prompt::Friend(Confirm::Name),"Invite a friend","Choose a short alias. The server and your friend will see it. A random account ID keeps duplicate names separate.","alias","")),
            (Screen::Friends,4)=>return self.confirm_friend(Confirm::List,"Refresh friends","Sign one request for the accounts managed by this owner."),
            (Screen::Friends,ITEM..LOCAL)=>{
                let peer=self.friends.listed.as_ref().and_then(|v|v.get((id-ITEM)as usize)).ok_or_else(cannot)?;
                if peer.owner||(!peer.active&&!peer.invited){return Err(Invalid("This account cannot be changed."))}
                self.friends.edit=Some(Draft{id:peer.tenant_id.clone(),label:peer.label.clone(),policy:Some(peer.policy.clone()),new:false,selected:picked(&peer.policy.grants)});
                self.go(Screen::FriendEdit);
            }
            (Screen::Friends,LOCAL..FLAG)=>{
                let pending=self.pending_friends()?;
                let item=pending.get((id-LOCAL) as usize).ok_or_else(cannot)?;
                self.friends.edit=Some(Draft{id:item.tenant_id.clone(),label:item.label.clone(),policy:None,new:false,selected:BTreeSet::new()});
                self.go(Screen::FriendEdit);
            }
            (Screen::FriendEdit,3)=>{
                let d=self.edit_peer()?;
                if !d.new&&d.policy.is_none(){return Err(cannot())}
                let detail=format!("{} · {}\n\nAllow only these permissions\n{}\n\nEvery other grant is off. Confirm with your password.",d.label,d.id,names(&d.grants()?));
                return self.confirm_friend(Confirm::Save,if d.new{"Create invitation?"}else{"Replace permissions?"},&detail);
            }
            (Screen::FriendEdit,4)=>{
                self.friends.edit.as_mut().ok_or_else(cannot)?.selected.clear();
            }
            (Screen::FriendEdit,341..=343)=>{
                let d=self.edit_peer()?;
                if d.new{return Err(cannot())}
                let (which,title,note)=match id{
                    341=>(Confirm::Display,"Show private code once?","Have your friend ready. This removes the saved code. If scanning fails, revoke it and issue another."),
                    342=>(Confirm::Erase,"Erase this local code?","Anyone who recorded it may still claim the account. Revoke it to prevent enrollment."),
                    _=>(Confirm::Revoke,"Revoke this friend?","New requests and monitoring will stop. A cancellation already committed by the tower could still be sent. Revocation is permanent.")
                };
                let detail=format!("{} · {}\n\n{note} Confirm with your wallet password.",d.label,d.id);
                return self.confirm_friend(which,title,&detail);
            }
            (Screen::FriendEdit,FLAG..)=>{
                let Some(&p)=P::ALL.get((id-FLAG)as usize) else{return Err(cannot())};
                let d=self.friends.edit.as_mut().ok_or_else(cannot)?;
                if !d.new&&d.policy.is_none(){return Err(cannot())}
                if !d.selected.remove(&p){d.selected.insert(p);}
            }
            _=>()
        }
        Ok(Effect::None)
    }
    pub(crate) fn friend_input(&mut self, which: Confirm, value: &str) -> Result<Effect> {
        let id = self.tower_id()?;
        let editor = matches!(
            which,
            Confirm::Revoke | Confirm::Save | Confirm::Display | Confirm::Erase
        );
        if self.screen
            != if editor {
                Screen::FriendEdit
            } else {
                Screen::Friends
            }
            || self.running()
        {
            return Err(cannot());
        }
        if which != Confirm::Refresh {
            self.owner_check()?;
        }
        if which == Confirm::Name {
            let text = value.trim();
            if text.is_empty()
                || text.len() > 48
                || !text
                    .chars()
                    .all(|c| c.is_alphanumeric() || " _-.".contains(c))
            {
                return Err(Invalid(
                    "Enter a short alias with letters, digits or spaces.",
                ));
            }
            let mut random = [0; 12];
            getrandom::fill(&mut random).map_err(|_| Invalid("Randomness is unavailable."))?;
            self.friends.edit = Some(Draft {
                id: format!("peer-{}", hex::encode(random)),
                label: text.into(),
                policy: None,
                new: true,
                selected: BTreeSet::new(),
            });
            self.go(Screen::FriendEdit);
            return Ok(Effect::None);
        }
        if matches!(which, Confirm::Display | Confirm::Erase) {
            let d = self.edit_peer()?;
            if d.new {
                return Err(cannot());
            }
            let tenant = d.id.clone();
            if which == Confirm::Erase {
                self.session_mut()?
                    .erase_peer_invitation_secret(id, value, &tenant)?;
                self.go(Screen::Friends);
                self.message = "Local code erased. The server account is still valid.".into();
                return Ok(Effect::None);
            }
            let invite = self
                .session_mut()?
                .take_peer_invitation_for_display(id, value, &tenant)?;
            let bytes = Zeroizing::new(
                serde_json::to_vec(&invite)
                    .map_err(|_| Invalid("Revoke this invitation and issue a new one."))?,
            );
            let parsed = Invitation::parse(&bytes).map_err(wallet_state::Error::from)?;
            if parsed.owner || parsed.tenant_id != tenant || parsed.broker.is_none() {
                return Err(cannot());
            }
            let deck = airgap::Deck::invitation(&bytes)?;
            self.optical.invitation_pin = parsed.broker.as_ref().map(|access| access.fingerprint());
            self.go(Screen::Friends);
            return Ok(self.show_deck(deck));
        }
        self.available_for_tower()?;
        let now = time();
        let job = match which {
            Confirm::Refresh => self.session_mut()?.refresh_permissions(id, value, now)?,
            Confirm::List => self.session_mut()?.list_peers(id, value, now)?,
            Confirm::Revoke => {
                let d = self.edit_peer()?;
                if d.new {
                    return Err(cannot());
                }
                let tenant = d.id.clone();
                self.session_mut()?.revoke_peer(id, value, now, &tenant)?
            }
            Confirm::Save => {
                let d = self.edit_peer()?;
                let tenant = d.id.clone();
                let grants = d.grants()?;
                if d.new {
                    let label = d.label.clone();
                    self.session_mut()?
                        .invite_peer(id, value, now, &tenant, &label, grants)?
                } else {
                    let expected = d.policy.as_ref().ok_or_else(cannot)?.revision;
                    self.session_mut()?
                        .replace_peer_permissions(id, value, now, &tenant, expected, grants)?
                }
            }
            _ => return Err(cannot()),
        };
        self.go(Screen::Friends);
        Ok(Effect::Run {
            job: "tower".into(),
            data: job.as_str().to_owned(),
        })
    }
}
