//! Native P2WSH multisig is a separate account. Shared inputs can never be
//! selected by the ordinary BIP84 payment builder.
use crate::{
    model::{Controller, Effect, Import, Invalid, Prompt, Result, Screen},
    pages::{heading, paginate, short},
};
use base64::{Engine, engine::general_purpose::STANDARD};
use multisig::{Input, Packet, Policy};
use std::collections::BTreeSet;
use sync_engine::time;
use wallet_view::{Icon as I, Mode, Page};
use zeroize::Zeroizing;

#[derive(Default)]
pub(crate) struct Shared {
    mine: String,
    pub(crate) members: Vec<String>,
    threshold: u8,
    proposed: Option<Policy>,
    confirmed: String,
    selected: BTreeSet<String>,
    payee: String,
    amount: u64,
    fee: u64,
    packet: Option<Packet>,
    reviewed: Option<[u8; 32]>,
    pub(crate) pending_bsms_dat: Option<Zeroizing<String>>,
}
fn title(policy: &Policy) -> String {
    format!("{} of {} signatures", policy.threshold(), policy.count())
}
impl Controller {
    fn add_shared_member(&mut self, member: String) -> Result<()> {
        if self.shared.members.len() >= 15 {
            return Err(Invalid("Up to 15 cosigners."));
        }
        multisig::validate_cosigner(&member)?;
        let mut candidate = self.shared.members.clone();
        candidate.push(member);
        if candidate.len() >= 2 {
            Policy::new(2, &candidate)?;
        }
        self.shared.members = candidate;
        Ok(())
    }

    fn ask_bsms_token(&mut self, detail: &str) -> Effect {
        self.ask(
            Prompt::ShareBsmsToken,
            "BIP129 token",
            detail,
            "password",
            "",
        )
    }

    pub(crate) fn shared_page(&self) -> Result<Page> {
        use Screen::*;
        let s = self.session()?;
        let b = s.book();
        let state = &self.shared;
        Ok(match self.screen {
            SharedHome => {
                let mut p = heading("Multisig");
                if let Some(shared) = &b.shared {
                    let policy = shared.policy()?;
                    p.intro = format!("{} · Native SegWit P2WSH", title(&policy));
                    p.value = format!("{} available", self.money(b.shared_balance()?));
                    p.caption = "Shared coins are kept separate from your personal balance.".into();
                    if !b.current(time()) {
                        p.banner = "Last known balance. Sync before spending.".into()
                    }
                    p.row(
                        141,
                        I::Receive,
                        "Receive together",
                        "Show a shared address",
                        "",
                        0,
                    );
                    p.row(
                        142,
                        I::Send,
                        "Create a payment",
                        "Choose shared coins and review the fee",
                        "",
                        0,
                    );
                    p.row(
                        203,
                        I::Scan,
                        "Scan a multisig PSBT",
                        "Combine signatures for the same transaction",
                        "",
                        0,
                    );
                    p.row(
                        143,
                        I::Folder,
                        "Open a multisig PSBT",
                        "Import a packet from a cosigner",
                        "",
                        0,
                    );
                    p.row(
                        144,
                        I::Copy,
                        "Paste a PSBT",
                        "Base64 · Combine if the transaction matches",
                        "",
                        0,
                    );
                    if state.packet.is_some() {
                        p.row(
                            145,
                            I::Eye,
                            "Review current PSBT",
                            "Check outputs, signatures and fee",
                            "",
                            0,
                        )
                    }
                    crate::optical::policy_rows(&mut p);
                    p.row(
                        146,
                        I::Save,
                        "Save public descriptors",
                        "Back up both branches without signing keys",
                        "",
                        0,
                    );
                    p.row(
                        147,
                        I::Copy,
                        "Copy receive descriptor",
                        "This can reveal all shared addresses",
                        "",
                        0,
                    );
                    p.row(
                        148,
                        I::Eye,
                        "Verify policy",
                        "See fingerprints and first receive address",
                        "",
                        0,
                    );
                } else {
                    p.intro="Create a separate account where a payment needs more than one signature. Each person keeps their own recovery phrase.".into();
                    p.banner="Back up the complete descriptor with every cosigner. A single recovery phrase cannot restore a multisig policy.".into();
                    if b.local {
                        p.row(
                            140,
                            I::Key,
                            "Get my cosigner key",
                            if s.electrum_seed() {
                                "Electrum · m/1h"
                            } else {
                                if harbor_net::MAINNET {
                                    "BIP48 · m/48h/0h/0h/2h"
                                } else {
                                    "BIP48 · m/48h/1h/0h/2h"
                                }
                            },
                            "",
                            0,
                        );
                    } else {
                        p.row(
                            140,
                            I::People,
                            "Build a watch-only policy",
                            "Use independent public hardware keys",
                            "",
                            0,
                        );
                    }
                    p.row(
                        206,
                        I::Scan,
                        "Scan wallet setup",
                        "Sparrow descriptor · BC-UR or BBQr",
                        "",
                        0,
                    );
                    p.row(
                        149,
                        I::Copy,
                        "Import a public descriptor",
                        "Checksummed wsh(sortedmulti(...))",
                        "",
                        0,
                    );
                    p.row(
                        150,
                        I::Folder,
                        "Open a descriptor file",
                        "Receive or change descriptor",
                        "",
                        0,
                    );
                }
                p
            }
            SharedKeys => {
                let mut p = heading("Add cosigners");
                p.intro="Exchange public keys or verified BIP129 BSMS key records over a channel you trust. Never share a seed or private key. Use a different wallet for each signer.".into();
                if !state.mine.is_empty() {
                    p.mode = Mode::Receive;
                    p.qr = Some(state.mine.clone());
                    p.value = state.mine.clone();
                    p.caption="Your public key with its origin. Anyone who gets it can derive your cosigner addresses.".into();
                    p.row(
                        210,
                        I::Scan,
                        "Animate my cosigner key",
                        "BC-UR · Master fingerprint and public key",
                        "",
                        0,
                    );
                    p.row(
                        151,
                        I::Copy,
                        "Copy my public key",
                        if harbor_net::MAINNET {
                            "Key origin and Zpub"
                        } else {
                            "Key origin and Vpub"
                        },
                        "",
                        0,
                    );
                    if s.electrum_seed() {
                        p.row(
                            152,
                            I::Copy,
                            if harbor_net::MAINNET {
                                "Copy bare Zpub"
                            } else {
                                "Copy bare Vpub"
                            },
                            "For native Electrum multisig",
                            "",
                            0,
                        )
                    }
                }
                p.section = "Independent keys".into();
                for (i, key) in state.members.iter().enumerate() {
                    p.row(
                        if *key == state.mine {
                            0
                        } else {
                            1000 + i as i32
                        },
                        I::Key,
                        if *key == state.mine {
                            "This phone".into()
                        } else {
                            format!("Cosigner {} · Tap to remove", i + 1)
                        },
                        short(key),
                        "",
                        0,
                    );
                }
                if state.members.len() < 15 {
                    p.row(
                        207,
                        I::Scan,
                        "Scan a cosigner key",
                        "Public BIP48 or Electrum key only",
                        "",
                        0,
                    );
                    p.row(
                        153,
                        I::Plus,
                        "Add public key",
                        if harbor_net::MAINNET {
                            "Zpub or [fingerprint/path]xpub"
                        } else {
                            "Vpub or [fingerprint/path]tpub"
                        },
                        "",
                        0,
                    )
                }
                p.row(
                    154,
                    I::People,
                    "Signatures required",
                    "Tap to change the threshold",
                    format!("{} of {}", state.threshold, state.members.len()),
                    0,
                );
                if state.members.len() >= state.threshold as usize {
                    p.primary = "Check policy".into();
                    p.primary_icon = Some(I::Shield);
                }
                p
            }
            SharedConfirm => {
                let policy = state
                    .proposed
                    .as_ref()
                    .ok_or(Invalid("No policy to verify."))?;
                let mut p = heading("Verify together");
                p.mode = Mode::Receive;
                p.intro = format!(
                    "{} · Compare the first address on each signing device.",
                    title(policy)
                );
                let address = policy.address(0, 0)?;
                p.qr = Some(address.clone());
                p.value = address;
                p.banner="A fingerprint alone does not establish ownership. Check the full address with every signer before anyone sends coins.".into();
                for (i, fp) in policy.fingerprints().iter().enumerate() {
                    p.row(
                        0,
                        I::Key,
                        format!("Signer {}", i + 1),
                        "Master fingerprint",
                        fp,
                        0,
                    )
                }
                crate::optical::policy_rows(&mut p);
                p.row(
                    155,
                    I::Copy,
                    "Copy policy",
                    "Checksummed receive descriptor",
                    "",
                    0,
                );
                if b.shared.is_none() {
                    p.primary = "Confirm first address".into()
                }
                p
            }
            SharedReceive => {
                let shared = b.shared.as_ref().ok_or(Invalid("Set up multisig first."))?;
                let mut p = heading("Shared address");
                let address = shared.address()?;
                p.mode = Mode::Receive;
                p.qr = Some(address.clone());
                p.value = address;
                p.caption = format!(
                    "{} · Receive #{} · {}",
                    harbor_net::BADGE,
                    shared.receive + 1,
                    title(&shared.policy()?)
                );
                p.banner="Compare with another signer before receiving. Save your public descriptors separately from your words.".into();
                p.primary = "Copy address".into();
                p.primary_icon = Some(I::Copy);
                p.secondary = "New address".into();
                p
            }
            SharedPay => {
                let mut p = heading("Shared payment");
                p.intro = "Choose the coins to spend. The fee is the total amount in sats.".into();
                p.row(
                    156,
                    I::Send,
                    "Destination",
                    if state.payee.is_empty() {
                        "Enter a test address"
                    } else {
                        &state.payee
                    },
                    "",
                    0,
                );
                p.row(157, I::Coins, "Amount", "", self.money(state.amount), 0);
                p.row(
                    158,
                    I::Block,
                    "Total fee",
                    "Check against current conditions",
                    self.money(state.fee),
                    0,
                );
                let coins = b
                    .coins
                    .values()
                    .filter(|c| b.eligible_shared(c, None))
                    .collect::<Vec<_>>();
                p.section = format!("{} selected", state.selected.len());
                for (i, c) in coins
                    .iter()
                    .enumerate()
                    .skip(20 * self.page_number)
                    .take(20)
                {
                    let chosen = state.selected.contains(&c.key());
                    p.row(
                        1000 + i as i32,
                        if chosen { I::Check } else { I::Coins },
                        self.money(c.value),
                        short(&c.key()),
                        if chosen { "Selected" } else { "Select" },
                        0,
                    );
                }
                if coins.is_empty() {
                    p.banner =
                        "No available shared coins. Check your sync and any pending reservations."
                            .into()
                }
                paginate(&mut p, self.page_number, coins.len());
                p.primary = "Review shared payment".into();
                p
            }
            SharedReview => {
                let packet = self.shared_packet()?;
                let r = s.validate_shared(packet, time())?;
                let mut p = heading("Review multisig");
                p.intro = format!(
                    "{} of {} signatures collected on every input. Prevout scripts match the saved shared policy.",
                    r.signatures, r.required
                );
                if wallet_state::EXTERNAL_MAINNET_SIGNER_ONLY {
                    p.banner = "Use separate hardware signers. Import and combine their signatures here; Harbor cannot sign Mainnet payments.".into();
                }
                crate::cost::Cost::shared(&r)?.show(&mut p, |sats| self.money(sats));
                p.value = r.txid;
                p.caption = format!("Unsigned transaction ID · {}", harbor_net::BADGE);
                p.section = "Selected inputs".into();
                if r.input_details.len() != r.inputs.len() {
                    return Err(Invalid("Multisig input details are inconsistent."));
                }
                for (input, details) in r.inputs.iter().zip(&r.input_details) {
                    if input.txid != details.txid
                        || input.vout != details.vout
                        || input.value != details.value
                        || input.branch != details.branch
                        || input.index != details.index
                    {
                        return Err(Invalid("Multisig input details are inconsistent."));
                    }
                    p.row(
                        0,
                        I::Coins,
                        format!("Verified P2WSH input · {}", self.money(details.value)),
                        format!(
                            "Outpoint {}:{}\nPolicy path {}/{}\nSequence {}\nPrevout scriptPubKey ({} bytes, hex)\n{}",
                            details.txid,
                            details.vout,
                            details.branch,
                            details.index,
                            details.sequence,
                            details.script_pubkey.len(),
                            hex::encode(&details.script_pubkey),
                        ),
                        "",
                        0,
                    )
                }
                for (index, out) in r.outputs.iter().enumerate() {
                    if out.script_pubkey.first() == Some(&0x6a) {
                        if out.value != 0 || out.change_index.is_some() {
                            return Err(Invalid("Invalid OP_RETURN output in multisig PSBT."));
                        }
                        p.row(
                            0,
                            I::Block,
                            format!("OP_RETURN output {}", index + 1),
                            format!(
                                "{} script bytes · public if mined\nComplete OP_RETURN script in hex\n{}",
                                out.script_pubkey.len(),
                                hex::encode(&out.script_pubkey),
                            ),
                            self.money(0),
                            2,
                        );
                        continue;
                    }
                    p.row(
                        0,
                        if out.change_index.is_some() {
                            I::Restore
                        } else {
                            I::Send
                        },
                        format!(
                            "{} · {}",
                            if out.change_index.is_some() {
                                "Verified change"
                            } else {
                                "Pay"
                            },
                            self.money(out.value)
                        ),
                        &out.address,
                        "",
                        0,
                    )
                }
                p.row(
                    0,
                    I::Block,
                    "Total fee",
                    format!("Up to {} vB", r.size_bound),
                    self.money(r.fee),
                    0,
                );
                crate::optical::exchange_rows(&mut p);
                p.row(
                    159,
                    I::Save,
                    "Save PSBT",
                    "Share only with intended cosigners",
                    "",
                    0,
                );
                p.row(
                    160,
                    I::Copy,
                    "Copy PSBT",
                    "Includes transaction and wallet paths",
                    "",
                    0,
                );
                p.row(
                    161,
                    I::Plus,
                    "Combine signatures",
                    "Paste another signed copy of this transaction",
                    "",
                    0,
                );
                if r.signatures >= r.required {
                    p.primary = "Finalize transaction".into()
                } else if b.local {
                    p.primary = "Add my signature".into();
                    p.primary_icon = Some(I::Key)
                }
                p
            }
            _ => return Err(Invalid("Multisig screen unavailable.")),
        })
    }
    pub(crate) fn shared_packet(&self) -> Result<&Packet> {
        self.shared
            .packet
            .as_ref()
            .ok_or(Invalid("Open a multisig PSBT first."))
    }
    pub(crate) fn verify_policy(&mut self, policy: Policy) {
        self.shared.proposed = Some(policy);
        self.shared.confirmed.clear();
        self.go(Screen::SharedConfirm)
    }
    fn setup_cosigner(&mut self, mine: String) {
        self.shared = Shared {
            threshold: 2,
            ..Default::default()
        };
        if !mine.is_empty() {
            self.shared.members.push(mine.clone());
            self.shared.mine = mine
        }
        self.go(Screen::SharedKeys);
    }

    pub(crate) fn shared_action(&mut self, id: i32) -> Result<Effect> {
        use Prompt::*;
        use Screen::*;
        match (self.screen,id){
            (SharedHome,206) if self.session()?.book().shared.is_none()=>return Ok(self.scan(airgap::Kind::Multisig)),
            (SharedKeys,207) if self.shared.members.len()<15=>return Ok(self.scan(airgap::Kind::Cosigner)),
            (SharedHome|SharedConfirm,208|209)=>{
                let format=if id==208{airgap::Format::Ur}else{airgap::Format::Bbqr};
                let deck=if self.screen==SharedHome{
                    airgap::Deck::policy(&self.session()?.shared_policy()?,format)?
                }else{
                    airgap::Deck::policy(self.shared.proposed.as_ref().ok_or(Invalid("No policy selected."))?,format)?
                };
                return Ok(self.show_deck(deck))
            }
            (SharedKeys,210)=>{
                let deck=airgap::Deck::cosigner(&self.shared.mine,airgap::Format::Ur)?;
                return Ok(self.show_deck(deck))
            }
            (SharedHome,140)=>{
                if self.session()?.book().local{return Ok(self.ask(ShareKey,"Reveal cosigner key","Enter the wallet password. Only a public key and its origin will be shown.","password",""))}
                self.setup_cosigner(String::new());
            }
            (SharedHome,141)=>self.go(SharedReceive),
            (SharedHome,142)=>{
                if !self.session()?.book().current(time()){return Err(wallet_state::Error::Stale.into())}
                self.shared.selected.clear();self.shared.payee.clear();self.shared.amount=0;self.shared.fee=0;
                self.go(SharedPay)
            }
            (SharedHome,143)=>return Ok(self.load(Import::SharedPsbt)),
            (SharedHome,144)|(SharedReview,161)=>return Ok(self.ask(SharePaste,"Paste shared PSBT","Use base64. Only signatures for the identical transaction can be combined.","long","")),
            (SharedHome,145)=>self.go(SharedReview),
            (SharedHome,146)=>{
                let policy=self.session()?.shared_policy()?;
                return Ok(self.save("harbor-multisig.txt",format!("{}\n{}\n",policy.descriptor(0)?,policy.descriptor(1)?).into_bytes()))
            }
            (SharedHome,147)=>return Ok(Effect::Copy{value:self.session()?.shared_policy()?.descriptor(0)?}),
            (SharedHome,148)=>self.verify_policy(self.session()?.shared_policy()?),
            (SharedHome,149)=>return Ok(self.ask(ShareDescriptor,"Import multisig","Use a complete public wsh(sortedmulti(...)) descriptor with checksum.","long","")),
            (SharedHome,150)=>return Ok(self.load(Import::SharedDescriptor)),
            (SharedKeys,151)=>return Ok(Effect::Copy{value:self.shared.mine.clone()}),
            (SharedKeys,152)=>return Ok(Effect::Copy{value:self.shared.mine.split_once(']').ok_or(Invalid("Missing public key."))?.1.into()}),
            (SharedKeys,153)=>return Ok(self.ask(ShareMember,"Add an independent signer","Enter a native multisig public key, a public account key with [fingerprint/path], an unencrypted BSMS record, or encrypted BIP129 .dat hex. Encrypted records ask for their separately shared token. Never paste a private key or words.","long","")),
            (SharedKeys,154)=>return Ok(self.ask(ShareThreshold,"Signatures required","Choose 2 to 15 signers. Losing too many keys can make the coins permanently unavailable.","number",&self.shared.threshold.to_string())),
            (SharedKeys,n) if n>=1000=>{
                let n=(n-1000) as usize;
                if self.shared.members.get(n).is_some_and(|k|*k!=self.shared.mine){self.shared.members.remove(n);}
            }
            (SharedKeys,3)=>self.verify_policy(Policy::new(self.shared.threshold,&self.shared.members)?),
            (SharedConfirm,155)=>return Ok(Effect::Copy{value:self.shared.proposed.as_ref().ok_or(Invalid("Missing policy."))?.descriptor(0)?}),
            (SharedConfirm,3)=>{
                if self.running(){return Err(Invalid("Wait for the current sync to finish."))}
                return Ok(self.ask(ShareCompare,"Compare on another device","Enter the last eight characters of the first shared address shown on the other signer.","text",""))
            }
            (SharedReceive,3)=>return Ok(Effect::Copy{value:self.session()?.book().shared.as_ref().ok_or(Invalid("Missing policy."))?.address()?}),
            (SharedReceive,4)=>{
                self.session_mut()?.edit(|b|b.shared.as_mut().ok_or(wallet_state::Error::Mismatch)?.advance(false))?;
                self.refresh_watch()?;
            }
            (SharedPay,156)=>return Ok(self.ask(ShareTo,"Destination",harbor_net::scoped!("Enter a ", " address."),"text","")),
            (SharedPay,157)=>return Ok(self.ask(ShareAmount,"Amount in sats","Enter a positive whole number.","number","")),
            (SharedPay,158)=>return Ok(self.ask(ShareFee,"Total fee in sats","This is the total transaction fee. Maximum 100,000 sats.","number","")),
            (SharedPay,n) if n>=1000=>{
                let b=self.session()?.book();
                let key=b.coins.values().filter(|c|b.eligible_shared(c,None)).nth((n-1000) as usize)
                    .ok_or(Invalid("Coin unavailable."))?.key();
                if !self.shared.selected.remove(&key){self.shared.selected.insert(key);}
            }
            (SharedPay,3)=>{
                let s=self.session()?;
                let b=s.book();
                let mut inputs=Vec::new();
                for k in &self.shared.selected{
                    let coin=b.coins.get(k).filter(|c|b.eligible_shared(c,None)).ok_or(Invalid("Coin unavailable."))?;
                    let path=coin.account_path().ok_or(Invalid("Shared coin has no multisig derivation path."))?;
                    inputs.push(Input{txid:coin.txid.clone(),vout:coin.vout,value:coin.value,branch:path.branch-2,index:path.index});
                }
                if inputs.is_empty(){return Err(Invalid("Select one or more shared coins."))}
                let packet=Packet::payment(&s.shared_policy()?,&inputs,&self.shared.payee,self.shared.amount,self.shared.fee,b.shared.as_ref().ok_or(Invalid("Missing policy."))?.change)?;
                s.validate_shared(&packet,time())?;
                self.shared.packet=Some(packet);self.shared.reviewed=None;self.go(SharedReview)
            }
            (SharedReview,3)=>{
                let packet=self.shared_packet()?.clone();
                let r=self.session()?.validate_shared(&packet,time())?;
                let cost=crate::cost::Cost::shared(&r)?;
                if r.signatures>=r.required{
                    let raw=packet.extract()?;
                    self.session_mut()?.reserve_shared(&packet,r.id,time())?;
                    self.shared=Shared::default();
                    self.complete_payment(raw,cost);
                }else{
                    self.shared.reviewed=Some(r.id);
                    return Ok(self.ask(ShareSign,"Add signature",&cost.confirmation(|sats| self.money(sats)),"password",""))
                }
            }
            (SharedReview,159)=>return Ok(self.save("harbor-shared.psbt",self.shared_packet()?.serialize()?)),
            (SharedReview,160)=>return Ok(Effect::Copy{value:STANDARD.encode(self.shared_packet()?.serialize()?)}),
            _=>{}
        }
        Ok(Effect::None)
    }
    pub(crate) fn shared_input(&mut self, p: Prompt, value: &str) -> Result<Effect> {
        use Prompt::*;
        let v = value.trim();
        match p {
            ShareKey => self.setup_cosigner(self.session()?.public_cosigner(value)?),
            ShareDescriptor => self.shared_descriptor(v.as_bytes())?,
            ShareMember => {
                if v.starts_with("BSMS 1.0\n") {
                    let record = multisig::BsmsKeyRecord::parse(v)?;
                    record.account()?;
                    self.add_shared_member(record.key().to_owned())?;
                } else if v.len() >= 96 && v.bytes().all(|byte| byte.is_ascii_hexdigit()) {
                    const MAX_BSMS_DAT_HEX: usize = (4096 + 32) * 2;
                    if v.len() > MAX_BSMS_DAT_HEX {
                        return Err(Invalid("Encrypted BSMS record is too large."));
                    }
                    if self.shared.members.len() >= 15 {
                        return Err(Invalid("Up to 15 cosigners."));
                    }
                    self.shared.pending_bsms_dat = Some(Zeroizing::new(v.to_owned()));
                    return Ok(self.ask_bsms_token(
                        "Enter the token shared separately by this cosigner. Harbor will verify the record before adding its public key.",
                    ));
                } else {
                    self.add_shared_member(v.to_owned())?;
                }
            }
            ShareBsmsToken => {
                let Some(encoded) = self.shared.pending_bsms_dat.as_ref() else {
                    return Err(Invalid("No encrypted BSMS record is waiting for a token."));
                };
                let token = match multisig::BsmsToken::parse_hex(v) {
                    Ok(token) => token,
                    Err(_) => {
                        return Ok(self.ask_bsms_token(
                            "Token format was not accepted. Enter the 16- or 32-character hexadecimal token shared by the cosigner.",
                        ));
                    }
                };
                let record = match multisig::BsmsKeyRecord::decrypt_dat(&token, encoded.as_str()) {
                    Ok(record) => record,
                    Err(_) => {
                        return Ok(self.ask_bsms_token(
                            "The token did not authenticate this record. Check it with the cosigner, then try again or cancel.",
                        ));
                    }
                };
                if record.account().is_err() {
                    self.shared.pending_bsms_dat = None;
                    return Err(Invalid(
                        "This BSMS record contains a fixed key. Harbor requires an account public key for this policy.",
                    ));
                }
                let member = record.key().to_owned();
                self.shared.pending_bsms_dat = None;
                self.add_shared_member(member)?;
            }
            ShareThreshold => {
                self.shared.threshold = v
                    .parse()
                    .ok()
                    .filter(|n| (2..=15).contains(n))
                    .ok_or(Invalid("Use 2 to 15 signatures."))?
            }
            ShareCompare => {
                let address = self
                    .shared
                    .proposed
                    .as_ref()
                    .ok_or(Invalid("Missing policy."))?
                    .address(0, 0)?;
                if v.len() != 8 || !address.ends_with(v) {
                    return Err(Invalid(
                        "Address mismatch. Stop and compare the full policy.",
                    ));
                }
                self.shared.confirmed = address;
                return Ok(self.ask(ShareConfirm,"Add this policy","Use your wallet password. This starts a new scan and keeps your personal wallet separate.","password",""));
            }
            ShareConfirm => {
                let policy = self
                    .shared
                    .proposed
                    .clone()
                    .ok_or(Invalid("Missing policy."))?;
                let confirmed = std::mem::take(&mut self.shared.confirmed);
                self.session_mut()?
                    .join_shared(&policy, value, &confirmed)?;
                self.shared = Shared::default();
                self.go(Screen::SharedHome);
                self.refresh_watch()?;
                self.message = "Multisig added. Back up both public descriptors and sync.".into()
            }
            ShareTo => {
                wallet_keys::testnet_address_to_script_pubkey(v)?;
                self.shared.payee = v.into()
            }
            ShareAmount | ShareFee => {
                let n = v
                    .parse::<u64>()
                    .ok()
                    .filter(|n| *n > 0)
                    .ok_or(Invalid("Enter a positive number of sats."))?;
                if p == ShareAmount {
                    self.shared.amount = n
                } else {
                    self.shared.fee = n
                }
            }
            SharePaste => self.shared_import(v.as_bytes())?,
            ShareSign => {
                let packet = self.shared_packet()?.clone();
                let approved = self
                    .shared
                    .reviewed
                    .take()
                    .ok_or(Invalid("Review the packet before signing."))?;
                let signed = self
                    .session_mut()?
                    .sign_shared(&packet, approved, value, time())?;
                self.shared.packet = Some(signed);
                self.message = "Signature added. Save this PSBT before leaving.".into();
                self.refresh_watch()?;
            }
            _ => return Err(Invalid("Unexpected multisig field.")),
        }
        Ok(Effect::None)
    }
    pub(crate) fn shared_descriptor(&mut self, bytes: &[u8]) -> Result<()> {
        if bytes.len() > 8192 {
            return Err(Invalid("Invalid multisig descriptor size."));
        }
        let mut lines = std::str::from_utf8(bytes)
            .map_err(|_| Invalid("Expected public descriptor text."))?
            .trim()
            .lines();
        let policy = Policy::from_descriptor(lines.next().ok_or(Invalid("Empty descriptor."))?)?;
        if let Some(change) = lines.next()
            && (change.trim() != policy.descriptor(1)? || lines.next().is_some())
        {
            return Err(Invalid("Change descriptor does not match this policy."));
        }
        self.verify_policy(policy);
        Ok(())
    }
    pub(crate) fn shared_import(&mut self, wire: &[u8]) -> Result<()> {
        if wire.len() > 1_500_000 {
            return Err(Invalid("PSBT is too large."));
        }
        let binary;
        let bytes = if wire.starts_with(b"psbt\xff") {
            wire
        } else {
            binary = STANDARD
                .decode(wire.trim_ascii())
                .map_err(|_| Invalid("Expected a PSBT file or base64 text."))?;
            &binary
        };
        let s = self.session()?;
        let packet = Packet::parse(&s.shared_policy()?, bytes)?;
        let packet = if let Some(previous) = &self.shared.packet {
            previous.combine(&packet)?
        } else {
            packet
        };
        s.validate_shared(&packet, time())?;
        self.shared.packet = Some(packet);
        self.shared.reviewed = None;
        self.go(Screen::SharedReview);
        Ok(())
    }
}
