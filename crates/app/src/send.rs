use crate::{
    cost::Cost,
    model::{Controller, DataDraft, Effect, Import, Invalid, Prompt, Result, Screen, Transfer},
    pages::{heading, paginate, short},
};
use base64::{Engine, engine::general_purpose::STANDARD};
use sync_engine::time;
use wallet_keys::{self as keys, Payment, Psbt};
use wallet_state::Session;
use wallet_view::{Icon as I, Mode, Page};

fn parse_raw(bytes: &[u8]) -> Result<chain::Transaction> {
    chain::Transaction::parse_with_limit(bytes, 4_000_000)
        .map_err(|_| Invalid("Malformed transaction. No action taken."))
}
fn number(s: &str) -> Result<u64> {
    if !s.bytes().all(|b| b.is_ascii_digit()) || s.len() > 16 {
        return Err(Invalid("Enter a whole number."));
    }
    s.parse()
        .map_err(|_| Invalid("Enter a positive whole number."))
}
impl Controller {
    pub(crate) fn draft(&self) -> Result<&Psbt> {
        self.transfer
            .draft
            .as_ref()
            .ok_or(Invalid("Create or import a PSBT first."))
    }
    pub(crate) fn transfer_page(&self) -> Result<Page> {
        use Screen::*;
        let s = self.session()?;
        let b = s.book();
        let t = &self.transfer;
        Ok(match self.screen {
            Send => {
                let mut p = Page {
                    tab: Some(2),
                    unlocked: true,
                    heading: "Send".into(),
                    caption: format!("{} native UTXOs available", self.money(b.native_balance()?)),
                    ..Default::default()
                };
                if !b.current(time()) {
                    p.banner="Finish syncing before spending. You can still inspect a PSBT or raw transaction offline.".into();
                }
                p.row(
                    40,
                    I::Send,
                    "Recipient",
                    if t.destination.is_empty() {
                        harbor_net::scoped!("Enter ", " address")
                    } else {
                        t.destination.as_str()
                    },
                    "",
                    0,
                );
                p.row(
                    202,
                    I::Scan,
                    "Scan payment",
                    harbor_net::scoped!("", " address or bitcoin URI"),
                    "",
                    0,
                );
                p.row(
                    41,
                    I::Coins,
                    "Amount",
                    "Satoshis",
                    if t.amount == 0 {
                        "Set amount".into()
                    } else {
                        self.money(t.amount)
                    },
                    0,
                );
                p.row(
                    42,
                    I::Settings,
                    "Fee rate",
                    "Satoshis per virtual byte",
                    self.money_rate(t.rate),
                    0,
                );
                p.row(
                    13,
                    I::Coins,
                    "Coin selection",
                    if t.inputs.is_empty() {
                        "Smallest single suitable coin".into()
                    } else {
                        format!("{} manually selected", t.inputs.len())
                    },
                    "",
                    0,
                );
                p.row(
                    56,
                    I::Plus,
                    "Add OP_RETURN from file",
                    "Create a zero-value data output. If mined, the file content becomes public.",
                    "",
                    0,
                );
                if !t.data_scripts.is_empty() {
                    p.row(
                        57,
                        I::Block,
                        "Clear data outputs",
                        format!("{} attached", t.data_scripts.len()),
                        "",
                        0,
                    );
                }
                p.row(
                    43,
                    I::Folder,
                    "Import a PSBT",
                    "Unsigned or hardware signed",
                    "",
                    0,
                );
                p.row(
                    203,
                    I::Scan,
                    "Scan a PSBT",
                    "BC-UR, BBQr, binary or Base64",
                    "",
                    0,
                );
                p.row(
                    44,
                    I::Block,
                    "Transaction workbench",
                    "Inspect raw bytes or build from JSON",
                    "",
                    0,
                );
                if !t.signed.is_empty() {
                    p.row(
                        47,
                        I::Check,
                        "Last signed transaction",
                        "Export or publish explicitly",
                        "",
                        1,
                    );
                }
                p.primary = "Review transaction".into();
                p
            }
            Coins => {
                let mut p = Page {
                    tab: Some(3),
                    unlocked: true,
                    heading: "Coins".into(),
                    intro: "Choose individual unspent outputs to spend, label or freeze.".into(),
                    ..Default::default()
                };
                let coins: Vec<_> = b.coins.values().filter(|c| c.spent_by.is_none()).collect();
                if coins.is_empty() {
                    p.row(
                        0,
                        I::Coins,
                        "No unspent outputs",
                        "Sync to check for confirmed payments.",
                        "",
                        0,
                    )
                }
                for (i, c) in coins
                    .iter()
                    .enumerate()
                    .skip(self.page_number * 20)
                    .take(20)
                {
                    let key = c.key();
                    let status = if c.notification {
                        "Notification"
                    } else if b.frozen.contains(&key) {
                        "Frozen"
                    } else if b.reserved.contains_key(&key) {
                        "Reserved"
                    } else if !c.mature(b.at.height) {
                        "Immature"
                    } else if b.eligible_bip352(c) {
                        "Use Private payments"
                    } else if t.inputs.contains(&key) {
                        "Selected"
                    } else {
                        "Available"
                    };
                    let label = b.labels.get(&key).cloned().unwrap_or_else(|| short(&key));
                    p.row(
                        1000 + i as i32,
                        if t.inputs.contains(&key) {
                            I::Check
                        } else {
                            I::Coins
                        },
                        self.money(c.value),
                        label,
                        status,
                        if b.eligible(c) { 1 } else { 2 },
                    );
                }
                paginate(&mut p, self.page_number, coins.len());
                if !t.inputs.is_empty() {
                    p.primary = format!("Send with {} selected", t.inputs.len());
                    p.secondary = "Clear selection".into();
                }
                p
            }
            Coin | Release => {
                let c = b
                    .coins
                    .get(&self.focus)
                    .ok_or(Invalid("Coin no longer available."))?;
                if self.screen == Release {
                    let mut p = heading("Release reservation?");
                    p.mode = Mode::Warning;
                    p.banner="A signed transaction may already be on another device or in a mempool. Reusing this input can create a double spend. Verify its status before releasing it.".into();
                    p.value = self.focus.clone();
                    p.primary = "Release this coin".into();
                    p
                } else {
                    let mut p = heading("Coin details");
                    p.value = self.money(c.value);
                    p.caption = self.focus.clone();
                    p.row(
                        0,
                        I::Block,
                        "Confirmation height",
                        "",
                        c.height.to_string(),
                        0,
                    );
                    p.row(
                        0,
                        I::Key,
                        "Derivation",
                        match &c.source {
                            wallet_state::ledger::CoinSource::AccountPath { path }
                                if path.branch >= 2 =>
                            {
                                format!(
                                    "Shared P2WSH · branch {} / {}",
                                    path.branch - 2,
                                    path.index
                                )
                            }
                            wallet_state::ledger::CoinSource::AccountPath { path }
                                if s.electrum_seed() =>
                            {
                                format!("m/0'/{}/{}", path.branch, path.index)
                            }
                            wallet_state::ledger::CoinSource::AccountPath { path } => {
                                format!(
                                    "m/84'/{}'/0'/{}/{}",
                                    harbor_net::COIN_TYPE,
                                    path.branch,
                                    path.index
                                )
                            }
                            wallet_state::ledger::CoinSource::Bip352Taproot { account, .. } => {
                                format!("BIP352 Taproot key path · account {account}")
                            }
                        },
                        "",
                        0,
                    );
                    p.row(
                        45,
                        I::Card,
                        "Label",
                        b.labels
                            .get(&self.focus)
                            .map(String::as_str)
                            .unwrap_or("Add a private label"),
                        "",
                        0,
                    );
                    if matches!(
                        &c.source,
                        wallet_state::ledger::CoinSource::AccountPath { path } if path.branch >= 2
                    ) {
                        p.intro = "Shared multisig coin. Spend in Settings → Multisig.".into();
                    } else if matches!(
                        &c.source,
                        wallet_state::ledger::CoinSource::Bip352Taproot { .. }
                    ) {
                        p.intro = "Matched Silent Payment receipt. Spend through Private payments with a reviewed Taproot transaction.".into();
                    }
                    if c.notification {
                        p.banner = "Notification output. Excluded from spending.".into();
                    } else if let Some(tx) = b.reserved.get(&self.focus) {
                        p.row(
                            46,
                            I::Lock,
                            "Reserved for signed payment",
                            short(tx),
                            "Release",
                            2,
                        );
                    } else {
                        if b.eligible(c) {
                            p.primary = if t.inputs.contains(&self.focus) {
                                "Deselect coin"
                            } else {
                                "Select coin"
                            }
                            .into();
                        }
                        p.secondary = if b.frozen.contains(&self.focus) {
                            "Unfreeze coin"
                        } else {
                            "Freeze coin"
                        }
                        .into();
                    }
                    p
                }
            }
            Review => {
                let draft = self.draft()?;
                let r = keys::review_psbt_with_account(draft, s.account())?;
                let mut p = heading("Review payment");
                p.intro = if t.receipt_spend {
                    "Check every destination, change output and fee. Inputs are locally matched BIP352 Taproot receipts and will use their receipt keys after approval.".into()
                } else if wallet_state::EXTERNAL_MAINNET_SIGNER_ONLY {
                    "Check every destination, change output and fee. Export this PSBT and approve it on your separate hardware signer. Harbor cannot sign Mainnet payments.".into()
                } else {
                    "Check every destination, change output and fee. Signing leaves the transaction on this device.".into()
                };
                for (i, o) in r.outputs.iter().enumerate() {
                    if let Some(data) = &o.data {
                        p.row(
                            0,
                            I::Block,
                            format!("OP_RETURN output {}", i + 1),
                            format!(
                                "{} script bytes · public if mined\nSHA-256 {}",
                                data.script_bytes,
                                hex::encode(data.sha256)
                            ),
                            self.money(0),
                            2,
                        );
                        continue;
                    }
                    let label = if o.change_verified {
                        "Verified change".into()
                    } else {
                        format!("Recipient {}", i + 1)
                    };
                    p.row(
                        0,
                        if o.change_verified {
                            I::Restore
                        } else {
                            I::Send
                        },
                        label,
                        &o.address,
                        self.money(o.amount_sats),
                        if o.change_verified { 1 } else { 0 },
                    );
                }
                if !r.warnings.is_empty() {
                    p.banner = "Unverified change path. Signing blocked.".into();
                }
                p.row(
                    0,
                    I::Info,
                    format!("PSBT v{}", draft.psbt_version()),
                    format!(
                        "Transaction version {} · Locktime {}",
                        r.transaction_version, r.lock_time
                    ),
                    "",
                    0,
                );
                p.row(
                    0,
                    I::Coins,
                    "Total inputs",
                    "",
                    self.money(r.input_total_sats),
                    0,
                );
                p.row(
                    0,
                    I::Info,
                    "Miner fee",
                    format!("About {} vB", r.estimated_vbytes),
                    self.money(r.fee_sats),
                    2,
                );
                if t.receipt_spend {
                    if let Ok(inputs) = draft.taproot_input_utxos() {
                        if inputs.len() > 1 {
                            p.banner = "Combining inputs may link their previous payments.".into();
                        }
                        for (i, sequence) in inputs.into_iter().zip(&r.input_sequences) {
                            p.row(
                                0,
                                I::Key,
                                "Silent Payment input",
                                format!("{}:{}\nSequence {sequence}", i.txid, i.vout),
                                self.money(i.value_sats),
                                0,
                            );
                        }
                    }
                } else if let Ok(inputs) = draft.input_utxos_for_account(s.account()) {
                    if inputs.len() > 1 {
                        p.banner = "Combining inputs may link their previous payments.".into();
                    }
                    for (i, sequence) in inputs.into_iter().zip(&r.input_sequences) {
                        p.row(
                            0,
                            I::Key,
                            "Input",
                            format!("{}:{}\nSequence {sequence}", i.txid, i.vout),
                            self.money(i.value_sats),
                            0,
                        );
                    }
                }
                let valid = if t.receipt_spend {
                    s.bip352_validate_received_spend(draft, time())
                } else {
                    s.validate_spend(draft, time())
                };
                if let Err(error) = valid {
                    p.banner = error.to_string();
                } else if let Err(error) = keys::verify_psbt_signatures(draft) {
                    p.banner = error.to_string();
                } else if draft.is_finalized() {
                    p.primary = "Accept signed transaction".into();
                } else if b.local {
                    p.primary = "Approve and sign".into();
                    p.primary_icon = Some(I::Lock);
                }
                let data_bytes: usize = r
                    .outputs
                    .iter()
                    .filter_map(|o| o.data.as_ref())
                    .map(|d| d.script_bytes)
                    .sum();
                if data_bytes > 100_000 || (data_bytes > 0 && r.estimated_vbytes > 100_000) {
                    p.row(
                        0,
                        I::Alert,
                        "Default relay limits exceeded",
                        "Export the signed transaction for a node or miner that accepts it.",
                        "",
                        2,
                    );
                }
                Cost::single(&r)?.show(&mut p, |sats| self.money(sats));
                crate::optical::exchange_rows(&mut p);
                p.secondary = "Export PSBT".into();
                p
            }
            Signed => {
                let tx = parse_raw(&t.signed)?;
                let mut p = heading("Signed transaction");
                p.intro =
                    "Ready to export. Harbor has not sent this transaction to the network.".into();
                p.value = tx.txid.to_string();
                if let Some(cost) = t.cost {
                    cost.show(&mut p, |sats| self.money(sats))
                }
                p.row(48, I::Copy, "Copy raw transaction", "Hex encoding", "", 0);
                p.primary = "Save transaction".into();
                p.primary_icon = Some(I::Folder);
                if t.signed.len() > 100 * 1024 {
                    p.caption = "Export this transaction for submission outside Harbor.".into();
                } else if self.prefs.broadcast.is_some() {
                    p.secondary = "Review broadcast".into();
                } else {
                    p.caption =
                        "A separate broadcaster can be configured in network settings.".into();
                }
                p
            }
            Publish => {
                let tx = parse_raw(&t.signed)?;
                let mut p = heading("Broadcast payment?");
                p.mode = Mode::Warning;
                p.banner="This sends the signed transaction to your selected Electrum server through a separate Tor connection. It may be relayed immediately.".into();
                p.value = tx.txid.to_string();
                if let Some(cost) = t.cost {
                    cost.show(&mut p, |sats| self.money(sats))
                }
                p.caption = self.prefs.broadcast.clone().unwrap_or_default();
                p.primary = format!("Broadcast on {}", harbor_net::LABEL);
                p
            }
            Raw => {
                let mut p = heading("Transaction workbench");
                if t.raw.is_empty() {
                    p.intro="Build a transaction from a JSON file with explicit scripts, sequence numbers, locktime and witnesses, or inspect raw transaction bytes.".into();
                    p.banner="This tool does not verify input ownership or network, execute scripts, or guarantee relay. It can export transactions without signing them.".into();
                    p.row(
                        49,
                        I::Folder,
                        "Open transaction file",
                        "JSON, binary or hex",
                        "",
                        0,
                    );
                    p.row(
                        50,
                        I::Card,
                        "Paste transaction",
                        "Raw hexadecimal bytes",
                        "",
                        0,
                    );
                    p.row(
                        51,
                        I::Folder,
                        "Save JSON example",
                        "Use as a template for custom scripts",
                        "",
                        0,
                    );
                } else {
                    let tx = parse_raw(&t.raw)?;
                    p.value = tx.txid.to_string();
                    p.caption = format!(
                        "Version {} · Locktime {} · {} bytes",
                        tx.version,
                        tx.lock_time,
                        t.raw.len()
                    );
                    p.banner = "Structural inspection only. Verify signatures and input values separately.".into();
                    let limits = crate::workbench::assess(&t.raw)?;
                    p.row(
                        0,
                        I::Info,
                        "Transaction weight",
                        format!(
                            "{} WU · {} OP_RETURN script bytes",
                            limits.weight_wu, limits.op_return_script_bytes
                        ),
                        "",
                        0,
                    );
                    let fits_block = limits.weight_wu <= limits.max_transaction_weight_wu;
                    if !fits_block {
                        p.banner
                            .push_str("\nThis transaction is too heavy to fit in a block.");
                    }
                    if limits.core_default_limits_exceeded {
                        p.banner.push_str(
                            "\nThis draft exceeds Bitcoin Core's default relay size limits.",
                        );
                        if limits.core_default_standard_weight_exceeded {
                            p.banner
                                .push_str("\nTransaction weight exceeds 400,000 WU.");
                        }
                        if limits.core_default_datacarrier_exceeded {
                            p.banner
                                .push_str("\nOP_RETURN scripts exceed 100,000 bytes combined.");
                        }
                    }
                    if fits_block
                        && tx
                            .inputs
                            .iter()
                            .all(|i| i.script_sig.is_empty() && i.witness.is_empty())
                    {
                        p.row(
                            55,
                            I::Plus,
                            "Add OP_RETURN from file",
                            "Append one zero-value output. If mined, the file content becomes public.",
                            "",
                            0,
                        );
                    }
                    let count = tx.inputs.len() + tx.outputs.len();
                    for i in (self.page_number * 20..count).take(20) {
                        if let Some(input) = tx.inputs.get(i) {
                            p.row(
                                0,
                                I::Send,
                                format!("Input {}", i + 1),
                                format!(
                                    "{}:{}\nSequence {}\nScript {} bytes · {} witness items",
                                    input.previous_output.txid,
                                    input.previous_output.vout,
                                    input.sequence,
                                    input.script_sig.len(),
                                    input.witness.len()
                                ),
                                "",
                                0,
                            );
                        } else {
                            let o = &tx.outputs[i - tx.inputs.len()];
                            let script = keys::script_pubkey_to_testnet_address(&o.script_pubkey)
                                .unwrap_or_else(|_| {
                                    let n = o.script_pubkey.len();
                                    if n > 128 {
                                        format!(
                                            "{}… ({} bytes)",
                                            hex::encode(&o.script_pubkey[..80]),
                                            n
                                        )
                                    } else {
                                        hex::encode(&o.script_pubkey)
                                    }
                                });
                            p.row(
                                0,
                                I::Receive,
                                if o.script_pubkey.first() == Some(&0x6a) {
                                    format!("OP_RETURN output {}", i - tx.inputs.len() + 1)
                                } else {
                                    format!("Output {}", i - tx.inputs.len() + 1)
                                },
                                script,
                                self.money(o.value_sats),
                                0,
                            );
                        }
                    }
                    paginate(&mut p, self.page_number, count);
                    p.primary = "Export raw transaction".into();
                    p.secondary = "Export detailed JSON".into();
                }
                p
            }
            _ => return Err(Invalid("Choose a payment or coin.")),
        })
    }
    pub(crate) fn transfer_action(&mut self, id: i32) -> Result<Effect> {
        use Prompt::*;
        use Screen::*;
        match (self.screen, id) {
            (Send, 40) => {
                let old = self.transfer.destination.clone();
                return Ok(self.ask(
                    Destination,
                    "Recipient",
                    harbor_net::scoped!(
                        "Paste a ",
                        " address. Verify the recipient’s network separately."
                    ),
                    "text",
                    &old,
                ));
            }
            (Send, 41) => {
                return Ok(self.ask(Amount, "Payment amount", "Whole satoshis", "number", ""));
            }
            (Send, 42) => {
                return Ok(self.ask(
                    Rate,
                    "Fee rate",
                    "Enter 1 to 1,000 sat/vB. Estimates are advisory.",
                    "number",
                    &self.transfer.rate.to_string(),
                ));
            }
            (Send, 43) => return Ok(self.load(Import::Psbt)),
            (Send, 44) => {
                self.transfer.raw.clear();
                self.go(Raw)
            }
            (Send, 47) => self.go(Signed),
            (Send, 3) => self.build()?,
            (Coins, 3) => self.go(Send),
            (Coins, 4) => self.transfer.inputs.clear(),
            (Coins, i) if i >= 1000 => {
                self.focus = self
                    .session()?
                    .book()
                    .coins
                    .values()
                    .filter(|c| c.spent_by.is_none())
                    .nth((i - 1000) as usize)
                    .ok_or(Invalid("Coin no longer available."))?
                    .key();
                self.go(Coin)
            }
            (Coin, 3) => {
                let b = self.session()?.book();
                if !b.coins.get(&self.focus).is_some_and(|c| b.eligible(c)) {
                    return Err(Invalid("Coin unavailable."));
                }
                if !self.transfer.inputs.remove(&self.focus) {
                    self.transfer.inputs.insert(self.focus.clone());
                }
                self.go(Coins);
            }
            (Coin, 4) => {
                let key = self.focus.clone();
                self.session_mut()?.edit(|b| {
                    if !b.frozen.remove(&key) {
                        b.frozen.insert(key.clone());
                    }
                    Ok(())
                })?;
                self.transfer.inputs.remove(&key);
            }
            (Coin, 45) => {
                return Ok(self.ask(
                    Label,
                    "Private coin label",
                    "Stored in your encrypted wallet.",
                    "text",
                    "",
                ));
            }
            (Coin, 46) => self.go(Release),
            (Release, 3) => {
                let key = self.focus.clone();
                self.session_mut()?.edit(|b| {
                    b.reserved.remove(&key);
                    Ok(())
                })?;
                self.go(Coins);
            }
            (Review, 3) => {
                let psbt = self.draft()?.clone();
                if self.transfer.receipt_spend {
                    self.session()?
                        .bip352_validate_received_spend(&psbt, time())?;
                } else {
                    self.session()?.validate_spend(&psbt, time())?;
                }
                let cost = Cost::single(&keys::review_psbt_with_account(
                    &psbt,
                    self.session()?.account(),
                )?)?;
                if psbt.is_finalized() {
                    let raw = keys::extract_signed_transaction(&psbt)?;
                    self.session_mut()?.reserve(&psbt)?;
                    self.complete_payment(raw, cost);
                } else if self.session()?.book().local {
                    keys::verify_psbt_signatures(&psbt)?;
                    self.transfer.reviewed = Some(Session::draft_id(&psbt)?);
                    return Ok(self.ask(
                        Sign,
                        "Approve and sign",
                        &cost.confirmation(|sats| self.money(sats)),
                        "password",
                        "",
                    ));
                }
            }
            (Review, 4) => return Ok(self.save("harbor-testnet4.psbt", self.draft()?.serialize()?)),
            (Signed, 3) => return Ok(self.save("harbor-testnet4.tx", self.transfer.signed.clone())),
            (Signed, 4) => self.go(Publish),
            (Signed, 48) => {
                return Ok(Effect::Copy {
                    value: hex::encode(&self.transfer.signed),
                });
            }
            (Publish, 3) => {
                if !self.prefs.online || self.prefs.broadcast.is_none() {
                    return Err(Invalid("Enable networking and select a broadcaster first."));
                }
                parse_raw(&self.transfer.signed)?;
                if self.transfer.signed.len() > 100 * 1024 {
                    return Err(Invalid(
                        "Export this large transaction for external handling.",
                    ));
                }
                self.go(Home);
                return Ok(Effect::Run {
                    job: "send".into(),
                    data: hex::encode(&self.transfer.signed),
                });
            }
            (Raw, 49) => return Ok(self.load(Import::Raw)),
            (Raw, 50) => {
                return Ok(self.ask(
                    RawHex,
                    "Inspect transaction",
                    "Paste raw hexadecimal transaction bytes.",
                    "long",
                    "",
                ));
            }
            (Raw, 51) => {
                return Ok(self.save("transaction-template.json", crate::workbench::template()));
            }
            (Send, 56) => {
                let t = &self.transfer;
                self.picker_draft = Some(DataDraft::Payment(Box::new(Transfer {
                    destination: t.destination.clone(),
                    amount: t.amount,
                    rate: t.rate,
                    inputs: t.inputs.clone(),
                    data_scripts: t.data_scripts.clone(),
                    ..Default::default()
                })));
                return Ok(self.load(Import::OpReturn));
            }
            (Send, 57) => {
                self.transfer.data_scripts.clear();
                self.transfer.draft = None;
                self.transfer.reviewed = None;
            }
            (Raw, 55) => {
                let tx = parse_raw(&self.transfer.raw)?;
                if tx
                    .inputs
                    .iter()
                    .any(|i| !i.script_sig.is_empty() || !i.witness.is_empty())
                {
                    return Err(Invalid(
                        "Remove input signatures before editing the outputs.",
                    ));
                }
                self.picker_draft = Some(DataDraft::Raw(zeroize::Zeroizing::new(
                    self.transfer.raw.clone(),
                )));
                return Ok(self.load(Import::OpReturn));
            }
            (Raw, 3) => return Ok(self.save("custom-testnet4.tx", self.transfer.raw.clone())),
            (Raw, 4) => {
                return Ok(self.save(
                    "transaction.json",
                    crate::workbench::describe(&parse_raw(&self.transfer.raw)?)?,
                ));
            }
            _ => (),
        }
        Ok(Effect::None)
    }
    pub(crate) fn complete_payment(&mut self, raw: Vec<u8>, cost: Cost) {
        self.transfer = Transfer {
            signed: raw,
            cost: Some(cost),
            rate: 1,
            ..Default::default()
        };
        self.go(Screen::Signed);
    }
    pub(crate) fn transfer_input(&mut self, p: Prompt, value: &str) -> Result<Effect> {
        match p {
            Prompt::Destination => {
                let a = value.trim();
                if a.len() > 128 {
                    return Err(Invalid("Address too long."));
                }
                keys::testnet_address_to_script_pubkey(a)?;
                self.transfer.destination = a.into();
            }
            Prompt::Amount => {
                let n = number(value.trim())?;
                if !(1..=wallet_policy::MAX_MONEY).contains(&n) {
                    return Err(Invalid("Invalid payment amount."));
                }
                self.transfer.amount = n;
            }
            Prompt::Rate => {
                let n = number(value.trim())?;
                if !(1..=1000).contains(&n) {
                    return Err(Invalid("Enter 1 to 1,000 sat/vB."));
                }
                self.transfer.rate = n;
            }
            Prompt::Label => {
                let key = self.focus.clone();
                self.session_mut()?.edit(|b| b.set_label(&key, value))?;
            }
            Prompt::Sign => {
                let approval = self
                    .transfer
                    .reviewed
                    .take()
                    .ok_or(Invalid("Review the transaction first."))?;
                let draft = self.draft()?.clone();
                let cost = Cost::single(&keys::review_psbt_with_account(
                    &draft,
                    self.session()?.account(),
                )?)?;
                let signed = if self.transfer.receipt_spend {
                    self.session_mut()?.bip352_sign_received_spend(
                        &draft,
                        approval,
                        value,
                        time(),
                    )?
                } else {
                    self.session_mut()?.sign(&draft, approval, value, time())?
                };
                self.complete_payment(keys::extract_signed_transaction(&signed)?, cost);
            }
            Prompt::RawHex => return self.import_raw(value.as_bytes().to_vec()),
            _ => return Err(Invalid("Unexpected input.")),
        }
        Ok(Effect::None)
    }
    fn build(&mut self) -> Result<()> {
        let session = self.session()?;
        let b = session.book();
        if !b.current(time()) {
            return Err(Invalid("Finish syncing before spending."));
        }
        let t = &self.transfer;
        let payments = if !t.data_scripts.is_empty() && t.destination.is_empty() && t.amount == 0 {
            Vec::new()
        } else {
            keys::testnet_address_to_script_pubkey(&t.destination)?;
            if t.amount == 0 {
                return Err(Invalid("Enter the payment amount."));
            }
            vec![Payment::new(&t.destination, t.amount)]
        };
        let scripts: Vec<_> = t
            .data_scripts
            .iter()
            .map(|script| script.as_slice())
            .collect();
        let build_psbt = |inputs: &[keys::Utxo]| {
            keys::create_watch_psbt_with_data(
                session.account(),
                inputs,
                &payments,
                &scripts,
                t.rate,
                b.change,
            )
        };
        let draft = if t.inputs.is_empty() {
            let mut candidates = b
                .coins
                .values()
                .filter(|c| b.eligible(c) && c.value >= t.amount)
                .collect::<Vec<_>>();
            candidates.sort_by_key(|c| c.value);
            let mut selected = None;
            for c in candidates {
                let input = c
                    .as_account_input()
                    .ok_or(Invalid("Selected coin is not a native account input."))?;
                match build_psbt(&[input]) {
                    Ok(psbt) => {
                        selected = Some(psbt);
                        break;
                    }
                    Err(keys::WalletError::InsufficientFunds) => (),
                    Err(e) => return Err(e.into()),
                }
            }
            selected.ok_or(Invalid("No single coin covers the payment and fee. Select coins manually if you want to combine them."))?
        } else {
            let inputs = t
                .inputs
                .iter()
                .map(|k| {
                    b.coins
                        .get(k)
                        .filter(|c| b.eligible(c))
                        .and_then(|c| c.as_account_input())
                        .ok_or(Invalid("Review selected coins again."))
                })
                .collect::<Result<Vec<_>>>()?;
            build_psbt(&inputs)?
        };
        session.validate_spend(&draft, time())?;
        self.session_mut()?.edit(|b| b.advance_change())?;
        self.refresh_watch()?;
        self.transfer.draft = Some(draft);
        self.transfer.receipt_spend = false;
        self.go(Screen::Review);
        Ok(())
    }
    pub(crate) fn import_psbt(&mut self, bytes: &[u8]) -> Result<Effect> {
        let draft = if bytes.starts_with(b"psbt\xff") {
            keys::parse_psbt(bytes)?
        } else {
            keys::parse_psbt(
                &STANDARD
                    .decode(bytes.trim_ascii())
                    .map_err(|_| Invalid("Expected a PSBT or Base64 PSBT."))?,
            )?
        };
        let r = keys::review_psbt_with_account(&draft, self.session()?.account())?;
        if r.outputs.len() > 128 || draft.input_utxos().is_ok_and(|v| v.len() > 128) {
            return Err(Invalid("Use the workbench for large transactions."));
        }
        self.transfer.draft = Some(draft);
        self.transfer.reviewed = None;
        self.transfer.receipt_spend = false;
        self.go(Screen::Review);
        Ok(Effect::None)
    }
    pub(crate) fn import_op_return(&mut self, payload: &[u8]) -> Result<Effect> {
        let draft = self
            .picker_draft
            .take()
            .ok_or(Invalid("Open a transaction draft first."))?;
        match draft {
            DataDraft::Raw(mut raw) => {
                self.transfer.raw = std::mem::take(&mut *raw);
                self.go(Screen::Raw);
                self.transfer.raw =
                    crate::workbench::append_data_output(&self.transfer.raw, payload)?;
            }
            DataDraft::Payment(payment) => {
                self.transfer = *payment;
                self.go(Screen::Send);
                let script = zeroize::Zeroizing::new(crate::workbench::op_return_script(payload)?);
                let total_bytes: usize = self.transfer.data_scripts.iter().map(|s| s.len()).sum();
                if total_bytes + script.len() >= 1_000_000 {
                    return Err(Invalid(
                        "The data outputs alone exceed the available block weight.",
                    ));
                }
                self.transfer.data_scripts.push(script);
            }
        }
        self.message = "OP_RETURN output added.".into();
        Ok(Effect::None)
    }

    pub(crate) fn import_raw(&mut self, wire: Vec<u8>) -> Result<Effect> {
        let text = wire.trim_ascii();
        let raw = if text.starts_with(b"{") {
            crate::workbench::build(text)?
        } else if text.iter().all(u8::is_ascii_hexdigit) {
            hex::decode(text).map_err(|_| Invalid("Invalid hex."))?
        } else {
            wire
        };
        parse_raw(&raw)?;
        self.transfer.raw = raw;
        self.go(Screen::Raw);
        Ok(Effect::None)
    }
}
