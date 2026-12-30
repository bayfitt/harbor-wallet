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

// Wallet-owned replacement construction uses Bitcoin Core's default
// incremental relay fee as its minimum fee increase. The selected node may
// require a higher value and remains the authority for relay acceptance.
const DEFAULT_INCREMENTAL_RELAY_FEE_SAT_PER_KVB: u64 = 1_000;
// Local allocation guard for queued data outputs, not a Bitcoin protocol
// limit. The transaction builder checks the exact block-weight budget.
const MAX_ATTACHED_OP_RETURN_SCRIPT_BYTES: usize = 1_000_000;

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
fn script_type(script: &[u8]) -> &'static str {
    match script {
        [0, 20, ..] if script.len() == 22 => "SegWit v0 P2WPKH",
        [0, 32, ..] if script.len() == 34 => "SegWit v0 P2WSH",
        [0x51, 32, ..] if script.len() == 34 => "Taproot P2TR",
        [0x76, 0xa9, 20, .., 0x88, 0xac] if script.len() == 25 => "Legacy P2PKH",
        [0xa9, 20, .., 0x87] if script.len() == 23 => "Legacy P2SH",
        [0x6a, ..] => "OP_RETURN",
        _ => "Other script",
    }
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
                if t.cpfp_mode {
                    p.row(
                        63,
                        I::Settings,
                        "Resume CPFP review",
                        "Continue reviewing the reserved child transaction.",
                        "",
                        if t.draft.is_some() { 0 } else { 2 },
                    );
                } else {
                    if t.last_signed_psbt.is_some() {
                        p.row(
                            61,
                            I::Settings,
                            "Build CPFP child for last signed payment",
                            "Bump the package fee by spending one verified change output. Verify the parent in your chosen server.",
                            "",
                            0,
                        );
                    }
                    p.row(
                        62,
                        I::Folder,
                        "Build CPFP from signed parent PSBT",
                        "Import a fully signed parent; Harbor checks wallet ownership, not mempool status.",
                        "",
                        0,
                    );
                }
                for (index, (outpoint, child_txid)) in
                    s.pending_cpfp_reservations().iter().enumerate().take(20)
                {
                    p.row(
                        6_000 + index as i32,
                        I::Lock,
                        "Unconfirmed CPFP reservation",
                        format!(
                            "{outpoint}\nChild {} · status not checked",
                            short(child_txid)
                        ),
                        "Review or release",
                        2,
                    );
                }
                p.row(
                    60,
                    I::Settings,
                    "Replace by fee",
                    if b.current(time()) {
                        "Import an opt-in RBF PSBT. Harbor checks every input against current wallet coins, then reduces verified change and requires fresh approval."
                    } else {
                        "Sync first. Harbor needs a current local ledger to verify each replacement input."
                    },
                    if b.current(time()) { "" } else { "Sync required" },
                    if b.current(time()) { 0 } else { 2 },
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
                if self.screen == Release && !b.coins.contains_key(&self.focus) {
                    let mut p = heading("Release CPFP reservation?");
                    p.mode = Mode::Warning;
                    p.value = self.focus.clone();
                    p.caption = format!("Child transaction {}", short(&self.txid));
                    p.banner = "Harbor has no confirmed coin row for this parent output. A signed child may already be in your chosen server's mempool or elsewhere. Verify the child status before releasing this reservation.".into();
                    p.primary = "Release this reservation".into();
                    return Ok(p);
                }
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
                                    "m/84'/{}'/{}'/{}/{}",
                                    harbor_net::COIN_TYPE,
                                    s.account().account_index().unwrap_or_default(),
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
                let details = draft.transaction_details()?;
                let mut p = heading(if t.cpfp_mode {
                    "Review CPFP child"
                } else if t.rbf_replacement {
                    "Review fee replacement"
                } else {
                    "Review payment"
                });
                p.intro = if t.cpfp_mode {
                    "Review the child outputs and package fee. Harbor verifies wallet ownership and the supplied parent txid; it does not query or prove mempool membership or relay acceptance. Verify this exact parent in your chosen server before signing. The parent's status may change before this child reaches a node.".into()
                } else if t.rbf_replacement {
                    "Check every destination, verified change output and new fee. Harbor checked the inputs against its current wallet ledger. It cannot tell whether the original transaction is in a node's mempool, and it will not broadcast this replacement automatically.".into()
                } else if t.receipt_spend {
                    "Check every destination, change output and fee. Inputs are locally matched BIP352 Taproot receipts and will use their receipt keys after approval.".into()
                } else if wallet_state::EXTERNAL_MAINNET_SIGNER_ONLY {
                    "Check every destination, change output and fee. Export this PSBT and approve it on your separate hardware signer. Harbor cannot sign Mainnet payments.".into()
                } else {
                    "Check every destination, change output and fee. Signing leaves the transaction on this device.".into()
                };
                for (i, o) in r.outputs.iter().enumerate() {
                    if let Some(data) = &o.data {
                        let script = details
                            .outputs
                            .get(i)
                            .ok_or(Invalid("PSBT output details are inconsistent."))?;
                        p.row(
                            0,
                            I::Block,
                            format!("OP_RETURN output {}", i + 1),
                            format!(
                                "{} script bytes · public if mined\nSHA-256 {}\nComplete OP_RETURN script in hex\n{}",
                                data.script_bytes,
                                hex::encode(data.sha256),
                                hex::encode(&script.script_pubkey),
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
                if t.rbf_replacement {
                    p.row(
                        0,
                        I::Settings,
                        "Replacement policy",
                        format!(
                            "Target {} · assumes an incremental relay fee of {}. The selected node may require more.",
                            self.money_rate(t.rate),
                            self.money_rate(DEFAULT_INCREMENTAL_RELAY_FEE_SAT_PER_KVB / 1_000),
                        ),
                        "Inputs and non-change outputs are preserved; verified change pays the increase." ,
                        0,
                    );
                }
                if t.cpfp_mode {
                    p.row(
                        64,
                        I::Folder,
                        "Import signed CPFP PSBT",
                        "Load the hardware signer's PSBT and review it again before accepting.",
                        "",
                        0,
                    );
                    let parent = t
                        .cpfp_parent
                        .as_ref()
                        .ok_or(Invalid("Import or restore the signed parent PSBT."))?;
                    let parent_index = t
                        .cpfp_parent_output_index
                        .ok_or(Invalid("CPFP parent output is missing."))?;
                    let parent_review = keys::review_psbt_with_account(parent, s.account())?;
                    let parent_details = parent.transaction_details()?;
                    let parent_output = parent_details
                        .outputs
                        .get(parent_index)
                        .ok_or(Invalid("CPFP parent output is missing."))?;
                    p.row(
                        0,
                        I::Settings,
                        "CPFP package check",
                        format!(
                            "Parent {}:{} · target {} · parent fee {} over about {} vB",
                            parent.transaction_id(),
                            parent_output.index,
                            self.money_rate(t.rate),
                            self.money(parent_review.fee_sats),
                            parent_review.estimated_vbytes,
                        ),
                        "The selected server's mempool status is not verified by Harbor.",
                        2,
                    );
                    p.row(
                        65,
                        if t.cpfp_server_checked {
                            I::Check
                        } else {
                            I::Alert
                        },
                        if t.cpfp_server_checked {
                            "Parent status checked by you"
                        } else {
                            "Verify parent in chosen server"
                        },
                        format!(
                            "Confirm that {} is currently in the mempool shown by your chosen server. Harbor does not query that server.",
                            parent.transaction_id()
                        ),
                        if t.cpfp_server_checked {
                            "User-confirmed · not independently verified"
                        } else {
                            "Required before signing or accepting"
                        },
                        if t.cpfp_server_checked { 1 } else { 2 },
                    );
                }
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
                if t.rbf_replacement {
                    p.banner = "This is a new transaction and needs a fresh signature. A node decides whether it accepts the replacement; the old transaction may still be relayed elsewhere.".into();
                }
                if details.inputs.len() > 1 {
                    let warning = "Combining inputs may link their previous payments.";
                    p.banner = if p.banner.is_empty() {
                        warning.into()
                    } else {
                        format!("{}\n{warning}", p.banner)
                    };
                }
                for input in &details.inputs {
                    let origin = if t.receipt_spend {
                        "Silent Payment input"
                    } else {
                        "PSBT input"
                    };
                    p.row(
                        0,
                        I::Key,
                        format!(
                            "{origin} {} · {}",
                            input.index + 1,
                            script_type(&input.script_pubkey)
                        ),
                        format!(
                            "Outpoint {}:{}\nSequence {}\nPrevout scriptPubKey ({} bytes, hex)\n{}",
                            input.txid,
                            input.vout,
                            input.sequence,
                            input.script_pubkey.len(),
                            hex::encode(&input.script_pubkey),
                        ),
                        self.money(input.value_sats),
                        0,
                    );
                }
                let cpfp_status_warning = "Verify this exact parent is currently in your chosen server's mempool before signing. Harbor does not query or verify that status, and cannot predict relay acceptance.";
                let valid = if t.cpfp_mode {
                    match (
                        t.cpfp_parent.as_ref(),
                        t.cpfp_parent_output_index,
                        t.cpfp_expected_parent_txid.as_deref(),
                    ) {
                        (Some(parent), Some(index), Some(expected_txid)) => {
                            s.validate_cpfp_spend((parent, expected_txid, index), draft, time())
                        }
                        _ => Err(wallet_state::Error::Mismatch),
                    }
                } else if t.receipt_spend {
                    s.bip352_validate_received_spend(draft, time())
                } else if t.rbf_replacement {
                    match t.rbf_original.as_ref() {
                        Some(original) => s.validate_replacement_spend(draft, original, time()),
                        None => Err(wallet_state::Error::Mismatch),
                    }
                } else {
                    s.validate_spend(draft, time())
                };
                if let Err(error) = valid {
                    p.banner = if t.cpfp_mode {
                        format!("{}\n{cpfp_status_warning}", error)
                    } else {
                        error.to_string()
                    };
                } else if let Err(error) = keys::verify_psbt_signatures(draft) {
                    p.banner = error.to_string();
                } else if t.cpfp_mode && t.cpfp_server_checked {
                    p.banner = cpfp_status_warning.into();
                    if draft.is_finalized() {
                        p.primary = "Accept signed transaction".into();
                    } else if b.local {
                        p.primary = "Approve and sign".into();
                        p.primary_icon = Some(I::Lock);
                    }
                } else if t.cpfp_mode {
                    p.banner = format!(
                        "{cpfp_status_warning}\nTap ‘Verify parent in chosen server’ after checking the exact txid."
                    );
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
                self.clear_cpfp();
                self.clear_rbf();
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
                self.clear_cpfp();
                self.clear_rbf();
                let current = if self.transfer.amount == 0 {
                    String::new()
                } else {
                    self.transfer.amount.to_string()
                };
                return Ok(self.ask(
                    Amount,
                    "Payment amount",
                    "Whole satoshis",
                    "number",
                    &current,
                ));
            }
            (Send, 42) => {
                self.clear_cpfp();
                self.clear_rbf();
                return Ok(self.ask(
                    Rate,
                    "Fee rate",
                    "Enter 1 to 1,000 sat/vB. Estimates are advisory.",
                    "number",
                    &self.transfer.rate.to_string(),
                ));
            }
            (Send, 43) => {
                self.clear_cpfp();
                self.clear_rbf();
                return Ok(self.load(Import::Psbt));
            }
            (Send, 61) => {
                let Some(parent) = self.transfer.last_signed_psbt.clone() else {
                    return Err(Invalid("No accepted signed parent PSBT is available."));
                };
                let last_signed_psbt = self.transfer.last_signed_psbt.clone();
                self.transfer = Transfer {
                    rate: self.transfer.rate.max(1),
                    cpfp_mode: true,
                    cpfp_parent: Some(parent),
                    last_signed_psbt,
                    ..Default::default()
                };
                return Ok(self.ask(
                    Rate,
                    "CPFP package fee rate",
                    "Enter a target from 1 to 1,000 sat/vB. Then paste the parent txid you verified in your chosen server's mempool.",
                    "number",
                    &self.transfer.rate.to_string(),
                ));
            }
            (Send, 62) => {
                let last_signed_psbt = self.transfer.last_signed_psbt.clone();
                self.transfer = Transfer {
                    rate: self.transfer.rate.max(1),
                    cpfp_mode: true,
                    last_signed_psbt,
                    ..Default::default()
                };
                return Ok(self.ask(
                    Rate,
                    "CPFP package fee rate",
                    "Enter a target from 1 to 1,000 sat/vB. Then import the fully signed parent PSBT and paste its txid after checking your chosen server.",
                    "number",
                    &self.transfer.rate.to_string(),
                ));
            }
            (Send, 63) => {
                if self.transfer.draft.is_none() {
                    return Err(Invalid("Import or restore the signed parent PSBT first."));
                }
                self.go(Review);
            }
            (Send, id) if (6_000..6_020).contains(&id) => {
                let (outpoint, child_txid) = self
                    .session()?
                    .pending_cpfp_reservations()
                    .into_iter()
                    .nth((id - 6_000) as usize)
                    .ok_or(Invalid("Reservation no longer exists."))?;
                self.focus = outpoint;
                self.txid = child_txid;
                self.go(Release);
            }
            (Send, 60) => {
                self.clear_cpfp();
                self.clear_rbf();
                if !self.session()?.book().current(time()) {
                    return Err(Invalid(
                        "Sync the wallet before replacing a fee so Harbor can verify the current input ledger.",
                    ));
                }
                self.transfer.draft = None;
                self.transfer.reviewed = None;
                self.transfer.rbf_replacement = true;
                self.transfer.rbf_original = None;
                return Ok(self.ask(
                    Rate,
                    "Replacement fee rate",
                    "Choose a target from 1 to 1,000 sat/vB. Harbor supports only PSBTv0 with P2WPKH inputs and one verified change output.",
                    "number",
                    &self.transfer.rate.to_string(),
                ));
            }
            (Send, 44) => {
                self.clear_cpfp();
                self.clear_rbf();
                self.transfer.raw.clear();
                self.go(Raw)
            }
            (Send, 47) => self.go(Signed),
            (Send, 3) if self.transfer.cpfp_mode => self.go(Review),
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
                if !self.session()?.book().coins.contains_key(&key) {
                    let owner = self.txid.clone();
                    self.session_mut()?.release_cpfp_reservation(&key, &owner)?;
                    self.go(Send);
                    return Ok(Effect::None);
                }
                self.session_mut()?.edit(|b| {
                    b.reserved.remove(&key);
                    Ok(())
                })?;
                self.go(Coins);
            }
            (Review, 3) => {
                let psbt = self.draft()?.clone();
                if self.transfer.cpfp_mode {
                    if !self.transfer.cpfp_server_checked {
                        return Err(Invalid(
                            "Check the exact parent in your chosen server and confirm the review row first.",
                        ));
                    }
                    let parent = self
                        .transfer
                        .cpfp_parent
                        .clone()
                        .ok_or(Invalid("Import or restore the signed parent PSBT."))?;
                    let parent_index = self
                        .transfer
                        .cpfp_parent_output_index
                        .ok_or(Invalid("CPFP parent output is missing."))?;
                    let expected_txid = self
                        .transfer
                        .cpfp_expected_parent_txid
                        .clone()
                        .ok_or(Invalid("Verify and enter the parent txid first."))?;
                    self.session()?.validate_cpfp_spend(
                        (&parent, &expected_txid, parent_index),
                        &psbt,
                        time(),
                    )?;
                } else if self.transfer.receipt_spend {
                    self.session()?
                        .bip352_validate_received_spend(&psbt, time())?;
                } else if self.transfer.rbf_replacement {
                    let original = self
                        .transfer
                        .rbf_original
                        .as_ref()
                        .ok_or(Invalid("Import the original transaction again."))?;
                    self.session()?
                        .validate_replacement_spend(&psbt, original, time())?;
                } else {
                    self.session()?.validate_spend(&psbt, time())?;
                }
                let cost = Cost::single(&keys::review_psbt_with_account(
                    &psbt,
                    self.session()?.account(),
                )?)?;
                if psbt.is_finalized() {
                    let raw = keys::extract_signed_transaction(&psbt)?;
                    if self.transfer.cpfp_mode {
                        let parent = self
                            .transfer
                            .cpfp_parent
                            .clone()
                            .ok_or(Invalid("Import or restore the signed parent PSBT."))?;
                        let parent_index = self
                            .transfer
                            .cpfp_parent_output_index
                            .ok_or(Invalid("CPFP parent output is missing."))?;
                        let expected_txid = self
                            .transfer
                            .cpfp_expected_parent_txid
                            .clone()
                            .ok_or(Invalid("Verify and enter the parent txid first."))?;
                        self.session_mut()?.reserve_cpfp_spend(
                            (&parent, &expected_txid, parent_index),
                            &psbt,
                            time(),
                        )?;
                    } else if self.transfer.rbf_replacement {
                        let original = self
                            .transfer
                            .rbf_original
                            .clone()
                            .ok_or(Invalid("Import the original transaction again."))?;
                        self.session_mut()?
                            .reserve_replacement_spend(&psbt, &original, time())?;
                    } else {
                        self.session_mut()?.reserve(&psbt)?;
                    }
                    let is_cpfp = self.transfer.cpfp_mode;
                    self.complete_payment(raw, cost);
                    if !is_cpfp {
                        self.transfer.last_signed_psbt = Some(psbt);
                    }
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
            (Review, 4) => {
                if self.transfer.cpfp_mode {
                    self.transfer.cpfp_exported = true;
                }
                return Ok(self.save("harbor-testnet4.psbt", self.draft()?.serialize()?));
            }
            (Review, 65) if self.transfer.cpfp_mode => {
                self.transfer.cpfp_server_checked = true;
            }
            (Review, 64) if self.transfer.cpfp_mode => return Ok(self.load(Import::Psbt)),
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
                if self.transfer.cpfp_mode {
                    if self.transfer.cpfp_parent.is_some() {
                        return Ok(self.ask(
                            Prompt::Txid,
                            "Verify parent transaction ID",
                            "Check the exact parent in your chosen server's mempool, then enter its 64-character txid. Harbor does not contact that server for you.",
                            "text",
                            "",
                        ));
                    }
                    return Ok(self.load(Import::Psbt));
                }
                if self.transfer.rbf_replacement {
                    return Ok(self.load(Import::Psbt));
                }
            }
            Prompt::Txid if self.transfer.cpfp_mode => {
                let expected_txid = chain::Txid::from_display_hex(value.trim())
                    .map_err(|_| {
                        Invalid("Enter the 64-character parent txid shown by your chosen server.")
                    })?
                    .to_string();
                let parent = self
                    .transfer
                    .cpfp_parent
                    .clone()
                    .ok_or(Invalid("Import or restore the signed parent PSBT first."))?;
                if parent.transaction_id() != expected_txid {
                    self.clear_cpfp();
                    return Err(Invalid(
                        "The parent txid differs from the signed PSBT. No child was built.",
                    ));
                }
                self.build_cpfp_child(parent, expected_txid)?;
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
                let is_cpfp = self.transfer.cpfp_mode;
                let signed = if is_cpfp {
                    let parent = self
                        .transfer
                        .cpfp_parent
                        .clone()
                        .ok_or(Invalid("Import or restore the signed parent PSBT."))?;
                    let parent_index = self
                        .transfer
                        .cpfp_parent_output_index
                        .ok_or(Invalid("CPFP parent output is missing."))?;
                    let expected_txid = self
                        .transfer
                        .cpfp_expected_parent_txid
                        .clone()
                        .ok_or(Invalid("Verify and enter the parent txid first."))?;
                    self.session_mut()?.sign_cpfp_spend(
                        (&parent, &expected_txid, parent_index),
                        &draft,
                        approval,
                        value,
                        time(),
                    )?
                } else if self.transfer.receipt_spend {
                    self.session_mut()?.bip352_sign_received_spend(
                        &draft,
                        approval,
                        value,
                        time(),
                    )?
                } else if self.transfer.rbf_replacement {
                    let original = self
                        .transfer
                        .rbf_original
                        .clone()
                        .ok_or(Invalid("Import the original transaction again."))?;
                    self.session_mut()?.sign_replacement(
                        &draft,
                        approval,
                        &original,
                        value,
                        time(),
                    )?
                } else {
                    self.session_mut()?.sign(&draft, approval, value, time())?
                };
                self.complete_payment(keys::extract_signed_transaction(&signed)?, cost);
                if !is_cpfp {
                    self.transfer.last_signed_psbt = Some(signed);
                }
            }
            Prompt::RawHex => return self.import_raw(value.as_bytes().to_vec()),
            _ => return Err(Invalid("Unexpected input.")),
        }
        Ok(Effect::None)
    }
    fn build(&mut self) -> Result<()> {
        self.clear_rbf();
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
    fn build_cpfp_child(&mut self, parent: Psbt, expected_parent_txid: String) -> Result<()> {
        if !self.session()?.book().current(time()) {
            return Err(Invalid("Sync the wallet before validating a CPFP parent."));
        }
        if parent.transaction_id() != expected_parent_txid {
            return Err(Invalid("The parent txid differs from the signed PSBT."));
        }
        let session = self.session()?;
        let parent_review = keys::review_psbt_with_account(&parent, session.account())?;
        let change_indices = parent_review
            .outputs
            .iter()
            .enumerate()
            .filter_map(|(index, output)| output.change_verified.then_some(index))
            .collect::<Vec<_>>();
        if change_indices.len() != 1 {
            return Err(Invalid(
                "CPFP needs exactly one unambiguous wallet-owned parent output.",
            ));
        }
        let parent_output_index = change_indices[0];
        let target_rate = self
            .transfer
            .rate
            .checked_mul(1_000)
            .ok_or(Invalid("CPFP target rate is out of range."))?;
        let child = keys::create_cpfp_child(
            &parent,
            &expected_parent_txid,
            parent_output_index,
            session.account(),
            target_rate,
            DEFAULT_INCREMENTAL_RELAY_FEE_SAT_PER_KVB,
            session.book().change,
        )?;
        session.validate_cpfp_spend(
            (&parent, &expected_parent_txid, parent_output_index),
            &child,
            time(),
        )?;

        // Burn the child change index before persisting the reservation. A
        // failed reservation can only skip an index; it cannot reuse one.
        self.session_mut()?.edit(|book| book.advance_change())?;
        self.session_mut()?.reserve_cpfp_spend(
            (&parent, &expected_parent_txid, parent_output_index),
            &child,
            time(),
        )?;
        self.refresh_watch()?;
        self.transfer.cpfp_parent = Some(parent);
        self.transfer.cpfp_parent_output_index = Some(parent_output_index);
        self.transfer.cpfp_expected_parent_txid = Some(expected_parent_txid);
        self.transfer.cpfp_server_checked = false;
        self.transfer.draft = Some(child);
        self.transfer.reviewed = None;
        self.transfer.cpfp_exported = false;
        self.go(Screen::Review);
        Ok(())
    }
    pub(crate) fn import_psbt(&mut self, bytes: &[u8]) -> Result<Effect> {
        if self.transfer.cpfp_mode {
            return self.import_cpfp_psbt(bytes);
        }
        let replacement_flow = self.transfer.rbf_replacement;
        let current_predecessor = if replacement_flow {
            self.transfer.rbf_original.clone()
        } else {
            None
        };
        let imported = (|| -> Result<(Psbt, Option<Psbt>)> {
            let original = if bytes.starts_with(b"psbt\xff") {
                keys::parse_psbt(bytes)?
            } else {
                keys::parse_psbt(
                    &STANDARD
                        .decode(bytes.trim_ascii())
                        .map_err(|_| Invalid("Expected a PSBT or Base64 PSBT."))?,
                )?
            };
            if replacement_flow {
                if let Some(predecessor) = current_predecessor.as_ref() {
                    let reviewed_txid = self
                        .transfer
                        .draft
                        .as_ref()
                        .ok_or(Invalid("Review the replacement before signing."))?
                        .transaction_id();
                    if original.transaction_id() != reviewed_txid {
                        return Err(Invalid(
                            "Returned PSBT does not match the reviewed replacement.",
                        ));
                    }
                    self.session()?
                        .validate_replacement_spend(&original, predecessor, time())?;
                    return Ok((original, Some(predecessor.clone())));
                }
                validate_rbf_prevouts(self.session()?, &original, time())?;
                let target_feerate_sat_per_kvb = self
                    .transfer
                    .rate
                    .checked_mul(1_000)
                    .ok_or(Invalid("Replacement fee rate is out of range."))?;
                let replacement = keys::create_rbf_replacement(
                    &original,
                    self.session()?.account(),
                    DEFAULT_INCREMENTAL_RELAY_FEE_SAT_PER_KVB,
                    target_feerate_sat_per_kvb,
                )?;
                Ok((replacement, Some(original)))
            } else {
                Ok((original, None))
            }
        })();
        let (draft, replacement_original) = match imported {
            Ok(imported) => imported,
            Err(error) => {
                self.clear_rbf();
                return Err(error);
            }
        };
        self.transfer.rbf_original = replacement_original;
        let r = match keys::review_psbt_with_account(&draft, self.session()?.account()) {
            Ok(review) => review,
            Err(error) => {
                self.clear_rbf();
                return Err(error.into());
            }
        };
        if r.outputs.len() > 128 || draft.input_utxos().is_ok_and(|v| v.len() > 128) {
            self.clear_rbf();
            return Err(Invalid("Use the workbench for large transactions."));
        }
        self.transfer.draft = Some(draft);
        self.transfer.reviewed = None;
        self.transfer.receipt_spend = false;
        self.go(Screen::Review);
        Ok(Effect::None)
    }
    fn import_cpfp_psbt(&mut self, bytes: &[u8]) -> Result<Effect> {
        let imported = if bytes.starts_with(b"psbt\xff") {
            keys::parse_psbt(bytes)
        } else {
            keys::parse_psbt(
                &STANDARD
                    .decode(bytes.trim_ascii())
                    .map_err(|_| Invalid("Expected a PSBT or Base64 PSBT."))?,
            )
        };
        let imported = match imported {
            Ok(psbt) => psbt,
            Err(error) => {
                self.clear_cpfp();
                return Err(error.into());
            }
        };
        if self.transfer.cpfp_parent.is_none() {
            if imported.psbt_version() != 0 || !imported.is_finalized() {
                self.clear_cpfp();
                return Err(Invalid("CPFP requires a fully signed PSBTv0 parent."));
            }
            if let Err(error) = keys::extract_signed_transaction(&imported) {
                self.clear_cpfp();
                return Err(error.into());
            }
            if let Err(error) = keys::review_psbt_with_account(&imported, self.session()?.account())
            {
                self.clear_cpfp();
                return Err(error.into());
            }
            self.transfer.cpfp_parent = Some(imported);
            return Ok(self.ask(
                Prompt::Txid,
                "Verify parent transaction ID",
                "Check the exact parent in your chosen server's mempool, then enter its 64-character txid. Harbor does not contact that server for you.",
                "text",
                "",
            ));
        }

        let parent = self
            .transfer
            .cpfp_parent
            .clone()
            .ok_or(Invalid("Import or restore the signed parent PSBT."))?;
        let parent_index = self
            .transfer
            .cpfp_parent_output_index
            .ok_or(Invalid("The CPFP child has not been built yet."))?;
        let expected_txid = self
            .transfer
            .cpfp_expected_parent_txid
            .clone()
            .ok_or(Invalid("Verify and enter the parent txid first."))?;
        let reviewed_child = self.transfer.draft.as_ref().ok_or(Invalid(
            "Review the CPFP child before importing a signer response.",
        ))?;
        if imported.transaction_id() != reviewed_child.transaction_id() {
            self.clear_cpfp();
            return Err(Invalid(
                "Returned PSBT differs from the reviewed CPFP child. The draft was cleared.",
            ));
        }
        self.session()?.validate_cpfp_spend(
            (&parent, &expected_txid, parent_index),
            &imported,
            time(),
        )?;
        keys::verify_psbt_signatures(&imported)?;
        self.session_mut()?.reserve_cpfp_spend(
            (&parent, &expected_txid, parent_index),
            &imported,
            time(),
        )?;
        self.transfer.draft = Some(imported);
        self.transfer.reviewed = None;
        self.transfer.cpfp_server_checked = false;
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
                let total_bytes = self.transfer.data_scripts.iter().try_fold(
                    script.len(),
                    |total, existing| {
                        total
                            .checked_add(existing.len())
                            .ok_or(Invalid("OP_RETURN script size overflow."))
                    },
                )?;
                if total_bytes >= MAX_ATTACHED_OP_RETURN_SCRIPT_BYTES {
                    return Err(Invalid(
                        "Combined OP_RETURN scripts reach the 1,000,000-byte editor safety limit.",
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

#[cfg(all(
    test,
    not(all(feature = "mainnet", feature = "external-mainnet-signer"))
))]
mod fiat_display_tests {
    use super::*;
    use wallet_state::Creation;

    const WORDS: &str = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";

    #[test]
    fn cpfp_package_check_shows_the_optional_fiat_fee_rate() {
        let root = tempfile::tempdir().unwrap();
        let password = "disposable test wallet password";
        let session = Session::create(
            root.path(),
            Creation::Software {
                words: WORDS,
                passphrase: "",
            },
            password,
        )
        .unwrap();
        let account = session.account().clone();
        let parent = keys::create_watch_psbt(
            &account,
            &[keys::Utxo::new("33".repeat(32), 0, 50_000, 0, 0)],
            &[Payment::new(account.address(0, 9).unwrap(), 10_000)],
            2,
            3,
        )
        .unwrap();

        let mut controller = Controller::new(root.path());
        controller.risk_acknowledged = true;
        controller.wallet = Some(session);
        controller.screen = Screen::Review;
        controller.fiat.preferences.enabled = true;
        controller
            .fiat
            .set_manual(wallet_state::fiat::Rate::parse("1000000").unwrap(), time());
        controller.transfer.rate = 20;
        controller.transfer.cpfp_mode = true;
        controller.transfer.cpfp_parent_output_index = Some(0);
        controller.transfer.cpfp_expected_parent_txid = Some(parent.transaction_id());
        controller.transfer.cpfp_parent = Some(parent.clone());
        controller.transfer.draft = Some(parent);

        let page = controller.page();
        let package = page
            .items
            .iter()
            .find(|item| item.label == "CPFP package check")
            .expect("CPFP package check is shown for review");
        let test_label = if harbor_net::MAINNET {
            ""
        } else {
            " (test estimate)"
        };
        assert!(
            package
                .note
                .contains(&format!("target 20 sat/vB · ≈ 0.20 USD/vB{test_label}")),
            "unexpected CPFP package note: {}",
            package.note
        );
    }
}

fn validate_rbf_prevouts(session: &Session, original: &Psbt, now: u64) -> Result<()> {
    let book = session.book();
    if !book.current(now) {
        return Err(Invalid(
            "Sync the wallet before replacing a fee so Harbor can verify the current input ledger.",
        ));
    }
    let inputs = original.input_utxos_for_account(session.account())?;
    if inputs.len() != original.transaction_details()?.inputs.len() {
        return Err(Invalid(
            "Every replacement input must match a verified wallet coin.",
        ));
    }
    let original_txid = original.transaction_id();
    let mut seen = std::collections::BTreeSet::new();
    for input in inputs {
        let outpoint = format!("{}:{}", input.txid, input.vout);
        if !seen.insert(outpoint.clone()) {
            return Err(Invalid("Replacement contains a duplicate wallet input."));
        }
        let coin = book.coins.get(&outpoint).ok_or(Invalid(
            "Replacement input is absent from the current wallet ledger.",
        ))?;
        if coin.as_account_input().as_ref() != Some(&input)
            || !coin.mature(book.at.height)
            || coin.notification
            || coin.spent_by.is_some()
            || book.frozen.contains(&outpoint)
        {
            return Err(Invalid(
                "Replacement input does not match a current, unspent wallet coin.",
            ));
        }
        if book
            .reserved
            .get(&outpoint)
            .is_some_and(|reserved_by| reserved_by != &original_txid)
        {
            return Err(Invalid(
                "Replacement input is reserved by another transaction.",
            ));
        }
    }
    Ok(())
}
