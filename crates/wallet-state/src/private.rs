//! Private payment state stored inside the encrypted wallet book.
//!
//! BIP47 watch hints contain public scripts and indexes only. BIP352 scan keys
//! are re-derived from the wallet seed for a short-lived local scanner and are
//! never part of `PrivateBook` or a worker request.

use crate::{Error, Result, vault::Session};
use private_payments::{
    BIP47_DEFAULT_GAP_LIMIT, BIP47_MAX_CATALOG_ENTRIES, BIP47_MAX_WATCH_HINTS, Bip47Network,
    Bip47Wallet, Bip47WatchHint, FrozenNotificationUtxo, PaymentCode, PaymentRequest,
    SILENT_PAYMENT_K_MAX, SilentPaymentAddress, SilentPaymentKeys, SilentPaymentTweakData,
    SilentPaymentWatchOnlyScanner, WatchOnlyFoundSilentPayment,
    derive_watch_only_match_signing_key, notification_op_return_script,
    unblind_notification_payload,
};
use serde::{Deserialize, Serialize};
use std::fmt;
use wallet_keys::{DerivedSecretKey, Payment, Psbt, SigningWallet, Utxo};
use zeroize::Zeroizing;

const MAX_LABEL_BYTES: usize = 256;
const MAX_NOTIFICATION_OUTPUTS: usize = 100_000;
const MAX_BIP352_LABELS: u32 = 100_000;
pub const BIP352_SCAN_MAX_BLOCKS: u32 = 100_000;
const MAX_BIP352_SCAN_BLOCKS: u32 = BIP352_SCAN_MAX_BLOCKS;
/// Maximum total number of blocks in one historical authorization. Workers
/// publish smaller contiguous chunks as large as `BIP352_SCAN_MAX_BLOCKS`.
pub const BIP352_HISTORICAL_SCAN_MAX_BLOCKS: u32 = 2_000_000;
const MAX_BIP352_RECEIPTS: usize = 32_000;
const MAX_HARDENED: u32 = 1 << 31;

fn new_bip352_scan_id() -> Result<[u8; 16]> {
    loop {
        let id = crate::vault::random()?;
        if id != [0; 16] {
            return Ok(id);
        }
    }
}

/// Trust state for a locally matched BIP352 output. Legacy wallet records
/// predate authenticated same-block and cross-block spend tracking, so they
/// must be replayed before they can enter the spendable ledger.
#[derive(Serialize, Deserialize, Clone, Copy, Debug, PartialEq, Eq, Default)]
#[serde(rename_all = "snake_case")]
pub enum Bip352ReceiptState {
    #[default]
    NeedsRevalidation,
    Verified,
}

/// Versioned, public-only BIP47 contact state embedded in the encrypted `Book`.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct PrivateBook {
    #[serde(default)]
    pub bip47_contacts: Vec<Bip47Contact>,
    /// The earliest height still needing a BIP47 script-hint rescan.
    #[serde(default)]
    pub bip47_rescan_from_height: Option<u32>,
    /// Next BIP352 label to reserve for a unique receive address. Label zero is reserved for
    /// change and labels are retained so a future local scanner can recognize issued addresses.
    #[serde(default = "first_bip352_receive_label")]
    pub bip352_next_receive_label: u32,
    /// Resumable, bounded local BIP352 receive scan state. It contains no scan key.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    bip352_scan: Option<Bip352ScanPlan>,
    /// Matched BIP352 outputs. The ECDH-derived tweak is kept only in the encrypted wallet file
    /// and is redacted from Debug output; it is needed to rederive a signing key after restart.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    bip352_receipts: Vec<Bip352Receipt>,
}

impl Default for PrivateBook {
    fn default() -> Self {
        Self {
            bip47_contacts: Vec::new(),
            bip47_rescan_from_height: None,
            bip352_next_receive_label: first_bip352_receive_label(),
            bip352_scan: None,
            bip352_receipts: Vec::new(),
        }
    }
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
struct Bip352ScanPlan {
    #[serde(default)]
    account: u32,
    from_height: u32,
    through_height: u32,
    next_height: u32,
    chain_anchor: crate::Anchor,
    /// Historical plans replay blocks below the current wallet tip through
    /// separately tagged no-op batches. Older plans deserialize as forward.
    #[serde(default)]
    historical: bool,
    /// Per-authorization replay identity. Forward plans retain the zero value.
    #[serde(default)]
    scan_id: [u8; 16],
}

/// One locally matched BIP352 output. The matching tweak remains private to
/// the encrypted wallet book and is intentionally absent from public accessors.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct Bip352Receipt {
    /// Wallet account used by the local matcher. Old receipt rows predate
    /// this field and belong to account zero.
    #[serde(default)]
    account: u32,
    /// Older receipts were stored before scan results carried authenticated
    /// spent-outpoint evidence. Keep them pending until a matching block is
    /// observed through the current scan path.
    #[serde(default)]
    state: Bip352ReceiptState,
    txid: String,
    vout: u32,
    value_sats: u64,
    height: u32,
    block_hash: String,
    label: Option<u32>,
    k: u32,
    output_xonly_pubkey: [u8; 32],
    shared_secret_tweak: SecretTweak,
}

impl Bip352Receipt {
    pub fn state(&self) -> Bip352ReceiptState {
        self.state
    }

    pub fn account(&self) -> u32 {
        self.account
    }

    pub fn txid(&self) -> &str {
        &self.txid
    }

    pub fn vout(&self) -> u32 {
        self.vout
    }

    pub fn value_sats(&self) -> u64 {
        self.value_sats
    }

    pub fn height(&self) -> u32 {
        self.height
    }

    pub fn block_hash(&self) -> &str {
        &self.block_hash
    }

    pub fn label(&self) -> Option<u32> {
        self.label
    }

    pub fn k(&self) -> u32 {
        self.k
    }

    pub fn output_xonly_pubkey(&self) -> &[u8; 32] {
        &self.output_xonly_pubkey
    }
}

/// Public progress view for a resumable BIP352 scan. Historical plans retain
/// the full authorized target while `chunk_through_height` bounds the next
/// worker envelope range.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Bip352ScanStatus {
    pub from_height: u32,
    pub through_height: u32,
    pub next_height: u32,
    pub chunk_through_height: u32,
    pub historical: bool,
    pub scan_id: [u8; 16],
    pub scanned_through: Option<u32>,
    pub receipt_count: usize,
    pub complete: bool,
}

/// Zeroizing storage for the ECDH-derived per-transaction tweak. Serialization
/// is used only inside the encrypted wallet book; Debug never reveals bytes.
#[derive(Clone, PartialEq, Eq)]
struct SecretTweak(Zeroizing<[u8; 32]>);

impl SecretTweak {
    fn new(value: [u8; 32]) -> Self {
        Self(Zeroizing::new(value))
    }

    fn expose(&self) -> &[u8; 32] {
        &self.0
    }
}

impl fmt::Debug for SecretTweak {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("[REDACTED]")
    }
}

impl Serialize for SecretTweak {
    fn serialize<S>(&self, serializer: S) -> std::result::Result<S::Ok, S::Error>
    where
        S: serde::Serializer,
    {
        (*self.0).serialize(serializer)
    }
}

impl<'de> Deserialize<'de> for SecretTweak {
    fn deserialize<D>(deserializer: D) -> std::result::Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        Ok(Self::new(<[u8; 32]>::deserialize(deserializer)?))
    }
}

const fn first_bip352_receive_label() -> u32 {
    1
}

/// Persistent state for a single BIP47 peer. The payment code and notification
/// outputs are public; no wallet secret is serialized here.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct Bip47Contact {
    pub payment_code: String,
    pub label: String,
    pub first_seen_height: Option<u32>,
    pub next_send_index: u32,
    pub next_receive_index: u32,
    #[serde(default)]
    pub notification_outputs: Vec<FrozenNotificationOutput>,
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct FrozenNotificationOutput {
    pub txid: String,
    pub vout: u32,
    pub value_sats: u64,
}

/// Worker-safe public hint. It contains no BIP47 identity or notification key.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct PrivateWatchHint {
    pub profile: String,
    pub identity_index: u32,
    pub payment_code: Option<String>,
    pub payment_index: Option<u32>,
    pub address: String,
    pub script_pubkey_hex: String,
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct PrivateRescanRequest {
    pub from_height: u32,
    pub hints: Vec<PrivateWatchHint>,
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct PrivateNotificationImport {
    pub payment_code: String,
    pub contact_added: bool,
    pub frozen_notification: FrozenNotificationOutput,
    pub rescan: Option<PrivateRescanRequest>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReservedBip47Payment {
    pub payment_code: String,
    pub payment_index: u32,
    pub address: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReservedBip352Receive {
    pub label: u32,
    pub address: String,
}

impl PrivateBook {
    pub fn contacts(&self) -> &[Bip47Contact] {
        &self.bip47_contacts
    }

    /// Validates persisted state after decrypting a wallet backup.
    pub fn validate(&self) -> Result<()> {
        if self.bip47_contacts.len() > BIP47_MAX_CATALOG_ENTRIES
            || !(1..=MAX_BIP352_LABELS + 1).contains(&self.bip352_next_receive_label)
        {
            return Err(Error::Size);
        }
        let mut codes = std::collections::BTreeSet::new();
        let mut outpoints = std::collections::BTreeSet::new();
        let mut notification_count = 0usize;
        for contact in &self.bip47_contacts {
            PaymentCode::from_base58(&contact.payment_code).map_err(|_| Error::Corrupt)?;
            if contact.label.len() > MAX_LABEL_BYTES
                || contact.next_send_index >= MAX_HARDENED
                || contact.next_receive_index >= MAX_HARDENED
                || !codes.insert(contact.payment_code.as_str())
            {
                return Err(Error::Corrupt);
            }
            for output in &contact.notification_outputs {
                if output.txid.len() != 64
                    || !output.txid.bytes().all(|b| b.is_ascii_hexdigit())
                    || output.value_sats == 0
                    || !outpoints.insert((output.txid.to_ascii_lowercase(), output.vout))
                {
                    return Err(Error::Corrupt);
                }
                notification_count = notification_count.checked_add(1).ok_or(Error::Size)?;
                if notification_count > MAX_NOTIFICATION_OUTPUTS {
                    return Err(Error::Size);
                }
            }
        }
        if self.bip352_receipts.len() > MAX_BIP352_RECEIPTS {
            return Err(Error::Size);
        }
        if let Some(plan) = &self.bip352_scan {
            let empty_historical_range = plan.historical
                && plan.through_height.checked_add(1) == Some(plan.from_height)
                && plan.next_height == plan.from_height;
            let range = if empty_historical_range {
                0
            } else {
                plan.through_height
                    .checked_sub(plan.from_height)
                    .and_then(|span| span.checked_add(1))
                    .ok_or(Error::Corrupt)?
            };
            let end = plan.through_height.checked_add(1).ok_or(Error::Corrupt)?;
            let range_limit = if plan.historical {
                BIP352_HISTORICAL_SCAN_MAX_BLOCKS
            } else {
                MAX_BIP352_SCAN_BLOCKS
            };
            if range > range_limit
                || plan.from_height == 0
                || plan.account >= MAX_HARDENED
                || plan.next_height < plan.from_height
                || (!empty_historical_range && plan.next_height > end)
                || (plan.historical
                    && (plan.scan_id == [0; 16]
                        || (!empty_historical_range
                            && plan.through_height > plan.chain_anchor.height)))
                || (!plan.historical && plan.scan_id != [0; 16])
                || plan.chain_anchor.digest().is_err()
            {
                return Err(Error::Corrupt);
            }
            if self
                .bip352_receipts
                .iter()
                .any(|receipt| receipt.height > plan.chain_anchor.height)
            {
                return Err(Error::Corrupt);
            }
        }
        let mut silent_outpoints = std::collections::BTreeSet::new();
        for receipt in &self.bip352_receipts {
            if receipt.txid.len() != 64
                || !receipt.txid.bytes().all(|byte| byte.is_ascii_hexdigit())
                || receipt.block_hash.len() != 64
                || !receipt
                    .block_hash
                    .bytes()
                    .all(|byte| byte.is_ascii_hexdigit())
                || receipt.value_sats == 0
                || receipt.account >= MAX_HARDENED
                || receipt.k as usize >= SILENT_PAYMENT_K_MAX
                || receipt
                    .label
                    .is_some_and(|label| label != 0 && label >= self.bip352_next_receive_label)
                || !silent_outpoints.insert((receipt.txid.to_ascii_lowercase(), receipt.vout))
            {
                return Err(Error::Corrupt);
            }
            DerivedSecretKey::from_zeroizing_bytes(Zeroizing::new(
                *receipt.shared_secret_tweak.expose(),
            ))
            .map_err(|_| Error::Corrupt)?;
        }
        Ok(())
    }

    pub(crate) fn validate_for_anchor(&self, anchor: &crate::Anchor) -> Result<()> {
        anchor.digest().map_err(|_| Error::Corrupt)?;
        self.validate()?;
        if self
            .bip352_scan
            .as_ref()
            .is_some_and(|plan| plan.chain_anchor != *anchor)
        {
            return Err(Error::Corrupt);
        }
        Ok(())
    }

    pub fn bip352_receipts(&self) -> &[Bip352Receipt] {
        &self.bip352_receipts
    }

    pub(crate) fn clear_bip352_chain_state(&mut self) {
        self.bip352_scan = None;
        self.bip352_receipts.clear();
    }

    pub(crate) fn advance_bip352_chain_anchor(
        &mut self,
        old_anchor: &crate::Anchor,
        new_anchor: &crate::Anchor,
    ) -> Result<()> {
        new_anchor.digest().map_err(|_| Error::Mismatch)?;
        if new_anchor.height < old_anchor.height {
            return Err(Error::Mismatch);
        }
        if let Some(plan) = self.bip352_scan.as_mut() {
            if plan.chain_anchor != *old_anchor {
                return Err(Error::Mismatch);
            }
            if plan.historical {
                let maximum = (plan.from_height as u64)
                    .saturating_add(BIP352_HISTORICAL_SCAN_MAX_BLOCKS as u64 - 1)
                    .min(u32::MAX as u64 - 1) as u32;
                plan.through_height = plan.through_height.max(new_anchor.height.min(maximum));
            }
            plan.chain_anchor = new_anchor.clone();
        }
        self.validate_for_anchor(new_anchor)
    }

    pub(crate) fn rewind_bip352_chain(
        &mut self,
        old_anchor: &crate::Anchor,
        fork: &crate::Anchor,
        new_anchor: &crate::Anchor,
    ) -> Result<()> {
        old_anchor.digest().map_err(|_| Error::Mismatch)?;
        fork.digest().map_err(|_| Error::Mismatch)?;
        new_anchor.digest().map_err(|_| Error::Mismatch)?;
        if fork.height >= old_anchor.height || fork.height >= new_anchor.height {
            return Err(Error::Mismatch);
        }
        if self
            .bip352_scan
            .as_ref()
            .is_some_and(|plan| plan.chain_anchor != *old_anchor)
        {
            return Err(Error::Mismatch);
        }

        self.bip352_receipts
            .retain(|receipt| receipt.height <= fork.height);
        if let Some(plan) = self.bip352_scan.as_mut() {
            if plan.historical {
                if new_anchor.height < plan.from_height {
                    plan.through_height = plan.from_height.saturating_sub(1);
                    plan.next_height = plan.from_height;
                } else {
                    plan.through_height = plan.through_height.min(new_anchor.height);
                    plan.next_height = plan
                        .next_height
                        .min(fork.height.saturating_add(1))
                        .max(plan.from_height);
                }
            } else {
                plan.next_height = plan
                    .next_height
                    .min(fork.height.saturating_add(1))
                    .max(plan.from_height);
            }
            plan.chain_anchor = new_anchor.clone();
        }
        self.validate_for_anchor(new_anchor)
    }

    fn start_bip352_scan(
        &mut self,
        account: u32,
        from_height: u32,
        through_height: u32,
        chain_anchor: crate::Anchor,
        historical: bool,
    ) -> Result<Bip352ScanStatus> {
        if from_height == 0 {
            return Err(Error::Size);
        }
        if account >= MAX_HARDENED {
            return Err(Error::Size);
        }
        let range = through_height
            .checked_sub(from_height)
            .and_then(|span| span.checked_add(1))
            .ok_or(Error::Size)?;
        let max_range = if historical {
            BIP352_HISTORICAL_SCAN_MAX_BLOCKS
        } else {
            MAX_BIP352_SCAN_BLOCKS
        };
        if range > max_range || through_height == u32::MAX {
            return Err(Error::Size);
        }
        chain_anchor.digest().map_err(|_| Error::Mismatch)?;
        if historical && through_height > chain_anchor.height {
            return Err(Error::Mismatch);
        }
        self.validate_for_anchor(&chain_anchor)?;
        let can_resume_existing = self.bip352_scan.as_ref().is_some_and(|plan| {
            plan.account == account
                && plan.from_height == from_height
                && plan.chain_anchor == chain_anchor
                && plan.historical == historical
                && (if historical {
                    plan.next_height <= plan.through_height
                } else {
                    through_height >= plan.through_height
                })
        });
        if can_resume_existing {
            let plan = self.bip352_scan.as_mut().ok_or(Error::Mismatch)?;
            plan.through_height = plan.through_height.max(through_height);
            self.validate_for_anchor(&chain_anchor)?;
            return self.bip352_scan_status().ok_or(Error::Mismatch);
        }
        let scan_id = if historical {
            new_bip352_scan_id()?
        } else {
            [0; 16]
        };
        self.bip352_scan = Some(Bip352ScanPlan {
            account,
            from_height,
            through_height,
            next_height: from_height,
            chain_anchor: chain_anchor.clone(),
            historical,
            scan_id,
        });
        self.validate_for_anchor(&chain_anchor)?;
        Ok(self.bip352_scan_status().expect("plan was just stored"))
    }

    /// Restart one account's historical scan after a new receive label is
    /// reserved. The existing receipts remain in place so exact replay on the
    /// same branch is idempotent; the new scan ID invalidates old worker jobs.
    pub(crate) fn restart_historical_bip352_scan(
        &mut self,
        account: u32,
        chain_anchor: &crate::Anchor,
    ) -> Result<bool> {
        let Some(plan) = self.bip352_scan.as_ref() else {
            return Ok(false);
        };
        if !plan.historical || plan.account != account {
            return Ok(false);
        }
        chain_anchor.digest().map_err(|_| Error::Mismatch)?;
        let maximum = (plan.from_height as u64)
            .saturating_add(BIP352_HISTORICAL_SCAN_MAX_BLOCKS as u64 - 1)
            .min(u32::MAX as u64 - 1) as u32;
        let through_height = chain_anchor.height.min(maximum);
        let through_height = if through_height < plan.from_height {
            plan.from_height.saturating_sub(1)
        } else {
            through_height
        };
        let scan_id = new_bip352_scan_id()?;
        let plan = self.bip352_scan.as_mut().ok_or(Error::Mismatch)?;
        plan.through_height = through_height;
        plan.next_height = plan.from_height;
        plan.chain_anchor = chain_anchor.clone();
        plan.scan_id = scan_id;
        self.validate_for_anchor(chain_anchor)?;
        Ok(true)
    }

    pub(crate) fn bip352_scan_account(&self) -> Option<u32> {
        self.bip352_scan.as_ref().map(|plan| plan.account)
    }

    pub(crate) fn bip352_scan_is_historical(&self) -> bool {
        self.bip352_scan
            .as_ref()
            .is_some_and(|plan| plan.historical)
    }

    pub(crate) fn bip352_scan_status(&self) -> Option<Bip352ScanStatus> {
        self.bip352_scan.as_ref().map(|plan| Bip352ScanStatus {
            from_height: plan.from_height,
            through_height: plan.through_height,
            next_height: plan.next_height,
            chunk_through_height: if plan.next_height > plan.through_height {
                plan.through_height
            } else {
                plan.next_height
                    .saturating_add(MAX_BIP352_SCAN_BLOCKS - 1)
                    .min(plan.through_height)
            },
            historical: plan.historical,
            scan_id: plan.scan_id,
            scanned_through: (plan.next_height > plan.from_height).then(|| plan.next_height - 1),
            receipt_count: self.bip352_receipts.len(),
            complete: plan.next_height > plan.through_height,
        })
    }

    fn record_bip352_block(
        &mut self,
        block: &crate::private_worker::VerifiedSilentPaymentBlock,
        receipts: Vec<Bip352Receipt>,
    ) -> Result<()> {
        self.record_bip352_metadata(
            block.height(),
            block.block_hash(),
            block.wallet_anchor(),
            receipts,
        )
    }

    fn record_bip352_metadata(
        &mut self,
        height: u32,
        block_hash: &str,
        wallet_anchor: &crate::Anchor,
        receipts: Vec<Bip352Receipt>,
    ) -> Result<()> {
        let plan = self.bip352_scan.as_ref().ok_or(Error::Mismatch)?;
        if height != plan.next_height
            || height > plan.through_height
            || height > wallet_anchor.height
            || wallet_anchor != &plan.chain_anchor
        {
            return Err(Error::Mismatch);
        }
        for receipt in receipts {
            if receipt.height != height
                || receipt.block_hash != block_hash
                || receipt.account != plan.account
            {
                return Err(Error::Mismatch);
            }
            if let Some(index) = self
                .bip352_receipts
                .iter()
                .position(|existing| existing.txid == receipt.txid && existing.vout == receipt.vout)
            {
                let existing = &mut self.bip352_receipts[index];
                let mut comparable = existing.clone();
                comparable.state = receipt.state;
                if comparable != receipt {
                    return Err(Error::Mismatch);
                }
                // Receipt identity includes the private tweak and all public
                // metadata. Only an exact replay can advance pending legacy
                // state; verified records never move backwards.
                if existing.state == Bip352ReceiptState::NeedsRevalidation
                    && receipt.state == Bip352ReceiptState::Verified
                {
                    existing.state = Bip352ReceiptState::Verified;
                }
                continue;
            }
            if self.bip352_receipts.len() >= MAX_BIP352_RECEIPTS {
                return Err(Error::Size);
            }
            self.bip352_receipts.push(receipt);
        }
        self.bip352_scan
            .as_mut()
            .ok_or(Error::Mismatch)?
            .next_height = height.checked_add(1).ok_or(Error::Size)?;
        self.validate()
    }

    /// Match the public candidates in an authenticated worker envelope. The
    /// worker validated the complete block against its pre-block UTXO state;
    /// only the public tweak and output data crosses into this local matcher.
    pub(crate) fn scan_authenticated_bip352_blocks(
        &mut self,
        account: u32,
        wallet_anchor: &crate::Anchor,
        scanner: &SilentPaymentWatchOnlyScanner,
        blocks: &[super::Bip352ScanBlock],
    ) -> Result<()> {
        if blocks.len() > MAX_BIP352_SCAN_BLOCKS as usize {
            return Err(Error::Size);
        }
        if account >= MAX_HARDENED || self.bip352_scan_account() != Some(account) {
            return Err(Error::Mismatch);
        }
        for block in blocks {
            let hash =
                chain::Hash256::from_display_hex(&block.block_hash).map_err(|_| Error::Mismatch)?;
            if hash.to_string() != block.block_hash {
                return Err(Error::Mismatch);
            }
            Self::validate_bip352_spends(
                block,
                self.bip352_scan_is_historical(),
                &self.bip352_receipts,
            )?;
            let mut receipts = Vec::new();
            for tweak in &block.tweaks {
                let txid =
                    chain::Txid::from_display_hex(&tweak.txid).map_err(|_| Error::Mismatch)?;
                if txid.to_string() != tweak.txid || tweak.outputs.is_empty() {
                    return Err(Error::Mismatch);
                }
                let aggregate_input: [u8; 33] = tweak
                    .aggregate_input
                    .as_slice()
                    .try_into()
                    .map_err(|_| Error::Mismatch)?;
                let data = SilentPaymentTweakData::from_bytes(aggregate_input)
                    .map_err(|_| Error::Mismatch)?;
                let mut seen_vouts = std::collections::BTreeSet::new();
                for output in &tweak.outputs {
                    if output.value_sats == 0
                        || output.value_sats > wallet_policy::MAX_MONEY
                        || !seen_vouts.insert(output.vout)
                    {
                        return Err(Error::Mismatch);
                    }
                }
                let output_keys = tweak
                    .outputs
                    .iter()
                    .map(|output| output.xonly_pubkey)
                    .collect::<Vec<_>>();
                for matched in scanner
                    .scan_tweak_data(&data, &output_keys)
                    .map_err(|_| Error::Mismatch)?
                {
                    let output = tweak
                        .outputs
                        .get(matched.output_index)
                        .ok_or(Error::Mismatch)?;
                    if output.xonly_pubkey != matched.output_xonly_pubkey {
                        return Err(Error::Mismatch);
                    }
                    receipts.push(Bip352Receipt {
                        account,
                        state: Bip352ReceiptState::Verified,
                        txid: tweak.txid.clone(),
                        vout: output.vout,
                        value_sats: output.value_sats,
                        height: block.height,
                        block_hash: block.block_hash.clone(),
                        label: matched.label,
                        k: matched.k,
                        output_xonly_pubkey: matched.output_xonly_pubkey,
                        shared_secret_tweak: SecretTweak::new(*matched.shared_secret_tweak()),
                    });
                }
            }
            self.record_bip352_metadata(block.height, &block.block_hash, wallet_anchor, receipts)?;
        }
        self.validate_for_anchor(wallet_anchor)
    }

    fn validate_bip352_spends(
        block: &super::Bip352ScanBlock,
        historical: bool,
        existing_receipts: &[Bip352Receipt],
    ) -> Result<()> {
        let mut candidate_outpoints = std::collections::BTreeSet::new();
        for tweak in &block.tweaks {
            let txid = chain::Txid::from_display_hex(&tweak.txid).map_err(|_| Error::Mismatch)?;
            if txid.to_string() != tweak.txid {
                return Err(Error::Mismatch);
            }
            for output in &tweak.outputs {
                if output.vout == u32::MAX
                    || !candidate_outpoints.insert((tweak.txid.as_str(), output.vout))
                {
                    return Err(Error::Mismatch);
                }
            }
        }

        if block.spent.windows(2).any(|pair| pair[0] >= pair[1]) {
            return Err(Error::Mismatch);
        }
        let mut spent_outpoints = std::collections::BTreeSet::new();
        for spent in &block.spent {
            let output_txid =
                chain::Txid::from_display_hex(&spent.txid).map_err(|_| Error::Mismatch)?;
            let spending_txid =
                chain::Txid::from_display_hex(&spent.spending_txid).map_err(|_| Error::Mismatch)?;
            if output_txid.to_string() != spent.txid
                || spending_txid.to_string() != spent.spending_txid
                || spent.txid == spent.spending_txid
                || spent.vout == u32::MAX
                || (spent.spending_height != 0 && spent.spending_height != block.height)
                || (spent.spending_height == 0
                    && !candidate_outpoints.contains(&(spent.txid.as_str(), spent.vout)))
                || !spent_outpoints.insert((spent.txid.as_str(), spent.vout))
            {
                return Err(Error::Mismatch);
            }
            if !historical
                && !candidate_outpoints.contains(&(spent.txid.as_str(), spent.vout))
                && !existing_receipts.iter().any(|receipt| {
                    receipt.state() == Bip352ReceiptState::Verified
                        && receipt.txid() == spent.txid
                        && receipt.vout() == spent.vout
                        && receipt.height() <= block.height
                })
            {
                return Err(Error::Mismatch);
            }
            if existing_receipts.iter().any(|receipt| {
                receipt.state() == Bip352ReceiptState::Verified
                    && receipt.txid() == spent.txid
                    && receipt.vout() == spent.vout
                    && receipt.height() > block.height
            }) {
                return Err(Error::Mismatch);
            }
        }
        Ok(())
    }

    pub fn notification_script_hint(
        &self,
        identity: &Bip47Wallet,
        network: Bip47Network,
    ) -> Result<PrivateWatchHint> {
        let hint = identity
            .notification_watch_hint(network)
            .map_err(|_| Error::Mismatch)?;
        Ok(worker_hint(hint))
    }

    /// Adds a new peer and returns a birthday rescan for its initial receive window.
    pub fn add_contact(
        &mut self,
        birthday_height: u32,
        identity: &Bip47Wallet,
        payment_code: PaymentCode,
        label: String,
        gap_limit: u32,
        network: Bip47Network,
    ) -> Result<Option<PrivateRescanRequest>> {
        self.validate()?;
        if gap_limit == 0 || gap_limit as usize > BIP47_MAX_WATCH_HINTS {
            return Err(Error::Size);
        }
        if label.len() > MAX_LABEL_BYTES {
            return Err(Error::Size);
        }
        let code = payment_code.to_base58();
        if let Some(existing) = self
            .bip47_contacts
            .iter_mut()
            .find(|contact| contact.payment_code == code)
        {
            if existing.label.is_empty() && !label.is_empty() {
                existing.label = label;
            }
            return Ok(None);
        }
        if self.bip47_contacts.len() >= BIP47_MAX_CATALOG_ENTRIES {
            return Err(Error::Size);
        }
        let hints = (0..gap_limit)
            .map(|index| {
                identity
                    .payment_watch_hint(&payment_code, index, network)
                    .map(worker_hint)
                    .map_err(|_| Error::Mismatch)
            })
            .collect::<Result<Vec<_>>>()?;
        self.bip47_contacts.push(Bip47Contact {
            payment_code: code,
            label,
            first_seen_height: None,
            next_send_index: 0,
            next_receive_index: 0,
            notification_outputs: Vec::new(),
        });
        self.bip47_rescan_from_height = Some(
            self.bip47_rescan_from_height
                .map_or(birthday_height, |prior| prior.min(birthday_height)),
        );
        self.validate()?;
        Ok(Some(PrivateRescanRequest {
            from_height: birthday_height,
            hints,
        }))
    }

    /// Rebuilds the current receive window for the worker from wallet-side keys.
    pub fn watch_hints(
        &self,
        identity: &Bip47Wallet,
        gap_limit: u32,
        network: Bip47Network,
    ) -> Result<Vec<PrivateWatchHint>> {
        self.validate()?;
        if gap_limit == 0 || gap_limit as usize > BIP47_MAX_WATCH_HINTS {
            return Err(Error::Size);
        }
        let mut hints = Vec::new();
        for contact in &self.bip47_contacts {
            let code =
                PaymentCode::from_base58(&contact.payment_code).map_err(|_| Error::Corrupt)?;
            let end = contact
                .next_receive_index
                .checked_add(gap_limit)
                .filter(|value| *value < MAX_HARDENED)
                .ok_or(Error::Size)?;
            if hints
                .len()
                .checked_add(end as usize)
                .is_none_or(|total| total > BIP47_MAX_WATCH_HINTS)
            {
                return Err(Error::Size);
            }
            for index in 0..end {
                hints.push(
                    identity
                        .payment_watch_hint(&code, index, network)
                        .map(worker_hint)
                        .map_err(|_| Error::Mismatch)?,
                );
            }
        }
        Ok(hints)
    }

    pub fn pending_rescan(
        &self,
        identity: &Bip47Wallet,
        gap_limit: u32,
        network: Bip47Network,
    ) -> Result<Option<PrivateRescanRequest>> {
        let Some(from_height) = self.bip47_rescan_from_height else {
            return Ok(None);
        };
        Ok(Some(PrivateRescanRequest {
            from_height,
            hints: self.watch_hints(identity, gap_limit, network)?,
        }))
    }

    pub fn record_received_index(&mut self, payment_code: &PaymentCode, index: u32) -> Result<()> {
        let next = index
            .checked_add(1)
            .filter(|value| *value < MAX_HARDENED)
            .ok_or(Error::AddressLimit)?;
        let code = payment_code.to_base58();
        let contact = self
            .bip47_contacts
            .iter_mut()
            .find(|contact| contact.payment_code == code)
            .ok_or(Error::Mismatch)?;
        contact.next_receive_index = contact.next_receive_index.max(next);
        Ok(())
    }

    fn reserve_send_index(&mut self, payment_code: &PaymentCode) -> Result<u32> {
        let code = payment_code.to_base58();
        let contact = self
            .bip47_contacts
            .iter_mut()
            .find(|contact| contact.payment_code == code)
            .ok_or(Error::Mismatch)?;
        let index = contact.next_send_index;
        contact.next_send_index = index
            .checked_add(1)
            .filter(|value| *value < MAX_HARDENED)
            .ok_or(Error::AddressLimit)?;
        Ok(index)
    }

    fn reserve_bip352_receive_label(&mut self) -> Result<u32> {
        let label = self.bip352_next_receive_label;
        self.bip352_next_receive_label = label
            .checked_add(1)
            .filter(|next| *next <= MAX_BIP352_LABELS + 1)
            .ok_or(Error::AddressLimit)?;
        Ok(label)
    }

    fn bip352_receive_labels(&self) -> Result<Vec<u32>> {
        self.validate()?;
        Ok((1..self.bip352_next_receive_label).collect())
    }

    #[allow(clippy::too_many_arguments)]
    fn import_notification(
        &mut self,
        birthday_height: u32,
        identity: &Bip47Wallet,
        blinded_payload: &[u8],
        designated_input_outpoint: &[u8; 36],
        designated_input_public_key: &[u8; 33],
        frozen_notification: FrozenNotificationUtxo,
        seen_height: u32,
        gap_limit: u32,
        network: Bip47Network,
    ) -> Result<PrivateNotificationImport> {
        let payment_code = unblind_notification_payload(
            blinded_payload,
            designated_input_outpoint,
            identity.notification_key(),
            designated_input_public_key,
        )
        .map_err(|_| Error::Mismatch)?;
        let payment_code_text = payment_code.to_base58();
        let rescan = self.add_contact(
            birthday_height,
            identity,
            payment_code.clone(),
            String::new(),
            gap_limit,
            network,
        )?;
        let output = frozen_output(&frozen_notification)?;
        let contact = self
            .bip47_contacts
            .iter_mut()
            .find(|contact| contact.payment_code == payment_code_text)
            .ok_or(Error::Corrupt)?;
        contact.first_seen_height = Some(
            contact
                .first_seen_height
                .map_or(seen_height, |prior| prior.min(seen_height)),
        );
        if !contact
            .notification_outputs
            .iter()
            .any(|prior| prior.txid.eq_ignore_ascii_case(&output.txid) && prior.vout == output.vout)
        {
            contact.notification_outputs.push(output.clone());
        }
        self.validate()?;
        Ok(PrivateNotificationImport {
            payment_code: payment_code_text,
            contact_added: rescan.is_some(),
            frozen_notification: output,
            rescan,
        })
    }

    pub fn frozen_notification_utxos(&self) -> Result<Vec<FrozenNotificationUtxo>> {
        self.validate()?;
        let mut outputs = std::collections::BTreeMap::new();
        for contact in &self.bip47_contacts {
            for output in &contact.notification_outputs {
                outputs.insert(
                    (output.txid.to_ascii_lowercase(), output.vout),
                    FrozenNotificationUtxo::new(&output.txid, output.vout, output.value_sats)
                        .map_err(|_| Error::Corrupt)?,
                );
            }
        }
        Ok(outputs.into_values().collect())
    }
}

impl Session {
    pub fn private_book(&self) -> &PrivateBook {
        &self.book().private
    }

    pub fn bip47_own_payment_code(&self, password: &str, identity_index: u32) -> Result<String> {
        let signer = self.private_signer(password)?;
        let identity = Bip47Wallet::for_active_profile(&signer, identity_index)
            .map_err(|_| Error::Mismatch)?;
        Ok(identity.payment_code().to_base58())
    }

    pub fn bip47_notification_hint(
        &self,
        password: &str,
        identity_index: u32,
    ) -> Result<PrivateWatchHint> {
        let signer = self.private_signer(password)?;
        let identity = Bip47Wallet::for_active_profile(&signer, identity_index)
            .map_err(|_| Error::Mismatch)?;
        self.private_book()
            .notification_script_hint(&identity, Bip47Network::active())
    }

    /// Derives the full public-only worker watch set: the wallet notification address followed by
    /// contact receive scripts. No scan secret or spend key is included in these hints.
    pub fn bip47_worker_hints(
        &self,
        password: &str,
        identity_index: u32,
        gap_limit: u32,
    ) -> Result<Vec<PrivateWatchHint>> {
        let signer = self.private_signer(password)?;
        let identity = Bip47Wallet::for_active_profile(&signer, identity_index)
            .map_err(|_| Error::Mismatch)?;
        let mut hints = Vec::with_capacity(self.private_book().bip47_contacts.len() + 1);
        hints.push(
            self.private_book()
                .notification_script_hint(&identity, Bip47Network::active())?,
        );
        hints.extend(self.private_book().watch_hints(
            &identity,
            gap_limit,
            Bip47Network::active(),
        )?);
        if hints.len() > BIP47_MAX_WATCH_HINTS {
            return Err(Error::Size);
        }
        Ok(hints)
    }

    pub fn bip47_add_contact(
        &mut self,
        password: &str,
        identity_index: u32,
        payment_code: &str,
        label: &str,
        gap_limit: u32,
    ) -> Result<Option<PrivateRescanRequest>> {
        let signer = self.private_signer(password)?;
        let identity = Bip47Wallet::for_active_profile(&signer, identity_index)
            .map_err(|_| Error::Mismatch)?;
        let code = PaymentCode::from_base58(payment_code).map_err(|_| Error::Mismatch)?;
        self.edit(|book| {
            book.private.add_contact(
                book.birthday,
                &identity,
                code,
                label.to_owned(),
                gap_limit,
                Bip47Network::active(),
            )
        })
    }

    pub fn bip47_watch_hints(
        &self,
        password: &str,
        identity_index: u32,
        gap_limit: u32,
    ) -> Result<Vec<PrivateWatchHint>> {
        let signer = self.private_signer(password)?;
        let identity = Bip47Wallet::for_active_profile(&signer, identity_index)
            .map_err(|_| Error::Mismatch)?;
        self.private_book()
            .watch_hints(&identity, gap_limit, Bip47Network::active())
    }

    pub fn bip47_pending_rescan(
        &self,
        password: &str,
        identity_index: u32,
        gap_limit: u32,
    ) -> Result<Option<PrivateRescanRequest>> {
        let signer = self.private_signer(password)?;
        let identity = Bip47Wallet::for_active_profile(&signer, identity_index)
            .map_err(|_| Error::Mismatch)?;
        self.private_book()
            .pending_rescan(&identity, gap_limit, Bip47Network::active())
    }

    /// Reserves a unique BIP47 address index before the app reveals it or builds a payment.
    pub fn bip47_reserve_payment(
        &mut self,
        password: &str,
        identity_index: u32,
        payment_code: &str,
    ) -> Result<ReservedBip47Payment> {
        let signer = self.private_signer(password)?;
        let identity = Bip47Wallet::for_active_profile(&signer, identity_index)
            .map_err(|_| Error::Mismatch)?;
        let code = PaymentCode::from_base58(payment_code).map_err(|_| Error::Mismatch)?;
        self.edit(|book| {
            let index = book.private.reserve_send_index(&code)?;
            let address = identity
                .derive_active_payment_address(&code, index)
                .map_err(|_| Error::Mismatch)?;
            Ok(ReservedBip47Payment {
                payment_code: code.to_base58(),
                payment_index: index,
                address,
            })
        })
    }

    pub fn bip47_record_received_index(&mut self, payment_code: &str, index: u32) -> Result<()> {
        let code = PaymentCode::from_base58(payment_code).map_err(|_| Error::Mismatch)?;
        self.edit(|book| book.private.record_received_index(&code, index))
    }

    /// Imports a BIP47 notification only from evidence produced after full block/header/script
    /// validation. The evidence's notification script must match this wallet identity.
    pub fn bip47_import_notification(
        &mut self,
        password: &str,
        identity_index: u32,
        notification: &crate::private_worker::VerifiedBip47Notification,
        gap_limit: u32,
    ) -> Result<PrivateNotificationImport> {
        let signer = self.private_signer(password)?;
        let identity = Bip47Wallet::for_active_profile(&signer, identity_index)
            .map_err(|_| Error::Mismatch)?;
        if notification.notification_script()
            != identity
                .active_notification_script_pubkey()
                .map_err(|_| Error::Mismatch)?
        {
            return Err(Error::Mismatch);
        }
        let frozen = FrozenNotificationUtxo::new(
            notification.txid(),
            notification.vout(),
            notification.value_sats(),
        )
        .map_err(|_| Error::Mismatch)?;
        self.edit(|book| {
            book.private.import_notification(
                book.birthday,
                &identity,
                notification.blinded_payload(),
                notification.designated_input_outpoint(),
                notification.designated_input_public_key(),
                frozen,
                notification.height(),
                gap_limit,
                Bip47Network::active(),
            )
        })
    }

    pub fn private_frozen_notification_utxos(&self) -> Result<Vec<FrozenNotificationUtxo>> {
        self.private_book().frozen_notification_utxos()
    }

    pub fn bip352_address(
        &self,
        password: &str,
        account: u32,
        label: Option<u32>,
    ) -> Result<SilentPaymentAddress> {
        let signer = self.private_signer(password)?;
        SilentPaymentKeys::from_wallet(&signer, account)
            .and_then(|keys| keys.address(label))
            .map_err(|_| Error::Mismatch)
    }

    /// Reserves a unique, labeled BIP352 receive address inside the encrypted book.
    /// The label counter is bounded and persists before the address is returned.
    pub fn bip352_reserve_receive_address(
        &mut self,
        password: &str,
        account: u32,
    ) -> Result<ReservedBip352Receive> {
        let signer = self.private_signer(password)?;
        let keys = SilentPaymentKeys::from_wallet(&signer, account).map_err(|_| Error::Mismatch)?;
        let (reserved, historical_restarted) = self.edit(|book| {
            let status = book.private.bip352_scan_status();
            let restart_historical = status.as_ref().is_some_and(|status| status.historical)
                && book.private.bip352_scan_account() == Some(account);
            if restart_historical {
                let from_height = status.as_ref().ok_or(Error::Mismatch)?.from_height;
                if let Some(checkpoint_height) = book
                    .trust
                    .as_ref()
                    .map(|trust| trust.base.height)
                    .filter(|height| *height >= from_height)
                {
                    return Err(Error::HistoricalScanBeforeCheckpoint {
                        from_height,
                        checkpoint_height,
                    });
                }
            }
            let label = book.private.reserve_bip352_receive_label()?;
            let address = keys
                .address(Some(label))
                .map_err(|_| Error::Mismatch)?
                .to_string();
            let historical_restarted = if restart_historical {
                book.private
                    .restart_historical_bip352_scan(account, &book.at)?
            } else {
                false
            };
            Ok((
                ReservedBip352Receive { label, address },
                historical_restarted,
            ))
        })?;
        let plan_active_for_account = self.private_book().bip352_scan_account() == Some(account)
            && self
                .private_book()
                .bip352_scan_status()
                .is_some_and(|status| status.historical || !status.complete);
        if historical_restarted || plan_active_for_account {
            self.bip352_scanner = None;
            let scanner = self.bip352_receive_scanner(password, account)?;
            self.bip352_scanner = Some((account, scanner));
        }
        Ok(reserved)
    }

    /// Builds a BIP352 send PSBT using only mature, current wallet-ledger inputs.
    #[allow(clippy::too_many_arguments)]
    pub fn bip352_prepare_send(
        &self,
        password: &str,
        utxos: &[Utxo],
        normal_payments: &[Payment],
        silent_requests: &[PaymentRequest],
        fee_rate_sat_vbyte: u64,
        change_index: u32,
        now: u64,
    ) -> Result<payment_engine::PreparedPsbt> {
        if !self.book().current(now) {
            return Err(Error::Stale);
        }
        let signer = self.private_signer(password)?;
        let frozen = self.private_frozen_notification_utxos()?;
        let prepared = payment_engine::prepare_silent_payment_send(
            &signer,
            utxos,
            normal_payments,
            silent_requests,
            fee_rate_sat_vbyte,
            change_index,
            &frozen,
        )
        .map_err(map_payment_engine_error)?;
        self.validate_spend(&prepared.psbt, now)?;
        Ok(prepared)
    }

    /// Revalidates a reviewed PSBT against the current ledger before signing.
    pub fn bip352_sign_send(
        &mut self,
        psbt: &Psbt,
        reviewed: [u8; 32],
        password: &str,
        now: u64,
    ) -> Result<Psbt> {
        self.sign(psbt, reviewed, password, now)
    }

    /// The returned scanner owns only the BIP352 scan scalar and public spend key.
    /// Keep it local to the app process; do not serialize it into a network job.
    pub fn bip352_watch_only_scanner(
        &self,
        password: &str,
        account: u32,
        labels: Vec<u32>,
    ) -> Result<SilentPaymentWatchOnlyScanner> {
        let signer = self.private_signer(password)?;
        SilentPaymentKeys::from_wallet(&signer, account)
            .and_then(|keys| keys.into_watch_only_scanner(labels))
            .map_err(|_| Error::Mismatch)
    }

    /// Builds the local scanner with labels for every BIP352 receive address already issued.
    /// The scanner contains no spend scalar and must stay in the phone process.
    pub fn bip352_receive_scanner(
        &self,
        password: &str,
        account: u32,
    ) -> Result<SilentPaymentWatchOnlyScanner> {
        let labels = self.private_book().bip352_receive_labels()?;
        self.bip352_watch_only_scanner(password, account, labels)
    }

    /// Starts or resumes a bounded local BIP352 receive scan at the wallet's
    /// current validated anchor. The scanner itself remains transient and is
    /// rebuilt after process restart from the encrypted wallet seed and labels.
    pub fn bip352_start_receive_scan(
        &mut self,
        password: &str,
        account: u32,
        from_height: u32,
        through_height: u32,
    ) -> Result<Bip352ScanStatus> {
        if !matches!(
            self.book().source,
            crate::Source::Blocks | crate::Source::BlockApi
        ) {
            return Err(Error::Unsupported);
        }
        if from_height < self.book().at.height.checked_add(1).ok_or(Error::Size)? {
            return Err(Error::Unsupported);
        }
        let scanner = self.bip352_receive_scanner(password, account)?;
        let chain_anchor = self.book().at.clone();
        let status = self.edit(|book| {
            book.private.start_bip352_scan(
                account,
                from_height,
                through_height,
                chain_anchor,
                false,
            )
        })?;
        self.bip352_scanner = Some((account, scanner));
        Ok(status)
    }

    /// Starts an explicitly authorized historical BIP352 receive scan at or
    /// below the current wallet tip. An authorization can cover up to two
    /// million blocks; workers publish contiguous chunks of at most 100,000.
    /// A stable scan ID binds worker reports to this full range and wallet state.
    pub fn bip352_start_historical_receive_scan(
        &mut self,
        password: &str,
        account: u32,
        from_height: u32,
        through_height: u32,
    ) -> Result<Bip352ScanStatus> {
        if let Some(checkpoint_height) = self
            .book()
            .trust
            .as_ref()
            .map(|trust| trust.base.height)
            .filter(|height| *height >= from_height)
        {
            return Err(Error::HistoricalScanBeforeCheckpoint {
                from_height,
                checkpoint_height,
            });
        }
        if !matches!(
            self.book().source,
            crate::Source::Blocks | crate::Source::BlockApi
        ) {
            return Err(Error::Unsupported);
        }
        if through_height > self.book().at.height {
            return Err(Error::Unsupported);
        }
        let scanner = self.bip352_receive_scanner(password, account)?;
        let chain_anchor = self.book().at.clone();
        let status = self.edit(|book| {
            book.private
                .start_bip352_scan(account, from_height, through_height, chain_anchor, true)
        })?;
        self.bip352_scanner = Some((account, scanner));
        Ok(status)
    }

    /// Reauthorizes an unfinished local scan after the wallet process has
    /// restarted. The persisted plan contains only heights and the chain
    /// anchor; the scan key is re-derived from the password for this session.
    pub fn bip352_resume_receive_scan(
        &mut self,
        password: &str,
        account: u32,
    ) -> Result<Bip352ScanStatus> {
        if !matches!(
            self.book().source,
            crate::Source::Blocks | crate::Source::BlockApi
        ) {
            return Err(Error::Unsupported);
        }
        let status = self.bip352_receive_scan_status().ok_or(Error::Mismatch)?;
        // Forward scans begin after the current wallet tip. Historical scans
        // intentionally begin at or below it and are accepted only through a
        // separately bound no-op envelope. Completed scans can be reauthorized
        // so a reorg can replay their original range on the replacement branch.
        if !status.complete && !status.historical {
            let first_unaccepted = self.book().at.height.checked_add(1).ok_or(Error::Size)?;
            if status.next_height < first_unaccepted {
                return Err(Error::Unsupported);
            }
        }
        if self.private_book().bip352_scan_account() != Some(account) {
            return Err(Error::Mismatch);
        }
        let scanner = self.bip352_receive_scanner(password, account)?;
        self.bip352_scanner = Some((account, scanner));
        Ok(status)
    }

    pub fn bip352_receive_scan_status(&self) -> Option<Bip352ScanStatus> {
        self.private_book().bip352_scan_status()
    }

    pub fn bip352_receive_receipts(&self) -> &[Bip352Receipt] {
        self.private_book().bip352_receipts()
    }

    /// Locally scans one complete consensus-validated block and persists its
    /// matches before advancing the resumable height cursor.
    pub fn bip352_scan_validated_block(
        &mut self,
        password: &str,
        account: u32,
        block: &crate::private_worker::VerifiedSilentPaymentBlock,
    ) -> Result<Bip352ScanStatus> {
        let plan = self
            .private_book()
            .bip352_scan
            .as_ref()
            .ok_or(Error::Mismatch)?;
        if block.wallet_anchor() != &self.book().at
            || block.wallet_anchor() != &plan.chain_anchor
            || self.private_book().bip352_scan_account() != Some(account)
            || block.height() != plan.next_height
            || block.height() > plan.through_height
        {
            return Err(Error::Mismatch);
        }

        let scanner = self.bip352_receive_scanner(password, account)?;
        let mut receipts = Vec::new();
        for tweak in block.tweaks() {
            if tweak.height() != block.height() || tweak.block_hash() != block.block_hash() {
                return Err(Error::Mismatch);
            }
            let output_keys: Vec<_> = tweak
                .taproot_outputs()
                .iter()
                .map(|output| *output.xonly_pubkey())
                .collect();
            for matched in scanner
                .scan_tweak_data(tweak.tweak_data(), &output_keys)
                .map_err(|_| Error::Mismatch)?
            {
                let output = tweak
                    .taproot_outputs()
                    .get(matched.output_index)
                    .ok_or(Error::Mismatch)?;
                if output.xonly_pubkey() != &matched.output_xonly_pubkey {
                    return Err(Error::Mismatch);
                }
                receipts.push(Bip352Receipt {
                    account,
                    // This legacy direct-block entry point has no same-block
                    // spend evidence. Keep its matches pending until a
                    // complete authenticated scan envelope can revalidate it.
                    state: Bip352ReceiptState::NeedsRevalidation,
                    txid: tweak.txid().to_owned(),
                    vout: output.vout(),
                    value_sats: output.value_sats(),
                    height: block.height(),
                    block_hash: block.block_hash().to_owned(),
                    label: matched.label,
                    k: matched.k,
                    output_xonly_pubkey: matched.output_xonly_pubkey,
                    shared_secret_tweak: SecretTweak::new(*matched.shared_secret_tweak()),
                });
            }
        }

        self.edit(|book| {
            book.private.record_bip352_block(block, receipts)?;
            book.private.bip352_scan_status().ok_or(Error::Mismatch)
        })
    }

    /// Re-derives and verifies the Taproot signing key for a persisted local
    /// receipt. The caller still has to pass the normal reviewed-PSBT flow.
    pub fn bip352_receipt_signing_key(
        &self,
        password: &str,
        account: u32,
        txid: &str,
        vout: u32,
    ) -> Result<DerivedSecretKey> {
        let receipt = self
            .private_book()
            .bip352_receipts
            .iter()
            .find(|receipt| receipt.txid.eq_ignore_ascii_case(txid) && receipt.vout == vout)
            .ok_or(Error::Mismatch)?;
        if receipt.height > self.book().at.height {
            return Err(Error::Mismatch);
        }
        let signer = self.private_signer(password)?;
        self.private_book()
            .derive_bip352_receipt_signing_key(&signer, account, txid, vout)
    }
}

impl PrivateBook {
    pub(crate) fn derive_bip352_receipt_signing_key(
        &self,
        signer: &SigningWallet,
        account: u32,
        txid: &str,
        vout: u32,
    ) -> Result<DerivedSecretKey> {
        let receipt = self
            .bip352_receipts
            .iter()
            .find(|receipt| receipt.txid.eq_ignore_ascii_case(txid) && receipt.vout == vout)
            .ok_or(Error::Mismatch)?;
        if receipt.state != Bip352ReceiptState::Verified
            || receipt.height == 0
            || receipt.account != account
            || account >= MAX_HARDENED
        {
            return Err(Error::Mismatch);
        }
        let keys =
            SilentPaymentKeys::from_wallet(signer, receipt.account).map_err(|_| Error::Mismatch)?;
        let key = if let Some(label) = receipt.label {
            keys.scan_key()
                .silent_payment_label_key(keys.spend_key(), label)
                .and_then(|base| base.add_scalar(receipt.shared_secret_tweak.expose()))
        } else {
            keys.spend_key()
                .add_scalar(receipt.shared_secret_tweak.expose())
        }
        .map_err(|_| Error::Mismatch)?;
        if key.xonly_public_key().map_err(|_| Error::Mismatch)?.0 != receipt.output_xonly_pubkey {
            return Err(Error::Mismatch);
        }
        key.normalize_even_y().map_err(|_| Error::Mismatch)
    }
}

impl Session {
    /// Re-derives a private BIP352 Taproot key only after a local scan match.
    pub fn bip352_match_signing_key(
        &self,
        password: &str,
        account: u32,
        matched: &WatchOnlyFoundSilentPayment,
    ) -> Result<DerivedSecretKey> {
        let signer = self.private_signer(password)?;
        let keys = SilentPaymentKeys::from_wallet(&signer, account).map_err(|_| Error::Mismatch)?;
        derive_watch_only_match_signing_key(keys.scan_key(), keys.spend_key(), matched)
            .map_err(|_| Error::Mismatch)
    }

    /// Exposes private signing only through a local user action after a review.
    /// The app must first obtain chain-authenticated UTXOs from its verified worker.
    pub fn bip352_signing_inputs(
        &self,
        password: &str,
        account: u32,
        matches: &[(usize, WatchOnlyFoundSilentPayment)],
    ) -> Result<Vec<wallet_keys::TaprootSigningInput>> {
        let signer = self.private_signer(password)?;
        let keys = SilentPaymentKeys::from_wallet(&signer, account).map_err(|_| Error::Mismatch)?;
        matches
            .iter()
            .map(|(input_index, matched)| {
                let secret =
                    derive_watch_only_match_signing_key(keys.scan_key(), keys.spend_key(), matched)
                        .map_err(|_| Error::Mismatch)?;
                Ok(wallet_keys::TaprootSigningInput {
                    input_index: *input_index,
                    secret_key: secret,
                })
            })
            .collect()
    }
}

fn map_payment_engine_error(error: payment_engine::PaymentEngineError) -> Error {
    match error {
        payment_engine::PaymentEngineError::Wallet(error) => Error::Wallet(error),
        _ => Error::Mismatch,
    }
}

fn worker_hint(hint: Bip47WatchHint) -> PrivateWatchHint {
    PrivateWatchHint {
        profile: harbor_net::NAME.to_owned(),
        identity_index: hint.identity_index,
        payment_code: hint.payment_code,
        payment_index: hint.payment_index,
        address: hint.address,
        script_pubkey_hex: hex::encode(hint.script_pubkey),
    }
}

fn frozen_output(frozen: &FrozenNotificationUtxo) -> Result<FrozenNotificationOutput> {
    let txid = hex::encode(
        frozen.outpoint_wire[..32]
            .iter()
            .rev()
            .copied()
            .collect::<Vec<_>>(),
    );
    let vout = u32::from_le_bytes(
        frozen.outpoint_wire[32..]
            .try_into()
            .map_err(|_| Error::Mismatch)?,
    );
    Ok(FrozenNotificationOutput {
        txid,
        vout,
        value_sats: frozen.value_sats,
    })
}

// Keep this symbol in the module so app code can import a notification payload
// after the worker has validated its containing transaction output.
pub fn parse_bip47_notification(script_pubkey: &[u8]) -> Result<[u8; 80]> {
    private_payments::parse_notification_op_return_script(script_pubkey)
        .map_err(|_| Error::Mismatch)
}

pub fn bip47_notification_script(payload: &[u8; 80]) -> Vec<u8> {
    notification_op_return_script(payload)
}

pub const fn default_bip47_gap_limit() -> u32 {
    BIP47_DEFAULT_GAP_LIMIT
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ledger::Book;
    use wallet_keys::restore_mnemonic;

    const WORDS: &str = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";

    #[test]
    fn older_encrypted_book_json_defaults_private_payment_state() {
        let signer = restore_mnemonic(WORDS, "").unwrap();
        let book = Book::new(signer.account(), true).unwrap();
        let mut value = serde_json::to_value(book).unwrap();
        value.as_object_mut().unwrap().remove("private");
        let restored: Book = serde_json::from_value(value).unwrap();
        assert_eq!(restored.private, PrivateBook::default());
    }

    #[test]
    fn bip47_contacts_persist_and_request_birthday_rescans_with_public_hints() {
        let signer = restore_mnemonic(WORDS, "").unwrap();
        let identity = Bip47Wallet::for_active_profile(&signer, 0).unwrap();
        let code = identity.payment_code().clone();
        let mut stored = PrivateBook::default();
        let rescan = stored
            .add_contact(
                321,
                &identity,
                code.clone(),
                "Alice".to_owned(),
                BIP47_DEFAULT_GAP_LIMIT,
                Bip47Network::active(),
            )
            .unwrap()
            .unwrap();
        assert_eq!(rescan.from_height, 321);
        assert_eq!(rescan.hints.len(), BIP47_DEFAULT_GAP_LIMIT as usize);
        assert_eq!(rescan.hints[0].profile, harbor_net::NAME);
        assert_eq!(rescan.hints[0].payment_index, Some(0));
        assert_eq!(rescan.hints[0].script_pubkey_hex.len(), 50);

        let bytes = serde_json::to_vec(&stored).unwrap();
        let restored: PrivateBook = serde_json::from_slice(&bytes).unwrap();
        restored.validate().unwrap();
        assert_eq!(restored.contacts()[0].label, "Alice");
        assert_eq!(
            restored
                .pending_rescan(&identity, BIP47_DEFAULT_GAP_LIMIT, Bip47Network::active())
                .unwrap()
                .unwrap()
                .from_height,
            321
        );

        let mut restored = restored;
        restored.record_received_index(&code, 0).unwrap();
        assert_eq!(
            restored
                .watch_hints(&identity, BIP47_DEFAULT_GAP_LIMIT, Bip47Network::active())
                .unwrap()
                .len(),
            BIP47_DEFAULT_GAP_LIMIT as usize + 1
        );
        assert_eq!(restored.reserve_send_index(&code).unwrap(), 0);
        assert_eq!(restored.reserve_send_index(&code).unwrap(), 1);
    }

    #[test]
    fn bip352_receive_labels_are_unique_bounded_and_backward_compatible() {
        let mut book = PrivateBook::default();
        assert_eq!(book.reserve_bip352_receive_label().unwrap(), 1);
        assert_eq!(book.reserve_bip352_receive_label().unwrap(), 2);
        assert_eq!(book.bip352_receive_labels().unwrap(), vec![1, 2]);

        let mut encoded = serde_json::to_value(&book).unwrap();
        encoded
            .as_object_mut()
            .unwrap()
            .remove("bip352_next_receive_label");
        let old_state: PrivateBook = serde_json::from_value(encoded).unwrap();
        assert_eq!(old_state.bip352_next_receive_label, 1);

        book.bip352_next_receive_label = MAX_BIP352_LABELS + 2;
        assert!(book.validate().is_err());
    }

    #[test]
    fn bip352_spend_accepts_prior_receipt_and_rejects_future_receipt() {
        let txid = "11".repeat(32);
        let spending_txid = "22".repeat(32);
        let block = crate::ledger::Bip352ScanBlock {
            height: 12,
            block_hash: "33".repeat(32),
            tweaks: Vec::new(),
            spent: vec![crate::ledger::Bip352SpentOutpoint {
                txid: txid.clone(),
                vout: 0,
                spending_txid,
                spending_height: 12,
            }],
        };
        let receipt = |height| Bip352Receipt {
            account: 0,
            state: Bip352ReceiptState::Verified,
            txid: txid.clone(),
            vout: 0,
            value_sats: 10_000,
            height,
            block_hash: "44".repeat(32),
            label: None,
            k: 0,
            output_xonly_pubkey: [0x55; 32],
            shared_secret_tweak: SecretTweak::new([0x66; 32]),
        };

        assert!(PrivateBook::validate_bip352_spends(&block, false, &[receipt(10)]).is_ok());
        assert!(PrivateBook::validate_bip352_spends(&block, false, &[receipt(13)]).is_err());
    }
}
