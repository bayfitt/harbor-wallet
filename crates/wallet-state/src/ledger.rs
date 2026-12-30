//! A watch plan contains only a bounded set of wallet scripts, outpoint
//! commitments, and an inbox public key. A scan never receives an xpub,
//! mnemonic, file password, authorization token or signing object.
use crate::{Error, Result};
use chain::{Hash256, Txid};
use serde::{Deserialize, Deserializer, Serialize, de::Error as _};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use wallet_keys::{Account, TaprootUtxo, Utxo};
use wallet_policy::{Assurance, Candidate, MAX_MONEY, Progress};

#[path = "private.rs"]
pub mod private;

pub const GAP: u32 = 20;
pub const MAX_INDEX: u32 = 10_000;
pub const MAX_EVENTS: usize = 50_000;

#[derive(Serialize, Deserialize, Clone, Copy, Debug, PartialEq, Eq, Default)]
#[serde(rename_all = "snake_case")]
pub enum Source {
    Blocks,
    /// Neutrino-style BIP157/158. Preserve the serialized "filters" choice.
    #[default]
    Filters,
    Electrum,
    Accumulator,
    BlockApi,
}
impl Source {
    pub fn name(self) -> &'static str {
        match self {
            Self::Blocks => "Internal node",
            Self::Filters => "Neutrino",
            Self::Electrum => "Electrum server",
            Self::Accumulator => "Utreexo",
            Self::BlockApi => "Block download API",
        }
    }
}
#[derive(Serialize, Deserialize, Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct Path {
    pub branch: u32,
    pub index: u32,
}
impl Path {
    pub fn script(self, account: &Account) -> Result<Vec<u8>> {
        if self.branch > 1 || self.index >= MAX_INDEX + GAP {
            return Err(Error::AddressLimit);
        }
        Ok(account.script_pubkey(self.branch, self.index)?)
    }
}
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct Anchor {
    pub height: u32,
    pub hash: String,
}
impl Anchor {
    pub fn genesis() -> Self {
        Self {
            height: 0,
            hash: chain::Network::active().params().genesis_hash.to_string(),
        }
    }
    pub fn digest(&self) -> Result<Hash256> {
        let hash = Hash256::from_display_hex(&self.hash).map_err(|_| Error::Mismatch)?;
        if self.height == 0 && hash != chain::Network::active().params().genesis_hash {
            return Err(Error::Mismatch);
        }
        Ok(hash)
    }
}
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct Track {
    pub key: String,
    pub base: Anchor,
    pub accepted_id: [u8; 32],
    pub includes_coins: bool,
}
/// Public signing origin for a wallet output. Account paths cover both the
/// ordinary account branches and the wallet's shared multisig branches;
/// Silent Payment outputs are Taproot keys and have no derivation path.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum CoinSource {
    AccountPath {
        path: Path,
    },
    Bip352Taproot {
        account: u32,
        output_xonly_pubkey: [u8; 32],
    },
}

#[derive(Serialize, Clone, Debug, PartialEq, Eq)]
pub struct Coin {
    pub txid: String,
    pub vout: u32,
    pub value: u64,
    pub source: CoinSource,
    pub height: u32,
    pub coinbase: bool,
    pub notification: bool,
    pub spent_by: Option<String>,
}

// Wallet files written before `source` was introduced serialized `path` as a
// required field. Accept those rows as account-path coins while writing only
// the new tagged representation from now on.
impl<'de> Deserialize<'de> for Coin {
    fn deserialize<D>(deserializer: D) -> std::result::Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        #[derive(Deserialize)]
        struct CoinWire {
            txid: String,
            vout: u32,
            value: u64,
            #[serde(default)]
            source: Option<CoinSource>,
            #[serde(default)]
            path: Option<Path>,
            height: u32,
            coinbase: bool,
            notification: bool,
            spent_by: Option<String>,
        }

        let wire = CoinWire::deserialize(deserializer)?;
        let source = match (wire.source, wire.path) {
            (Some(source), None) => source,
            (None, Some(path)) => CoinSource::AccountPath { path },
            (Some(CoinSource::AccountPath { path }), Some(legacy_path)) if path == legacy_path => {
                CoinSource::AccountPath { path }
            }
            _ => return Err(D::Error::custom("invalid wallet coin source")),
        };
        Ok(Self {
            txid: wire.txid,
            vout: wire.vout,
            value: wire.value,
            source,
            height: wire.height,
            coinbase: wire.coinbase,
            notification: wire.notification,
            spent_by: wire.spent_by,
        })
    }
}

impl Coin {
    pub fn key(&self) -> String {
        format!("{}:{}", self.txid, self.vout)
    }
    pub fn account_path(&self) -> Option<Path> {
        match &self.source {
            CoinSource::AccountPath { path } => Some(*path),
            CoinSource::Bip352Taproot { .. } => None,
        }
    }
    /// Native account-path input, or `None` for a Taproot receipt.
    pub fn as_account_input(&self) -> Option<Utxo> {
        let CoinSource::AccountPath { path } = &self.source else {
            return None;
        };
        Some(Utxo::new(
            &self.txid,
            self.vout,
            self.value,
            path.branch,
            path.index,
        ))
    }
    /// Compatibility alias for code that builds ordinary account-path PSBTs.
    /// It is fallible because a BIP352 output has no account derivation path.
    pub fn as_input(&self) -> Option<Utxo> {
        self.as_account_input()
    }
    /// Taproot key-path input, or `None` for an account-path output.
    pub fn as_taproot_input(&self) -> Option<TaprootUtxo> {
        let CoinSource::Bip352Taproot {
            output_xonly_pubkey,
            ..
        } = &self.source
        else {
            return None;
        };
        Some(TaprootUtxo::new(
            &self.txid,
            self.vout,
            self.value,
            *output_xonly_pubkey,
        ))
    }
    pub fn mature(&self, tip: u32) -> bool {
        self.height > 0 && self.height <= tip && (!self.coinbase || tip - self.height >= 99)
    }
}
pub fn outpoint_id(txid: &str, vout: u32) -> String {
    hex::encode(Sha256::digest(format!("{txid}:{vout}").as_bytes()))
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct Watch {
    /// Exclusive derivation bounds actually scanned in each account branch.
    pub window: [u32; 4],
    pub recipient: [u8; 32],
    /// Missing in pre-hybrid watch files. Version 1 remains readable for old in-flight results,
    /// but workers must refuse to create new version-1 ciphertexts.
    #[serde(default = "legacy_inbox_version")]
    pub recipient_version: u8,
    /// X-Wing encapsulation key; public and safe in the unencrypted worker plan.
    #[serde(default)]
    pub recipient_xwing: Option<Vec<u8>>,
    pub generation: [u8; 16],
    pub scripts: BTreeMap<String, Path>,
    pub existing: BTreeSet<String>,
    /// All retained BIP352 receipt outpoints and their receipt heights. This
    /// includes outputs spent on the current branch so a worker can reconstruct
    /// which ones were live at a reorg fork.
    #[serde(default)]
    pub bip352_known: BTreeMap<String, u32>,
    pub after: Anchor,
    pub source: Source,
    pub trust: Option<Track>,
    pub birthday: u32,
    pub sequence: u64,
    /// A bounded, wallet-authorized Silent Payments scan interval. The scan
    /// key is never included in this public worker plan.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bip352_scan: Option<Bip352ScanRange>,
}

#[derive(Serialize, Deserialize, Clone, Copy, Debug, PartialEq, Eq)]
pub struct Bip352ScanRange {
    /// First height the user authorized for this scan. Retaining it after the
    /// cursor completes lets a reorg replay the authorized replacement range.
    #[serde(default)]
    pub from_height: u32,
    /// First height the wallet has not yet accepted from the full-block scan.
    pub next_height: u32,
    /// Inclusive last height requested by the wallet.
    pub through_height: u32,
    /// Last block in the currently publishable chunk. Historical scans may
    /// have a larger overall target and advance through bounded chunks.
    #[serde(default)]
    pub chunk_through_height: u32,
    /// Historical scans are explicitly authorized to replay blocks below the
    /// wallet's current tip and use a separate no-op batch envelope.
    #[serde(default)]
    pub historical: bool,
    /// Stable identity of one historical authorization. Forward scans use the
    /// zero value for compatibility with older watch files.
    #[serde(default)]
    pub scan_id: [u8; 16],
}

/// Public, receiver-independent data carried from the locally validating
/// block worker to the wallet process. This contains no scan or spend key.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct Bip352ScanBlock {
    pub height: u32,
    pub block_hash: String,
    pub tweaks: Vec<Bip352Tweak>,
    /// Evidence for candidate P2TR outputs spent in this block, including
    /// outputs created in the same block and earlier scan blocks. The wallet
    /// applies an entry only when its local matcher confirms a matching
    /// receipt; other public candidates are ignored.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub spent: Vec<Bip352SpentOutpoint>,
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct Bip352SpentOutpoint {
    pub txid: String,
    pub vout: u32,
    pub spending_txid: String,
    /// Height of the block containing `spending_txid`. Zero is accepted only
    /// for legacy same-block evidence, where the enclosing scan block supplies
    /// the height.
    #[serde(default)]
    pub spending_height: u32,
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct Bip352Tweak {
    pub txid: String,
    /// Compressed BIP352 input aggregate, validated by the wallet process
    /// before matching.
    pub aggregate_input: Vec<u8>,
    /// Every P2TR output in this transaction, with its actual vout index.
    pub outputs: Vec<Bip352TaprootOutput>,
}

#[derive(Serialize, Deserialize, Clone, Copy, Debug, PartialEq, Eq)]
pub struct Bip352TaprootOutput {
    pub vout: u32,
    pub value_sats: u64,
    pub xonly_pubkey: [u8; 32],
}

const fn legacy_inbox_version() -> u8 {
    1
}
impl Watch {
    pub fn heights_match(&self, source: Source, after: &Anchor) -> bool {
        self.source == source && self.after == *after
    }
}
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct Observation {
    pub vout: u32,
    pub value: u64,
    pub path: Path,
    pub script_hex: String,
    pub notification: bool,
}
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct Delta {
    pub txid: String,
    pub height: u32,
    pub coinbase: bool,
    pub received: Vec<Observation>,
    pub spent: Vec<String>,
}
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct ReorgTransition {
    /// The validated common ancestor from which the replacement branch is replayed.
    pub fork: Anchor,
    /// The previously accepted tip. This binds the replacement to one exact
    /// wallet state and rejects a stale reorg result after another update.
    pub old_tip: Anchor,
    /// Hashed outpoints still active at the common ancestor. The sync worker
    /// uses this to rebuild its public watch cursor before applying the new
    /// branch suffix, including outputs spent only on the old branch.
    pub existing_at_fork: BTreeSet<String>,
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct Batch {
    /// Exclusive derivation bounds actually scanned in each account branch.
    pub window: [u32; 4],
    pub generation: [u8; 16],
    pub sequence: u64,
    pub after: Anchor,
    pub end: Anchor,
    pub reported_tip: u32,
    pub time: u64,
    pub source: Source,
    /// True only once an endpoint has supplied its latest tip and the wallet
    /// scan has actually reached that tip. Header-only work is insufficient.
    pub caught_up: bool,
    pub events: Vec<Delta>,
    /// A complete Electrum scan or a deliberate full rescan replaces history.
    pub replace: bool,
    /// Present only after the sync engine has validated and selected a
    /// strictly higher-work branch. `fork` is the common ancestor and
    /// `old_tip` is the wallet anchor against which this result was prepared.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reorg: Option<ReorgTransition>,
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct Activity {
    pub txid: String,
    pub height: u32,
    pub credit: u64,
    pub debit: u64,
}
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct SharedAccount {
    pub descriptor: String,
    pub receive: u32,
    pub change: u32,
}
impl SharedAccount {
    pub fn policy(&self) -> Result<multisig::Policy> {
        Ok(multisig::Policy::from_descriptor(&self.descriptor)?)
    }
    pub fn address(&self) -> Result<String> {
        if self.receive >= MAX_INDEX {
            return Err(Error::AddressLimit);
        }
        Ok(self.policy()?.address(0, self.receive)?)
    }
    pub fn advance(&mut self, change: bool) -> Result<()> {
        let index = if change {
            &mut self.change
        } else {
            &mut self.receive
        };
        *index = index
            .checked_add(1)
            .filter(|v| *v < MAX_INDEX)
            .ok_or(Error::AddressLimit)?;
        Ok(())
    }
}
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct Book {
    /// Private payment contacts and notification outputs use the same encrypted
    /// wallet envelope as the ledger. Absent in older wallet backups.
    #[serde(default)]
    pub private: private::PrivateBook,
    /// One optional, manually authorized Bitcoin connection profile. Secrets
    /// are separately sealed under the password-protected tower key.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub personal: Option<crate::personal::SealedProfile>,
    #[serde(default)]
    pub towers: Vec<tower_link::Link>,
    #[serde(default)]
    pub covered_window: [u32; 4],
    #[serde(default)]
    pub shared: Option<SharedAccount>,
    pub descriptor: String,
    pub local: bool,
    pub receive: u32,
    pub change: u32,
    pub birthday: u32,
    pub dust_limit: u64,
    pub generation: [u8; 16],
    pub sequence: u64,
    pub source: Source,
    pub trust: Option<Track>,
    pub at: Anchor,
    pub reported_tip: u32,
    pub last_sync: u64,
    pub caught_up: bool,
    pub coins: BTreeMap<String, Coin>,
    pub activity: Vec<Activity>,
    pub frozen: BTreeSet<String>,
    pub reserved: BTreeMap<String, String>,
    pub labels: BTreeMap<String, String>,
}
impl Book {
    pub fn new(account: &Account, local: bool) -> Result<Self> {
        Ok(Self {
            private: private::PrivateBook::default(),
            personal: None,
            towers: Vec::new(),
            covered_window: [0; 4],
            shared: None,
            descriptor: account.descriptor(0)?,
            local,
            receive: 0,
            change: 0,
            birthday: 0,
            dust_limit: 0,
            generation: crate::vault::random()?,
            sequence: 0,
            source: Source::default(),
            trust: None,
            at: Anchor::genesis(),
            reported_tip: 0,
            last_sync: 0,
            caught_up: false,
            coins: BTreeMap::new(),
            activity: Vec::new(),
            frozen: BTreeSet::new(),
            reserved: BTreeMap::new(),
            labels: BTreeMap::new(),
        })
    }
    pub fn reset(&mut self, source: Source, base: Option<Track>) -> Result<()> {
        self.generation = crate::vault::random()?;
        self.sequence = 0;
        self.source = source;
        self.covered_window = [0; 4];
        self.trust = base;
        self.at = self
            .trust
            .as_ref()
            .map(|b| b.base.clone())
            .unwrap_or_else(Anchor::genesis);
        self.reported_tip = 0;
        self.last_sync = 0;
        self.caught_up = false;
        self.coins.clear();
        self.activity.clear();
        self.private.clear_bip352_chain_state();
        Ok(())
    }
    pub fn address(&self, account: &Account) -> Result<String> {
        if self.receive >= MAX_INDEX {
            return Err(Error::AddressLimit);
        }
        Ok(account.address(0, self.receive)?)
    }
    pub fn next_receive(&mut self) -> Result<()> {
        self.receive = self
            .receive
            .checked_add(1)
            .filter(|v| *v < MAX_INDEX)
            .ok_or(Error::AddressLimit)?;
        Ok(())
    }
    pub fn advance_change(&mut self) -> Result<()> {
        self.change = self
            .change
            .checked_add(1)
            .filter(|v| *v < MAX_INDEX)
            .ok_or(Error::AddressLimit)?;
        Ok(())
    }
    pub fn current(&self, now: u64) -> bool {
        self.progress(now).may_spend()
    }
    pub fn progress(&self, now: u64) -> Progress {
        // Only completed, contiguous scans set caught_up. All scan engines
        // anchor at genesis or a signed, network-specific checkpoint.
        let assurance = match self.source {
            Source::Electrum => Assurance::Electrum,
            Source::Filters => Assurance::Filters,
            Source::Accumulator
                if self
                    .trust
                    .as_ref()
                    .is_some_and(|t| self.at.height <= t.base.height) =>
            {
                Assurance::AccumulatorOnly
            }
            _ if self.trust.is_some() => Assurance::TrustedReplay,
            Source::Accumulator => Assurance::ProofReplay,
            Source::Blocks | Source::BlockApi => Assurance::FullReplay,
        };
        Progress {
            assurance,
            genesis_matches: self.at.digest().is_ok() && self.at.height > 0,
            header_height: self.at.height,
            verified_height: self.at.height,
            wallet_height: self.at.height,
            reported_tip: self.reported_tip,
            gap: !self.caught_up
                || (self.source == Source::Accumulator && self.covered_window != self.window()),
            stale: self.last_sync > now.saturating_add(300)
                || now.saturating_sub(self.last_sync) >= 24 * 3600,
        }
    }
    pub fn eligible(&self, coin: &Coin) -> bool {
        matches!(&coin.source, CoinSource::AccountPath { path } if path.branch <= 1)
            && self.selectable(coin, None)
    }
    /// A fee replacement may reuse coins reserved by its exact predecessor.
    /// Reservations owned by any other transaction remain unavailable.
    pub fn eligible_for_replacement(&self, coin: &Coin, original_txid: &str) -> bool {
        matches!(&coin.source, CoinSource::AccountPath { path } if path.branch <= 1)
            && self.selectable(coin, Some(original_txid))
    }
    pub fn eligible_shared(&self, coin: &Coin, txid: Option<&str>) -> bool {
        self.shared.is_some()
            && matches!(&coin.source, CoinSource::AccountPath { path } if matches!(path.branch, 2 | 3))
            && self.selectable(coin, txid)
    }
    pub fn eligible_bip352(&self, coin: &Coin) -> bool {
        matches!(&coin.source, CoinSource::Bip352Taproot { .. })
            && !self.private.bip352_scan_status().is_some_and(|status| {
                status.historical && (!status.complete || status.through_height < self.at.height)
            })
            && self.has_verified_bip352_receipt(coin)
            && self.selectable(coin, None)
    }
    fn has_verified_bip352_receipt(&self, coin: &Coin) -> bool {
        let CoinSource::Bip352Taproot {
            account,
            output_xonly_pubkey,
        } = &coin.source
        else {
            return false;
        };
        self.private.bip352_receipts().iter().any(|receipt| {
            receipt.state() == private::Bip352ReceiptState::Verified
                && receipt.txid() == coin.txid
                && receipt.vout() == coin.vout
                && receipt.account() == *account
                && receipt.value_sats() == coin.value
                && receipt.height() == coin.height
                && receipt.output_xonly_pubkey() == output_xonly_pubkey
        })
    }
    pub fn shared_balance(&self) -> Result<u64> {
        self.coins
            .values()
            .filter(|c| self.eligible_shared(c, None))
            .try_fold(0, |sum, c| money(sum, c.value))
    }
    fn selectable(&self, coin: &Coin, txid: Option<&str>) -> bool {
        let key = coin.key();
        Candidate {
            matches_account: self.coins.get(&key) == Some(coin),
            confirmed: coin.mature(self.at.height),
            frozen: self.frozen.contains(&key),
            spent: coin.spent_by.is_some(),
            notification: coin.notification,
            reserved: self
                .reserved
                .get(&key)
                .is_some_and(|r| Some(r.as_str()) != txid),
        }
        .selectable()
    }
    pub fn balance(&self) -> Result<u64> {
        self.coins
            .values()
            .filter(|c| self.eligible(c) || self.eligible_bip352(c))
            .try_fold(0, |sum, c| money(sum, c.value))
    }
    /// Balance of path-derived native SegWit coins only.
    pub fn native_balance(&self) -> Result<u64> {
        self.coins
            .values()
            .filter(|c| self.eligible(c))
            .try_fold(0, |sum, c| money(sum, c.value))
    }
    pub fn window(&self) -> [u32; 4] {
        let mut bounds = [
            self.receive.saturating_add(GAP),
            self.change.saturating_add(GAP),
            0,
            0,
        ];
        if let Some(s) = &self.shared {
            bounds[2] = s.receive.saturating_add(GAP);
            bounds[3] = s.change.saturating_add(GAP);
        }
        // Expanding a fixed-size watch set one address at a time would force
        // a complete replay per payment on a phone with no coin index.
        // Prefetch the next gap as a unit. Electrum has a different privacy
        // cost for every extra disclosed script, so do not prefetch there.
        if matches!(self.source, Source::Accumulator | Source::Filters) {
            for limit in bounds.iter_mut().filter(|n| **n > 0) {
                *limit = (*limit / GAP + 1).saturating_mul(GAP).min(MAX_INDEX + GAP);
            }
        }
        bounds
    }
    fn derive_script(
        account: &Account,
        multi: Option<&multisig::Policy>,
        path: Path,
    ) -> Result<Vec<u8>> {
        match path.branch {
            0 | 1 => path.script(account),
            2 | 3 if path.index < MAX_INDEX + GAP => Ok(multi
                .ok_or(Error::Mismatch)?
                .derive(path.branch - 2, path.index)?
                .script_pubkey),
            _ => Err(Error::Mismatch),
        }
    }
    pub fn watch(&self, account: &Account, recipient: [u8; 32]) -> Result<Watch> {
        if self.receive >= MAX_INDEX
            || self.change >= MAX_INDEX
            || self.descriptor != account.descriptor(0)?
        {
            return Err(Error::AddressLimit);
        }
        let mut scripts = BTreeMap::new();
        let policy = self
            .shared
            .as_ref()
            .map(SharedAccount::policy)
            .transpose()?;
        let window = self.window();
        for (i, through) in window.iter().copied().enumerate() {
            if through > MAX_INDEX + GAP {
                return Err(Error::AddressLimit);
            }
            let branch = i as u32;
            for index in 0..through {
                let path = Path { branch, index };
                if scripts
                    .insert(
                        hex::encode(Self::derive_script(account, policy.as_ref(), path)?),
                        path,
                    )
                    .is_some()
                {
                    return Err(Error::Mismatch);
                }
            }
        }
        let existing = self
            .coins
            .values()
            .filter(|c| c.spent_by.is_none())
            .map(|c| outpoint_id(&c.txid, c.vout))
            .collect();
        let bip352_known = self
            .coins
            .values()
            .filter(|coin| self.has_verified_bip352_receipt(coin))
            .map(|coin| (outpoint_id(&coin.txid, coin.vout), coin.height))
            .collect();
        Ok(Watch {
            window,
            recipient,
            recipient_version: legacy_inbox_version(),
            recipient_xwing: None,
            generation: self.generation,
            scripts,
            existing,
            bip352_known,
            after: self.at.clone(),
            source: self.source,
            trust: self.trust.clone(),
            birthday: self.birthday,
            sequence: self.sequence,
            bip352_scan: self
                .private
                .bip352_scan_status()
                .map(|status| Bip352ScanRange {
                    from_height: status.from_height,
                    next_height: status.next_height,
                    through_height: status.through_height,
                    chunk_through_height: status.chunk_through_height,
                    historical: status.historical,
                    scan_id: status.scan_id,
                }),
        })
    }
    /// Requires a local sync result at the exact last accepted block. The
    /// caller persists a fresh copy only on success, never a partial update.
    pub fn applied(&self, account: &Account, batch: &Batch) -> Result<Self> {
        let reorg = batch.reorg.as_ref();
        let is_reorg = reorg.is_some();
        if let Some(reorg) = reorg {
            // Header ancestry and strictly-greater-work selection are checked
            // by sync-engine before it sets this marker. The wallet checks the
            // transition is tied to its exact old tip and a safe common anchor.
            if !batch.replace
                || reorg.old_tip != self.at
                || batch.after != self.at
                || reorg.fork.height >= self.at.height
                || reorg.fork.height >= batch.end.height
                || batch.end == self.at
                || reorg.existing_at_fork.len() > MAX_EVENTS
            {
                return Err(Error::Mismatch);
            }
            reorg.fork.digest()?;
            if let Some(trust) = &self.trust
                && (reorg.fork.height < trust.base.height
                    || (reorg.fork.height == trust.base.height && reorg.fork != trust.base))
            {
                return Err(Error::Mismatch);
            }
        }
        // Expanding the discovery window on a proof-backed node requires
        // revisiting older blocks. A rewind is permitted only for this exact
        // scope transition and never produces spendable progress.
        let new_scope = self.source == Source::Accumulator
            && batch.replace
            && !batch.caught_up
            && batch.window == self.window()
            && batch.window != self.covered_window
            && batch
                .window
                .iter()
                .zip(self.covered_window)
                .all(|(n, o)| *n >= o)
            && batch.end.height > self.trust.as_ref().map_or(0, |t| t.base.height)
            && batch.reported_tip >= self.at.height;
        if batch.generation != self.generation
            || batch.sequence != self.sequence
            || batch.after != self.at
            || batch.source != self.source
            || batch.reported_tip < batch.end.height
            || (batch.caught_up && batch.end.height != batch.reported_tip)
            || (batch.end.height < self.at.height && !new_scope && !is_reorg)
            || (batch.end.height == self.at.height && batch.end != self.at && !is_reorg)
        {
            return Err(Error::Stale);
        }
        batch.end.digest()?;
        if batch.events.len() > MAX_EVENTS {
            return Err(Error::Size);
        }
        let window = self.window();
        if batch.window.iter().zip(window).any(|(v, limit)| *v > limit) {
            return Err(Error::Mismatch);
        }
        let policy = self
            .shared
            .as_ref()
            .map(SharedAccount::policy)
            .transpose()?;
        let mut next = self.clone();
        if let Some(reorg) = reorg {
            next.rewind_to(&reorg.fork)?;
            let existing_at_fork: BTreeSet<String> = next
                .coins
                .values()
                .filter(|coin| coin.spent_by.is_none())
                .map(|coin| outpoint_id(&coin.txid, coin.vout))
                .collect();
            if existing_at_fork != reorg.existing_at_fork {
                return Err(Error::Mismatch);
            }
        } else if batch.replace {
            if batch.source == Source::Accumulator
                && self.sequence != 0
                && (batch.window != self.window() || self.covered_window == batch.window)
            {
                return Err(Error::Mismatch);
            }
            next.coins.clear();
            next.activity.clear();
        }
        let mut seen = BTreeSet::new();
        let mut prev = if is_reorg {
            reorg.map_or(0, |r| r.fork.height)
        } else if batch.replace {
            0
        } else {
            batch.after.height
        };
        let mut first_event = true;
        let prefix_txids: BTreeSet<String> = if is_reorg {
            next.activity
                .iter()
                .map(|activity| activity.txid.clone())
                .collect()
        } else {
            BTreeSet::new()
        };
        for event in &batch.events {
            if event.height < prev
                || (is_reorg && first_event && event.height <= prev)
                || event.height == 0
                || event.height > batch.end.height
                || !seen.insert(&event.txid)
                || prefix_txids.contains(&event.txid)
                || Txid::from_display_hex(&event.txid)
                    .map_err(|_| Error::Mismatch)?
                    .to_string()
                    != event.txid
            {
                return Err(Error::Mismatch);
            }
            prev = event.height;
            first_event = false;
            let mut credit = 0;
            let mut debit = 0;
            for o in &event.received {
                let limit = batch
                    .window
                    .get(o.path.branch as usize)
                    .ok_or(Error::Mismatch)?;
                if o.path.index >= *limit
                    || o.script_hex
                        != hex::encode(Self::derive_script(account, policy.as_ref(), o.path)?)
                {
                    return Err(Error::Mismatch);
                }
                let coin = Coin {
                    txid: event.txid.clone(),
                    vout: o.vout,
                    value: o.value,
                    source: CoinSource::AccountPath { path: o.path },
                    height: event.height,
                    coinbase: event.coinbase,
                    notification: o.notification,
                    spent_by: None,
                };
                if o.vout == u32::MAX || next.coins.insert(coin.key(), coin).is_some() {
                    return Err(Error::Mismatch);
                }
                credit = money(credit, o.value)?;
                let last = match o.path.branch {
                    0 => &mut next.receive,
                    1 => &mut next.change,
                    2 => &mut next.shared.as_mut().ok_or(Error::Mismatch)?.receive,
                    3 => &mut next.shared.as_mut().ok_or(Error::Mismatch)?.change,
                    _ => return Err(Error::Mismatch),
                };
                *last = (*last).max(o.path.index + 1);
                if *last >= MAX_INDEX {
                    return Err(Error::AddressLimit);
                }
            }
            for prevout in &event.spent {
                let coin = next.coins.get_mut(prevout).ok_or(Error::Mismatch)?;
                if event.coinbase
                    || coin.txid == event.txid
                    || coin.spent_by.is_some()
                    || (coin.coinbase && event.height.saturating_sub(coin.height) < 100)
                {
                    return Err(Error::Spend);
                }
                coin.spent_by = Some(event.txid.clone());
                debit = money(debit, coin.value)?;
            }
            next.activity.push(Activity {
                txid: event.txid.clone(),
                height: event.height,
                credit,
                debit,
            });
        }
        if next.coins.len() > MAX_EVENTS || next.activity.len() > MAX_EVENTS {
            return Err(Error::Size);
        }
        if is_reorg {
            // These outpoint policies belong to outputs, not to a branch. Keep
            // them only when the output still exists on the selected branch;
            // reservations also expire when the replacement branch spends it.
            next.frozen.retain(|key| next.coins.contains_key(key));
            next.reserved.retain(|key, _| {
                next.coins
                    .get(key)
                    .is_some_and(|coin| coin.spent_by.is_none())
            });
        }
        next.sequence = next.sequence.checked_add(1).ok_or(Error::Size)?;
        next.at = batch.end.clone();
        if let Some(reorg) = reorg {
            next.private
                .rewind_bip352_chain(&self.at, &reorg.fork, &next.at)?;
        } else if batch.end.height < self.at.height {
            // Proof-backed discovery-window expansion may replay from a lower
            // point on the same selected chain. Drop receive results because
            // this batch does not carry a BIP352 common-ancestor transition.
            next.private.clear_bip352_chain_state();
        } else {
            next.private
                .advance_bip352_chain_anchor(&self.at, &next.at)?;
        }
        next.reported_tip = batch.reported_tip;
        next.last_sync = batch.time;
        next.covered_window = batch.window;
        next.caught_up = batch.caught_up;
        // Newly used scripts can extend the restored wallet's gap window.
        // Require a complete new discovery pass before showing it as current.
        if next.window() != batch.window {
            next.caught_up = false;
        }
        next.balance()?;
        Ok(next)
    }

    /// Promote locally matched BIP352 outputs after their authenticated scan
    /// block has been accepted. Receipt rows and their credit/debit activity
    /// share the caller's candidate-book transaction and are persisted together.
    pub(crate) fn apply_bip352_scan_block(&mut self, block: &Bip352ScanBlock) -> Result<()> {
        if block.height == 0 || block.height > self.at.height {
            return Err(Error::Mismatch);
        }
        let receipts: Vec<_> = self
            .private
            .bip352_receipts()
            .iter()
            .filter(|receipt| {
                receipt.state() == private::Bip352ReceiptState::Verified
                    && receipt.height() == block.height
                    && receipt.block_hash() == block.block_hash
            })
            .cloned()
            .collect();
        for receipt in receipts {
            let coin = Coin {
                txid: receipt.txid().to_owned(),
                vout: receipt.vout(),
                value: receipt.value_sats(),
                source: CoinSource::Bip352Taproot {
                    account: receipt.account(),
                    output_xonly_pubkey: *receipt.output_xonly_pubkey(),
                },
                height: receipt.height(),
                coinbase: false,
                notification: false,
                spent_by: None,
            };
            let key = coin.key();
            let is_new = match self.coins.get(&key) {
                Some(existing) => {
                    let mut comparable = existing.clone();
                    comparable.spent_by = None;
                    if comparable != coin {
                        return Err(Error::Mismatch);
                    }
                    false
                }
                None => {
                    self.coins.insert(key, coin.clone());
                    true
                }
            };
            if is_new {
                self.add_bip352_activity(&coin.txid, coin.height, coin.value, 0)?;
            }
        }

        for spent in &block.spent {
            let key = format!("{}:{}", spent.txid, spent.vout);
            let spending_height = if spent.spending_height == 0 {
                block.height
            } else {
                spent.spending_height
            };
            if spending_height != block.height {
                return Err(Error::Mismatch);
            }
            let has_verified_receipt = self.private.bip352_receipts().iter().any(|receipt| {
                receipt.state() == private::Bip352ReceiptState::Verified
                    && receipt.txid() == spent.txid
                    && receipt.vout() == spent.vout
            });
            let Some(coin) = self.coins.get_mut(&key) else {
                // The worker includes all public P2TR candidates, most of
                // which belong to other receivers. Ignore unmatched outputs.
                continue;
            };
            if !matches!(&coin.source, CoinSource::Bip352Taproot { .. })
                || !has_verified_receipt
                || coin.height > spending_height
                || spent.txid == spent.spending_txid
            {
                return Err(Error::Mismatch);
            }
            match coin.spent_by.as_deref() {
                Some(existing) if existing == spent.spending_txid => continue,
                Some(_) => return Err(Error::Mismatch),
                None => {}
            }
            let value = coin.value;
            coin.spent_by = Some(spent.spending_txid.clone());
            self.add_bip352_activity(&spent.spending_txid, spending_height, 0, value)?;
        }
        if self.coins.len() > MAX_EVENTS || self.activity.len() > MAX_EVENTS {
            return Err(Error::Size);
        }
        self.balance()?;
        Ok(())
    }

    fn add_bip352_activity(
        &mut self,
        txid: &str,
        height: u32,
        credit: u64,
        debit: u64,
    ) -> Result<()> {
        if let Some(activity) = self
            .activity
            .iter_mut()
            .find(|activity| activity.txid == txid)
        {
            if activity.height != height {
                return Err(Error::Mismatch);
            }
            activity.credit = money(activity.credit, credit)?;
            activity.debit = money(activity.debit, debit)?;
            return Ok(());
        }
        if self.activity.len() >= MAX_EVENTS {
            return Err(Error::Size);
        }
        self.activity.push(Activity {
            txid: txid.to_owned(),
            height,
            credit,
            debit,
        });
        Ok(())
    }

    /// Rewind branch-dependent history to a validated common ancestor while
    /// preserving the common-prefix ledger, then apply the replacement batch.
    /// `applied` calls this only when sync-engine supplies a transition after
    /// validating the new header branch and its greater cumulative work.
    fn rewind_to(&mut self, fork: &Anchor) -> Result<()> {
        let activity_heights: BTreeMap<String, u32> = self
            .activity
            .iter()
            .map(|activity| (activity.txid.clone(), activity.height))
            .collect();
        self.activity
            .retain(|activity| activity.height <= fork.height);
        self.coins.retain(|_, coin| coin.height <= fork.height);
        for coin in self.coins.values_mut() {
            if let Some(spender) = coin.spent_by.as_deref() {
                let height = activity_heights.get(spender).ok_or(Error::Mismatch)?;
                if *height > fork.height {
                    coin.spent_by = None;
                }
            }
        }
        self.frozen.retain(|key| self.coins.contains_key(key));
        self.reserved.retain(|key, _| {
            self.coins
                .get(key)
                .is_some_and(|coin| coin.spent_by.is_none())
        });
        self.at = fork.clone();
        self.reported_tip = fork.height;
        self.last_sync = 0;
        self.caught_up = false;
        Ok(())
    }
    pub fn set_label(&mut self, key: &str, label: &str) -> Result<()> {
        if key.len() > 96 || label.len() > 128 || label.chars().any(char::is_control) {
            return Err(Error::Size);
        }
        if label.trim().is_empty() {
            self.labels.remove(key);
        } else {
            self.labels.insert(key.into(), label.trim().into());
        }
        Ok(())
    }
}
fn money(sum: u64, amount: u64) -> Result<u64> {
    sum.checked_add(amount)
        .filter(|n| *n <= MAX_MONEY)
        .ok_or(Error::Amount)
}

#[cfg(test)]
mod reorg_tests {
    use super::*;

    const WORDS: &str = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";

    fn account_and_book() -> (wallet_keys::SigningWallet, Book) {
        let signer = wallet_keys::restore_mnemonic(WORDS, "").unwrap();
        let book = Book::new(signer.account(), true).unwrap();
        (signer, book)
    }

    fn anchor(height: u32, byte: u8) -> Anchor {
        if height == 0 {
            return Anchor::genesis();
        }
        Anchor {
            height,
            hash: format!("{byte:02x}").repeat(32),
        }
    }

    fn receive(
        account: &Account,
        txid: &str,
        height: u32,
        index: u32,
        value: u64,
        coinbase: bool,
    ) -> Delta {
        let path = Path { branch: 0, index };
        Delta {
            txid: txid.into(),
            height,
            coinbase,
            received: vec![Observation {
                vout: 0,
                value,
                path,
                script_hex: hex::encode(path.script(account).unwrap()),
                notification: false,
            }],
            spent: Vec::new(),
        }
    }

    fn spend(txid: &str, height: u32, prevout: &str) -> Delta {
        Delta {
            txid: txid.into(),
            height,
            coinbase: false,
            received: Vec::new(),
            spent: vec![prevout.into()],
        }
    }

    fn batch(
        book: &Book,
        after: Anchor,
        end: Anchor,
        events: Vec<Delta>,
        replace: bool,
        reorg: Option<ReorgTransition>,
    ) -> Batch {
        Batch {
            window: book.window(),
            generation: book.generation,
            sequence: book.sequence,
            after,
            reported_tip: end.height,
            end,
            time: 1_800_000_000,
            source: book.source,
            caught_up: true,
            events,
            replace,
            reorg,
        }
    }

    #[test]
    fn higher_work_shorter_branch_rewinds_and_replays_atomically() {
        let (signer, original) = account_and_book();
        let account = signer.account();
        let old_end = anchor(110, 0x10);
        let first = batch(
            &original,
            Anchor::genesis(),
            old_end.clone(),
            vec![
                receive(account, &"11".repeat(32), 1, 0, 10_000, true),
                spend(&"12".repeat(32), 101, &format!("{}:0", "11".repeat(32))),
                receive(account, &"13".repeat(32), 105, 2, 20_000, false),
            ],
            false,
            None,
        );
        let mut old = original.applied(account, &first).unwrap();
        let old_a = format!("{}:0", "11".repeat(32));
        let old_b = format!("{}:0", "13".repeat(32));
        old.frozen.insert(old_a.clone());
        old.frozen.insert(old_b.clone());
        old.reserved
            .insert(old_a.clone(), "pending-old-spend".into());
        old.reserved
            .insert(old_b.clone(), "pending-old-branch".into());
        old.set_label("transaction:13", "keep the user label")
            .unwrap();

        // This report was prepared against the old tip and must become stale
        // after the branch transition, even though it has the same generation.
        let stale_old_branch = batch(
            &old,
            old.at.clone(),
            anchor(111, 0x11),
            Vec::new(),
            false,
            None,
        );

        let fork = anchor(100, 0xa0);
        let replacement_tip = anchor(102, 0xc0);
        let existing_at_fork = BTreeSet::from([outpoint_id(&"11".repeat(32), 0)]);
        let replacement = batch(
            &old,
            old.at.clone(),
            replacement_tip.clone(),
            vec![
                receive(account, &"21".repeat(32), 101, 3, 7_000, false),
                spend(&"22".repeat(32), 102, &old_a),
            ],
            true,
            Some(ReorgTransition {
                fork: fork.clone(),
                old_tip: old_end,
                existing_at_fork,
            }),
        );
        let rebuilt = old.applied(account, &replacement).unwrap();

        assert_eq!(rebuilt.at, replacement_tip);
        assert_eq!(rebuilt.generation, old.generation);
        assert_eq!(rebuilt.sequence, old.sequence + 1);
        assert_eq!(rebuilt.coins.len(), 2);
        assert!(!rebuilt.coins.contains_key(&old_b));
        assert_eq!(
            rebuilt.coins.get(&old_a).unwrap().spent_by.as_deref(),
            Some("22".repeat(32).as_str())
        );
        assert!(
            rebuilt
                .coins
                .contains_key(&format!("{}:0", "21".repeat(32)))
        );
        assert_eq!(
            rebuilt
                .activity
                .iter()
                .map(|activity| activity.txid.as_str())
                .collect::<Vec<_>>(),
            ["11".repeat(32), "21".repeat(32), "22".repeat(32)]
                .iter()
                .map(String::as_str)
                .collect::<Vec<_>>()
        );
        assert_eq!(rebuilt.balance().unwrap(), 7_000);
        assert!(rebuilt.frozen.contains(&old_a));
        assert!(!rebuilt.frozen.contains(&old_b));
        assert!(!rebuilt.reserved.contains_key(&old_a));
        assert!(!rebuilt.reserved.contains_key(&old_b));
        assert_eq!(
            rebuilt.labels.get("transaction:13").unwrap(),
            "keep the user label"
        );
        assert_eq!(
            rebuilt.receive, 4,
            "address indices must not move backwards"
        );

        // A durable Book serialization preserves the replacement tip and all
        // rebuilt ledger state, and the old branch report remains stale.
        let reopened: Book =
            serde_json::from_slice(&serde_json::to_vec(&rebuilt).unwrap()).unwrap();
        assert_eq!(reopened, rebuilt);
        assert!(matches!(
            reopened.applied(account, &stale_old_branch),
            Err(Error::Stale)
        ));
    }

    #[test]
    fn encrypted_session_accept_reopens_reorged_ledger() {
        const PASSWORD: &str = "reorg wallet test password";
        let tmp = tempfile::tempdir().unwrap();
        let signer = wallet_keys::restore_mnemonic(WORDS, "").unwrap();
        let account = signer.account();
        let mut session = if crate::EXTERNAL_MAINNET_SIGNER_ONLY {
            let descriptor = account.descriptor(0).unwrap();
            crate::Session::create(
                tmp.path(),
                crate::Creation::Watch {
                    descriptor_or_tpub: &descriptor,
                },
                PASSWORD,
            )
            .unwrap()
        } else {
            crate::Session::create(
                tmp.path(),
                crate::Creation::Software {
                    words: WORDS,
                    passphrase: "",
                },
                PASSWORD,
            )
            .unwrap()
        };
        let old_tip = anchor(110, 0x10);

        let initial_watch = session.watch().unwrap();
        let initial = batch(
            session.book(),
            Anchor::genesis(),
            old_tip.clone(),
            vec![
                receive(account, &"31".repeat(32), 1, 0, 10_000, false),
                spend(&"32".repeat(32), 101, &format!("{}:0", "31".repeat(32))),
            ],
            false,
            None,
        );
        let initial_wire =
            crate::inbox::seal_for_watch(&initial_watch, &serde_json::to_vec(&initial).unwrap())
                .unwrap();
        session.accept(&initial_wire).unwrap();

        let accepted_watch = session.watch().unwrap();
        let fork = anchor(100, 0xa0);
        let replacement_tip = anchor(102, 0xc0);
        let replacement = batch(
            session.book(),
            old_tip.clone(),
            replacement_tip.clone(),
            vec![receive(account, &"41".repeat(32), 101, 1, 7_000, false)],
            true,
            Some(ReorgTransition {
                fork,
                old_tip,
                existing_at_fork: BTreeSet::from([outpoint_id(&"31".repeat(32), 0)]),
            }),
        );
        let replacement_wire = crate::inbox::seal_for_watch(
            &accepted_watch,
            &serde_json::to_vec(&replacement).unwrap(),
        )
        .unwrap();
        session.accept(&replacement_wire).unwrap();
        assert_eq!(session.book().at, replacement_tip);
        drop(session);

        let reopened = crate::Session::open(tmp.path(), PASSWORD).unwrap();
        let book = reopened.book();
        assert_eq!(book.at, replacement.end);
        assert_eq!(book.balance().unwrap(), 17_000);
        assert_eq!(book.coins.len(), 2);
        assert!(book.coins.contains_key(&format!("{}:0", "31".repeat(32))));
        assert!(book.coins.contains_key(&format!("{}:0", "41".repeat(32))));
        assert!(!book.coins.contains_key(&format!("{}:0", "32".repeat(32))));
        assert_eq!(book.activity.len(), 2);
    }

    #[test]
    fn reorg_transition_is_bound_to_old_tip_and_full_replacement() {
        let (signer, original) = account_and_book();
        let account = signer.account();
        let accepted = original
            .applied(
                account,
                &batch(
                    &original,
                    Anchor::genesis(),
                    anchor(110, 0x10),
                    Vec::new(),
                    false,
                    None,
                ),
            )
            .unwrap();
        let fork = anchor(100, 0xa0);

        let wrong_old_tip = batch(
            &accepted,
            accepted.at.clone(),
            anchor(109, 0xc1),
            Vec::new(),
            true,
            Some(ReorgTransition {
                fork: fork.clone(),
                old_tip: anchor(109, 0x10),
                existing_at_fork: BTreeSet::new(),
            }),
        );
        assert!(matches!(
            accepted.applied(account, &wrong_old_tip),
            Err(Error::Mismatch)
        ));

        let not_replacement = batch(
            &accepted,
            accepted.at.clone(),
            anchor(109, 0xc2),
            Vec::new(),
            false,
            Some(ReorgTransition {
                fork: fork.clone(),
                old_tip: accepted.at.clone(),
                existing_at_fork: BTreeSet::new(),
            }),
        );
        assert!(matches!(
            accepted.applied(account, &not_replacement),
            Err(Error::Mismatch)
        ));

        let wrong_prefix = batch(
            &accepted,
            accepted.at.clone(),
            anchor(109, 0xc4),
            Vec::new(),
            true,
            Some(ReorgTransition {
                fork: fork.clone(),
                old_tip: accepted.at.clone(),
                existing_at_fork: BTreeSet::from(["ff".repeat(32)]),
            }),
        );
        assert!(matches!(
            accepted.applied(account, &wrong_prefix),
            Err(Error::Mismatch)
        ));

        // Same-height replacement is valid when the caller has supplied the
        // common-ancestor transition; the wallet does not impose height-only
        // fork choice on the already validated sync-engine result.
        let equal_height = batch(
            &accepted,
            accepted.at.clone(),
            anchor(110, 0xc3),
            Vec::new(),
            true,
            Some(ReorgTransition {
                fork,
                old_tip: accepted.at.clone(),
                existing_at_fork: BTreeSet::new(),
            }),
        );
        assert_eq!(
            accepted.applied(account, &equal_height).unwrap().at,
            equal_height.end
        );
    }
}
