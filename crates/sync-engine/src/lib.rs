//! Background communication with an authenticated, unlocked wallet session.
//! The worker can only look for scripts in a public watch list and seal
//! reports for the private wallet. Sending has a different explicit entry.
#![forbid(unsafe_code)]
use serde::{Deserialize, Serialize};
use std::{
    collections::BTreeSet,
    fs,
    path::{Path, PathBuf},
};
use thiserror::Error;
use transport::{Endpoint, mempool::Stats};
use wallet_state::{Batch, Session, Source, Watch, files, inbox, settings::Settings};

#[derive(Debug, Error)]
pub enum Error {
    #[error("{0}")]
    Local(#[from] wallet_state::Error),
    #[error("Storage or connection failed. No alternate server was tried.")]
    Io(#[from] std::io::Error),
    #[error(
        "Private tower exchange failed. Nothing was replayed. Verify the server key and check status before retrying."
    )]
    PrivateRoute,
    #[error(transparent)]
    Discovery(#[from] discovery::DiscoveryError),
    #[error("Invalid or incomplete chain data")]
    Chain(#[from] chain::Error),
    #[error("Invalid trusted snapshot")]
    Checkpoint(#[from] bootstrap::Error),
    #[error("Select distinct peers or a provider for this network")]
    Config,
    #[error("The selected server disagrees with local history. Review and rescan.")]
    Fork,
    #[error("Filter sources disagree. Sync paused.")]
    Disagree,
    #[error("Proof verification failed")]
    Proof,
    #[error("Network access disabled or paused")]
    Paused,
    #[error("Coin database unavailable")]
    Database,
    #[error("An approved UTXO set is required for this checkpoint")]
    NeedCoins,
    #[error(
        "Historical BIP352 scanning cannot reconstruct blocks before the available trusted UTXO checkpoint."
    )]
    HistoricalNeedCoins,
    #[error("This checkpoint needs a Utreexo stump and a matching header chain")]
    NeedStump,
    #[error("Unsupported script. Stopped before applying this block.")]
    Unsupported,
    #[error("Storage limit reached. Sync paused without changing validation mode.")]
    Budget,
    #[error("Scan state changed. Unlock and sync again.")]
    Stale,
    #[error("Response exceeds the local resource limit")]
    Limit,
}
pub type Result<T> = std::result::Result<T, Error>;
pub fn time() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}
#[derive(Serialize, Deserialize, Default, Clone, Debug, PartialEq, Eq)]
#[serde(default)]
pub struct Status {
    pub updated: u64,
    pub stage: String,
    pub tip: u32,
    pub height: u32,
    pub running: bool,
    pub error: bool,
    pub market: Option<Stats>,
    pub market_time: u64,
    pub lookup: Option<String>,
    pub sent: Option<String>,
}
impl Status {
    pub fn load(root: &Path) -> Result<Self> {
        if !root.join("progress.json").try_exists()? {
            return Ok(Self::default());
        }
        Ok(files::json(&root.join("progress.json"), 16384)?)
    }
    pub fn update(
        &mut self,
        root: &Path,
        detail: impl Into<String>,
        running: bool,
        error: bool,
    ) -> Result<()> {
        self.updated = time();
        self.stage = detail.into();
        self.running = running;
        self.error = error;
        Ok(files::save(&root.join("progress.json"), self)?)
    }
}

pub fn validate_peer(host: &str) -> Result<String> {
    if host.contains(':') || host.len() > 253 {
        return Err(Error::Config);
    }
    let endpoint = Endpoint::parse(&format!("ssl://{host}:{}", harbor_net::PORT))
        .map_err(|_| Error::Config)?;
    Ok(endpoint.hostname().to_string())
}
pub const DISCOVERY_AVAILABLE: bool = matches!(
    harbor_net::ACTIVE,
    harbor_net::Profile::Mainnet | harbor_net::Profile::Testnet4
);
pub fn ready(cfg: &Settings) -> bool {
    match cfg.source {
        Source::Blocks => cfg.block_peer.is_some(),
        Source::Filters if cfg.discover_filters => DISCOVERY_AVAILABLE,
        Source::Filters => {
            let (Some(a), Some(b), Some(c)) =
                (&cfg.block_peer, &cfg.filter_peer, &cfg.filter_check)
            else {
                return false;
            };
            [a, b, c].iter().all(|host| validate_peer(host).is_ok())
                && !a.eq_ignore_ascii_case(b)
                && !a.eq_ignore_ascii_case(c)
                && !b.eq_ignore_ascii_case(c)
        }
        Source::Electrum => cfg.electrum.is_some(),
        Source::Accumulator => cfg.accumulator.is_some() && cfg.block_peer.is_some(),
        Source::BlockApi => cfg.block_api.is_some(),
    }
}
pub fn pending_path(root: &Path, generation: [u8; 16], sequence: u64) -> PathBuf {
    root.join(format!(
        "scan-{}-{sequence:016x}.seal",
        hex::encode(generation)
    ))
}
pub fn consume(session: &mut Session) -> Result<usize> {
    let mut count = 0;
    loop {
        let b = session.book();
        let path = pending_path(session.root(), b.generation, b.sequence);
        if !path.try_exists()? {
            return Ok(count);
        }
        session.accept(&files::read(&path, inbox::MAX_ENVELOPE)?)?;
        fs::remove_file(path)?;
        count += 1;
        if count == 4096 {
            return Err(Error::Limit);
        }
    }
}
pub fn clear_watch(root: &Path) -> Result<()> {
    let p = root.join("watch.json");
    if p.try_exists()? {
        fs::remove_file(p)?;
    }
    Ok(())
}
pub fn prepare(session: &Session) -> Result<()> {
    let plan = session.watch()?;
    files::save(&session.root().join("watch.json"), &plan)?;
    Ok(())
}
fn historical_bip352_chunk_end(next_height: u32, through_height: u32) -> u32 {
    if next_height > through_height {
        through_height
    } else {
        next_height
            .saturating_add(wallet_state::ledger::private::BIP352_SCAN_MAX_BLOCKS - 1)
            .min(through_height)
    }
}

/// Seal and publish one contiguous scan report. The wallet commits each one
/// exactly once and cannot silently skip a missing or rejected predecessor.
fn publish(root: &Path, watch: &mut Watch, batch: &Batch) -> Result<()> {
    publish_with_bip352(root, watch, batch, &[])
}

/// Seal one contiguous wallet update and its optional BIP352 candidate data
/// together. Candidate blocks are accepted only for a locally requested
/// full-block range and must be contiguous within the update.
pub(crate) fn publish_with_bip352(
    root: &Path,
    watch: &mut Watch,
    batch: &Batch,
    bip352_blocks: &[wallet_state::ledger::Bip352ScanBlock],
) -> Result<()> {
    if batch.sequence != watch.sequence
        || batch.generation != watch.generation
        || batch.after != watch.after
        || batch.source != watch.source
    {
        return Err(Error::Stale);
    }
    let current: Watch = files::json(&root.join("watch.json"), 4 * 1024 * 1024)?;
    if current != *watch {
        return Err(Error::Stale);
    }
    if let Some(reorg) = &batch.reorg {
        if !batch.replace
            || reorg.old_tip != watch.after
            || batch.after != reorg.old_tip
            || reorg.fork.height >= reorg.old_tip.height
            || reorg.fork.height >= batch.end.height
            || batch.end == reorg.old_tip
            || reorg.existing_at_fork.len() > wallet_state::ledger::MAX_EVENTS
        {
            return Err(Error::Stale);
        }
        reorg.fork.digest()?;
        for key in &reorg.existing_at_fork {
            let decoded = hex::decode(key).map_err(|_| Error::Stale)?;
            if key.len() != 64 || hex::encode(decoded) != key.as_str() {
                return Err(Error::Stale);
            }
        }
    }
    let scan_expected_start = if let (Some(range), Some(reorg)) = (
        watch.bip352_scan.filter(|range| !range.historical),
        &batch.reorg,
    ) {
        Some(
            range
                .from_height
                .max(reorg.fork.height.checked_add(1).ok_or(Error::Limit)?),
        )
    } else if let Some(range) = watch
        .bip352_scan
        .filter(|range| !range.historical && range.next_height <= range.through_height)
    {
        let first = batch.after.height.checked_add(1).ok_or(Error::Stale)?;
        if range.next_height < first {
            return Err(Error::Stale);
        }
        Some(range.next_height)
    } else {
        None
    };
    let scan_blocks_expected = scan_expected_start
        .filter(|first| *first <= watch.bip352_scan.map_or(0, |range| range.through_height))
        .map(|first| {
            let last = watch
                .bip352_scan
                .ok_or(Error::Stale)?
                .through_height
                .min(batch.end.height);
            if first <= last {
                usize::try_from(last - first + 1).map_err(|_| Error::Limit)
            } else {
                Ok(0)
            }
        })
        .transpose()?
        .unwrap_or(0);
    if bip352_blocks.len() != scan_blocks_expected {
        return Err(Error::Stale);
    }
    if !bip352_blocks.is_empty() {
        let range = watch.bip352_scan.ok_or(Error::Stale)?;
        let expected_first = scan_expected_start.ok_or(Error::Stale)?;
        let reorg_fork = batch.reorg.as_ref().map(|reorg| reorg.fork.height);
        if !matches!(watch.source, Source::Blocks | Source::BlockApi) {
            return Err(Error::Config);
        }
        let mut expected = expected_first;
        let mut earlier_candidate_outputs = watch.bip352_known.clone();
        for candidate in bip352_blocks {
            let hash = hex::decode(&candidate.block_hash).map_err(|_| Error::Stale)?;
            if candidate.height != expected
                || candidate.height > range.through_height
                || reorg_fork.map_or(candidate.height <= batch.after.height, |fork| {
                    candidate.height <= fork
                })
                || candidate.height > batch.end.height
                || candidate.block_hash.len() != 64
                || hex::encode(hash) != candidate.block_hash
            {
                return Err(Error::Stale);
            }
            validate_bip352_candidate_with_prior(candidate, &earlier_candidate_outputs)?;
            for tweak in &candidate.tweaks {
                for output in &tweak.outputs {
                    earlier_candidate_outputs
                        .entry(wallet_state::ledger::outpoint_id(&tweak.txid, output.vout))
                        .or_insert(candidate.height);
                }
            }
            expected = expected.checked_add(1).ok_or(Error::Limit)?;
        }
    }
    let envelope = wallet_state::inbox::ScanEnvelope {
        batch: batch.clone(),
        bip352_blocks: bip352_blocks.to_vec(),
        historical_bip352: None,
    };
    let bytes = serde_json::to_vec(&envelope).map_err(|_| Error::Limit)?;
    let wire = inbox::seal_for_watch(watch, &bytes)?;
    let mut next = watch.clone();
    if let Some(reorg) = &batch.reorg {
        next.existing = reorg.existing_at_fork.clone();
    } else if batch.replace {
        next.existing.clear();
    }
    if let (Some(range), Some(reorg)) = (
        watch.bip352_scan.filter(|range| !range.historical),
        &batch.reorg,
    ) {
        let restart = range.from_height.max(reorg.fork.height.saturating_add(1));
        next.bip352_scan = Some(wallet_state::ledger::Bip352ScanRange {
            next_height: if let Some(last) = bip352_blocks.last() {
                last.height.checked_add(1).ok_or(Error::Limit)?
            } else {
                restart
            },
            ..range
        });
    } else if let (Some(range), Some(last)) = (
        watch.bip352_scan.filter(|range| !range.historical),
        bip352_blocks.last(),
    ) {
        next.bip352_scan = Some(wallet_state::ledger::Bip352ScanRange {
            next_height: last.height.checked_add(1).ok_or(Error::Limit)?,
            ..range
        });
    }
    if let Some(mut range) = next.bip352_scan.filter(|range| range.historical) {
        if let Some(reorg) = &batch.reorg {
            range.next_height = range
                .next_height
                .min(reorg.fork.height.saturating_add(1))
                .max(range.from_height);
            if batch.end.height < range.from_height {
                range.through_height = range.from_height.saturating_sub(1);
                range.next_height = range.from_height;
            } else {
                range.through_height = range.through_height.min(batch.end.height);
            }
        } else {
            let maximum = (range.from_height as u64)
                .saturating_add(
                    wallet_state::ledger::private::BIP352_HISTORICAL_SCAN_MAX_BLOCKS as u64 - 1,
                )
                .min(u32::MAX as u64 - 1) as u32;
            range.through_height = range.through_height.max(batch.end.height.min(maximum));
        }
        range.chunk_through_height =
            historical_bip352_chunk_end(range.next_height, range.through_height);
        next.bip352_scan = Some(range);
    }
    for event in &batch.events {
        for key in &event.spent {
            let (tx, v) = key.split_once(':').ok_or(Error::Stale)?;
            next.existing.remove(&wallet_state::ledger::outpoint_id(
                tx,
                v.parse().map_err(|_| Error::Stale)?,
            ));
        }
        for o in &event.received {
            next.existing
                .insert(wallet_state::ledger::outpoint_id(&event.txid, o.vout));
        }
    }
    next.sequence = next.sequence.checked_add(1).ok_or(Error::Limit)?;
    next.after = batch.end.clone();
    let path = pending_path(root, watch.generation, watch.sequence);
    files::atomic(&path, &wire, false)?;
    files::save(&root.join("watch.json"), &next)?;
    *watch = next;
    Ok(())
}

/// Seal one historical BIP352 result without moving the wallet's canonical
/// chain anchor. The replay cursor advances only after the wallet receives
/// this authenticated no-op batch.
pub(crate) fn publish_historical_bip352(
    root: &Path,
    watch: &mut Watch,
    bip352_blocks: &[wallet_state::ledger::Bip352ScanBlock],
) -> Result<()> {
    let range = watch.bip352_scan.ok_or(Error::Stale)?;
    if !range.historical
        || range.scan_id == [0; 16]
        || !matches!(watch.source, Source::Blocks | Source::BlockApi)
        || bip352_blocks.is_empty()
    {
        return Err(Error::Stale);
    }
    let first = bip352_blocks.first().ok_or(Error::Stale)?.height;
    let last = bip352_blocks.last().ok_or(Error::Stale)?.height;
    let expected_count = last
        .checked_sub(first)
        .and_then(|span| span.checked_add(1))
        .ok_or(Error::Stale)?;
    if first != range.next_height
        || last > range.through_height
        || last > range.chunk_through_height
        || usize::try_from(expected_count).map_err(|_| Error::Limit)? != bip352_blocks.len()
    {
        return Err(Error::Stale);
    }

    let current: Watch = files::json(&root.join("watch.json"), 4 * 1024 * 1024)?;
    if current != *watch {
        return Err(Error::Stale);
    }
    let mut expected = first;
    let mut earlier_candidate_outputs = std::collections::BTreeMap::new();
    for candidate in bip352_blocks {
        let block_hash = hex::decode(&candidate.block_hash).map_err(|_| Error::Stale)?;
        if candidate.height != expected
            || candidate.height > watch.after.height
            || candidate.block_hash.len() != 64
            || hex::encode(block_hash) != candidate.block_hash
        {
            return Err(Error::Stale);
        }
        validate_historical_bip352_candidate(
            candidate,
            &watch.bip352_known,
            &earlier_candidate_outputs,
        )?;
        for tweak in &candidate.tweaks {
            for output in &tweak.outputs {
                earlier_candidate_outputs
                    .entry(wallet_state::ledger::outpoint_id(&tweak.txid, output.vout))
                    .or_insert(candidate.height);
            }
        }
        expected = expected.checked_add(1).ok_or(Error::Limit)?;
    }

    let batch = Batch {
        window: watch.window,
        generation: watch.generation,
        sequence: watch.sequence,
        after: watch.after.clone(),
        end: watch.after.clone(),
        reported_tip: watch.after.height,
        time: time(),
        source: watch.source,
        caught_up: false,
        events: Vec::new(),
        replace: false,
        reorg: None,
    };
    let metadata = wallet_state::inbox::HistoricalBip352Envelope {
        scan_id: range.scan_id,
        generation: watch.generation,
        sequence: watch.sequence,
        anchor: watch.after.clone(),
        first_height: first,
        last_height: last,
    };
    let envelope = wallet_state::inbox::ScanEnvelope {
        batch,
        bip352_blocks: bip352_blocks.to_vec(),
        historical_bip352: Some(metadata),
    };
    let bytes = serde_json::to_vec(&envelope).map_err(|_| Error::Limit)?;
    if bytes.len() > inbox::MAX_MESSAGE {
        return Err(Error::Limit);
    }
    let wire = inbox::seal_for_watch(watch, &bytes)?;

    let mut next = watch.clone();
    let next_height = last.checked_add(1).ok_or(Error::Limit)?;
    next.bip352_scan = Some(wallet_state::ledger::Bip352ScanRange {
        next_height,
        chunk_through_height: historical_bip352_chunk_end(next_height, range.through_height),
        ..range
    });
    next.sequence = next.sequence.checked_add(1).ok_or(Error::Limit)?;
    let path = pending_path(root, watch.generation, watch.sequence);
    files::atomic(&path, &wire, false)?;
    files::save(&root.join("watch.json"), &next)?;
    *watch = next;
    Ok(())
}

fn validate_historical_bip352_candidate(
    candidate: &wallet_state::ledger::Bip352ScanBlock,
    known: &std::collections::BTreeMap<String, u32>,
    earlier: &std::collections::BTreeMap<String, u32>,
) -> Result<()> {
    let mut candidate_outpoints = BTreeSet::new();
    for tweak in &candidate.tweaks {
        let txid = chain::Txid::from_display_hex(&tweak.txid).map_err(|_| Error::Stale)?;
        if txid.to_string() != tweak.txid || tweak.outputs.is_empty() {
            return Err(Error::Stale);
        }
        for output in &tweak.outputs {
            if output.vout == u32::MAX
                || !candidate_outpoints
                    .insert(wallet_state::ledger::outpoint_id(&tweak.txid, output.vout))
            {
                return Err(Error::Stale);
            }
        }
    }
    let mut previous = None;
    let mut spent = BTreeSet::new();
    for evidence in &candidate.spent {
        let txid = chain::Txid::from_display_hex(&evidence.txid).map_err(|_| Error::Stale)?;
        let spending_txid =
            chain::Txid::from_display_hex(&evidence.spending_txid).map_err(|_| Error::Stale)?;
        let outpoint = wallet_state::ledger::outpoint_id(&evidence.txid, evidence.vout);
        let created_in_same_block = candidate_outpoints.contains(&outpoint);
        let prior_receipt_height = known
            .get(&outpoint)
            .copied()
            .or_else(|| earlier.get(&outpoint).copied());
        let ordered = (
            evidence.txid.as_str(),
            evidence.vout,
            evidence.spending_txid.as_str(),
        );
        if txid.to_string() != evidence.txid
            || spending_txid.to_string() != evidence.spending_txid
            || evidence.txid == evidence.spending_txid
            || evidence.vout == u32::MAX
            || evidence.spending_height != candidate.height
            || (!created_in_same_block
                && prior_receipt_height.is_none_or(|height| height >= candidate.height))
            || !spent.insert(outpoint)
            || previous.is_some_and(|prior| prior >= ordered)
        {
            return Err(Error::Stale);
        }
        previous = Some(ordered);
    }
    Ok(())
}

pub(crate) fn validate_bip352_candidate(
    candidate: &wallet_state::ledger::Bip352ScanBlock,
) -> Result<()> {
    let mut candidate_outpoints = BTreeSet::new();
    for tweak in &candidate.tweaks {
        let txid = chain::Txid::from_display_hex(&tweak.txid).map_err(|_| Error::Stale)?;
        if txid.to_string() != tweak.txid || tweak.outputs.is_empty() {
            return Err(Error::Stale);
        }
        for output in &tweak.outputs {
            if output.vout == u32::MAX
                || !candidate_outpoints
                    .insert(wallet_state::ledger::outpoint_id(&tweak.txid, output.vout))
            {
                return Err(Error::Stale);
            }
        }
    }
    let mut previous = None;
    let mut spent = BTreeSet::new();
    for evidence in &candidate.spent {
        let txid = chain::Txid::from_display_hex(&evidence.txid).map_err(|_| Error::Stale)?;
        let spending_txid =
            chain::Txid::from_display_hex(&evidence.spending_txid).map_err(|_| Error::Stale)?;
        let outpoint = wallet_state::ledger::outpoint_id(&evidence.txid, evidence.vout);
        let ordered = (
            evidence.txid.as_str(),
            evidence.vout,
            evidence.spending_txid.as_str(),
        );
        if txid.to_string() != evidence.txid
            || spending_txid.to_string() != evidence.spending_txid
            || evidence.txid == evidence.spending_txid
            || evidence.vout == u32::MAX
            || (evidence.spending_height != 0 && evidence.spending_height != candidate.height)
            || !spent.insert(outpoint)
            || previous.is_some_and(|prior| prior >= ordered)
        {
            return Err(Error::Stale);
        }
        previous = Some(ordered);
    }
    Ok(())
}

/// Validate receipt ancestry for spends in a forward BIP352 candidate. A
/// candidate may spend an output found earlier in this block, a prior block
/// in the same batch, or a verified receipt already present in the watch.
pub(crate) fn validate_bip352_candidate_with_prior(
    candidate: &wallet_state::ledger::Bip352ScanBlock,
    prior_receipts: &std::collections::BTreeMap<String, u32>,
) -> Result<()> {
    validate_bip352_candidate(candidate)?;

    let candidate_outpoints: BTreeSet<_> = candidate
        .tweaks
        .iter()
        .flat_map(|tweak| {
            tweak
                .outputs
                .iter()
                .map(move |output| wallet_state::ledger::outpoint_id(&tweak.txid, output.vout))
        })
        .collect();
    for spent in &candidate.spent {
        let outpoint = wallet_state::ledger::outpoint_id(&spent.txid, spent.vout);
        if !candidate_outpoints.contains(&outpoint)
            && (spent.spending_height != candidate.height
                || prior_receipts
                    .get(&outpoint)
                    .is_none_or(|receipt_height| *receipt_height >= candidate.height))
        {
            return Err(Error::Stale);
        }
    }
    Ok(())
}

mod db;
pub mod discovery;
mod friend;
mod history;
mod net;
pub mod node;
mod scan;
pub use db::import_coins;
pub use net::{cancel, run};

#[cfg(test)]
mod peer_selection_tests {
    use super::*;
    #[test]
    fn automatic_is_explicit_and_neutrino_only() {
        let mut cfg = Settings::default();
        assert_eq!(cfg.source, Source::Filters);
        assert!(!cfg.discover_filters);
        assert!(!ready(&cfg));
        cfg.discover_filters = true;
        assert_eq!(ready(&cfg), DISCOVERY_AVAILABLE);
        cfg.source = Source::Blocks;
        assert!(!ready(&cfg));
        cfg.source = Source::Accumulator;
        assert!(!ready(&cfg));
        cfg.source = Source::Filters;
        cfg.discover_filters = false;
        cfg.block_peer = Some("peer.example.org".into());
        cfg.filter_peer = Some("PEER.example.org".into());
        cfg.filter_check = Some("other.example.org".into());
        assert!(!ready(&cfg));
        cfg.filter_peer = Some("third.example.org".into());
        assert!(ready(&cfg));
    }

    #[test]
    fn forward_bip352_candidate_spend_requires_an_earlier_receipt() {
        let receipt_txid = chain::Txid(chain::Hash256([0x11; 32])).to_string();
        let spending_txid = chain::Txid(chain::Hash256([0x22; 32])).to_string();
        let outpoint = wallet_state::ledger::outpoint_id(&receipt_txid, 3);
        let candidate = wallet_state::ledger::Bip352ScanBlock {
            height: 12,
            block_hash: hex::encode([0x33; 32]),
            tweaks: Vec::new(),
            spent: vec![wallet_state::ledger::Bip352SpentOutpoint {
                txid: receipt_txid,
                vout: 3,
                spending_txid,
                spending_height: 12,
            }],
        };

        let mut prior_receipts = std::collections::BTreeMap::new();
        prior_receipts.insert(outpoint.clone(), 10);
        assert!(validate_bip352_candidate_with_prior(&candidate, &prior_receipts).is_ok());

        prior_receipts.clear();
        assert!(validate_bip352_candidate_with_prior(&candidate, &prior_receipts).is_err());

        prior_receipts.insert(outpoint, 12);
        assert!(validate_bip352_candidate_with_prior(&candidate, &prior_receipts).is_err());

        prior_receipts.insert(
            wallet_state::ledger::outpoint_id(&candidate.spent[0].txid, 3),
            10,
        );
        let mut legacy_height = candidate;
        legacy_height.spent[0].spending_height = 0;
        assert!(validate_bip352_candidate_with_prior(&legacy_height, &prior_receipts).is_err());
    }
}
