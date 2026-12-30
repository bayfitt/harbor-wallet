//! Scan only fully linked block headers. Three independent source policies:
//! Electrum proves inclusion, BIP157 compares two sources and retrieves
//! matching blocks, and the pruned node validates every block against coins.
use crate::{
    Error, Result, Status, db,
    history::{self, History, ReorgReplay},
    publish, publish_historical_bip352, publish_with_bip352, time,
};
use chain::{
    Block, Hash256, Network, Transaction, Txid, electrum::ElectrumClient, filter::filter_header,
    p2p::P2pClient,
};
use harbor_control::archive::{Asset, CHUNK};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs::{self, OpenOptions},
    io::{Read, Write},
    path::Path,
};
use transport::{Duplex, Gate, Role, Router, mempool::Provider};
use wallet_state::{
    Anchor, Batch, Delta, Observation, Source, Watch, files,
    ledger::{
        Bip352ScanBlock, Bip352ScanRange, Bip352SpentOutpoint, Bip352TaprootOutput, Bip352Tweak,
        MAX_EVENTS, ReorgTransition, outpoint_id,
    },
    settings::Settings,
};

mod accumulator;
pub(crate) use accumulator::proofs;

const REORG_KNOWN_FILE: &str = "reorg-known.json";
const REORG_REPLAY_FILE: &str = "reorg-replay.json";
const REORG_CURSOR_FILE: &str = "reorg-cursor.json";
const REORG_BIP_LOG_FILE: &str = "reorg-bip.log";
const REORG_BIP_SCAN_CURSOR_FILE: &str = "reorg-bip-scan-cursor.json";
const REORG_BIP_SCAN_LOG_FILE: &str = "reorg-bip-scan.log";
const BIP352_REPLAY_CURSOR_FILE: &str = "bip352-replay-cursor.json";
const BIP352_REPLAY_CURSOR_LIMIT: usize = 16 * 1024 * 1024;
const REORG_KNOWN_LIMIT: usize = 32 * 1024 * 1024;
const REORG_BIP_LOG_LIMIT: u64 = 16 * 1024 * 1024;
const REORG_BIP_SCAN_LOG_LIMIT: u64 = 64 * 1024 * 1024;
const BIP352_HISTORICAL_BATCH_MAX_BLOCKS: usize = 256;
const BIP352_HISTORICAL_BATCH_SOFT_BYTES: usize = wallet_state::inbox::MAX_MESSAGE - 64 * 1024;
// A wallet can watch many scripts and one tx may legitimately appear in more
// than one script history. Bound cumulative provider work independently from
// the distinct transaction map so repeated/overlapping histories cannot make
// a scan consume unbounded CPU and bandwidth.
const MAX_TOTAL_HISTORY_ENTRIES: usize = 1_000_000;
const MAX_TOTAL_HISTORY_RESPONSE_BYTES: u64 = 128 * 1024 * 1024;

fn account_history_entries(total: &mut usize, batch: usize) -> Result<()> {
    let next = total.checked_add(batch).ok_or(Error::Limit)?;
    if next > MAX_TOTAL_HISTORY_ENTRIES {
        return Err(Error::Limit);
    }
    *total = next;
    Ok(())
}

fn check_history_response_bytes(start: u64, current: u64) -> Result<()> {
    let total = current.checked_sub(start).ok_or(Error::Limit)?;
    if total > MAX_TOTAL_HISTORY_RESPONSE_BYTES {
        return Err(Error::Limit);
    }
    Ok(())
}

#[derive(Serialize, Deserialize)]
struct Bip352ReplayCursor {
    version: u8,
    scan_id: [u8; 16],
    generation: [u8; 16],
    source: Source,
    network_genesis: String,
    from_height: u32,
    through_height: u32,
    base: Anchor,
    state: Anchor,
    #[serde(default)]
    pending: Vec<Bip352ScanBlock>,
}

#[derive(Serialize, Deserialize)]
struct ReorgKnown {
    version: u8,
    anchor: Anchor,
    old_tip: Anchor,
    target: Anchor,
    generation: [u8; 16],
    window: [u32; 4],
    source: Source,
    network_genesis: String,
    bip352_known_digest: String,
    known: BTreeSet<String>,
}

/// Durable progress for the BIP352 known-outpoint part of a staged reorg.
/// The outpoint map itself stays in the authenticated wallet watch plan; its
/// digest binds this small cursor to that complete map without copying it for
/// every block checkpoint.
#[derive(Serialize, Deserialize)]
struct ReorgCursor {
    version: u8,
    old_tip: Anchor,
    fork: Anchor,
    target: Anchor,
    anchor: Anchor,
    generation: [u8; 16],
    window: [u32; 4],
    source: Source,
    network_genesis: String,
    bip352_known_digest: String,
    seen_receipts: u32,
    log_bytes: u64,
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
struct ReorgBipSpent {
    height: u32,
    txid: String,
    vout: u32,
    spending_txid: String,
}

/// Checkpoint for candidate data needed to re-run an authorized BIP352 scan
/// on the selected replacement branch. Candidate records are append-only and
/// bounded; the cursor binds them to the exact old branch, fork, target, scan
/// contract, wallet scope, source, and network.
#[derive(Serialize, Deserialize)]
struct ReorgBipScanCursor {
    version: u8,
    old_tip: Anchor,
    fork: Anchor,
    target: Anchor,
    anchor: Anchor,
    generation: [u8; 16],
    window: [u32; 4],
    source: Source,
    network_genesis: String,
    bip352_known_digest: String,
    from_height: u32,
    through_height: u32,
    scan_from: u32,
    scan_through: u32,
    log_bytes: u64,
    records: u32,
    pending_height: Option<u32>,
}

struct ReorgBipScanBinding<'a> {
    candidate: &'a chain::headers::HeaderChain,
    watch: &'a Watch,
    fork: &'a Anchor,
    target: &'a Anchor,
    base_height: u32,
    known_digest: &'a str,
    scan_from: u32,
    scan_through: u32,
}

struct ScanRuntime<'a> {
    root: &'a Path,
    status: &'a mut Status,
    gate: &'a Gate,
}

struct Matcher<'a> {
    scripts: &'a BTreeMap<String, wallet_state::Path>,
    known: BTreeSet<String>,
    events: Vec<Delta>,
}
impl<'a> Matcher<'a> {
    fn new(watch: &'a Watch, replace: bool) -> Self {
        Self {
            scripts: &watch.scripts,
            known: if replace {
                BTreeSet::new()
            } else {
                watch.existing.clone()
            },
            events: Vec::new(),
        }
    }
    fn transaction(&mut self, tx: &Transaction, height: u32) -> Result<()> {
        let txid = tx.txid.to_string();
        let mut received = Vec::new();
        let mut spent = Vec::new();
        let coinbase = tx.inputs.len() == 1
            && tx.inputs[0].previous_output.txid.0 == Hash256::ZERO
            && tx.inputs[0].previous_output.vout == u32::MAX;
        for input in &tx.inputs {
            let op = &input.previous_output;
            if !self.known.is_empty()
                && self
                    .known
                    .remove(&outpoint_id(&op.txid.to_string(), op.vout))
            {
                spent.push(format!("{}:{}", op.txid, op.vout));
            }
        }
        for (vout, out) in tx.outputs.iter().enumerate() {
            // This watch list contains only P2WPKH and P2WSH scripts.
            if !matches!(out.script_pubkey.len(), 22 | 34) {
                continue;
            }
            let script_hex = hex::encode(&out.script_pubkey);
            if let Some(&path) = self.scripts.get(&script_hex) {
                let vout = vout as u32;
                received.push(Observation {
                    vout,
                    value: out.value_sats,
                    path,
                    script_hex,
                    notification: false,
                });
                self.known.insert(outpoint_id(&txid, vout));
            }
        }
        if !received.is_empty() || !spent.is_empty() {
            if self.events.len() >= MAX_EVENTS || self.known.len() > MAX_EVENTS {
                return Err(Error::Limit);
            }
            self.events.push(Delta {
                txid,
                height,
                coinbase,
                received,
                spent,
            });
        }
        Ok(())
    }
    fn block(&mut self, block: &Block, height: u32) -> Result<()> {
        for tx in &block.transactions {
            self.transaction(tx, height)?;
        }
        Ok(())
    }
}
fn outcome(
    watch: &Watch,
    history: &History,
    height: u32,
    tip: u32,
    events: Vec<Delta>,
    replace: bool,
) -> Result<Batch> {
    if height > tip {
        return Err(Error::Stale);
    }
    let header = history.chain.at_height(height).ok_or(Error::Fork)?;
    let now = time();
    Ok(Batch {
        window: watch.window,
        generation: watch.generation,
        sequence: watch.sequence,
        after: watch.after.clone(),
        end: history.anchor(height)?,
        reported_tip: tip,
        time: now,
        source: watch.source,
        caught_up: height == tip
            && height > 0
            && now.saturating_sub(header.header.time.into()) <= 24 * 3600,
        events,
        replace,
        reorg: None,
    })
}
fn publish_progress(
    root: &Path,
    watch: &mut Watch,
    status: &mut Status,
    batch: Batch,
) -> Result<()> {
    publish(root, watch, &batch)?;
    status.height = batch.end.height;
    status.tip = batch.reported_tip;
    status.update(
        root,
        format!("Scanned block {} of {}.", status.height, status.tip),
        true,
        false,
    )
}

fn publish_progress_with_bip352(
    root: &Path,
    watch: &mut Watch,
    status: &mut Status,
    batch: Batch,
    candidates: &[Bip352ScanBlock],
) -> Result<()> {
    publish_with_bip352(root, watch, &batch, candidates)?;
    status.height = batch.end.height;
    status.tip = batch.reported_tip;
    status.update(
        root,
        format!("Scanned block {} of {}.", status.height, status.tip),
        true,
        false,
    )
}

fn ensure_bip352_envelope_budget(batch: &Batch, candidates: &[Bip352ScanBlock]) -> Result<()> {
    let envelope = wallet_state::inbox::ScanEnvelope {
        batch: batch.clone(),
        bip352_blocks: candidates.to_vec(),
        historical_bip352: None,
    };
    let bytes = serde_json::to_vec(&envelope).map_err(|_| Error::Limit)?;
    if bytes.len() > wallet_state::inbox::MAX_MESSAGE {
        return Err(Error::Limit);
    }
    Ok(())
}

/// Build a receiver-independent candidate record while `state` still holds
/// the exact pre-block UTXO set. Remote providers never supply this payload.
fn bip352_scan_block(
    state: &db::State,
    history: &History,
    block: &Block,
    height: u32,
    watch: &Watch,
    earlier: &[Bip352ScanBlock],
) -> Result<Bip352ScanBlock> {
    if state.at().height.checked_add(1) != Some(height) {
        return Err(Error::Stale);
    }
    let block_hash = block.hash().to_string();
    let verified = state.silent_payment_tweaks(&history.chain, block, height)?;
    let mut tweaks = Vec::new();
    tweaks
        .try_reserve_exact(verified.len())
        .map_err(|_| Error::Budget)?;
    for tweak in verified {
        if tweak.height() != height || tweak.block_hash() != block_hash {
            return Err(Error::Proof);
        }
        let outputs = tweak
            .taproot_outputs()
            .iter()
            .map(|output| Bip352TaprootOutput {
                vout: output.vout(),
                value_sats: output.value_sats(),
                xonly_pubkey: *output.xonly_pubkey(),
            })
            .collect();
        tweaks.push(Bip352Tweak {
            txid: tweak.txid().to_owned(),
            aggregate_input: tweak.tweak_data().as_bytes().to_vec(),
            outputs,
        });
    }
    let mut candidate = Bip352ScanBlock {
        height,
        block_hash,
        tweaks,
        spent: Vec::new(),
    };
    attach_bip352_same_block_spends(block, &mut candidate)?;
    attach_bip352_prior_spends(block, &mut candidate, watch, earlier)?;
    Ok(candidate)
}

/// Add authenticated same-block spends for every receiver-independent BIP352
/// candidate output. The worker cannot tell which candidate belongs to this
/// wallet, so it reports all such spends; the unlocked wallet filters them
/// against its local BIP352 matches.
fn attach_bip352_same_block_spends(block: &Block, candidate: &mut Bip352ScanBlock) -> Result<()> {
    if candidate.block_hash != block.hash().to_string() || !candidate.spent.is_empty() {
        return Err(Error::Proof);
    }
    let mut outputs_by_txid = BTreeMap::<String, BTreeSet<u32>>::new();
    for tweak in &candidate.tweaks {
        let txid = Txid::from_display_hex(&tweak.txid).map_err(|_| Error::Proof)?;
        if txid.to_string() != tweak.txid {
            return Err(Error::Proof);
        }
        let Some(transaction) = block.transactions.iter().find(|tx| tx.txid == txid) else {
            return Err(Error::Proof);
        };
        let mut vouts = BTreeSet::new();
        for output in &tweak.outputs {
            let actual = transaction
                .outputs
                .get(output.vout as usize)
                .ok_or(Error::Proof)?;
            if !vouts.insert(output.vout)
                || actual.value_sats != output.value_sats
                || actual.script_pubkey.len() != 34
                || actual.script_pubkey[0] != 0x51
                || actual.script_pubkey[1] != 0x20
                || actual.script_pubkey[2..] != output.xonly_pubkey[..]
            {
                return Err(Error::Proof);
            }
        }
        if outputs_by_txid.insert(tweak.txid.clone(), vouts).is_some() {
            return Err(Error::Proof);
        }
    }

    let mut earlier_candidate_outputs = BTreeSet::<String>::new();
    for transaction in &block.transactions {
        let spending_txid = transaction.txid.to_string();
        for input in &transaction.inputs {
            let previous = &input.previous_output;
            if earlier_candidate_outputs
                .remove(&outpoint_id(&previous.txid.to_string(), previous.vout))
            {
                candidate.spent.push(Bip352SpentOutpoint {
                    txid: previous.txid.to_string(),
                    vout: previous.vout,
                    spending_txid: spending_txid.clone(),
                    spending_height: candidate.height,
                });
            }
        }
        if let Some(vouts) = outputs_by_txid.remove(&spending_txid) {
            for vout in vouts {
                earlier_candidate_outputs.insert(outpoint_id(&spending_txid, vout));
            }
        }
    }
    if !outputs_by_txid.is_empty() {
        return Err(Error::Proof);
    }
    candidate.spent.sort_by(|a, b| {
        (&a.txid, a.vout, &a.spending_txid).cmp(&(&b.txid, b.vout, &b.spending_txid))
    });
    Ok(())
}

/// Add spends of earlier wallet-known or batch candidate BIP352 outputs.
/// The replay state has already validated this block, so inputs referencing
/// these earlier outputs are branch-authenticated evidence.
fn attach_bip352_prior_spends(
    block: &Block,
    candidate: &mut Bip352ScanBlock,
    watch: &Watch,
    earlier: &[Bip352ScanBlock],
) -> Result<()> {
    if block.hash().to_string() != candidate.block_hash || candidate.height == 0 {
        return Err(Error::Proof);
    }
    let same_block: BTreeSet<_> = candidate
        .spent
        .iter()
        .map(|spent| outpoint_id(&spent.txid, spent.vout))
        .collect();
    let mut earlier_outputs = BTreeMap::new();
    for prior in earlier {
        if prior.height >= candidate.height {
            return Err(Error::Proof);
        }
        for tweak in &prior.tweaks {
            for output in &tweak.outputs {
                earlier_outputs
                    .entry(outpoint_id(&tweak.txid, output.vout))
                    .or_insert(prior.height);
            }
        }
    }
    for transaction in &block.transactions {
        let spending_txid = transaction.txid.to_string();
        for input in &transaction.inputs {
            let txid = input.previous_output.txid.to_string();
            let vout = input.previous_output.vout;
            let outpoint = outpoint_id(&txid, vout);
            if same_block.contains(&outpoint) {
                continue;
            }
            // Reorg scans must prefer branch-local evidence: `watch` still
            // describes receipts on the old tip, which can place this same
            // transaction at a later height than the replacement branch.
            let receipt_height = earlier_outputs
                .get(&outpoint)
                .copied()
                .or_else(|| watch.bip352_known.get(&outpoint).copied());
            let Some(receipt_height) = receipt_height else {
                continue;
            };
            if receipt_height >= candidate.height {
                return Err(Error::Proof);
            }
            candidate.spent.push(Bip352SpentOutpoint {
                txid,
                vout,
                spending_txid: spending_txid.clone(),
                spending_height: candidate.height,
            });
        }
    }
    candidate.spent.sort_by(|a, b| {
        (&a.txid, a.vout, &a.spending_txid).cmp(&(&b.txid, b.vout, &b.spending_txid))
    });
    if candidate
        .spent
        .windows(2)
        .any(|pair| pair[0].txid == pair[1].txid && pair[0].vout == pair[1].vout)
    {
        return Err(Error::Proof);
    }
    Ok(())
}

fn historical_bip352_cursor_matches(
    cursor: &Bip352ReplayCursor,
    watch: &Watch,
    range: Bip352ScanRange,
    base: &Anchor,
    history: &History,
) -> bool {
    cursor.version == 2
        && cursor.scan_id == range.scan_id
        && cursor.generation == watch.generation
        && cursor.source == watch.source
        && cursor.network_genesis == network_genesis()
        && cursor.from_height == range.from_height
        && cursor.through_height <= range.through_height
        && cursor.base == *base
        && cursor.state.height >= base.height
        && cursor.state.height <= range.through_height
        && history
            .anchor(cursor.state.height)
            .is_ok_and(|anchor| anchor == cursor.state)
        && cursor.pending.len() <= BIP352_HISTORICAL_BATCH_MAX_BLOCKS
        && cursor
            .pending
            .windows(2)
            .all(|pair| pair[0].height.checked_add(1) == Some(pair[1].height))
        && cursor.pending.first().is_none_or(|candidate| {
            candidate.height <= range.next_height && candidate.height > base.height
        })
        && cursor.pending.last().is_none_or(|candidate| {
            candidate.height <= range.through_height
                && (cursor.state.height == candidate.height
                    || cursor.state.height.checked_add(1) == Some(candidate.height))
        })
        && cursor.pending.iter().all(|candidate| {
            candidate.height > base.height
                && candidate.height <= range.through_height
                && history
                    .anchor(candidate.height)
                    .is_ok_and(|anchor| anchor.hash == candidate.block_hash)
        })
}

/// Replay full blocks against a separate UTXO state and publish bounded,
/// contiguous historical candidate batches. The live chainstate and wallet
/// anchor never move during this scan.
fn scan_historical_bip352<F>(
    root: &Path,
    watch: &mut Watch,
    status: &mut Status,
    history: &History,
    tip: u32,
    gate: &Gate,
    mut load_block: F,
) -> Result<()>
where
    F: FnMut(u32, u32, &mut std::collections::VecDeque<Vec<u8>>) -> Result<Block>,
{
    let range = watch.bip352_scan.ok_or(Error::Stale)?;
    if !range.historical || range.scan_id == [0; 16] || range.from_height == 0 {
        return Err(Error::Stale);
    }
    if range.next_height > range.through_height {
        return Ok(());
    }
    if !matches!(watch.source, Source::Blocks | Source::BlockApi)
        || range.through_height > watch.after.height
        || range.through_height > tip
        || range.next_height < range.from_height
    {
        return Err(Error::Stale);
    }
    let base = match &history.checkpoint {
        Some(checkpoint) => history.anchor(checkpoint.height())?,
        None => history.anchor(0)?,
    };
    if base.height >= range.from_height {
        return Err(Error::HistoricalNeedCoins);
    }

    let cursor_path = history.dir.join(BIP352_REPLAY_CURSOR_FILE);
    let mut cursor = if cursor_path.try_exists()? {
        let parsed =
            files::json::<Bip352ReplayCursor>(&cursor_path, BIP352_REPLAY_CURSOR_LIMIT).ok();
        parsed.filter(|saved| historical_bip352_cursor_matches(saved, watch, range, &base, history))
    } else {
        None
    };
    if cursor.is_none() {
        if cursor_path.try_exists()? {
            fs::remove_file(&cursor_path)?;
        }
        db::State::discard_bip352_replay(history)?;
    }
    let mut state =
        db::State::open_bip352_replay(root, history, &history.chain, range.from_height)?;
    let mut pending_block_bytes = std::collections::VecDeque::new();
    let cursor_state_ok = cursor.as_ref().is_some_and(|saved| {
        saved.state == *state.at()
            || saved.pending.last().is_some_and(|candidate| {
                candidate.height == state.at().height
                    && saved.state.height.checked_add(1) == Some(candidate.height)
            })
    });
    if cursor.is_some() && !cursor_state_ok {
        drop(state);
        db::State::discard_bip352_replay(history)?;
        if cursor_path.try_exists()? {
            fs::remove_file(&cursor_path)?;
        }
        cursor = None;
        state = db::State::open_bip352_replay(root, history, &history.chain, range.from_height)?;
    }
    let mut cursor = cursor.unwrap_or(Bip352ReplayCursor {
        version: 2,
        scan_id: range.scan_id,
        generation: watch.generation,
        source: watch.source,
        network_genesis: network_genesis(),
        from_height: range.from_height,
        through_height: range.through_height,
        base: base.clone(),
        state: state.at().clone(),
        pending: Vec::new(),
    });
    cursor.through_height = range.through_height;

    if let Some(last) = cursor.pending.last() {
        if state.at().height == last.height
            && cursor.state.height.checked_add(1) == Some(last.height)
        {
            // The replay DB commit landed after the last cursor save.
            cursor.state = state.at().clone();
            files::save(&cursor_path, &cursor)?;
        } else if state.at().height.checked_add(1) == Some(last.height) {
            // The candidate was durably recorded before its block was applied.
            let block = load_block(last.height, last.height, &mut pending_block_bytes)?;
            if block.hash() != history.hash(last.height)? {
                return Err(Error::Fork);
            }
            let recomputed = bip352_scan_block(
                &state,
                history,
                &block,
                last.height,
                watch,
                &cursor.pending[..cursor.pending.len() - 1],
            )?;
            if recomputed != *last {
                return Err(Error::Fork);
            }
            state.apply_on_chain(&history.chain, &block)?;
            cursor.state = state.at().clone();
            files::save(&cursor_path, &cursor)?;
        } else if state.at().height != cursor.state.height {
            return Err(Error::Stale);
        }
    }

    let prior_pending_len = cursor.pending.len();
    cursor
        .pending
        .retain(|candidate| candidate.height >= range.next_height);
    if !cursor.pending.is_empty()
        && cursor
            .pending
            .first()
            .is_none_or(|candidate| candidate.height != range.next_height)
    {
        return Err(Error::Stale);
    }
    if cursor.pending.len() != prior_pending_len {
        files::save(&cursor_path, &cursor)?;
    }

    let replay_to = range.next_height.saturating_sub(1);
    if cursor.pending.is_empty() && state.at().height > replay_to {
        drop(state);
        db::State::discard_bip352_replay(history)?;
        if cursor_path.try_exists()? {
            fs::remove_file(&cursor_path)?;
        }
        state = db::State::open_bip352_replay(root, history, &history.chain, range.from_height)?;
        cursor = Bip352ReplayCursor {
            version: 2,
            scan_id: range.scan_id,
            generation: watch.generation,
            source: watch.source,
            network_genesis: network_genesis(),
            from_height: range.from_height,
            through_height: range.through_height,
            base: base.clone(),
            state: state.at().clone(),
            pending: Vec::new(),
        };
    }

    if !cursor.pending.is_empty() && state.at().height < replay_to {
        return Err(Error::Stale);
    }

    let started = std::time::Instant::now();
    while state.at().height < replay_to && started.elapsed().as_secs() < 420 {
        check_environment(root, gate)?;
        let first = state.at().height.checked_add(1).ok_or(Error::Limit)?;
        let through = first.saturating_add(31).min(replay_to);
        for height in first..=through {
            gate.check()?;
            let block = load_block(height, through, &mut pending_block_bytes)?;
            if block.hash() != history.hash(height)? {
                return Err(Error::Fork);
            }
            state.apply_on_chain(&history.chain, &block)?;
            cursor.state = state.at().clone();
            cursor.pending.clear();
            files::save(&cursor_path, &cursor)?;
        }
        status.height = state.at().height;
        status.tip = range.through_height;
        status.update(
            root,
            format!(
                "Rebuilding local BIP352 state through block {} of {}.",
                state.at().height,
                replay_to
            ),
            true,
            false,
        )?;
    }
    if state.at().height < replay_to {
        return Ok(());
    }

    let mut pending_payload_bytes = serde_json::to_vec(&cursor.pending)
        .map_err(|_| Error::Limit)?
        .len();
    while cursor.pending.is_empty() || cursor.pending.len() < BIP352_HISTORICAL_BATCH_MAX_BLOCKS {
        if started.elapsed().as_secs() >= 420 || state.at().height >= range.chunk_through_height {
            break;
        }
        check_environment(root, gate)?;
        gate.check()?;
        let block_height = state.at().height.checked_add(1).ok_or(Error::Limit)?;
        if block_height > range.chunk_through_height {
            break;
        }
        let block = load_block(block_height, block_height, &mut pending_block_bytes)?;
        if block.hash() != history.hash(block_height)? {
            return Err(Error::Fork);
        }
        let candidate = bip352_scan_block(
            &state,
            history,
            &block,
            block_height,
            watch,
            &cursor.pending,
        )?;
        let candidate_bytes = serde_json::to_vec(&candidate)
            .map_err(|_| Error::Limit)?
            .len();
        let projected = if cursor.pending.is_empty() {
            candidate_bytes.saturating_add(2)
        } else {
            pending_payload_bytes
                .saturating_add(candidate_bytes)
                .saturating_add(1)
        };
        if projected > BIP352_HISTORICAL_BATCH_SOFT_BYTES {
            if cursor.pending.is_empty() {
                return Err(Error::Limit);
            }
            break;
        }
        cursor.pending.push(candidate);
        cursor.state = state.at().clone();
        files::save(&cursor_path, &cursor)?;
        state.apply_on_chain(&history.chain, &block)?;
        cursor.state = state.at().clone();
        files::save(&cursor_path, &cursor)?;
        pending_payload_bytes = projected;
    }
    if cursor.pending.is_empty() {
        return Ok(());
    }
    let block_height = cursor.pending.last().ok_or(Error::Stale)?.height;
    let batch_candidates = cursor.pending.clone();
    publish_historical_bip352(root, watch, &batch_candidates)?;
    let next_height = block_height.checked_add(1).ok_or(Error::Limit)?;
    cursor
        .pending
        .retain(|candidate| candidate.height >= next_height);
    cursor.through_height = watch
        .bip352_scan
        .map_or(cursor.through_height, |scan| scan.through_height);
    files::save(&cursor_path, &cursor)?;
    status.height = block_height;
    status.tip = watch
        .bip352_scan
        .map_or(block_height, |scan| scan.through_height);
    status.update(
        root,
        format!(
            "Scanned historical BIP352 blocks through {block_height} of {}.",
            status.tip
        ),
        true,
        false,
    )
}

fn verify_bip352_candidate_block(
    block: &Block,
    candidate: &Bip352ScanBlock,
    watch: &Watch,
    earlier: &[Bip352ScanBlock],
) -> Result<()> {
    let mut prior_receipts = watch.bip352_known.clone();
    for prior in earlier {
        if prior.height >= candidate.height {
            return Err(Error::Proof);
        }
        for tweak in &prior.tweaks {
            for output in &tweak.outputs {
                prior_receipts
                    .entry(outpoint_id(&tweak.txid, output.vout))
                    .or_insert(prior.height);
            }
        }
    }
    crate::validate_bip352_candidate_with_prior(candidate, &prior_receipts)?;
    let mut expected = candidate.clone();
    expected.spent.clear();
    attach_bip352_same_block_spends(block, &mut expected)?;
    attach_bip352_prior_spends(block, &mut expected, watch, earlier)?;
    if expected != *candidate {
        return Err(Error::Proof);
    }
    Ok(())
}

fn verify_reorg_bip_candidate(
    block: &Block,
    height: u32,
    candidates: &[Bip352ScanBlock],
    watch: &Watch,
) -> Result<()> {
    if let Ok(index) = candidates.binary_search_by_key(&height, |candidate| candidate.height) {
        verify_bip352_candidate_block(block, &candidates[index], watch, &candidates[..index])?;
    }
    Ok(())
}

fn full_block_batch_through(first: u32, tip: u32, range: Option<Bip352ScanRange>) -> Result<u32> {
    let normal_end = first.saturating_add(31).min(tip);
    let Some(range) =
        range.filter(|range| !range.historical && range.next_height <= range.through_height)
    else {
        return Ok(normal_end);
    };
    if range.next_height < first {
        // The chainstate has already passed an unaccepted BIP352 scan height.
        // Replaying from that height needs a dedicated historical scan state.
        return Err(Error::Stale);
    }
    if range.next_height == first {
        // One candidate block per envelope keeps the authenticated payload
        // bounded and lets the wallet advance its cursor exactly once.
        return Ok(first);
    }
    Ok(normal_end.min(range.next_height - 1))
}
fn check_environment(root: &Path, gate: &Gate) -> Result<()> {
    gate.check()?;
    db::budget(root, 8 * 1024 * 1024, false)
}

pub(super) fn electrum<S: Read + Write>(
    root: &Path,
    watch: &mut Watch,
    status: &mut Status,
    history: &mut History,
    rpc: &mut ElectrumClient<S>,
    gate: &Gate,
) -> Result<()> {
    let (tip, head) = rpc.subscribe_headers()?;
    if tip < history.height() || tip > 2_500_000 {
        return Err(Error::Fork);
    }
    status.tip = tip;
    while history.height() < tip {
        check_environment(root, gate)?;
        let next = history.height() + 1;
        let headers = rpc.get_headers(next, (tip - next + 1).min(2016))?;
        if headers.is_empty() {
            return Err(Error::Stale);
        }
        history.extend(&headers)?;
        status.update(
            root,
            format!("Checked {} of {tip} block headers.", history.height()),
            true,
            false,
        )?;
    }
    if history.hash(tip)? != head.hash() {
        return Err(Error::Fork);
    }
    let mut transactions = BTreeMap::<Txid, u32>::new();
    let mut total_history_entries = 0usize;
    let history_response_bytes_start = rpc.received_bytes();
    for (i, script) in watch.scripts.keys().enumerate() {
        gate.check()?;
        let bytes = hex::decode(script).map_err(|_| Error::Stale)?;
        let entries = rpc.script_history(&bytes)?;
        account_history_entries(&mut total_history_entries, entries.len())?;
        check_history_response_bytes(history_response_bytes_start, rpc.received_bytes())?;
        for entry in entries {
            // An unconfirmed reply must never become spendable.
            if entry.height <= 0 {
                continue;
            }
            let h = u32::try_from(entry.height).map_err(|_| Error::Limit)?;
            if h > tip || history.chain.at_height(h).is_none() {
                return Err(Error::Stale);
            }
            if transactions
                .insert(entry.txid, h)
                .is_some_and(|prior| prior != h)
            {
                return Err(Error::Proof);
            }
            if transactions.len() > MAX_EVENTS {
                return Err(Error::Limit);
            }
        }
        if i % 10 == 0 {
            status.update(
                root,
                format!("Checking address {}/{}.", i + 1, watch.scripts.len()),
                true,
                false,
            )?;
        }
    }
    // Sort by block position so an in-block spend follows its parent even
    // if the endpoint answered script histories in a different order.
    let mut ordered = BTreeMap::new();
    for (id, h) in transactions {
        gate.check()?;
        let proof = rpc.get_merkle(id, h)?;
        if proof.txid != id
            || !proof.verify(&history.chain.at_height(h).ok_or(Error::Proof)?.header)
        {
            return Err(Error::Proof);
        }
        if ordered.insert((h, proof.transaction_index), id).is_some() {
            return Err(Error::Proof);
        }
    }
    let mut matches = Matcher::new(watch, true);
    for ((height, _), id) in ordered {
        gate.check()?;
        matches.transaction(&rpc.get_transaction(id)?, height)?;
    }
    // Reject an unstable view. Never publish a mixed pre-/post-reorg scan.
    let (final_height, final_header) = rpc.subscribe_headers()?;
    if final_height != tip || final_header != head {
        return Err(Error::Stale);
    }
    let batch = outcome(watch, history, tip, tip, matches.events, true)?;
    publish_progress(root, watch, status, batch)
}

pub(super) type Peer = P2pClient<Box<dyn Duplex>>;
pub(super) fn connect(router: &mut Router, role: Role, host: &Option<String>) -> Result<Peer> {
    let name = host.as_deref().ok_or(Error::Config)?;
    let mut peer = P2pClient::new(router.bitcoin_peer(role, name)?, Network::active())?;
    peer.handshake(getrandom::u64().map_err(|_| Error::Config)?, time() as i64)?;
    Ok(peer)
}
/// Keep at most four serialized blocks pending on mobile. Parsing one at a
/// time avoids retaining several expanded transaction trees simultaneously.
/// The peer client returns the checked, ordered set regardless of wire order.
pub(super) fn fetch(
    peer: &mut Peer,
    history: &History,
    first: u32,
    through: u32,
) -> Result<std::collections::VecDeque<Vec<u8>>> {
    fetch_from_chain(peer, &history.chain, first, through)
}

fn fetch_from_chain(
    peer: &mut Peer,
    headers: &chain::headers::HeaderChain,
    first: u32,
    through: u32,
) -> Result<std::collections::VecDeque<Vec<u8>>> {
    let last = through.min(first.saturating_add(3));
    if first > last || headers.at_height(last).is_none() {
        return Err(Error::Fork);
    }
    let requested = (first..=last)
        .map(|height| {
            headers
                .at_height(height)
                .map(|entry| entry.hash)
                .ok_or(Error::Fork)
        })
        .collect::<Result<Vec<_>>>()?;
    Ok(peer.get_blocks_bytes(&requested)?.into())
}

struct HeaderSync {
    tip: u32,
    reorg: Option<chain::headers::HeaderChain>,
    fork: Option<Anchor>,
}

fn header_locator(chain: &chain::headers::HeaderChain) -> Vec<Hash256> {
    let mut locator = Vec::new();
    let mut height = chain.tip().height;
    let mut step = 1u32;
    loop {
        if let Some(entry) = chain.at_height(height) {
            locator.push(entry.hash);
        }
        if height == chain.base_height() {
            break;
        }
        if locator.len() > 10 {
            step = step.saturating_mul(2);
        }
        height = height.saturating_sub(step).max(chain.base_height());
    }
    locator
}

fn locator_common_height(
    chain: &chain::headers::HeaderChain,
    locator: &[Hash256],
    previous: Hash256,
) -> Result<u32> {
    chain
        .iter()
        .find(|entry| entry.hash == previous && locator.contains(&entry.hash))
        .map(|entry| entry.height)
        .ok_or(Error::Fork)
}

fn finish_header_candidate(
    active: &chain::headers::HeaderChain,
    candidate: chain::headers::HeaderChain,
) -> Result<HeaderSync> {
    let tip = candidate.tip().height;
    let limit = active.tip().height.min(candidate.tip().height);
    let fork = (active.base_height()..=limit)
        .rev()
        .find_map(|height| {
            let old = active.at_height(height)?;
            let new = candidate.at_height(height)?;
            (old.hash == new.hash).then(|| Anchor {
                height,
                hash: old.hash.to_string(),
            })
        })
        .ok_or(Error::Fork)?;
    let mut selected = active.clone();
    if selected.adopt_if_more_work(candidate)? {
        Ok(HeaderSync {
            tip,
            reorg: Some(selected),
            fork: Some(fork),
        })
    } else {
        Ok(HeaderSync {
            tip: active.tip().height,
            reorg: None,
            fork: None,
        })
    }
}

#[cfg(test)]
mod history_budget_tests {
    use super::*;

    #[test]
    fn aggregate_electrum_history_budget_is_bounded_and_checked() {
        let mut total = MAX_TOTAL_HISTORY_ENTRIES - 1;
        assert!(account_history_entries(&mut total, 1).is_ok());
        assert_eq!(total, MAX_TOTAL_HISTORY_ENTRIES);

        assert!(matches!(
            account_history_entries(&mut total, 1),
            Err(Error::Limit)
        ));
        assert_eq!(total, MAX_TOTAL_HISTORY_ENTRIES);

        let mut overflow = usize::MAX;
        assert!(matches!(
            account_history_entries(&mut overflow, 1),
            Err(Error::Limit)
        ));
        assert_eq!(overflow, usize::MAX);

        assert!(check_history_response_bytes(10, 10 + MAX_TOTAL_HISTORY_RESPONSE_BYTES).is_ok());
        assert!(matches!(
            check_history_response_bytes(10, 11 + MAX_TOTAL_HISTORY_RESPONSE_BYTES),
            Err(Error::Limit)
        ));
        assert!(matches!(
            check_history_response_bytes(11, 10),
            Err(Error::Limit)
        ));
    }
}

fn headers(
    root: &Path,
    status: &mut Status,
    history: &mut History,
    peer: &mut Peer,
    gate: &Gate,
) -> Result<HeaderSync> {
    let mut active = history.chain.clone();
    let mut candidate: Option<chain::headers::HeaderChain> = None;
    loop {
        check_environment(root, gate)?;
        let locator_chain = candidate.as_ref().unwrap_or(&history.chain);
        let locator = header_locator(locator_chain);
        peer.request_headers(&locator, Hash256::ZERO)?;
        let headers = peer.read_headers()?;
        if headers.is_empty() {
            if let Some(candidate) = candidate {
                return finish_header_candidate(&active, candidate);
            }
            break;
        }
        if candidate.is_none() && headers[0].previous_block == history.chain.tip().hash {
            history.extend(&headers)?;
            active = history.chain.clone();
            status.update(
                root,
                format!("Verified {} proof-of-work headers.", history.height()),
                true,
                false,
            )?;
            if headers.len() < 2000 {
                break;
            }
            continue;
        }
        let common_height =
            locator_common_height(locator_chain, &locator, headers[0].previous_block)?;
        let next = locator_chain.fork_from_common_ancestor(common_height, &headers, time())?;
        candidate = Some(next);
        status.update(
            root,
            format!(
                "Validated competing headers through block {}.",
                candidate.as_ref().ok_or(Error::Fork)?.tip().height
            ),
            true,
            false,
        )?;
        if headers.len() < 2000 {
            return finish_header_candidate(&active, candidate.take().ok_or(Error::Fork)?);
        }
    }
    status.tip = history.height();
    Ok(HeaderSync {
        tip: history.height(),
        reorg: None,
        fork: None,
    })
}

fn api_headers(
    root: &Path,
    status: &mut Status,
    history: &History,
    api: &Provider,
    router: &mut Router,
    gate: &Gate,
) -> Result<HeaderSync> {
    let tip = api.block_tip(router)?;
    if tip > 2_500_000 {
        return Err(Error::Fork);
    }
    let local_tip = history.height();
    let base = history
        .checkpoint
        .as_ref()
        .map_or(0, |checkpoint| checkpoint.height());
    let remote_hash = |height: u32, router: &mut Router| -> Result<Hash256> {
        Hash256::from_display_hex(&api.block_hash(router, height)?).map_err(Into::into)
    };
    if tip >= local_tip && remote_hash(local_tip, router)? == history.chain.tip().hash {
        return Ok(HeaderSync {
            tip,
            reorg: None,
            fork: None,
        });
    }
    if tip < local_tip && remote_hash(tip, router)? == history.hash(tip)? {
        return Err(Error::Fork);
    }
    if tip < base || remote_hash(base, router)? != history.hash(base)? {
        return Err(Error::Fork);
    }

    let mut low = base;
    let mut high = tip.min(local_tip);
    while low < high {
        let middle = low + (high - low).div_ceil(2);
        if remote_hash(middle, router)? == history.hash(middle)? {
            low = middle;
        } else {
            high = middle - 1;
        }
    }
    if low >= tip {
        return Err(Error::Fork);
    }
    let mut candidate = history.chain.fork_from_common_ancestor(low, &[], time())?;
    for height in low + 1..=tip {
        check_environment(root, gate)?;
        let reported = remote_hash(height, router)?;
        let block = Block::parse(&api.block_bytes(router, &reported.to_string())?)?;
        if block.hash() != reported {
            return Err(Error::Proof);
        }
        candidate.append(block.header, time())?;
        if height.is_multiple_of(2016) {
            status.update(
                root,
                format!("Validated competing provider headers through block {height} of {tip}."),
                true,
                false,
            )?;
        }
    }
    let selected = finish_header_candidate(&history.chain, candidate)?;
    if selected.reorg.is_none() {
        return Err(Error::Fork);
    }
    Ok(selected)
}

fn fetch_asset(
    fetch: &mut impl FnMut(Asset, u64, u32) -> Result<(u64, Vec<u8>)>,
    asset: Asset,
    gate: &Gate,
) -> Result<Vec<u8>> {
    let mut file_size = None;
    let mut offset = 0u64;
    let mut bytes = Vec::new();
    loop {
        gate.check()?;
        let (reported_size, chunk) = fetch(asset, offset, CHUNK)?;
        if !asset.length_ok(reported_size) || file_size.is_some_and(|known| known != reported_size)
        {
            return Err(Error::Proof);
        }
        file_size = Some(reported_size);
        if offset >= reported_size {
            return Err(Error::Proof);
        }
        let expected = (reported_size - offset).min(u64::from(CHUNK)) as usize;
        if chunk.len() != expected {
            return Err(Error::Proof);
        }
        bytes
            .try_reserve_exact(chunk.len())
            .map_err(|_| Error::Budget)?;
        bytes.extend_from_slice(&chunk);
        offset = offset.checked_add(chunk.len() as u64).ok_or(Error::Limit)?;
        if offset == reported_size {
            return Ok(bytes);
        }
    }
}

/// Retrieve the public fixed-name header asset in CHUNK-sized ranges. The
/// asset includes genesis; every later header is checked and appended through
/// History before any dependent block or proof is processed.
fn friend_headers(
    root: &Path,
    status: &mut Status,
    history: &mut History,
    gate: &Gate,
    fetch: &mut impl FnMut(Asset, u64, u32) -> Result<(u64, Vec<u8>)>,
) -> Result<u32> {
    let mut total = None;
    let mut offset = 0u64;
    let mut carry = Vec::with_capacity(79 + CHUNK as usize);
    let mut append = Vec::with_capacity(2016);
    let mut seen = 0u32;
    let mut appended_through = history.height();
    loop {
        check_environment(root, gate)?;
        let (reported_size, chunk) = fetch(Asset::Headers, offset, CHUNK)?;
        if !Asset::Headers.length_ok(reported_size)
            || total.is_some_and(|known| known != reported_size)
            || reported_size > history::MAX_HEADERS_BYTES
        {
            return Err(Error::Proof);
        }
        total = Some(reported_size);
        if offset >= reported_size {
            return Err(Error::Proof);
        }
        let expected = (reported_size - offset).min(u64::from(CHUNK)) as usize;
        if chunk.len() != expected {
            return Err(Error::Proof);
        }
        offset = offset.checked_add(chunk.len() as u64).ok_or(Error::Limit)?;
        carry.try_reserve(chunk.len()).map_err(|_| Error::Budget)?;
        carry.extend_from_slice(&chunk);
        let (records, remainder) = carry.as_chunks::<80>();
        let complete_len = records.len() * 80;
        for record in records {
            let header = chain::headers::BlockHeader::parse(record)?;
            let height = seen;
            if height == 0 {
                if header != chain::headers::BlockHeader::active_genesis() {
                    return Err(Error::Fork);
                }
            } else if height <= history.height() {
                if let Some(existing) = history.chain.at_height(height) {
                    if existing.header != header {
                        return Err(Error::Fork);
                    }
                } else if height == history.height() {
                    return Err(Error::Fork);
                }
            } else {
                if height != appended_through.checked_add(1).ok_or(Error::Limit)? {
                    return Err(Error::Fork);
                }
                append.push(header);
                appended_through = height;
                if append.len() == 2016 {
                    history.extend(&append)?;
                    append.clear();
                    status.update(
                        root,
                        format!("Validated {} archive headers.", history.height()),
                        true,
                        false,
                    )?;
                }
            }
            seen = seen.checked_add(1).ok_or(Error::Limit)?;
        }
        if complete_len != 0 {
            carry = remainder.to_vec();
        }
        if offset == reported_size {
            break;
        }
    }
    let file_size = total.ok_or(Error::Proof)?;
    if !carry.is_empty() || u64::from(seen) != file_size / 80 {
        return Err(Error::Proof);
    }
    if !append.is_empty() {
        history.extend(&append)?;
    }
    let tip = seen.checked_sub(1).ok_or(Error::Proof)?;
    if appended_through != tip || history.height() != tip {
        return Err(Error::Fork);
    }
    status.tip = tip;
    Ok(tip)
}

/// Alternate archive-backed retrieval for full-block and proof-backed scans.
/// The callback is range bounded by the Harbor archive CHUNK contract. No
/// source or assurance mode is changed if any returned file fails validation.
pub(super) fn friend(
    root: &Path,
    watch: &mut Watch,
    status: &mut Status,
    history: &mut History,
    cfg: &Settings,
    gate: &Gate,
    fetch: &mut impl FnMut(Asset, u64, u32) -> Result<(u64, Vec<u8>)>,
) -> Result<()> {
    if cfg.source != watch.source || !matches!(cfg.source, Source::Blocks | Source::Accumulator) {
        return Err(Error::Config);
    }
    check_environment(root, gate)?;
    let tip = friend_headers(root, status, history, gate, fetch)?;
    match cfg.source {
        Source::Blocks => friend_blocks(root, watch, status, history, tip, gate, fetch),
        Source::Accumulator => {
            accumulator::friend_scan(root, watch, status, history, tip, gate, fetch)
        }
        _ => Err(Error::Config),
    }
}

fn friend_blocks(
    root: &Path,
    watch: &mut Watch,
    status: &mut Status,
    history: &mut History,
    tip: u32,
    gate: &Gate,
    fetch: &mut impl FnMut(Asset, u64, u32) -> Result<(u64, Vec<u8>)>,
) -> Result<()> {
    check_environment(root, gate)?;
    if watch.bip352_scan.is_some_and(|range| {
        range.historical && range.next_height <= range.through_height && watch.after.height == tip
    }) && watch.after == history.anchor(tip)?
    {
        return scan_historical_bip352(root, watch, status, history, tip, gate, |height, _, _| {
            let bytes = fetch_asset(fetch, Asset::Block(height), gate)?;
            Block::parse(&bytes).map_err(Into::into)
        });
    }
    let mut state = db::State::open(root, history)?;
    if state.at().height < watch.after.height || state.at().height > tip {
        return Err(Error::Fork);
    }
    if watch.bip352_scan.is_some_and(|range| {
        !range.historical
            && range.next_height <= range.through_height
            && range.next_height <= state.at().height
    }) {
        return Err(Error::Stale);
    }
    let discovery = history.dir.join("discovery-v1.json");
    let scope = (watch.generation, watch.window);
    let same_scope =
        discovery.try_exists()? && files::json::<([u8; 16], [u32; 4])>(&discovery, 1024)? == scope;
    let mut published = false;
    if state.at() != &watch.after || (!same_scope && state.at().height > 0) {
        let batch = outcome(
            watch,
            history,
            state.at().height,
            tip,
            state.matches(watch)?,
            true,
        )?;
        publish_progress(root, watch, status, batch)?;
        published = true;
    }
    files::save(&discovery, &scope)?;
    let start = std::time::Instant::now();
    while state.at().height < tip && start.elapsed().as_secs() < 420 {
        check_environment(root, gate)?;
        let first = state.at().height + 1;
        let scan_range = watch.bip352_scan.filter(|range| !range.historical);
        let through = full_block_batch_through(first, tip, scan_range)?;
        let mut matches = Matcher::new(watch, false);
        let mut candidate_batch = None;
        for height in first..=through {
            gate.check()?;
            let bytes = fetch_asset(fetch, Asset::Block(height), gate)?;
            let block = Block::parse(&bytes)?;
            if block.hash() != history.hash(height)? {
                return Err(Error::Fork);
            }
            let candidate = if scan_range
                .is_some_and(|range| range.next_height == height && height <= range.through_height)
            {
                Some(bip352_scan_block(
                    &state,
                    history,
                    &block,
                    height,
                    watch,
                    &[],
                )?)
            } else {
                None
            };
            matches.block(&block, height)?;
            if let Some(candidate) = candidate {
                let candidates = vec![candidate];
                let batch = outcome(
                    watch,
                    history,
                    height,
                    tip,
                    std::mem::take(&mut matches.events),
                    false,
                )?;
                ensure_bip352_envelope_budget(&batch, &candidates)?;
                candidate_batch = Some((batch, candidates));
            }
            state.apply(history, &block)?;
            if start.elapsed().as_secs() >= 420 {
                break;
            }
        }
        if let Some((batch, candidates)) = candidate_batch {
            publish_progress_with_bip352(root, watch, status, batch, &candidates)?;
            return Ok(());
        }
        let batch = outcome(
            watch,
            history,
            state.at().height,
            tip,
            matches.events,
            false,
        )?;
        publish_progress(root, watch, status, batch)?;
        published = true;
    }
    if !published {
        let batch = outcome(watch, history, state.at().height, tip, vec![], false)?;
        publish_progress(root, watch, status, batch)?;
    }
    Ok(())
}
pub(super) fn filters(
    root: &Path,
    watch: &mut Watch,
    status: &mut Status,
    history: &mut History,
    cfg: &Settings,
    router: &mut Router,
    gate: &Gate,
) -> Result<()> {
    if !super::ready(cfg) || cfg.source != wallet_state::Source::Filters {
        return Err(Error::Config);
    }
    let (mut blocks, tip, mut primary, mut check) = if cfg.discover_filters {
        status.update(root, "Finding a block peer through Tor…", true, false)?;
        let mut selected = super::discovery::discover_block(router, cfg.discover_filters)?;
        if reorg_replay_pending(history)? {
            let input = BlockInput::PeerRef(&mut selected.client);
            validated_blocks(root, watch, status, history, input, gate)?;
            if reorg_replay_pending(history)? {
                return Ok(());
            }
        }
        let mut recoveries = 0;
        loop {
            let sync = headers(root, status, history, &mut selected.client, gate)?;
            if sync.reorg.is_none() {
                break;
            }
            let mut input = BlockInput::PeerRef(&mut selected.client);
            if !recover_reorg_candidate(root, watch, status, history, sync, &mut input, gate)? {
                return Ok(());
            }
            recoveries += 1;
            if recoveries == 2 {
                return Ok(());
            }
        }
        let tip = history.height();
        status.tip = tip;
        gate.check()?;
        status.update(
            root,
            "Finding two independent filter connections…",
            true,
            false,
        )?;
        let (primary, check) = selected.filter_pair(router)?;
        (selected.client, tip, primary, check)
    } else {
        let mut blocks = connect(router, Role::Block, &cfg.block_peer)?;
        if reorg_replay_pending(history)? {
            let input = BlockInput::PeerRef(&mut blocks);
            validated_blocks(root, watch, status, history, input, gate)?;
            if reorg_replay_pending(history)? {
                return Ok(());
            }
        }
        let mut recoveries = 0;
        loop {
            let sync = headers(root, status, history, &mut blocks, gate)?;
            if sync.reorg.is_none() {
                break;
            }
            let mut input = BlockInput::PeerRef(&mut blocks);
            if !recover_reorg_candidate(root, watch, status, history, sync, &mut input, gate)? {
                return Ok(());
            }
            recoveries += 1;
            if recoveries == 2 {
                return Ok(());
            }
        }
        let tip = history.height();
        status.tip = tip;
        let primary = connect(router, Role::Filters(0), &cfg.filter_peer)?;
        let check = connect(router, Role::Filters(1), &cfg.filter_check)?;
        (blocks, tip, primary, check)
    };
    let mut filter_tip = Hash256::ZERO;
    let mut begin = 0;
    if let Some(cp) = &history.checkpoint {
        filter_tip = cp.commitments().filter.ok_or(Error::Config)?;
        begin = cp.height() + 1;
    }
    // Store only the rolling filter header; never retain filters or a mempool.
    // Resuming a filter chain is safe only for the exact script window
    // that was scanned. A restored gap may cover older transactions.
    let progress = history.dir.join("filters-v2.json");
    type Resume = (Anchor, String, [u8; 16], [u32; 4]);
    let mut rescan = watch.after.height >= begin.max(1);
    if progress.try_exists()? {
        let (anchor, digest, generation, window): Resume = files::json(&progress, 1024)?;
        if anchor == watch.after && generation == watch.generation && window == watch.window {
            begin = anchor.height + 1;
            filter_tip = Hash256::from_display_hex(&digest)?;
            rescan = false;
        }
    }
    let snapshot = watch.clone();
    let mut matches = Matcher::new(&snapshot, rescan);
    let elements = watch
        .scripts
        .keys()
        .map(|s| hex::decode(s).map_err(|_| Error::Stale))
        .collect::<Result<Vec<_>>>()?;
    let mut published = false;
    while begin <= tip {
        check_environment(root, gate)?;
        let end = (begin + 499).min(tip);
        let stop = history.hash(end)?;
        let cf = primary.get_cfheaders(begin, stop)?;
        let other = check.get_cfheaders(begin, stop)?;
        if cf != other
            || cf.previous_filter_header != filter_tip
            || cf.stop_hash != stop
            || cf.filter_hashes.len() != (end - begin + 1) as usize
        {
            return Err(Error::Disagree);
        }
        let start_scan = if rescan {
            begin.max(1)
        } else {
            begin.max(watch.after.height + 1)
        }
        .max(watch.birthday);
        if start_scan <= end {
            primary.request_compact_filters(start_scan, stop)?;
        }
        for (i, hash) in cf.filter_hashes.iter().enumerate() {
            let h = begin + i as u32;
            filter_tip = filter_header(*hash, filter_tip);
            if h < start_scan {
                continue;
            }
            gate.check()?;
            let block_hash = history.hash(h)?;
            let response = primary.read_compact_filter(block_hash)?;
            if response.filter.filter_hash() != *hash {
                return Err(Error::Proof);
            }
            if response
                .filter
                .match_any(elements.iter().map(Vec::as_slice))?
            {
                let block = blocks.get_block(block_hash)?;
                if block.header != history.chain.at_height(h).ok_or(Error::Fork)?.header {
                    return Err(Error::Fork);
                }
                matches.block(&block, h)?;
            }
        }
        if end >= watch.after.height {
            let batch = outcome(
                watch,
                history,
                end,
                tip,
                std::mem::take(&mut matches.events),
                rescan,
            )?;
            publish_progress(root, watch, status, batch)?;
            published = true;
            rescan = false;
            files::save(
                &progress,
                &(
                    &watch.after,
                    filter_tip.to_string(),
                    watch.generation,
                    watch.window,
                ),
            )?;
        }
        begin = end + 1;
    }
    if !published {
        let batch = outcome(watch, history, tip, tip, vec![], false)?;
        publish_progress(root, watch, status, batch)?;
    }
    Ok(())
}

pub(super) fn blocks(
    root: &Path,
    watch: &mut Watch,
    status: &mut Status,
    history: &mut History,
    cfg: &Settings,
    router: &mut Router,
    gate: &Gate,
) -> Result<()> {
    let input = match watch.source {
        Source::Blocks => BlockInput::Peer(connect(router, Role::Block, &cfg.block_peer)?),
        Source::BlockApi => BlockInput::Api(
            Provider::parse(cfg.block_api.as_deref().ok_or(Error::Config)?)?,
            router,
        ),
        _ => return Err(Error::Config),
    };
    validated_blocks(root, watch, status, history, input, gate)
}

/// Explicit peer connections have no access to a Tor router, Electrum
/// client, mempool or broadcast API. They feed the same consensus path.
pub(super) fn personal_blocks(
    root: &Path,
    watch: &mut Watch,
    status: &mut Status,
    history: &mut History,
    socket: Box<dyn Duplex>,
    gate: &Gate,
) -> Result<()> {
    if watch.source != Source::Blocks {
        return Err(Error::Config);
    }
    check_environment(root, gate)?;
    let mut peer = P2pClient::new(socket, Network::active())?;
    peer.handshake(getrandom::u64().map_err(|_| Error::Config)?, time() as i64)?;
    validated_blocks(root, watch, status, history, BlockInput::Peer(peer), gate)
}

enum BlockInput<'a> {
    Peer(Peer),
    PeerRef(&'a mut Peer),
    Api(Provider, &'a mut Router),
    #[cfg(all(test, feature = "regtest"))]
    Fixture(&'a BTreeMap<u32, Block>),
}

fn bip352_known_digest(watch: &Watch) -> Result<String> {
    if watch.bip352_known.len() > MAX_EVENTS {
        return Err(Error::Limit);
    }
    for (outpoint, height) in &watch.bip352_known {
        let decoded = hex::decode(outpoint).map_err(|_| Error::Stale)?;
        if outpoint.len() != 64
            || hex::encode(decoded) != *outpoint
            || *height == 0
            || *height > watch.after.height
        {
            return Err(Error::Stale);
        }
    }
    let bytes = serde_json::to_vec(&watch.bip352_known).map_err(|_| Error::Limit)?;
    Ok(hex::encode(Sha256::digest(bytes)))
}

fn bip352_receipts_through(watch: &Watch, height: u32) -> Result<u32> {
    u32::try_from(
        watch
            .bip352_known
            .values()
            .filter(|received_height| **received_height <= height)
            .count(),
    )
    .map_err(|_| Error::Limit)
}

fn network_genesis() -> String {
    Network::active().params().genesis_hash.to_string()
}

fn cursor_binding_matches(
    cursor: &ReorgCursor,
    candidate: &chain::headers::HeaderChain,
    watch: &Watch,
    replay_start: &Anchor,
    target: &Anchor,
    persisted_base: u32,
    known_digest: &str,
) -> bool {
    cursor.version == 1
        && cursor.old_tip == watch.after
        && cursor.fork == *replay_start
        && cursor.target == *target
        && cursor.generation == watch.generation
        && cursor.window == watch.window
        && cursor.source == watch.source
        && cursor.network_genesis == network_genesis()
        && cursor.bip352_known_digest == known_digest
        && cursor.anchor.height >= persisted_base
        && cursor.anchor.height <= replay_start.height
        && cursor.log_bytes <= REORG_BIP_LOG_LIMIT
        && candidate
            .at_height(cursor.anchor.height)
            .is_some_and(|entry| entry.hash.to_string() == cursor.anchor.hash)
        && bip352_receipts_through(watch, cursor.anchor.height)
            .is_ok_and(|expected| expected == cursor.seen_receipts)
}

fn reorg_cursor(
    watch: &Watch,
    replay_start: &Anchor,
    target: &Anchor,
    base: Anchor,
    known_digest: &str,
) -> ReorgCursor {
    ReorgCursor {
        version: 1,
        old_tip: watch.after.clone(),
        fork: replay_start.clone(),
        target: target.clone(),
        anchor: base,
        generation: watch.generation,
        window: watch.window,
        source: watch.source,
        network_genesis: network_genesis(),
        bip352_known_digest: known_digest.to_owned(),
        seen_receipts: 0,
        log_bytes: 0,
    }
}

fn parse_reorg_cursor(path: &Path) -> Result<Option<ReorgCursor>> {
    if !path.try_exists()? {
        return Ok(None);
    }
    if fs::metadata(path)?.len() > 4096 {
        return Ok(None);
    }
    let bytes = fs::read(path)?;
    if bytes.len() > 4096 {
        return Ok(None);
    }
    Ok(serde_json::from_slice(&bytes).ok())
}

fn load_reorg_bip_spent(
    path: &Path,
    cursor: &ReorgCursor,
    watch: &Watch,
) -> Result<Option<BTreeSet<String>>> {
    if cursor.log_bytes > REORG_BIP_LOG_LIMIT {
        return Ok(None);
    }
    if path.try_exists()? && fs::metadata(path)?.len() > REORG_BIP_LOG_LIMIT {
        return Ok(None);
    }
    let bytes = match fs::read(path) {
        Ok(bytes) => bytes,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound && cursor.log_bytes == 0 => {
            Vec::new()
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(error.into()),
    };
    let committed = usize::try_from(cursor.log_bytes).map_err(|_| Error::Limit)?;
    if bytes.len() < committed {
        return Ok(None);
    }
    if bytes.len() > committed {
        let file = OpenOptions::new().write(true).open(path)?;
        file.set_len(cursor.log_bytes)?;
        file.sync_all()?;
    }
    let prefix = &bytes[..committed];
    if !prefix.is_empty() && !prefix.ends_with(b"\n") {
        return Ok(None);
    }
    let mut spent = BTreeSet::new();
    for line in prefix
        .split(|byte| *byte == b'\n')
        .filter(|line| !line.is_empty())
    {
        let record: ReorgBipSpent = match serde_json::from_slice(line) {
            Ok(record) => record,
            Err(_) => return Ok(None),
        };
        let txid = match Txid::from_display_hex(&record.txid) {
            Ok(txid) => txid,
            Err(_) => return Ok(None),
        };
        let spending_txid = match Txid::from_display_hex(&record.spending_txid) {
            Ok(txid) => txid,
            Err(_) => return Ok(None),
        };
        let outpoint = outpoint_id(&record.txid, record.vout);
        let Some(received_height) = watch.bip352_known.get(&outpoint) else {
            return Ok(None);
        };
        if txid.to_string() != record.txid
            || spending_txid.to_string() != record.spending_txid
            || record.spending_txid == record.txid
            || *received_height > record.height
            || record.height > cursor.anchor.height
            || !spent.insert(outpoint)
        {
            return Ok(None);
        }
    }
    Ok(Some(spent))
}

/// Find known BIP352 receipts made or spent by this validated candidate block.
/// The active branch itself remains the authority; the cursor only lets a
/// resumed rebuild continue from its last durable block.
fn reorg_bip_block(
    watch: &Watch,
    block: &Block,
    height: u32,
    spent: &BTreeSet<String>,
) -> Result<(u32, Vec<ReorgBipSpent>)> {
    let mut created = BTreeSet::new();
    let mut new_spends = BTreeMap::<String, ReorgBipSpent>::new();
    let mut receipts = 0u32;
    for transaction in &block.transactions {
        let spending_txid = transaction.txid.to_string();
        for input in &transaction.inputs {
            let previous = &input.previous_output;
            let txid = previous.txid.to_string();
            let outpoint = outpoint_id(&txid, previous.vout);
            let in_this_block =
                watch.bip352_known.get(&outpoint) == Some(&height) && created.contains(&outpoint);
            let from_earlier_block = watch
                .bip352_known
                .get(&outpoint)
                .is_some_and(|received_height| *received_height < height);
            if (in_this_block || from_earlier_block) && !spent.contains(&outpoint) {
                new_spends.entry(outpoint.clone()).or_insert(ReorgBipSpent {
                    height,
                    txid,
                    vout: previous.vout,
                    spending_txid: spending_txid.clone(),
                });
            }
        }
        for (vout, _) in transaction.outputs.iter().enumerate() {
            let vout = u32::try_from(vout).map_err(|_| Error::Limit)?;
            let outpoint = outpoint_id(&spending_txid, vout);
            if watch.bip352_known.get(&outpoint) == Some(&height) {
                if spent.contains(&outpoint) || !created.insert(outpoint) {
                    return Err(Error::Fork);
                }
                receipts = receipts.checked_add(1).ok_or(Error::Limit)?;
            }
        }
    }
    Ok((receipts, new_spends.into_values().collect()))
}

fn append_reorg_bip_spends(
    path: &Path,
    current_len: u64,
    records: &[ReorgBipSpent],
) -> Result<u64> {
    if records.is_empty() {
        return Ok(current_len);
    }
    let mut bytes = Vec::new();
    for record in records {
        bytes.extend(serde_json::to_vec(record).map_err(|_| Error::Limit)?);
        bytes.push(b'\n');
    }
    let next_len = current_len
        .checked_add(u64::try_from(bytes.len()).map_err(|_| Error::Limit)?)
        .ok_or(Error::Limit)?;
    if next_len > REORG_BIP_LOG_LIMIT {
        return Err(Error::Limit);
    }
    let mut options = OpenOptions::new();
    options.create(true).append(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut file = options.open(path)?;
    if file.metadata()?.len() != current_len {
        return Err(Error::Stale);
    }
    file.write_all(&bytes)?;
    file.sync_all()?;
    Ok(next_len)
}

fn reorg_bip_unspent(
    watch: &Watch,
    cursor: &ReorgCursor,
    spent: &BTreeSet<String>,
) -> Result<BTreeSet<String>> {
    if cursor.anchor != cursor.fork
        || bip352_receipts_through(watch, cursor.fork.height)? != cursor.seen_receipts
    {
        return Err(Error::Fork);
    }
    let mut unspent = BTreeSet::new();
    for (outpoint, height) in &watch.bip352_known {
        if *height <= cursor.fork.height {
            if spent.contains(outpoint) {
                continue;
            }
            unspent.insert(outpoint.clone());
        }
    }
    Ok(unspent)
}

fn reorg_bip_scan_interval(
    watch: &Watch,
    fork: &Anchor,
    target: &Anchor,
) -> Result<Option<(u32, u32)>> {
    let Some(range) = watch.bip352_scan else {
        return Ok(None);
    };
    // Historical BIP352 candidates are replayed in an isolated state after
    // the canonical wallet has caught up with the replacement branch. The
    // ordinary reorg sidecar only supports forward scans against its rebuild.
    if range.historical {
        return Ok(None);
    }
    if range.from_height == 0
        || range.from_height > range.through_height
        || range.through_height == u32::MAX
        || range.next_height < range.from_height
    {
        return Err(Error::Stale);
    }
    let first = range
        .from_height
        .max(fork.height.checked_add(1).ok_or(Error::Limit)?);
    let last = range.through_height.min(target.height);
    Ok((first <= last).then_some((first, last)))
}

fn reorg_bip_scan_cursor(
    watch: &Watch,
    fork: &Anchor,
    target: &Anchor,
    base: Anchor,
    known_digest: &str,
    scan_from: u32,
    scan_through: u32,
) -> ReorgBipScanCursor {
    let range = watch
        .bip352_scan
        .expect("scan interval requires a watch range");
    ReorgBipScanCursor {
        version: 1,
        old_tip: watch.after.clone(),
        fork: fork.clone(),
        target: target.clone(),
        anchor: base,
        generation: watch.generation,
        window: watch.window,
        source: watch.source,
        network_genesis: network_genesis(),
        bip352_known_digest: known_digest.to_owned(),
        from_height: range.from_height,
        through_height: range.through_height,
        scan_from,
        scan_through,
        log_bytes: 0,
        records: 0,
        pending_height: None,
    }
}

fn expected_reorg_scan_records(cursor: &ReorgBipScanCursor) -> Result<u32> {
    let last = cursor
        .pending_height
        .unwrap_or(cursor.anchor.height)
        .min(cursor.scan_through);
    if last < cursor.scan_from {
        Ok(0)
    } else {
        last.checked_sub(cursor.scan_from)
            .and_then(|distance| distance.checked_add(1))
            .ok_or(Error::Limit)
    }
}

fn parse_reorg_bip_scan_cursor(path: &Path) -> Result<Option<ReorgBipScanCursor>> {
    if !path.try_exists()? || fs::metadata(path)?.len() > 4096 {
        return Ok(None);
    }
    let bytes = fs::read(path)?;
    if bytes.len() > 4096 {
        return Ok(None);
    }
    Ok(serde_json::from_slice(&bytes).ok())
}

fn reorg_bip_scan_binding_matches(
    cursor: &ReorgBipScanCursor,
    binding: &ReorgBipScanBinding<'_>,
) -> bool {
    let Some(range) = binding.watch.bip352_scan else {
        return false;
    };
    cursor.version == 1
        && cursor.old_tip == binding.watch.after
        && cursor.fork == *binding.fork
        && cursor.target == *binding.target
        && cursor.generation == binding.watch.generation
        && cursor.window == binding.watch.window
        && cursor.source == binding.watch.source
        && cursor.network_genesis == network_genesis()
        && cursor.bip352_known_digest == binding.known_digest
        && cursor.from_height == range.from_height
        && cursor.through_height == range.through_height
        && cursor.scan_from == binding.scan_from
        && cursor.scan_through == binding.scan_through
        && cursor.anchor.height >= binding.base_height
        && cursor.anchor.height <= binding.target.height
        && cursor.log_bytes <= REORG_BIP_SCAN_LOG_LIMIT
        && cursor.pending_height.is_none_or(|height| {
            cursor.anchor.height.checked_add(1) == Some(height)
                && height >= cursor.scan_from
                && height <= cursor.scan_through
        })
        && expected_reorg_scan_records(cursor).is_ok_and(|expected| expected == cursor.records)
        && binding
            .candidate
            .at_height(cursor.anchor.height)
            .is_some_and(|entry| entry.hash.to_string() == cursor.anchor.hash)
}

fn load_reorg_bip_scan_records(
    path: &Path,
    cursor: &ReorgBipScanCursor,
    candidate: &chain::headers::HeaderChain,
) -> Result<Option<Vec<Bip352ScanBlock>>> {
    if cursor.log_bytes > REORG_BIP_SCAN_LOG_LIMIT
        || (path.try_exists()? && fs::metadata(path)?.len() > REORG_BIP_SCAN_LOG_LIMIT)
    {
        return Ok(None);
    }
    let bytes = match fs::read(path) {
        Ok(bytes) => bytes,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound && cursor.log_bytes == 0 => {
            Vec::new()
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(error.into()),
    };
    let committed = usize::try_from(cursor.log_bytes).map_err(|_| Error::Limit)?;
    if bytes.len() < committed {
        return Ok(None);
    }
    if bytes.len() > committed {
        let file = OpenOptions::new().write(true).open(path)?;
        file.set_len(cursor.log_bytes)?;
        file.sync_all()?;
    }
    let prefix = &bytes[..committed];
    if !prefix.is_empty() && !prefix.ends_with(b"\n") {
        return Ok(None);
    }
    let expected_records = usize::try_from(cursor.records).map_err(|_| Error::Limit)?;
    let mut records = Vec::new();
    records
        .try_reserve_exact(expected_records)
        .map_err(|_| Error::Budget)?;
    for (offset, line) in prefix
        .split(|byte| *byte == b'\n')
        .filter(|line| !line.is_empty())
        .enumerate()
    {
        let record: Bip352ScanBlock = match serde_json::from_slice(line) {
            Ok(record) => record,
            Err(_) => return Ok(None),
        };
        let height = cursor
            .scan_from
            .checked_add(u32::try_from(offset).map_err(|_| Error::Limit)?)
            .ok_or(Error::Limit)?;
        let block_hash_is_canonical = hex::decode(&record.block_hash)
            .is_ok_and(|decoded| hex::encode(decoded) == record.block_hash);
        if record.height != height
            || record.height > cursor.scan_through
            || record.block_hash.len() != 64
            || !block_hash_is_canonical
            || candidate
                .at_height(record.height)
                .is_none_or(|entry| entry.hash.to_string() != record.block_hash)
        {
            return Ok(None);
        }
        crate::validate_bip352_candidate(&record)?;
        records.push(record);
    }
    if records.len() != expected_records {
        return Ok(None);
    }
    Ok(Some(records))
}

fn append_reorg_bip_scan_candidate(
    path: &Path,
    cursor_path: &Path,
    cursor: &mut ReorgBipScanCursor,
    records: &mut Vec<Bip352ScanBlock>,
    candidate: &Bip352ScanBlock,
) -> Result<()> {
    if candidate.height < cursor.scan_from || candidate.height > cursor.scan_through {
        return Err(Error::Stale);
    }
    if cursor.pending_height == Some(candidate.height) {
        if records.last() != Some(candidate) {
            return Err(Error::Stale);
        }
        return Ok(());
    }
    if cursor.pending_height.is_some()
        || cursor.anchor.height.checked_add(1) != Some(candidate.height)
        || cursor.scan_from.checked_add(cursor.records) != Some(candidate.height)
    {
        return Err(Error::Stale);
    }
    let bytes = serde_json::to_vec(candidate).map_err(|_| Error::Limit)?;
    let next_len = cursor
        .log_bytes
        .checked_add(u64::try_from(bytes.len() + 1).map_err(|_| Error::Limit)?)
        .ok_or(Error::Limit)?;
    if next_len > REORG_BIP_SCAN_LOG_LIMIT {
        return Err(Error::Budget);
    }
    let mut options = OpenOptions::new();
    options.create(true).append(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut file = options.open(path)?;
    if file.metadata()?.len() != cursor.log_bytes {
        return Err(Error::Stale);
    }
    file.write_all(&bytes)?;
    file.write_all(b"\n")?;
    file.sync_all()?;
    cursor.log_bytes = next_len;
    cursor.records = cursor.records.checked_add(1).ok_or(Error::Limit)?;
    cursor.pending_height = Some(candidate.height);
    files::save(cursor_path, cursor)?;
    records.push(candidate.clone());
    Ok(())
}

fn commit_reorg_bip_scan_block(
    cursor_path: &Path,
    cursor: &mut ReorgBipScanCursor,
    anchor: &Anchor,
) -> Result<()> {
    if anchor.height != cursor.anchor.height.checked_add(1).ok_or(Error::Limit)?
        || cursor
            .pending_height
            .is_some_and(|pending_height| pending_height != anchor.height)
    {
        return Err(Error::Stale);
    }
    cursor.anchor = anchor.clone();
    cursor.pending_height = None;
    files::save(cursor_path, cursor)?;
    Ok(())
}

/// Rebuild branch-dependent consensus state into a resumable staging database.
/// The existing state remains canonical until every replacement block has
/// validated and the new branch can be committed with its header suffix.
fn rebuild_state(
    runtime: &mut ScanRuntime<'_>,
    watch: &Watch,
    history: &mut History,
    candidate: chain::headers::HeaderChain,
    common_fork: Anchor,
    input: &mut BlockInput<'_>,
) -> Result<bool> {
    let root = runtime.root;
    let status = &mut *runtime.status;
    let gate = runtime.gate;
    if history.anchor(watch.after.height)? != watch.after {
        return Err(Error::Stale);
    }
    let persisted_base = history
        .checkpoint
        .as_ref()
        .map_or(0, |checkpoint| checkpoint.height());
    if common_fork.height < persisted_base
        || history
            .chain
            .at_height(persisted_base)
            .map(|entry| entry.hash)
            != candidate.at_height(persisted_base).map(|entry| entry.hash)
    {
        return Err(Error::Fork);
    }
    let replay_start = if watch.after.height <= common_fork.height {
        let candidate_anchor = Anchor {
            height: watch.after.height,
            hash: candidate
                .at_height(watch.after.height)
                .ok_or(Error::Fork)?
                .hash
                .to_string(),
        };
        if candidate_anchor != watch.after {
            return Err(Error::Fork);
        }
        watch.after.clone()
    } else {
        common_fork
    };
    let target = Anchor {
        height: candidate.tip().height,
        hash: candidate.tip().hash.to_string(),
    };
    let scan_interval = reorg_bip_scan_interval(watch, &replay_start, &target)?;
    let known_digest = bip352_known_digest(watch)?;
    let known_path = history.dir.join(REORG_KNOWN_FILE);
    let cursor_path = history.dir.join(REORG_CURSOR_FILE);
    let bip_log_path = history.dir.join(REORG_BIP_LOG_FILE);
    let scan_cursor_path = history.dir.join(REORG_BIP_SCAN_CURSOR_FILE);
    let scan_log_path = history.dir.join(REORG_BIP_SCAN_LOG_FILE);
    let mut known_is_valid = if known_path.try_exists()? {
        let known = if fs::metadata(&known_path)?.len() <= REORG_KNOWN_LIMIT as u64 {
            let bytes = fs::read(&known_path)?;
            serde_json::from_slice::<ReorgKnown>(&bytes).ok()
        } else {
            None
        };
        known.is_some_and(|known| {
            known.version == 2
                && known.anchor == replay_start
                && known.old_tip == watch.after
                && known.target == target
                && known.generation == watch.generation
                && known.window == watch.window
                && known.source == watch.source
                && known.network_genesis == network_genesis()
                && known.bip352_known_digest == known_digest
                && known.known.len() <= MAX_EVENTS
                && known.known.iter().all(|key| {
                    key.len() == 64
                        && hex::decode(key).is_ok_and(|decoded| hex::encode(decoded) == *key)
                })
                && candidate
                    .at_height(known.anchor.height)
                    .is_some_and(|entry| entry.hash.to_string() == known.anchor.hash)
        })
    } else {
        false
    };
    let mut state = db::State::open_rebuild(root, history, &candidate)?;
    let mut scan_cursor = None;
    let mut scan_records = Vec::new();
    if let Some((scan_from, scan_through)) = scan_interval {
        let loaded_cursor = parse_reorg_bip_scan_cursor(&scan_cursor_path)?;
        let loaded = loaded_cursor.filter(|saved| {
            reorg_bip_scan_binding_matches(
                saved,
                &ReorgBipScanBinding {
                    candidate: &candidate,
                    watch,
                    fork: &replay_start,
                    target: &target,
                    base_height: persisted_base,
                    known_digest: &known_digest,
                    scan_from,
                    scan_through,
                },
            ) && (state.at().height == saved.anchor.height
                || state.at().height == saved.anchor.height.saturating_add(1))
        });
        let loaded = if let Some(saved) = loaded {
            load_reorg_bip_scan_records(&scan_log_path, &saved, &candidate)?
                .map(|records| (saved, records))
        } else {
            None
        };
        if let Some((mut saved, records)) = loaded {
            if state.at().height == saved.anchor.height.saturating_add(1) {
                let height = state.at().height;
                if saved
                    .pending_height
                    .is_some_and(|pending| pending != height)
                    || (height >= saved.scan_from
                        && height <= saved.scan_through
                        && saved.pending_height != Some(height))
                {
                    drop(state);
                    db::State::discard_rebuild(history)?;
                    state = db::State::open_rebuild(root, history, &candidate)?;
                    for path in [&scan_cursor_path, &scan_log_path] {
                        if path.try_exists()? {
                            fs::remove_file(path)?;
                        }
                    }
                    let mut fresh = reorg_bip_scan_cursor(
                        watch,
                        &replay_start,
                        &target,
                        history.anchor(persisted_base)?,
                        &known_digest,
                        scan_from,
                        scan_through,
                    );
                    fresh.anchor = state.at().clone();
                    files::save(&scan_cursor_path, &fresh)?;
                    let mut options = OpenOptions::new();
                    options.create(true).truncate(true).write(true);
                    #[cfg(unix)]
                    {
                        use std::os::unix::fs::OpenOptionsExt;
                        options.mode(0o600);
                    }
                    options.open(&scan_log_path)?.sync_all()?;
                    scan_cursor = Some(fresh);
                    scan_records.clear();
                } else {
                    saved.anchor = state.at().clone();
                    saved.pending_height = None;
                    files::save(&scan_cursor_path, &saved)?;
                    scan_cursor = Some(saved);
                    scan_records = records;
                }
            } else {
                scan_cursor = Some(saved);
                scan_records = records;
            }
        } else {
            if state.at().height > persisted_base {
                drop(state);
                db::State::discard_rebuild(history)?;
                state = db::State::open_rebuild(root, history, &candidate)?;
            }
            for path in [&scan_cursor_path, &scan_log_path] {
                if path.try_exists()? {
                    fs::remove_file(path)?;
                }
            }
            let fresh = reorg_bip_scan_cursor(
                watch,
                &replay_start,
                &target,
                history.anchor(persisted_base)?,
                &known_digest,
                scan_from,
                scan_through,
            );
            files::save(&scan_cursor_path, &fresh)?;
            let mut options = OpenOptions::new();
            options.create(true).truncate(true).write(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                options.mode(0o600);
            }
            options.open(&scan_log_path)?.sync_all()?;
            scan_cursor = Some(fresh);
        }
    } else {
        for path in [&scan_cursor_path, &scan_log_path] {
            if path.try_exists()? {
                fs::remove_file(path)?;
            }
        }
    }
    let mut cursor = None;
    let mut bip_spent = BTreeSet::new();
    if !known_is_valid {
        let loaded_cursor = parse_reorg_cursor(&cursor_path)?;
        let loaded = if let Some(saved) = loaded_cursor.filter(|saved| {
            cursor_binding_matches(
                saved,
                &candidate,
                watch,
                &replay_start,
                &target,
                persisted_base,
                &known_digest,
            ) && (state.at().height == saved.anchor.height
                || state.at().height == saved.anchor.height.saturating_add(1))
                && state.at().height <= replay_start.height
        }) {
            load_reorg_bip_spent(&bip_log_path, &saved, watch)?.map(|spent| (saved, spent))
        } else {
            None
        };
        if let Some((saved, spent)) = loaded {
            cursor = Some(saved);
            bip_spent = spent;
        } else {
            if bip352_receipts_through(watch, persisted_base)? != 0 {
                return Err(Error::Fork);
            }
            if state.at().height > persisted_base {
                drop(state);
                db::State::discard_rebuild(history)?;
                state = db::State::open_rebuild(root, history, &candidate)?;
                if let Some((scan_from, scan_through)) = scan_interval {
                    for path in [&scan_cursor_path, &scan_log_path] {
                        if path.try_exists()? {
                            fs::remove_file(path)?;
                        }
                    }
                    let fresh = reorg_bip_scan_cursor(
                        watch,
                        &replay_start,
                        &target,
                        history.anchor(persisted_base)?,
                        &known_digest,
                        scan_from,
                        scan_through,
                    );
                    files::save(&scan_cursor_path, &fresh)?;
                    let mut options = OpenOptions::new();
                    options.create(true).truncate(true).write(true);
                    #[cfg(unix)]
                    {
                        use std::os::unix::fs::OpenOptionsExt;
                        options.mode(0o600);
                    }
                    options.open(&scan_log_path)?.sync_all()?;
                    scan_cursor = Some(fresh);
                    scan_records.clear();
                }
            }
            for name in [REORG_KNOWN_FILE, REORG_CURSOR_FILE, REORG_BIP_LOG_FILE] {
                let path = history.dir.join(name);
                if path.try_exists()? {
                    fs::remove_file(path)?;
                }
            }
            let base = history.anchor(persisted_base)?;
            let fresh = reorg_cursor(watch, &replay_start, &target, base, &known_digest);
            files::save(&cursor_path, &fresh)?;
            let mut options = OpenOptions::new();
            options.create(true).truncate(true).write(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                options.mode(0o600);
            }
            options.open(&bip_log_path)?.sync_all()?;
            cursor = Some(fresh);
            bip_spent.clear();
        }

        let saved = cursor.as_ref().ok_or(Error::Stale)?;
        if state.at().height == saved.anchor.height.saturating_add(1) {
            if state.at().height > replay_start.height {
                return Err(Error::Stale);
            }
            let mut pending = std::collections::VecDeque::new();
            let block = validated_block(
                input,
                &candidate,
                state.at().height,
                state.at().height,
                &mut pending,
                gate,
            )?;
            let (receipts, spends) = reorg_bip_block(watch, &block, state.at().height, &bip_spent)?;
            let seen = saved
                .seen_receipts
                .checked_add(receipts)
                .ok_or(Error::Limit)?;
            if bip352_receipts_through(watch, state.at().height)? != seen {
                return Err(Error::Fork);
            }
            let log_bytes = append_reorg_bip_spends(&bip_log_path, saved.log_bytes, &spends)?;
            bip_spent.extend(
                spends
                    .iter()
                    .map(|record| outpoint_id(&record.txid, record.vout)),
            );
            let cursor = cursor.as_mut().ok_or(Error::Stale)?;
            cursor.anchor = state.at().clone();
            cursor.seen_receipts = seen;
            cursor.log_bytes = log_bytes;
            files::save(&cursor_path, cursor)?;
        }
        let saved = cursor.as_ref().ok_or(Error::Stale)?;
        if state.at() == &replay_start && saved.anchor == replay_start {
            let bip_unspent = reorg_bip_unspent(watch, saved, &bip_spent)?;
            save_reorg_known(
                &known_path,
                &state,
                watch,
                replay_start.clone(),
                target.clone(),
                &known_digest,
                &bip_unspent,
            )?;
            known_is_valid = true;
        }
    }
    let started = std::time::Instant::now();
    while state.at().height < candidate.tip().height && started.elapsed().as_secs() < 420 {
        check_environment(root, gate)?;
        let first = state.at().height.checked_add(1).ok_or(Error::Limit)?;
        let through = first.saturating_add(31).min(candidate.tip().height);
        let mut pending = std::collections::VecDeque::new();
        let mut last = state.at().height;
        for height in first..=through {
            gate.check()?;
            let block = match input {
                BlockInput::Peer(peer) => {
                    if pending.is_empty() {
                        pending = fetch_from_chain(peer, &candidate, height, through)?;
                    }
                    Block::parse(&pending.pop_front().ok_or(Error::Proof)?)?
                }
                BlockInput::PeerRef(peer) => {
                    if pending.is_empty() {
                        pending = fetch_from_chain(peer, &candidate, height, through)?;
                    }
                    Block::parse(&pending.pop_front().ok_or(Error::Proof)?)?
                }
                BlockInput::Api(api, router) => {
                    let expected = candidate
                        .at_height(height)
                        .ok_or(Error::Fork)?
                        .hash
                        .to_string();
                    let reported = api.block_hash(router, height)?;
                    if reported != expected {
                        return Err(Error::Fork);
                    }
                    let block = Block::parse(&api.block_bytes(router, &reported)?)?;
                    if block.hash().to_string() != expected {
                        return Err(Error::Proof);
                    }
                    block
                }
                #[cfg(all(test, feature = "regtest"))]
                BlockInput::Fixture(blocks) => blocks.get(&height).cloned().ok_or(Error::Proof)?,
            };
            if block.hash() != candidate.at_height(height).ok_or(Error::Fork)?.hash {
                return Err(Error::Fork);
            }
            let scan_candidate = if scan_cursor
                .as_ref()
                .is_some_and(|saved| height >= saved.scan_from && height <= saved.scan_through)
            {
                let earlier = scan_records
                    .iter()
                    .take_while(|record| record.height < height)
                    .cloned()
                    .collect::<Vec<_>>();
                let candidate_block =
                    bip352_scan_block(&state, history, &block, height, watch, &earlier)?;
                let saved = scan_cursor.as_mut().ok_or(Error::Stale)?;
                if saved.anchor != *state.at() {
                    return Err(Error::Stale);
                }
                append_reorg_bip_scan_candidate(
                    &scan_log_path,
                    &scan_cursor_path,
                    saved,
                    &mut scan_records,
                    &candidate_block,
                )?;
                Some(candidate_block)
            } else {
                None
            };
            if scan_cursor.as_ref().is_some_and(|saved| {
                saved.anchor != *state.at()
                    || saved
                        .pending_height
                        .is_some_and(|pending_height| pending_height != height)
            }) {
                return Err(Error::Stale);
            }
            let bip_step = if !known_is_valid && height <= replay_start.height {
                let saved = cursor.as_ref().ok_or(Error::Stale)?;
                if saved.anchor.height.checked_add(1) != Some(height) {
                    return Err(Error::Stale);
                }
                let (receipts, spends) = reorg_bip_block(watch, &block, height, &bip_spent)?;
                let seen = saved
                    .seen_receipts
                    .checked_add(receipts)
                    .ok_or(Error::Limit)?;
                if bip352_receipts_through(watch, height)? != seen {
                    return Err(Error::Fork);
                }
                let log_bytes = append_reorg_bip_spends(&bip_log_path, saved.log_bytes, &spends)?;
                Some((seen, log_bytes, spends))
            } else {
                None
            };
            state.apply_on_chain(&candidate, &block)?;
            last = height;
            if scan_cursor.is_some() {
                let saved = scan_cursor.as_mut().ok_or(Error::Stale)?;
                if scan_candidate.is_some() && saved.pending_height != Some(height) {
                    return Err(Error::Stale);
                }
                commit_reorg_bip_scan_block(&scan_cursor_path, saved, state.at())?;
            }
            if let Some((seen, log_bytes, spends)) = bip_step {
                bip_spent.extend(
                    spends
                        .iter()
                        .map(|record| outpoint_id(&record.txid, record.vout)),
                );
                let saved = cursor.as_mut().ok_or(Error::Stale)?;
                saved.anchor = state.at().clone();
                saved.seen_receipts = seen;
                saved.log_bytes = log_bytes;
                files::save(&cursor_path, saved)?;
                if state.at() == &replay_start {
                    let bip_unspent = reorg_bip_unspent(watch, saved, &bip_spent)?;
                    save_reorg_known(
                        &known_path,
                        &state,
                        watch,
                        replay_start.clone(),
                        target.clone(),
                        &known_digest,
                        &bip_unspent,
                    )?;
                    known_is_valid = true;
                }
            }
            if started.elapsed().as_secs() >= 420 {
                break;
            }
        }
        status.height = last;
        status.tip = candidate.tip().height;
        status.update(
            root,
            format!(
                "Rebuilding validated chainstate through block {last} of {}.",
                candidate.tip().height
            ),
            true,
            false,
        )?;
    }
    if state.at().height != candidate.tip().height {
        status.height = state.at().height;
        status.tip = candidate.tip().height;
        status.update(
            root,
            format!(
                "Reorg chainstate rebuild paused at block {} of {}.",
                state.at().height,
                candidate.tip().height
            ),
            false,
            false,
        )?;
        return Ok(false);
    }
    if let Some(saved) = scan_cursor.as_ref()
        && (saved.anchor != *state.at()
            || saved.pending_height.is_some()
            || saved.records
                != saved
                    .scan_through
                    .checked_sub(saved.scan_from)
                    .and_then(|distance| distance.checked_add(1))
                    .ok_or(Error::Limit)?)
    {
        return Err(Error::Fork);
    }
    let staged_state = state.finish_rebuild(&candidate)?;
    let normal_first_end = replay_start.height.saturating_add(32).min(target.height);
    let first_end_height = scan_interval
        .filter(|(scan_from, _)| *scan_from <= normal_first_end)
        .map_or(normal_first_end, |(scan_from, _)| scan_from);
    let first_end = Anchor {
        height: first_end_height,
        hash: candidate
            .at_height(first_end_height)
            .ok_or(Error::Fork)?
            .hash
            .to_string(),
    };
    let replay = ReorgReplay {
        version: 1,
        start: replay_start,
        old_tip: watch.after.clone(),
        old_sequence: watch.sequence,
        first_end,
        target,
        generation: watch.generation,
        window: watch.window,
    };
    files::save(&history.dir.join(REORG_REPLAY_FILE), &replay)?;
    if !history.replace_with_state(candidate, &staged_state)? {
        return Err(Error::Fork);
    }
    Ok(true)
}

/// Rebuild and replay a competing branch before a light-filter pass can use
/// it. `Ok(false)` means the replacement or wallet replay is still resumable;
/// callers must stop this pass and let the next sync continue from durable
/// state. A filter peer is never allowed to make a branch canonical by itself.
fn recover_reorg_candidate(
    root: &Path,
    watch: &mut Watch,
    status: &mut Status,
    history: &mut History,
    sync: HeaderSync,
    input: &mut BlockInput<'_>,
    gate: &Gate,
) -> Result<bool> {
    let candidate = sync.reorg.ok_or(Error::Fork)?;
    let common_fork = sync.fork.ok_or(Error::Fork)?;
    let target = Anchor {
        height: candidate.tip().height,
        hash: candidate.tip().hash.to_string(),
    };
    let rebuilt = {
        let mut runtime = ScanRuntime { root, status, gate };
        rebuild_state(&mut runtime, watch, history, candidate, common_fork, input)?
    };
    if !rebuilt {
        return Ok(false);
    }
    if history.anchor(target.height)? != target {
        return Err(Error::Fork);
    }
    if !replay_pending_reorg(root, watch, status, history, input, gate)? {
        return Err(Error::Fork);
    }
    // A pending BIP352 replay must finish through the validated block path
    // before a filter pass can advance the wallet's visible scan cursor.
    Ok(!reorg_replay_pending(history)?)
}

fn reorg_replay_pending(history: &History) -> Result<bool> {
    Ok(history.dir.join(REORG_REPLAY_FILE).try_exists()?)
}

fn save_reorg_known(
    path: &Path,
    state: &db::State,
    watch: &Watch,
    anchor: Anchor,
    target: Anchor,
    known_digest: &str,
    bip352_unspent: &BTreeSet<String>,
) -> Result<()> {
    let mut known = BTreeSet::new();
    for event in state.matches(watch)? {
        for output in event.received {
            known.insert(outpoint_id(&event.txid, output.vout));
        }
    }
    known.extend(bip352_unspent.iter().cloned());
    if known.len() > MAX_EVENTS {
        return Err(Error::Limit);
    }
    let saved = ReorgKnown {
        version: 2,
        anchor,
        old_tip: watch.after.clone(),
        target,
        generation: watch.generation,
        window: watch.window,
        source: watch.source,
        network_genesis: network_genesis(),
        bip352_known_digest: known_digest.to_owned(),
        known,
    };
    files::save(path, &saved)?;
    Ok(())
}

fn remove_reorg_files(history: &History) -> Result<()> {
    for name in [
        REORG_REPLAY_FILE,
        REORG_KNOWN_FILE,
        REORG_CURSOR_FILE,
        REORG_BIP_LOG_FILE,
        REORG_BIP_SCAN_CURSOR_FILE,
        REORG_BIP_SCAN_LOG_FILE,
    ] {
        let path = history.dir.join(name);
        if path.try_exists()? {
            std::fs::remove_file(path)?;
        }
    }
    std::fs::File::open(&history.dir)?.sync_all()?;
    Ok(())
}

/// Load the complete candidate sidecar for the replay marker currently being
/// consumed. The cursor and records are bound to the exact replacement branch
/// and wallet scan contract before any candidate is published to the wallet.
fn reorg_bip_scan_records(
    history: &History,
    watch: &Watch,
    replay: &ReorgReplay,
) -> Result<Option<(ReorgBipScanCursor, Vec<Bip352ScanBlock>)>> {
    let Some((scan_from, scan_through)) =
        reorg_bip_scan_interval(watch, &replay.start, &replay.target)?
    else {
        return Ok(None);
    };
    let cursor_path = history.dir.join(REORG_BIP_SCAN_CURSOR_FILE);
    let log_path = history.dir.join(REORG_BIP_SCAN_LOG_FILE);
    let saved = parse_reorg_bip_scan_cursor(&cursor_path)?.ok_or(Error::Stale)?;
    let known_digest = bip352_known_digest(watch)?;
    let persisted_base = history
        .checkpoint
        .as_ref()
        .map_or(0, |checkpoint| checkpoint.height());
    if replay.generation != watch.generation
        || replay.window != watch.window
        || saved.old_tip != replay.old_tip
        || saved.fork != replay.start
        || saved.target != replay.target
        || saved.anchor != replay.target
        || saved.generation != replay.generation
        || saved.window != replay.window
        || saved.source != watch.source
        || saved.network_genesis != network_genesis()
        || saved.bip352_known_digest != known_digest
        || saved.scan_from != scan_from
        || saved.scan_through != scan_through
        || saved.pending_height.is_some()
        || !reorg_bip_scan_binding_matches(
            &saved,
            &ReorgBipScanBinding {
                candidate: &history.chain,
                watch,
                fork: &replay.start,
                target: &replay.target,
                base_height: persisted_base,
                known_digest: &known_digest,
                scan_from,
                scan_through,
            },
        )
    {
        return Err(Error::Stale);
    }
    let records =
        load_reorg_bip_scan_records(&log_path, &saved, &history.chain)?.ok_or(Error::Stale)?;
    Ok(Some((saved, records)))
}

fn reorg_bip_scan_slice(
    records: &[Bip352ScanBlock],
    scan_from: u32,
    first: u32,
    through: u32,
) -> Result<Vec<Bip352ScanBlock>> {
    if first > through {
        return Ok(Vec::new());
    }
    let first = first.max(scan_from);
    if first > through {
        return Ok(Vec::new());
    }
    let start = usize::try_from(first - scan_from).map_err(|_| Error::Limit)?;
    let count = usize::try_from(through - first + 1).map_err(|_| Error::Limit)?;
    let end = start.checked_add(count).ok_or(Error::Limit)?;
    let slice = records.get(start..end).ok_or(Error::Stale)?;
    if slice
        .iter()
        .enumerate()
        .any(|(offset, record)| first.checked_add(offset as u32) != Some(record.height))
    {
        return Err(Error::Stale);
    }
    Ok(slice.to_vec())
}

fn validated_block(
    input: &mut BlockInput<'_>,
    headers: &chain::headers::HeaderChain,
    height: u32,
    through: u32,
    pending: &mut std::collections::VecDeque<Vec<u8>>,
    gate: &Gate,
) -> Result<Block> {
    gate.check()?;
    let expected = headers.at_height(height).ok_or(Error::Fork)?.hash;
    let block = match input {
        BlockInput::Peer(peer) => {
            if pending.is_empty() {
                *pending = fetch_from_chain(peer, headers, height, through)?;
            }
            Block::parse(&pending.pop_front().ok_or(Error::Proof)?)?
        }
        BlockInput::PeerRef(peer) => {
            if pending.is_empty() {
                *pending = fetch_from_chain(peer, headers, height, through)?;
            }
            Block::parse(&pending.pop_front().ok_or(Error::Proof)?)?
        }
        BlockInput::Api(api, router) => {
            let reported = api.block_hash(router, height)?;
            if Hash256::from_display_hex(&reported)? != expected {
                return Err(Error::Fork);
            }
            Block::parse(&api.block_bytes(router, &reported)?)?
        }
        #[cfg(all(test, feature = "regtest"))]
        BlockInput::Fixture(blocks) => blocks.get(&height).cloned().ok_or(Error::Proof)?,
    };
    if block.hash() != expected {
        return Err(Error::Proof);
    }
    Ok(block)
}

/// Finish or recover the first wallet-ledger batch after a durable branch
/// replacement. The marker lets a restarted worker distinguish a batch that
/// was published just before a crash from one that still needs to be sent.
fn replay_pending_reorg(
    root: &Path,
    watch: &mut Watch,
    status: &mut Status,
    history: &History,
    input: &mut BlockInput<'_>,
    gate: &Gate,
) -> Result<bool> {
    let replay_path = history.dir.join(REORG_REPLAY_FILE);
    if !replay_path.try_exists()? {
        return Ok(false);
    }
    let replay: ReorgReplay = files::json(&replay_path, 4096)?;
    if replay.version != 1 || replay.generation != watch.generation || replay.window != watch.window
    {
        return Err(Error::Stale);
    }
    let target_is_current = history
        .chain
        .at_height(replay.target.height)
        .is_some_and(|entry| entry.hash.to_string() == replay.target.hash);
    if !target_is_current {
        // The marker was written before the joint header/state swap completed.
        // No wallet batch can have been published against that branch.
        remove_reorg_files(history)?;
        return Ok(false);
    }
    if db::state_anchor(&history.dir.join("pruned.redb"))? != replay.target {
        return Err(Error::Fork);
    }
    if replay.start.height >= replay.first_end.height
        || replay.first_end.height > replay.target.height
        || history.anchor(replay.start.height)? != replay.start
        || history.anchor(replay.first_end.height)? != replay.first_end
        || history.anchor(replay.target.height)? != replay.target
    {
        return Err(Error::Fork);
    }

    let first_sequence = replay.old_sequence.checked_add(1).ok_or(Error::Limit)?;
    if watch.after != replay.old_tip || watch.sequence != replay.old_sequence {
        if watch.sequence < first_sequence
            || watch.after.height < replay.first_end.height
            || watch.after.height > replay.target.height
            || history.anchor(watch.after.height)? != watch.after
        {
            return Err(Error::Stale);
        }
        if let Some(range) = watch.bip352_scan.filter(|range| !range.historical) {
            let last = range.through_height.min(replay.target.height);
            let first = range.from_height.max(replay.start.height.saturating_add(1));
            if first <= last && range.next_height <= last {
                reorg_bip_scan_records(history, watch, &replay)?.ok_or(Error::Stale)?;
                return Ok(true);
            }
        }
        remove_reorg_files(history)?;
        return Ok(true);
    }

    let known: ReorgKnown = files::json(&history.dir.join(REORG_KNOWN_FILE), REORG_KNOWN_LIMIT)?;
    let known_digest = bip352_known_digest(watch)?;
    if known.version != 2
        || known.anchor != replay.start
        || known.old_tip != replay.old_tip
        || known.target != replay.target
        || known.generation != watch.generation
        || known.window != watch.window
        || known.source != watch.source
        || known.network_genesis != network_genesis()
        || known.bip352_known_digest != known_digest
        || known.known.len() > MAX_EVENTS
    {
        return Err(Error::Stale);
    }
    for key in &known.known {
        let decoded = hex::decode(key).map_err(|_| Error::Stale)?;
        if key.len() != 64 || hex::encode(decoded) != *key {
            return Err(Error::Stale);
        }
    }
    let mut matcher = Matcher {
        scripts: &watch.scripts,
        known: known.known.clone(),
        events: Vec::new(),
    };
    let sidecar = reorg_bip_scan_records(history, watch, &replay)?;
    let candidates = if let Some((cursor, records)) = &sidecar {
        reorg_bip_scan_slice(
            records,
            cursor.scan_from,
            cursor.scan_from,
            cursor.scan_through.min(replay.first_end.height),
        )?
    } else {
        Vec::new()
    };
    let mut pending = std::collections::VecDeque::new();
    for height in replay.start.height + 1..=replay.first_end.height {
        let block = validated_block(
            input,
            &history.chain,
            height,
            replay.first_end.height,
            &mut pending,
            gate,
        )?;
        verify_reorg_bip_candidate(&block, height, &candidates, watch)?;
        matcher.block(&block, height)?;
    }
    let end = history.anchor(replay.first_end.height)?;
    let transition = (replay.start.height < replay.old_tip.height).then(|| ReorgTransition {
        fork: replay.start.clone(),
        old_tip: replay.old_tip.clone(),
        existing_at_fork: known.known,
    });
    let mut batch = outcome(
        watch,
        history,
        end.height,
        replay.target.height,
        matcher.events,
        transition.is_some(),
    )?;
    batch.reorg = transition;
    if candidates.is_empty() {
        publish_progress(root, watch, status, batch)?;
    } else {
        ensure_bip352_envelope_budget(&batch, &candidates)?;
        publish_progress_with_bip352(root, watch, status, batch, &candidates)?;
    }
    let scan_complete = sidecar.as_ref().is_none_or(|(cursor, _)| {
        watch
            .bip352_scan
            .is_none_or(|range| range.next_height > cursor.scan_through)
    });
    if scan_complete {
        remove_reorg_files(history)?;
    }
    Ok(true)
}

/// Reconstruct wallet activity for blocks already present in the durable
/// chainstate. This covers both crash recovery after chainstate commit and a
/// reorg replay that is intentionally published in bounded batches.
fn replay_wallet_to_state(
    runtime: &mut ScanRuntime<'_>,
    watch: &mut Watch,
    history: &History,
    input: &mut BlockInput<'_>,
    through: u32,
    tip: u32,
) -> Result<bool> {
    let root = runtime.root;
    let status = &mut *runtime.status;
    let gate = runtime.gate;
    let started = std::time::Instant::now();
    let mut published = false;
    let replay_path = history.dir.join(REORG_REPLAY_FILE);
    let scan_sidecar = if replay_path.try_exists()? {
        let replay: ReorgReplay = files::json(&replay_path, 4096)?;
        reorg_bip_scan_records(history, watch, &replay)?
    } else {
        None
    };
    while watch.after.height < through && started.elapsed().as_secs() < 420 {
        check_environment(root, gate)?;
        let first = watch.after.height.checked_add(1).ok_or(Error::Limit)?;
        let end = full_block_batch_through(first, through, watch.bip352_scan)?;
        let candidates = if let Some((cursor, records)) = &scan_sidecar {
            match watch.bip352_scan {
                Some(range) if range.next_height <= cursor.scan_through => {
                    if range.next_height < cursor.scan_from {
                        return Err(Error::Stale);
                    }
                    reorg_bip_scan_slice(
                        records,
                        cursor.scan_from,
                        range.next_height,
                        end.min(range.through_height).min(cursor.scan_through),
                    )?
                }
                _ => Vec::new(),
            }
        } else {
            Vec::new()
        };
        let mut matcher = Matcher::new(watch, false);
        let mut pending = std::collections::VecDeque::new();
        for height in first..=end {
            let block = validated_block(input, &history.chain, height, end, &mut pending, gate)?;
            verify_reorg_bip_candidate(&block, height, &candidates, watch)?;
            matcher.block(&block, height)?;
        }
        let batch = outcome(watch, history, end, tip, matcher.events, false)?;
        if candidates.is_empty() {
            publish_progress(root, watch, status, batch)?;
        } else {
            ensure_bip352_envelope_budget(&batch, &candidates)?;
            publish_progress_with_bip352(root, watch, status, batch, &candidates)?;
        }
        published = true;
        if let Some((cursor, _)) = &scan_sidecar
            && watch
                .bip352_scan
                .is_none_or(|range| range.next_height > cursor.scan_through)
        {
            remove_reorg_files(history)?;
        }
    }
    Ok(published)
}

fn validated_blocks(
    root: &Path,
    watch: &mut Watch,
    status: &mut Status,
    history: &mut History,
    mut input: BlockInput<'_>,
    gate: &Gate,
) -> Result<()> {
    check_environment(root, gate)?;
    let mut replayed = replay_pending_reorg(root, watch, status, history, &mut input, gate)?;
    let tip = if replayed {
        history.height()
    } else {
        let sync = match &mut input {
            BlockInput::Peer(peer) => headers(root, status, history, peer, gate)?,
            BlockInput::PeerRef(peer) => headers(root, status, history, peer, gate)?,
            BlockInput::Api(api, router) => api_headers(root, status, history, api, router, gate)?,
            #[cfg(all(test, feature = "regtest"))]
            BlockInput::Fixture(_) => return Err(Error::Config),
        };
        if sync.reorg.is_some() {
            replayed =
                recover_reorg_candidate(root, watch, status, history, sync, &mut input, gate)?;
            if !replayed {
                return Ok(());
            }
            history.height()
        } else {
            sync.tip
        }
    };
    if watch.bip352_scan.is_some_and(|range| {
        range.historical && range.next_height <= range.through_height && watch.after.height == tip
    }) && watch.after == history.anchor(tip)?
    {
        if replayed {
            return Ok(());
        }
        return scan_historical_bip352(
            root,
            watch,
            status,
            history,
            tip,
            gate,
            |height, through, pending_bytes| {
                validated_block(
                    &mut input,
                    &history.chain,
                    height,
                    through,
                    pending_bytes,
                    gate,
                )
            },
        );
    }
    let mut state = db::State::open(root, history)?;
    status.tip = tip;
    if state.at().height < watch.after.height || state.at().height > tip {
        return Err(Error::Fork);
    }
    if watch.bip352_scan.is_some_and(|range| {
        !range.historical
            && range.next_height <= range.through_height
            && range.next_height <= state.at().height
    }) && !replayed
    {
        // The durable chainstate is already beyond this requested scan cursor.
        // A separate replay state is required to recover those candidate blocks.
        return Err(Error::Stale);
    }
    let mut published = replayed;
    let discovery = history.dir.join("discovery-v1.json");
    let scope = (watch.generation, watch.window);
    let same_scope =
        discovery.try_exists()? && files::json::<([u8; 16], [u32; 4])>(&discovery, 1024)? == scope;
    if state.at().height < watch.after.height {
        return Err(Error::Fork);
    }
    if state.at().height > watch.after.height {
        if history.anchor(watch.after.height)? != watch.after {
            return Err(Error::Fork);
        }
        let replayed_wallet = {
            let mut runtime = ScanRuntime { root, status, gate };
            replay_wallet_to_state(
                &mut runtime,
                watch,
                history,
                &mut input,
                state.at().height,
                tip,
            )?
        };
        published |= replayed_wallet;
    } else if state.at() != &watch.after {
        return Err(Error::Fork);
    } else if !same_scope && state.at().height > 0 {
        let events = state.matches(watch)?;
        let batch = outcome(watch, history, state.at().height, tip, events, true)?;
        publish_progress(root, watch, status, batch)?;
        published = true;
    }
    files::save(&discovery, &scope)?;
    let start = std::time::Instant::now();
    while state.at().height < tip && start.elapsed().as_secs() < 420 {
        check_environment(root, gate)?;
        let first = state.at().height + 1;
        let mut last = state.at().height;
        let mut matches = Matcher::new(watch, false);
        let scan_range = watch.bip352_scan.filter(|range| !range.historical);
        // Bound the unpublished window. On interruption, recover the UTXOs
        // from the atomic chainstate before accepting any new payments.
        let through = full_block_batch_through(first, tip, scan_range)?;
        let mut pending = std::collections::VecDeque::new();
        let mut candidate_batch = None;
        for h in first..=through {
            gate.check()?;
            let block = match &mut input {
                BlockInput::Peer(node) => {
                    if pending.is_empty() {
                        pending = fetch(node, history, h, through)?;
                    }
                    Block::parse(&pending.pop_front().ok_or(Error::Proof)?)?
                }
                BlockInput::PeerRef(node) => {
                    if pending.is_empty() {
                        pending = fetch(node, history, h, through)?;
                    }
                    Block::parse(&pending.pop_front().ok_or(Error::Proof)?)?
                }
                BlockInput::Api(api, router) => {
                    let hash = api.block_hash(router, h)?;
                    let wire = api.block_bytes(router, &hash)?;
                    let block = Block::parse(&wire)?;
                    if block.hash().to_string() != hash {
                        return Err(Error::Proof);
                    }
                    if h > history.height() {
                        history.extend(&[block.header])?;
                    }
                    block
                }
                #[cfg(all(test, feature = "regtest"))]
                BlockInput::Fixture(_) => return Err(Error::Config),
            };
            if block.hash() != history.hash(h)? {
                return Err(Error::Fork);
            }
            let candidate = if scan_range
                .is_some_and(|range| range.next_height == h && h <= range.through_height)
            {
                Some(bip352_scan_block(&state, history, &block, h, watch, &[])?)
            } else {
                None
            };
            matches.block(&block, h)?;
            if let Some(candidate) = candidate {
                let candidates = vec![candidate];
                let batch = outcome(
                    watch,
                    history,
                    h,
                    tip,
                    std::mem::take(&mut matches.events),
                    false,
                )?;
                ensure_bip352_envelope_budget(&batch, &candidates)?;
                candidate_batch = Some((batch, candidates));
            }
            state.apply(history, &block)?;
            last = h;
            if pending.is_empty() && start.elapsed().as_secs() >= 420 {
                break;
            }
        }
        if let Some((batch, candidates)) = candidate_batch {
            publish_progress_with_bip352(root, watch, status, batch, &candidates)?;
            return Ok(());
        }
        let batch = outcome(watch, history, last, tip, matches.events, false)?;
        publish_progress(root, watch, status, batch)?;
        published = true;
    }
    if !published {
        let batch = outcome(watch, history, state.at().height, tip, vec![], false)?;
        publish_progress(root, watch, status, batch)?;
    }
    Ok(())
}

#[cfg(all(test, feature = "regtest"))]
mod reorg_locator_tests {
    use super::*;
    use chain::headers::{BlockHeader, HeaderChain};
    use wallet_state::{Creation, Session};

    #[test]
    fn pending_reorg_replay_is_detected_before_filter_sync() {
        let root = tempfile::tempdir().unwrap();
        let session = Session::create(
            root.path(),
            Creation::Software {
                words: "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about",
                passphrase: "",
            },
            "filter reorg replay test",
        )
        .unwrap();
        let watch = session.watch().unwrap();
        let history = History::load(root.path(), &watch).unwrap();
        let marker = history.dir.join(REORG_REPLAY_FILE);
        assert!(!reorg_replay_pending(&history).unwrap());
        std::fs::write(&marker, b"pending").unwrap();
        assert!(reorg_replay_pending(&history).unwrap());
        std::fs::remove_file(marker).unwrap();
        assert!(!reorg_replay_pending(&history).unwrap());
    }

    fn mine(chain: &HeaderChain, marker: u8) -> BlockHeader {
        let network = Network::Regtest;
        let mut bytes = chain.tip().header.serialize();
        bytes[..4].copy_from_slice(&4i32.to_le_bytes());
        bytes[4..36].copy_from_slice(&chain.tip().hash.0);
        bytes[36..68].fill(marker);
        let time = chain.tip().header.time.saturating_add(600);
        bytes[68..72].copy_from_slice(&time.to_le_bytes());
        bytes[72..76].copy_from_slice(&network.params().pow_limit_bits.to_le_bytes());
        bytes[76..80].fill(0);
        let mut header = BlockHeader::parse(&bytes).unwrap();
        while !header.has_valid_proof_of_work_for(network) {
            header.nonce = header.nonce.wrapping_add(1);
            if header.nonce == 0 {
                bytes[36] = bytes[36].wrapping_add(1);
                header = BlockHeader::parse(&bytes).unwrap();
            }
        }
        header
    }

    #[test]
    fn p2p_locator_selects_a_non_tip_common_ancestor() {
        let mut chain = HeaderChain::for_network(Network::Regtest).unwrap();
        for marker in 1..=40 {
            let header = mine(&chain, marker);
            let adjusted_time = u64::from(header.time) + 7200;
            chain.append(header, adjusted_time).unwrap();
        }
        let locator = header_locator(&chain);
        assert!(locator.len() > 2);
        let fork = locator[locator.len() / 2];
        let fork_height = chain
            .iter()
            .find(|entry| entry.hash == fork)
            .unwrap()
            .height;
        assert!(fork_height > chain.base_height());
        assert!(fork_height < chain.tip().height);
        assert!(locator.contains(&fork));
        assert_eq!(
            locator_common_height(&chain, &locator, fork).unwrap(),
            fork_height
        );
        assert!(matches!(
            locator_common_height(&chain, &locator, Hash256::ZERO),
            Err(Error::Fork)
        ));
    }
}

#[cfg(all(test, feature = "regtest"))]
mod reorg_end_to_end_tests {
    use super::*;
    use chain::headers::{BlockHeader, HeaderChain};
    use wallet_policy::{Conditions, Link, NetworkPolicy};
    use wallet_state::{Creation, Session};

    const WORDS: &str = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";
    const PASSWORD: &str = "reorg regression wallet";

    fn gate() -> Gate {
        Gate::acquire(
            NetworkPolicy::default(),
            Conditions {
                link: Link::VpnWifi,
                ..Conditions::default()
            },
            true,
        )
        .unwrap()
    }

    fn block(chain: &mut HeaderChain, script: &[u8], marker: u8) -> Block {
        let height = chain.tip().height + 1;
        let mut tx = Vec::new();
        tx.extend_from_slice(&2i32.to_le_bytes());
        tx.push(1);
        tx.extend_from_slice(&[0; 32]);
        tx.extend_from_slice(&u32::MAX.to_le_bytes());
        tx.push(3);
        tx.extend_from_slice(&[0x50 + height as u8, 1, marker]);
        tx.extend_from_slice(&u32::MAX.to_le_bytes());
        tx.push(1);
        tx.extend_from_slice(&5_000_000_000u64.to_le_bytes());
        tx.push(script.len() as u8);
        tx.extend_from_slice(script);
        tx.extend_from_slice(&0u32.to_le_bytes());
        let transaction = Transaction::parse(&tx).unwrap();

        let time = chain.tip().header.time.saturating_add(600);
        let mut bytes = [0u8; 80];
        bytes[..4].copy_from_slice(&4i32.to_le_bytes());
        bytes[4..36].copy_from_slice(&chain.tip().hash.0);
        bytes[36..68].copy_from_slice(&transaction.txid.0.0);
        bytes[68..72].copy_from_slice(&time.to_le_bytes());
        bytes[72..76].copy_from_slice(&chain.tip().header.bits.to_le_bytes());
        let mut header = BlockHeader::parse(&bytes).unwrap();
        while !header.has_valid_proof_of_work_for(Network::Regtest) {
            header.nonce = header.nonce.wrapping_add(1);
            bytes[76..80].copy_from_slice(&header.nonce.to_le_bytes());
            header = BlockHeader::parse(&bytes).unwrap();
        }
        chain
            .append(header, u64::from(time).saturating_add(7200))
            .unwrap();
        Block {
            header,
            transactions: vec![transaction],
        }
    }

    fn synthetic_tx(
        previous: Option<chain::OutPoint>,
        script_pubkey: &[u8],
        value_sats: u64,
        marker: u8,
    ) -> Transaction {
        let coinbase = previous.is_none();
        let previous = previous.unwrap_or(chain::OutPoint {
            txid: chain::Txid(chain::Hash256::ZERO),
            vout: u32::MAX,
        });
        let script_sig = if coinbase {
            vec![marker, 1]
        } else {
            Vec::new()
        };
        let mut bytes = Vec::new();
        bytes.extend_from_slice(&2i32.to_le_bytes());
        bytes.push(1);
        bytes.extend_from_slice(&previous.txid.0.0);
        bytes.extend_from_slice(&previous.vout.to_le_bytes());
        bytes.push(script_sig.len() as u8);
        bytes.extend_from_slice(&script_sig);
        bytes.extend_from_slice(&u32::MAX.to_le_bytes());
        bytes.push(1);
        bytes.extend_from_slice(&value_sats.to_le_bytes());
        bytes.push(script_pubkey.len() as u8);
        bytes.extend_from_slice(script_pubkey);
        bytes.extend_from_slice(&0u32.to_le_bytes());
        Transaction::parse(&bytes).unwrap()
    }

    fn synthetic_block(transactions: Vec<Transaction>) -> Block {
        let root = chain::block::compute_merkle_root(
            &transactions
                .iter()
                .map(|transaction| transaction.txid.0)
                .collect::<Vec<_>>(),
        )
        .unwrap();
        let mut header = BlockHeader::active_genesis().serialize().to_vec();
        header[36..68].copy_from_slice(&root.0);
        Block {
            header: BlockHeader::parse(&header).unwrap(),
            transactions,
        }
    }

    fn synthetic_bip352_candidate(
        height: u32,
        block: &Block,
        transaction: &Transaction,
        xonly_pubkey: [u8; 32],
    ) -> Bip352ScanBlock {
        Bip352ScanBlock {
            height,
            block_hash: block.hash().to_string(),
            tweaks: vec![Bip352Tweak {
                txid: transaction.txid.to_string(),
                aggregate_input: vec![2; 33],
                outputs: vec![Bip352TaprootOutput {
                    vout: 0,
                    value_sats: 10_000,
                    xonly_pubkey,
                }],
            }],
            spent: Vec::new(),
        }
    }

    #[test]
    fn bip352_scan_records_same_block_and_prior_block_spends() {
        let xonly_pubkey = [0x55; 32];
        let mut script_pubkey = vec![0x51, 0x20];
        script_pubkey.extend_from_slice(&xonly_pubkey);
        let funding_input = chain::OutPoint {
            txid: chain::Txid(chain::Hash256([0x77; 32])),
            vout: 0,
        };
        let payment = synthetic_tx(Some(funding_input), &script_pubkey, 10_000, 1);
        let payment_outpoint = chain::OutPoint {
            txid: payment.txid,
            vout: 0,
        };

        let same_block_spender = synthetic_tx(Some(payment_outpoint), &[0x51], 9_000, 2);
        let same_block = synthetic_block(vec![
            synthetic_tx(None, &[0x6a], 0, 3),
            payment.clone(),
            same_block_spender.clone(),
        ]);
        let mut same_candidate = synthetic_bip352_candidate(2, &same_block, &payment, xonly_pubkey);
        attach_bip352_same_block_spends(&same_block, &mut same_candidate).unwrap();
        assert_eq!(
            same_candidate.spent,
            vec![Bip352SpentOutpoint {
                txid: payment.txid.to_string(),
                vout: 0,
                spending_txid: same_block_spender.txid.to_string(),
                spending_height: 2,
            }]
        );

        let prior_block = synthetic_block(vec![synthetic_tx(None, &[0x6a], 0, 4), payment.clone()]);
        let prior_candidate = synthetic_bip352_candidate(1, &prior_block, &payment, xonly_pubkey);
        let later_spender = synthetic_tx(Some(payment_outpoint), &[0x51], 9_000, 5);
        let later_block = synthetic_block(vec![
            synthetic_tx(None, &[0x6a], 0, 6),
            later_spender.clone(),
        ]);
        let root = tempfile::tempdir().unwrap();
        let session = Session::create(
            root.path(),
            Creation::Software {
                words: WORDS,
                passphrase: "",
            },
            PASSWORD,
        )
        .unwrap();
        let watch = session.watch().unwrap();
        let mut later_candidate = Bip352ScanBlock {
            height: 2,
            block_hash: later_block.hash().to_string(),
            tweaks: Vec::new(),
            spent: Vec::new(),
        };
        attach_bip352_same_block_spends(&later_block, &mut later_candidate).unwrap();
        attach_bip352_prior_spends(
            &later_block,
            &mut later_candidate,
            &watch,
            &[prior_candidate],
        )
        .unwrap();
        assert_eq!(
            later_candidate.spent,
            vec![Bip352SpentOutpoint {
                txid: payment.txid.to_string(),
                vout: 0,
                spending_txid: later_spender.txid.to_string(),
                spending_height: 2,
            }]
        );
    }

    #[test]
    fn durable_reorg_rebuild_replays_wallet_and_removes_old_branch_outputs() {
        let root = tempfile::tempdir().unwrap();
        let mut session = Session::create(
            root.path(),
            Creation::Software {
                words: WORDS,
                passphrase: "",
            },
            PASSWORD,
        )
        .unwrap();
        session
            .edit(|book| book.reset(Source::Blocks, None))
            .unwrap();
        let mut initial_watch = session.watch().unwrap();
        let mut history = History::load(root.path(), &initial_watch).unwrap();
        let script = initial_watch
            .scripts
            .iter()
            .find_map(|(hex, path)| {
                (path.branch == 0 && path.index == 0).then_some(hex::decode(hex).unwrap())
            })
            .unwrap();

        let mut old_builder = history.chain.clone();
        let old_blocks = (1..=6)
            .map(|marker| block(&mut old_builder, &script, marker))
            .collect::<Vec<_>>();
        let old_headers = old_blocks.iter().map(|b| b.header).collect::<Vec<_>>();
        history.extend(&old_headers).unwrap();
        let mut state = db::State::open(root.path(), &history).unwrap();
        for block in &old_blocks {
            state.apply(&history, block).unwrap();
        }
        drop(state);

        let mut initial_matches = Matcher::new(&initial_watch, false);
        for (height, block) in old_blocks.iter().enumerate() {
            initial_matches.block(block, height as u32 + 1).unwrap();
        }
        let initial_batch = outcome(
            &initial_watch,
            &history,
            history.height(),
            history.height(),
            initial_matches.events,
            false,
        )
        .unwrap();
        let plain = serde_json::to_vec(&initial_batch).unwrap();
        let sealed = wallet_state::inbox::seal_for_watch(&initial_watch, &plain).unwrap();
        session.accept(&sealed).unwrap();
        initial_watch = session.watch().unwrap();
        files::save(&root.path().join("watch.json"), &initial_watch).unwrap();

        let old_tip = history.chain.tip().hash;
        let common = history.anchor(3).unwrap();
        let mut new_builder = history
            .chain
            .fork_from_common_ancestor(3, &[], time() + 7200)
            .unwrap();
        let new_blocks = (90..=93)
            .map(|marker| block(&mut new_builder, &script, marker))
            .collect::<Vec<_>>();
        let suffix = new_blocks.iter().map(|b| b.header).collect::<Vec<_>>();
        let candidate = history
            .chain
            .fork_from_common_ancestor(3, &suffix, time() + 7200)
            .unwrap();
        assert!(candidate.tip().chainwork > history.chain.tip().chainwork);
        assert_ne!(candidate.tip().hash, old_tip);

        let mut source_blocks = BTreeMap::new();
        for (height, block) in old_blocks.iter().take(3).enumerate() {
            source_blocks.insert(height as u32 + 1, block.clone());
        }
        for (offset, block) in new_blocks.iter().enumerate() {
            source_blocks.insert(offset as u32 + 4, block.clone());
        }
        let old_anchor = history.anchor(history.height()).unwrap();
        let mut status = Status::default();
        let test_gate = gate();
        let mut watch = initial_watch;
        let mut incomplete_blocks = source_blocks.clone();
        incomplete_blocks.remove(&5);
        let mut incomplete_input = BlockInput::Fixture(&incomplete_blocks);
        assert!(matches!(
            recover_reorg_candidate(
                root.path(),
                &mut watch,
                &mut status,
                &mut history,
                HeaderSync {
                    tip: candidate.tip().height,
                    reorg: Some(candidate.clone()),
                    fork: Some(common.clone()),
                },
                &mut incomplete_input,
                &test_gate,
            ),
            Err(Error::Proof)
        ));
        assert_eq!(history.anchor(history.height()).unwrap(), old_anchor);
        assert_eq!(
            db::state_anchor(&history.dir.join("pruned.redb")).unwrap(),
            old_anchor
        );

        let mut input = BlockInput::Fixture(&source_blocks);
        assert!(
            recover_reorg_candidate(
                root.path(),
                &mut watch,
                &mut status,
                &mut history,
                HeaderSync {
                    tip: candidate.tip().height,
                    reorg: Some(candidate),
                    fork: Some(common),
                },
                &mut input,
                &test_gate,
            )
            .unwrap()
        );
        assert_eq!(crate::consume(&mut session).unwrap(), 1);
        assert_eq!(session.book().at.hash, history.chain.tip().hash.to_string());

        let old_txids = old_blocks[3..]
            .iter()
            .map(|block| block.transactions[0].txid.to_string())
            .collect::<Vec<_>>();
        let new_txids = new_blocks
            .iter()
            .map(|block| block.transactions[0].txid.to_string())
            .collect::<Vec<_>>();
        for txid in &old_txids {
            assert!(!session.book().coins.contains_key(&format!("{txid}:0")));
            assert!(
                !session
                    .book()
                    .activity
                    .iter()
                    .any(|item| &item.txid == txid)
            );
        }
        for txid in &new_txids {
            assert!(session.book().coins.contains_key(&format!("{txid}:0")));
            assert!(
                session
                    .book()
                    .activity
                    .iter()
                    .any(|item| &item.txid == txid)
            );
        }

        let target = session.book().at.clone();
        drop(session);
        let reopened = Session::open(root.path(), PASSWORD).unwrap();
        assert_eq!(reopened.book().at, target);
        for txid in &old_txids {
            assert!(!reopened.book().coins.contains_key(&format!("{txid}:0")));
        }
        for txid in &new_txids {
            assert!(reopened.book().coins.contains_key(&format!("{txid}:0")));
        }
        let reopened_watch = reopened.watch().unwrap();
        let reopened_history = History::load(root.path(), &reopened_watch).unwrap();
        let reopened_state = db::State::open(root.path(), &reopened_history).unwrap();
        assert_eq!(reopened_state.at(), &reopened_watch.after);
        assert!(!history.dir.join(REORG_REPLAY_FILE).exists());
    }
}

#[cfg(test)]
mod friend_tests {
    use super::*;
    #[cfg(feature = "testnet4")]
    use crate::prepare;
    use harbor_control::archive::CHUNK;
    #[cfg(feature = "testnet4")]
    use proof_node::bridge::Bridge;
    #[cfg(feature = "testnet4")]
    use std::fs;
    use transport::Gate;
    use wallet_policy::{Conditions, Link, NetworkPolicy};
    #[cfg(feature = "testnet4")]
    use wallet_state::{Creation, Session};

    #[cfg(feature = "testnet4")]
    fn workspace(source: Source) -> (tempfile::TempDir, Session, Watch, History) {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path();
        let mut session = Session::create(
            root,
            Creation::Software {
                words: "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about",
                passphrase: "",
            },
            "archive sync fixture",
        )
        .unwrap();
        session.edit(|b| b.reset(source, None)).unwrap();
        prepare(&session).unwrap();
        let watch = session.watch().unwrap();
        let history = History::load(root, &watch).unwrap();
        (tmp, session, watch, history)
    }

    fn gate() -> Gate {
        Gate::acquire(
            NetworkPolicy::default(),
            Conditions {
                link: Link::VpnWifi,
                ..Conditions::default()
            },
            true,
        )
        .unwrap()
    }

    #[cfg(feature = "testnet4")]
    fn fixtures(with_proofs: bool) -> Vec<(Asset, Vec<u8>)> {
        let mut headers = chain::headers::BlockHeader::active_genesis()
            .serialize()
            .to_vec();
        let mut chain = chain::headers::HeaderChain::active().unwrap();
        let mut bridge = Bridge::default();
        let mut assets = Vec::new();
        for height in 1..=8 {
            let path = Path::new(env!("CARGO_MANIFEST_DIR"))
                .join(format!("../../fixtures/testnet4/block-{height}.bin"));
            let block_bytes = fs::read(path).unwrap();
            let block = Block::parse(&block_bytes).unwrap();
            headers.extend(block.header.serialize());
            chain.append(block.header, time()).unwrap();
            if with_proofs {
                let proof = bridge.process(&chain, &block).unwrap().encode().unwrap();
                assets.push((Asset::Proof(height), proof));
            }
            assets.push((Asset::Block(height), block_bytes));
        }
        assets.push((Asset::Headers, headers));
        assets
    }

    #[cfg(feature = "testnet4")]
    fn source<'a>(
        assets: &'a [(Asset, Vec<u8>)],
        requests: &'a mut Vec<(Asset, u64, u32)>,
    ) -> impl FnMut(Asset, u64, u32) -> Result<(u64, Vec<u8>)> + 'a {
        move |asset, offset, count| {
            requests.push((asset, offset, count));
            if count > CHUNK {
                return Err(Error::Limit);
            }
            let bytes = &assets
                .iter()
                .find(|(candidate, _)| *candidate == asset)
                .ok_or(Error::Proof)?
                .1;
            let start = usize::try_from(offset).map_err(|_| Error::Limit)?;
            if start >= bytes.len() {
                return Err(Error::Proof);
            }
            let end = start.saturating_add(count as usize).min(bytes.len());
            Ok((bytes.len() as u64, bytes[start..end].to_vec()))
        }
    }

    #[cfg(feature = "testnet4")]
    #[test]
    fn friend_blocks_validates_header_asset_and_full_blocks_before_publish() {
        let (tmp, _session, mut watch, mut history) = workspace(Source::Blocks);
        let mut cfg = Settings::default();
        cfg.source = Source::Blocks;
        let mut status = Status::default();
        let assets = fixtures(false);
        let mut requests = Vec::new();
        friend(
            tmp.path(),
            &mut watch,
            &mut status,
            &mut history,
            &cfg,
            &gate(),
            &mut source(&assets, &mut requests),
        )
        .unwrap();
        assert_eq!(status.height, 8);
        assert_eq!(status.tip, 8);
        assert_eq!(watch.after.height, 8);
        assert!(requests.iter().all(|(_, _, count)| *count <= CHUNK));
        assert!(
            requests
                .iter()
                .any(|(asset, _, _)| *asset == Asset::Headers)
        );
        assert!(
            requests
                .iter()
                .any(|(asset, _, _)| *asset == Asset::Block(8))
        );
    }

    #[cfg(feature = "testnet4")]
    #[test]
    fn friend_accumulator_requires_and_validates_per_block_proofs() {
        let (tmp, _session, mut watch, mut history) = workspace(Source::Accumulator);
        let mut cfg = Settings::default();
        cfg.source = Source::Accumulator;
        let mut status = Status::default();
        let assets = fixtures(true);
        let mut requests = Vec::new();
        friend(
            tmp.path(),
            &mut watch,
            &mut status,
            &mut history,
            &cfg,
            &gate(),
            &mut source(&assets, &mut requests),
        )
        .unwrap();
        assert_eq!(status.height, 8);
        assert_eq!(watch.after.height, 8);
        for height in 1..=8 {
            assert!(
                requests
                    .iter()
                    .any(|(asset, _, _)| *asset == Asset::Proof(height))
            );
        }
    }

    #[test]
    fn archive_ranges_are_chunk_bounded_and_short_ranges_fail_closed() {
        let data = vec![0x6d; CHUNK as usize + 17];
        let mut calls = 0;
        let mut fetch = |_: Asset, offset: u64, count: u32| {
            calls += 1;
            assert!(count <= CHUNK);
            let start = offset as usize;
            let end = (start + count as usize).min(data.len());
            Ok((data.len() as u64, data[start..end].to_vec()))
        };
        assert_eq!(
            fetch_asset(&mut fetch, Asset::Proof(1), &gate()).unwrap(),
            data
        );
        assert_eq!(calls, 2);

        let mut short = |_: Asset, _: u64, _: u32| Ok((64, vec![0; 63]));
        assert!(matches!(
            fetch_asset(&mut short, Asset::Proof(1), &gate()),
            Err(Error::Proof)
        ));
    }
}
