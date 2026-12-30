//! Optional active-profile Electrum observer. Confirmed outpoint-spend events
//! are emitted only after a transaction Merkle proof matches a caller-owned,
//! locally validated header chain. Mempool status remains a selected Electrum
//! server's untrusted claim.

use std::{
    collections::{BTreeMap, BTreeSet},
    io::{Read, Write},
    path::PathBuf,
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, Ordering},
        mpsc::SyncSender,
    },
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

use chain::{
    Network as ChainNetwork, Transaction, Txid,
    electrum::ElectrumClient,
    headers::{BlockHeader, HeaderChain, HeaderTrust},
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::{
    ChainEvent, CompanionError, EventKind, HostedStore, MAX_EVENT_SPENDS, MAX_EVENT_TXIDS, Network,
    Result, SignedChainEvent, SpendKind, VaultConfig, WatchedOutpoint, sign_event, validate_txid,
    validate_vault_config, verify_event_signature,
};

pub const MAX_WATCHED_OUTPOINTS_PER_POLL: usize = 256;
pub const MAX_HISTORY_TRANSACTIONS_PER_POLL: usize = 20_000;
pub const TESTNET_CANCEL_BROADCAST_ACK: &str = "BROADCAST PRE-SIGNED CANCELLATIONS ON TESTNET4";
/// Legacy CLI status text only; Mainnet authorization is always rejected.
pub const MAINNET_CANCEL_BROADCAST_ACK: &str =
    "MAINNET AUTO-CANCEL DISABLED UNTIL VALIDATING NODE MEMPOOL CHECK";

/// Caller-owned explicit opt-in. The daemon never constructs this permit or
/// enables relaying as part of `serve`.
#[derive(Debug)]
pub struct CancelBroadcastPermit {
    network: Network,
    _private: (),
}

/// Backwards-compatible name for callers that explicitly enable Testnet4 relay.
pub type TestnetCancelBroadcastPermit = CancelBroadcastPermit;

/// Validates the exact acknowledgement for the active profile and binds the
/// resulting permit to that profile.
pub fn authorize_cancel_broadcast(acknowledgement: &str) -> Result<CancelBroadcastPermit> {
    if Network::active() == Network::Mainnet {
        return Err(CompanionError::Policy(
            "Mainnet auto-cancel is disabled until a consensus-validating node confirms the conflict in its mempool".into(),
        ));
    }
    if acknowledgement != Network::active().relay_acknowledgement() {
        return Err(CompanionError::Invalid(format!(
            "exact {} broadcast acknowledgement is required",
            Network::active().badge()
        )));
    }
    Ok(CancelBroadcastPermit {
        network: Network::active(),
        _private: (),
    })
}

pub fn authorize_testnet_cancel_broadcast(
    acknowledgement: &str,
) -> Result<TestnetCancelBroadcastPermit> {
    if Network::active() != Network::Testnet4 || acknowledgement != TESTNET_CANCEL_BROADCAST_ACK {
        return Err(CompanionError::Invalid(
            "explicit Testnet4 broadcast acknowledgement is required".into(),
        ));
    }
    authorize_cancel_broadcast(acknowledgement)
}

pub fn authorize_mainnet_cancel_broadcast(acknowledgement: &str) -> Result<CancelBroadcastPermit> {
    if Network::active() != Network::Mainnet || acknowledgement != MAINNET_CANCEL_BROADCAST_ACK {
        return Err(CompanionError::Invalid(
            "explicit Mainnet broadcast acknowledgement is required".into(),
        ));
    }
    authorize_cancel_broadcast(acknowledgement)
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AutoCancelReceipt {
    pub network: Network,
    pub conflicting_txid: String,
    pub cancellation_txid: String,
    pub previous_txid: String,
    pub previous_vout: u32,
    /// The selected Electrum broadcaster accepted the txid; inclusion is unknown.
    pub accepted_by_broadcaster: bool,
    pub confirmed: bool,
    pub broadcast: bool,
}

#[derive(Debug, Clone)]
pub struct AutoCancelOptions {
    pub cancellation_endpoint: String,
    pub broadcast_endpoint: String,
    pub acknowledgement: String,
}

#[derive(Debug, Clone)]
pub struct ObserverServiceConfig {
    pub recovery_endpoint: String,
    pub arti_dir: PathBuf,
    pub event_key_dir: PathBuf,
    pub poll_interval_seconds: u64,
    pub auto_cancel: Option<AutoCancelOptions>,
}

#[derive(Debug, Clone)]
pub struct ObservationReport {
    pub tip_height: u32,
    pub trusted_snapshot_anchor: Option<u32>,
    pub candidate_transactions: usize,
    pub confirmed_spends: usize,
    pub mempool_spends: usize,
    pub events: Vec<ChainEvent>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct DetectedReorg {
    fork_height: u32,
    fork_hash: String,
    target_height: u32,
    target_hash: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum HeaderAdvance {
    CatchingUp,
    Synced,
    Reorganized(DetectedReorg),
}

/// Downloads and fully validates at most one 2016-header batch from an
/// active-profile-pinned Electrum connection. Start with `HeaderChain::active()`
/// for genesis-based validation, or explicitly construct a trusted snapshot
/// context with `HeaderChain::from_trusted_context` for the active profile.
pub fn advance_header_chain<S: Read + Write>(
    electrum: &mut ElectrumClient<S>,
    headers: &mut HeaderChain,
    adjusted_time: u64,
    max_headers: u32,
) -> Result<bool> {
    Ok(matches!(
        advance_header_chain_with_reorg(electrum, headers, adjusted_time, max_headers)?,
        HeaderAdvance::Synced | HeaderAdvance::Reorganized(_)
    ))
}

fn advance_header_chain_with_reorg<S: Read + Write>(
    electrum: &mut ElectrumClient<S>,
    headers: &mut HeaderChain,
    adjusted_time: u64,
    max_headers: u32,
) -> Result<HeaderAdvance> {
    if max_headers == 0 || max_headers > 2_016 {
        return Err(CompanionError::Invalid(
            "header catch-up batch must be 1..=2016".into(),
        ));
    }
    if electrum.network() != ChainNetwork::active() || headers.network() != ChainNetwork::active() {
        return Err(CompanionError::Invalid(format!(
            "observer chain profile must be active {}",
            Network::active().name()
        )));
    }
    let (remote_height, remote_header) = chain_result(electrum.subscribe_headers())?;
    let local_height = headers.tip().height;
    if remote_height == local_height && remote_header.hash() == headers.tip().hash {
        return Ok(HeaderAdvance::Synced);
    }

    let base_height = headers.base_height();
    let local_entry = headers
        .at_height(local_height)
        .ok_or_else(|| CompanionError::Invalid("local header tip is missing".into()))?;
    let remote_at_local = if remote_height >= local_height {
        Some(remote_header_at(electrum, local_height)?)
    } else {
        None
    };
    if remote_height > local_height
        && remote_at_local.is_some_and(|header| header.hash() == local_entry.hash)
    {
        let count = (remote_height - local_height).min(max_headers);
        let start = local_height
            .checked_add(1)
            .ok_or_else(|| CompanionError::Invalid("header height overflow".into()))?;
        let batch = chain_result(electrum.get_headers(start, count))?;
        if batch.is_empty() {
            return Ok(HeaderAdvance::CatchingUp);
        }
        // Validate a complete response against a private candidate first.
        let mut candidate = headers.clone();
        for header in &batch {
            candidate
                .append(*header, adjusted_time)
                .map_err(|error| invalid_chain(error.to_string()))?;
        }
        if candidate.tip().height == remote_height && candidate.tip().hash != remote_header.hash() {
            return Err(CompanionError::Invalid(
                "Electrum returned a header chain that conflicts with its subscribed tip".into(),
            ));
        }
        *headers = candidate;
        return Ok(if headers.tip().height >= remote_height {
            HeaderAdvance::Synced
        } else {
            HeaderAdvance::CatchingUp
        });
    }

    let boundary = remote_height.min(local_height);
    if boundary < base_height {
        return Ok(HeaderAdvance::CatchingUp);
    }
    let local_boundary = headers.at_height(boundary).ok_or_else(|| {
        CompanionError::Invalid("local chain is missing comparison height".into())
    })?;
    let remote_boundary = if boundary == local_height {
        remote_at_local.ok_or_else(|| {
            CompanionError::Invalid("Electrum comparison header is unavailable".into())
        })?
    } else {
        remote_header_at(electrum, boundary)?
    };
    if remote_boundary.hash() == local_boundary.hash {
        // The peer only has a shorter prefix of the current best chain.
        return Ok(HeaderAdvance::CatchingUp);
    }

    let remote_base = remote_header_at(electrum, base_height)?;
    let local_base = headers
        .at_height(base_height)
        .ok_or_else(|| CompanionError::Invalid("trusted header anchor is missing".into()))?;
    if remote_base.hash() != local_base.hash {
        return Err(CompanionError::Invalid(
            "Electrum branch conflicts with the local trusted header anchor".into(),
        ));
    }

    // Find the last common header without changing `headers`.
    let mut common_height = base_height;
    let mut divergent_height = boundary;
    while divergent_height.saturating_sub(common_height) > 1 {
        let middle = common_height + (divergent_height - common_height) / 2;
        let remote = remote_header_at(electrum, middle)?;
        let local = headers
            .at_height(middle)
            .ok_or_else(|| CompanionError::Invalid("local header history has a gap".into()))?;
        if remote.hash() == local.hash {
            common_height = middle;
        } else {
            divergent_height = middle;
        }
    }

    let fork_hash = headers
        .at_height(common_height)
        .ok_or_else(|| CompanionError::Invalid("common ancestor is missing".into()))?
        .hash
        .to_display_hex();
    let mut candidate = headers
        .fork_from_common_ancestor(common_height, &[], adjusted_time)
        .map_err(|error| invalid_chain(error.to_string()))?;
    let mut next_height = common_height
        .checked_add(1)
        .ok_or_else(|| CompanionError::Invalid("header height overflow".into()))?;
    while next_height <= remote_height {
        let count = (remote_height - next_height + 1).min(2_016);
        let batch = chain_result(electrum.get_headers(next_height, count))?;
        if batch.len() != count as usize {
            return Err(CompanionError::Invalid(
                "Electrum returned an incomplete replacement header range".into(),
            ));
        }
        for header in batch {
            candidate
                .append(header, adjusted_time)
                .map_err(|error| invalid_chain(error.to_string()))?;
        }
        next_height = next_height
            .checked_add(count)
            .ok_or_else(|| CompanionError::Invalid("header height overflow".into()))?;
    }
    if candidate.tip().height != remote_height || candidate.tip().hash != remote_header.hash() {
        return Err(CompanionError::Invalid(
            "Electrum replacement branch disagrees with its subscribed tip".into(),
        ));
    }
    let target = DetectedReorg {
        fork_height: common_height,
        fork_hash,
        target_height: candidate.tip().height,
        target_hash: candidate.tip().hash.to_display_hex(),
    };
    if !headers
        .adopt_if_more_work(candidate)
        .map_err(|error| invalid_chain(error.to_string()))?
    {
        return Ok(HeaderAdvance::CatchingUp);
    }
    Ok(HeaderAdvance::Reorganized(target))
}

fn remote_header_at<S: Read + Write>(
    electrum: &mut ElectrumClient<S>,
    height: u32,
) -> Result<BlockHeader> {
    chain_result(electrum.get_headers(height, 1))?
        .into_iter()
        .next()
        .ok_or_else(|| CompanionError::Invalid("Electrum returned no requested header".into()))
}

/// Scans one bounded batch of watched outpoints. The caller supplies the
/// server's last accepted height/sequence so polling can resume after restart.
/// Returned events are unsigned; sign them with the separately pinned observer
/// key before submitting them through the authenticated tenant API.
pub fn observe_spends<S: Read + Write>(
    electrum: &mut ElectrumClient<S>,
    headers: &HeaderChain,
    watched: &[WatchedOutpoint],
    last_applied_height: u32,
    next_sequence: u64,
    observed_at: u64,
) -> Result<ObservationReport> {
    observe_spends_inner(
        electrum,
        headers,
        watched,
        last_applied_height,
        next_sequence,
        observed_at,
        true,
    )
}

fn observe_reorg_spends<S: Read + Write>(
    electrum: &mut ElectrumClient<S>,
    headers: &HeaderChain,
    watched: &[WatchedOutpoint],
    last_applied_height: u32,
    next_sequence: u64,
    observed_at: u64,
    target_height: u32,
) -> Result<ObservationReport> {
    let replay_headers = headers
        .fork_from_common_ancestor(target_height, &[], observed_at)
        .map_err(|error| invalid_chain(error.to_string()))?;
    observe_spends_inner(
        electrum,
        &replay_headers,
        watched,
        last_applied_height,
        next_sequence,
        observed_at,
        false,
    )
}

fn observe_spends_inner<S: Read + Write>(
    electrum: &mut ElectrumClient<S>,
    headers: &HeaderChain,
    watched: &[WatchedOutpoint],
    last_applied_height: u32,
    next_sequence: u64,
    observed_at: u64,
    include_mempool: bool,
) -> Result<ObservationReport> {
    if watched.len() > MAX_WATCHED_OUTPOINTS_PER_POLL {
        return Err(CompanionError::Invalid(format!(
            "observer accepts at most {MAX_WATCHED_OUTPOINTS_PER_POLL} watched outpoints per poll"
        )));
    }
    if electrum.network() != ChainNetwork::active() || headers.network() != ChainNetwork::active() {
        return Err(CompanionError::Invalid(format!(
            "observer chain profile must be active {}",
            Network::active().name()
        )));
    }
    if last_applied_height > headers.tip().height {
        return Err(CompanionError::Invalid(
            "tenant height exceeds the verified local header tip".into(),
        ));
    }
    if next_sequence == 0 {
        return Err(CompanionError::Invalid(
            "observer sequence must start at one".into(),
        ));
    }

    let mut watched_keys = BTreeSet::new();
    let mut scripts = BTreeSet::new();
    let mut parent_transactions = BTreeMap::<String, Transaction>::new();
    for outpoint in watched {
        let key = (
            outpoint.previous_txid.to_ascii_lowercase(),
            outpoint.previous_vout,
        );
        if !watched_keys.insert(key.clone()) {
            return Err(CompanionError::Invalid(
                "observer input contains duplicate watched outpoints".into(),
            ));
        }
        let parent_txid =
            Txid::from_display_hex(&key.0).map_err(|error| invalid_chain(error.to_string()))?;
        let parent = if let Some(parent) = parent_transactions.get(&key.0) {
            parent
        } else {
            if parent_transactions.len() >= MAX_WATCHED_OUTPOINTS_PER_POLL {
                return Err(CompanionError::Invalid(
                    "observer parent transaction limit reached".into(),
                ));
            }
            let parent = chain_result(electrum.get_transaction(parent_txid))?;
            parent_transactions.insert(key.0.clone(), parent);
            parent_transactions.get(&key.0).expect("inserted above")
        };
        let output = parent.outputs.get(key.1 as usize).ok_or_else(|| {
            CompanionError::Invalid(
                "watched outpoint index is absent from parent transaction".into(),
            )
        })?;
        scripts.insert(output.script_pubkey.clone());
    }

    let mut histories = BTreeMap::<String, i64>::new();
    for script in scripts {
        for entry in chain_result(electrum.script_history(&script))? {
            let key = entry.txid.to_display_hex();
            if let Some(previous_height) = histories.get(&key) {
                if *previous_height != entry.height {
                    return Err(CompanionError::Invalid(
                        "Electrum returned inconsistent history heights".into(),
                    ));
                }
            } else {
                if histories.len() >= MAX_HISTORY_TRANSACTIONS_PER_POLL {
                    return Err(CompanionError::Invalid(
                        "observer history candidate limit reached".into(),
                    ));
                }
                histories.insert(key, entry.height);
            }
        }
    }

    let mut block_spends = BTreeMap::<u32, BTreeMap<String, BTreeSet<(String, u32)>>>::new();
    let mut mempool_spends = BTreeMap::<String, BTreeSet<(String, u32)>>::new();
    let mut confirmed_spend_count = 0usize;
    let mut mempool_spend_count = 0usize;
    for (txid_hex, claimed_height) in &histories {
        if *claimed_height < 0 {
            return Err(CompanionError::Invalid(
                "Electrum returned a negative transaction history height".into(),
            ));
        }
        if *claimed_height > 0 {
            let height = u32::try_from(*claimed_height).map_err(|_| {
                CompanionError::Invalid(
                    "Electrum history height is outside the supported range".into(),
                )
            })?;
            if height <= last_applied_height || height > headers.tip().height {
                continue;
            }
        } else if !include_mempool {
            continue;
        }
        let txid =
            Txid::from_display_hex(txid_hex).map_err(|error| invalid_chain(error.to_string()))?;
        let transaction = chain_result(electrum.get_transaction(txid))?;
        let spending_txid = transaction.txid.to_display_hex();
        let spends = transaction
            .inputs
            .iter()
            .filter_map(|input| {
                let key = (
                    input.previous_output.txid.to_display_hex(),
                    input.previous_output.vout,
                );
                watched_keys.contains(&key).then_some(key)
            })
            .collect::<BTreeSet<_>>();
        if spends.is_empty() {
            continue;
        }
        if *claimed_height == 0 {
            mempool_spend_count = mempool_spend_count.saturating_add(spends.len());
            mempool_spends.insert(spending_txid, spends);
            continue;
        }

        let height = u32::try_from(*claimed_height).map_err(|_| {
            CompanionError::Invalid("Electrum history height is outside the supported range".into())
        })?;
        let header = headers.at_height(height).ok_or_else(|| {
            CompanionError::Invalid(
                "verified headers do not cover an Electrum-reported spend height".into(),
            )
        })?;
        let proof = chain_result(electrum.get_merkle(txid, height))?;
        if !proof.verify(&header.header) {
            return Err(CompanionError::Invalid(
                "Electrum transaction Merkle proof does not match validated header".into(),
            ));
        }
        confirmed_spend_count = confirmed_spend_count.saturating_add(spends.len());
        block_spends
            .entry(height)
            .or_default()
            .insert(spending_txid, spends);
    }

    let mut events = Vec::new();
    let mut sequence = next_sequence;
    if !mempool_spends.is_empty() {
        events.push(build_event(
            sequence,
            EventKind::Mempool,
            None,
            None,
            mempool_spends,
            observed_at,
        )?);
        sequence = increment_sequence(sequence)?;
    }
    for (height, spends) in block_spends {
        let header = headers
            .at_height(height)
            .ok_or_else(|| CompanionError::Invalid("verified block header disappeared".into()))?;
        events.push(build_event(
            sequence,
            EventKind::Block,
            Some(height),
            Some(header.hash.to_display_hex()),
            spends,
            observed_at,
        )?);
        sequence = increment_sequence(sequence)?;
    }
    if headers.tip().height > last_applied_height
        && events
            .iter()
            .filter(|event| matches!(event.kind, EventKind::Block))
            .all(|event| event.height != Some(headers.tip().height))
    {
        events.push(ChainEvent {
            network: Network::active(),
            sequence,
            kind: EventKind::Block,
            height: Some(headers.tip().height),
            block_hash: Some(headers.tip().hash.to_display_hex()),
            txids: Vec::new(),
            spends: Vec::new(),
            reorg: None,
            observed_at,
        });
    }

    let trusted_snapshot_anchor = match headers.trust() {
        HeaderTrust::GenesisValidated => None,
        HeaderTrust::TrustedSnapshot { first_height } => Some(*first_height),
    };
    Ok(ObservationReport {
        tip_height: headers.tip().height,
        trusted_snapshot_anchor,
        candidate_transactions: histories.len(),
        confirmed_spends: confirmed_spend_count,
        mempool_spends: mempool_spend_count,
        events,
    })
}

/// Rechecks a mempool conflict over a separate Cancellation endpoint, verifies
/// every conflict prevout, verifies the pinned P2WSH cancellation signature
/// against the actual funding prevout and relay-only transaction policy, then
/// relays the exact `CancelToCold` template over a distinct Broadcast endpoint.
/// It performs no signing of Bitcoin inputs. A receipt means the selected
/// Electrum server returned the exact txid; it does not mean the transaction
/// was mined or executed by a general script interpreter.
// Keep the adapter arguments explicit for existing observer callers.
#[allow(clippy::too_many_arguments)]
pub fn auto_cancel_if_conflict<C: Read + Write, B: Read + Write>(
    cancellation_electrum: &mut ElectrumClient<C>,
    broadcast_electrum: &mut ElectrumClient<B>,
    permit: &CancelBroadcastPermit,
    event_signer_pubkey_hex: &str,
    event: &SignedChainEvent,
    vault: &VaultConfig,
    expected_server_pubkey_hex: &str,
    observed_spend: &crate::ObservedSpend,
    cancellation_template_id: &str,
) -> Result<Option<AutoCancelReceipt>> {
    auto_cancel_if_conflict_with_claim(
        cancellation_electrum,
        broadcast_electrum,
        permit,
        event_signer_pubkey_hex,
        event,
        vault,
        expected_server_pubkey_hex,
        observed_spend,
        cancellation_template_id,
        |_| Ok(true),
    )
}

#[allow(clippy::too_many_arguments)]
pub fn auto_cancel_if_conflict_with_claim<C: Read + Write, B: Read + Write>(
    cancellation_electrum: &mut ElectrumClient<C>,
    broadcast_electrum: &mut ElectrumClient<B>,
    permit: &CancelBroadcastPermit,
    event_signer_pubkey_hex: &str,
    event: &SignedChainEvent,
    vault: &VaultConfig,
    expected_server_pubkey_hex: &str,
    observed_spend: &crate::ObservedSpend,
    cancellation_template_id: &str,
    claim_action: impl FnMut(&str) -> Result<bool>,
) -> Result<Option<AutoCancelReceipt>> {
    auto_cancel_if_conflict_with_state(
        cancellation_electrum,
        broadcast_electrum,
        permit,
        event_signer_pubkey_hex,
        event,
        vault,
        expected_server_pubkey_hex,
        observed_spend,
        cancellation_template_id,
        claim_action,
        |_| Ok(()),
    )
}

/// Stateful variant that records successful broadcast acceptance separately
/// from the pre-broadcast claim. Pending claims are retried after errors or
/// restarts; `accept_action` runs only after Electrum returns the exact txid.
#[allow(clippy::too_many_arguments)]
pub fn auto_cancel_if_conflict_with_state<C: Read + Write, B: Read + Write>(
    cancellation_electrum: &mut ElectrumClient<C>,
    broadcast_electrum: &mut ElectrumClient<B>,
    permit: &CancelBroadcastPermit,
    event_signer_pubkey_hex: &str,
    event: &SignedChainEvent,
    vault: &VaultConfig,
    expected_server_pubkey_hex: &str,
    observed_spend: &crate::ObservedSpend,
    cancellation_template_id: &str,
    mut claim_action: impl FnMut(&str) -> Result<bool>,
    mut accept_action: impl FnMut(&str) -> Result<()>,
) -> Result<Option<AutoCancelReceipt>> {
    verify_event_signature(event_signer_pubkey_hex, event)?;
    if permit.network != Network::active() {
        return Err(CompanionError::Invalid(
            "broadcast permit does not match the active profile".into(),
        ));
    }
    let observation_scope_valid = match event.event.kind {
        EventKind::Mempool => {
            event.event.height.is_none()
                && event.event.block_hash.is_none()
                && event.event.reorg.is_none()
        }
        EventKind::Block => {
            event.event.height.is_some()
                && event
                    .event
                    .block_hash
                    .as_deref()
                    .is_some_and(|hash| validate_txid(hash).is_ok())
        }
        EventKind::ReorgStart | EventKind::ReorgCommit => false,
    };
    if !observation_scope_valid
        || !event
            .event
            .txids
            .iter()
            .any(|txid| txid.eq_ignore_ascii_case(&observed_spend.spending_txid))
        || !event.event.spends.iter().any(|spend| {
            spend
                .previous_txid
                .eq_ignore_ascii_case(&observed_spend.previous_txid)
                && spend.previous_vout == observed_spend.previous_vout
                && spend
                    .spending_txid
                    .eq_ignore_ascii_case(&observed_spend.spending_txid)
        })
    {
        return Ok(None);
    }
    validate_txid(&observed_spend.previous_txid)?;
    validate_txid(&observed_spend.spending_txid)?;
    validate_vault_config(vault, expected_server_pubkey_hex)?;
    if vault.templates.iter().any(|template| {
        template
            .txid
            .eq_ignore_ascii_case(&observed_spend.spending_txid)
    }) {
        return Ok(None);
    }
    let template = vault
        .templates
        .iter()
        .find(|template| template.id == cancellation_template_id)
        .ok_or_else(|| CompanionError::Invalid("unknown cancellation template".into()))?;
    if template.kind != SpendKind::CancelToCold {
        return Err(CompanionError::Policy(
            "automatic cancellation requires a fixed-cold template".into(),
        ));
    }
    let target = (
        Txid::from_display_hex(&observed_spend.previous_txid)
            .map_err(|error| CompanionError::Invalid(error.to_string()))?,
        observed_spend.previous_vout,
    );
    let competing_cancellations = vault
        .templates
        .iter()
        .filter(|candidate| candidate.kind == SpendKind::CancelToCold)
        .filter(|candidate| {
            let Ok(raw) = hex::decode(&candidate.raw_tx_hex) else {
                return false;
            };
            let Ok(transaction) = Transaction::parse(&raw) else {
                return false;
            };
            transaction.inputs.len() == 1
                && transaction.inputs[0].previous_output.txid == target.0
                && transaction.inputs[0].previous_output.vout == target.1
        })
        .count();
    if competing_cancellations != 1 {
        return Err(CompanionError::Policy(
            "automatic cancellation requires exactly one pinned cold template for the outpoint"
                .into(),
        ));
    }
    let cancellation_raw = hex::decode(&template.raw_tx_hex)
        .map_err(|_| CompanionError::Invalid("cancellation transaction is not hex".into()))?;
    let cancellation_tx = Transaction::parse(&cancellation_raw).map_err(|error| {
        CompanionError::Invalid(format!("invalid cancellation transaction: {error}"))
    })?;
    if cancellation_tx.inputs.len() != 1
        || !cancellation_tx.inputs.iter().any(|input| {
            input.previous_output.txid == target.0 && input.previous_output.vout == target.1
        })
    {
        return Err(CompanionError::Policy(
            "automatic cancellation must spend exactly the observed outpoint".into(),
        ));
    }
    chain_result(cancellation_electrum.check_active())?;
    chain_result(broadcast_electrum.check_active())?;
    let parent = chain_result(cancellation_electrum.get_transaction(target.0))?;
    let prevout = parent.outputs.get(target.1 as usize).ok_or_else(|| {
        CompanionError::Invalid(
            "observed prevout is absent from its verified parent transaction".into(),
        )
    })?;
    if template.input_value_sats != prevout.value_sats || cancellation_tx.outputs.len() != 1 {
        return Err(CompanionError::Policy(
            "cancellation template does not commit to the actual single prevout".into(),
        ));
    }
    let script_policy = vault.script_policy.as_ref().ok_or_else(|| {
        CompanionError::Policy(
            "automatic cancellation requires a pinned native-P2WSH script policy".into(),
        )
    })?;
    let recovery_policy = recovery_policy(vault, script_policy)?;
    let recovery_utxo = ::vault::Utxo {
        outpoint: ::vault::OutPoint {
            txid: target.0.to_display_hex(),
            vout: target.1,
        },
        value_sats: prevout.value_sats,
        script_pubkey: prevout.script_pubkey.clone(),
    };
    let fee_sats = prevout
        .value_sats
        .checked_sub(cancellation_tx.outputs[0].value_sats)
        .ok_or_else(|| CompanionError::Policy("cancellation output exceeds its input".into()))?;
    let prepared = if prevout.script_pubkey == recovery_policy.funding_script_pubkey() {
        recovery_policy.prepare_funding_cancel(recovery_utxo, fee_sats)
    } else if prevout.script_pubkey == recovery_policy.staged_script_pubkey() {
        recovery_policy.prepare_staged_cancel(recovery_utxo, fee_sats)
    } else {
        return Err(CompanionError::Policy(
            "observed prevout does not match the configured recovery vault".into(),
        ));
    }
    .map_err(|error| CompanionError::Policy(format!("cancellation policy rejected: {error}")))?;
    recovery_policy
        .verify_signed(&prepared, &cancellation_raw)
        .map_err(|error| {
            CompanionError::Policy(format!("cancellation signature rejected: {error}"))
        })?;
    let history = chain_result(cancellation_electrum.script_history(&prevout.script_pubkey))?;
    let observed_txid = Txid::from_display_hex(&observed_spend.spending_txid)
        .map_err(|error| CompanionError::Invalid(error.to_string()))?;
    let Some(history_entry) = history.iter().find(|entry| entry.txid == observed_txid) else {
        return Ok(None);
    };
    if history_entry.height != 0 {
        return Ok(None);
    }
    let actual_conflict = chain_result(cancellation_electrum.get_transaction(observed_txid))?;
    if actual_conflict.txid != observed_txid || actual_conflict.inputs.len() > 256 {
        return Ok(None);
    }
    if !actual_conflict.inputs.iter().any(|input| {
        input.previous_output.txid == target.0 && input.previous_output.vout == target.1
    }) {
        return Ok(None);
    }
    let mut actual_inputs = BTreeSet::new();
    for input in &actual_conflict.inputs {
        let input_outpoint = (
            input.previous_output.txid.to_display_hex(),
            input.previous_output.vout,
        );
        if !actual_inputs.insert(input_outpoint) {
            return Ok(None);
        }
        if input.previous_output.txid == target.0 {
            if parent
                .outputs
                .get(input.previous_output.vout as usize)
                .is_none()
            {
                return Ok(None);
            }
        } else {
            // Fetching every input parent bounds the mempool decision to
            // transactions whose full prevout set is locally inspectable.
            // No conflict is actionable when a parent or output is missing.
            let fetched =
                chain_result(cancellation_electrum.get_transaction(input.previous_output.txid))?;
            if fetched
                .outputs
                .get(input.previous_output.vout as usize)
                .is_none()
            {
                return Ok(None);
            }
        };
    }
    if !actual_inputs.contains(&(target.0.to_display_hex(), target.1)) {
        return Ok(None);
    }
    let action_id = auto_cancel_action_id(
        &vault.id,
        &template.id,
        &template.txid,
        &observed_spend.previous_txid,
        observed_spend.previous_vout,
        &actual_conflict.txid.to_display_hex(),
    )?;
    if !claim_action(&action_id)? {
        return Ok(None);
    }
    let cancellation_txid =
        chain_result(broadcast_electrum.broadcast_transaction(&cancellation_raw))?;
    accept_action(&action_id).map_err(|error| CompanionError::AutoCancelAcceptedNotPersisted {
        cancellation_txid: cancellation_txid.to_display_hex(),
        reason: error.to_string(),
    })?;
    Ok(Some(AutoCancelReceipt {
        network: Network::active(),
        conflicting_txid: actual_conflict.txid.to_display_hex(),
        cancellation_txid: cancellation_txid.to_display_hex(),
        previous_txid: target.0.to_display_hex(),
        previous_vout: target.1,
        accepted_by_broadcaster: true,
        confirmed: false,
        broadcast: true,
    }))
}

pub fn auto_cancel_action_id(
    vault_id: &str,
    template_id: &str,
    template_txid: &str,
    previous_txid: &str,
    previous_vout: u32,
    conflicting_txid: &str,
) -> Result<String> {
    crate::validate_id(vault_id)?;
    crate::validate_id(template_id)?;
    validate_txid(template_txid)?;
    validate_txid(previous_txid)?;
    validate_txid(conflicting_txid)?;
    let mut hash = Sha256::new();
    hash.update(b"netac-companion-auto-cancel-v1\0");
    let canonical_template_txid = template_txid.to_ascii_lowercase();
    let canonical_previous_txid = previous_txid.to_ascii_lowercase();
    let canonical_conflicting_txid = conflicting_txid.to_ascii_lowercase();
    for value in [
        vault_id,
        template_id,
        canonical_template_txid.as_str(),
        canonical_previous_txid.as_str(),
        canonical_conflicting_txid.as_str(),
    ] {
        hash.update((value.len() as u32).to_be_bytes());
        hash.update(value.as_bytes());
    }
    hash.update(previous_vout.to_be_bytes());
    Ok(hex::encode(hash.finalize()))
}

fn build_event(
    sequence: u64,
    kind: EventKind,
    height: Option<u32>,
    block_hash: Option<String>,
    spends_by_txid: BTreeMap<String, BTreeSet<(String, u32)>>,
    observed_at: u64,
) -> Result<ChainEvent> {
    let mut txids = Vec::with_capacity(spends_by_txid.len());
    let mut spends = Vec::new();
    for (txid, outpoints) in spends_by_txid {
        txids.push(txid.clone());
        for (previous_txid, previous_vout) in outpoints {
            spends.push(crate::ObservedSpend {
                previous_txid,
                previous_vout,
                spending_txid: txid.clone(),
            });
        }
    }
    if txids.len() > MAX_EVENT_TXIDS || spends.len() > MAX_EVENT_SPENDS {
        return Err(CompanionError::Invalid(
            "one block/mempool observation exceeds event item limits".into(),
        ));
    }
    Ok(ChainEvent {
        network: Network::active(),
        sequence,
        kind,
        height,
        block_hash,
        txids,
        spends,
        reorg: None,
        observed_at,
    })
}

fn increment_sequence(sequence: u64) -> Result<u64> {
    sequence
        .checked_add(1)
        .ok_or_else(|| CompanionError::Invalid("observer event sequence exhausted".into()))
}

fn reorg_anchors_for_snapshot(
    snapshot: &crate::hosted::ObserverTenantSnapshot,
    reorg: &DetectedReorg,
    headers: &HeaderChain,
) -> Result<crate::ReorgAnchors> {
    if reorg.fork_height > snapshot.last_height || reorg.target_height < reorg.fork_height {
        return Err(CompanionError::Invalid(
            "tenant cursor is outside the detected reorganization range".into(),
        ));
    }
    let fork = headers.at_height(reorg.fork_height).ok_or_else(|| {
        CompanionError::Invalid("reorganization fork is not in the validated header chain".into())
    })?;
    let target = headers.at_height(reorg.target_height).ok_or_else(|| {
        CompanionError::Invalid("reorganization target is not in the validated header chain".into())
    })?;
    let fork_hash = fork.hash.to_display_hex();
    let target_hash = target.hash.to_display_hex();
    if !fork_hash.eq_ignore_ascii_case(&reorg.fork_hash)
        || !target_hash.eq_ignore_ascii_case(&reorg.target_hash)
    {
        return Err(CompanionError::Invalid(
            "detected reorganization anchors no longer match validated headers".into(),
        ));
    }
    let old_cursor_hash = snapshot
        .last_block_hash
        .clone()
        .or_else(|| {
            (snapshot.last_height == headers.base_height())
                .then(|| headers.at_height(snapshot.last_height))
                .flatten()
                .map(|entry| entry.hash.to_display_hex())
        })
        .ok_or_else(|| {
            CompanionError::Invalid(
                "tenant cursor has no block hash to anchor the reorganization".into(),
            )
        })?;
    validate_txid(&old_cursor_hash)?;
    Ok(crate::ReorgAnchors {
        version: 1,
        old_cursor_height: snapshot.last_height,
        old_cursor_hash,
        fork_height: reorg.fork_height,
        fork_hash,
        target_height: reorg.target_height,
        target_hash,
    })
}

fn full_rescan_reorg(headers: &HeaderChain) -> Result<DetectedReorg> {
    let fork = headers
        .at_height(headers.base_height())
        .ok_or_else(|| CompanionError::Invalid("trusted header base is missing".into()))?;
    Ok(DetectedReorg {
        fork_height: fork.height,
        fork_hash: fork.hash.to_display_hex(),
        target_height: headers.tip().height,
        target_hash: headers.tip().hash.to_display_hex(),
    })
}

fn snapshot_cursor_matches(
    snapshot: &crate::hosted::ObserverTenantSnapshot,
    headers: &HeaderChain,
) -> bool {
    if snapshot.last_height < headers.base_height() {
        return false;
    }
    headers
        .at_height(snapshot.last_height)
        .is_some_and(|entry| {
            snapshot
                .last_block_hash
                .as_deref()
                .is_some_and(|hash| hash.eq_ignore_ascii_case(&entry.hash.to_display_hex()))
        })
}

fn pending_target_matches(pending: &crate::PendingReorg, headers: &HeaderChain) -> bool {
    headers
        .at_height(pending.anchors.target_height)
        .is_some_and(|entry| {
            entry
                .hash
                .to_display_hex()
                .eq_ignore_ascii_case(&pending.anchors.target_hash)
        })
}

fn reorg_for_tenant(
    snapshot: &crate::hosted::ObserverTenantSnapshot,
    detected: Option<&DetectedReorg>,
    headers: &HeaderChain,
) -> Result<Option<DetectedReorg>> {
    let fresh_cursor = snapshot.last_height == 0 && snapshot.last_block_hash.is_none();
    let cursor_matches = fresh_cursor || snapshot_cursor_matches(snapshot, headers);
    let pending_matches = snapshot
        .pending_reorg
        .as_ref()
        .is_some_and(|pending| pending_target_matches(pending, headers));

    if let Some(reorg) = detected {
        if cursor_matches && pending_matches {
            return Ok(None);
        }
        if snapshot.pending_reorg.is_none()
            && cursor_matches
            && snapshot.last_height <= reorg.fork_height
        {
            return Ok(None);
        }
        if cursor_matches && snapshot.last_height > reorg.fork_height {
            return Ok(Some(reorg.clone()));
        }
        return full_rescan_reorg(headers).map(Some);
    }

    if !cursor_matches || (snapshot.pending_reorg.is_some() && !pending_matches) {
        return full_rescan_reorg(headers).map(Some);
    }
    Ok(None)
}

fn recovery_policy(
    config: &VaultConfig,
    script_policy: &crate::VaultScriptPolicy,
) -> Result<::vault::RecoveryVaultPolicy> {
    let hot = canonical_script_key(&script_policy.hot_pubkey_hex)?;
    let unvault = canonical_script_key(&script_policy.unvault_pubkey_hex)?;
    let cold_key = canonical_script_key(&script_policy.cold_pubkey_hex)?;
    let cold_script = hex::decode(&config.cold_script_pubkey_hex)
        .map_err(|_| CompanionError::Invalid("vault cold script is not hex".into()))?;
    let destinations = config
        .allowed_script_pubkeys_hex
        .iter()
        .map(|script| {
            hex::decode(script)
                .map_err(|_| CompanionError::Invalid("vault destination script is not hex".into()))
        })
        .collect::<Result<Vec<_>>>()?;
    ::vault::RecoveryVaultPolicy::new(
        hot,
        unvault,
        cold_key,
        script_policy.delay_blocks,
        cold_script,
        destinations,
        config.max_amount_sats,
        config.max_fee_sats,
        config.max_fee_rate_sat_vb,
    )
    .map_err(|error| CompanionError::Invalid(format!("invalid P2WSH policy: {error}")))
}

fn canonical_script_key(value: &str) -> Result<[u8; 33]> {
    let canonical = crate::canonical_pubkey_hex(value)?;
    hex::decode(canonical)
        .map_err(|_| CompanionError::Invalid("invalid P2WSH policy key".into()))?
        .try_into()
        .map_err(|_| CompanionError::Invalid("invalid P2WSH policy key length".into()))
}

fn chain_result<T>(result: chain::Result<T>) -> Result<T> {
    result.map_err(|error| invalid_chain(error.to_string()))
}

fn invalid_chain(message: String) -> CompanionError {
    CompanionError::Invalid(format!("{} observer: {message}", Network::active().label()))
}

/// Opens an already configured transport as a Recovery-role Electrum stream
/// and verifies its active-profile genesis header before use. The endpoint is
/// explicit; there is no DNS fallback or sync-engine dependency.
#[cfg(feature = "observer")]
pub fn connect_electrum_via_router(
    router: &mut transport::Router,
    endpoint: &str,
) -> Result<ElectrumClient<Box<dyn transport::Duplex>>> {
    let endpoint = transport::Endpoint::parse(endpoint)?;
    let stream = router.connect(transport::Role::Recovery, &endpoint)?;
    chain_result(ElectrumClient::connect_active(stream))
}

/// Makes the two external destinations explicit and keeps their Tor circuit
/// roles separated. Merely calling this function does not grant broadcast
/// permission; the caller must provide an exact active-profile permit.
#[cfg(feature = "observer")]
#[allow(clippy::too_many_arguments)]
pub fn auto_cancel_via_router(
    router: &mut transport::Router,
    cancellation_endpoint: &str,
    broadcast_endpoint: &str,
    permit: &CancelBroadcastPermit,
    event_signer_pubkey_hex: &str,
    event: &SignedChainEvent,
    vault: &VaultConfig,
    expected_server_pubkey_hex: &str,
    observed_spend: &crate::ObservedSpend,
    cancellation_template_id: &str,
) -> Result<Option<AutoCancelReceipt>> {
    auto_cancel_via_router_with_claim(
        router,
        cancellation_endpoint,
        broadcast_endpoint,
        permit,
        event_signer_pubkey_hex,
        event,
        vault,
        expected_server_pubkey_hex,
        observed_spend,
        cancellation_template_id,
        |_| Ok(true),
    )
}

#[cfg(feature = "observer")]
#[allow(clippy::too_many_arguments)]
pub fn auto_cancel_via_router_with_claim(
    router: &mut transport::Router,
    cancellation_endpoint: &str,
    broadcast_endpoint: &str,
    permit: &CancelBroadcastPermit,
    event_signer_pubkey_hex: &str,
    event: &SignedChainEvent,
    vault: &VaultConfig,
    expected_server_pubkey_hex: &str,
    observed_spend: &crate::ObservedSpend,
    cancellation_template_id: &str,
    claim_action: impl FnMut(&str) -> Result<bool>,
) -> Result<Option<AutoCancelReceipt>> {
    auto_cancel_via_router_with_state(
        router,
        cancellation_endpoint,
        broadcast_endpoint,
        permit,
        event_signer_pubkey_hex,
        event,
        vault,
        expected_server_pubkey_hex,
        observed_spend,
        cancellation_template_id,
        claim_action,
        |_| Ok(()),
    )
}

/// Router variant that persists the accepted transition after the broadcaster
/// returns the exact pinned cancellation txid. Pending claims remain retryable
/// after transport ambiguity or a failed store write.
#[cfg(feature = "observer")]
#[allow(clippy::too_many_arguments)]
pub fn auto_cancel_via_router_with_state(
    router: &mut transport::Router,
    cancellation_endpoint: &str,
    broadcast_endpoint: &str,
    permit: &CancelBroadcastPermit,
    event_signer_pubkey_hex: &str,
    event: &SignedChainEvent,
    vault: &VaultConfig,
    expected_server_pubkey_hex: &str,
    observed_spend: &crate::ObservedSpend,
    cancellation_template_id: &str,
    claim_action: impl FnMut(&str) -> Result<bool>,
    accept_action: impl FnMut(&str) -> Result<()>,
) -> Result<Option<AutoCancelReceipt>> {
    let cancellation_endpoint = transport::Endpoint::parse(cancellation_endpoint)?;
    let broadcast_endpoint = transport::Endpoint::parse(broadcast_endpoint)?;
    if cancellation_endpoint == broadcast_endpoint {
        return Err(CompanionError::Invalid(
            "cancellation verification and broadcast endpoints must be distinct".into(),
        ));
    }
    let cancellation_stream =
        router.connect(transport::Role::Cancellation, &cancellation_endpoint)?;
    let broadcast_stream = router.connect(transport::Role::Broadcast, &broadcast_endpoint)?;
    let mut cancellation = ElectrumClient::new(cancellation_stream);
    let mut broadcast = ElectrumClient::new(broadcast_stream);
    auto_cancel_if_conflict_with_state(
        &mut cancellation,
        &mut broadcast,
        permit,
        event_signer_pubkey_hex,
        event,
        vault,
        expected_server_pubkey_hex,
        observed_spend,
        cancellation_template_id,
        claim_action,
        accept_action,
    )
}

/// Long-running, opt-in Linux observer loop used by `companion serve
/// --observe-electrum ...`. The key directory contains one 0600 `<tenant>.key`
/// per active tenant, independently matching that tenant's pinned event key.
/// No broadcast client is created unless `auto_cancel` is explicitly present.
#[cfg(feature = "observer")]
pub fn run_observer_daemon(
    store: Arc<Mutex<HostedStore>>,
    config: ObserverServiceConfig,
    stop: Arc<AtomicBool>,
    ready: SyncSender<std::result::Result<(), String>>,
) -> Result<()> {
    if stop.load(Ordering::Relaxed) {
        return Ok(());
    }
    let recovery_endpoint = transport::Endpoint::parse(&config.recovery_endpoint)
        .map_err(|error| invalid_chain(format!("invalid Recovery endpoint: {error}")))?;
    if !(5..=3_600).contains(&config.poll_interval_seconds) {
        return Err(CompanionError::Invalid(
            "observer interval must be between 5 and 3600 seconds".into(),
        ));
    }
    if let Some(auto_cancel) = &config.auto_cancel {
        let cancellation = transport::Endpoint::parse(&auto_cancel.cancellation_endpoint)
            .map_err(|error| invalid_chain(format!("invalid Cancellation endpoint: {error}")))?;
        let broadcast = transport::Endpoint::parse(&auto_cancel.broadcast_endpoint)
            .map_err(|error| invalid_chain(format!("invalid Broadcast endpoint: {error}")))?;
        if recovery_endpoint == cancellation
            || recovery_endpoint == broadcast
            || cancellation == broadcast
        {
            return Err(CompanionError::Invalid(
                "Recovery, Cancellation, and Broadcast endpoints must be distinct".into(),
            ));
        }
        authorize_cancel_broadcast(&auto_cancel.acknowledgement)?;
    }
    crate::check_private_directory(&config.event_key_dir)?;

    let gate = transport::Gate::acquire(
        wallet_policy::NetworkPolicy::default(),
        wallet_policy::Conditions {
            link: wallet_policy::Link::Wifi,
            ..Default::default()
        },
        true,
    )
    .map_err(|error| invalid_chain(format!("observer network gate refused: {error}")))?;
    if stop.load(Ordering::Relaxed) {
        return Ok(());
    }
    let mut router = transport::Router::bootstrap(&config.arti_dir, gate)
        .map_err(|error| invalid_chain(format!("Arti bootstrap failed: {error}")))?;
    if stop.load(Ordering::Relaxed) {
        return Ok(());
    }
    let mut electrum = connect_electrum_via_router(&mut router, &config.recovery_endpoint)?;
    let mut headers = HeaderChain::active()
        .map_err(|error| invalid_chain(format!("cannot initialize active headers: {error}")))?;
    if stop.load(Ordering::Relaxed) {
        return Ok(());
    }
    let startup_snapshots = store
        .lock()
        .map_err(|_| CompanionError::Invalid("hosted store mutex is poisoned".into()))?
        .observer_snapshots()?;
    for snapshot in &startup_snapshots {
        load_tenant_event_key(
            &config.event_key_dir,
            &snapshot.tenant_id,
            &snapshot.event_pubkey_hex,
        )?;
    }
    if stop.load(Ordering::Relaxed) {
        return Ok(());
    }
    if ready.send(Ok(())).is_err() {
        return Err(CompanionError::Invalid(
            "observer startup receiver was dropped".into(),
        ));
    }
    eprintln!(
        "{} observer active; recovery={} auto_cancel={}",
        Network::active().label(),
        recovery_endpoint.hostname(),
        config.auto_cancel.is_some()
    );

    loop {
        if stop.load(Ordering::Relaxed) {
            break;
        }
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_err(|_| CompanionError::Invalid("system clock predates Unix epoch".into()))?
            .as_secs();
        let header_advance =
            match advance_header_chain_with_reorg(&mut electrum, &mut headers, now, 2_016) {
                Ok(value) => value,
                Err(error) => {
                    if stop.load(Ordering::Relaxed) {
                        break;
                    }
                    eprintln!(
                        "{} observer header poll failed; reconnecting: {error}",
                        Network::active().label()
                    );
                    match connect_electrum_via_router(&mut router, &config.recovery_endpoint) {
                        Ok(reconnected) => electrum = reconnected,
                        Err(error) => eprintln!(
                            "{} observer reconnect failed: {error}",
                            Network::active().label()
                        ),
                    }
                    if !sleep_or_stop(Duration::from_secs(config.poll_interval_seconds), &stop) {
                        break;
                    }
                    continue;
                }
            };
        let detected_reorg = match &header_advance {
            HeaderAdvance::Reorganized(reorg) => Some(reorg.clone()),
            _ => None,
        };
        let fully_synced = matches!(
            header_advance,
            HeaderAdvance::Synced | HeaderAdvance::Reorganized(_)
        );
        if stop.load(Ordering::Relaxed) {
            break;
        }
        if fully_synced {
            let snapshots = store
                .lock()
                .map_err(|_| CompanionError::Invalid("hosted store mutex is poisoned".into()))?
                .observer_snapshots()?;
            for snapshot in snapshots {
                if stop.load(Ordering::Relaxed) {
                    break;
                }
                let signing_key = match load_tenant_event_key(
                    &config.event_key_dir,
                    &snapshot.tenant_id,
                    &snapshot.event_pubkey_hex,
                ) {
                    Ok(key) => key,
                    Err(error) => {
                        eprintln!(
                            "observer key unavailable or mismatched tenant={}: {error}",
                            snapshot.tenant_id
                        );
                        continue;
                    }
                };
                let mut pending_reorg = snapshot.pending_reorg.clone();
                let mut replay_height = snapshot.last_height;
                let mut next_sequence = snapshot.next_sequence;
                let tenant_reorg = reorg_for_tenant(&snapshot, detected_reorg.as_ref(), &headers)?;
                if let Some(reorg) = &tenant_reorg {
                    let anchors = match reorg_anchors_for_snapshot(&snapshot, reorg, &headers) {
                        Ok(anchors) => anchors,
                        Err(error) => {
                            eprintln!(
                                "observer cannot anchor reorganization tenant={}: {error}",
                                snapshot.tenant_id
                            );
                            continue;
                        }
                    };
                    let rollback_height = snapshot.last_height.min(anchors.fork_height);
                    let rollback_hash = match headers.at_height(rollback_height) {
                        Some(entry) => entry.hash.to_display_hex(),
                        None => {
                            eprintln!(
                                "observer reorganization anchor is unavailable tenant={}",
                                snapshot.tenant_id
                            );
                            continue;
                        }
                    };
                    let start = ChainEvent {
                        network: Network::active(),
                        sequence: next_sequence,
                        kind: EventKind::ReorgStart,
                        height: Some(rollback_height),
                        block_hash: Some(rollback_hash),
                        txids: Vec::new(),
                        spends: Vec::new(),
                        reorg: Some(anchors.clone()),
                        observed_at: now,
                    };
                    let signed = match sign_event(&start, &signing_key) {
                        Ok(signed) => signed,
                        Err(error) => {
                            eprintln!(
                                "observer cannot sign reorg start tenant={}: {error}",
                                snapshot.tenant_id
                            );
                            continue;
                        }
                    };
                    let accepted = store
                        .lock()
                        .map_err(|_| {
                            CompanionError::Invalid("hosted store mutex is poisoned".into())
                        })?
                        .tenant_store(&snapshot.tenant_id)?
                        .accept_event(signed);
                    if let Err(error) = accepted {
                        eprintln!(
                            "observer reorg start not accepted tenant={}: {error}",
                            snapshot.tenant_id
                        );
                        continue;
                    }
                    replay_height = rollback_height;
                    next_sequence = next_sequence.checked_add(1).ok_or_else(|| {
                        CompanionError::Invalid("observer sequence exhausted".into())
                    })?;
                    pending_reorg = Some(crate::PendingReorg { anchors });
                }

                if let Some(pending) = &pending_reorg
                    && !pending_target_matches(pending, &headers)
                {
                    eprintln!(
                        "observer reorganization target is not on active headers tenant={}",
                        snapshot.tenant_id
                    );
                    continue;
                }
                let report_result = match &pending_reorg {
                    Some(pending) => observe_reorg_spends(
                        &mut electrum,
                        &headers,
                        &snapshot.watched,
                        replay_height,
                        next_sequence,
                        now,
                        pending.anchors.target_height,
                    ),
                    None => observe_spends(
                        &mut electrum,
                        &headers,
                        &snapshot.watched,
                        replay_height,
                        next_sequence,
                        now,
                    ),
                };
                let report = match report_result {
                    Ok(report) => report,
                    Err(error) => {
                        eprintln!(
                            "observer scan failed tenant={}: {error}",
                            snapshot.tenant_id
                        );
                        continue;
                    }
                };
                if stop.load(Ordering::Relaxed) {
                    break;
                }
                let mut replay_complete = true;
                for mut event in report.events {
                    if stop.load(Ordering::Relaxed) {
                        break;
                    }
                    if let Some(pending) = &pending_reorg {
                        event.reorg = Some(pending.anchors.clone());
                    }
                    let signed = match sign_event(&event, &signing_key) {
                        Ok(event) => event,
                        Err(error) => {
                            eprintln!(
                                "observer could not sign tenant={} sequence={}: {error}",
                                snapshot.tenant_id, event.sequence
                            );
                            replay_complete = false;
                            break;
                        }
                    };
                    let accepted = store
                        .lock()
                        .map_err(|_| {
                            CompanionError::Invalid("hosted store mutex is poisoned".into())
                        })?
                        .tenant_store(&snapshot.tenant_id)?
                        .accept_event(signed.clone());
                    if let Err(error) = accepted {
                        eprintln!(
                            "observer event not accepted tenant={} sequence={}: {error}",
                            snapshot.tenant_id, event.sequence
                        );
                        replay_complete = false;
                        break;
                    }
                    if stop.load(Ordering::Relaxed) {
                        break;
                    }
                    let Some(options) = &config.auto_cancel else {
                        continue;
                    };
                    if !matches!(event.kind, EventKind::Mempool | EventKind::Block) {
                        continue;
                    }
                    for spend in &event.spends {
                        if stop.load(Ordering::Relaxed) {
                            break;
                        }
                        for vault in &snapshot.vaults {
                            if stop.load(Ordering::Relaxed) {
                                break;
                            }
                            let matching_templates = vault
                                .templates
                                .iter()
                                .filter(|template| {
                                    if template.kind != SpendKind::CancelToCold {
                                        return false;
                                    }
                                    let Ok(raw) = hex::decode(&template.raw_tx_hex) else {
                                        return false;
                                    };
                                    let Ok(transaction) = Transaction::parse(&raw) else {
                                        return false;
                                    };
                                    transaction.inputs.len() == 1
                                        && transaction.inputs[0]
                                            .previous_output
                                            .txid
                                            .to_display_hex()
                                            .eq_ignore_ascii_case(&spend.previous_txid)
                                        && transaction.inputs[0].previous_output.vout
                                            == spend.previous_vout
                                })
                                .collect::<Vec<_>>();
                            if matching_templates.len() != 1 {
                                continue;
                            }
                            let template = matching_templates[0];
                            if stop.load(Ordering::Relaxed) {
                                break;
                            }
                            match auto_cancel_via_router_with_state(
                                &mut router,
                                &options.cancellation_endpoint,
                                &options.broadcast_endpoint,
                                &authorize_cancel_broadcast(&options.acknowledgement)?,
                                &snapshot.event_pubkey_hex,
                                &signed,
                                vault,
                                &vault.server_pubkey_hex,
                                spend,
                                &template.id,
                                |action_id| {
                                    store
                                        .lock()
                                        .map_err(|_| {
                                            CompanionError::Invalid(
                                                "hosted store mutex is poisoned".into(),
                                            )
                                        })?
                                        .tenant_store(&snapshot.tenant_id)?
                                        .claim_auto_cancel_action(action_id)
                                },
                                |action_id| {
                                    store
                                        .lock()
                                        .map_err(|_| {
                                            CompanionError::Invalid(
                                                "hosted store mutex is poisoned".into(),
                                            )
                                        })?
                                        .tenant_store(&snapshot.tenant_id)?
                                        .accept_auto_cancel_action(action_id)
                                },
                            ) {
                                Ok(Some(_receipt)) => eprintln!(
                                    "{} cancellation accepted confirmed=false",
                                    Network::active().label()
                                ),
                                Ok(None) => {}
                                Err(CompanionError::AutoCancelAcceptedNotPersisted { .. }) => {
                                    eprintln!(
                                        "{} cancellation accepted but not durably recorded",
                                        Network::active().label()
                                    )
                                }
                                Err(_error) => {
                                    eprintln!(
                                        "{} cancellation not relayed",
                                        Network::active().label()
                                    )
                                }
                            }
                        }
                    }
                }

                if replay_complete && let Some(pending) = pending_reorg {
                    let current = store
                        .lock()
                        .map_err(|_| {
                            CompanionError::Invalid("hosted store mutex is poisoned".into())
                        })?
                        .observer_snapshots()?
                        .into_iter()
                        .find(|current| current.tenant_id == snapshot.tenant_id);
                    let Some(current) = current else {
                        continue;
                    };
                    if current.last_height == pending.anchors.target_height
                        && current.last_block_hash.as_deref().is_some_and(|hash| {
                            hash.eq_ignore_ascii_case(&pending.anchors.target_hash)
                        })
                        && current.pending_reorg.as_ref() == Some(&pending)
                    {
                        let commit = ChainEvent {
                            network: Network::active(),
                            sequence: current.next_sequence,
                            kind: EventKind::ReorgCommit,
                            height: Some(pending.anchors.target_height),
                            block_hash: Some(pending.anchors.target_hash.clone()),
                            txids: Vec::new(),
                            spends: Vec::new(),
                            reorg: Some(pending.anchors),
                            observed_at: now,
                        };
                        let signed = sign_event(&commit, &signing_key)?;
                        let accepted = store
                            .lock()
                            .map_err(|_| {
                                CompanionError::Invalid("hosted store mutex is poisoned".into())
                            })?
                            .tenant_store(&snapshot.tenant_id)?
                            .accept_event(signed);
                        if let Err(error) = accepted {
                            eprintln!(
                                "observer reorg commit not accepted tenant={}: {error}",
                                snapshot.tenant_id
                            );
                        }
                    }
                }
            }
        }
        if !sleep_or_stop(Duration::from_secs(config.poll_interval_seconds), &stop) {
            break;
        }
    }
    Ok(())
}

#[cfg(feature = "observer")]
fn sleep_or_stop(duration: Duration, stop: &AtomicBool) -> bool {
    let Some(deadline) = Instant::now().checked_add(duration) else {
        return false;
    };
    loop {
        if stop.load(Ordering::Relaxed) {
            return false;
        }
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return true;
        }
        std::thread::sleep(remaining.min(Duration::from_millis(250)));
    }
}

#[cfg(feature = "observer")]
fn load_tenant_event_key(
    key_dir: &std::path::Path,
    tenant_id: &str,
    expected_pubkey_hex: &str,
) -> Result<String> {
    crate::check_private_directory(key_dir)?;
    let path = key_dir.join(format!("{tenant_id}.key"));
    let bytes = crate::read_secure_file(&path, 128)?;
    let text = String::from_utf8(bytes)
        .map_err(|_| CompanionError::Invalid("observer key file must contain hex".into()))?;
    let secret = hex::decode(text.trim())
        .map_err(|_| CompanionError::Invalid("observer key file must contain hex".into()))?;
    let key = k256::ecdsa::SigningKey::from_slice(&secret)
        .map_err(|_| CompanionError::Invalid("invalid observer event key".into()))?;
    let actual_pubkey = hex::encode(key.verifying_key().to_sec1_point(true).as_bytes());
    if actual_pubkey != crate::canonical_pubkey_hex(expected_pubkey_hex)? {
        return Err(CompanionError::Invalid(
            "tenant observer key does not match pinned event public key".into(),
        ));
    }
    Ok(hex::encode(secret))
}

#[cfg(test)]
mod tests {
    use std::io::{Cursor, Read, Write};

    use chain::headers::BlockHeader;
    use k256::ecdsa::SigningKey;
    use serde_json::{Value, json};

    use super::*;

    #[test]
    fn cancellation_relay_requires_an_exact_active_profile_acknowledgement() {
        let expected = Network::active().relay_acknowledgement();
        assert!(authorize_cancel_broadcast("BROADCAST PRE-SIGNED CANCELLATIONS").is_err());

        if Network::active() == Network::Mainnet {
            assert_eq!(expected, MAINNET_CANCEL_BROADCAST_ACK);
            assert!(authorize_cancel_broadcast(&expected).is_err());
            assert!(authorize_mainnet_cancel_broadcast(&expected).is_err());
            assert!(authorize_testnet_cancel_broadcast(TESTNET_CANCEL_BROADCAST_ACK).is_err());
        } else {
            let permit = authorize_cancel_broadcast(&expected).unwrap();
            assert_eq!(permit.network, Network::active());
            assert!(authorize_mainnet_cancel_broadcast(MAINNET_CANCEL_BROADCAST_ACK).is_err());
            if Network::active() == Network::Testnet4 {
                assert!(authorize_testnet_cancel_broadcast(TESTNET_CANCEL_BROADCAST_ACK).is_ok());
            }
        }
    }

    #[derive(Debug)]
    struct MockStream {
        replies: Cursor<Vec<u8>>,
        requests: Vec<u8>,
    }

    impl Read for MockStream {
        fn read(&mut self, buffer: &mut [u8]) -> std::io::Result<usize> {
            self.replies.read(buffer)
        }
    }

    impl Write for MockStream {
        fn write(&mut self, buffer: &[u8]) -> std::io::Result<usize> {
            self.requests.extend_from_slice(buffer);
            Ok(buffer.len())
        }

        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    fn raw_transaction(previous_txid: [u8; 32], previous_vout: u32, script: &[u8]) -> Vec<u8> {
        raw_transaction_value(previous_txid, previous_vout, 25_000, script)
    }

    fn raw_transaction_value(
        previous_txid: [u8; 32],
        previous_vout: u32,
        output_value: u64,
        script: &[u8],
    ) -> Vec<u8> {
        let mut raw = Vec::new();
        raw.extend_from_slice(&2i32.to_le_bytes());
        raw.push(1);
        raw.extend_from_slice(&previous_txid);
        raw.extend_from_slice(&previous_vout.to_le_bytes());
        raw.push(0);
        raw.extend_from_slice(&u32::MAX.to_le_bytes());
        raw.push(1);
        raw.extend_from_slice(&output_value.to_le_bytes());
        raw.push(script.len() as u8);
        raw.extend_from_slice(script);
        raw.extend_from_slice(&0u32.to_le_bytes());
        raw
    }

    fn electrum_with_replies(replies: Vec<Value>) -> ElectrumClient<MockStream> {
        let mut bytes = Vec::new();
        let version = std::iter::once(json!(["fixture", "1.4"]));
        for (index, result) in version.chain(replies).enumerate() {
            let response = json!({ "id": index + 1, "result": result });
            bytes.extend_from_slice(serde_json::to_string(&response).unwrap().as_bytes());
            bytes.push(b'\n');
        }
        ElectrumClient::new(MockStream {
            replies: Cursor::new(bytes),
            requests: Vec::new(),
        })
    }

    #[cfg(feature = "testnet4")]
    fn testnet4_header_fixture() -> Vec<BlockHeader> {
        include_str!("../../../fixtures/testnet4/headers.hex")
            .lines()
            .map(|line| BlockHeader::parse(&hex::decode(line).unwrap()).unwrap())
            .collect()
    }

    #[test]
    fn restarted_observer_forces_replay_when_tenant_cursor_is_not_on_local_chain() {
        let headers = HeaderChain::active().unwrap();
        let fresh = crate::hosted::ObserverTenantSnapshot {
            tenant_id: "tenant-a".into(),
            event_pubkey_hex: public_key_hex(7),
            last_height: 0,
            last_block_hash: None,
            next_sequence: 1,
            pending_reorg: None,
            watched: Vec::new(),
            vaults: Vec::new(),
        };
        assert!(reorg_for_tenant(&fresh, None, &headers).unwrap().is_none());

        let stale = crate::hosted::ObserverTenantSnapshot {
            last_height: 1,
            last_block_hash: Some("aa".repeat(32)),
            ..fresh
        };
        let reorg = reorg_for_tenant(&stale, None, &headers)
            .unwrap()
            .expect("stale persisted cursor must trigger a full replay");
        assert_eq!(reorg.fork_height, headers.base_height());
        assert_eq!(reorg.target_height, headers.tip().height);
        let anchors = reorg_anchors_for_snapshot(&stale, &reorg, &headers).unwrap();
        assert_eq!(anchors.old_cursor_height, 1);
        assert_eq!(anchors.old_cursor_hash, "aa".repeat(32));
        assert_eq!(anchors.fork_hash, headers.tip().hash.to_display_hex());
        assert_eq!(anchors.target_hash, headers.tip().hash.to_display_hex());
    }

    #[cfg(feature = "testnet4")]
    #[test]
    fn invalid_header_suffix_does_not_advance_the_observer_chain() {
        let fixture = testnet4_header_fixture();
        let genesis = fixture[0];
        let first = fixture[1];
        let tip = fixture[2];
        let mut electrum = electrum_with_replies(vec![
            Value::String(hex::encode(genesis.serialize())),
            json!({"height": 2, "hex": hex::encode(tip.serialize())}),
            json!({
                "count": 2,
                "headers": [
                    hex::encode(first.serialize()),
                    hex::encode(first.serialize())
                ],
                "max": 2016
            }),
        ]);
        electrum.check_active().unwrap();
        let mut headers = HeaderChain::active().unwrap();
        let original_tip = *headers.tip();

        assert!(advance_header_chain(&mut electrum, &mut headers, 2_000_000_000, 2_016).is_err());
        assert_eq!(headers.tip(), &original_tip);
        assert_eq!(headers.len(), 1);
    }

    #[cfg(feature = "testnet4")]
    #[test]
    fn subscribed_tip_mismatch_does_not_advance_the_observer_chain() {
        let fixture = testnet4_header_fixture();
        let genesis = fixture[0];
        let first = fixture[1];
        let wrong_tip = fixture[2];
        let mut electrum = electrum_with_replies(vec![
            Value::String(hex::encode(genesis.serialize())),
            json!({"height": 1, "hex": hex::encode(wrong_tip.serialize())}),
            json!({
                "count": 1,
                "headers": [hex::encode(first.serialize())],
                "max": 2016
            }),
        ]);
        electrum.check_active().unwrap();
        let mut headers = HeaderChain::active().unwrap();
        let original_tip = *headers.tip();

        assert!(advance_header_chain(&mut electrum, &mut headers, 2_000_000_000, 2_016).is_err());
        assert_eq!(headers.tip(), &original_tip);
        assert_eq!(headers.len(), 1);
    }

    fn private_key_hex(last_byte: u8) -> String {
        let mut secret = [0u8; 32];
        secret[31] = last_byte;
        hex::encode(secret)
    }

    fn public_key_hex(last_byte: u8) -> String {
        let mut secret = [0u8; 32];
        secret[31] = last_byte;
        let key = SigningKey::from_slice(&secret).unwrap();
        hex::encode(key.verifying_key().to_sec1_point(true).as_bytes())
    }

    struct LocalSigner(SigningKey);

    impl ::vault::DigestSigner for LocalSigner {
        fn public_key_sec1(&self) -> [u8; 33] {
            self.0
                .verifying_key()
                .to_sec1_point(true)
                .as_bytes()
                .try_into()
                .unwrap()
        }

        fn sign_digest(&self, digest: [u8; 32]) -> ::vault::Result<[u8; 64]> {
            use k256::ecdsa::signature::hazmat::PrehashSigner;
            let signature: k256::ecdsa::Signature = self
                .0
                .sign_prehash(&digest)
                .map_err(|_| ::vault::VaultError::Signature)?;
            Ok(signature.to_bytes().into())
        }
    }

    fn auto_cancel_fixture(
        conflict_spends_target: bool,
    ) -> (
        VaultConfig,
        SignedChainEvent,
        crate::ObservedSpend,
        Vec<u8>,
        Vec<u8>,
        Vec<u8>,
    ) {
        let hot_key_hex = public_key_hex(3);
        let unvault_key_hex = public_key_hex(5);
        let cold_key_hex = public_key_hex(6);
        let key_bytes = |value: u8| {
            hex::decode(public_key_hex(value))
                .unwrap()
                .try_into()
                .unwrap()
        };
        let policy = ::vault::RecoveryVaultPolicy::new(
            key_bytes(3),
            key_bytes(5),
            key_bytes(6),
            10,
            vec![0x52],
            vec![vec![0x51]],
            10_000,
            2_000,
            20,
        )
        .unwrap();
        let parent_raw =
            raw_transaction_value([0x11; 32], 0, 10_000, &policy.funding_script_pubkey());
        let parent = Transaction::parse(&parent_raw).unwrap();
        let target = (parent.txid.0.0, 0);
        let conflict_previous_txid = if conflict_spends_target {
            target.0
        } else {
            [0x99; 32]
        };
        let conflict_raw = raw_transaction(conflict_previous_txid, 0, &[0x52]);
        let conflict = Transaction::parse(&conflict_raw).unwrap();
        let input = ::vault::Utxo {
            outpoint: ::vault::OutPoint {
                txid: parent.txid.to_display_hex(),
                vout: 0,
            },
            value_sats: 10_000,
            script_pubkey: policy.funding_script_pubkey(),
        };
        let prepared = policy.prepare_funding_cancel(input, 1_000).unwrap();
        let mut secret = [0u8; 32];
        secret[31] = 6;
        let signer = LocalSigner(SigningKey::from_slice(&secret).unwrap());
        let cancel_raw = policy.sign(&prepared, &signer).unwrap();
        let cancel = Transaction::parse(&cancel_raw).unwrap();
        let observed = crate::ObservedSpend {
            previous_txid: parent.txid.to_display_hex(),
            previous_vout: 0,
            spending_txid: conflict.txid.to_display_hex(),
        };
        let event = ChainEvent {
            network: Network::active(),
            sequence: 1,
            kind: EventKind::Mempool,
            height: None,
            block_hash: None,
            txids: vec![conflict.txid.to_display_hex()],
            spends: vec![observed.clone()],
            reorg: None,
            observed_at: 1_800_000_000,
        };
        let signed = crate::sign_event(&event, &private_key_hex(4)).unwrap();
        let vault = VaultConfig {
            id: "vault-a".into(),
            label: "Test vault".into(),
            network: Network::active(),
            authorization: crate::AuthorizationPolicy::PhoneServer,
            phone_pubkey_hex: public_key_hex(2),
            hardware_pubkey_hex: None,
            server_pubkey_hex: public_key_hex(1),
            cold_script_pubkey_hex: hex::encode([0x52]),
            allowed_script_pubkeys_hex: vec![hex::encode([0x51])],
            max_amount_sats: 10_000,
            max_fee_sats: 2_000,
            max_fee_rate_sat_vb: 20,
            max_cpfp_fee_sats: 500,
            templates: vec![crate::SpendTemplate {
                id: "cancel".into(),
                kind: SpendKind::CancelToCold,
                txid: cancel.txid.to_display_hex(),
                psbt_hex: None,
                raw_tx_hex: hex::encode(&cancel_raw),
                input_value_sats: 10_000,
                vsize: 200,
            }],
            script_policy: Some(crate::VaultScriptPolicy {
                hot_pubkey_hex: hot_key_hex,
                unvault_pubkey_hex: unvault_key_hex,
                cold_pubkey_hex: cold_key_hex,
                delay_blocks: 10,
            }),
            recovery_watch: None,
        };
        (
            vault,
            signed,
            observed,
            parent_raw,
            conflict_raw,
            cancel_raw,
        )
    }

    #[test]
    fn scans_exact_mempool_spend_of_watched_outpoint_from_active_electrum() {
        let previous = raw_transaction([0x11; 32], 0, &[0x51]);
        let previous_parsed = Transaction::parse(&previous).unwrap();
        let spending = raw_transaction(previous_parsed.txid.0.0, 0, &[0x52]);
        let spending_parsed = Transaction::parse(&spending).unwrap();
        let genesis_hex = hex::encode(BlockHeader::active_genesis().serialize());
        let replies = vec![
            Value::String(genesis_hex),
            Value::String(hex::encode(&previous)),
            json!([{ "tx_hash": spending_parsed.txid.to_display_hex(), "height": 0 }]),
            Value::String(hex::encode(&spending)),
        ];
        let mut electrum = electrum_with_replies(replies);
        electrum.check_active().unwrap();
        let headers = HeaderChain::active().unwrap();
        let watched = WatchedOutpoint {
            previous_txid: previous_parsed.txid.to_display_hex(),
            previous_vout: 0,
            expected_spends: BTreeMap::new(),
        };

        let report =
            observe_spends(&mut electrum, &headers, &[watched], 0, 1, 1_800_000_000).unwrap();
        assert_eq!(report.tip_height, 0);
        assert_eq!(report.candidate_transactions, 1);
        assert_eq!(report.confirmed_spends, 0);
        assert_eq!(report.mempool_spends, 1);
        assert_eq!(report.events.len(), 1);
        let event = &report.events[0];
        assert!(matches!(event.kind, EventKind::Mempool));
        assert_eq!(event.sequence, 1);
        assert_eq!(event.txids, vec![spending_parsed.txid.to_display_hex()]);
        assert_eq!(event.spends.len(), 1);
        assert_eq!(
            event.spends[0].previous_txid,
            previous_parsed.txid.to_display_hex()
        );
        assert_eq!(event.spends[0].previous_vout, 0);
        assert_eq!(
            event.spends[0].spending_txid,
            spending_parsed.txid.to_display_hex()
        );
    }

    #[test]
    fn outpoint_observer_fails_if_parent_output_is_missing() {
        let parent = raw_transaction([0x11; 32], 0, &[0x51]);
        let parent_parsed = Transaction::parse(&parent).unwrap();
        let replies = vec![
            Value::String(hex::encode(BlockHeader::active_genesis().serialize())),
            Value::String(hex::encode(parent)),
        ];
        let mut electrum = electrum_with_replies(replies);
        electrum.check_active().unwrap();
        let headers = HeaderChain::active().unwrap();
        let watched = WatchedOutpoint {
            previous_txid: parent_parsed.txid.to_display_hex(),
            previous_vout: 1,
            expected_spends: BTreeMap::new(),
        };
        assert!(observe_spends(&mut electrum, &headers, &[watched], 0, 1, 10).is_err());
    }

    #[test]
    fn opt_in_cancel_rechecks_real_mempool_tx_and_broadcasts_only_pinned_cancel() {
        let Ok(permit) = authorize_cancel_broadcast(&Network::active().relay_acknowledgement())
        else {
            assert_eq!(Network::active(), Network::Mainnet);
            return;
        };
        let (vault, event, observed, parent_raw, conflict_raw, cancel_raw) =
            auto_cancel_fixture(true);
        let conflict_tx = Transaction::parse(&conflict_raw).unwrap();
        let cancel_tx = Transaction::parse(&cancel_raw).unwrap();
        let genesis = Value::String(hex::encode(BlockHeader::active_genesis().serialize()));
        let mut cancellation = electrum_with_replies(vec![
            genesis.clone(),
            Value::String(hex::encode(parent_raw)),
            json!([{ "tx_hash": conflict_tx.txid.to_display_hex(), "height": 0 }]),
            Value::String(hex::encode(conflict_raw)),
        ]);
        let mut broadcaster = electrum_with_replies(vec![
            genesis,
            Value::String(cancel_tx.txid.to_display_hex()),
        ]);
        let event_key = public_key_hex(4);
        let claimed_action_id = std::cell::RefCell::new(None);
        let accepted_action_id = std::cell::RefCell::new(None);

        let receipt = auto_cancel_if_conflict_with_state(
            &mut cancellation,
            &mut broadcaster,
            &permit,
            &event_key,
            &event,
            &vault,
            &public_key_hex(1),
            &observed,
            "cancel",
            |action_id| {
                assert_eq!(action_id.len(), 64);
                *claimed_action_id.borrow_mut() = Some(action_id.to_owned());
                Ok(true)
            },
            |action_id| {
                assert_eq!(claimed_action_id.borrow().as_deref(), Some(action_id));
                *accepted_action_id.borrow_mut() = Some(action_id.to_owned());
                Ok(())
            },
        )
        .unwrap()
        .unwrap();

        assert!(receipt.accepted_by_broadcaster);
        assert!(receipt.broadcast);
        assert!(!receipt.confirmed);
        assert_eq!(receipt.cancellation_txid, cancel_tx.txid.to_display_hex());
        assert_eq!(
            accepted_action_id.borrow().as_deref(),
            claimed_action_id.borrow().as_deref()
        );
        let requests = String::from_utf8(broadcaster.into_inner().requests).unwrap();
        assert!(requests.contains("blockchain.transaction.broadcast"));
        assert!(requests.contains(&hex::encode(&cancel_raw)));
    }

    #[test]
    fn opt_in_cancel_reacts_to_a_confirmed_block_spend() {
        let Ok(permit) = authorize_cancel_broadcast(&Network::active().relay_acknowledgement())
        else {
            assert_eq!(Network::active(), Network::Mainnet);
            return;
        };
        let (vault, _, observed, parent_raw, conflict_raw, cancel_raw) = auto_cancel_fixture(true);
        let conflict_tx = Transaction::parse(&conflict_raw).unwrap();
        let cancel_tx = Transaction::parse(&cancel_raw).unwrap();
        let genesis_hash = BlockHeader::active_genesis().hash().to_display_hex();
        let event = crate::sign_event(
            &ChainEvent {
                network: Network::active(),
                sequence: 2,
                kind: EventKind::Block,
                height: Some(0),
                block_hash: Some(genesis_hash.clone()),
                txids: vec![conflict_tx.txid.to_display_hex()],
                spends: vec![observed.clone()],
                reorg: None,
                observed_at: 1_800_000_001,
            },
            &private_key_hex(4),
        )
        .unwrap();
        let genesis = Value::String(hex::encode(BlockHeader::active_genesis().serialize()));
        let mut cancellation = electrum_with_replies(vec![
            genesis.clone(),
            Value::String(hex::encode(parent_raw)),
            json!([{ "tx_hash": conflict_tx.txid.to_display_hex(), "height": 0 }]),
            Value::String(hex::encode(conflict_raw)),
        ]);
        let mut broadcaster = electrum_with_replies(vec![
            genesis,
            Value::String(cancel_tx.txid.to_display_hex()),
        ]);
        let receipt = auto_cancel_if_conflict(
            &mut cancellation,
            &mut broadcaster,
            &permit,
            &public_key_hex(4),
            &event,
            &vault,
            &public_key_hex(1),
            &observed,
            "cancel",
        )
        .unwrap()
        .unwrap();

        assert!(receipt.accepted_by_broadcaster);
        assert!(receipt.broadcast);
        assert_eq!(receipt.cancellation_txid, cancel_tx.txid.to_display_hex());
        assert_eq!(
            event.event.block_hash.as_deref(),
            Some(genesis_hash.as_str())
        );
        let requests = String::from_utf8(broadcaster.into_inner().requests).unwrap();
        assert!(requests.contains("blockchain.transaction.broadcast"));
        assert!(requests.contains(&hex::encode(&cancel_raw)));
    }

    #[test]
    fn accepted_cancel_with_store_failure_is_not_reported_as_unrelayed() {
        let Ok(permit) = authorize_cancel_broadcast(&Network::active().relay_acknowledgement())
        else {
            assert_eq!(Network::active(), Network::Mainnet);
            return;
        };
        let (vault, event, observed, parent_raw, conflict_raw, cancel_raw) =
            auto_cancel_fixture(true);
        let conflict_tx = Transaction::parse(&conflict_raw).unwrap();
        let cancel_tx = Transaction::parse(&cancel_raw).unwrap();
        let genesis = Value::String(hex::encode(BlockHeader::active_genesis().serialize()));
        let mut cancellation = electrum_with_replies(vec![
            genesis.clone(),
            Value::String(hex::encode(parent_raw)),
            json!([{ "tx_hash": conflict_tx.txid.to_display_hex(), "height": 0 }]),
            Value::String(hex::encode(conflict_raw)),
        ]);
        let mut broadcaster = electrum_with_replies(vec![
            genesis,
            Value::String(cancel_tx.txid.to_display_hex()),
        ]);
        let error = auto_cancel_if_conflict_with_state(
            &mut cancellation,
            &mut broadcaster,
            &permit,
            &public_key_hex(4),
            &event,
            &vault,
            &public_key_hex(1),
            &observed,
            "cancel",
            |_| Ok(true),
            |_| Err(CompanionError::Invalid("synthetic storage failure".into())),
        )
        .unwrap_err();

        assert!(matches!(
            error,
            CompanionError::AutoCancelAcceptedNotPersisted { cancellation_txid, .. }
                if cancellation_txid == cancel_tx.txid.to_display_hex()
        ));
        let requests = String::from_utf8(broadcaster.into_inner().requests).unwrap();
        assert!(requests.contains("blockchain.transaction.broadcast"));
        assert!(requests.contains(&hex::encode(&cancel_raw)));
    }

    #[test]
    fn opt_in_cancel_does_not_broadcast_when_mempool_tx_does_not_spend_watched_utxo() {
        let Ok(permit) = authorize_cancel_broadcast(&Network::active().relay_acknowledgement())
        else {
            assert_eq!(Network::active(), Network::Mainnet);
            return;
        };
        let (vault, event, observed, parent_raw, conflict_raw, cancel_raw) =
            auto_cancel_fixture(false);
        let conflict_tx = Transaction::parse(&conflict_raw).unwrap();
        let genesis = Value::String(hex::encode(BlockHeader::active_genesis().serialize()));
        let mut cancellation = electrum_with_replies(vec![
            genesis.clone(),
            Value::String(hex::encode(parent_raw)),
            json!([{ "tx_hash": conflict_tx.txid.to_display_hex(), "height": 0 }]),
            Value::String(hex::encode(conflict_raw)),
        ]);
        let mut broadcaster = electrum_with_replies(vec![genesis]);
        let event_key = public_key_hex(4);

        let result = auto_cancel_if_conflict(
            &mut cancellation,
            &mut broadcaster,
            &permit,
            &event_key,
            &event,
            &vault,
            &public_key_hex(1),
            &observed,
            "cancel",
        )
        .unwrap();

        assert!(result.is_none());
        let requests = String::from_utf8(broadcaster.into_inner().requests).unwrap();
        assert!(!requests.contains("blockchain.transaction.broadcast"));
        assert!(!requests.contains(&hex::encode(&cancel_raw)));
    }

    #[test]
    fn persisted_action_claim_blocks_a_second_broadcast_attempt() {
        let Ok(permit) = authorize_cancel_broadcast(&Network::active().relay_acknowledgement())
        else {
            assert_eq!(Network::active(), Network::Mainnet);
            return;
        };
        let (vault, event, observed, parent_raw, conflict_raw, cancel_raw) =
            auto_cancel_fixture(true);
        let conflict_tx = Transaction::parse(&conflict_raw).unwrap();
        let cancel_tx = Transaction::parse(&cancel_raw).unwrap();
        let genesis = Value::String(hex::encode(BlockHeader::active_genesis().serialize()));
        let mut cancellation = electrum_with_replies(vec![
            genesis.clone(),
            Value::String(hex::encode(parent_raw)),
            json!([{ "tx_hash": conflict_tx.txid.to_display_hex(), "height": 0 }]),
            Value::String(hex::encode(conflict_raw)),
        ]);
        let mut broadcaster = electrum_with_replies(vec![genesis]);
        let event_key = public_key_hex(4);

        let result = auto_cancel_if_conflict_with_claim(
            &mut cancellation,
            &mut broadcaster,
            &permit,
            &event_key,
            &event,
            &vault,
            &public_key_hex(1),
            &observed,
            "cancel",
            |action_id| {
                assert_eq!(action_id.len(), 64);
                Ok(false)
            },
        )
        .unwrap();

        assert!(result.is_none());
        assert_eq!(cancel_tx.txid.to_display_hex(), vault.templates[0].txid);
        let requests = String::from_utf8(broadcaster.into_inner().requests).unwrap();
        assert!(!requests.contains("blockchain.transaction.broadcast"));
    }
}
