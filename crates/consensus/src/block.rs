use std::collections::{HashMap, HashSet};

use chain::{
    Coin, Hash256, Network, OutPoint, Transaction, TxInput, TxOutput, Txid, UtxoLookup,
    block::{Block, compute_merkle_root},
};

use crate::{
    ConsensusContext, ConsensusError, ValidatedBlock,
    txwire::{encode_transaction, encode_transaction_unchecked},
};

const MAX_MONEY_SATS: u64 = 21_000_000 * 100_000_000;
const COINBASE_MATURITY: u32 = 100;
const MAX_BLOCK_WEIGHT: u64 = 4_000_000;
const MAX_BLOCK_BASE_SIZE: usize = 1_000_000;
const MAX_BLOCK_TRANSACTIONS: usize = 100_000;
const MAX_BLOCK_SIGOP_COST: u64 = 80_000;
const SEQUENCE_LOCKTIME_DISABLE_FLAG: u32 = 1 << 31;
const SEQUENCE_LOCKTIME_TYPE_FLAG: u32 = 1 << 22;
const SEQUENCE_LOCKTIME_MASK: u32 = 0x0000_ffff;
const SEQUENCE_LOCKTIME_GRANULARITY: u32 = 9;
const LOCKTIME_THRESHOLD: u32 = 500_000_000;

struct PendingCoin {
    coin: Coin,
    previous_mtp: u32,
}

/// Returns the spendable outputs that the two grandfathered mainnet BIP30
/// repeat blocks overwrite. These outpoints must be included in an Utreexo
/// proof even though they are not transaction inputs.
pub(crate) fn bip30_overwrite_outpoints(
    block: &Block,
    context: &ConsensusContext,
) -> Vec<OutPoint> {
    if context.profile != harbor_net::Profile::Mainnet {
        return Vec::new();
    }
    let expected_hash = match context.height {
        91_842 => "00000000000a4d0a398161ffc163c503763b1f4360639393e0e4c8e300e0caec",
        91_880 => "00000000000743f190a18c5577a3c2d2a1f610ae9601ac046a38084ccb7cd721",
        _ => return Vec::new(),
    };
    if block.hash().to_display_hex() != expected_hash {
        return Vec::new();
    }
    let Some(coinbase) = block.transactions.first() else {
        return Vec::new();
    };
    coinbase
        .outputs
        .iter()
        .enumerate()
        .filter(|(_, output)| !is_unspendable(&output.script_pubkey))
        .map(|(vout, _)| OutPoint {
            txid: coinbase.txid,
            vout: vout as u32,
        })
        .collect()
}

/// Check block structure and state transitions before scripts.
///
/// This returns a candidate delta only after structural, state, and supported
/// script checks have succeeded. Unsupported script forms produce no delta.
pub(crate) fn validate_foundation(
    block: &Block,
    context: &ConsensusContext,
    utxos: &dyn UtxoLookup,
) -> Result<ValidatedBlock, ConsensusError> {
    if context.height == 0 {
        return Err(ConsensusError::InvalidBlock(
            "genesis is trusted from its pinned network parameters",
        ));
    }
    let txs = &block.transactions;
    if txs.is_empty() || txs.len() > MAX_BLOCK_TRANSACTIONS {
        return Err(ConsensusError::InvalidBlock("invalid transaction count"));
    }

    let params = Network::from_profile(context.profile).params();
    let segwit_active = context.height >= params.segwit_height;
    let mut txids = Vec::with_capacity(txs.len());
    let mut wtxids = Vec::with_capacity(txs.len());
    let mut legacy_sigop_cost = 0u64;
    let mut block_total_size = 80usize
        .checked_add(compact_size_len(txs.len() as u64))
        .ok_or(ConsensusError::InvalidBlock("block size overflow"))?;
    let mut block_base_size = block_total_size;
    for tx in txs {
        let wire = encode_transaction(tx)?;
        for input in &tx.inputs {
            legacy_sigop_cost = legacy_sigop_cost
                .checked_add(count_sigops(&input.script_sig, false)?.saturating_mul(4))
                .ok_or(ConsensusError::InvalidBlock("sigop cost overflow"))?;
        }
        for output in &tx.outputs {
            legacy_sigop_cost = legacy_sigop_cost
                .checked_add(count_sigops(&output.script_pubkey, false)?.saturating_mul(4))
                .ok_or(ConsensusError::InvalidBlock("sigop cost overflow"))?;
        }
        if legacy_sigop_cost > MAX_BLOCK_SIGOP_COST {
            return Err(ConsensusError::InvalidBlock(
                "block exceeds sigop cost limit",
            ));
        }
        block_total_size = block_total_size
            .checked_add(wire.full.len())
            .ok_or(ConsensusError::InvalidBlock("block size overflow"))?;
        block_base_size = block_base_size
            .checked_add(wire.stripped.len())
            .ok_or(ConsensusError::InvalidBlock("block size overflow"))?;
        if block_total_size > 4_000_000 {
            return Err(ConsensusError::InvalidBlock("block exceeds size limit"));
        }
        txids.push(wire.txid.0);
        wtxids.push(wire.wtxid.0);
    }
    if block_total_size > 4_000_000 {
        return Err(ConsensusError::InvalidBlock("block exceeds size limit"));
    }
    let weight = u64::try_from(block_base_size)
        .ok()
        .and_then(|base| {
            u64::try_from(block_total_size)
                .ok()
                .and_then(|total| base.checked_mul(3)?.checked_add(total))
        })
        .ok_or(ConsensusError::InvalidBlock("block weight overflow"))?;
    if segwit_active && weight > MAX_BLOCK_WEIGHT {
        return Err(ConsensusError::InvalidBlock("block exceeds weight limit"));
    }
    if !segwit_active && block_base_size > MAX_BLOCK_BASE_SIZE {
        return Err(ConsensusError::InvalidBlock(
            "block exceeds pre-Segwit size limit",
        ));
    }
    let root = compute_merkle_root(&txids)
        .map_err(|_| ConsensusError::InvalidBlock("mutated transaction merkle tree"))?;
    if root != block.header.merkle_root() {
        return Err(ConsensusError::InvalidBlock(
            "transaction merkle root mismatch",
        ));
    }

    let coinbase = &txs[0];
    if !is_coinbase(coinbase.inputs.as_slice())
        || coinbase.inputs.len() != 1
        || !(2..=100).contains(&coinbase.inputs[0].script_sig.len())
    {
        return Err(ConsensusError::InvalidBlock("invalid coinbase transaction"));
    }
    if context.height >= params.bip34_height
        && !coinbase_height_matches(&coinbase.inputs[0].script_sig, context.height)
    {
        return Err(ConsensusError::InvalidBlock("coinbase height mismatch"));
    }
    for tx in txs.iter().skip(1) {
        if tx
            .inputs
            .iter()
            .any(|input| is_null_outpoint(&input.previous_output))
        {
            return Err(ConsensusError::InvalidTransaction(
                "non-coinbase transaction has a null prevout",
            ));
        }
    }

    let has_witness = txs.iter().any(|tx| tx.has_witness());
    if has_witness && !segwit_active {
        return Err(ConsensusError::InvalidBlock(
            "witness data before Segwit activation",
        ));
    }
    if segwit_active {
        check_witness_commitment(coinbase, &wtxids, has_witness)?;
    }
    if context.profile == harbor_net::Profile::Signet {
        check_signet_solution(block, &txids)?;
    }

    let mut created = HashMap::<OutPoint, PendingCoin>::new();
    let mut seen_txids = HashSet::<Txid>::with_capacity(txs.len());
    let mut spent = HashSet::<OutPoint>::new();
    let mut spends = Vec::new();
    let mut fees = 0u64;
    let bip30_overwrites = bip30_overwrite_outpoints(block, context)
        .into_iter()
        .collect::<HashSet<_>>();

    for (tx_index, tx) in txs.iter().enumerate() {
        let txid = Txid(txids[tx_index]);
        if !seen_txids.insert(txid) {
            return Err(ConsensusError::InvalidBlock("duplicate transaction id"));
        }
        let output_total = sum_outputs(tx)?;
        if tx_index > 0 {
            let mut tx_prevouts = Vec::with_capacity(tx.inputs.len());
            if !is_final(
                tx,
                context.height,
                context.parent_mtp,
                context.block_time,
                context.height >= params.csv_height,
            ) {
                return Err(ConsensusError::InvalidTransaction("non-final transaction"));
            }
            let mut input_total = 0u64;
            for input in &tx.inputs {
                let outpoint = input.previous_output;
                if !spent.insert(outpoint) {
                    return Err(ConsensusError::InvalidTransaction(
                        "duplicate or already spent input",
                    ));
                }
                let pending = if let Some(pending) = created.remove(&outpoint) {
                    pending
                } else {
                    let coin = utxos
                        .get_coin(&outpoint)?
                        .ok_or(ConsensusError::MissingCoin)?;
                    let needs_previous_mtp = context.height >= params.csv_height
                        && tx.version >= 2
                        && input.sequence & SEQUENCE_LOCKTIME_DISABLE_FLAG == 0
                        && input.sequence & SEQUENCE_LOCKTIME_TYPE_FLAG != 0;
                    let previous_mtp = if needs_previous_mtp {
                        context_or_coin_mtp(utxos, &outpoint)?
                            .ok_or(ConsensusError::MissingPreviousMtp)?
                    } else {
                        context.parent_mtp
                    };
                    PendingCoin { coin, previous_mtp }
                };
                if pending.coin.is_coinbase
                    && context.height.saturating_sub(pending.coin.creation_height)
                        < COINBASE_MATURITY
                {
                    return Err(ConsensusError::InvalidTransaction(
                        "immature coinbase output spent",
                    ));
                }
                check_relative_lock_if_active(
                    tx,
                    context,
                    input.sequence,
                    pending.coin.creation_height,
                    pending.previous_mtp,
                )?;
                input_total = checked_add_money(input_total, pending.coin.value_sats)?;
                tx_prevouts.push(pending.coin);
                spends.push(outpoint);
            }
            if input_total < output_total {
                return Err(ConsensusError::InvalidTransaction(
                    "transaction spends more than its inputs",
                ));
            }
            fees = checked_add_money(fees, input_total - output_total)?;
            for input_index in 0..tx.inputs.len() {
                let cost = crate::script::verify_input_with_context(
                    tx,
                    input_index,
                    &tx_prevouts,
                    context,
                )?;
                legacy_sigop_cost = legacy_sigop_cost
                    .checked_add(cost)
                    .ok_or(ConsensusError::InvalidBlock("sigop cost overflow"))?;
                if legacy_sigop_cost > MAX_BLOCK_SIGOP_COST {
                    return Err(ConsensusError::InvalidBlock(
                        "block exceeds sigop cost limit",
                    ));
                }
            }
        }

        for (vout, output) in tx.outputs.iter().enumerate() {
            let vout = u32::try_from(vout)
                .map_err(|_| ConsensusError::InvalidTransaction("too many outputs"))?;
            let outpoint = OutPoint { txid, vout };
            if created.contains_key(&outpoint) {
                return Err(ConsensusError::InvalidBlock("duplicate unspent outpoint"));
            }
            if !spent.contains(&outpoint) {
                let existing = utxos.get_coin(&outpoint)?;
                if bip30_overwrites.contains(&outpoint) {
                    if existing.is_none() {
                        return Err(ConsensusError::MissingCoin);
                    }
                    spends.push(outpoint);
                } else if existing.is_some() {
                    return Err(ConsensusError::InvalidBlock(
                        "transaction overwrites an unspent output",
                    ));
                }
            }
            if is_unspendable(&output.script_pubkey) {
                continue;
            }
            created.insert(
                outpoint,
                PendingCoin {
                    coin: Coin {
                        value_sats: output.value_sats,
                        script_pubkey: output.script_pubkey.clone(),
                        creation_height: context.height,
                        is_coinbase: tx_index == 0,
                    },
                    previous_mtp: context.parent_mtp,
                },
            );
        }
    }

    let reward = subsidy(context.height)
        .checked_add(fees)
        .ok_or(ConsensusError::InvalidBlock("coinbase reward overflow"))?;
    if sum_outputs(coinbase)? > reward {
        return Err(ConsensusError::InvalidBlock("coinbase pays too much"));
    }

    let creates = created
        .into_iter()
        .map(|(outpoint, pending)| (outpoint, pending.coin))
        .collect();
    Ok(ValidatedBlock { spends, creates })
}

fn context_or_coin_mtp(
    utxos: &dyn UtxoLookup,
    outpoint: &OutPoint,
) -> Result<Option<u32>, ConsensusError> {
    Ok(utxos.get_previous_mtp(outpoint)?)
}

fn check_relative_lock(
    tx: &chain::Transaction,
    context: &ConsensusContext,
    sequence: u32,
    coin_height: u32,
    coin_previous_mtp: u32,
) -> Result<(), ConsensusError> {
    if tx.version < 2 || sequence & SEQUENCE_LOCKTIME_DISABLE_FLAG != 0 {
        return Ok(());
    }
    let relative = sequence & SEQUENCE_LOCKTIME_MASK;
    if sequence & SEQUENCE_LOCKTIME_TYPE_FLAG == 0 {
        let min_height = coin_height
            .checked_add(relative)
            .ok_or(ConsensusError::InvalidTransaction("relative lock overflow"))?;
        if context.height < min_height {
            return Err(ConsensusError::InvalidTransaction(
                "relative height lock is not satisfied",
            ));
        }
    } else {
        let delay = relative
            .checked_shl(SEQUENCE_LOCKTIME_GRANULARITY)
            .ok_or(ConsensusError::InvalidTransaction("relative lock overflow"))?;
        let min_mtp = coin_previous_mtp
            .checked_add(delay)
            .ok_or(ConsensusError::InvalidTransaction("relative lock overflow"))?;
        if context.parent_mtp < min_mtp {
            return Err(ConsensusError::InvalidTransaction(
                "relative time lock is not satisfied",
            ));
        }
    }
    Ok(())
}

fn check_relative_lock_if_active(
    tx: &chain::Transaction,
    context: &ConsensusContext,
    sequence: u32,
    coin_height: u32,
    coin_previous_mtp: u32,
) -> Result<(), ConsensusError> {
    let params = Network::from_profile(context.profile).params();
    if context.height < params.csv_height {
        return Ok(());
    }
    check_relative_lock(tx, context, sequence, coin_height, coin_previous_mtp)
}

fn is_final(
    tx: &chain::Transaction,
    height: u32,
    parent_mtp: u32,
    block_time: u32,
    bip113_active: bool,
) -> bool {
    if tx.lock_time == 0 {
        return true;
    }
    let comparison = if tx.lock_time < LOCKTIME_THRESHOLD {
        height
    } else if bip113_active {
        parent_mtp
    } else {
        block_time
    };
    tx.lock_time < comparison || tx.inputs.iter().all(|input| input.sequence == u32::MAX)
}

fn is_coinbase(inputs: &[chain::TxInput]) -> bool {
    inputs.len() == 1 && is_null_outpoint(&inputs[0].previous_output)
}

fn is_null_outpoint(outpoint: &OutPoint) -> bool {
    outpoint.txid.0 == Hash256::ZERO && outpoint.vout == u32::MAX
}

fn sum_outputs(tx: &chain::Transaction) -> Result<u64, ConsensusError> {
    tx.outputs.iter().try_fold(0u64, |sum, output| {
        if output.value_sats > MAX_MONEY_SATS {
            return Err(ConsensusError::InvalidTransaction(
                "output value exceeds maximum money",
            ));
        }
        checked_add_money(sum, output.value_sats)
    })
}

fn checked_add_money(left: u64, right: u64) -> Result<u64, ConsensusError> {
    let sum = left
        .checked_add(right)
        .ok_or(ConsensusError::InvalidTransaction("money sum overflow"))?;
    if sum > MAX_MONEY_SATS {
        return Err(ConsensusError::InvalidTransaction(
            "money sum exceeds maximum",
        ));
    }
    Ok(sum)
}

fn subsidy(height: u32) -> u64 {
    let halvings = height / 210_000;
    if halvings >= 64 {
        0
    } else {
        (50 * 100_000_000) >> halvings
    }
}

fn is_unspendable(script_pubkey: &[u8]) -> bool {
    script_pubkey.len() > 10_000 || script_pubkey.first() == Some(&0x6a)
}

fn coinbase_height_matches(script_sig: &[u8], height: u32) -> bool {
    let encoded = encode_script_num(height);
    script_sig.starts_with(&encoded)
}

fn encode_script_num(value: u32) -> Vec<u8> {
    if value == 0 {
        return vec![0];
    }
    if (1..=16).contains(&value) {
        return vec![0x50 + value as u8];
    }
    let mut n = value;
    let mut bytes = Vec::new();
    while n > 0 {
        bytes.push(n as u8);
        n >>= 8;
    }
    if bytes.last().is_some_and(|byte| byte & 0x80 != 0) {
        bytes.push(0);
    }
    let mut script = vec![bytes.len() as u8];
    script.extend_from_slice(&bytes);
    script
}

fn check_witness_commitment(
    coinbase: &chain::Transaction,
    wtxids: &[Hash256],
    has_witness: bool,
) -> Result<(), ConsensusError> {
    const PREFIX: [u8; 6] = [0x6a, 0x24, 0xaa, 0x21, 0xa9, 0xed];
    let commitment = coinbase.outputs.iter().rev().find(|output| {
        output.script_pubkey.len() >= 38 && output.script_pubkey.starts_with(&PREFIX)
    });
    let Some(commitment) = commitment else {
        return if has_witness {
            Err(ConsensusError::InvalidBlock(
                "witness data without coinbase commitment",
            ))
        } else {
            Ok(())
        };
    };
    let reserved = coinbase.inputs[0].witness.as_slice();
    if reserved.len() != 1 || reserved[0].len() != 32 {
        return Err(ConsensusError::InvalidBlock(
            "invalid coinbase witness reserved value",
        ));
    }
    let mut leaves = wtxids.to_vec();
    leaves[0] = Hash256::ZERO;
    let witness_root = witness_merkle_root(&leaves)?;
    let mut preimage = [0u8; 64];
    preimage[..32].copy_from_slice(&witness_root.0);
    preimage[32..].copy_from_slice(&reserved[0]);
    let expected = chain::sha256d(&preimage);
    let actual = &commitment.script_pubkey[6..38];
    if actual != expected.0 {
        return Err(ConsensusError::InvalidBlock(
            "witness commitment does not match block data",
        ));
    }
    Ok(())
}

/// Implements BIP325's virtual spend challenge for Bitcoin's default Signet.
/// Signet authenticates the modified block's header fields through this spend;
/// the nonce remains intentionally outside the signed message.
fn check_signet_solution(block: &Block, txids: &[Hash256]) -> Result<(), ConsensusError> {
    const WITNESS_PREFIX: [u8; 6] = [0x6a, 0x24, 0xaa, 0x21, 0xa9, 0xed];
    let coinbase = block
        .transactions
        .first()
        .ok_or(ConsensusError::InvalidBlock("Signet block has no coinbase"))?;
    let commitment_index = coinbase
        .outputs
        .iter()
        .rposition(|output| {
            output.script_pubkey.len() >= 38 && output.script_pubkey.starts_with(&WITNESS_PREFIX)
        })
        .ok_or(ConsensusError::InvalidBlock(
            "Signet block lacks a witness commitment",
        ))?;

    let mut modified_coinbase = coinbase.clone();
    let (commitment_script, encoded_solution) =
        crate::script::strip_signet_solution(&coinbase.outputs[commitment_index].script_pubkey)?;
    modified_coinbase.outputs[commitment_index].script_pubkey = commitment_script;
    let modified_coinbase_wire = encode_transaction_unchecked(&modified_coinbase)?;
    let mut modified_txids = Vec::with_capacity(txids.len());
    modified_txids.push(modified_coinbase_wire.txid.0);
    modified_txids.extend_from_slice(&txids[1..]);
    let modified_merkle_root = compute_merkle_root(&modified_txids)
        .map_err(|_| ConsensusError::InvalidBlock("invalid Signet merkle tree"))?;

    let mut block_data = Vec::with_capacity(72);
    block_data.extend_from_slice(&block.header.version.to_le_bytes());
    block_data.extend_from_slice(&block.header.previous_block.0);
    block_data.extend_from_slice(&modified_merkle_root.0);
    block_data.extend_from_slice(&block.header.time.to_le_bytes());
    let mut to_spend_script_sig = Vec::with_capacity(74);
    to_spend_script_sig.extend_from_slice(&[0x00, 72]); // OP_0 PUSH72
    to_spend_script_sig.extend_from_slice(&block_data);

    let (solution_script_sig, solution_witness) = match encoded_solution {
        Some(solution) => parse_signet_solution(&solution)?,
        None => (Vec::new(), Vec::new()),
    };
    let challenge = harbor_net::SIGNET_DEFAULT_CHALLENGE;
    let to_spend = parse_signet_transaction(
        OutPoint {
            txid: Txid(Hash256::ZERO),
            vout: u32::MAX,
        },
        &to_spend_script_sig,
        &[],
        challenge,
    )?;
    let to_sign = parse_signet_transaction(
        OutPoint {
            txid: to_spend.txid,
            vout: 0,
        },
        &solution_script_sig,
        &solution_witness,
        &[0x6a], // OP_RETURN
    )?;
    let challenge_coin = Coin {
        value_sats: 0,
        script_pubkey: challenge.to_vec(),
        creation_height: 0,
        is_coinbase: false,
    };
    crate::script::verify_input(&to_sign, 0, &[challenge_coin])
        .map_err(|_| ConsensusError::InvalidBlock("Signet challenge solution failed"))?;
    Ok(())
}

fn parse_signet_solution(bytes: &[u8]) -> Result<(Vec<u8>, Vec<Vec<u8>>), ConsensusError> {
    let mut offset = 0usize;
    let script_sig_len = read_compact_size(bytes, &mut offset)?;
    if script_sig_len > 10_000 {
        return Err(ConsensusError::InvalidBlock(
            "Signet scriptSig exceeds limit",
        ));
    }
    let script_sig = read_solution_bytes(bytes, &mut offset, script_sig_len)?;
    let witness_count = read_compact_size(bytes, &mut offset)?;
    if witness_count > 1_000 {
        return Err(ConsensusError::InvalidBlock(
            "Signet witness has too many items",
        ));
    }
    let mut witness = Vec::with_capacity(witness_count as usize);
    let mut witness_bytes = 0usize;
    for _ in 0..witness_count {
        let length = read_compact_size(bytes, &mut offset)?;
        if length > 4_000_000 {
            return Err(ConsensusError::InvalidBlock(
                "Signet witness item exceeds limit",
            ));
        }
        let item = read_solution_bytes(bytes, &mut offset, length)?;
        witness_bytes = witness_bytes
            .checked_add(item.len())
            .ok_or(ConsensusError::InvalidBlock("Signet witness size overflow"))?;
        if witness_bytes > 4_000_000 {
            return Err(ConsensusError::InvalidBlock("Signet witness exceeds limit"));
        }
        witness.push(item);
    }
    if offset != bytes.len() {
        return Err(ConsensusError::InvalidBlock(
            "trailing bytes in Signet solution",
        ));
    }
    Ok((script_sig, witness))
}

fn parse_signet_transaction(
    previous_output: OutPoint,
    script_sig: &[u8],
    witness: &[Vec<u8>],
    script_pubkey: &[u8],
) -> Result<Transaction, ConsensusError> {
    let input = TxInput {
        previous_output,
        script_sig: script_sig.to_vec(),
        sequence: 0,
        witness: witness.to_vec(),
    };
    let output = TxOutput {
        value_sats: 0,
        script_pubkey: script_pubkey.to_vec(),
    };
    let mut raw = Vec::new();
    raw.extend_from_slice(&0i32.to_le_bytes());
    let has_witness = !witness.is_empty();
    if has_witness {
        raw.extend_from_slice(&[0, 1]);
    }
    raw.push(1);
    raw.extend_from_slice(&input.previous_output.txid.0.0);
    raw.extend_from_slice(&input.previous_output.vout.to_le_bytes());
    put_varbytes(&input.script_sig, &mut raw);
    raw.extend_from_slice(&input.sequence.to_le_bytes());
    raw.push(1);
    raw.extend_from_slice(&output.value_sats.to_le_bytes());
    put_varbytes(&output.script_pubkey, &mut raw);
    if has_witness {
        put_compact_size(input.witness.len() as u64, &mut raw);
        for item in &input.witness {
            put_varbytes(item, &mut raw);
        }
    }
    raw.extend_from_slice(&0u32.to_le_bytes());
    Transaction::parse(&raw)
        .map_err(|_| ConsensusError::InvalidBlock("invalid Signet virtual transaction"))
}

fn read_solution_bytes(
    bytes: &[u8],
    offset: &mut usize,
    length: u64,
) -> Result<Vec<u8>, ConsensusError> {
    let length = usize::try_from(length)
        .map_err(|_| ConsensusError::InvalidBlock("Signet solution length overflow"))?;
    let end = offset
        .checked_add(length)
        .ok_or(ConsensusError::InvalidBlock(
            "Signet solution length overflow",
        ))?;
    let value = bytes
        .get(*offset..end)
        .ok_or(ConsensusError::InvalidBlock("truncated Signet solution"))?
        .to_vec();
    *offset = end;
    Ok(value)
}

fn read_compact_size(bytes: &[u8], offset: &mut usize) -> Result<u64, ConsensusError> {
    let prefix = *bytes
        .get(*offset)
        .ok_or(ConsensusError::InvalidBlock("truncated Signet CompactSize"))?;
    *offset += 1;
    let width = match prefix {
        0..=0xfc => return Ok(u64::from(prefix)),
        0xfd => 2,
        0xfe => 4,
        0xff => 8,
    };
    let end = offset
        .checked_add(width)
        .ok_or(ConsensusError::InvalidBlock("Signet CompactSize overflow"))?;
    let raw = bytes
        .get(*offset..end)
        .ok_or(ConsensusError::InvalidBlock("truncated Signet CompactSize"))?;
    *offset = end;
    let value = match width {
        2 => u64::from(u16::from_le_bytes([raw[0], raw[1]])),
        4 => u64::from(u32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]])),
        _ => u64::from_le_bytes(
            raw.try_into()
                .map_err(|_| ConsensusError::InvalidBlock("invalid Signet CompactSize"))?,
        ),
    };
    if (width == 2 && value < 0xfd)
        || (width == 4 && value <= 0xffff)
        || (width == 8 && value <= 0xffff_ffff)
    {
        return Err(ConsensusError::InvalidBlock(
            "noncanonical Signet CompactSize",
        ));
    }
    Ok(value)
}

fn put_compact_size(value: u64, out: &mut Vec<u8>) {
    match value {
        0..=0xfc => out.push(value as u8),
        0xfd..=0xffff => {
            out.push(0xfd);
            out.extend_from_slice(&(value as u16).to_le_bytes());
        }
        0x1_0000..=0xffff_ffff => {
            out.push(0xfe);
            out.extend_from_slice(&(value as u32).to_le_bytes());
        }
        _ => {
            out.push(0xff);
            out.extend_from_slice(&value.to_le_bytes());
        }
    }
}

fn put_varbytes(bytes: &[u8], out: &mut Vec<u8>) {
    put_compact_size(bytes.len() as u64, out);
    out.extend_from_slice(bytes);
}

fn witness_merkle_root(txids: &[Hash256]) -> Result<Hash256, ConsensusError> {
    if txids.is_empty() {
        return Err(ConsensusError::InvalidBlock("empty witness merkle tree"));
    }
    let mut level = txids.to_vec();
    while level.len() > 1 {
        let mut next = Vec::with_capacity(level.len().div_ceil(2));
        for pair in level.chunks(2) {
            let right = pair.get(1).copied().unwrap_or(pair[0]);
            let mut preimage = [0u8; 64];
            preimage[..32].copy_from_slice(&pair[0].0);
            preimage[32..].copy_from_slice(&right.0);
            next.push(chain::sha256d(&preimage));
        }
        level = next;
    }
    Ok(level[0])
}

fn compact_size_len(value: u64) -> usize {
    match value {
        0..=0xfc => 1,
        0xfd..=0xffff => 3,
        0x1_0000..=0xffff_ffff => 5,
        _ => 9,
    }
}

/// Count the legacy signature operations included in block sigop cost.
/// Malformed pushes terminate the scan, matching the script parser's
/// count-through-valid-opcodes behavior; spending execution is checked later.
pub(crate) fn count_sigops(script: &[u8], accurate_multisig: bool) -> Result<u64, ConsensusError> {
    let mut count = 0u64;
    let mut offset = 0usize;
    let mut previous_opcode = 0u8;
    while offset < script.len() {
        let opcode = script[offset];
        offset += 1;
        let push_len = match opcode {
            0x01..=0x4b => Some(usize::from(opcode)),
            0x4c => {
                let Some(length) = script.get(offset).copied() else {
                    break;
                };
                offset += 1;
                Some(usize::from(length))
            }
            0x4d => {
                let Some(bytes) = script.get(offset..offset + 2) else {
                    break;
                };
                offset += 2;
                Some(usize::from(u16::from_le_bytes([bytes[0], bytes[1]])))
            }
            0x4e => {
                let Some(bytes) = script.get(offset..offset + 4) else {
                    break;
                };
                offset += 4;
                let Ok(length) =
                    usize::try_from(u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]))
                else {
                    break;
                };
                Some(length)
            }
            _ => None,
        };
        if let Some(length) = push_len {
            let Some(end) = offset.checked_add(length) else {
                break;
            };
            if end > script.len() {
                break;
            }
            offset = end;
        } else {
            match opcode {
                0xac | 0xad => count += 1,
                0xae | 0xaf => {
                    count += if accurate_multisig && (0x51..=0x60).contains(&previous_opcode) {
                        u64::from(previous_opcode - 0x50)
                    } else {
                        20
                    };
                }
                _ => {}
            }
        }
        previous_opcode = opcode;
    }
    Ok(count)
}

#[cfg(test)]
mod tests {
    use std::{collections::HashMap, path::PathBuf};

    use chain::{
        Result, Transaction,
        headers::{BlockHeader, HeaderChain, HeaderTrust},
    };

    use super::*;

    struct MemoryUtxos(HashMap<OutPoint, Coin>);

    impl UtxoLookup for MemoryUtxos {
        fn get_coin(&self, outpoint: &OutPoint) -> Result<Option<Coin>> {
            Ok(self.0.get(outpoint).cloned())
        }
    }

    fn append_context_block(
        headers: &mut HeaderChain,
        transaction: &Transaction,
        time: u32,
    ) -> Block {
        let parent = *headers.tip();
        let mut bytes = [0u8; 80];
        bytes[..4].copy_from_slice(&4i32.to_le_bytes());
        bytes[4..36].copy_from_slice(&parent.hash.0);
        bytes[36..68].copy_from_slice(&transaction.txid.0.0);
        bytes[68..72].copy_from_slice(&time.to_le_bytes());
        bytes[72..76].copy_from_slice(&parent.header.bits.to_le_bytes());

        let header = (0..1_000_000u32)
            .find_map(|nonce| {
                bytes[76..80].copy_from_slice(&nonce.to_le_bytes());
                let header = BlockHeader::parse(&bytes).ok()?;
                header
                    .has_valid_proof_of_work_for(Network::Regtest)
                    .then_some(header)
            })
            .expect("Regtest proof of work is trivial for a test header");
        headers.append(header, 2_000_000_000).unwrap();
        Block {
            header,
            transactions: vec![transaction.clone()],
        }
    }

    #[test]
    fn testnet4_bip68_height_and_time_locks_use_coin_context() {
        let tx = Transaction::parse(&coinbase_transaction()).unwrap();
        let context =
            ConsensusContext::test_only_for_rules(harbor_net::Profile::Testnet4, 102, 1124);
        let time_lock = SEQUENCE_LOCKTIME_TYPE_FLAG | 2;
        assert!(check_relative_lock(&tx, &context, time_lock, 100, 100).is_ok());
        assert!(check_relative_lock(&tx, &context, time_lock, 100, 101).is_err());

        let height_lock = 2;
        assert!(check_relative_lock(&tx, &context, height_lock, 100, 0).is_ok());
        let too_early =
            ConsensusContext::test_only_for_rules(harbor_net::Profile::Testnet4, 101, 1124);
        assert!(check_relative_lock(&tx, &too_early, height_lock, 100, 0).is_err());
        assert!(
            check_relative_lock(
                &tx,
                &too_early,
                SEQUENCE_LOCKTIME_DISABLE_FLAG | height_lock,
                1_000,
                0,
            )
            .is_ok()
        );
    }

    #[test]
    fn mainnet_bip68_relative_locks_begin_at_csv_activation() {
        let mut tx = Transaction::parse(&coinbase_transaction()).unwrap();
        tx.inputs[0].sequence = 1;
        let context =
            ConsensusContext::test_only_for_rules(harbor_net::Profile::Mainnet, 419_327, 0);
        assert!(check_relative_lock_if_active(&tx, &context, 1, 419_327, 0).is_ok());
        let active =
            ConsensusContext::test_only_for_rules(harbor_net::Profile::Mainnet, 419_328, 0);
        assert!(check_relative_lock_if_active(&tx, &active, 1, 419_328, 0).is_err());
    }

    #[test]
    fn mainnet_bip113_uses_block_time_before_csv_and_parent_mtp_after() {
        let mut tx = Transaction::parse(&coinbase_transaction()).unwrap();
        tx.lock_time = 1_333_238_400;
        tx.inputs[0].sequence = u32::MAX - 1;

        assert!(is_final(&tx, 419_327, 1_333_238_399, 1_333_238_401, false,));
        assert!(!is_final(&tx, 419_328, 1_333_238_399, 1_333_238_401, true,));
    }

    #[test]
    fn structurally_valid_coinbase_only_block_is_safe_to_apply() {
        let transaction = Transaction::parse(&coinbase_transaction()).unwrap();
        let merkle_root = transaction.txid.0;
        let mut header_bytes = [0u8; 80];
        header_bytes[..4].copy_from_slice(&4i32.to_le_bytes());
        header_bytes[4..36].fill(0x55);
        header_bytes[36..68].copy_from_slice(&merkle_root.0);
        header_bytes[68..72].copy_from_slice(&1_714_778_460u32.to_le_bytes());
        header_bytes[72..76].copy_from_slice(&0x1d00ffffu32.to_le_bytes());
        let block = Block {
            header: BlockHeader::parse(&header_bytes).unwrap(),
            transactions: vec![transaction],
        };
        let context = ConsensusContext::test_only_for_block(
            &block,
            harbor_net::Profile::Testnet4,
            1,
            1_714_777_860,
        );
        let delta = validate_foundation(&block, &context, &MemoryUtxos(HashMap::new())).unwrap();
        assert!(delta.spends.is_empty());
        assert_eq!(delta.creates.len(), 1);
        assert_eq!(
            crate::validate_block(&block, &context, &MemoryUtxos(HashMap::new())).unwrap(),
            delta
        );
    }

    #[test]
    fn mainnet_bip30_repeat_blocks_replace_the_previous_coinbase_output() {
        let cases = [
            (
                91_842,
                include_bytes!("../../../fixtures/mainnet/bip30-repeat-91842.bin").as_slice(),
                91_812,
                "00000000000a4d0a398161ffc163c503763b1f4360639393e0e4c8e300e0caec",
                "d5d27987d2a3dfc724e359870c6644b40e497bdc0589a033220fe15429d88599",
            ),
            (
                91_880,
                include_bytes!("../../../fixtures/mainnet/bip30-repeat-91880.bin").as_slice(),
                91_722,
                "00000000000743f190a18c5577a3c2d2a1f610ae9601ac046a38084ccb7cd721",
                "e3bf3d07d4b0375638d5f1db5255fe07ba2c4cb067cd81b84ee974b6585fb468",
            ),
        ];

        for (height, raw, previous_height, expected_hash, expected_txid) in cases {
            let block = chain::Block::parse(raw).unwrap();
            assert_eq!(block.hash().to_display_hex(), expected_hash);
            let coinbase = &block.transactions[0];
            assert_eq!(coinbase.txid.to_display_hex(), expected_txid);
            let replaced = OutPoint {
                txid: coinbase.txid,
                vout: 0,
            };
            let mut coins = HashMap::from([(
                replaced,
                Coin {
                    value_sats: coinbase.outputs[0].value_sats,
                    script_pubkey: coinbase.outputs[0].script_pubkey.clone(),
                    creation_height: previous_height,
                    is_coinbase: true,
                },
            )]);
            if height == 91_880 {
                let previous_txid = chain::Txid::from_display_hex(
                    "cae24697a15419b1de45c99a41149101c252c2dbd3fd0bbce06ac5809d4547e3",
                )
                .unwrap();
                coins.insert(
                    OutPoint {
                        txid: previous_txid,
                        vout: 1,
                    },
                    Coin {
                        value_sats: 4_480_000_000,
                        script_pubkey: vec![
                            0x76, 0xa9, 0x14, 0xb5, 0x63, 0x5b, 0x9c, 0x16, 0xb1, 0x7b, 0xf3, 0x4f,
                            0x29, 0xfd, 0xc9, 0x99, 0xb4, 0x40, 0xe0, 0x63, 0x8c, 0x5b, 0x90, 0x88,
                            0xac,
                        ],
                        creation_height: 90_644,
                        is_coinbase: false,
                    },
                );
            }
            let context = ConsensusContext::test_only_for_block(
                &block,
                harbor_net::Profile::Mainnet,
                height,
                1_290_000_000,
            );
            assert_eq!(bip30_overwrite_outpoints(&block, &context), vec![replaced]);
            let delta = crate::validate_block(&block, &context, &MemoryUtxos(coins)).unwrap();
            assert!(delta.spends.contains(&replaced));
            let replacement = delta
                .creates
                .iter()
                .find(|(outpoint, _)| *outpoint == replaced)
                .map(|(_, coin)| coin)
                .unwrap();
            assert_eq!(replacement.creation_height, height);
            assert!(replacement.is_coinbase);
        }
    }

    #[test]
    fn bip30_exception_is_not_enabled_for_another_profile_height_or_hash() {
        let cases = [
            (
                91_842,
                include_bytes!("../../../fixtures/mainnet/bip30-repeat-91842.bin").as_slice(),
            ),
            (
                91_880,
                include_bytes!("../../../fixtures/mainnet/bip30-repeat-91880.bin").as_slice(),
            ),
        ];

        for (height, raw) in cases {
            let block = chain::Block::parse(raw).unwrap();
            let coinbase = &block.transactions[0];
            let replaced = OutPoint {
                txid: coinbase.txid,
                vout: 0,
            };
            let old_coin = Coin {
                value_sats: coinbase.outputs[0].value_sats,
                script_pubkey: coinbase.outputs[0].script_pubkey.clone(),
                creation_height: if height == 91_842 { 91_812 } else { 91_722 },
                is_coinbase: true,
            };
            let utxos = MemoryUtxos(HashMap::from([(replaced, old_coin)]));

            let wrong_profile = ConsensusContext::test_only_for_block(
                &block,
                harbor_net::Profile::Testnet4,
                height,
                1_290_000_000,
            );
            assert!(bip30_overwrite_outpoints(&block, &wrong_profile).is_empty());
            assert!(validate_foundation(&block, &wrong_profile, &utxos).is_err());

            let wrong_height = ConsensusContext::test_only_for_block(
                &block,
                harbor_net::Profile::Mainnet,
                height + 1,
                1_290_000_000,
            );
            assert!(bip30_overwrite_outpoints(&block, &wrong_height).is_empty());
            assert!(validate_foundation(&block, &wrong_height, &utxos).is_err());

            let mut wrong_hash_block = block.clone();
            wrong_hash_block.header.nonce = wrong_hash_block.header.nonce.wrapping_add(1);
            let exact_height = ConsensusContext::test_only_for_block(
                &block,
                harbor_net::Profile::Mainnet,
                height,
                1_290_000_000,
            );
            assert!(bip30_overwrite_outpoints(&wrong_hash_block, &exact_height).is_empty());
            assert!(validate_foundation(&wrong_hash_block, &exact_height, &utxos).is_err());
        }
    }

    #[test]
    fn real_testnet4_coinbase_only_blocks_one_through_eight_validate() {
        let fixture_root =
            PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../fixtures/testnet4");
        let mut headers = HeaderChain::testnet4().unwrap();
        let mut utxos = MemoryUtxos(HashMap::new());
        for height in 1..=8 {
            let raw = std::fs::read(fixture_root.join(format!("block-{height}.bin"))).unwrap();
            let block = chain::block::Block::parse(&raw).unwrap();
            assert_eq!(block.transactions.len(), 1);
            headers.append(block.header, 2_000_000_000).unwrap();
            assert_eq!(headers.tip().height, height);
            let context =
                ConsensusContext::from_validated_header_chain(&block, height, &headers).unwrap();
            let delta = crate::validate_block(&block, &context, &utxos).unwrap();
            assert!(delta.spends.is_empty());
            for (outpoint, coin) in delta.creates {
                utxos.0.insert(outpoint, coin);
            }
        }
    }

    #[test]
    fn context_binds_profile_height_block_and_chain_derived_mtp() {
        let transaction = Transaction::parse(&coinbase_transaction()).unwrap();
        let mut headers = HeaderChain::for_network(Network::Regtest).unwrap();
        let genesis_time = headers.tip().header.time;
        let mut block = None;
        for height in 1..=12 {
            block = Some(append_context_block(
                &mut headers,
                &transaction,
                genesis_time + height,
            ));
        }
        let block = block.unwrap();
        let context = ConsensusContext::from_validated_header_chain(&block, 12, &headers).unwrap();

        assert_eq!(context.profile(), harbor_net::Profile::Regtest);
        assert_eq!(context.height(), 12);
        assert_eq!(context.parent_mtp(), genesis_time + 6);
        assert_eq!(context.header_trust(), Some(&HeaderTrust::GenesisValidated));
        assert!(context.is_bound_to(&block));

        let snapshot_headers = headers
            .iter()
            .skip(1)
            .map(|entry| entry.header)
            .collect::<Vec<_>>();
        let trusted_headers = HeaderChain::from_trusted_context(
            Network::Regtest,
            2_016,
            &snapshot_headers,
            2_000_000_000,
        )
        .unwrap();
        let trusted_context =
            ConsensusContext::from_validated_header_chain(&block, 2_027, &trusted_headers).unwrap();
        assert_eq!(trusted_context.parent_mtp(), genesis_time + 6);
        assert_eq!(
            trusted_context.header_trust(),
            Some(&HeaderTrust::TrustedSnapshot {
                first_height: 2_016
            })
        );

        // A context for another height or chain cannot be made by passing an
        // independent height or network into consensus validation.
        assert!(ConsensusContext::from_validated_header_chain(&block, 11, &headers).is_err());
        assert!(ConsensusContext::from_validated_header_chain(&block, 13, &headers).is_err());
        let other_network = HeaderChain::for_network(Network::Testnet4).unwrap();
        assert!(ConsensusContext::from_validated_header_chain(&block, 12, &other_network).is_err());

        let mut wrong_hash = block.clone();
        wrong_hash.header.nonce = wrong_hash.header.nonce.wrapping_add(1);
        assert!(!context.is_bound_to(&wrong_hash));
        assert!(matches!(
            crate::validate_block(&wrong_hash, &context, &MemoryUtxos(HashMap::new())),
            Err(ConsensusError::ContextMismatch)
        ));

        // The public constructor has no MTP parameter: this value is derived
        // from the validated parent window, and a test-only override carries
        // no validated-chain provenance.
        let untrusted_override = ConsensusContext::test_only_for_block(
            &block,
            harbor_net::Profile::Regtest,
            12,
            context.parent_mtp().wrapping_add(1),
        );
        assert_eq!(untrusted_override.header_trust(), None);
        assert_ne!(untrusted_override.parent_mtp(), context.parent_mtp());
    }

    #[test]
    fn signet_default_challenge_rejects_missing_bip325_solution() {
        let mut coinbase = Transaction::parse(&coinbase_transaction()).unwrap();
        let mut commitment_script = vec![0x6a, 0x24, 0xaa, 0x21, 0xa9, 0xed];
        commitment_script.extend_from_slice(&[0; 32]);
        coinbase.outputs.push(TxOutput {
            value_sats: 0,
            script_pubkey: commitment_script,
        });
        let txids = [coinbase.txid.0];
        let block = Block {
            header: BlockHeader::for_network(Network::Signet),
            transactions: vec![coinbase],
        };
        assert!(matches!(
            check_signet_solution(&block, &txids),
            Err(ConsensusError::InvalidBlock(
                "Signet challenge solution failed"
            ))
        ));
    }

    fn coinbase_transaction() -> Vec<u8> {
        let mut raw = Vec::new();
        raw.extend_from_slice(&2i32.to_le_bytes());
        raw.push(1);
        raw.extend_from_slice(&[0; 32]);
        raw.extend_from_slice(&u32::MAX.to_le_bytes());
        raw.push(2);
        raw.extend_from_slice(&[0x51, 0]); // BIP34 height 1, then an empty push.
        raw.extend_from_slice(&u32::MAX.to_le_bytes());
        raw.push(1);
        raw.extend_from_slice(&(50 * 100_000_000u64).to_le_bytes());
        raw.push(1);
        raw.push(0x51); // OP_TRUE
        raw.extend_from_slice(&0u32.to_le_bytes());
        raw
    }
}
