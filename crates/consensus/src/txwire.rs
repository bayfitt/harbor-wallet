use chain::{Transaction, Txid, sha256d};

use crate::ConsensusError;

pub(crate) struct EncodedTransaction {
    pub stripped: Vec<u8>,
    pub full: Vec<u8>,
    pub txid: Txid,
    pub wtxid: Txid,
}

pub(crate) fn encode_transaction(tx: &Transaction) -> Result<EncodedTransaction, ConsensusError> {
    encode_transaction_inner(tx, true)
}

/// Serializes a temporary transaction whose identifiers are expected to
/// change after a consensus-level mutation, such as BIP325's coinbase edit.
pub(crate) fn encode_transaction_unchecked(
    tx: &Transaction,
) -> Result<EncodedTransaction, ConsensusError> {
    encode_transaction_inner(tx, false)
}

fn encode_transaction_inner(
    tx: &Transaction,
    check_identifiers: bool,
) -> Result<EncodedTransaction, ConsensusError> {
    if tx.inputs.is_empty() || tx.outputs.is_empty() {
        return Err(ConsensusError::InvalidTransaction(
            "transaction has an empty input or output list",
        ));
    }
    let has_witness_data = tx.inputs.iter().any(|input| !input.witness.is_empty());
    if has_witness_data != tx.has_witness() {
        return Err(ConsensusError::InvalidTransaction(
            "witness marker does not match parsed witness data",
        ));
    }
    if tx.has_witness() && tx.inputs.iter().all(|input| input.witness.is_empty()) {
        return Err(ConsensusError::InvalidTransaction(
            "superfluous witness serialization",
        ));
    }

    let input_count = u64::try_from(tx.inputs.len())
        .map_err(|_| ConsensusError::InvalidTransaction("too many inputs"))?;
    let output_count = u64::try_from(tx.outputs.len())
        .map_err(|_| ConsensusError::InvalidTransaction("too many outputs"))?;
    let mut base_len = 4usize
        .checked_add(compact_size_len(input_count))
        .and_then(|length| length.checked_add(compact_size_len(output_count)))
        .and_then(|length| length.checked_add(4))
        .ok_or(ConsensusError::InvalidTransaction(
            "transaction size overflow",
        ))?;
    for input in &tx.inputs {
        add_size(&mut base_len, 36)?;
        add_size(
            &mut base_len,
            compact_size_len(input.script_sig.len() as u64),
        )?;
        add_size(&mut base_len, input.script_sig.len())?;
        add_size(&mut base_len, 4)?;
    }
    for output in &tx.outputs {
        add_size(&mut base_len, 8)?;
        add_size(
            &mut base_len,
            compact_size_len(output.script_pubkey.len() as u64),
        )?;
        add_size(&mut base_len, output.script_pubkey.len())?;
    }

    let mut full_len = base_len;
    if tx.has_witness() {
        add_size(&mut full_len, 2)?;
        for input in &tx.inputs {
            add_size(&mut full_len, compact_size_len(input.witness.len() as u64))?;
            for item in &input.witness {
                add_size(&mut full_len, compact_size_len(item.len() as u64))?;
                add_size(&mut full_len, item.len())?;
            }
        }
    }
    if full_len > 4_000_000 {
        return Err(ConsensusError::InvalidTransaction(
            "transaction exceeds the Testnet4 wire size bound",
        ));
    }

    let mut stripped = Vec::with_capacity(base_len);
    let mut full = Vec::with_capacity(full_len);
    put_u32(tx.version as u32, &mut stripped);
    put_u32(tx.version as u32, &mut full);
    if tx.has_witness() {
        full.extend_from_slice(&[0, 1]);
    }
    put_compact_size(input_count, &mut stripped);
    put_compact_size(input_count, &mut full);
    for input in &tx.inputs {
        for out in [&mut stripped, &mut full] {
            out.extend_from_slice(&input.previous_output.txid.0.0);
            put_u32(input.previous_output.vout, out);
            put_compact_size(input.script_sig.len() as u64, out);
            out.extend_from_slice(&input.script_sig);
            put_u32(input.sequence, out);
        }
    }
    put_compact_size(output_count, &mut stripped);
    put_compact_size(output_count, &mut full);
    for output in &tx.outputs {
        for out in [&mut stripped, &mut full] {
            out.extend_from_slice(&output.value_sats.to_le_bytes());
            put_compact_size(output.script_pubkey.len() as u64, out);
            out.extend_from_slice(&output.script_pubkey);
        }
    }
    if tx.has_witness() {
        for input in &tx.inputs {
            put_compact_size(input.witness.len() as u64, &mut full);
            for item in &input.witness {
                put_compact_size(item.len() as u64, &mut full);
                full.extend_from_slice(item);
            }
        }
    }
    put_u32(tx.lock_time, &mut stripped);
    put_u32(tx.lock_time, &mut full);
    if stripped.len() != base_len || full.len() != full_len {
        return Err(ConsensusError::InvalidTransaction(
            "transaction serialization length mismatch",
        ));
    }
    let txid = Txid(sha256d(&stripped));
    let wtxid = if tx.has_witness() {
        Txid(sha256d(&full))
    } else {
        txid
    };
    if check_identifiers && (tx.txid != txid || tx.wtxid != wtxid) {
        return Err(ConsensusError::InvalidTransaction(
            "parsed transaction identifiers do not match its fields",
        ));
    }
    Ok(EncodedTransaction {
        stripped,
        full,
        txid,
        wtxid,
    })
}

fn add_size(target: &mut usize, amount: usize) -> Result<(), ConsensusError> {
    *target = target
        .checked_add(amount)
        .ok_or(ConsensusError::InvalidTransaction(
            "transaction size overflow",
        ))?;
    Ok(())
}

fn compact_size_len(value: u64) -> usize {
    match value {
        0..=0xfc => 1,
        0xfd..=0xffff => 3,
        0x1_0000..=0xffff_ffff => 5,
        _ => 9,
    }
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

fn put_u32(value: u32, out: &mut Vec<u8>) {
    out.extend_from_slice(&value.to_le_bytes());
}
