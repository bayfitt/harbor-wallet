//! Offline transaction codec. Arbitrary raw scripts and witness items are
//! supported here regardless of wallet signing support or relay policy.
use crate::model::{Invalid, Result};
use chain::{Transaction, Txid};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;

const MAX_DRAFT_JSON_BYTES: usize = 8_000_000;
const MAX_BLOCK_WEIGHT: usize = 4_000_000;
const BLOCK_HEADER_WEIGHT: usize = 80 * 4;
const TWO_TRANSACTION_COUNT_WEIGHT: usize = 4;
// A smallest structurally valid coinbase has one input with a two-byte
// scriptSig and one empty-script output: 62 stripped bytes.
const MIN_COINBASE_WEIGHT: usize = 62 * 4;
// With witness data, the commitment output replaces the smallest empty-script
// coinbase output, then adds marker/flag and a 32-byte reserved witness item.
const WITNESS_COINBASE_COMMITMENT_WEIGHT: usize = ((8 + 1 + 38) - 9) * 4 + 2 + 1 + 1 + 32;
const MAX_STANDARD_TX_WEIGHT: usize = 400_000;
const CORE_DEFAULT_DATACARRIER_BYTES: usize = 100_000;
const MAX_NO_WITNESS_TRANSACTION_WEIGHT: usize =
    MAX_BLOCK_WEIGHT - BLOCK_HEADER_WEIGHT - TWO_TRANSACTION_COUNT_WEIGHT - MIN_COINBASE_WEIGHT;
// This is a theoretical per-output ceiling for a minimal legacy transaction:
// version (4), one-input count and input (1 + 41), one-output count (1),
// value (8), a 5-byte CompactSize script length, locktime (4), and the
// 6-byte OP_RETURN/PUSHDATA4 prefix. `build` applies the exact weight bound to
// the supplied transaction, including its actual output count and witness.
const MINIMAL_LEGACY_OP_RETURN_FIXED_BYTES: usize = 4 + 1 + 41 + 1 + 8 + 5 + 4 + 6;
const MAX_BLOCK_FEASIBLE_DATA_PAYLOAD_BYTES: usize =
    MAX_NO_WITNESS_TRANSACTION_WEIGHT / 4 - MINIMAL_LEGACY_OP_RETURN_FIXED_BYTES;

/// Read-only size facts for the two relevant limits. This is not a general
/// standardness or relay check.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Assessment {
    pub weight_wu: usize,
    /// Sum of serialized scriptPubKey bytes for OP_RETURN outputs. The
    /// transaction's CompactSize script-length prefixes are not included.
    pub op_return_script_bytes: usize,
    pub max_transaction_weight_wu: usize,
    pub core_default_datacarrier_exceeded: bool,
    pub core_default_standard_weight_exceeded: bool,
    pub core_default_limits_exceeded: bool,
}

fn max_transaction_weight(has_witness: bool) -> usize {
    // Leave room for the block header, a two-transaction count, and the
    // minimum coinbase. A witness transaction also requires a commitment.
    MAX_NO_WITNESS_TRANSACTION_WEIGHT
        - if has_witness {
            WITNESS_COINBASE_COMMITMENT_WEIGHT
        } else {
            0
        }
}

fn compact_size_len(n: usize) -> Result<usize> {
    let n = u64::try_from(n).map_err(|_| Invalid("Transaction size overflow."))?;
    Ok(match n {
        0..=252 => 1,
        253..=65_535 => 3,
        65_536..=4_294_967_295 => 5,
        _ => 9,
    })
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Draft {
    version: i32,
    lock_time: u32,
    inputs: Vec<Input>,
    outputs: Vec<Output>,
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Input {
    txid: String,
    vout: u32,
    sequence: u32,
    script_sig: String,
    witness: Vec<String>,
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Output {
    value_sats: u64,
    script_pubkey: String,
}

fn count(out: &mut Vec<u8>, n: usize) -> Result<()> {
    let n = u64::try_from(n).map_err(|_| Invalid("Transaction size overflow."))?;
    match n {
        0..=252 => out.push(n as u8),
        253..=65535 => {
            out.push(253);
            out.extend((n as u16).to_le_bytes())
        }
        65_536..=4_294_967_295 => {
            out.push(254);
            out.extend((n as u32).to_le_bytes())
        }
        _ => {
            out.push(255);
            out.extend(n.to_le_bytes())
        }
    }
    Ok(())
}
fn push(out: &mut Vec<u8>, s: &str) -> Result<()> {
    let bytes = hex::decode(s).map_err(|_| Invalid("Script and witness fields must be hex."))?;
    count(out, bytes.len())?;
    out.extend(bytes);
    Ok(())
}

/// Construct an OP_RETURN script with the shortest length prefix for `payload`.
/// Single-byte payloads use an explicit length byte so their exact file byte is
/// present in the script. This ceiling only describes one OP_RETURN output in
/// a minimal legacy transaction with a minimal coinbase reserved in the block;
/// `build` checks the exact weight for the actual transaction. OP_RETURN is
/// unspendable, so the script execution size limit does not bound its payload.
pub(crate) fn op_return_script(payload: &[u8]) -> Result<Vec<u8>> {
    if payload.len() > MAX_BLOCK_FEASIBLE_DATA_PAYLOAD_BYTES {
        return Err(Invalid(
            "Data payload exceeds the single-output block-weight ceiling.",
        ));
    }
    let length = u32::try_from(payload.len())
        .map_err(|_| Invalid("Data payload is too large to encode."))?;
    let push_prefix = match payload {
        [] => 1,
        _ if length <= 75 => 1,
        _ if length <= u8::MAX as u32 => 2,
        _ if length <= u16::MAX as u32 => 3,
        _ => 5,
    };
    let script_len = 1usize
        .checked_add(push_prefix)
        .and_then(|n| n.checked_add(payload.len()))
        .ok_or(Invalid("Data payload is too large to encode."))?;
    let mut script = Vec::with_capacity(script_len);
    script.push(0x6a); // OP_RETURN
    match payload {
        [] => script.push(0x00), // OP_0
        _ if length <= 75 => script.push(length as u8),
        _ if length <= u8::MAX as u32 => {
            script.extend_from_slice(&[0x4c, length as u8]); // OP_PUSHDATA1
        }
        _ if length <= u16::MAX as u32 => {
            script.push(0x4d); // OP_PUSHDATA2
            script.extend_from_slice(&(length as u16).to_le_bytes());
        }
        _ => {
            script.push(0x4e); // OP_PUSHDATA4
            script.extend_from_slice(&length.to_le_bytes());
        }
    }
    script.extend_from_slice(payload);
    debug_assert_eq!(script.len(), script_len);
    Ok(script)
}

/// Add a zero-value OP_RETURN output to an unsigned raw transaction.
/// Existing scriptSig or witness data is rejected because any such data may
/// contain a signature that commits to the original outputs.
pub(crate) fn append_data_output(raw_tx: &[u8], payload: &[u8]) -> Result<Vec<u8>> {
    let tx = Transaction::parse_with_limit(raw_tx, MAX_BLOCK_WEIGHT)
        .map_err(|_| Invalid("Malformed transaction. No action taken."))?;
    if tx
        .inputs
        .iter()
        .any(|input| !input.script_sig.is_empty() || !input.witness.is_empty())
    {
        return Err(Invalid(
            "Remove input scriptSig and witness data before adding an output.",
        ));
    }
    let mut draft = draft_from(&tx);
    draft.outputs.push(Output {
        value_sats: 0,
        script_pubkey: hex::encode(op_return_script(payload)?),
    });
    let json = serde_json::to_vec(&draft).map_err(|_| Invalid("Cannot build transaction."))?;
    build(&json)
}

/// Return the current transaction weight and OP_RETURN size checks. The Core
/// limits are Bitcoin Core v32.1 defaults; other standardness checks still
/// depend on the target node, its version, and its configuration.
pub(crate) fn assess(raw_tx: &[u8]) -> Result<Assessment> {
    let tx = Transaction::parse_with_limit(raw_tx, MAX_BLOCK_WEIGHT)
        .map_err(|_| Invalid("Malformed transaction. No action taken."))?;
    let base = stripped_size(&tx)?;
    let weight_wu = base
        .checked_mul(3)
        .and_then(|weight| weight.checked_add(raw_tx.len()))
        .ok_or(Invalid("Transaction weight overflow."))?;
    let op_return_script_bytes = tx
        .outputs
        .iter()
        .filter(|output| output.script_pubkey.first() == Some(&0x6a))
        .try_fold(0usize, |total, output| {
            total.checked_add(output.script_pubkey.len())
        })
        .ok_or(Invalid("OP_RETURN script size overflow."))?;
    let max_transaction_weight_wu = max_transaction_weight(tx.has_witness());
    let core_default_datacarrier_exceeded = op_return_script_bytes > CORE_DEFAULT_DATACARRIER_BYTES;
    let core_default_standard_weight_exceeded = weight_wu > MAX_STANDARD_TX_WEIGHT;
    Ok(Assessment {
        weight_wu,
        op_return_script_bytes,
        max_transaction_weight_wu,
        core_default_datacarrier_exceeded,
        core_default_standard_weight_exceeded,
        core_default_limits_exceeded: core_default_standard_weight_exceeded
            || core_default_datacarrier_exceeded,
    })
}

fn stripped_size(tx: &Transaction) -> Result<usize> {
    let mut size = 4usize
        .checked_add(compact_size_len(tx.inputs.len())?)
        .and_then(|n| n.checked_add(compact_size_len(tx.outputs.len()).ok()?))
        .and_then(|n| n.checked_add(4))
        .ok_or(Invalid("Transaction size overflow."))?;
    for input in &tx.inputs {
        size = size
            .checked_add(36)
            .and_then(|n| n.checked_add(compact_size_len(input.script_sig.len()).ok()?))
            .and_then(|n| n.checked_add(input.script_sig.len()))
            .and_then(|n| n.checked_add(4))
            .ok_or(Invalid("Transaction size overflow."))?;
    }
    for output in &tx.outputs {
        size = size
            .checked_add(8)
            .and_then(|n| n.checked_add(compact_size_len(output.script_pubkey.len()).ok()?))
            .and_then(|n| n.checked_add(output.script_pubkey.len()))
            .ok_or(Invalid("Transaction size overflow."))?;
    }
    Ok(size)
}

pub fn build(json: &[u8]) -> Result<Vec<u8>> {
    if json.len() > MAX_DRAFT_JSON_BYTES {
        return Err(Invalid("File exceeds the transaction editor limit."));
    }
    let tx: Draft = serde_json::from_slice(json).map_err(|_| {
        Invalid("Invalid transaction JSON. Export the template for the exact format.")
    })?;
    if tx.inputs.is_empty() || tx.outputs.is_empty() {
        return Err(Invalid("Supply inputs and outputs."));
    }
    let witness = tx.inputs.iter().any(|x| !x.witness.is_empty());
    let mut wire = tx.version.to_le_bytes().to_vec();
    if witness {
        wire.extend([0, 1]);
    }
    let mut used = BTreeSet::new();
    count(&mut wire, tx.inputs.len())?;
    for input in &tx.inputs {
        let id = Txid::from_display_hex(&input.txid)
            .map_err(|_| Invalid("Check the previous transaction ID."))?;
        if !used.insert((id, input.vout)) {
            return Err(Invalid("Duplicate input."));
        }
        wire.extend(id.0.0);
        wire.extend(input.vout.to_le_bytes());
        push(&mut wire, &input.script_sig)?;
        wire.extend(input.sequence.to_le_bytes());
    }
    count(&mut wire, tx.outputs.len())?;
    let mut sum = 0u64;
    for o in &tx.outputs {
        sum = sum
            .checked_add(o.value_sats)
            .filter(|v| *v <= wallet_policy::MAX_MONEY)
            .ok_or(Invalid("Invalid output amount."))?;
        wire.extend(o.value_sats.to_le_bytes());
        push(&mut wire, &o.script_pubkey)?;
    }
    let base = wire
        .len()
        .checked_add(4)
        .and_then(|n| n.checked_sub(if witness { 2 } else { 0 }))
        .ok_or(Invalid("Transaction size overflow."))?;
    if witness {
        for input in &tx.inputs {
            count(&mut wire, input.witness.len())?;
            for item in &input.witness {
                push(&mut wire, item)?;
            }
        }
    }
    wire.extend(tx.lock_time.to_le_bytes());
    let weight = base
        .checked_mul(3)
        .and_then(|n| n.checked_add(wire.len()))
        .ok_or(Invalid("Transaction weight overflow."))?;
    if weight > max_transaction_weight(witness) {
        return Err(Invalid("Transaction exceeds maximum block weight."));
    }
    Transaction::parse_with_limit(&wire, MAX_BLOCK_WEIGHT)
        .map_err(|_| Invalid("Invalid transaction structure."))?;
    Ok(wire)
}
pub fn describe(tx: &Transaction) -> Result<Vec<u8>> {
    serde_json::to_vec_pretty(&draft_from(tx)).map_err(|_| Invalid("Cannot export transaction."))
}
fn draft_from(tx: &Transaction) -> Draft {
    Draft {
        version: tx.version,
        lock_time: tx.lock_time,
        inputs: tx
            .inputs
            .iter()
            .map(|i| Input {
                txid: i.previous_output.txid.to_string(),
                vout: i.previous_output.vout,
                sequence: i.sequence,
                script_sig: hex::encode(&i.script_sig),
                witness: i.witness.iter().map(hex::encode).collect(),
            })
            .collect(),
        outputs: tx
            .outputs
            .iter()
            .map(|o| Output {
                value_sats: o.value_sats,
                script_pubkey: hex::encode(&o.script_pubkey),
            })
            .collect(),
    }
}
pub fn template() -> Vec<u8> {
    br#"{
  "version": 2,
  "lock_time": 0,
  "inputs": [{
    "txid": "1111111111111111111111111111111111111111111111111111111111111111",
    "vout": 0,
    "sequence": 4294967293,
    "script_sig": "",
    "witness": []
  }],
  "outputs": [
    {"value_sats": 1000, "script_pubkey": "001400112233445566778899aabbccddeeff00112233"},
    {"value_sats": 0, "script_pubkey": "6a0448425234"}
  ]
}"#
    .to_vec()
}
#[cfg(test)]
mod tests {
    use super::*;

    fn minimum_draft() -> Draft {
        Draft {
            version: 2,
            lock_time: 0,
            inputs: vec![Input {
                txid: "11".repeat(32),
                vout: 0,
                sequence: 0xffff_fffd,
                script_sig: String::new(),
                witness: Vec::new(),
            }],
            outputs: vec![Output {
                value_sats: 0,
                script_pubkey: "51".into(),
            }],
        }
    }

    #[test]
    fn op_return_push_boundaries_use_exact_payload_bytes() {
        for (length, prefix) in [
            (0usize, vec![0x00]),
            (1, vec![0x01]),
            (75, vec![0x4b]),
            (76, vec![0x4c, 0x4c]),
            (255, vec![0x4c, 0xff]),
            (256, vec![0x4d, 0x00, 0x01]),
            (65_535, vec![0x4d, 0xff, 0xff]),
            (65_536, vec![0x4e, 0x00, 0x00, 0x01, 0x00]),
        ] {
            let payload = vec![0x5a; length];
            let script = op_return_script(&payload).unwrap();
            assert_eq!(script[0], 0x6a);
            assert_eq!(&script[1..1 + prefix.len()], prefix);
            assert_eq!(&script[1 + prefix.len()..], payload);
        }
        for byte in [0x01, 0x10, 0x81, 0x00] {
            assert_eq!(
                op_return_script(&[byte]).unwrap(),
                vec![0x6a, 0x01, byte],
                "single byte {byte:02x} must remain literal payload data"
            );
        }
        assert_eq!(MAX_BLOCK_FEASIBLE_DATA_PAYLOAD_BYTES, 999_787);
        assert_eq!(MINIMAL_LEGACY_OP_RETURN_FIXED_BYTES, 70);
        assert_eq!(MAX_NO_WITNESS_TRANSACTION_WEIGHT, 3_999_428);
        assert!(op_return_script(&vec![0x5a; 999_788]).is_err());
    }

    #[test]
    fn serialized_script_lengths_use_minimal_compact_size() {
        for (payload_len, expected) in [
            (249usize, vec![252]),
            (250, vec![253, 253, 0]),
            (65_531, vec![253, 255, 255]),
            (65_532, vec![254, 0, 0, 1, 0]),
        ] {
            let mut draft = minimum_draft();
            draft.outputs[0].script_pubkey =
                hex::encode(op_return_script(&vec![0x5a; payload_len]).unwrap());
            let wire = build(&serde_json::to_vec(&draft).unwrap()).unwrap();
            // Version + input count/input + output count/value precede this
            // output's CompactSize-encoded script length.
            let script_length_offset = 4 + 1 + 41 + 1 + 8;
            assert_eq!(
                &wire[script_length_offset..script_length_offset + expected.len()],
                expected
            );
            assert_eq!(
                Transaction::parse(&wire).unwrap().outputs[0].script_pubkey,
                hex::decode(&draft.outputs[0].script_pubkey).unwrap()
            );
        }
    }

    #[test]
    fn multiple_data_outputs_append_to_unsigned_transaction_and_assess() {
        let tx = build(&serde_json::to_vec(&minimum_draft()).unwrap()).unwrap();
        let tx = append_data_output(&tx, &[1, 2, 3]).unwrap();
        let tx = append_data_output(&tx, b"harbor").unwrap();
        let parsed = Transaction::parse(&tx).unwrap();
        assert_eq!(parsed.outputs.len(), 3);
        assert_eq!(parsed.outputs[1].value_sats, 0);
        assert_eq!(parsed.outputs[1].script_pubkey, [0x6a, 3, 1, 2, 3]);
        assert_eq!(parsed.outputs[2].value_sats, 0);
        assert_eq!(&parsed.outputs[2].script_pubkey[..2], &[0x6a, 6]);
        let assessment = assess(&tx).unwrap();
        assert_eq!(
            assessment.op_return_script_bytes,
            parsed.outputs[1].script_pubkey.len() + parsed.outputs[2].script_pubkey.len()
        );
        assert_eq!(assessment.weight_wu, tx.len() * 4);
        assert!(!assessment.core_default_limits_exceeded);
    }

    #[test]
    fn append_rejects_transactions_with_signatures_or_witness_data() {
        let mut draft = minimum_draft();
        draft.inputs[0].script_sig = "51".into();
        let signed = build(&serde_json::to_vec(&draft).unwrap()).unwrap();
        assert!(append_data_output(&signed, b"x").is_err());

        draft.inputs[0].script_sig.clear();
        draft.inputs[0].witness = vec!["01".into()];
        let witnessed = build(&serde_json::to_vec(&draft).unwrap()).unwrap();
        assert!(append_data_output(&witnessed, b"x").is_err());
    }

    #[test]
    fn data_output_weight_stops_at_block_feasible_boundary() {
        let mut draft = minimum_draft();
        let max_payload = vec![0x5a; MAX_BLOCK_FEASIBLE_DATA_PAYLOAD_BYTES];
        draft.outputs[0].script_pubkey = hex::encode(op_return_script(&max_payload).unwrap());
        let wire = build(&serde_json::to_vec(&draft).unwrap()).unwrap();
        let assessment = assess(&wire).unwrap();
        assert_eq!(assessment.weight_wu, 3_999_428);
        assert_eq!(assessment.max_transaction_weight_wu, 3_999_428);
        assert!(assessment.core_default_standard_weight_exceeded);
        assert!(assessment.core_default_datacarrier_exceeded);

        let mut too_large = vec![0x6a, 0x4e];
        too_large.extend_from_slice(&999_788u32.to_le_bytes());
        too_large.extend(vec![0x5a; 999_788]);
        draft.outputs[0].script_pubkey = hex::encode(too_large);
        assert!(build(&serde_json::to_vec(&draft).unwrap()).is_err());
    }

    #[test]
    fn witness_data_reserves_coinbase_commitment_weight() {
        let mut draft = minimum_draft();
        draft.inputs[0].witness = vec!["01".into()];
        draft.outputs[0].script_pubkey =
            hex::encode(op_return_script(&vec![0x5a; 999_738]).unwrap());
        let wire = build(&serde_json::to_vec(&draft).unwrap()).unwrap();
        let assessment = assess(&wire).unwrap();
        assert_eq!(assessment.max_transaction_weight_wu, 3_999_240);
        assert_eq!(assessment.weight_wu, 3_999_237);

        draft.outputs[0].script_pubkey =
            hex::encode(op_return_script(&vec![0x5a; 999_739]).unwrap());
        assert!(build(&serde_json::to_vec(&draft).unwrap()).is_err());
    }

    #[test]
    fn p2wpkh_witness_and_coinbase_reserve_have_exact_payload_boundary() {
        let mut draft = minimum_draft();
        // A common P2WPKH witness has a 73-byte signature and a 33-byte key:
        // 1-byte item count + (1 + 73) + (1 + 33) = 109 witness bytes,
        // plus the 2-byte marker/flag.
        draft.inputs[0].witness = vec!["30".repeat(73), "02".repeat(33)];
        draft.outputs[0].script_pubkey =
            hex::encode(op_return_script(&vec![0x5a; 999_712]).unwrap());

        let wire = build(&serde_json::to_vec(&draft).unwrap()).unwrap();
        let assessment = assess(&wire).unwrap();
        assert_eq!(assessment.max_transaction_weight_wu, 3_999_240);
        assert_eq!(assessment.weight_wu, 3_999_239);

        draft.outputs[0].script_pubkey =
            hex::encode(op_return_script(&vec![0x5a; 999_713]).unwrap());
        assert!(build(&serde_json::to_vec(&draft).unwrap()).is_err());
    }

    #[test]
    fn multiple_op_returns_fit_only_when_their_compactsize_weight_fits() {
        let mut draft = minimum_draft();
        let each_payload = 499_884;
        draft.outputs = vec![
            Output {
                value_sats: 0,
                script_pubkey: hex::encode(op_return_script(&vec![0x5a; each_payload]).unwrap()),
            },
            Output {
                value_sats: 0,
                script_pubkey: hex::encode(op_return_script(&vec![0xa5; each_payload]).unwrap()),
            },
        ];
        let wire = build(&serde_json::to_vec(&draft).unwrap()).unwrap();
        let assessment = assess(&wire).unwrap();
        assert_eq!(assessment.weight_wu, 3_999_428);
        assert_eq!(assessment.max_transaction_weight_wu, 3_999_428);
        assert_eq!(assessment.op_return_script_bytes, 999_780);
        assert!(assessment.core_default_datacarrier_exceeded);

        draft.outputs[1].script_pubkey =
            hex::encode(op_return_script(&vec![0xa5; each_payload + 1]).unwrap());
        assert!(build(&serde_json::to_vec(&draft).unwrap()).is_err());
    }

    #[test]
    fn core_datacarrier_policy_counts_combined_op_return_script_bytes() {
        let mut draft = minimum_draft();
        // Each script is exactly 50,000 bytes, including OP_RETURN and push
        // prefix bytes; Core's 100,000-byte default therefore accepts the sum.
        draft.outputs = vec![
            Output {
                value_sats: 0,
                script_pubkey: hex::encode(op_return_script(&vec![0x5a; 49_996]).unwrap()),
            },
            Output {
                value_sats: 0,
                script_pubkey: hex::encode(op_return_script(&vec![0xa5; 49_996]).unwrap()),
            },
        ];
        let at_limit = build(&serde_json::to_vec(&draft).unwrap()).unwrap();
        let assessment = assess(&at_limit).unwrap();
        assert_eq!(
            assessment.op_return_script_bytes,
            CORE_DEFAULT_DATACARRIER_BYTES
        );
        assert!(!assessment.core_default_datacarrier_exceeded);
        assert!(assessment.core_default_standard_weight_exceeded);
        assert!(assessment.core_default_limits_exceeded);

        draft.outputs.push(Output {
            value_sats: 0,
            script_pubkey: hex::encode(op_return_script(&[0x01]).unwrap()),
        });
        let above_limit = build(&serde_json::to_vec(&draft).unwrap()).unwrap();
        let assessment = assess(&above_limit).unwrap();
        assert_eq!(
            assessment.op_return_script_bytes,
            CORE_DEFAULT_DATACARRIER_BYTES + 3
        );
        assert!(assessment.core_default_datacarrier_exceeded);
        assert!(assessment.core_default_standard_weight_exceeded);
        assert!(assessment.core_default_limits_exceeded);
    }

    #[test]
    fn script_escape_hatch_preserves_locktimes_witness_and_nonstandard_outputs() {
        let mut data: Draft = serde_json::from_slice(&template()).unwrap();
        data.version = -1;
        data.lock_time = 600_000_000;
        data.inputs[0].sequence = 144;
        data.inputs[0].witness = vec!["".into(), "33".repeat(253), "51".into()];
        data.outputs.push(Output {
            value_sats: 0,
            script_pubkey: "51b27551".into(),
        });
        let wire = build(&serde_json::to_vec(&data).unwrap()).unwrap();
        let tx = Transaction::parse(&wire).unwrap();
        assert_eq!(tx.inputs[0].witness[1].len(), 253);
        assert_eq!(tx.version, -1);
        assert_eq!(tx.inputs[0].sequence, 144);
        assert_eq!(build(&describe(&tx).unwrap()).unwrap(), wire);
    }
    #[test]
    fn money_and_duplicate_checks() {
        let mut data: Draft = serde_json::from_slice(&template()).unwrap();
        data.outputs[1].value_sats = wallet_policy::MAX_MONEY;
        assert!(build(&serde_json::to_vec(&data).unwrap()).is_err());
        data.outputs[1].value_sats = 0;
        let repeated = serde_json::from_slice::<Draft>(&template())
            .unwrap()
            .inputs
            .remove(0);
        data.inputs.push(repeated);
        assert!(build(&serde_json::to_vec(&data).unwrap()).is_err());
    }
}
