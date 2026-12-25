//! Bounded PSBT v0 structural parser and unsigned/final transaction matcher.
//! Signature and script execution are deliberately outside this parser.

use std::collections::{BTreeMap, BTreeSet};

use chain::Transaction;

use crate::{CompanionError, MAX_RAW_TX_BYTES, Result};

pub const MAX_PSBT_BYTES: usize = 512_000;
const MAX_MAP_KEY_BYTES: usize = 10_000;
const MAX_MAP_VALUE_BYTES: usize = 200_000;
const MAX_MAP_ENTRIES: usize = 100_000;

/// Verifies PSBT v0 framing, canonical maps, and that the PSBT unsigned
/// transaction describes the same inputs and outputs as the pinned raw tx.
/// Final scriptSig/witness fields, when present, must match the raw tx exactly.
/// This does not verify ECDSA/Schnorr signatures, prevouts, scripts, or consensus.
pub fn validate_psbt_for_transaction(psbt_hex: &str, raw_tx_hex: &str) -> Result<()> {
    if psbt_hex.len() > MAX_PSBT_BYTES * 2 {
        return Err(CompanionError::Invalid("PSBT exceeds size limit".into()));
    }
    let bytes =
        hex::decode(psbt_hex).map_err(|_| CompanionError::Invalid("PSBT must be hex".into()))?;
    if bytes.len() > MAX_PSBT_BYTES || !bytes.starts_with(b"psbt\xff") {
        return Err(CompanionError::Invalid("invalid PSBT magic or size".into()));
    }
    if raw_tx_hex.len() > MAX_RAW_TX_BYTES * 2 {
        return Err(CompanionError::Invalid(
            "transaction exceeds size limit".into(),
        ));
    }
    let raw_tx = hex::decode(raw_tx_hex)
        .map_err(|_| CompanionError::Invalid("transaction must be hex".into()))?;
    let final_tx = Transaction::parse(&raw_tx)
        .map_err(|e| CompanionError::Invalid(format!("invalid final transaction: {e}")))?;

    let mut cursor = Cursor::new(&bytes[5..]);
    let global = read_map(&mut cursor)?;
    let unsigned_bytes = global
        .get(&[0x00][..])
        .ok_or_else(|| CompanionError::Invalid("PSBT v0 unsigned transaction missing".into()))?;
    if let Some(version) = global.get(&[0xfb][..])
        && (version.len() != 4 || version.as_slice() != [0u8; 4])
    {
        return Err(CompanionError::Invalid(
            "only PSBT version 0 is supported".into(),
        ));
    }
    if global
        .keys()
        .any(|key| key.first() == Some(&0x00) && key.len() != 1)
    {
        return Err(CompanionError::Invalid(
            "unsigned transaction key must not have key data".into(),
        ));
    }
    let unsigned_tx = Transaction::parse(unsigned_bytes)
        .map_err(|e| CompanionError::Invalid(format!("invalid PSBT unsigned transaction: {e}")))?;
    if unsigned_tx
        .inputs
        .iter()
        .any(|input| !input.script_sig.is_empty() || !input.witness.is_empty())
    {
        return Err(CompanionError::Invalid(
            "PSBT v0 unsigned transaction inputs must not contain scripts or witness".into(),
        ));
    }
    if unsigned_tx.version != final_tx.version
        || unsigned_tx.lock_time != final_tx.lock_time
        || unsigned_tx.inputs.len() != final_tx.inputs.len()
        || unsigned_tx.outputs != final_tx.outputs
    {
        return Err(CompanionError::Invalid(
            "PSBT unsigned transaction does not match pinned transaction".into(),
        ));
    }
    for (unsigned, final_input) in unsigned_tx.inputs.iter().zip(&final_tx.inputs) {
        if unsigned.previous_output != final_input.previous_output
            || unsigned.sequence != final_input.sequence
        {
            return Err(CompanionError::Invalid(
                "PSBT unsigned inputs do not match pinned transaction".into(),
            ));
        }
    }

    let mut input_maps = Vec::with_capacity(unsigned_tx.inputs.len());
    for _ in &unsigned_tx.inputs {
        input_maps.push(read_map(&mut cursor)?);
    }
    for (map, final_input) in input_maps.iter().zip(&final_tx.inputs) {
        if let Some(script_sig) = map.get(&[0x07][..])
            && script_sig != &final_input.script_sig
        {
            return Err(CompanionError::Invalid(
                "PSBT final scriptSig does not match pinned transaction".into(),
            ));
        }
        if let Some(witness) = map.get(&[0x08][..]) {
            let parsed = parse_witness(witness)?;
            if parsed != final_input.witness {
                return Err(CompanionError::Invalid(
                    "PSBT final witness does not match pinned transaction".into(),
                ));
            }
        }
        if map
            .keys()
            .any(|key| matches!(key.first(), Some(0x07 | 0x08)) && key.len() != 1)
        {
            return Err(CompanionError::Invalid(
                "final script keys must not have key data".into(),
            ));
        }
    }
    for _ in &unsigned_tx.outputs {
        let _ = read_map(&mut cursor)?;
    }
    if !cursor.finished() {
        return Err(CompanionError::Invalid(
            "trailing bytes after PSBT maps".into(),
        ));
    }
    Ok(())
}

fn read_map(cursor: &mut Cursor<'_>) -> Result<BTreeMap<Vec<u8>, Vec<u8>>> {
    let mut map = BTreeMap::new();
    let mut seen = BTreeSet::new();
    for _ in 0..MAX_MAP_ENTRIES {
        let key_len = cursor.compact_size()?;
        if key_len == 0 {
            return Ok(map);
        }
        let key_len = bounded_len(key_len, MAX_MAP_KEY_BYTES, "PSBT key")?;
        let key = cursor.take(key_len)?.to_vec();
        if !seen.insert(key.clone()) {
            return Err(CompanionError::Invalid("duplicate PSBT key".into()));
        }
        let value_len = bounded_len(cursor.compact_size()?, MAX_MAP_VALUE_BYTES, "PSBT value")?;
        let value = cursor.take(value_len)?.to_vec();
        map.insert(key, value);
    }
    Err(CompanionError::Invalid(
        "PSBT map entry count exceeds limit".into(),
    ))
}

fn parse_witness(encoded: &[u8]) -> Result<Vec<Vec<u8>>> {
    let mut cursor = Cursor::new(encoded);
    let count = bounded_len(cursor.compact_size()?, 100_000, "witness item count")?;
    let mut stack = Vec::with_capacity(count);
    for _ in 0..count {
        let len = bounded_len(cursor.compact_size()?, MAX_MAP_VALUE_BYTES, "witness item")?;
        stack.push(cursor.take(len)?.to_vec());
    }
    if !cursor.finished() {
        return Err(CompanionError::Invalid(
            "trailing bytes in PSBT final witness".into(),
        ));
    }
    Ok(stack)
}

fn bounded_len(value: u64, cap: usize, label: &str) -> Result<usize> {
    let len = usize::try_from(value)
        .map_err(|_| CompanionError::Invalid(format!("{label} length overflow")))?;
    if len > cap {
        return Err(CompanionError::Invalid(format!(
            "{label} exceeds size limit"
        )));
    }
    Ok(len)
}

struct Cursor<'a> {
    data: &'a [u8],
    position: usize,
}

impl<'a> Cursor<'a> {
    fn new(data: &'a [u8]) -> Self {
        Self { data, position: 0 }
    }

    fn finished(&self) -> bool {
        self.position == self.data.len()
    }

    fn take(&mut self, len: usize) -> Result<&'a [u8]> {
        let end = self
            .position
            .checked_add(len)
            .ok_or_else(|| CompanionError::Invalid("PSBT offset overflow".into()))?;
        let value = self
            .data
            .get(self.position..end)
            .ok_or_else(|| CompanionError::Invalid("truncated PSBT".into()))?;
        self.position = end;
        Ok(value)
    }

    fn compact_size(&mut self) -> Result<u64> {
        match self.take(1)?[0] {
            value @ 0..=0xfc => Ok(u64::from(value)),
            0xfd => {
                let raw = u16::from_le_bytes(
                    self.take(2)?
                        .try_into()
                        .map_err(|_| CompanionError::Invalid("truncated CompactSize".into()))?,
                );
                if raw < 0xfd {
                    return Err(CompanionError::Invalid("non-canonical CompactSize".into()));
                }
                Ok(u64::from(raw))
            }
            0xfe => {
                let raw = u32::from_le_bytes(
                    self.take(4)?
                        .try_into()
                        .map_err(|_| CompanionError::Invalid("truncated CompactSize".into()))?,
                );
                if raw <= u32::from(u16::MAX) {
                    return Err(CompanionError::Invalid("non-canonical CompactSize".into()));
                }
                Ok(u64::from(raw))
            }
            0xff => {
                let raw = u64::from_le_bytes(
                    self.take(8)?
                        .try_into()
                        .map_err(|_| CompanionError::Invalid("truncated CompactSize".into()))?,
                );
                if raw <= u64::from(u32::MAX) {
                    return Err(CompanionError::Invalid("non-canonical CompactSize".into()));
                }
                Ok(raw)
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const RAW_TX: &str = "01000000010000000000000000000000000000000000000000000000000000000000000000ffffffff00ffffffff0100f2052a01000000015100000000";

    fn compact(value: usize, out: &mut Vec<u8>) {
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
            _ => unreachable!(),
        }
    }

    fn fixture_psbt(unsigned_tx_hex: &str) -> String {
        let tx = hex::decode(unsigned_tx_hex).unwrap();
        let mut psbt = b"psbt\xff".to_vec();
        psbt.push(1); // key length
        psbt.push(0); // global unsigned transaction key type
        compact(tx.len(), &mut psbt);
        psbt.extend_from_slice(&tx);
        psbt.push(0); // end global map
        psbt.push(0); // one input map
        psbt.push(0); // one output map
        hex::encode(psbt)
    }

    #[test]
    fn psbt_v0_unsigned_transaction_must_match_pinned_outputs() {
        let psbt = fixture_psbt(RAW_TX);
        validate_psbt_for_transaction(&psbt, RAW_TX).unwrap();
        let mut changed = hex::decode(RAW_TX).unwrap();
        let script_byte = changed.len() - 5;
        changed[script_byte] = 0x52;
        assert!(validate_psbt_for_transaction(&psbt, &hex::encode(changed)).is_err());
    }

    #[test]
    fn psbt_rejects_duplicate_global_keys_and_trailing_bytes() {
        let tx = hex::decode(RAW_TX).unwrap();
        let mut duplicate = b"psbt\xff".to_vec();
        for _ in 0..2 {
            duplicate.push(1);
            duplicate.push(0);
            compact(tx.len(), &mut duplicate);
            duplicate.extend_from_slice(&tx);
        }
        duplicate.push(0);
        duplicate.push(0);
        duplicate.push(0);
        assert!(validate_psbt_for_transaction(&hex::encode(duplicate), RAW_TX).is_err());

        let mut trailing = hex::decode(fixture_psbt(RAW_TX)).unwrap();
        trailing.push(0);
        assert!(validate_psbt_for_transaction(&hex::encode(trailing), RAW_TX).is_err());
    }
}
