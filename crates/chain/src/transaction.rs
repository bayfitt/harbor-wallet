//! Bounded Bitcoin transaction wire parser. This is structural parsing only:
//! it does not execute scripts, check fees, or establish block inclusion.

use crate::{Error, Result, Txid, hash::sha256d};

/// Default maximum wire size accepted by [`Transaction::parse`].
pub const MAX_TRANSACTION_BYTES: usize = 100 * 1024;
/// Absolute parser cap even when the caller supplies a larger limit.
pub const ABSOLUTE_TRANSACTION_CAP: usize = 4_000_000;

#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub struct OutPoint {
    /// Previous txid in internal/wire byte order.
    pub txid: Txid,
    pub vout: u32,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct TxInput {
    pub previous_output: OutPoint,
    pub script_sig: Vec<u8>,
    pub sequence: u32,
    pub witness: Vec<Vec<u8>>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct TxOutput {
    pub value_sats: u64,
    pub script_pubkey: Vec<u8>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Transaction {
    pub version: i32,
    pub inputs: Vec<TxInput>,
    pub outputs: Vec<TxOutput>,
    pub lock_time: u32,
    /// Conventional displayed txid (byte-reversed SHA256d of non-witness serialization).
    pub txid: Txid,
    /// Conventional displayed wtxid (SHA256d of the full serialization).
    pub wtxid: Txid,
    has_witness: bool,
}

impl Transaction {
    /// Parse a raw transaction up to 100 KiB. Script validity is not checked.
    pub fn parse(raw: &[u8]) -> Result<Self> {
        Self::parse_with_limit(raw, MAX_TRANSACTION_BYTES)
    }

    /// Parse a raw transaction with an application-selected limit, capped at 4 MB.
    pub fn parse_with_limit(raw: &[u8], limit: usize) -> Result<Self> {
        let limit = limit.min(ABSOLUTE_TRANSACTION_CAP);
        if raw.len() > limit {
            return Err(Error::InvalidData(
                "transaction exceeds configured size limit",
            ));
        }
        let (transaction, consumed) = Self::parse_prefix(raw, limit)?;
        if consumed != raw.len() {
            return Err(Error::InvalidData("trailing bytes after transaction"));
        }
        Ok(transaction)
    }

    /// Parses one transaction at the beginning of a larger buffer and returns
    /// the number of consumed bytes. The transaction itself must fit limit.
    pub(crate) fn parse_prefix(raw: &[u8], limit: usize) -> Result<(Self, usize)> {
        let limit = limit.min(ABSOLUTE_TRANSACTION_CAP);
        if raw.len() < 10 {
            return Err(Error::InvalidData("transaction is truncated"));
        }

        let mut c = Cursor::new(raw);
        let version = c.i32()?;
        let mut has_witness = false;
        if c.peek()? == 0 {
            let marker = c.u8()?;
            let flag = c.u8()?;
            if marker != 0 || flag == 0 || flag & !1 != 0 {
                return Err(Error::InvalidData("invalid witness marker or flags"));
            }
            has_witness = true;
        }

        let input_count = c.compact_size()?;
        if input_count == 0 {
            return Err(Error::InvalidData("invalid transaction input count"));
        }
        let mut stripped = Vec::with_capacity(raw.len().min(512));
        stripped.extend_from_slice(&raw[..4]);
        encode_compact_size(input_count, &mut stripped);
        if input_count > (raw.len().saturating_sub(c.position) / 41) as u64 {
            return Err(Error::InvalidData(
                "transaction input count exceeds remaining bytes",
            ));
        }
        let mut inputs = Vec::new();
        for _ in 0..input_count {
            let start = c.position;
            let previous_txid = c.array32()?;
            let vout = c.u32()?;
            let script_len = c.compact_size()?;
            let script_sig = c.bytes(script_len, limit)?;
            let sequence = c.u32()?;
            stripped.extend_from_slice(&raw[start..c.position]);
            inputs.push(TxInput {
                previous_output: OutPoint {
                    txid: Txid(crate::Hash256(previous_txid)),
                    vout,
                },
                script_sig,
                sequence,
                witness: Vec::new(),
            });
        }

        let output_count = c.compact_size()?;
        if output_count == 0 {
            return Err(Error::InvalidData("invalid transaction output count"));
        }
        encode_compact_size(output_count, &mut stripped);
        if output_count > (raw.len().saturating_sub(c.position) / 9) as u64 {
            return Err(Error::InvalidData(
                "transaction output count exceeds remaining bytes",
            ));
        }
        let mut outputs = Vec::new();
        for _ in 0..output_count {
            let start = c.position;
            let value_sats = c.u64()?;
            let script_len = c.compact_size()?;
            let script_pubkey = c.bytes(script_len, limit)?;
            stripped.extend_from_slice(&raw[start..c.position]);
            outputs.push(TxOutput {
                value_sats,
                script_pubkey,
            });
        }

        if has_witness {
            for input in &mut inputs {
                let witness_count = c.compact_size()?;
                if witness_count > raw.len().saturating_sub(c.position) as u64 {
                    return Err(Error::InvalidData("witness count exceeds remaining bytes"));
                }
                let mut witness = Vec::new();
                for _ in 0..witness_count {
                    let item_len = c.compact_size()?;
                    witness.push(c.bytes(item_len, limit)?);
                }
                input.witness = witness;
            }
            if inputs.iter().all(|input| input.witness.is_empty()) {
                return Err(Error::InvalidData("superfluous witness serialization"));
            }
        }

        let lock_time = c.u32()?;
        if c.position > limit {
            return Err(Error::InvalidData(
                "transaction exceeds configured size limit",
            ));
        }
        stripped.extend_from_slice(&lock_time.to_le_bytes());
        let consumed = c.position;
        Ok((
            Self {
                version,
                inputs,
                outputs,
                lock_time,
                txid: Txid(sha256d(&stripped)),
                wtxid: Txid(sha256d(&raw[..c.position])),
                has_witness,
            },
            consumed,
        ))
    }

    pub const fn has_witness(&self) -> bool {
        self.has_witness
    }
}

fn encode_compact_size(value: u64, out: &mut Vec<u8>) {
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

struct Cursor<'a> {
    data: &'a [u8],
    position: usize,
}

impl<'a> Cursor<'a> {
    fn new(data: &'a [u8]) -> Self {
        Self { data, position: 0 }
    }
    fn peek(&self) -> Result<u8> {
        self.data
            .get(self.position)
            .copied()
            .ok_or(Error::InvalidData("transaction is truncated"))
    }
    fn u8(&mut self) -> Result<u8> {
        let v = self.peek()?;
        self.position += 1;
        Ok(v)
    }
    fn take(&mut self, len: usize) -> Result<&'a [u8]> {
        let end = self.position.checked_add(len).ok_or(Error::Overflow)?;
        let bytes = self
            .data
            .get(self.position..end)
            .ok_or(Error::InvalidData("transaction is truncated"))?;
        self.position = end;
        Ok(bytes)
    }
    fn array32(&mut self) -> Result<[u8; 32]> {
        let mut out = [0u8; 32];
        out.copy_from_slice(self.take(32)?);
        Ok(out)
    }
    fn u32(&mut self) -> Result<u32> {
        Ok(u32::from_le_bytes(self.take(4)?.try_into().map_err(
            |_| Error::InvalidData("transaction is truncated"),
        )?))
    }
    fn i32(&mut self) -> Result<i32> {
        Ok(i32::from_le_bytes(self.take(4)?.try_into().map_err(
            |_| Error::InvalidData("transaction is truncated"),
        )?))
    }
    fn u64(&mut self) -> Result<u64> {
        Ok(u64::from_le_bytes(self.take(8)?.try_into().map_err(
            |_| Error::InvalidData("transaction is truncated"),
        )?))
    }
    fn compact_size(&mut self) -> Result<u64> {
        match self.u8()? {
            value @ 0..=0xfc => Ok(value as u64),
            0xfd => {
                let value = u16::from_le_bytes(
                    self.take(2)?
                        .try_into()
                        .map_err(|_| Error::InvalidData("transaction is truncated"))?,
                ) as u64;
                if value < 0xfd {
                    Err(Error::InvalidData("non-canonical CompactSize"))
                } else {
                    Ok(value)
                }
            }
            0xfe => {
                let value = self.u32()? as u64;
                if value <= 0xffff {
                    Err(Error::InvalidData("non-canonical CompactSize"))
                } else {
                    Ok(value)
                }
            }
            0xff => {
                let value = self.u64()?;
                if value <= 0xffff_ffff {
                    Err(Error::InvalidData("non-canonical CompactSize"))
                } else {
                    Ok(value)
                }
            }
        }
    }
    fn bytes(&mut self, len: u64, limit: usize) -> Result<Vec<u8>> {
        let len = usize::try_from(len).map_err(|_| Error::Overflow)?;
        if len > limit {
            return Err(Error::InvalidData("transaction field exceeds size limit"));
        }
        Ok(self.take(len)?.to_vec())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // Minimal structurally valid legacy transaction with one input and output.
    const RAW: &str = "01000000010000000000000000000000000000000000000000000000000000000000000000ffffffff00ffffffff0100f2052a01000000015100000000";

    #[test]
    fn parses_legacy_tx_and_exposes_payment_fields() {
        let raw = crate::hash::decode_hex(RAW).unwrap();
        let tx = Transaction::parse(&raw).unwrap();
        assert_eq!(tx.outputs[0].value_sats, 5_000_000_000);
        assert_eq!(tx.outputs[0].script_pubkey, vec![0x51]);
        assert_eq!(
            tx.txid.to_display_hex(),
            "4a49d5d16cff2bc9b79629928a289db6191640360ece452830344e172203c5bd"
        );
    }

    #[test]
    fn rejects_noncanonical_compact_size_and_trailing_data() {
        let mut raw = crate::hash::decode_hex(RAW).unwrap();
        raw[4] = 0xfd;
        raw.splice(5..5, [0x01, 0x00]);
        assert!(Transaction::parse(&raw).is_err());
        let mut raw = crate::hash::decode_hex(RAW).unwrap();
        raw.push(0);
        assert!(Transaction::parse(&raw).is_err());
    }

    #[test]
    fn parser_does_not_impose_a_non_consensus_witness_item_count_limit() {
        // Witness item-count limits depend on validation context. In
        // particular, structurally parse unknown Taproot leaf versions and
        // other future witness programs without imposing an arbitrary cap;
        // the consensus validator decides whether a stack is valid.
        let item_count = 100_001u32;
        let mut raw = vec![1, 0, 0, 0, 0, 1, 1];
        raw.extend_from_slice(&[0; 32]); // prevout txid
        raw.extend_from_slice(&u32::MAX.to_le_bytes());
        raw.push(0); // scriptSig length
        raw.extend_from_slice(&u32::MAX.to_le_bytes()); // sequence
        raw.push(1); // output count
        raw.extend_from_slice(&0u64.to_le_bytes());
        raw.push(0); // scriptPubKey length
        raw.push(0xfe); // 100,001 witness items
        raw.extend_from_slice(&item_count.to_le_bytes());
        raw.resize(raw.len() + item_count as usize, 0); // empty items
        raw.extend_from_slice(&0u32.to_le_bytes()); // lock time

        let tx = Transaction::parse_with_limit(&raw, raw.len()).unwrap();
        assert_eq!(tx.inputs[0].witness.len(), item_count as usize);
        assert!(tx.inputs[0].witness.iter().all(Vec::is_empty));
    }
}
