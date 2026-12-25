//! Bounded full-block wire parsing with txid merkle-root verification.
//! Script execution and full block consensus checks are supplied by the
//! separate consensus layer.

use crate::{
    Error, Hash256, Result,
    hash::sha256d,
    headers::BlockHeader,
    transaction::{ABSOLUTE_TRANSACTION_CAP, Transaction},
};

pub const MAX_BLOCK_BYTES: usize = 4_000_000;
const MAX_BLOCK_TRANSACTIONS: u64 = 100_000;

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Block {
    pub header: BlockHeader,
    pub transactions: Vec<Transaction>,
}

impl Block {
    /// Parses a full serialized block, checks its transaction count and merkle
    /// root, and rejects mutated merkle trees. It does not validate scripts,
    /// coinbase rules, UTXO state, or header-chain difficulty.
    pub fn parse(raw: &[u8]) -> Result<Self> {
        if raw.len() > MAX_BLOCK_BYTES {
            return Err(Error::InvalidData("block exceeds local size limit"));
        }
        if raw.len() < 81 {
            return Err(Error::InvalidData("block is truncated"));
        }
        let header = BlockHeader::parse(&raw[..80])?;
        let (count, count_size) = compact_size(&raw[80..])?;
        if count == 0 || count > MAX_BLOCK_TRANSACTIONS {
            return Err(Error::InvalidData("invalid block transaction count"));
        }
        let mut position = 80 + count_size;
        if count > (raw.len().saturating_sub(position) / 10) as u64 {
            return Err(Error::InvalidData(
                "block transaction count exceeds remaining bytes",
            ));
        }
        let mut transactions = Vec::new();
        for _ in 0..count {
            let (transaction, consumed) =
                Transaction::parse_prefix(&raw[position..], ABSOLUTE_TRANSACTION_CAP)?;
            if consumed == 0 {
                return Err(Error::InvalidData("empty transaction in block"));
            }
            position = position.checked_add(consumed).ok_or(Error::Overflow)?;
            transactions.push(transaction);
        }
        if position != raw.len() {
            return Err(Error::InvalidData(
                "trailing bytes after block transactions",
            ));
        }
        let root =
            compute_merkle_root(&transactions.iter().map(|tx| tx.txid.0).collect::<Vec<_>>())?;
        if root != header.merkle_root() {
            return Err(Error::InvalidData("block transaction merkle root mismatch"));
        }
        Ok(Self {
            header,
            transactions,
        })
    }

    pub fn hash(&self) -> Hash256 {
        self.header.hash()
    }
}

pub fn compute_merkle_root(txids: &[Hash256]) -> Result<Hash256> {
    if txids.is_empty() {
        return Err(Error::InvalidData("merkle tree has no transactions"));
    }
    let mut level = txids.to_vec();
    while level.len() > 1 {
        let mut next = Vec::with_capacity(level.len().div_ceil(2));
        for pair in level.chunks(2) {
            let left = pair[0];
            let right = pair.get(1).copied().unwrap_or(left);
            if pair.len() == 2 && left == right {
                return Err(Error::InvalidData("mutated transaction merkle tree"));
            }
            let mut preimage = [0u8; 64];
            preimage[..32].copy_from_slice(&left.0);
            preimage[32..].copy_from_slice(&right.0);
            next.push(sha256d(&preimage));
        }
        level = next;
    }
    Ok(level[0])
}

fn compact_size(bytes: &[u8]) -> Result<(u64, usize)> {
    let Some(prefix) = bytes.first().copied() else {
        return Err(Error::InvalidData("truncated block transaction count"));
    };
    match prefix {
        0..=0xfc => Ok((u64::from(prefix), 1)),
        0xfd => {
            let value = u16::from_le_bytes(
                bytes
                    .get(1..3)
                    .ok_or(Error::InvalidData("truncated block transaction count"))?
                    .try_into()
                    .map_err(|_| Error::InvalidData("truncated block transaction count"))?,
            ) as u64;
            if value < 0xfd {
                return Err(Error::InvalidData("noncanonical block transaction count"));
            }
            Ok((value, 3))
        }
        0xfe => {
            let value = u32::from_le_bytes(
                bytes
                    .get(1..5)
                    .ok_or(Error::InvalidData("truncated block transaction count"))?
                    .try_into()
                    .map_err(|_| Error::InvalidData("truncated block transaction count"))?,
            ) as u64;
            if value <= 0xffff {
                return Err(Error::InvalidData("noncanonical block transaction count"));
            }
            Ok((value, 5))
        }
        0xff => {
            let value = u64::from_le_bytes(
                bytes
                    .get(1..9)
                    .ok_or(Error::InvalidData("truncated block transaction count"))?
                    .try_into()
                    .map_err(|_| Error::InvalidData("truncated block transaction count"))?,
            );
            if value <= 0xffff_ffff {
                return Err(Error::InvalidData("noncanonical block transaction count"));
            }
            Ok((value, 9))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn merkle_root_for_single_transaction_is_txid() {
        let txid = Hash256([3; 32]);
        assert_eq!(compute_merkle_root(&[txid]).unwrap(), txid);
    }

    #[test]
    fn odd_merkle_leaf_duplicates_without_marking_mutated() {
        let hashes = [Hash256([1; 32]), Hash256([2; 32]), Hash256([3; 32])];
        assert!(compute_merkle_root(&hashes).is_ok());
        assert!(compute_merkle_root(&[hashes[0], hashes[0]]).is_err());
    }
}
