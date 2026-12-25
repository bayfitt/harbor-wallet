//! Proof verification and stump updates using rustreexo 0.7.
//!
//! Testnet4 does not commit Utreexo roots in Bitcoin block consensus. Therefore
//! a stump must come from an explicitly trusted snapshot/checkpoint, and proof
//! validity establishes inclusion only relative to that stump. This module
//! does not claim that the stump is a consensus-authenticated Testnet4 UTXO set.

use crate::{Error, Hash256, Result, headers::HeaderChain};
use rustreexo::{
    node_hash::{AccumulatorHash, BitcoinNodeHash},
    proof::Proof,
    stump::Stump,
};
use std::io::Cursor;

const MAX_STUMP_BYTES: usize = 4 * 1024;
const MAX_PROOF_ITEMS: usize = 1_000_000;

/// Trust provenance is kept explicit so callers can avoid presenting a
/// friend-imported root set as a locally consensus-derived commitment.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum StumpTrust {
    TrustedSnapshot,
    LocallyUpdatedFromTrusted {
        prior_height: u32,
        prior_block: Hash256,
    },
}

#[derive(Clone, Debug)]
pub struct UtreexoProof {
    /// Fixed-position forest leaf indices used by rustreexo.
    pub targets: Vec<u64>,
    /// Sibling hashes required by the inclusion proof.
    pub hashes: Vec<[u8; 32]>,
}

#[derive(Clone, Debug)]
pub struct TrustedStump {
    stump: Stump<BitcoinNodeHash>,
    pub anchor_height: u32,
    pub anchor_block: Hash256,
    pub trust: StumpTrust,
}

impl TrustedStump {
    /// Explicitly imports a stump from a trusted source. This name is
    /// intentionally different from a consensus-validated constructor.
    pub fn from_trusted(
        stump: Stump<BitcoinNodeHash>,
        anchor_height: u32,
        anchor_block: Hash256,
    ) -> Result<Self> {
        validate_stump(&stump)?;
        Ok(Self {
            stump,
            anchor_height,
            anchor_block,
            trust: StumpTrust::TrustedSnapshot,
        })
    }

    /// Parses rustreexo's canonical stump encoding with a strict small size cap.
    pub fn from_trusted_bytes(
        bytes: &[u8],
        anchor_height: u32,
        anchor_block: Hash256,
    ) -> Result<Self> {
        if bytes.len() > MAX_STUMP_BYTES {
            return Err(Error::InvalidData("Utreexo stump exceeds size limit"));
        }
        let mut cursor = Cursor::new(bytes);
        let stump = Stump::<BitcoinNodeHash>::deserialize(&mut cursor)
            .map_err(|error| Error::InvalidOwned(format!("invalid Utreexo stump: {error}")))?;
        if cursor.position() as usize != bytes.len() {
            return Err(Error::InvalidData("trailing bytes after Utreexo stump"));
        }
        Self::from_trusted(stump, anchor_height, anchor_block)
    }

    pub fn stump(&self) -> &Stump<BitcoinNodeHash> {
        &self.stump
    }

    pub fn serialize(&self) -> Result<Vec<u8>> {
        validate_stump(&self.stump)?;
        let mut bytes = Vec::new();
        self.stump.serialize(&mut bytes).map_err(|error| {
            Error::InvalidOwned(format!("could not serialize Utreexo stump: {error}"))
        })?;
        if bytes.len() > MAX_STUMP_BYTES {
            return Err(Error::InvalidData("Utreexo stump exceeds size limit"));
        }
        Ok(bytes)
    }

    /// Checks that this explicitly trusted stump refers to the header at its
    /// claimed height in the current locally verified header chain.
    pub fn verify_header_anchor(&self, headers: &HeaderChain) -> bool {
        headers
            .at_height(self.anchor_height)
            .is_some_and(|entry| entry.hash == self.anchor_block)
    }

    /// Verifies a set of accumulator leaf hashes against the stump using the
    /// real rustreexo 0.7 proof verifier. Leaves are accumulator leaf hashes;
    /// callers must derive them from the exact UTXO serialization convention
    /// used by their trusted snapshot producer.
    pub fn verify_inclusion(&self, proof: &UtreexoProof, leaves: &[[u8; 32]]) -> Result<bool> {
        validate_stump(&self.stump)?;
        validate_proof(proof, leaves.len(), self.stump.leaves)?;
        let proof = native_proof(proof)?;
        let leaves = leaves
            .iter()
            .copied()
            .map(BitcoinNodeHash::from)
            .collect::<Vec<_>>();
        self.stump.verify(&proof, &leaves).map_err(|error| {
            Error::InvalidOwned(format!("Utreexo proof verification failed: {error}"))
        })
    }

    /// Applies a proof-backed accumulator transition. The caller must already
    /// have validated the block transactions/UTXO semantics and must set the
    /// new block anchor only after the block is accepted by its consensus layer.
    pub fn apply_updates(
        &self,
        proof: &UtreexoProof,
        spent_leaf_hashes: &[[u8; 32]],
        added_leaf_hashes: &[[u8; 32]],
        new_height: u32,
        new_block: Hash256,
    ) -> Result<Self> {
        validate_stump(&self.stump)?;
        validate_proof(proof, spent_leaf_hashes.len(), self.stump.leaves)?;
        if added_leaf_hashes.len() > MAX_PROOF_ITEMS {
            return Err(Error::InvalidData("too many Utreexo additions"));
        }
        let proof = native_proof(proof)?;
        let spent = spent_leaf_hashes
            .iter()
            .copied()
            .map(BitcoinNodeHash::from)
            .collect::<Vec<_>>();
        let added = added_leaf_hashes
            .iter()
            .copied()
            .map(BitcoinNodeHash::from)
            .collect::<Vec<_>>();
        let next = self.stump.modify(&added, &spent, &proof).map_err(|error| {
            Error::InvalidOwned(format!("Utreexo state transition failed: {error}"))
        })?;
        validate_stump(&next)?;
        Ok(Self {
            stump: next,
            anchor_height: new_height,
            anchor_block: new_block,
            trust: StumpTrust::LocallyUpdatedFromTrusted {
                prior_height: self.anchor_height,
                prior_block: self.anchor_block,
            },
        })
    }
}

fn validate_stump(stump: &Stump<BitcoinNodeHash>) -> Result<()> {
    if stump.leaves >= (1u64 << 63) || stump.roots.len() != stump.leaves.count_ones() as usize {
        return Err(Error::InvalidData(
            "Utreexo stump roots do not match leaf count",
        ));
    }
    if stump
        .roots
        .iter()
        .any(|root| root.is_empty() || root.is_placeholder())
    {
        return Err(Error::InvalidData(
            "Utreexo stump contains a non-root marker",
        ));
    }
    Ok(())
}

fn validate_proof(proof: &UtreexoProof, leaf_count: usize, stump_leaves: u64) -> Result<()> {
    if proof.targets.len() > MAX_PROOF_ITEMS || proof.hashes.len() > MAX_PROOF_ITEMS {
        return Err(Error::InvalidData("Utreexo proof exceeds local item limit"));
    }
    if proof.targets.len() != leaf_count {
        return Err(Error::InvalidData(
            "Utreexo target count differs from leaf count",
        ));
    }
    if proof.targets.windows(2).any(|pair| pair[0] >= pair[1]) {
        return Err(Error::InvalidData(
            "Utreexo proof targets must be strictly increasing",
        ));
    }
    if proof.targets.iter().any(|target| *target >= stump_leaves) {
        return Err(Error::InvalidData("Utreexo proof target is outside stump"));
    }
    Ok(())
}

fn native_proof(proof: &UtreexoProof) -> Result<Proof<BitcoinNodeHash>> {
    if proof.targets.is_empty() && !proof.hashes.is_empty() {
        return Err(Error::InvalidData(
            "empty Utreexo targets with unused proof hashes",
        ));
    }
    Ok(Proof::new(
        proof.targets.clone(),
        proof
            .hashes
            .iter()
            .copied()
            .map(BitcoinNodeHash::from)
            .collect(),
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stump_import_roundtrip_and_anchor_are_explicit() {
        let leaf = BitcoinNodeHash::from([7u8; 32]);
        let stump = Stump::new()
            .modify(&[leaf], &[], &Proof::default())
            .unwrap();
        let trusted = TrustedStump::from_trusted(stump, 10, Hash256([9; 32])).unwrap();
        assert_eq!(trusted.trust, StumpTrust::TrustedSnapshot);
        let bytes = trusted.serialize().unwrap();
        let parsed = TrustedStump::from_trusted_bytes(&bytes, 10, Hash256([9; 32])).unwrap();
        assert_eq!(parsed.stump(), trusted.stump());
    }

    #[test]
    fn rejects_bad_stump_shape_and_proof_target() {
        let bad = Stump {
            leaves: 1,
            roots: Vec::new(),
        };
        assert!(TrustedStump::from_trusted(bad, 1, Hash256::ZERO).is_err());
        let leaf = BitcoinNodeHash::from([7u8; 32]);
        let stump = Stump::new()
            .modify(&[leaf], &[], &Proof::default())
            .unwrap();
        let trusted = TrustedStump::from_trusted(stump, 1, Hash256::ZERO).unwrap();
        let proof = UtreexoProof {
            targets: vec![1],
            hashes: Vec::new(),
        };
        assert!(trusted.verify_inclusion(&proof, &[[7; 32]]).is_err());
    }
}
