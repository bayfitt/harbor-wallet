//! A block-at-a-time Utreexo client and reference bridge.
//!
//! Leaf hashing and transition order follow the Utreexo validation draft.
//! Framing is Harbor-specific. Proofs never establish which history to
//! follow. We additionally require validated headers, the corresponding
//! Bitcoin block, and every consensus check enforced by our validator.
//! Genesis replay and a pinned third-party stump have distinct provenance.
#![forbid(unsafe_code)]
use chain::{
    Block, Coin, Hash256, OutPoint, UtxoLookup,
    headers::{BlockHeader, HeaderChain},
};
use consensus::{ConsensusContext, ValidatedBlock};
use rustreexo::{node_hash::BitcoinNodeHash as Hash, proof::Proof, stump::Stump};
use sha2::{Digest, Sha512, Sha512_256};
use std::collections::{HashMap, HashSet};
use wallet_policy::MAX_MONEY;

pub mod bridge;
mod verify;
mod wire;
pub use wire::{Evidence, MAX_EVIDENCE};
const MAX_OUTPUTS: usize = 120_000;
const MAX_INPUTS: usize = 25_000;
const MAX_HASHES: usize = 400_000;

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("Malformed or oversized proof data")]
    Format,
    #[error("The block proof does not cover these inputs exactly")]
    Coverage,
    #[error("Accumulator proof failed")]
    Proof,
    #[error("The block or accumulator does not match local network history")]
    History,
    #[error("Missing validated header context")]
    Context,
    #[error("Invalid local accumulator state")]
    Storage,
    #[error("Bridge has no proof for this block")]
    Missing,
    #[error("Block rejected by the local validator")]
    Consensus(#[from] consensus::ConsensusError),
    #[error("Block, hash or header rejected")]
    Chain(#[from] chain::Error),
}
pub type Result<T> = std::result::Result<T, Error>;

/// The output's original height, creation block, coinbase flag and exact
/// output bytes are committed. All Bitcoin hashes here are in wire order.
pub fn leaf(birth_hash: Hash256, outpoint: OutPoint, coin: &Coin) -> Result<[u8; 32]> {
    if coin.creation_height == 0
        || coin.creation_height > u32::MAX / 2
        || coin.value_sats > MAX_MONEY
        || coin.script_pubkey.len() > 10_000
        || coin.script_pubkey.first() == Some(&0x6a)
    {
        return Err(Error::Format);
    }
    let tag = Sha512::digest(b"UtreexoV1");
    let mut hash = Sha512_256::new();
    hash.update(tag);
    hash.update(tag);
    hash.update(birth_hash.as_wire_bytes());
    hash.update(outpoint.txid.0.as_wire_bytes());
    hash.update(outpoint.vout.to_le_bytes());
    hash.update(((coin.creation_height << 1) | u32::from(coin.is_coinbase)).to_le_bytes());
    hash.update(coin.value_sats.to_le_bytes());
    let n = coin.script_pubkey.len();
    if n < 253 {
        hash.update([n as u8]);
    } else {
        hash.update([253]);
        hash.update((n as u16).to_le_bytes());
    }
    hash.update(&coin.script_pubkey);
    Ok(hash.finalize().into())
}

fn mtp(headers: &HeaderChain, height: u32) -> Option<u32> {
    let mut times = [0; 11];
    let start = height.saturating_sub(11);
    let len = usize::try_from(height - start).ok()?;
    if len == 0 {
        return None;
    }
    for (stamp, h) in times.iter_mut().zip(start..height) {
        *stamp = headers.at_height(h)?.header.time;
    }
    times[..len].sort_unstable();
    Some(times[len / 2])
}
/// Determine the exact inputs that must come from earlier blocks. A creation
/// consumed later in this block never enters either side of the accumulator.
fn external(block: &Block, context: &ConsensusContext) -> Result<Vec<OutPoint>> {
    let mut out = vec![];
    let mut created = HashSet::new();
    let mut seen_inputs = HashSet::new();
    let mut required = HashSet::new();
    for (i, tx) in block.transactions.iter().enumerate() {
        if i != 0 {
            for input in &tx.inputs {
                let op = input.previous_output;
                if !seen_inputs.insert(op) {
                    return Err(Error::Coverage);
                }
                if !created.contains(&op) && required.insert(op) {
                    out.push(op);
                }
            }
        }
        for vout in 0..tx.outputs.len() {
            if created.len() >= MAX_OUTPUTS {
                return Err(Error::Format);
            }
            created.insert(OutPoint {
                txid: tx.txid,
                vout: vout as u32,
            });
        }
    }
    for op in consensus::bip30_overwrite_outpoints(block, context) {
        if required.insert(op) {
            out.push(op);
        }
    }
    if out.len() > MAX_INPUTS {
        return Err(Error::Format);
    }
    Ok(out)
}
/// Consensus returns a map-derived delta. Never let the map's randomized
/// iteration order determine the roots of the next block.
fn additions(block: &Block, delta: &ValidatedBlock) -> Result<Vec<(OutPoint, Hash)>> {
    let mut indices = delta
        .creates()
        .iter()
        .map(|(o, c)| (*o, c))
        .collect::<HashMap<_, _>>();
    let mut ordered = Vec::with_capacity(indices.len());
    let hash = block.hash();
    for tx in &block.transactions {
        for vout in 0..tx.outputs.len() {
            let outpoint = OutPoint {
                txid: tx.txid,
                vout: vout as u32,
            };
            if let Some(coin) = indices.remove(&outpoint) {
                ordered.push((outpoint, Hash::from(leaf(hash, outpoint, coin)?)));
            }
        }
    }
    if !indices.is_empty() || ordered.len() != delta.creates().len() {
        return Err(Error::Coverage);
    }
    Ok(ordered)
}
struct Proven<'a> {
    coins: HashMap<OutPoint, &'a Coin>,
    headers: &'a HeaderChain,
}
impl UtxoLookup for Proven<'_> {
    fn get_coin(&self, op: &OutPoint) -> chain::Result<Option<Coin>> {
        Ok(self.coins.get(op).map(|c| (*c).clone()))
    }
    fn get_previous_mtp(&self, op: &OutPoint) -> chain::Result<Option<u32>> {
        Ok(self
            .coins
            .get(op)
            .and_then(|c| mtp(self.headers, c.creation_height)))
    }
}
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Origin {
    Genesis,
    Pinned { height: u32, id: [u8; 32] },
}
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct State {
    origin: Origin,
    height: u32,
    tip: Hash256,
    stump: Stump<Hash>,
}
impl Default for State {
    fn default() -> Self {
        Self::genesis()
    }
}
impl State {
    pub fn genesis() -> Self {
        Self {
            origin: Origin::Genesis,
            height: 0,
            tip: BlockHeader::active_genesis().hash(),
            stump: Stump::new(),
        }
    }
    pub fn from_checkpoint(cp: &bootstrap::Checkpoint, headers: &HeaderChain) -> Result<Self> {
        let state = Self {
            origin: Origin::Pinned {
                height: cp.height(),
                id: cp.id(),
            },
            height: cp.height(),
            tip: cp.tip(),
            stump: cp.commitments().stump.clone().ok_or(Error::Missing)?,
        };
        state.check_header(headers)?;
        Ok(state)
    }
    pub fn height(&self) -> u32 {
        self.height
    }
    pub fn tip(&self) -> Hash256 {
        self.tip
    }
    pub fn origin(&self) -> &Origin {
        &self.origin
    }
    pub fn leaves(&self) -> u64 {
        self.stump.leaves
    }
    pub fn stump_bytes(&self) -> Result<Vec<u8>> {
        let mut bytes = Vec::new();
        self.stump
            .serialize(&mut bytes)
            .map_err(|_| Error::Storage)?;
        Ok(bytes)
    }
    fn check_header(&self, headers: &HeaderChain) -> Result<()> {
        if headers.at_height(0).map(|h| h.hash) != Some(BlockHeader::active_genesis().hash())
            || headers.at_height(self.height).map(|h| h.hash) != Some(self.tip)
        {
            return Err(Error::History);
        }
        Ok(())
    }
    /// All checks precede publication. Failure leaves the caller's state
    /// unchanged. Never consider a valid membership proof sufficient.
    pub fn advance(
        &self,
        headers: &HeaderChain,
        block: &Block,
        evidence: &Evidence,
    ) -> Result<Self> {
        Ok(self.advance_inner(headers, block, evidence)?.0)
    }
    fn advance_inner(
        &self,
        headers: &HeaderChain,
        block: &Block,
        evidence: &Evidence,
    ) -> Result<(Self, ValidatedBlock)> {
        self.check_header(headers)?;
        let height = self.height.checked_add(1).ok_or(Error::History)?;
        let hash = block.hash();
        if evidence.height != height
            || evidence.block != hash
            || block.header.previous_block != self.tip
            || headers.at_height(height).map(|h| h.hash) != Some(hash)
        {
            return Err(Error::History);
        }
        let context = ConsensusContext::from_validated_header_chain(block, height, headers)
            .map_err(|_| Error::Context)?;
        let required = external(block, &context)?;
        if required.len() != evidence.coins.len() || required.len() != evidence.targets.len() {
            return Err(Error::Coverage);
        }
        let mut checked = Proven {
            coins: HashMap::with_capacity(required.len()),
            headers,
        };
        let mut spent = Vec::with_capacity(required.len());
        for (outpoint, prevout) in required.iter().copied().zip(&evidence.coins) {
            if prevout.creation_height >= height {
                return Err(Error::Coverage);
            }
            let birth = headers
                .at_height(prevout.creation_height)
                .ok_or(Error::Context)?;
            spent.push(Hash::from(leaf(birth.hash, outpoint, prevout)?));
            checked.coins.insert(outpoint, prevout);
        }
        let proof = Proof::new(
            evidence.targets.clone(),
            evidence.hashes.iter().copied().map(Hash::from).collect(),
        );
        verify::exact(&self.stump, &proof, &spent)?;
        let delta = consensus::validate_block(block, &context, &checked)?;
        let added = additions(block, &delta)?
            .into_iter()
            .map(|(_, h)| h)
            .collect::<Vec<_>>();
        let stump = self
            .stump
            .modify(&added, &spent, &proof)
            .map_err(|_| Error::Proof)?;
        Ok((
            Self {
                origin: self.origin.clone(),
                height,
                tip: hash,
                stump,
            },
            delta,
        ))
    }
}
#[cfg(test)]
mod tests;
