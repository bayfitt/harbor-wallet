//! Reference bridge for producing per-block sidecars from genesis. The
//! operator, not the mobile verifier, retains the forest and full unspent set.
//! Replay on restart. Do not emit anything for a partially applied block.
use super::{
    Block, Coin, ConsensusContext, Error, Evidence, Hash, HashMap, HeaderChain, OutPoint, Result,
    State, additions, external,
};
use rustreexo::mem_forest::MemForest;
use std::collections::HashSet;

pub struct Bridge {
    state: State,
    archive: HashMap<OutPoint, (Coin, Hash)>,
    forest: MemForest<Hash>,
    poisoned: bool,
}
impl Default for Bridge {
    fn default() -> Self {
        Self {
            state: State::genesis(),
            archive: HashMap::new(),
            forest: MemForest::new(),
            poisoned: false,
        }
    }
}
impl Bridge {
    pub fn state(&self) -> &State {
        &self.state
    }
    pub fn len(&self) -> usize {
        self.archive.len()
    }
    pub fn is_empty(&self) -> bool {
        self.archive.is_empty()
    }
    pub fn process(&mut self, headers: &HeaderChain, block: &Block) -> Result<Evidence> {
        if self.poisoned {
            return Err(Error::Storage);
        }
        let height = self.state.height.checked_add(1).ok_or(Error::History)?;
        let context = ConsensusContext::from_validated_header_chain(block, height, headers)
            .map_err(|_| Error::Context)?;
        let required = external(block, &context)?;
        let mut coins = Vec::with_capacity(required.len());
        let mut spent = Vec::with_capacity(required.len());
        for outpoint in &required {
            let (coin, hash) = self.archive.get(outpoint).ok_or(Error::Missing)?;
            coins.push(coin.clone());
            spent.push(*hash);
        }
        let proof = self.forest.prove(&spent).map_err(|_| Error::Proof)?;
        let sidecar = Evidence {
            height: self.state.height.checked_add(1).ok_or(Error::History)?,
            block: block.hash(),
            targets: proof.targets,
            coins,
            hashes: proof.hashes.iter().map(|h| **h).collect(),
        };
        sidecar.encode()?;
        // Run the same two checks a receiver runs: prove old leaves, then
        // independently validate the block using just those proven coins.
        let (next, delta) = self.state.advance_inner(headers, block, &sidecar)?;
        let additions = additions(block, &delta)?;
        let replaced = delta.spends().iter().copied().collect::<HashSet<_>>();
        if additions
            .iter()
            .any(|(o, _)| self.archive.contains_key(o) && !replaced.contains(o))
        {
            return Err(Error::Coverage);
        }
        let hashes = additions.iter().map(|(_, h)| *h).collect::<Vec<_>>();
        // A failed library mutation cannot be followed by a second request.
        self.poisoned = true;
        self.forest
            .modify(&hashes, &spent)
            .map_err(|_| Error::Proof)?;
        if !self.forest.get_roots().iter().map(|n| n.get_data()).eq(next
            .stump
            .roots
            .iter()
            .copied())
        {
            return Err(Error::Proof);
        }
        for op in &required {
            self.archive.remove(op).ok_or(Error::Coverage)?;
        }
        let (_, created_outputs) = delta.into_parts();
        let mut creates = created_outputs.into_iter().collect::<HashMap<_, _>>();
        for (op, hash) in additions {
            let coin = creates.remove(&op).ok_or(Error::Coverage)?;
            self.archive.insert(op, (coin, hash));
        }
        self.state = next;
        self.poisoned = false;
        Ok(sidecar)
    }
}
