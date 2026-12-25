//! Strict independent shape check, followed by rustreexo verification.
//! Fixed positions are a row prefix of ones, a zero and a horizontal offset.
//! A leaf promoted after deletions can be above row zero. Reject duplicate,
//! overlapping or out-of-forest intervals, unused siblings and wrong roots.
use super::{Error, Hash, MAX_HASHES, MAX_INPUTS, Proof, Result, Stump};
use rustreexo::node_hash::AccumulatorHash;
use std::collections::BTreeMap;

fn location(position: u64, leaves: u64) -> Result<(u32, u64)> {
    let row = position.leading_ones();
    if row >= 63 {
        return Err(Error::Proof);
    }
    let offset = position & (u64::MAX >> (row + 1));
    if ((u128::from(offset) + 1) << row) > u128::from(leaves) {
        return Err(Error::Proof);
    }
    Ok((row, offset))
}

pub(super) fn exact(stump: &Stump<Hash>, proof: &Proof<Hash>, spent: &[Hash]) -> Result<()> {
    let n = stump.leaves;
    if n >= 1 << 63
        || stump.roots.len() != n.count_ones() as usize
        || proof.targets.len() != spent.len()
        || spent.len() > MAX_INPUTS
        || proof.hashes.len() > MAX_HASHES
    {
        return Err(Error::Proof);
    }
    if spent.is_empty() {
        return if proof.hashes.is_empty() {
            Ok(())
        } else {
            Err(Error::Proof)
        };
    }
    let mut nodes = BTreeMap::new();
    let mut ranges = Vec::with_capacity(spent.len());
    for (&pos, &value) in proof.targets.iter().zip(spent) {
        let (r, x) = location(pos, n)?;
        if !matches!(value, Hash::Some(_)) || nodes.insert((r, x), value).is_some() {
            return Err(Error::Proof);
        }
        ranges.push((x << r, (x + 1) << r));
    }
    ranges.sort_unstable();
    if ranges.windows(2).any(|w| w[1].0 < w[0].1) {
        return Err(Error::Proof);
    }
    let mut remaining = proof.hashes.iter().copied();
    while let Some(((r, x), ours)) = nodes.pop_first() {
        if r >= 63 {
            return Err(Error::Proof);
        }
        let brother = x ^ 1;
        // The forest is split into maximal complete subtrees in descending
        // order of size. A missing right sibling implies a particular root.
        if brother >= n >> r {
            if x & 1 != 0 || n & (1 << r) == 0 {
                return Err(Error::Proof);
            }
            let index = (n >> (r + 1)).count_ones() as usize;
            if stump.roots.get(index) != Some(&ours) {
                return Err(Error::Proof);
            }
            continue;
        }
        let sibling = nodes
            .remove(&(r, brother))
            .or_else(|| remaining.next())
            .ok_or(Error::Proof)?;
        if !matches!(sibling, Hash::Some(_)) {
            return Err(Error::Proof);
        }
        let parent = if x & 1 == 0 {
            Hash::parent_hash(&ours, &sibling)
        } else {
            Hash::parent_hash(&sibling, &ours)
        };
        if nodes.insert((r + 1, x >> 1), parent).is_some() {
            return Err(Error::Proof);
        }
    }
    if remaining.next().is_some() || !stump.verify(proof, spent).map_err(|_| Error::Proof)? {
        return Err(Error::Proof);
    }
    Ok(())
}
