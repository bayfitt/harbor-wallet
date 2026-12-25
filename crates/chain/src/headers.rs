//! Bitcoin header-chain and transaction-merkle verification.

use crate::{Error, Hash256, Network, NetworkParams, Result, Txid, hash::sha256d};

pub const HEADER_BYTES: usize = 80;
const RETARGET_INTERVAL: u32 = 2016;
const TARGET_TIMESPAN: u32 = 14 * 24 * 60 * 60;
const TARGET_SPACING: u32 = 10 * 60;

/// Exact 256-bit cumulative work, serialized in big-endian ordering for
/// comparison. The only arithmetic here is bounded addition for fork choice.
#[derive(Clone, Copy, Debug, Default, Eq, Ord, PartialEq, PartialOrd)]
pub struct ChainWork(pub [u8; 32]);

impl ChainWork {
    pub const ZERO: Self = Self([0; 32]);
    pub fn saturating_add(self, other: Self) -> Self {
        let mut out = [0u8; 32];
        let mut carry = 0u16;
        for i in (0..32).rev() {
            let sum = u16::from(self.0[i]) + u16::from(other.0[i]) + carry;
            out[i] = sum as u8;
            carry = sum >> 8;
        }
        if carry != 0 {
            Self([0xff; 32])
        } else {
            Self(out)
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct BlockHeader {
    pub version: i32,
    pub previous_block: Hash256,
    merkle_root: Hash256,
    pub time: u32,
    pub bits: u32,
    pub nonce: u32,
}

impl BlockHeader {
    pub fn parse(bytes: &[u8]) -> Result<Self> {
        if bytes.len() != HEADER_BYTES {
            return Err(Error::InvalidData("block header must be 80 bytes"));
        }
        let mut previous = [0u8; 32];
        previous.copy_from_slice(&bytes[4..36]);
        let mut merkle = [0u8; 32];
        merkle.copy_from_slice(&bytes[36..68]);
        Ok(Self {
            version: i32::from_le_bytes(
                bytes[0..4]
                    .try_into()
                    .map_err(|_| Error::InvalidData("bad header"))?,
            ),
            previous_block: Hash256(previous),
            merkle_root: Hash256(merkle),
            time: u32::from_le_bytes(
                bytes[68..72]
                    .try_into()
                    .map_err(|_| Error::InvalidData("bad header"))?,
            ),
            bits: u32::from_le_bytes(
                bytes[72..76]
                    .try_into()
                    .map_err(|_| Error::InvalidData("bad header"))?,
            ),
            nonce: u32::from_le_bytes(
                bytes[76..80]
                    .try_into()
                    .map_err(|_| Error::InvalidData("bad header"))?,
            ),
        })
    }

    pub fn serialize(self) -> [u8; HEADER_BYTES] {
        let mut out = [0u8; HEADER_BYTES];
        out[..4].copy_from_slice(&self.version.to_le_bytes());
        out[4..36].copy_from_slice(&self.previous_block.0);
        out[36..68].copy_from_slice(&self.merkle_root.0);
        out[68..72].copy_from_slice(&self.time.to_le_bytes());
        out[72..76].copy_from_slice(&self.bits.to_le_bytes());
        out[76..80].copy_from_slice(&self.nonce.to_le_bytes());
        out
    }

    pub fn hash(self) -> Hash256 {
        sha256d(&self.serialize())
    }
    pub const fn merkle_root(self) -> Hash256 {
        self.merkle_root
    }

    pub fn for_network(network: Network) -> Self {
        let params = network.params();
        Self {
            version: 1,
            previous_block: Hash256::ZERO,
            merkle_root: params.genesis_merkle_root,
            time: params.genesis_time,
            bits: params.genesis_bits,
            nonce: params.genesis_nonce,
        }
    }

    pub fn active_genesis() -> Self {
        Self::for_network(Network::active())
    }

    pub fn testnet4_genesis() -> Self {
        Self::for_network(Network::Testnet4)
    }

    pub fn has_valid_proof_of_work(self) -> bool {
        self.has_valid_proof_of_work_for(Network::active())
    }

    pub fn has_valid_proof_of_work_for(self, network: Network) -> bool {
        let pow_limit = &network.params().pow_limit;
        compact_target(self.bits).is_some_and(|target| {
            target_leq(&self.hash().0, &target) && target_leq(&target, pow_limit)
        })
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct HeaderEntry {
    pub height: u32,
    pub header: BlockHeader,
    pub hash: Hash256,
    pub chainwork: ChainWork,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum HeaderTrust {
    GenesisValidated,
    TrustedSnapshot { first_height: u32 },
}

/// A validated linear Testnet4 header chain. Replacements are built and checked
/// atomically, then adopted only when they carry strictly more work.
#[derive(Clone, Debug)]
pub struct HeaderChain {
    entries: Vec<HeaderEntry>,
    base_height: u32,
    network: Network,
    trust: HeaderTrust,
}

impl HeaderChain {
    pub fn active() -> Result<Self> {
        Self::for_network(Network::active())
    }

    pub fn network(&self) -> Network {
        self.network
    }

    /// Describes the ancestry assumption behind this locally checked chain.
    ///
    /// This is read-only so callers cannot relabel a trusted snapshot as a
    /// genesis-validated history before using it as consensus context.
    pub fn trust(&self) -> &HeaderTrust {
        &self.trust
    }

    pub fn for_network(network: Network) -> Result<Self> {
        let params = network.params();
        let genesis = BlockHeader::for_network(network);
        if genesis.hash() != params.genesis_hash
            || genesis.bits != params.pow_limit_bits
            || genesis.merkle_root() != params.genesis_merkle_root
            || !genesis.has_valid_proof_of_work_for(network)
        {
            return Err(Error::InvalidData("genesis parameters failed self-check"));
        }
        let work =
            block_work(genesis.bits, params).ok_or(Error::InvalidData("invalid genesis target"))?;
        Ok(Self {
            entries: vec![HeaderEntry {
                height: 0,
                header: genesis,
                hash: genesis.hash(),
                chainwork: work,
            }],
            base_height: 0,
            network,
            trust: HeaderTrust::GenesisValidated,
        })
    }

    pub fn testnet4() -> Result<Self> {
        Self::for_network(Network::Testnet4)
    }

    pub fn from_headers(
        network: Network,
        headers: &[BlockHeader],
        adjusted_time: u64,
    ) -> Result<Self> {
        if headers.first().copied() != Some(BlockHeader::for_network(network)) {
            return Err(Error::InvalidData(
                "header chain does not start at selected network genesis",
            ));
        }
        let mut chain = Self::for_network(network)?;
        for header in headers.iter().skip(1).copied() {
            chain.append(header, adjusted_time)?;
        }
        Ok(chain)
    }

    /// Constructs a locally connected header context from a separately
    /// trusted snapshot. Imported headers get PoW, pow-limit, timestamp-bound,
    /// and parent-link checks; their earlier consensus ancestry is represented
    /// by the explicit TrustedSnapshot label. New appended headers are fully
    /// checked with median-time-past and the selected network's difficulty rules.
    ///
    /// The supplied context must include the current difficulty-period start
    /// and at least 11 predecessor headers for the tip (when height permits).
    pub fn from_trusted_context(
        network: Network,
        first_height: u32,
        headers: &[BlockHeader],
        adjusted_time: u64,
    ) -> Result<Self> {
        if headers.is_empty() || headers.len() > 1_000_000 {
            return Err(Error::InvalidData("invalid trusted header context length"));
        }
        let tip_height = first_height
            .checked_add(u32::try_from(headers.len() - 1).map_err(|_| Error::Overflow)?)
            .ok_or(Error::Overflow)?;
        let retarget_start = tip_height - tip_height % RETARGET_INTERVAL;
        if first_height > retarget_start || first_height > tip_height.saturating_sub(11) {
            return Err(Error::InvalidData(
                "trusted context must include current retarget start and eleven predecessors",
            ));
        }

        let mut entries = Vec::with_capacity(headers.len());
        let mut chainwork = ChainWork::ZERO;
        let mut previous: Option<BlockHeader> = None;
        for (offset, header) in headers.iter().copied().enumerate() {
            let height = first_height
                .checked_add(u32::try_from(offset).map_err(|_| Error::Overflow)?)
                .ok_or(Error::Overflow)?;
            if u64::from(header.time) > adjusted_time.saturating_add(2 * 60 * 60) {
                return Err(Error::InvalidData(
                    "trusted header timestamp is more than two hours in the future",
                ));
            }
            let work = block_work(header.bits, network.params())
                .ok_or(Error::InvalidData("invalid trusted header target"))?;
            if !header.has_valid_proof_of_work_for(network) {
                return Err(Error::InvalidData(
                    "trusted header has invalid proof of work or exceeds selected network pow limit",
                ));
            }
            if let Some(prev) = previous {
                if header.previous_block != prev.hash() {
                    return Err(Error::InvalidData(
                        "trusted header context has a broken parent link",
                    ));
                }
                chainwork = chainwork.saturating_add(work);
            }
            entries.push(HeaderEntry {
                height,
                header,
                hash: header.hash(),
                chainwork,
            });
            previous = Some(header);
        }
        Ok(Self {
            entries,
            base_height: first_height,
            network,
            trust: HeaderTrust::TrustedSnapshot { first_height },
        })
    }

    pub fn tip(&self) -> &HeaderEntry {
        self.entries
            .last()
            .expect("header chain always has an anchor")
    }
    pub fn at_height(&self, height: u32) -> Option<&HeaderEntry> {
        let index = height.checked_sub(self.base_height)? as usize;
        self.entries
            .get(index)
            .filter(|entry| entry.height == height)
    }
    pub const fn base_height(&self) -> u32 {
        self.base_height
    }
    pub fn len(&self) -> usize {
        self.entries.len()
    }
    pub fn is_empty(&self) -> bool {
        false
    }
    pub fn iter(&self) -> impl ExactSizeIterator<Item = &HeaderEntry> {
        self.entries.iter()
    }

    pub fn append(&mut self, header: BlockHeader, adjusted_time: u64) -> Result<&HeaderEntry> {
        if self.entries.len() >= 10_000_000 {
            return Err(Error::InvalidData(
                "header chain exceeds local safety limit",
            ));
        }
        let prev = self.tip();
        let height = prev.height.checked_add(1).ok_or(Error::Overflow)?;
        if header.previous_block != prev.hash {
            return Err(Error::InvalidData(
                "header does not extend current chain tip",
            ));
        }
        if u64::from(header.time) > adjusted_time.saturating_add(2 * 60 * 60) {
            return Err(Error::InvalidData(
                "header timestamp is more than two hours in the future",
            ));
        }
        if header.time <= self.median_time_past() {
            return Err(Error::InvalidData(
                "header timestamp is not greater than median time past",
            ));
        }
        if header.version < minimum_version(self.network.params(), height) {
            return Err(Error::InvalidData(
                "header version is below the selected network's active minimum",
            ));
        }
        if self.network.params().bip94
            && height.is_multiple_of(RETARGET_INTERVAL)
            && u64::from(header.time).saturating_add(u64::from(TARGET_SPACING))
                < u64::from(prev.header.time)
        {
            return Err(Error::InvalidData("BIP94 timewarp bound violated"));
        }
        let expected_bits = self.expected_bits(header.time, height)?;
        if header.bits != expected_bits {
            return Err(Error::InvalidData("unexpected network difficulty bits"));
        }
        if !header.has_valid_proof_of_work_for(self.network) {
            return Err(Error::InvalidData(
                "header proof of work is invalid or exceeds selected network pow limit",
            ));
        }

        let hash = header.hash();
        let work = block_work(header.bits, self.network.params())
            .ok_or(Error::InvalidData("invalid compact target"))?;
        let chainwork = prev.chainwork.saturating_add(work);
        self.entries.push(HeaderEntry {
            height,
            header,
            hash,
            chainwork,
        });
        Ok(self.tip())
    }

    /// Validate a candidate from genesis and replace this chain only if it has
    /// strictly greater cumulative work. Equal-work ties keep the existing tip.
    pub fn reorganize(&mut self, candidate: &[BlockHeader], adjusted_time: u64) -> Result<bool> {
        if self.base_height != 0 {
            return Err(Error::InvalidData(
                "genesis-based reorganization is unavailable for a trusted snapshot chain",
            ));
        }
        let candidate = Self::from_headers(self.network, candidate, adjusted_time)?;
        self.adopt_if_more_work(candidate)
    }

    /// Replaces a snapshot-anchored branch only when the candidate starts at the
    /// same trusted context and has strictly more locally accumulated work.
    pub fn reorganize_from_trusted_context(
        &mut self,
        first_height: u32,
        candidate_headers: &[BlockHeader],
        adjusted_time: u64,
    ) -> Result<bool> {
        let HeaderTrust::TrustedSnapshot {
            first_height: current_start,
        } = self.trust
        else {
            return Err(Error::InvalidData("current chain is not snapshot-anchored"));
        };
        if first_height != current_start {
            return Err(Error::InvalidData(
                "snapshot reorganization uses a different context start",
            ));
        }
        let candidate = Self::from_trusted_context(
            self.network,
            first_height,
            candidate_headers,
            adjusted_time,
        )?;
        self.adopt_if_more_work(candidate)
    }

    /// Builds a fully validated competing branch from a common ancestor already
    /// present in this chain. The returned candidate is independent of `self`;
    /// callers may extend it with subsequent header batches and only publish it
    /// after comparing its cumulative work with the active chain.
    ///
    /// For snapshot-anchored chains, the common ancestor must leave enough
    /// locally known history to validate median-time-past for the first new
    /// header. A fork too close to the trusted context boundary cannot be
    /// checked safely because the missing earlier timestamps are not available.
    pub fn fork_from_common_ancestor(
        &self,
        common_height: u32,
        branch_suffix: &[BlockHeader],
        adjusted_time: u64,
    ) -> Result<Self> {
        let index = common_height
            .checked_sub(self.base_height)
            .ok_or(Error::InvalidData(
                "common ancestor precedes the locally trusted header context",
            ))? as usize;
        let prefix_len = index
            .checked_add(1)
            .ok_or(Error::InvalidData("common ancestor index overflow"))?;
        if prefix_len > self.entries.len() {
            return Err(Error::InvalidData(
                "common ancestor is above the current header tip",
            ));
        }

        if self.base_height > 0 && prefix_len < 11 {
            return Err(Error::InvalidData(
                "snapshot reorganization lacks eleven headers before its first new block",
            ));
        }

        let mut candidate = self.clone();
        candidate.entries.truncate(prefix_len);
        for header in branch_suffix.iter().copied() {
            candidate.append(header, adjusted_time)?;
        }
        Ok(candidate)
    }

    /// Adopt a previously validated candidate only when it belongs to the same
    /// network and trusted base and has strictly greater cumulative work.
    /// Equal-work ties preserve this chain. This is useful when a caller has to
    /// fetch a side branch in multiple header batches.
    pub fn adopt_if_more_work(&mut self, candidate: Self) -> Result<bool> {
        if candidate.network != self.network {
            return Err(Error::InvalidData(
                "candidate header chain belongs to a different network",
            ));
        }
        if candidate.base_height != self.base_height || candidate.trust != self.trust {
            return Err(Error::InvalidData(
                "candidate header chain uses a different trusted context",
            ));
        }
        if candidate
            .at_height(self.base_height)
            .map(|entry| entry.hash)
            != self.at_height(self.base_height).map(|entry| entry.hash)
        {
            return Err(Error::InvalidData(
                "candidate header chain does not share its trusted anchor",
            ));
        }
        if candidate.tip().chainwork <= self.tip().chainwork {
            return Ok(false);
        }
        *self = candidate;
        Ok(true)
    }

    fn median_time_past(&self) -> u32 {
        let start = self.entries.len().saturating_sub(11);
        let mut times = self.entries[start..]
            .iter()
            .map(|entry| entry.header.time)
            .collect::<Vec<_>>();
        times.sort_unstable();
        times[times.len() / 2]
    }

    fn expected_bits(&self, candidate_time: u32, height: u32) -> Result<u32> {
        let prev = self.tip();
        let params = self.network.params();
        if params.no_retargeting {
            return Ok(prev.header.bits);
        }
        if !height.is_multiple_of(RETARGET_INTERVAL) {
            if params.allow_min_difficulty
                && candidate_time > prev.header.time.saturating_add(2 * TARGET_SPACING)
            {
                return Ok(params.pow_limit_bits);
            }
            let boundary_height = height - (height % RETARGET_INTERVAL);
            if params.allow_min_difficulty {
                let mut cursor = prev;
                while cursor.height > boundary_height && cursor.header.bits == params.pow_limit_bits
                {
                    cursor = self
                        .at_height(cursor.height - 1)
                        .ok_or(Error::InvalidData("missing prior header"))?;
                }
                return Ok(cursor.header.bits);
            }
            return Ok(prev.header.bits);
        }

        let first_height = height - RETARGET_INTERVAL;
        let first = self
            .at_height(first_height)
            .ok_or(Error::InvalidData("missing retarget ancestor"))?;
        let mut elapsed = i64::from(prev.header.time) - i64::from(first.header.time);
        elapsed = elapsed.clamp(
            i64::from(TARGET_TIMESPAN / 4),
            i64::from(TARGET_TIMESPAN * 4),
        );
        let base_bits = if params.bip94 {
            first.header.bits
        } else {
            prev.header.bits
        };
        let base = compact_target(base_bits)
            .ok_or(Error::InvalidData("invalid Testnet4 retarget target"))?;
        let target = target_mul_div(base, elapsed as u32, TARGET_TIMESPAN);
        Ok(target_compact(if target_leq(&target, &params.pow_limit) {
            target
        } else {
            params.pow_limit
        }))
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct MerkleProof {
    pub txid: Txid,
    pub transaction_index: u32,
    /// Electrum's proof method does not report total transaction count. None
    /// still permits root-path verification but skips tree-width/mutation checks.
    pub total_transactions: Option<u32>,
    pub branch: Vec<Hash256>,
}

impl MerkleProof {
    pub fn verify(&self, header: &BlockHeader) -> bool {
        if self.branch.len() > 32 {
            return false;
        }
        if let Some(total) = self.total_transactions
            && (total == 0 || self.transaction_index >= total)
        {
            return false;
        }
        let mut hash = self.txid.0;
        let mut index = self.transaction_index;
        let mut level = 0usize;
        let levels = if let Some(total) = self.total_transactions {
            let mut width = total;
            let mut depth = 0usize;
            while width > 1 {
                width = width.div_ceil(2);
                depth += 1;
            }
            depth
        } else {
            self.branch.len()
        };
        while level < levels {
            let Some(sibling) = self.branch.get(level) else {
                return false;
            };
            if let Some(total) = self.total_transactions {
                let width = (0..level).fold(total, |width, _| width.div_ceil(2));
                let sibling_missing = index == width - 1 && !width.is_multiple_of(2);
                if sibling_missing && *sibling != hash {
                    return false;
                }
            }
            let mut pair = [0u8; 64];
            if index & 1 == 1 {
                pair[..32].copy_from_slice(&sibling.0);
                pair[32..].copy_from_slice(&hash.0);
            } else {
                pair[..32].copy_from_slice(&hash.0);
                pair[32..].copy_from_slice(&sibling.0);
            }
            hash = sha256d(&pair);
            index >>= 1;
            level += 1;
        }
        level == self.branch.len() && hash == header.merkle_root()
    }
}

fn compact_target(bits: u32) -> Option<[u8; 32]> {
    let exponent = (bits >> 24) as usize;
    let mantissa = bits & 0x007f_ffff;
    if bits & 0x0080_0000 != 0 || mantissa == 0 || exponent > 34 {
        return None;
    }
    let mut target = [0u8; 32];
    if exponent <= 3 {
        let value = mantissa >> (8 * (3 - exponent));
        target[..4].copy_from_slice(&value.to_le_bytes());
    } else {
        let start = exponent - 3;
        if start + 3 > 32 {
            return None;
        }
        target[start] = mantissa as u8;
        target[start + 1] = (mantissa >> 8) as u8;
        target[start + 2] = (mantissa >> 16) as u8;
    }
    if target == [0; 32] {
        None
    } else {
        Some(target)
    }
}

fn target_compact(target: [u8; 32]) -> u32 {
    let mut size = 32usize;
    while size > 0 && target[size - 1] == 0 {
        size -= 1;
    }
    if size == 0 {
        return 0;
    }
    let mut compact = if size <= 3 {
        let mut word = u32::from_le_bytes([target[0], target[1], target[2], 0]);
        word <<= 8 * (3 - size);
        word
    } else {
        let index = size - 3;
        u32::from(target[index])
            | (u32::from(target[index + 1]) << 8)
            | (u32::from(target[index + 2]) << 16)
    };
    if compact & 0x0080_0000 != 0 {
        compact >>= 8;
        size += 1;
    }
    compact | ((size as u32) << 24)
}

fn target_leq(a: &[u8; 32], b: &[u8; 32]) -> bool {
    for i in (0..32).rev() {
        if a[i] != b[i] {
            return a[i] < b[i];
        }
    }
    true
}

fn target_mul_div(target: [u8; 32], multiplier: u32, divisor: u32) -> [u8; 32] {
    let mut product = [0u8; 33];
    let mut carry = 0u64;
    for (i, byte) in target.iter().enumerate() {
        let v = u64::from(*byte) * u64::from(multiplier) + carry;
        product[i] = v as u8;
        carry = v >> 8;
    }
    if carry != 0 {
        return [0xff; 32];
    }
    let mut remainder = 0u64;
    let mut quotient = [0u8; 33];
    for i in (0..33).rev() {
        let current = (remainder << 8) | u64::from(product[i]);
        quotient[i] = (current / u64::from(divisor)) as u8;
        remainder = current % u64::from(divisor);
    }
    if quotient[32] != 0 {
        return [0xff; 32];
    }
    let mut out = [0u8; 32];
    out.copy_from_slice(&quotient[..32]);
    out
}

fn minimum_version(params: &NetworkParams, height: u32) -> i32 {
    if height >= params.bip65_height {
        4
    } else if height >= params.bip66_height {
        3
    } else if height >= params.bip34_height {
        2
    } else {
        1
    }
}

fn block_work(bits: u32, params: &NetworkParams) -> Option<ChainWork> {
    let target = compact_target(bits)?;
    if !target_leq(&target, &params.pow_limit) {
        return None;
    }
    // Bitcoin's per-block work is floor(2^256 / (target + 1)). Divide the
    // 257-bit numerator (one followed by 256 zero bits); supported network
    // pow limits guarantee the remainder shift below cannot overflow.
    let mut divisor = target;
    divisor.reverse();
    let mut carry = 1u16;
    for byte in divisor.iter_mut().rev() {
        let sum = u16::from(*byte) + carry;
        *byte = sum as u8;
        carry = sum >> 8;
        if carry == 0 {
            break;
        }
    }
    if carry != 0 {
        return None;
    }

    let mut quotient = [0u8; 32];
    let mut remainder = [0u8; 32];
    for bit in 0..257 {
        shift_be_left_one(&mut remainder);
        if bit == 0 {
            remainder[31] |= 1;
        }
        if be_ge(&remainder, &divisor) {
            be_sub(&mut remainder, &divisor);
            if bit == 0 {
                return None;
            }
            let quotient_bit = bit - 1;
            quotient[quotient_bit / 8] |= 1 << (7 - quotient_bit % 8);
        }
    }
    Some(ChainWork(quotient))
}

fn shift_be_left_one(bytes: &mut [u8; 32]) {
    let mut carry = 0u8;
    for byte in bytes.iter_mut().rev() {
        let next = *byte >> 7;
        *byte = (*byte << 1) | carry;
        carry = next;
    }
}

fn be_ge(a: &[u8; 32], b: &[u8; 32]) -> bool {
    a >= b
}

fn be_sub(a: &mut [u8; 32], b: &[u8; 32]) {
    let mut borrow = 0i16;
    for i in (0..32).rev() {
        let value = i16::from(a[i]) - i16::from(b[i]) - borrow;
        if value < 0 {
            a[i] = (value + 256) as u8;
            borrow = 1;
        } else {
            a[i] = value as u8;
            borrow = 0;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const POW_LIMIT_BITS: u32 = crate::TESTNET4.pow_limit_bits;
    const POW_LIMIT: [u8; 32] = crate::TESTNET4.pow_limit;
    const TEST_TIME: u64 = 2_000_000_000;

    fn mine_regtest_header(chain: &HeaderChain, marker: u8) -> BlockHeader {
        let time = chain.tip().header.time.saturating_add(600);
        let height = chain.tip().height + 1;
        let mut header = BlockHeader {
            version: 4,
            previous_block: chain.tip().hash,
            merkle_root: Hash256([marker; 32]),
            time,
            bits: chain.expected_bits(time, height).unwrap(),
            nonce: 0,
        };
        while !header.has_valid_proof_of_work_for(Network::Regtest) {
            header.nonce = header.nonce.wrapping_add(1);
            if header.nonce == 0 {
                header.merkle_root.0[0] = header.merkle_root.0[0].wrapping_add(1);
            }
        }
        header
    }

    fn append_regtest_headers(
        chain: &mut HeaderChain,
        count: usize,
        marker: u8,
    ) -> Vec<BlockHeader> {
        let mut headers = Vec::with_capacity(count);
        for offset in 0..count {
            let header = mine_regtest_header(chain, marker.wrapping_add(offset as u8));
            chain.append(header, TEST_TIME).unwrap();
            headers.push(header);
        }
        headers
    }

    fn trusted_regtest_headers(count: usize, marker: u8) -> Vec<BlockHeader> {
        let mut headers = Vec::with_capacity(count);
        let mut previous_hash = Hash256([marker ^ 0xff; 32]);
        let mut previous_time = 1_600_000_000;
        for offset in 0..count {
            let mut header = BlockHeader {
                version: 4,
                previous_block: previous_hash,
                merkle_root: Hash256([marker.wrapping_add(offset as u8); 32]),
                time: previous_time + 600,
                bits: Network::Regtest.params().pow_limit_bits,
                nonce: 0,
            };
            while !header.has_valid_proof_of_work_for(Network::Regtest) {
                header.nonce = header.nonce.wrapping_add(1);
                if header.nonce == 0 {
                    header.merkle_root.0[0] = header.merkle_root.0[0].wrapping_add(1);
                }
            }
            previous_hash = header.hash();
            previous_time = header.time;
            headers.push(header);
        }
        headers
    }

    #[test]
    fn compact_target_round_trips_testnet4_limit() {
        let easiest_bits_target = compact_target(POW_LIMIT_BITS).unwrap();
        assert!(target_leq(&easiest_bits_target, &POW_LIMIT));
        assert_eq!(target_compact(POW_LIMIT), POW_LIMIT_BITS);
        assert_eq!(
            &block_work(POW_LIMIT_BITS, Network::Testnet4.params())
                .unwrap()
                .0[27..],
            &[1, 0, 1, 0, 1]
        );
    }

    #[test]
    fn genesis_is_pinned_and_pow_valid() {
        let genesis = BlockHeader::testnet4_genesis();
        assert_eq!(
            genesis.hash().to_display_hex(),
            "00000000da84f2bafbbc53dee25a72ae507ff4914b867c565be350b0da8bf043"
        );
        assert!(genesis.has_valid_proof_of_work_for(Network::Testnet4));
        assert_eq!(HeaderChain::testnet4().unwrap().tip().height, 0);
    }

    #[test]
    fn public_testnet4_headers_one_and_two_validate() {
        // Public Testnet4 headers at heights 1 and 2, retrieved from the
        // mempool.space Testnet4 read-only block API.
        let header1 = BlockHeader::parse(&crate::hash::decode_hex(
            "0000002043f08bdab050e35b567c864b91f47f50ae725ae2de53bcfbbaf284da000000005c78b286f0d46ba2b8b104b6f7aec904fa0e93259e5637aaaac87d59b89d9c6160d63866ffff001da680f8ad",
        ).unwrap()).unwrap();
        let header2 = BlockHeader::parse(&crate::hash::decode_hex(
            "00000020283fb111e32c10bbfa2a9c66df8499900e886b282912625f6d2b981200000000499bbf7eabfd52fac213d9cb21e903ab423ef6eaae7f29d03583c025ec19daa16ed63866ffff001d5c3f5910",
        ).unwrap()).unwrap();
        let header3 = BlockHeader::parse(&crate::hash::decode_hex(
            "00000020536209f7548df276398c73dfc5ca00533c007465c3af5146911aed1f00000000cd73de2bcd44ed2da082b5ef2bf47cc14cf53e2ffc052319e05ffd5f04eb308fb7d63866ffff001d6858386c",
        ).unwrap()).unwrap();
        assert_eq!(
            header1.hash().to_display_hex(),
            "0000000012982b6d5f621229286b880e909984df669c2afabb102ce311b13f28"
        );
        assert_eq!(
            header2.hash().to_display_hex(),
            "000000001fed1a914651afc36574003c5300cac5df738c3976f28d54f7096253"
        );
        assert_eq!(
            header3.hash().to_display_hex(),
            "000000008ddb4258595f9d8079a0b83fdc2816c9e3511acc739c16f5bce14e56"
        );
        let chain = HeaderChain::from_headers(
            Network::Testnet4,
            &[BlockHeader::testnet4_genesis(), header1, header2, header3],
            2_000_000_000,
        )
        .unwrap();
        assert_eq!(chain.tip().height, 3);
        let mut trusted = HeaderChain::from_trusted_context(
            Network::Testnet4,
            0,
            &[BlockHeader::testnet4_genesis(), header1, header2],
            2_000_000_000,
        )
        .unwrap();
        assert_eq!(
            trusted.trust,
            HeaderTrust::TrustedSnapshot { first_height: 0 }
        );
        trusted.append(header3, 2_000_000_000).unwrap();
        assert_eq!(trusted.tip().height, 3);
    }

    #[test]
    fn testnet4_rejects_pre_activation_header_version() {
        let mut header = BlockHeader::testnet4_genesis();
        header.version = 3;
        header.previous_block = BlockHeader::testnet4_genesis().hash();
        header.time = BlockHeader::testnet4_genesis().time + 601;
        assert!(
            HeaderChain::testnet4()
                .unwrap()
                .append(header, 2_000_000_000)
                .is_err()
        );
    }

    #[test]
    fn mainnet_header_version_floor_follows_bip65_activation() {
        let params = Network::Mainnet.params();
        assert_eq!(minimum_version(params, params.bip66_height - 1), 2);
        assert_eq!(minimum_version(params, params.bip66_height), 3);
        assert_eq!(minimum_version(params, params.bip65_height - 1), 3);
        assert_eq!(minimum_version(params, params.bip65_height), 4);
        assert_eq!(minimum_version(params, params.csv_height - 1), 4);
        assert_eq!(minimum_version(params, params.csv_height), 4);
    }

    #[test]
    fn compact_target_rejects_negative_and_over_limit() {
        assert!(
            !BlockHeader {
                bits: 0x1d80ffff,
                ..BlockHeader::testnet4_genesis()
            }
            .has_valid_proof_of_work_for(Network::Testnet4)
        );
        let mut header = BlockHeader::testnet4_genesis();
        header.bits = 0x1e00ffff;
        assert!(!header.has_valid_proof_of_work_for(Network::Testnet4));
    }

    #[test]
    fn testnet4_bip94_retarget_uses_first_period_bits() {
        let mut entries = Vec::with_capacity(RETARGET_INTERVAL as usize);
        let base_bits = 0x1c00ffff;
        let first_time = 1_000;
        for height in 0..RETARGET_INTERVAL {
            let header = BlockHeader {
                version: 4,
                previous_block: Hash256::ZERO,
                merkle_root: Hash256::ZERO,
                time: if height == 0 {
                    first_time
                } else if height == RETARGET_INTERVAL - 1 {
                    first_time + TARGET_TIMESPAN
                } else {
                    first_time + height * 600
                },
                bits: if height == 0 {
                    base_bits
                } else {
                    POW_LIMIT_BITS
                },
                nonce: 0,
            };
            entries.push(HeaderEntry {
                height,
                hash: header.hash(),
                header,
                chainwork: ChainWork::ZERO,
            });
        }
        let chain = HeaderChain {
            entries,
            base_height: 0,
            network: Network::Testnet4,
            trust: HeaderTrust::GenesisValidated,
        };
        assert_eq!(
            chain
                .expected_bits(first_time + TARGET_TIMESPAN + 600, RETARGET_INTERVAL)
                .unwrap(),
            base_bits
        );
    }

    #[test]
    fn testnet4_minimum_difficulty_exception_and_backtrack() {
        let make = |height, time, bits| {
            let header = BlockHeader {
                version: 4,
                previous_block: Hash256::ZERO,
                merkle_root: Hash256::ZERO,
                time,
                bits,
                nonce: height,
            };
            HeaderEntry {
                height,
                header,
                hash: header.hash(),
                chainwork: ChainWork::ZERO,
            }
        };
        let chain = HeaderChain {
            entries: vec![
                make(0, 1_000, 0x1c00ffff),
                make(1, 2_000, POW_LIMIT_BITS),
                make(2, 4_000, POW_LIMIT_BITS),
            ],
            base_height: 0,
            network: Network::Testnet4,
            trust: HeaderTrust::GenesisValidated,
        };
        assert_eq!(chain.expected_bits(5_201, 3).unwrap(), POW_LIMIT_BITS);
        assert_eq!(chain.expected_bits(4_001, 3).unwrap(), 0x1c00ffff);
    }

    #[test]
    fn testnet4_bip94_timewarp_limit_is_enforced_at_2016_boundary() {
        let mut entries = Vec::with_capacity(RETARGET_INTERVAL as usize);
        for height in 0..RETARGET_INTERVAL {
            let header = BlockHeader {
                version: 4,
                previous_block: Hash256::ZERO,
                merkle_root: Hash256::ZERO,
                time: if height == RETARGET_INTERVAL - 1 {
                    5_000
                } else {
                    1_000
                },
                bits: POW_LIMIT_BITS,
                nonce: height,
            };
            entries.push(HeaderEntry {
                height,
                hash: header.hash(),
                header,
                chainwork: ChainWork::ZERO,
            });
        }
        let mut chain = HeaderChain {
            entries,
            base_height: 0,
            network: Network::Testnet4,
            trust: HeaderTrust::GenesisValidated,
        };
        let prev = chain.tip().header;
        let mut candidate = BlockHeader {
            version: 4,
            previous_block: chain.tip().hash,
            merkle_root: Hash256::ZERO,
            time: 4_399,
            bits: POW_LIMIT_BITS,
            nonce: 0,
        };
        assert_eq!(candidate.previous_block, prev.hash());
        assert!(matches!(
            chain.append(candidate, 2_000_000_000),
            Err(Error::InvalidData("BIP94 timewarp bound violated"))
        ));
        candidate.time = 4_400;
        assert!(chain.append(candidate, 2_000_000_000).is_err());
    }

    #[test]
    fn common_ancestor_candidate_preserves_prefix_and_selects_strictly_more_work() {
        let mut active = HeaderChain::for_network(Network::Regtest).unwrap();
        let common = append_regtest_headers(&mut active, 1, 10)[0];
        append_regtest_headers(&mut active, 2, 20);
        let original_tip = active.tip().hash;

        let mut branch_builder = active.fork_from_common_ancestor(1, &[], TEST_TIME).unwrap();
        assert_eq!(branch_builder.tip().hash, common.hash());
        let equal_suffix = append_regtest_headers(&mut branch_builder, 2, 30);
        let equal_candidate = active
            .fork_from_common_ancestor(1, &equal_suffix, TEST_TIME)
            .unwrap();
        assert_eq!(equal_candidate.at_height(1).unwrap().hash, common.hash());
        assert_ne!(
            equal_candidate.at_height(2).unwrap().hash,
            active.at_height(2).unwrap().hash
        );
        assert_eq!(equal_candidate.tip().chainwork, active.tip().chainwork);

        let mut unchanged = active.clone();
        assert!(!unchanged.adopt_if_more_work(equal_candidate).unwrap());
        assert_eq!(unchanged.tip().hash, original_tip);

        let mut longer_builder = active.fork_from_common_ancestor(1, &[], TEST_TIME).unwrap();
        let longer_suffix = append_regtest_headers(&mut longer_builder, 3, 40);
        let longer_candidate = active
            .fork_from_common_ancestor(1, &longer_suffix, TEST_TIME)
            .unwrap();
        assert!(unchanged.adopt_if_more_work(longer_candidate).unwrap());
        assert_eq!(unchanged.tip().height, 4);
        assert_ne!(unchanged.tip().hash, original_tip);
    }

    #[test]
    fn common_ancestor_candidate_with_less_work_is_not_adopted() {
        let mut active = HeaderChain::for_network(Network::Regtest).unwrap();
        append_regtest_headers(&mut active, 3, 50);
        let original_tip = active.tip().hash;

        let mut short_builder = active.fork_from_common_ancestor(1, &[], TEST_TIME).unwrap();
        let short_suffix = append_regtest_headers(&mut short_builder, 1, 60);
        let short_candidate = active
            .fork_from_common_ancestor(1, &short_suffix, TEST_TIME)
            .unwrap();

        assert!(!active.adopt_if_more_work(short_candidate).unwrap());
        assert_eq!(active.tip().hash, original_tip);
    }

    #[test]
    fn invalid_common_ancestor_candidate_leaves_active_chain_unchanged() {
        let mut active = HeaderChain::for_network(Network::Regtest).unwrap();
        append_regtest_headers(&mut active, 3, 70);
        let original_tip = active.tip().hash;
        let mut invalid = mine_regtest_header(&active, 80);
        invalid.previous_block = Hash256([0xa5; 32]);

        assert!(
            active
                .fork_from_common_ancestor(1, &[invalid], TEST_TIME)
                .is_err()
        );
        assert_eq!(active.tip().hash, original_tip);
    }

    #[test]
    fn trusted_context_reorg_requires_same_anchor_and_enough_mtp_history() {
        let first_height = 2_000;
        let local_headers = trusted_regtest_headers(22, 90);
        let alternate_headers = trusted_regtest_headers(23, 91);
        let mut local = HeaderChain::from_trusted_context(
            Network::Regtest,
            first_height,
            &local_headers,
            TEST_TIME,
        )
        .unwrap();
        let alternate = HeaderChain::from_trusted_context(
            Network::Regtest,
            first_height,
            &alternate_headers,
            TEST_TIME,
        )
        .unwrap();
        let local_tip = local.tip().hash;
        assert_ne!(
            local.at_height(first_height).unwrap().hash,
            alternate.at_height(first_height).unwrap().hash
        );
        assert!(local.adopt_if_more_work(alternate).is_err());
        assert_eq!(local.tip().hash, local_tip);

        // Ten known ancestors are insufficient for the first replacement
        // header's eleven-block median-time-past check.
        assert!(
            local
                .fork_from_common_ancestor(first_height + 9, &[], TEST_TIME)
                .is_err()
        );
        let prefix = local
            .fork_from_common_ancestor(first_height + 10, &[], TEST_TIME)
            .unwrap();
        let next = mine_regtest_header(&prefix, 120);
        assert!(
            local
                .fork_from_common_ancestor(first_height + 10, &[next], TEST_TIME)
                .is_ok()
        );
    }
}
