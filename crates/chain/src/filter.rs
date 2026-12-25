//! BIP157 filter-header and BIP158 basic compact-filter primitives.
//! Filter bytes are not trusted until their filter hash is committed into a
//! filter-header chain anchored to a trusted checkpoint.

use crate::{Error, Hash256, Result, hash::sha256d, headers::HeaderEntry};
use siphasher::sip::SipHasher24;
use std::hash::Hasher;

pub const BASIC_FILTER_TYPE: u8 = 0;
pub const BASIC_FILTER_P: u8 = 19;
pub const BASIC_FILTER_M: u64 = 784_931;
const MAX_FILTER_ELEMENTS: u64 = 1_000_000;
const MAX_FILTER_BYTES: usize = 2_000_000;

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct BasicFilter {
    block_hash: Hash256,
    n: u64,
    encoded: Vec<u8>,
    bit_offset: usize,
}

impl BasicFilter {
    /// Parses the BIP158 basic filter serialization, including canonical CompactSize.
    pub fn parse(block_hash: Hash256, bytes: &[u8]) -> Result<Self> {
        if bytes.len() > MAX_FILTER_BYTES {
            return Err(Error::InvalidData(
                "compact filter exceeds local size limit",
            ));
        }
        let (n, prefix_len) = decode_compact_size(bytes)?;
        if n > MAX_FILTER_ELEMENTS {
            return Err(Error::InvalidData(
                "compact filter element count exceeds limit",
            ));
        }
        let encoded_bits = bytes.len().saturating_sub(prefix_len).saturating_mul(8);
        if n > (encoded_bits / usize::from(BASIC_FILTER_P + 1)) as u64 {
            return Err(Error::InvalidData(
                "compact filter count exceeds remaining bits",
            ));
        }
        if n == 0 && prefix_len != bytes.len() {
            return Err(Error::InvalidData("empty compact filter has trailing data"));
        }
        let filter = Self {
            block_hash,
            n,
            encoded: bytes.to_vec(),
            bit_offset: prefix_len * 8,
        };
        filter.validate_stream()?;
        Ok(filter)
    }

    /// Builds a canonical BIP158 basic filter from a block hash and unique script elements.
    /// Callers must supply all spendable output scripts and spent prevout scripts.
    pub fn build(block_hash: Hash256, elements: &[Vec<u8>]) -> Result<Self> {
        let mut unique = elements.to_vec();
        unique.sort_unstable();
        unique.dedup();
        if unique.len() as u64 > MAX_FILTER_ELEMENTS {
            return Err(Error::InvalidData("too many compact filter elements"));
        }
        let n = unique.len() as u64;
        let mut mapped = if n == 0 {
            Vec::new()
        } else {
            let range = n.checked_mul(BASIC_FILTER_M).ok_or(Error::Overflow)?;
            unique
                .iter()
                .map(|element| hash_to_range(block_hash, element, range))
                .collect::<Vec<_>>()
        };
        mapped.sort_unstable();
        let mut bytes = Vec::new();
        encode_compact_size(n, &mut bytes);
        let mut writer = BitWriter::default();
        let mut previous = 0u64;
        for value in mapped {
            let delta = value - previous;
            previous = value;
            let quotient = delta >> BASIC_FILTER_P;
            let remainder = delta & ((1 << BASIC_FILTER_P) - 1);
            for _ in 0..quotient {
                writer.bit(true);
            }
            writer.bit(false);
            writer.bits(remainder, BASIC_FILTER_P);
        }
        writer.finish(&mut bytes);
        Self::parse(block_hash, &bytes)
    }

    pub const fn block_hash(&self) -> Hash256 {
        self.block_hash
    }
    pub const fn element_count(&self) -> u64 {
        self.n
    }
    pub fn as_bytes(&self) -> &[u8] {
        &self.encoded
    }
    pub fn filter_hash(&self) -> Hash256 {
        sha256d(&self.encoded)
    }

    /// Tests whether any supplied element is in this filter.
    pub fn match_any<'a>(&self, elements: impl IntoIterator<Item = &'a [u8]>) -> Result<bool> {
        if self.n == 0 {
            return Ok(false);
        }
        let range = self.n.checked_mul(BASIC_FILTER_M).ok_or(Error::Overflow)?;
        let mut targets = elements
            .into_iter()
            .map(|element| hash_to_range(self.block_hash, element, range))
            .collect::<Vec<_>>();
        if targets.is_empty() {
            return Ok(false);
        }
        targets.sort_unstable();
        targets.dedup();
        let values = self.decode_values()?;
        let mut filter_index = 0usize;
        let mut target_index = 0usize;
        while filter_index < values.len() && target_index < targets.len() {
            match values[filter_index].cmp(&targets[target_index]) {
                std::cmp::Ordering::Equal => return Ok(true),
                std::cmp::Ordering::Less => filter_index += 1,
                std::cmp::Ordering::Greater => target_index += 1,
            }
        }
        Ok(false)
    }

    fn decode_values(&self) -> Result<Vec<u64>> {
        let mut reader = BitReader {
            bytes: &self.encoded,
            offset: self.bit_offset,
        };
        let mut values = Vec::with_capacity(self.n as usize);
        let mut last = 0u64;
        for _ in 0..self.n {
            let quotient = reader.unary_ones(MAX_FILTER_ELEMENTS)?;
            let remainder = reader.bits(BASIC_FILTER_P)?;
            let delta = quotient
                .checked_shl(BASIC_FILTER_P.into())
                .ok_or(Error::Overflow)?
                | remainder;
            last = last.checked_add(delta).ok_or(Error::Overflow)?;
            let limit = self.n.checked_mul(BASIC_FILTER_M).ok_or(Error::Overflow)?;
            if last >= limit {
                return Err(Error::InvalidData(
                    "compact filter value exceeds mapped range",
                ));
            }
            values.push(last);
        }
        reader.ensure_zero_padding()?;
        Ok(values)
    }

    fn validate_stream(&self) -> Result<()> {
        self.decode_values().map(|_| ())
    }
}

#[derive(Clone, Debug)]
pub struct FilterHeaderChain {
    network: crate::Network,
    last_height: Option<u32>,
    last_block_hash: Hash256,
    last_filter_header: Hash256,
}

impl Default for FilterHeaderChain {
    fn default() -> Self {
        Self::new()
    }
}

impl FilterHeaderChain {
    /// Starts at the selected network's genesis with the protocol's all-zero
    /// previous filter header.
    pub fn new() -> Self {
        Self::for_network(crate::Network::active())
    }

    pub fn for_network(network: crate::Network) -> Self {
        Self {
            network,
            last_height: None,
            last_block_hash: Hash256::ZERO,
            last_filter_header: Hash256::ZERO,
        }
    }

    pub fn network(&self) -> crate::Network {
        self.network
    }

    /// Starts from an explicitly trusted BIP157 checkpoint. The trust source
    /// must be managed by the caller; subsequent links are checked locally.
    pub fn from_trusted_checkpoint(
        height: u32,
        block_hash: Hash256,
        filter_header: Hash256,
    ) -> Self {
        Self::from_trusted_checkpoint_for(
            crate::Network::active(),
            height,
            block_hash,
            filter_header,
        )
    }

    pub fn from_trusted_checkpoint_for(
        network: crate::Network,
        height: u32,
        block_hash: Hash256,
        filter_header: Hash256,
    ) -> Self {
        Self {
            network,
            last_height: Some(height),
            last_block_hash: block_hash,
            last_filter_header: filter_header,
        }
    }

    pub const fn tip(&self) -> Option<(u32, Hash256, Hash256)> {
        match self.last_height {
            Some(height) => Some((height, self.last_block_hash, self.last_filter_header)),
            None => None,
        }
    }

    /// Verifies and appends a filter commitment for a locally verified block header.
    pub fn append(
        &mut self,
        block: &HeaderEntry,
        filter_hash: Hash256,
        claimed_header: Hash256,
    ) -> Result<Hash256> {
        let expected_height = self
            .last_height
            .map_or(0, |height| height.saturating_add(1));
        if block.height != expected_height {
            return Err(Error::InvalidData("filter header height is not contiguous"));
        }
        if block.header.previous_block != self.last_block_hash && block.height != 0 {
            return Err(Error::InvalidData(
                "filter header block does not extend prior filter-chain block",
            ));
        }
        if block.height == 0 && block.hash != self.network.params().genesis_hash {
            return Err(Error::InvalidData(
                "filter chain does not start at selected network genesis",
            ));
        }
        let computed = filter_header(filter_hash, self.last_filter_header);
        if computed != claimed_header {
            return Err(Error::InvalidData(
                "BIP157 filter-header commitment mismatch",
            ));
        }
        self.last_height = Some(block.height);
        self.last_block_hash = block.hash;
        self.last_filter_header = computed;
        Ok(computed)
    }
}

pub fn filter_header(filter_hash: Hash256, previous_filter_header: Hash256) -> Hash256 {
    let mut preimage = [0u8; 64];
    preimage[..32].copy_from_slice(&filter_hash.0);
    preimage[32..].copy_from_slice(&previous_filter_header.0);
    sha256d(&preimage)
}

fn hash_to_range(block_hash: Hash256, element: &[u8], range: u64) -> u64 {
    let k0 = u64::from_le_bytes(block_hash.0[..8].try_into().expect("fixed hash length"));
    let k1 = u64::from_le_bytes(block_hash.0[8..16].try_into().expect("fixed hash length"));
    let mut sip = SipHasher24::new_with_keys(k0, k1);
    sip.write(element);
    ((u128::from(sip.finish()) * u128::from(range)) >> 64) as u64
}

fn decode_compact_size(bytes: &[u8]) -> Result<(u64, usize)> {
    let Some(prefix) = bytes.first().copied() else {
        return Err(Error::InvalidData("compact filter lacks element count"));
    };
    match prefix {
        0..=0xfc => Ok((u64::from(prefix), 1)),
        0xfd => {
            let value = u16::from_le_bytes(
                bytes
                    .get(1..3)
                    .ok_or(Error::InvalidData("truncated filter count"))?
                    .try_into()
                    .map_err(|_| Error::InvalidData("truncated filter count"))?,
            ) as u64;
            if value < 0xfd {
                return Err(Error::InvalidData("noncanonical compact filter count"));
            }
            Ok((value, 3))
        }
        0xfe => {
            let value = u32::from_le_bytes(
                bytes
                    .get(1..5)
                    .ok_or(Error::InvalidData("truncated filter count"))?
                    .try_into()
                    .map_err(|_| Error::InvalidData("truncated filter count"))?,
            ) as u64;
            if value <= 0xffff {
                return Err(Error::InvalidData("noncanonical compact filter count"));
            }
            Ok((value, 5))
        }
        0xff => {
            let value = u64::from_le_bytes(
                bytes
                    .get(1..9)
                    .ok_or(Error::InvalidData("truncated filter count"))?
                    .try_into()
                    .map_err(|_| Error::InvalidData("truncated filter count"))?,
            );
            if value <= 0xffff_ffff {
                return Err(Error::InvalidData("noncanonical compact filter count"));
            }
            Ok((value, 9))
        }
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

#[derive(Default)]
struct BitWriter {
    bytes: Vec<u8>,
    offset: u8,
}

impl BitWriter {
    fn bit(&mut self, value: bool) {
        if self.offset == 0 {
            self.bytes.push(0);
        }
        if value {
            let last = self.bytes.len() - 1;
            self.bytes[last] |= 1 << (7 - self.offset);
        }
        self.offset = (self.offset + 1) % 8;
    }
    fn bits(&mut self, value: u64, count: u8) {
        for shift in (0..count).rev() {
            self.bit(value & (1u64 << shift) != 0);
        }
    }
    fn finish(self, out: &mut Vec<u8>) {
        out.extend_from_slice(&self.bytes);
    }
}

struct BitReader<'a> {
    bytes: &'a [u8],
    offset: usize,
}

impl BitReader<'_> {
    fn bit(&mut self) -> Result<bool> {
        let byte = *self
            .bytes
            .get(self.offset / 8)
            .ok_or(Error::InvalidData("truncated Golomb-Rice filter"))?;
        let bit = byte & (1 << (7 - self.offset % 8)) != 0;
        self.offset += 1;
        Ok(bit)
    }
    fn unary_ones(&mut self, max: u64) -> Result<u64> {
        let mut value = 0u64;
        while self.bit()? {
            value += 1;
            if value > max {
                return Err(Error::InvalidData("Golomb-Rice quotient exceeds limit"));
            }
        }
        Ok(value)
    }
    fn bits(&mut self, count: u8) -> Result<u64> {
        let mut value = 0u64;
        for _ in 0..count {
            value = (value << 1) | u64::from(self.bit()?);
        }
        Ok(value)
    }
    fn ensure_zero_padding(&self) -> Result<()> {
        let used = self.offset;
        if used > self.bytes.len() * 8 || self.bytes.len() * 8 - used >= 8 {
            return Err(Error::InvalidData(
                "compact filter has extra trailing bytes",
            ));
        }
        for bit in used..self.bytes.len() * 8 {
            if self.bytes[bit / 8] & (1 << (7 - bit % 8)) != 0 {
                return Err(Error::InvalidData("compact filter has nonzero padding"));
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn basic_filter_roundtrips_and_matches() {
        let block = Hash256([7; 32]);
        let elements = vec![
            b"script-a".to_vec(),
            b"script-b".to_vec(),
            b"script-a".to_vec(),
        ];
        let filter = BasicFilter::build(block, &elements).unwrap();
        assert_eq!(filter.element_count(), 2);
        assert!(filter.match_any([&b"script-b"[..]]).unwrap());
        assert!(!filter.match_any([&b"absent"[..]]).unwrap());
        assert_eq!(
            BasicFilter::parse(block, filter.as_bytes()).unwrap(),
            filter
        );
    }

    #[test]
    fn rejects_truncated_and_noncanonical_filters() {
        assert!(BasicFilter::parse(Hash256::ZERO, &[]).is_err());
        assert!(BasicFilter::parse(Hash256::ZERO, &[0xfd, 0, 0]).is_err());
    }

    #[test]
    fn filter_header_uses_wire_order_and_previous_commitment() {
        let first = filter_header(Hash256([1; 32]), Hash256::ZERO);
        assert_ne!(first, Hash256::ZERO);
        assert_ne!(filter_header(Hash256([1; 32]), first), first);
    }

    #[test]
    fn matches_official_bip158_genesis_filter_vector() {
        // BIP158 testnet-19.json row for the Bitcoin genesis block.
        let block_hash = Hash256::from_display_hex(
            "000000000933ea01ad0ee984209779baaec3ced90fa3f408719526f8d77f4943",
        )
        .unwrap();
        let script = crate::hash::decode_hex(
            "4104678afdb0fe5548271967f1a67130b7105cd6a828e03909a67962e0ea1f61deb649f6bc3f4cef38c4f35504e51ec112de5c384df7ba0b8d578a4c702b6bf11d5fac",
        ).unwrap();
        let encoded = crate::hash::decode_hex("019dfca8").unwrap();
        let filter = BasicFilter::parse(block_hash, &encoded).unwrap();
        assert!(filter.match_any([script.as_slice()]).unwrap());
        assert_eq!(
            BasicFilter::build(block_hash, &[script])
                .unwrap()
                .as_bytes(),
            encoded
        );
        assert_eq!(
            filter_header(filter.filter_hash(), Hash256::ZERO).to_display_hex(),
            "21584579b7eb08997773e5aeff3a7f932700042d0ed2a6129012b7d7ae81b750",
        );
    }
}
