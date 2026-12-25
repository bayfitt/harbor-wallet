//! Fixed-width lengths are checked against both the byte budget and remaining
//! input before allocating. Evidence contains no xpub, address or wallet tag.
use super::{Coin, Error, Hash256, HeaderChain, MAX_HASHES, MAX_INPUTS, Origin, Result, State};
use sha2::{Digest, Sha256};

pub const MAX_EVIDENCE: usize = 16 * 1024 * 1024;
const FRAME: &[u8; 8] = &harbor_net::file_magic(*b"HBR4UP01", 3);
const LOCAL: &[u8; 8] = &harbor_net::file_magic(*b"HBR4US01", 3);
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Evidence {
    pub(super) height: u32,
    pub(super) block: Hash256,
    pub(super) targets: Vec<u64>,
    pub(super) coins: Vec<Coin>,
    pub(super) hashes: Vec<[u8; 32]>,
}
fn take<const N: usize>(input: &mut &[u8]) -> Result<[u8; N]> {
    let (bytes, rest) = input.split_first_chunk::<N>().ok_or(Error::Format)?;
    *input = rest;
    Ok(*bytes)
}
impl Evidence {
    pub fn height(&self) -> u32 {
        self.height
    }
    pub fn block(&self) -> Hash256 {
        self.block
    }
    pub fn previous_outputs(&self) -> usize {
        self.coins.len()
    }
    /// Scripts for the external previous outputs in block-input order.
    /// BIP158 filter construction needs these alongside same-block outputs.
    pub fn previous_output_scripts(&self) -> impl ExactSizeIterator<Item = &[u8]> + '_ {
        self.coins.iter().map(|coin| coin.script_pubkey.as_slice())
    }
    pub fn encode(&self) -> Result<Vec<u8>> {
        if self.height == 0
            || self.targets.len() != self.coins.len()
            || self.targets.len() > MAX_INPUTS
            || self.hashes.len() > MAX_HASHES
        {
            return Err(Error::Format);
        }
        let mut bytes = FRAME.to_vec();
        bytes.extend(self.height.to_le_bytes());
        bytes.extend(self.block.0);
        bytes.extend((self.targets.len() as u32).to_le_bytes());
        bytes.extend((self.hashes.len() as u32).to_le_bytes());
        for (&target, coin) in self.targets.iter().zip(&self.coins) {
            if coin.creation_height == 0
                || coin.creation_height >= self.height
                || coin.creation_height > u32::MAX / 2
                || coin.value_sats > super::MAX_MONEY
                || coin.script_pubkey.len() > 10_000
                || bytes.len() > MAX_EVIDENCE
            {
                return Err(Error::Format);
            }
            bytes.extend(target.to_le_bytes());
            bytes.extend(((coin.creation_height << 1) | u32::from(coin.is_coinbase)).to_le_bytes());
            bytes.extend(coin.value_sats.to_le_bytes());
            bytes.extend((coin.script_pubkey.len() as u16).to_le_bytes());
            bytes.extend(&coin.script_pubkey);
        }
        if bytes.len() + self.hashes.len() * 32 > MAX_EVIDENCE {
            return Err(Error::Format);
        }
        for hash in &self.hashes {
            bytes.extend(hash)
        }
        Ok(bytes)
    }
    pub fn parse(mut input: &[u8]) -> Result<Self> {
        if input.len() > MAX_EVIDENCE || take::<8>(&mut input)? != *FRAME {
            return Err(Error::Format);
        }
        let height = u32::from_le_bytes(take(&mut input)?);
        let block = Hash256(take(&mut input)?);
        let count = u32::from_le_bytes(take(&mut input)?) as usize;
        let siblings = u32::from_le_bytes(take(&mut input)?) as usize;
        if height == 0
            || count > MAX_INPUTS
            || siblings > MAX_HASHES
            || count * 22 + siblings * 32 > input.len()
            || (count == 0 && siblings != 0)
        {
            return Err(Error::Format);
        }
        let mut targets = Vec::with_capacity(count);
        let mut coins = Vec::with_capacity(count);
        for _ in 0..count {
            targets.push(u64::from_le_bytes(take(&mut input)?));
            let code = u32::from_le_bytes(take(&mut input)?);
            let value_sats = u64::from_le_bytes(take(&mut input)?);
            let length = usize::from(u16::from_le_bytes(take(&mut input)?));
            if code >> 1 == 0
                || code >> 1 >= height
                || value_sats > super::MAX_MONEY
                || length > 10000
                || length > input.len()
            {
                return Err(Error::Format);
            }
            coins.push(Coin {
                value_sats,
                creation_height: code >> 1,
                is_coinbase: code & 1 != 0,
                script_pubkey: input[..length].to_vec(),
            });
            input = &input[length..];
        }
        if input.len() != siblings * 32 {
            return Err(Error::Format);
        }
        let mut hashes = Vec::with_capacity(siblings);
        for _ in 0..siblings {
            hashes.push(take(&mut input)?)
        }
        Ok(Self {
            height,
            block,
            targets,
            coins,
            hashes,
        })
    }
}
impl State {
    /// Local application storage. The checksum detects torn writes only.
    /// Imported third-party data must go through a signed checkpoint.
    pub fn save_local(&self) -> Result<Vec<u8>> {
        let mut out = LOCAL.to_vec();
        match self.origin {
            Origin::Genesis => out.push(0),
            Origin::Pinned { height, id } => {
                out.push(1);
                out.extend(height.to_le_bytes());
                out.extend(id);
            }
        }
        out.extend(self.height.to_le_bytes());
        out.extend(self.tip.0);
        out.extend(self.stump_bytes()?);
        let digest = Sha256::digest(&out);
        out.extend(digest);
        Ok(out)
    }
    pub fn resume_local(wire: &[u8], headers: &HeaderChain, expected: &Origin) -> Result<Self> {
        if !(93..=4096).contains(&wire.len()) {
            return Err(Error::Storage);
        }
        let (mut input, hash) = wire.split_at(wire.len() - 32);
        if Sha256::digest(input)[..] != *hash || take::<8>(&mut input)? != *LOCAL {
            return Err(Error::Storage);
        }
        let origin = match take::<1>(&mut input)? {
            [0] => Origin::Genesis,
            [1] => Origin::Pinned {
                height: u32::from_le_bytes(take(&mut input)?),
                id: take(&mut input)?,
            },
            _ => return Err(Error::Storage),
        };
        let height = u32::from_le_bytes(take(&mut input)?);
        let tip = Hash256(take(&mut input)?);
        let stump = bootstrap::parse_stump(input).map_err(|_| Error::Storage)?;
        let s = State {
            height,
            tip,
            origin,
            stump,
        };
        if s.origin() != expected
            || (height == 0 && s != State::genesis())
            || matches!(s.origin,Origin::Pinned{height:base,..} if base>height)
        {
            return Err(Error::History);
        }
        s.check_header(headers)?;
        Ok(s)
    }
}
