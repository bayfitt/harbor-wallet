//! A deliberate trust boundary for skipping historical Bitcoin validation.
//! A separately authenticated public key signs the history commitment. Never
//! label the signed base independently verified, even after extending its tip.
#![forbid(unsafe_code)]
use chain::{
    Hash256, Network,
    headers::{BlockHeader, HeaderChain},
};
use k256::ecdsa::{
    Signature, SigningKey, VerifyingKey,
    signature::hazmat::{PrehashSigner, PrehashVerifier},
};
use rustreexo::{node_hash::BitcoinNodeHash, stump::Stump};
use sha2::{Digest, Sha256};
use std::io::{self, Read};
use thiserror::Error;

pub mod coins;
pub use coins::CoinFile;
pub const MAX_FILE: usize = 168 * 1024;
const MAGIC: &[u8; 8] = &harbor_net::file_magic(*b"HBR4\x01\x00\x00\x00", 3);
const DOMAIN: &[u8] = harbor_net::scoped!("Harbor/", "/Checkpoint/v1\0").as_bytes();
const WEEK: u64 = 7 * 24 * 3600;
const CLOCK_SKEW: u64 = 600;
const MAX_STUMP: usize = 16 + 63 * 33;
const MAX_HEIGHT: u32 = 10_000_000;
const FLAG_FILTER: u8 = 1;
const FLAG_STUMP: u8 = 2;
const FLAG_COINS: u8 = 4;

#[derive(Debug, Error)]
pub enum Error {
    #[error("Malformed or oversized checkpoint")]
    Format,
    #[error("Provide the signer's 33-byte compressed public key from a separate trusted channel")]
    Key,
    #[error("Invalid checkpoint signature or wrong signer")]
    Signature,
    #[error("The checkpoint belongs to a different Bitcoin network")]
    Network,
    #[error("Checkpoint expired or dated in the future. Check the device clock.")]
    Clock,
    #[error("This checkpoint cannot replace existing progress")]
    Rollback,
    #[error("The checkpoint conflicts with previously verified headers")]
    Fork,
    #[error("Invalid accumulator state")]
    Stump,
    #[error("Snapshot UTXO stream is invalid or does not match the signed manifest")]
    Coins,
    #[error("Invalid header context")]
    Headers,
    #[error("Cannot read or write checkpoint data")]
    Io(#[from] io::Error),
}
pub type Result<T> = std::result::Result<T, Error>;

#[derive(Debug, Clone, Default)]
pub struct Commitments {
    /// BIP157 filter header at the signed tip, in Bitcoin wire byte order.
    pub filter: Option<Hash256>,
    /// Optional rustreexo Stump. This commitment requires the same leaf format
    /// and an external source of proofs for later blocks.
    pub stump: Option<Stump>,
    /// Signed digest of the associated portable UTXO stream.
    pub coins: Option<CoinFile>,
}

#[derive(Debug, Clone)]
pub struct Checkpoint {
    signer: VerifyingKey,
    issued: u64,
    chain: HeaderChain,
    commitments: Commitments,
    id: [u8; 32],
}
impl Checkpoint {
    pub fn signer(&self) -> String {
        public(&self.signer)
    }
    pub fn issued(&self) -> u64 {
        self.issued
    }
    pub fn height(&self) -> u32 {
        self.chain.tip().height
    }
    pub fn tip(&self) -> Hash256 {
        self.chain.tip().hash
    }
    pub fn chain(&self) -> &HeaderChain {
        &self.chain
    }
    pub fn commitments(&self) -> &Commitments {
        &self.commitments
    }
    pub fn id(&self) -> [u8; 32] {
        self.id
    }
}

pub fn parse_public(text: &str) -> Result<VerifyingKey> {
    let mut wire = [0u8; 33];
    hex::decode_to_slice(text.trim(), &mut wire).map_err(|_| Error::Key)?;
    VerifyingKey::from_sec1_bytes(&wire).map_err(|_| Error::Key)
}
pub fn public(key: &VerifyingKey) -> String {
    hex::encode(key.to_sec1_point(true).as_bytes())
}
fn digest(payload: &[u8]) -> [u8; 32] {
    Sha256::new()
        .chain_update(DOMAIN)
        .chain_update(payload)
        .finalize()
        .into()
}
pub fn context_start(height: u32) -> u32 {
    (height - height % 2016).saturating_sub(11)
}

/// The producing node has already checked the headers through the given tip.
/// The signer vouches for filter and UTXO commitments, which Bitcoin headers
/// do not authenticate. Never sign an untrusted third party's commitments.
pub fn issue(key: &SigningKey, chain: &HeaderChain, c: &Commitments, now: u64) -> Result<Vec<u8>> {
    let height = chain.tip().height;
    if height > MAX_HEIGHT {
        return Err(Error::Headers);
    }
    let mut buf = Vec::with_capacity(MAX_FILE);
    buf.extend(MAGIC);
    buf.extend(Network::active().params().genesis_hash.0);
    buf.extend(now.to_le_bytes());
    buf.extend(height.to_le_bytes());
    buf.push(
        (u8::from(c.filter.is_some()) * FLAG_FILTER)
            | (u8::from(c.stump.is_some()) * FLAG_STUMP)
            | (u8::from(c.coins.is_some()) * FLAG_COINS),
    );
    for h in context_start(height)..=height {
        buf.extend(chain.at_height(h).ok_or(Error::Headers)?.header.serialize());
    }
    if let Some(filter) = c.filter {
        buf.extend(filter.0);
    }
    if let Some(s) = &c.stump {
        if s.roots.len() > 63 {
            return Err(Error::Stump);
        }
        let mut v = Vec::new();
        s.serialize(&mut v).map_err(|_| Error::Stump)?;
        parse_stump(&v)?;
        buf.extend((v.len() as u16).to_le_bytes());
        buf.extend(v);
    }
    if let Some(f) = &c.coins {
        f.check()?;
        buf.extend(f.count.to_le_bytes());
        buf.extend(f.length.to_le_bytes());
        buf.extend(f.digest);
    }
    if buf.len() + 64 > MAX_FILE {
        return Err(Error::Format);
    }
    let sig: Signature = key
        .sign_prehash(&digest(&buf))
        .map_err(|_| Error::Signature)?;
    buf.extend(sig.normalize_s().to_bytes());
    Ok(buf)
}

pub fn parse_stump(mut wire: &[u8]) -> Result<Stump> {
    if !(16..=MAX_STUMP).contains(&wire.len()) {
        return Err(Error::Stump);
    }
    let stump = Stump::deserialize(&mut wire).map_err(|_| Error::Stump)?;
    if !wire.is_empty()
        || stump.roots.len() != stump.leaves.count_ones() as usize
        || stump
            .roots
            .iter()
            .any(|x| matches!(x, BitcoinNodeHash::Placeholder))
    {
        return Err(Error::Stump);
    }
    Ok(stump)
}

fn read<const N: usize>(input: &mut &[u8]) -> Result<[u8; N]> {
    let mut bytes = [0; N];
    input.read_exact(&mut bytes).map_err(|_| Error::Format)?;
    Ok(bytes)
}

/// Initial import only. A floor protects local scan progress, and a known
/// overlapping local header prevents re-pinning a conflicting chain.
pub fn verify(
    bytes: &[u8],
    pinned: &VerifyingKey,
    now: u64,
    floor: Option<(u32, Hash256)>,
) -> Result<Checkpoint> {
    let cp = authenticate(bytes, pinned, now)?;
    if cp.issued > now.saturating_add(CLOCK_SKEW) || now.saturating_sub(cp.issued) > WEEK {
        return Err(Error::Clock);
    }
    if let Some((height, hash)) = floor {
        if cp.height() <= height {
            return Err(Error::Rollback);
        }
        if cp.chain.at_height(height).is_some_and(|e| e.hash != hash) {
            return Err(Error::Fork);
        }
    }
    Ok(cp)
}
/// Later re-open of the *same* user-approved file. The digest must have been
/// persisted at import time in authenticated local storage.
pub fn reopen(
    bytes: &[u8],
    pinned: &VerifyingKey,
    accepted_id: [u8; 32],
    now: u64,
) -> Result<Checkpoint> {
    let cp = authenticate(bytes, pinned, now)?;
    if accepted_id != cp.id {
        return Err(Error::Rollback);
    }
    Ok(cp)
}

fn authenticate(bytes: &[u8], pinned: &VerifyingKey, now: u64) -> Result<Checkpoint> {
    if !(53 + 80 + 64..=MAX_FILE).contains(&bytes.len()) {
        return Err(Error::Format);
    }
    let (payload, signature) = bytes.split_at(bytes.len() - 64);
    let mut body = payload;
    if &read::<8>(&mut body)? != MAGIC {
        return Err(Error::Format);
    }
    if read::<32>(&mut body)? != Network::active().params().genesis_hash.0 {
        return Err(Error::Network);
    }
    let id = digest(payload);
    let sig = Signature::from_slice(signature).map_err(|_| Error::Signature)?;
    if !wallet_policy::canonical_signature_s(signature) || sig.normalize_s() != sig {
        return Err(Error::Signature);
    }
    pinned
        .verify_prehash(&id, &sig)
        .map_err(|_| Error::Signature)?;
    let issued = u64::from_le_bytes(read(&mut body)?);
    let height = u32::from_le_bytes(read(&mut body)?);
    if height > MAX_HEIGHT {
        return Err(Error::Headers);
    }
    let [flags] = read(&mut body)?;
    if flags & !(FLAG_FILTER | FLAG_STUMP | FLAG_COINS) != 0 {
        return Err(Error::Format);
    }
    let begin = context_start(height);
    let mut headers = Vec::with_capacity((height - begin + 1) as usize);
    for _ in begin..=height {
        headers.push(BlockHeader::parse(&read::<80>(&mut body)?).map_err(|_| Error::Headers)?);
    }
    let chain = HeaderChain::from_trusted_context(Network::active(), begin, &headers, now)
        .map_err(|_| Error::Headers)?;
    if chain.tip().height != height {
        return Err(Error::Headers);
    }
    let filter = if flags & FLAG_FILTER != 0 {
        Some(Hash256(read(&mut body)?))
    } else {
        None
    };
    let stump = if flags & FLAG_STUMP != 0 {
        let len = u16::from_le_bytes(read(&mut body)?) as usize;
        let (stump, rest) = body.split_at_checked(len).ok_or(Error::Format)?;
        body = rest;
        Some(parse_stump(stump)?)
    } else {
        None
    };
    let coins = if flags & FLAG_COINS != 0 {
        let f = CoinFile {
            count: u64::from_le_bytes(read(&mut body)?),
            length: u64::from_le_bytes(read(&mut body)?),
            digest: read(&mut body)?,
        };
        f.check()?;
        Some(f)
    } else {
        None
    };
    if !body.is_empty() {
        return Err(Error::Format);
    }
    Ok(Checkpoint {
        signer: *pinned,
        issued,
        chain,
        commitments: Commitments {
            filter,
            stump,
            coins,
        },
        id,
    })
}
