//! Public-only BCR crypto-hdkey and crypto-output for native, sorted multisig.
//! A different script, an unknown derivation suffix or a private key is never
//! reinterpreted as one of our spending policies. Labels carry no authority.
use super::*;
use minicbor::{Decoder, Encoder, data::Tag};
use multisig::Policy;
use wallet_keys::ElectrumMultisigAccount as Account;
const WSH: u64 = 401;
const SORTED: u64 = 407;
const COSIGNER: u64 = 410;
const HDKEY: u64 = 303;
const PATH: u64 = 304;
const COIN: u64 = 305;
const OUTPUT: u64 = 308;
type Writer = Encoder<Vec<u8>>;

fn write_key(e: &mut Writer, a: &Account) -> Option<()> {
    let x = bs58::decode(a.account_xpub())
        .with_check(None)
        .into_vec()
        .ok()?;
    if x.len() != 78 || x[..4] != harbor_net::XPUB {
        return None;
    }
    let path = a.derivation_path();
    e.map(6)
        .ok()?
        .u8(2)
        .ok()?
        .bool(false)
        .ok()?
        .u8(3)
        .ok()?
        .bytes(&x[45..])
        .ok()?
        .u8(4)
        .ok()?
        .bytes(&x[13..45])
        .ok()?
        .u8(5)
        .ok()?
        .tag(Tag::new(COIN))
        .ok()?
        .map(2)
        .ok()?
        .u8(1)
        .ok()?
        .u8(0)
        .ok()?
        .u8(2)
        .ok()?
        .u32(harbor_net::COIN_TYPE)
        .ok()?
        .u8(6)
        .ok()?
        .tag(Tag::new(PATH))
        .ok()?
        .map(3)
        .ok()?
        .u8(1)
        .ok()?
        .array(2 * path.len() as u64)
        .ok()?;
    for &n in path {
        e.u32(n & 0x7fff_ffff).ok()?.bool(n >> 31 == 1).ok()?;
    }
    e.u8(2)
        .ok()?
        .u32(u32::from_be_bytes(a.fingerprint()))
        .ok()?
        .u8(3)
        .ok()?
        .u8(path.len() as u8)
        .ok()?
        .u8(8)
        .ok()?
        .u32(u32::from_be_bytes(x[5..9].try_into().ok()?))
        .ok()?;
    Some(())
}
pub(super) fn policy(p: &Policy) -> Option<Vec<u8>> {
    let mut e = Writer::new(Vec::new());
    e.tag(Tag::new(WSH))
        .ok()?
        .tag(Tag::new(SORTED))
        .ok()?
        .map(2)
        .ok()?
        .u8(1)
        .ok()?
        .u8(p.threshold())
        .ok()?
        .u8(2)
        .ok()?
        .array(p.count() as u64)
        .ok()?;
    for a in p.public_accounts() {
        e.tag(Tag::new(HDKEY)).ok()?;
        write_key(&mut e, a)?;
    }
    Some(e.into_writer())
}
pub(super) fn cosigner(a: &Account) -> Option<Vec<u8>> {
    let mut e = Writer::new(Vec::new());
    write_key(&mut e, a)?;
    Some(e.into_writer())
}
fn tagged(d: &mut Decoder<'_>, tag: u64) -> Option<()> {
    (d.tag().ok()?.as_u64() == tag).then_some(())
}
fn field(d: &mut Decoder<'_>, last: &mut u8) -> Option<u8> {
    let tag = d.u8().ok()?;
    if tag <= *last {
        return None;
    }
    *last = tag;
    Some(tag)
}
fn read_coin(d: &mut Decoder<'_>) -> Option<u32> {
    tagged(d, COIN)?;
    let mut last = 0;
    let mut network = 0;
    for _ in 0..d.map().ok()?? {
        match field(d, &mut last)? {
            1 if d.u32().ok()? == 0 => (),
            2 => network = d.u32().ok()?,
            _ => return None,
        }
    }
    Some(network)
}
fn read_path(d: &mut Decoder<'_>) -> Option<(Vec<u32>, u32)> {
    tagged(d, PATH)?;
    let size = d.map().ok()??;
    if !(2..=3).contains(&size) || d.u8().ok()? != 1 {
        return None;
    }
    let elements = d.array().ok()??;
    if !matches!(elements, 2 | 8) {
        return None;
    }
    let mut path = vec![];
    for _ in 0..elements / 2 {
        let n = d.u32().ok()?;
        if n >= 0x8000_0000 || !d.bool().ok()? {
            return None;
        }
        path.push(n);
    }
    if path != [1] && path != [48, harbor_net::COIN_TYPE, 0, 2] {
        return None;
    }
    if d.u8().ok()? != 2 {
        return None;
    }
    let fp = d.u32().ok()?;
    if size == 3 && (d.u8().ok()? != 3 || usize::from(d.u8().ok()?) != path.len()) {
        return None;
    }
    Some((path, fp))
}
fn read_key(d: &mut Decoder<'_>) -> Option<(String, u32)> {
    let mut last = 0;
    let (mut k, mut chain, mut origin, mut parent) = (None, None, None, None);
    let mut network = 0;
    for _ in 0..d.map().ok()?? {
        match field(d, &mut last)? {
            1 | 2 if !d.bool().ok()? => (),
            3 => k = Some(d.bytes().ok()?),
            4 => chain = Some(d.bytes().ok()?),
            5 => network = read_coin(d)?,
            6 => origin = Some(read_path(d)?),
            // Only the standard account-level receive and change branches
            // are supported. Never silently drop a children restriction.
            8 => parent = Some(d.u32().ok()?),
            9 | 10 if d.str().ok()?.len() <= 256 => (),
            _ => return None,
        }
    }
    let (path, fp) = origin?;
    let (key, chain) = (k?, chain?);
    if key.len() != 33
        || !matches!(key[0], 2 | 3)
        || chain.len() != 32
        || network != harbor_net::COIN_TYPE
    {
        return None;
    }
    let mut xpub = [0; 78];
    xpub[0..4].copy_from_slice(&harbor_net::XPUB);
    xpub[4] = path.len() as u8;
    xpub[5..9].copy_from_slice(&parent?.to_be_bytes());
    xpub[9..13].copy_from_slice(&(path.last()? | 0x8000_0000).to_be_bytes());
    xpub[13..45].copy_from_slice(chain);
    xpub[45..].copy_from_slice(key);
    let mut name = format!("[{fp:08x}");
    for n in path {
        name += &format!("/{n}h");
    }
    name.push(']');
    name.push_str(&bs58::encode(xpub).with_check().into_string());
    multisig::validate_cosigner(&name).ok()?;
    Some((name, fp))
}
pub(super) fn decode_policy(bytes: &[u8]) -> Option<Policy> {
    let mut d = Decoder::new(bytes);
    tagged(&mut d, WSH)?;
    tagged(&mut d, SORTED)?;
    if d.map().ok()?? != 2 || d.u8().ok()? != 1 {
        return None;
    }
    let threshold = d.u8().ok()?;
    if d.u8().ok()? != 2 {
        return None;
    }
    let n = d.array().ok()??;
    if !(2..=15).contains(&n) {
        return None;
    }
    let mut keys = Vec::with_capacity(n as usize);
    for _ in 0..n {
        tagged(&mut d, HDKEY)?;
        keys.push(read_key(&mut d)?.0);
    }
    if d.position() != bytes.len() {
        return None;
    }
    Policy::new(threshold, &keys).ok()
}
pub(super) fn decode_cosigner(bytes: &[u8], wrapped: bool) -> Option<String> {
    let mut d = Decoder::new(bytes);
    if wrapped {
        tagged(&mut d, WSH)?;
        tagged(&mut d, COSIGNER)?;
        tagged(&mut d, HDKEY)?;
    }
    let (key, _) = read_key(&mut d)?;
    (d.position() == bytes.len()).then_some(key)
}
pub(super) fn from_account(account: &CryptoAccount) -> Option<String> {
    let mut selected = None;
    for raw in account.output_descriptors() {
        let mut d = Decoder::new(raw);
        tagged(&mut d, OUTPUT)?;
        if d.tag().ok()?.as_u64() != WSH || d.tag().ok()?.as_u64() != COSIGNER {
            continue;
        }
        tagged(&mut d, HDKEY)?;
        let (key, fp) = read_key(&mut d)?;
        if fp.to_be_bytes() != account.fingerprint()
            || d.position() != raw.len()
            || selected.replace(key).is_some()
        {
            return None;
        }
    }
    selected
}
