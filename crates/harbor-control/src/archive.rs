//! Read-only public chain distribution. The phone signs a short-lived
//! lease so the network worker never receives an enrollment signing key.
use crate::{Member, Permission, check, invalid};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::io::Result;
use zeroize::{ZeroizeOnDrop, Zeroizing};
pub const MAGIC: &[u8; 4] = b"HBS2";
pub const CHUNK: u32 = wallet_policy::PEER_CHUNK;
pub const QUERY_SIZE: usize = 102;
pub const LIFETIME: u64 = wallet_policy::LEASE_SECONDS;
pub const MAX_HEIGHT: u32 = 10_000_000;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Asset {
    Headers,
    Block(u32),
    FilterHeaders,
    Filter(u32),
    Proof(u32),
    Checkpoint,
    Coins,
}
impl Asset {
    fn fields(self) -> (u8, u32) {
        match self {
            Self::Headers => (0, 0),
            Self::Block(h) => (1, h),
            Self::FilterHeaders => (2, 0),
            Self::Filter(h) => (3, h),
            Self::Proof(h) => (4, h),
            Self::Checkpoint => (5, 0),
            Self::Coins => (6, 0),
        }
    }
    pub fn permission(self) -> Permission {
        match self {
            Self::Headers => Permission::Headers,
            Self::Block(_) => Permission::Blocks,
            Self::FilterHeaders => Permission::FilterHeaders,
            Self::Filter(_) => Permission::Filters,
            Self::Proof(_) => Permission::Proofs,
            Self::Checkpoint => Permission::Checkpoint,
            Self::Coins => Permission::Coins,
        }
    }
    pub fn file_name(self) -> String {
        match self {
            Self::Headers => "headers.bin".into(),
            Self::Block(h) => format!("{h:08}.block"),
            Self::FilterHeaders => "filter-headers.bin".into(),
            Self::Filter(h) => format!("{h:08}.filter"),
            Self::Proof(h) => format!("{h:08}.proof"),
            Self::Checkpoint => "checkpoint.bin".into(),
            Self::Coins => "coins.bin".into(),
        }
    }
    pub fn length_ok(self, n: u64) -> bool {
        match self {
            Self::Headers => n >= 80 && n.is_multiple_of(80) && n / 80 <= u64::from(MAX_HEIGHT) + 1,
            Self::FilterHeaders => {
                n >= 32 && n.is_multiple_of(32) && n / 32 <= u64::from(MAX_HEIGHT) + 1
            }
            Self::Block(_) => (81..=4_000_000).contains(&n),
            Self::Filter(_) => (1..=4_000_000).contains(&n),
            Self::Proof(_) => (52..=16 * 1024 * 1024).contains(&n),
            Self::Checkpoint => (64..=168 * 1024).contains(&n),
            Self::Coins => (1..=64 * 1024 * 1024 * 1024).contains(&n),
        }
    }
}
#[derive(Clone, Serialize, Deserialize, ZeroizeOnDrop)]
#[serde(deny_unknown_fields)]
pub struct Lease {
    issued: u64,
    revision: u64,
    mask: u8,
    signature: String,
}
impl Lease {
    pub fn sign(
        member: &Member,
        assets: &[Asset],
        now: u64,
        sign: impl FnOnce([u8; 32]) -> Result<[u8; 64]>,
    ) -> Result<Self> {
        member.validate()?;
        let mut mask = 0u8;
        for a in assets {
            check(member.policy.grants.has(a.permission()))?;
            mask |= 1 << a.fields().0;
        }
        check(mask != 0)?;
        let mut lease = Self {
            issued: now,
            revision: member.policy.revision,
            mask,
            signature: String::new(),
        };
        lease.signature = hex::encode(sign(lease.digest(member))?);
        Ok(lease)
    }
    fn digest(&self, member: &Member) -> [u8; 32] {
        let mut h = Sha256::new();
        h.update(b"Harbor public chain read lease v2\0");
        h.update(member.context());
        h.update(self.issued.to_be_bytes());
        h.update(self.revision.to_be_bytes());
        h.update([self.mask]);
        h.finalize().into()
    }
    fn signature(&self) -> Result<[u8; 64]> {
        let mut sig = [0; 64];
        hex::decode_to_slice(&self.signature, &mut sig).map_err(|_| invalid())?;
        Ok(sig)
    }
    pub fn query(&self, asset: Asset, offset: u64, count: u32) -> Result<Zeroizing<Vec<u8>>> {
        let (id, height) = asset.fields();
        check(
            height <= MAX_HEIGHT
                && self.mask & (1 << id) != 0
                && wallet_policy::peer_range(offset, count),
        )?;
        Ok(Zeroizing::new(
            [
                MAGIC.as_slice(),
                &[id],
                &height.to_be_bytes(),
                &offset.to_be_bytes(),
                &count.to_be_bytes(),
                &self.issued.to_be_bytes(),
                &self.revision.to_be_bytes(),
                &[self.mask],
                &self.signature()?,
            ]
            .concat(),
        ))
    }
}
pub struct Query {
    pub asset: Asset,
    pub offset: u64,
    pub count: u32,
    lease: Lease,
}
impl Query {
    pub fn decode(raw: &[u8]) -> Result<Self> {
        check(raw.len() == QUERY_SIZE && raw.starts_with(MAGIC))?;
        let u32_at =
            |i: usize| u32::from_be_bytes(raw[i..i + 4].try_into().expect("checked length"));
        let u64_at =
            |i: usize| u64::from_be_bytes(raw[i..i + 8].try_into().expect("checked length"));
        let h = u32_at(5);
        check(h <= MAX_HEIGHT)?;
        let asset = match (raw[4], h) {
            (0, 0) => Asset::Headers,
            (1, h) => Asset::Block(h),
            (2, 0) => Asset::FilterHeaders,
            (3, h) => Asset::Filter(h),
            (4, h) => Asset::Proof(h),
            (5, 0) => Asset::Checkpoint,
            (6, 0) => Asset::Coins,
            _ => return Err(invalid()),
        };
        let offset = u64_at(9);
        let count = u32_at(17);
        let mask = raw[37];
        check(
            wallet_policy::peer_range(offset, count)
                && mask & 0x80 == 0
                && mask & (1 << raw[4]) != 0,
        )?;
        Ok(Self {
            asset,
            offset,
            count,
            lease: Lease {
                issued: u64_at(21),
                revision: u64_at(29),
                mask,
                signature: hex::encode(&raw[38..]),
            },
        })
    }
    pub fn authorize(
        &self,
        member: &Member,
        now: u64,
        verify: impl FnOnce([u8; 32], [u8; 64]) -> bool,
    ) -> Result<()> {
        check(
            member.policy.grants.has(self.asset.permission())
                && self.asset.fields().1 <= MAX_HEIGHT
                && wallet_policy::peer_range(self.offset, self.count)
                && wallet_policy::lease_covers(
                    self.lease.mask,
                    self.asset.fields().0,
                    self.lease.revision,
                    member.policy.revision,
                    self.lease.issued,
                    now,
                )
                && verify(self.lease.digest(member), self.lease.signature()?),
        )
    }
    pub fn parse_reply<'a>(&self, reply: &'a [u8]) -> Result<(u64, &'a [u8])> {
        check(reply.len() >= 17)?;
        let len = u64::from_be_bytes(reply[..8].try_into().expect("checked length"));
        let at = u64::from_be_bytes(reply[8..16].try_into().expect("checked length"));
        check(
            self.asset.length_ok(len)
                && self.offset == at
                && at < len
                && reply.len() - 16 == (len - at).min(u64::from(self.count)) as usize,
        )?;
        Ok((len, &reply[16..]))
    }
}
