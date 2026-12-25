//! Portable, sorted UTXO stream. Use a staging transaction and commit only
//! after the entire file matches the digest and count in the signed manifest.
use super::{Error, Result};
use chain::{Hash256, OutPoint, TxOutput, Txid};
use sha2::{Digest, Sha256};
use std::io::{Read, Write};

const MAGIC: &[u8; 8] = &harbor_net::file_magic(*b"HBUTXO4\x01", 6);
const FIXED: u64 = 36 + 4 + 4 + 1 + 8 + 2;
const LIMIT: u64 = 2u64 << 30;
const MAX_SATS: u64 = 2_100_000_000_000_000;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CoinFile {
    pub count: u64,
    pub length: u64,
    pub digest: [u8; 32],
}
impl CoinFile {
    pub(crate) fn check(&self) -> Result<()> {
        if !(8..=LIMIT).contains(&self.length) || self.count > (self.length - 8) / FIXED {
            return Err(Error::Coins);
        }
        Ok(())
    }
    /// The callback receives **tentative** rows. Its effects must be
    /// discarded if this method returns an error (including at EOF).
    pub fn stage(
        &self,
        reader: impl Read,
        tip: u32,
        stage: impl FnMut(Coin) -> Result<()>,
    ) -> Result<()> {
        self.check()?;
        let got = inspect(reader.take(self.length + 1), tip, stage)?;
        if &got != self {
            return Err(Error::Coins);
        }
        Ok(())
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Coin {
    pub outpoint: OutPoint,
    pub output: TxOutput,
    pub height: u32,
    /// Median time past of the block *before* coin creation (BIP68).
    pub previous_mtp: u32,
    pub coinbase: bool,
}
impl Coin {
    pub fn key(&self) -> [u8; 36] {
        let mut key = [0; 36];
        key[..32].copy_from_slice(self.outpoint.txid.0.as_wire_bytes());
        key[32..].copy_from_slice(&self.outpoint.vout.to_be_bytes());
        key
    }
    /// Value bytes for storage under the sortable outpoint key.
    pub fn value(&self) -> Result<Vec<u8>> {
        if self.output.script_pubkey.len() > 10_000
            || self.output.script_pubkey.first() == Some(&0x6a)
            || self.height == 0
            || self.outpoint.vout == u32::MAX
            || self.output.value_sats > MAX_SATS
        {
            return Err(Error::Coins);
        }
        let mut bytes = Vec::with_capacity(19 + self.output.script_pubkey.len());
        bytes.extend(self.height.to_le_bytes());
        bytes.extend(self.previous_mtp.to_le_bytes());
        bytes.push(u8::from(self.coinbase));
        bytes.extend(self.output.value_sats.to_le_bytes());
        bytes.extend((self.output.script_pubkey.len() as u16).to_le_bytes());
        bytes.extend(&self.output.script_pubkey);
        Ok(bytes)
    }
    pub fn parse(key: &[u8; 36], bytes: &[u8]) -> Result<Self> {
        if bytes.len() < 19 || bytes.len() > 10_019 {
            return Err(Error::Coins);
        }
        let coin = Self {
            outpoint: OutPoint {
                txid: Txid(Hash256(key[..32].try_into().unwrap())),
                vout: u32::from_be_bytes(key[32..].try_into().unwrap()),
            },
            output: TxOutput {
                value_sats: u64::from_le_bytes(bytes[9..17].try_into().unwrap()),
                script_pubkey: bytes[19..].to_vec(),
            },
            height: u32::from_le_bytes(bytes[..4].try_into().unwrap()),
            previous_mtp: u32::from_le_bytes(bytes[4..8].try_into().unwrap()),
            coinbase: bytes[8] == 1,
        };
        if coin.value()? != bytes {
            return Err(Error::Coins);
        }
        Ok(coin)
    }
}

pub struct Encoder<W: Write> {
    out: W,
    hasher: Sha256,
    count: u64,
    length: u64,
    sum: u64,
    last: Option<[u8; 36]>,
    tip: u32,
}
impl<W: Write> Encoder<W> {
    pub fn new(mut out: W, tip: u32) -> Result<Self> {
        out.write_all(MAGIC)?;
        Ok(Self {
            out,
            hasher: Sha256::new().chain_update(MAGIC),
            count: 0,
            length: 8,
            sum: 0,
            last: None,
            tip,
        })
    }
    pub fn push(&mut self, coin: &Coin) -> Result<()> {
        let key = coin.key();
        let value = coin.value()?;
        if self.last.is_some_and(|k| k >= key) || coin.height > self.tip {
            return Err(Error::Coins);
        }
        let length = self.length + 36 + value.len() as u64;
        let sum = self.sum + coin.output.value_sats;
        if length > LIMIT || sum > MAX_SATS {
            return Err(Error::Coins);
        }
        self.out.write_all(&key)?;
        self.out.write_all(&value)?;
        self.hasher.update(key);
        self.hasher.update(&value);
        self.last = Some(key);
        self.length = length;
        self.sum = sum;
        self.count += 1;
        Ok(())
    }
    pub fn finish(mut self) -> Result<CoinFile> {
        self.out.flush()?;
        Ok(CoinFile {
            count: self.count,
            length: self.length,
            digest: self.hasher.finalize().into(),
        })
    }
}
pub fn inspect(
    mut reader: impl Read,
    tip: u32,
    mut stage: impl FnMut(Coin) -> Result<()>,
) -> Result<CoinFile> {
    let mut magic = [0u8; 8];
    reader.read_exact(&mut magic)?;
    if &magic != MAGIC {
        return Err(Error::Coins);
    }
    let mut canonical = Encoder::new(std::io::sink(), tip)?;
    loop {
        let mut key = [0u8; 36];
        if reader.read(&mut key[..1])? == 0 {
            break;
        }
        reader.read_exact(&mut key[1..])?;
        let mut bytes = vec![0u8; 19];
        reader.read_exact(&mut bytes)?;
        let len = u16::from_le_bytes([bytes[17], bytes[18]]) as usize;
        if len > 10_000 {
            return Err(Error::Coins);
        }
        bytes.resize(19 + len, 0);
        reader.read_exact(&mut bytes[19..])?;
        let coin = Coin::parse(&key, &bytes)?;
        canonical.push(&coin)?;
        stage(coin)?;
    }
    canonical.finish()
}

#[cfg(test)]
mod tests {
    use super::*;
    fn sample(vout: u32) -> Coin {
        Coin {
            outpoint: OutPoint {
                txid: Txid(Hash256([0x55; 32])),
                vout,
            },
            output: TxOutput {
                value_sats: 12345,
                script_pubkey: vec![0x51],
            },
            height: 3,
            previous_mtp: 1234567890,
            coinbase: false,
        }
    }
    #[test]
    fn stream_commitment_rejects_duplicates_trailing_and_tampered_data() {
        let mut data = Vec::new();
        let mut out = Encoder::new(&mut data, 10).unwrap();
        out.push(&sample(0)).unwrap();
        assert!(out.push(&sample(0)).is_err());
        out.push(&sample(1)).unwrap();
        let expected = out.finish().unwrap();
        let mut staged = Vec::new();
        expected
            .stage(&data[..], 10, |c| {
                staged.push(c);
                Ok(())
            })
            .unwrap();
        assert_eq!(staged, [sample(0), sample(1)]);
        for i in 0..data.len() {
            assert!(expected.stage(&data[..i], 10, |_| Ok(())).is_err());
            let mut bad = data.clone();
            bad[i] ^= 1;
            assert!(expected.stage(&bad[..], 10, |_| Ok(())).is_err());
        }
        data.push(0);
        assert!(expected.stage(&data[..], 10, |_| Ok(())).is_err());
        assert!(
            expected
                .stage(&data[..data.len() - 1], 2, |_| Ok(()))
                .is_err()
        );
    }
    #[test]
    fn range_and_script_bounds() {
        let mut c = sample(0);
        c.output.value_sats = MAX_SATS + 1;
        assert!(c.value().is_err());
        c.output.value_sats = 0;
        c.output.script_pubkey = vec![0; 10_001];
        assert!(c.value().is_err());
        c.output.script_pubkey = vec![0x6a];
        assert!(c.value().is_err());
    }
}
