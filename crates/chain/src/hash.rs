use crate::{Error, Result};
use sha2::{Digest, Sha256};
use std::fmt;

/// A 256-bit Bitcoin digest in serialized/wire byte order.
#[derive(Clone, Copy, Debug, Default, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub struct Hash256(pub [u8; 32]);

impl Hash256 {
    pub const ZERO: Self = Self([0; 32]);

    /// Parses the conventional displayed hex form (most significant byte first).
    pub fn from_display_hex(hex: &str) -> Result<Self> {
        if hex.len() != 64 {
            return Err(Error::Hex);
        }
        let mut bytes = decode_hex(hex)?;
        bytes.reverse();
        let mut out = [0u8; 32];
        out.copy_from_slice(&bytes);
        Ok(Self(out))
    }

    pub fn to_display_hex(self) -> String {
        let mut bytes = self.0;
        bytes.reverse();
        encode_hex(&bytes)
    }

    pub const fn as_wire_bytes(&self) -> &[u8; 32] {
        &self.0
    }
}

impl fmt::Display for Hash256 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.to_display_hex())
    }
}

/// A transaction identifier, displayed in conventional reversed digest order.
#[derive(Clone, Copy, Debug, Default, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub struct Txid(pub Hash256);

impl Txid {
    pub fn from_display_hex(hex: &str) -> Result<Self> {
        Ok(Self(Hash256::from_display_hex(hex)?))
    }
    pub fn to_display_hex(self) -> String {
        self.0.to_display_hex()
    }
}

impl fmt::Display for Txid {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.fmt(f)
    }
}

pub fn sha256d(data: &[u8]) -> Hash256 {
    let first = Sha256::digest(data);
    let second = Sha256::digest(first);
    let mut out = [0u8; 32];
    out.copy_from_slice(&second);
    Hash256(out)
}

pub(crate) fn decode_hex(hex: &str) -> Result<Vec<u8>> {
    if !hex.len().is_multiple_of(2) {
        return Err(Error::Hex);
    }
    let bytes = hex.as_bytes();
    let mut out = Vec::with_capacity(bytes.len() / 2);
    let mut offset = 0;
    while offset < bytes.len() {
        let pair = &bytes[offset..offset + 2];
        let high = hex_nibble(pair[0]).ok_or(Error::Hex)?;
        let low = hex_nibble(pair[1]).ok_or(Error::Hex)?;
        out.push((high << 4) | low);
        offset += 2;
    }
    Ok(out)
}

pub(crate) fn encode_hex(bytes: &[u8]) -> String {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        out.push(DIGITS[(byte >> 4) as usize] as char);
        out.push(DIGITS[(byte & 0x0f) as usize] as char);
    }
    out
}

fn hex_nibble(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn displayed_hash_round_trips() {
        let hash = Hash256::from_display_hex(
            "00000000da84f2bafbbc53dee25a72ae507ff4914b867c565be350b0da8bf043",
        )
        .unwrap();
        assert_eq!(
            hash.to_display_hex(),
            "00000000da84f2bafbbc53dee25a72ae507ff4914b867c565be350b0da8bf043"
        );
    }

    #[test]
    fn sha256d_matches_known_vector() {
        assert_eq!(
            sha256d(b"").to_display_hex(),
            "56944c5d3f98413ef45cf54545538103cc9f298e0575820ad3591376e2e0f65d"
        );
    }
}
