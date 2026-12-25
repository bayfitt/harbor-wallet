//! I2P SU3 reseed envelope, RSA-SHA512-4096, ZIP, content type RESEED.
//! Authenticate the entire envelope before touching the compressed input.
//! No files are extracted to disk. Individual RouterInfos must also verify.
use crate::{invalid, runtime::Runtime};
use base64::{Engine, engine::general_purpose::STANDARD};
use emissary_core::primitives::{RouterId, RouterInfo};
use rsa::{Pkcs1v15Sign, PublicKey, pkcs8::DecodePublicKey, traits::PublicKeyParts};
use sha2::{Digest, Sha512};
use std::{
    collections::{HashMap, HashSet},
    io::{self, Cursor, Read},
};
pub const MAX: usize = 1024 * 1024;
const RI_MAX: u64 = 4096;
const AGE: u64 = 7 * 86400;
const PINNED: &str = include_str!("../assets/reseed-pins.txt");
fn signed(data: &[u8], now: u64) -> io::Result<&[u8]> {
    if !(40 + 16 + 1 + 512..=MAX).contains(&data.len())
        || &data[..8] != b"I2Psu3\0\0"
        || data[8..13] != [0, 6, 2, 0, 0]
        || data[13] < 16
        || data[14] != 0
        || data[15] == 0
        || data[24..28] != [0, 0, 0, 3]
        || data[28..40] != [0; 12]
    {
        return Err(invalid());
    }
    let version_end = 40 + data[13] as usize;
    let start = version_end + data[15] as usize;
    let len = u64::from_be_bytes(data[16..24].try_into().expect("header"));
    let end = data.len() - 512;
    if start >= end || (end - start) as u64 != len {
        return Err(invalid());
    }
    let date = std::str::from_utf8(&data[40..version_end])
        .map_err(|_| invalid())?
        .trim_end_matches('\0');
    if date.is_empty() || !date.as_bytes().iter().all(u8::is_ascii_digit) {
        return Err(invalid());
    }
    let published = date.parse::<u64>().map_err(|_| invalid())?;
    if published > now.saturating_add(3600) || now.saturating_sub(published) > AGE {
        return Err(invalid());
    }
    let signer = std::str::from_utf8(&data[version_end..start]).map_err(|_| invalid())?;
    let key = PINNED
        .lines()
        .filter_map(|row| row.split_once(' '))
        .find(|(id, _)| *id == signer)
        .ok_or_else(invalid)?
        .1;
    let spki = STANDARD.decode(key).map_err(|_| invalid())?;
    let key = PublicKey::from_public_key_der(&spki).map_err(|_| invalid())?;
    if key.size() != 512 {
        return Err(invalid());
    }
    // SU3 signs the raw SHA-512 digest, without an ASN.1 DigestInfo prefix.
    key.verify(
        Pkcs1v15Sign::new_unprefixed(),
        &Sha512::digest(&data[..end]),
        &data[end..],
    )
    .map_err(|_| invalid())?;
    Ok(&data[start..end])
}

#[derive(Default)]
pub struct Seeds(HashMap<RouterId, Vec<u8>>, HashSet<String>);
impl Seeds {
    pub fn len(&self) -> usize {
        self.0.len()
    }
    pub fn signers(&self) -> usize {
        self.1.len()
    }
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
    pub(crate) fn into_routers(self) -> Vec<Vec<u8>> {
        self.0.into_values().collect()
    }
    pub fn add(&mut self, data: &[u8], now: u64) -> io::Result<usize> {
        let raw = signed(data, now)?;
        let mut archive = zip::ZipArchive::new(Cursor::new(raw)).map_err(|_| invalid())?;
        if !(1..=512).contains(&archive.len()) {
            return Err(invalid());
        }
        let mut accepted = HashMap::new();
        for index in 0..archive.len() {
            let file = archive.by_index(index).map_err(|_| invalid())?;
            let n = file.size();
            let name = file.name().map_err(|_| invalid())?;
            if !file.is_file()
                || !(256..=RI_MAX).contains(&n)
                || name.len() != 59
                || !name.starts_with("routerInfo-")
                || !name.ends_with(".dat")
                || name.contains(['/', '\\', '\0'])
            {
                return Err(invalid());
            }
            let mut bytes = Vec::with_capacity(n as usize);
            file.take(RI_MAX + 1).read_to_end(&mut bytes)?;
            if bytes.len() != n as usize {
                return Err(invalid());
            }
            let Ok(info) = RouterInfo::parse::<Runtime>(&bytes) else {
                continue;
            };
            let issued = *info.published.date() / 1000;
            if info.net_id() != 2
                || issued > now.saturating_add(3600)
                || now.saturating_sub(issued) > AGE
            {
                continue;
            }
            accepted.insert(info.identity.id(), bytes);
        }
        let before = self.len();
        if before + accepted.len() > 1536 || accepted.is_empty() {
            return Err(invalid());
        }
        let first = 40 + usize::from(data[13]);
        let name = std::str::from_utf8(&data[first..first + usize::from(data[15])])
            .map_err(|_| invalid())?;
        self.1.insert(name.into());
        self.0.extend(accepted);
        Ok(self.len() - before)
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    const GOOD: &[u8] = include_bytes!("../assets/signed-example.su3");
    const NOW: u64 = 1745582702;
    #[test]
    fn pinned_signed_fixture_and_tampering() {
        assert!(signed(GOOD, NOW).is_ok());
        for pos in [0, 7, 9, 10, 11, 13, 15, 23, 27, 49, 65, 91, GOOD.len() - 1] {
            let mut v = GOOD.to_vec();
            v[pos] ^= 1;
            assert!(signed(&v, NOW).is_err(), "offset {pos}");
        }
        assert!(signed(GOOD, NOW + AGE + 1).is_err());
        assert!(signed(GOOD, NOW - 3601).is_err());
        assert!(signed(&GOOD[..GOOD.len() - 1], NOW).is_err());
        for n in 0..560 {
            assert!(signed(&GOOD[..n], NOW).is_err())
        }
    }
    #[test]
    fn checks_zip_structure_router_signatures_dates_and_duplicates() {
        let mut seeds = Seeds::default();
        assert!(seeds.add(GOOD, NOW).unwrap() > 25);
        assert_eq!(seeds.add(GOOD, NOW).unwrap(), 0);
    }
}
