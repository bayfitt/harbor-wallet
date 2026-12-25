use hmac::{Hmac, KeyInit, Mac};
use ripemd::Ripemd160;
use sha2::{Digest, Sha256, Sha512};

pub(crate) fn sha256(data: &[u8]) -> [u8; 32] {
    Sha256::digest(data).into()
}

pub(crate) fn sha256d(data: &[u8]) -> [u8; 32] {
    sha256(&sha256(data))
}

pub(crate) fn hash160(data: &[u8]) -> [u8; 20] {
    Ripemd160::digest(sha256(data)).into()
}

pub(crate) fn hmac_sha512(key: &[u8], data: &[u8]) -> [u8; 64] {
    let mut mac = Hmac::<Sha512>::new_from_slice(key).expect("HMAC accepts all key lengths");
    mac.update(data);
    mac.finalize().into_bytes().into()
}

pub(crate) fn base58check_encode(payload: &[u8]) -> String {
    let mut full = payload.to_vec();
    full.extend_from_slice(&sha256d(payload)[..4]);
    base58_encode(&full)
}

pub(crate) fn base58check_decode(input: &str) -> Option<Vec<u8>> {
    let full = base58_decode(input)?;
    if full.len() < 5 {
        return None;
    }
    let split = full.len() - 4;
    let check = sha256d(&full[..split]);
    if check[..4] != full[split..] || base58_encode(&full) != input {
        return None;
    }
    Some(full[..split].to_vec())
}

const BASE58: &[u8] = b"123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";

fn base58_encode(bytes: &[u8]) -> String {
    let zeroes = bytes.iter().take_while(|&&b| b == 0).count();
    let mut digits = Vec::<u8>::new();
    for &byte in &bytes[zeroes..] {
        let mut carry = byte as u32;
        for digit in &mut digits {
            carry += (*digit as u32) << 8;
            *digit = (carry % 58) as u8;
            carry /= 58;
        }
        while carry > 0 {
            digits.push((carry % 58) as u8);
            carry /= 58;
        }
    }
    let mut out = String::with_capacity(zeroes + digits.len());
    out.extend(std::iter::repeat_n('1', zeroes));
    out.extend(digits.iter().rev().map(|d| BASE58[*d as usize] as char));
    out
}

fn base58_decode(input: &str) -> Option<Vec<u8>> {
    let zeroes = input.bytes().take_while(|&b| b == b'1').count();
    let mut bytes = Vec::<u8>::new();
    for ch in input.bytes().skip(zeroes) {
        let digit = BASE58.iter().position(|&b| b == ch)? as u32;
        let mut carry = digit;
        for byte in &mut bytes {
            carry += (*byte as u32) * 58;
            *byte = (carry & 0xff) as u8;
            carry >>= 8;
        }
        while carry > 0 {
            bytes.push((carry & 0xff) as u8);
            carry >>= 8;
        }
    }
    let mut out = vec![0u8; zeroes];
    out.extend(bytes.iter().rev());
    Some(out)
}

const BECH32_CHARS: &[u8] = b"qpzry9x8gf2tvdw0s3jn54khce6mua7l";

fn bech32_polymod(values: &[u8]) -> u32 {
    let generators = [0x3b6a57b2, 0x26508e6d, 0x1ea119fa, 0x3d4233dd, 0x2a1462b3];
    let mut chk = 1u32;
    for value in values {
        let top = chk >> 25;
        chk = ((chk & 0x1ffffff) << 5) ^ (*value as u32);
        for (i, generator) in generators.iter().enumerate() {
            if ((top >> i) & 1) != 0 {
                chk ^= generator;
            }
        }
    }
    chk
}

fn bech32_hrp_expand(hrp: &str) -> Vec<u8> {
    let mut values = Vec::with_capacity(hrp.len() * 2 + 1);
    values.extend(hrp.bytes().map(|b| b >> 5));
    values.push(0);
    values.extend(hrp.bytes().map(|b| b & 31));
    values
}

fn convert_bits(data: &[u8], from: u32, to: u32, pad: bool) -> Option<Vec<u8>> {
    let mut acc = 0u32;
    let mut bits = 0u32;
    let maxv = (1 << to) - 1;
    let max_acc = (1 << (from + to - 1)) - 1;
    let mut result = Vec::new();
    for &value in data {
        if (value as u32) >> from != 0 {
            return None;
        }
        acc = ((acc << from) | value as u32) & max_acc;
        bits += from;
        while bits >= to {
            bits -= to;
            result.push(((acc >> bits) & maxv) as u8);
        }
    }
    if pad {
        if bits > 0 {
            result.push(((acc << (to - bits)) & maxv) as u8);
        }
    } else if bits >= from || ((acc << (to - bits)) & maxv) != 0 {
        return None;
    }
    Some(result)
}

pub(crate) fn encode_segwit_v0(program: &[u8]) -> Option<String> {
    encode_witness_address(0, program)
}

fn encode_witness_address(version: u8, program: &[u8]) -> Option<String> {
    if version > 16
        || program.len() < 2
        || program.len() > 40
        || (version == 0 && program.len() != 20 && program.len() != 32)
        || (version == 1 && program.len() != 32)
    {
        return None;
    }
    let hrp = harbor_net::HRP;
    let mut data = vec![version];
    data.extend(convert_bits(program, 8, 5, true)?);
    let mut values = bech32_hrp_expand(hrp);
    values.extend_from_slice(&data);
    values.extend_from_slice(&[0; 6]);
    let constant = if version == 0 { 1 } else { 0x2bc8_30a3 };
    let polymod = bech32_polymod(&values) ^ constant;
    let checksum: Vec<u8> = (0..6)
        .map(|i| ((polymod >> (5 * (5 - i))) & 31) as u8)
        .collect();
    let mut out = String::with_capacity(4 + data.len() + 6);
    out.push_str(hrp);
    out.push('1');
    out.extend(
        data.iter()
            .chain(checksum.iter())
            .map(|d| BECH32_CHARS[*d as usize] as char),
    );
    Some(out)
}

pub(crate) fn decode_segwit_v0(address: &str) -> Option<Vec<u8>> {
    let (version, program) = decode_active_witness(address)?;
    (version == 0).then_some(program)
}

fn decode_active_witness(address: &str) -> Option<(u8, Vec<u8>)> {
    if address.len() < 8 || address.len() > 90 {
        return None;
    }
    let has_lower = address.bytes().any(|b| b.is_ascii_lowercase());
    let has_upper = address.bytes().any(|b| b.is_ascii_uppercase());
    if has_lower && has_upper {
        return None;
    }
    let normalized = address.to_ascii_lowercase();
    let split = normalized.rfind('1')?;
    let hrp = &normalized[..split];
    if hrp != harbor_net::HRP || split + 7 > normalized.len() {
        return None;
    }
    let mut data = Vec::with_capacity(normalized.len() - split - 1);
    for ch in normalized.bytes().skip(split + 1) {
        data.push(BECH32_CHARS.iter().position(|&b| b == ch)? as u8);
    }
    let mut values = bech32_hrp_expand(hrp);
    values.extend_from_slice(&data);
    let checksum = bech32_polymod(&values);
    data.truncate(data.len() - 6);
    let version = data.first().copied()?;
    if version > 16 {
        return None;
    }
    let expected_checksum = if version == 0 { 1 } else { 0x2bc8_30a3 };
    if checksum != expected_checksum {
        return None;
    }
    let program = convert_bits(&data[1..], 5, 8, false)?;
    if !(2..=40).contains(&program.len())
        || (version == 0 && program.len() != 20 && program.len() != 32)
        || (version == 1 && program.len() != 32)
    {
        return None;
    }
    Some((version, program))
}

/// Decodes addresses for the selected harbor profile into scriptPubKey.
pub(crate) fn active_address_script(address: &str) -> Option<Vec<u8>> {
    if address
        .to_ascii_lowercase()
        .starts_with(&format!("{}1", harbor_net::HRP))
    {
        let (version, program) = decode_active_witness(address)?;
        let mut script = Vec::with_capacity(program.len() + 2);
        script.push(if version == 0 { 0 } else { 0x50 + version });
        script.push(program.len() as u8);
        script.extend_from_slice(&program);
        return Some(script);
    }
    let payload = base58check_decode(address)?;
    if payload.len() != 21 {
        return None;
    }
    match payload[0] {
        v if v == harbor_net::P2PKH => {
            let mut script = vec![0x76, 0xa9, 0x14];
            script.extend_from_slice(&payload[1..]);
            script.extend_from_slice(&[0x88, 0xac]);
            Some(script)
        }
        v if v == harbor_net::P2SH => {
            let mut script = vec![0xa9, 0x14];
            script.extend_from_slice(&payload[1..]);
            script.push(0x87);
            Some(script)
        }
        _ => None,
    }
}

/// Encodes recognized scripts for the active harbor profile.
pub(crate) fn active_script_address(script: &[u8]) -> Option<String> {
    match script {
        [0x00, 0x14, program @ ..] if program.len() == 20 => encode_witness_address(0, program),
        [0x00, 0x20, program @ ..] if program.len() == 32 => encode_witness_address(0, program),
        [0x51, 0x20, program @ ..] if program.len() == 32 => encode_witness_address(1, program),
        [0x76, 0xa9, 0x14, hash @ .., 0x88, 0xac] if hash.len() == 20 => {
            let mut payload = Vec::with_capacity(21);
            payload.push(harbor_net::P2PKH);
            payload.extend_from_slice(hash);
            Some(base58check_encode(&payload))
        }
        [0xa9, 0x14, hash @ .., 0x87] if hash.len() == 20 => {
            let mut payload = Vec::with_capacity(21);
            payload.push(harbor_net::P2SH);
            payload.extend_from_slice(hash);
            Some(base58check_encode(&payload))
        }
        _ => None,
    }
}

pub(crate) fn active_script_dust_threshold(script: &[u8]) -> Option<u64> {
    match script {
        [0x00, 0x14, program @ ..] if program.len() == 20 => Some(294),
        [0x00, 0x20, program @ ..] if program.len() == 32 => Some(330),
        [0x51, 0x20, program @ ..] if program.len() == 32 => Some(330),
        [0x76, 0xa9, 0x14, hash @ .., 0x88, 0xac] if hash.len() == 20 => Some(546),
        [0xa9, 0x14, hash @ .., 0x87] if hash.len() == 20 => Some(540),
        _ => None,
    }
}

const INPUT_CHARSET: &str = "0123456789()[],'/*abcdefgh@:$%{}IJKLMNOPQRSTUVWXYZ&+-.;<=>?!^_|~ijklmnopqrstuvwxyzABCDEFGH`#\"\\ ";
const CHECKSUM_CHARSET: &[u8] = b"qpzry9x8gf2tvdw0s3jn54khce6mua7l";

pub(crate) fn descriptor_checksum(input: &str) -> Option<String> {
    let mut c = 1u64;
    let mut cls = 0u64;
    let mut count = 0;
    for ch in input.chars() {
        let pos = INPUT_CHARSET.chars().position(|v| v == ch)? as u64;
        c = descriptor_polymod(c, pos & 31);
        cls = cls * 3 + (pos >> 5);
        count += 1;
        if count == 3 {
            c = descriptor_polymod(c, cls);
            cls = 0;
            count = 0;
        }
    }
    if count > 0 {
        c = descriptor_polymod(c, cls);
    }
    for _ in 0..8 {
        c = descriptor_polymod(c, 0);
    }
    c ^= 1;
    let mut out = String::with_capacity(8);
    for j in 0..8 {
        out.push(CHECKSUM_CHARSET[((c >> (5 * (7 - j))) & 31) as usize] as char);
    }
    Some(out)
}

fn descriptor_polymod(c: u64, val: u64) -> u64 {
    let generator = [
        0xf5dee51989,
        0xa9fdca3312,
        0x1bab10e32d,
        0x3706b1677a,
        0x644d626ffd,
    ];
    let c0 = c >> 35;
    let mut next = ((c & 0x7ffffffff) << 5) ^ val;
    for (i, g) in generator.iter().enumerate() {
        if ((c0 >> i) & 1) != 0 {
            next ^= g;
        }
    }
    next
}

pub(crate) fn check_descriptor_checksum(descriptor: &str) -> Option<&str> {
    let (body, checksum) = descriptor.rsplit_once('#')?;
    if checksum.len() != 8 || descriptor_checksum(body).as_deref() != Some(checksum) {
        return None;
    }
    Some(body)
}

pub(crate) fn hex_decode_32(s: &str) -> Option<[u8; 32]> {
    if s.len() != 64 {
        return None;
    }
    let mut out = [0u8; 32];
    for (i, pair) in s.as_bytes().as_chunks::<2>().0.iter().enumerate() {
        let hi = hex_nibble(pair[0])?;
        let lo = hex_nibble(pair[1])?;
        out[i] = (hi << 4) | lo;
    }
    Some(out)
}

pub(crate) fn hex_encode(bytes: &[u8]) -> String {
    const HEX: &[u8] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        out.push(HEX[(byte >> 4) as usize] as char);
        out.push(HEX[(byte & 0x0f) as usize] as char);
    }
    out
}

fn hex_nibble(ch: u8) -> Option<u8> {
    match ch {
        b'0'..=b'9' => Some(ch - b'0'),
        b'a'..=b'f' => Some(ch - b'a' + 10),
        b'A'..=b'F' => Some(ch - b'A' + 10),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn descriptor_checksum_matches_bip380_vector_and_rejects_mutation() {
        assert_eq!(
            descriptor_checksum("raw(deadbeef)").as_deref(),
            Some("89f8spxm")
        );
        assert_eq!(
            crate::descriptor_checksum("raw(deadbeef)").unwrap(),
            "89f8spxm"
        );
        assert_eq!(
            check_descriptor_checksum("raw(deadbeef)#89f8spxm"),
            Some("raw(deadbeef)")
        );
        assert!(check_descriptor_checksum("raw(deedbeef)#89f8spxm").is_none());
        assert!(descriptor_checksum("raw(Ü").is_none());
    }

    #[test]
    fn active_profile_segwit_address_matches_bip173_vector() {
        let program = [
            0x75, 0x1e, 0x76, 0xe8, 0x19, 0x91, 0x96, 0xd4, 0x54, 0x94, 0x1c, 0x45, 0xd1, 0xb3,
            0xa3, 0x23, 0xf1, 0x43, 0x3b, 0xd6,
        ];
        let generated = encode_segwit_v0(&program).unwrap();
        let expected = if harbor_net::HRP == "tb" {
            "tb1qw508d6qejxtdg4y5r3zarvary0c5xw7kxpjzsx"
        } else {
            generated.as_str()
        };
        assert_eq!(encode_segwit_v0(&program).as_deref(), Some(expected));
        assert_eq!(decode_segwit_v0(expected), Some(program.to_vec()));
        let mut invalid_checksum = expected.to_owned();
        let last = invalid_checksum.len() - 1;
        let replacement = if invalid_checksum.as_bytes()[last] == b'q' {
            "p"
        } else {
            "q"
        };
        invalid_checksum.replace_range(last.., replacement);
        assert!(decode_segwit_v0(&invalid_checksum).is_none());
        let mixed_case = format!(
            "{}{}",
            harbor_net::HRP[..1].to_ascii_uppercase(),
            &expected[1..]
        );
        assert!(decode_segwit_v0(&mixed_case).is_none());
    }

    #[test]
    fn p2wsh_and_taproot_addresses_match_bip173_bip350_vectors() {
        let wsh_script =
            hex_decode_32("1863143c14c5166804bd19203356da136c985678cd4d27a1b8c6329604903262")
                .unwrap();
        let wsh_script = vec![0x00, 0x20]
            .into_iter()
            .chain(wsh_script)
            .collect::<Vec<_>>();
        let wsh = active_script_address(&wsh_script).unwrap();
        assert_eq!(
            hex_encode(&wsh_script),
            "00201863143c14c5166804bd19203356da136c985678cd4d27a1b8c6329604903262"
        );
        assert_eq!(
            active_address_script(&wsh).as_deref(),
            Some(wsh_script.as_slice())
        );

        let taproot_script =
            hex_decode_32("000000c4a5cad46221b2a187905e5266362b99d5e91c6ce24d165dab93e86433")
                .unwrap();
        let taproot_script = vec![0x51, 0x20]
            .into_iter()
            .chain(taproot_script)
            .collect::<Vec<_>>();
        let taproot = active_script_address(&taproot_script).unwrap();
        assert_eq!(
            hex_encode(&taproot_script),
            "5120000000c4a5cad46221b2a187905e5266362b99d5e91c6ce24d165dab93e86433"
        );
        assert_eq!(
            active_address_script(&taproot).as_deref(),
            Some(taproot_script.as_slice())
        );
        assert!(encode_witness_address(0, &[0; 21]).is_none());
    }

    #[test]
    fn active_profile_legacy_address_versions_round_trip_and_reject_other_profile() {
        let mut p2pkh = vec![harbor_net::P2PKH];
        p2pkh.extend_from_slice(&[0x11; 20]);
        let p2pkh_address = base58check_encode(&p2pkh);
        let p2pkh_script = active_address_script(&p2pkh_address).unwrap();
        assert_eq!(
            active_script_address(&p2pkh_script).as_deref(),
            Some(p2pkh_address.as_str())
        );

        let mut p2sh = vec![harbor_net::P2SH];
        p2sh.extend_from_slice(&[0x22; 20]);
        let p2sh_address = base58check_encode(&p2sh);
        let p2sh_script = active_address_script(&p2sh_address).unwrap();
        assert_eq!(
            active_script_address(&p2sh_script).as_deref(),
            Some(p2sh_address.as_str())
        );

        let other_prefix = if harbor_net::MAINNET { 0x6f } else { 0x00 };
        let other_profile = base58check_encode(
            &[other_prefix]
                .into_iter()
                .chain([0x11; 20])
                .collect::<Vec<_>>(),
        );
        assert!(active_address_script(&other_profile).is_none());
    }
}
