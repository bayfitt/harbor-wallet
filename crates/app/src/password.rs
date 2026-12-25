//! Generated wallet-password encoding. The QR representation is handled by
//! `airgap`; this module owns only OS entropy and the canonical typed secret.

use zeroize::Zeroizing;

const HEX: &[u8; 16] = b"0123456789abcdef";

/// Creates a wallet password from exactly 128 bits of OS-provided entropy.
pub(crate) fn generate() -> Option<Zeroizing<String>> {
    let mut entropy = Zeroizing::new([0u8; 16]);
    getrandom::fill(&mut *entropy).ok()?;
    Some(from_entropy(&entropy))
}

fn from_entropy(entropy: &[u8; 16]) -> Zeroizing<String> {
    let mut password = Zeroizing::new(String::with_capacity(32));
    for byte in entropy {
        let byte = *byte;
        password.push(char::from(HEX[usize::from(byte >> 4)]));
        password.push(char::from(HEX[usize::from(byte & 0x0f)]));
    }
    password
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn generated_password_uses_exactly_128_bits_and_canonical_hex() {
        let entropy = [
            0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d,
            0x0e, 0x0f,
        ];
        let password = from_entropy(&entropy);
        assert_eq!(password.as_str(), "000102030405060708090a0b0c0d0e0f");
        assert_eq!(password.len(), 32);
        assert!(
            password
                .bytes()
                .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
        );
    }

    #[test]
    fn os_generator_returns_a_32_character_password() {
        let password = generate().expect("OS CSPRNG must be available");
        assert_eq!(password.len(), 32);
        assert!(
            password
                .bytes()
                .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
        );
    }
}
