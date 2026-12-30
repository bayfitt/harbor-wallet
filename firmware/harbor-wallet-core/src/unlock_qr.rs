use zeroize::Zeroize;

pub const HARBOR_UNLOCK_PREFIX: &[u8] = b"harbor-unlock:v1:";
pub const HARBOR_UNLOCK_PASSWORD_LEN: usize = 32;
pub const HARBOR_UNLOCK_TEXT_LEN: usize = HARBOR_UNLOCK_PREFIX.len() + HARBOR_UNLOCK_PASSWORD_LEN;

/// Harbor's canonical 32-byte ASCII password from an unlock QR payload.
///
/// The QR encodes 16 random bytes as lowercase hexadecimal. Harbor's existing v1
/// envelope derives from the 32 ASCII hex bytes, so this type preserves that exact
/// KDF input rather than returning the decoded 16-byte value.
#[must_use]
pub struct HarborUnlockPassword([u8; HARBOR_UNLOCK_PASSWORD_LEN]);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum UnlockQrError {
    WrongLength,
    WrongPrefix,
    NonCanonicalHex,
}

impl HarborUnlockPassword {
    /// Parses Harbor's exact QR format and clears the input frame on every return path.
    /// Only lowercase hexadecimal is accepted because that is Harbor's canonical format.
    pub fn parse_and_clear(frame: &mut [u8]) -> Result<Self, UnlockQrError> {
        let parsed = Self::parse(frame);
        frame.zeroize();
        parsed
    }

    /// Returns the exact ASCII password bytes used by Harbor's v1 KDF.
    pub fn as_password_bytes(&self) -> &[u8; HARBOR_UNLOCK_PASSWORD_LEN] {
        &self.0
    }

    fn parse(frame: &[u8]) -> Result<Self, UnlockQrError> {
        if frame.len() != HARBOR_UNLOCK_TEXT_LEN {
            return Err(UnlockQrError::WrongLength);
        }
        if !frame.starts_with(HARBOR_UNLOCK_PREFIX) {
            return Err(UnlockQrError::WrongPrefix);
        }

        let encoded = &frame[HARBOR_UNLOCK_PREFIX.len()..];
        let mut password = [0_u8; HARBOR_UNLOCK_PASSWORD_LEN];
        for (index, byte) in encoded.iter().copied().enumerate() {
            if decode_lower_hex(byte).is_none() {
                password.zeroize();
                return Err(UnlockQrError::NonCanonicalHex);
            }
            password[index] = byte;
        }
        Ok(Self(password))
    }
}

impl core::fmt::Debug for HarborUnlockPassword {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        formatter.write_str("HarborUnlockPassword([REDACTED])")
    }
}

impl Drop for HarborUnlockPassword {
    fn drop(&mut self) {
        self.0.zeroize();
    }
}

fn decode_lower_hex(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        _ => None,
    }
}
