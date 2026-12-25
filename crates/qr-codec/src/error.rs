/// QR transport errors. Details never contain payload contents.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum QrCodecError {
    InvalidHeader,
    InvalidPayload,
    UnsupportedType,
    InconsistentPart,
    ConflictingPart,
    Incomplete,
    LimitExceeded,
    InvalidCbor,
    InvalidPsbt,
    InvalidUr,
    InvalidConfiguration,
}

impl core::fmt::Display for QrCodecError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(match self {
            Self::InvalidHeader => "invalid animated QR header",
            Self::InvalidPayload => "invalid animated QR payload",
            Self::UnsupportedType => "unsupported animated QR data type",
            Self::InconsistentPart => "QR parts do not belong to the same transfer",
            Self::ConflictingPart => "conflicting duplicate QR part",
            Self::Incomplete => "QR transfer is incomplete",
            Self::LimitExceeded => "QR transfer exceeds size or part limits",
            Self::InvalidCbor => "invalid or nonconforming CBOR payload",
            Self::InvalidPsbt => "invalid PSBT data",
            Self::InvalidUr => "invalid UR sequence",
            Self::InvalidConfiguration => "invalid QR encoding configuration",
        })
    }
}

impl std::error::Error for QrCodecError {}

pub type Result<T> = core::result::Result<T, QrCodecError>;
