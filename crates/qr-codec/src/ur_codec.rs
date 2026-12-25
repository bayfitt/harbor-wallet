use minicbor::bytes::ByteVec;

use crate::{CryptoAccount, MAX_TRANSFER_BYTES, QrCodecError, Result};

const MAX_UR_FRAME_CHARS: usize = 16 * 1024;
const MAX_UR_FRAGMENT_BYTES: usize = 7_000;
const MAX_UR_FRAGMENTS: u32 = 8_192;
const MAX_UR_SEQUENCE: u32 = 100_000;

/// Supported Blockchain Commons UR types.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UrType {
    CryptoPsbt,
    CryptoAccount,
    CryptoOutput,
    CryptoHdkey,
}

impl UrType {
    fn name(self) -> &'static str {
        match self {
            Self::CryptoPsbt => "crypto-psbt",
            Self::CryptoAccount => "crypto-account",
            Self::CryptoOutput => "crypto-output",
            Self::CryptoHdkey => "crypto-hdkey",
        }
    }

    fn parse(value: &str) -> Result<Self> {
        match value {
            "crypto-psbt" => Ok(Self::CryptoPsbt),
            "crypto-account" => Ok(Self::CryptoAccount),
            "crypto-output" => Ok(Self::CryptoOutput),
            "crypto-hdkey" => Ok(Self::CryptoHdkey),
            _ => Err(QrCodecError::UnsupportedType),
        }
    }
}

/// Completed UR transport payload.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum UrPayload {
    CryptoPsbt(Vec<u8>),
    CryptoAccount(CryptoAccount),
    /// Untrusted CBOR. The recipient must validate all fields and policy.
    CryptoOutput(Vec<u8>),
    /// Untrusted CBOR. A private or master key must never become a cosigner.
    CryptoHdkey(Vec<u8>),
}

enum UrStream {
    Single(String),
    Fountain(ur::Encoder<'static>),
}

/// Produces single-part or fountain-coded UR frames.
pub struct UrEncoder {
    stream: UrStream,
    fragment_count: usize,
}

impl UrEncoder {
    fn new(ur_type: UrType, cbor: &[u8], max_fragment_bytes: usize) -> Result<Self> {
        if cbor.is_empty() || cbor.len() > MAX_TRANSFER_BYTES + 32 * 1024 || max_fragment_bytes == 0
        {
            return Err(if cbor.len() > MAX_TRANSFER_BYTES + 32 * 1024 {
                QrCodecError::LimitExceeded
            } else {
                QrCodecError::InvalidConfiguration
            });
        }
        if cbor.len() <= max_fragment_bytes && cbor.len() <= MAX_UR_FRAME_CHARS / 2 {
            let value = ur::try_encode(cbor, &ur::Type::Custom(ur_type.name()))
                .map_err(|_| QrCodecError::InvalidUr)?;
            if value.len() <= MAX_UR_FRAME_CHARS {
                return Ok(Self {
                    stream: UrStream::Single(value),
                    fragment_count: 1,
                });
            }
        }

        let fragment_bytes = max_fragment_bytes.min(MAX_UR_FRAGMENT_BYTES);
        if fragment_bytes == 0 {
            return Err(QrCodecError::InvalidConfiguration);
        }
        let encoder = ur::Encoder::new(cbor, fragment_bytes, ur_type.name())
            .map_err(|_| QrCodecError::InvalidConfiguration)?;
        let fragment_count = encoder.fragment_count();
        if fragment_count > MAX_UR_FRAGMENTS as usize {
            return Err(QrCodecError::LimitExceeded);
        }
        Ok(Self {
            stream: UrStream::Fountain(encoder),
            fragment_count,
        })
    }

    /// Returns the next frame. Single-part data returns the same frame on each call.
    pub fn next_part(&mut self) -> Result<String> {
        match &mut self.stream {
            UrStream::Single(frame) => Ok(frame.clone()),
            UrStream::Fountain(encoder) => encoder.next_part().map_err(|_| QrCodecError::InvalidUr),
        }
    }

    pub fn fragment_count(&self) -> usize {
        self.fragment_count
    }

    pub fn is_multipart(&self) -> bool {
        matches!(self.stream, UrStream::Fountain(_))
    }
}

/// UR encoder for PSBT bytes, using the BCR `crypto-psbt` byte-string form.
pub fn encode_crypto_psbt(psbt: &[u8], max_fragment_bytes: usize) -> Result<UrEncoder> {
    validate_psbt(psbt)?;
    let cbor =
        minicbor::to_vec(ByteVec::from(psbt.to_vec())).map_err(|_| QrCodecError::InvalidCbor)?;
    UrEncoder::new(UrType::CryptoPsbt, &cbor, max_fragment_bytes)
}

/// UR encoder for the BCR `crypto-account` untagged CBOR map.
pub fn encode_crypto_account(
    account: &CryptoAccount,
    max_fragment_bytes: usize,
) -> Result<UrEncoder> {
    let cbor = account.to_cbor()?;
    UrEncoder::new(UrType::CryptoAccount, &cbor, max_fragment_bytes)
}

/// Bounded, already-encoded output or HD key, with semantic validation
/// performed by the policy layer before display and after receipt.
pub fn encode_public_cbor(cbor: &[u8], ty: UrType, size: usize) -> Result<UrEncoder> {
    if !matches!(ty, UrType::CryptoOutput | UrType::CryptoHdkey) {
        return Err(QrCodecError::UnsupportedType);
    }
    if cbor.len() > 32768 {
        return Err(QrCodecError::LimitExceeded);
    }
    UrEncoder::new(ty, cbor, size)
}

/// Collects single-part or multipart URs. Each stream has exactly one type.
#[derive(Default)]
pub struct UrDecoder {
    expected_type: Option<UrType>,
    fountain: ur::Decoder,
    result: Option<UrPayload>,
}

impl UrDecoder {
    pub fn new() -> Self {
        Self::default()
    }

    /// Adds one UR frame and returns true when the complete payload is available.
    pub fn receive(&mut self, frame: &str) -> Result<bool> {
        if frame.len() > MAX_UR_FRAME_CHARS || !frame.is_ascii() {
            return Err(QrCodecError::LimitExceeded);
        }
        if self.result.is_some() {
            return Err(QrCodecError::ConflictingPart);
        }
        let (kind, cbor) = ur::ur::decode(frame).map_err(|_| QrCodecError::InvalidUr)?;
        let raw_type = frame
            .get(3..)
            .and_then(|tail| tail.split('/').next())
            .ok_or(QrCodecError::InvalidUr)?;
        let ur_type = UrType::parse(&raw_type.to_ascii_lowercase())?;
        if self.expected_type.is_some_and(|current| current != ur_type) {
            return Err(QrCodecError::InconsistentPart);
        }

        match kind {
            ur::ur::Kind::SinglePart => {
                if self.expected_type.is_some() {
                    return Err(QrCodecError::InconsistentPart);
                }
                let payload = decode_payload(ur_type, &cbor)?;
                self.expected_type = Some(ur_type);
                self.result = Some(payload);
                Ok(true)
            }
            ur::ur::Kind::MultiPart => {
                validate_fountain_part(&cbor)?;
                self.fountain
                    .receive(frame)
                    .map_err(|_| QrCodecError::InvalidUr)?;
                if self.fountain.ur_type() != Some(ur_type.name()) {
                    return Err(QrCodecError::InconsistentPart);
                }
                self.expected_type = Some(ur_type);
                if self.fountain.complete() {
                    let message = self
                        .fountain
                        .message()
                        .map_err(|_| QrCodecError::InvalidUr)?
                        .ok_or(QrCodecError::Incomplete)?;
                    self.result = Some(decode_payload(ur_type, &message)?);
                    Ok(true)
                } else {
                    Ok(false)
                }
            }
        }
    }

    pub fn complete(&self) -> bool {
        self.result.is_some()
    }

    pub fn ur_type(&self) -> Option<UrType> {
        self.expected_type
    }

    pub fn payload(&self) -> Option<&UrPayload> {
        self.result.as_ref()
    }

    pub fn into_payload(self) -> Result<UrPayload> {
        self.result.ok_or(QrCodecError::Incomplete)
    }
}

fn validate_psbt(psbt: &[u8]) -> Result<()> {
    if psbt.len() > MAX_TRANSFER_BYTES {
        return Err(QrCodecError::LimitExceeded);
    }
    if psbt.len() < 6 || !psbt.starts_with(b"psbt\xff") || !validate_psbt_maps(psbt) {
        return Err(QrCodecError::InvalidPsbt);
    }
    Ok(())
}

fn validate_psbt_maps(psbt: &[u8]) -> bool {
    let mut position = 5;
    let Some(global) = read_psbt_map(psbt, &mut position) else {
        return false;
    };
    let version = match global.version {
        Some(0) | None => 0,
        Some(2) => 2,
        Some(_) => return false,
    };
    let (input_count, output_count) = if version == 0 {
        let Some(unsigned_tx) = global.unsigned_tx else {
            return false;
        };
        let Some(counts) = parse_unsigned_tx_counts(unsigned_tx) else {
            return false;
        };
        counts
    } else {
        if global.unsigned_tx.is_some() {
            return false;
        }
        let (Some(inputs), Some(outputs)) = (global.input_count, global.output_count) else {
            return false;
        };
        (inputs, outputs)
    };
    if input_count == 0 || output_count == 0 || input_count > 100_000 || output_count > 100_000 {
        return false;
    }
    for _ in 0..input_count.saturating_add(output_count) {
        if read_psbt_map(psbt, &mut position).is_none() {
            return false;
        }
    }
    position == psbt.len()
}

#[derive(Default)]
struct GlobalPsbtFields<'a> {
    unsigned_tx: Option<&'a [u8]>,
    version: Option<u32>,
    input_count: Option<u64>,
    output_count: Option<u64>,
}

fn read_psbt_map<'a>(bytes: &'a [u8], position: &mut usize) -> Option<GlobalPsbtFields<'a>> {
    use std::collections::BTreeSet;

    let mut fields = GlobalPsbtFields::default();
    let mut seen = BTreeSet::<Vec<u8>>::new();
    let mut entries = 0usize;
    loop {
        let key_len = usize::try_from(read_compact_size(bytes, position)?).ok()?;
        if key_len == 0 {
            return Some(fields);
        }
        entries = entries.checked_add(1)?;
        if entries > 100_000 {
            return None;
        }
        let key = take(bytes, position, key_len)?;
        if !seen.insert(key.to_vec()) {
            return None;
        }
        let value_len = usize::try_from(read_compact_size(bytes, position)?).ok()?;
        let value = take(bytes, position, value_len)?;
        if key.len() == 1 {
            match key[0] {
                0x00 => fields.unsigned_tx = Some(value),
                0xfb => {
                    if value.len() != 4 {
                        return None;
                    }
                    fields.version = Some(u32::from_le_bytes(value.try_into().ok()?));
                }
                0x04 => fields.input_count = parse_single_compact(value),
                0x05 => fields.output_count = parse_single_compact(value),
                _ => {}
            }
        }
    }
}

fn parse_single_compact(bytes: &[u8]) -> Option<u64> {
    let mut position = 0;
    let value = read_compact_size(bytes, &mut position)?;
    (position == bytes.len()).then_some(value)
}

fn parse_unsigned_tx_counts(tx: &[u8]) -> Option<(u64, u64)> {
    let mut position = 0usize;
    take(tx, &mut position, 4)?;
    let inputs = read_compact_size(tx, &mut position)?;
    if inputs == 0 || inputs > 100_000 {
        return None;
    }
    for _ in 0..inputs {
        take(tx, &mut position, 36)?;
        let script_len = usize::try_from(read_compact_size(tx, &mut position)?).ok()?;
        take(tx, &mut position, script_len)?;
        take(tx, &mut position, 4)?;
    }
    let outputs = read_compact_size(tx, &mut position)?;
    if outputs == 0 || outputs > 100_000 {
        return None;
    }
    for _ in 0..outputs {
        take(tx, &mut position, 8)?;
        let script_len = usize::try_from(read_compact_size(tx, &mut position)?).ok()?;
        take(tx, &mut position, script_len)?;
    }
    take(tx, &mut position, 4)?;
    (position == tx.len()).then_some((inputs, outputs))
}

fn read_compact_size(bytes: &[u8], position: &mut usize) -> Option<u64> {
    let first = *take(bytes, position, 1)?.first()?;
    match first {
        value @ 0..=0xfc => Some(u64::from(value)),
        0xfd => {
            let value = u64::from(u16::from_le_bytes(
                take(bytes, position, 2)?.try_into().ok()?,
            ));
            (value >= 0xfd).then_some(value)
        }
        0xfe => {
            let value = u64::from(u32::from_le_bytes(
                take(bytes, position, 4)?.try_into().ok()?,
            ));
            (value > 0xffff).then_some(value)
        }
        0xff => {
            let value = u64::from_le_bytes(take(bytes, position, 8)?.try_into().ok()?);
            (value > 0xffff_ffff).then_some(value)
        }
    }
}

fn take<'a>(bytes: &'a [u8], position: &mut usize, length: usize) -> Option<&'a [u8]> {
    let end = position.checked_add(length)?;
    let result = bytes.get(*position..end)?;
    *position = end;
    Some(result)
}

fn decode_payload(ur_type: UrType, cbor: &[u8]) -> Result<UrPayload> {
    match ur_type {
        UrType::CryptoPsbt => {
            if cbor.len() > MAX_TRANSFER_BYTES + 9 {
                return Err(QrCodecError::LimitExceeded);
            }
            let mut decoder = minicbor::Decoder::new(cbor);
            let data = decoder.bytes().map_err(|_| QrCodecError::InvalidCbor)?;
            if decoder.position() != cbor.len() {
                return Err(QrCodecError::InvalidCbor);
            }
            let bytes: ByteVec = ByteVec::from(data.to_vec());
            validate_psbt(&bytes)?;
            Ok(UrPayload::CryptoPsbt(bytes.into()))
        }
        UrType::CryptoAccount => CryptoAccount::from_cbor(cbor).map(UrPayload::CryptoAccount),
        UrType::CryptoOutput | UrType::CryptoHdkey if cbor.len() > 32768 => {
            Err(QrCodecError::LimitExceeded)
        }
        UrType::CryptoOutput => Ok(UrPayload::CryptoOutput(cbor.to_vec())),
        UrType::CryptoHdkey => Ok(UrPayload::CryptoHdkey(cbor.to_vec())),
    }
}

fn validate_fountain_part(cbor: &[u8]) -> Result<()> {
    let mut decoder = minicbor::Decoder::new(cbor);
    if decoder.array().map_err(|_| QrCodecError::InvalidCbor)? != Some(5) {
        return Err(QrCodecError::InvalidCbor);
    }
    let sequence = decoder.u32().map_err(|_| QrCodecError::InvalidCbor)?;
    let count = decoder.u32().map_err(|_| QrCodecError::InvalidCbor)?;
    let message_len = decoder.u32().map_err(|_| QrCodecError::InvalidCbor)? as usize;
    let _checksum = decoder.u32().map_err(|_| QrCodecError::InvalidCbor)?;
    let fragment = decoder.bytes().map_err(|_| QrCodecError::InvalidCbor)?;
    if decoder.position() != cbor.len()
        || sequence == 0
        || sequence > MAX_UR_SEQUENCE
        || count == 0
        || count > MAX_UR_FRAGMENTS
        || sequence > count.saturating_add(MAX_UR_SEQUENCE - MAX_UR_FRAGMENTS)
        || message_len == 0
        || message_len > MAX_TRANSFER_BYTES + 32 * 1024
        || fragment.is_empty()
        || fragment.len() > 16 * 1024
    {
        return Err(QrCodecError::LimitExceeded);
    }
    Ok(())
}
