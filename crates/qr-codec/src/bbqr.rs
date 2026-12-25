use crate::{MAX_TRANSFER_BYTES, QrCodecError, Result};

const HEADER_LEN: usize = 8;
const MAX_FRAME_CHARS: usize = 4_296;
const MAX_PARTS: usize = 1_295;
const BASE32: &[u8; 32] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";

/// BBQr encodings defined by the public protocol.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BbqrEncoding {
    /// Uppercase hexadecimal.
    Hex,
    /// Unpadded RFC 4648 Base32.
    Base32,
    /// Raw DEFLATE (10-bit window), then unpadded RFC 4648 Base32.
    ZlibBase32,
}

impl BbqrEncoding {
    fn code(self) -> char {
        match self {
            Self::Hex => 'H',
            Self::Base32 => '2',
            Self::ZlibBase32 => 'Z',
        }
    }

    fn from_code(value: u8) -> Result<Self> {
        match value {
            b'H' => Ok(Self::Hex),
            b'2' => Ok(Self::Base32),
            b'Z' => Ok(Self::ZlibBase32),
            _ => Err(QrCodecError::UnsupportedType),
        }
    }
}

/// Standard BBQr payload type codes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BbqrFileType {
    Psbt,
    Transaction,
    Json,
    Cbor,
    Text,
    Binary,
    Executable,
}

impl BbqrFileType {
    fn code(self) -> char {
        match self {
            Self::Psbt => 'P',
            Self::Transaction => 'T',
            Self::Json => 'J',
            Self::Cbor => 'C',
            Self::Text => 'U',
            Self::Binary => 'B',
            Self::Executable => 'X',
        }
    }

    fn from_code(value: u8) -> Result<Self> {
        match value {
            b'P' => Ok(Self::Psbt),
            b'T' => Ok(Self::Transaction),
            b'J' => Ok(Self::Json),
            b'C' => Ok(Self::Cbor),
            b'U' => Ok(Self::Text),
            b'B' => Ok(Self::Binary),
            b'X' => Ok(Self::Executable),
            _ => Err(QrCodecError::UnsupportedType),
        }
    }
}

/// A fully reassembled BBQr file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BbqrFile {
    pub file_type: BbqrFileType,
    pub data: Vec<u8>,
}

/// Creates BBQr frames. `max_frame_chars` includes the eight-character header.
#[derive(Debug, Clone)]
pub struct BbqrEncoder {
    frames: Vec<String>,
}

impl BbqrEncoder {
    /// Encodes a file into equal-sized, order-independent BBQr frames.
    pub fn new(
        data: &[u8],
        file_type: BbqrFileType,
        encoding: BbqrEncoding,
        max_frame_chars: usize,
    ) -> Result<Self> {
        if data.is_empty()
            || data.len() > MAX_TRANSFER_BYTES
            || !(HEADER_LEN + 2..=MAX_FRAME_CHARS).contains(&max_frame_chars)
        {
            return Err(if data.len() > MAX_TRANSFER_BYTES {
                QrCodecError::LimitExceeded
            } else {
                QrCodecError::InvalidConfiguration
            });
        }

        let encoded_bytes = zeroize::Zeroizing::new(match encoding {
            BbqrEncoding::Hex => hex_encode(data),
            BbqrEncoding::Base32 => base32_encode(data),
            BbqrEncoding::ZlibBase32 => base32_encode(&deflate_window_10(data)?),
        });
        let mut chunk_chars = max_frame_chars - HEADER_LEN;
        match encoding {
            BbqrEncoding::Hex => chunk_chars -= chunk_chars % 2,
            BbqrEncoding::Base32 | BbqrEncoding::ZlibBase32 => {
                chunk_chars -= chunk_chars % 8;
            }
        }
        if chunk_chars == 0 {
            return Err(QrCodecError::InvalidConfiguration);
        }

        let count = encoded_bytes.len().div_ceil(chunk_chars);
        if count == 0 || count > MAX_PARTS {
            return Err(QrCodecError::LimitExceeded);
        }
        let mut frames = Vec::with_capacity(count);
        for (index, chunk) in encoded_bytes.as_bytes().chunks(chunk_chars).enumerate() {
            let payload = core::str::from_utf8(chunk).map_err(|_| QrCodecError::InvalidPayload)?;
            frames.push(format!(
                "B${}{}{}{}{}{}{}",
                encoding.code(),
                file_type.code(),
                base36_digit((count / 36) as u8) as char,
                base36_digit((count % 36) as u8) as char,
                base36_digit((index / 36) as u8) as char,
                base36_digit((index % 36) as u8) as char,
                payload
            ));
        }
        Ok(Self { frames })
    }

    /// Frames to display in sequence. All frames are bounded by the requested length.
    pub fn frames(&self) -> &[String] {
        &self.frames
    }

    /// Consumes the encoder and returns all frames.
    pub fn into_frames(self) -> Vec<String> {
        self.frames
    }
}

/// Collects BBQr frames in any order. Repeated identical frames are harmless.
#[derive(Default)]
pub struct BbqrDecoder {
    meta: Option<(BbqrEncoding, BbqrFileType, usize)>,
    parts: Vec<Option<String>>,
    encoded_len: usize,
}

impl Drop for BbqrDecoder {
    fn drop(&mut self) {
        use zeroize::Zeroize;
        self.parts.zeroize();
    }
}
impl std::fmt::Debug for BbqrDecoder {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("BbqrDecoder")
            .field("parts", &self.received_parts())
            .finish_non_exhaustive()
    }
}
impl BbqrDecoder {
    pub fn new() -> Self {
        Self::default()
    }

    /// Adds one frame; returns the complete file once every frame has arrived.
    pub fn push(&mut self, frame: &str) -> Result<Option<BbqrFile>> {
        let parsed = parse_frame(frame)?;
        let meta = (parsed.encoding, parsed.file_type, parsed.count);
        if let Some(current) = self.meta {
            if current != meta {
                return Err(QrCodecError::InconsistentPart);
            }
        } else {
            self.meta = Some(meta);
            self.parts.resize(parsed.count, None);
        }

        let slot = self
            .parts
            .get_mut(parsed.index)
            .ok_or(QrCodecError::InvalidHeader)?;
        if let Some(old) = slot {
            return if old == parsed.payload {
                if self.parts.iter().all(Option::is_some) {
                    self.assemble().map(Some)
                } else {
                    Ok(None)
                }
            } else {
                Err(QrCodecError::ConflictingPart)
            };
        }
        self.encoded_len = self
            .encoded_len
            .checked_add(parsed.payload.len())
            .ok_or(QrCodecError::LimitExceeded)?;
        if self.encoded_len > MAX_TRANSFER_BYTES * 2 {
            return Err(QrCodecError::LimitExceeded);
        }
        *slot = Some(parsed.payload.to_owned());
        if self.parts.iter().all(Option::is_some) {
            self.assemble().map(Some)
        } else {
            Ok(None)
        }
    }

    pub fn received_parts(&self) -> usize {
        self.parts.iter().filter(|part| part.is_some()).count()
    }

    pub fn total_parts(&self) -> Option<usize> {
        self.meta.map(|(_, _, total)| total)
    }

    fn assemble(&self) -> Result<BbqrFile> {
        let (encoding, file_type, _) = self.meta.ok_or(QrCodecError::Incomplete)?;
        let mut text = zeroize::Zeroizing::new(String::with_capacity(self.encoded_len));
        for part in &self.parts {
            text.push_str(part.as_deref().ok_or(QrCodecError::Incomplete)?);
        }
        let data = match encoding {
            BbqrEncoding::Hex => hex_decode(&text)?,
            BbqrEncoding::Base32 => base32_decode(&text)?,
            BbqrEncoding::ZlibBase32 => {
                let compressed = base32_decode(&text)?;
                miniz_oxide::inflate::decompress_to_vec_with_limit(&compressed, MAX_TRANSFER_BYTES)
                    .map_err(|_| QrCodecError::InvalidPayload)?
            }
        };
        if data.len() > MAX_TRANSFER_BYTES {
            return Err(QrCodecError::LimitExceeded);
        }
        Ok(BbqrFile { file_type, data })
    }
}

struct ParsedFrame<'a> {
    encoding: BbqrEncoding,
    file_type: BbqrFileType,
    count: usize,
    index: usize,
    payload: &'a str,
}

fn parse_frame(frame: &str) -> Result<ParsedFrame<'_>> {
    if frame.len() > MAX_FRAME_CHARS || frame.len() <= HEADER_LEN || !frame.is_ascii() {
        return Err(QrCodecError::InvalidHeader);
    }
    let bytes = frame.as_bytes();
    if &bytes[..2] != b"B$" {
        return Err(QrCodecError::InvalidHeader);
    }
    let encoding = BbqrEncoding::from_code(bytes[2])?;
    let file_type = BbqrFileType::from_code(bytes[3])?;
    let count = parse_base36_pair(&bytes[4..6])?;
    let index = parse_base36_pair(&bytes[6..8])?;
    if count == 0 || count > MAX_PARTS || index >= count {
        return Err(QrCodecError::InvalidHeader);
    }
    let payload = &frame[HEADER_LEN..];
    match encoding {
        BbqrEncoding::Hex => {
            if payload.is_empty()
                || !payload.len().is_multiple_of(2)
                || !payload.bytes().all(is_hex)
            {
                return Err(QrCodecError::InvalidPayload);
            }
        }
        BbqrEncoding::Base32 | BbqrEncoding::ZlibBase32 => {
            if payload.is_empty()
                || !payload.bytes().all(is_base32)
                || (index + 1 < count && !payload.len().is_multiple_of(8))
            {
                return Err(QrCodecError::InvalidPayload);
            }
        }
    }
    Ok(ParsedFrame {
        encoding,
        file_type,
        count,
        index,
        payload,
    })
}

fn parse_base36_pair(bytes: &[u8]) -> Result<usize> {
    if bytes.len() != 2 {
        return Err(QrCodecError::InvalidHeader);
    }
    let digit = |b: u8| match b {
        b'0'..=b'9' => Some((b - b'0') as usize),
        b'A'..=b'Z' => Some((b - b'A' + 10) as usize),
        _ => None,
    };
    Ok(digit(bytes[0]).ok_or(QrCodecError::InvalidHeader)? * 36
        + digit(bytes[1]).ok_or(QrCodecError::InvalidHeader)?)
}

fn base36_digit(value: u8) -> u8 {
    if value < 10 {
        b'0' + value
    } else {
        b'A' + (value - 10)
    }
}

fn is_hex(value: u8) -> bool {
    value.is_ascii_digit() || (b'A'..=b'F').contains(&value)
}

fn is_base32(value: u8) -> bool {
    value.is_ascii_uppercase() || (b'2'..=b'7').contains(&value)
}

fn hex_encode(data: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    let mut text = String::with_capacity(data.len() * 2);
    for byte in data {
        text.push(HEX[(byte >> 4) as usize] as char);
        text.push(HEX[(byte & 0x0f) as usize] as char);
    }
    text
}

fn hex_decode(text: &str) -> Result<Vec<u8>> {
    if !text.len().is_multiple_of(2) {
        return Err(QrCodecError::InvalidPayload);
    }
    text.as_bytes()
        .as_chunks::<2>()
        .0
        .iter()
        .map(|pair| {
            Ok(
                (hex_digit(pair[0]).ok_or(QrCodecError::InvalidPayload)? << 4)
                    | hex_digit(pair[1]).ok_or(QrCodecError::InvalidPayload)?,
            )
        })
        .collect()
}

fn hex_digit(value: u8) -> Option<u8> {
    match value {
        b'0'..=b'9' => Some(value - b'0'),
        b'A'..=b'F' => Some(value - b'A' + 10),
        _ => None,
    }
}

fn base32_encode(data: &[u8]) -> String {
    let mut out = String::with_capacity(data.len().saturating_mul(8).div_ceil(5));
    let mut acc = 0_u32;
    let mut bits = 0_u8;
    for &byte in data {
        acc = (acc << 8) | u32::from(byte);
        bits += 8;
        while bits >= 5 {
            bits -= 5;
            out.push(BASE32[((acc >> bits) & 31) as usize] as char);
        }
    }
    if bits > 0 {
        out.push(BASE32[((acc << (5 - bits)) & 31) as usize] as char);
    }
    out
}

fn base32_decode(text: &str) -> Result<Vec<u8>> {
    if text.is_empty() || text.len() % 8 == 1 || text.len() % 8 == 3 || text.len() % 8 == 6 {
        return Err(QrCodecError::InvalidPayload);
    }
    let mut out = Vec::with_capacity(text.len().saturating_mul(5) / 8);
    let mut acc = 0_u16;
    let mut bits = 0_u8;
    for byte in text.bytes() {
        let value = BASE32
            .iter()
            .position(|&candidate| candidate == byte)
            .ok_or(QrCodecError::InvalidPayload)? as u16;
        acc = (acc << 5) | value;
        bits += 5;
        if bits >= 8 {
            bits -= 8;
            out.push((acc >> bits) as u8);
            acc &= (1 << bits) - 1;
        }
    }
    if bits > 0 && (acc & ((1 << bits) - 1)) != 0 {
        return Err(QrCodecError::InvalidPayload);
    }
    if out.is_empty() {
        return Err(QrCodecError::InvalidPayload);
    }
    Ok(out)
}

fn deflate_window_10(data: &[u8]) -> Result<Vec<u8>> {
    use miniz_oxide::deflate::core::{
        CompressionStrategy, CompressorOxide, TDEFLFlush, TDEFLStatus, compress,
    };
    let mut compressor =
        CompressorOxide::with_params(DataFormat::Raw, 10, CompressionStrategy::Default, 10);
    let mut remaining = data;
    let mut out = Vec::with_capacity(data.len().min(4_096));
    loop {
        let old_len = out.len();
        let extra = data.len().saturating_div(2).max(256);
        out.resize(old_len + extra, 0);
        let (status, used, written) = compress(
            &mut compressor,
            remaining,
            &mut out[old_len..],
            TDEFLFlush::Finish,
        );
        remaining = &remaining[used..];
        out.truncate(old_len + written);
        match status {
            TDEFLStatus::Done => return Ok(out),
            TDEFLStatus::Okay => {
                if written == 0 && used == 0 {
                    return Err(QrCodecError::InvalidPayload);
                }
            }
            _ => return Err(QrCodecError::InvalidPayload),
        }
    }
}

use miniz_oxide::DataFormat;
