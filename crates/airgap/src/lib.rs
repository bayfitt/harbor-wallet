//! Offline optical exchange for the selected network. No wallet keys, signing, URL
//! handling, persistence, relay, clipboard or network capability.
#![forbid(unsafe_code)]

mod output;
use base64::{Engine, engine::general_purpose::STANDARD};
pub use qr_codec::CryptoAccount;
use qr_codec::{
    BbqrDecoder, BbqrEncoder, BbqrEncoding, BbqrFileType, UrDecoder, UrPayload, encode_crypto_psbt,
};
use qr_codec::{UrEncoder, UrType, encode_public_cbor};
use sha2::{Digest, Sha256};
use zeroize::{Zeroize, Zeroizing};

const MAX_PAYLOAD: usize = 256 * 1024;
const MAX_FRAME: usize = 4096;
const MAX_FRAMES: usize = 1500;
const MAX_IMAGE: usize = 1280 * 960;
const WALLET_PASSWORD_QR_PREFIX: &str = "harbor-unlock:v1:";
const WALLET_PASSWORD_HEX_LEN: usize = 32;

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum Error {
    #[error("Unrecognized QR or unexpected data for this screen.")]
    Format,
    #[error("Conflicting QR frames. Start a new scan.")]
    Conflict,
    #[error("Too large for a phone QR exchange. Use a file.")]
    Limit,
    #[error(
        "Check the Bitcoin network, address and BTC amount. Payment URLs and unknown options are refused."
    )]
    Address,
}
pub type Result<T> = std::result::Result<T, Error>;

/// Accept a tightly packed luminance plane only. The OS adapter releases
/// the camera buffer as soon as this one-frame operation returns.
pub fn decode(width: usize, height: usize, luma: &[u8]) -> Option<Vec<u8>> {
    if !(64..=1280).contains(&width)
        || !(64..=1280).contains(&height)
        || luma.len() > MAX_IMAGE
        || width.checked_mul(height) != Some(luma.len())
    {
        return None;
    }
    let mut image =
        rqrr::PreparedImage::prepare_from_greyscale(width, height, |x, y| luma[y * width + x]);
    let grids = image.detect_grids();
    // Multiple visible codes are ambiguous. Never make a selection for the user.
    let [code] = grids.as_slice() else {
        return None;
    };
    let mut out = Vec::new();
    code.decode_to(&mut out).ok()?;
    (!out.is_empty() && out.len() <= MAX_FRAME).then_some(out)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Format {
    Ur,
    Bbqr,
}
pub struct Deck {
    pub kind: Kind,
    frames: Vec<String>,
    pub format: Format,
    position: usize,
    pub playing: bool,
}
fn ur_frames(mut ur: UrEncoder) -> Result<Vec<String>> {
    let n = ur.fragment_count().max(1);
    if n > MAX_FRAMES {
        return Err(Error::Limit);
    }
    (0..n)
        .map(|_| {
            ur.next_part()
                .map(|s| s.to_ascii_uppercase())
                .map_err(|_| Error::Format)
        })
        .collect()
}
fn bbqr_frames(data: &[u8], ty: BbqrFileType) -> Result<Vec<String>> {
    BbqrEncoder::new(data, ty, BbqrEncoding::Base32, 232)
        .map_err(|_| Error::Limit)
        .map(BbqrEncoder::into_frames)
}
const INVITE_MAGIC: &[u8; 8] = b"HBR2INV1";
const INVITE_LIMIT: usize = 4096;
impl Drop for Deck {
    fn drop(&mut self) {
        self.frames.zeroize();
    }
}
impl Deck {
    /// Only for the owner to display to a chosen person in private. The
    /// digest catches mixed animations. Authenticate the pin independently.
    pub fn invitation(raw: &[u8]) -> Result<Self> {
        if !(1..=INVITE_LIMIT).contains(&raw.len()) {
            return Err(Error::Limit);
        }
        let mut packet = Zeroizing::new(Vec::with_capacity(40 + raw.len()));
        packet.extend_from_slice(INVITE_MAGIC);
        packet.extend_from_slice(&Sha256::digest(raw));
        packet.extend_from_slice(raw);
        Self::from_frames(
            bbqr_frames(&packet, BbqrFileType::Binary)?,
            Format::Bbqr,
            Kind::Invitation,
        )
    }
    pub fn new(psbt: &[u8], format: Format) -> Result<Self> {
        if psbt.len() > MAX_PAYLOAD {
            return Err(Error::Limit);
        }
        if !psbt.starts_with(b"psbt\xff") {
            return Err(Error::Format);
        }
        let frames = match format {
            Format::Ur => ur_frames(encode_crypto_psbt(psbt, 94).map_err(|_| Error::Format)?)?,
            Format::Bbqr => bbqr_frames(psbt, BbqrFileType::Psbt)?,
        };
        Self::from_frames(frames, format, Kind::Psbt)
    }
    pub fn policy(p: &multisig::Policy, format: Format) -> Result<Self> {
        let frames = match format {
            Format::Bbqr => bbqr_frames(
                p.multipath_descriptor()
                    .map_err(|_| Error::Format)?
                    .as_bytes(),
                BbqrFileType::Text,
            )?,
            Format::Ur => ur_frames(
                encode_public_cbor(
                    &output::policy(p).ok_or(Error::Format)?,
                    UrType::CryptoOutput,
                    94,
                )
                .map_err(|_| Error::Format)?,
            )?,
        };
        Self::from_frames(frames, format, Kind::Multisig)
    }
    pub fn cosigner(key: &str, format: Format) -> Result<Self> {
        let account = multisig::account(key).map_err(|_| Error::Format)?;
        let frames = match format {
            Format::Bbqr => bbqr_frames(key.as_bytes(), BbqrFileType::Text)?,
            Format::Ur => ur_frames(
                encode_public_cbor(
                    &output::cosigner(&account).ok_or(Error::Format)?,
                    UrType::CryptoHdkey,
                    80,
                )
                .map_err(|_| Error::Format)?,
            )?,
        };
        Self::from_frames(frames, format, Kind::Cosigner)
    }
    fn from_frames(frames: Vec<String>, format: Format, kind: Kind) -> Result<Self> {
        if frames.is_empty() || frames.len() > MAX_FRAMES {
            return Err(Error::Limit);
        }
        Ok(Self {
            kind,
            position: 0,
            playing: frames.len() > 1,
            frames,
            format,
        })
    }
    pub fn frame(&self) -> &str {
        &self.frames[self.position]
    }
    pub fn progress(&self) -> (usize, usize) {
        (self.position + 1, self.frames.len())
    }
    pub fn advance(&mut self, reverse: bool) {
        let n = self.frames.len();
        self.position = (self.position + if reverse { n - 1 } else { 1 }) % n;
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Recipient {
    pub address: String,
    pub sats: Option<u64>,
}
fn btc(text: &str) -> Result<u64> {
    let (whole, fraction) = match text.split_once('.') {
        Some((w, f)) if !f.is_empty() => (w, f),
        Some(_) => return Err(Error::Address),
        None => (text, ""),
    };
    if whole.is_empty()
        || fraction.len() > 8
        || !whole
            .bytes()
            .chain(fraction.bytes())
            .all(|b| b.is_ascii_digit())
    {
        return Err(Error::Address);
    }
    let value = format!("{}{:0<8}", whole, fraction)
        .parse::<u64>()
        .map_err(|_| Error::Address)?;
    if !(1..=wallet_policy::MAX_MONEY).contains(&value) {
        return Err(Error::Address);
    }
    Ok(value)
}
/// Support an address or the simple address/amount subset of BIP21. No
/// redirects, payer callback extensions, unsolicited labels or other options.
pub fn recipient(text: &str) -> Result<Recipient> {
    let text = text.trim();
    if !text.is_ascii() || text.len() > 1024 || text.bytes().any(|b| b.is_ascii_control()) {
        return Err(Error::Address);
    }
    let uri = text
        .get(..8)
        .is_some_and(|s| s.eq_ignore_ascii_case("bitcoin:"));
    let (address, query) = if uri {
        text[8..]
            .split_once('?')
            .map_or((&text[8..], None), |(a, q)| (a, Some(q)))
    } else {
        (text, None)
    };
    wallet_keys::testnet_address_to_script_pubkey(address).map_err(|_| Error::Address)?;
    let mut sats = None;
    if let Some(q) = query {
        for part in q.split('&') {
            let Some(("amount", amount)) = part.split_once('=') else {
                return Err(Error::Address);
            };
            if sats.replace(btc(amount)?).is_some() {
                return Err(Error::Address);
            }
        }
    }
    Ok(Recipient {
        address: address.into(),
        sats,
    })
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    Payment,
    WalletPassword,
    PrivateRoute,
    Invitation,
    Psbt,
    Account,
    Multisig,
    Cosigner,
}
pub enum Payload {
    Payment(Recipient),
    WalletPassword(Zeroizing<String>),
    PrivateRoute(String),
    Invitation(Zeroizing<Vec<u8>>),
    Psbt(Vec<u8>),
    Descriptor(String),
    Account(CryptoAccount),
    Multisig(multisig::Policy),
    Cosigner(String),
}
enum Decoder {
    None,
    Bbqr(BbqrDecoder),
    Ur(UrDecoder),
}
pub struct Reader {
    kind: Kind,
    active: Decoder,
    count: usize,
    previous: Zeroizing<Vec<u8>>,
    done: bool,
}
impl Reader {
    pub fn new(kind: Kind) -> Self {
        Self {
            kind,
            active: Decoder::None,
            count: 0,
            previous: Zeroizing::new(Vec::new()),
            done: false,
        }
    }
    pub fn frames_seen(&self) -> usize {
        self.count
    }
    pub fn receive(&mut self, data: &[u8]) -> Result<Option<Payload>> {
        if self.done {
            return Err(Error::Conflict);
        }
        if data.is_empty() || data.len() > MAX_FRAME || self.count >= MAX_FRAMES * 3 {
            return Err(Error::Limit);
        }
        if data == self.previous.as_slice() {
            return Ok(None);
        }
        self.previous.zeroize();
        self.previous.extend_from_slice(data);
        self.count += 1;
        let payload = self.read(data);
        if !matches!(payload, Ok(None)) {
            self.done = true;
        }
        payload
    }
    fn read_public(&self, text: &str) -> Result<Option<Payload>> {
        let s = text.trim();
        let bsms = self.kind == Kind::Cosigner && s.starts_with("BSMS 1.0\n");
        if !s.is_ascii()
            || s.bytes()
                .any(|b| b.is_ascii_control() && !(bsms && b == b'\n'))
        {
            return Err(Error::Format);
        }
        let item = match self.kind {
            Kind::Multisig => {
                Payload::Multisig(multisig::Policy::from_descriptor(s).map_err(|_| Error::Format)?)
            }
            Kind::Cosigner => {
                if bsms {
                    let record = multisig::BsmsKeyRecord::parse(s).map_err(|_| Error::Format)?;
                    record.account().map_err(|_| Error::Format)?;
                    Payload::Cosigner(record.key().to_owned())
                } else {
                    multisig::validate_cosigner(s).map_err(|_| Error::Format)?;
                    Payload::Cosigner(s.to_owned())
                }
            }
            _ => return Err(Error::Format),
        };
        Ok(Some(item))
    }
    fn read(&mut self, data: &[u8]) -> Result<Option<Payload>> {
        if self.kind == Kind::WalletPassword {
            return decode_wallet_password_qr(data)
                .map(Payload::WalletPassword)
                .map(Some);
        }
        if self.kind == Kind::Psbt
            && data.starts_with(b"psbt\xff")
            && matches!(self.active, Decoder::None)
        {
            return Ok(Some(Payload::Psbt(data.to_vec())));
        }
        let text = std::str::from_utf8(data).map_err(|_| Error::Format)?.trim();
        let bsms = self.kind == Kind::Cosigner && text.starts_with("BSMS 1.0\n");
        if !text.is_ascii()
            || text
                .bytes()
                .any(|b| b.is_ascii_control() && !(bsms && b == b'\n'))
        {
            return Err(Error::Format);
        }
        if self.kind == Kind::Invitation && (text.len() > 232 || !text.starts_with("B$2B")) {
            return Err(Error::Format);
        }
        if self.kind == Kind::PrivateRoute {
            if text.len() > 384 || !text.starts_with("harbor-mesh-1/") {
                return Err(Error::Format);
            }
            return Ok(Some(Payload::PrivateRoute(text.to_owned())));
        }
        if self.kind == Kind::Payment {
            return Ok(Some(Payload::Payment(recipient(text)?)));
        }
        if text.starts_with("B$") {
            if matches!(self.active, Decoder::None) {
                self.active = Decoder::Bbqr(BbqrDecoder::new());
            }
            let Decoder::Bbqr(d) = &mut self.active else {
                return Err(Error::Conflict);
            };
            let decoded = d.push(text).map_err(|_| Error::Format)?;
            if self.kind == Kind::Invitation && d.total_parts().is_some_and(|n| n > 30) {
                return Err(Error::Limit);
            }
            let Some(file) = decoded else {
                return Ok(None);
            };
            if file.data.len() > MAX_PAYLOAD {
                return Err(Error::Limit);
            }
            return match (self.kind, file.file_type) {
                (Kind::Invitation, BbqrFileType::Binary) => {
                    let packet = Zeroizing::new(file.data);
                    if !(41..=40 + INVITE_LIMIT).contains(&packet.len())
                        || !packet.starts_with(INVITE_MAGIC)
                        || packet[8..40] != Sha256::digest(&packet[40..])[..]
                    {
                        return Err(Error::Conflict);
                    }
                    Ok(Some(Payload::Invitation(Zeroizing::new(
                        packet[40..].to_vec(),
                    ))))
                }
                (Kind::Psbt, BbqrFileType::Psbt) if file.data.starts_with(b"psbt\xff") => {
                    Ok(Some(Payload::Psbt(file.data)))
                }
                (Kind::Multisig | Kind::Cosigner, BbqrFileType::Text) => {
                    self.read_public(std::str::from_utf8(&file.data).map_err(|_| Error::Format)?)
                }
                (Kind::Account, BbqrFileType::Text) => Ok(Some(Payload::Descriptor(
                    String::from_utf8(file.data).map_err(|_| Error::Format)?,
                ))),
                _ => Err(Error::Format),
            };
        }
        if text.get(..3).is_some_and(|x| x.eq_ignore_ascii_case("ur:")) {
            let frame = text.to_ascii_lowercase();
            if matches!(self.active, Decoder::None) {
                self.active = Decoder::Ur(UrDecoder::new());
            }
            let Decoder::Ur(d) = &mut self.active else {
                return Err(Error::Conflict);
            };
            if !d.receive(&frame).map_err(|_| Error::Format)? {
                return Ok(None);
            }
            return match (self.kind, d.payload().ok_or(Error::Format)?) {
                (Kind::Psbt, UrPayload::CryptoPsbt(bytes)) if bytes.len() <= MAX_PAYLOAD => {
                    Ok(Some(Payload::Psbt(bytes.clone())))
                }
                (Kind::Multisig, UrPayload::CryptoOutput(raw)) => output::decode_policy(raw)
                    .map(Payload::Multisig)
                    .map(Some)
                    .ok_or(Error::Format),
                (Kind::Cosigner, UrPayload::CryptoOutput(raw)) => {
                    output::decode_cosigner(raw, true)
                        .map(Payload::Cosigner)
                        .map(Some)
                        .ok_or(Error::Format)
                }
                (Kind::Cosigner, UrPayload::CryptoHdkey(raw)) => {
                    output::decode_cosigner(raw, false)
                        .map(Payload::Cosigner)
                        .map(Some)
                        .ok_or(Error::Format)
                }
                (Kind::Cosigner, UrPayload::CryptoAccount(a)) => output::from_account(a)
                    .map(Payload::Cosigner)
                    .map(Some)
                    .ok_or(Error::Format),
                (Kind::Account, UrPayload::CryptoAccount(account)) => {
                    Ok(Some(Payload::Account(account.clone())))
                }
                _ => Err(Error::Format),
            };
        }
        if !matches!(self.active, Decoder::None) {
            return Err(Error::Conflict);
        }
        match self.kind {
            Kind::WalletPassword => Err(Error::Format),
            Kind::Cosigner | Kind::Multisig => self.read_public(text),
            Kind::Psbt => {
                let bytes = STANDARD.decode(text).map_err(|_| Error::Format)?;
                if !bytes.starts_with(b"psbt\xff") {
                    return Err(Error::Format);
                }
                Ok(Some(Payload::Psbt(bytes)))
            }
            Kind::Account
                if text.starts_with("wpkh(") || text.starts_with(harbor_net::XPUB_TEXT) =>
            {
                Ok(Some(Payload::Descriptor(text.into())))
            }
            _ => Err(Error::Format),
        }
    }
}

/// Returns the versioned QR text for one generated 128-bit wallet password.
/// Custom passwords are deliberately not converted to this representation.
pub fn encode_wallet_password_qr(password: &str) -> Result<String> {
    if !is_generated_wallet_password(password) {
        return Err(Error::Format);
    }
    let mut payload = String::with_capacity(WALLET_PASSWORD_QR_PREFIX.len() + password.len());
    payload.push_str(WALLET_PASSWORD_QR_PREFIX);
    payload.push_str(password);
    Ok(payload)
}

/// Accepts only the canonical versioned representation and returns the
/// password in zeroizing memory for the wallet-unlock caller.
pub fn decode_wallet_password_qr(data: &[u8]) -> Result<Zeroizing<String>> {
    if data.len() != WALLET_PASSWORD_QR_PREFIX.len() + WALLET_PASSWORD_HEX_LEN
        || !data.starts_with(WALLET_PASSWORD_QR_PREFIX.as_bytes())
    {
        return Err(Error::Format);
    }
    let password =
        std::str::from_utf8(&data[WALLET_PASSWORD_QR_PREFIX.len()..]).map_err(|_| Error::Format)?;
    if !is_generated_wallet_password(password) {
        return Err(Error::Format);
    }
    Ok(Zeroizing::new(password.to_owned()))
}

fn is_generated_wallet_password(password: &str) -> bool {
    password.len() == WALLET_PASSWORD_HEX_LEN
        && password
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

#[cfg(test)]
mod tests;
