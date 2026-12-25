use crate::{QrCodecError, Result};

const MAX_ACCOUNT_CBOR: usize = 32 * 1024;
const MAX_OUTPUT_DESCRIPTORS: usize = 64;
const CRYPTO_OUTPUT_TAG: u64 = 308;

/// The BCR-2020-015 `crypto-account` envelope.
///
/// The account stores each already-encoded `#6.308(crypto-output)` item as CBOR.
/// This lets wallet code retain full control over descriptor policy while this
/// type validates and serializes the interoperable account container.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CryptoAccount {
    fingerprint: [u8; 4],
    output_descriptors: Vec<Vec<u8>>,
}

impl CryptoAccount {
    /// Constructs an account from BIP-32 master fingerprint and tagged output items.
    pub fn new(fingerprint: [u8; 4], output_descriptors: Vec<Vec<u8>>) -> Result<Self> {
        if output_descriptors.is_empty() || output_descriptors.len() > MAX_OUTPUT_DESCRIPTORS {
            return Err(QrCodecError::InvalidCbor);
        }
        let total = output_descriptors
            .iter()
            .try_fold(0usize, |sum, item| sum.checked_add(item.len()))
            .ok_or(QrCodecError::LimitExceeded)?;
        if total > MAX_ACCOUNT_CBOR {
            return Err(QrCodecError::LimitExceeded);
        }
        for output in &output_descriptors {
            validate_output_descriptor(output)?;
        }
        Ok(Self {
            fingerprint,
            output_descriptors,
        })
    }

    /// Parses the untagged top-level CBOR map carried by `ur:crypto-account`.
    pub fn from_cbor(cbor: &[u8]) -> Result<Self> {
        if cbor.is_empty() || cbor.len() > MAX_ACCOUNT_CBOR {
            return Err(if cbor.len() > MAX_ACCOUNT_CBOR {
                QrCodecError::LimitExceeded
            } else {
                QrCodecError::InvalidCbor
            });
        }
        let mut decoder = minicbor::Decoder::new(cbor);
        if decoder.map().map_err(|_| QrCodecError::InvalidCbor)? != Some(2)
            || decoder.u64().map_err(|_| QrCodecError::InvalidCbor)? != 1
        {
            return Err(QrCodecError::InvalidCbor);
        }
        let fingerprint = decoder
            .u32()
            .map_err(|_| QrCodecError::InvalidCbor)?
            .to_be_bytes();
        if decoder.u64().map_err(|_| QrCodecError::InvalidCbor)? != 2 {
            return Err(QrCodecError::InvalidCbor);
        }
        let count = decoder
            .array()
            .map_err(|_| QrCodecError::InvalidCbor)?
            .ok_or(QrCodecError::InvalidCbor)?;
        if count == 0 || count > MAX_OUTPUT_DESCRIPTORS as u64 {
            return Err(QrCodecError::InvalidCbor);
        }
        let mut outputs = Vec::with_capacity(count as usize);
        for _ in 0..count {
            let start = decoder.position();
            if decoder
                .tag()
                .map_err(|_| QrCodecError::InvalidCbor)?
                .as_u64()
                != CRYPTO_OUTPUT_TAG
            {
                return Err(QrCodecError::InvalidCbor);
            }
            decoder.skip().map_err(|_| QrCodecError::InvalidCbor)?;
            let end = decoder.position();
            let raw = cbor.get(start..end).ok_or(QrCodecError::InvalidCbor)?;
            validate_output_descriptor(raw)?;
            outputs.push(raw.to_vec());
        }
        if decoder.position() != cbor.len() {
            return Err(QrCodecError::InvalidCbor);
        }
        let account = Self::new(fingerprint, outputs)?;
        // Require the canonical map and array encoding produced by this crate.
        if account.to_cbor()? != cbor {
            return Err(QrCodecError::InvalidCbor);
        }
        Ok(account)
    }

    /// Serializes to the untagged BCR-2020-015 CBOR map.
    pub fn to_cbor(&self) -> Result<Vec<u8>> {
        let mut encoder = minicbor::Encoder::new(Vec::new());
        encoder
            .map(2)
            .map_err(|_| QrCodecError::InvalidCbor)?
            .u8(1)
            .map_err(|_| QrCodecError::InvalidCbor)?
            .u32(u32::from_be_bytes(self.fingerprint))
            .map_err(|_| QrCodecError::InvalidCbor)?
            .u8(2)
            .map_err(|_| QrCodecError::InvalidCbor)?
            .array(self.output_descriptors.len() as u64)
            .map_err(|_| QrCodecError::InvalidCbor)?;
        for descriptor in &self.output_descriptors {
            minicbor::encode::Write::write_all(encoder.writer_mut(), descriptor)
                .map_err(|_| QrCodecError::InvalidCbor)?;
        }
        let bytes = encoder.into_writer();
        if bytes.len() > MAX_ACCOUNT_CBOR {
            return Err(QrCodecError::LimitExceeded);
        }
        Ok(bytes)
    }

    pub fn fingerprint(&self) -> [u8; 4] {
        self.fingerprint
    }

    /// Raw CBOR items, each tagged as `#6.308(crypto-output)`.
    pub fn output_descriptors(&self) -> &[Vec<u8>] {
        &self.output_descriptors
    }

    /// Returns a checksummed BIP84 descriptor for the active profile.
    ///
    /// Only a matching Bitcoin `wpkh` HD key is accepted. The method rejects private HD keys
    /// and validates the resulting descriptor with `wallet_keys::Account::from_descriptor`.
    pub fn active_wpkh_descriptor(&self) -> Result<String> {
        let mut matched: Option<String> = None;
        for item in &self.output_descriptors {
            let Some(account_key) = parse_active_wpkh(item, self.fingerprint)? else {
                continue;
            };
            if matched.is_some() {
                return Err(QrCodecError::InvalidCbor);
            }
            let xpub = serialize_active_xpub(&account_key)?;
            let account = wallet_keys::Account::from_account_xpub_with_fingerprint(
                &xpub,
                account_key.master_fingerprint,
            )
            .map_err(|_| QrCodecError::InvalidCbor)?;
            let descriptor = account
                .descriptor(0)
                .map_err(|_| QrCodecError::InvalidCbor)?;
            wallet_keys::Account::from_descriptor(&descriptor)
                .map_err(|_| QrCodecError::InvalidCbor)?;
            matched = Some(descriptor);
        }
        matched.ok_or(QrCodecError::InvalidCbor)
    }

    /// Compatibility name; exports the active profile's BIP84 descriptor.
    pub fn testnet_wpkh_descriptor(&self) -> Result<String> {
        self.active_wpkh_descriptor()
    }
}

struct AccountKey {
    public_key: [u8; 33],
    chain_code: [u8; 32],
    parent_fingerprint: u32,
    master_fingerprint: [u8; 4],
}

fn parse_active_wpkh(item: &[u8], account_fingerprint: [u8; 4]) -> Result<Option<AccountKey>> {
    let mut decoder = minicbor::Decoder::new(item);
    if decoder
        .tag()
        .map_err(|_| QrCodecError::InvalidCbor)?
        .as_u64()
        != CRYPTO_OUTPUT_TAG
    {
        return Err(QrCodecError::InvalidCbor);
    }
    if decoder
        .tag()
        .map_err(|_| QrCodecError::InvalidCbor)?
        .as_u64()
        != 404
    {
        return Ok(None);
    }
    if decoder
        .tag()
        .map_err(|_| QrCodecError::InvalidCbor)?
        .as_u64()
        != 303
    {
        return Ok(None);
    }

    let map_len = decoder
        .map()
        .map_err(|_| QrCodecError::InvalidCbor)?
        .ok_or(QrCodecError::InvalidCbor)?;
    if map_len > 32 {
        return Err(QrCodecError::InvalidCbor);
    }
    let mut is_master = false;
    let mut is_private = false;
    let mut public_key = None;
    let mut chain_code = None;
    let mut use_info = None;
    let mut origin = None;
    let mut parent_fingerprint = None;
    for _ in 0..map_len {
        match decoder.u64().map_err(|_| QrCodecError::InvalidCbor)? {
            1 => is_master = decoder.bool().map_err(|_| QrCodecError::InvalidCbor)?,
            2 => is_private = decoder.bool().map_err(|_| QrCodecError::InvalidCbor)?,
            3 => {
                public_key = Some(
                    decoder
                        .bytes()
                        .map_err(|_| QrCodecError::InvalidCbor)?
                        .to_vec(),
                )
            }
            4 => {
                chain_code = Some(
                    decoder
                        .bytes()
                        .map_err(|_| QrCodecError::InvalidCbor)?
                        .to_vec(),
                )
            }
            5 => use_info = Some(parse_coin_info(&mut decoder)?),
            6 => origin = Some(parse_keypath(&mut decoder)?),
            8 => parent_fingerprint = Some(decoder.u32().map_err(|_| QrCodecError::InvalidCbor)?),
            _ => decoder.skip().map_err(|_| QrCodecError::InvalidCbor)?,
        }
    }
    if decoder.position() != item.len() {
        return Err(QrCodecError::InvalidCbor);
    }
    if is_master || is_private {
        return Err(QrCodecError::InvalidCbor);
    }
    let Some((coin_type, network)) = use_info else {
        return Ok(None);
    };
    let active_network_id = if harbor_net::MAINNET { 0 } else { 1 };
    if coin_type != 0 || network != active_network_id {
        return Ok(None);
    }
    let Some((path, source_fingerprint)) = origin else {
        return Err(QrCodecError::InvalidCbor);
    };
    const HARDENED: u32 = 1 << 31;
    if path != [84 | HARDENED, harbor_net::COIN_TYPE | HARDENED, HARDENED] {
        return Ok(None);
    }
    let public_key = public_key.ok_or(QrCodecError::InvalidCbor)?;
    let chain_code = chain_code.ok_or(QrCodecError::InvalidCbor)?;
    let parent_fingerprint = parent_fingerprint.ok_or(QrCodecError::InvalidCbor)?;
    let public_key = public_key
        .try_into()
        .map_err(|_| QrCodecError::InvalidCbor)?;
    let chain_code = chain_code
        .try_into()
        .map_err(|_| QrCodecError::InvalidCbor)?;
    Ok(Some(AccountKey {
        public_key,
        chain_code,
        parent_fingerprint,
        master_fingerprint: source_fingerprint.unwrap_or(account_fingerprint),
    }))
}

fn parse_coin_info(decoder: &mut minicbor::Decoder<'_>) -> Result<(u32, i64)> {
    if decoder
        .tag()
        .map_err(|_| QrCodecError::InvalidCbor)?
        .as_u64()
        != 305
    {
        return Err(QrCodecError::InvalidCbor);
    }
    let len = decoder
        .map()
        .map_err(|_| QrCodecError::InvalidCbor)?
        .ok_or(QrCodecError::InvalidCbor)?;
    if len > 8 {
        return Err(QrCodecError::InvalidCbor);
    }
    let mut coin_type = 0;
    let mut network = 0;
    for _ in 0..len {
        match decoder.u64().map_err(|_| QrCodecError::InvalidCbor)? {
            1 => coin_type = decoder.u32().map_err(|_| QrCodecError::InvalidCbor)?,
            2 => network = decoder.i64().map_err(|_| QrCodecError::InvalidCbor)?,
            _ => decoder.skip().map_err(|_| QrCodecError::InvalidCbor)?,
        }
    }
    Ok((coin_type, network))
}

fn parse_keypath(decoder: &mut minicbor::Decoder<'_>) -> Result<(Vec<u32>, Option<[u8; 4]>)> {
    if decoder
        .tag()
        .map_err(|_| QrCodecError::InvalidCbor)?
        .as_u64()
        != 304
    {
        return Err(QrCodecError::InvalidCbor);
    }
    let len = decoder
        .map()
        .map_err(|_| QrCodecError::InvalidCbor)?
        .ok_or(QrCodecError::InvalidCbor)?;
    if len > 8 {
        return Err(QrCodecError::InvalidCbor);
    }
    let mut path = None;
    let mut source_fingerprint = None;
    for _ in 0..len {
        match decoder.u64().map_err(|_| QrCodecError::InvalidCbor)? {
            1 => {
                let count = decoder
                    .array()
                    .map_err(|_| QrCodecError::InvalidCbor)?
                    .ok_or(QrCodecError::InvalidCbor)?;
                if count > 20 || count % 2 != 0 {
                    return Err(QrCodecError::InvalidCbor);
                }
                let mut components = Vec::with_capacity(count as usize / 2);
                for _ in 0..(count / 2) {
                    let index = decoder.u32().map_err(|_| QrCodecError::InvalidCbor)?;
                    let hardened = decoder.bool().map_err(|_| QrCodecError::InvalidCbor)?;
                    if index >= (1 << 31) {
                        return Err(QrCodecError::InvalidCbor);
                    }
                    components.push(index | if hardened { 1 << 31 } else { 0 });
                }
                path = Some(components);
            }
            2 => {
                source_fingerprint = Some(
                    decoder
                        .u32()
                        .map_err(|_| QrCodecError::InvalidCbor)?
                        .to_be_bytes(),
                );
            }
            3 => {
                let depth = decoder.u8().map_err(|_| QrCodecError::InvalidCbor)?;
                if depth != 3 {
                    return Err(QrCodecError::InvalidCbor);
                }
            }
            _ => decoder.skip().map_err(|_| QrCodecError::InvalidCbor)?,
        }
    }
    Ok((path.ok_or(QrCodecError::InvalidCbor)?, source_fingerprint))
}

fn serialize_active_xpub(key: &AccountKey) -> Result<String> {
    let mut payload = Vec::with_capacity(78);
    payload.extend_from_slice(&harbor_net::XPUB);
    payload.push(3);
    payload.extend_from_slice(&key.parent_fingerprint.to_be_bytes());
    payload.extend_from_slice(&(1_u32 << 31).to_be_bytes());
    payload.extend_from_slice(&key.chain_code);
    payload.extend_from_slice(&key.public_key);
    if payload.len() != 78 {
        return Err(QrCodecError::InvalidCbor);
    }
    Ok(bs58::encode(payload).with_check().into_string())
}

fn validate_output_descriptor(item: &[u8]) -> Result<()> {
    if item.is_empty() || item.len() > MAX_ACCOUNT_CBOR {
        return Err(QrCodecError::InvalidCbor);
    }
    let mut decoder = minicbor::Decoder::new(item);
    if decoder
        .tag()
        .map_err(|_| QrCodecError::InvalidCbor)?
        .as_u64()
        != CRYPTO_OUTPUT_TAG
    {
        return Err(QrCodecError::InvalidCbor);
    }
    let expression_tag = decoder
        .tag()
        .map_err(|_| QrCodecError::InvalidCbor)?
        .as_u64();
    if !(400..=410).contains(&expression_tag) {
        return Err(QrCodecError::InvalidCbor);
    }
    decoder.skip().map_err(|_| QrCodecError::InvalidCbor)?;
    if decoder.position() != item.len() {
        return Err(QrCodecError::InvalidCbor);
    }
    Ok(())
}
