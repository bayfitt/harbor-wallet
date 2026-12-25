//! Confidential worker-to-wallet inboxes.
//!
//! New scan reports and tower replies use the RustCrypto X-Wing hybrid KEM
//! (X25519 + ML-KEM-768) and XChaCha20-Poly1305. The worker receives only the
//! public recipient key and public script/index hints. Version-1 HPKE is
//! accepted only while opening old in-flight files; it is never emitted for a
//! fresh watch plan.
use crate::{
    Error, Result,
    ledger::{Anchor, Batch, Bip352ScanBlock, Watch},
};
use chacha20poly1305::{
    XChaCha20Poly1305, XNonce,
    aead::{Aead, KeyInit, Payload},
};
use hkdf::Hkdf;
use hpke::{
    Deserializable, Kem as KemTrait, OpModeR, OpModeS, Serializable, aead::ChaCha20Poly1305,
    kdf::HkdfSha256, kem::X25519HkdfSha256 as Kem,
};
use serde::{Deserialize, Serialize};
use sha2::Sha256;
use x_wing::{
    Ciphertext, DecapsulationKeyRejectNonContrib, Decapsulator, Encapsulate, KeyExport,
    TryDecapsulate,
};
use zeroize::Zeroizing;

const LEGACY_INFO: &[u8] = harbor_net::scoped!("Harbor/", "/ScanInbox/RFC9180/v1").as_bytes();
const XWING_SEED_INFO: &[u8] =
    harbor_net::scoped!("Harbor/", "/Inbox/XWing/DecapsulationKey/v2").as_bytes();
const SCAN_INFO: &[u8] = harbor_net::scoped!("Harbor/", "/ScanInbox/XWing/v2").as_bytes();
const TOWER_INFO: &[u8] = harbor_net::scoped!("Harbor/", "/TowerReply/XWing/v2").as_bytes();
const MAGIC: &[u8; 8] = b"HBRXWNG2";
const HEADER_LEN: usize = 9;
const NONCE_LEN: usize = 24;
const TAG_LEN: usize = 16;
pub const MAX_MESSAGE: usize = 8 * 1024 * 1024;
pub const ENVELOPE_OVERHEAD: usize = HEADER_LEN + x_wing::CIPHERTEXT_SIZE + NONCE_LEN + TAG_LEN;
pub const MAX_ENVELOPE: usize = max_envelope(MAX_MESSAGE);

/// Authenticated worker-to-wallet payload. Older inbox files contain a bare
/// `Batch`; readers continue to accept those while new workers use this
/// envelope so public BIP352 candidates stay inside the same authenticated
/// channel as their corresponding chain update.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct ScanEnvelope {
    pub batch: Batch,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub bip352_blocks: Vec<Bip352ScanBlock>,
    /// Historical BIP352 replay is bound to one wallet generation, sequence,
    /// anchor and authorized range. Older forward-scan envelopes omit it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub historical_bip352: Option<HistoricalBip352Envelope>,
}

/// Wallet-bound metadata for one bounded historical BIP352 scan chunk.
/// Candidate blocks remain in `ScanEnvelope::bip352_blocks` so older worker
/// envelope layouts stay readable and forward scans keep their existing path.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct HistoricalBip352Envelope {
    pub scan_id: [u8; 16],
    pub generation: [u8; 16],
    pub sequence: u64,
    pub anchor: Anchor,
    pub first_height: u32,
    pub last_height: u32,
}

pub const fn max_envelope(message_limit: usize) -> usize {
    message_limit + ENVELOPE_OVERHEAD
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum Purpose {
    ScanResult = 1,
    TowerReply = 2,
}

impl Purpose {
    fn tag(self) -> u8 {
        self as u8
    }

    fn info(self) -> &'static [u8] {
        match self {
            Self::ScanResult => SCAN_INFO,
            Self::TowerReply => TOWER_INFO,
        }
    }

    fn max_message(self) -> usize {
        match self {
            Self::ScanResult => MAX_MESSAGE,
            Self::TowerReply => crate::towers::MAX_RESPONSE,
        }
    }
}

/// Public key for version-1 in-flight inboxes. Kept only for migration and
/// old ticket decoding; new plans use `public_xwing`.
pub fn public(seed: &[u8; 32]) -> [u8; 32] {
    Kem::derive_keypair(seed).1.to_bytes().into()
}

/// Deterministic X-Wing encapsulation key for an encrypted local inbox seed.
/// The worker sees this public key only; the decapsulation key remains inside
/// the unlocked wallet session.
pub fn public_xwing(seed: &[u8; 32]) -> Result<Vec<u8>> {
    let key = xwing_key(seed)?;
    Ok(key.encapsulation_key().to_bytes().as_slice().to_vec())
}

fn xwing_key(seed: &[u8; 32]) -> Result<DecapsulationKeyRejectNonContrib> {
    let hkdf = Hkdf::<Sha256>::new(Some(XWING_SEED_INFO), seed);
    let mut material = Zeroizing::new([0u8; 32]);
    hkdf.expand(XWING_SEED_INFO, &mut *material)
        .map_err(|_| Error::Corrupt)?;
    Ok(DecapsulationKeyRejectNonContrib::from(std::mem::take(
        &mut *material,
    )))
}

/// Seal a new scan report for the active wallet watch plan. Legacy plans are
/// deliberately not allowed to create additional classical ciphertexts.
pub fn seal_for_watch(watch: &Watch, bytes: &[u8]) -> Result<Vec<u8>> {
    if watch.recipient_version != 2 {
        return Err(Error::UpgradeRequired);
    }
    let recipient = watch
        .recipient_xwing
        .as_deref()
        .ok_or(Error::UpgradeRequired)?;
    seal_xwing(recipient, bytes, Purpose::ScanResult)
}

pub(crate) fn seal_xwing(recipient: &[u8], bytes: &[u8], purpose: Purpose) -> Result<Vec<u8>> {
    if bytes.len() > purpose.max_message() {
        return Err(Error::Size);
    }
    let encapsulation_key =
        x_wing::EncapsulationKey::try_from(recipient).map_err(|_| Error::Corrupt)?;
    let (kem_ciphertext, shared) = encapsulation_key.encapsulate();
    let shared = Zeroizing::new(shared);
    let ciphertext = kem_ciphertext.as_slice();
    let recipient = encapsulation_key.to_bytes();
    let key = aead_key(shared.as_slice(), purpose, recipient.as_slice(), ciphertext)?;
    let aad = associated_data(purpose, recipient.as_slice());
    let cipher = XChaCha20Poly1305::new_from_slice(&*key).map_err(|_| Error::Corrupt)?;
    let mut nonce_bytes = [0u8; NONCE_LEN];
    getrandom::fill(&mut nonce_bytes).map_err(|_| Error::Entropy)?;
    let nonce = XNonce::from(nonce_bytes);
    let encrypted = cipher
        .encrypt(
            &nonce,
            Payload {
                msg: bytes,
                aad: &aad,
            },
        )
        .map_err(|_| Error::Corrupt)?;

    let mut wire = Vec::with_capacity(HEADER_LEN + ciphertext.len() + NONCE_LEN + encrypted.len());
    wire.extend_from_slice(MAGIC);
    wire.push(purpose.tag());
    wire.extend_from_slice(ciphertext);
    wire.extend_from_slice(&nonce_bytes);
    wire.extend_from_slice(&encrypted);
    Ok(wire)
}

pub(crate) fn open(seed: &[u8; 32], wire: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
    open_for(seed, wire, Purpose::ScanResult)
}

pub(crate) fn open_for(
    seed: &[u8; 32],
    wire: &[u8],
    purpose: Purpose,
) -> Result<Zeroizing<Vec<u8>>> {
    let max_message = purpose.max_message();
    if wire.starts_with(MAGIC) {
        if wire.len() > max_envelope(max_message) {
            return Err(Error::Size);
        }
        open_xwing(seed, wire, purpose, max_message)
    } else {
        open_legacy(seed, wire, max_message)
    }
}

fn open_xwing(
    seed: &[u8; 32],
    wire: &[u8],
    purpose: Purpose,
    max_message: usize,
) -> Result<Zeroizing<Vec<u8>>> {
    let min = HEADER_LEN + x_wing::CIPHERTEXT_SIZE + NONCE_LEN + TAG_LEN;
    if !(min..=max_envelope(max_message)).contains(&wire.len())
        || wire.get(..MAGIC.len()) != Some(MAGIC.as_slice())
        || wire.get(MAGIC.len()).copied() != Some(purpose.tag())
    {
        return Err(Error::Corrupt);
    }
    let ct_start = HEADER_LEN;
    let ct_end = ct_start + x_wing::CIPHERTEXT_SIZE;
    let nonce_end = ct_end + NONCE_LEN;
    let mut ciphertext = Ciphertext::default();
    ciphertext.copy_from_slice(&wire[ct_start..ct_end]);

    let key = xwing_key(seed)?;
    let shared = Zeroizing::new(
        key.try_decapsulate(&ciphertext)
            .map_err(|_| Error::Corrupt)?,
    );
    let recipient = key.encapsulation_key().to_bytes();
    let key_bytes = aead_key(
        shared.as_slice(),
        purpose,
        recipient.as_slice(),
        &wire[ct_start..ct_end],
    )?;
    let aad = associated_data(purpose, recipient.as_slice());
    let nonce = XNonce::try_from(&wire[ct_end..nonce_end]).map_err(|_| Error::Corrupt)?;
    let cipher = XChaCha20Poly1305::new_from_slice(&*key_bytes).map_err(|_| Error::Corrupt)?;
    cipher
        .decrypt(
            &nonce,
            Payload {
                msg: &wire[nonce_end..],
                aad: &aad,
            },
        )
        .map(Zeroizing::new)
        .map_err(|_| Error::Corrupt)
}

fn aead_key(
    shared: &[u8],
    purpose: Purpose,
    recipient: &[u8],
    ciphertext: &[u8],
) -> Result<Zeroizing<[u8; 32]>> {
    let info = purpose.info();
    let hkdf = Hkdf::<Sha256>::new(Some(info), shared);
    let mut context = Vec::with_capacity(info.len() + recipient.len() + ciphertext.len());
    context.extend_from_slice(info);
    context.extend_from_slice(recipient);
    context.extend_from_slice(ciphertext);
    let mut key = Zeroizing::new([0u8; 32]);
    hkdf.expand(&context, &mut *key)
        .map_err(|_| Error::Corrupt)?;
    Ok(key)
}

fn associated_data(purpose: Purpose, recipient: &[u8]) -> Vec<u8> {
    let mut aad = Vec::with_capacity(HEADER_LEN + purpose.info().len() + recipient.len());
    aad.extend_from_slice(MAGIC);
    aad.push(purpose.tag());
    aad.extend_from_slice(purpose.info());
    aad.extend_from_slice(recipient);
    aad
}

/// Open a version-1 HPKE result from a previously published scan plan.
/// Kept private so fresh results cannot be created through this legacy path.
fn open_legacy(seed: &[u8; 32], wire: &[u8], max_message: usize) -> Result<Zeroizing<Vec<u8>>> {
    if !(48..=max_message + 48).contains(&wire.len()) {
        return Err(Error::Size);
    }
    let (sk, pk) = Kem::derive_keypair(seed);
    let enc =
        <Kem as KemTrait>::EncappedKey::from_bytes(&wire[..32]).map_err(|_| Error::Corrupt)?;
    let mut ctx = hpke::setup_receiver::<ChaCha20Poly1305, HkdfSha256, Kem>(
        &OpModeR::Base,
        &sk,
        &enc,
        LEGACY_INFO,
    )
    .map_err(|_| Error::Corrupt)?;
    ctx.open(&wire[32..], &pk.to_bytes())
        .map(Zeroizing::new)
        .map_err(|_| Error::Corrupt)
}

/// Finish an already-issued version-1 tower ticket. New tickets must use
/// `seal_xwing`; this compatibility path exists only to complete old work.
pub(crate) fn seal_legacy(recipient: &[u8; 32], bytes: &[u8]) -> Result<Vec<u8>> {
    if bytes.len() > MAX_MESSAGE {
        return Err(Error::Size);
    }
    let pk = <Kem as KemTrait>::PublicKey::from_bytes(recipient).map_err(|_| Error::Corrupt)?;
    let (enc, mut ctx) =
        hpke::setup_sender::<ChaCha20Poly1305, HkdfSha256, Kem>(&OpModeS::Base, &pk, LEGACY_INFO)
            .map_err(|_| Error::Corrupt)?;
    let mut sealed = enc.to_bytes().to_vec();
    sealed.extend(ctx.seal(bytes, recipient).map_err(|_| Error::Corrupt)?);
    Ok(sealed)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::Value;

    fn field(v: &Value, name: &str) -> Vec<u8> {
        hex::decode(v[name].as_str().expect("vector field")).expect("hex vector")
    }

    #[test]
    fn xwing_known_answers_and_noncontributory_rejection() {
        // Vectors from RustCrypto x-wing 0.1.1; provenance and license are
        // recorded beside the copied fixture in qa/pq.
        let vectors: Vec<Value> = serde_json::from_str(include_str!("../../../qa/pq/xwing.json"))
            .expect("X-Wing vectors");
        assert_eq!(vectors.len(), 3);
        for vector in vectors {
            let seed: [u8; 32] = field(&vector, "seed").try_into().expect("seed size");
            let key = DecapsulationKeyRejectNonContrib::from(seed);
            let public = key.encapsulation_key();
            assert_eq!(key.to_bytes().as_slice(), field(&vector, "sk"));
            assert_eq!(public.to_bytes().as_slice(), field(&vector, "pk"));

            let randomness: [u8; 64] = field(&vector, "eseed")
                .try_into()
                .expect("encapsulation randomness size");
            let (mut ciphertext, shared) = public.encapsulate_deterministic(&randomness.into());
            assert_eq!(ciphertext.as_slice(), field(&vector, "ct"));
            assert_eq!(shared.as_slice(), field(&vector, "ss"));
            assert_eq!(
                key.try_decapsulate(&ciphertext).expect("valid vector"),
                shared
            );
            ciphertext[1088..].fill(0);
            assert!(key.try_decapsulate(&ciphertext).is_err());
        }
    }

    #[test]
    fn xwing_envelope_binds_purpose_and_rejects_tampering() {
        let seed = [41; 32];
        let public = public_xwing(&seed).expect("fixed-size HKDF expansion");
        let message = b"one spend result";
        let packet = seal_xwing(&public, message, Purpose::ScanResult).expect("seal");
        let duplicate = seal_xwing(&public, message, Purpose::ScanResult).expect("seal again");
        assert_ne!(packet, duplicate);
        assert_eq!(open(&seed, &packet).expect("open").as_slice(), message);
        assert!(open_for(&seed, &packet, Purpose::TowerReply).is_err());
        assert!(open(&[42; 32], &packet).is_err());
        for index in [0, 8, 9, 9 + 500, 9 + 1119, 9 + 1120, packet.len() - 1] {
            let mut broken = packet.clone();
            broken[index] ^= 1;
            assert!(open(&seed, &broken).is_err(), "tamper at {index}");
        }
        for size in 0..packet.len() {
            assert!(
                open(&seed, &packet[..size]).is_err(),
                "truncation at {size}"
            );
        }
        let mut oversized = vec![0u8; MAX_ENVELOPE + 1];
        oversized[..MAGIC.len()].copy_from_slice(MAGIC);
        oversized[MAGIC.len()] = Purpose::ScanResult.tag();
        assert!(matches!(open(&seed, &oversized), Err(Error::Size)));
    }

    #[test]
    fn legacy_result_can_open_but_cannot_be_resealed_for_a_legacy_plan() {
        let seed = [7; 32];
        let packet = seal_legacy(&public(&seed), b"old in-flight result").expect("legacy seal");
        assert_eq!(
            open(&seed, &packet).expect("legacy open").as_slice(),
            b"old in-flight result"
        );
        let watch = Watch {
            window: [0; 4],
            recipient: public(&seed),
            recipient_version: 1,
            recipient_xwing: None,
            generation: [0; 16],
            scripts: Default::default(),
            existing: Default::default(),
            bip352_known: Default::default(),
            after: crate::Anchor::genesis(),
            source: crate::Source::Blocks,
            trust: None,
            birthday: 0,
            sequence: 0,
            bip352_scan: None,
        };
        assert!(matches!(
            seal_for_watch(&watch, b"fresh result"),
            Err(Error::UpgradeRequired)
        ));
    }
}
