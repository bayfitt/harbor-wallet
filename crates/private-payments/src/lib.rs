//! Pure-Rust profile-aware BIP352 silent payments and BIP47 reusable payment codes.
//!
//! This crate performs key/address calculations only. It does not build or broadcast transactions.

use hmac::digest::KeyInit;
use hmac::{Hmac, Mac};
use k256::{
    AffinePoint, FieldBytes, ProjectivePoint, Scalar, Sec1Point,
    elliptic_curve::{
        PrimeField,
        group::Group,
        sec1::{FromSec1Point, ToSec1Point},
    },
};
use ripemd::Ripemd160;
use sha2::{Digest, Sha256, Sha512};
use std::{
    collections::{BTreeMap, HashMap, HashSet},
    fmt,
    str::FromStr,
};
use wallet_keys::{DerivedExtendedKey, DerivedSecretKey, SigningWallet};
use zeroize::{Zeroize, Zeroizing};

pub const SILENT_PAYMENT_K_MAX: usize = 2323;
pub const BIP47_DEFAULT_GAP_LIMIT: u32 = 20;
pub const BIP47_MAX_CATALOG_ENTRIES: usize = 10_000;
pub const BIP47_MAX_WATCH_HINTS: usize = 100_000;
pub const ACTIVE_SILENT_PAYMENT_HRP: &str = if harbor_net::MAINNET { "sp" } else { "tsp" };
const BECH32M_CONST: u32 = 0x2bc8_30a3;
const BECH32_CHARS: &[u8] = b"qpzry9x8gf2tvdw0s3jn54khce6mua7l";
const BASE58_CHARS: &[u8] = b"123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";
const HARDENED: u32 = 1 << 31;

pub type Result<T> = std::result::Result<T, PaymentError>;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PaymentError {
    InvalidAddress,
    InvalidKey,
    InvalidScalar,
    InvalidOutpoint,
    InvalidPaymentCode,
    UnsupportedPaymentCode,
    InvalidTransaction,
    IneligibleInputs,
    MultiplicityLimit,
    FrozenNotificationUtxo,
    DerivationFailure,
    CryptoFailure,
}

impl fmt::Display for PaymentError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::InvalidAddress => "invalid silent payment address for this profile",
            Self::InvalidKey => "invalid secp256k1 key",
            Self::InvalidScalar => "invalid secp256k1 scalar",
            Self::InvalidOutpoint => "invalid transaction outpoint",
            Self::InvalidPaymentCode => "invalid BIP47 payment code",
            Self::UnsupportedPaymentCode => "unsupported BIP47 payment code version or feature",
            Self::InvalidTransaction => {
                "transaction does not meet silent payment scan requirements"
            }
            Self::IneligibleInputs => "no eligible silent payment inputs",
            Self::MultiplicityLimit => "silent payment multiplicity exceeds Kmax",
            Self::FrozenNotificationUtxo => {
                "BIP47 notification funds are frozen from payment-code ECDH spends"
            }
            Self::DerivationFailure => "BIP32 derivation failed",
            Self::CryptoFailure => "cryptographic operation failed",
        })
    }
}

impl std::error::Error for PaymentError {}

/// One version-zero silent payment address (`sp` on Mainnet, `tsp` on test profiles).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SilentPaymentAddress {
    scan_key: [u8; 33],
    spend_key: [u8; 33],
}

impl SilentPaymentAddress {
    pub fn new(scan_key: [u8; 33], spend_key: [u8; 33]) -> Result<Self> {
        point_from_sec1(&scan_key)?;
        point_from_sec1(&spend_key)?;
        Ok(Self {
            scan_key,
            spend_key,
        })
    }

    pub fn from_wallet_keys(
        scan_key: &DerivedSecretKey,
        spend_key: &DerivedSecretKey,
        label: Option<u32>,
    ) -> Result<Self> {
        let spend_public = if let Some(label) = label {
            scan_key
                .silent_payment_label_key(spend_key, label)
                .map_err(|_| PaymentError::DerivationFailure)?
                .public_key_sec1()
                .map_err(|_| PaymentError::DerivationFailure)?
        } else {
            spend_key
                .public_key_sec1()
                .map_err(|_| PaymentError::DerivationFailure)?
        };
        Self::new(
            scan_key
                .public_key_sec1()
                .map_err(|_| PaymentError::DerivationFailure)?,
            spend_public,
        )
    }

    pub fn scan_key(&self) -> [u8; 33] {
        self.scan_key
    }

    pub fn spend_key(&self) -> [u8; 33] {
        self.spend_key
    }

    pub fn encode(&self) -> String {
        let mut payload = Vec::with_capacity(66);
        payload.extend_from_slice(&self.scan_key);
        payload.extend_from_slice(&self.spend_key);
        bech32m_encode(ACTIVE_SILENT_PAYMENT_HRP, &payload)
    }

    pub fn taproot_script_pubkey(&self, output_xonly: [u8; 32]) -> Vec<u8> {
        let mut script = Vec::with_capacity(34);
        script.extend_from_slice(&[0x51, 0x20]);
        script.extend_from_slice(&output_xonly);
        script
    }
}

impl FromStr for SilentPaymentAddress {
    type Err = PaymentError;

    fn from_str(address: &str) -> Result<Self> {
        let (hrp, payload) = bech32m_decode(address).ok_or(PaymentError::InvalidAddress)?;
        if hrp != ACTIVE_SILENT_PAYMENT_HRP || payload.len() != 66 {
            return Err(PaymentError::InvalidAddress);
        }
        let scan_key: [u8; 33] = payload[..33]
            .try_into()
            .map_err(|_| PaymentError::InvalidAddress)?;
        let spend_key: [u8; 33] = payload[33..]
            .try_into()
            .map_err(|_| PaymentError::InvalidAddress)?;
        Self::new(scan_key, spend_key)
    }
}

impl fmt::Display for SilentPaymentAddress {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.encode())
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum InputKind {
    TaprootKeyOrScriptPath,
    P2wpkh,
    P2shP2wpkh,
    P2pkh,
    Unsupported,
}

impl InputKind {
    fn eligible(self) -> bool {
        matches!(
            self,
            Self::TaprootKeyOrScriptPath | Self::P2wpkh | Self::P2shP2wpkh | Self::P2pkh
        )
    }
}

/// One final transaction input. The outpoint is txid wire order followed by little-endian vout.
pub struct SenderInput {
    pub outpoint_wire: [u8; 36],
    pub kind: InputKind,
    private_key: Option<DerivedSecretKey>,
}

impl SenderInput {
    /// Creates an input whose private key belongs to a compressed eligible output.
    pub fn new(outpoint_wire: [u8; 36], kind: InputKind, private_key: DerivedSecretKey) -> Self {
        Self {
            outpoint_wire,
            kind,
            private_key: Some(private_key),
        }
    }

    /// Records an input without a usable key; pass `Unsupported` for excluded script types.
    pub fn public_only(outpoint_wire: [u8; 36], kind: InputKind) -> Self {
        Self {
            outpoint_wire,
            kind,
            private_key: None,
        }
    }
}

/// An output request. `count` requests repeated outputs to the same silent payment address.
#[derive(Clone, Debug)]
pub struct PaymentRequest {
    pub address: SilentPaymentAddress,
    pub amount_sats: u64,
    pub count: u32,
}

impl PaymentRequest {
    pub fn new(address: SilentPaymentAddress, amount_sats: u64) -> Self {
        Self {
            address,
            amount_sats,
            count: 1,
        }
    }

    pub fn with_count(mut self, count: u32) -> Self {
        self.count = count;
        self
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SilentPaymentOutput {
    pub xonly_pubkey: [u8; 32],
    pub request_index: usize,
    pub k: u32,
}

/// Derives outputs for the final transaction inputs and ordered payment requests.
///
/// Pass every transaction input, including unsupported ones: BIP352 hashes the smallest
/// transaction outpoint even when its input key is excluded from shared-secret derivation.
pub fn create_silent_payment_outputs(
    inputs: Vec<SenderInput>,
    requests: &[PaymentRequest],
) -> Result<Vec<SilentPaymentOutput>> {
    if inputs.is_empty() || requests.is_empty() {
        return Err(PaymentError::IneligibleInputs);
    }
    let mut seen_outpoints = std::collections::BTreeSet::new();
    let mut minimum_outpoint: Option<[u8; 36]> = None;
    let mut aggregate_secret: Option<DerivedSecretKey> = None;
    let mut aggregate_public = ProjectivePoint::IDENTITY;
    let mut eligible_key_count = 0usize;
    for input in inputs {
        if !seen_outpoints.insert(input.outpoint_wire) {
            return Err(PaymentError::InvalidOutpoint);
        }
        minimum_outpoint = Some(minimum_outpoint.map_or(input.outpoint_wire, |current| {
            current.min(input.outpoint_wire)
        }));
        if !input.kind.eligible() {
            continue;
        }
        let private_key = input.private_key.ok_or(PaymentError::IneligibleInputs)?;
        eligible_key_count += 1;
        let key = if input.kind == InputKind::TaprootKeyOrScriptPath {
            private_key
                .normalize_even_y()
                .map_err(|_| PaymentError::InvalidKey)?
        } else {
            private_key
        };
        let public_key = key
            .public_key_sec1()
            .map_err(|_| PaymentError::InvalidKey)?;
        let next_public = aggregate_public + point_from_sec1(&public_key)?;
        aggregate_secret = match aggregate_secret {
            Some(sum) => match sum.combine(&key) {
                Ok(sum) => Some(sum),
                Err(_) if bool::from(next_public.is_identity()) => None,
                Err(_) => return Err(PaymentError::InvalidScalar),
            },
            None => Some(key),
        };
        aggregate_public = next_public;
    }
    if eligible_key_count == 0 {
        return Err(PaymentError::IneligibleInputs);
    }
    if bool::from(aggregate_public.is_identity()) {
        return Err(PaymentError::InvalidScalar);
    }
    let aggregate_secret = aggregate_secret.ok_or(PaymentError::InvalidScalar)?;
    let aggregate_public_bytes = point_to_sec1(aggregate_public)?;
    if aggregate_secret
        .public_key_sec1()
        .map_err(|_| PaymentError::InvalidKey)?
        != aggregate_public_bytes
    {
        return Err(PaymentError::InvalidScalar);
    }
    let smallest = minimum_outpoint.ok_or(PaymentError::IneligibleInputs)?;
    let input_hash = input_hash(&smallest, &aggregate_public_bytes)?;

    let mut grouped: BTreeMap<[u8; 33], Vec<(usize, &PaymentRequest)>> = BTreeMap::new();
    for (index, request) in requests.iter().enumerate() {
        if request.count == 0 {
            return Err(PaymentError::MultiplicityLimit);
        }
        grouped
            .entry(request.address.scan_key)
            .or_default()
            .push((index, request));
    }

    let mut result = Vec::new();
    for (scan_public, mut group) in grouped {
        group.sort_by_key(|(index, request)| (request.amount_sats, *index));
        let multiplicity = group.iter().try_fold(0usize, |sum, (_, request)| {
            sum.checked_add(request.count as usize)
                .ok_or(PaymentError::MultiplicityLimit)
        })?;
        if multiplicity > SILENT_PAYMENT_K_MAX {
            return Err(PaymentError::MultiplicityLimit);
        }
        let input_scaled = aggregate_secret
            .multiply_scalar(&input_hash)
            .map_err(|_| PaymentError::InvalidScalar)?;
        let shared_point = input_scaled
            .ecdh_point(&scan_public)
            .map_err(|_| PaymentError::InvalidKey)?;
        let mut k = 0u32;
        for (request_index, request) in group {
            let spend_point = point_from_sec1(&request.address.spend_key)?;
            for _ in 0..request.count {
                let tweak = shared_secret_tweak(&shared_point, k)?;
                let output_point = spend_point + ProjectivePoint::GENERATOR * *tweak;
                if bool::from(output_point.is_identity()) {
                    return Err(PaymentError::InvalidScalar);
                }
                result.push(SilentPaymentOutput {
                    xonly_pubkey: point_to_xonly(output_point)?,
                    request_index,
                    k,
                });
                k = k.checked_add(1).ok_or(PaymentError::MultiplicityLimit)?;
            }
        }
    }
    Ok(result)
}

/// A caller-supplied input view used by the receiver's candidate scanner.
#[derive(Clone, Debug)]
pub struct ScanInput {
    pub outpoint_wire: [u8; 36],
    pub kind: InputKind,
    pub public_key: Option<[u8; 33]>,
    /// True for a P2TR script-path input whose control block reveals NUMS H as internal key.
    pub skip_nums_taproot: bool,
}

impl ScanInput {
    pub fn new(outpoint_wire: [u8; 36], kind: InputKind, public_key: [u8; 33]) -> Result<Self> {
        point_from_sec1(&public_key)?;
        Ok(Self {
            outpoint_wire,
            kind,
            public_key: Some(public_key),
            skip_nums_taproot: false,
        })
    }

    /// Records a transaction input that is excluded from key aggregation.
    pub fn ineligible(outpoint_wire: [u8; 36]) -> Self {
        Self {
            outpoint_wire,
            kind: InputKind::Unsupported,
            public_key: None,
            skip_nums_taproot: false,
        }
    }

    pub fn skip_nums_taproot(mut self) -> Self {
        self.skip_nums_taproot = true;
        self
    }
}

#[derive(Clone, Debug)]
pub struct ScanTransaction {
    /// Caller-derived transaction metadata. This crate does not validate consensus or prevouts.
    pub has_taproot_output: bool,
    /// True when a prevout uses a future SegWit version and the whole transaction is ineligible.
    pub spends_future_segwit: bool,
    /// Include every transaction input; use `ScanInput::ineligible` when no key is usable.
    pub inputs: Vec<ScanInput>,
    /// X-only output keys of all P2TR outputs in the transaction, spent or unspent.
    pub taproot_outputs: Vec<[u8; 32]>,
}

/// Public, receiver-independent BIP352 per-transaction tweak data.
///
/// It is the compressed point `input_hash * aggregate_input_key` from BIP352. A block/index
/// source can publish this value without learning a receiver's scan key. The receiver must
/// still bind any discovered output to a validated block and output value before crediting it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SilentPaymentTweakData {
    aggregate: [u8; 33],
}

impl SilentPaymentTweakData {
    /// Parses the fixed-width compressed secp256k1 point returned by an index source.
    pub fn from_bytes(bytes: [u8; 33]) -> Result<Self> {
        point_from_sec1(&bytes)?;
        Ok(Self { aggregate: bytes })
    }

    /// Returns the fixed-width compressed secp256k1 point.
    pub fn as_bytes(&self) -> &[u8; 33] {
        &self.aggregate
    }

    /// Computes public tweak data from the caller-supplied transaction and prevout view.
    ///
    /// This is a BIP352 algorithm helper, not a consensus validator. The caller must validate the
    /// transaction and bind these inputs to authenticated prevouts before using a match as
    /// confirmed wallet evidence. Returns `None` for transactions that are not eligible for
    /// Silent Payment scanning.
    pub fn from_transaction(transaction: &ScanTransaction) -> Result<Option<Self>> {
        if !transaction.has_taproot_output || transaction.spends_future_segwit {
            return Ok(None);
        }

        let mut minimum_outpoint: Option<[u8; 36]> = None;
        let mut aggregate = ProjectivePoint::IDENTITY;
        for input in &transaction.inputs {
            minimum_outpoint = Some(minimum_outpoint.map_or(input.outpoint_wire, |current| {
                current.min(input.outpoint_wire)
            }));
            if !input.kind.eligible()
                || (input.kind == InputKind::TaprootKeyOrScriptPath && input.skip_nums_taproot)
            {
                continue;
            }
            let public_key = input.public_key.ok_or(PaymentError::InvalidKey)?;
            let mut point = point_from_sec1(&public_key)?;
            if input.kind == InputKind::TaprootKeyOrScriptPath && public_key[0] == 3 {
                point = -point;
            }
            aggregate += point;
        }

        let Some(smallest) = minimum_outpoint else {
            return Ok(None);
        };
        if bool::from(aggregate.is_identity()) {
            return Ok(None);
        }
        let aggregate_public = point_to_sec1(aggregate)?;
        let input_hash = input_hash(&smallest, &aggregate_public)?;
        let scalar = strict_scalar(&input_hash)?;
        let tweak_data = point_to_sec1(aggregate * *scalar)?;
        Self::from_bytes(tweak_data).map(Some)
    }
}

pub struct FoundSilentPayment {
    pub output_index: usize,
    pub k: u32,
    /// `None` is the unlabeled base spend key; `Some(0)` is BIP352's reserved change label.
    pub label: Option<u32>,
    spending_key: DerivedSecretKey,
}

/// Keeps the base key, the reserved change label, and each configured label exactly once.
///
/// The result retains the first-seen order of `labels`; the hash set is only used for
/// membership checks and is never iterated, so its randomized iteration order cannot affect
/// scanner results. Reserving both collections up front also turns oversized allocations into a
/// normal scan error rather than repeatedly growing either collection.
fn scan_label_options(labels: &[u32]) -> Result<Vec<Option<u32>>> {
    let options_capacity = labels
        .len()
        .checked_add(2)
        .ok_or(PaymentError::MultiplicityLimit)?;
    let seen_capacity = labels
        .len()
        .checked_add(1)
        .ok_or(PaymentError::MultiplicityLimit)?;

    let mut options = Vec::new();
    options
        .try_reserve(options_capacity)
        .map_err(|_| PaymentError::MultiplicityLimit)?;
    let mut seen = HashSet::new();
    seen.try_reserve(seen_capacity)
        .map_err(|_| PaymentError::MultiplicityLimit)?;

    options.push(None);
    options.push(Some(0));
    seen.insert(0);
    for &label in labels {
        if seen.insert(label) {
            options.push(Some(label));
        }
    }
    Ok(options)
}

#[derive(Clone, Copy)]
struct ScanLabelMatch {
    order: usize,
    label: u32,
}

#[derive(Clone, Copy)]
struct ScanLabelCandidate {
    point: ProjectivePoint,
    order: usize,
    label: Option<u32>,
}

const MAX_PRECOMPUTED_SCAN_LABEL_CANDIDATES: usize = 4096;

struct ScanLabelIndex {
    spend_point: ProjectivePoint,
    label_points: HashMap<[u8; 33], ScanLabelMatch>,
    ordered_candidates: Vec<ScanLabelCandidate>,
}

impl ScanLabelIndex {
    fn new(scan_key: &DerivedSecretKey, spend_public: &[u8; 33], labels: &[u32]) -> Result<Self> {
        let spend_point = point_from_sec1(spend_public)?;
        let label_options = scan_label_options(labels)?;
        let mut label_points = HashMap::new();
        label_points
            .try_reserve(label_options.len().saturating_sub(1))
            .map_err(|_| PaymentError::MultiplicityLimit)?;
        let mut ordered_candidates = Vec::new();
        if label_options.len() <= MAX_PRECOMPUTED_SCAN_LABEL_CANDIDATES {
            ordered_candidates
                .try_reserve_exact(label_options.len())
                .map_err(|_| PaymentError::MultiplicityLimit)?;
            ordered_candidates.push(ScanLabelCandidate {
                point: ProjectivePoint::IDENTITY,
                order: 0,
                label: None,
            });
        }
        for (order, label) in label_options.into_iter().enumerate() {
            let Some(label) = label else {
                continue;
            };
            let encoded = scan_key
                .silent_payment_label_tweak_public_key(label)
                .map_err(|_| PaymentError::InvalidScalar)?;
            // Keep the first label for duplicate tweak points; the unlabeled
            // candidate still has priority when outputs are matched.
            if let std::collections::hash_map::Entry::Vacant(entry) = label_points.entry(encoded) {
                entry.insert(ScanLabelMatch { order, label });
                if !ordered_candidates.is_empty() {
                    ordered_candidates.push(ScanLabelCandidate {
                        point: point_from_sec1(&encoded)?,
                        order,
                        label: Some(label),
                    });
                }
            }
        }
        Ok(Self {
            spend_point,
            label_points,
            ordered_candidates,
        })
    }

    fn label_for_point(&self, point: ProjectivePoint) -> Result<Option<ScanLabelMatch>> {
        if bool::from(point.is_identity()) {
            return Ok(None);
        }
        let encoded = point_to_sec1(point)?;
        Ok(self.label_points.get(&encoded).copied())
    }
}

#[derive(Clone, Copy)]
struct OutputLabel {
    order: usize,
    label: Option<u32>,
}

struct ScanOutputGroup {
    xonly_pubkey: [u8; 32],
    point: ProjectivePoint,
    output_indices: Vec<usize>,
    remaining: bool,
}

fn scan_output_groups(outputs: &[[u8; 32]]) -> Result<Vec<ScanOutputGroup>> {
    let mut output_indices = BTreeMap::<[u8; 32], Vec<usize>>::new();
    for (index, xonly_pubkey) in outputs.iter().enumerate() {
        output_indices.entry(*xonly_pubkey).or_default().push(index);
    }
    let mut groups = Vec::new();
    groups
        .try_reserve_exact(output_indices.len())
        .map_err(|_| PaymentError::MultiplicityLimit)?;
    for (xonly_pubkey, output_indices) in output_indices {
        let mut compressed = [0; 33];
        compressed[0] = 2;
        compressed[1..].copy_from_slice(&xonly_pubkey);
        let point = match point_from_sec1(&compressed) {
            Ok(point) => point,
            // Consensus permits an unspendable P2TR output whose x-coordinate
            // does not lift to secp256k1. It cannot match any BIP352 point.
            Err(PaymentError::InvalidKey) => continue,
            Err(error) => return Err(error),
        };
        groups.push(ScanOutputGroup {
            xonly_pubkey,
            point,
            output_indices,
            remaining: true,
        });
    }
    Ok(groups)
}

fn matching_output_label(
    label_index: &ScanLabelIndex,
    base: ProjectivePoint,
    output: ProjectivePoint,
) -> Result<Option<ScanLabelMatch>> {
    let positive = label_index.label_for_point(output - base)?;
    let negative = label_index.label_for_point(-output - base)?;
    Ok(match (positive, negative) {
        (Some(left), Some(right)) => Some(if left.order <= right.order {
            left
        } else {
            right
        }),
        (Some(label), None) | (None, Some(label)) => Some(label),
        (None, None) => None,
    })
}

struct ScannedOutput {
    output_index: usize,
    k: u32,
    label: Option<u32>,
    label_order: usize,
    output_xonly_pubkey: [u8; 32],
    shared_secret_tweak: Zeroizing<[u8; 32]>,
}

/// Scans each output point once per `k`, looking up the label difference in
/// `label_index`. This keeps the expensive elliptic-curve work proportional to
/// the transaction's output count rather than its configured label count.
fn scan_outputs_with_index(
    label_index: &ScanLabelIndex,
    shared_point: &[u8; 33],
    taproot_outputs: &[[u8; 32]],
) -> Result<Vec<ScannedOutput>> {
    let mut groups = scan_output_groups(taproot_outputs)?;
    // `ordered_candidates` is intentionally empty when labels exceed the
    // precomputation cap. In that case the point-index lookup path below is
    // still available and must not fall through to an empty candidate scan.
    if !label_index.ordered_candidates.is_empty()
        && label_index.ordered_candidates.len() < groups.len()
    {
        return scan_outputs_from_label_candidates(
            label_index,
            shared_point,
            taproot_outputs,
            groups,
        );
    }
    let mut found = Vec::new();
    found
        .try_reserve_exact(taproot_outputs.len())
        .map_err(|_| PaymentError::MultiplicityLimit)?;

    for k in 0..SILENT_PAYMENT_K_MAX as u32 {
        let tweak = shared_secret_tweak(shared_point, k)?;
        let offset = ProjectivePoint::mul_by_generator(&tweak);
        let unlabeled_base = label_index.spend_point + offset;
        let unlabeled_xonly = point_to_xonly(unlabeled_base)?;

        // Keep the former scanner's invalid-candidate behavior without walking
        // every label: an identity labeled output is the indexed difference
        // `-spend - offset`.
        if label_index.label_for_point(-unlabeled_base)?.is_some() {
            return Err(PaymentError::InvalidKey);
        }

        let start = found.len();
        let tweak_bytes = Zeroizing::new(<[u8; 32]>::from(tweak.to_bytes()));
        for group in groups.iter_mut().filter(|group| group.remaining) {
            let label = if group.xonly_pubkey == unlabeled_xonly {
                Some(OutputLabel {
                    order: 0,
                    label: None,
                })
            } else {
                matching_output_label(label_index, unlabeled_base, group.point)?.map(|matched| {
                    OutputLabel {
                        order: matched.order,
                        label: Some(matched.label),
                    }
                })
            };
            let Some(label) = label else {
                continue;
            };

            for &output_index in &group.output_indices {
                found.push(ScannedOutput {
                    output_index,
                    k,
                    label: label.label,
                    label_order: label.order,
                    output_xonly_pubkey: group.xonly_pubkey,
                    shared_secret_tweak: Zeroizing::new(*tweak_bytes),
                });
            }
            group.remaining = false;
        }

        if found.len() == start {
            break;
        }
        // Preserve the original label-major then output-index ordering while
        // finding candidates in output-major time.
        found[start..].sort_unstable_by_key(|matched| (matched.label_order, matched.output_index));
    }

    Ok(found)
}

/// When there are fewer configured labels than distinct Taproot outputs, derive each
/// candidate output for each `k` and look it up by x-only key. This avoids doing an
/// elliptic-curve point subtraction and encoding for every output at every `k` in the
/// worst case (the official BIP352 `k_max` vector has 2,324 outputs and one label).
///
/// The fallback in `scan_outputs_with_index` remains preferable when the label set is
/// larger than the output set, so a wallet with many saved labels does bounded work per
/// observed output instead of per possible label.
fn scan_outputs_from_label_candidates(
    label_index: &ScanLabelIndex,
    shared_point: &[u8; 33],
    taproot_outputs: &[[u8; 32]],
    mut groups: Vec<ScanOutputGroup>,
) -> Result<Vec<ScannedOutput>> {
    let mut group_by_xonly = HashMap::new();
    group_by_xonly
        .try_reserve(groups.len())
        .map_err(|_| PaymentError::MultiplicityLimit)?;
    for (index, group) in groups.iter().enumerate() {
        group_by_xonly.insert(group.xonly_pubkey, index);
    }

    let mut found = Vec::new();
    found
        .try_reserve_exact(taproot_outputs.len())
        .map_err(|_| PaymentError::MultiplicityLimit)?;

    for k in 0..SILENT_PAYMENT_K_MAX as u32 {
        let tweak = shared_secret_tweak(shared_point, k)?;
        let offset = ProjectivePoint::mul_by_generator(&tweak);
        let base = label_index.spend_point + offset;
        let start = found.len();
        let tweak_bytes = Zeroizing::new(<[u8; 32]>::from(tweak.to_bytes()));

        for candidate in &label_index.ordered_candidates {
            let output_point = base + candidate.point;
            if bool::from(output_point.is_identity()) {
                return Err(PaymentError::InvalidKey);
            }
            let xonly_pubkey = point_to_xonly(output_point)?;
            let Some(&group_index) = group_by_xonly.get(&xonly_pubkey) else {
                continue;
            };
            let group = &mut groups[group_index];
            if !group.remaining {
                continue;
            }
            for &output_index in &group.output_indices {
                found.push(ScannedOutput {
                    output_index,
                    k,
                    label: candidate.label,
                    label_order: candidate.order,
                    output_xonly_pubkey: group.xonly_pubkey,
                    shared_secret_tweak: Zeroizing::new(*tweak_bytes),
                });
            }
            group.remaining = false;
        }

        if found.len() == start {
            break;
        }
        // Match the established label-major then output-index ordering for each k.
        found[start..].sort_unstable_by_key(|matched| (matched.label_order, matched.output_index));
    }

    Ok(found)
}

impl FoundSilentPayment {
    pub fn public_key(&self) -> Result<[u8; 33]> {
        self.spending_key
            .public_key_sec1()
            .map_err(|_| PaymentError::InvalidKey)
    }

    /// Returns the even-Y-normalized secret required by BIP340 for this P2TR output key.
    pub fn normalized_signing_key(&self) -> Result<DerivedSecretKey> {
        self.spending_key
            .normalize_even_y()
            .map_err(|_| PaymentError::InvalidKey)
    }
}

/// Scans a caller-supplied transaction candidate. This helper does not validate consensus,
/// transaction inclusion, or prevout authenticity. Validate those separately before treating a
/// match as confirmed wallet evidence. Ineligible candidates return an empty result.
pub fn scan_silent_payment_transaction(
    scan_key: &DerivedSecretKey,
    spend_key: &DerivedSecretKey,
    labels: &[u32],
    transaction: &ScanTransaction,
) -> Result<Vec<FoundSilentPayment>> {
    if !transaction.has_taproot_output || transaction.spends_future_segwit {
        return Ok(Vec::new());
    }
    let mut minimum_outpoint: Option<[u8; 36]> = None;
    let mut aggregate = ProjectivePoint::IDENTITY;
    for input in &transaction.inputs {
        minimum_outpoint = Some(minimum_outpoint.map_or(input.outpoint_wire, |current| {
            current.min(input.outpoint_wire)
        }));
        if !input.kind.eligible()
            || (input.kind == InputKind::TaprootKeyOrScriptPath && input.skip_nums_taproot)
        {
            continue;
        }
        let public_key = input.public_key.ok_or(PaymentError::InvalidKey)?;
        let mut point = point_from_sec1(&public_key)?;
        if input.kind == InputKind::TaprootKeyOrScriptPath && point_to_sec1(point)?[0] == 3 {
            point = -point;
        }
        aggregate += point;
    }
    let Some(smallest) = minimum_outpoint else {
        return Ok(Vec::new());
    };
    if bool::from(aggregate.is_identity()) {
        return Ok(Vec::new());
    }
    let aggregate_public = point_to_sec1(aggregate)?;
    let input_hash = input_hash(&smallest, &aggregate_public)?;
    let scan_scaled = scan_key
        .multiply_scalar(&input_hash)
        .map_err(|_| PaymentError::InvalidScalar)?;
    let shared_point = scan_scaled
        .ecdh_point(&aggregate_public)
        .map_err(|_| PaymentError::InvalidKey)?;
    let spend_public = spend_key
        .public_key_sec1()
        .map_err(|_| PaymentError::InvalidKey)?;
    let label_index = ScanLabelIndex::new(scan_key, &spend_public, labels)?;
    scan_outputs_with_index(&label_index, &shared_point, &transaction.taproot_outputs)?
        .into_iter()
        .map(|matched| {
            let spending_key = if let Some(label) = matched.label {
                scan_key
                    .silent_payment_label_key(spend_key, label)
                    .map_err(|_| PaymentError::InvalidScalar)?
                    .add_scalar(&matched.shared_secret_tweak)
            } else {
                spend_key.add_scalar(&matched.shared_secret_tweak)
            }
            .map_err(|_| PaymentError::InvalidScalar)?;
            Ok(FoundSilentPayment {
                output_index: matched.output_index,
                k: matched.k,
                label: matched.label,
                spending_key,
            })
        })
        .collect()
}

/// A match returned by the watch-only scanner. It intentionally contains no spend scalar.
pub struct WatchOnlyFoundSilentPayment {
    pub output_index: usize,
    pub k: u32,
    pub label: Option<u32>,
    pub output_xonly_pubkey: [u8; 32],
    /// BIP352 `t_k`; an offline signer combines this with its spend and label keys.
    shared_secret_tweak: Zeroizing<[u8; 32]>,
}

impl WatchOnlyFoundSilentPayment {
    pub fn shared_secret_tweak(&self) -> &[u8; 32] {
        &self.shared_secret_tweak
    }
}

/// Online scanner that owns only the scan scalar and spend public key.
pub struct SilentPaymentWatchOnlyScanner {
    scan_key: DerivedSecretKey,
    label_index: ScanLabelIndex,
}

impl SilentPaymentWatchOnlyScanner {
    pub fn new(
        scan_key: DerivedSecretKey,
        spend_public: [u8; 33],
        labels: Vec<u32>,
    ) -> Result<Self> {
        let label_index = ScanLabelIndex::new(&scan_key, &spend_public, &labels)?;
        Ok(Self {
            scan_key,
            label_index,
        })
    }

    pub fn scan(&self, transaction: &ScanTransaction) -> Result<Vec<WatchOnlyFoundSilentPayment>> {
        let Some(tweak_data) = SilentPaymentTweakData::from_transaction(transaction)? else {
            return Ok(Vec::new());
        };
        scan_silent_payment_tweak_data_with_index(
            &self.scan_key,
            &self.label_index,
            &tweak_data,
            &transaction.taproot_outputs,
        )
    }

    /// Scans transaction Taproot outputs using public, receiver-independent BIP352 tweak data.
    /// The caller must obtain this data from a source whose completeness policy is understood.
    pub fn scan_tweak_data(
        &self,
        tweak_data: &SilentPaymentTweakData,
        taproot_outputs: &[[u8; 32]],
    ) -> Result<Vec<WatchOnlyFoundSilentPayment>> {
        scan_silent_payment_tweak_data_with_index(
            &self.scan_key,
            &self.label_index,
            tweak_data,
            taproot_outputs,
        )
    }
}

/// Scans a caller-supplied transaction candidate with a scan secret and public spend key.
/// This helper does not validate consensus, transaction inclusion, or prevout authenticity.
pub fn scan_silent_payment_transaction_watch_only(
    scan_key: &DerivedSecretKey,
    spend_public: &[u8; 33],
    labels: &[u32],
    transaction: &ScanTransaction,
) -> Result<Vec<WatchOnlyFoundSilentPayment>> {
    let Some(tweak_data) = SilentPaymentTweakData::from_transaction(transaction)? else {
        return Ok(Vec::new());
    };
    let label_index = ScanLabelIndex::new(scan_key, spend_public, labels)?;
    scan_silent_payment_tweak_data_with_index(
        scan_key,
        &label_index,
        &tweak_data,
        &transaction.taproot_outputs,
    )
}

fn scan_silent_payment_tweak_data_with_index(
    scan_key: &DerivedSecretKey,
    label_index: &ScanLabelIndex,
    tweak_data: &SilentPaymentTweakData,
    taproot_outputs: &[[u8; 32]],
) -> Result<Vec<WatchOnlyFoundSilentPayment>> {
    let shared_point = scan_key
        .ecdh_point(tweak_data.as_bytes())
        .map_err(|_| PaymentError::InvalidKey)?;
    scan_outputs_with_index(label_index, &shared_point, taproot_outputs)?
        .into_iter()
        .map(|matched| {
            Ok(WatchOnlyFoundSilentPayment {
                output_index: matched.output_index,
                k: matched.k,
                label: matched.label,
                output_xonly_pubkey: matched.output_xonly_pubkey,
                shared_secret_tweak: matched.shared_secret_tweak,
            })
        })
        .collect()
}

pub struct SilentPaymentKeys {
    scan: DerivedSecretKey,
    spend: DerivedSecretKey,
}

impl SilentPaymentKeys {
    pub fn from_wallet(wallet: &SigningWallet, account: u32) -> Result<Self> {
        if account >= HARDENED {
            return Err(PaymentError::DerivationFailure);
        }
        let scan_path = [
            352 | HARDENED,
            harbor_net::COIN_TYPE | HARDENED,
            account | HARDENED,
            1 | HARDENED,
            0,
        ];
        let spend_path = [
            352 | HARDENED,
            harbor_net::COIN_TYPE | HARDENED,
            account | HARDENED,
            HARDENED,
            0,
        ];
        Ok(Self {
            scan: wallet
                .derive_secret_path(&scan_path)
                .map_err(|_| PaymentError::DerivationFailure)?,
            spend: wallet
                .derive_secret_path(&spend_path)
                .map_err(|_| PaymentError::DerivationFailure)?,
        })
    }

    pub fn address(&self, label: Option<u32>) -> Result<SilentPaymentAddress> {
        SilentPaymentAddress::from_wallet_keys(&self.scan, &self.spend, label)
    }

    pub fn scan_key(&self) -> &DerivedSecretKey {
        &self.scan
    }

    pub fn spend_key(&self) -> &DerivedSecretKey {
        &self.spend
    }

    /// Moves the scan secret into an online scanner and discards its spend secret, retaining only
    /// the corresponding public key on that device.
    pub fn into_watch_only_scanner(
        self,
        labels: Vec<u32>,
    ) -> Result<SilentPaymentWatchOnlyScanner> {
        let spend_public = self
            .spend
            .public_key_sec1()
            .map_err(|_| PaymentError::InvalidKey)?;
        SilentPaymentWatchOnlyScanner::new(self.scan, spend_public, labels)
    }

    /// Derives and verifies the private key for an output found by a scan-only device.
    pub fn derive_watch_only_match_key(
        &self,
        matched: &WatchOnlyFoundSilentPayment,
    ) -> Result<DerivedSecretKey> {
        derive_watch_only_match_key(&self.scan, &self.spend, matched)
    }

    /// Returns the even-Y-normalized key used to sign a recovered Taproot key-path output.
    pub fn derive_watch_only_match_signing_key(
        &self,
        matched: &WatchOnlyFoundSilentPayment,
    ) -> Result<DerivedSecretKey> {
        derive_watch_only_match_key(&self.scan, &self.spend, matched)?
            .normalize_even_y()
            .map_err(|_| PaymentError::InvalidKey)
    }
}

/// Reconstructs and verifies a watch-only BIP352 output key on an offline signing device.
pub fn derive_watch_only_match_key(
    scan_key: &DerivedSecretKey,
    spend_key: &DerivedSecretKey,
    matched: &WatchOnlyFoundSilentPayment,
) -> Result<DerivedSecretKey> {
    let key = if let Some(label) = matched.label {
        scan_key
            .silent_payment_label_key(spend_key, label)
            .and_then(|base| base.add_scalar(matched.shared_secret_tweak()))
    } else {
        spend_key.add_scalar(matched.shared_secret_tweak())
    }
    .map_err(|_| PaymentError::InvalidScalar)?;
    let output_xonly = key
        .xonly_public_key()
        .map_err(|_| PaymentError::InvalidKey)?
        .0;
    if output_xonly != matched.output_xonly_pubkey {
        return Err(PaymentError::InvalidKey);
    }
    Ok(key)
}

/// Reconstructs a watch-only match as an even-Y BIP340 signing key.
pub fn derive_watch_only_match_signing_key(
    scan_key: &DerivedSecretKey,
    spend_key: &DerivedSecretKey,
    matched: &WatchOnlyFoundSilentPayment,
) -> Result<DerivedSecretKey> {
    derive_watch_only_match_key(scan_key, spend_key, matched)?
        .normalize_even_y()
        .map_err(|_| PaymentError::InvalidKey)
}

fn input_hash(outpoint: &[u8; 36], aggregate_pubkey: &[u8; 33]) -> Result<[u8; 32]> {
    let mut data = Zeroizing::new([0u8; 69]);
    data[..36].copy_from_slice(outpoint);
    data[36..].copy_from_slice(aggregate_pubkey);
    let hash = tagged_hash(b"BIP0352/Inputs", &data[..]);
    strict_scalar(&hash)?;
    Ok(hash)
}

fn shared_secret_tweak(shared: &[u8; 33], k: u32) -> Result<Zeroizing<Scalar>> {
    let mut data = Zeroizing::new([0u8; 37]);
    data[..33].copy_from_slice(shared);
    data[33..].copy_from_slice(&k.to_be_bytes());
    let hash = Zeroizing::new(tagged_hash(b"BIP0352/SharedSecret", &data[..]));
    strict_scalar(&hash)
}

fn strict_scalar(bytes: &[u8; 32]) -> Result<Zeroizing<Scalar>> {
    // This covers both public tweaks and BIP352/BIP47 secret-derived tweaks.
    let field = Zeroizing::new(FieldBytes::from(*bytes));
    let scalar = Option::<Scalar>::from(Scalar::from_repr(*field))
        .map(Zeroizing::new)
        .ok_or(PaymentError::InvalidScalar)?;
    if bool::from(scalar.is_zero()) {
        return Err(PaymentError::InvalidScalar);
    }
    Ok(scalar)
}

fn point_from_sec1(bytes: &[u8; 33]) -> Result<ProjectivePoint> {
    let encoded = Sec1Point::from_bytes(bytes).map_err(|_| PaymentError::InvalidKey)?;
    let affine = Option::<AffinePoint>::from(AffinePoint::from_sec1_point(&encoded))
        .ok_or(PaymentError::InvalidKey)?;
    Ok(ProjectivePoint::from(affine))
}

fn point_to_sec1(point: ProjectivePoint) -> Result<[u8; 33]> {
    if bool::from(point.is_identity()) {
        return Err(PaymentError::InvalidKey);
    }
    AffinePoint::from(point)
        .to_sec1_point(true)
        .as_bytes()
        .try_into()
        .map_err(|_| PaymentError::InvalidKey)
}

fn point_to_xonly(point: ProjectivePoint) -> Result<[u8; 32]> {
    let compressed = point_to_sec1(point)?;
    compressed[1..]
        .try_into()
        .map_err(|_| PaymentError::InvalidKey)
}

fn tagged_hash(tag: &[u8], data: &[u8]) -> [u8; 32] {
    let tag_hash: [u8; 32] = Sha256::digest(tag).into();
    let mut preimage = Zeroizing::new(Vec::with_capacity(64 + data.len()));
    preimage.extend_from_slice(&tag_hash);
    preimage.extend_from_slice(&tag_hash);
    preimage.extend_from_slice(data);
    Sha256::digest(&preimage).into()
}

fn sha256(data: &[u8]) -> [u8; 32] {
    Sha256::digest(data).into()
}

fn bech32m_encode(hrp: &str, payload: &[u8]) -> String {
    let mut data = vec![0u8];
    data.extend(convert_bits(payload, 8, 5, true).expect("byte to base32 conversion"));
    let mut values = hrp_expand(hrp);
    values.extend_from_slice(&data);
    values.extend_from_slice(&[0; 6]);
    let residue = polymod(&values) ^ BECH32M_CONST;
    let checksum: Vec<u8> = (0..6)
        .map(|i| ((residue >> (5 * (5 - i))) & 31) as u8)
        .collect();
    let mut result = String::with_capacity(hrp.len() + 1 + data.len() + 6);
    result.push_str(hrp);
    result.push('1');
    for value in data.into_iter().chain(checksum) {
        result.push(BECH32_CHARS[value as usize] as char);
    }
    result
}

fn bech32m_decode(text: &str) -> Option<(String, Vec<u8>)> {
    if text.len() > 1023 || text.len() < 8 {
        return None;
    }
    let lower = text.to_ascii_lowercase();
    let upper = text.to_ascii_uppercase();
    if text != lower && text != upper {
        return None;
    }
    let text = lower;
    let separator = text.rfind('1')?;
    if separator == 0 || separator + 7 > text.len() {
        return None;
    }
    let hrp = &text[..separator];
    let data: Vec<u8> = text[separator + 1..]
        .bytes()
        .map(|byte| {
            BECH32_CHARS
                .iter()
                .position(|&ch| ch == byte)
                .map(|v| v as u8)
        })
        .collect::<Option<_>>()?;
    let mut values = hrp_expand(hrp);
    values.extend_from_slice(&data);
    if polymod(&values) != BECH32M_CONST || data.len() < 7 || data[0] != 0 {
        return None;
    }
    let decoded = convert_bits(&data[1..data.len() - 6], 5, 8, false)?;
    Some((hrp.to_string(), decoded))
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

fn hrp_expand(hrp: &str) -> Vec<u8> {
    let mut result = Vec::with_capacity(hrp.len() * 2 + 1);
    result.extend(hrp.bytes().map(|b| b >> 5));
    result.push(0);
    result.extend(hrp.bytes().map(|b| b & 31));
    result
}

fn polymod(values: &[u8]) -> u32 {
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

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Bip47Network {
    Mainnet,
    Testnet4,
    Regtest,
    Signet,
    ActiveProfile,
}

impl Bip47Network {
    pub const fn active() -> Self {
        Self::ActiveProfile
    }

    pub const fn profile(self) -> harbor_net::Profile {
        match self {
            Self::Mainnet => harbor_net::Profile::Mainnet,
            Self::Testnet4 => harbor_net::Profile::Testnet4,
            Self::Regtest => harbor_net::Profile::Regtest,
            Self::Signet => harbor_net::Profile::Signet,
            Self::ActiveProfile => harbor_net::active(),
        }
    }
}

/// Version-one BIP47 public payment code.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PaymentCode {
    public_key: [u8; 33],
    chain_code: [u8; 32],
}

impl PaymentCode {
    pub fn new(public_key: [u8; 33], chain_code: [u8; 32]) -> Result<Self> {
        point_from_sec1(&public_key)?;
        Ok(Self {
            public_key,
            chain_code,
        })
    }

    pub fn from_wallet(wallet: &SigningWallet, coin_type: u32, identity: u32) -> Result<Self> {
        if coin_type >= HARDENED || identity >= HARDENED {
            return Err(PaymentError::DerivationFailure);
        }
        let path = [47 | HARDENED, coin_type | HARDENED, identity | HARDENED];
        let node = wallet
            .derive_extended_key_path(&path)
            .map_err(|_| PaymentError::DerivationFailure)?;
        Self::new(
            node.public_key_sec1()
                .map_err(|_| PaymentError::DerivationFailure)?,
            node.chain_code(),
        )
    }

    pub fn public_key(&self) -> [u8; 33] {
        self.public_key
    }

    pub fn chain_code(&self) -> [u8; 32] {
        self.chain_code
    }

    pub fn public_child_key(&self, index: u32) -> Result<[u8; 33]> {
        bip32_public_child(self.public_key, self.chain_code, index)
    }

    pub fn notification_public_key(&self) -> Result<[u8; 33]> {
        self.public_child_key(0)
    }

    pub fn notification_address(&self, network: Bip47Network) -> Result<String> {
        p2pkh_address(&self.notification_public_key()?, network)
    }

    /// Returns the standard P2PKH script for this payment code's notification child.
    pub fn notification_script_pubkey(&self) -> Result<[u8; 25]> {
        p2pkh_script_pubkey(&self.notification_public_key()?)
    }

    pub fn active_notification_address(&self) -> Result<String> {
        self.notification_address(Bip47Network::active())
    }

    pub fn active_notification_script_pubkey(&self) -> Result<[u8; 25]> {
        self.notification_script_pubkey()
    }

    pub fn payload(&self) -> [u8; 80] {
        let mut payload = [0u8; 80];
        payload[0] = 1;
        payload[1] = 0;
        payload[2..35].copy_from_slice(&self.public_key);
        payload[35..67].copy_from_slice(&self.chain_code);
        payload
    }

    pub fn from_payload(payload: &[u8]) -> Result<Self> {
        if payload.len() != 80 {
            return Err(PaymentError::InvalidPaymentCode);
        }
        if payload[0] != 1 || payload[1] != 0 || payload[67..].iter().any(|byte| *byte != 0) {
            return Err(PaymentError::UnsupportedPaymentCode);
        }
        let public_key = payload[2..35]
            .try_into()
            .map_err(|_| PaymentError::InvalidPaymentCode)?;
        let chain_code = payload[35..67]
            .try_into()
            .map_err(|_| PaymentError::InvalidPaymentCode)?;
        Self::new(public_key, chain_code)
    }

    pub fn to_base58(&self) -> String {
        base58check_encode(0x47, &self.payload())
    }

    pub fn from_base58(text: &str) -> Result<Self> {
        let (version, payload) =
            base58check_decode(text).ok_or(PaymentError::InvalidPaymentCode)?;
        if version != 0x47 {
            return Err(PaymentError::InvalidPaymentCode);
        }
        Self::from_payload(&payload)
    }
}

impl fmt::Display for PaymentCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.to_base58())
    }
}

impl FromStr for PaymentCode {
    type Err = PaymentError;

    fn from_str(text: &str) -> Result<Self> {
        Self::from_base58(text)
    }
}

/// Local BIP47 identity keys. Notification outputs are tracked separately from spendable funds.
pub struct Bip47Wallet {
    payment_code: PaymentCode,
    identity: DerivedExtendedKey,
    notification_key: DerivedSecretKey,
    coin_type: u32,
    identity_index: u32,
}

impl Bip47Wallet {
    /// Compatibility name for restoring the active-profile BIP47 identity.
    pub fn for_testnet4(wallet: &SigningWallet, identity: u32) -> Result<Self> {
        Self::for_active_profile(wallet, identity)
    }

    /// Restores a BIP47 identity at the active profile's BIP44 coin type.
    pub fn for_active_profile(wallet: &SigningWallet, identity: u32) -> Result<Self> {
        Self::from_wallet(wallet, harbor_net::COIN_TYPE, identity)
    }

    /// Restores an identity for a specified BIP44 coin type (use 0 for official mainnet vectors).
    pub fn from_wallet(
        wallet: &SigningWallet,
        coin_type: u32,
        identity_index: u32,
    ) -> Result<Self> {
        if coin_type >= HARDENED || identity_index >= HARDENED {
            return Err(PaymentError::DerivationFailure);
        }
        let path = [
            47 | HARDENED,
            coin_type | HARDENED,
            identity_index | HARDENED,
        ];
        let identity = wallet
            .derive_extended_key_path(&path)
            .map_err(|_| PaymentError::DerivationFailure)?;
        let payment_code = PaymentCode::new(
            identity
                .public_key_sec1()
                .map_err(|_| PaymentError::DerivationFailure)?,
            identity.chain_code(),
        )?;
        let notification_key = identity
            .private_child_key(0)
            .map_err(|_| PaymentError::DerivationFailure)?;
        Ok(Self {
            payment_code,
            identity,
            notification_key,
            coin_type,
            identity_index,
        })
    }

    pub fn payment_code(&self) -> &PaymentCode {
        &self.payment_code
    }

    pub fn coin_type(&self) -> u32 {
        self.coin_type
    }

    pub fn identity_index(&self) -> u32 {
        self.identity_index
    }

    pub fn notification_key(&self) -> &DerivedSecretKey {
        &self.notification_key
    }

    pub fn notification_address(&self, network: Bip47Network) -> Result<String> {
        self.payment_code.notification_address(network)
    }

    pub fn active_notification_address(&self) -> Result<String> {
        self.notification_address(Bip47Network::active())
    }

    pub fn notification_script_pubkey(&self) -> Result<[u8; 25]> {
        self.payment_code.notification_script_pubkey()
    }

    pub fn active_notification_script_pubkey(&self) -> Result<[u8; 25]> {
        self.notification_script_pubkey()
    }

    pub fn notification_watch_hint(&self, network: Bip47Network) -> Result<Bip47WatchHint> {
        Ok(Bip47WatchHint {
            profile: network.profile(),
            identity_index: self.identity_index,
            payment_code: None,
            payment_index: None,
            address: self.notification_address(network)?,
            script_pubkey: self.notification_script_pubkey()?,
        })
    }

    pub fn payment_watch_hint(
        &self,
        contact: &PaymentCode,
        payment_index: u32,
        network: Bip47Network,
    ) -> Result<Bip47WatchHint> {
        Ok(Bip47WatchHint {
            profile: network.profile(),
            identity_index: self.identity_index,
            payment_code: Some(contact.to_base58()),
            payment_index: Some(payment_index),
            address: self.derive_payment_address(contact, payment_index, network)?,
            script_pubkey: self.derive_payment_script_pubkey(contact, payment_index)?,
        })
    }

    /// Derives a sender-side P2PKH deposit address for the next recipient child index.
    pub fn derive_payment_address(
        &self,
        recipient: &PaymentCode,
        index: u32,
        network: Bip47Network,
    ) -> Result<String> {
        p2pkh_address(&self.derive_payment_public_key(recipient, index)?, network)
    }

    pub fn derive_payment_script_pubkey(
        &self,
        recipient: &PaymentCode,
        index: u32,
    ) -> Result<[u8; 25]> {
        p2pkh_script_pubkey(&self.derive_payment_public_key(recipient, index)?)
    }

    pub fn derive_active_payment_address(
        &self,
        recipient: &PaymentCode,
        index: u32,
    ) -> Result<String> {
        self.derive_payment_address(recipient, index, Bip47Network::active())
    }

    pub fn derive_active_payment_script_pubkey(
        &self,
        recipient: &PaymentCode,
        index: u32,
    ) -> Result<[u8; 25]> {
        self.derive_payment_script_pubkey(recipient, index)
    }

    fn derive_payment_public_key(&self, recipient: &PaymentCode, index: u32) -> Result<[u8; 33]> {
        if index >= HARDENED {
            return Err(PaymentError::DerivationFailure);
        }
        let recipient_public = recipient.public_child_key(index)?;
        let shared = self
            .notification_key
            .ecdh_point(&recipient_public)
            .map_err(|_| PaymentError::InvalidKey)?;
        let tweak_bytes = Zeroizing::new(sha256(&shared[1..]));
        let tweak = strict_scalar(&tweak_bytes)?;
        let point = point_from_sec1(&recipient_public)? + ProjectivePoint::GENERATOR * *tweak;
        point_to_sec1(point)
    }

    /// Derives a receiver-side private key for a payment from `sender` at child `index`.
    pub fn derive_private_payment_key(
        &self,
        sender: &PaymentCode,
        index: u32,
    ) -> Result<DerivedSecretKey> {
        if index >= HARDENED {
            return Err(PaymentError::DerivationFailure);
        }
        let private_child = self
            .identity
            .private_child_key(index)
            .map_err(|_| PaymentError::DerivationFailure)?;
        let sender_notification = sender.public_child_key(0)?;
        let shared = private_child
            .ecdh_point(&sender_notification)
            .map_err(|_| PaymentError::InvalidKey)?;
        let tweak = Zeroizing::new(sha256(&shared[1..]));
        private_child
            .add_scalar(&tweak)
            .map_err(|_| PaymentError::InvalidScalar)
    }
}

/// Produces the blinded 80-byte BIP47 version-one OP_RETURN payload.
pub fn blind_notification_payload(
    sender_payment_code: &PaymentCode,
    designated_input_outpoint: &[u8; 36],
    designated_input_private_key: &DerivedSecretKey,
    recipient_notification_public_key: &[u8; 33],
) -> Result<[u8; 80]> {
    let shared = designated_input_private_key
        .ecdh_point(recipient_notification_public_key)
        .map_err(|_| PaymentError::InvalidKey)?;
    let mask = Zeroizing::new(hmac_sha512(designated_input_outpoint, &shared[1..]));
    let mut payload = sender_payment_code.payload();
    for index in 0..32 {
        payload[3 + index] ^= mask[index];
        payload[35 + index] ^= mask[32 + index];
    }
    Ok(payload)
}

/// Recovers a BIP47 payment code from a designated input and notification output payload.
pub fn unblind_notification_payload(
    blinded_payload: &[u8],
    designated_input_outpoint: &[u8; 36],
    recipient_notification_private_key: &DerivedSecretKey,
    designated_input_public_key: &[u8; 33],
) -> Result<PaymentCode> {
    if blinded_payload.len() != 80 {
        return Err(PaymentError::InvalidPaymentCode);
    }
    let shared = recipient_notification_private_key
        .ecdh_point(designated_input_public_key)
        .map_err(|_| PaymentError::InvalidKey)?;
    let mask = Zeroizing::new(hmac_sha512(designated_input_outpoint, &shared[1..]));
    let mut payload = [0u8; 80];
    payload.copy_from_slice(blinded_payload);
    for index in 0..32 {
        payload[3 + index] ^= mask[index];
        payload[35 + index] ^= mask[32 + index];
    }
    PaymentCode::from_payload(&payload)
}

pub fn notification_op_return_script(payload: &[u8; 80]) -> Vec<u8> {
    let mut script = Vec::with_capacity(83);
    script.extend_from_slice(&[0x6a, 0x4c, 0x50]);
    script.extend_from_slice(payload);
    script
}

/// Reads only the canonical 80-byte BIP47 `OP_RETURN OP_PUSHDATA1` script.
pub fn parse_notification_op_return_script(script: &[u8]) -> Result<[u8; 80]> {
    if script.len() != 83 || script[..3] != [0x6a, 0x4c, 0x50] {
        return Err(PaymentError::InvalidPaymentCode);
    }
    script[3..]
        .try_into()
        .map_err(|_| PaymentError::InvalidPaymentCode)
}

/// A BIP47 notification output. It is never spendable or eligible for payment-code ECDH inputs.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FrozenNotificationUtxo {
    pub outpoint_wire: [u8; 36],
    pub value_sats: u64,
}

impl FrozenNotificationUtxo {
    /// Builds a frozen notification output from a display-order txid and vout.
    pub fn new(txid: &str, vout: u32, value_sats: u64) -> Result<Self> {
        if txid.len() != 64 || !txid.bytes().all(|b| b.is_ascii_hexdigit()) || value_sats == 0 {
            return Err(PaymentError::InvalidOutpoint);
        }
        let mut outpoint_wire = [0u8; 36];
        for (index, pair) in txid.as_bytes().as_chunks::<2>().0.iter().enumerate() {
            let high = hex_digit(pair[0]).ok_or(PaymentError::InvalidOutpoint)?;
            let low = hex_digit(pair[1]).ok_or(PaymentError::InvalidOutpoint)?;
            outpoint_wire[31 - index] = high << 4 | low;
        }
        outpoint_wire[32..].copy_from_slice(&vout.to_le_bytes());
        Ok(Self {
            outpoint_wire,
            value_sats,
        })
    }

    pub fn is_spendable(&self) -> bool {
        false
    }

    pub fn may_be_payment_code_ecdh_input(&self) -> bool {
        false
    }
}

/// A public, wallet-derived script hint safe to send to a scan worker.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Bip47WatchHint {
    pub profile: harbor_net::Profile,
    pub identity_index: u32,
    /// `None` identifies the wallet's BIP47 notification address.
    pub payment_code: Option<String>,
    /// `None` identifies the wallet's BIP47 notification address.
    pub payment_index: Option<u32>,
    pub address: String,
    pub script_pubkey: [u8; 25],
}

/// A rescan request created when a newly learned payment code adds scripts to the watch set.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Bip47RescanRequest {
    /// Start at the wallet's configured birthday so prior payments are discoverable.
    pub from_height: u32,
    pub hints: Vec<Bip47WatchHint>,
}

/// One public payment-code contact and its wallet-side BIP47 progress.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Bip47CatalogEntry {
    pub payment_code: PaymentCode,
    pub label: String,
    pub first_seen_height: Option<u32>,
    pub next_send_index: u32,
    pub next_receive_index: u32,
    pub notification_funds: Vec<FrozenNotificationUtxo>,
}

/// Result of unblinding and cataloging one BIP47 notification.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Bip47NotificationImport {
    pub payment_code: PaymentCode,
    pub contact_added: bool,
    pub frozen_notification: FrozenNotificationUtxo,
    pub rescan: Option<Bip47RescanRequest>,
}

/// Public-only contact catalog. The scan worker receives only derived scripts and indices.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Bip47Catalog {
    birthday_height: u32,
    entries: Vec<Bip47CatalogEntry>,
}

impl Bip47Catalog {
    pub fn new(birthday_height: u32) -> Self {
        Self {
            birthday_height,
            entries: Vec::new(),
        }
    }

    pub fn birthday_height(&self) -> u32 {
        self.birthday_height
    }

    pub fn entries(&self) -> &[Bip47CatalogEntry] {
        &self.entries
    }

    /// Adds a manually imported contact and returns the earlier-block rescan request if new.
    pub fn add_contact(
        &mut self,
        identity: &Bip47Wallet,
        payment_code: PaymentCode,
        label: impl Into<String>,
        gap_limit: u32,
        network: Bip47Network,
    ) -> Result<Option<Bip47RescanRequest>> {
        self.validate_gap_limit(gap_limit)?;
        let label = label.into();
        if let Some(entry) = self
            .entries
            .iter_mut()
            .find(|entry| entry.payment_code == payment_code)
        {
            if entry.label.is_empty() && !label.is_empty() {
                entry.label = label;
            }
            return Ok(None);
        }
        if self.entries.len() >= BIP47_MAX_CATALOG_ENTRIES {
            return Err(PaymentError::MultiplicityLimit);
        }
        let hints = (0..gap_limit)
            .map(|index| identity.payment_watch_hint(&payment_code, index, network))
            .collect::<Result<Vec<_>>>()?;
        self.entries.push(Bip47CatalogEntry {
            payment_code: payment_code.clone(),
            label,
            first_seen_height: None,
            next_send_index: 0,
            next_receive_index: 0,
            notification_funds: Vec::new(),
        });
        Ok(Some(Bip47RescanRequest {
            from_height: self.birthday_height,
            hints,
        }))
    }

    /// Unblinds a notification, freezes its funding output, and requests a full wallet-birthday
    /// rescan when the revealed payment code is new to this catalog.
    #[allow(clippy::too_many_arguments)]
    pub fn import_notification(
        &mut self,
        identity: &Bip47Wallet,
        blinded_payload: &[u8],
        designated_input_outpoint: &[u8; 36],
        designated_input_public_key: &[u8; 33],
        frozen_notification: FrozenNotificationUtxo,
        seen_height: u32,
        gap_limit: u32,
        network: Bip47Network,
    ) -> Result<Bip47NotificationImport> {
        let code = unblind_notification_payload(
            blinded_payload,
            designated_input_outpoint,
            identity.notification_key(),
            designated_input_public_key,
        )?;
        let rescan = self.add_contact(identity, code.clone(), "", gap_limit, network)?;
        let entry = self
            .entries
            .iter_mut()
            .find(|entry| entry.payment_code == code)
            .ok_or(PaymentError::InvalidPaymentCode)?;
        entry.first_seen_height = Some(
            entry
                .first_seen_height
                .map_or(seen_height, |height| height.min(seen_height)),
        );
        if !entry
            .notification_funds
            .iter()
            .any(|utxo| utxo.outpoint_wire == frozen_notification.outpoint_wire)
        {
            entry.notification_funds.push(frozen_notification.clone());
        }
        Ok(Bip47NotificationImport {
            payment_code: code,
            contact_added: rescan.is_some(),
            frozen_notification,
            rescan,
        })
    }

    /// Extends a contact's receive window after the worker reports a matching script index.
    pub fn record_received_index(&mut self, payment_code: &PaymentCode, index: u32) -> Result<()> {
        let next_index = index
            .checked_add(1)
            .filter(|value| *value < HARDENED)
            .ok_or(PaymentError::DerivationFailure)?;
        let entry = self
            .entries
            .iter_mut()
            .find(|entry| &entry.payment_code == payment_code)
            .ok_or(PaymentError::InvalidPaymentCode)?;
        entry.next_receive_index = entry.next_receive_index.max(next_index);
        Ok(())
    }

    /// Returns scripts through each contact's next index plus the standard gap window.
    pub fn watch_hints(
        &self,
        identity: &Bip47Wallet,
        gap_limit: u32,
        network: Bip47Network,
    ) -> Result<Vec<Bip47WatchHint>> {
        self.validate_gap_limit(gap_limit)?;
        let mut hints = Vec::new();
        for entry in &self.entries {
            let end = entry
                .next_receive_index
                .checked_add(gap_limit)
                .filter(|value| *value < HARDENED)
                .ok_or(PaymentError::MultiplicityLimit)?;
            let count = usize::try_from(end).map_err(|_| PaymentError::MultiplicityLimit)?;
            if hints
                .len()
                .checked_add(count)
                .is_none_or(|total| total > BIP47_MAX_WATCH_HINTS)
            {
                return Err(PaymentError::MultiplicityLimit);
            }
            for index in 0..end {
                hints.push(identity.payment_watch_hint(&entry.payment_code, index, network)?);
            }
        }
        Ok(hints)
    }

    pub fn frozen_notification_utxos(&self) -> Vec<FrozenNotificationUtxo> {
        let mut outpoints = std::collections::BTreeMap::new();
        for entry in &self.entries {
            for utxo in &entry.notification_funds {
                outpoints.insert(utxo.outpoint_wire, utxo.clone());
            }
        }
        outpoints.into_values().collect()
    }

    pub fn next_send_index(&self, payment_code: &PaymentCode) -> Result<u32> {
        self.entries
            .iter()
            .find(|entry| &entry.payment_code == payment_code)
            .map(|entry| entry.next_send_index)
            .ok_or(PaymentError::InvalidPaymentCode)
    }

    pub fn record_sent_index(&mut self, payment_code: &PaymentCode, index: u32) -> Result<()> {
        let next_index = index
            .checked_add(1)
            .filter(|value| *value < HARDENED)
            .ok_or(PaymentError::DerivationFailure)?;
        let entry = self
            .entries
            .iter_mut()
            .find(|entry| &entry.payment_code == payment_code)
            .ok_or(PaymentError::InvalidPaymentCode)?;
        if index != entry.next_send_index {
            return Err(PaymentError::DerivationFailure);
        }
        entry.next_send_index = next_index;
        Ok(())
    }

    fn validate_gap_limit(&self, gap_limit: u32) -> Result<()> {
        if gap_limit == 0 || gap_limit as usize > BIP47_MAX_WATCH_HINTS {
            return Err(PaymentError::MultiplicityLimit);
        }
        Ok(())
    }
}

/// Returns only ordinary-wallet value; notification UTXOs remain frozen and excluded.
pub fn ordinary_spendable_balance(ordinary_values: &[u64]) -> Result<u64> {
    ordinary_values.iter().try_fold(0u64, |sum, value| {
        sum.checked_add(*value)
            .ok_or(PaymentError::InvalidTransaction)
    })
}

pub fn reject_frozen_notification_inputs(
    candidate_outpoints: &[[u8; 36]],
    frozen_notification_utxos: &[FrozenNotificationUtxo],
) -> Result<()> {
    if candidate_outpoints.iter().any(|candidate| {
        frozen_notification_utxos
            .iter()
            .any(|notification| candidate == &notification.outpoint_wire)
    }) {
        return Err(PaymentError::FrozenNotificationUtxo);
    }
    Ok(())
}

fn bip32_public_child(
    parent_public: [u8; 33],
    parent_chain_code: [u8; 32],
    index: u32,
) -> Result<[u8; 33]> {
    if index >= HARDENED {
        return Err(PaymentError::DerivationFailure);
    }
    let mut data = Zeroizing::new([0u8; 37]);
    data[..33].copy_from_slice(&parent_public);
    data[33..].copy_from_slice(&index.to_be_bytes());
    let digest = Zeroizing::new(hmac_sha512(&parent_chain_code, &*data));
    let mut tweak_bytes = [0u8; 32];
    tweak_bytes.copy_from_slice(&digest[..32]);
    let tweak = strict_scalar(&tweak_bytes)?;
    tweak_bytes.zeroize();
    let child = point_from_sec1(&parent_public)? + ProjectivePoint::GENERATOR * *tweak;
    point_to_sec1(child)
}

fn p2pkh_address(public_key: &[u8; 33], network: Bip47Network) -> Result<String> {
    let key_hash = Ripemd160::digest(sha256(public_key));
    let mut payload = Vec::with_capacity(21);
    payload.push(match network {
        Bip47Network::Mainnet => 0,
        Bip47Network::Testnet4 | Bip47Network::Regtest | Bip47Network::Signet => 0x6f,
        Bip47Network::ActiveProfile => harbor_net::P2PKH,
    });
    payload.extend_from_slice(&key_hash);
    Ok(base58check_encode(payload[0], &payload[1..]))
}

fn p2pkh_script_pubkey(public_key: &[u8; 33]) -> Result<[u8; 25]> {
    point_from_sec1(public_key)?;
    let key_hash = Ripemd160::digest(sha256(public_key));
    let mut script = [0u8; 25];
    script[..3].copy_from_slice(&[0x76, 0xa9, 0x14]);
    script[3..23].copy_from_slice(&key_hash);
    script[23..].copy_from_slice(&[0x88, 0xac]);
    Ok(script)
}

fn hex_digit(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}

fn hmac_sha512(key: &[u8], data: &[u8]) -> [u8; 64] {
    let mut mac =
        <Hmac<Sha512> as KeyInit>::new_from_slice(key).expect("HMAC accepts all key lengths");
    mac.update(data);
    mac.finalize().into_bytes().into()
}

fn base58check_encode(version: u8, payload: &[u8]) -> String {
    let mut data = Vec::with_capacity(payload.len() + 5);
    data.push(version);
    data.extend_from_slice(payload);
    let checksum = sha256(&sha256(&data));
    data.extend_from_slice(&checksum[..4]);
    base58_encode(&data)
}

fn base58check_decode(text: &str) -> Option<(u8, Vec<u8>)> {
    let bytes = base58_decode(text)?;
    if bytes.len() < 5 {
        return None;
    }
    let split = bytes.len() - 4;
    if sha256(&sha256(&bytes[..split]))[..4] != bytes[split..] {
        return None;
    }
    Some((bytes[0], bytes[1..split].to_vec()))
}

fn base58_encode(data: &[u8]) -> String {
    let zeroes = data.iter().take_while(|&&byte| byte == 0).count();
    let mut digits = Vec::<u8>::new();
    for &byte in &data[zeroes..] {
        let mut carry = u32::from(byte);
        for digit in &mut digits {
            carry += u32::from(*digit) << 8;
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
    out.extend(
        digits
            .iter()
            .rev()
            .map(|digit| BASE58_CHARS[*digit as usize] as char),
    );
    out
}

fn base58_decode(text: &str) -> Option<Vec<u8>> {
    let zeroes = text.bytes().take_while(|&byte| byte == b'1').count();
    let mut bytes = Vec::<u8>::new();
    for character in text.bytes().skip(zeroes) {
        let mut carry = BASE58_CHARS.iter().position(|&byte| byte == character)? as u32;
        for byte in &mut bytes {
            carry += u32::from(*byte) * 58;
            *byte = (carry & 0xff) as u8;
            carry >>= 8;
        }
        while carry > 0 {
            bytes.push((carry & 0xff) as u8);
            carry >>= 8;
        }
    }
    let mut result = vec![0u8; zeroes];
    result.extend(bytes.iter().rev());
    Some(result)
}

#[cfg(test)]
mod tests {
    use super::{HARDENED, SilentPaymentKeys, scan_label_options};
    use std::time::{Duration, Instant};
    use wallet_keys::restore_mnemonic;

    #[test]
    fn silent_payment_wallet_derivation_uses_active_bip44_coin_type() {
        let coin_type = if harbor_net::MAINNET { 0 } else { 1 };
        assert_eq!(harbor_net::COIN_TYPE, coin_type);

        let wallet = restore_mnemonic(
            "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about",
            "",
        )
        .expect("valid public BIP39 test vector");
        let account = 0;
        let keys = SilentPaymentKeys::from_wallet(&wallet, account)
            .expect("active-profile BIP352 keys derive");
        let expected_scan = wallet
            .derive_secret_path(&[
                352 | HARDENED,
                coin_type | HARDENED,
                account | HARDENED,
                1 | HARDENED,
                0,
            ])
            .expect("BIP352 scan path derives");
        let expected_spend = wallet
            .derive_secret_path(&[
                352 | HARDENED,
                coin_type | HARDENED,
                account | HARDENED,
                HARDENED,
                0,
            ])
            .expect("BIP352 spend path derives");

        assert_eq!(
            keys.scan_key().public_key_sec1().unwrap(),
            expected_scan.public_key_sec1().unwrap()
        );
        assert_eq!(
            keys.spend_key().public_key_sec1().unwrap(),
            expected_spend.public_key_sec1().unwrap()
        );
    }

    #[test]
    fn scan_labels_keep_base_change_and_first_seen_order() {
        let options = scan_label_options(&[9, 4, 0, 9, 4, 2]).expect("labels fit in memory");
        assert_eq!(options, [None, Some(0), Some(9), Some(4), Some(2)]);
    }

    #[test]
    fn scan_labels_deduplicate_one_hundred_thousand_entries_without_quadratic_growth() {
        let unique_labels = 50_000u32;
        let mut labels = Vec::with_capacity(unique_labels as usize * 2);
        for label in 1..=unique_labels {
            labels.extend([label, label]);
        }

        let started = Instant::now();
        let options = scan_label_options(&labels).expect("labels fit in memory");
        let elapsed = started.elapsed();

        assert_eq!(options.len(), unique_labels as usize + 2);
        assert_eq!(options.first(), Some(&None));
        assert_eq!(options.get(1), Some(&Some(0)));
        assert_eq!(options.get(2), Some(&Some(1)));
        assert_eq!(options.last(), Some(&Some(unique_labels)));
        assert!(
            elapsed < Duration::from_secs(5),
            "deduplicating 100,000 labels took {elapsed:?}; expected a near-linear membership pass"
        );
    }
}
