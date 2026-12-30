use std::collections::{BTreeMap, BTreeSet};

use k256::ecdsa::{
    Signature, SigningKey, VerifyingKey,
    signature::hazmat::{PrehashSigner, PrehashVerifier},
};

use crate::{
    Account, DerivedSecretKey, Result, SigningWallet, WalletError,
    bip32::public_key_from_secret,
    encoding::{
        active_address_script, active_script_address, active_script_dust_threshold, hash160,
        hex_decode_32, hex_encode, sha256, sha256d,
    },
};
use zeroize::Zeroizing;

const PSBT_MAGIC: &[u8; 5] = b"psbt\xff";
const MAX_MONEY: u64 = 2_100_000_000_000_000;
const MAX_FEE_RATE: u64 = 1_000;
const DUST_LIMIT: u64 = 294;
const SIGHASH_ALL: u32 = 1;
const HARDENED: u32 = 1 << 31;
const BIP84_PURPOSE_PATH: [u32; 2] = [84 | HARDENED, harbor_net::COIN_TYPE | HARDENED];
const ELECTRUM_SINGLE_PATH: [u32; 1] = [HARDENED];
const MAX_PSBT_SIZE: usize = 4 * 1024 * 1024;
// 4,000,000 WU minus the header, count and minimum witness coinbase.
const MAX_BLOCK_SPEND_WEIGHT: u64 = 3_999_240;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Utxo {
    /// Conventional display-order transaction id hex (the byte order shown by Bitcoin RPCs).
    pub txid: String,
    pub vout: u32,
    pub value_sats: u64,
    /// Wallet account branch: 0 is receive, 1 is change.
    pub branch: u32,
    pub index: u32,
}

/// A Taproot key-path UTXO such as a BIP352 silent-payment output.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TaprootUtxo {
    /// Conventional display-order transaction id hex.
    pub txid: String,
    pub vout: u32,
    pub value_sats: u64,
    /// The x-only key committed by the `OP_1 PUSH32` witness program.
    pub output_xonly_pubkey: [u8; 32],
}

/// A transaction input whose referenced output data has been checked against the PSBT maps.
/// `script_pubkey` is included verbatim so a reviewer can inspect script types without assuming
/// that the input belongs to the active account.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PsbtInputDetails {
    pub index: usize,
    /// Conventional display-order transaction id.
    pub txid: String,
    pub vout: u32,
    pub value_sats: u64,
    pub script_pubkey: Vec<u8>,
    pub sequence: u32,
}

/// An output from the unsigned transaction, with its exact script bytes.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PsbtOutputDetails {
    pub index: usize,
    pub value_sats: u64,
    pub script_pubkey: Vec<u8>,
}

/// Read-only transaction details in the order encoded by the PSBT.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PsbtTransactionDetails {
    pub inputs: Vec<PsbtInputDetails>,
    pub outputs: Vec<PsbtOutputDetails>,
}

/// One private key assigned to a Taproot input in a PSBT.
pub struct TaprootSigningInput {
    pub input_index: usize,
    pub secret_key: DerivedSecretKey,
}

impl TaprootUtxo {
    pub fn new(
        txid: impl Into<String>,
        vout: u32,
        value_sats: u64,
        output_xonly_pubkey: [u8; 32],
    ) -> Self {
        Self {
            txid: txid.into(),
            vout,
            value_sats,
            output_xonly_pubkey,
        }
    }
}

impl Utxo {
    pub fn new(
        txid: impl Into<String>,
        vout: u32,
        value_sats: u64,
        branch: u32,
        index: u32,
    ) -> Self {
        Self {
            txid: txid.into(),
            vout,
            value_sats,
            branch,
            index,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Payment {
    pub address: String,
    pub amount_sats: u64,
}

impl Payment {
    pub fn new(address: impl Into<String>, amount_sats: u64) -> Self {
        Self {
            address: address.into(),
            amount_sats,
        }
    }
}

#[derive(Clone)]
pub struct Psbt {
    tx: Transaction,
    inputs: Vec<PsbtInput>,
    outputs: Vec<PsbtOutput>,
    format: PsbtFormat,
    global_unknown: BTreeMap<Vec<u8>, Vec<u8>>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum PsbtFormat {
    V0,
    V2 {
        fallback_lock_time: Option<u32>,
        tx_modifiable: Option<u8>,
    },
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReviewedOutput {
    pub address: String,
    pub amount_sats: u64,
    pub data: Option<ReviewedData>,
    /// True when an output derivation claims the wallet's change branch.
    pub change_candidate: bool,
    /// True only when this keypath and script were checked against the supplied account.
    pub change_verified: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReviewedData {
    pub script_bytes: usize,
    pub sha256: [u8; 32],
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReviewWarning {
    pub output_index: usize,
    pub reason: ReviewWarningReason,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ReviewWarningReason {
    UnverifiedChangeDerivation,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PsbtReview {
    pub input_total_sats: u64,
    pub output_total_sats: u64,
    pub fee_sats: u64,
    pub estimated_vbytes: u64,
    /// The transaction's signed 32-bit version.
    pub transaction_version: i32,
    /// The final nLockTime selected from PSBTv2 requirements, or the PSBTv0 transaction.
    pub lock_time: u32,
    /// Transaction nSequence values in input order.
    pub input_sequences: Vec<u32>,
    pub outputs: Vec<ReviewedOutput>,
    pub warnings: Vec<ReviewWarning>,
    approval_digest: [u8; 32],
}

/// A one-transaction authorization token. It cannot be built from transaction bytes alone;
/// callers obtain it only after presenting a `PsbtReview` and recording explicit user consent.
#[derive(Debug)]
pub struct SigningApproval {
    digest: [u8; 32],
}

#[derive(Clone)]
struct Transaction {
    version: i32,
    inputs: Vec<TxIn>,
    outputs: Vec<TxOut>,
    lock_time: u32,
}

#[derive(Clone)]
struct TxIn {
    previous_txid: [u8; 32], // wire order, little-endian relative to displayed txid
    vout: u32,
    sequence: u32,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct TxOut {
    value_sats: u64,
    script_pubkey: Vec<u8>,
}

#[derive(Clone, Default)]
struct PsbtInput {
    non_witness_utxo: Option<Vec<u8>>,
    witness_utxo: Option<TxOut>,
    sighash_type: Option<u32>,
    derivations: BTreeMap<[u8; 33], Bip32Derivation>,
    partial_signatures: BTreeMap<[u8; 33], Vec<u8>>,
    tap_key_signature: Option<Vec<u8>>,
    final_witness: Option<Vec<Vec<u8>>>,
    v2_sequence_present: bool,
    required_time_lock_time: Option<u32>,
    required_height_lock_time: Option<u32>,
    unknown: BTreeMap<Vec<u8>, Vec<u8>>,
}

#[derive(Clone, Default)]
struct PsbtOutput {
    derivations: BTreeMap<[u8; 33], Bip32Derivation>,
    unknown: BTreeMap<Vec<u8>, Vec<u8>>,
}

#[derive(Clone)]
struct Bip32Derivation {
    fingerprint: [u8; 4],
    path: Vec<u32>,
}

impl Psbt {
    /// Returns the PSBT format version retained by this value.
    pub fn psbt_version(&self) -> u32 {
        match self.format {
            PsbtFormat::V0 => 0,
            PsbtFormat::V2 { .. } => 2,
        }
    }

    /// Reports whether all inputs have final witnesses. Extraction verifies their signatures.
    pub fn is_finalized(&self) -> bool {
        !self.inputs.is_empty()
            && self
                .inputs
                .iter()
                .all(|input| input.final_witness.is_some())
    }

    pub fn serialize(&self) -> Result<Vec<u8>> {
        if self.tx.inputs.len() != self.inputs.len() || self.tx.outputs.len() != self.outputs.len()
        {
            return Err(WalletError::InvalidPsbt);
        }
        let mut out = Vec::new();
        out.extend_from_slice(PSBT_MAGIC);
        let mut global = self.global_unknown.clone();
        match self.format {
            PsbtFormat::V0 => {
                insert_unique(&mut global, vec![0], serialize_unsigned_tx(&self.tx))?;
            }
            PsbtFormat::V2 {
                fallback_lock_time,
                tx_modifiable,
            } => {
                insert_unique(&mut global, vec![0xfb], 2u32.to_le_bytes().to_vec())?;
                insert_unique(
                    &mut global,
                    vec![0x02],
                    self.tx.version.to_le_bytes().to_vec(),
                )?;
                insert_unique(
                    &mut global,
                    vec![0x04],
                    compact_size_bytes(self.inputs.len() as u64),
                )?;
                insert_unique(
                    &mut global,
                    vec![0x05],
                    compact_size_bytes(self.outputs.len() as u64),
                )?;
                if let Some(lock_time) = fallback_lock_time {
                    insert_unique(&mut global, vec![0x03], lock_time.to_le_bytes().to_vec())?;
                }
                if let Some(flags) = tx_modifiable {
                    insert_unique(&mut global, vec![0x06], vec![flags])?;
                }
            }
        }
        write_map(&mut out, global);
        for (txin, input) in self.tx.inputs.iter().zip(&self.inputs) {
            let mut map = input.unknown.clone();
            if matches!(self.format, PsbtFormat::V2 { .. }) {
                insert_unique(&mut map, vec![0x0e], txin.previous_txid.to_vec())?;
                insert_unique(&mut map, vec![0x0f], txin.vout.to_le_bytes().to_vec())?;
                if input.v2_sequence_present {
                    insert_unique(&mut map, vec![0x10], txin.sequence.to_le_bytes().to_vec())?;
                }
                if let Some(lock_time) = input.required_time_lock_time {
                    insert_unique(&mut map, vec![0x11], lock_time.to_le_bytes().to_vec())?;
                }
                if let Some(lock_time) = input.required_height_lock_time {
                    insert_unique(&mut map, vec![0x12], lock_time.to_le_bytes().to_vec())?;
                }
            }
            if let Some(utxo) = &input.non_witness_utxo {
                insert_unique(&mut map, vec![0x00], utxo.clone())?;
            }
            if let Some(utxo) = &input.witness_utxo {
                insert_unique(&mut map, vec![1], serialize_txout(utxo))?;
            }
            if let Some(sighash_type) = input.sighash_type {
                insert_unique(&mut map, vec![3], sighash_type.to_le_bytes().to_vec())?;
            }
            for (pubkey, derivation) in &input.derivations {
                let mut key = vec![6];
                key.extend_from_slice(pubkey);
                insert_unique(&mut map, key, serialize_derivation(derivation))?;
            }
            for (pubkey, signature) in &input.partial_signatures {
                let mut key = vec![2];
                key.extend_from_slice(pubkey);
                insert_unique(&mut map, key, signature.clone())?;
            }
            if let Some(signature) = &input.tap_key_signature {
                insert_unique(&mut map, vec![0x13], signature.clone())?;
            }
            if let Some(witness) = &input.final_witness {
                let value = serialize_witness(witness);
                insert_unique(&mut map, vec![8], value)?;
            }
            write_map(&mut out, map);
        }
        for (txout, output) in self.tx.outputs.iter().zip(&self.outputs) {
            let mut map = output.unknown.clone();
            if matches!(self.format, PsbtFormat::V2 { .. }) {
                insert_unique(
                    &mut map,
                    vec![0x03],
                    txout.value_sats.to_le_bytes().to_vec(),
                )?;
                insert_unique(&mut map, vec![0x04], txout.script_pubkey.clone())?;
            }
            for (pubkey, derivation) in &output.derivations {
                let mut key = vec![2];
                key.extend_from_slice(pubkey);
                insert_unique(&mut map, key, serialize_derivation(derivation))?;
            }
            write_map(&mut out, map);
        }
        if out.len() > MAX_PSBT_SIZE {
            return Err(WalletError::InvalidPsbt);
        }
        Ok(out)
    }

    pub fn transaction_id(&self) -> String {
        let mut txid = sha256d(&serialize_unsigned_tx(&self.tx));
        txid.reverse();
        hex_encode(&txid)
    }

    /// Returns the exact input prevout metadata and output scripts in transaction order.
    ///
    /// Every input must supply either a witness UTXO or a complete previous transaction. When
    /// both are present, they must agree byte-for-byte. Complete previous transactions are
    /// parsed and checked against the unsigned transaction's txid and output index. Witness-only
    /// values remain PSBT-declared metadata and are not proof that the output exists on-chain.
    /// This accessor does not infer account ownership or claim that scripts are consensus-valid.
    pub fn transaction_details(&self) -> Result<PsbtTransactionDetails> {
        match self.format {
            PsbtFormat::V0 => validate_unsigned_tx(&self.tx)?,
            PsbtFormat::V2 { .. } => validate_v2_transaction(&self.tx)?,
        }
        if self.tx.inputs.is_empty() || self.tx.outputs.is_empty() {
            return Err(WalletError::InvalidTransaction);
        }
        if self.tx.inputs.len() != self.inputs.len() || self.tx.outputs.len() != self.outputs.len()
        {
            return Err(WalletError::InvalidPsbt);
        }

        let mut seen = BTreeSet::new();
        let mut inputs = Vec::with_capacity(self.inputs.len());
        for (index, (txin, input)) in self.tx.inputs.iter().zip(&self.inputs).enumerate() {
            if txin.vout == u32::MAX || !seen.insert((txin.previous_txid, txin.vout)) {
                return Err(WalletError::InvalidPsbt);
            }
            let previous_output = if let Some(previous_bytes) = &input.non_witness_utxo {
                let previous = parse_previous_transaction(previous_bytes)?;
                if previous.txid != txin.previous_txid {
                    return Err(WalletError::InvalidPsbt);
                }
                let output = previous
                    .outputs
                    .get(txin.vout as usize)
                    .ok_or(WalletError::InvalidPsbt)?;
                if input
                    .witness_utxo
                    .as_ref()
                    .is_some_and(|witness_output| witness_output != output)
                {
                    return Err(WalletError::InvalidPsbt);
                }
                output.clone()
            } else {
                input
                    .witness_utxo
                    .as_ref()
                    .ok_or(WalletError::MissingUtxo)?
                    .clone()
            };
            if previous_output.value_sats == 0 || previous_output.value_sats > MAX_MONEY {
                return Err(WalletError::InvalidAmount);
            }

            let mut txid = txin.previous_txid;
            txid.reverse();
            inputs.push(PsbtInputDetails {
                index,
                txid: hex_encode(&txid),
                vout: txin.vout,
                value_sats: previous_output.value_sats,
                script_pubkey: previous_output.script_pubkey.clone(),
                sequence: txin.sequence,
            });
        }

        let outputs = self
            .tx
            .outputs
            .iter()
            .enumerate()
            .map(|(index, output)| PsbtOutputDetails {
                index,
                value_sats: output.value_sats,
                script_pubkey: output.script_pubkey.clone(),
            })
            .collect();

        Ok(PsbtTransactionDetails { inputs, outputs })
    }

    /// Returns each declared input in display txid order after checking its witness UTXO and
    /// unique supported wallet derivation key against the P2WPKH script. Compare these values with the
    /// wallet's independent UTXO ledger before approving an imported PSBT.
    pub fn input_utxos(&self) -> Result<Vec<Utxo>> {
        if self.tx.inputs.len() != self.inputs.len() {
            return Err(WalletError::InvalidPsbt);
        }
        self.tx
            .inputs
            .iter()
            .zip(&self.inputs)
            .map(|(txin, input)| {
                let witness_utxo = input
                    .witness_utxo
                    .as_ref()
                    .ok_or(WalletError::MissingUtxo)?;
                let script_hash = p2wpkh_hash(&witness_utxo.script_pubkey)
                    .ok_or(WalletError::InvalidTransaction)?;
                let mut matching = input.derivations.iter().filter(|(pubkey, derivation)| {
                    known_keypath_positions(&derivation.path).is_some_and(
                        |(branch_pos, index_pos)| {
                            derivation.path[branch_pos] <= 1
                                && derivation.path[index_pos] < HARDENED
                                && hash160(*pubkey) == script_hash
                        },
                    )
                });
                let (pubkey, derivation) = matching.next().ok_or(WalletError::InputNotOwned)?;
                if matching.next().is_some() {
                    return Err(WalletError::InvalidPsbt);
                }
                let (branch_pos, index_pos) =
                    known_keypath_positions(&derivation.path).ok_or(WalletError::InputNotOwned)?;
                validate_pubkey(pubkey)?;
                let mut txid = txin.previous_txid;
                txid.reverse();
                Ok(Utxo {
                    txid: hex_encode(&txid),
                    vout: txin.vout,
                    value_sats: witness_utxo.value_sats,
                    branch: derivation.path[branch_pos],
                    index: derivation.path[index_pos],
                })
            })
            .collect()
    }

    /// Also verifies every input keypath and pubkey against the active account xpub.
    pub fn input_utxos_for_account(&self, account: &Account) -> Result<Vec<Utxo>> {
        let fingerprint = account
            .master_fingerprint()
            .ok_or(WalletError::InputNotOwned)?;
        let utxos = self.input_utxos()?;
        for (utxo, input) in utxos.iter().zip(&self.inputs) {
            let public_key = account.derive_public_key(utxo.branch, utxo.index)?;
            let derivation = input
                .derivations
                .get(&public_key)
                .ok_or(WalletError::InputNotOwned)?;
            if derivation.fingerprint != fingerprint
                || !account_keypath_matches(account, &derivation.path, utxo.branch, utxo.index)
            {
                return Err(WalletError::InputNotOwned);
            }
        }
        Ok(utxos)
    }

    /// Returns each declared P2TR key-path input after validating its witness UTXO script.
    /// Callers must compare these outpoints, amounts, and output keys with an independent ledger
    /// before authorizing signatures.
    pub fn taproot_input_utxos(&self) -> Result<Vec<TaprootUtxo>> {
        if self.tx.inputs.len() != self.inputs.len() {
            return Err(WalletError::InvalidPsbt);
        }
        let mut seen = BTreeSet::new();
        self.tx
            .inputs
            .iter()
            .zip(&self.inputs)
            .map(|(txin, input)| {
                let witness_utxo = input
                    .witness_utxo
                    .as_ref()
                    .ok_or(WalletError::MissingUtxo)?;
                let output_xonly =
                    p2tr_xonly(&witness_utxo.script_pubkey).ok_or(WalletError::InputNotOwned)?;
                let mut txid = txin.previous_txid;
                txid.reverse();
                let txid = hex_encode(&txid);
                if !seen.insert((txid.clone(), txin.vout)) {
                    return Err(WalletError::InvalidPsbt);
                }
                Ok(TaprootUtxo::new(
                    txid,
                    txin.vout,
                    witness_utxo.value_sats,
                    output_xonly,
                ))
            })
            .collect()
    }
}

impl SigningApproval {
    pub fn review_digest(&self) -> [u8; 32] {
        self.digest
    }
}

/// Builds a single PSBTv0 from explicitly selected wallet UTXOs and active-profile payments.
/// UTXO `txid` strings use display order; the transaction serializer reverses them for wire use.
pub fn create_psbt(
    wallet: &SigningWallet,
    utxos: &[Utxo],
    payments: &[Payment],
    fee_rate_sat_vbyte: u64,
    change_index: u32,
) -> Result<Psbt> {
    create_for_account(
        wallet.account(),
        utxos,
        payments,
        &[],
        fee_rate_sat_vbyte,
        change_index,
    )
}

/// Creates a PSBT using only an account xpub. The account must retain the master fingerprint
/// from a descriptor (or be created with `Account::from_tpub_with_fingerprint`).
pub fn create_watch_psbt(
    account: &Account,
    utxos: &[Utxo],
    payments: &[Payment],
    fee_rate_sat_vbyte: u64,
    change_index: u32,
) -> Result<Psbt> {
    create_for_account(
        account,
        utxos,
        payments,
        &[],
        fee_rate_sat_vbyte,
        change_index,
    )
}

/// Builds a native SegWit PSBT with zero-value OP_RETURN outputs. A data-only
/// payment must return the remaining input value to a verified change address.
pub fn create_watch_psbt_with_data(
    account: &Account,
    utxos: &[Utxo],
    payments: &[Payment],
    data_scripts: &[&[u8]],
    fee_rate_sat_vbyte: u64,
    change_index: u32,
) -> Result<Psbt> {
    create_for_account(
        account,
        utxos,
        payments,
        data_scripts,
        fee_rate_sat_vbyte,
        change_index,
    )
}

/// Builds a PSBTv0 for Taproot key-path inputs and active-profile outputs.
/// Change is sent to the supplied account's native SegWit branch.
pub fn create_taproot_psbt(
    account: &Account,
    utxos: &[TaprootUtxo],
    payments: &[Payment],
    fee_rate_sat_vbyte: u64,
    change_index: u32,
) -> Result<Psbt> {
    let inputs = utxos
        .iter()
        .cloned()
        .map(InputSpec::Taproot)
        .collect::<Vec<_>>();
    create_for_inputs(
        account,
        &inputs,
        payments,
        &[],
        fee_rate_sat_vbyte,
        change_index,
    )
}

/// Builds a PSBTv0 opt-in RBF replacement by reducing exactly one verified P2WPKH change output.
///
/// Rates use sat/kvB, matching Bitcoin Core's fee-rate units. The replacement fee is at least
/// both `target_feerate_sat_per_kvb` for the new transaction's conservative estimated vsize and
/// the old PSBT-declared fee plus `incremental_relay_fee_sat_per_kvb` for that vsize. The latter
/// mirrors BIP125's incremental-bandwidth fee rule. Explicit opt-in is required: at least one
/// input sequence must be less than `0xffff_fffe`. This API does not infer inherited signaling.
///
/// The checked format is deliberately narrow: PSBTv0, P2WPKH inputs with a witness UTXO in each
/// input map, and no unknown or proprietary fields. Every output that claims a change derivation
/// must be the one output verified against `account`. All outpoints, sequences, and non-change
/// outputs are preserved.
/// Standard partial signatures and final witnesses are cleared because the output change invalidates
/// them. The caller must present and obtain fresh approval/signatures for the returned PSBT.
///
/// This is transaction construction, not a relay guarantee. It cannot inspect the mempool,
/// establish that PSBT-declared prevouts are confirmed or current, apply package/cluster replacement
/// policy, or know whether a node will accept the replacement. The caller must check prevouts
/// against its wallet ledger and review the new PSBT before signing or broadcasting. Bitcoin Core
/// v32.1 defaults to full-RBF and applies additional mempool rules; this API's explicit opt-in gate
/// is a wallet safety policy, not a statement about current Core relay requirements.
pub fn create_rbf_replacement(
    original: &Psbt,
    account: &Account,
    incremental_relay_fee_sat_per_kvb: u64,
    target_feerate_sat_per_kvb: u64,
) -> Result<Psbt> {
    if original.psbt_version() != 0
        || !original.global_unknown.is_empty()
        || original
            .inputs
            .iter()
            .any(|input| !input.unknown.is_empty())
        || original
            .outputs
            .iter()
            .any(|output| !output.unknown.is_empty())
    {
        return Err(WalletError::UnsupportedFeeBump);
    }
    if incremental_relay_fee_sat_per_kvb == 0
        || target_feerate_sat_per_kvb == 0
        || incremental_relay_fee_sat_per_kvb > MAX_FEE_RATE * 1_000
        || target_feerate_sat_per_kvb > MAX_FEE_RATE * 1_000
    {
        return Err(WalletError::FeeRateOutOfRange);
    }

    let review = review_psbt_with_account(original, account)?;
    if !original
        .tx
        .inputs
        .iter()
        .any(|input| input.sequence < u32::MAX - 1)
    {
        return Err(WalletError::RbfNotSignaled);
    }
    if original.inputs.iter().any(|input| {
        input
            .witness_utxo
            .as_ref()
            .is_none_or(|utxo| p2wpkh_hash(&utxo.script_pubkey).is_none())
    }) {
        return Err(WalletError::UnsupportedFeeBump);
    }

    let mut change_index = None;
    for (index, output) in review.outputs.iter().enumerate() {
        if output.change_candidate {
            if change_index.replace(index).is_some() || !output.change_verified {
                return Err(WalletError::AmbiguousChange);
            }
        } else if output.change_verified {
            return Err(WalletError::AmbiguousChange);
        }
    }
    let change_index = change_index.ok_or(WalletError::AmbiguousChange)?;

    // Do not carry malformed or unverifiable signatures through a transaction mutation.
    // Valid old signatures are still cleared below and must be obtained again for the replacement.
    verify_psbt_signatures(original)?;

    let vbytes = review.estimated_vbytes;
    let target_fee = fee_for_rate(target_feerate_sat_per_kvb, vbytes)?;
    let incremental_fee = fee_for_rate(incremental_relay_fee_sat_per_kvb, vbytes)?;
    let fee_after_incremental = review
        .fee_sats
        .checked_add(incremental_fee)
        .ok_or(WalletError::InvalidAmount)?;
    let required_fee = target_fee.max(fee_after_incremental);
    let fee_increase = required_fee
        .checked_sub(review.fee_sats)
        .ok_or(WalletError::InvalidTransaction)?;

    let original_change = &original.tx.outputs[change_index];
    let new_change_value = original_change
        .value_sats
        .checked_sub(fee_increase)
        .ok_or(WalletError::ChangeWouldBeDust)?;
    let dust = active_script_dust_threshold(&original_change.script_pubkey)
        .ok_or(WalletError::UnsupportedFeeBump)?;
    if new_change_value < dust {
        return Err(WalletError::ChangeWouldBeDust);
    }

    let mut replacement = original.clone();
    replacement.tx.outputs[change_index].value_sats = new_change_value;
    for input in &mut replacement.inputs {
        input.partial_signatures.clear();
        input.tap_key_signature = None;
        input.final_witness = None;
    }

    let replacement_review = review_psbt_with_account(&replacement, account)?;
    if replacement_review.fee_sats != required_fee
        || replacement_review.estimated_vbytes != vbytes
        || replacement_review.fee_sats <= review.fee_sats
        || !replacement_review.outputs[change_index].change_verified
        || !replacement_review.warnings.is_empty()
    {
        return Err(WalletError::InvalidTransaction);
    }
    verify_psbt_signatures(&replacement)?;
    Ok(replacement)
}

/// Builds a CPFP child that spends one account-owned output from a fully signed PSBTv0 parent.
///
/// `expected_parent_txid` must be the txid observed by the caller in its mempool source. This
/// function compares that value with the signed PSBT's stable SegWit txid; it does not connect to
/// a node or verify mempool membership. Before presenting the child for signing or relay, callers
/// must independently confirm that the exact parent is still in the mempool and atomically
/// reserve/revalidate the selected outpoint against the wallet ledger. The selected parent's
/// output must have one exact BIP32 derivation that verifies against `account`.
///
/// The target package and minimum child rates use sat/kvB, matching Bitcoin Core's fee units.
/// The child contains one P2WPKH input and one account-verified P2WPKH change output. Unsupported
/// parent PSBT fields, ambiguous output derivations, unverified signatures, non-SegWit inputs,
/// arithmetic overflow, and dust outputs fail closed. Package policy and actual relay acceptance
/// remain the caller's responsibility.
pub fn create_cpfp_child(
    parent: &Psbt,
    expected_parent_txid: &str,
    parent_output_index: usize,
    account: &Account,
    target_package_feerate_sat_per_kvb: u64,
    minimum_child_feerate_sat_per_kvb: u64,
    change_index: u32,
) -> Result<Psbt> {
    if parent.psbt_version() != 0
        || !parent.global_unknown.is_empty()
        || parent.inputs.iter().any(|input| !input.unknown.is_empty())
        || parent
            .outputs
            .iter()
            .any(|output| !output.unknown.is_empty())
    {
        return Err(WalletError::UnsupportedCpfp);
    }
    if target_package_feerate_sat_per_kvb == 0
        || minimum_child_feerate_sat_per_kvb == 0
        || target_package_feerate_sat_per_kvb > MAX_FEE_RATE * 1_000
        || minimum_child_feerate_sat_per_kvb > MAX_FEE_RATE * 1_000
    {
        return Err(WalletError::FeeRateOutOfRange);
    }
    if change_index & HARDENED != 0 {
        return Err(WalletError::InvalidDerivation);
    }

    // Require a complete, cryptographically verified parent. Only the supported native witness
    // input types pass review/extraction, so adding witness signatures cannot change its txid.
    let _ = extract_signed_transaction(parent)?;
    let parent_review = review_psbt_with_account(parent, account)?;
    if !parent_review.warnings.is_empty() {
        return Err(WalletError::UnsupportedCpfp);
    }
    let expected_txid = parse_display_txid(expected_parent_txid)?;
    let actual_txid = parse_display_txid(&parent.transaction_id())?;
    if expected_txid != actual_txid {
        return Err(WalletError::ParentTxidMismatch);
    }

    let parent_output = parent
        .tx
        .outputs
        .get(parent_output_index)
        .ok_or(WalletError::InvalidTransaction)?;
    let parent_psbt_output = parent
        .outputs
        .get(parent_output_index)
        .ok_or(WalletError::InvalidPsbt)?;
    if parent_psbt_output.derivations.len() != 1 {
        return Err(WalletError::InputNotOwned);
    }
    let (parent_public_key, parent_derivation) = parent_psbt_output
        .derivations
        .iter()
        .next()
        .ok_or(WalletError::InputNotOwned)?;
    let (branch_pos, index_pos) =
        known_keypath_positions(&parent_derivation.path).ok_or(WalletError::InputNotOwned)?;
    let parent_branch = parent_derivation.path[branch_pos];
    let parent_key_index = parent_derivation.path[index_pos];
    if parent_branch > 1 || parent_key_index >= HARDENED {
        return Err(WalletError::InputNotOwned);
    }
    let fingerprint = account
        .master_fingerprint()
        .ok_or(WalletError::InputNotOwned)?;
    let derived_parent_public_key = account.derive_public_key(parent_branch, parent_key_index)?;
    if parent_derivation.fingerprint != fingerprint
        || !account_keypath_matches(
            account,
            &parent_derivation.path,
            parent_branch,
            parent_key_index,
        )
        || &derived_parent_public_key != parent_public_key
        || p2wpkh_script(&hash160(parent_public_key)) != parent_output.script_pubkey
        || p2wpkh_hash(&parent_output.script_pubkey).is_none()
    {
        return Err(WalletError::InputNotOwned);
    }

    let parent_vout =
        u32::try_from(parent_output_index).map_err(|_| WalletError::InvalidTransaction)?;
    let child_input_type = InputType::P2wpkh;
    let change_public_key = account.derive_public_key(1, change_index)?;
    let change_script = p2wpkh_script(&hash160(&change_public_key));
    let child_shape = [TxOut {
        value_sats: 1,
        script_pubkey: change_script.clone(),
    }];
    let child_vbytes = estimated_weight(&[child_input_type], &child_shape)?.div_ceil(4);
    let package_vbytes = parent_review
        .estimated_vbytes
        .checked_add(child_vbytes)
        .ok_or(WalletError::InvalidAmount)?;
    let target_package_fee = fee_for_rate(target_package_feerate_sat_per_kvb, package_vbytes)?;
    let target_child_fee = target_package_fee.saturating_sub(parent_review.fee_sats);
    let minimum_child_fee = fee_for_rate(minimum_child_feerate_sat_per_kvb, child_vbytes)?;
    let child_fee = target_child_fee.max(minimum_child_fee);
    let maximum_child_fee = fee_for_rate(MAX_FEE_RATE * 1_000, child_vbytes)?;
    if child_fee > maximum_child_fee {
        return Err(WalletError::FeeRateOutOfRange);
    }
    let change_value = parent_output
        .value_sats
        .checked_sub(child_fee)
        .ok_or(WalletError::ChangeWouldBeDust)?;
    let dust = active_script_dust_threshold(&change_script).ok_or(WalletError::InvalidAddress)?;
    if change_value < dust || change_value > MAX_MONEY {
        return Err(WalletError::ChangeWouldBeDust);
    }

    let mut input_derivations = BTreeMap::new();
    input_derivations.insert(*parent_public_key, parent_derivation.clone());
    let mut output_derivations = BTreeMap::new();
    output_derivations.insert(
        change_public_key,
        Bip32Derivation {
            fingerprint,
            path: account_derivation_path(account, 1, change_index),
        },
    );
    let child = Psbt {
        tx: Transaction {
            version: 2,
            inputs: vec![TxIn {
                previous_txid: actual_txid,
                vout: parent_vout,
                sequence: u32::MAX - 1,
            }],
            outputs: vec![TxOut {
                value_sats: change_value,
                script_pubkey: change_script,
            }],
            lock_time: 0,
        },
        inputs: vec![PsbtInput {
            witness_utxo: Some(parent_output.clone()),
            sighash_type: Some(SIGHASH_ALL),
            derivations: input_derivations,
            ..PsbtInput::default()
        }],
        outputs: vec![PsbtOutput {
            derivations: output_derivations,
            unknown: BTreeMap::new(),
        }],
        format: PsbtFormat::V0,
        global_unknown: BTreeMap::new(),
    };
    let child_review = review_psbt_with_account(&child, account)?;
    let child_details = child.transaction_details()?;
    let child_input = child_details
        .inputs
        .first()
        .ok_or(WalletError::InvalidTransaction)?;
    if child_input.txid != parent.transaction_id()
        || child_input.vout != parent_vout
        || child_review.fee_sats != child_fee
        || child_review.estimated_vbytes != child_vbytes
        || !child_review.warnings.is_empty()
        || !child_review.outputs[0].change_verified
    {
        return Err(WalletError::InvalidTransaction);
    }
    Ok(child)
}

fn fee_for_rate(rate_sat_per_kvb: u64, vbytes: u64) -> Result<u64> {
    let numerator = rate_sat_per_kvb
        .checked_mul(vbytes)
        .ok_or(WalletError::InvalidAmount)?;
    let whole = numerator / 1_000;
    if numerator % 1_000 == 0 {
        Ok(whole)
    } else {
        whole.checked_add(1).ok_or(WalletError::InvalidAmount)
    }
}

fn create_for_account(
    account: &Account,
    utxos: &[Utxo],
    payments: &[Payment],
    data_scripts: &[&[u8]],
    fee_rate_sat_vbyte: u64,
    change_index: u32,
) -> Result<Psbt> {
    let inputs = utxos
        .iter()
        .cloned()
        .map(InputSpec::NativeSegwit)
        .collect::<Vec<_>>();
    create_for_inputs(
        account,
        &inputs,
        payments,
        data_scripts,
        fee_rate_sat_vbyte,
        change_index,
    )
}

#[derive(Clone)]
enum InputSpec {
    NativeSegwit(Utxo),
    Taproot(TaprootUtxo),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum InputType {
    P2wpkh,
    P2tr,
}

fn create_for_inputs(
    account: &Account,
    inputs: &[InputSpec],
    payments: &[Payment],
    data_scripts: &[&[u8]],
    fee_rate_sat_vbyte: u64,
    change_index: u32,
) -> Result<Psbt> {
    if inputs.is_empty() {
        return Err(WalletError::EmptyInputs);
    }
    if payments.is_empty() && data_scripts.is_empty() {
        return Err(WalletError::EmptyOutputs);
    }
    if fee_rate_sat_vbyte == 0 || fee_rate_sat_vbyte > MAX_FEE_RATE {
        return Err(WalletError::FeeRateOutOfRange);
    }
    if change_index & HARDENED != 0 {
        return Err(WalletError::InvalidDerivation);
    }
    let output_count = payments.len().saturating_add(data_scripts.len());
    if inputs.len() > 10_000 || output_count > 10_000 {
        return Err(WalletError::InvalidTransaction);
    }
    let data_bytes = data_scripts.iter().try_fold(0usize, |bytes, script| {
        if script.first() != Some(&0x6a) {
            return Err(WalletError::InvalidTransaction);
        }
        bytes
            .checked_add(script.len())
            .ok_or(WalletError::InvalidTransaction)
    })?;
    if data_bytes as u64 > MAX_BLOCK_SPEND_WEIGHT / 4 {
        return Err(WalletError::InvalidTransaction);
    }

    let mut seen = BTreeMap::new();
    let mut input_total = 0u64;
    let mut tx_inputs = Vec::with_capacity(inputs.len());
    let mut psbt_inputs = Vec::with_capacity(inputs.len());
    let mut input_types = Vec::with_capacity(inputs.len());
    for input in inputs {
        let (txid_text, vout, value_sats) = match input {
            InputSpec::NativeSegwit(utxo) => {
                if utxo.branch > 1 {
                    return Err(WalletError::InvalidDerivation);
                }
                (&utxo.txid, utxo.vout, utxo.value_sats)
            }
            InputSpec::Taproot(utxo) => (&utxo.txid, utxo.vout, utxo.value_sats),
        };
        if value_sats == 0 || value_sats > MAX_MONEY {
            return Err(WalletError::InvalidAmount);
        }
        let txid = parse_display_txid(txid_text)?;
        if seen.insert((txid, vout), ()).is_some() {
            return Err(WalletError::DuplicateInput);
        }
        input_total = input_total
            .checked_add(value_sats)
            .ok_or(WalletError::InvalidAmount)?;
        if input_total > MAX_MONEY {
            return Err(WalletError::InvalidAmount);
        }
        tx_inputs.push(TxIn {
            previous_txid: txid,
            vout,
            sequence: u32::MAX - 1,
        });
        match input {
            InputSpec::NativeSegwit(utxo) => {
                let public_key = account.derive_public_key(utxo.branch, utxo.index)?;
                let mut derivations = BTreeMap::new();
                let fingerprint = account
                    .master_fingerprint()
                    .ok_or(WalletError::InputNotOwned)?;
                derivations.insert(
                    public_key,
                    Bip32Derivation {
                        fingerprint,
                        path: account_derivation_path(account, utxo.branch, utxo.index),
                    },
                );
                psbt_inputs.push(PsbtInput {
                    witness_utxo: Some(TxOut {
                        value_sats,
                        script_pubkey: p2wpkh_script(&hash160(&public_key)),
                    }),
                    sighash_type: Some(SIGHASH_ALL),
                    derivations,
                    ..PsbtInput::default()
                });
                input_types.push(InputType::P2wpkh);
            }
            InputSpec::Taproot(utxo) => {
                let script_pubkey = p2tr_script(&utxo.output_xonly_pubkey)?;
                psbt_inputs.push(PsbtInput {
                    witness_utxo: Some(TxOut {
                        value_sats,
                        script_pubkey,
                    }),
                    sighash_type: Some(0),
                    ..PsbtInput::default()
                });
                input_types.push(InputType::P2tr);
            }
        }
    }

    let mut outputs = Vec::with_capacity(output_count + 1);
    let mut payment_total = 0u64;
    for payment in payments {
        payment_total = payment_total
            .checked_add(payment.amount_sats)
            .ok_or(WalletError::InvalidAmount)?;
        if payment.amount_sats > MAX_MONEY {
            return Err(WalletError::InvalidAmount);
        }
        let script_pubkey =
            active_address_script(&payment.address).ok_or(WalletError::InvalidAddress)?;
        let dust =
            active_script_dust_threshold(&script_pubkey).ok_or(WalletError::InvalidAddress)?;
        if payment.amount_sats < dust {
            return Err(WalletError::InvalidAmount);
        }
        outputs.push(TxOut {
            value_sats: payment.amount_sats,
            script_pubkey,
        });
    }
    if payment_total > MAX_MONEY {
        return Err(WalletError::InvalidAmount);
    }

    outputs.extend(data_scripts.iter().map(|script| TxOut {
        value_sats: 0,
        script_pubkey: script.to_vec(),
    }));
    let no_change_vsize = estimated_weight(&input_types, &outputs)?.div_ceil(4);
    let no_change_fee = no_change_vsize
        .checked_mul(fee_rate_sat_vbyte)
        .ok_or(WalletError::InvalidAmount)?;
    let required = payment_total
        .checked_add(no_change_fee)
        .ok_or(WalletError::InvalidAmount)?;
    if input_total < required {
        return Err(WalletError::InsufficientFunds);
    }
    let change_public_key = account.derive_public_key(1, change_index)?;
    let change_script = p2wpkh_script(&hash160(&change_public_key));
    let mut with_change = outputs.clone();
    with_change.push(TxOut {
        value_sats: 1,
        script_pubkey: change_script.clone(),
    });
    let change_vsize = estimated_weight(&input_types, &with_change)?.div_ceil(4);
    let change_fee = change_vsize
        .checked_mul(fee_rate_sat_vbyte)
        .ok_or(WalletError::InvalidAmount)?;
    let change_value = input_total
        .checked_sub(payment_total)
        .and_then(|x| x.checked_sub(change_fee));
    let mut psbt_outputs = vec![PsbtOutput::default(); outputs.len()];
    if let Some(change_value) = change_value.filter(|value| *value >= DUST_LIMIT) {
        outputs.push(TxOut {
            value_sats: change_value,
            script_pubkey: change_script,
        });
        let fingerprint = account
            .master_fingerprint()
            .ok_or(WalletError::InputNotOwned)?;
        let mut derivations = BTreeMap::new();
        derivations.insert(
            change_public_key,
            Bip32Derivation {
                fingerprint,
                path: account_derivation_path(account, 1, change_index),
            },
        );
        psbt_outputs.push(PsbtOutput {
            derivations,
            unknown: BTreeMap::new(),
        });
    } else {
        if payments.is_empty() {
            return Err(WalletError::InsufficientFunds);
        }
        let fee = input_total - payment_total;
        if fee > change_fee.saturating_add(DUST_LIMIT) {
            return Err(WalletError::InvalidTransaction);
        }
    }

    let tx = Transaction {
        version: 2,
        inputs: tx_inputs,
        outputs,
        lock_time: 0,
    };
    let psbt = Psbt {
        tx,
        inputs: psbt_inputs,
        outputs: psbt_outputs,
        format: PsbtFormat::V0,
        global_unknown: BTreeMap::new(),
    };
    let _ = review_psbt_with_account(&psbt, account)?;
    Ok(psbt)
}

pub fn parse_psbt(bytes: &[u8]) -> Result<Psbt> {
    if bytes.len() > MAX_PSBT_SIZE || bytes.len() < PSBT_MAGIC.len() || &bytes[..5] != PSBT_MAGIC {
        return Err(WalletError::InvalidPsbt);
    }
    let mut reader = Reader::new(&bytes[PSBT_MAGIC.len()..]);
    let global_map = reader.read_map()?;
    let mut unsigned_tx = None;
    let mut psbt_version = None;
    let mut tx_version = None;
    let mut fallback_lock_time = None;
    let mut input_count = None;
    let mut output_count = None;
    let mut tx_modifiable = None;
    let mut global_unknown = BTreeMap::new();
    for (key, value) in global_map {
        match key.first().copied().ok_or(WalletError::InvalidPsbt)? {
            0x00 => {
                if key.len() != 1 {
                    return Err(WalletError::InvalidPsbt);
                }
                if unsigned_tx.replace(parse_unsigned_tx(&value)?).is_some() {
                    return Err(WalletError::InvalidPsbt);
                }
            }
            0xfb => {
                if key.len() != 1 || value.len() != 4 {
                    return Err(WalletError::InvalidPsbt);
                }
                if psbt_version
                    .replace(u32::from_le_bytes(value.try_into().expect("four bytes")))
                    .is_some()
                {
                    return Err(WalletError::InvalidPsbt);
                }
            }
            0x02 => {
                if key.len() != 1 || value.len() != 4 || tx_version.is_some() {
                    return Err(WalletError::InvalidPsbt);
                }
                tx_version = Some(i32::from_le_bytes(value.try_into().expect("four bytes")));
            }
            0x03 => {
                if key.len() != 1 || value.len() != 4 || fallback_lock_time.is_some() {
                    return Err(WalletError::InvalidPsbt);
                }
                fallback_lock_time =
                    Some(u32::from_le_bytes(value.try_into().expect("four bytes")));
            }
            0x04 => {
                if key.len() != 1 || input_count.is_some() {
                    return Err(WalletError::InvalidPsbt);
                }
                input_count = Some(parse_compact_size_value(&value)?);
            }
            0x05 => {
                if key.len() != 1 || output_count.is_some() {
                    return Err(WalletError::InvalidPsbt);
                }
                output_count = Some(parse_compact_size_value(&value)?);
            }
            0x06 => {
                if key.len() != 1 || value.len() != 1 || tx_modifiable.is_some() {
                    return Err(WalletError::InvalidPsbt);
                }
                tx_modifiable = Some(value[0]);
            }
            _ => {
                global_unknown.insert(key, value);
            }
        }
    }
    let psbt_version = psbt_version.unwrap_or(0);
    let (mut tx, format, declared_input_count, declared_output_count) = match psbt_version {
        0 => {
            if tx_version.is_some()
                || fallback_lock_time.is_some()
                || input_count.is_some()
                || output_count.is_some()
                || tx_modifiable.is_some()
            {
                return Err(WalletError::InvalidPsbt);
            }
            let tx = unsigned_tx.ok_or(WalletError::InvalidPsbt)?;
            if tx.inputs.is_empty()
                || tx.outputs.is_empty()
                || tx.inputs.len() > 10_000
                || tx.outputs.len() > 10_000
            {
                return Err(WalletError::InvalidTransaction);
            }
            (
                tx.clone(),
                PsbtFormat::V0,
                tx.inputs.len(),
                tx.outputs.len(),
            )
        }
        2 => {
            if unsigned_tx.is_some() {
                return Err(WalletError::InvalidPsbt);
            }
            let version = tx_version.ok_or(WalletError::InvalidPsbt)?;
            let input_count = input_count.ok_or(WalletError::InvalidPsbt)?;
            let output_count = output_count.ok_or(WalletError::InvalidPsbt)?;
            if input_count > 10_000 || output_count > 10_000 {
                return Err(WalletError::InvalidTransaction);
            }
            (
                Transaction {
                    version,
                    inputs: Vec::with_capacity(input_count),
                    outputs: Vec::with_capacity(output_count),
                    lock_time: 0,
                },
                PsbtFormat::V2 {
                    fallback_lock_time,
                    tx_modifiable,
                },
                input_count,
                output_count,
            )
        }
        _ => return Err(WalletError::UnsupportedPsbtVersion),
    };
    let mut inputs = Vec::with_capacity(declared_input_count);
    for _ in 0..declared_input_count {
        let map = reader.read_map()?;
        let (input, txin) = parse_input_map(map, psbt_version == 2)?;
        if let Some(txin) = txin {
            tx.inputs.push(txin);
        }
        inputs.push(input);
    }
    let mut outputs = Vec::with_capacity(declared_output_count);
    for _ in 0..declared_output_count {
        let map = reader.read_map()?;
        let (output, txout) = parse_output_map(map, psbt_version == 2)?;
        if let Some(txout) = txout {
            tx.outputs.push(txout);
        }
        outputs.push(output);
    }
    if !reader.is_empty() {
        return Err(WalletError::InvalidPsbt);
    }
    if let PsbtFormat::V2 {
        fallback_lock_time, ..
    } = format
    {
        tx.lock_time = determine_v2_lock_time(&inputs, fallback_lock_time)?;
        validate_v2_transaction(&tx)?;
    }
    let psbt = Psbt {
        tx,
        inputs,
        outputs,
        format,
        global_unknown,
    };
    if psbt.psbt_version() == 0 {
        let _ = review_psbt(&psbt)?;
    }
    Ok(psbt)
}

/// Reviews all recipients and fees using authenticated UTXO metadata from the PSBT.
/// The returned digest binds approval to the exact unsigned transaction and input values.
pub fn review_psbt(psbt: &Psbt) -> Result<PsbtReview> {
    review_psbt_inner(psbt, None)
}

/// Reviews with an active account so BIP32 change paths can be checked against its fingerprint,
/// account xpub, and exact output script. Without this, claimed change is always flagged.
pub fn review_psbt_with_account(psbt: &Psbt, account: &Account) -> Result<PsbtReview> {
    review_psbt_inner(psbt, Some(account))
}

fn review_psbt_inner(psbt: &Psbt, account: Option<&Account>) -> Result<PsbtReview> {
    if psbt.psbt_version() == 0 {
        validate_unsigned_tx(&psbt.tx)?;
    } else {
        validate_v2_transaction(&psbt.tx)?;
    }
    if psbt.inputs.len() != psbt.tx.inputs.len() || psbt.outputs.len() != psbt.tx.outputs.len() {
        return Err(WalletError::InvalidPsbt);
    }
    if psbt.tx.inputs.is_empty() || psbt.tx.outputs.is_empty() {
        return Err(WalletError::InvalidTransaction);
    }
    let mut input_total = 0u64;
    let mut seen = BTreeMap::new();
    let mut input_types = Vec::with_capacity(psbt.inputs.len());
    for (txin, psbtin) in psbt.tx.inputs.iter().zip(&psbt.inputs) {
        if seen.insert((txin.previous_txid, txin.vout), ()).is_some() {
            return Err(WalletError::DuplicateInput);
        }
        if let Some(previous_tx) = &psbtin.non_witness_utxo {
            let previous = parse_previous_transaction(previous_tx)?;
            if previous.txid != txin.previous_txid {
                return Err(WalletError::InvalidPsbt);
            }
            let previous_output = previous
                .outputs
                .get(txin.vout as usize)
                .ok_or(WalletError::InvalidPsbt)?;
            if psbtin
                .witness_utxo
                .as_ref()
                .is_some_and(|witness_utxo| witness_utxo != previous_output)
            {
                return Err(WalletError::InvalidPsbt);
            }
        }
        let utxo = psbtin
            .witness_utxo
            .as_ref()
            .ok_or(WalletError::MissingUtxo)?;
        if utxo.value_sats == 0 || utxo.value_sats > MAX_MONEY {
            return Err(WalletError::InvalidTransaction);
        }
        let input_type =
            input_type_from_script(&utxo.script_pubkey).ok_or(WalletError::InvalidTransaction)?;
        let valid_sighash = match input_type {
            InputType::P2wpkh => psbtin.sighash_type.is_none_or(|s| s == SIGHASH_ALL),
            InputType::P2tr => psbtin.sighash_type.is_none_or(|s| s == 0),
        };
        if !valid_sighash {
            return Err(WalletError::InvalidPsbt);
        }
        input_types.push(input_type);
        input_total = input_total
            .checked_add(utxo.value_sats)
            .ok_or(WalletError::InvalidAmount)?;
        if input_total > MAX_MONEY {
            return Err(WalletError::InvalidAmount);
        }
    }
    let mut output_total = 0u64;
    let mut reviewed_outputs = Vec::with_capacity(psbt.tx.outputs.len());
    let mut warnings = Vec::new();
    for (output_index, (txout, psbtout)) in psbt.tx.outputs.iter().zip(&psbt.outputs).enumerate() {
        if txout.script_pubkey.first() == Some(&0x6a) {
            if txout.value_sats != 0 || !psbtout.derivations.is_empty() {
                return Err(WalletError::InvalidTransaction);
            }
            reviewed_outputs.push(ReviewedOutput {
                address: String::new(),
                amount_sats: 0,
                data: Some(ReviewedData {
                    script_bytes: txout.script_pubkey.len(),
                    sha256: sha256(&txout.script_pubkey),
                }),
                change_candidate: false,
                change_verified: false,
            });
            continue;
        }
        let dust = active_script_dust_threshold(&txout.script_pubkey)
            .ok_or(WalletError::InvalidTransaction)?;
        if txout.value_sats < dust || txout.value_sats > MAX_MONEY {
            return Err(WalletError::InvalidAmount);
        }
        let address =
            active_script_address(&txout.script_pubkey).ok_or(WalletError::InvalidAddress)?;
        output_total = output_total
            .checked_add(txout.value_sats)
            .ok_or(WalletError::InvalidAmount)?;
        let candidate_derivations: Vec<_> = psbtout
            .derivations
            .iter()
            .filter(|(_, derivation)| {
                known_keypath_positions(&derivation.path)
                    .is_some_and(|(branch_pos, _)| derivation.path[branch_pos] == 1)
            })
            .collect();
        let change_candidate = !candidate_derivations.is_empty();
        let mut verified_derivations = 0usize;
        for (pubkey, derivation) in &candidate_derivations {
            let verified = if let (Some(account), Some((branch_pos, index_pos))) =
                (account, known_keypath_positions(&derivation.path))
            {
                let child_index = derivation.path[index_pos];
                derivation.path[branch_pos] == 1
                    && child_index < HARDENED
                    && account.master_fingerprint() == Some(derivation.fingerprint)
                    && account_keypath_matches(account, &derivation.path, 1, child_index)
                    && account.derive_public_key(1, child_index).ok().as_ref() == Some(*pubkey)
                    && p2wpkh_script(&hash160(*pubkey)) == txout.script_pubkey
            } else {
                false
            };
            if verified {
                verified_derivations += 1;
            } else {
                warnings.push(ReviewWarning {
                    output_index,
                    reason: ReviewWarningReason::UnverifiedChangeDerivation,
                });
            }
        }
        reviewed_outputs.push(ReviewedOutput {
            address,
            amount_sats: txout.value_sats,
            data: None,
            change_candidate,
            change_verified: change_candidate
                && verified_derivations == candidate_derivations.len(),
        });
    }
    if output_total > MAX_MONEY || input_total < output_total {
        return Err(WalletError::InvalidTransaction);
    }
    let fee = input_total - output_total;
    let weight = estimated_weight(&input_types, &psbt.tx.outputs)?;
    if weight > MAX_BLOCK_SPEND_WEIGHT {
        return Err(WalletError::InvalidTransaction);
    }
    let vbytes = weight.div_ceil(4);
    if fee > vbytes.saturating_mul(MAX_FEE_RATE) {
        return Err(WalletError::FeeRateOutOfRange);
    }
    Ok(PsbtReview {
        input_total_sats: input_total,
        output_total_sats: output_total,
        fee_sats: fee,
        estimated_vbytes: vbytes,
        transaction_version: psbt.tx.version,
        lock_time: psbt.tx.lock_time,
        input_sequences: psbt.tx.inputs.iter().map(|input| input.sequence).collect(),
        outputs: reviewed_outputs,
        warnings,
        approval_digest: approval_digest(psbt),
    })
}

/// Call only after the UI has displayed the `PsbtReview` and the user confirms it.
pub fn approve_review(review: &PsbtReview, user_confirmed: bool) -> Result<SigningApproval> {
    if !user_confirmed {
        return Err(WalletError::ApprovalRequired);
    }
    Ok(SigningApproval {
        digest: review.approval_digest,
    })
}

/// Signs and finalizes supported P2WPKH inputs only when the supplied approval matches this PSBT.
/// Changes are committed only after all requested signatures pass verification.
pub fn sign_psbt(
    wallet: &SigningWallet,
    psbt: &mut Psbt,
    approval: &SigningApproval,
) -> Result<()> {
    let mut candidate = psbt.clone();
    sign_psbt_candidate(wallet, &mut candidate, approval)?;
    *psbt = candidate;
    Ok(())
}

fn sign_psbt_candidate(
    wallet: &SigningWallet,
    psbt: &mut Psbt,
    approval: &SigningApproval,
) -> Result<()> {
    let review = review_psbt_with_account(psbt, wallet.account())?;
    if review.approval_digest != approval.digest {
        return Err(WalletError::ApprovalMismatch);
    }
    if !review.warnings.is_empty() {
        return Err(WalletError::InvalidPsbt);
    }
    let fingerprint = wallet
        .account()
        .master_fingerprint()
        .ok_or(WalletError::InputNotOwned)?;
    validate_output_derivations(wallet.account(), psbt)?;
    let mut signed_any = false;
    for index in 0..psbt.inputs.len() {
        let input = psbt.inputs[index].clone();
        if input.final_witness.is_some() {
            continue;
        }
        let utxo = input
            .witness_utxo
            .as_ref()
            .ok_or(WalletError::MissingUtxo)?;
        let mut owned_key = None;
        let mut owned_path = None;
        for (pubkey, derivation) in &input.derivations {
            if derivation.fingerprint == fingerprint {
                let Some((branch_pos, index_pos)) = known_keypath_positions(&derivation.path)
                else {
                    continue;
                };
                if !account_keypath_matches(
                    wallet.account(),
                    &derivation.path,
                    derivation.path[branch_pos],
                    derivation.path[index_pos],
                ) {
                    continue;
                }
                let candidate = wallet
                    .account()
                    .derive_public_key(derivation.path[branch_pos], derivation.path[index_pos])?;
                if &candidate == pubkey && p2wpkh_script(&hash160(pubkey)) == utxo.script_pubkey {
                    owned_key = Some(*pubkey);
                    owned_path = Some((derivation.path[branch_pos], derivation.path[index_pos]));
                    break;
                }
            }
        }
        let public_key = owned_key.ok_or(WalletError::InputNotOwned)?;
        let (branch, child_index) = owned_path.expect("key and path are set together");
        let secret = wallet.derive_private_key(branch, child_index)?;
        let (derived_public, _) = public_key_from_secret(&secret)?;
        if derived_public != public_key {
            return Err(WalletError::InputNotOwned);
        }
        let sighash = bip143_sighash(&psbt.tx, &psbt.inputs, index)?;
        let field = Zeroizing::new(k256::FieldBytes::from(*secret));
        let signing_key = SigningKey::from_bytes(&field).map_err(|_| WalletError::CryptoFailure)?;
        let signature: Signature = signing_key
            .sign_prehash(&sighash)
            .map_err(|_| WalletError::CryptoFailure)?;
        let signature = signature.normalize_s();
        let mut encoded = signature.to_der().as_bytes().to_vec();
        encoded.push(SIGHASH_ALL as u8);
        let verifying_key = VerifyingKey::from_sec1_bytes(&public_key)
            .map_err(|_| WalletError::InvalidSignature)?;
        let parsed_signature = Signature::from_der(&encoded[..encoded.len() - 1])
            .map_err(|_| WalletError::InvalidSignature)?;
        verifying_key
            .verify_prehash(&sighash, &parsed_signature)
            .map_err(|_| WalletError::InvalidSignature)?;
        psbt.inputs[index]
            .partial_signatures
            .insert(public_key, encoded.clone());
        psbt.inputs[index].final_witness = Some(vec![encoded, public_key.to_vec()]);
        signed_any = true;
    }
    if signed_any {
        update_v2_modifiable_flags_after_signing(psbt);
    }
    verify_psbt_signatures(psbt)
}

/// Signs Taproot key-path inputs with caller-supplied, already-recovered private keys.
/// Every unsigned P2TR input must have exactly one key; other unsigned input types are rejected.
/// Changes are committed only after all requested signatures pass verification.
pub fn sign_taproot_psbt(
    account: &Account,
    psbt: &mut Psbt,
    signing_inputs: Vec<TaprootSigningInput>,
    approval: &SigningApproval,
) -> Result<()> {
    let mut candidate = psbt.clone();
    sign_taproot_psbt_candidate(account, &mut candidate, signing_inputs, approval)?;
    *psbt = candidate;
    Ok(())
}

fn sign_taproot_psbt_candidate(
    account: &Account,
    psbt: &mut Psbt,
    signing_inputs: Vec<TaprootSigningInput>,
    approval: &SigningApproval,
) -> Result<()> {
    let review = review_psbt_with_account(psbt, account)?;
    if review.approval_digest != approval.digest {
        return Err(WalletError::ApprovalMismatch);
    }
    if !review.warnings.is_empty() {
        return Err(WalletError::InvalidPsbt);
    }
    validate_output_derivations(account, psbt)?;

    let mut keys = BTreeMap::new();
    for signing_input in signing_inputs {
        if keys
            .insert(signing_input.input_index, signing_input.secret_key)
            .is_some()
        {
            return Err(WalletError::InvalidPsbt);
        }
    }
    let mut signed_any = false;
    for index in 0..psbt.inputs.len() {
        if psbt.inputs[index].final_witness.is_some() {
            continue;
        }
        let utxo = psbt.inputs[index]
            .witness_utxo
            .as_ref()
            .ok_or(WalletError::MissingUtxo)?;
        let output_xonly = p2tr_xonly(&utxo.script_pubkey).ok_or(WalletError::InputNotOwned)?;
        let secret = keys.remove(&index).ok_or(WalletError::InputNotOwned)?;
        if secret
            .xonly_public_key()
            .map_err(|_| WalletError::InvalidSeed)?
            .0
            != output_xonly
        {
            return Err(WalletError::InputNotOwned);
        }
        let sighash = taproot_keypath_sighash(&psbt.tx, &psbt.inputs, index)?;
        let signature = secret.sign_schnorr_digest(sighash)?;
        verify_schnorr_signature(&output_xonly, &signature, &sighash)?;
        psbt.inputs[index].tap_key_signature = None;
        psbt.inputs[index].final_witness = Some(vec![signature.to_vec()]);
        signed_any = true;
    }
    if !keys.is_empty() {
        return Err(WalletError::InvalidPsbt);
    }
    if signed_any {
        update_v2_modifiable_flags_after_signing(psbt);
    }
    verify_psbt_signatures(psbt)
}

fn update_v2_modifiable_flags_after_signing(psbt: &mut Psbt) {
    if let PsbtFormat::V2 {
        tx_modifiable: Some(flags),
        ..
    } = &mut psbt.format
    {
        // Harbor only creates SIGHASH_ALL or SIGHASH_DEFAULT signatures, so new signatures
        // commit to every input and output but do not add SIGHASH_SINGLE pairing requirements.
        *flags &= !0b011;
    }
}

/// Verifies P2WPKH and Taproot key-path signatures and finalized witnesses that are present.
pub fn verify_psbt_signatures(psbt: &Psbt) -> Result<()> {
    let _ = review_psbt(psbt)?;
    for (index, input) in psbt.inputs.iter().enumerate() {
        let utxo = input
            .witness_utxo
            .as_ref()
            .ok_or(WalletError::MissingUtxo)?;
        match input_type_from_script(&utxo.script_pubkey).ok_or(WalletError::InvalidTransaction)? {
            InputType::P2wpkh => {
                if input.tap_key_signature.is_some() {
                    return Err(WalletError::InvalidSignature);
                }
                let expected_hash =
                    p2wpkh_hash(&utxo.script_pubkey).ok_or(WalletError::InvalidTransaction)?;
                let sighash = bip143_sighash(&psbt.tx, &psbt.inputs, index)?;
                for (pubkey, encoded) in &input.partial_signatures {
                    if encoded.len() < 2
                        || encoded.last() != Some(&(SIGHASH_ALL as u8))
                        || hash160(pubkey) != expected_hash
                    {
                        return Err(WalletError::InvalidSignature);
                    }
                    verify_signature(pubkey, &encoded[..encoded.len() - 1], &sighash)?;
                }
                if let Some(witness) = &input.final_witness {
                    if witness.len() != 2
                        || witness[0].len() < 2
                        || witness[0].last() != Some(&(SIGHASH_ALL as u8))
                        || witness[1].len() != 33
                    {
                        return Err(WalletError::InvalidSignature);
                    }
                    if hash160(&witness[1]) != expected_hash {
                        return Err(WalletError::InvalidSignature);
                    }
                    verify_signature(&witness[1], &witness[0][..witness[0].len() - 1], &sighash)?;
                }
            }
            InputType::P2tr => {
                if !input.partial_signatures.is_empty() {
                    return Err(WalletError::InvalidSignature);
                }
                let output_xonly =
                    p2tr_xonly(&utxo.script_pubkey).ok_or(WalletError::InvalidTransaction)?;
                let sighash = taproot_keypath_sighash(&psbt.tx, &psbt.inputs, index)?;
                if let Some(signature) = &input.tap_key_signature {
                    verify_schnorr_signature(&output_xonly, signature, &sighash)?;
                }
                if let Some(witness) = &input.final_witness {
                    if witness.len() != 1 || witness[0].len() != 64 {
                        return Err(WalletError::InvalidSignature);
                    }
                    if input
                        .tap_key_signature
                        .as_ref()
                        .is_some_and(|signature| signature != &witness[0])
                    {
                        return Err(WalletError::InvalidSignature);
                    }
                    verify_schnorr_signature(&output_xonly, &witness[0], &sighash)?;
                }
            }
        }
    }
    Ok(())
}

/// Extracts a raw signed transaction after verifying every final witness.
pub fn extract_signed_transaction(psbt: &Psbt) -> Result<Vec<u8>> {
    verify_psbt_signatures(psbt)?;
    let witnesses: Vec<Vec<Vec<u8>>> = psbt
        .inputs
        .iter()
        .map(|i| i.final_witness.clone().ok_or(WalletError::InvalidSignature))
        .collect::<Result<_>>()?;
    let mut out = Vec::new();
    out.extend_from_slice(&psbt.tx.version.to_le_bytes());
    out.extend_from_slice(&[0, 1]);
    write_compact_size(&mut out, psbt.tx.inputs.len() as u64);
    for input in &psbt.tx.inputs {
        out.extend_from_slice(&input.previous_txid);
        out.extend_from_slice(&input.vout.to_le_bytes());
        out.push(0); // empty scriptSig for native SegWit
        out.extend_from_slice(&input.sequence.to_le_bytes());
    }
    write_compact_size(&mut out, psbt.tx.outputs.len() as u64);
    for output in &psbt.tx.outputs {
        serialize_txout_into(&mut out, output);
    }
    for witness in &witnesses {
        serialize_witness_into(&mut out, witness);
    }
    out.extend_from_slice(&psbt.tx.lock_time.to_le_bytes());
    Ok(out)
}

fn verify_signature(public_key: &[u8], der: &[u8], sighash: &[u8; 32]) -> Result<()> {
    let verifying_key =
        VerifyingKey::from_sec1_bytes(public_key).map_err(|_| WalletError::InvalidSignature)?;
    let signature = Signature::from_der(der).map_err(|_| WalletError::InvalidSignature)?;
    if signature.normalize_s() != signature {
        return Err(WalletError::InvalidSignature);
    }
    verifying_key
        .verify_prehash(sighash, &signature)
        .map_err(|_| WalletError::InvalidSignature)
}

fn validate_output_derivations(account: &crate::Account, psbt: &Psbt) -> Result<()> {
    let fingerprint = account
        .master_fingerprint()
        .ok_or(WalletError::InputNotOwned)?;
    for (txout, psbtout) in psbt.tx.outputs.iter().zip(&psbt.outputs) {
        for (pubkey, derivation) in &psbtout.derivations {
            let looks_like_account_path = known_keypath_positions(&derivation.path).is_some();
            if looks_like_account_path {
                let Some((branch_pos, index_pos)) = known_keypath_positions(&derivation.path)
                else {
                    return Err(WalletError::InvalidPsbt);
                };
                if derivation.fingerprint != fingerprint
                    || derivation.path[branch_pos] != 1
                    || derivation.path[index_pos] >= HARDENED
                    || !account_keypath_matches(
                        account,
                        &derivation.path,
                        1,
                        derivation.path[index_pos],
                    )
                {
                    return Err(WalletError::InvalidPsbt);
                }
                let expected = account.derive_public_key(1, derivation.path[index_pos])?;
                if &expected != pubkey || p2wpkh_script(&hash160(pubkey)) != txout.script_pubkey {
                    return Err(WalletError::InvalidPsbt);
                }
            }
        }
    }
    Ok(())
}

fn account_derivation_path(account: &crate::Account, branch: u32, index: u32) -> Vec<u32> {
    let mut path = account.derivation_path().to_vec();
    path.extend_from_slice(&[branch, index]);
    path
}

fn account_keypath_matches(
    account: &crate::Account,
    path: &[u32],
    branch: u32,
    index: u32,
) -> bool {
    let prefix = account.derivation_path();
    path.len() == prefix.len() + 2
        && path[..prefix.len()] == prefix[..]
        && path[prefix.len()] == branch
        && path[prefix.len() + 1] == index
        && branch <= 1
        && index < HARDENED
}

fn known_keypath_positions(path: &[u32]) -> Option<(usize, usize)> {
    if path.len() == BIP84_PURPOSE_PATH.len() + 3
        && path[..BIP84_PURPOSE_PATH.len()] == BIP84_PURPOSE_PATH
        && path[2] & HARDENED != 0
    {
        Some((3, 4))
    } else if path.len() == ELECTRUM_SINGLE_PATH.len() + 2
        && path[..ELECTRUM_SINGLE_PATH.len()] == ELECTRUM_SINGLE_PATH
    {
        Some((1, 2))
    } else {
        None
    }
}

fn bip143_sighash(tx: &Transaction, inputs: &[PsbtInput], input_index: usize) -> Result<[u8; 32]> {
    if input_index >= tx.inputs.len() || tx.inputs.len() != inputs.len() {
        return Err(WalletError::InvalidPsbt);
    }
    let mut prevouts = Vec::with_capacity(tx.inputs.len() * 36);
    let mut sequences = Vec::with_capacity(tx.inputs.len() * 4);
    for input in &tx.inputs {
        prevouts.extend_from_slice(&input.previous_txid);
        prevouts.extend_from_slice(&input.vout.to_le_bytes());
        sequences.extend_from_slice(&input.sequence.to_le_bytes());
    }
    let hash_prevouts = sha256d(&prevouts);
    let hash_sequences = sha256d(&sequences);
    let mut outputs = Vec::new();
    for output in &tx.outputs {
        serialize_txout_into(&mut outputs, output);
    }
    let hash_outputs = sha256d(&outputs);
    let input = &tx.inputs[input_index];
    let utxo = inputs[input_index]
        .witness_utxo
        .as_ref()
        .ok_or(WalletError::MissingUtxo)?;
    let program = p2wpkh_hash(&utxo.script_pubkey).ok_or(WalletError::InvalidTransaction)?;
    let script_code = p2pkh_script(&program);
    let mut preimage = Vec::with_capacity(156);
    preimage.extend_from_slice(&tx.version.to_le_bytes());
    preimage.extend_from_slice(&hash_prevouts);
    preimage.extend_from_slice(&hash_sequences);
    preimage.extend_from_slice(&input.previous_txid);
    preimage.extend_from_slice(&input.vout.to_le_bytes());
    write_var_bytes(&mut preimage, &script_code);
    preimage.extend_from_slice(&utxo.value_sats.to_le_bytes());
    preimage.extend_from_slice(&input.sequence.to_le_bytes());
    preimage.extend_from_slice(&hash_outputs);
    preimage.extend_from_slice(&tx.lock_time.to_le_bytes());
    preimage.extend_from_slice(&SIGHASH_ALL.to_le_bytes());
    Ok(sha256d(&preimage))
}

fn taproot_keypath_sighash(
    tx: &Transaction,
    inputs: &[PsbtInput],
    input_index: usize,
) -> Result<[u8; 32]> {
    if input_index >= tx.inputs.len() || tx.inputs.len() != inputs.len() {
        return Err(WalletError::InvalidPsbt);
    }
    let mut prevouts = Vec::with_capacity(tx.inputs.len() * 36);
    let mut amounts = Vec::with_capacity(tx.inputs.len() * 8);
    let mut script_pubkeys = Vec::new();
    let mut sequences = Vec::with_capacity(tx.inputs.len() * 4);
    for (txin, psbtin) in tx.inputs.iter().zip(inputs) {
        let utxo = psbtin
            .witness_utxo
            .as_ref()
            .ok_or(WalletError::MissingUtxo)?;
        prevouts.extend_from_slice(&txin.previous_txid);
        prevouts.extend_from_slice(&txin.vout.to_le_bytes());
        amounts.extend_from_slice(&utxo.value_sats.to_le_bytes());
        write_var_bytes(&mut script_pubkeys, &utxo.script_pubkey);
        sequences.extend_from_slice(&txin.sequence.to_le_bytes());
    }
    let mut outputs = Vec::new();
    for output in &tx.outputs {
        serialize_txout_into(&mut outputs, output);
    }
    let mut sig_msg = Vec::with_capacity(175);
    sig_msg.push(0); // epoch
    sig_msg.push(0); // SIGHASH_DEFAULT (commits to all outputs)
    sig_msg.extend_from_slice(&tx.version.to_le_bytes());
    sig_msg.extend_from_slice(&tx.lock_time.to_le_bytes());
    sig_msg.extend_from_slice(&sha256(&prevouts));
    sig_msg.extend_from_slice(&sha256(&amounts));
    sig_msg.extend_from_slice(&sha256(&script_pubkeys));
    sig_msg.extend_from_slice(&sha256(&sequences));
    sig_msg.extend_from_slice(&sha256(&outputs));
    sig_msg.push(0); // ext_flag * 2 + annex_present
    sig_msg.extend_from_slice(
        &u32::try_from(input_index)
            .map_err(|_| WalletError::InvalidPsbt)?
            .to_le_bytes(),
    );
    Ok(tagged_hash(b"TapSighash", &sig_msg))
}

fn verify_schnorr_signature(
    output_xonly: &[u8; 32],
    signature_bytes: &[u8],
    sighash: &[u8; 32],
) -> Result<()> {
    let verifying_key = k256::schnorr::VerifyingKey::from_slice(output_xonly)
        .map_err(|_| WalletError::InvalidSignature)?;
    let signature = k256::schnorr::Signature::from_slice(signature_bytes)
        .map_err(|_| WalletError::InvalidSignature)?;
    verifying_key
        .verify_prehash(sighash, &signature)
        .map_err(|_| WalletError::InvalidSignature)
}

fn tagged_hash(tag: &[u8], data: &[u8]) -> [u8; 32] {
    let tag_hash = sha256(tag);
    let mut preimage = Vec::with_capacity(64 + data.len());
    preimage.extend_from_slice(&tag_hash);
    preimage.extend_from_slice(&tag_hash);
    preimage.extend_from_slice(data);
    sha256(&preimage)
}

fn approval_digest(psbt: &Psbt) -> [u8; 32] {
    let mut bytes = Vec::new();
    bytes.extend_from_slice(b"wallet-keys/");
    bytes.extend_from_slice(harbor_net::NAME.as_bytes());
    bytes.extend_from_slice(b"/psbt-approval/v1");
    bytes.extend_from_slice(&serialize_unsigned_tx(&psbt.tx));
    for input in &psbt.inputs {
        bytes.extend_from_slice(&input.sighash_type.unwrap_or(SIGHASH_ALL).to_le_bytes());
        if let Some(utxo) = &input.witness_utxo {
            serialize_txout_into(&mut bytes, utxo);
        }
        for (pubkey, derivation) in &input.derivations {
            bytes.extend_from_slice(pubkey);
            bytes.extend_from_slice(&serialize_derivation(derivation));
        }
    }
    for output in &psbt.outputs {
        for (pubkey, derivation) in &output.derivations {
            bytes.extend_from_slice(pubkey);
            bytes.extend_from_slice(&serialize_derivation(derivation));
        }
    }
    sha256(&bytes)
}

fn parse_input_map(
    map: BTreeMap<Vec<u8>, Vec<u8>>,
    is_v2: bool,
) -> Result<(PsbtInput, Option<TxIn>)> {
    let mut input = PsbtInput::default();
    let mut previous_txid = None;
    let mut vout = None;
    let mut sequence = None;
    for (key, value) in map {
        let Some(&kind) = key.first() else {
            return Err(WalletError::InvalidPsbt);
        };
        match kind {
            0x00 => {
                if key.len() != 1 {
                    return Err(WalletError::InvalidPsbt);
                }
                let _ = parse_previous_transaction(&value)?;
                if input.non_witness_utxo.replace(value).is_some() {
                    return Err(WalletError::InvalidPsbt);
                }
            }
            0x01 => {
                if key.len() != 1 || input.witness_utxo.replace(parse_txout(&value)?).is_some() {
                    return Err(WalletError::InvalidPsbt);
                }
            }
            0x02 => {
                if key.len() != 34 {
                    return Err(WalletError::InvalidPsbt);
                }
                let pubkey: [u8; 33] = key[1..].try_into().expect("33 bytes");
                validate_pubkey(&pubkey)?;
                if input.partial_signatures.insert(pubkey, value).is_some() {
                    return Err(WalletError::InvalidPsbt);
                }
            }
            0x03 => {
                if key.len() != 1 {
                    return Err(WalletError::InvalidPsbt);
                }
                if value.len() != 4 {
                    return Err(WalletError::InvalidPsbt);
                }
                let sighash = u32::from_le_bytes(value.try_into().expect("four bytes"));
                if !matches!(sighash, 0 | SIGHASH_ALL) {
                    return Err(WalletError::InvalidPsbt);
                }
                input.sighash_type = Some(sighash);
            }
            0x06 => {
                if key.len() != 34 {
                    return Err(WalletError::InvalidPsbt);
                }
                let pubkey: [u8; 33] = key[1..].try_into().expect("33 bytes");
                validate_pubkey(&pubkey)?;
                let derivation = parse_derivation(&value)?;
                if input.derivations.insert(pubkey, derivation).is_some() {
                    return Err(WalletError::InvalidPsbt);
                }
            }
            0x07 => {
                if key.len() != 1 {
                    return Err(WalletError::InvalidPsbt);
                }
                if !value.is_empty() {
                    return Err(WalletError::InvalidPsbt);
                }
            }
            0x08 => {
                if key.len() != 1 {
                    return Err(WalletError::InvalidPsbt);
                }
                if input
                    .final_witness
                    .replace(parse_witness(&value)?)
                    .is_some()
                {
                    return Err(WalletError::InvalidPsbt);
                }
            }
            0x0e => {
                if !is_v2 || key.len() != 1 || value.len() != 32 || previous_txid.is_some() {
                    return Err(WalletError::InvalidPsbt);
                }
                previous_txid = Some(value.try_into().expect("32 bytes"));
            }
            0x0f => {
                if !is_v2 || key.len() != 1 || value.len() != 4 || vout.is_some() {
                    return Err(WalletError::InvalidPsbt);
                }
                vout = Some(u32::from_le_bytes(value.try_into().expect("four bytes")));
            }
            0x10 => {
                if !is_v2 || key.len() != 1 || value.len() != 4 || sequence.is_some() {
                    return Err(WalletError::InvalidPsbt);
                }
                sequence = Some(u32::from_le_bytes(value.try_into().expect("four bytes")));
                input.v2_sequence_present = true;
            }
            0x11 => {
                if !is_v2 || key.len() != 1 || value.len() != 4 {
                    return Err(WalletError::InvalidPsbt);
                }
                let lock_time = u32::from_le_bytes(value.try_into().expect("four bytes"));
                if lock_time < 500_000_000 {
                    return Err(WalletError::InvalidPsbt);
                }
                input.required_time_lock_time = Some(lock_time);
            }
            0x12 => {
                if !is_v2 || key.len() != 1 || value.len() != 4 {
                    return Err(WalletError::InvalidPsbt);
                }
                let lock_time = u32::from_le_bytes(value.try_into().expect("four bytes"));
                if lock_time == 0 || lock_time >= 500_000_000 {
                    return Err(WalletError::InvalidPsbt);
                }
                input.required_height_lock_time = Some(lock_time);
            }
            0x13 => {
                if key.len() != 1 {
                    return Err(WalletError::InvalidPsbt);
                }
                if value.len() != 64 || input.tap_key_signature.replace(value).is_some() {
                    return Err(WalletError::InvalidPsbt);
                }
            }
            _ => {
                input.unknown.insert(key, value);
            }
        }
    }
    let txin = if is_v2 {
        Some(TxIn {
            previous_txid: previous_txid.ok_or(WalletError::InvalidPsbt)?,
            vout: vout.ok_or(WalletError::InvalidPsbt)?,
            sequence: sequence.unwrap_or(u32::MAX),
        })
    } else {
        None
    };
    Ok((input, txin))
}

fn validate_pubkey(pubkey: &[u8; 33]) -> Result<()> {
    crate::bip32::parse_public_key(pubkey).map(|_| ())
}

fn parse_output_map(
    map: BTreeMap<Vec<u8>, Vec<u8>>,
    is_v2: bool,
) -> Result<(PsbtOutput, Option<TxOut>)> {
    let mut output = PsbtOutput::default();
    let mut amount = None;
    let mut script = None;
    for (key, value) in map {
        match key.first().copied().ok_or(WalletError::InvalidPsbt)? {
            0x02 => {
                if key.len() != 34 {
                    return Err(WalletError::InvalidPsbt);
                }
                let pubkey: [u8; 33] = key[1..].try_into().expect("33 bytes");
                validate_pubkey(&pubkey)?;
                let derivation = parse_derivation(&value)?;
                if output.derivations.insert(pubkey, derivation).is_some() {
                    return Err(WalletError::InvalidPsbt);
                }
            }
            0x03 => {
                if !is_v2 || key.len() != 1 || value.len() != 8 || amount.is_some() {
                    return Err(WalletError::InvalidPsbt);
                }
                let amount_value = u64::from_le_bytes(value.try_into().expect("eight bytes"));
                if amount_value > MAX_MONEY {
                    return Err(WalletError::InvalidAmount);
                }
                amount = Some(amount_value);
            }
            0x04 => {
                if !is_v2 || key.len() != 1 || script.is_some() {
                    return Err(WalletError::InvalidPsbt);
                }
                script = Some(value);
            }
            _ => {
                output.unknown.insert(key, value);
            }
        }
    }
    let txout = if is_v2 {
        Some(TxOut {
            value_sats: amount.ok_or(WalletError::InvalidPsbt)?,
            script_pubkey: script.ok_or(WalletError::InvalidPsbt)?,
        })
    } else {
        None
    };
    Ok((output, txout))
}

fn parse_unsigned_tx(bytes: &[u8]) -> Result<Transaction> {
    let mut reader = Reader::new(bytes);
    let version = reader.read_i32()?;
    let input_count = usize::try_from(reader.read_compact_size()?)
        .map_err(|_| WalletError::InvalidTransaction)?;
    if input_count == 0 || input_count > 10_000 {
        return Err(WalletError::InvalidTransaction);
    }
    let mut inputs = Vec::with_capacity(input_count);
    for _ in 0..input_count {
        let previous_txid = reader.read_array::<32>()?;
        let vout = reader.read_u32()?;
        let script_sig = reader.read_var_bytes()?;
        if !script_sig.is_empty() {
            return Err(WalletError::InvalidTransaction);
        }
        let sequence = reader.read_u32()?;
        inputs.push(TxIn {
            previous_txid,
            vout,
            sequence,
        });
    }
    let output_count = usize::try_from(reader.read_compact_size()?)
        .map_err(|_| WalletError::InvalidTransaction)?;
    if output_count == 0 || output_count > 10_000 {
        return Err(WalletError::InvalidTransaction);
    }
    let mut outputs = Vec::with_capacity(output_count);
    for _ in 0..output_count {
        outputs.push(reader.read_txout()?);
    }
    let lock_time = reader.read_u32()?;
    if !reader.is_empty() {
        return Err(WalletError::InvalidTransaction);
    }
    let tx = Transaction {
        version,
        inputs,
        outputs,
        lock_time,
    };
    validate_unsigned_tx(&tx)?;
    Ok(tx)
}

struct PreviousTransaction {
    txid: [u8; 32],
    outputs: Vec<TxOut>,
}

fn parse_previous_transaction(bytes: &[u8]) -> Result<PreviousTransaction> {
    if bytes.len() > MAX_PSBT_SIZE || bytes.len() < 10 {
        return Err(WalletError::InvalidPsbt);
    }
    let mut reader = Reader::new(bytes);
    let version = reader.read_array::<4>()?;
    let first_input_count_byte = *reader
        .bytes
        .get(reader.offset)
        .ok_or(WalletError::InvalidPsbt)?;
    let has_witness = first_input_count_byte == 0;
    let input_count = if has_witness {
        let marker = reader.read_u8()?;
        let flags = reader.read_u8()?;
        if marker != 0 || flags != 1 {
            return Err(WalletError::InvalidPsbt);
        }
        reader.read_compact_size()?
    } else {
        reader.read_compact_size()?
    };
    let input_count = usize::try_from(input_count).map_err(|_| WalletError::InvalidPsbt)?;
    if input_count == 0 || input_count > 10_000 {
        return Err(WalletError::InvalidPsbt);
    }
    let mut stripped = Vec::with_capacity(bytes.len());
    stripped.extend_from_slice(&version);
    write_compact_size(&mut stripped, input_count as u64);
    for _ in 0..input_count {
        let previous_txid = reader.read_array::<32>()?;
        let vout = reader.read_u32()?;
        let script_sig = reader.read_var_bytes()?;
        let sequence = reader.read_u32()?;
        stripped.extend_from_slice(&previous_txid);
        stripped.extend_from_slice(&vout.to_le_bytes());
        write_var_bytes(&mut stripped, &script_sig);
        stripped.extend_from_slice(&sequence.to_le_bytes());
    }
    let output_count =
        usize::try_from(reader.read_compact_size()?).map_err(|_| WalletError::InvalidPsbt)?;
    if output_count == 0 || output_count > 10_000 {
        return Err(WalletError::InvalidPsbt);
    }
    let mut outputs = Vec::with_capacity(output_count);
    write_compact_size(&mut stripped, output_count as u64);
    for _ in 0..output_count {
        let output = reader.read_txout()?;
        serialize_txout_into(&mut stripped, &output);
        outputs.push(output);
    }
    if has_witness {
        let mut has_any_witness = false;
        for _ in 0..input_count {
            let item_count = usize::try_from(reader.read_compact_size()?)
                .map_err(|_| WalletError::InvalidPsbt)?;
            if item_count > 10_000 {
                return Err(WalletError::InvalidPsbt);
            }
            has_any_witness |= item_count != 0;
            for _ in 0..item_count {
                let _ = reader.read_var_bytes()?;
            }
        }
        if !has_any_witness {
            return Err(WalletError::InvalidPsbt);
        }
    }
    let lock_time = reader.read_u32()?;
    stripped.extend_from_slice(&lock_time.to_le_bytes());
    if !reader.is_empty() {
        return Err(WalletError::InvalidPsbt);
    }
    Ok(PreviousTransaction {
        txid: sha256d(&stripped),
        outputs,
    })
}

fn validate_unsigned_tx(tx: &Transaction) -> Result<()> {
    if tx.inputs.is_empty() || tx.outputs.is_empty() || tx.version < 1 || tx.version > 3 {
        return Err(WalletError::InvalidTransaction);
    }
    if tx.outputs.iter().any(|output| {
        if output.script_pubkey.first() == Some(&0x6a) {
            output.value_sats != 0
        } else {
            output.value_sats == 0
                || output.value_sats > MAX_MONEY
                || active_script_address(&output.script_pubkey).is_none()
        }
    }) {
        return Err(WalletError::InvalidTransaction);
    }
    Ok(())
}

fn validate_v2_transaction(tx: &Transaction) -> Result<()> {
    if tx.inputs.len() > 10_000
        || tx.outputs.len() > 10_000
        || tx
            .outputs
            .iter()
            .any(|output| output.value_sats > MAX_MONEY)
    {
        return Err(WalletError::InvalidTransaction);
    }
    let mut seen = BTreeMap::new();
    for input in &tx.inputs {
        if seen.insert((input.previous_txid, input.vout), ()).is_some() {
            return Err(WalletError::DuplicateInput);
        }
    }
    Ok(())
}

fn parse_compact_size_value(bytes: &[u8]) -> Result<usize> {
    let mut reader = Reader::new(bytes);
    let value = usize::try_from(reader.read_compact_size()?)
        .map_err(|_| WalletError::InvalidTransaction)?;
    if !reader.is_empty() {
        return Err(WalletError::InvalidPsbt);
    }
    Ok(value)
}

fn compact_size_bytes(value: u64) -> Vec<u8> {
    let mut bytes = Vec::new();
    write_compact_size(&mut bytes, value);
    bytes
}

fn determine_v2_lock_time(inputs: &[PsbtInput], fallback: Option<u32>) -> Result<u32> {
    let constrained: Vec<_> = inputs
        .iter()
        .filter(|input| {
            input.required_time_lock_time.is_some() || input.required_height_lock_time.is_some()
        })
        .collect();
    if constrained.is_empty() {
        return Ok(fallback.unwrap_or(0));
    }

    let height_supported = constrained
        .iter()
        .all(|input| input.required_height_lock_time.is_some());
    let time_supported = constrained
        .iter()
        .all(|input| input.required_time_lock_time.is_some());
    if height_supported {
        return constrained
            .iter()
            .filter_map(|input| input.required_height_lock_time)
            .max()
            .ok_or(WalletError::InvalidPsbt);
    }
    if time_supported {
        return constrained
            .iter()
            .filter_map(|input| input.required_time_lock_time)
            .max()
            .ok_or(WalletError::InvalidPsbt);
    }
    Err(WalletError::InvalidPsbt)
}

fn parse_txout(bytes: &[u8]) -> Result<TxOut> {
    let mut reader = Reader::new(bytes);
    let output = reader.read_txout()?;
    if !reader.is_empty() {
        return Err(WalletError::InvalidPsbt);
    }
    Ok(output)
}

fn parse_derivation(bytes: &[u8]) -> Result<Bip32Derivation> {
    if bytes.len() < 4 || !(bytes.len() - 4).is_multiple_of(4) || bytes.len() > 4 + 10 * 4 {
        return Err(WalletError::InvalidPsbt);
    }
    let fingerprint = bytes[..4].try_into().expect("four bytes");
    let path = bytes[4..]
        .as_chunks::<4>()
        .0
        .iter()
        .map(|b| u32::from_le_bytes(*b))
        .collect();
    Ok(Bip32Derivation { fingerprint, path })
}

fn serialize_derivation(derivation: &Bip32Derivation) -> Vec<u8> {
    let mut out = Vec::with_capacity(4 + derivation.path.len() * 4);
    out.extend_from_slice(&derivation.fingerprint);
    for child in &derivation.path {
        out.extend_from_slice(&child.to_le_bytes());
    }
    out
}

fn serialize_unsigned_tx(tx: &Transaction) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(&tx.version.to_le_bytes());
    write_compact_size(&mut out, tx.inputs.len() as u64);
    for input in &tx.inputs {
        out.extend_from_slice(&input.previous_txid);
        out.extend_from_slice(&input.vout.to_le_bytes());
        out.push(0); // empty scriptSig
        out.extend_from_slice(&input.sequence.to_le_bytes());
    }
    write_compact_size(&mut out, tx.outputs.len() as u64);
    for output in &tx.outputs {
        serialize_txout_into(&mut out, output);
    }
    out.extend_from_slice(&tx.lock_time.to_le_bytes());
    out
}

fn serialize_txout(output: &TxOut) -> Vec<u8> {
    let mut out = Vec::new();
    serialize_txout_into(&mut out, output);
    out
}

fn serialize_txout_into(out: &mut Vec<u8>, output: &TxOut) {
    out.extend_from_slice(&output.value_sats.to_le_bytes());
    write_var_bytes(out, &output.script_pubkey);
}

fn serialize_witness(witness: &[Vec<u8>]) -> Vec<u8> {
    let mut out = Vec::new();
    serialize_witness_into(&mut out, witness);
    out
}

fn serialize_witness_into(out: &mut Vec<u8>, witness: &[Vec<u8>]) {
    write_compact_size(out, witness.len() as u64);
    for item in witness {
        write_var_bytes(out, item);
    }
}

fn parse_witness(bytes: &[u8]) -> Result<Vec<Vec<u8>>> {
    let mut reader = Reader::new(bytes);
    let count = reader.read_compact_size()? as usize;
    if count > 100 {
        return Err(WalletError::InvalidPsbt);
    }
    let mut stack = Vec::with_capacity(count);
    for _ in 0..count {
        stack.push(reader.read_var_bytes()?);
    }
    if !reader.is_empty() {
        return Err(WalletError::InvalidPsbt);
    }
    Ok(stack)
}

fn p2wpkh_script(hash: &[u8; 20]) -> Vec<u8> {
    let mut script = Vec::with_capacity(22);
    script.extend_from_slice(&[0x00, 0x14]);
    script.extend_from_slice(hash);
    script
}

fn p2pkh_script(hash: &[u8; 20]) -> Vec<u8> {
    let mut script = Vec::with_capacity(25);
    script.extend_from_slice(&[0x76, 0xa9, 0x14]);
    script.extend_from_slice(hash);
    script.extend_from_slice(&[0x88, 0xac]);
    script
}

fn p2wpkh_hash(script: &[u8]) -> Option<[u8; 20]> {
    if script.len() != 22 || script[..2] != [0, 0x14] {
        return None;
    }
    script[2..].try_into().ok()
}

fn parse_display_txid(input: &str) -> Result<[u8; 32]> {
    let mut txid = hex_decode_32(input).ok_or(WalletError::InvalidTransaction)?;
    txid.reverse();
    Ok(txid)
}

fn estimated_weight(inputs: &[InputType], outputs: &[TxOut]) -> Result<u64> {
    let input_count = u64::try_from(inputs.len()).map_err(|_| WalletError::InvalidTransaction)?;
    let output_count = u64::try_from(outputs.len()).map_err(|_| WalletError::InvalidTransaction)?;
    let output_size = outputs.iter().try_fold(0u64, |total, output| {
        let script_len =
            u64::try_from(output.script_pubkey.len()).map_err(|_| WalletError::InvalidAmount)?;
        let compact_len = if script_len <= 252 {
            1
        } else if script_len <= 0xffff {
            3
        } else {
            5
        };
        total
            .checked_add(8 + compact_len + script_len)
            .ok_or(WalletError::InvalidAmount)
    })?;
    let base_bytes = 4u64
        .checked_add(compact_size_len(input_count))
        .and_then(|v| v.checked_add(compact_size_len(output_count)))
        .and_then(|v| v.checked_add(4))
        .and_then(|v| v.checked_add(41u64.checked_mul(input_count)?))
        .and_then(|v| v.checked_add(output_size))
        .ok_or(WalletError::InvalidAmount)?;
    let witness_weight = inputs.iter().try_fold(2u64, |total, input| {
        let weight = match input {
            InputType::P2wpkh => 109,
            InputType::P2tr => 66,
        };
        total.checked_add(weight).ok_or(WalletError::InvalidAmount)
    })?;
    base_bytes
        .checked_mul(4)
        .and_then(|v| v.checked_add(witness_weight))
        .ok_or(WalletError::InvalidAmount)
}

fn compact_size_len(value: u64) -> u64 {
    match value {
        0..=252 => 1,
        253..=0xffff => 3,
        0x1_0000..=0xffff_ffff => 5,
        _ => 9,
    }
}

fn input_type_from_script(script: &[u8]) -> Option<InputType> {
    if p2wpkh_hash(script).is_some() {
        Some(InputType::P2wpkh)
    } else if p2tr_xonly(script).is_some() {
        Some(InputType::P2tr)
    } else {
        None
    }
}

fn p2tr_xonly(script: &[u8]) -> Option<[u8; 32]> {
    if script.len() != 34 || script[..2] != [0x51, 0x20] {
        return None;
    }
    let xonly: [u8; 32] = script[2..].try_into().ok()?;
    k256::schnorr::VerifyingKey::from_slice(&xonly).ok()?;
    Some(xonly)
}

fn p2tr_script(output_xonly: &[u8; 32]) -> Result<Vec<u8>> {
    k256::schnorr::VerifyingKey::from_slice(output_xonly)
        .map_err(|_| WalletError::InvalidAddress)?;
    let mut script = Vec::with_capacity(34);
    script.extend_from_slice(&[0x51, 0x20]);
    script.extend_from_slice(output_xonly);
    Ok(script)
}

fn insert_unique(map: &mut BTreeMap<Vec<u8>, Vec<u8>>, key: Vec<u8>, value: Vec<u8>) -> Result<()> {
    if map.insert(key, value).is_some() {
        return Err(WalletError::InvalidPsbt);
    }
    Ok(())
}

fn write_map(out: &mut Vec<u8>, map: BTreeMap<Vec<u8>, Vec<u8>>) {
    for (key, value) in map {
        write_var_bytes(out, &key);
        write_var_bytes(out, &value);
    }
    out.push(0);
}

fn write_var_bytes(out: &mut Vec<u8>, bytes: &[u8]) {
    write_compact_size(out, bytes.len() as u64);
    out.extend_from_slice(bytes);
}

fn write_compact_size(out: &mut Vec<u8>, value: u64) {
    match value {
        0..=252 => out.push(value as u8),
        253..=0xffff => {
            out.push(253);
            out.extend_from_slice(&(value as u16).to_le_bytes());
        }
        0x1_0000..=0xffff_ffff => {
            out.push(254);
            out.extend_from_slice(&(value as u32).to_le_bytes());
        }
        _ => {
            out.push(255);
            out.extend_from_slice(&value.to_le_bytes());
        }
    }
}

struct Reader<'a> {
    bytes: &'a [u8],
    offset: usize,
}

impl<'a> Reader<'a> {
    fn new(bytes: &'a [u8]) -> Self {
        Self { bytes, offset: 0 }
    }
    fn is_empty(&self) -> bool {
        self.offset == self.bytes.len()
    }
    fn read(&mut self, count: usize) -> Result<&'a [u8]> {
        let end = self
            .offset
            .checked_add(count)
            .ok_or(WalletError::InvalidPsbt)?;
        if end > self.bytes.len() {
            return Err(WalletError::InvalidPsbt);
        }
        let slice = &self.bytes[self.offset..end];
        self.offset = end;
        Ok(slice)
    }
    fn read_array<const N: usize>(&mut self) -> Result<[u8; N]> {
        self.read(N)?
            .try_into()
            .map_err(|_| WalletError::InvalidPsbt)
    }
    fn read_u8(&mut self) -> Result<u8> {
        Ok(self.read(1)?[0])
    }
    fn read_u32(&mut self) -> Result<u32> {
        Ok(u32::from_le_bytes(self.read_array()?))
    }
    fn read_i32(&mut self) -> Result<i32> {
        Ok(i32::from_le_bytes(self.read_array()?))
    }
    fn read_u64(&mut self) -> Result<u64> {
        Ok(u64::from_le_bytes(self.read_array()?))
    }
    fn read_compact_size(&mut self) -> Result<u64> {
        match self.read_u8()? {
            n @ 0..=252 => Ok(n as u64),
            253 => {
                let n = u16::from_le_bytes(self.read_array()?) as u64;
                if n < 253 {
                    Err(WalletError::InvalidPsbt)
                } else {
                    Ok(n)
                }
            }
            254 => {
                let n = self.read_u32()? as u64;
                if n <= 0xffff {
                    Err(WalletError::InvalidPsbt)
                } else {
                    Ok(n)
                }
            }
            255 => {
                let n = self.read_u64()?;
                if n <= 0xffff_ffff {
                    Err(WalletError::InvalidPsbt)
                } else {
                    Ok(n)
                }
            }
        }
    }
    fn read_var_bytes(&mut self) -> Result<Vec<u8>> {
        let len =
            usize::try_from(self.read_compact_size()?).map_err(|_| WalletError::InvalidPsbt)?;
        if len > MAX_PSBT_SIZE {
            return Err(WalletError::InvalidPsbt);
        }
        Ok(self.read(len)?.to_vec())
    }
    fn read_map(&mut self) -> Result<BTreeMap<Vec<u8>, Vec<u8>>> {
        let mut map = BTreeMap::new();
        loop {
            let key_len =
                usize::try_from(self.read_compact_size()?).map_err(|_| WalletError::InvalidPsbt)?;
            if key_len == 0 {
                break;
            }
            if key_len > 10_000 {
                return Err(WalletError::InvalidPsbt);
            }
            let key = self.read(key_len)?.to_vec();
            let value = self.read_var_bytes()?;
            if map.insert(key, value).is_some() {
                return Err(WalletError::InvalidPsbt);
            }
            if map.len() > 10_000 {
                return Err(WalletError::InvalidPsbt);
            }
        }
        Ok(map)
    }
    fn read_txout(&mut self) -> Result<TxOut> {
        let value_sats = self.read_u64()?;
        let script_pubkey = self.read_var_bytes()?;
        if value_sats > MAX_MONEY {
            return Err(WalletError::InvalidAmount);
        }
        Ok(TxOut {
            value_sats,
            script_pubkey,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Account, generate_mnemonic, restore_electrum_mnemonic, restore_mnemonic};

    fn test_wallet() -> SigningWallet {
        restore_mnemonic(
            "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about",
            "",
        ).unwrap()
    }

    fn sample_utxo(wallet: &SigningWallet, txid_byte: char) -> Utxo {
        let txid = std::iter::repeat_n(txid_byte, 64).collect::<String>();
        let _ = wallet.address(0, 0).unwrap();
        Utxo::new(txid, 1, 100_000, 0, 0)
    }

    fn rbf_psbt(wallet: &SigningWallet, fee_rate_sat_vbyte: u64, payment_sats: u64) -> Psbt {
        let destination = wallet.address(0, 1).unwrap();
        let mut psbt = create_psbt(
            wallet,
            &[sample_utxo(wallet, 'a')],
            &[Payment::new(destination, payment_sats)],
            fee_rate_sat_vbyte,
            3,
        )
        .unwrap();
        // Explicit opt-in per BIP125: 0xffff_fffd is strictly below 0xffff_fffe.
        psbt.tx.inputs[0].sequence = u32::MAX - 2;
        psbt
    }

    fn signed_cpfp_parent(wallet: &SigningWallet, payment_sats: u64) -> Psbt {
        let destination = wallet.address(0, 4).unwrap();
        let mut parent = create_psbt(
            wallet,
            &[sample_utxo(wallet, 'c')],
            &[Payment::new(destination, payment_sats)],
            1,
            3,
        )
        .unwrap();
        let review = review_psbt_with_account(&parent, wallet.account()).unwrap();
        let approval = approve_review(&review, true).unwrap();
        sign_psbt(wallet, &mut parent, &approval).unwrap();
        parent
    }

    fn verified_change_index(psbt: &Psbt, account: &Account) -> usize {
        review_psbt_with_account(psbt, account)
            .unwrap()
            .outputs
            .iter()
            .position(|output| output.change_verified)
            .unwrap()
    }

    #[test]
    fn creates_reviews_signs_and_extracts_testnet_transaction() {
        let wallet = test_wallet();
        let destination = wallet.address(0, 1).unwrap();
        let psbt = create_psbt(
            &wallet,
            &[sample_utxo(&wallet, '1')],
            &[Payment::new(destination, 50_000)],
            2,
            0,
        )
        .unwrap();
        let review = review_psbt_with_account(&psbt, wallet.account()).unwrap();
        assert_eq!(review.input_total_sats, 100_000);
        assert_eq!(review.output_total_sats + review.fee_sats, 100_000);
        assert_eq!(review.outputs.len(), 2);
        assert!(review.outputs[1].change_candidate);
        assert!(review.outputs[1].change_verified);
        assert_eq!(
            approve_review(&review, false).unwrap_err(),
            WalletError::ApprovalRequired
        );
        let approval = approve_review(&review, true).unwrap();
        let mut psbt = parse_psbt(&psbt.serialize().unwrap()).unwrap();
        sign_psbt(&wallet, &mut psbt, &approval).unwrap();
        assert!(verify_psbt_signatures(&psbt).is_ok());
        let raw = extract_signed_transaction(&psbt).unwrap();
        assert_eq!(&raw[..4], &2i32.to_le_bytes());
        assert_eq!(&raw[4..6], &[0, 1]);
        assert_eq!(psbt.transaction_id().len(), 64);
    }

    #[test]
    fn zero_sequence_with_zero_lock_time_is_reviewable_in_psbt_v0_and_v2() {
        let wallet = test_wallet();
        let mut psbt = create_psbt(
            &wallet,
            &[sample_utxo(&wallet, '2')],
            &[Payment::new(wallet.address(0, 1).unwrap(), 50_000)],
            2,
            0,
        )
        .unwrap();
        psbt.tx.lock_time = 0;
        psbt.tx.inputs[0].sequence = 0;

        // PSBTv0 import runs review during parsing. Bitcoin Core considers nLockTime=0 final
        // regardless of nSequence; sequence zero must not be rejected as transaction-invalid.
        let v0_bytes = psbt.serialize().unwrap();
        let imported_v0 = parse_psbt(&v0_bytes).unwrap();
        assert_eq!(imported_v0.psbt_version(), 0);
        let v0_review = review_psbt_with_account(&imported_v0, wallet.account()).unwrap();
        assert_eq!(v0_review.lock_time, 0);
        assert_eq!(
            imported_v0.transaction_details().unwrap().inputs[0].sequence,
            0
        );

        // The equivalent PSBTv2 representation must have the same acceptance behavior.
        let mut v2 = imported_v0;
        v2.format = PsbtFormat::V2 {
            fallback_lock_time: Some(0),
            tx_modifiable: None,
        };
        v2.inputs[0].v2_sequence_present = true;
        let v2_bytes = v2.serialize().unwrap();
        let imported_v2 = parse_psbt(&v2_bytes).unwrap();
        assert_eq!(imported_v2.psbt_version(), 2);
        let v2_review = review_psbt_with_account(&imported_v2, wallet.account()).unwrap();
        assert_eq!(v2_review.lock_time, 0);
        assert_eq!(
            imported_v2.transaction_details().unwrap().inputs[0].sequence,
            0
        );
    }

    #[test]
    fn account_one_watch_descriptor_builds_reviews_and_signs_psbt_round_trip() {
        let root_signer = test_wallet();
        let signer = root_signer.account_at(1).unwrap();
        let (receive_descriptor, change_descriptor) = signer.descriptors().unwrap();
        let watch_account = Account::from_descriptor(&receive_descriptor).unwrap();
        let change_account = Account::from_descriptor(&change_descriptor).unwrap();
        assert_eq!(watch_account.account_index(), Some(1));
        assert_eq!(change_account.account_index(), Some(1));
        assert_eq!(
            watch_account.address(0, 7).unwrap(),
            signer.address(0, 7).unwrap()
        );

        let coin = sample_utxo(&signer, '6');
        let draft = create_watch_psbt(
            &watch_account,
            std::slice::from_ref(&coin),
            &[Payment::new(signer.address(0, 9).unwrap(), 50_000)],
            2,
            4,
        )
        .unwrap();
        let mut psbt = parse_psbt(&draft.serialize().unwrap()).unwrap();
        assert_eq!(psbt.input_utxos().unwrap(), vec![coin.clone()]);
        assert_eq!(
            psbt.input_utxos_for_account(&watch_account).unwrap(),
            vec![coin]
        );
        assert_eq!(
            psbt.input_utxos_for_account(root_signer.account())
                .unwrap_err(),
            WalletError::InputNotOwned
        );

        let review = review_psbt_with_account(&psbt, &watch_account).unwrap();
        let verified_change = review.outputs.iter().find(|output| output.change_verified);
        assert!(verified_change.is_some());
        assert_eq!(
            review
                .outputs
                .iter()
                .filter(|output| output.change_candidate)
                .count(),
            1
        );
        let approval = approve_review(&review, true).unwrap();
        sign_psbt(&signer, &mut psbt, &approval).unwrap();
        verify_psbt_signatures(&psbt).unwrap();
        let raw = extract_signed_transaction(&psbt).unwrap();
        assert_eq!(&raw[..4], &2i32.to_le_bytes());

        let imported_signed = parse_psbt(&psbt.serialize().unwrap()).unwrap();
        assert!(imported_signed.is_finalized());
        verify_psbt_signatures(&imported_signed).unwrap();
        assert_eq!(
            imported_signed
                .input_utxos_for_account(&watch_account)
                .unwrap(),
            psbt.input_utxos_for_account(&watch_account).unwrap()
        );
    }

    #[test]
    fn account_one_psbt_rejects_wrong_coin_type_and_account_origin() {
        let root_signer = test_wallet();
        let signer = root_signer.account_at(1).unwrap();
        let coin = sample_utxo(&signer, '7');
        let mut psbt = create_psbt(
            &signer,
            &[coin],
            &[Payment::new(signer.address(0, 10).unwrap(), 50_000)],
            2,
            4,
        )
        .unwrap();
        let derivation = psbt.inputs[0].derivations.values_mut().next().unwrap();
        derivation.path[1] ^= 1;
        assert_eq!(psbt.input_utxos().unwrap_err(), WalletError::InputNotOwned);

        let mut psbt = create_psbt(
            &signer,
            &[sample_utxo(&signer, '8')],
            &[Payment::new(signer.address(0, 11).unwrap(), 50_000)],
            2,
            4,
        )
        .unwrap();
        let derivation = psbt.inputs[0].derivations.values_mut().next().unwrap();
        derivation.path[2] = HARDENED;
        assert_eq!(
            psbt.input_utxos_for_account(signer.account()).unwrap_err(),
            WalletError::InputNotOwned
        );
    }

    #[test]
    fn account_one_psbt_still_checks_fingerprint_branch_index_and_script() {
        let signer = test_wallet().account_at(1).unwrap();
        let draft = create_psbt(
            &signer,
            &[sample_utxo(&signer, '9')],
            &[Payment::new(signer.address(0, 12).unwrap(), 50_000)],
            2,
            4,
        )
        .unwrap();

        let mut wrong_fingerprint = draft.clone();
        wrong_fingerprint.inputs[0]
            .derivations
            .values_mut()
            .next()
            .unwrap()
            .fingerprint[0] ^= 1;
        assert_eq!(
            wrong_fingerprint
                .input_utxos_for_account(signer.account())
                .unwrap_err(),
            WalletError::InputNotOwned
        );

        let mut wrong_branch = draft.clone();
        wrong_branch.inputs[0]
            .derivations
            .values_mut()
            .next()
            .unwrap()
            .path[3] = 1;
        assert_eq!(
            wrong_branch
                .input_utxos_for_account(signer.account())
                .unwrap_err(),
            WalletError::InputNotOwned
        );

        let mut wrong_index = draft.clone();
        wrong_index.inputs[0]
            .derivations
            .values_mut()
            .next()
            .unwrap()
            .path[4] = 1;
        assert_eq!(
            wrong_index
                .input_utxos_for_account(signer.account())
                .unwrap_err(),
            WalletError::InputNotOwned
        );

        let mut wrong_script = draft;
        wrong_script.inputs[0]
            .witness_utxo
            .as_mut()
            .unwrap()
            .script_pubkey = p2wpkh_script(&[0x42; 20]);
        assert_eq!(
            wrong_script.input_utxos().unwrap_err(),
            WalletError::InputNotOwned
        );
    }

    #[test]
    fn rbf_replacement_meets_target_and_incremental_fees_and_preserves_other_outputs() {
        let wallet = test_wallet();
        let original = rbf_psbt(&wallet, 2, 50_000);
        let original_review = review_psbt_with_account(&original, wallet.account()).unwrap();
        let change_index = verified_change_index(&original, wallet.account());
        let input_details = original.transaction_details().unwrap().inputs;
        let non_change_outputs: Vec<_> = original
            .tx
            .outputs
            .iter()
            .enumerate()
            .filter(|(index, _)| *index != change_index)
            .map(|(_, output)| serialize_txout(output))
            .collect();
        let old_change_script = original.tx.outputs[change_index].script_pubkey.clone();
        let old_change_value = original.tx.outputs[change_index].value_sats;

        let replacement = create_rbf_replacement(&original, wallet.account(), 100, 10_000).unwrap();
        let replacement_review = review_psbt_with_account(&replacement, wallet.account()).unwrap();
        let incremental_fee = fee_for_rate(100, replacement_review.estimated_vbytes).unwrap();
        let target_fee = fee_for_rate(10_000, replacement_review.estimated_vbytes).unwrap();
        assert_eq!(replacement.psbt_version(), 0);
        assert_eq!(
            replacement_review.estimated_vbytes,
            original_review.estimated_vbytes
        );
        assert_eq!(
            replacement_review.fee_sats,
            target_fee.max(original_review.fee_sats + incremental_fee)
        );
        assert!(replacement_review.fee_sats >= target_fee);
        assert!(replacement_review.fee_sats >= original_review.fee_sats + incremental_fee);
        assert_eq!(
            replacement.transaction_details().unwrap().inputs,
            input_details
        );
        assert_eq!(
            replacement.tx.inputs[0].sequence,
            original.tx.inputs[0].sequence
        );
        assert_eq!(replacement.tx.outputs.len(), original.tx.outputs.len());
        assert_eq!(
            replacement.tx.outputs[change_index].script_pubkey,
            old_change_script
        );
        assert!(replacement.tx.outputs[change_index].value_sats < old_change_value);
        assert!(replacement.tx.outputs[change_index].value_sats >= DUST_LIMIT);
        let replacement_non_change: Vec<_> = replacement
            .tx
            .outputs
            .iter()
            .enumerate()
            .filter(|(index, _)| *index != change_index)
            .map(|(_, output)| serialize_txout(output))
            .collect();
        assert_eq!(replacement_non_change, non_change_outputs);
        assert!(replacement.inputs[0].partial_signatures.is_empty());
        assert!(replacement.inputs[0].tap_key_signature.is_none());
        assert!(replacement.inputs[0].final_witness.is_none());
    }

    #[test]
    fn cpfp_child_meets_package_and_child_floor_and_spends_verified_parent_change() {
        let wallet = test_wallet();
        let parent = signed_cpfp_parent(&wallet, 50_000);
        let parent_txid = parent.transaction_id();
        let parent_review = review_psbt_with_account(&parent, wallet.account()).unwrap();
        let parent_output_index = verified_change_index(&parent, wallet.account());
        let parent_output_value = parent.tx.outputs[parent_output_index].value_sats;
        let target_package_rate = 25_000;
        let minimum_child_rate = 1_000;

        let child = create_cpfp_child(
            &parent,
            &parent_txid,
            parent_output_index,
            wallet.account(),
            target_package_rate,
            minimum_child_rate,
            7,
        )
        .unwrap();
        let child_review = review_psbt_with_account(&child, wallet.account()).unwrap();
        let child_details = child.transaction_details().unwrap();
        assert_eq!(child.psbt_version(), 0);
        assert_eq!(child_details.inputs.len(), 1);
        assert_eq!(child_details.inputs[0].txid, parent_txid);
        assert_eq!(child_details.inputs[0].vout, parent_output_index as u32);
        assert_eq!(child_details.inputs[0].value_sats, parent_output_value);
        assert_eq!(
            child_review.fee_sats,
            child_review.input_total_sats - child_review.output_total_sats
        );
        assert!(child_review.outputs[0].change_verified);
        assert!(child_review.warnings.is_empty());

        let package_vbytes = parent_review.estimated_vbytes + child_review.estimated_vbytes;
        let package_fee = parent_review.fee_sats + child_review.fee_sats;
        assert!(package_fee * 1_000 >= target_package_rate * package_vbytes);
        assert!(
            child_review.fee_sats * 1_000 >= minimum_child_rate * child_review.estimated_vbytes
        );
    }

    #[test]
    fn cpfp_rejects_output_index_spoof_mismatched_txid_and_invalid_rates() {
        let wallet = test_wallet();
        let parent = signed_cpfp_parent(&wallet, 50_000);
        let parent_txid = parent.transaction_id();
        let change_index = verified_change_index(&parent, wallet.account());

        // Index zero pays a wallet address, but the parent PSBT carries no derivation for it.
        // Selecting its index cannot substitute for proving ownership from the PSBT metadata.
        assert!(matches!(
            create_cpfp_child(&parent, &parent_txid, 0, wallet.account(), 25_000, 1_000, 7,),
            Err(WalletError::InputNotOwned)
        ));

        let mut wrong_txid = parent_txid.clone();
        let replacement = if wrong_txid.starts_with('0') {
            '1'
        } else {
            '0'
        };
        wrong_txid.replace_range(0..1, &replacement.to_string());
        assert!(matches!(
            create_cpfp_child(
                &parent,
                &wrong_txid,
                change_index,
                wallet.account(),
                25_000,
                1_000,
                7,
            ),
            Err(WalletError::ParentTxidMismatch)
        ));
        assert!(matches!(
            create_cpfp_child(
                &parent,
                &parent_txid,
                change_index,
                wallet.account(),
                0,
                1_000,
                7,
            ),
            Err(WalletError::FeeRateOutOfRange)
        ));
        assert!(matches!(
            create_cpfp_child(
                &parent,
                &parent_txid,
                change_index,
                wallet.account(),
                u64::MAX,
                1_000,
                7,
            ),
            Err(WalletError::FeeRateOutOfRange)
        ));
    }

    #[test]
    fn cpfp_rejects_dust_and_parent_with_unsupported_non_segwit_input() {
        let wallet = test_wallet();
        let parent = signed_cpfp_parent(&wallet, 98_000);
        let parent_txid = parent.transaction_id();
        let change_index = verified_change_index(&parent, wallet.account());
        assert!(matches!(
            create_cpfp_child(
                &parent,
                &parent_txid,
                change_index,
                wallet.account(),
                10_000,
                1_000,
                7,
            ),
            Err(WalletError::ChangeWouldBeDust)
        ));

        let mut unsupported = signed_cpfp_parent(&wallet, 50_000);
        let unsupported_change_index = verified_change_index(&unsupported, wallet.account());
        unsupported.inputs[0]
            .witness_utxo
            .as_mut()
            .unwrap()
            .script_pubkey = p2pkh_script(&[0x42; 20]);
        assert!(matches!(
            create_cpfp_child(
                &unsupported,
                &unsupported.transaction_id(),
                unsupported_change_index,
                wallet.account(),
                25_000,
                1_000,
                7,
            ),
            Err(WalletError::InvalidTransaction | WalletError::InvalidSignature)
        ));
    }

    #[test]
    fn rbf_replacement_adds_incremental_fee_even_when_target_rate_is_already_met() {
        let wallet = test_wallet();
        let mut original = rbf_psbt(&wallet, 2, 50_000);
        let change_index = verified_change_index(&original, wallet.account());
        // Simulate an original transaction whose absolute fee already exceeds the requested
        // target feerate, so the incremental relay requirement is the binding condition.
        original.tx.outputs[change_index].value_sats -= 5_000;
        let old_review = review_psbt_with_account(&original, wallet.account()).unwrap();
        let replacement =
            create_rbf_replacement(&original, wallet.account(), 100_000, 1_000).unwrap();
        let new_review = review_psbt_with_account(&replacement, wallet.account()).unwrap();
        let increment = fee_for_rate(100_000, new_review.estimated_vbytes).unwrap();
        assert!(old_review.fee_sats >= fee_for_rate(1_000, old_review.estimated_vbytes).unwrap());
        assert_eq!(new_review.fee_sats, old_review.fee_sats + increment);
    }

    #[test]
    fn rbf_replacement_requires_explicit_opt_in_and_one_unambiguous_verified_change() {
        let wallet = test_wallet();
        let ordinary = create_psbt(
            &wallet,
            &[sample_utxo(&wallet, 'b')],
            &[Payment::new(wallet.address(0, 1).unwrap(), 50_000)],
            2,
            3,
        )
        .unwrap();
        assert!(matches!(
            create_rbf_replacement(&ordinary, wallet.account(), 100, 2_000),
            Err(WalletError::RbfNotSignaled)
        ));

        let mut duplicate = rbf_psbt(&wallet, 100, 50_000);
        let change_index = verified_change_index(&duplicate, wallet.account());
        let mut second_change = duplicate.tx.outputs[change_index].clone();
        second_change.value_sats = DUST_LIMIT;
        duplicate.tx.outputs.push(second_change);
        duplicate
            .outputs
            .push(duplicate.outputs[change_index].clone());
        assert!(matches!(
            create_rbf_replacement(&duplicate, wallet.account(), 100, 2_000),
            Err(WalletError::AmbiguousChange)
        ));

        let mut forged_change = rbf_psbt(&wallet, 2, 50_000);
        let change_index = verified_change_index(&forged_change, wallet.account());
        forged_change.outputs[change_index]
            .derivations
            .values_mut()
            .next()
            .unwrap()
            .fingerprint[0] ^= 1;
        assert!(matches!(
            create_rbf_replacement(&forged_change, wallet.account(), 100, 2_000),
            Err(WalletError::AmbiguousChange)
        ));

        let mut no_change = rbf_psbt(&wallet, 2, 50_000);
        let change_index = verified_change_index(&no_change, wallet.account());
        no_change.tx.outputs.remove(change_index);
        no_change.outputs.remove(change_index);
        assert!(matches!(
            create_rbf_replacement(&no_change, wallet.account(), 100, 2_000),
            Err(WalletError::AmbiguousChange)
        ));
    }

    #[test]
    fn rbf_replacement_rejects_dust_exhausted_change_and_rates_outside_bounds() {
        let wallet = test_wallet();
        let mut nearly_dust = rbf_psbt(&wallet, 1, 50_000);
        let change_index = verified_change_index(&nearly_dust, wallet.account());
        nearly_dust.tx.outputs[change_index].value_sats = DUST_LIMIT + 100;
        assert!(matches!(
            create_rbf_replacement(&nearly_dust, wallet.account(), 1_000, 1_000),
            Err(WalletError::ChangeWouldBeDust)
        ));
        assert!(matches!(
            create_rbf_replacement(&nearly_dust, wallet.account(), u64::MAX, 1_000),
            Err(WalletError::FeeRateOutOfRange)
        ));
        assert_eq!(fee_for_rate(u64::MAX, 2), Err(WalletError::InvalidAmount));
    }

    #[test]
    fn rbf_replacement_rejects_unsupported_psbt_versions_and_unknown_fields() {
        let wallet = test_wallet();
        let original = rbf_psbt(&wallet, 2, 50_000);
        let mut v2 = original.clone();
        v2.format = PsbtFormat::V2 {
            fallback_lock_time: Some(0),
            tx_modifiable: Some(0b011),
        };
        assert!(matches!(
            create_rbf_replacement(&v2, wallet.account(), 100, 2_000),
            Err(WalletError::UnsupportedFeeBump)
        ));

        let mut unknown = original;
        unknown.global_unknown.insert(vec![0xfc, 1], vec![0x42]);
        assert!(matches!(
            create_rbf_replacement(&unknown, wallet.account(), 100, 2_000),
            Err(WalletError::UnsupportedFeeBump)
        ));

        let mut taproot_input = create_taproot_psbt(
            wallet.account(),
            &[TaprootUtxo::new("42".repeat(32), 0, 100_000, [0x22; 32])],
            &[Payment::new(wallet.address(0, 2).unwrap(), 50_000)],
            2,
            3,
        )
        .unwrap();
        taproot_input.tx.inputs[0].sequence = u32::MAX - 2;
        assert!(matches!(
            create_rbf_replacement(&taproot_input, wallet.account(), 100, 2_000),
            Err(WalletError::UnsupportedFeeBump)
        ));
    }

    #[test]
    fn rbf_replacement_clears_signatures_and_rejects_the_old_approval() {
        let wallet = test_wallet();
        let mut original = rbf_psbt(&wallet, 2, 50_000);
        let original_review = review_psbt_with_account(&original, wallet.account()).unwrap();
        let old_approval = approve_review(&original_review, true).unwrap();
        sign_psbt(&wallet, &mut original, &old_approval).unwrap();
        assert!(original.is_finalized());

        let mut replacement =
            create_rbf_replacement(&original, wallet.account(), 100, 2_000).unwrap();
        assert!(!replacement.is_finalized());
        assert!(replacement.inputs[0].partial_signatures.is_empty());
        assert!(replacement.inputs[0].final_witness.is_none());
        assert_eq!(
            sign_psbt(&wallet, &mut replacement, &old_approval).unwrap_err(),
            WalletError::ApprovalMismatch
        );
        assert!(replacement.inputs[0].final_witness.is_none());
    }

    #[test]
    fn zero_value_op_returns_are_reviewed_and_bound_to_the_signature() {
        let wallet = test_wallet();
        let coin = sample_utxo(&wallet, '1');
        let first = [0x6a, 0x01, 0x42];
        let second = [0x6a, 0x02, 0x43, 0x44];
        let psbt = create_watch_psbt_with_data(
            wallet.account(),
            std::slice::from_ref(&coin),
            &[],
            &[&first, &second],
            2,
            0,
        )
        .unwrap();
        let mut imported = parse_psbt(&psbt.serialize().unwrap()).unwrap();
        let review = review_psbt_with_account(&imported, wallet.account()).unwrap();
        let details = imported.transaction_details().unwrap();
        assert_eq!(details.inputs.len(), 1);
        assert_eq!(details.inputs[0].txid, coin.txid);
        assert_eq!(details.inputs[0].vout, coin.vout);
        assert_eq!(details.inputs[0].value_sats, coin.value_sats);
        assert_eq!(details.inputs[0].sequence, imported.tx.inputs[0].sequence);
        assert_eq!(details.outputs[0].script_pubkey, first);
        assert_eq!(details.outputs[1].script_pubkey, second);
        assert_eq!(review.outputs[0].amount_sats, 0);
        assert_eq!(
            review.outputs[0].data.as_ref().unwrap().sha256,
            sha256(&first)
        );
        assert_eq!(
            review.outputs[1].data.as_ref().unwrap().script_bytes,
            second.len()
        );
        assert!(review.outputs[2].change_verified);
        assert_eq!(
            review.input_total_sats - review.output_total_sats,
            review.fee_sats
        );
        let approval = approve_review(&review, true).unwrap();

        let mut tampered = imported.clone();
        tampered.tx.outputs[0].script_pubkey[2] ^= 1;
        assert!(sign_psbt(&wallet, &mut tampered, &approval).is_err());
        tampered.tx.outputs[0].value_sats = 1;
        assert_eq!(
            review_psbt_with_account(&tampered, wallet.account()),
            Err(WalletError::InvalidTransaction)
        );
        sign_psbt(&wallet, &mut imported, &approval).unwrap();
        let signed = extract_signed_transaction(&imported).unwrap();
        assert!(signed.windows(first.len()).any(|bytes| bytes == first));
        assert!(signed.windows(second.len()).any(|bytes| bytes == second));
    }

    #[test]
    fn transaction_details_verify_non_witness_utxo_and_reject_ambiguous_prevouts() {
        let wallet = test_wallet();
        let mut psbt = create_psbt(
            &wallet,
            &[sample_utxo(&wallet, '2')],
            &[Payment::new(wallet.address(0, 5).unwrap(), 30_000)],
            1,
            5,
        )
        .unwrap();
        let prevout = psbt.inputs[0].witness_utxo.take().unwrap();
        let previous = Transaction {
            version: 1,
            inputs: vec![TxIn {
                previous_txid: [0; 32],
                vout: u32::MAX,
                sequence: u32::MAX,
            }],
            // The fixture UTXO uses output index 1.
            outputs: vec![prevout.clone(), prevout.clone()],
            lock_time: 0,
        };
        let previous_bytes = serialize_unsigned_tx(&previous);
        psbt.tx.inputs[0].previous_txid = sha256d(&previous_bytes);
        psbt.inputs[0].non_witness_utxo = Some(previous_bytes);

        let details = psbt.transaction_details().unwrap();
        let mut expected_txid = psbt.tx.inputs[0].previous_txid;
        expected_txid.reverse();
        assert_eq!(details.inputs[0].txid, hex_encode(&expected_txid));
        assert_eq!(details.inputs[0].vout, 1);
        assert_eq!(details.inputs[0].value_sats, prevout.value_sats);
        assert_eq!(details.inputs[0].script_pubkey, prevout.script_pubkey);

        let mut missing_output = psbt.clone();
        missing_output.tx.inputs[0].vout = 2;
        assert_eq!(
            missing_output.transaction_details().unwrap_err(),
            WalletError::InvalidPsbt
        );

        let mut mismatched_witness = psbt.clone();
        let mut wrong = prevout;
        wrong.value_sats -= 1;
        mismatched_witness.inputs[0].witness_utxo = Some(wrong);
        assert_eq!(
            mismatched_witness.transaction_details().unwrap_err(),
            WalletError::InvalidPsbt
        );

        let mut missing_utxo = psbt;
        missing_utxo.inputs[0].non_witness_utxo = None;
        assert_eq!(
            missing_utxo.transaction_details().unwrap_err(),
            WalletError::MissingUtxo
        );
    }

    #[test]
    fn taproot_keypath_psbt_signs_and_round_trips() {
        let wallet = test_wallet();
        let mut secret = [0u8; 32];
        secret[31] = 3;
        let key = DerivedSecretKey::from_zeroizing_bytes(zeroize::Zeroizing::new(secret)).unwrap();
        let output_xonly = key.xonly_public_key().unwrap().0;
        let utxo = TaprootUtxo::new("33".repeat(32), 2, 100_000, output_xonly);
        let psbt = create_taproot_psbt(
            wallet.account(),
            &[utxo],
            &[Payment::new(wallet.address(0, 1).unwrap(), 50_000)],
            2,
            0,
        )
        .unwrap();
        let review = review_psbt_with_account(&psbt, wallet.account()).unwrap();
        assert!(review.estimated_vbytes > 0);
        assert!(review.warnings.is_empty());
        let approval = approve_review(&review, true).unwrap();
        let mut psbt = parse_psbt(&psbt.serialize().unwrap()).unwrap();
        sign_taproot_psbt(
            wallet.account(),
            &mut psbt,
            vec![TaprootSigningInput {
                input_index: 0,
                secret_key: key,
            }],
            &approval,
        )
        .unwrap();
        verify_psbt_signatures(&psbt).unwrap();
        let raw = extract_signed_transaction(&psbt).unwrap();
        assert_eq!(&raw[..6], &[2, 0, 0, 0, 0, 1]);
        let imported = parse_psbt(&psbt.serialize().unwrap()).unwrap();
        verify_psbt_signatures(&imported).unwrap();
        assert!(!extract_signed_transaction(&imported).unwrap().is_empty());

        let mut wrong_secret = [0u8; 32];
        wrong_secret[31] = 4;
        let wrong_key =
            DerivedSecretKey::from_zeroizing_bytes(zeroize::Zeroizing::new(wrong_secret)).unwrap();
        let wrong_psbt = create_taproot_psbt(
            wallet.account(),
            &[TaprootUtxo::new("33".repeat(32), 2, 100_000, output_xonly)],
            &[Payment::new(wallet.address(0, 1).unwrap(), 50_000)],
            2,
            0,
        )
        .unwrap();
        let wrong_review = review_psbt_with_account(&wrong_psbt, wallet.account()).unwrap();
        let wrong_approval = approve_review(&wrong_review, true).unwrap();
        let mut wrong_psbt = wrong_psbt;
        assert_eq!(
            sign_taproot_psbt(
                wallet.account(),
                &mut wrong_psbt,
                vec![TaprootSigningInput {
                    input_index: 0,
                    secret_key: wrong_key,
                }],
                &wrong_approval,
            )
            .unwrap_err(),
            WalletError::InputNotOwned
        );
    }

    #[test]
    fn taproot_default_sighash_matches_official_bip341_vector() {
        // Key-path spending vector from bitcoin/bips/bip-0341/wallet-test-vectors.json.
        let raw_tx = decode_vector_hex(concat!(
            "02000000097de20cbff686da83a54981d2b9bab3586f4ca7e48f57f5b55963115f3b334e9c010000",
            "000000000000d7b7cab57b1393ace2d064f4d4a2cb8af6def61273e127517d44759b6dafdd990000",
            "000000fffffffff8e1f583384333689228c5d28eac13366be082dc57441760d957275419a4184200",
            "00000000fffffffff0689180aa63b30cb162a73c6d2a38b7eeda2a83ece74310fda0843ad604853b",
            "0100000000feffffffaa5202bdf6d8ccd2ee0f0202afbbb7461d9264a25e5bfd3c5a52ee1239e0ba",
            "6c0000000000feffffff956149bdc66faa968eb2be2d2faa29718acbfe3941215893a2a3446d32ac",
            "d050000000000000000000e664b9773b88c09c32cb70a2a3e4da0ced63b7ba3b22f848531bbb1d5d",
            "5f4c94010000000000000000e9aa6b8e6c9de67619e6a3924ae25696bb7b694bb677a632a74ef7ea",
            "dfd4eabf0000000000ffffffffa778eb6a263dc090464cd125c466b5a99667720b1c110468831d05",
            "8aa1b82af10100000000ffffffff0200ca9a3b000000001976a91406afd46bcdfd22ef94ac122aa1",
            "1f241244a37ecc88ac807840cb0000000020ac9a87f5594be208f8532db38cff670c450ed2fea8fc",
            "defcc9a663f78bab962b0065cd1d"
        ));
        let mut reader = Reader::new(&raw_tx);
        let version = reader.read_i32().unwrap();
        let input_count = reader.read_compact_size().unwrap() as usize;
        let mut tx_inputs = Vec::with_capacity(input_count);
        for _ in 0..input_count {
            tx_inputs.push(TxIn {
                previous_txid: reader.read_array().unwrap(),
                vout: reader.read_u32().unwrap(),
                sequence: {
                    assert!(reader.read_var_bytes().unwrap().is_empty());
                    reader.read_u32().unwrap()
                },
            });
        }
        let output_count = reader.read_compact_size().unwrap() as usize;
        let mut tx_outputs = Vec::with_capacity(output_count);
        for _ in 0..output_count {
            tx_outputs.push(reader.read_txout().unwrap());
        }
        let lock_time = reader.read_u32().unwrap();
        assert!(reader.is_empty());
        let tx = Transaction {
            version,
            inputs: tx_inputs,
            outputs: tx_outputs,
            lock_time,
        };
        let prevouts = [
            (
                420_000_000,
                "512053a1f6e454df1aa2776a2814a721372d6258050de330b3c6d10ee8f4e0dda343",
            ),
            (
                462_000_000,
                "5120147c9c57132f6e7ecddba9800bb0c4449251c92a1e60371ee77557b6620f3ea3",
            ),
            (
                294_000_000,
                "76a914751e76e8199196d454941c45d1b3a323f1433bd688ac",
            ),
            (
                504_000_000,
                "5120e4d810fd50586274face62b8a807eb9719cef49c04177cc6b76a9a4251d5450e",
            ),
            (
                630_000_000,
                "512091b64d5324723a985170e4dc5a0f84c041804f2cd12660fa5dec09fc21783605",
            ),
            (378_000_000, "00147dd65592d0ab2fe0d0257d571abf032cd9db93dc"),
            (
                672_000_000,
                "512075169f4001aa68f15bbed28b218df1d0a62cbbcf1188c6665110c293c907b831",
            ),
            (
                546_000_000,
                "5120712447206d7a5238acc7ff53fbe94a3b64539ad291c7cdbc490b7577e4b17df5",
            ),
            (
                588_000_000,
                "512077e30a5522dd9f894c3f8b8bd4c4b2cf82ca7da8a3ea6a239655c39c050ab220",
            ),
        ];
        let inputs = prevouts
            .iter()
            .map(|(value_sats, script)| PsbtInput {
                witness_utxo: Some(TxOut {
                    value_sats: *value_sats,
                    script_pubkey: decode_vector_hex(script),
                }),
                ..PsbtInput::default()
            })
            .collect::<Vec<_>>();

        let sighash = taproot_keypath_sighash(&tx, &inputs, 4).unwrap();
        assert_eq!(
            hex_encode(&sighash),
            "4f900a0bae3f1446fd48490c2958b5a023228f01661cda3496a11da502a7f7ef"
        );
    }

    fn decode_vector_hex(text: &str) -> Vec<u8> {
        assert_eq!(text.len() % 2, 0);
        text.as_bytes()
            .as_chunks::<2>()
            .0
            .iter()
            .map(|pair| {
                let digit = |byte| match byte {
                    b'0'..=b'9' => byte - b'0',
                    b'a'..=b'f' => byte - b'a' + 10,
                    _ => panic!("invalid hex fixture"),
                };
                digit(pair[0]) * 16 + digit(pair[1])
            })
            .collect()
    }

    #[test]
    fn imports_and_round_trips_official_bip370_psbtv2_vectors() {
        // BIP 370 required-fields-only vector, pinned to bitcoin/bips c3837159.
        let required_fields = decode_vector_hex(concat!(
            "70736274ff01020402000000010401010105010201fb040200000000010e200b0ad921419c1c8719735d72dc739f9ea9e0638d1fe4c1eef0f9944084815fc8",
            "010f0400000000000103080008af2f000000000104160014c430f64c4756da310dbd1a085572ef299926272c000103088bbdeb0b0000000001041600144dd193ac964a56ac1b9e1cca8454fe2f474f851300"
        ));
        let minimal = parse_psbt(&required_fields).unwrap();
        assert_eq!(minimal.psbt_version(), 2);
        assert_eq!(minimal.serialize().unwrap(), required_fields);
        assert_eq!(review_psbt(&minimal).unwrap_err(), WalletError::MissingUtxo);

        // BIP 370 all-fields vector exercises fallback and required locktimes, sequence,
        // witness/non-witness UTXO agreement, output maps, and tx-modifiable preservation.
        let all_fields = decode_vector_hex(concat!(
            "70736274ff010204020000000103040000000001040101010501020106010701fb0402000000000100520200000001c1aa256e214b96a1822f93de42bff3b5f3ff8d0519306e3515d7515a5e805b120000000000ffffffff0118c69a3b00000000160014b0a3af144208412693ca7d166852b52db0aef06e0000000001011f18c69a3b00000000160014b0a3af144208412693ca7d166852b52db0aef06e010e200b0ad921419c1c8719735d72dc739f9ea9e0638d1fe4c1eef0f9944084815fc8",
            "010f0400000000011004feffffff0111048c8dc4620112041027000000220202d601f84846a6755f776be00e3d9de8fb10acc935fb83c45fb0162d4cad5ab79218f69d873e540000800100008000000080000000002a0000000103080008af2f000000000104160014c430f64c4756da310dbd1a085572ef299926272c00220202e36fbff53dd534070cf8fd396614680f357a9b85db7340bf1cfa745d2ad7b34018f69d873e54000080010000800000008001000000640000000103088bbdeb0b0000000001041600144dd193ac964a56ac1b9e1cca8454fe2f474f851300"
        ));
        let full = parse_psbt(&all_fields).unwrap();
        assert_eq!(full.psbt_version(), 2);
        assert_eq!(full.tx.lock_time, 10_000);
        assert_eq!(full.serialize().unwrap(), all_fields);
        let review = review_psbt(&full).unwrap();
        assert_eq!(review.transaction_version, 2);
        assert_eq!(review.lock_time, 10_000);
        let details = full.transaction_details().unwrap();
        assert_eq!(details.inputs.len(), 1);
        let mut expected_txid = full.tx.inputs[0].previous_txid;
        expected_txid.reverse();
        assert_eq!(details.inputs[0].txid, hex_encode(&expected_txid));
        assert_eq!(details.inputs[0].vout, 0);
        assert_eq!(details.inputs[0].value_sats, 999_999_000);
        assert_eq!(details.inputs[0].sequence, 0xffff_fffe);
        assert_eq!(
            details.inputs[0].script_pubkey,
            full.inputs[0].witness_utxo.as_ref().unwrap().script_pubkey
        );
        assert_eq!(details.outputs.len(), full.tx.outputs.len());
        for (reviewed, tx_output) in details.outputs.iter().zip(&full.tx.outputs) {
            assert_eq!(reviewed.value_sats, tx_output.value_sats);
            assert_eq!(reviewed.script_pubkey, tx_output.script_pubkey);
        }

        // BIP 370 explicitly lists a PSBTv2 with undefined bit 3 set as valid.
        // Preserve the complete flags byte so forward-compatible data survives import/export.
        let mut with_undefined_modifiable_flag = full.clone();
        let fallback_lock_time = match with_undefined_modifiable_flag.format {
            PsbtFormat::V2 {
                fallback_lock_time, ..
            } => fallback_lock_time,
            PsbtFormat::V0 => unreachable!("all-fields vector is PSBTv2"),
        };
        with_undefined_modifiable_flag.format = PsbtFormat::V2 {
            fallback_lock_time,
            tx_modifiable: Some(0x08),
        };
        let with_undefined_modifiable_flag = with_undefined_modifiable_flag.serialize().unwrap();
        let parsed_undefined_modifiable_flag = parse_psbt(&with_undefined_modifiable_flag).unwrap();
        assert_eq!(
            parsed_undefined_modifiable_flag.format,
            PsbtFormat::V2 {
                fallback_lock_time,
                tx_modifiable: Some(0x08),
            }
        );
        assert_eq!(
            parsed_undefined_modifiable_flag.serialize().unwrap(),
            with_undefined_modifiable_flag
        );

        // BIP 370 specifies this as an unrestricted signed 32-bit transaction version.
        // Keep parsing, review, and serialization independent of relay-policy version limits.
        for version in [i32::MIN, 0, 4, i32::MAX] {
            let mut bytes = all_fields.clone();
            assert_eq!(&bytes[5..8], &[1, 0x02, 4]);
            bytes[8..12].copy_from_slice(&version.to_le_bytes());

            let parsed = parse_psbt(&bytes).unwrap();
            assert_eq!(parsed.tx.version, version);
            assert_eq!(review_psbt(&parsed).unwrap().transaction_version, version);
            assert_eq!(parsed.serialize().unwrap(), bytes);
        }
    }

    #[test]
    fn signs_imported_psbtv2_and_clears_modifiable_flags() {
        let wallet = test_wallet();
        let mut psbt = create_psbt(
            &wallet,
            &[sample_utxo(&wallet, '7')],
            &[Payment::new(wallet.address(0, 2).unwrap(), 30_000)],
            1,
            3,
        )
        .unwrap();
        for input in &mut psbt.inputs {
            input.v2_sequence_present = true;
        }
        psbt.format = PsbtFormat::V2 {
            fallback_lock_time: Some(0),
            tx_modifiable: Some(0b011),
        };
        let review = review_psbt_with_account(&psbt, wallet.account()).unwrap();
        let approval = approve_review(&review, true).unwrap();
        let mut imported = parse_psbt(&psbt.serialize().unwrap()).unwrap();
        assert_eq!(imported.psbt_version(), 2);
        sign_psbt(&wallet, &mut imported, &approval).unwrap();
        assert_eq!(
            imported.format,
            PsbtFormat::V2 {
                fallback_lock_time: Some(0),
                tx_modifiable: Some(0),
            }
        );
        assert!(verify_psbt_signatures(&imported).is_ok());
        let signed_bytes = imported.serialize().unwrap();
        assert_eq!(
            parse_psbt(&signed_bytes).unwrap().serialize().unwrap(),
            signed_bytes
        );
        assert!(extract_signed_transaction(&imported).is_ok());
    }

    #[test]
    fn electrum_wallet_roundtrip_and_psbt_use_native_keypath() {
        let wallet = restore_electrum_mnemonic(
            "bitter grass shiver impose acquire brush forget axis eager alone wine silver",
            "",
        )
        .unwrap();
        let (receive, change) = wallet.descriptors().unwrap();
        let account = Account::from_descriptor(&receive).unwrap();
        let utxo = Utxo::new("12".repeat(32), 3, 100_000, 0, 4);
        let psbt = create_watch_psbt(
            &account,
            std::slice::from_ref(&utxo),
            &[Payment::new(wallet.address(0, 8).unwrap(), 30_000)],
            1,
            7,
        )
        .unwrap();
        assert_eq!(psbt.input_utxos().unwrap(), vec![utxo.clone()]);
        assert_eq!(psbt.input_utxos_for_account(&account).unwrap(), vec![utxo]);
        let review = review_psbt_with_account(&psbt, &account).unwrap();
        assert!(review.outputs.iter().any(|output| output.change_verified));
        let approval = approve_review(&review, true).unwrap();
        let mut signed = parse_psbt(&psbt.serialize().unwrap()).unwrap();
        sign_psbt(&wallet, &mut signed, &approval).unwrap();
        assert!(verify_psbt_signatures(&signed).is_ok());
        assert!(extract_signed_transaction(&signed).is_ok());

        let internal_account = Account::from_descriptor(&change).unwrap();
        assert_eq!(internal_account.derivation_path(), &[HARDENED]);
        assert_eq!(
            internal_account.address(1, 4).unwrap(),
            wallet.address(1, 4).unwrap()
        );
    }

    #[test]
    fn approval_rejects_mutated_output_and_bad_signature() {
        let wallet = test_wallet();
        let original = create_psbt(
            &wallet,
            &[sample_utxo(&wallet, '2')],
            &[Payment::new(wallet.address(0, 2).unwrap(), 30_000)],
            1,
            2,
        )
        .unwrap();
        let approval = approve_review(&review_psbt(&original).unwrap(), true).unwrap();
        let mut changed = original.clone();
        changed.tx.outputs[0].value_sats -= 1;
        assert_eq!(
            sign_psbt(&wallet, &mut changed, &approval).unwrap_err(),
            WalletError::ApprovalMismatch
        );

        let mut changed_input = original.clone();
        changed_input.inputs[0]
            .witness_utxo
            .as_mut()
            .unwrap()
            .value_sats -= 1;
        assert_eq!(
            sign_psbt(&wallet, &mut changed_input, &approval).unwrap_err(),
            WalletError::ApprovalMismatch
        );

        let mut signed = original;
        sign_psbt(&wallet, &mut signed, &approval).unwrap();
        signed.inputs[0].final_witness.as_mut().unwrap()[0][10] ^= 1;
        assert!(verify_psbt_signatures(&signed).is_err());
    }

    #[test]
    fn p2wpkh_signing_is_atomic_when_a_later_input_is_not_owned() {
        let wallet = test_wallet();
        let mut psbt = create_psbt(
            &wallet,
            &[sample_utxo(&wallet, '3'), sample_utxo(&wallet, '4')],
            &[Payment::new(wallet.address(0, 2).unwrap(), 100_000)],
            2,
            2,
        )
        .unwrap();
        psbt.inputs[1].witness_utxo.as_mut().unwrap().script_pubkey = p2wpkh_script(&[0x42; 20]);
        psbt.inputs[1].derivations.clear();

        let approval = approve_review(
            &review_psbt_with_account(&psbt, wallet.account()).unwrap(),
            true,
        )
        .unwrap();
        let original = psbt.serialize().unwrap();

        assert_eq!(
            sign_psbt(&wallet, &mut psbt, &approval).unwrap_err(),
            WalletError::InputNotOwned
        );
        assert_eq!(psbt.serialize().unwrap(), original);
        assert!(
            psbt.inputs
                .iter()
                .all(|input| input.final_witness.is_none())
        );
    }

    #[test]
    fn taproot_signing_is_atomic_when_a_later_input_has_no_key() {
        let wallet = test_wallet();
        let mut first_secret = [0u8; 32];
        first_secret[31] = 3;
        let first_key =
            DerivedSecretKey::from_zeroizing_bytes(zeroize::Zeroizing::new(first_secret)).unwrap();
        let first_output = first_key.xonly_public_key().unwrap().0;

        let mut second_secret = [0u8; 32];
        second_secret[31] = 4;
        let second_key =
            DerivedSecretKey::from_zeroizing_bytes(zeroize::Zeroizing::new(second_secret)).unwrap();
        let second_output = second_key.xonly_public_key().unwrap().0;

        let mut psbt = create_taproot_psbt(
            wallet.account(),
            &[
                TaprootUtxo::new("53".repeat(32), 0, 100_000, first_output),
                TaprootUtxo::new("54".repeat(32), 1, 100_000, second_output),
            ],
            &[Payment::new(wallet.address(0, 1).unwrap(), 150_000)],
            2,
            0,
        )
        .unwrap();
        let approval = approve_review(
            &review_psbt_with_account(&psbt, wallet.account()).unwrap(),
            true,
        )
        .unwrap();
        let original = psbt.serialize().unwrap();

        assert_eq!(
            sign_taproot_psbt(
                wallet.account(),
                &mut psbt,
                vec![TaprootSigningInput {
                    input_index: 0,
                    secret_key: first_key,
                }],
                &approval,
            )
            .unwrap_err(),
            WalletError::InputNotOwned
        );
        assert_eq!(psbt.serialize().unwrap(), original);
        assert!(
            psbt.inputs
                .iter()
                .all(|input| input.final_witness.is_none())
        );
    }

    #[test]
    fn wrong_txid_byte_order_or_script_cannot_be_signed() {
        let wallet = test_wallet();
        let payment = Payment::new(wallet.address(0, 4).unwrap(), 10_000);
        let mut psbt =
            create_psbt(&wallet, &[sample_utxo(&wallet, 'a')], &[payment], 1, 5).unwrap();
        let approval = approve_review(&review_psbt(&psbt).unwrap(), true).unwrap();
        psbt.tx.inputs[0].previous_txid[0] ^= 1;
        assert_eq!(
            sign_psbt(&wallet, &mut psbt, &approval).unwrap_err(),
            WalletError::ApprovalMismatch
        );
    }

    #[test]
    fn displayed_txid_is_reversed_for_wire_outpoint() {
        let wallet = test_wallet();
        let txid = "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f";
        let psbt = create_psbt(
            &wallet,
            &[Utxo::new(txid, 9, 100_000, 0, 0)],
            &[Payment::new(wallet.address(0, 3).unwrap(), 10_000)],
            1,
            3,
        )
        .unwrap();
        assert_eq!(
            psbt.tx.inputs[0].previous_txid,
            [
                0x1f, 0x1e, 0x1d, 0x1c, 0x1b, 0x1a, 0x19, 0x18, 0x17, 0x16, 0x15, 0x14, 0x13, 0x12,
                0x11, 0x10, 0x0f, 0x0e, 0x0d, 0x0c, 0x0b, 0x0a, 0x09, 0x08, 0x07, 0x06, 0x05, 0x04,
                0x03, 0x02, 0x01, 0x00,
            ]
        );
        let recovered = psbt.input_utxos().unwrap();
        assert_eq!(recovered, vec![Utxo::new(txid, 9, 100_000, 0, 0)]);
        assert_eq!(
            psbt.input_utxos_for_account(wallet.account()).unwrap(),
            recovered
        );
    }

    #[test]
    fn payment_outputs_support_active_profile_legacy_wsh_and_taproot_scripts() {
        let wallet = test_wallet();
        let mut p2wsh_script = vec![0, 0x20];
        p2wsh_script.extend_from_slice(&[0x11; 32]);
        let p2wsh = crate::script_pubkey_to_address(&p2wsh_script).unwrap();
        let mut taproot_script = vec![0x51, 0x20];
        let mut taproot_secret = [0u8; 32];
        taproot_secret[31] = 3;
        let taproot_key =
            crate::DerivedSecretKey::from_zeroizing_bytes(zeroize::Zeroizing::new(taproot_secret))
                .unwrap();
        taproot_script.extend_from_slice(&taproot_key.xonly_public_key().unwrap().0);
        let taproot = crate::script_pubkey_to_address(&taproot_script).unwrap();
        let mut p2pkh_script = vec![0x76, 0xa9, 0x14];
        p2pkh_script.extend_from_slice(&[0x33; 20]);
        p2pkh_script.extend_from_slice(&[0x88, 0xac]);
        let p2pkh = crate::script_pubkey_to_address(&p2pkh_script).unwrap();
        let mut p2sh_script = vec![0xa9, 0x14];
        p2sh_script.extend_from_slice(&[0x44; 20]);
        p2sh_script.push(0x87);
        let p2sh = crate::script_pubkey_to_address(&p2sh_script).unwrap();
        let payments = [
            Payment::new(p2wsh.clone(), 5_000),
            Payment::new(taproot.clone(), 5_000),
            Payment::new(p2pkh, 5_000),
            Payment::new(p2sh, 5_000),
        ];
        let psbt = create_psbt(&wallet, &[sample_utxo(&wallet, '5')], &payments, 2, 12).unwrap();
        let review = review_psbt_with_account(&psbt, wallet.account()).unwrap();
        assert!(
            review
                .outputs
                .iter()
                .take(4)
                .all(|output| !output.change_candidate)
        );
        assert_eq!(review.outputs[0].address, p2wsh);
        assert_eq!(review.outputs[1].address, taproot);
    }

    #[test]
    fn unverified_or_spoofed_change_keypaths_are_warned_and_rejected_for_signing() {
        let wallet = test_wallet();
        let mut psbt = create_psbt(
            &wallet,
            &[sample_utxo(&wallet, '6')],
            &[Payment::new(wallet.address(0, 11).unwrap(), 30_000)],
            1,
            14,
        )
        .unwrap();
        psbt.outputs[1]
            .derivations
            .values_mut()
            .next()
            .unwrap()
            .fingerprint[0] ^= 1;
        let review = review_psbt_with_account(&psbt, wallet.account()).unwrap();
        assert!(!review.outputs[1].change_verified);
        assert_eq!(review.warnings[0].output_index, 1);
        let approval = approve_review(&review, true).unwrap();
        assert_eq!(
            sign_psbt(&wallet, &mut psbt, &approval).unwrap_err(),
            WalletError::InvalidPsbt
        );
    }

    #[test]
    fn watch_only_psbt_preserves_path_and_flags_unverified_change() {
        let wallet = test_wallet();
        let (external, _) = wallet.descriptors().unwrap();
        let account = Account::from_descriptor(&external).unwrap();
        let psbt = create_watch_psbt(
            &account,
            &[sample_utxo(&wallet, '3')],
            &[Payment::new(wallet.address(0, 8).unwrap(), 20_000)],
            2,
            9,
        )
        .unwrap();
        let untrusted_review = review_psbt(&psbt).unwrap();
        assert!(untrusted_review.outputs[1].change_candidate);
        assert!(!untrusted_review.outputs[1].change_verified);
        assert_eq!(
            untrusted_review.warnings[0].reason,
            crate::ReviewWarningReason::UnverifiedChangeDerivation
        );

        let verified_review = review_psbt_with_account(&psbt, &account).unwrap();
        assert!(verified_review.outputs[1].change_verified);
        assert!(verified_review.warnings.is_empty());
        assert_eq!(
            account.script_pubkey(0, 6).unwrap(),
            wallet.account().script_pubkey(0, 6).unwrap()
        );

        let tpub_only = Account::from_tpub(&wallet.account_xpub()).unwrap();
        assert!(matches!(
            create_watch_psbt(
                &tpub_only,
                &[sample_utxo(&wallet, '4')],
                &[Payment::new(wallet.address(0, 8).unwrap(), 20_000)],
                2,
                9,
            ),
            Err(WalletError::InputNotOwned)
        ));
    }

    #[test]
    fn rejects_noncanonical_compact_size_and_other_profile_address() {
        assert!(parse_psbt(b"psbt\xff\xfd\xfc\x00").is_err());
        assert!(matches!(
            parse_psbt(b"psbt\xff\x01\xfb\x04\x02\x00\x00\x00\x00"),
            Err(WalletError::InvalidPsbt)
        ));
        let wallet = test_wallet();
        let other_profile_address = if harbor_net::MAINNET {
            "tb1qxy2kgdygjrsqtzq2n0yrf2493p83kkfjhx0wlh"
        } else {
            "bc1qxy2kgdygjrsqtzq2n0yrf2493p83kkfjhx0wlh"
        };
        assert!(crate::encoding::decode_segwit_v0(other_profile_address).is_none());
        let _ = generate_mnemonic().unwrap();
        assert!(Account::from_tpub(&wallet.account_xpub()).is_ok());
    }
}
