//! Local adapters from validated blocks to BIP352/BIP47 evidence.
//!
//! The scanner never leaves the phone process. A worker may receive only the public BIP47 script
//! hints returned by `Session::bip47_worker_hints`; it must not receive a spend scalar or a
//! `SilentPaymentWatchOnlyScanner`. Evidence values below have private fields and are produced
//! only after the block is tied to the active validated header chain and consensus validation
//! succeeds against the caller's UTXO view.

use crate::{Anchor, Error, Result};
use chain::{Coin, Network, TxInput, TxOutput, block::Block, headers::HeaderChain};
use private_payments::{
    InputKind, ScanInput, ScanTransaction, SilentPaymentTweakData, SilentPaymentWatchOnlyScanner,
    WatchOnlyFoundSilentPayment, parse_notification_op_return_script,
};
use ripemd::Ripemd160;
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;

const NUMS_H: [u8; 32] = [
    0x50, 0x92, 0x9b, 0x74, 0xc1, 0xa0, 0x49, 0x54, 0xb7, 0x8b, 0x4b, 0x60, 0x35, 0xe9, 0x7a, 0x5e,
    0x07, 0x8a, 0x5a, 0x0f, 0x28, 0xec, 0x96, 0xd5, 0x47, 0xbf, 0xee, 0x9a, 0xce, 0x80, 0x3a, 0xc0,
];

type TaprootOutputView = (usize, [u8; 32]);
type ScanTransactionView = (ScanTransaction, Vec<TaprootOutputView>);

/// A BIP352 match tied to a locally validated block and a concrete output.
/// The contained match has only the scan-side tweak; it contains no wallet spend scalar.
pub struct VerifiedSilentPaymentOutput {
    height: u32,
    block_hash: String,
    txid: String,
    vout: u32,
    value_sats: u64,
    matched: WatchOnlyFoundSilentPayment,
}

/// One P2TR output in a validated transaction, indexed by its actual transaction vout.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VerifiedSilentPaymentTaprootOutput {
    vout: u32,
    value_sats: u64,
    xonly_pubkey: [u8; 32],
}

impl VerifiedSilentPaymentTaprootOutput {
    pub fn vout(&self) -> u32 {
        self.vout
    }

    pub fn value_sats(&self) -> u64 {
        self.value_sats
    }

    pub fn xonly_pubkey(&self) -> &[u8; 32] {
        &self.xonly_pubkey
    }
}

/// Receiver-independent BIP352 tweak data bound to a validated block and transaction.
///
/// This value contains no wallet scan key. It can cross the local worker boundary so the
/// app process can match outputs without granting its scanner to the network worker.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VerifiedSilentPaymentTweak {
    height: u32,
    block_hash: String,
    txid: String,
    tweak_data: SilentPaymentTweakData,
    taproot_outputs: Vec<VerifiedSilentPaymentTaprootOutput>,
}

/// Complete BIP352 candidate set for one consensus-validated block, bound to
/// the wallet's selected chain anchor. An empty `tweaks` list is meaningful:
/// it says this validated block contained no eligible transactions.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VerifiedSilentPaymentBlock {
    height: u32,
    block_hash: String,
    wallet_anchor: Anchor,
    tweaks: Vec<VerifiedSilentPaymentTweak>,
}

impl VerifiedSilentPaymentBlock {
    pub fn height(&self) -> u32 {
        self.height
    }

    pub fn block_hash(&self) -> &str {
        &self.block_hash
    }

    pub fn wallet_anchor(&self) -> &Anchor {
        &self.wallet_anchor
    }

    pub fn tweaks(&self) -> &[VerifiedSilentPaymentTweak] {
        &self.tweaks
    }
}

impl VerifiedSilentPaymentTweak {
    pub fn height(&self) -> u32 {
        self.height
    }

    pub fn block_hash(&self) -> &str {
        &self.block_hash
    }

    pub fn txid(&self) -> &str {
        &self.txid
    }

    pub fn tweak_data(&self) -> &SilentPaymentTweakData {
        &self.tweak_data
    }

    pub fn taproot_outputs(&self) -> &[VerifiedSilentPaymentTaprootOutput] {
        &self.taproot_outputs
    }
}

impl VerifiedSilentPaymentOutput {
    pub fn height(&self) -> u32 {
        self.height
    }

    pub fn block_hash(&self) -> &str {
        &self.block_hash
    }

    pub fn txid(&self) -> &str {
        &self.txid
    }

    pub fn vout(&self) -> u32 {
        self.vout
    }

    pub fn value_sats(&self) -> u64 {
        self.value_sats
    }

    pub fn matched(&self) -> &WatchOnlyFoundSilentPayment {
        &self.matched
    }
}

/// A BIP47 notification tied to a locally validated transaction and its designated first input.
/// Its public accessors expose transaction evidence only; no wallet key is included.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VerifiedBip47Notification {
    height: u32,
    block_hash: String,
    txid: String,
    vout: u32,
    value_sats: u64,
    notification_script: Vec<u8>,
    blinded_payload: [u8; 80],
    designated_input_outpoint: [u8; 36],
    designated_input_public_key: [u8; 33],
}

impl VerifiedBip47Notification {
    pub fn height(&self) -> u32 {
        self.height
    }

    pub fn block_hash(&self) -> &str {
        &self.block_hash
    }

    pub fn txid(&self) -> &str {
        &self.txid
    }

    pub fn vout(&self) -> u32 {
        self.vout
    }

    pub fn value_sats(&self) -> u64 {
        self.value_sats
    }

    pub fn notification_script(&self) -> &[u8] {
        &self.notification_script
    }

    pub fn blinded_payload(&self) -> &[u8; 80] {
        &self.blinded_payload
    }

    pub fn designated_input_outpoint(&self) -> &[u8; 36] {
        &self.designated_input_outpoint
    }

    pub fn designated_input_public_key(&self) -> &[u8; 33] {
        &self.designated_input_public_key
    }
}

/// Validates a block against the active header chain and consensus rules, then scans its
/// transactions locally. Call this after parsing the block; callers cannot set a consensus-valid
/// boolean to bypass these checks.
pub fn scan_validated_block(
    block: &Block,
    height: u32,
    headers: &HeaderChain,
    utxos: &dyn chain::UtxoLookup,
    scanner: &SilentPaymentWatchOnlyScanner,
) -> Result<Vec<VerifiedSilentPaymentOutput>> {
    let (block_hash, _context) = validate_block_context(block, height, headers, utxos)?;
    let mut result = Vec::new();
    for (tx_index, transaction) in block.transactions.iter().enumerate().skip(1) {
        let Some((scan_transaction, taproot_outputs_with_vouts)) =
            scan_transaction_view(block, tx_index, height, utxos)?
        else {
            continue;
        };
        for mut matched in scanner
            .scan(&scan_transaction)
            .map_err(|_| Error::Mismatch)?
        {
            let vout = taproot_outputs_with_vouts
                .get(matched.output_index)
                .map(|(vout, _)| *vout)
                .ok_or(Error::Mismatch)?;
            matched.output_index = vout;
            let output = transaction.outputs.get(vout).ok_or(Error::Mismatch)?;
            result.push(VerifiedSilentPaymentOutput {
                height,
                block_hash: block_hash.clone(),
                txid: transaction.txid.to_string(),
                vout: u32::try_from(vout).map_err(|_| Error::Size)?,
                value_sats: output.value_sats,
                matched,
            });
        }
    }
    Ok(result)
}

/// Validates a block, then extracts only public BIP352 tweak data and P2TR output metadata.
/// The returned data is suitable for local app-process matching; this function never accepts or
/// serializes a receiver scanner.
pub fn tweaks_for_validated_block(
    block: &Block,
    height: u32,
    headers: &HeaderChain,
    utxos: &dyn chain::UtxoLookup,
) -> Result<Vec<VerifiedSilentPaymentTweak>> {
    let (block_hash, _context) = validate_block_context(block, height, headers, utxos)?;
    let mut result = Vec::new();
    for (tx_index, transaction) in block.transactions.iter().enumerate().skip(1) {
        let Some((scan_transaction, taproot_outputs_with_vouts)) =
            scan_transaction_view(block, tx_index, height, utxos)?
        else {
            continue;
        };
        let Some(tweak_data) =
            SilentPaymentTweakData::from_validated_transaction(&scan_transaction)
                .map_err(|_| Error::Mismatch)?
        else {
            continue;
        };
        let mut taproot_outputs = Vec::with_capacity(taproot_outputs_with_vouts.len());
        for (vout, xonly_pubkey) in taproot_outputs_with_vouts {
            let output = transaction.outputs.get(vout).ok_or(Error::Mismatch)?;
            taproot_outputs.push(VerifiedSilentPaymentTaprootOutput {
                vout: u32::try_from(vout).map_err(|_| Error::Size)?,
                value_sats: output.value_sats,
                xonly_pubkey,
            });
        }
        result.push(VerifiedSilentPaymentTweak {
            height,
            block_hash: block_hash.clone(),
            txid: transaction.txid.to_string(),
            tweak_data,
            taproot_outputs,
        });
    }
    Ok(result)
}

/// Produces an unforgeable full-block scan result bound to an anchor already
/// accepted by the wallet. This lets the local receiver advance a height
/// cursor only after every transaction in the validated block was examined.
pub fn verified_silent_payment_block(
    block: &Block,
    height: u32,
    headers: &HeaderChain,
    utxos: &dyn chain::UtxoLookup,
    wallet_anchor: &Anchor,
) -> Result<VerifiedSilentPaymentBlock> {
    let anchor_hash = wallet_anchor.digest().map_err(|_| Error::Mismatch)?;
    if height > wallet_anchor.height
        || headers
            .at_height(wallet_anchor.height)
            .is_none_or(|entry| entry.hash != anchor_hash)
    {
        return Err(Error::Mismatch);
    }
    let tweaks = tweaks_for_validated_block(block, height, headers, utxos)?;
    Ok(VerifiedSilentPaymentBlock {
        height,
        block_hash: block.hash().to_string(),
        wallet_anchor: wallet_anchor.clone(),
        tweaks,
    })
}

fn scan_transaction_view(
    block: &Block,
    tx_index: usize,
    height: u32,
    utxos: &dyn chain::UtxoLookup,
) -> Result<Option<ScanTransactionView>> {
    let transaction = block.transactions.get(tx_index).ok_or(Error::Mismatch)?;
    let taproot_outputs_with_vouts = collect_taproot_outputs_with_vouts(&transaction.outputs);
    if taproot_outputs_with_vouts.is_empty() {
        return Ok(None);
    }
    let prevouts = transaction_prevouts(block, tx_index, height, utxos)?;
    if prevouts.len() != transaction.inputs.len() {
        return Err(Error::Mismatch);
    }
    let mut inputs = Vec::with_capacity(transaction.inputs.len());
    let mut spends_future_segwit = false;
    for (input, prevout) in transaction.inputs.iter().zip(&prevouts) {
        let (built_scan_input, future, _) = scan_input(input, prevout, height)?;
        inputs.push(built_scan_input);
        spends_future_segwit |= future;
    }
    let taproot_outputs = taproot_outputs_with_vouts
        .iter()
        .map(|(_, output_key)| *output_key)
        .collect();
    Ok(Some((
        ScanTransaction {
            consensus_valid: true,
            has_taproot_output: true,
            spends_future_segwit,
            inputs,
            taproot_outputs,
        },
        taproot_outputs_with_vouts,
    )))
}

/// Returns BIP47 notifications addressed to this wallet's public notification script. The
/// script is a wallet-derived hint; the method validates the containing block before returning
/// an importable notification. No spend key is required by the block worker.
pub fn notifications_for_script(
    block: &Block,
    height: u32,
    headers: &HeaderChain,
    utxos: &dyn chain::UtxoLookup,
    notification_script: &[u8],
) -> Result<Vec<VerifiedBip47Notification>> {
    if notification_script.len() != 25
        || notification_script[..3] != [0x76, 0xa9, 0x14]
        || notification_script[23..] != [0x88, 0xac]
    {
        return Err(Error::Mismatch);
    }
    let (block_hash, _context) = validate_block_context(block, height, headers, utxos)?;
    let mut result = Vec::new();
    for (tx_index, transaction) in block.transactions.iter().enumerate().skip(1) {
        let payloads = transaction
            .outputs
            .iter()
            .filter_map(|output| parse_notification_op_return_script(&output.script_pubkey).ok())
            .collect::<Vec<_>>();
        if payloads.is_empty() {
            continue;
        }
        if payloads.len() != 1 {
            return Err(Error::Mismatch);
        }
        let designated_input = transaction.inputs.first().ok_or(Error::Mismatch)?;
        let first_prevout = transaction_prevouts(block, tx_index, height, utxos)?
            .into_iter()
            .next()
            .ok_or(Error::Mismatch)?;
        let (_, _, Some(public_key)) = scan_input(designated_input, &first_prevout, height)? else {
            continue;
        };
        let notification_outputs = transaction
            .outputs
            .iter()
            .enumerate()
            .filter(|(_, output)| {
                output.script_pubkey == notification_script && output.value_sats > 0
            })
            .collect::<Vec<_>>();
        if notification_outputs.len() > 1 {
            return Err(Error::Mismatch);
        }
        let Some((vout, output)) = notification_outputs.first().copied() else {
            continue;
        };
        result.push(VerifiedBip47Notification {
            height,
            block_hash: block_hash.clone(),
            txid: transaction.txid.to_string(),
            vout: u32::try_from(vout).map_err(|_| Error::Size)?,
            value_sats: output.value_sats,
            notification_script: notification_script.to_vec(),
            blinded_payload: payloads[0],
            designated_input_outpoint: outpoint_wire(designated_input),
            designated_input_public_key: public_key,
        });
    }
    Ok(result)
}

fn validate_block_context(
    block: &Block,
    height: u32,
    headers: &HeaderChain,
    utxos: &dyn chain::UtxoLookup,
) -> Result<(String, consensus::ConsensusContext)> {
    if headers.network().profile() != harbor_net::Profile::active() {
        return Err(Error::Mismatch);
    }
    let context = consensus::ConsensusContext::from_validated_header_chain(block, height, headers)
        .map_err(|_| Error::Mismatch)?;
    consensus::validate_block(block, &context, utxos).map_err(|_| Error::Mismatch)?;
    Ok((block.hash().to_string(), context))
}

fn transaction_prevouts(
    block: &Block,
    tx_index: usize,
    height: u32,
    utxos: &dyn chain::UtxoLookup,
) -> Result<Vec<Coin>> {
    let mut in_block = BTreeMap::<[u8; 36], Coin>::new();
    for (index, transaction) in block.transactions.iter().enumerate().take(tx_index + 1) {
        if index == tx_index {
            let mut prevouts = Vec::with_capacity(transaction.inputs.len());
            for input in &transaction.inputs {
                let key = outpoint_wire(input);
                let coin = if let Some(coin) = in_block.remove(&key) {
                    coin
                } else {
                    utxos
                        .get_coin(&input.previous_output)
                        .map_err(|_| Error::Mismatch)?
                        .ok_or(Error::Mismatch)?
                };
                prevouts.push(coin);
            }
            return Ok(prevouts);
        }
        for (vout, output) in transaction.outputs.iter().enumerate() {
            let mut key = [0u8; 36];
            key[..32].copy_from_slice(transaction.txid.0.as_wire_bytes());
            key[32..].copy_from_slice(&u32::try_from(vout).map_err(|_| Error::Size)?.to_le_bytes());
            in_block.insert(
                key,
                Coin {
                    value_sats: output.value_sats,
                    script_pubkey: output.script_pubkey.clone(),
                    creation_height: height,
                    is_coinbase: index == 0,
                },
            );
        }
    }
    Err(Error::Mismatch)
}

fn outpoint_wire(input: &TxInput) -> [u8; 36] {
    let mut wire = [0u8; 36];
    wire[..32].copy_from_slice(input.previous_output.txid.0.as_wire_bytes());
    wire[32..].copy_from_slice(&input.previous_output.vout.to_le_bytes());
    wire
}

fn scan_input(
    input: &TxInput,
    prevout: &Coin,
    height: u32,
) -> Result<(ScanInput, bool, Option<[u8; 33]>)> {
    let script = prevout.script_pubkey.as_slice();
    let outpoint = outpoint_wire(input);
    let network = Network::active();
    let future = is_future_segwit(script, height, network);
    if script.len() == 25 && script[..3] == [0x76, 0xa9, 0x14] && script[23..] == [0x88, 0xac] {
        let Some(key) = p2pkh_public_key(&input.script_sig, &script[3..23]) else {
            return Ok((ScanInput::ineligible(outpoint), future, None));
        };
        return Ok((
            ScanInput::new(outpoint, InputKind::P2pkh, key).map_err(|_| Error::Mismatch)?,
            future,
            Some(key),
        ));
    }
    if script.len() == 22 && script[..2] == [0x00, 0x14] {
        let key = witness_pubkey(input).ok_or(Error::Mismatch)?;
        return Ok((
            ScanInput::new(outpoint, InputKind::P2wpkh, key).map_err(|_| Error::Mismatch)?,
            future,
            Some(key),
        ));
    }
    if script.len() == 23 && script[0] == 0xa9 && script[1] == 0x14 && script[22] == 0x87 {
        if input.script_sig.len() == 23
            && input.script_sig[0] == 0x16
            && input.script_sig[1..3] == [0x00, 0x14]
        {
            let key = witness_pubkey(input).ok_or(Error::Mismatch)?;
            return Ok((
                ScanInput::new(outpoint, InputKind::P2shP2wpkh, key)
                    .map_err(|_| Error::Mismatch)?,
                future,
                Some(key),
            ));
        }
        return Ok((ScanInput::ineligible(outpoint), future, None));
    }
    if let Some(xonly) = taproot_xonly(script) {
        let mut key = [0u8; 33];
        key[0] = 2;
        key[1..].copy_from_slice(&xonly);
        let skip_nums = is_nums_taproot_script_path(&input.witness);
        let scan_input = match ScanInput::new(outpoint, InputKind::TaprootKeyOrScriptPath, key) {
            Ok(scan_input) if skip_nums => scan_input.skip_nums_taproot(),
            Ok(scan_input) => scan_input,
            Err(_) => return Ok((ScanInput::ineligible(outpoint), future, None)),
        };
        return Ok((scan_input, future, Some(key)));
    }
    Ok((ScanInput::ineligible(outpoint), future, None))
}

/// BIP341 puts the script-path control block last in the witness, after removing
/// an optional annex. Other stack items can have the same byte shape, so only
/// inspect that position when deciding BIP352's NUMS-H exception.
fn is_nums_taproot_script_path(witness: &[Vec<u8>]) -> bool {
    let annex_present = witness.len() >= 2
        && witness
            .last()
            .is_some_and(|item| item.first() == Some(&0x50));
    let stack_len = if annex_present {
        witness.len() - 1
    } else {
        witness.len()
    };
    if stack_len < 2 {
        return false;
    }

    let control_block = &witness[stack_len - 1];
    if control_block.len() < 33 {
        return false;
    }
    let merkle_path_nodes = (control_block.len() - 33) / 32;
    (control_block.len() - 33).is_multiple_of(32)
        && merkle_path_nodes <= 128
        && control_block[1..33] == NUMS_H
}

fn witness_pubkey(input: &TxInput) -> Option<[u8; 33]> {
    input
        .witness
        .iter()
        .rev()
        .find(|item| item.len() == 33 && matches!(item[0], 2 | 3))?
        .as_slice()
        .try_into()
        .ok()
}

/// Finds the compressed public key committed by a P2PKH prevout in its scriptSig.
///
/// BIP352 requires scanning the scriptSig even when it is not the usual
/// `<signature> <pubkey>` template. In particular, valid scriptSigs can contain
/// opcodes such as OP_DROP, and the public key can be pushed before another item
/// that is later dropped. Match every pushed compressed key against the prevout
/// HASH160 instead of assuming the final opcode is a key push.
fn p2pkh_public_key(script: &[u8], expected_hash: &[u8]) -> Option<[u8; 33]> {
    if expected_hash.len() != 20 {
        return None;
    }

    let mut position = 0usize;
    let mut matched_key = None;
    while position < script.len() {
        let opcode = *script.get(position)?;
        position = position.checked_add(1)?;
        let length = match opcode {
            0x00 => Some(0),
            1..=75 => Some(usize::from(opcode)),
            0x4c => {
                let end = position.checked_add(1)?;
                let length = usize::from(*script.get(position..end)?.first()?);
                position = end;
                Some(length)
            }
            0x4d => {
                let end = position.checked_add(2)?;
                let bytes: [u8; 2] = script.get(position..end)?.try_into().ok()?;
                position = end;
                Some(usize::from(u16::from_le_bytes(bytes)))
            }
            0x4e => {
                let end = position.checked_add(4)?;
                let bytes: [u8; 4] = script.get(position..end)?.try_into().ok()?;
                position = end;
                Some(usize::try_from(u32::from_le_bytes(bytes)).ok()?)
            }
            _ => None,
        };

        let Some(length) = length else {
            // Non-push opcodes have no inline payload. Script execution is
            // consensus-validated before this helper is called.
            continue;
        };
        let end = position.checked_add(length)?;
        let value = script.get(position..end)?;
        position = end;
        if value.len() == 33
            && matches!(value[0], 2 | 3)
            && hash160(value).as_slice() == expected_hash
        {
            matched_key = Some(value.try_into().ok()?);
        }
    }
    matched_key
}

fn hash160(bytes: &[u8]) -> [u8; 20] {
    Ripemd160::digest(Sha256::digest(bytes)).into()
}

fn taproot_xonly(script: &[u8]) -> Option<[u8; 32]> {
    if script.len() != 34 || script[..2] != [0x51, 0x20] {
        return None;
    }
    script[2..].try_into().ok()
}

fn collect_taproot_outputs_with_vouts(outputs: &[TxOutput]) -> Vec<(usize, [u8; 32])> {
    outputs
        .iter()
        .enumerate()
        .filter_map(|(vout, output)| {
            taproot_xonly(&output.script_pubkey).map(|output_key| (vout, output_key))
        })
        .collect()
}

fn is_future_segwit(script: &[u8], height: u32, network: Network) -> bool {
    if script.len() < 4 || script.len() > 42 || usize::from(script[1]) + 2 != script.len() {
        return false;
    }
    match script[0] {
        0x00 => height < network.params().segwit_height,
        0x51 => height < network.params().taproot_height,
        0x52..=0x60 => true,
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use chain::{Hash256, OutPoint, Txid};
    use private_payments::{
        PaymentRequest, SenderInput, SilentPaymentKeys, create_silent_payment_outputs,
    };
    use wallet_keys::{DerivedSecretKey, restore_mnemonic};
    use zeroize::Zeroizing;

    fn input(witness: Vec<Vec<u8>>) -> TxInput {
        TxInput {
            previous_output: OutPoint {
                txid: Txid(Hash256([7; 32])),
                vout: 3,
            },
            script_sig: Vec::new(),
            sequence: u32::MAX,
            witness,
        }
    }

    fn coin(script_pubkey: Vec<u8>) -> Coin {
        Coin {
            value_sats: 10_000,
            script_pubkey,
            creation_height: 1,
            is_coinbase: false,
        }
    }

    #[test]
    fn silent_payment_compact_output_index_maps_to_transaction_vout() {
        let taproot = |key| {
            let mut script_pubkey = vec![0x51, 0x20];
            script_pubkey.extend([key; 32]);
            script_pubkey
        };
        let outputs = vec![
            TxOutput {
                value_sats: 100,
                script_pubkey: vec![0x6a],
            },
            TxOutput {
                value_sats: 200,
                script_pubkey: taproot(1),
            },
            TxOutput {
                value_sats: 300,
                script_pubkey: vec![0x00, 0x14].into_iter().chain([2; 20]).collect(),
            },
            TxOutput {
                value_sats: 400,
                script_pubkey: taproot(3),
            },
        ];

        let taproot_outputs = collect_taproot_outputs_with_vouts(&outputs);
        assert_eq!(
            taproot_outputs
                .iter()
                .map(|(vout, _)| *vout)
                .collect::<Vec<_>>(),
            [1, 3]
        );
        let matched_compact_index = 1;
        let raw_vout = taproot_outputs[matched_compact_index].0;
        assert_eq!(raw_vout, 3);
        assert_eq!(outputs[raw_vout].value_sats, 400);
    }

    #[test]
    fn silent_payment_scan_maps_match_after_filtered_outputs_to_real_vout_and_value() {
        let receiver_wallet = restore_mnemonic(
            "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about",
            "",
        )
        .unwrap();
        let receiver_keys = SilentPaymentKeys::from_wallet(&receiver_wallet, 0).unwrap();
        let address = receiver_keys.address(None).unwrap();
        let scanner = receiver_keys.into_watch_only_scanner(Vec::new()).unwrap();

        let mut sender_secret = [0u8; 32];
        sender_secret[31] = 1;
        let sender_key =
            DerivedSecretKey::from_zeroizing_bytes(Zeroizing::new(sender_secret)).unwrap();
        let sender_public = sender_key.public_key_sec1().unwrap();
        let sender_outpoint = [0x42; 36];
        let payment = create_silent_payment_outputs(
            vec![SenderInput::new(
                sender_outpoint,
                InputKind::P2wpkh,
                sender_key,
            )],
            &[PaymentRequest::new(address.clone(), 123_456)],
        )
        .unwrap();
        assert_eq!(payment.len(), 1);

        let taproot_script = |key: [u8; 32]| {
            let mut script_pubkey = vec![0x51, 0x20];
            script_pubkey.extend_from_slice(&key);
            script_pubkey
        };
        let outputs = vec![
            TxOutput {
                value_sats: 0,
                script_pubkey: vec![0x6a], // OP_RETURN is not part of the scanner's compact list.
            },
            TxOutput {
                value_sats: 200,
                script_pubkey: taproot_script(COMPRESSED_G[1..].try_into().unwrap()),
            },
            TxOutput {
                value_sats: 123_456,
                script_pubkey: address.taproot_script_pubkey(payment[0].xonly_pubkey),
            },
        ];
        let taproot_outputs_with_vouts = collect_taproot_outputs_with_vouts(&outputs);
        let scan = ScanTransaction {
            consensus_valid: true,
            has_taproot_output: true,
            spends_future_segwit: false,
            inputs: vec![
                ScanInput::new(sender_outpoint, InputKind::P2wpkh, sender_public).unwrap(),
            ],
            taproot_outputs: taproot_outputs_with_vouts
                .iter()
                .map(|(_, output_key)| *output_key)
                .collect(),
        };

        let matches = scanner.scan(&scan).unwrap();
        assert_eq!(matches.len(), 1);
        assert_eq!(matches[0].output_index, 1);
        assert_eq!(matches[0].output_xonly_pubkey, payment[0].xonly_pubkey);

        let tweak_data = SilentPaymentTweakData::from_validated_transaction(&scan)
            .unwrap()
            .unwrap();
        let tweak_matches = scanner
            .scan_tweak_data(&tweak_data, &scan.taproot_outputs)
            .unwrap();
        assert_eq!(tweak_matches.len(), 1);
        assert_eq!(tweak_matches[0].output_index, matches[0].output_index);
        assert_eq!(
            tweak_matches[0].output_xonly_pubkey,
            matches[0].output_xonly_pubkey
        );

        let vout = taproot_outputs_with_vouts[matches[0].output_index].0;
        let matched_output = outputs.get(vout).unwrap();
        assert_eq!(vout, 2);
        assert_eq!(matched_output.value_sats, 123_456);
    }

    const COMPRESSED_G: [u8; 33] = [
        0x02, 0x79, 0xbe, 0x66, 0x7e, 0xf9, 0xdc, 0xbb, 0xac, 0x55, 0xa0, 0x62, 0x95, 0xce, 0x87,
        0x0b, 0x07, 0x02, 0x9b, 0xfc, 0xdb, 0x2d, 0xce, 0x28, 0xd9, 0x59, 0xf2, 0x81, 0x5b, 0x16,
        0xf8, 0x17, 0x98,
    ];

    #[test]
    fn p2wpkh_and_taproot_inputs_are_classified_from_prevouts() {
        let params = Network::active().params();
        let mut p2wpkh_script = vec![0x00, 0x14];
        p2wpkh_script.extend([4; 20]);
        let p2wpkh = input(vec![vec![1; 64], COMPRESSED_G.to_vec()]);
        let (scan, future, key) =
            scan_input(&p2wpkh, &coin(p2wpkh_script), params.segwit_height).unwrap();
        assert_eq!(scan.kind, InputKind::P2wpkh);
        assert!(!future);
        assert_eq!(key, Some(COMPRESSED_G));

        let mut taproot_script = vec![0x51, 0x20];
        taproot_script.extend_from_slice(&COMPRESSED_G[1..]);
        let mut control = Vec::with_capacity(65);
        control.push(0xc0);
        control.extend_from_slice(&NUMS_H);
        control.extend([0; 32]);
        let taproot = input(vec![vec![1; 64], control]);
        let (scan, future, key) =
            scan_input(&taproot, &coin(taproot_script), params.taproot_height).unwrap();
        assert_eq!(scan.kind, InputKind::TaprootKeyOrScriptPath);
        assert!(scan.skip_nums_taproot);
        assert!(!future);
        assert_eq!(key.unwrap()[0], 2);
    }

    #[test]
    fn bip352_p2pkh_scans_non_template_scriptsig_for_prevout_key() {
        // BIP352 explicitly requires handling this non-template form:
        // `<dummy> OP_DROP <signature> <public key>`.
        let mut script_sig = Vec::new();
        append_script_push(&mut script_sig, &[0x01], ScriptPushEncoding::Direct);
        script_sig.push(0x75);
        append_script_push(&mut script_sig, &[0x30; 70], ScriptPushEncoding::Direct);
        append_script_push(&mut script_sig, &COMPRESSED_G, ScriptPushEncoding::Direct);

        let mut p2pkh_script = vec![0x76, 0xa9, 0x14];
        p2pkh_script.extend_from_slice(&hash160(&COMPRESSED_G));
        p2pkh_script.extend_from_slice(&[0x88, 0xac]);
        let p2pkh_input = TxInput {
            script_sig: script_sig.clone(),
            ..input(Vec::new())
        };

        assert_eq!(
            p2pkh_public_key(&script_sig, &p2pkh_script[3..23]),
            Some(COMPRESSED_G)
        );
        let (scan, future, key) = scan_input(
            &p2pkh_input,
            &coin(p2pkh_script),
            Network::active().params().segwit_height,
        )
        .unwrap();
        assert_eq!(scan.kind, InputKind::P2pkh);
        assert!(!future);
        assert_eq!(key, Some(COMPRESSED_G));
    }

    #[test]
    fn bip352_p2pkh_push_parser_checks_direct_and_extended_push_lengths() {
        for encoding in [
            ScriptPushEncoding::Direct,
            ScriptPushEncoding::PushData1,
            ScriptPushEncoding::PushData2,
            ScriptPushEncoding::PushData4,
        ] {
            let mut script_sig = Vec::new();
            append_script_push(&mut script_sig, &COMPRESSED_G, encoding);
            assert_eq!(
                p2pkh_public_key(&script_sig, &hash160(&COMPRESSED_G)),
                Some(COMPRESSED_G),
                "failed to parse {encoding:?}"
            );
        }

        let mut wrong_hash = hash160(&COMPRESSED_G);
        wrong_hash[0] ^= 1;
        let mut script_sig = Vec::new();
        append_script_push(&mut script_sig, &COMPRESSED_G, ScriptPushEncoding::Direct);
        assert_eq!(p2pkh_public_key(&script_sig, &wrong_hash), None);
    }

    #[derive(Clone, Copy, Debug)]
    enum ScriptPushEncoding {
        Direct,
        PushData1,
        PushData2,
        PushData4,
    }

    fn append_script_push(script: &mut Vec<u8>, data: &[u8], encoding: ScriptPushEncoding) {
        match encoding {
            ScriptPushEncoding::Direct => {
                assert!(data.len() <= 75);
                script.push(u8::try_from(data.len()).unwrap());
            }
            ScriptPushEncoding::PushData1 => {
                script.extend_from_slice(&[0x4c, u8::try_from(data.len()).unwrap()]);
            }
            ScriptPushEncoding::PushData2 => {
                script.push(0x4d);
                script.extend_from_slice(&u16::try_from(data.len()).unwrap().to_le_bytes());
            }
            ScriptPushEncoding::PushData4 => {
                script.push(0x4e);
                script.extend_from_slice(&u32::try_from(data.len()).unwrap().to_le_bytes());
            }
        }
        script.extend_from_slice(data);
    }

    #[test]
    fn non_nums_script_path_uses_prevout_output_key_for_bip352() {
        let mut fake_nums_control_block = vec![0xc0];
        fake_nums_control_block.extend_from_slice(&NUMS_H);
        let mut actual_non_nums_control_block = vec![0xc0];
        actual_non_nums_control_block.extend_from_slice(&COMPRESSED_G[1..]);
        let taproot_input = input(vec![
            fake_nums_control_block,
            vec![0x75, 0x51], // OP_DROP OP_1 leaf script
            actual_non_nums_control_block,
        ]);
        let mut prevout_script = vec![0x51, 0x20];
        // The internal key in the actual control block is G, while the P2TR
        // output key deliberately differs. BIP352 aggregates the prevout
        // output key for non-NUMS script-path spends.
        prevout_script.extend_from_slice(&NUMS_H);

        let (scan, _, key) = scan_input(
            &taproot_input,
            &coin(prevout_script),
            Network::active().params().taproot_height,
        )
        .unwrap();

        assert!(!scan.skip_nums_taproot);
        let key = key.unwrap();
        assert_eq!(key[0], 2);
        assert_eq!(&key[1..], &NUMS_H[..]);
        assert_ne!(&key[1..], &COMPRESSED_G[1..]);
    }

    #[test]
    fn nums_exception_finds_control_block_before_taproot_annex() {
        let mut nums_control_block = vec![0xc0];
        nums_control_block.extend_from_slice(&NUMS_H);
        let witness = vec![
            vec![1],
            vec![0x51], // OP_1 leaf script
            nums_control_block,
            vec![0x50, 1], // BIP341 annex
        ];

        assert!(is_nums_taproot_script_path(&witness));
    }

    #[test]
    fn nums_exception_does_not_classify_keypath_or_malformed_control_block() {
        let mut fake_nums_control_block = vec![0xc0];
        fake_nums_control_block.extend_from_slice(&NUMS_H);
        assert!(!is_nums_taproot_script_path(&[fake_nums_control_block]));
        assert!(!is_nums_taproot_script_path(&[vec![0x51], vec![0xc0; 34]]));
    }

    #[test]
    fn nums_exception_is_independent_of_tapleaf_version() {
        let mut unknown_version_control_block = vec![0xc2];
        unknown_version_control_block.extend_from_slice(&NUMS_H);
        assert!(is_nums_taproot_script_path(&[
            vec![0x51],
            unknown_version_control_block,
        ]));
    }
}
