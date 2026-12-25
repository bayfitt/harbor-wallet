//! Active-profile native-P2WSH staged recovery vault templates.
//!
//! The library builds and checks a small, explicit transaction family: one
//! immediate funding-to-unvault transaction, then either an immediate cold
//! cancellation to one fixed script or a hot withdrawal with exact BIP68
//! block delay. It verifies the selected script path's BIP143 signature but
//! does not execute the Bitcoin interpreter or prove chain inclusion.

use std::collections::BTreeSet;

use chain::{Hash256, Network as ChainNetwork, Transaction, Txid};
use k256::ecdsa::{Signature, VerifyingKey, signature::hazmat::PrehashVerifier};
use sha2::{Digest, Sha256};
use thiserror::Error;
use wallet_keys::ElectrumMultisigKeystore;

const SIGHASH_ALL: u32 = 1;
const CSV_DISABLE_FLAG: u32 = 1 << 31;
const CSV_TYPE_FLAG: u32 = 1 << 22;
const CSV_MASK: u32 = 0x0000_ffff;
pub const MAX_SCRIPT_BYTES: usize = 10_000;
pub const MAX_OUTPUT_SCRIPTS: usize = 32;

#[derive(Debug, Error)]
pub enum VaultError {
    #[error("invalid vault data: {0}")]
    Invalid(String),
    #[error("vault policy rejected: {0}")]
    Policy(String),
    #[error("invalid transaction signature")]
    Signature,
    #[error("transaction parsing failed: {0}")]
    Transaction(String),
    #[error("wallet key operation failed: {0}")]
    Key(String),
}

pub type Result<T> = std::result::Result<T, VaultError>;

/// The build-selected network represented by these vault templates.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Network {
    /// Bitcoin Testnet4 (BIP94).
    Testnet4,
    Regtest,
    Signet,
    Mainnet,
}

impl Network {
    pub const fn active() -> Self {
        match ChainNetwork::active() {
            ChainNetwork::Testnet4 => Self::Testnet4,
            ChainNetwork::Regtest => Self::Regtest,
            ChainNetwork::Signet => Self::Signet,
            ChainNetwork::Mainnet => Self::Mainnet,
        }
    }

    pub const fn chain_network(self) -> ChainNetwork {
        match self {
            Self::Testnet4 => ChainNetwork::Testnet4,
            Self::Regtest => ChainNetwork::Regtest,
            Self::Signet => ChainNetwork::Signet,
            Self::Mainnet => ChainNetwork::Mainnet,
        }
    }

    pub const fn name(self) -> &'static str {
        match self {
            Self::Testnet4 => "testnet4",
            Self::Regtest => "regtest",
            Self::Signet => "signet",
            Self::Mainnet => "mainnet",
        }
    }
}

/// A transaction-signing boundary. Adapters can wrap wallet-keys, hardware,
/// or an isolated signer without exposing secrets to this crate.
pub trait DigestSigner {
    fn public_key_sec1(&self) -> [u8; 33];
    fn sign_digest(&self, digest: [u8; 32]) -> Result<[u8; 64]>;
}

/// Adapter from the wallet's Electrum multisig keystore to a selected child
/// key. Only the public key and signing method are exposed to the vault logic.
pub struct ElectrumChildSigner<'a> {
    keystore: &'a ElectrumMultisigKeystore,
    branch: u32,
    index: u32,
    public_key: [u8; 33],
}

impl<'a> ElectrumChildSigner<'a> {
    pub fn new(keystore: &'a ElectrumMultisigKeystore, branch: u32, index: u32) -> Result<Self> {
        let public_key = keystore
            .derive_public_key(branch, index)
            .map_err(|error| VaultError::Key(error.to_string()))?;
        Ok(Self {
            keystore,
            branch,
            index,
            public_key,
        })
    }
}

impl DigestSigner for ElectrumChildSigner<'_> {
    fn public_key_sec1(&self) -> [u8; 33] {
        self.public_key
    }

    fn sign_digest(&self, digest: [u8; 32]) -> Result<[u8; 64]> {
        self.keystore
            .sign_digest(self.branch, self.index, digest)
            .map_err(|error| VaultError::Key(error.to_string()))
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct OutPoint {
    pub txid: String,
    pub vout: u32,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Utxo {
    pub outpoint: OutPoint,
    pub value_sats: u64,
    pub script_pubkey: Vec<u8>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SpendAction {
    /// Sign the funding P2WSH input to create the delayed stage output.
    BeginUnvault,
    /// Immediately cancel a still-funded vault to the fixed cold script.
    CancelFunding,
    /// Immediately cancel a staged output to the fixed cold script.
    CancelStaged,
    /// Spend a staged output after its exact BIP68 block delay.
    Withdraw,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ExpectedOutput {
    pub value_sats: u64,
    pub script_pubkey: Vec<u8>,
}

#[derive(Clone, Debug)]
pub struct PreparedTransaction {
    network: Network,
    action: SpendAction,
    unsigned_tx: Vec<u8>,
    txid: String,
    input: Utxo,
    output: ExpectedOutput,
    fee_sats: u64,
    script_code: Vec<u8>,
    signer_pubkey: [u8; 33],
    selector: Vec<u8>,
    sequence: u32,
}

impl PreparedTransaction {
    pub fn action(&self) -> SpendAction {
        self.action
    }
    pub fn unsigned_transaction(&self) -> &[u8] {
        &self.unsigned_tx
    }
    pub fn txid(&self) -> &str {
        &self.txid
    }
    pub fn input(&self) -> &Utxo {
        &self.input
    }
    pub fn output(&self) -> &ExpectedOutput {
        &self.output
    }
    pub fn fee_sats(&self) -> u64 {
        self.fee_sats
    }
    pub fn sequence(&self) -> u32 {
        self.sequence
    }
}

#[derive(Clone, Debug)]
pub struct RecoveryVaultPolicy {
    network: Network,
    hot_key: [u8; 33],
    unvault_key: [u8; 33],
    cold_key: [u8; 33],
    delay_blocks: u16,
    cold_script_pubkey: Vec<u8>,
    withdrawal_script_pubkeys: Vec<Vec<u8>>,
    max_amount_sats: u64,
    max_fee_sats: u64,
    max_fee_rate_sat_vb: u64,
}

impl RecoveryVaultPolicy {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        hot_key: [u8; 33],
        unvault_key: [u8; 33],
        cold_key: [u8; 33],
        delay_blocks: u16,
        cold_script_pubkey: Vec<u8>,
        withdrawal_script_pubkeys: Vec<Vec<u8>>,
        max_amount_sats: u64,
        max_fee_sats: u64,
        max_fee_rate_sat_vb: u64,
    ) -> Result<Self> {
        validate_public_key(&hot_key)?;
        validate_public_key(&unvault_key)?;
        validate_public_key(&cold_key)?;
        if delay_blocks == 0 {
            return Err(VaultError::Invalid(
                "CSV delay must be at least one block".into(),
            ));
        }
        validate_script(&cold_script_pubkey)?;
        if withdrawal_script_pubkeys.is_empty()
            || withdrawal_script_pubkeys.len() > MAX_OUTPUT_SCRIPTS
        {
            return Err(VaultError::Invalid(
                "provide between one and 32 withdrawal scripts".into(),
            ));
        }
        let mut unique = BTreeSet::new();
        for script in &withdrawal_script_pubkeys {
            validate_script(script)?;
            if !unique.insert(script) {
                return Err(VaultError::Invalid("duplicate withdrawal script".into()));
            }
        }
        if max_amount_sats == 0 || max_fee_sats == 0 || max_fee_rate_sat_vb == 0 {
            return Err(VaultError::Invalid(
                "amount and fee caps must be positive".into(),
            ));
        }
        Ok(Self {
            network: Network::active(),
            hot_key,
            unvault_key,
            cold_key,
            delay_blocks,
            cold_script_pubkey,
            withdrawal_script_pubkeys,
            max_amount_sats,
            max_fee_sats,
            max_fee_rate_sat_vb,
        })
    }

    pub fn network(&self) -> Network {
        self.network
    }
    pub fn delay_blocks(&self) -> u16 {
        self.delay_blocks
    }
    pub fn funding_script(&self) -> Vec<u8> {
        conditional_checksig_script(&self.cold_key, None, &self.unvault_key)
    }
    pub fn staged_script(&self) -> Vec<u8> {
        conditional_checksig_script(&self.cold_key, Some(self.delay_blocks), &self.hot_key)
    }
    pub fn funding_script_pubkey(&self) -> Vec<u8> {
        p2wsh_script_pubkey(&self.funding_script())
    }
    pub fn staged_script_pubkey(&self) -> Vec<u8> {
        p2wsh_script_pubkey(&self.staged_script())
    }
    pub fn cold_script_pubkey(&self) -> &[u8] {
        &self.cold_script_pubkey
    }

    pub fn prepare_unvault(&self, funding: Utxo, fee_sats: u64) -> Result<PreparedTransaction> {
        self.prepare(
            funding,
            SpendAction::BeginUnvault,
            ExpectedOutput {
                value_sats: 0,
                script_pubkey: self.staged_script_pubkey(),
            },
            fee_sats,
        )
    }

    pub fn prepare_funding_cancel(
        &self,
        funding: Utxo,
        fee_sats: u64,
    ) -> Result<PreparedTransaction> {
        self.prepare(
            funding,
            SpendAction::CancelFunding,
            ExpectedOutput {
                value_sats: 0,
                script_pubkey: self.cold_script_pubkey.clone(),
            },
            fee_sats,
        )
    }

    pub fn prepare_staged_cancel(
        &self,
        staged: Utxo,
        fee_sats: u64,
    ) -> Result<PreparedTransaction> {
        self.prepare(
            staged,
            SpendAction::CancelStaged,
            ExpectedOutput {
                value_sats: 0,
                script_pubkey: self.cold_script_pubkey.clone(),
            },
            fee_sats,
        )
    }

    pub fn prepare_withdrawal(
        &self,
        staged: Utxo,
        destination_script_pubkey: Vec<u8>,
        amount_sats: u64,
        fee_sats: u64,
    ) -> Result<PreparedTransaction> {
        if !self
            .withdrawal_script_pubkeys
            .iter()
            .any(|script| script == &destination_script_pubkey)
        {
            return Err(VaultError::Policy(
                "withdrawal destination is not allowlisted".into(),
            ));
        }
        self.prepare(
            staged,
            SpendAction::Withdraw,
            ExpectedOutput {
                value_sats: amount_sats,
                script_pubkey: destination_script_pubkey,
            },
            fee_sats,
        )
    }

    fn prepare(
        &self,
        input: Utxo,
        action: SpendAction,
        mut output: ExpectedOutput,
        fee_sats: u64,
    ) -> Result<PreparedTransaction> {
        validate_txid(&input.outpoint.txid)?;
        if input.value_sats == 0 || input.value_sats > self.max_amount_sats {
            return Err(VaultError::Policy(
                "input value exceeds the vault amount cap".into(),
            ));
        }
        let is_funding = matches!(
            action,
            SpendAction::BeginUnvault | SpendAction::CancelFunding
        );
        let expected_input_script = if is_funding {
            self.funding_script_pubkey()
        } else {
            self.staged_script_pubkey()
        };
        if input.script_pubkey != expected_input_script {
            return Err(VaultError::Policy(
                "input scriptPubKey does not match the required P2WSH stage".into(),
            ));
        }
        if fee_sats == 0 || fee_sats > self.max_fee_sats || fee_sats >= input.value_sats {
            return Err(VaultError::Policy(
                "fee is zero, exceeds its cap, or consumes the input".into(),
            ));
        }
        if action != SpendAction::Withdraw {
            output.value_sats = input.value_sats - fee_sats;
        } else if output.value_sats.checked_add(fee_sats) != Some(input.value_sats) {
            return Err(VaultError::Policy(
                "withdrawal amount plus fee must equal the staged value".into(),
            ));
        }
        if output.value_sats == 0 || output.value_sats > self.max_amount_sats {
            return Err(VaultError::Policy(
                "output amount exceeds the vault amount cap".into(),
            ));
        }

        let script_code = if is_funding {
            self.funding_script()
        } else {
            self.staged_script()
        };
        let signer_pubkey = match action {
            SpendAction::BeginUnvault => self.unvault_key,
            SpendAction::CancelFunding | SpendAction::CancelStaged => self.cold_key,
            SpendAction::Withdraw => self.hot_key,
        };
        let selector = if matches!(
            action,
            SpendAction::CancelFunding | SpendAction::CancelStaged
        ) {
            vec![1]
        } else {
            Vec::new()
        };
        let sequence = if action == SpendAction::Withdraw {
            u32::from(self.delay_blocks)
        } else {
            0xffff_fffd
        };
        let unsigned_tx = serialize_unsigned_tx(&input.outpoint, sequence, &output)?;
        let parsed =
            Transaction::parse(&unsigned_tx).map_err(|e| VaultError::Transaction(e.to_string()))?;
        Ok(PreparedTransaction {
            network: self.network,
            action,
            unsigned_tx,
            txid: parsed.txid.to_display_hex(),
            input,
            output,
            fee_sats,
            script_code,
            signer_pubkey,
            selector,
            sequence,
        })
    }

    /// Signs the exact BIP143 digest and immediately verifies the resulting
    /// spend against the prepared destination, amount, script path, and caps.
    pub fn sign(
        &self,
        prepared: &PreparedTransaction,
        signer: &impl DigestSigner,
    ) -> Result<Vec<u8>> {
        self.validate_prepared(prepared)?;
        if signer.public_key_sec1() != prepared.signer_pubkey {
            return Err(VaultError::Policy(
                "signer key does not match the selected script branch".into(),
            ));
        }
        let digest = bip143_sighash(prepared)?;
        let raw_signature = signer.sign_digest(digest)?;
        let signature = Signature::from_slice(&raw_signature).map_err(|_| VaultError::Signature)?;
        if signature.normalize_s() != signature {
            return Err(VaultError::Signature);
        }
        let mut witness_signature = signature.to_der().as_bytes().to_vec();
        witness_signature.push(SIGHASH_ALL as u8);
        let witness = vec![
            witness_signature,
            prepared.selector.clone(),
            prepared.script_code.clone(),
        ];
        let raw = serialize_signed_tx(&prepared.unsigned_tx, &witness)?;
        self.verify_signed(prepared, &raw)?;
        Ok(raw)
    }

    /// Checks a signed fixture or imported spend against a prepared template.
    /// It validates the known P2WSH branch and BIP143 signature, but is not a
    /// general Bitcoin Script interpreter.
    pub fn verify_signed(&self, prepared: &PreparedTransaction, raw: &[u8]) -> Result<()> {
        self.validate_prepared(prepared)?;
        if raw.len() > chain::transaction::MAX_TRANSACTION_BYTES {
            return Err(VaultError::Invalid(
                "signed transaction exceeds size cap".into(),
            ));
        }
        let tx = Transaction::parse(raw).map_err(|e| VaultError::Transaction(e.to_string()))?;
        if tx.version < 2
            || tx.lock_time != 0
            || tx.txid.to_display_hex() != prepared.txid
            || tx.inputs.len() != 1
            || tx.outputs.len() != 1
        {
            return Err(VaultError::Policy(
                "signed transaction structure differs from prepared template".into(),
            ));
        }
        let input = &tx.inputs[0];
        let valid_csv_sequence = prepared.action != SpendAction::Withdraw
            || (input.sequence & (CSV_DISABLE_FLAG | CSV_TYPE_FLAG) == 0
                && input.sequence & CSV_MASK == u32::from(self.delay_blocks));
        if input.previous_output.txid.to_display_hex() != prepared.input.outpoint.txid
            || input.previous_output.vout != prepared.input.outpoint.vout
            || input.sequence != prepared.sequence
            || !valid_csv_sequence
            || !input.script_sig.is_empty()
            || input.witness.len() != 3
            || input.witness[1] != prepared.selector
            || input.witness[2] != prepared.script_code
        {
            return Err(VaultError::Policy(
                "input, sequence, or witness branch differs from template".into(),
            ));
        }
        if tx.outputs[0].value_sats != prepared.output.value_sats
            || tx.outputs[0].script_pubkey != prepared.output.script_pubkey
        {
            return Err(VaultError::Policy(
                "signed transaction destination or amount differs from template".into(),
            ));
        }
        let expected_stage_script = if matches!(
            prepared.action,
            SpendAction::BeginUnvault | SpendAction::CancelFunding
        ) {
            &self.funding_script()
        } else {
            &self.staged_script()
        };
        if input.witness[2] != *expected_stage_script {
            return Err(VaultError::Policy("wrong witness script".into()));
        }
        let fee = prepared
            .input
            .value_sats
            .checked_sub(tx.outputs[0].value_sats)
            .ok_or_else(|| VaultError::Policy("output exceeds input".into()))?;
        if fee != prepared.fee_sats || fee > self.max_fee_sats {
            return Err(VaultError::Policy(
                "transaction fee differs from policy".into(),
            ));
        }
        let vsize = transaction_vsize(raw, &prepared.unsigned_tx)?;
        if u128::from(fee) > u128::from(self.max_fee_rate_sat_vb) * u128::from(vsize) {
            return Err(VaultError::Policy(
                "transaction fee rate exceeds cap".into(),
            ));
        }
        let sig_with_type = &input.witness[0];
        if sig_with_type.last() != Some(&(SIGHASH_ALL as u8)) {
            return Err(VaultError::Signature);
        }
        let signature = Signature::from_der(&sig_with_type[..sig_with_type.len() - 1])
            .map_err(|_| VaultError::Signature)?;
        if signature.normalize_s() != signature {
            return Err(VaultError::Signature);
        }
        let key = VerifyingKey::from_sec1_bytes(&prepared.signer_pubkey)
            .map_err(|_| VaultError::Signature)?;
        key.verify_prehash(&bip143_sighash(prepared)?, &signature)
            .map_err(|_| VaultError::Signature)
    }

    fn validate_prepared(&self, prepared: &PreparedTransaction) -> Result<()> {
        if prepared.network != self.network {
            return Err(VaultError::Policy(
                "prepared transaction network mismatch".into(),
            ));
        }
        let is_funding = matches!(
            prepared.action,
            SpendAction::BeginUnvault | SpendAction::CancelFunding
        );
        let expected_script = if is_funding {
            self.funding_script()
        } else {
            self.staged_script()
        };
        let expected_input_script = if is_funding {
            self.funding_script_pubkey()
        } else {
            self.staged_script_pubkey()
        };
        let expected_signer = match prepared.action {
            SpendAction::BeginUnvault => self.unvault_key,
            SpendAction::CancelFunding | SpendAction::CancelStaged => self.cold_key,
            SpendAction::Withdraw => self.hot_key,
        };
        let expected_selector = if matches!(
            prepared.action,
            SpendAction::CancelFunding | SpendAction::CancelStaged
        ) {
            vec![1]
        } else {
            Vec::new()
        };
        let expected_sequence = if prepared.action == SpendAction::Withdraw {
            u32::from(self.delay_blocks)
        } else {
            0xffff_fffd
        };
        let expected_output_script = match prepared.action {
            SpendAction::BeginUnvault => self.staged_script_pubkey(),
            SpendAction::CancelFunding | SpendAction::CancelStaged => {
                self.cold_script_pubkey.clone()
            }
            SpendAction::Withdraw
                if self
                    .withdrawal_script_pubkeys
                    .contains(&prepared.output.script_pubkey) =>
            {
                prepared.output.script_pubkey.clone()
            }
            SpendAction::Withdraw => {
                return Err(VaultError::Policy(
                    "withdrawal destination is not allowlisted".into(),
                ));
            }
        };
        if prepared.input.script_pubkey != expected_input_script
            || prepared.script_code != expected_script
            || prepared.signer_pubkey != expected_signer
            || prepared.selector != expected_selector
            || prepared.sequence != expected_sequence
            || prepared.output.script_pubkey != expected_output_script
            || prepared.input.value_sats > self.max_amount_sats
            || prepared.output.value_sats > self.max_amount_sats
            || prepared.fee_sats == 0
            || prepared.fee_sats > self.max_fee_sats
            || prepared
                .input
                .value_sats
                .checked_sub(prepared.output.value_sats)
                != Some(prepared.fee_sats)
        {
            return Err(VaultError::Policy(
                "prepared transaction does not satisfy current vault policy".into(),
            ));
        }
        let expected_unsigned = serialize_unsigned_tx(
            &prepared.input.outpoint,
            expected_sequence,
            &prepared.output,
        )?;
        let expected_txid = Transaction::parse(&expected_unsigned)
            .map_err(|e| VaultError::Transaction(e.to_string()))?
            .txid
            .to_display_hex();
        if prepared.unsigned_tx != expected_unsigned || prepared.txid != expected_txid {
            return Err(VaultError::Policy(
                "prepared transaction bytes or txid were modified".into(),
            ));
        }
        Ok(())
    }
}

fn conditional_checksig_script(
    cold_key: &[u8; 33],
    csv_delay: Option<u16>,
    hot_key: &[u8; 33],
) -> Vec<u8> {
    let mut script = vec![0x63]; // OP_IF
    push_data(&mut script, cold_key);
    script.push(0xac); // OP_CHECKSIG
    script.push(0x67); // OP_ELSE
    if let Some(delay) = csv_delay {
        push_script_number(&mut script, u32::from(delay));
        script.push(0xb2); // OP_CHECKSEQUENCEVERIFY
        script.push(0x75); // OP_DROP
    }
    push_data(&mut script, hot_key);
    script.push(0xac); // OP_CHECKSIG
    script.push(0x68); // OP_ENDIF
    script
}

fn push_data(script: &mut Vec<u8>, data: &[u8]) {
    script.push(data.len() as u8);
    script.extend_from_slice(data);
}

fn push_script_number(script: &mut Vec<u8>, number: u32) {
    match number {
        0 => script.push(0x00),
        1..=16 => script.push(0x50 + number as u8),
        _ => {
            let mut bytes = number.to_le_bytes().to_vec();
            while bytes.last() == Some(&0) {
                bytes.pop();
            }
            if bytes.last().is_some_and(|byte| byte & 0x80 != 0) {
                bytes.push(0);
            }
            push_data(script, &bytes);
        }
    }
}

fn p2wsh_script_pubkey(witness_script: &[u8]) -> Vec<u8> {
    let hash = Sha256::digest(witness_script);
    let mut script = vec![0x00, 0x20];
    script.extend_from_slice(&hash);
    script
}

fn validate_public_key(key: &[u8; 33]) -> Result<()> {
    VerifyingKey::from_sec1_bytes(key)
        .map_err(|_| VaultError::Invalid("invalid SEC1 key".into()))?;
    Ok(())
}

fn validate_script(script: &[u8]) -> Result<()> {
    if script.is_empty() || script.len() > MAX_SCRIPT_BYTES {
        return Err(VaultError::Invalid("scriptPubKey size is invalid".into()));
    }
    Ok(())
}

fn validate_txid(txid: &str) -> Result<()> {
    if txid.len() != 64 || !txid.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return Err(VaultError::Invalid("txid must be 32-byte hex".into()));
    }
    Ok(())
}

fn serialize_unsigned_tx(
    outpoint: &OutPoint,
    sequence: u32,
    output: &ExpectedOutput,
) -> Result<Vec<u8>> {
    let txid = Txid::from_display_hex(&outpoint.txid)
        .map_err(|e| VaultError::Invalid(format!("invalid txid: {e}")))?;
    let mut tx = Vec::new();
    tx.extend_from_slice(&2i32.to_le_bytes());
    tx.push(1); // input count
    tx.extend_from_slice(txid.0.as_wire_bytes());
    tx.extend_from_slice(&outpoint.vout.to_le_bytes());
    tx.push(0); // empty scriptSig
    tx.extend_from_slice(&sequence.to_le_bytes());
    tx.push(1); // one exact output
    tx.extend_from_slice(&output.value_sats.to_le_bytes());
    write_compact_size(output.script_pubkey.len() as u64, &mut tx);
    tx.extend_from_slice(&output.script_pubkey);
    tx.extend_from_slice(&0u32.to_le_bytes()); // lock_time
    Ok(tx)
}

fn serialize_signed_tx(unsigned: &[u8], witness: &[Vec<u8>]) -> Result<Vec<u8>> {
    let tx = Transaction::parse(unsigned).map_err(|e| VaultError::Transaction(e.to_string()))?;
    if tx.inputs.len() != 1 || witness.len() != 3 {
        return Err(VaultError::Invalid("unexpected transaction shape".into()));
    }
    let lock_time_start = unsigned
        .len()
        .checked_sub(4)
        .ok_or_else(|| VaultError::Invalid("unsigned transaction is truncated".into()))?;
    let mut raw = Vec::with_capacity(unsigned.len() + 120);
    raw.extend_from_slice(&unsigned[..4]);
    raw.extend_from_slice(&[0, 1]); // SegWit marker and flag
    raw.extend_from_slice(&unsigned[4..lock_time_start]);
    raw.push(3); // witness stack count
    for item in witness {
        write_compact_size(item.len() as u64, &mut raw);
        raw.extend_from_slice(item);
    }
    raw.extend_from_slice(&unsigned[lock_time_start..]);
    Ok(raw)
}

fn write_compact_size(value: u64, output: &mut Vec<u8>) {
    match value {
        0..=0xfc => output.push(value as u8),
        0xfd..=0xffff => {
            output.push(0xfd);
            output.extend_from_slice(&(value as u16).to_le_bytes());
        }
        0x1_0000..=0xffff_ffff => {
            output.push(0xfe);
            output.extend_from_slice(&(value as u32).to_le_bytes());
        }
        _ => {
            output.push(0xff);
            output.extend_from_slice(&value.to_le_bytes());
        }
    }
}

fn bip143_sighash(prepared: &PreparedTransaction) -> Result<[u8; 32]> {
    let tx = Transaction::parse(&prepared.unsigned_tx)
        .map_err(|e| VaultError::Transaction(e.to_string()))?;
    let txid = Txid::from_display_hex(&prepared.input.outpoint.txid)
        .map_err(|e| VaultError::Invalid(format!("invalid txid: {e}")))?;
    let mut outpoint = Vec::with_capacity(36);
    outpoint.extend_from_slice(txid.0.as_wire_bytes());
    outpoint.extend_from_slice(&prepared.input.outpoint.vout.to_le_bytes());
    let mut outputs = Vec::new();
    outputs.extend_from_slice(&prepared.output.value_sats.to_le_bytes());
    write_compact_size(prepared.output.script_pubkey.len() as u64, &mut outputs);
    outputs.extend_from_slice(&prepared.output.script_pubkey);
    let mut script_code = Vec::new();
    write_compact_size(prepared.script_code.len() as u64, &mut script_code);
    script_code.extend_from_slice(&prepared.script_code);
    let mut preimage = Vec::with_capacity(200 + script_code.len());
    preimage.extend_from_slice(&tx.version.to_le_bytes());
    preimage.extend_from_slice(sha256d(&outpoint).as_wire_bytes());
    preimage.extend_from_slice(sha256d(&tx.inputs[0].sequence.to_le_bytes()).as_wire_bytes());
    preimage.extend_from_slice(&outpoint);
    preimage.extend_from_slice(&script_code);
    preimage.extend_from_slice(&prepared.input.value_sats.to_le_bytes());
    preimage.extend_from_slice(&tx.inputs[0].sequence.to_le_bytes());
    preimage.extend_from_slice(sha256d(&outputs).as_wire_bytes());
    preimage.extend_from_slice(&tx.lock_time.to_le_bytes());
    preimage.extend_from_slice(&SIGHASH_ALL.to_le_bytes());
    Ok(sha256d(&preimage).0)
}

fn sha256d(data: &[u8]) -> Hash256 {
    let first = Sha256::digest(data);
    let second = Sha256::digest(first);
    let mut hash = [0u8; 32];
    hash.copy_from_slice(&second);
    Hash256(hash)
}

fn transaction_vsize(raw: &[u8], unsigned: &[u8]) -> Result<u32> {
    if raw.len() < unsigned.len() {
        return Err(VaultError::Invalid(
            "signed transaction is truncated".into(),
        ));
    }
    let stripped = unsigned.len();
    let weight = stripped
        .checked_mul(4)
        .and_then(|weight| weight.checked_add(raw.len() - stripped))
        .ok_or_else(|| VaultError::Invalid("transaction weight overflow".into()))?;
    u32::try_from(weight.div_ceil(4))
        .map_err(|_| VaultError::Invalid("transaction vsize overflow".into()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use k256::ecdsa::{SigningKey, signature::hazmat::PrehashSigner};

    struct TestSigner(SigningKey);

    impl DigestSigner for TestSigner {
        fn public_key_sec1(&self) -> [u8; 33] {
            self.0
                .verifying_key()
                .to_sec1_point(true)
                .as_bytes()
                .try_into()
                .unwrap()
        }

        fn sign_digest(&self, digest: [u8; 32]) -> Result<[u8; 64]> {
            let signature: Signature = self
                .0
                .sign_prehash(&digest)
                .map_err(|_| VaultError::Signature)?;
            Ok(signature.to_bytes().into())
        }
    }

    fn signer(byte: u8) -> TestSigner {
        TestSigner(SigningKey::from_slice(&[byte; 32]).unwrap())
    }

    fn policy() -> RecoveryVaultPolicy {
        let hot = signer(1).public_key_sec1();
        let unvault = signer(2).public_key_sec1();
        let cold = signer(3).public_key_sec1();
        RecoveryVaultPolicy::new(
            hot,
            unvault,
            cold,
            144,
            vec![0x51],
            vec![vec![0x52]],
            1_000_000,
            10_000,
            50,
        )
        .unwrap()
    }

    fn funding_utxo(policy: &RecoveryVaultPolicy) -> Utxo {
        Utxo {
            outpoint: OutPoint {
                txid: "11".repeat(32),
                vout: 0,
            },
            value_sats: 100_000,
            script_pubkey: policy.funding_script_pubkey(),
        }
    }

    #[test]
    fn scripts_are_native_p2wsh_and_delay_is_bip68_blocks() {
        let policy = policy();
        assert_eq!(policy.network(), Network::active());
        assert_eq!(policy.staged_script_pubkey().len(), 34);
        assert_eq!(&policy.staged_script_pubkey()[..2], &[0x00, 0x20]);
        assert!(policy.staged_script().contains(&0xb2));
        let prepared = policy
            .prepare_withdrawal(
                Utxo {
                    outpoint: OutPoint {
                        txid: "22".repeat(32),
                        vout: 0,
                    },
                    value_sats: 100_000,
                    script_pubkey: policy.staged_script_pubkey(),
                },
                vec![0x52],
                99_500,
                500,
            )
            .unwrap();
        assert_eq!(prepared.sequence(), 144);
    }

    #[test]
    fn signed_unvault_withdraw_and_cold_cancel_are_verified() {
        let policy = policy();
        let unvault_template = policy.prepare_unvault(funding_utxo(&policy), 500).unwrap();
        let unvault_raw = policy.sign(&unvault_template, &signer(2)).unwrap();
        policy
            .verify_signed(&unvault_template, &unvault_raw)
            .unwrap();
        let staged = Utxo {
            outpoint: OutPoint {
                txid: unvault_template.txid().to_owned(),
                vout: 0,
            },
            value_sats: 99_500,
            script_pubkey: policy.staged_script_pubkey(),
        };
        let cancel_template = policy.prepare_staged_cancel(staged.clone(), 300).unwrap();
        let cancel_raw = policy.sign(&cancel_template, &signer(3)).unwrap();
        policy.verify_signed(&cancel_template, &cancel_raw).unwrap();
        assert_eq!(cancel_template.output().script_pubkey, vec![0x51]);

        let withdrawal = policy
            .prepare_withdrawal(staged, vec![0x52], 99_000, 500)
            .unwrap();
        assert_eq!(withdrawal.sequence(), 144);
        let withdrawal_raw = policy.sign(&withdrawal, &signer(1)).unwrap();
        policy.verify_signed(&withdrawal, &withdrawal_raw).unwrap();
    }

    #[test]
    fn wallet_keys_multisig_child_signs_a_delayed_withdrawal() {
        let keystore = wallet_keys::restore_electrum_multisig_mnemonic(
            "snow nest raise royal more walk demise rotate smooth spirit canyon gun",
            "",
        )
        .unwrap();
        let hot = ElectrumChildSigner::new(&keystore, 0, 0).unwrap();
        let policy = RecoveryVaultPolicy::new(
            hot.public_key_sec1(),
            signer(2).public_key_sec1(),
            signer(3).public_key_sec1(),
            144,
            vec![0x51],
            vec![vec![0x52]],
            1_000_000,
            10_000,
            50,
        )
        .unwrap();
        let staged = Utxo {
            outpoint: OutPoint {
                txid: "44".repeat(32),
                vout: 0,
            },
            value_sats: 100_000,
            script_pubkey: policy.staged_script_pubkey(),
        };
        let prepared = policy
            .prepare_withdrawal(staged, vec![0x52], 99_500, 500)
            .unwrap();
        let signed = policy.sign(&prepared, &hot).unwrap();
        policy.verify_signed(&prepared, &signed).unwrap();
    }

    #[test]
    fn wrong_keys_destinations_amounts_and_sequences_fail_closed() {
        let policy = policy();
        let template = policy.prepare_unvault(funding_utxo(&policy), 500).unwrap();
        assert!(policy.sign(&template, &signer(1)).is_err());
        let signed = policy.sign(&template, &signer(2)).unwrap();
        let tx = Transaction::parse(&signed).unwrap();
        assert_eq!(tx.outputs[0].script_pubkey, policy.staged_script_pubkey());

        let staged = Utxo {
            outpoint: OutPoint {
                txid: template.txid().to_owned(),
                vout: 0,
            },
            value_sats: 99_500,
            script_pubkey: policy.staged_script_pubkey(),
        };
        assert!(
            policy
                .prepare_withdrawal(staged.clone(), vec![0x53], 99_000, 500)
                .is_err()
        );
        assert!(
            policy
                .prepare_withdrawal(staged.clone(), vec![0x52], 98_999, 500)
                .is_err()
        );
        assert!(policy.prepare_staged_cancel(staged, 10_001).is_err());

        let withdrawal = policy
            .prepare_withdrawal(
                Utxo {
                    outpoint: OutPoint {
                        txid: "33".repeat(32),
                        vout: 1,
                    },
                    value_sats: 100_000,
                    script_pubkey: policy.staged_script_pubkey(),
                },
                vec![0x52],
                99_500,
                500,
            )
            .unwrap();
        let signed_withdrawal = policy.sign(&withdrawal, &signer(1)).unwrap();
        let mut wrong_sequence = signed_withdrawal;
        wrong_sequence[44] ^= 1;
        assert!(policy.verify_signed(&withdrawal, &wrong_sequence).is_err());
    }

    #[test]
    fn wrong_spend_output_cannot_reuse_valid_witness() {
        let policy = policy();
        let prepared = policy.prepare_unvault(funding_utxo(&policy), 500).unwrap();
        let raw = policy.sign(&prepared, &signer(2)).unwrap();
        let mut changed = raw.clone();
        let script_index = prepared.unsigned_tx.len() - 5;
        changed[script_index] ^= 1;
        assert!(policy.verify_signed(&prepared, &changed).is_err());
    }
}
