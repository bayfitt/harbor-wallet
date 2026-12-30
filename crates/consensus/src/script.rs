//! Pure Rust verification for Bitcoin consensus spend paths implemented here.
//!
//! The cryptographic backend is RustCrypto `k256`; this module has no
//! dependency on rust-bitcoin or libsecp256k1. Script forms that are not yet
//! implemented return `UnsupportedValidation`, never a successful guess.

use chain::{Coin, Hash256, Network, Transaction, TxInput, sha256d};
use k256::{
    AffinePoint, FieldBytes, ProjectivePoint, Scalar, Sec1Point,
    ecdsa::signature::hazmat::PrehashVerifier,
    ecdsa::{Signature as EcdsaSignature, VerifyingKey as EcdsaVerifyingKey},
    elliptic_curve::{
        CurveAffine, PrimeField,
        sec1::{FromSec1Point, ToSec1Point},
    },
    schnorr::{Signature as SchnorrSignature, VerifyingKey as SchnorrVerifyingKey},
};
use ripemd::Ripemd160;
use sha1::Sha1;
use sha2::{Digest, Sha256};

use crate::{ConsensusContext, ConsensusError};

const BIP16_SWITCH_TIME: u32 = 1_333_238_400;
// Bitcoin Core chainparams.cpp's historical Mainnet BIP16 block exception.
const MAINNET_BIP16_EXCEPTION: Hash256 = Hash256([
    0x22, 0x9c, 0x4f, 0xac, 0x88, 0xba, 0xb1, 0x94, 0xeb, 0x08, 0xf1, 0xa5, 0x28, 0xcc, 0x30, 0x8d,
    0xed, 0x23, 0x97, 0xf4, 0xf4, 0xeb, 0x6e, 0x75, 0xdc, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
]);

#[derive(Clone, Copy)]
struct ScriptRules {
    p2sh: bool,
    bip65: bool,
    bip66: bool,
    csv: bool,
    segwit: bool,
    taproot: bool,
}

#[derive(Clone, Copy)]
struct SignatureRules {
    version: SigVersion,
    rules: ScriptRules,
}

impl ScriptRules {
    fn for_context(context: &ConsensusContext) -> Self {
        let params = Network::from_profile(context.profile).params();
        Self {
            p2sh: context.block_time >= BIP16_SWITCH_TIME
                && !(context.profile == harbor_net::Profile::Mainnet
                    && context.block_hash == MAINNET_BIP16_EXCEPTION),
            bip65: context.height >= params.bip65_height,
            bip66: context.height >= params.bip66_height,
            csv: context.height >= params.csv_height,
            segwit: context.height >= params.segwit_height,
            taproot: context.height >= params.taproot_height,
        }
    }

    const fn all_active() -> Self {
        Self {
            p2sh: true,
            bip65: true,
            bip66: true,
            csv: true,
            segwit: true,
            taproot: true,
        }
    }
}

pub(crate) fn verify_input(
    tx: &Transaction,
    input_index: usize,
    prevouts: &[Coin],
) -> Result<u64, ConsensusError> {
    verify_input_with_rules(tx, input_index, prevouts, ScriptRules::all_active())
}

pub(crate) fn verify_input_with_context(
    tx: &Transaction,
    input_index: usize,
    prevouts: &[Coin],
    context: &ConsensusContext,
) -> Result<u64, ConsensusError> {
    verify_input_with_rules(tx, input_index, prevouts, ScriptRules::for_context(context))
}

fn verify_input_with_rules(
    tx: &Transaction,
    input_index: usize,
    prevouts: &[Coin],
    rules: ScriptRules,
) -> Result<u64, ConsensusError> {
    let input = tx
        .inputs
        .get(input_index)
        .ok_or(ConsensusError::InvalidTransaction(
            "input index out of range",
        ))?;
    let coin = prevouts
        .get(input_index)
        .ok_or(ConsensusError::InvalidTransaction(
            "missing resolved prevout",
        ))?;
    let script = &coin.script_pubkey;

    if rules.p2sh && is_p2sh(script) {
        return verify_p2sh(tx, input, input_index, prevouts, coin, rules);
    }
    if let Some((version, program)) = witness_program(script).filter(|_| rules.segwit) {
        if !input.script_sig.is_empty() {
            return Err(ConsensusError::InvalidScript(
                "native witness spend has a scriptSig",
            ));
        }
        return verify_witness_program(tx, input, input_index, prevouts, version, program, rules);
    }
    if !input.witness.is_empty() {
        return Err(ConsensusError::InvalidScript(
            "non-witness output has unexpected witness data",
        ));
    }
    verify_legacy_scripts(tx, input_index, prevouts, &input.script_sig, script, rules)?;
    Ok(0)
}

fn verify_legacy_scripts(
    tx: &Transaction,
    input_index: usize,
    prevouts: &[Coin],
    script_sig: &[u8],
    script_pubkey: &[u8],
    rules: ScriptRules,
) -> Result<(), ConsensusError> {
    let mut stack = Vec::new();
    let mut budget = usize::MAX;
    execute_script(
        tx,
        input_index,
        prevouts,
        script_sig,
        &mut stack,
        SigVersion::Legacy,
        rules,
        None,
        None,
        &mut budget,
        None,
    )?;
    execute_script(
        tx,
        input_index,
        prevouts,
        script_pubkey,
        &mut stack,
        SigVersion::Legacy,
        rules,
        None,
        None,
        &mut budget,
        None,
    )?;
    if stack.last().is_none_or(|value| !cast_to_bool(value)) {
        return Err(ConsensusError::InvalidScript(
            "legacy script evaluated false",
        ));
    }
    Ok(())
}

fn verify_script_with_stack(
    tx: &Transaction,
    input_index: usize,
    prevouts: &[Coin],
    script: &[u8],
    mut stack: Vec<Vec<u8>>,
    sigversion: SigVersion,
    rules: ScriptRules,
) -> Result<(), ConsensusError> {
    if stack.len() > 1_000 || stack.iter().any(|item| item.len() > 520) {
        return Err(ConsensusError::InvalidScript(
            "initial script stack exceeds limits",
        ));
    }
    let mut budget = usize::MAX;
    execute_script(
        tx,
        input_index,
        prevouts,
        script,
        &mut stack,
        sigversion,
        rules,
        None,
        None,
        &mut budget,
        None,
    )?;
    let valid = if matches!(sigversion, SigVersion::WitnessV0) {
        stack.len() == 1 && cast_to_bool(&stack[0])
    } else {
        stack.last().is_some_and(|value| cast_to_bool(value))
    };
    if !valid {
        return Err(ConsensusError::InvalidScript(
            "script evaluated false or left a dirty witness stack",
        ));
    }
    Ok(())
}

fn verify_p2sh(
    tx: &Transaction,
    input: &TxInput,
    input_index: usize,
    prevouts: &[Coin],
    coin: &Coin,
    rules: ScriptRules,
) -> Result<u64, ConsensusError> {
    // P2SH still evaluates the unlocking script under legacy Script rules.
    // This path extracts its pushes directly instead of calling
    // `execute_script`, so enforce the legacy script-size bound here too.
    if input.script_sig.len() > 10_000 {
        return Err(ConsensusError::InvalidScript(
            "P2SH scriptSig exceeds 10,000 bytes",
        ));
    }
    let mut stack = parse_push_only(&input.script_sig)?;
    if stack.len() > 1_000 {
        return Err(ConsensusError::InvalidScript(
            "P2SH initial stack exceeds limit",
        ));
    }
    let redeem = stack.pop().ok_or(ConsensusError::InvalidScript(
        "P2SH scriptSig has no redeem script",
    ))?;
    if hash160(&redeem) != coin.script_pubkey[2..22] {
        return Err(ConsensusError::InvalidScript("P2SH redeem hash mismatch"));
    }
    let Some((version, program)) = witness_program(&redeem).filter(|_| rules.segwit) else {
        if !input.witness.is_empty() {
            return Err(ConsensusError::InvalidScript(
                "legacy P2SH spend has unexpected witness data",
            ));
        }
        match verify_script_template(
            tx,
            input_index,
            prevouts,
            &redeem,
            &stack,
            SigVersion::Legacy,
            rules,
        ) {
            Ok(()) => {}
            Err(ConsensusError::UnsupportedValidation) => {
                verify_script_with_stack(
                    tx,
                    input_index,
                    prevouts,
                    &redeem,
                    stack,
                    SigVersion::Legacy,
                    rules,
                )?;
            }
            Err(error) => return Err(error),
        }
        let sigops = crate::block::count_sigops(&redeem, true)?;
        return sigops
            .checked_mul(4)
            .ok_or(ConsensusError::InvalidBlock("P2SH sigop cost overflow"));
    };
    let mut expected_script_sig = Vec::with_capacity(redeem.len() + 1);
    if redeem.len() > 75 {
        return Err(ConsensusError::UnsupportedValidation);
    }
    expected_script_sig.push(redeem.len() as u8);
    expected_script_sig.extend_from_slice(&redeem);
    if input.script_sig != expected_script_sig {
        return Err(ConsensusError::InvalidScript(
            "nested witness scriptSig is not a single minimal push",
        ));
    }
    verify_witness_program(tx, input, input_index, prevouts, version, program, rules)
}

fn verify_witness_program(
    tx: &Transaction,
    input: &TxInput,
    input_index: usize,
    prevouts: &[Coin],
    version: u8,
    program: &[u8],
    rules: ScriptRules,
) -> Result<u64, ConsensusError> {
    match version {
        0 if program.len() == 20 => verify_p2wpkh(tx, input, input_index, program, prevouts, rules),
        0 if program.len() == 32 => verify_p2wsh(tx, input, input_index, program, prevouts, rules),
        0 => Err(ConsensusError::InvalidScript(
            "invalid witness-v0 program length",
        )),
        1 if program.len() == 32 && rules.taproot => {
            verify_taproot(tx, input, input_index, program, prevouts, rules)
        }
        _ => Ok(0), // BIP141/BIP341 upgradeable witness versions are anyone-can-spend.
    }
}

fn verify_p2wpkh(
    tx: &Transaction,
    input: &TxInput,
    input_index: usize,
    program: &[u8],
    prevouts: &[Coin],
    rules: ScriptRules,
) -> Result<u64, ConsensusError> {
    if input.witness.len() != 2 || input.witness.iter().any(|item| item.len() > 520) {
        return Err(ConsensusError::InvalidScript(
            "invalid P2WPKH witness stack",
        ));
    }
    let signature = &input.witness[0];
    let public_key = &input.witness[1];
    if public_key.len() != 33 || !matches!(public_key.first(), Some(2 | 3)) {
        return Err(ConsensusError::InvalidScript(
            "P2WPKH requires a compressed public key",
        ));
    }
    if hash160(public_key).as_slice() != program {
        return Err(ConsensusError::InvalidScript(
            "P2WPKH public key hash mismatch",
        ));
    }
    let mut script_code = Vec::with_capacity(25);
    script_code.extend_from_slice(&[0x76, 0xa9, 0x14]);
    script_code.extend_from_slice(program);
    script_code.extend_from_slice(&[0x88, 0xac]);
    let sighash = bip143_sighash(
        tx,
        input_index,
        &script_code,
        prevouts[input_index].value_sats,
        signature.last().copied().unwrap_or(0),
    )?;
    if verify_ecdsa_with_rules(public_key, signature, &sighash, rules, true)? {
        Ok(1)
    } else {
        Err(ConsensusError::InvalidScript(
            "P2WPKH signature check failed",
        ))
    }
}

fn verify_p2wsh(
    tx: &Transaction,
    input: &TxInput,
    input_index: usize,
    program: &[u8],
    prevouts: &[Coin],
    rules: ScriptRules,
) -> Result<u64, ConsensusError> {
    let witness_script = input
        .witness
        .last()
        .ok_or(ConsensusError::InvalidScript("empty P2WSH witness"))?;
    if witness_script.len() > 10_000 || sha256(witness_script).as_slice() != program {
        return Err(ConsensusError::InvalidScript(
            "P2WSH witness script hash or size is invalid",
        ));
    }
    let stack = &input.witness[..input.witness.len() - 1];
    if stack.len() > 1_000 || stack.iter().any(|item| item.len() > 520) {
        return Err(ConsensusError::InvalidScript(
            "P2WSH initial stack is too large",
        ));
    }
    match verify_script_template(
        tx,
        input_index,
        prevouts,
        witness_script,
        stack,
        SigVersion::WitnessV0,
        rules,
    ) {
        Ok(()) => {}
        Err(ConsensusError::UnsupportedValidation) => {
            verify_script_with_stack(
                tx,
                input_index,
                prevouts,
                witness_script,
                stack.to_vec(),
                SigVersion::WitnessV0,
                rules,
            )?;
        }
        Err(error) => return Err(error),
    }
    crate::block::count_sigops(witness_script, true)
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum SigVersion {
    Legacy,
    WitnessV0,
    TapScript,
}

fn verify_script_template(
    tx: &Transaction,
    input_index: usize,
    prevouts: &[Coin],
    script: &[u8],
    stack: &[Vec<u8>],
    sigversion: SigVersion,
    rules: ScriptRules,
) -> Result<(), ConsensusError> {
    if is_p2pkh(script) {
        if stack.len() < 2 || (matches!(sigversion, SigVersion::WitnessV0) && stack.len() != 2) {
            return Err(ConsensusError::InvalidScript("invalid P2PKH stack"));
        }
        let signature = &stack[stack.len() - 2];
        let public_key = &stack[stack.len() - 1];
        if hash160(public_key) != script[3..23] {
            return Err(ConsensusError::InvalidScript(
                "P2PKH public key hash mismatch",
            ));
        }
        return verify_ecdsa_for_script(
            tx,
            input_index,
            script,
            &[signature.clone(), public_key.clone()],
            prevouts,
            sigversion,
            rules,
        );
    }
    if script == [0x51] {
        if matches!(sigversion, SigVersion::WitnessV0) && !stack.is_empty() {
            return Err(ConsensusError::InvalidScript(
                "P2WSH stack is not clean after OP_TRUE",
            ));
        }
        return Ok(());
    }
    if let Some(public_key) = parse_p2pk_script(script) {
        if stack.is_empty() || (matches!(sigversion, SigVersion::WitnessV0) && stack.len() != 1) {
            return Err(ConsensusError::InvalidScript("invalid P2PK stack"));
        }
        if public_key.is_empty() {
            return Err(ConsensusError::InvalidScript("empty P2PK public key"));
        }
        let signature = stack.last().cloned().unwrap_or_default();
        return verify_ecdsa_for_script(
            tx,
            input_index,
            script,
            &[signature, public_key.to_vec()],
            prevouts,
            sigversion,
            rules,
        );
    }
    if let Some((required, public_keys)) = parse_multisig_script(script) {
        if stack.len() < required + 1
            || (matches!(sigversion, SigVersion::WitnessV0) && stack.len() != required + 1)
        {
            return Err(ConsensusError::InvalidScript("invalid multisig stack"));
        }
        let dummy_index = stack.len() - required - 1;
        if rules.segwit && !stack[dummy_index].is_empty() {
            return Err(ConsensusError::InvalidScript(
                "CHECKMULTISIG dummy must be empty",
            ));
        }
        let signatures = &stack[dummy_index + 1..];
        if !check_multisig_signatures(
            tx,
            input_index,
            script,
            signatures,
            &public_keys,
            prevouts,
            SignatureRules {
                version: sigversion,
                rules,
            },
        )? {
            return Err(ConsensusError::InvalidScript(
                "CHECKMULTISIG signature check failed",
            ));
        }
        return Ok(());
    }
    Err(ConsensusError::UnsupportedValidation)
}

fn verify_ecdsa_for_script(
    tx: &Transaction,
    input_index: usize,
    script_code: &[u8],
    stack: &[Vec<u8>],
    prevouts: &[Coin],
    sigversion: SigVersion,
    rules: ScriptRules,
) -> Result<(), ConsensusError> {
    if stack.len() < 2 {
        return Err(ConsensusError::InvalidScript(
            "script stack is missing signature or public key",
        ));
    }
    let signature = &stack[stack.len() - 2];
    let public_key = &stack[stack.len() - 1];
    if matches!(sigversion, SigVersion::WitnessV0)
        && (public_key.len() != 33 || !matches!(public_key.first(), Some(2 | 3)))
    {
        return Err(ConsensusError::InvalidScript(
            "witness-v0 public keys must be compressed",
        ));
    }
    let hash_type = signature.last().copied().unwrap_or(0);
    let sighash = match sigversion {
        SigVersion::Legacy => legacy_sighash(tx, input_index, script_code, hash_type)?,
        SigVersion::WitnessV0 => bip143_sighash(
            tx,
            input_index,
            script_code,
            prevouts
                .get(input_index)
                .ok_or(ConsensusError::InvalidTransaction("missing spent output"))?
                .value_sats,
            hash_type,
        )?,
        SigVersion::TapScript => return Err(ConsensusError::UnsupportedValidation),
    };
    let strict_der = rules.bip66 || matches!(sigversion, SigVersion::WitnessV0);
    if verify_ecdsa_with_rules(public_key, signature, &sighash, rules, strict_der)? {
        Ok(())
    } else {
        Err(ConsensusError::InvalidScript(
            "ECDSA signature check failed",
        ))
    }
}

fn check_multisig_signatures(
    tx: &Transaction,
    input_index: usize,
    script_code: &[u8],
    signatures: &[Vec<u8>],
    public_keys: &[Vec<u8>],
    prevouts: &[Coin],
    context: SignatureRules,
) -> Result<bool, ConsensusError> {
    let mut signature_index = signatures.len();
    let mut key_index = public_keys.len();
    while signature_index > 0 {
        if key_index == 0 || signature_index > key_index {
            return Ok(false);
        }
        let signature = &signatures[signature_index - 1];
        let public_key = &public_keys[key_index - 1];
        if matches!(context.version, SigVersion::WitnessV0)
            && (public_key.len() != 33 || !matches!(public_key.first(), Some(2 | 3)))
        {
            return Err(ConsensusError::InvalidScript(
                "witness-v0 public keys must be compressed",
            ));
        }
        let hash_type = signature.last().copied().unwrap_or(0);
        let sighash = match context.version {
            SigVersion::Legacy => legacy_sighash(tx, input_index, script_code, hash_type)?,
            SigVersion::WitnessV0 => bip143_sighash(
                tx,
                input_index,
                script_code,
                prevouts
                    .get(input_index)
                    .ok_or(ConsensusError::InvalidTransaction("missing spent output"))?
                    .value_sats,
                hash_type,
            )?,
            SigVersion::TapScript => return Err(ConsensusError::UnsupportedValidation),
        };
        let strict_der = context.rules.bip66 || matches!(context.version, SigVersion::WitnessV0);
        if verify_ecdsa_with_rules(public_key, signature, &sighash, context.rules, strict_der)? {
            signature_index -= 1;
        }
        key_index -= 1;
    }
    Ok(true)
}

fn parse_p2pk_script(script: &[u8]) -> Option<&[u8]> {
    let mut offset = 0usize;
    let public_key = read_push(script, &mut offset)?;
    if offset + 1 == script.len() && script[offset] == 0xac {
        Some(public_key)
    } else {
        None
    }
}

fn parse_multisig_script(script: &[u8]) -> Option<(usize, Vec<Vec<u8>>)> {
    let mut offset = 0usize;
    let required = usize::try_from(read_script_num(script, &mut offset)?).ok()?;
    let mut public_keys = Vec::new();
    loop {
        let saved = offset;
        if let Some(total) = read_script_num(script, &mut offset)
            && offset + 1 == script.len()
            && script[offset] == 0xae
            && usize::try_from(total).ok() == Some(public_keys.len())
            && total <= 20
            && required <= public_keys.len()
        {
            return Some((required, public_keys));
        }
        offset = saved;
        let public_key = read_push(script, &mut offset)?;
        if !matches!(public_key.len(), 33 | 65) || public_keys.len() >= 20 {
            return None;
        }
        public_keys.push(public_key.to_vec());
    }
}

fn read_script_num(script: &[u8], offset: &mut usize) -> Option<i64> {
    let opcode = *script.get(*offset)?;
    *offset += 1;
    match opcode {
        0x00 => Some(0),
        0x51..=0x60 => Some(i64::from(opcode - 0x50)),
        _ => {
            *offset -= 1;
            let bytes = read_push(script, offset)?;
            if bytes.len() > 4 {
                return None;
            }
            Some(decode_script_num(bytes))
        }
    }
}

fn read_push<'a>(script: &'a [u8], offset: &mut usize) -> Option<&'a [u8]> {
    let opcode = *script.get(*offset)?;
    *offset += 1;
    let length = match opcode {
        0x01..=0x4b => usize::from(opcode),
        0x4c => {
            let length = usize::from(*script.get(*offset)?);
            *offset += 1;
            length
        }
        0x4d => {
            let bytes = script.get(*offset..*offset + 2)?;
            *offset += 2;
            usize::from(u16::from_le_bytes([bytes[0], bytes[1]]))
        }
        0x4e => {
            let bytes = script.get(*offset..*offset + 4)?;
            *offset += 4;
            usize::try_from(u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]])).ok()?
        }
        _ => return None,
    };
    let end = offset.checked_add(length)?;
    let data = script.get(*offset..end)?;
    *offset = end;
    Some(data)
}

fn decode_script_num(bytes: &[u8]) -> i64 {
    if bytes.is_empty() {
        return 0;
    }
    let mut value = 0i64;
    for (index, byte) in bytes.iter().enumerate() {
        value |= i64::from(*byte) << (8 * index);
    }
    let sign_bit = 1i64 << (8 * bytes.len() - 1);
    if value & sign_bit != 0 {
        -(value & !sign_bit)
    } else {
        value
    }
}

fn verify_taproot(
    tx: &Transaction,
    input: &TxInput,
    input_index: usize,
    output_key: &[u8],
    prevouts: &[Coin],
    rules: ScriptRules,
) -> Result<u64, ConsensusError> {
    let mut witness_len = input.witness.len();
    if witness_len == 0 {
        return Err(ConsensusError::InvalidScript("empty Taproot witness"));
    }
    let annex = if witness_len >= 2 && input.witness[witness_len - 1].first() == Some(&0x50) {
        witness_len -= 1;
        Some(input.witness[witness_len].as_slice())
    } else {
        None
    };
    if witness_len == 1 {
        // Key-path witness. The annex was removed above, if present.
        let mut key_input = input.clone();
        key_input.witness.truncate(1);
        return verify_taproot_keypath_with_annex(
            tx,
            &key_input,
            input_index,
            output_key,
            prevouts,
            annex,
        );
    }
    if witness_len < 2 {
        return Err(ConsensusError::InvalidScript("invalid Taproot witness"));
    }
    let script = &input.witness[witness_len - 2];
    let control = &input.witness[witness_len - 1];
    let stack = &input.witness[..witness_len - 2];
    let tapleaf_hash = verify_control_block(script, control, output_key)?;
    let leaf_version = control[0] & 0xfe;
    // Unknown leaf versions are consensus upgrade points after the commitment
    // proof has been checked (BIP341).
    if leaf_version != 0xc0 {
        return Ok(0);
    }
    let witness_size = input
        .witness
        .iter()
        .try_fold(
            compact_size_len(input.witness.len() as u64),
            |total, item| {
                total
                    .checked_add(compact_size_len(item.len() as u64))
                    .and_then(|n| n.checked_add(item.len()))
            },
        )
        .ok_or(ConsensusError::InvalidScript(
            "Taproot witness size overflow",
        ))?;
    let mut budget = witness_size
        .checked_add(50)
        .ok_or(ConsensusError::InvalidScript(
            "Taproot sigops budget overflow",
        ))?;
    execute_tapscript(
        tx,
        input_index,
        prevouts,
        script,
        stack,
        annex,
        tapleaf_hash,
        rules,
        &mut budget,
    )
}

fn verify_taproot_keypath_with_annex(
    tx: &Transaction,
    input: &TxInput,
    input_index: usize,
    output_key: &[u8],
    prevouts: &[Coin],
    annex: Option<&[u8]>,
) -> Result<u64, ConsensusError> {
    let signature = input
        .witness
        .first()
        .ok_or(ConsensusError::InvalidScript("empty Taproot witness"))?;
    let (sig_bytes, hash_type) = match signature.len() {
        64 => (signature.as_slice(), 0),
        65 if signature[64] != 0 => (&signature[..64], signature[64]),
        _ => {
            return Err(ConsensusError::InvalidScript(
                "invalid Taproot signature length",
            ));
        }
    };
    verify_taproot_signature(
        tx,
        input_index,
        prevouts,
        output_key,
        sig_bytes,
        hash_type,
        annex,
        None,
        0xffff_ffff,
    )?;
    Ok(0)
}

#[allow(clippy::too_many_arguments)]
fn verify_taproot_signature(
    tx: &Transaction,
    input_index: usize,
    prevouts: &[Coin],
    public_key: &[u8],
    signature_bytes: &[u8],
    hash_type: u8,
    annex: Option<&[u8]>,
    tapleaf_hash: Option<[u8; 32]>,
    codesep_position: u32,
) -> Result<(), ConsensusError> {
    let sighash = taproot_sighash(
        tx,
        input_index,
        prevouts,
        hash_type,
        annex,
        tapleaf_hash,
        codesep_position,
    )?;
    let public_key = SchnorrVerifyingKey::from_slice(public_key)
        .map_err(|_| ConsensusError::InvalidScript("invalid Taproot x-only public key"))?;
    let signature = SchnorrSignature::from_slice(signature_bytes)
        .map_err(|_| ConsensusError::InvalidScript("invalid Taproot Schnorr signature"))?;
    public_key
        .verify_raw(&sighash, &signature)
        .map_err(|_| ConsensusError::InvalidScript("Taproot signature check failed"))
}

fn verify_control_block(
    script: &[u8],
    control: &[u8],
    output_key: &[u8],
) -> Result<[u8; 32], ConsensusError> {
    if control.len() < 33
        || control.len() > 33 + 32 * 128
        || !(control.len() - 33).is_multiple_of(32)
    {
        return Err(ConsensusError::InvalidScript(
            "invalid Taproot control block size",
        ));
    }
    let leaf_version = control[0] & 0xfe;
    let mut leaf_payload = Vec::with_capacity(script.len() + 9);
    leaf_payload.push(leaf_version);
    put_varbytes(script, &mut leaf_payload);
    let mut root = tagged_hash(b"TapLeaf", &leaf_payload);
    for sibling in control[33..].as_chunks::<32>().0 {
        let (left, right) = if root.as_slice() <= sibling.as_slice() {
            (root.as_slice(), sibling.as_slice())
        } else {
            (sibling.as_slice(), root.as_slice())
        };
        let mut pair = [0u8; 64];
        pair[..32].copy_from_slice(left);
        pair[32..].copy_from_slice(right);
        root = tagged_hash(b"TapBranch", &pair);
    }

    let mut tweak_payload = Vec::with_capacity(64);
    tweak_payload.extend_from_slice(&control[1..33]);
    tweak_payload.extend_from_slice(&root);
    let tweak_bytes = tagged_hash(b"TapTweak", &tweak_payload);
    let tweak = Option::<Scalar>::from(Scalar::from_repr(FieldBytes::from(tweak_bytes))).ok_or(
        ConsensusError::InvalidScript("Taproot tweak exceeds curve order"),
    )?;
    let mut compressed = [0u8; 33];
    compressed[0] = 2;
    compressed[1..].copy_from_slice(&control[1..33]);
    let encoded = Sec1Point::from_bytes(compressed)
        .map_err(|_| ConsensusError::InvalidScript("invalid Taproot internal key"))?;
    let internal = Option::<AffinePoint>::from(AffinePoint::from_sec1_point(&encoded)).ok_or(
        ConsensusError::InvalidScript("invalid Taproot internal key"),
    )?;
    let output = (ProjectivePoint::from(internal) + ProjectivePoint::GENERATOR * tweak).to_affine();
    if bool::from(output.is_identity()) {
        return Err(ConsensusError::InvalidScript(
            "Taproot tweak produced infinity",
        ));
    }
    let output_encoded = output.to_sec1_point(true);
    if output_encoded.x().is_none_or(|x| {
        let x_bytes: &[u8] = x.as_ref();
        x_bytes != output_key
    }) || (output_encoded.as_bytes()[0] & 1) != (control[0] & 1)
    {
        return Err(ConsensusError::InvalidScript(
            "Taproot control block commitment mismatch",
        ));
    }
    Ok(root)
}

#[derive(Clone, Debug)]
struct Instruction {
    opcode: u8,
    push: Option<Vec<u8>>,
    start: usize,
    end: usize,
}

fn parse_script(
    script: &[u8],
    tapscript: bool,
) -> Result<Option<Vec<Instruction>>, ConsensusError> {
    let mut instructions = Vec::new();
    let mut offset = 0usize;
    while offset < script.len() {
        let start = offset;
        let opcode = script[offset];
        offset += 1;
        if tapscript && is_op_success(opcode) {
            return Ok(None);
        }
        let length = match opcode {
            1..=75 => Some(usize::from(opcode)),
            0x4c => {
                let n = *script
                    .get(offset)
                    .ok_or(ConsensusError::InvalidScript("truncated PUSHDATA1"))?;
                offset += 1;
                Some(usize::from(n))
            }
            0x4d => {
                let bytes = script
                    .get(offset..offset + 2)
                    .ok_or(ConsensusError::InvalidScript("truncated PUSHDATA2"))?;
                offset += 2;
                Some(usize::from(u16::from_le_bytes([bytes[0], bytes[1]])))
            }
            0x4e => {
                let bytes = script
                    .get(offset..offset + 4)
                    .ok_or(ConsensusError::InvalidScript("truncated PUSHDATA4"))?;
                offset += 4;
                Some(
                    usize::try_from(u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]))
                        .map_err(|_| ConsensusError::InvalidScript("push length overflow"))?,
                )
            }
            _ => None,
        };
        let push = if let Some(length) = length {
            // Tapscript checks the 520-byte element limit when a push is
            // executed. Decode the complete push here so a later OP_SUCCESSx
            // can still short-circuit the script as BIP342 requires.
            if !tapscript && length > 520 {
                return Err(ConsensusError::InvalidScript(
                    "script push exceeds 520 bytes",
                ));
            }
            let end = offset
                .checked_add(length)
                .ok_or(ConsensusError::InvalidScript("push length overflow"))?;
            let data = script
                .get(offset..end)
                .ok_or(ConsensusError::InvalidScript("truncated script push"))?;
            offset = end;
            Some(data.to_vec())
        } else {
            None
        };
        instructions.push(Instruction {
            opcode,
            push,
            start,
            end: offset,
        });
    }
    Ok(Some(instructions))
}

fn is_op_success(opcode: u8) -> bool {
    matches!(
        opcode,
        0x50 | 0x62 | 0x7e..=0x81 | 0x83..=0x86 | 0x89..=0x8a | 0x8d..=0x8e
            | 0x95..=0x99 | 0xbb..=0xfe
    )
}

#[allow(clippy::too_many_arguments)]
fn execute_tapscript(
    tx: &Transaction,
    input_index: usize,
    prevouts: &[Coin],
    script: &[u8],
    initial_stack: &[Vec<u8>],
    annex: Option<&[u8]>,
    tapleaf_hash: [u8; 32],
    rules: ScriptRules,
    budget: &mut usize,
) -> Result<u64, ConsensusError> {
    // BIP342 decodes the tapscript before checking initial-stack resource
    // limits. OP_SUCCESSx therefore succeeds even when those limits are
    // exceeded.
    let Some(instructions) = parse_script(script, true)? else {
        return Ok(0);
    };
    if initial_stack.len() > 1_000 || initial_stack.iter().any(|item| item.len() > 520) {
        return Err(ConsensusError::InvalidScript(
            "tapscript initial stack exceeds limits",
        ));
    }
    let mut stack = initial_stack.to_vec();
    if execute_script(
        tx,
        input_index,
        prevouts,
        script,
        &mut stack,
        SigVersion::TapScript,
        rules,
        annex,
        Some(tapleaf_hash),
        budget,
        Some(instructions),
    )? {
        return Ok(0);
    }
    if stack.len() != 1 || !cast_to_bool(&stack[0]) {
        return Err(ConsensusError::InvalidScript("tapscript evaluated false"));
    }
    Ok(0)
}

#[allow(clippy::too_many_arguments)]
fn execute_script(
    tx: &Transaction,
    input_index: usize,
    prevouts: &[Coin],
    script: &[u8],
    stack: &mut Vec<Vec<u8>>,
    sigversion: SigVersion,
    rules: ScriptRules,
    annex: Option<&[u8]>,
    tapleaf_hash: Option<[u8; 32]>,
    budget: &mut usize,
    parsed_instructions: Option<Vec<Instruction>>,
) -> Result<bool, ConsensusError> {
    let tapscript = matches!(sigversion, SigVersion::TapScript);
    if !tapscript && script.len() > 10_000 {
        return Err(ConsensusError::InvalidScript("script exceeds 10,000 bytes"));
    }
    let instructions = if let Some(instructions) = parsed_instructions {
        instructions
    } else {
        let Some(instructions) = parse_script(script, tapscript)? else {
            return Ok(true);
        };
        instructions
    };
    if tapscript && (stack.len() > 1_000 || stack.iter().any(|item| item.len() > 520)) {
        return Err(ConsensusError::InvalidScript(
            "tapscript initial stack exceeds limits",
        ));
    }
    let mut op_count = 0usize;
    if !tapscript {
        for instruction in &instructions {
            if instruction.push.is_none() && instruction.opcode > 0x60 {
                op_count += 1;
            }
            if is_disabled_opcode(instruction.opcode) {
                return Err(ConsensusError::InvalidScript("disabled script opcode"));
            }
        }
        if op_count > 201 {
            return Err(ConsensusError::InvalidScript(
                "script opcode limit exceeded",
            ));
        }
    }
    let mut altstack = Vec::<Vec<u8>>::new();
    let mut conditions = Vec::<bool>::new();
    let mut last_codesep_position = u32::MAX;
    let mut last_codesep_byte = 0usize;
    for (position, instruction) in instructions.iter().enumerate() {
        let opcode = instruction.opcode;
        let executing = conditions.iter().all(|condition| *condition);
        if let Some(data) = &instruction.push {
            if executing && data.len() > 520 {
                return Err(ConsensusError::InvalidScript(
                    "tapscript push exceeds 520 bytes",
                ));
            }
            if executing {
                stack.push(data.clone());
            }
            check_stack_size(stack, &altstack)?;
            continue;
        }
        if (0x63..=0x68).contains(&opcode) {
            match opcode {
                0x63 | 0x64 => {
                    let parent_executing = conditions.iter().all(|condition| *condition);
                    if parent_executing {
                        let value = pop_stack(stack)?;
                        if sigversion == SigVersion::TapScript
                            && !value.is_empty()
                            && value.as_slice() != [1]
                        {
                            return Err(ConsensusError::InvalidScript(
                                "tapscript MINIMALIF violation",
                            ));
                        }
                        let value = cast_to_bool(&value);
                        conditions.push(if opcode == 0x64 { !value } else { value });
                    } else {
                        conditions.push(false);
                    }
                }
                0x67 => {
                    let parent_executing = conditions[..conditions.len().saturating_sub(1)]
                        .iter()
                        .all(|condition| *condition);
                    let current = conditions
                        .last_mut()
                        .ok_or(ConsensusError::InvalidScript("OP_ELSE without OP_IF"))?;
                    if parent_executing {
                        *current = !*current;
                    }
                }
                0x68 => {
                    conditions
                        .pop()
                        .ok_or(ConsensusError::InvalidScript("OP_ENDIF without OP_IF"))?;
                }
                _ => unreachable!(),
            }
            continue;
        }
        if !executing {
            continue;
        }
        match opcode {
            0x00 => stack.push(Vec::new()),
            0x4f => stack.push(vec![0x81]),
            0x51..=0x60 => stack.push(encode_script_num(i64::from(opcode - 0x50))),
            0x61 => {}
            0xb0 | 0xb3..=0xb9 => {}
            0x69 => {
                if !cast_to_bool(&pop_stack(stack)?) {
                    return Err(ConsensusError::InvalidScript("OP_VERIFY failed"));
                }
            }
            0x6a => return Err(ConsensusError::InvalidScript("OP_RETURN executed")),
            0x6b => altstack.push(pop_stack(stack)?),
            0x6c => stack.push(
                altstack
                    .pop()
                    .ok_or(ConsensusError::InvalidScript("altstack underflow"))?,
            ),
            0x6d => {
                pop_stack(stack)?;
                pop_stack(stack)?;
            }
            0x6e => {
                let a = peek_stack(stack, 2)?.clone();
                let b = peek_stack(stack, 1)?.clone();
                stack.push(a);
                stack.push(b);
            }
            0x6f => {
                let a = peek_stack(stack, 3)?.clone();
                let b = peek_stack(stack, 2)?.clone();
                let c = peek_stack(stack, 1)?.clone();
                stack.extend([a, b, c]);
            }
            0x70 => {
                let a = peek_stack(stack, 4)?.clone();
                let b = peek_stack(stack, 3)?.clone();
                stack.push(a);
                stack.push(b);
            }
            0x71 => {
                if stack.len() < 6 {
                    return Err(ConsensusError::InvalidScript("stack underflow"));
                }
                let n = stack.len();
                stack[n - 6..].rotate_left(2);
            }
            0x72 => {
                if stack.len() < 4 {
                    return Err(ConsensusError::InvalidScript("stack underflow"));
                }
                let n = stack.len();
                stack[n - 4..].rotate_left(2);
            }
            0x73 => {
                if cast_to_bool(peek_stack(stack, 1)?) {
                    stack.push(peek_stack(stack, 1)?.clone());
                }
            }
            0x74 => stack
                .push(encode_script_num(i64::try_from(stack.len()).map_err(
                    |_| ConsensusError::InvalidScript("stack size overflow"),
                )?)),
            0x75 => {
                pop_stack(stack)?;
            }
            0x76 => stack.push(peek_stack(stack, 1)?.clone()),
            0x77 => {
                let index = stack
                    .len()
                    .checked_sub(2)
                    .ok_or(ConsensusError::InvalidScript("stack underflow"))?;
                stack.remove(index);
            }
            0x78 => stack.push(peek_stack(stack, 2)?.clone()),
            0x79 | 0x7a => {
                let index = script_num(pop_stack(stack)?, 4)?;
                let depth = usize::try_from(index)
                    .map_err(|_| ConsensusError::InvalidScript("negative stack index"))?;
                if depth >= stack.len() {
                    return Err(ConsensusError::InvalidScript("stack index out of range"));
                }
                let at = stack.len() - 1 - depth;
                let value = if opcode == 0x79 {
                    stack[at].clone()
                } else {
                    stack.remove(at)
                };
                stack.push(value);
            }
            0x7b => {
                if stack.len() < 3 {
                    return Err(ConsensusError::InvalidScript("stack underflow"));
                }
                let at = stack.len() - 3;
                stack[at..].rotate_left(1);
            }
            0x7c => {
                let n = stack.len();
                if n < 2 {
                    return Err(ConsensusError::InvalidScript("stack underflow"));
                }
                stack.swap(n - 1, n - 2);
            }
            0x7d => {
                if stack.len() < 2 {
                    return Err(ConsensusError::InvalidScript("stack underflow"));
                }
                let top = peek_stack(stack, 1)?.clone();
                let at = stack.len() - 2;
                stack.insert(at, top);
            }
            0x82 => {
                let length = stack
                    .last()
                    .ok_or(ConsensusError::InvalidScript("stack underflow"))?
                    .len();
                stack.push(encode_script_num(length as i64));
            }
            0x87 | 0x88 => {
                let right = pop_stack(stack)?;
                let left = pop_stack(stack)?;
                let equal = left == right;
                if opcode == 0x88 {
                    if !equal {
                        return Err(ConsensusError::InvalidScript("OP_EQUALVERIFY failed"));
                    }
                } else {
                    stack.push(bool_item(equal));
                }
            }
            0x8b..=0x92 => execute_unary_numeric(opcode, stack)?,
            0x93..=0xa5 => execute_binary_numeric(opcode, stack)?,
            0xa6 => {
                let v = pop_stack(stack)?;
                stack.push(Ripemd160::digest(v).to_vec());
            }
            0xa7 => {
                let v = pop_stack(stack)?;
                stack.push(sha1(&v).to_vec());
            }
            0xa8 => {
                let v = pop_stack(stack)?;
                stack.push(sha256(&v).to_vec());
            }
            0xa9 => {
                let v = pop_stack(stack)?;
                stack.push(hash160(&v).to_vec());
            }
            0xaa => {
                let v = pop_stack(stack)?;
                stack.push(sha256d(&v).0.to_vec());
            }
            0xab => {
                last_codesep_byte = instruction.end;
                last_codesep_position = u32::try_from(position)
                    .map_err(|_| ConsensusError::InvalidScript("opcode position overflow"))?;
            }
            0xac | 0xad => {
                let public_key = pop_stack(stack)?;
                let signature = pop_stack(stack)?;
                let valid = if tapscript {
                    check_tapscript_signature(
                        tx,
                        input_index,
                        prevouts,
                        &public_key,
                        &signature,
                        annex,
                        tapleaf_hash
                            .ok_or(ConsensusError::InvalidScript("missing Taproot leaf hash"))?,
                        last_codesep_position,
                        budget,
                    )?
                } else {
                    check_ecdsa_signature(
                        tx,
                        input_index,
                        prevouts,
                        script,
                        last_codesep_byte,
                        &signature,
                        &public_key,
                        std::slice::from_ref(&signature.as_slice()),
                        sigversion,
                        rules,
                    )?
                };
                if opcode == 0xad {
                    if !valid {
                        return Err(ConsensusError::InvalidScript("OP_CHECKSIGVERIFY failed"));
                    }
                } else {
                    stack.push(bool_item(valid));
                }
            }
            0xae | 0xaf => {
                if tapscript {
                    return Err(ConsensusError::InvalidScript(
                        "CHECKMULTISIG is disabled in tapscript",
                    ));
                }
                execute_checkmultisig(
                    tx,
                    input_index,
                    prevouts,
                    script,
                    last_codesep_byte,
                    sigversion,
                    stack,
                    &mut op_count,
                    rules,
                )?;
                if opcode == 0xaf && !cast_to_bool(&pop_stack(stack)?) {
                    return Err(ConsensusError::InvalidScript(
                        "OP_CHECKMULTISIGVERIFY failed",
                    ));
                }
            }
            0xb1 if rules.bip65 => check_lock_time(peek_stack(stack, 1)?, tx, input_index)?,
            0xb2 if rules.csv => check_sequence(peek_stack(stack, 1)?, tx, input_index)?,
            0xb1 | 0xb2 => {}
            0xba => {
                if !tapscript {
                    return Err(ConsensusError::InvalidScript("unknown script opcode"));
                }
                let public_key = pop_stack(stack)?;
                let value = script_num(pop_stack(stack)?, 4)?;
                let signature = pop_stack(stack)?;
                let valid = check_tapscript_signature(
                    tx,
                    input_index,
                    prevouts,
                    &public_key,
                    &signature,
                    annex,
                    tapleaf_hash
                        .ok_or(ConsensusError::InvalidScript("missing Taproot leaf hash"))?,
                    last_codesep_position,
                    budget,
                )?;
                let next = value
                    .checked_add(i64::from(valid))
                    .ok_or(ConsensusError::InvalidScript("CHECKSIGADD overflow"))?;
                stack.push(encode_script_num(next));
            }
            _ => {
                return Err(ConsensusError::InvalidScript(
                    "unknown or disabled tapscript opcode",
                ));
            }
        }
        check_stack_size(stack, &altstack)?;
    }
    if !conditions.is_empty() {
        return Err(ConsensusError::InvalidScript("unbalanced conditional"));
    }
    Ok(false)
}

#[allow(clippy::too_many_arguments)]
fn check_tapscript_signature(
    tx: &Transaction,
    input_index: usize,
    prevouts: &[Coin],
    public_key: &[u8],
    signature: &[u8],
    annex: Option<&[u8]>,
    tapleaf_hash: [u8; 32],
    codesep_position: u32,
    budget: &mut usize,
) -> Result<bool, ConsensusError> {
    if public_key.is_empty() {
        return Err(ConsensusError::InvalidScript("empty tapscript public key"));
    }
    if signature.is_empty() {
        return Ok(false);
    }
    *budget = budget.checked_sub(50).ok_or(ConsensusError::InvalidScript(
        "tapscript sigops budget exhausted",
    ))?;
    // BIP342 leaves non-32-byte public key types for future upgrades. The
    // nonempty signature still consumes budget, but this version treats the
    // key type as valid without interpreting its signature.
    if public_key.len() != 32 {
        return Ok(true);
    }
    let (signature_bytes, hash_type) = match signature.len() {
        64 => (signature, 0),
        65 if signature[64] != 0 => (&signature[..64], signature[64]),
        _ => {
            return Err(ConsensusError::InvalidScript(
                "invalid tapscript signature length",
            ));
        }
    };
    verify_taproot_signature(
        tx,
        input_index,
        prevouts,
        public_key,
        signature_bytes,
        hash_type,
        annex,
        Some(tapleaf_hash),
        codesep_position,
    )?;
    Ok(true)
}

#[allow(clippy::too_many_arguments)]
fn check_ecdsa_signature(
    tx: &Transaction,
    input_index: usize,
    prevouts: &[Coin],
    script: &[u8],
    last_codesep_byte: usize,
    signature: &[u8],
    public_key: &[u8],
    signatures_to_delete: &[&[u8]],
    sigversion: SigVersion,
    rules: ScriptRules,
) -> Result<bool, ConsensusError> {
    if matches!(sigversion, SigVersion::WitnessV0) && public_key.len() != 33 {
        return Err(ConsensusError::InvalidScript(
            "witness-v0 public keys must be compressed",
        ));
    }
    let start = last_codesep_byte.min(script.len());
    let script_code = match sigversion {
        SigVersion::Legacy => legacy_script_code(&script[start..], signatures_to_delete)?,
        SigVersion::WitnessV0 => script[start..].to_vec(),
        SigVersion::TapScript => return Err(ConsensusError::UnsupportedValidation),
    };
    let hash_type = signature.last().copied().unwrap_or(0);
    let sighash = match sigversion {
        SigVersion::Legacy => legacy_sighash(tx, input_index, &script_code, hash_type)?,
        SigVersion::WitnessV0 => bip143_sighash(
            tx,
            input_index,
            &script_code,
            prevouts
                .get(input_index)
                .ok_or(ConsensusError::InvalidTransaction("missing spent output"))?
                .value_sats,
            hash_type,
        )?,
        SigVersion::TapScript => return Err(ConsensusError::UnsupportedValidation),
    };
    let strict_der = rules.bip66 || matches!(sigversion, SigVersion::WitnessV0);
    verify_ecdsa_with_rules(public_key, signature, &sighash, rules, strict_der)
}

fn legacy_script_code(script: &[u8], signatures: &[&[u8]]) -> Result<Vec<u8>, ConsensusError> {
    let needles: Vec<Vec<u8>> = signatures
        .iter()
        .map(|signature| encode_push(signature))
        .collect();
    let instructions = parse_script(script, false)?.ok_or(ConsensusError::InvalidScript(
        "unexpected tapscript success opcode",
    ))?;
    let mut result = Vec::with_capacity(script.len());
    for instruction in instructions {
        let encoded = &script[instruction.start..instruction.end];
        if needles.iter().any(|needle| encoded.starts_with(needle)) {
            continue;
        }
        if instruction.opcode != 0xab {
            result.extend_from_slice(encoded);
        }
    }
    Ok(result)
}

fn encode_push(data: &[u8]) -> Vec<u8> {
    let mut encoded = Vec::with_capacity(data.len() + 5);
    match data.len() {
        0 => {
            encoded.push(0);
            return encoded;
        }
        1 if data[0] == 0 => {
            encoded.push(0);
            return encoded;
        }
        1 if data[0] == 0x81 => {
            encoded.push(0x4f);
            return encoded;
        }
        1 if (1..=16).contains(&data[0]) => {
            encoded.push(0x50 + data[0]);
            return encoded;
        }
        1..=75 => encoded.push(data.len() as u8),
        76..=0xff => {
            encoded.extend_from_slice(&[0x4c, data.len() as u8]);
        }
        0x100..=0xffff => {
            encoded.push(0x4d);
            encoded.extend_from_slice(&(data.len() as u16).to_le_bytes());
        }
        _ => {
            encoded.push(0x4e);
            encoded.extend_from_slice(&(data.len() as u32).to_le_bytes());
        }
    }
    encoded.extend_from_slice(data);
    encoded
}

/// Removes the first BIP325 signet solution push from a witness commitment
/// script and returns the pushed solution bytes. Other script pushes retain
/// Core's canonical re-encoding behavior.
pub(crate) fn strip_signet_solution(
    script: &[u8],
) -> Result<(Vec<u8>, Option<Vec<u8>>), ConsensusError> {
    const SIGNET_HEADER: [u8; 4] = [0xec, 0xc7, 0xda, 0xa2];
    let instructions = parse_script(script, false)?.ok_or(ConsensusError::InvalidBlock(
        "invalid signet witness commitment script",
    ))?;
    let mut found = None;
    let mut replacement = Vec::with_capacity(script.len());
    for instruction in instructions {
        if let Some(data) = instruction.push {
            if found.is_none()
                && data.len() > SIGNET_HEADER.len()
                && data.starts_with(&SIGNET_HEADER)
            {
                found = Some(data[SIGNET_HEADER.len()..].to_vec());
                replacement.extend_from_slice(&encode_push(&SIGNET_HEADER));
            } else {
                replacement.extend_from_slice(&encode_push(&data));
            }
        } else {
            replacement.extend_from_slice(&script[instruction.start..instruction.end]);
        }
    }
    Ok((replacement, found))
}

#[allow(clippy::too_many_arguments)]
fn execute_checkmultisig(
    tx: &Transaction,
    input_index: usize,
    prevouts: &[Coin],
    script: &[u8],
    last_codesep_byte: usize,
    sigversion: SigVersion,
    stack: &mut Vec<Vec<u8>>,
    op_count: &mut usize,
    rules: ScriptRules,
) -> Result<(), ConsensusError> {
    let key_count = script_num(pop_stack(stack)?, 4)?;
    if !(0..=20).contains(&key_count) {
        return Err(ConsensusError::InvalidScript(
            "invalid CHECKMULTISIG key count",
        ));
    }
    let key_count = usize::try_from(key_count)
        .map_err(|_| ConsensusError::InvalidScript("invalid CHECKMULTISIG key count"))?;
    *op_count = op_count
        .checked_add(key_count)
        .ok_or(ConsensusError::InvalidScript(
            "script opcode count overflow",
        ))?;
    if *op_count > 201 {
        return Err(ConsensusError::InvalidScript(
            "script opcode limit exceeded",
        ));
    }
    let mut public_keys = Vec::with_capacity(key_count);
    for _ in 0..key_count {
        public_keys.push(pop_stack(stack)?);
    }
    public_keys.reverse();
    let signature_count = script_num(pop_stack(stack)?, 4)?;
    if signature_count < 0 || signature_count > key_count as i64 {
        return Err(ConsensusError::InvalidScript(
            "invalid CHECKMULTISIG signature count",
        ));
    }
    let signature_count = usize::try_from(signature_count)
        .map_err(|_| ConsensusError::InvalidScript("invalid CHECKMULTISIG signature count"))?;
    let mut signatures = Vec::with_capacity(signature_count);
    for _ in 0..signature_count {
        signatures.push(pop_stack(stack)?);
    }
    signatures.reverse();
    let signatures_to_delete: Vec<&[u8]> = signatures.iter().map(Vec::as_slice).collect();
    let dummy = pop_stack(stack)?;
    if rules.segwit && !dummy.is_empty() {
        return Err(ConsensusError::InvalidScript(
            "CHECKMULTISIG dummy must be empty",
        ));
    }

    let mut signature_index = 0usize;
    let mut key_index = 0usize;
    while signature_index < signatures.len() {
        if signatures.len() - signature_index > public_keys.len() - key_index {
            stack.push(bool_item(false));
            return Ok(());
        }
        if check_ecdsa_signature(
            tx,
            input_index,
            prevouts,
            script,
            last_codesep_byte,
            &signatures[signature_index],
            &public_keys[key_index],
            &signatures_to_delete,
            sigversion,
            rules,
        )? {
            signature_index += 1;
        }
        key_index += 1;
    }
    stack.push(bool_item(true));
    Ok(())
}

fn is_disabled_opcode(opcode: u8) -> bool {
    matches!(
        opcode,
        0x65 | 0x66 | 0x7e..=0x81 | 0x83..=0x86 | 0x8d..=0x8e | 0x95..=0x99
    )
}

fn pop_stack(stack: &mut Vec<Vec<u8>>) -> Result<Vec<u8>, ConsensusError> {
    stack
        .pop()
        .ok_or(ConsensusError::InvalidScript("stack underflow"))
}

fn peek_stack(stack: &[Vec<u8>], depth: usize) -> Result<&Vec<u8>, ConsensusError> {
    stack
        .len()
        .checked_sub(depth)
        .and_then(|index| stack.get(index))
        .ok_or(ConsensusError::InvalidScript("stack underflow"))
}

fn check_stack_size(stack: &[Vec<u8>], altstack: &[Vec<u8>]) -> Result<(), ConsensusError> {
    if stack.len().saturating_add(altstack.len()) > 1_000 {
        return Err(ConsensusError::InvalidScript(
            "script stack exceeds 1,000 items",
        ));
    }
    Ok(())
}

fn cast_to_bool(value: &[u8]) -> bool {
    value
        .iter()
        .enumerate()
        .any(|(index, byte)| *byte != 0 && !(index + 1 == value.len() && *byte == 0x80))
}

fn bool_item(value: bool) -> Vec<u8> {
    if value { vec![1] } else { Vec::new() }
}

fn script_num(value: impl AsRef<[u8]>, max_size: usize) -> Result<i64, ConsensusError> {
    let value = value.as_ref();
    if value.len() > max_size {
        return Err(ConsensusError::InvalidScript(
            "script number exceeds size limit",
        ));
    }
    Ok(decode_script_num(value))
}

fn encode_script_num(value: i64) -> Vec<u8> {
    if value == 0 {
        return Vec::new();
    }
    let negative = value < 0;
    let mut magnitude = value.unsigned_abs();
    let mut encoded = Vec::new();
    while magnitude > 0 {
        encoded.push(magnitude as u8);
        magnitude >>= 8;
    }
    if encoded.last().is_some_and(|byte| byte & 0x80 != 0) {
        encoded.push(if negative { 0x80 } else { 0 });
    } else if negative && let Some(last) = encoded.last_mut() {
        *last |= 0x80;
    }
    encoded
}

fn execute_unary_numeric(opcode: u8, stack: &mut Vec<Vec<u8>>) -> Result<(), ConsensusError> {
    let value = script_num(pop_stack(stack)?, 4)?;
    let result = match opcode {
        0x8b => value.checked_add(1),
        0x8c => value.checked_sub(1),
        0x8f => value.checked_neg(),
        0x90 => Some(value.abs()),
        0x91 => Some(i64::from(value == 0)),
        0x92 => Some(i64::from(value != 0)),
        _ => return Err(ConsensusError::UnsupportedValidation),
    }
    .ok_or(ConsensusError::InvalidScript("script number overflow"))?;
    stack.push(encode_script_num(result));
    Ok(())
}

fn execute_binary_numeric(opcode: u8, stack: &mut Vec<Vec<u8>>) -> Result<(), ConsensusError> {
    if opcode == 0x87 || opcode == 0x88 {
        let right = pop_stack(stack)?;
        let left = pop_stack(stack)?;
        let equal = left == right;
        if opcode == 0x88 {
            if !equal {
                return Err(ConsensusError::InvalidScript("OP_EQUALVERIFY failed"));
            }
        } else {
            stack.push(bool_item(equal));
        }
        return Ok(());
    }
    if opcode == 0xa5 {
        let max = script_num(pop_stack(stack)?, 4)?;
        let min = script_num(pop_stack(stack)?, 4)?;
        let value = script_num(pop_stack(stack)?, 4)?;
        stack.push(bool_item(value >= min && value < max));
        return Ok(());
    }
    let right = script_num(pop_stack(stack)?, 4)?;
    let left = script_num(pop_stack(stack)?, 4)?;
    let result = match opcode {
        0x93 => left.checked_add(right),
        0x94 => left.checked_sub(right),
        0x9a => Some(i64::from(left != 0 && right != 0)),
        0x9b => Some(i64::from(left != 0 || right != 0)),
        0x9c | 0x9d => {
            let equal = left == right;
            if opcode == 0x9d {
                if !equal {
                    return Err(ConsensusError::InvalidScript("OP_NUMEQUALVERIFY failed"));
                }
                None
            } else {
                Some(i64::from(equal))
            }
        }
        0x9e => Some(i64::from(left != right)),
        0x9f => Some(i64::from(left < right)),
        0xa0 => Some(i64::from(left > right)),
        0xa1 => Some(i64::from(left <= right)),
        0xa2 => Some(i64::from(left >= right)),
        0xa3 => Some(left.min(right)),
        0xa4 => Some(left.max(right)),
        _ => return Err(ConsensusError::UnsupportedValidation),
    };
    if let Some(result) = result {
        stack.push(encode_script_num(result));
    }
    Ok(())
}

fn check_lock_time(
    value: &[u8],
    tx: &Transaction,
    input_index: usize,
) -> Result<(), ConsensusError> {
    const LOCKTIME_THRESHOLD: i64 = 500_000_000;
    let required = script_num(value, 5)?;
    if required < 0
        || (required < LOCKTIME_THRESHOLD) != (i64::from(tx.lock_time) < LOCKTIME_THRESHOLD)
        || required > i64::from(tx.lock_time)
        || tx.inputs[input_index].sequence == u32::MAX
    {
        return Err(ConsensusError::InvalidScript(
            "OP_CHECKLOCKTIMEVERIFY failed",
        ));
    }
    Ok(())
}

fn check_sequence(
    value: &[u8],
    tx: &Transaction,
    input_index: usize,
) -> Result<(), ConsensusError> {
    const DISABLE_FLAG: u32 = 1 << 31;
    const TYPE_FLAG: u32 = 1 << 22;
    const MASK: u32 = 0x0000_ffff;
    let required = script_num(value, 5)?;
    if required < 0 {
        return Err(ConsensusError::InvalidScript(
            "invalid OP_CHECKSEQUENCEVERIFY operand",
        ));
    }
    let required = required as u32;
    if required & DISABLE_FLAG != 0 {
        return Ok(());
    }
    let sequence = tx.inputs[input_index].sequence;
    if tx.version < 2
        || sequence & DISABLE_FLAG != 0
        || (required & TYPE_FLAG) != (sequence & TYPE_FLAG)
        || (required & MASK) > (sequence & MASK)
    {
        return Err(ConsensusError::InvalidScript(
            "OP_CHECKSEQUENCEVERIFY failed",
        ));
    }
    Ok(())
}

fn parse_push_only(script: &[u8]) -> Result<Vec<Vec<u8>>, ConsensusError> {
    let mut items = Vec::new();
    let mut offset = 0usize;
    while offset < script.len() {
        let opcode = script[offset];
        offset += 1;
        let length = match opcode {
            0x00 => {
                items.push(Vec::new());
                continue;
            }
            0x01..=0x4b => usize::from(opcode),
            0x4c => {
                let length = *script
                    .get(offset)
                    .ok_or(ConsensusError::InvalidScript("truncated PUSHDATA1"))?;
                offset += 1;
                usize::from(length)
            }
            0x4d => {
                let bytes = script
                    .get(offset..offset + 2)
                    .ok_or(ConsensusError::InvalidScript("truncated PUSHDATA2"))?;
                offset += 2;
                usize::from(u16::from_le_bytes([bytes[0], bytes[1]]))
            }
            0x4e => {
                let bytes = script
                    .get(offset..offset + 4)
                    .ok_or(ConsensusError::InvalidScript("truncated PUSHDATA4"))?;
                offset += 4;
                usize::try_from(u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]))
                    .map_err(|_| ConsensusError::InvalidScript("push length overflow"))?
            }
            0x4f => {
                items.push(vec![0x81]);
                continue;
            }
            0x51..=0x60 => {
                items.push(vec![opcode - 0x50]);
                continue;
            }
            _ => return Err(ConsensusError::InvalidScript("scriptSig is not push-only")),
        };
        let end = offset
            .checked_add(length)
            .ok_or(ConsensusError::InvalidScript("push length overflow"))?;
        let value = script
            .get(offset..end)
            .ok_or(ConsensusError::InvalidScript("truncated script push"))?;
        if value.len() > 520 {
            return Err(ConsensusError::InvalidScript(
                "script push exceeds 520 bytes",
            ));
        }
        items.push(value.to_vec());
        offset = end;
    }
    Ok(items)
}

fn is_p2pkh(script: &[u8]) -> bool {
    script.len() == 25 && script[..3] == [0x76, 0xa9, 0x14] && script[23..] == [0x88, 0xac]
}

fn is_p2sh(script: &[u8]) -> bool {
    script.len() == 23 && script[..2] == [0xa9, 0x14] && script[22] == 0x87
}

fn witness_program(script: &[u8]) -> Option<(u8, &[u8])> {
    if !(4..=42).contains(&script.len()) {
        return None;
    }
    let version = match script[0] {
        0x00 => 0,
        0x51..=0x60 => script[0] - 0x50,
        _ => return None,
    };
    let length = usize::from(script[1]);
    if !(2..=40).contains(&length) || length + 2 != script.len() {
        return None;
    }
    Some((version, &script[2..]))
}

fn verify_ecdsa_with_rules(
    public_key: &[u8],
    signature: &[u8],
    message: &[u8; 32],
    rules: ScriptRules,
    strict_der: bool,
) -> Result<bool, ConsensusError> {
    if signature.is_empty() {
        return Ok(false);
    }
    let Some(der_signature) = signature.get(..signature.len() - 1) else {
        return Ok(false);
    };
    if !is_strict_der_signature(der_signature) {
        if !strict_der && !rules.bip66 {
            return Err(ConsensusError::UnsupportedValidation);
        }
        return Ok(false);
    }
    let Ok(mut signature) = EcdsaSignature::from_der(der_signature) else {
        return Ok(false);
    };
    signature = signature.normalize_s();
    let Ok(public_key) = EcdsaVerifyingKey::from_sec1_bytes(public_key) else {
        return Ok(false);
    };
    Ok(public_key.verify_prehash(message, &signature).is_ok())
}

fn is_strict_der_signature(sig: &[u8]) -> bool {
    if sig.len() < 8 || sig.len() > 72 || sig[0] != 0x30 || usize::from(sig[1]) != sig.len() - 2 {
        return false;
    }
    if sig[2] != 0x02 {
        return false;
    }
    let len_r = usize::from(sig[3]);
    if len_r == 0 || 5usize.checked_add(len_r).is_none_or(|end| end >= sig.len()) {
        return false;
    }
    let first_r = sig[4];
    if first_r & 0x80 != 0 || (len_r > 1 && first_r == 0 && sig[5] & 0x80 == 0) {
        return false;
    }
    let s_type_offset = 4 + len_r;
    if sig[s_type_offset] != 0x02 {
        return false;
    }
    let len_s = usize::from(sig[s_type_offset + 1]);
    if len_s == 0 || len_r + len_s + 6 != sig.len() {
        return false;
    }
    let first_s = sig[s_type_offset + 2];
    !(first_s & 0x80 != 0 || (len_s > 1 && first_s == 0 && sig[s_type_offset + 3] & 0x80 == 0))
}

fn legacy_sighash(
    tx: &Transaction,
    input_index: usize,
    script_code: &[u8],
    hash_type: u8,
) -> Result<[u8; 32], ConsensusError> {
    let base_type = hash_type & 0x1f;
    if base_type == 3 && input_index >= tx.outputs.len() {
        let mut one = [0u8; 32];
        one[0] = 1;
        return Ok(one);
    }
    let anyone_can_pay = hash_type & 0x80 != 0;
    let mut preimage = Vec::new();
    preimage.extend_from_slice(&(tx.version as u32).to_le_bytes());
    let input_count = if anyone_can_pay { 1 } else { tx.inputs.len() };
    put_compact_size(input_count as u64, &mut preimage);
    for (index, input) in tx.inputs.iter().enumerate() {
        if anyone_can_pay && index != input_index {
            continue;
        }
        put_outpoint(input, &mut preimage);
        if index == input_index {
            put_varbytes(script_code, &mut preimage);
        } else {
            preimage.push(0);
        }
        let sequence = if index != input_index && matches!(base_type, 2 | 3) {
            0
        } else {
            input.sequence
        };
        preimage.extend_from_slice(&sequence.to_le_bytes());
    }
    match base_type {
        2 => put_compact_size(0, &mut preimage),
        3 => {
            put_compact_size((input_index + 1) as u64, &mut preimage);
            for _ in 0..input_index {
                preimage.extend_from_slice(&u64::MAX.to_le_bytes());
                preimage.push(0);
            }
            put_output(&tx.outputs[input_index], &mut preimage);
        }
        _ => {
            put_compact_size(tx.outputs.len() as u64, &mut preimage);
            for output in &tx.outputs {
                put_output(output, &mut preimage);
            }
        }
    }
    preimage.extend_from_slice(&tx.lock_time.to_le_bytes());
    preimage.extend_from_slice(&u32::from(hash_type).to_le_bytes());
    Ok(sha256d(&preimage).0)
}

fn bip143_sighash(
    tx: &Transaction,
    input_index: usize,
    script_code: &[u8],
    amount: u64,
    hash_type: u8,
) -> Result<[u8; 32], ConsensusError> {
    let input = tx
        .inputs
        .get(input_index)
        .ok_or(ConsensusError::InvalidTransaction(
            "input index out of range",
        ))?;
    let base_type = hash_type & 0x1f;
    let anyone_can_pay = hash_type & 0x80 != 0;
    let zero = [0u8; 32];
    let hash_prevouts = if anyone_can_pay {
        zero
    } else {
        let mut bytes = Vec::with_capacity(tx.inputs.len() * 36);
        for input in &tx.inputs {
            put_outpoint(input, &mut bytes);
        }
        sha256d(&bytes).0
    };
    let hash_sequence = if anyone_can_pay || matches!(base_type, 2 | 3) {
        zero
    } else {
        let mut bytes = Vec::with_capacity(tx.inputs.len() * 4);
        for input in &tx.inputs {
            bytes.extend_from_slice(&input.sequence.to_le_bytes());
        }
        sha256d(&bytes).0
    };
    let hash_outputs = match base_type {
        2 => zero,
        3 if input_index < tx.outputs.len() => {
            let mut bytes = Vec::new();
            put_output(&tx.outputs[input_index], &mut bytes);
            sha256d(&bytes).0
        }
        3 => zero,
        _ => {
            let mut bytes = Vec::new();
            for output in &tx.outputs {
                put_output(output, &mut bytes);
            }
            sha256d(&bytes).0
        }
    };
    let mut preimage = Vec::new();
    preimage.extend_from_slice(&(tx.version as u32).to_le_bytes());
    preimage.extend_from_slice(&hash_prevouts);
    preimage.extend_from_slice(&hash_sequence);
    put_outpoint(input, &mut preimage);
    put_varbytes(script_code, &mut preimage);
    preimage.extend_from_slice(&amount.to_le_bytes());
    preimage.extend_from_slice(&input.sequence.to_le_bytes());
    preimage.extend_from_slice(&hash_outputs);
    preimage.extend_from_slice(&tx.lock_time.to_le_bytes());
    preimage.extend_from_slice(&u32::from(hash_type).to_le_bytes());
    Ok(sha256d(&preimage).0)
}

#[cfg(test)]
fn taproot_keypath_sighash(
    tx: &Transaction,
    input_index: usize,
    prevouts: &[Coin],
    hash_type: u8,
    annex: Option<&[u8]>,
) -> Result<[u8; 32], ConsensusError> {
    taproot_sighash(tx, input_index, prevouts, hash_type, annex, None, u32::MAX)
}

fn taproot_sighash(
    tx: &Transaction,
    input_index: usize,
    prevouts: &[Coin],
    hash_type: u8,
    annex: Option<&[u8]>,
    tapleaf_hash: Option<[u8; 32]>,
    codesep_position: u32,
) -> Result<[u8; 32], ConsensusError> {
    if prevouts.len() != tx.inputs.len() || input_index >= tx.inputs.len() {
        return Err(ConsensusError::InvalidTransaction(
            "Taproot sighash missing input context",
        ));
    }
    if !matches!(hash_type, 0 | 1 | 2 | 3 | 0x81 | 0x82 | 0x83) {
        return Err(ConsensusError::InvalidScript(
            "invalid Taproot sighash type",
        ));
    }
    let base_type = if hash_type == 0 { 1 } else { hash_type & 3 };
    let anyone_can_pay = hash_type & 0x80 != 0;
    if base_type == 3 && input_index >= tx.outputs.len() {
        return Err(ConsensusError::InvalidScript(
            "SIGHASH_SINGLE has no corresponding output",
        ));
    }

    let mut message = Vec::new();
    message.push(hash_type);
    message.extend_from_slice(&(tx.version as u32).to_le_bytes());
    message.extend_from_slice(&tx.lock_time.to_le_bytes());
    if !anyone_can_pay {
        let mut outpoints = Vec::with_capacity(tx.inputs.len() * 36);
        let mut amounts = Vec::with_capacity(tx.inputs.len() * 8);
        let mut scripts = Vec::new();
        let mut sequences = Vec::with_capacity(tx.inputs.len() * 4);
        for (input, coin) in tx.inputs.iter().zip(prevouts) {
            put_outpoint(input, &mut outpoints);
            amounts.extend_from_slice(&coin.value_sats.to_le_bytes());
            put_varbytes(&coin.script_pubkey, &mut scripts);
            sequences.extend_from_slice(&input.sequence.to_le_bytes());
        }
        message.extend_from_slice(&sha256(&outpoints));
        message.extend_from_slice(&sha256(&amounts));
        message.extend_from_slice(&sha256(&scripts));
        message.extend_from_slice(&sha256(&sequences));
    }
    if !matches!(base_type, 2 | 3) {
        let mut outputs = Vec::new();
        for output in &tx.outputs {
            put_output(output, &mut outputs);
        }
        message.extend_from_slice(&sha256(&outputs));
    }
    let ext_flag = u8::from(tapleaf_hash.is_some());
    message.push(ext_flag * 2 + u8::from(annex.is_some()));
    if anyone_can_pay {
        let input = &tx.inputs[input_index];
        let coin = &prevouts[input_index];
        put_outpoint(input, &mut message);
        message.extend_from_slice(&coin.value_sats.to_le_bytes());
        put_varbytes(&coin.script_pubkey, &mut message);
        message.extend_from_slice(&input.sequence.to_le_bytes());
    } else {
        message.extend_from_slice(&(input_index as u32).to_le_bytes());
    }
    if let Some(annex) = annex {
        let mut encoded_annex = Vec::with_capacity(annex.len() + 9);
        put_varbytes(annex, &mut encoded_annex);
        message.extend_from_slice(&sha256(&encoded_annex));
    }
    if base_type == 3 {
        let mut output = Vec::new();
        put_output(&tx.outputs[input_index], &mut output);
        message.extend_from_slice(&sha256(&output));
    }
    if let Some(tapleaf_hash) = tapleaf_hash {
        message.extend_from_slice(&tapleaf_hash);
        message.push(0); // tapscript key_version
        message.extend_from_slice(&codesep_position.to_le_bytes());
    }
    let mut epoch_message = Vec::with_capacity(message.len() + 1);
    epoch_message.push(0); // BIP341 epoch
    epoch_message.extend_from_slice(&message);
    Ok(tagged_hash(b"TapSighash", &epoch_message))
}

fn sha256(bytes: &[u8]) -> [u8; 32] {
    Sha256::digest(bytes).into()
}

fn hash160(bytes: &[u8]) -> [u8; 20] {
    Ripemd160::digest(Sha256::digest(bytes)).into()
}

#[allow(dead_code)]
fn hash256(bytes: &[u8]) -> [u8; 32] {
    sha256d(bytes).0
}

#[allow(dead_code)]
fn sha1(bytes: &[u8]) -> [u8; 20] {
    Sha1::digest(bytes).into()
}

fn tagged_hash(tag: &[u8], bytes: &[u8]) -> [u8; 32] {
    let tag_hash = sha256(tag);
    let mut hasher = Sha256::new();
    hasher.update(tag_hash);
    hasher.update(tag_hash);
    hasher.update(bytes);
    hasher.finalize().into()
}

fn put_outpoint(input: &TxInput, out: &mut Vec<u8>) {
    out.extend_from_slice(&input.previous_output.txid.0.0);
    out.extend_from_slice(&input.previous_output.vout.to_le_bytes());
}

fn put_output(output: &chain::TxOutput, out: &mut Vec<u8>) {
    out.extend_from_slice(&output.value_sats.to_le_bytes());
    put_varbytes(&output.script_pubkey, out);
}

fn put_varbytes(bytes: &[u8], out: &mut Vec<u8>) {
    put_compact_size(bytes.len() as u64, out);
    out.extend_from_slice(bytes);
}

fn put_compact_size(value: u64, out: &mut Vec<u8>) {
    match value {
        0..=0xfc => out.push(value as u8),
        0xfd..=0xffff => {
            out.push(0xfd);
            out.extend_from_slice(&(value as u16).to_le_bytes());
        }
        0x1_0000..=0xffff_ffff => {
            out.push(0xfe);
            out.extend_from_slice(&(value as u32).to_le_bytes());
        }
        _ => {
            out.push(0xff);
            out.extend_from_slice(&value.to_le_bytes());
        }
    }
}

fn compact_size_len(value: u64) -> usize {
    match value {
        0..=0xfc => 1,
        0xfd..=0xffff => 3,
        0x1_0000..=0xffff_ffff => 5,
        _ => 9,
    }
}

#[cfg(test)]
mod tests {
    use k256::{
        ecdsa::{SigningKey as EcdsaSigningKey, signature::hazmat::PrehashSigner},
        schnorr::SigningKey as SchnorrSigningKey,
    };

    use super::*;

    fn spend_tapscript(script: &[u8], initial_stack: &[Vec<u8>]) -> Result<(), ConsensusError> {
        let internal_key = SchnorrSigningKey::from_slice(&[8; 32])
            .map_err(|_| ConsensusError::InvalidScript("invalid test key"))?;
        let leaf = tapleaf(script, 0xc0);
        let (output_key, control) = tweaked_output(&internal_key, leaf, 0xc0);
        let mut script_pubkey = vec![0x51, 0x20];
        script_pubkey.extend_from_slice(&output_key);
        let coin = Coin {
            value_sats: 100_000,
            script_pubkey,
            creation_height: 1,
            is_coinbase: false,
        };
        let mut witness = initial_stack.to_vec();
        witness.push(script.to_vec());
        witness.push(control);
        let tx = Transaction::parse(&raw_transaction(&[], Some(&witness))).unwrap();
        verify_input(&tx, 0, &[coin]).map(|_| ())
    }

    #[test]
    fn mainnet_buried_script_rules_activate_at_core_heights() {
        let tx = Transaction::parse(&raw_transaction(&[], None)).unwrap();
        let cltv = [0x51, 0xb1, 0x75, 0x51]; // OP_1 CLTV DROP TRUE
        let csv = [0x51, 0xb2, 0x75, 0x51]; // OP_1 CSV DROP TRUE

        let run = |script: &[u8], rules: ScriptRules| {
            let mut stack = Vec::new();
            let mut budget = usize::MAX;
            execute_script(
                &tx,
                0,
                &[],
                script,
                &mut stack,
                SigVersion::Legacy,
                rules,
                None,
                None,
                &mut budget,
                None,
            )?;
            Ok::<bool, ConsensusError>(stack.last().is_some_and(|value| cast_to_bool(value)))
        };

        let before_cltv = ScriptRules::for_context(&ConsensusContext::test_only_for_rules(
            harbor_net::Profile::Mainnet,
            388_380,
            0,
        ));
        let after_cltv = ScriptRules::for_context(&ConsensusContext::test_only_for_rules(
            harbor_net::Profile::Mainnet,
            388_381,
            0,
        ));
        assert!(run(&cltv, before_cltv).unwrap());
        assert!(run(&cltv, after_cltv).is_err());

        let before_csv = ScriptRules::for_context(&ConsensusContext::test_only_for_rules(
            harbor_net::Profile::Mainnet,
            419_327,
            0,
        ));
        let after_csv = ScriptRules::for_context(&ConsensusContext::test_only_for_rules(
            harbor_net::Profile::Mainnet,
            419_328,
            0,
        ));
        assert!(run(&csv, before_csv).unwrap());
        assert!(run(&csv, after_csv).is_err());
    }

    #[test]
    fn segwit_and_taproot_are_height_gated_on_mainnet() {
        let mut p2wpkh_script = vec![0x00, 0x14];
        p2wpkh_script.extend_from_slice(&[7; 20]);
        let p2wpkh = Coin {
            value_sats: 1,
            script_pubkey: p2wpkh_script,
            creation_height: 1,
            is_coinbase: false,
        };
        let legacy_tx = Transaction::parse(&raw_transaction(&[], None)).unwrap();
        let before_segwit =
            ConsensusContext::test_only_for_rules(harbor_net::Profile::Mainnet, 481_823, 0);
        let after_segwit =
            ConsensusContext::test_only_for_rules(harbor_net::Profile::Mainnet, 481_824, 0);
        assert!(
            verify_input_with_context(&legacy_tx, 0, std::slice::from_ref(&p2wpkh), &before_segwit)
                .is_ok()
        );
        assert!(verify_input_with_context(&legacy_tx, 0, &[p2wpkh], &after_segwit).is_err());

        let mut taproot_script = vec![0x51, 0x20];
        taproot_script.extend_from_slice(&[0; 32]);
        let taproot_coin = Coin {
            value_sats: 1,
            script_pubkey: taproot_script,
            creation_height: 1,
            is_coinbase: false,
        };
        let taproot_tx = Transaction::parse(&raw_transaction(&[], Some(&[vec![0; 64]]))).unwrap();
        let before_taproot =
            ConsensusContext::test_only_for_rules(harbor_net::Profile::Mainnet, 709_631, 0);
        let after_taproot =
            ConsensusContext::test_only_for_rules(harbor_net::Profile::Mainnet, 709_632, 0);
        assert!(
            verify_input_with_context(
                &taproot_tx,
                0,
                std::slice::from_ref(&taproot_coin),
                &before_taproot
            )
            .is_ok()
        );
        assert!(
            verify_input_with_context(&taproot_tx, 0, &[taproot_coin], &after_taproot).is_err()
        );
    }

    #[test]
    fn p2sh_is_disabled_before_bip16_timestamp_activation() {
        let redeem_script = [0x00]; // OP_0 fails only when BIP16 executes it.
        let mut script_pubkey = vec![0xa9, 0x14];
        script_pubkey.extend_from_slice(&hash160(&redeem_script));
        script_pubkey.push(0x87);
        let coin = Coin {
            value_sats: 100_000,
            script_pubkey,
            creation_height: 1,
            is_coinbase: false,
        };
        let mut script_sig = Vec::new();
        push(&redeem_script, &mut script_sig);
        let tx = Transaction::parse(&raw_transaction(&script_sig, None)).unwrap();

        let before = ConsensusContext::test_only_for_rules_at_time(
            harbor_net::Profile::Mainnet,
            173_805,
            1_333_238_399,
            BIP16_SWITCH_TIME - 1,
        );
        let at_activation = ConsensusContext::test_only_for_rules_at_time(
            harbor_net::Profile::Mainnet,
            173_806,
            1_333_238_400,
            BIP16_SWITCH_TIME,
        );
        assert!(verify_input_with_context(&tx, 0, std::slice::from_ref(&coin), &before).is_ok());
        assert!(matches!(
            verify_input_with_context(&tx, 0, &[coin], &at_activation),
            Err(ConsensusError::InvalidScript(_))
        ));
    }

    #[test]
    fn mainnet_bip16_script_flag_exception_disables_p2sh_for_exact_block() {
        let block_hash = Hash256::from_display_hex(
            "00000000000002dc756eebf4f49723ed8d30cc28a5f108eb94b1ba88ac4f9c22",
        )
        .unwrap();
        let mut context = ConsensusContext::test_only_for_rules_at_time(
            harbor_net::Profile::Mainnet,
            170_060,
            1_333_238_400,
            1_333_238_400,
        );
        context.block_hash = block_hash;
        let ordinary = ConsensusContext::test_only_for_rules_at_time(
            harbor_net::Profile::Mainnet,
            170_060,
            1_333_238_400,
            1_333_238_400,
        );

        let redeem_script = [0x00];
        let mut script_pubkey = vec![0xa9, 0x14];
        script_pubkey.extend_from_slice(&hash160(&redeem_script));
        script_pubkey.push(0x87);
        let coin = Coin {
            value_sats: 100_000,
            script_pubkey,
            creation_height: 1,
            is_coinbase: false,
        };
        let mut script_sig = Vec::new();
        push(&redeem_script, &mut script_sig);
        let tx = Transaction::parse(&raw_transaction(&script_sig, None)).unwrap();

        assert!(!ScriptRules::for_context(&context).p2sh);
        assert!(ScriptRules::for_context(&ordinary).p2sh);
        assert!(verify_input_with_context(&tx, 0, std::slice::from_ref(&coin), &context).is_ok());
        assert!(matches!(
            verify_input_with_context(&tx, 0, &[coin], &ordinary),
            Err(ConsensusError::InvalidScript(_))
        ));
    }

    #[test]
    fn mainnet_nulldummy_is_only_consensus_after_segwit_activation() {
        let coin = Coin {
            value_sats: 100_000,
            script_pubkey: vec![0x00, 0x00, 0xae], // 0-of-0 CHECKMULTISIG
            creation_height: 1,
            is_coinbase: false,
        };
        let tx = Transaction::parse(&raw_transaction(&[1, 1], None)).unwrap();
        let before = ConsensusContext::test_only_for_rules_at_time(
            harbor_net::Profile::Mainnet,
            481_823,
            1_500_000_000,
            1_500_000_000,
        );
        let after = ConsensusContext::test_only_for_rules_at_time(
            harbor_net::Profile::Mainnet,
            481_824,
            1_500_000_000,
            1_500_000_000,
        );
        assert!(verify_input_with_context(&tx, 0, std::slice::from_ref(&coin), &before).is_ok());
        assert!(matches!(
            verify_input_with_context(&tx, 0, &[coin], &after),
            Err(ConsensusError::InvalidScript(_))
        ));
    }

    #[test]
    fn malformed_legacy_der_before_bip66_is_reported_unsupported() {
        let before = ScriptRules::for_context(&ConsensusContext::test_only_for_rules(
            harbor_net::Profile::Mainnet,
            363_724,
            0,
        ));
        let after = ScriptRules::for_context(&ConsensusContext::test_only_for_rules(
            harbor_net::Profile::Mainnet,
            363_725,
            0,
        ));
        assert!(matches!(
            verify_ecdsa_with_rules(&[], &[0, 1], &[0; 32], before, false),
            Err(ConsensusError::UnsupportedValidation)
        ));
        assert!(!verify_ecdsa_with_rules(&[], &[0, 1], &[0; 32], after, false).unwrap());
    }

    #[test]
    fn strips_only_the_bip325_solution_push_from_witness_commitment() {
        let solution = [0xec, 0xc7, 0xda, 0xa2, 0x03, 0x01, 0x02, 0x03];
        let mut script = vec![0x6a, 0x24, 0xaa, 0x21, 0xa9, 0xed];
        script.extend_from_slice(&[4; 32]);
        push(&solution, &mut script);

        let (without_solution, extracted) = strip_signet_solution(&script).unwrap();
        assert_eq!(extracted, Some(solution[4..].to_vec()));
        assert_eq!(&without_solution[..38], &script[..38]);
        assert_eq!(&without_solution[38..], &[4, 0xec, 0xc7, 0xda, 0xa2]);
    }

    #[test]
    fn verifies_p2pkh_with_rustcrypto_ecdsa() {
        let signing_key = EcdsaSigningKey::from_slice(&[1; 32]).unwrap();
        let public_key = signing_key
            .verifying_key()
            .to_sec1_point(true)
            .as_bytes()
            .to_vec();
        let key_hash = hash160(&public_key);
        let mut script_pubkey = vec![0x76, 0xa9, 0x14];
        script_pubkey.extend_from_slice(&key_hash);
        script_pubkey.extend_from_slice(&[0x88, 0xac]);
        let coin = Coin {
            value_sats: 100_000,
            script_pubkey: script_pubkey.clone(),
            creation_height: 1,
            is_coinbase: false,
        };
        let unsigned = Transaction::parse(&raw_transaction(&[], None)).unwrap();
        let sighash = legacy_sighash(&unsigned, 0, &script_pubkey, 1).unwrap();
        let signature: EcdsaSignature = signing_key.sign_prehash(&sighash).unwrap();
        let mut signature = signature.to_der().as_bytes().to_vec();
        signature.push(1); // SIGHASH_ALL
        let mut script_sig = Vec::new();
        push(&signature, &mut script_sig);
        push(&public_key, &mut script_sig);
        let tx = Transaction::parse(&raw_transaction(&script_sig, None)).unwrap();

        verify_input(&tx, 0, &[coin]).unwrap();
    }

    #[test]
    fn verifies_native_p2wpkh_with_bip143_sighash() {
        let signing_key = EcdsaSigningKey::from_slice(&[2; 32]).unwrap();
        let public_key = signing_key
            .verifying_key()
            .to_sec1_point(true)
            .as_bytes()
            .to_vec();
        let key_hash = hash160(&public_key);
        let mut script_pubkey = vec![0x00, 0x14];
        script_pubkey.extend_from_slice(&key_hash);
        let coin = Coin {
            value_sats: 100_000,
            script_pubkey,
            creation_height: 1,
            is_coinbase: false,
        };
        let unsigned =
            Transaction::parse(&raw_transaction(&[], Some(&[vec![0], public_key.clone()])))
                .unwrap();
        let mut script_code = vec![0x76, 0xa9, 0x14];
        script_code.extend_from_slice(&key_hash);
        script_code.extend_from_slice(&[0x88, 0xac]);
        let sighash = bip143_sighash(&unsigned, 0, &script_code, coin.value_sats, 1).unwrap();
        let signature: EcdsaSignature = signing_key.sign_prehash(&sighash).unwrap();
        let mut signature = signature.to_der().as_bytes().to_vec();
        signature.push(1);
        let tx = Transaction::parse(&raw_transaction(&[], Some(&[signature, public_key]))).unwrap();

        verify_input(&tx, 0, &[coin]).unwrap();
    }

    #[test]
    fn verifies_p2sh_multisig_with_null_dummy() {
        let signing_key = EcdsaSigningKey::from_slice(&[3; 32]).unwrap();
        let public_key = signing_key
            .verifying_key()
            .to_sec1_point(true)
            .as_bytes()
            .to_vec();
        let redeem_script = one_of_one_multisig(&public_key);
        let mut script_pubkey = vec![0xa9, 0x14];
        script_pubkey.extend_from_slice(&hash160(&redeem_script));
        script_pubkey.push(0x87);
        let coin = Coin {
            value_sats: 100_000,
            script_pubkey,
            creation_height: 1,
            is_coinbase: false,
        };
        let unsigned = Transaction::parse(&raw_transaction(&[], None)).unwrap();
        let sighash = legacy_sighash(&unsigned, 0, &redeem_script, 1).unwrap();
        let signature: EcdsaSignature = signing_key.sign_prehash(&sighash).unwrap();
        let mut signature = signature.to_der().as_bytes().to_vec();
        signature.push(1);
        let mut script_sig = vec![0]; // CHECKMULTISIG's historical dummy.
        push(&signature, &mut script_sig);
        push(&redeem_script, &mut script_sig);
        let tx = Transaction::parse(&raw_transaction(&script_sig, None)).unwrap();

        verify_input(&tx, 0, &[coin]).unwrap();
    }

    #[test]
    fn p2sh_script_sig_enforces_legacy_10000_byte_limit() {
        let redeem_script = [0x51]; // OP_1
        let mut script_pubkey = vec![0xa9, 0x14];
        script_pubkey.extend_from_slice(&hash160(&redeem_script));
        script_pubkey.push(0x87);
        let coin = Coin {
            value_sats: 100_000,
            script_pubkey,
            creation_height: 1,
            is_coinbase: false,
        };

        let script_sig_with_len = |total_len: usize| {
            let mut script_sig = Vec::with_capacity(total_len);
            // Nineteen large pushes leave enough room to construct an exact
            // scriptSig byte boundary while staying below the stack limit.
            for _ in 0..19 {
                script_sig.push(0x4d); // PUSHDATA2 for a 520-byte item.
                script_sig.extend_from_slice(&520u16.to_le_bytes());
                script_sig.extend_from_slice(&[0x42; 520]);
            }
            let remaining = total_len - script_sig.len() - 2 - 1;
            assert!(remaining <= 75);
            push(&vec![0x42; remaining], &mut script_sig);
            push(&redeem_script, &mut script_sig);
            assert_eq!(script_sig.len(), total_len);
            script_sig
        };

        let at_limit =
            Transaction::parse(&raw_transaction(&script_sig_with_len(10_000), None)).unwrap();
        assert!(verify_input(&at_limit, 0, std::slice::from_ref(&coin)).is_ok());

        let over_limit =
            Transaction::parse(&raw_transaction(&script_sig_with_len(10_001), None)).unwrap();
        assert!(matches!(
            verify_input(&over_limit, 0, &[coin]),
            Err(ConsensusError::InvalidScript(
                "P2SH scriptSig exceeds 10,000 bytes"
            ))
        ));
    }

    #[test]
    fn verifies_p2wsh_multisig_with_bip143_sighash() {
        let signing_key = EcdsaSigningKey::from_slice(&[4; 32]).unwrap();
        let public_key = signing_key
            .verifying_key()
            .to_sec1_point(true)
            .as_bytes()
            .to_vec();
        let witness_script = one_of_one_multisig(&public_key);
        let witness_program = sha256(&witness_script);
        let mut script_pubkey = vec![0x00, 0x20];
        script_pubkey.extend_from_slice(&witness_program);
        let coin = Coin {
            value_sats: 100_000,
            script_pubkey,
            creation_height: 1,
            is_coinbase: false,
        };
        let unsigned = Transaction::parse(&raw_transaction(
            &[],
            Some(&[Vec::new(), witness_script.clone()]),
        ))
        .unwrap();
        let sighash = bip143_sighash(&unsigned, 0, &witness_script, coin.value_sats, 1).unwrap();
        let signature: EcdsaSignature = signing_key.sign_prehash(&sighash).unwrap();
        let mut signature = signature.to_der().as_bytes().to_vec();
        signature.push(1);
        let tx = Transaction::parse(&raw_transaction(
            &[],
            Some(&[Vec::new(), signature, witness_script]),
        ))
        .unwrap();

        verify_input(&tx, 0, &[coin]).unwrap();
    }

    #[test]
    fn witness_v0_allows_nonminimal_if_but_tapscript_rejects_it() {
        // MINIMALIF is a Tapscript consensus rule, not a SegWit-v0 rule.
        let script = [0x63, 0x51, 0x67, 0x00, 0x68]; // IF 1 ELSE 0 ENDIF
        let witness_script_hash = sha256(&script);
        let mut p2wsh_script = vec![0x00, 0x20];
        p2wsh_script.extend_from_slice(&witness_script_hash);
        let p2wsh_coin = Coin {
            value_sats: 100_000,
            script_pubkey: p2wsh_script,
            creation_height: 1,
            is_coinbase: false,
        };
        let p2wsh =
            Transaction::parse(&raw_transaction(&[], Some(&[vec![2], script.to_vec()]))).unwrap();
        verify_input(&p2wsh, 0, &[p2wsh_coin]).unwrap();

        let internal_key = SchnorrSigningKey::from_slice(&[9; 32]).unwrap();
        let leaf = tapleaf(&script, 0xc0);
        let (output_key, control) = tweaked_output(&internal_key, leaf, 0xc0);
        let mut p2tr_script = vec![0x51, 0x20];
        p2tr_script.extend_from_slice(&output_key);
        let p2tr_coin = Coin {
            value_sats: 100_000,
            script_pubkey: p2tr_script,
            creation_height: 1,
            is_coinbase: false,
        };
        let p2tr = Transaction::parse(&raw_transaction(
            &[],
            Some(&[vec![2], script.to_vec(), control]),
        ))
        .unwrap();
        assert!(matches!(
            verify_input(&p2tr, 0, &[p2tr_coin]),
            Err(ConsensusError::InvalidScript(_))
        ));
    }

    #[test]
    fn verifies_taproot_keypath_with_bip340_signature() {
        let signing_key = SchnorrSigningKey::from_slice(&[1; 32]).unwrap();
        let output_key = signing_key.verifying_key().to_bytes().to_vec();
        let mut script_pubkey = vec![0x51, 0x20];
        script_pubkey.extend_from_slice(&output_key);
        let coin = Coin {
            value_sats: 100_000,
            script_pubkey,
            creation_height: 1,
            is_coinbase: false,
        };
        let unsigned = Transaction::parse(&raw_transaction(&[], Some(&[vec![0; 64]]))).unwrap();
        let sighash =
            taproot_keypath_sighash(&unsigned, 0, std::slice::from_ref(&coin), 0, None).unwrap();
        let signature = signing_key.sign_raw(&sighash, &[0; 32]).unwrap().to_bytes();
        let tx = Transaction::parse(&raw_transaction(&[], Some(&[signature.to_vec()]))).unwrap();

        verify_input(&tx, 0, &[coin]).unwrap();
    }

    #[test]
    fn verifies_taproot_scriptpath_checksig_and_control_commitment() {
        let spend_key = SchnorrSigningKey::from_slice(&[6; 32]).unwrap();
        let internal_key = SchnorrSigningKey::from_slice(&[7; 32]).unwrap();
        let script = {
            let mut script = vec![32];
            script.extend_from_slice(spend_key.verifying_key().to_bytes().as_slice());
            script.push(0xac);
            script
        };
        let leaf = tapleaf(&script, 0xc0);
        let (output_key, control) = tweaked_output(&internal_key, leaf, 0xc0);
        let mut script_pubkey = vec![0x51, 0x20];
        script_pubkey.extend_from_slice(&output_key);
        let coin = Coin {
            value_sats: 100_000,
            script_pubkey,
            creation_height: 1,
            is_coinbase: false,
        };
        let unsigned = Transaction::parse(&raw_transaction(
            &[],
            Some(&[vec![0; 64], script.clone(), control.clone()]),
        ))
        .unwrap();
        let sighash = taproot_sighash(
            &unsigned,
            0,
            std::slice::from_ref(&coin),
            0,
            None,
            Some(leaf),
            u32::MAX,
        )
        .unwrap();
        let signature = spend_key.sign_raw(&sighash, &[0; 32]).unwrap().to_bytes();
        let tx = Transaction::parse(&raw_transaction(
            &[],
            Some(&[signature.to_vec(), script.clone(), control.clone()]),
        ))
        .unwrap();
        verify_input(&tx, 0, std::slice::from_ref(&coin)).unwrap();

        let mut invalid_control = control;
        invalid_control[1] ^= 1;
        let invalid = Transaction::parse(&raw_transaction(
            &[],
            Some(&[signature.to_vec(), script, invalid_control]),
        ))
        .unwrap();
        assert!(matches!(
            verify_input(&invalid, 0, &[coin]),
            Err(ConsensusError::InvalidScript(_))
        ));
    }

    #[test]
    fn tapscript_success_opcode_short_circuits_even_before_malformed_tail() {
        let mut script = vec![0x00, 0x50]; // OP_0 followed by OP_SUCCESS80.
        script.extend(std::iter::repeat_n(0x61, 10_000));
        script.push(0x4c); // Truncated PUSHDATA1 after OP_SUCCESSx.
        assert!(script.len() > 10_000);
        spend_tapscript(&script, &[]).unwrap();
    }

    #[test]
    fn tapscript_success_opcode_follows_a_well_formed_oversized_push() {
        let mut script = vec![0x4d, 0x09, 0x02]; // PUSHDATA2, 521 bytes.
        script.extend(std::iter::repeat_n(0x50, 521)); // OP_SUCCESS bytes are push data.
        script.push(0x50); // OP_SUCCESS80 after the complete push.
        spend_tapscript(&script, &[]).unwrap();
    }

    #[test]
    fn tapscript_rejects_a_truncated_push_before_success_opcode() {
        let mut script = vec![0x4d, 0x09, 0x02]; // PUSHDATA2, 521 bytes.
        script.extend_from_slice(&[0x51, 0x51, 0x51]);
        script.push(0x50); // This byte is still inside the truncated push.
        assert!(spend_tapscript(&script, &[]).is_err());
    }

    #[test]
    fn tapscript_rejects_an_executed_oversized_push_without_success_opcode() {
        let mut script = vec![0x4d, 0x09, 0x02]; // PUSHDATA2, 521 bytes.
        script.extend(std::iter::repeat_n(0x51, 521));
        script.push(0x75); // OP_DROP
        script.push(0x51); // OP_1
        assert!(spend_tapscript(&script, &[]).is_err());
    }

    #[test]
    fn tapscript_empty_pubkey_fails_even_with_empty_signature() {
        // BIP342 requires an empty key to fail before the empty-signature
        // result can be pushed and consumed by OP_NOT.
        assert!(matches!(
            spend_tapscript(&[0xac, 0x91], &[Vec::new(), Vec::new()]),
            Err(ConsensusError::InvalidScript("empty tapscript public key"))
        ));
    }

    #[test]
    fn tapscript_empty_signature_with_nonempty_pubkey_can_be_negated() {
        // An empty signature with a non-empty 32-byte public key is false;
        // unlike the zero-length-key case, OP_NOT may make the script true.
        spend_tapscript(&[0xac, 0x91], &[Vec::new(), vec![0; 32]]).unwrap();
    }

    #[test]
    fn tapscript_has_no_legacy_10_000_byte_script_limit() {
        let mut script = vec![0x61; 10_000]; // OP_NOP
        script.push(0x51); // OP_1
        assert!(script.len() > 10_000);
        spend_tapscript(&script, &[]).unwrap();
    }

    #[test]
    fn tapscript_success_opcode_precedes_initial_stack_resource_checks() {
        let script = [0x50]; // OP_SUCCESS80
        let too_many_items = vec![Vec::new(); 1_001];
        let oversized_item = vec![vec![0; 521]];
        spend_tapscript(&script, &too_many_items).unwrap();
        spend_tapscript(&script, &oversized_item).unwrap();
    }

    #[test]
    fn validates_bip341_official_taproot_control_block_vector() {
        // From bip-0341/wallet-test-vectors.json, scriptPubKey case 1.
        // The original vector is maintained by bitcoin/bips under MIT license.
        let script =
            hex_bytes("20d85a959b0290bf19bb89ed43c916be835475d013da4b362117393e25a48229b8ac");
        let control =
            hex_bytes("c1187791b6f712a8ea41c8ecdd0ee77fab3e85263b37e1ec18a3651926b3a6cf27");
        let output_key =
            hex_bytes("147c9c57132f6e7ecddba9800bb0c4449251c92a1e60371ee77557b6620f3ea3");
        verify_control_block(&script, &control, &output_key).unwrap();
        let mut invalid = control;
        invalid[0] ^= 1;
        assert!(verify_control_block(&script, &invalid, &output_key).is_err());
    }

    #[test]
    fn validates_all_bip341_wallet_script_tree_control_vectors() {
        // bitcoin/bips bip-0341/wallet-test-vectors.json (MIT licensed).
        let vectors: serde_json::Value = serde_json::from_str(include_str!(
            "../tests/data/bip341_wallet_test_vectors.json"
        ))
        .unwrap();
        let cases = vectors["scriptPubKey"].as_array().unwrap();
        let mut checked = 0usize;
        for case in cases {
            let mut leaves = Vec::new();
            collect_taproot_leaves(&case["given"]["scriptTree"], &mut leaves);
            let controls = case["expected"]["scriptPathControlBlocks"]
                .as_array()
                .cloned()
                .unwrap_or_default();
            assert_eq!(leaves.len(), controls.len());
            let output_script = hex_bytes(case["expected"]["scriptPubKey"].as_str().unwrap());
            if leaves.is_empty() {
                assert_eq!(output_script.len(), 34);
                continue;
            }
            assert_eq!(output_script[..2], [0x51, 0x20]);
            let internal = case["given"]["internalPubkey"].as_str().unwrap();
            let output_key = &output_script[2..];
            for (leaf, control) in leaves.iter().zip(&controls) {
                let control = hex_bytes(control.as_str().unwrap());
                assert_eq!(control[0] & 0xfe, leaf.2);
                let mut expected_control = vec![control[0]];
                expected_control.extend_from_slice(&hex_bytes(internal));
                assert_eq!(&control[..33], expected_control);
                verify_control_block(&leaf.1, &control, output_key).unwrap();
                checked += 1;
            }
        }
        assert_eq!(checked, 12);
    }

    #[test]
    fn validates_all_bip341_wallet_keypath_signature_hashes_and_signatures() {
        let vectors: serde_json::Value = serde_json::from_str(include_str!(
            "../tests/data/bip341_wallet_test_vectors.json"
        ))
        .unwrap();
        let case = &vectors["keyPathSpending"][0];
        let tx = Transaction::parse(&hex_bytes(case["given"]["rawUnsignedTx"].as_str().unwrap()))
            .unwrap();
        let prevouts: Vec<Coin> = case["given"]["utxosSpent"]
            .as_array()
            .unwrap()
            .iter()
            .map(|utxo| Coin {
                value_sats: utxo["amountSats"].as_u64().unwrap(),
                script_pubkey: hex_bytes(utxo["scriptPubKey"].as_str().unwrap()),
                creation_height: 1,
                is_coinbase: false,
            })
            .collect();
        for input in case["inputSpending"].as_array().unwrap() {
            let given = &input["given"];
            let index = given["txinIndex"].as_u64().unwrap() as usize;
            let hash_type = given["hashType"].as_u64().unwrap() as u8;
            let digest =
                taproot_sighash(&tx, index, &prevouts, hash_type, None, None, u32::MAX).unwrap();
            assert_eq!(
                &digest[..],
                hex_bytes(input["intermediary"]["sigHash"].as_str().unwrap()).as_slice()
            );
            let signature = hex_bytes(input["expected"]["witness"][0].as_str().unwrap());
            let (signature_bytes, signature_hash_type) = match signature.len() {
                64 => (signature.as_slice(), 0),
                65 => (&signature[..64], signature[64]),
                _ => panic!("official Taproot witness has invalid signature length"),
            };
            assert_eq!(signature_hash_type, hash_type);
            let program = &prevouts[index].script_pubkey[2..];
            verify_taproot_signature(
                &tx,
                index,
                &prevouts,
                program,
                signature_bytes,
                hash_type,
                None,
                None,
                u32::MAX,
            )
            .unwrap();
        }
    }

    #[test]
    fn agrees_with_bitcoin_core_v32_1_non_signature_script_vectors() {
        let vectors: serde_json::Value = serde_json::from_str(include_str!(
            "../tests/data/bitcoin_core_script_tests_v32.1.json"
        ))
        .unwrap();
        let mut tested = 0usize;
        for (index, row) in vectors.as_array().unwrap().iter().enumerate() {
            let Some(fields) = row.as_array() else {
                continue;
            };
            if fields.len() < 4 || fields[0].as_str().is_none() {
                continue;
            }
            if fields[2].as_str() != Some("P2SH,STRICTENC") {
                continue;
            }
            let script_sig_asm = fields[0].as_str().unwrap();
            let script_pubkey_asm = fields[1].as_str().unwrap();
            if has_signature_opcode(script_sig_asm) || has_signature_opcode(script_pubkey_asm) {
                continue;
            }
            let (Some(script_sig), Some(script_pubkey)) = (
                assemble_core_script(script_sig_asm),
                assemble_core_script(script_pubkey_asm),
            ) else {
                continue;
            };
            let expected_valid = fields[3].as_str() == Some("OK");
            let tx = Transaction::parse(&raw_transaction(&script_sig, None)).unwrap();
            let coin = Coin {
                value_sats: 100_000,
                script_pubkey: script_pubkey.clone(),
                creation_height: 1,
                is_coinbase: false,
            };
            let actual = verify_input(&tx, 0, &[coin]);
            let actual_valid = actual.is_ok();
            assert_eq!(
                actual_valid, expected_valid,
                "Bitcoin Core v32.1 vector {index}: {script_sig_asm:?} ({script_sig:02x?}) / {script_pubkey_asm:?} ({script_pubkey:02x?}); actual={actual:?}"
            );
            tested += 1;
        }
        assert!(tested > 500, "only {tested} Core vectors were evaluated");
    }

    fn tapleaf(script: &[u8], version: u8) -> [u8; 32] {
        let mut payload = vec![version];
        put_varbytes(script, &mut payload);
        tagged_hash(b"TapLeaf", &payload)
    }

    fn hex_bytes(input: &str) -> Vec<u8> {
        let (pairs, remainder) = input.as_bytes().as_chunks::<2>();
        assert!(remainder.is_empty(), "odd-length hexadecimal string");
        pairs
            .iter()
            .map(|pair| {
                let digit = |value: u8| match value {
                    b'0'..=b'9' => value - b'0',
                    b'a'..=b'f' => value - b'a' + 10,
                    b'A'..=b'F' => value - b'A' + 10,
                    _ => panic!("invalid hexadecimal digit"),
                };
                digit(pair[0]) * 16 + digit(pair[1])
            })
            .collect()
    }

    fn collect_taproot_leaves(tree: &serde_json::Value, leaves: &mut Vec<(u64, Vec<u8>, u8)>) {
        if let Some(leaf) = tree.as_object() {
            leaves.push((
                leaf["id"].as_u64().unwrap(),
                hex_bytes(leaf["script"].as_str().unwrap()),
                leaf["leafVersion"].as_u64().unwrap() as u8,
            ));
        } else if let Some(children) = tree.as_array() {
            for child in children {
                collect_taproot_leaves(child, leaves);
            }
        } else {
            assert!(tree.is_null());
        }
    }

    fn has_signature_opcode(assembly: &str) -> bool {
        assembly.split_whitespace().any(|word| {
            matches!(
                word.trim_start_matches("OP_"),
                "CHECKSIG"
                    | "CHECKSIGVERIFY"
                    | "CHECKMULTISIG"
                    | "CHECKMULTISIGVERIFY"
                    | "CHECKSIGADD"
                    | "CHECKLOCKTIMEVERIFY"
                    | "CHECKSEQUENCEVERIFY"
                    | "NOP2"
                    | "NOP3"
            )
        })
    }

    fn assemble_core_script(assembly: &str) -> Option<Vec<u8>> {
        let mut script = Vec::new();
        for token in core_assembly_tokens(assembly)? {
            if let Some(hex) = token.strip_prefix("0x") {
                if hex.len() % 2 != 0 {
                    return None;
                }
                script.extend_from_slice(&hex_bytes(hex));
            } else if token.starts_with('\'') && token.ends_with('\'') {
                script.extend_from_slice(&encode_push(&token.as_bytes()[1..token.len() - 1]));
            } else if let Ok(value) = token.parse::<i64>() {
                script.extend_from_slice(&encode_push(&encode_script_num(value)));
            } else {
                script.push(core_script_opcode(
                    token.strip_prefix("OP_").unwrap_or(&token),
                )?);
            }
        }
        Some(script)
    }

    fn core_assembly_tokens(assembly: &str) -> Option<Vec<String>> {
        let mut tokens = Vec::new();
        let mut chars = assembly.char_indices().peekable();
        while let Some((start, ch)) = chars.next() {
            if ch.is_whitespace() {
                continue;
            }
            if ch == '\'' {
                let (end, _) = chars.find(|(_, next)| *next == '\'')?;
                tokens.push(assembly[start..=end].to_owned());
            } else {
                let end = chars
                    .find(|(_, next)| next.is_whitespace())
                    .map(|(end, _)| end)
                    .unwrap_or(assembly.len());
                tokens.push(assembly[start..end].to_owned());
            }
        }
        Some(tokens)
    }

    fn core_script_opcode(name: &str) -> Option<u8> {
        Some(match name {
            "0" | "FALSE" => 0x00,
            "PUSHDATA1" => 0x4c,
            "PUSHDATA2" => 0x4d,
            "PUSHDATA4" => 0x4e,
            "1NEGATE" => 0x4f,
            "RESERVED" => 0x50,
            "1" | "TRUE" => 0x51,
            "2" => 0x52,
            "3" => 0x53,
            "4" => 0x54,
            "5" => 0x55,
            "6" => 0x56,
            "7" => 0x57,
            "8" => 0x58,
            "9" => 0x59,
            "10" => 0x5a,
            "11" => 0x5b,
            "12" => 0x5c,
            "13" => 0x5d,
            "14" => 0x5e,
            "15" => 0x5f,
            "16" => 0x60,
            "RESERVED1" => 0x89,
            "RESERVED2" => 0x8a,
            "NOP" => 0x61,
            "VER" => 0x62,
            "IF" => 0x63,
            "NOTIF" => 0x64,
            "VERIF" => 0x65,
            "VERNOTIF" => 0x66,
            "ELSE" => 0x67,
            "ENDIF" => 0x68,
            "VERIFY" => 0x69,
            "RETURN" => 0x6a,
            "TOALTSTACK" => 0x6b,
            "FROMALTSTACK" => 0x6c,
            "2DROP" => 0x6d,
            "2DUP" => 0x6e,
            "3DUP" => 0x6f,
            "2OVER" => 0x70,
            "2ROT" => 0x71,
            "2SWAP" => 0x72,
            "IFDUP" => 0x73,
            "DEPTH" => 0x74,
            "DROP" => 0x75,
            "DUP" => 0x76,
            "NIP" => 0x77,
            "OVER" => 0x78,
            "PICK" => 0x79,
            "ROLL" => 0x7a,
            "ROT" => 0x7b,
            "SWAP" => 0x7c,
            "TUCK" => 0x7d,
            "CAT" => 0x7e,
            "SUBSTR" => 0x7f,
            "LEFT" => 0x80,
            "RIGHT" => 0x81,
            "SIZE" => 0x82,
            "INVERT" => 0x83,
            "AND" => 0x84,
            "OR" => 0x85,
            "XOR" => 0x86,
            "EQUAL" => 0x87,
            "EQUALVERIFY" => 0x88,
            "1ADD" => 0x8b,
            "1SUB" => 0x8c,
            "2MUL" => 0x8d,
            "2DIV" => 0x8e,
            "NEGATE" => 0x8f,
            "ABS" => 0x90,
            "NOT" => 0x91,
            "0NOTEQUAL" => 0x92,
            "ADD" => 0x93,
            "SUB" => 0x94,
            "MUL" => 0x95,
            "DIV" => 0x96,
            "MOD" => 0x97,
            "LSHIFT" => 0x98,
            "RSHIFT" => 0x99,
            "BOOLAND" => 0x9a,
            "BOOLOR" => 0x9b,
            "NUMEQUAL" => 0x9c,
            "NUMEQUALVERIFY" => 0x9d,
            "NUMNOTEQUAL" => 0x9e,
            "LESSTHAN" => 0x9f,
            "GREATERTHAN" => 0xa0,
            "LESSTHANOREQUAL" => 0xa1,
            "GREATERTHANOREQUAL" => 0xa2,
            "MIN" => 0xa3,
            "MAX" => 0xa4,
            "WITHIN" => 0xa5,
            "RIPEMD160" => 0xa6,
            "SHA1" => 0xa7,
            "SHA256" => 0xa8,
            "HASH160" => 0xa9,
            "HASH256" => 0xaa,
            "CODESEPARATOR" => 0xab,
            "CHECKSIG" => 0xac,
            "CHECKSIGVERIFY" => 0xad,
            "CHECKMULTISIG" => 0xae,
            "CHECKMULTISIGVERIFY" => 0xaf,
            "NOP1" => 0xb0,
            "CHECKLOCKTIMEVERIFY" | "NOP2" => 0xb1,
            "CHECKSEQUENCEVERIFY" | "NOP3" => 0xb2,
            "NOP4" => 0xb3,
            "NOP5" => 0xb4,
            "NOP6" => 0xb5,
            "NOP7" => 0xb6,
            "NOP8" => 0xb7,
            "NOP9" => 0xb8,
            "NOP10" => 0xb9,
            "CHECKSIGADD" => 0xba,
            "INVALIDOPCODE" => 0xff,
            _ => return None,
        })
    }

    fn tweaked_output(
        internal_key: &SchnorrSigningKey,
        leaf: [u8; 32],
        leaf_version: u8,
    ) -> ([u8; 32], Vec<u8>) {
        let internal_x = internal_key.verifying_key().to_bytes();
        let mut tweak_payload = internal_x.to_vec();
        tweak_payload.extend_from_slice(&leaf);
        let tweak = Option::<Scalar>::from(Scalar::from_repr(FieldBytes::from(tagged_hash(
            b"TapTweak",
            &tweak_payload,
        ))))
        .unwrap();
        let mut compressed = [0u8; 33];
        compressed[0] = 2;
        compressed[1..].copy_from_slice(internal_x.as_slice());
        let internal = Option::<AffinePoint>::from(AffinePoint::from_sec1_point(
            &Sec1Point::from_bytes(compressed).unwrap(),
        ))
        .unwrap();
        let output = (ProjectivePoint::from(internal) + ProjectivePoint::GENERATOR * tweak)
            .to_affine()
            .to_sec1_point(true);
        let mut control = vec![leaf_version | (output.as_bytes()[0] & 1)];
        control.extend_from_slice(internal_x.as_slice());
        let mut output_x = [0u8; 32];
        output_x.copy_from_slice(output.x().unwrap().as_ref());
        (output_x, control)
    }

    #[test]
    fn unknown_legacy_opcode_is_invalid() {
        let tx = Transaction::parse(&raw_transaction(&[], None)).unwrap();
        let coin = Coin {
            value_sats: 100_000,
            script_pubkey: vec![0xff], // OP_INVALIDOPCODE
            creation_height: 1,
            is_coinbase: false,
        };
        assert!(matches!(
            verify_input(&tx, 0, &[coin]),
            Err(ConsensusError::InvalidScript(_))
        ));
    }

    #[test]
    fn executes_general_legacy_stack_numeric_and_nonpush_scripts() {
        let tx = Transaction::parse(&raw_transaction(&[0x51, 0x76], None)).unwrap();
        let coin = Coin {
            value_sats: 100_000,
            script_pubkey: vec![0x87], // OP_EQUAL
            creation_height: 1,
            is_coinbase: false,
        };
        verify_input(&tx, 0, std::slice::from_ref(&coin)).unwrap();

        let arithmetic = Coin {
            script_pubkey: vec![0x51, 0x8b, 0x52, 0x87], // 1 + 1 == 2
            ..coin
        };
        let empty = Transaction::parse(&raw_transaction(&[], None)).unwrap();
        verify_input(&empty, 0, &[arithmetic]).unwrap();
    }

    #[test]
    fn executes_non_template_p2sh_and_p2wsh_redeem_scripts() {
        let redeem_script = vec![0x51, 0x8b, 0x52, 0x87];
        let mut p2sh = vec![0xa9, 0x14];
        p2sh.extend_from_slice(&hash160(&redeem_script));
        p2sh.push(0x87);
        let mut script_sig = Vec::new();
        push(&redeem_script, &mut script_sig);
        let tx = Transaction::parse(&raw_transaction(&script_sig, None)).unwrap();
        let coin = Coin {
            value_sats: 100_000,
            script_pubkey: p2sh,
            creation_height: 1,
            is_coinbase: false,
        };
        verify_input(&tx, 0, &[coin]).unwrap();

        let mut p2wsh = vec![0x00, 0x20];
        p2wsh.extend_from_slice(&sha256(&redeem_script));
        let tx = Transaction::parse(&raw_transaction(
            &[],
            Some(std::slice::from_ref(&redeem_script)),
        ))
        .unwrap();
        let coin = Coin {
            value_sats: 100_000,
            script_pubkey: p2wsh,
            creation_height: 1,
            is_coinbase: false,
        };
        verify_input(&tx, 0, &[coin]).unwrap();
    }

    #[test]
    fn legacy_checksig_sighash_uses_suffix_after_code_separator() {
        let signing_key = EcdsaSigningKey::from_slice(&[9; 32]).unwrap();
        let public_key = signing_key
            .verifying_key()
            .to_sec1_point(true)
            .as_bytes()
            .to_vec();
        let mut redeem_script = Vec::new();
        push(&public_key, &mut redeem_script);
        redeem_script.extend_from_slice(&[0xab, 0xac]);
        let unsigned = Transaction::parse(&raw_transaction(&[], None)).unwrap();
        let sighash = legacy_sighash(&unsigned, 0, &[0xac], 1).unwrap();
        let signature: EcdsaSignature = signing_key.sign_prehash(&sighash).unwrap();
        let mut signature = signature.to_der().as_bytes().to_vec();
        signature.push(1);

        let mut script_sig = Vec::new();
        push(&signature, &mut script_sig);
        push(&redeem_script, &mut script_sig);
        let tx = Transaction::parse(&raw_transaction(&script_sig, None)).unwrap();
        let mut script_pubkey = vec![0xa9, 0x14];
        script_pubkey.extend_from_slice(&hash160(&redeem_script));
        script_pubkey.push(0x87);
        let coin = Coin {
            value_sats: 100_000,
            script_pubkey,
            creation_height: 1,
            is_coinbase: false,
        };
        verify_input(&tx, 0, &[coin]).unwrap();
    }

    #[test]
    fn general_p2sh_checkmultisig_checks_order_and_null_dummy() {
        let signing_key = EcdsaSigningKey::from_slice(&[10; 32]).unwrap();
        let public_key = signing_key
            .verifying_key()
            .to_sec1_point(true)
            .as_bytes()
            .to_vec();
        let mut redeem_script = vec![0x61]; // Keep this outside the template fast path.
        redeem_script.extend_from_slice(&one_of_one_multisig(&public_key));
        let unsigned = Transaction::parse(&raw_transaction(&[], None)).unwrap();
        let sighash = legacy_sighash(&unsigned, 0, &redeem_script, 1).unwrap();
        let signature: EcdsaSignature = signing_key.sign_prehash(&sighash).unwrap();
        let mut signature = signature.to_der().as_bytes().to_vec();
        signature.push(1);
        let mut script_sig = vec![0];
        push(&signature, &mut script_sig);
        push(&redeem_script, &mut script_sig);
        let tx = Transaction::parse(&raw_transaction(&script_sig, None)).unwrap();
        let mut script_pubkey = vec![0xa9, 0x14];
        script_pubkey.extend_from_slice(&hash160(&redeem_script));
        script_pubkey.push(0x87);
        let coin = Coin {
            value_sats: 100_000,
            script_pubkey,
            creation_height: 1,
            is_coinbase: false,
        };
        verify_input(&tx, 0, std::slice::from_ref(&coin)).unwrap();

        let mut nonnull_dummy_sig = vec![1];
        push(&signature, &mut nonnull_dummy_sig);
        push(&redeem_script, &mut nonnull_dummy_sig);
        let invalid = Transaction::parse(&raw_transaction(&nonnull_dummy_sig, None)).unwrap();
        assert!(matches!(
            verify_input(&invalid, 0, &[coin]),
            Err(ConsensusError::InvalidScript(_))
        ));
    }

    #[test]
    fn disabled_legacy_opcodes_fail_even_in_dead_branches() {
        let tx = Transaction::parse(&raw_transaction(&[], None)).unwrap();
        let coin = Coin {
            value_sats: 100_000,
            script_pubkey: vec![0x00, 0x63, 0x7e, 0x68, 0x51],
            creation_height: 1,
            is_coinbase: false,
        };
        assert!(matches!(
            verify_input(&tx, 0, &[coin]),
            Err(ConsensusError::InvalidScript(_))
        ));
    }

    fn raw_transaction(script_sig: &[u8], witness: Option<&[Vec<u8>]>) -> Vec<u8> {
        let mut raw = Vec::new();
        raw.extend_from_slice(&2i32.to_le_bytes());
        if witness.is_some() {
            raw.extend_from_slice(&[0, 1]);
        }
        raw.push(1); // input count
        raw.extend_from_slice(&[3; 32]);
        raw.extend_from_slice(&0u32.to_le_bytes());
        put_varbytes(script_sig, &mut raw);
        raw.extend_from_slice(&u32::MAX.to_le_bytes());
        raw.push(1); // output count
        raw.extend_from_slice(&90_000u64.to_le_bytes());
        put_varbytes(&[0x51], &mut raw);
        if let Some(witness) = witness {
            put_compact_size(witness.len() as u64, &mut raw);
            for item in witness {
                put_varbytes(item, &mut raw);
            }
        }
        raw.extend_from_slice(&0u32.to_le_bytes());
        raw
    }

    fn push(data: &[u8], out: &mut Vec<u8>) {
        assert!(data.len() <= 75);
        out.push(data.len() as u8);
        out.extend_from_slice(data);
    }

    fn one_of_one_multisig(public_key: &[u8]) -> Vec<u8> {
        let mut script = vec![0x51];
        push(public_key, &mut script);
        script.extend_from_slice(&[0x51, 0xae]);
        script
    }
}
