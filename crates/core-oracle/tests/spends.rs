//! The public test vectors are always used with an isolated regtest chain.
#![forbid(unsafe_code)]
mod common;
use base64::{Engine, engine::general_purpose::STANDARD};
use common::Regtest;
use multisig::{Input, Packet, Policy, public_cosigner};
use wallet_keys::{self as keys, Payment, Utxo};
const WORDS: &str =
    "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";

fn read_compact_size(bytes: &[u8], cursor: &mut usize) -> u64 {
    let tag = *bytes.get(*cursor).expect("compact-size tag");
    *cursor += 1;
    match tag {
        0..=252 => u64::from(tag),
        253 => {
            let end = *cursor + 2;
            let value = u16::from_le_bytes(bytes[*cursor..end].try_into().unwrap());
            *cursor = end;
            u64::from(value)
        }
        254 => {
            let end = *cursor + 4;
            let value = u32::from_le_bytes(bytes[*cursor..end].try_into().unwrap());
            *cursor = end;
            u64::from(value)
        }
        255 => {
            let end = *cursor + 8;
            let value = u64::from_le_bytes(bytes[*cursor..end].try_into().unwrap());
            *cursor = end;
            value
        }
    }
}

/// Change the single input sequence in the PSBTv0 unsigned transaction without touching maps.
/// The wallet builder deliberately defaults to non-RBF; this test needs an explicit BIP125 signal.
fn set_single_psbt_v0_sequence(bytes: &mut [u8], sequence: u32) {
    assert_eq!(&bytes[..5], b"psbt\xff");
    let mut cursor = 5;
    let mut unsigned_tx = None;
    loop {
        let key_len = read_compact_size(bytes, &mut cursor) as usize;
        if key_len == 0 {
            break;
        }
        let key_end = cursor + key_len;
        let key = &bytes[cursor..key_end];
        cursor = key_end;
        let value_len = read_compact_size(bytes, &mut cursor) as usize;
        let value_start = cursor;
        let value_end = value_start + value_len;
        if key == [0] {
            unsigned_tx = Some((value_start, value_end));
        }
        cursor = value_end;
    }

    let (start, end) = unsigned_tx.expect("PSBTv0 unsigned transaction");
    let tx = &mut bytes[start..end];
    assert!(tx.len() >= 4);
    let mut offset = 4;
    assert_eq!(read_compact_size(tx, &mut offset), 1, "one input fixture");
    offset += 32 + 4;
    let script_sig_len = read_compact_size(tx, &mut offset) as usize;
    offset += script_sig_len;
    let sequence_end = offset + 4;
    tx[offset..sequence_end].copy_from_slice(&sequence.to_le_bytes());
}

#[test]
#[ignore = "requires a verified Bitcoin Core installation in HARBOR_BITCOIN_DIR"]
fn offline_regtest_bip84_and_electrum() {
    for electrum in [false, true] {
        let node = Regtest::start();
        let wallet = if electrum {
            keys::restore_electrum_mnemonic(
                "snow nest raise royal more walk demise rotate smooth spirit canyon gun",
                "",
            )
            .unwrap()
        } else {
            keys::restore_mnemonic(WORDS, "").unwrap()
        };
        let script = wallet.account().script_pubkey(0, 5).unwrap();
        let desc = wallet.account().descriptor(0).unwrap();
        let addrs = node.json(&["deriveaddresses", &desc, "[5,5]"]);
        assert_eq!(
            node.json(&["validateaddress", addrs[0].as_str().unwrap()])["scriptPubKey"],
            hex::encode(&script)
        );
        let txid = node.fund(&script);
        let payer = Utxo::new(txid, 0, 5_000_000_000, 0, 5);
        let mut psbt = keys::create_psbt(
            &wallet,
            &[payer],
            &[Payment::new(wallet.address(0, 10).unwrap(), 100_000)],
            4,
            12,
        )
        .unwrap();
        let review = keys::review_psbt_with_account(&psbt, wallet.account()).unwrap();
        let approval = keys::approve_review(&review, true).unwrap();
        keys::sign_psbt(&wallet, &mut psbt, &approval).unwrap();
        let mut tx = keys::extract_signed_transaction(&psbt).unwrap();
        let core = node.json(&["finalizepsbt", &STANDARD.encode(psbt.serialize().unwrap())]);
        assert_eq!(core["complete"], true);
        assert_eq!(core["hex"], hex::encode(&tx));
        node.accepts(&tx);
        // Corrupt S without changing the input, size or transaction id.
        let n = tx.len() - 4 - 34 - 3;
        tx[n] ^= 1;
        node.rejects(&tx);
    }
}

#[test]
#[ignore = "requires a verified Bitcoin Core installation in HARBOR_BITCOIN_DIR"]
fn offline_regtest_zero_sequence_with_zero_locktime_is_final_in_core() {
    let node = Regtest::start();
    let wallet = keys::restore_mnemonic(WORDS, "").unwrap();
    let funding_script = wallet.account().script_pubkey(0, 5).unwrap();
    let coin = Utxo::new(node.fund(&funding_script), 0, 5_000_000_000, 0, 5);

    let psbt = keys::create_psbt(
        &wallet,
        &[coin],
        &[Payment::new(wallet.address(0, 10).unwrap(), 100_000)],
        2,
        0,
    )
    .unwrap();
    let mut encoded = psbt.serialize().unwrap();
    set_single_psbt_v0_sequence(&mut encoded, 0);
    let mut psbt = keys::parse_psbt(&encoded).unwrap();
    let review = keys::review_psbt_with_account(&psbt, wallet.account()).unwrap();
    assert_eq!(review.lock_time, 0);
    assert_eq!(review.input_sequences, vec![0]);
    let approval = keys::approve_review(&review, true).unwrap();
    keys::sign_psbt(&wallet, &mut psbt, &approval).unwrap();
    let raw = keys::extract_signed_transaction(&psbt).unwrap();

    // This checks policy as well as consensus; mining it below proves that Core
    // accepted the exact signed transaction into a valid Regtest block.
    node.accepts(&raw);
    let txid = node.raw(&["sendrawtransaction", &hex::encode(&raw)]);
    let block_hash = node
        .mine_to_script(1, &funding_script)
        .into_iter()
        .next()
        .unwrap();
    let block = node.json(&["getblock", &block_hash, "2"]);
    assert!(
        block["tx"]
            .as_array()
            .unwrap()
            .iter()
            .any(|tx| tx["txid"].as_str() == Some(txid.as_str())),
        "Core should mine the signed zero-sequence transaction"
    );
}

#[test]
#[ignore = "requires a verified Bitcoin Core installation in HARBOR_BITCOIN_DIR"]
fn offline_regtest_independent_multisig_signers() {
    let node = Regtest::start();
    let a = keys::restore_bip48_multisig_mnemonic(WORDS, "one").unwrap();
    let b = keys::restore_bip48_multisig_mnemonic(WORDS, "two").unwrap();
    let c = keys::restore_electrum_multisig_mnemonic(
        "hedgehog sunset update estate number jungle amount piano friend donate upper wool",
        "",
    )
    .unwrap();
    let p = Policy::new(
        2,
        &[
            public_cosigner(&a),
            public_cosigner(&b),
            public_cosigner(&c),
        ],
    )
    .unwrap();
    let desc = p.descriptor(0).unwrap();
    let addrs = node.json(&["deriveaddresses", &desc, "[3,3]"]);
    let script = p.derive(0, 3).unwrap().script_pubkey;
    assert_eq!(
        node.json(&["validateaddress", addrs[0].as_str().unwrap()])["scriptPubKey"],
        hex::encode(&script)
    );
    let coin = Input {
        txid: node.fund(&script),
        vout: 0,
        branch: 0,
        index: 3,
        value: 5_000_000_000,
    };
    let psbt = Packet::payment(&p, &[coin], &p.address(0, 7).unwrap(), 50_000, 900, 2).unwrap();
    let review = psbt.review().unwrap();
    let left = psbt.sign(&a, review.id).unwrap();
    let right = psbt.sign(&c, review.id).unwrap();
    assert_eq!(
        node.json(&["finalizepsbt", &STANDARD.encode(left.serialize().unwrap())])["complete"],
        false
    );
    let both = left.combine(&right).unwrap();
    let core = node.json(&["finalizepsbt", &STANDARD.encode(both.serialize().unwrap())]);
    let mut raw = both.extract().unwrap();
    assert_eq!(core["complete"], true);
    assert_eq!(core["hex"], hex::encode(&raw));
    node.accepts(&raw);
    let tx = chain::Transaction::parse(&raw).unwrap();
    let sig = &tx.inputs[0].witness[1];
    let index = raw.windows(sig.len()).position(|buf| buf == sig).unwrap();
    raw[index + 9] ^= 1;
    node.rejects(&raw);
}

#[test]
#[ignore = "requires a verified Bitcoin Core installation in HARBOR_BITCOIN_DIR"]
fn offline_regtest_rbf_replacement_matches_core_incremental_fee_policy() {
    let node = Regtest::start_with(&["-incrementalrelayfee=0.00001000"]);
    let wallet = keys::restore_mnemonic(WORDS, "").unwrap();
    let funding_script = wallet.account().script_pubkey(0, 5).unwrap();
    let funding_txid = node.fund(&funding_script);
    let coin = Utxo::new(funding_txid, 0, 5_000_000_000, 0, 5);

    let unsigned = keys::create_psbt(
        &wallet,
        &[coin],
        &[Payment::new(wallet.address(0, 10).unwrap(), 1_000_000)],
        2,
        12,
    )
    .unwrap();
    let mut encoded = unsigned.serialize().unwrap();
    set_single_psbt_v0_sequence(&mut encoded, 0xffff_fffd);
    let mut original = keys::parse_psbt(&encoded).unwrap();
    let original_review = keys::review_psbt_with_account(&original, wallet.account()).unwrap();
    assert!(
        original_review
            .input_sequences
            .iter()
            .any(|sequence| *sequence < 0xffff_fffe)
    );
    let original_approval = keys::approve_review(&original_review, true).unwrap();
    keys::sign_psbt(&wallet, &mut original, &original_approval).unwrap();
    let original_tx = keys::extract_signed_transaction(&original).unwrap();
    let original_txid = node.raw(&["sendrawtransaction", &hex::encode(&original_tx)]);

    let too_small = keys::create_rbf_replacement(&original, wallet.account(), 1, 2_000).unwrap();
    let too_small_review = keys::review_psbt_with_account(&too_small, wallet.account()).unwrap();
    assert_eq!(too_small_review.fee_sats, original_review.fee_sats + 1);
    let too_small_approval = keys::approve_review(&too_small_review, true).unwrap();
    let mut too_small = too_small;
    keys::sign_psbt(&wallet, &mut too_small, &too_small_approval).unwrap();
    node.rejects(&keys::extract_signed_transaction(&too_small).unwrap());
    assert_eq!(
        node.json(&["getrawmempool"]),
        serde_json::json!([original_txid])
    );

    let replacement =
        keys::create_rbf_replacement(&original, wallet.account(), 1_000, 8_000).unwrap();
    assert!(
        !replacement.is_finalized(),
        "replacement must require fresh signatures"
    );
    let replacement_review =
        keys::review_psbt_with_account(&replacement, wallet.account()).unwrap();
    let replacement_details = replacement.transaction_details().unwrap();
    let original_details = original.transaction_details().unwrap();
    assert_eq!(replacement_details.inputs, original_details.inputs);
    assert_eq!(
        replacement_details.outputs.len(),
        original_details.outputs.len()
    );
    for (index, (old, new)) in original_details
        .outputs
        .iter()
        .zip(&replacement_details.outputs)
        .enumerate()
    {
        assert_eq!(old.index, new.index);
        assert_eq!(old.script_pubkey, new.script_pubkey);
        if original_review.outputs[index].change_verified {
            assert!(new.value_sats < old.value_sats, "change funds the fee bump");
        } else {
            assert_eq!(new.value_sats, old.value_sats, "recipient output preserved");
        }
    }
    let minimum_increment = replacement_review.estimated_vbytes;
    assert!(replacement_review.fee_sats >= original_review.fee_sats + minimum_increment);
    assert!(replacement_review.fee_sats > original_review.fee_sats);

    let replacement_approval = keys::approve_review(&replacement_review, true).unwrap();
    let mut replacement = replacement;
    keys::sign_psbt(&wallet, &mut replacement, &replacement_approval).unwrap();
    let replacement_tx = keys::extract_signed_transaction(&replacement).unwrap();
    assert_eq!(node.mempool(&replacement_tx)["allowed"], true);
    let replacement_txid = node.raw(&["sendrawtransaction", &hex::encode(&replacement_tx)]);
    assert_ne!(replacement_txid, original_txid);
    let mempool = node.json(&["getrawmempool"]);
    assert_eq!(mempool.as_array().unwrap().len(), 1);
    assert_eq!(mempool[0], replacement_txid);
}

#[test]
#[ignore = "requires a verified Bitcoin Core 32.1 installation in HARBOR_BITCOIN_DIR"]
fn offline_regtest_op_return_policy_and_consensus() {
    let node = Regtest::start_with(&["-acceptnonstdtxn=0"]);
    let wallet = keys::restore_mnemonic(WORDS, "").unwrap();
    let script = wallet.account().script_pubkey(0, 3).unwrap();
    let coin = Utxo::new(node.fund(&script), 0, 5_000_000_000, 0, 3);
    let sign = |data_scripts: &[&[u8]]| {
        let mut psbt = keys::create_watch_psbt_with_data(
            wallet.account(),
            std::slice::from_ref(&coin),
            &[],
            data_scripts,
            2,
            0,
        )
        .unwrap();
        let review = keys::review_psbt_with_account(&psbt, wallet.account()).unwrap();
        assert_eq!(
            review.outputs.iter().filter(|o| o.data.is_some()).count(),
            2
        );
        let approval = keys::approve_review(&review, true).unwrap();
        keys::sign_psbt(&wallet, &mut psbt, &approval).unwrap();
        keys::extract_signed_transaction(&psbt).unwrap()
    };
    let small = [0x6a, 1, 7];
    let mut past_old_limit = vec![0x6a, 0x4c, 84];
    past_old_limit.extend([8; 84]);
    node.accepts(&sign(&[&small, &past_old_limit]));

    let length = 998_000u32;
    let mut large = vec![0x6a, 0x4e];
    large.extend(length.to_le_bytes());
    large.resize(large.len() + length as usize, 9);
    let tx = sign(&[&small, &large]);
    let txid = chain::Transaction::parse_with_limit(&tx, 4_000_000)
        .unwrap()
        .txid
        .to_string();
    let encoded = serde_json::json!([hex::encode(tx)]).to_string();
    let relay = node.json_stdin("testmempoolaccept", &[&encoded]);
    assert_eq!(relay[0]["allowed"], false);
    let payout = format!("raw({})", hex::encode(script));
    let mined = node.json_stdin("generateblock", &[&payout, &encoded]);
    let hash = mined["hash"].as_str().unwrap();
    let block = node.json(&["getblock", hash]);
    assert_eq!(block["tx"][1], txid);
}

#[test]
#[ignore = "requires a verified Bitcoin Core installation in HARBOR_BITCOIN_DIR"]
fn offline_regtest_taproot_keypath_signing_matches_core() {
    let node = Regtest::start();
    let wallet = keys::restore_mnemonic(WORDS, "").unwrap();
    let secret_key = wallet.derive_secret_path(&[123]).unwrap();
    let output_xonly = secret_key.xonly_public_key().unwrap().0;
    let mut script = vec![0x51, 0x20];
    script.extend_from_slice(&output_xonly);
    let txid = node.fund(&script);

    let utxo = keys::TaprootUtxo::new(txid, 0, 5_000_000_000, output_xonly);
    let mut psbt = keys::create_taproot_psbt(
        wallet.account(),
        &[utxo],
        &[Payment::new(wallet.address(0, 10).unwrap(), 100_000)],
        4,
        12,
    )
    .unwrap();
    let review = keys::review_psbt_with_account(&psbt, wallet.account()).unwrap();
    assert!(review.warnings.is_empty());
    let approval = keys::approve_review(&review, true).unwrap();
    keys::sign_taproot_psbt(
        wallet.account(),
        &mut psbt,
        vec![keys::TaprootSigningInput {
            input_index: 0,
            secret_key,
        }],
        &approval,
    )
    .unwrap();

    let core = node.json(&["finalizepsbt", &STANDARD.encode(psbt.serialize().unwrap())]);
    let mut raw = keys::extract_signed_transaction(&psbt).unwrap();
    assert_eq!(core["complete"], true);
    assert_eq!(core["hex"], hex::encode(&raw));
    node.accepts(&raw);

    let parsed = chain::Transaction::parse(&raw).unwrap();
    assert_eq!(parsed.inputs[0].witness.len(), 1);
    let signature = &parsed.inputs[0].witness[0];
    assert_eq!(signature.len(), 64, "Taproot default sighash encoding");
    let signature_start = raw
        .windows(signature.len())
        .position(|window| window == signature)
        .expect("serialized witness signature");
    raw[signature_start + 17] ^= 1;
    node.rejects(&raw);
}
