//! Differential checks between Core's isolated regtest RPC and the Rust
//! transaction/block validator. These tests are intentionally ignored by
//! default and never enable regtest in the application runtime.
#![forbid(unsafe_code)]

mod common;

use base64::{Engine, engine::general_purpose::STANDARD};
use chain::{
    Block, Coin, Hash256, OutPoint, Transaction, TxOutput, Txid, UtxoLookup,
    block::compute_merkle_root, sha256d,
};
use common::Regtest;
use consensus::{ConsensusContext, validate_block};
use sha2::{Digest, Sha256};
use wallet_keys::{self as keys, Payment, Utxo};

const WORDS: &str =
    "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";

#[test]
#[ignore = "requires a verified Bitcoin Core installation in HARBOR_BITCOIN_DIR"]
fn core_regtest_p2wpkh_spends_match_rust_block_transitions() {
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
        let account = wallet.account();
        let funding_script = account.script_pubkey(0, 5).unwrap();
        let funding_txid = node.fund(&funding_script);
        assert_eq!(node.height(), 101);
        let destination = wallet.address(0, 10).unwrap();

        let utxo = Utxo::new(funding_txid.clone(), 0, 5_000_000_000, 0, 5);
        let mut psbt = keys::create_psbt(
            &wallet,
            &[utxo],
            &[Payment::new(destination, 100_000)],
            4,
            12,
        )
        .unwrap();
        let review = keys::review_psbt_with_account(&psbt, account).unwrap();
        let approval = keys::approve_review(&review, true).unwrap();
        keys::sign_psbt(&wallet, &mut psbt, &approval).unwrap();
        let valid_raw = keys::extract_signed_transaction(&psbt).unwrap();
        let valid_tx = Transaction::parse(&valid_raw).unwrap();
        let core_finalize =
            node.json(&["finalizepsbt", &STANDARD.encode(psbt.serialize().unwrap())]);
        assert_eq!(core_finalize["complete"], true);
        assert_eq!(core_finalize["hex"], hex::encode(&valid_raw));
        node.accepts(&valid_raw);

        let mut invalid_raw = valid_raw.clone();
        let signature = &valid_tx.inputs[0].witness[0];
        assert!(signature.len() > 8);
        let signature_start = invalid_raw
            .windows(signature.len())
            .position(|window| window == signature)
            .expect("serialized witness signature is present");
        invalid_raw[signature_start + signature.len() - 2] ^= 1;
        node.rejects(&invalid_raw);
        let invalid_tx = Transaction::parse(&invalid_raw).unwrap();

        let submitted_txid = node.raw(&["sendrawtransaction", &hex::encode(&valid_raw)]);
        assert_eq!(submitted_txid, valid_tx.txid.to_display_hex());
        node.mine_to_script(1, &funding_script);
        assert_eq!(node.height(), 102);
        let mined_block = Block::parse(&node.block_raw_at(102)).unwrap();
        assert!(
            mined_block
                .transactions
                .iter()
                .any(|tx| tx.txid == valid_tx.txid)
        );

        // This is a transaction-consensus differential only. Regtest headers
        // are not admitted into the Testnet4 header chain or runtime network.
        let spent = OutPoint {
            txid: Txid::from_display_hex(&funding_txid).unwrap(),
            vout: 0,
        };
        let utxos = OneCoin::new(
            spent,
            Coin {
                value_sats: 5_000_000_000,
                script_pubkey: funding_script.clone(),
                creation_height: 1,
                is_coinbase: true,
            },
        );
        let context = ConsensusContext::test_only_for_block(
            &mined_block,
            harbor_net::Profile::Regtest,
            102,
            0,
        );
        let delta = validate_block(&mined_block, &context, &utxos).unwrap();
        assert!(delta.spends().contains(&spent));
        assert!(
            node.json(&["gettxout", &funding_txid, "0", "false"])
                .is_null()
        );
        for (outpoint, coin) in delta.creates() {
            let outpoint_txid = outpoint.txid.to_display_hex();
            let vout = outpoint.vout.to_string();
            let core_output = node.json(&["gettxout", &outpoint_txid, &vout, "false"]);
            assert!(!core_output.is_null(), "Rust retained an output Core spent");
            assert_eq!(
                core_output["scriptPubKey"]["hex"],
                hex::encode(&coin.script_pubkey)
            );
            assert_eq!(
                core_output["value"].as_f64().unwrap(),
                coin.value_sats as f64 / 100_000_000.0
            );
        }

        let invalid_block = candidate_block(&mined_block, vec![invalid_tx]);
        let invalid_context = ConsensusContext::test_only_for_block(
            &invalid_block,
            harbor_net::Profile::Regtest,
            102,
            0,
        );
        let error = validate_block(&invalid_block, &invalid_context, &utxos).unwrap_err();
        assert!(
            matches!(error, consensus::ConsensusError::InvalidScript(_)),
            "Core rejected the bad signature, Rust returned {error}"
        );
    }
}

#[test]
#[ignore = "requires a verified Bitcoin Core installation in HARBOR_BITCOIN_DIR"]
fn core_regtest_cltv_and_csv_acceptance_matches_rust() {
    let node = Regtest::start();
    let wallet = keys::restore_mnemonic(WORDS, "").unwrap();
    let destination = wallet.account().script_pubkey(0, 10).unwrap();
    let witness_script = vec![
        0x63, // OP_IF
        1, 101, 0xb1, // OP_CHECKLOCKTIMEVERIFY
        0x75, // OP_DROP
        0x51, // OP_TRUE
        0x67, // OP_ELSE
        0x51, // OP_1
        0xb2, // OP_CHECKSEQUENCEVERIFY
        0x75, // OP_DROP
        0x51, // OP_TRUE
        0x68, // OP_ENDIF
    ];
    let mut funding_script = vec![0x00, 0x20];
    funding_script.extend_from_slice(&Sha256::digest(&witness_script));
    let funding_txid = node.fund(&funding_script);
    assert_eq!(node.height(), 101);
    let outpoint = OutPoint {
        txid: Txid::from_display_hex(&funding_txid).unwrap(),
        vout: 0,
    };
    let utxos = OneCoin::new(
        outpoint,
        Coin {
            value_sats: 5_000_000_000,
            script_pubkey: funding_script.clone(),
            creation_height: 1,
            is_coinbase: true,
        },
    );

    let valid_cltv = witness_spend(
        outpoint,
        0xffff_fffe,
        101,
        vec![vec![1], witness_script.clone()],
        &destination,
    );
    let future_cltv = witness_spend(
        outpoint,
        0xffff_fffe,
        102,
        vec![vec![1], witness_script.clone()],
        &destination,
    );
    let valid_csv = witness_spend(
        outpoint,
        1,
        0,
        vec![Vec::new(), witness_script.clone()],
        &destination,
    );
    let immature_csv = witness_spend(
        outpoint,
        102,
        0,
        vec![Vec::new(), witness_script],
        &destination,
    );

    let decisions = [
        (&valid_cltv, true),
        (&future_cltv, false),
        (&valid_csv, true),
        (&immature_csv, false),
    ];
    for (raw, expected) in decisions {
        let result = node.mempool(raw);
        assert_eq!(result["allowed"], expected, "Core: {result}");
    }

    // Use a real Core coinbase/header as the base for candidate transaction
    // blocks. The modified candidates are only fed to transaction consensus;
    // their headers are deliberately not claimed to be proof-of-work valid.
    node.mine_to_script(1, &funding_script);
    assert_eq!(node.height(), 102);
    let base_block = Block::parse(&node.block_raw_at(102)).unwrap();
    for (raw, expected) in decisions {
        let tx = Transaction::parse(raw).unwrap();
        let candidate = candidate_block(&base_block, vec![tx]);
        let context =
            ConsensusContext::test_only_for_block(&candidate, harbor_net::Profile::Regtest, 102, 0);
        let rust_accepts = validate_block(&candidate, &context, &utxos).is_ok();
        assert_eq!(
            rust_accepts, expected,
            "Rust candidate block differed from Core"
        );
    }

    let txid = node.raw(&["sendrawtransaction", &hex::encode(&valid_csv)]);
    let valid_csv_tx = Transaction::parse(&valid_csv).unwrap();
    assert_eq!(txid, valid_csv_tx.txid.to_display_hex());
    node.mine_to_script(1, &funding_script);
    assert_eq!(node.height(), 103);
    let confirmed = Block::parse(&node.block_raw_at(103)).unwrap();
    let delta = validate_block(
        &confirmed,
        &ConsensusContext::test_only_for_block(&confirmed, harbor_net::Profile::Regtest, 103, 0),
        &utxos,
    )
    .unwrap();
    assert!(delta.spends().contains(&outpoint));
    assert!(
        delta
            .creates()
            .iter()
            .any(|(created, _)| created.txid == valid_csv_tx.txid && created.vout == 0)
    );
}

struct OneCoin {
    outpoint: OutPoint,
    coin: Coin,
}

impl OneCoin {
    fn new(outpoint: OutPoint, coin: Coin) -> Self {
        Self { outpoint, coin }
    }
}

impl UtxoLookup for OneCoin {
    fn get_coin(&self, outpoint: &OutPoint) -> chain::Result<Option<Coin>> {
        Ok((*outpoint == self.outpoint).then(|| self.coin.clone()))
    }
}

fn witness_spend(
    outpoint: OutPoint,
    sequence: u32,
    lock_time: u32,
    witness: Vec<Vec<u8>>,
    output_script: &[u8],
) -> Vec<u8> {
    let mut raw = Vec::new();
    raw.extend_from_slice(&2i32.to_le_bytes());
    raw.extend_from_slice(&[0, 1]);
    compact_size(1, &mut raw);
    raw.extend_from_slice(&outpoint.txid.0.0);
    raw.extend_from_slice(&outpoint.vout.to_le_bytes());
    var_bytes(&[], &mut raw);
    raw.extend_from_slice(&sequence.to_le_bytes());
    compact_size(1, &mut raw);
    raw.extend_from_slice(&4_999_990_000u64.to_le_bytes());
    var_bytes(output_script, &mut raw);
    compact_size(witness.len() as u64, &mut raw);
    for item in witness {
        var_bytes(&item, &mut raw);
    }
    raw.extend_from_slice(&lock_time.to_le_bytes());
    raw
}

fn candidate_block(base: &Block, spends: Vec<Transaction>) -> Block {
    let mut transactions = Vec::with_capacity(spends.len() + 1);
    transactions.push(base.transactions[0].clone());
    transactions.extend(spends);
    update_witness_commitment(&mut transactions);

    let txids = transactions.iter().map(|tx| tx.txid.0).collect::<Vec<_>>();
    let merkle_root = compute_merkle_root(&txids).unwrap();
    let mut raw = base.header.serialize().to_vec();
    raw[36..68].copy_from_slice(&merkle_root.0);
    compact_size(transactions.len() as u64, &mut raw);
    for transaction in &transactions {
        raw.extend_from_slice(&serialize_transaction(transaction));
    }
    Block::parse(&raw).unwrap()
}

fn update_witness_commitment(transactions: &mut [Transaction]) {
    if !transactions
        .iter()
        .skip(1)
        .any(|tx| tx.inputs.iter().any(|input| !input.witness.is_empty()))
    {
        return;
    }
    {
        let input = &mut transactions[0].inputs[0];
        if input.witness.is_empty() {
            input.witness.push(vec![0; 32]);
        }
        assert_eq!(input.witness.len(), 1);
        assert_eq!(input.witness[0].len(), 32);
    }
    let reserved = transactions[0].inputs[0].witness[0].clone();

    let mut witness_hashes = Vec::with_capacity(transactions.len());
    witness_hashes.push(Hash256::ZERO);
    witness_hashes.extend(transactions.iter().skip(1).map(|tx| tx.wtxid.0));
    let root = compute_merkle_root(&witness_hashes).unwrap();
    let mut preimage = [0u8; 64];
    preimage[..32].copy_from_slice(&root.0);
    preimage[32..].copy_from_slice(&reserved);
    let commitment = sha256d(&preimage);
    let prefix = [0x6a, 0x24, 0xaa, 0x21, 0xa9, 0xed];
    let coinbase = &mut transactions[0];
    if let Some(output) = coinbase
        .outputs
        .iter_mut()
        .find(|output| output.script_pubkey.len() >= 38 && output.script_pubkey[..6] == prefix)
    {
        output.script_pubkey[6..38].copy_from_slice(&commitment.0);
    } else {
        let mut script = prefix.to_vec();
        script.extend_from_slice(&commitment.0);
        coinbase.outputs.push(TxOutput {
            value_sats: 0,
            script_pubkey: script,
        });
    }
    let encoded_coinbase = serialize_transaction(&transactions[0]);
    transactions[0] = Transaction::parse(&encoded_coinbase).unwrap();
}

fn serialize_transaction(tx: &Transaction) -> Vec<u8> {
    let has_witness = tx.inputs.iter().any(|input| !input.witness.is_empty());
    let mut raw = Vec::new();
    raw.extend_from_slice(&tx.version.to_le_bytes());
    if has_witness {
        raw.extend_from_slice(&[0, 1]);
    }
    compact_size(tx.inputs.len() as u64, &mut raw);
    for input in &tx.inputs {
        raw.extend_from_slice(&input.previous_output.txid.0.0);
        raw.extend_from_slice(&input.previous_output.vout.to_le_bytes());
        var_bytes(&input.script_sig, &mut raw);
        raw.extend_from_slice(&input.sequence.to_le_bytes());
    }
    compact_size(tx.outputs.len() as u64, &mut raw);
    for output in &tx.outputs {
        raw.extend_from_slice(&output.value_sats.to_le_bytes());
        var_bytes(&output.script_pubkey, &mut raw);
    }
    if has_witness {
        for input in &tx.inputs {
            compact_size(input.witness.len() as u64, &mut raw);
            for item in &input.witness {
                var_bytes(item, &mut raw);
            }
        }
    }
    raw.extend_from_slice(&tx.lock_time.to_le_bytes());
    raw
}

fn var_bytes(value: &[u8], out: &mut Vec<u8>) {
    compact_size(value.len() as u64, out);
    out.extend_from_slice(value);
}

fn compact_size(value: u64, out: &mut Vec<u8>) {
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
