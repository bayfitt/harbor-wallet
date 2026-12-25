//! The public test vectors are always used with an isolated regtest chain.
#![forbid(unsafe_code)]
mod common;
use base64::{Engine, engine::general_purpose::STANDARD};
use common::Regtest;
use multisig::{Input, Packet, Policy, public_cosigner};
use wallet_keys::{self as keys, Payment, Utxo};
const WORDS: &str =
    "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";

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
