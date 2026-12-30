//! Replay Core-generated Regtest blocks through Harbor's header-chain and
//! block/UTXO validators, then compare each transition with Core's exact UTXO
//! RPC view. This checks each header's proof of work and ancestry before
//! deriving a block-bound consensus context. It does not exercise competing
//! branches or establish broad historical consensus equivalence.
#![forbid(unsafe_code)]

mod common;

use std::{
    collections::HashMap,
    time::{SystemTime, UNIX_EPOCH},
};

use chain::{Block, Coin, Network, OutPoint, UtxoLookup, headers::HeaderChain};
use common::Regtest;
use consensus::{ConsensusContext, validate_block};
use wallet_keys::{self as keys, Payment, Utxo};

const WORDS: &str =
    "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";

#[test]
#[ignore = "requires verified Bitcoin Core 32.1 in HARBOR_BITCOIN_DIR"]
fn core_regtest_headers_and_block_transitions_match_core_utxos() {
    let node = Regtest::start();
    assert_eq!(
        node.json(&["getnetworkinfo"])["version"].as_i64(),
        Some(320_100),
        "this differential fixture is pinned to Bitcoin Core 32.1.0"
    );
    let wallet = keys::restore_mnemonic(WORDS, "").unwrap();
    let account = wallet.account();
    let mining_script = account.script_pubkey(0, 0).unwrap();
    let adjusted_time = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("system time must be after the Unix epoch")
        .as_secs();
    let mut headers = HeaderChain::for_network(Network::Regtest).unwrap();

    // Generate a consecutive 101-block Core prefix with coinbase-only bodies.
    // A second block later includes a real, valid P2WPKH spend of height 1's
    // coinbase, which is mature at height 102.
    let mut utxos = TestUtxos::default();
    for height in 1..=101 {
        assert_eq!(node.mine_to_script(1, &mining_script).len(), 1);
        assert_eq!(node.height(), height);
        let block = Block::parse(&node.block_raw_at(height))
            .unwrap_or_else(|error| panic!("Core block {height} failed to parse: {error}"));
        assert_eq!(
            block.transactions.len(),
            1,
            "unexpected tx at height {height}"
        );
        replay_and_compare(
            &node,
            &mut headers,
            &mut utxos,
            &block,
            height,
            adjusted_time,
        );
    }

    let first = Block::parse(&node.block_raw_at(1)).unwrap();
    let funding_tx = &first.transactions[0];
    let funding_output = funding_tx
        .outputs
        .iter()
        .position(|output| output.script_pubkey == mining_script)
        .expect("height 1 coinbase pays the wallet script") as u32;
    let funding_coin = &funding_tx.outputs[funding_output as usize];
    let funding_outpoint = OutPoint {
        txid: funding_tx.txid,
        vout: funding_output,
    };
    assert_eq!(funding_coin.value_sats, 5_000_000_000);
    assert!(utxos.0.contains_key(&funding_outpoint));

    let mut psbt = keys::create_psbt(
        &wallet,
        &[Utxo::new(
            funding_tx.txid.to_display_hex(),
            funding_output,
            funding_coin.value_sats,
            0,
            0,
        )],
        &[Payment::new(wallet.address(0, 10).unwrap(), 100_000)],
        4,
        12,
    )
    .unwrap();
    let review = keys::review_psbt_with_account(&psbt, account).unwrap();
    let approval = keys::approve_review(&review, true).unwrap();
    keys::sign_psbt(&wallet, &mut psbt, &approval).unwrap();
    let spend = keys::extract_signed_transaction(&psbt).unwrap();
    node.accepts(&spend);
    let spend_tx = chain::Transaction::parse(&spend).unwrap();
    assert_eq!(
        node.raw(&["sendrawtransaction", &hex::encode(&spend)]),
        spend_tx.txid.to_display_hex()
    );
    assert_eq!(node.mine_to_script(1, &mining_script).len(), 1);
    assert_eq!(node.height(), 102);

    let spend_block = Block::parse(&node.block_raw_at(102)).unwrap();
    assert!(spend_block.transactions.len() > 1);
    replay_and_compare(
        &node,
        &mut headers,
        &mut utxos,
        &spend_block,
        102,
        adjusted_time,
    );
    assert!(
        node.json(&[
            "gettxout",
            &funding_tx.txid.to_display_hex(),
            &funding_output.to_string(),
            "false",
        ])
        .is_null()
    );
}

#[derive(Default)]
struct TestUtxos(HashMap<OutPoint, Coin>);

impl UtxoLookup for TestUtxos {
    fn get_coin(&self, outpoint: &OutPoint) -> chain::Result<Option<Coin>> {
        Ok(self.0.get(outpoint).cloned())
    }
}

fn replay_and_compare(
    node: &Regtest,
    headers: &mut HeaderChain,
    utxos: &mut TestUtxos,
    block: &Block,
    height: u32,
    adjusted_time: u64,
) {
    headers
        .append(block.header, adjusted_time)
        .unwrap_or_else(|error| panic!("Harbor rejected Core header at height {height}: {error}"));
    assert_eq!(headers.tip().height, height);
    let context = ConsensusContext::from_validated_header_chain(block, height, headers)
        .unwrap_or_else(|error| {
            panic!("Harbor could not derive Core block context at height {height}: {error}")
        });
    let delta = validate_block(block, &context, utxos)
        .unwrap_or_else(|error| panic!("Harbor rejected Core block at height {height}: {error}"));

    // Every block in this fixture has only coinbase transactions before h=102,
    // and h=102 contains one spend of a previous-block coinbase. Thus each
    // consumed outpoint must be in the pre-block local set.
    for outpoint in delta.spends() {
        assert!(
            utxos.0.remove(outpoint).is_some(),
            "Harbor spent an outpoint absent from its pre-block set at height {height}"
        );
        assert!(
            core_utxo(node, *outpoint).is_null(),
            "Core still reports Harbor-spent outpoint {outpoint:?} at height {height}"
        );
    }

    for (outpoint, coin) in delta.creates() {
        assert!(
            !utxos.0.contains_key(outpoint),
            "Harbor created an already-present outpoint {outpoint:?} at height {height}"
        );
        assert_core_coin(node, *outpoint, coin, height);
        utxos.0.insert(*outpoint, coin.clone());
    }
}

fn core_utxo(node: &Regtest, outpoint: OutPoint) -> serde_json::Value {
    let txid = outpoint.txid.to_display_hex();
    let vout = outpoint.vout.to_string();
    node.json(&["gettxout", &txid, &vout, "false"])
}

fn assert_core_coin(node: &Regtest, outpoint: OutPoint, coin: &Coin, height: u32) {
    let output = core_utxo(node, outpoint);
    assert!(
        !output.is_null(),
        "Core lacks Harbor-created outpoint {outpoint:?} at height {height}"
    );
    assert_eq!(
        output["scriptPubKey"]["hex"],
        hex::encode(&coin.script_pubkey),
        "Core script differs for {outpoint:?} at height {height}"
    );
    let core_sats = (output["value"].as_f64().unwrap() * 100_000_000.0).round() as u64;
    assert_eq!(
        core_sats, coin.value_sats,
        "Core value differs for {outpoint:?} at height {height}"
    );
    assert_eq!(
        output["coinbase"].as_bool(),
        Some(coin.is_coinbase),
        "Core coinbase flag differs for {outpoint:?} at height {height}"
    );
}
