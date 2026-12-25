use super::*;
#[cfg(feature = "testnet4")]
use bridge::Bridge;
#[cfg(feature = "testnet4")]
use k256::ecdsa::SigningKey;
use rustreexo::mem_forest::MemForest;

#[cfg(feature = "testnet4")]
const NOW: u64 = 1_790_000_000;
fn blocks() -> Vec<Block> {
    (1..=8)
        .map(|h| {
            Block::parse(
                &std::fs::read(format!(
                    "{}/../../fixtures/testnet4/block-{h}.bin",
                    env!("CARGO_MANIFEST_DIR")
                ))
                .unwrap(),
            )
            .unwrap()
        })
        .collect()
}
#[test]
fn leaf_matches_independent_testnet4_sha512_256() {
    let hash = blocks()[0].hash();
    let tx = blocks().remove(0).transactions.remove(0);
    let coin = Coin {
        creation_height: 1,
        is_coinbase: true,
        value_sats: tx.outputs[0].value_sats,
        script_pubkey: tx.outputs[0].script_pubkey.clone(),
    };
    let op = OutPoint {
        txid: tx.txid,
        vout: 0,
    };
    let got = leaf(hash, op, &coin).unwrap();
    // Independently calculated from raw block 1, the 80-byte block header,
    // single-transaction merkle root, and first serialized output.
    assert_eq!(
        hex::encode(got),
        "d4298b0c297c2623ba0b0516e444a6f335239e276555834960fafff3b845fa55"
    );
    let mut wrong = coin.clone();
    wrong.is_coinbase = false;
    assert_ne!(leaf(hash, op, &wrong).unwrap(), got);
    assert_ne!(leaf(Hash256::ZERO, op, &coin).unwrap(), got);
    assert_ne!(leaf(hash, OutPoint { vout: 1, ..op }, &coin).unwrap(), got);
    wrong.script_pubkey = vec![0x6a];
    assert!(leaf(hash, op, &wrong).is_err());
}

#[test]
fn utreexo_proof_covers_outputs_replaced_by_historical_bip30_blocks() {
    for (height, raw, old_txid) in [
        (
            91_842,
            include_bytes!("../../../fixtures/mainnet/bip30-repeat-91842.bin").as_slice(),
            "d5d27987d2a3dfc724e359870c6644b40e497bdc0589a033220fe15429d88599",
        ),
        (
            91_880,
            include_bytes!("../../../fixtures/mainnet/bip30-repeat-91880.bin").as_slice(),
            "e3bf3d07d4b0375638d5f1db5255fe07ba2c4cb067cd81b84ee974b6585fb468",
        ),
    ] {
        let block = Block::parse(raw).unwrap();
        let context = ConsensusContext::test_only_for_block(
            &block,
            harbor_net::Profile::Mainnet,
            height,
            1_290_000_000,
        );
        let required = external(&block, &context).unwrap();
        let overwritten = OutPoint {
            txid: chain::Txid::from_display_hex(old_txid).unwrap(),
            vout: 0,
        };
        assert!(required.contains(&overwritten));
        if height == 91_842 {
            assert_eq!(required, vec![overwritten]);
        } else {
            assert_eq!(required.len(), 2);
            assert!(required.contains(&block.transactions[1].inputs[0].previous_output));
        }
    }
}

#[test]
fn historical_bip30_replacements_delete_old_authenticated_leaves_before_adding_new_ones() {
    let cases = [
        (
            91_842,
            91_812,
            "00000000000af0aed4792b1acee3d966af36cf5def14935db8de83d6f9306f2f",
            "00000000000a4d0a398161ffc163c503763b1f4360639393e0e4c8e300e0caec",
            "d5d27987d2a3dfc724e359870c6644b40e497bdc0589a033220fe15429d88599",
            include_bytes!("../../../fixtures/mainnet/bip30-repeat-91842.bin").as_slice(),
        ),
        (
            91_880,
            91_722,
            "00000000000271a2dc26e7667f8419f2e15416dc6955e5a6c6cdf3f2574dd08e",
            "00000000000743f190a18c5577a3c2d2a1f610ae9601ac046a38084ccb7cd721",
            "e3bf3d07d4b0375638d5f1db5255fe07ba2c4cb067cd81b84ee974b6585fb468",
            include_bytes!("../../../fixtures/mainnet/bip30-repeat-91880.bin").as_slice(),
        ),
    ];

    for (height, birth_height, birth_hash, block_hash, repeated_txid, raw) in cases {
        let block = Block::parse(raw).unwrap();
        let birth_hash = Hash256::from_display_hex(birth_hash).unwrap();
        let coinbase = &block.transactions[0];
        assert_eq!(block.hash().to_display_hex(), block_hash);
        assert_eq!(coinbase.txid.to_display_hex(), repeated_txid);
        let old_coins = coinbase
            .outputs
            .iter()
            .enumerate()
            .filter(|(_, output)| output.script_pubkey.first() != Some(&0x6a))
            .map(|(vout, output)| {
                let outpoint = OutPoint {
                    txid: coinbase.txid,
                    vout: vout as u32,
                };
                let coin = Coin {
                    value_sats: output.value_sats,
                    script_pubkey: output.script_pubkey.clone(),
                    creation_height: birth_height,
                    is_coinbase: true,
                };
                (outpoint, coin)
            })
            .collect::<Vec<_>>();
        assert!(!old_coins.is_empty());

        let old_leaves = old_coins
            .iter()
            .map(|(outpoint, coin)| Hash::from(leaf(birth_hash, *outpoint, coin).unwrap()))
            .collect::<Vec<_>>();
        let new_leaves = old_coins
            .iter()
            .map(|(outpoint, old_coin)| {
                let replacement = Coin {
                    creation_height: height,
                    ..old_coin.clone()
                };
                Hash::from(leaf(block.hash(), *outpoint, &replacement).unwrap())
            })
            .collect::<Vec<_>>();
        assert!(
            old_leaves
                .iter()
                .zip(&new_leaves)
                .all(|(old, new)| old != new)
        );

        let mut forest = MemForest::<Hash>::new();
        forest.modify(&old_leaves, &[]).unwrap();
        let initial_stump = Stump::new()
            .modify(&old_leaves, &[], &rustreexo::proof::Proof::default())
            .unwrap();
        assert_eq!(
            forest
                .get_roots()
                .iter()
                .map(|node| node.get_data())
                .collect::<Vec<_>>(),
            initial_stump.roots
        );

        let old_proof = forest.prove(&old_leaves).unwrap();
        verify::exact(&initial_stump, &old_proof, &old_leaves).unwrap();
        let old_single_proofs = old_leaves
            .iter()
            .map(|old_leaf| forest.prove(&[*old_leaf]).unwrap())
            .collect::<Vec<_>>();

        // rustreexo's modify API removes the authenticated old leaves before
        // adding the repeated outputs, so the txid/vout collision is replaced
        // at the UTXO level rather than counted twice.
        let next_stump = initial_stump
            .modify(&new_leaves, &old_leaves, &old_proof)
            .unwrap();
        forest.modify(&new_leaves, &old_leaves).unwrap();
        assert_eq!(
            forest
                .get_roots()
                .iter()
                .map(|node| node.get_data())
                .collect::<Vec<_>>(),
            next_stump.roots
        );

        for ((old_leaf, old_single_proof), replacement_leaf) in
            old_leaves.iter().zip(&old_single_proofs).zip(&new_leaves)
        {
            assert!(forest.prove(&[*old_leaf]).is_err());
            assert!(verify::exact(&next_stump, old_single_proof, &[*old_leaf]).is_err());
            let replacement_proof = forest.prove(&[*replacement_leaf]).unwrap();
            verify::exact(&next_stump, &replacement_proof, &[*replacement_leaf]).unwrap();
        }
    }
}

#[test]
fn utreexo_bip30_proof_coverage_is_disabled_outside_each_exact_exception() {
    for (height, raw, old_txid) in [
        (
            91_842,
            include_bytes!("../../../fixtures/mainnet/bip30-repeat-91842.bin").as_slice(),
            "d5d27987d2a3dfc724e359870c6644b40e497bdc0589a033220fe15429d88599",
        ),
        (
            91_880,
            include_bytes!("../../../fixtures/mainnet/bip30-repeat-91880.bin").as_slice(),
            "e3bf3d07d4b0375638d5f1db5255fe07ba2c4cb067cd81b84ee974b6585fb468",
        ),
    ] {
        let block = Block::parse(raw).unwrap();
        let overwritten = OutPoint {
            txid: chain::Txid::from_display_hex(old_txid).unwrap(),
            vout: 0,
        };

        for context in [
            ConsensusContext::test_only_for_block(
                &block,
                harbor_net::Profile::Testnet4,
                height,
                1_290_000_000,
            ),
            ConsensusContext::test_only_for_block(
                &block,
                harbor_net::Profile::Mainnet,
                height + 1,
                1_290_000_000,
            ),
        ] {
            assert!(!external(&block, &context).unwrap().contains(&overwritten));
        }

        let mut wrong_hash_block = block.clone();
        wrong_hash_block.header.nonce = wrong_hash_block.header.nonce.wrapping_add(1);
        let exact_height = ConsensusContext::test_only_for_block(
            &block,
            harbor_net::Profile::Mainnet,
            height,
            1_290_000_000,
        );
        assert!(
            !external(&wrong_hash_block, &exact_height)
                .unwrap()
                .contains(&overwritten)
        );
    }
}

#[cfg(feature = "testnet4")]
#[test]
fn bridge_replay_restart_and_pinned_snapshot_keep_distinct_origins() {
    let mut bridge = Bridge::default();
    let mut state = State::genesis();
    let mut headers = HeaderChain::testnet4().unwrap();
    let mut pinned = None;
    assert_eq!(
        State::resume_local(&state.save_local().unwrap(), &headers, &Origin::Genesis).unwrap(),
        state
    );
    for block in blocks() {
        headers.append(block.header, NOW).unwrap();
        let evidence = bridge.process(&headers, &block).unwrap();
        let payload = evidence.encode().unwrap();
        let parsed = Evidence::parse(&payload).unwrap();
        assert_eq!(parsed, evidence);
        for n in 0..payload.len() {
            assert!(Evidence::parse(&payload[..n]).is_err());
        }
        let mut extra = payload.clone();
        extra.push(0);
        assert!(Evidence::parse(&extra).is_err());
        let mut spoof = evidence.clone();
        spoof.block.0[0] ^= 1;
        assert!(state.advance(&headers, &block, &spoof).is_err());
        spoof = evidence.clone();
        spoof.hashes.push([9; 32]);
        assert!(state.advance(&headers, &block, &spoof).is_err());
        let next = state.advance(&headers, &block, &parsed).unwrap();
        assert_eq!(&next, bridge.state());
        assert!(next.advance(&headers, &block, &parsed).is_err());
        let mut local = next.save_local().unwrap();
        assert!(local.len() < 4096);
        state = State::resume_local(&local, &headers, &Origin::Genesis).unwrap();
        assert_eq!(state, next);
        local[10] ^= 1;
        assert!(State::resume_local(&local, &headers, &Origin::Genesis).is_err());
        if let Some(previous) = pinned.take() {
            let previous: State = previous;
            let tip = previous.advance(&headers, &block, &parsed).unwrap();
            assert_eq!(tip.stump, state.stump);
            assert_ne!(tip.origin, state.origin);
            assert!(
                State::resume_local(&tip.save_local().unwrap(), &headers, &Origin::Genesis)
                    .is_err()
            );
            pinned = Some(tip);
        } else if state.height == 4 {
            let signer = SigningKey::from_slice(&[19; 32]).unwrap();
            let commitments = bootstrap::Commitments {
                stump: Some(state.stump.clone()),
                ..Default::default()
            };
            let manifest = bootstrap::issue(&signer, &headers, &commitments, NOW).unwrap();
            let cp = bootstrap::verify(&manifest, signer.verifying_key(), NOW, None).unwrap();
            pinned = Some(State::from_checkpoint(&cp, &headers).unwrap())
        }
    }
    assert_eq!(state.height(), 8);
    assert_eq!(bridge.len(), 8);
    assert_eq!(state.leaves(), 8);
    assert_eq!(state.stump.roots.len(), 1);
    assert_eq!(pinned.unwrap().tip(), state.tip());
}
#[test]
fn nontrivial_delete_proofs_and_promoted_children() {
    let mut forest = MemForest::new();
    let mut state = Stump::new();
    let hashes = (0..37u8)
        .map(|i| Hash::from([i + 1; 32]))
        .collect::<Vec<_>>();
    state = state.modify(&hashes, &[], &Proof::default()).unwrap();
    forest.modify(&hashes, &[]).unwrap();
    for indices in [
        vec![12, 29, 0, 36],
        vec![1, 13, 9, 28],
        vec![14, 15, 11],
        vec![30, 31, 3, 6],
        vec![2, 4, 5, 7, 8, 10, 16, 32, 33, 34, 35],
    ] {
        let spent = indices.into_iter().map(|i| hashes[i]).collect::<Vec<_>>();
        let proof = forest.prove(&spent).unwrap();
        verify::exact(&state, &proof, &spent).unwrap();
        let mut wrong = spent.clone();
        wrong[0] = Hash::from([255; 32]);
        assert!(verify::exact(&state, &proof, &wrong).is_err());
        let mut extra = proof.clone();
        extra.hashes.push(Hash::from([1; 32]));
        assert!(verify::exact(&state, &extra, &spent).is_err());
        for j in 0..proof.hashes.len() {
            let mut bad = proof.clone();
            bad.hashes[j] = Hash::from([128; 32]);
            assert!(verify::exact(&state, &bad, &spent).is_err());
        }
        let mut duplicate = proof.clone();
        duplicate.targets[0] = duplicate.targets[1];
        assert!(verify::exact(&state, &duplicate, &spent).is_err());
        for outside in [u64::MAX, u64::MAX - 1, 1 << 62, 37, 38] {
            let mut invalid = proof.clone();
            invalid.targets[0] = outside;
            assert!(verify::exact(&state, &invalid, &spent).is_err());
        }
        state = state.modify(&[], &spent, &proof).unwrap();
        forest.modify(&[], &spent).unwrap();
        assert!(
            forest
                .get_roots()
                .iter()
                .map(|n| n.get_data())
                .eq(state.roots.iter().copied())
        );
    }
}

#[test]
fn spent_subtree_empty_roots_survive_exact_proof_boundary() {
    let leaf = Hash::from([9; 32]);
    let before_spend = Stump::new()
        .modify(&[leaf], &[], &Proof::default())
        .unwrap();
    let spend_proof = Proof::new(vec![0], vec![]);
    let after_spend = before_spend.modify(&[], &[leaf], &spend_proof).unwrap();
    assert_eq!(after_spend.roots, vec![Hash::Empty]);
    verify::exact(&after_spend, &Proof::default(), &[]).unwrap();
}

#[test]
fn empty_spent_subtree_does_not_block_live_sibling_membership() {
    let leaves = (1..=5)
        .map(|byte| Hash::from([byte; 32]))
        .collect::<Vec<_>>();
    let mut forest = MemForest::new();
    forest.modify(&leaves, &[]).unwrap();
    let stump = Stump::new()
        .modify(&leaves, &[], &Proof::default())
        .unwrap();

    // The first four leaves form a complete subtree. Spending them leaves that
    // subtree's canonical Empty marker beside the fifth, still-live leaf.
    let spent = &leaves[..4];
    let spend_proof = forest.prove(spent).unwrap();
    let after_spend = stump.modify(&[], spent, &spend_proof).unwrap();
    forest.modify(&[], spent).unwrap();
    assert!(after_spend.roots.contains(&Hash::Empty));
    assert!(after_spend.roots.contains(&leaves[4]));
    assert!(
        after_spend
            .roots
            .iter()
            .copied()
            .eq(forest.get_roots().iter().map(|root| root.get_data()))
    );

    let mut serialized = Vec::new();
    after_spend.serialize(&mut serialized).unwrap();
    let imported = bootstrap::parse_stump(&serialized).unwrap();
    assert_eq!(imported, after_spend);

    let live_proof = forest.prove(&[leaves[4]]).unwrap();
    verify::exact(&imported, &live_proof, &[leaves[4]]).unwrap();
}

#[cfg(feature = "testnet4")]
#[test]
fn spent_subtree_empty_roots_survive_checkpoint_import_and_reopen() {
    let leaf = Hash::from([9; 32]);
    let before_spend = Stump::new()
        .modify(&[leaf], &[], &Proof::default())
        .unwrap();
    let spend_proof = Proof::new(vec![0], vec![]);
    let after_spend = before_spend.modify(&[], &[leaf], &spend_proof).unwrap();

    let mut headers = HeaderChain::testnet4().unwrap();
    let first_block = blocks().remove(0);
    headers.append(first_block.header, NOW).unwrap();
    let signer = SigningKey::from_slice(&[23; 32]).unwrap();
    let manifest = bootstrap::issue(
        &signer,
        &headers,
        &bootstrap::Commitments {
            stump: Some(after_spend.clone()),
            ..Default::default()
        },
        NOW,
    )
    .unwrap();
    let checkpoint = bootstrap::verify(&manifest, signer.verifying_key(), NOW, None).unwrap();
    let imported = State::from_checkpoint(&checkpoint, &headers).unwrap();
    assert_eq!(imported.stump, after_spend);

    let local = imported.save_local().unwrap();
    let resumed = State::resume_local(&local, &headers, imported.origin()).unwrap();
    assert_eq!(resumed.stump, imported.stump);
}

#[test]
fn evidence_counts_and_previous_outputs_are_bounded() {
    let coin = Coin {
        value_sats: 900,
        creation_height: 1,
        is_coinbase: false,
        script_pubkey: vec![0x51; 253],
    };
    let data = Evidence {
        height: 2,
        block: Hash256([1; 32]),
        targets: vec![9],
        coins: vec![coin],
        hashes: vec![[7; 32]],
    };
    assert_eq!(
        data.previous_output_scripts().collect::<Vec<_>>(),
        [vec![0x51; 253].as_slice()]
    );
    let raw = data.encode().unwrap();
    assert_eq!(Evidence::parse(&raw).unwrap(), data);
    for i in 0..raw.len() {
        assert!(Evidence::parse(&raw[..i]).is_err())
    }
    for start in [44, 48, 60, 64, 72] {
        let mut malformed = raw.clone();
        malformed[start..start + 8].fill(255);
        assert!(Evidence::parse(&malformed).is_err());
    }
    let mut bad = data.clone();
    bad.coins[0].creation_height = 2;
    assert!(bad.encode().is_err());
}
