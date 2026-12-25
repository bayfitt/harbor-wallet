use bootstrap::*;
use chain::{
    Hash256, Network,
    headers::{BlockHeader, HeaderChain},
};
use k256::ecdsa::SigningKey;
use rustreexo::{node_hash::BitcoinNodeHash, proof::Proof, stump::Stump};
const NOW: u64 = 1_800_000_000;
fn signing(seed: u8) -> SigningKey {
    SigningKey::from_slice(&[seed; 32]).unwrap()
}
fn headers() -> HeaderChain {
    let blocks: Vec<_> = include_str!("../../../fixtures/testnet4/headers.hex")
        .lines()
        .map(|x| BlockHeader::parse(&hex::decode(x).unwrap()).unwrap())
        .collect();
    HeaderChain::from_headers(Network::Testnet4, &blocks, NOW).unwrap()
}
#[test]
fn signed_import_reopens_only_after_acceptance_and_rejects_rollback() {
    let key = signing(8);
    let trusted = parse_public(&public(key.verifying_key())).unwrap();
    let mut coins = Vec::new();
    let f = coins::Encoder::new(&mut coins, 2)
        .unwrap()
        .finish()
        .unwrap();
    let meta = Commitments {
        filter: Some(Hash256([1; 32])),
        stump: Some(Stump::new()),
        coins: Some(f),
    };
    let raw = issue(&key, &headers(), &meta, NOW).unwrap();
    let cp = verify(&raw, &trusted, NOW, None).unwrap();
    assert_eq!(
        cp.tip().to_display_hex(),
        "000000001fed1a914651afc36574003c5300cac5df738c3976f28d54f7096253"
    );
    assert_eq!(cp.height(), 2);
    assert_eq!(cp.commitments().filter, meta.filter);
    assert_eq!(cp.commitments().stump, meta.stump);
    assert_eq!(cp.commitments().coins, Some(f));
    assert!(matches!(
        verify(&raw, &trusted, NOW, Some((cp.height(), cp.tip()))),
        Err(Error::Rollback)
    ));
    assert!(matches!(
        verify(&raw, &trusted, NOW, Some((1, Hash256::ZERO))),
        Err(Error::Fork)
    ));
    assert!(matches!(
        verify(&raw, &trusted, NOW + 604801, None),
        Err(Error::Clock)
    ));
    assert!(matches!(
        verify(&raw, &trusted, NOW - 601, None),
        Err(Error::Clock)
    ));
    assert!(reopen(&raw, &trusted, cp.id(), NOW + 604801).is_ok());
    assert!(reopen(&raw, &trusted, [0; 32], NOW).is_err());
}
#[test]
fn signatures_are_pinned_and_cover_all_fields() {
    let key = signing(1);
    let other = signing(2);
    let data = issue(&key, &headers(), &Commitments::default(), NOW).unwrap();
    assert!(matches!(
        verify(&data, other.verifying_key(), NOW, None),
        Err(Error::Signature)
    ));
    assert!(parse_public("123").is_err());
    for i in 0..data.len() {
        let mut corrupted = data.clone();
        corrupted[i] ^= 1;
        assert!(verify(&corrupted, key.verifying_key(), NOW, None).is_err());
        assert!(verify(&data[..i], key.verifying_key(), NOW, None).is_err());
    }
    let mut trailing = data;
    trailing.push(0);
    assert!(verify(&trailing, key.verifying_key(), NOW, None).is_err());
}
#[test]
fn canonical_accumulator_and_epoch_window() {
    let mut bytes = Vec::new();
    Stump {
        leaves: 3,
        roots: vec![BitcoinNodeHash::Some([1; 32]), BitcoinNodeHash::Placeholder],
    }
    .serialize(&mut bytes)
    .unwrap();
    assert!(parse_stump(&bytes).is_err());
    assert!(parse_stump(&[255; 16]).is_err());
    assert!(parse_stump(&[0; 17]).is_err());

    for malformed in [
        Stump {
            leaves: 3,
            roots: vec![BitcoinNodeHash::Some([2; 32])],
        },
        Stump {
            leaves: 1,
            roots: vec![BitcoinNodeHash::Some([3; 32]), BitcoinNodeHash::Empty],
        },
        Stump {
            leaves: 0,
            roots: vec![BitcoinNodeHash::Empty],
        },
    ] {
        let mut encoded = Vec::new();
        malformed.serialize(&mut encoded).unwrap();
        assert!(parse_stump(&encoded).is_err());
    }

    assert_eq!(context_start(2015), 0);
    assert_eq!(context_start(2016), 2005);
    assert_eq!(context_start(4031), 2005);
}

#[test]
fn stump_import_preserves_empty_roots_after_spends_and_empty_genesis() {
    let empty = Stump::new();
    let mut empty_bytes = Vec::new();
    empty.serialize(&mut empty_bytes).unwrap();
    assert_eq!(parse_stump(&empty_bytes).unwrap(), empty);

    let leaf = BitcoinNodeHash::from([9; 32]);
    let before_spend = Stump::new()
        .modify(&[leaf], &[], &Proof::default())
        .unwrap();
    let spend_proof = Proof::new(vec![0], vec![]);
    let after_spend = before_spend.modify(&[], &[leaf], &spend_proof).unwrap();
    assert_eq!(
        after_spend,
        Stump {
            leaves: 1,
            roots: vec![BitcoinNodeHash::Empty]
        }
    );
    let mut spent_bytes = Vec::new();
    after_spend.serialize(&mut spent_bytes).unwrap();
    assert_eq!(parse_stump(&spent_bytes).unwrap(), after_spend);

    let key = signing(9);
    let raw = issue(
        &key,
        &headers(),
        &Commitments {
            stump: Some(after_spend.clone()),
            ..Default::default()
        },
        NOW,
    )
    .unwrap();
    let imported = verify(&raw, key.verifying_key(), NOW, None).unwrap();
    assert_eq!(imported.commitments().stump, Some(after_spend));
}
