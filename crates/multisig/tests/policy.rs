//! Public upstream test mnemonics. Never put funds on these addresses.
use chain::Transaction;
use multisig::{BsmsDescriptorRecord, Error, Input, Packet, Policy, public_cosigner};
use wallet_keys::{
    ElectrumMultisigKeystore as Signer, restore_bip48_multisig_mnemonic as bip48,
    restore_electrum_multisig_mnemonic as electrum,
};
const A: &str = "snow nest raise royal more walk demise rotate smooth spirit canyon gun";
const B: &str = "hedgehog sunset update estate number jungle amount piano friend donate upper wool";
const C: &str =
    "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";
fn fixture() -> (Policy, [Signer; 3]) {
    let signers = [
        electrum(A, "").unwrap(),
        electrum(B, "").unwrap(),
        bip48(C, "").unwrap(),
    ];
    let members = signers.each_ref().map(public_cosigner);
    (Policy::new(2, &members).unwrap(), signers)
}
fn coin() -> Input {
    Input {
        txid: "a5".repeat(32),
        vout: 2,
        value: 203_000,
        branch: 0,
        index: 13,
    }
}
fn payment(p: &Policy) -> Packet {
    let mut b = coin();
    b.vout = 3;
    b.branch = 1;
    b.index = 2;
    Packet::payment(p, &[coin(), b], &p.address(0, 10).unwrap(), 50_000, 600, 7).unwrap()
}

#[test]
fn electrum_vertical_native_segwit_vector() {
    // Witness programs in Electrum tests/test_wallet_vertical.py,
    // test_electrum_multisig_seed_segwit. Only the address HRP changes.
    let a = electrum(A, "").unwrap();
    let b = electrum(B, "").unwrap();
    let p = Policy::new(2, &[b.to_vpub(), a.to_vpub()]).unwrap();
    let q = Policy::new(2, &[public_cosigner(&a), public_cosigner(&b)]).unwrap();
    assert_eq!(
        hex::encode(p.derive(0, 0).unwrap().script_pubkey),
        "002060b226e19a64297ad388b7581397597cdb9a629f452ef4bb2a31137986c60690"
    );
    assert_eq!(
        hex::encode(p.derive(1, 0).unwrap().script_pubkey),
        "002030127abda083b1be7ba761d4996b327ee0679d3f6709ab4d03f74d05cb1d06b9"
    );
    assert_eq!(p.descriptor(0).unwrap(), q.descriptor(0).unwrap());
    for branch in [0, 1] {
        let d = p.descriptor(branch).unwrap();
        let r = Policy::from_descriptor(&d).unwrap();
        assert_eq!(
            r.address(branch, 13).unwrap(),
            p.address(branch, 13).unwrap()
        );
        assert!(Policy::from_descriptor(&d.replace("sortedmulti(2,", "sortedmulti(1,")).is_err());
    }
}

#[test]
fn bsms_round_two_template_roundtrips_and_authenticates_first_address() {
    let (policy, _) = fixture();
    let record = BsmsDescriptorRecord::for_policy(&policy).unwrap();
    assert!(!record.descriptor().contains('#'));
    assert_eq!(record.path_restrictions(), &["/0/*", "/1/*"]);
    assert_eq!(record.first_address(), policy.address(0, 0).unwrap());

    let encoded = record.serialize();
    let imported = BsmsDescriptorRecord::parse(&encoded).unwrap();
    let recovered = imported.verify().unwrap();
    assert_eq!(imported.serialize(), encoded);
    for branch in [0, 1] {
        assert_eq!(
            recovered.address(branch, 0).unwrap(),
            policy.address(branch, 0).unwrap()
        );
    }

    let wrong_address = encoded.replace(record.first_address(), &policy.address(0, 1).unwrap());
    assert!(BsmsDescriptorRecord::parse(&wrong_address).is_err());
    let duplicate_path = encoded.replace("/0/*,/1/*", "/0/*,/0/*");
    assert!(BsmsDescriptorRecord::parse(&duplicate_path).is_err());
    assert!(BsmsDescriptorRecord::parse(&encoded.replace('\n', "\r\n")).is_err());

    let reversed = encoded
        .replace("/0/*,/1/*", "/1/*,/0/*")
        .replace(record.first_address(), &policy.address(1, 0).unwrap());
    assert_eq!(
        BsmsDescriptorRecord::parse(&reversed)
            .unwrap()
            .first_address(),
        policy.address(1, 0).unwrap()
    );

    let concrete = format!(
        "BSMS 1.0\n{}\nNo path restrictions\n{}",
        policy.descriptor(0).unwrap(),
        policy.address(0, 0).unwrap()
    );
    assert_eq!(
        BsmsDescriptorRecord::parse(&concrete)
            .unwrap()
            .verify()
            .unwrap()
            .address(0, 0)
            .unwrap(),
        policy.address(0, 0).unwrap()
    );
    assert!(BsmsDescriptorRecord::parse(&concrete.replacen('#', "#0", 1)).is_err());
}

#[cfg(feature = "mainnet")]
#[test]
fn official_bip129_mainnet_round_two_template_vector() {
    // Public-only BIP129 1.0 test vector. The original descriptor template
    // intentionally has no checksum because `/**` is expanded by its path
    // restrictions before it becomes a concrete BIP380 descriptor.
    const RECORD: &str = concat!(
        "BSMS 1.0\n",
        "wsh(sortedmulti(2,[1cf0bf7e/48'/0'/0'/2']xpub6FL8FhxNNUVnG64YurPd16AfGyvFLhh7S2uSsDqR3Qfcm6o9jtcMYwh6DvmcBF9qozxNQmTCVvWtxLpKTnhVLN3Pgnu2D3pAoXYFgVyd8Yz/**,",
        "[4fc1dd4a/48'/0'/0'/2']xpub6EebMbEps7ZcV3FYEnddRsvrFWDrt2tiPmCeM7pPXQEmphvq9ZfJ1LWFUDjf3vxCeBuPrfyGrMazWUsYsetrnHatQZVLJH7LsgCjtMqdzgj/**))\n",
        "/0/*,/1/*\n",
        "bc1qrgc6p3kylfztu06ysl752gwwuekhvtfh9vr7zg43jvu60mutamcsv948ej"
    );
    let record = BsmsDescriptorRecord::parse(RECORD).unwrap();
    let policy = record.verify().unwrap();
    assert_eq!(policy.threshold(), 2);
    assert_eq!(policy.count(), 2);
    assert_eq!(
        record.first_address(),
        "bc1qrgc6p3kylfztu06ysl752gwwuekhvtfh9vr7zg43jvu60mutamcsv948ej"
    );
    assert_eq!(record.serialize(), RECORD);
}

#[test]
fn complete_nonadjacent_cosigners_and_bip174_roundtrip() {
    let (p, [a, _, c]) = fixture();
    let tx = payment(&p);
    let review = tx.review().unwrap();
    assert_eq!(review.fee, 600);
    assert_eq!(review.outputs[1].change_index, Some(7));
    assert!(matches!(tx.extract(), Err(Error::Pending)));
    assert!(matches!(tx.sign(&a, [0; 32]), Err(Error::Review)));
    let one = tx.sign(&a, review.id).unwrap();
    assert!(one.extract().is_err());
    let two = tx.sign(&c, review.id).unwrap();
    let merged = one.combine(&two).unwrap();
    let finished = Packet::parse(&p, &merged.serialize().unwrap()).unwrap();
    assert_eq!(finished.review().unwrap().signatures, 2);
    let raw = finished.extract().unwrap();
    let signed = Transaction::parse(&raw).unwrap();
    assert_eq!(signed.txid.to_string(), review.txid);
    assert_eq!(signed.inputs.len(), 2);
    for input in &signed.inputs {
        assert_eq!(input.witness.len(), 4);
        assert!(input.witness[0].is_empty());
        assert_eq!(input.witness[1].last(), Some(&1));
    }
    assert_eq!(raw, two.combine(&one).unwrap().extract().unwrap());
    assert_eq!(
        raw,
        one.sign(&c, one.review().unwrap().id)
            .unwrap()
            .extract()
            .unwrap()
    );
}

#[test]
fn one_of_two_policy_signs_and_finalizes_with_one_cosigner() {
    let a = electrum(A, "").unwrap();
    let b = electrum(B, "").unwrap();
    let policy = Policy::new(1, &[public_cosigner(&a), public_cosigner(&b)]).unwrap();
    assert_eq!(policy.threshold(), 1);
    assert_eq!(policy.count(), 2);
    for branch in [0, 1] {
        let descriptor = policy.descriptor(branch).unwrap();
        assert_eq!(Policy::from_descriptor(&descriptor).unwrap().threshold(), 1);
    }

    let packet = Packet::payment(
        &policy,
        &[coin()],
        &policy.address(0, 5).unwrap(),
        10_000,
        500,
        7,
    )
    .unwrap();
    let review = packet.review().unwrap();
    assert_eq!(review.required, 1);
    let signed = packet.sign(&a, review.id).unwrap();
    let raw = signed.extract().unwrap();
    let finalized = Packet::parse(&policy, &signed.serialize().unwrap()).unwrap();
    assert_eq!(finalized.extract().unwrap(), raw);

    assert!(Policy::new(0, &[public_cosigner(&a), public_cosigner(&b)]).is_err());
}

#[test]
fn reject_policy_confusion_invalid_signatures_and_truncation() {
    let (p, [a, b, c]) = fixture();
    assert!(Policy::new(2, &[a.to_vpub(), public_cosigner(&a)]).is_err());
    assert!(Policy::new(2, &[a.to_vpub(), c.to_vpub()]).is_err());
    assert!(Policy::new(2, &[a.to_vpub(), public_cosigner(&c).replace("48h", "49h")]).is_err());
    let tx = payment(&p);
    let signed = tx.sign(&c, tx.review().unwrap().id).unwrap();
    let wire = signed.serialize().unwrap();
    assert!(Packet::parse(&Policy::new(2, &[a.to_vpub(), b.to_vpub()]).unwrap(), &wire).is_err());
    for length in [0, 4, 5, 6, 30, 120, wire.len() - 1] {
        assert!(Packet::parse(&p, &wire[..length]).is_err())
    }
    let mut edited = wire.clone();
    edited.push(0);
    assert!(Packet::parse(&p, &edited).is_err());
    let key = c.derive_public_key(0, 13).unwrap();
    let marker = [&[34, 2][..], &key].concat();
    let pos = wire
        .windows(marker.len())
        .position(|slice| slice == marker)
        .unwrap()
        + marker.len();
    for offset in [pos + 10, pos + wire[pos] as usize] {
        let mut modified = wire.clone();
        modified[offset] ^= 1;
        assert!(matches!(
            Packet::parse(&p, &modified),
            Err(Error::Signature)
        ));
    }
    let mut modified = wire.clone();
    let pos = wire
        .windows(8)
        .position(|s| s == 203_000u64.to_le_bytes())
        .unwrap();
    modified[pos] ^= 1;
    assert!(Packet::parse(&p, &modified).is_err());
    let mut altered = coin();
    altered.vout = 4;
    let unrelated =
        Packet::payment(&p, &[altered], &p.address(0, 3).unwrap(), 10_000, 500, 1).unwrap();
    assert!(signed.combine(&unrelated).is_err());
    assert!(
        Packet::payment(
            &p,
            &[coin(), coin()],
            &p.address(0, 1).unwrap(),
            1000,
            300,
            2
        )
        .is_err()
    );
}
