//! Public upstream test mnemonics. Never put funds on these addresses.
use chain::Transaction;
use multisig::{
    BsmsDescriptorRecord, BsmsKeyRecord, BsmsToken, Error, Input, Packet, Policy, public_cosigner,
};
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

#[test]
fn bsms_round_one_generates_and_verifies_a_cosigner_key_record() {
    let signer = electrum(A, "").unwrap();
    let token = BsmsToken::no_encryption();
    let record = BsmsKeyRecord::create(&signer, &token, "Harbor cosigner", true).unwrap();
    let encoded = record.export().unwrap();
    assert!(encoded.starts_with("BSMS 1.0\n00\n"));
    assert!(encoded.contains("\nsmp"));

    let imported = BsmsKeyRecord::parse(&encoded).unwrap();
    imported.verify().unwrap();
    assert_eq!(imported.key(), record.key());
    assert_eq!(
        imported.account().unwrap().account_xpub(),
        signer.account_xpub()
    );

    let altered = encoded.replace("Harbor cosigner", "Other cosigner");
    assert!(matches!(
        BsmsKeyRecord::parse(&altered),
        Err(Error::Signature)
    ));
    assert!(BsmsKeyRecord::create(&signer, &token, "Harbor cosigner", false).is_err());
}

#[test]
fn bsms_round_one_accepts_prefixless_bip322_simple_signature() {
    let signer = electrum(A, "").unwrap();
    let token = BsmsToken::no_encryption();
    let record = BsmsKeyRecord::create(&signer, &token, "Harbor cosigner", true).unwrap();
    let encoded = record.serialize_unencrypted().unwrap();
    let mut lines = encoded.lines().map(str::to_owned).collect::<Vec<_>>();
    lines[4] = lines[4].strip_prefix("smp").unwrap().to_owned();

    let imported = BsmsKeyRecord::parse(&lines.join("\n")).unwrap();
    assert_eq!(imported.key(), record.key());
}

#[test]
fn bsms_round_one_verifies_official_bip129_legacy_signature_vector() {
    // Public-only BIP129 1.0 Round 1 vector. The legacy BIP-322 compact signature is accepted.
    const RECORD: &str = concat!(
        "BSMS 1.0\n",
        "00\n",
        "[59865f44/48'/0'/0'/2']026d15412460ba0d881c21837bb999233896085a9ed4e5445bd637c10e579768ba\n",
        "Signer 1 key\n",
        "H6DXgqkCb353BDPkzppMFpOcdJZlpur0WRetQhIBqSn6DFzoQWBtm+ibP5wERDRNi0bxxev9B+FIvyQWq0s6im4="
    );
    let record = BsmsKeyRecord::parse(RECORD).unwrap();
    assert!(record.account().is_err()); // A fixed key verifies but is not a ranged Harbor account.
    assert_eq!(
        record.key(),
        "[59865f44/48'/0'/0'/2']026d15412460ba0d881c21837bb999233896085a9ed4e5445bd637c10e579768ba"
    );
}

#[test]
fn bsms_rejects_an_xpub_with_a_mismatched_origin_even_when_signed() {
    let signer = electrum(A, "").unwrap();
    let bad_key = public_cosigner(&signer).replace("/1h]", "/2h]");
    let unsigned = format!("BSMS 1.0\n00\n{bad_key}\nWrong origin");
    let signature =
        wallet_keys::sign_bip322_simple_multisig_account(&signer, unsigned.as_bytes(), true)
            .unwrap();
    let record = format!("{unsigned}\n{signature}");
    assert!(matches!(BsmsKeyRecord::parse(&record), Err(Error::Origin)));
}

#[test]
fn bsms_round_one_extended_token_encryption_roundtrips_and_rejects_tampering() {
    let signer = electrum(A, "").unwrap();
    let token = BsmsToken::extended([0x42; 16]);
    let record = BsmsKeyRecord::create(&signer, &token, "Harbor encrypted cosigner", true).unwrap();
    let encoded = record.export().unwrap();
    assert!(!encoded.starts_with("BSMS 1.0"));
    let imported = BsmsKeyRecord::decrypt_dat(&token, &encoded).unwrap();
    assert_eq!(imported.key(), record.key());
    assert_eq!(
        imported.account().unwrap().account_xpub(),
        signer.account_xpub()
    );

    let wrong_token = BsmsToken::extended([0x43; 16]);
    assert!(BsmsKeyRecord::decrypt_dat(&wrong_token, &encoded).is_err());
    let mut tampered = encoded.into_bytes();
    let last = tampered.len() - 1;
    tampered[last] = if tampered[last] == b'0' { b'1' } else { b'0' };
    assert!(BsmsKeyRecord::decrypt_dat(&token, std::str::from_utf8(&tampered).unwrap()).is_err());
}

#[cfg(feature = "mainnet")]
#[test]
fn bsms_round_one_matches_official_bip129_standard_encryption_vector() {
    // Public-only BIP129 1.0 STANDARD-mode vector. Keep the vector attributed to the BIP.
    const DAT: &str = concat!(
        "fbdbdb64e6a8231c342131d9f13dcd5a954b4c5021658fa5afcb3fc74dc82706",
        "53f491cfd1431c292d922ea5a5dec3eb8ddaa6ed38ae109e7b040f0f23013e89",
        "a89b4d27476761a01197a3277850b2bc1621ae626efe65f2081eec6eb571c4f7",
        "87bf1c49d061b43f70fd73cb3f37fa591d2400973ac0644c8941a83f1d4155e9",
        "8f01fa2fdeb9f86c2e2413154fd18566a28fb0d9d8bd6172efabcfa6dab09ee",
        "7029bf3dd43376df52c118a6d291ec168f4ec7f7df951dfc6135fd8cb4b234d",
        "a62eaea6017dfe5ca418f083e02e3aba2962ba313ba17b6468c7672fb218329",
        "a9f3fe4e4887fb87dac57c63ebff0e715a44498d18de8afc10e1cfeb46a1fc65",
        "ce871fef8a43b289305433a90c342d025aa4c19454fcfbcf911e9e2f928d5aff",
        "d0536a6ddc2e816"
    );
    let token = BsmsToken::parse_hex("a54044308ceac9b7").unwrap();
    let record = BsmsKeyRecord::decrypt_dat(&token, DAT).unwrap();
    assert_eq!(
        record.key(),
        "[b7868815/48'/0'/0'/2']xpub6FA5rfxJc94K1kNtxRby1hoHwi7YDyTWwx1KUR3FwskaF6HzCbZMz3zQwGnCqdiFeMTPV3YneTGS2YQPiuNYsSvtggWWMQpEJD4jXU7ZzEh"
    );
    assert_eq!(record.export().unwrap(), DAT);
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
fn multisig_review_binds_prevout_script_sequence_and_op_return_bytes() {
    let (policy, _) = fixture();
    let data = [0x6a, 0x04, 0x00, 0xff, 0x41, 0x42];
    let input = coin();
    let packet = Packet::payment_with_data(
        &policy,
        std::slice::from_ref(&input),
        &policy.address(0, 5).unwrap(),
        10_000,
        500,
        7,
        &[&data],
    )
    .unwrap();
    let review = packet.review().unwrap();
    assert_eq!(review.inputs.len(), 1);
    assert_eq!(review.input_details.len(), 1);
    let details = &review.input_details[0];
    assert_eq!(details.txid, input.txid);
    assert_eq!(details.vout, input.vout);
    assert_eq!(details.value, input.value);
    assert_eq!(details.branch, input.branch);
    assert_eq!(details.index, input.index);
    assert_eq!(details.sequence, 0xffff_fffd);
    assert_eq!(
        details.script_pubkey,
        policy
            .derive(input.branch, input.index)
            .unwrap()
            .script_pubkey
    );

    let data_output = review
        .outputs
        .iter()
        .find(|output| output.script_pubkey.first() == Some(&0x6a))
        .unwrap();
    assert_eq!(data_output.value, 0);
    assert_eq!(data_output.script_pubkey, data);
    assert!(data_output.address.is_empty());
    assert_eq!(data_output.change_index, None);

    let parsed = Packet::parse(&policy, &packet.serialize().unwrap()).unwrap();
    let parsed_review = parsed.review().unwrap();
    assert_eq!(parsed_review.input_details, review.input_details);
    assert_eq!(parsed_review.outputs, review.outputs);
}

#[test]
fn overweight_op_return_packet_is_rejected_even_when_psbt_frame_fits() {
    let (policy, [a, _, _]) = fixture();
    // Consensus weight is a transaction rule. The separate 1 MiB cap is only
    // a PSBT/parser resource bound, so this packet fits the frame but not BIP141.
    let data = vec![0x6a; 1_000_000];
    let packet = Packet::payment_with_data(
        &policy,
        &[coin()],
        &policy.address(0, 5).unwrap(),
        10_000,
        500,
        7,
        &[&data],
    )
    .unwrap();
    let frame = packet.serialize().unwrap();
    assert!(frame.len() <= 1_048_576);
    assert!(matches!(packet.review(), Err(Error::Packet)));
    assert!(matches!(packet.sign(&a, [0; 32]), Err(Error::Packet)));
}

#[test]
fn multisig_extract_checks_exact_weight_and_accepts_near_limit_transaction() {
    let (policy, [a, _, c]) = fixture();

    // This transaction's conservative review bound remains below 4,000,000 WU,
    // but the actual DER signatures push the finalized witness just over it.
    let overweight_data = vec![0x6a; 999_800];
    let overweight = Packet::payment_with_data(
        &policy,
        &[coin()],
        &policy.address(0, 5).unwrap(),
        10_000,
        500,
        7,
        &[&overweight_data],
    )
    .unwrap();
    let reviewed = overweight.review().unwrap();
    assert!(overweight.serialize().unwrap().len() <= 1_048_576);
    let a_partial = overweight.sign(&a, reviewed.id).unwrap();
    let c_partial = overweight.sign(&c, reviewed.id).unwrap();
    let finalized = a_partial.combine(&c_partial).unwrap();
    assert!(matches!(finalized.extract(), Err(Error::Packet)));

    // Leave a small margin below the consensus ceiling. OP_RETURN relay policy
    // is intentionally outside this consensus-weight check.
    let near_limit_data = vec![0x6a; 999_500];
    let near_limit = Packet::payment_with_data(
        &policy,
        &[coin()],
        &policy.address(0, 5).unwrap(),
        10_000,
        500,
        7,
        &[&near_limit_data],
    )
    .unwrap();
    let reviewed = near_limit.review().unwrap();
    let a_partial = near_limit.sign(&a, reviewed.id).unwrap();
    let c_partial = near_limit.sign(&c, reviewed.id).unwrap();
    let finalized = a_partial.combine(&c_partial).unwrap();
    let raw = finalized.extract().unwrap();
    assert!(raw.len() <= 1_048_576);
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
