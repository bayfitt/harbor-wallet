use qr_codec::{
    BbqrDecoder, BbqrEncoder, BbqrEncoding, BbqrFileType, CryptoAccount, QrCodecError, UrDecoder,
    UrPayload, encode_crypto_account, encode_crypto_psbt,
};

#[test]
fn bbqr_spec_example_header_and_out_of_order_reassembly() {
    // The B$HP0300 / 0301 / 0302 header form and equal full-size blocks are
    // taken from the public BBQr specification's worked example.
    let first = format!("B$HP0300{}", "AA".repeat(500));
    let second = format!("B$HP0301{}", "BB".repeat(500));
    let last = "B$HP0302A1B2C3";
    let mut decoder = BbqrDecoder::new();
    assert!(decoder.push(last).unwrap().is_none());
    assert!(decoder.push(&second).unwrap().is_none());
    let file = decoder.push(&first).unwrap().unwrap();
    assert_eq!(file.file_type, BbqrFileType::Psbt);
    assert_eq!(file.data.len(), 1_003);
    assert_eq!(&file.data[..3], &[0xaa; 3]);
    assert_eq!(&file.data[500..503], &[0xbb; 3]);
    assert_eq!(&file.data[1_000..], &[0xa1, 0xb2, 0xc3]);
}

#[test]
fn bbqr_roundtrips_all_mandatory_encodings_and_limits_frames() {
    let data: Vec<u8> = (0..=255).cycle().take(30_000).collect();
    for encoding in [
        BbqrEncoding::Hex,
        BbqrEncoding::Base32,
        BbqrEncoding::ZlibBase32,
    ] {
        let encoder = BbqrEncoder::new(&data, BbqrFileType::Binary, encoding, 1_050).unwrap();
        assert!(encoder.frames().iter().all(|frame| frame.len() <= 1_050));
        let mut decoder = BbqrDecoder::new();
        let mut output = None;
        for frame in encoder.frames().iter().rev() {
            if let Some(file) = decoder.push(frame).unwrap() {
                output = Some(file);
            }
        }
        let file = output.unwrap();
        assert_eq!(file.file_type, BbqrFileType::Binary);
        assert_eq!(file.data, data);
    }
    let encoder =
        BbqrEncoder::new(b"foobar", BbqrFileType::Text, BbqrEncoding::Base32, 40).unwrap();
    assert_eq!(encoder.frames(), &["B$2U0100MZXW6YTBOI"]);
}

#[test]
fn bbqr_rejects_malformed_and_conflicting_frames() {
    let mut decoder = BbqrDecoder::new();
    assert_eq!(decoder.push("B$HP0000AA"), Err(QrCodecError::InvalidHeader));
    assert_eq!(decoder.push("B$HP0101AA"), Err(QrCodecError::InvalidHeader));
    assert_eq!(
        decoder.push("B$HP0100aA"),
        Err(QrCodecError::InvalidPayload)
    );
    assert_eq!(
        decoder.push("B$HP0100AAjunk"),
        Err(QrCodecError::InvalidPayload)
    );

    let mut decoder = BbqrDecoder::new();
    assert!(decoder.push("B$HP0200AA").unwrap().is_none());
    assert_eq!(
        decoder.push("B$HP0200BB"),
        Err(QrCodecError::ConflictingPart)
    );
    assert_eq!(
        decoder.push("B$HT0201CC"),
        Err(QrCodecError::InconsistentPart)
    );
}

#[test]
fn crypto_psbt_ur_single_and_fountain_roundtrip_and_tamper_checks() {
    let psbt = minimal_v0_psbt();
    let cbor_len = minicbor::to_vec(minicbor::bytes::ByteVec::from(psbt.clone()))
        .unwrap()
        .len();
    let mut single = encode_crypto_psbt(&psbt, cbor_len).unwrap();
    assert!(!single.is_multipart());
    let frame = single.next_part().unwrap();
    assert!(frame.starts_with("ur:crypto-psbt/"));
    let mut decoder = UrDecoder::new();
    assert!(decoder.receive(&frame).unwrap());
    assert_eq!(
        decoder.into_payload().unwrap(),
        UrPayload::CryptoPsbt(psbt.clone())
    );

    let mut encoder = encode_crypto_psbt(&psbt, 24).unwrap();
    assert!(encoder.is_multipart());
    let count = encoder.fragment_count();
    let parts: Vec<String> = (0..count).map(|_| encoder.next_part().unwrap()).collect();
    let mut decoder = UrDecoder::new();
    let mut complete = false;
    for frame in parts.iter().rev() {
        complete = decoder.receive(frame).unwrap();
    }
    assert!(complete);
    assert_eq!(
        decoder.into_payload().unwrap(),
        UrPayload::CryptoPsbt(psbt.clone())
    );

    let mut decoder = UrDecoder::new();
    assert_eq!(
        decoder.receive("ur:crypto-psbt/not-bytewords"),
        Err(QrCodecError::InvalidUr)
    );
    assert!(encode_crypto_psbt(b"not a psbt", 100).is_err());
    let mut malformed = psbt.clone();
    malformed.pop();
    assert!(matches!(
        encode_crypto_psbt(&malformed, 100),
        Err(QrCodecError::InvalidPsbt)
    ));
}

#[test]
fn seedsigner_external_crypto_psbt_fountain_vector_decodes() {
    use base64::Engine;

    let mut lines = include_str!("data/seedsigner_crypto_psbt.txt")
        .lines()
        .filter(|line| !line.starts_with('#'));
    let expected = base64::engine::general_purpose::STANDARD
        .decode(lines.next().expect("published PSBT"))
        .unwrap();
    let frames: Vec<&str> = lines.collect();
    assert_eq!(frames.len(), 29);

    let mut decoder = UrDecoder::new();
    let mut complete = false;
    for frame in frames {
        complete = decoder.receive(frame).unwrap();
    }
    assert!(complete);
    assert_eq!(
        decoder.into_payload().unwrap(),
        UrPayload::CryptoPsbt(expected)
    );
}

#[test]
fn official_bcr_2020_015_crypto_account_vector_roundtrips_exactly() {
    // BCR-2020-015's published example account, decoded from its published UR.
    let official = "ur:crypto-account/oeadcyemrewytyaolttaadeetaadmutaaddloxaxhdclaxwmfmdeiamecsdsemgtvsjzcncygrkowtrontzschgezokstswkkscfmklrtauteyaahdcxiehfonurdppfyntapejpproypegrdawkgmaewejlsfdtsrfybdehcaflmtrlbdhpamtaaddyoeadlncsdwykaeykaeykaocyemrewytyaycynlytsnyltaadeetaadmhtaadmwtaaddloxaxhdclaostvelfemdyynwydwyaievosrgmambklovabdgypdglldvespsthysadamhpmjeinaahdcxntdllnaaeykoytdacygegwhgjsiyonpywmcmrpwphsvodsrerozsbyaxluzcoxdpamtaaddyoeadlncsehykaeykaeykaocyemrewytyaycypdbskeuytaadeetaadmwtaaddloxaxhdclaxzcfxeegdrpmogrgwkbzctlttweadkiengrwlhtprremouoluutqdpfbncedkynfhaahdcxjpwevdeogthttkmeswzcolcpsaahcfnshkhtehytclmnteatmoteadtlwynnftloamtaaddyoeadlncsghykaeykaeykaocyemrewytyaycybthlvytstaadeetaadmhtaadnytaaddloxaxhdclaxhhsnhdrpftdwuocntilydibehnecmovdfekpjkclcslasbhkpawsaddmcmmnahnyaahdcxlotedtndfymyltclhlmtpfsadscnhtztaolbnnkistaedegwfmmedreetnwmcycnamtaaddyoeadlfcsdpykaocyemrewytyaycyemrewytytaadeetaadmhtaadmetaadnytaaddloxaxhdclaxdwkswmztpytnswtsecnblfbayajkdldeclqzzolrsnhljedsgminetytbnahatbyaahdcxkkguwsvyimjkvwteytwztyswvendtpmncpasfrrylprnhtkblndrgrmkoyjtbkrpamtaaddyoeadlocsdyykaeykaeykadykaocyemrewytyaycyhkrpnddrtaadeetaadmetaadnytaaddloxaxhdclaohnhffmvsbndslrfgclpfjejyatbdpebacnzokotofxntaoemvskpaowmryfnotfgaahdcxdlnbvecentssfsssgylnhkrstoytecrdlyadrekirfaybglahltalsrfcaeerobwamtaaddyoeadlocsdyykaeykaeykaoykaocyemrewytyaycyhkrpnddrtaadeetaadnltaaddloxaxhdclaorkrhkeytwsoykorletwstbwycagtbsotmeptjkesgwrfcmveskvdmngujzttgtdpaahdcxgrfgmuvyylmwcxjtttechplslgoegagaptdniatidmhdmebdwfryfsnsdkcplyvaamtaaddyoeadlncshfykaeykaeykaocyemrewytyaycytostatbngmdavolk";
    let mut decoder = UrDecoder::new();
    assert!(decoder.receive(official).unwrap());
    let UrPayload::CryptoAccount(account) = decoder.into_payload().unwrap() else {
        panic!("wrong UR payload type");
    };
    assert_eq!(account.fingerprint(), [0x37, 0xb5, 0xee, 0xd4]);
    assert_eq!(account.output_descriptors().len(), 7);
    let expected_cbor = ur::ur::decode(official).unwrap().1;
    assert_eq!(account.to_cbor().unwrap(), expected_cbor);
    let mut encoder = encode_crypto_account(&account, expected_cbor.len()).unwrap();
    assert_eq!(encoder.next_part().unwrap(), official);
}

#[test]
fn crypto_account_rejects_bad_maps_tags_and_trailing_data() {
    assert!(CryptoAccount::from_cbor(&[0xa0]).is_err());
    assert!(CryptoAccount::new([0; 4], vec![vec![0xd9, 0x00, 0x01, 0x00]]).is_err());
}

#[test]
fn crypto_account_exports_only_active_profile_bip84_public_descriptor() {
    let fingerprint = [0x37, 0xb5, 0xee, 0xd4];
    let output = active_wpkh_output(false, harbor_net::COIN_TYPE);
    let account = CryptoAccount::new(fingerprint, vec![output]).unwrap();
    let descriptor = account.active_wpkh_descriptor().unwrap();
    let extended_prefix = if harbor_net::MAINNET { "xpub" } else { "tpub" };
    assert!(descriptor.starts_with(&format!(
        "wpkh([37b5eed4/84h/{}h/0h]{extended_prefix}",
        harbor_net::COIN_TYPE
    )));
    assert!(descriptor.split('#').next().unwrap().ends_with("/0/*)"));
    assert!(!descriptor.contains("xprv"));

    let parsed = wallet_keys::Account::from_descriptor(&descriptor).unwrap();
    assert_eq!(parsed.fingerprint(), Some(fingerprint));
    assert_eq!(
        parsed.derivation_path(),
        &[84 | (1 << 31), harbor_net::COIN_TYPE | (1 << 31), 1 << 31]
    );

    let tpub = descriptor
        .split_once(']')
        .unwrap()
        .1
        .split_once('/')
        .unwrap()
        .0;
    let payload = bs58::decode(tpub).with_check(None).into_vec().unwrap();
    assert_eq!(&payload[..4], &harbor_net::XPUB);
    assert_eq!(payload[4], 3);
    let wallet = wallet_keys::restore_mnemonic(
        "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about",
        "",
    )
    .unwrap();
    let wallet_payload = bs58::decode(wallet.account_xpub())
        .with_check(None)
        .into_vec()
        .unwrap();
    assert_eq!(&payload[5..9], &wallet_payload[5..9]);
    assert_eq!(&payload[9..13], &(1_u32 << 31).to_be_bytes());
    assert_eq!(&payload[45..], &wallet_payload[45..]);

    let private = CryptoAccount::new(
        fingerprint,
        vec![active_wpkh_output(true, harbor_net::COIN_TYPE)],
    )
    .unwrap();
    assert_eq!(
        private.active_wpkh_descriptor(),
        Err(QrCodecError::InvalidCbor)
    );
    let wrong_coin_type = if harbor_net::MAINNET { 1 } else { 0 };
    let other_profile = CryptoAccount::new(
        fingerprint,
        vec![active_wpkh_output(false, wrong_coin_type)],
    )
    .unwrap();
    assert_eq!(
        other_profile.active_wpkh_descriptor(),
        Err(QrCodecError::InvalidCbor)
    );
}

fn minimal_v0_psbt() -> Vec<u8> {
    // BIP174 PSBT with an unsigned one-input/one-output transaction.
    let mut tx = vec![1, 0, 0, 0, 1];
    tx.extend([0; 32]);
    tx.extend([0xff; 4]);
    tx.push(0);
    tx.extend([0xff; 4]);
    tx.push(1);
    tx.extend([0; 8]);
    tx.push(0);
    tx.extend([0; 4]);
    let mut psbt = b"psbt\xff".to_vec();
    psbt.extend([1, 0, tx.len() as u8]);
    psbt.extend(tx);
    psbt.push(0);
    psbt.push(0);
    psbt.push(0);
    psbt
}

fn active_wpkh_output(private: bool, coin_type: u32) -> Vec<u8> {
    let wallet = wallet_keys::restore_mnemonic(
        "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about",
        "",
    )
    .unwrap();
    let extended_key = bs58::decode(wallet.account_xpub())
        .with_check(None)
        .into_vec()
        .unwrap();
    let mut encoder = minicbor::Encoder::new(Vec::new());
    encoder
        .tag(minicbor::data::Tag::new(308))
        .unwrap()
        .tag(minicbor::data::Tag::new(404))
        .unwrap()
        .tag(minicbor::data::Tag::new(303))
        .unwrap();
    encoder.map(if private { 6 } else { 5 }).unwrap();
    if private {
        encoder.u8(2).unwrap().bool(true).unwrap();
    }
    encoder.u8(3).unwrap().bytes(&extended_key[45..78]).unwrap();
    encoder.u8(4).unwrap().bytes(&extended_key[13..45]).unwrap();
    encoder
        .u8(5)
        .unwrap()
        .tag(minicbor::data::Tag::new(305))
        .unwrap()
        .map(1)
        .unwrap()
        .u8(2)
        .unwrap()
        .i64(if harbor_net::MAINNET { 0 } else { 1 })
        .unwrap();
    encoder
        .u8(6)
        .unwrap()
        .tag(minicbor::data::Tag::new(304))
        .unwrap()
        .map(2)
        .unwrap()
        .u8(1)
        .unwrap()
        .array(6)
        .unwrap()
        .u8(84)
        .unwrap()
        .bool(true)
        .unwrap()
        .u32(coin_type)
        .unwrap()
        .bool(true)
        .unwrap()
        .u8(0)
        .unwrap()
        .bool(true)
        .unwrap()
        .u8(2)
        .unwrap()
        .u32(0x37b5_eed4)
        .unwrap();
    encoder
        .u8(8)
        .unwrap()
        .u32(u32::from_be_bytes(extended_key[5..9].try_into().unwrap()))
        .unwrap();
    encoder.into_writer()
}
