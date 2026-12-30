use super::*;
use qrcode::{Color, QrCode};
fn address() -> String {
    let script = hex::decode("0014751e76e8199196d454941c45d1b3a323f1433bd6").unwrap();
    wallet_keys::script_pubkey_to_testnet_address(&script).unwrap()
}

fn round_trip(frame: &[u8]) -> Vec<u8> {
    let code = QrCode::new(frame).unwrap();
    let w = (code.width() + 8) * 5;
    let mut image = vec![255; w * w];
    for y in 0..code.width() {
        for x in 0..code.width() {
            if code[(x, y)] == Color::Dark {
                for j in (y + 4) * 5..(y + 5) * 5 {
                    image[j * w + (x + 4) * 5..j * w + (x + 5) * 5].fill(0);
                }
            }
        }
    }
    decode(w, w, &image).expect("QR decode")
}

#[test]
fn wallet_password_qr_is_versioned_canonical_and_screen_bound() {
    let password = "00112233445566778899aabbccddeeff";
    let payload = encode_wallet_password_qr(password).unwrap();
    assert_eq!(payload, format!("harbor-unlock:v1:{password}"));
    assert!(encode_wallet_password_qr(&password.to_uppercase()).is_err());
    assert!(encode_wallet_password_qr("too-short").is_err());

    let frame = round_trip(payload.as_bytes());
    let mut reader = Reader::new(Kind::WalletPassword);
    let Some(Payload::WalletPassword(decoded)) = reader.receive(&frame).unwrap() else {
        panic!("wallet password QR did not decode to its dedicated payload");
    };
    assert_eq!(decoded.as_str(), password);
    assert!(reader.receive(&frame).is_err());
    assert!(Reader::new(Kind::Payment).receive(&frame).is_err());

    for invalid in [
        "harbor-unlock:v2:00112233445566778899aabbccddeeff",
        "harbor-unlock:v1:00112233445566778899aabbccddeefg",
        "harbor-unlock:v1:00112233445566778899aabbccddeef",
    ] {
        assert!(decode_wallet_password_qr(invalid.as_bytes()).is_err());
    }
}

#[test]
fn camera_plane_and_payment_uri_guardrails() {
    let address = address();
    let value = format!("bitcoin:{address}?amount=0.00001234");
    let frame = round_trip(value.as_bytes());
    let mut scan = Reader::new(Kind::Payment);
    let Some(Payload::Payment(r)) = scan.receive(&frame).unwrap() else {
        panic!()
    };
    assert_eq!(r.address, address);
    assert_eq!(r.sats, Some(1234));
    assert!(scan.receive(&frame).is_err());
    for query in [
        "amount=-1",
        "amount=0",
        "amount=0.000000001",
        "amount=21000001",
        "amount=1&amount=1",
        "amount=1e-8",
        "amount=1.",
        "amount=1.0&req-foo=mob",
        "r=https://example.org",
        "pj=http://x",
        "amount=1+2",
    ] {
        assert!(recipient(&format!("bitcoin:{address}?{query}")).is_err());
    }
    assert_eq!(btc("1.2").unwrap(), 120000000);
    assert_eq!(
        recipient("1BitcoinEaterAddressDontSendf59kuE").is_ok(),
        harbor_net::MAINNET
    );
    assert!(recipient("https://example.org").is_err());
    assert!(decode(usize::MAX, 150, &[]).is_none());
    assert!(decode(512, 512, &[0; 12]).is_none());
}

#[test]
fn emulator_camera_crop_decodes_an_active_profile_bip21_fixture() {
    let address = address();
    let uri = format!("bitcoin:{address}?amount=0.00001234");
    let code = QrCode::new(uri.as_bytes()).unwrap();
    let border = 4;
    let modules = code.width() + 2 * border;
    let scale = 420 / modules;
    let side = scale * modules;
    let (x0, y0) = (80, 20);
    assert!(x0 + side <= 640 && y0 + side <= 480);

    let mut source = vec![255; 1280 * 960];
    for y in 0..code.width() {
        for x in 0..code.width() {
            if code[(x, y)] == Color::Dark {
                for dy in 0..scale {
                    let row = (y0 + (y + border) * scale + dy) * 1280;
                    let start = row + x0 + (x + border) * scale;
                    source[start..start + scale].fill(0);
                }
            }
        }
    }
    let (rows, trailing) = source.as_chunks::<1280>();
    assert!(trailing.is_empty());
    let cropped: Vec<_> = rows
        .iter()
        .take(480)
        .flat_map(|row| row[..640].iter().copied())
        .collect();
    let decoded = decode(640, 480, &cropped).expect("the emulator crop contains the full QR");
    assert_eq!(decoded, uri.as_bytes());
    let mut reader = Reader::new(Kind::Payment);
    let Some(Payload::Payment(recipient)) = reader.receive(&decoded).unwrap() else {
        panic!("public BIP21 fixture did not decode as a payment");
    };
    assert_eq!(recipient.address, address);
    assert_eq!(recipient.sats, Some(1_234));
}

#[test]
fn unencrypted_bsms_round_one_qr_imports_only_the_verified_xpub() {
    let signer = wallet_keys::restore_electrum_multisig_mnemonic(
        "snow nest raise royal more walk demise rotate smooth spirit canyon gun",
        "",
    )
    .unwrap();
    let record = multisig::BsmsKeyRecord::create(
        &signer,
        &multisig::BsmsToken::no_encryption(),
        "Airgap test cosigner",
        true,
    )
    .unwrap()
    .export()
    .unwrap();
    let frame = round_trip(record.as_bytes());
    let Some(Payload::Cosigner(key)) = Reader::new(Kind::Cosigner).receive(&frame).unwrap() else {
        panic!("verified BSMS key record did not decode as a cosigner")
    };
    assert_eq!(
        multisig::account(&key).unwrap().account_xpub(),
        signer.account_xpub()
    );

    let tampered = record.replace("Airgap test cosigner", "Changed cosigner");
    assert!(
        Reader::new(Kind::Cosigner)
            .receive(tampered.as_bytes())
            .is_err()
    );
}

fn psbt() -> Vec<u8> {
    let mut tx = vec![2, 0, 0, 0, 1];
    tx.extend([7; 32]);
    tx.extend([0; 4]);
    tx.push(0);
    tx.extend([255; 4]);
    tx.push(5);
    for i in 1u64..=5 {
        tx.extend(i.to_le_bytes());
        tx.extend([22, 0, 20]);
        tx.extend([i as u8; 20]);
    }
    tx.extend([0; 4]);
    let mut bytes = b"psbt\xff".to_vec();
    bytes.extend([1, 0, u8::try_from(tx.len()).unwrap()]);
    bytes.extend(tx);
    bytes.extend([0; 7]);
    bytes
}
#[test]
fn exported_frames_decode_from_pixels_in_reverse_order() {
    let data = psbt();
    for format in [Format::Ur, Format::Bbqr] {
        let mut deck = Deck::new(&data, format).unwrap();
        assert!(deck.playing);
        let mut reader = Reader::new(Kind::Psbt);
        let n = deck.progress().1;
        let mut rebuilt = None;
        for _ in 0..n {
            deck.advance(true);
            let part = round_trip(deck.frame().as_bytes());
            assert_eq!(part, deck.frame().as_bytes());
            if let Some(Payload::Psbt(bytes)) = reader.receive(&part).unwrap() {
                rebuilt = Some(bytes)
            } else {
                assert!(reader.receive(&part).unwrap().is_none())
            }
        }
        assert_eq!(rebuilt.unwrap(), data);
        assert_eq!(reader.frames_seen(), n);
        assert_eq!(deck.progress().0, 1);
    }
}

#[test]
fn never_mix_scans_or_treat_text_as_a_signature() {
    let mut reader = Reader::new(Kind::Psbt);
    let a = Deck::new(&psbt(), Format::Ur).unwrap();
    let b = Deck::new(&psbt(), Format::Bbqr).unwrap();
    assert!(reader.receive(a.frame().as_bytes()).unwrap().is_none());
    assert!(matches!(
        reader.receive(b.frame().as_bytes()),
        Err(Error::Conflict)
    ));
    assert!(
        Reader::new(Kind::Payment)
            .receive(a.frame().as_bytes())
            .is_err()
    );
    assert!(
        Reader::new(Kind::Account)
            .receive(address().as_bytes())
            .is_err()
    );
    assert!(Reader::new(Kind::Psbt).receive(&[b'x'; 4097]).is_err());
    assert!(Reader::new(Kind::Psbt).receive(b"c29tZSB0ZXh0").is_err());
}

fn policy() -> multisig::Policy {
    let words = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";
    let members = ["A", "B", "C"].map(|password| {
        multisig::public_cosigner(
            &wallet_keys::restore_bip48_multisig_mnemonic(words, password).unwrap(),
        )
    });
    multisig::Policy::new(2, &members).unwrap()
}
#[test]
fn receive_change_and_cosigner_images_join_mid_loop() {
    let p = policy();
    let public = p.multipath_descriptor().unwrap();
    let key = public
        .split(',')
        .nth(1)
        .unwrap()
        .split("/<")
        .next()
        .unwrap();
    for format in [Format::Bbqr, Format::Ur] {
        for mut deck in [
            Deck::policy(&p, format).unwrap(),
            Deck::cosigner(key, format).unwrap(),
        ] {
            let kind = deck.kind;
            let mut reader = Reader::new(kind);
            let n = deck.progress().1;
            if kind == Kind::Multisig || format == Format::Ur {
                assert!(n > 1 && deck.playing);
            }
            for _ in 0..n / 2 {
                deck.advance(false)
            }
            let mut complete = false;
            for _ in 0..n {
                let bytes = round_trip(deck.frame().as_bytes());
                assert!(
                    Reader::new(Kind::Psbt)
                        .receive(&bytes)
                        .ok()
                        .flatten()
                        .is_none()
                );
                match reader.receive(&bytes).unwrap() {
                    Some(Payload::Multisig(q)) => {
                        assert_eq!(kind, Kind::Multisig);
                        assert_eq!(q.multipath_descriptor().unwrap(), public);
                        for branch in 0..2 {
                            for index in [0, 19, 30] {
                                assert_eq!(
                                    q.address(branch, index).unwrap(),
                                    p.address(branch, index).unwrap()
                                )
                            }
                        }
                        complete = true;
                    }
                    Some(Payload::Cosigner(member)) => {
                        assert_eq!(member, key);
                        complete = true;
                    }
                    None => assert!(reader.receive(&bytes).unwrap().is_none()),
                    _ => panic!("wrong scan type"),
                }
                deck.advance(false)
            }
            assert!(complete);
        }
    }
}
#[test]
fn public_policy_has_no_private_or_ambiguous_interpretation() {
    let p = policy();
    let original = output::policy(&p).unwrap();
    for length in 0..original.len() {
        assert!(output::decode_policy(&original[..length]).is_none());
    }
    let mut trailing = original.clone();
    trailing.push(0);
    assert!(output::decode_policy(&trailing).is_none());
    for (pattern, replace) in [
        (&[0xd9, 1, 151][..], 150u8), // unsorted multi
        (&[0xa6, 2, 0xf4][..], 0xf5), // private key
        (
            &[0xd9, 1, 0x31, 0xa2, 1, 0, 2, harbor_net::COIN_TYPE as u8][..],
            (1 - harbor_net::COIN_TYPE) as u8,
        ),
        (&[0xd9, 1, 0x30, 0xa3, 1, 0x88, 0x18, 48, 0xf5][..], 0xf4), // unhardened
        (&[0xd9, 1, 0x30, 0xa3, 1, 0x88, 0x18, 48][..], 44),         // foreign purpose
        (&[0xa6, 2, 0xf4, 3][..], 2),                                // duplicate field
    ] {
        let mut data = original.clone();
        let pos = data
            .windows(pattern.len())
            .position(|w| w == pattern)
            .unwrap();
        data[pos + pattern.len() - 1] = replace;
        assert!(output::decode_policy(&data).is_none());
    }
    let descriptor = p.multipath_descriptor().unwrap();
    assert!(matches!(
        Reader::new(Kind::Multisig).receive(descriptor.as_bytes()),
        Ok(Some(Payload::Multisig(_)))
    ));
    let bad = descriptor.replacen("2,", "1,", 1);
    assert!(Reader::new(Kind::Multisig).receive(bad.as_bytes()).is_err());
    assert!(
        Reader::new(Kind::Account)
            .receive(descriptor.as_bytes())
            .is_err()
    );
    assert!(
        Reader::new(Kind::Cosigner)
            .receive(descriptor.as_bytes())
            .is_err()
    );
}

#[test]
fn invitation_animation_is_private_typed_bounded_and_detects_mixed_frames() {
    let payload = [b'X'; 2016];
    let deck = Deck::invitation(&payload).unwrap();
    let other = Deck::invitation(&[b'Y'; 2016]).unwrap();
    assert!(Deck::invitation(&[0; 4097]).is_err());
    let mut bad = Reader::new(Kind::Invitation);
    assert!(bad.receive(b"bitcoin:wrong").is_err());
    let mut valid = Reader::new(Kind::Invitation);
    let mut damaged = Reader::new(Kind::Invitation);
    let mut psbt = Reader::new(Kind::Psbt);
    let mut reassembled = false;
    for (n, frame) in deck.frames.iter().enumerate().rev() {
        let data = round_trip(frame.as_bytes());
        let p = valid.receive(&data).unwrap();
        let wrong = damaged.receive(if n == 2 {
            other.frames[n].as_bytes()
        } else {
            data.as_slice()
        });
        let not_psbt = psbt.receive(&data);
        if n == 0 {
            let Some(Payload::Invitation(packet)) = p else {
                panic!("no complete invitation")
            };
            assert_eq!(packet.as_slice(), &payload);
            assert!(matches!(wrong, Err(Error::Conflict)));
            assert!(not_psbt.is_err());
            reassembled = true;
        } else {
            assert!(p.is_none());
            assert!(wrong.unwrap().is_none());
        }
    }
    assert!(reassembled);
}
