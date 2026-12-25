//! A deterministic offline round trip with separate, unmodified Sparrow
//! classes. See scripts/check-sparrow.sh. Public test words, never fund.
#![forbid(unsafe_code)]
use airgap::{Deck, Format, Kind, Payload, Reader};
use multisig::{Input, Packet, Policy, public_cosigner};
use std::{env, fs, path::Path};
const WORDS: &str =
    "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";

fn frames(mut deck: Deck) -> String {
    let mut result = String::new();
    let n = deck.progress().1;
    assert!(n > 1);
    for _ in 0..n / 2 {
        deck.advance(false);
    }
    for _ in 0..n {
        result.push_str(deck.frame());
        result.push('\n');
        deck.advance(false);
    }
    result
}

fn receive(kind: Kind, path: &Path) -> Payload {
    let mut reader = Reader::new(kind);
    let text = fs::read_to_string(path).unwrap();
    let lines = text.lines().collect::<Vec<_>>();
    assert!(lines.len() > 1);
    for frame in lines.iter().rev() {
        if let Some(item) = reader.receive(frame.as_bytes()).unwrap() {
            return item;
        }
    }
    panic!("incomplete exchange: {}", path.display())
}
fn main() {
    let args = env::args().collect::<Vec<_>>();
    let dir = Path::new(&args[2]);
    let signers = ["alpha", "bravo", "charlie"]
        .map(|password| wallet_keys::restore_bip48_multisig_mnemonic(WORDS, password).unwrap());
    let keys = signers.each_ref().map(public_cosigner);
    let p = Policy::new(2, &keys).unwrap();
    let payment = Packet::payment(
        &p,
        &[Input {
            txid: "52".repeat(32),
            vout: 1,
            value: 124_000,
            branch: 0,
            index: 13,
        }],
        &p.address(0, 18).unwrap(),
        52_000,
        410,
        3,
    )
    .unwrap();
    let id = payment.review().unwrap().id;
    let partially_signed = payment.sign(&signers[1], id).unwrap();
    let psbt = partially_signed.serialize().unwrap();
    if args[1] == "emit" {
        fs::create_dir_all(dir).unwrap();
        fs::write(dir.join("network"), harbor_net::NAME).unwrap();
        fs::write(dir.join("first"), p.address(0, 0).unwrap()).unwrap();
        fs::write(dir.join("change"), p.address(1, 7).unwrap()).unwrap();
        fs::write(dir.join("packet.psbt"), &psbt).unwrap();
        fs::write(dir.join("policy"), p.multipath_descriptor().unwrap()).unwrap();
        fs::write(
            dir.join("key.ur"),
            frames(Deck::cosigner(&keys[0], Format::Ur).unwrap()),
        )
        .unwrap();
        for (name, format) in [("bbqr", Format::Bbqr), ("ur", Format::Ur)] {
            fs::write(
                dir.join(format!("packet.{name}")),
                frames(Deck::new(&psbt, format).unwrap()),
            )
            .unwrap();
            fs::write(
                dir.join(format!("policy.{name}")),
                frames(Deck::policy(&p, format).unwrap()),
            )
            .unwrap();
        }
        return;
    }
    assert_eq!(args[1], "verify");
    for format in ["bbqr", "ur"] {
        let Payload::Multisig(returned) =
            receive(Kind::Multisig, &dir.join(format!("out-policy.{format}")))
        else {
            panic!()
        };
        assert_eq!(
            p.multipath_descriptor().unwrap(),
            returned.multipath_descriptor().unwrap()
        );
        let Payload::Psbt(bytes) = receive(Kind::Psbt, &dir.join(format!("out-packet.{format}")))
        else {
            panic!()
        };
        let packet = Packet::parse(&p, &bytes).unwrap();
        assert_eq!(packet.review().unwrap(), partially_signed.review().unwrap());
        let second = payment.sign(&signers[2], id).unwrap();
        assert_eq!(
            packet.combine(&second).unwrap().extract().unwrap(),
            partially_signed
                .combine(&second)
                .unwrap()
                .extract()
                .unwrap()
        );
        println!(
            "Sparrow {format} · policy, both address branches, signed packet and final transaction agree"
        );
    }
    let Payload::Cosigner(name) = receive(Kind::Cosigner, &dir.join("out-key.ur")) else {
        panic!()
    };
    assert_eq!(
        multisig::account(&name).unwrap().account_xpub(),
        signers[0].account_xpub()
    );
}
