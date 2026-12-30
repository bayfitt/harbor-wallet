use private_payments::{
    ACTIVE_SILENT_PAYMENT_HRP, Bip47Catalog, Bip47Network, Bip47Wallet, FrozenNotificationUtxo,
    InputKind, PaymentCode, PaymentRequest, ScanInput, ScanTransaction, SenderInput,
    SilentPaymentAddress, SilentPaymentKeys, SilentPaymentWatchOnlyScanner,
    blind_notification_payload, create_silent_payment_outputs, notification_op_return_script,
    ordinary_spendable_balance, parse_notification_op_return_script,
    reject_frozen_notification_inputs, scan_silent_payment_transaction,
    unblind_notification_payload,
};
#[cfg(feature = "testnet4")]
use private_payments::{
    SILENT_PAYMENT_K_MAX, SilentPaymentTweakData, derive_watch_only_match_key,
    derive_watch_only_match_signing_key, scan_silent_payment_transaction_watch_only,
};
use ripemd::Ripemd160;
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::{fs, path::PathBuf};
use wallet_keys::{DerivedSecretKey, restore_mnemonic};
use zeroize::Zeroizing;

fn vector_file(name: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("tests/vectors")
        .join(name)
}

fn from_hex(text: &str) -> Vec<u8> {
    assert_eq!(text.len() % 2, 0, "test vector hex has odd length");
    text.as_bytes()
        .as_chunks::<2>()
        .0
        .iter()
        .map(|pair| {
            let digit = |byte: u8| match byte {
                b'0'..=b'9' => byte - b'0',
                b'a'..=b'f' => byte - b'a' + 10,
                b'A'..=b'F' => byte - b'A' + 10,
                _ => panic!("invalid test vector hex"),
            };
            digit(pair[0]) * 16 + digit(pair[1])
        })
        .collect()
}

fn hex(bytes: &[u8]) -> String {
    const CHARS: &[u8; 16] = b"0123456789abcdef";
    let mut result = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        result.push(CHARS[(byte >> 4) as usize] as char);
        result.push(CHARS[(byte & 15) as usize] as char);
    }
    result
}

fn secret_from_hex(text: &str) -> DerivedSecretKey {
    let bytes = from_hex(text);
    let bytes: [u8; 32] = bytes.try_into().expect("32-byte test private key");
    DerivedSecretKey::from_zeroizing_bytes(Zeroizing::new(bytes)).expect("valid test key")
}

fn array<const N: usize>(text: &str) -> [u8; N] {
    from_hex(text).try_into().expect("test vector byte length")
}

fn witness_items(value: &Value) -> Vec<Vec<u8>> {
    if let Some(items) = value.as_array() {
        return items
            .iter()
            .filter_map(Value::as_str)
            .map(from_hex)
            .collect();
    }
    let Some(text) = value.as_str() else {
        return Vec::new();
    };
    let bytes = from_hex(text);
    if bytes.is_empty() {
        return Vec::new();
    }
    let mut position = 0;
    let Some(count) = compact_size(&bytes, &mut position) else {
        return Vec::new();
    };
    let mut result = Vec::with_capacity(count as usize);
    for _ in 0..count {
        let Some(length) = compact_size(&bytes, &mut position) else {
            return Vec::new();
        };
        let Some(end) = position.checked_add(length as usize) else {
            return Vec::new();
        };
        if end > bytes.len() {
            return Vec::new();
        }
        result.push(bytes[position..end].to_vec());
        position = end;
    }
    if position == bytes.len() {
        result
    } else {
        Vec::new()
    }
}

fn compact_size(bytes: &[u8], position: &mut usize) -> Option<u64> {
    let first = *bytes.get(*position)?;
    *position += 1;
    match first {
        0..=252 => Some(u64::from(first)),
        253 => {
            let end = position.checked_add(2)?;
            let value = u16::from_le_bytes(bytes.get(*position..end)?.try_into().ok()?);
            *position = end;
            Some(u64::from(value))
        }
        254 => {
            let end = position.checked_add(4)?;
            let value = u32::from_le_bytes(bytes.get(*position..end)?.try_into().ok()?);
            *position = end;
            Some(u64::from(value))
        }
        255 => {
            let end = position.checked_add(8)?;
            let value = u64::from_le_bytes(bytes.get(*position..end)?.try_into().ok()?);
            *position = end;
            Some(value)
        }
    }
}

fn script_pushes(script: &[u8]) -> Vec<Vec<u8>> {
    let mut result = Vec::new();
    let mut position = 0usize;
    while position < script.len() {
        let opcode = script[position];
        position += 1;
        let length = match opcode {
            0 => {
                result.push(Vec::new());
                continue;
            }
            1..=75 => usize::from(opcode),
            0x4c => {
                let Some(value) = script.get(position) else {
                    break;
                };
                position += 1;
                usize::from(*value)
            }
            0x4d => {
                let Some(end) = position.checked_add(2) else {
                    break;
                };
                let Some(raw) = script.get(position..end) else {
                    break;
                };
                position = end;
                usize::from(u16::from_le_bytes([raw[0], raw[1]]))
            }
            0x4e => {
                let Some(end) = position.checked_add(4) else {
                    break;
                };
                let Some(raw) = script.get(position..end) else {
                    break;
                };
                position = end;
                u32::from_le_bytes(raw.try_into().expect("four bytes")) as usize
            }
            0x4f => {
                result.push(vec![0x81]);
                continue;
            }
            0x51..=0x60 => {
                result.push(vec![opcode - 0x50]);
                continue;
            }
            _ => continue,
        };
        let Some(end) = position.checked_add(length) else {
            break;
        };
        let Some(data) = script.get(position..end) else {
            break;
        };
        result.push(data.to_vec());
        position = end;
    }
    result
}

fn hash160(data: &[u8]) -> [u8; 20] {
    Ripemd160::digest(Sha256::digest(data)).into()
}

fn compressed_pubkey(pushes: &[Vec<u8>]) -> Option<[u8; 33]> {
    pushes
        .iter()
        .rev()
        .find(|item| item.len() == 33 && matches!(item[0], 2 | 3))?
        .as_slice()
        .try_into()
        .ok()
}

fn txid_outpoint(input: &Value) -> [u8; 36] {
    let mut outpoint = [0u8; 36];
    let txid = array::<32>(input["txid"].as_str().expect("txid"));
    outpoint[..32].copy_from_slice(&txid.iter().rev().copied().collect::<Vec<_>>());
    outpoint[32..].copy_from_slice(&input["vout"].as_u64().expect("vout").to_le_bytes()[..4]);
    outpoint
}

fn classify_input(input: &Value) -> (InputKind, Option<[u8; 33]>, bool) {
    let script = from_hex(
        input["prevout"]["scriptPubKey"]["hex"]
            .as_str()
            .expect("prevout script"),
    );
    let script_sig = from_hex(input["scriptSig"].as_str().unwrap_or_default());
    let pushes = script_pushes(&script_sig);
    let witness = witness_items(&input["txinwitness"]);
    if script.len() == 34 && script[0..2] == [0x51, 0x20] {
        let mut key = [0u8; 33];
        key[0] = 2;
        key[1..].copy_from_slice(&script[2..]);
        let nums = witness.iter().any(|control| {
            control.len() >= 33
                && (control.len() - 33).is_multiple_of(32)
                && control[0] & 0xfe == 0xc0
                && control[1..33]
                    == array::<32>(
                        "50929b74c1a04954b78b4b6035e97a5e078a5a0f28ec96d547bfee9ace803ac0",
                    )
        });
        return (InputKind::TaprootKeyOrScriptPath, Some(key), nums);
    }
    if script.len() == 22 && script[0..2] == [0x00, 0x14] {
        let public_key = compressed_pubkey(&witness);
        return (
            if public_key.is_some() {
                InputKind::P2wpkh
            } else {
                InputKind::Unsupported
            },
            public_key,
            false,
        );
    }
    if script.len() == 23 && script[0] == 0xa9 && script[1] == 0x14 && script[22] == 0x87 {
        let redeem = pushes.last().map(Vec::as_slice).unwrap_or_default();
        let valid_nested =
            redeem.len() == 22 && redeem[0..2] == [0x00, 0x14] && hash160(redeem) == script[2..22];
        if valid_nested {
            let public_key = compressed_pubkey(&witness);
            return (
                if public_key.is_some() {
                    InputKind::P2shP2wpkh
                } else {
                    InputKind::Unsupported
                },
                public_key,
                false,
            );
        }
        return (InputKind::Unsupported, None, false);
    }
    if script.len() == 25 && script[0..3] == [0x76, 0xa9, 0x14] && script[23..] == [0x88, 0xac] {
        let public_key = script
            .get(3..23)
            .and_then(|expected_hash| {
                script_sig.windows(33).rev().find(|candidate| {
                    matches!(candidate[0], 2 | 3) && hash160(candidate) == expected_hash
                })
            })
            .and_then(|candidate| candidate.try_into().ok());
        return (
            if public_key.is_some() {
                InputKind::P2pkh
            } else {
                InputKind::Unsupported
            },
            public_key,
            false,
        );
    }
    (InputKind::Unsupported, None, false)
}

#[cfg(feature = "testnet4")]
fn sender_inputs(vin: &[Value]) -> Vec<SenderInput> {
    vin.iter()
        .map(|input| {
            let outpoint = txid_outpoint(input);
            let (kind, _, skip_nums) = classify_input(input);
            let kind = if skip_nums {
                InputKind::Unsupported
            } else {
                kind
            };
            if let Some(secret) = input["private_key"].as_str() {
                if kind != InputKind::Unsupported {
                    SenderInput::new(outpoint, kind, secret_from_hex(secret))
                } else {
                    SenderInput::public_only(outpoint, kind)
                }
            } else {
                SenderInput::public_only(outpoint, kind)
            }
        })
        .collect()
}

fn scan_inputs(vin: &[Value]) -> Vec<ScanInput> {
    vin.iter()
        .filter_map(|input| {
            let (kind, public_key, skip_nums) = classify_input(input);
            let outpoint = txid_outpoint(input);
            let mut scan_input = if let Some(public_key) = public_key {
                ScanInput::new(outpoint, kind, public_key).ok()?
            } else {
                ScanInput::ineligible(outpoint)
            };
            if skip_nums {
                scan_input = scan_input.skip_nums_taproot();
            }
            Some(scan_input)
        })
        .collect()
}

#[cfg(feature = "testnet4")]
fn sender_requests(recipients: &[Value]) -> Vec<PaymentRequest> {
    recipients
        .iter()
        .map(|recipient| {
            let scan = array::<33>(recipient["scan_pub_key"].as_str().expect("scan key"));
            let spend = array::<33>(recipient["spend_pub_key"].as_str().expect("spend key"));
            let address = SilentPaymentAddress::new(scan, spend).expect("test address keys");
            PaymentRequest::new(address, 0)
                .with_count(recipient["count"].as_u64().unwrap_or(1) as u32)
        })
        .collect()
}

#[cfg(feature = "testnet4")]
fn expected_sender_output_sets(expected: &Value) -> Vec<Vec<String>> {
    expected["outputs"]
        .as_array()
        .into_iter()
        .flatten()
        .map(|group| {
            if let Some(values) = group.as_array() {
                values
                    .iter()
                    .filter_map(Value::as_str)
                    .map(str::to_owned)
                    .collect()
            } else {
                group.as_str().map(str::to_owned).into_iter().collect()
            }
        })
        .collect()
}

fn taproot_outputs(outputs: &[Value]) -> Vec<[u8; 32]> {
    outputs
        .iter()
        .filter_map(|output| {
            let text = output.as_str()?;
            Some(array::<32>(text))
        })
        .collect()
}

// These raw-key BIP352 vectors do not depend on network parameters. Run the
// complete reference suite once in the Testnet4 matrix entry; every profile
// still runs the profile-specific HRP and derivation tests below.
#[cfg(feature = "testnet4")]
#[test]
fn bip352_official_sending_vectors() {
    let vectors: Vec<Value> = serde_json::from_slice(
        &fs::read(vector_file("bip352.json")).expect("cached official BIP352 vectors"),
    )
    .expect("valid vector JSON");
    for (case_index, case) in vectors.iter().enumerate() {
        for sending in case["sending"].as_array().expect("sending cases") {
            let inputs = sender_inputs(sending["given"]["vin"].as_array().expect("sender inputs"));
            let requests = sender_requests(
                sending["given"]["recipients"]
                    .as_array()
                    .expect("sender recipients"),
            );
            let expected_sets = expected_sender_output_sets(&sending["expected"]);
            let actual = create_silent_payment_outputs(inputs, &requests);
            if expected_sets.is_empty() || expected_sets.iter().all(Vec::is_empty) {
                assert!(
                    actual.is_err(),
                    "case {case_index} ({}) should reject sending",
                    case["comment"].as_str().unwrap_or("unnamed")
                );
                continue;
            }
            let mut actual: Vec<String> = actual
                .unwrap_or_else(|error| {
                    panic!(
                        "sender case {case_index} ({}): {error}",
                        case["comment"].as_str().unwrap_or("unnamed")
                    )
                })
                .iter()
                .map(|output| hex(&output.xonly_pubkey))
                .collect();
            actual.sort();
            let matches = expected_sets.into_iter().any(|mut expected| {
                expected.sort();
                actual == expected
            });
            assert!(
                matches,
                "sender case {case_index} ({}): got {actual:?}",
                case["comment"].as_str().unwrap_or("unnamed")
            );
        }
    }
}

#[cfg(feature = "testnet4")]
#[test]
fn bip352_official_receiving_vectors_and_k8() {
    let vectors: Vec<Value> = serde_json::from_slice(
        &fs::read(vector_file("bip352.json")).expect("cached official BIP352 vectors"),
    )
    .expect("valid vector JSON");
    let mut saw_k8 = false;
    for (case_index, case) in vectors.iter().enumerate() {
        for receiving in case["receiving"].as_array().expect("receiving cases") {
            let key_material = &receiving["given"]["key_material"];
            let scan_key =
                secret_from_hex(key_material["scan_priv_key"].as_str().expect("scan secret"));
            let spend_key = secret_from_hex(
                key_material["spend_priv_key"]
                    .as_str()
                    .expect("spend secret"),
            );
            let labels: Vec<u32> = receiving["given"]["labels"]
                .as_array()
                .into_iter()
                .flatten()
                .filter_map(Value::as_u64)
                .map(|label| label as u32)
                .collect();
            let outputs = taproot_outputs(
                receiving["given"]["outputs"]
                    .as_array()
                    .map(Vec::as_slice)
                    .unwrap_or_default(),
            );
            let transaction = ScanTransaction {
                has_taproot_output: !outputs.is_empty(),
                spends_future_segwit: false,
                inputs: scan_inputs(
                    receiving["given"]["vin"]
                        .as_array()
                        .expect("receiver inputs"),
                ),
                taproot_outputs: outputs,
            };
            let found =
                scan_silent_payment_transaction(&scan_key, &spend_key, &labels, &transaction)
                    .expect("valid receiver vector");
            let watch_only = scan_silent_payment_transaction_watch_only(
                &scan_key,
                &spend_key.public_key_sec1().unwrap(),
                &labels,
                &transaction,
            )
            .expect("watch-only receiver vector");
            let indexed_scan = if let Some(tweak_data) =
                SilentPaymentTweakData::from_transaction(&transaction)
                    .expect("valid receiver tweak data")
            {
                let scanner = SilentPaymentWatchOnlyScanner::new(
                    secret_from_hex(key_material["scan_priv_key"].as_str().expect("scan secret")),
                    spend_key.public_key_sec1().unwrap(),
                    labels.clone(),
                )
                .expect("watch-only scanner");
                scanner
                    .scan_tweak_data(&tweak_data, &transaction.taproot_outputs)
                    .expect("indexed receiver vector")
            } else {
                Vec::new()
            };
            assert_eq!(
                watch_only
                    .iter()
                    .map(|output| (
                        output.output_index,
                        output.k,
                        output.label,
                        output.output_xonly_pubkey,
                    ))
                    .collect::<Vec<_>>(),
                indexed_scan
                    .iter()
                    .map(|output| (
                        output.output_index,
                        output.k,
                        output.label,
                        output.output_xonly_pubkey,
                    ))
                    .collect::<Vec<_>>(),
                "tweak-data scan must match direct BIP352 scan in case {case_index}"
            );
            let mut watch_matches: Vec<_> = watch_only
                .iter()
                .map(|output| {
                    (
                        output.output_index,
                        output.k,
                        output.label,
                        hex(&output.output_xonly_pubkey),
                    )
                })
                .collect();
            let mut private_matches: Vec<_> = found
                .iter()
                .map(|output| {
                    (
                        output.output_index,
                        output.k,
                        output.label,
                        hex(&output.public_key().unwrap()[1..]),
                    )
                })
                .collect();
            for output in &watch_only {
                let recovered = derive_watch_only_match_key(&scan_key, &spend_key, output)
                    .expect("offline watch-only key recovery");
                assert_eq!(
                    recovered.xonly_public_key().unwrap().0,
                    output.output_xonly_pubkey
                );
                let signing_key =
                    derive_watch_only_match_signing_key(&scan_key, &spend_key, output)
                        .expect("even-Y Taproot signing key");
                assert_eq!(
                    signing_key.xonly_public_key().unwrap().0,
                    output.output_xonly_pubkey
                );
            }
            watch_matches.sort();
            private_matches.sort();
            assert_eq!(
                watch_matches, private_matches,
                "watch-only case {case_index}"
            );
            let mut expected: Vec<String> = receiving["expected"]["outputs"]
                .as_array()
                .into_iter()
                .flatten()
                .filter_map(|output| output["pub_key"].as_str().map(str::to_owned))
                .collect();
            let expected_count = receiving["expected"]["n_outputs"]
                .as_u64()
                .map(|value| value as usize)
                .unwrap_or(expected.len());
            let mut actual: Vec<String> = found
                .iter()
                .map(|output| {
                    let public = output.public_key().expect("derived payment key");
                    hex(&public[1..])
                })
                .collect();
            expected.sort();
            actual.sort();
            if receiving["expected"]["outputs"].is_array() {
                assert_eq!(
                    actual,
                    expected,
                    "receiver case {case_index} ({})",
                    case["comment"].as_str().unwrap_or("unnamed")
                );
            }
            assert_eq!(
                found.len(),
                expected_count,
                "receiver count case {case_index} ({})",
                case["comment"].as_str().unwrap_or("unnamed")
            );
            saw_k8 |= found.iter().any(|output| output.k == 8);
            if case_index == 17 {
                assert!(found.iter().any(|output| output.label == Some(1)));
                assert!(found.iter().any(|output| output.label == Some(1337)));
                assert!(found.iter().any(|output| output.label.is_none()));
            }
        }
    }
    assert!(saw_k8, "vectors must exercise k=8");
    assert_eq!(SILENT_PAYMENT_K_MAX, 2323);
}

#[test]
#[ignore = "100k-label recovery stress case; run explicitly with an optimized test profile"]
fn bip352_watch_only_scanner_reuses_index_for_100k_labels() {
    let vectors: Vec<Value> = serde_json::from_slice(
        &fs::read(vector_file("bip352.json")).expect("cached official BIP352 vectors"),
    )
    .expect("valid vector JSON");
    let receiving_cases = [&vectors[15]["receiving"][0], &vectors[17]["receiving"][0]];
    let key_material = &receiving_cases[0]["given"]["key_material"];
    let scan_key = secret_from_hex(key_material["scan_priv_key"].as_str().expect("scan secret"));
    let spend_key = secret_from_hex(
        key_material["spend_priv_key"]
            .as_str()
            .expect("spend secret"),
    );
    let labels: Vec<u32> = (0..100_000).collect();
    let scanner = SilentPaymentWatchOnlyScanner::new(
        scan_key,
        spend_key.public_key_sec1().expect("spend public key"),
        labels,
    )
    .expect("100k-label watch-only scanner");

    // wallet-state retains this scanner while it processes separate transaction
    // envelopes. Both vectors use the same receiver keys but different inputs.
    for receiving in receiving_cases {
        assert_eq!(
            receiving["given"]["key_material"]["scan_priv_key"],
            key_material["scan_priv_key"]
        );
        assert_eq!(
            receiving["given"]["key_material"]["spend_priv_key"],
            key_material["spend_priv_key"]
        );
        let outputs = taproot_outputs(
            receiving["given"]["outputs"]
                .as_array()
                .map(Vec::as_slice)
                .unwrap_or_default(),
        );
        let transaction = ScanTransaction {
            has_taproot_output: !outputs.is_empty(),
            spends_future_segwit: false,
            inputs: scan_inputs(
                receiving["given"]["vin"]
                    .as_array()
                    .expect("receiver inputs"),
            ),
            taproot_outputs: outputs,
        };
        let matches = scanner.scan(&transaction).expect("100k-label scan");
        let mut expected: Vec<String> = receiving["expected"]["outputs"]
            .as_array()
            .expect("expected outputs")
            .iter()
            .filter_map(|output| output["pub_key"].as_str().map(str::to_owned))
            .collect();
        expected.sort();
        let mut actual: Vec<String> = matches
            .iter()
            .map(|output| hex(&output.output_xonly_pubkey))
            .collect();
        actual.sort();
        assert_eq!(actual, expected);
        if matches.len() == 4 {
            assert!(matches.iter().any(|output| output.label == Some(1)));
            assert!(matches.iter().any(|output| output.label == Some(1337)));
            assert!(matches.iter().any(|output| output.label.is_none()));
        }
    }
}

#[cfg(feature = "testnet4")]
#[test]
fn bip352_watch_only_scanner_uses_index_when_large_label_precompute_is_skipped() {
    let vectors: Vec<Value> = serde_json::from_slice(
        &fs::read(vector_file("bip352.json")).expect("cached official BIP352 vectors"),
    )
    .expect("valid vector JSON");
    let receiving = &vectors[15]["receiving"][0];
    let key_material = &receiving["given"]["key_material"];
    let scan_key = secret_from_hex(key_material["scan_priv_key"].as_str().expect("scan secret"));
    let spend_key = secret_from_hex(
        key_material["spend_priv_key"]
            .as_str()
            .expect("spend secret"),
    );
    let scanner = SilentPaymentWatchOnlyScanner::new(
        scan_key,
        spend_key.public_key_sec1().expect("spend public key"),
        (0..4_097).collect(),
    )
    .expect("large-label watch-only scanner");
    let outputs = taproot_outputs(
        receiving["given"]["outputs"]
            .as_array()
            .map(Vec::as_slice)
            .unwrap_or_default(),
    );
    let transaction = ScanTransaction {
        has_taproot_output: !outputs.is_empty(),
        spends_future_segwit: false,
        inputs: scan_inputs(
            receiving["given"]["vin"]
                .as_array()
                .expect("receiver inputs"),
        ),
        taproot_outputs: outputs,
    };
    let matches = scanner.scan(&transaction).expect("large-label scan");
    let mut expected: Vec<String> = receiving["expected"]["outputs"]
        .as_array()
        .expect("expected outputs")
        .iter()
        .filter_map(|output| output["pub_key"].as_str().map(str::to_owned))
        .collect();
    expected.sort();
    let mut actual: Vec<String> = matches
        .iter()
        .map(|output| hex(&output.output_xonly_pubkey))
        .collect();
    actual.sort();
    assert_eq!(actual, expected);
}

#[test]
fn bip352_active_profile_address_roundtrip_and_safety_guards() {
    let scan_key =
        secret_from_hex("0f694e068028a717f8af6b9411f9a133dd3565258714cc226594b34db90c1f2c");
    let spend_key =
        secret_from_hex("9d6ad855ce3417ef84e836892e5a56392bfba05fa5d97ccea30e266f540e08b3");
    let address = SilentPaymentAddress::from_wallet_keys(&scan_key, &spend_key, None)
        .expect("valid wallet keys");
    let encoded = address.encode();
    assert!(encoded.starts_with(&format!("{}1", ACTIVE_SILENT_PAYMENT_HRP)));
    assert_eq!(encoded.parse::<SilentPaymentAddress>().unwrap(), address);
    let wrong_hrp = if ACTIVE_SILENT_PAYMENT_HRP == "sp" {
        "tsp1invalid"
    } else {
        "sp1invalid"
    };
    assert!(wrong_hrp.parse::<SilentPaymentAddress>().is_err());
    let mut tampered_address = encoded.into_bytes();
    let last = tampered_address.len() - 1;
    tampered_address[last] = if tampered_address[last] == b'q' {
        b'p'
    } else {
        b'q'
    };
    assert!(
        String::from_utf8(tampered_address)
            .unwrap()
            .parse::<SilentPaymentAddress>()
            .is_err()
    );
    assert!(SilentPaymentAddress::new([0; 33], [0; 33]).is_err());

    let frozen = FrozenNotificationUtxo {
        outpoint_wire: [7; 36],
        value_sats: 10_000,
    };
    assert!(!frozen.is_spendable());
    assert!(!frozen.may_be_payment_code_ecdh_input());
    assert_eq!(ordinary_spendable_balance(&[10, 20, 30]).unwrap(), 60);
    assert!(ordinary_spendable_balance(&[u64::MAX, 1]).is_err());
    assert!(reject_frozen_notification_inputs(&[[7; 36]], std::slice::from_ref(&frozen)).is_err());
    assert!(reject_frozen_notification_inputs(&[[8; 36]], &[frozen]).is_ok());
    assert_eq!(notification_op_return_script(&[1; 80]).len(), 83);

    let request = PaymentRequest::new(address, 1);
    let duplicate_outpoint = [9; 36];
    assert!(
        create_silent_payment_outputs(
            vec![
                SenderInput::new(
                    duplicate_outpoint,
                    InputKind::P2pkh,
                    secret_from_hex(
                        "0000000000000000000000000000000000000000000000000000000000000001"
                    )
                ),
                SenderInput::public_only(duplicate_outpoint, InputKind::Unsupported),
            ],
            std::slice::from_ref(&request)
        )
        .is_err()
    );
    assert!(
        create_silent_payment_outputs(
            vec![SenderInput::public_only([8; 36], InputKind::Unsupported)],
            std::slice::from_ref(&request)
        )
        .is_err()
    );
    assert!(
        create_silent_payment_outputs(
            vec![SenderInput::new(
                [7; 36],
                InputKind::P2pkh,
                secret_from_hex("0000000000000000000000000000000000000000000000000000000000000001")
            )],
            &[request.with_count(0)]
        )
        .is_err()
    );

    let wallet = restore_mnemonic(
        "response seminar brave tip suit recall often sound stick owner lottery motion",
        "",
    )
    .unwrap();
    let silent_keys = SilentPaymentKeys::from_wallet(&wallet, 0).unwrap();
    let expected_coin_type = match harbor_net::active() {
        harbor_net::Profile::Mainnet => 0,
        harbor_net::Profile::Testnet4
        | harbor_net::Profile::Regtest
        | harbor_net::Profile::Signet => 1,
    };
    assert_eq!(harbor_net::COIN_TYPE, expected_coin_type);
    let hardened = 1 << 31;
    let expected_scan = wallet
        .derive_secret_path(&[
            352 | hardened,
            expected_coin_type | hardened,
            hardened,
            1 | hardened,
            0,
        ])
        .unwrap();
    let expected_spend = wallet
        .derive_secret_path(&[
            352 | hardened,
            expected_coin_type | hardened,
            hardened,
            hardened,
            0,
        ])
        .unwrap();
    assert_eq!(
        silent_keys.scan_key().public_key_sec1().unwrap(),
        expected_scan.public_key_sec1().unwrap()
    );
    assert_eq!(
        silent_keys.spend_key().public_key_sec1().unwrap(),
        expected_spend.public_key_sec1().unwrap()
    );
    assert!(SilentPaymentKeys::from_wallet(&wallet, 1 << 31).is_err());

    let invalid_scan = ScanTransaction {
        has_taproot_output: true,
        spends_future_segwit: false,
        inputs: vec![],
        taproot_outputs: vec![[4; 32]],
    };
    assert!(
        scan_silent_payment_transaction(&scan_key, &spend_key, &[], &invalid_scan)
            .unwrap()
            .is_empty()
    );
    let future_segwit = ScanTransaction {
        has_taproot_output: true,
        spends_future_segwit: true,
        inputs: vec![],
        taproot_outputs: vec![[4; 32]],
    };
    assert!(
        scan_silent_payment_transaction(&scan_key, &spend_key, &[], &future_segwit)
            .unwrap()
            .is_empty()
    );
}

#[cfg(feature = "mainnet")]
#[test]
fn bip352_address_matches_official_vector() {
    let vectors: Vec<Value> = serde_json::from_slice(
        &fs::read(vector_file("bip352.json")).expect("cached official BIP352 vectors"),
    )
    .expect("valid vector JSON");
    let recipient = &vectors[0]["sending"][0]["given"]["recipients"][0];
    let scan_key = array::<33>(recipient["scan_pub_key"].as_str().expect("scan key"));
    let spend_key = array::<33>(recipient["spend_pub_key"].as_str().expect("spend key"));
    let official_address = recipient["address"].as_str().expect("official address");
    let address = SilentPaymentAddress::new(scan_key, spend_key).expect("valid vector keys");

    assert_eq!(address.encode(), official_address);
    assert_eq!(
        official_address.parse::<SilentPaymentAddress>().unwrap(),
        address
    );
}

fn p2pkh_address(public_key: &[u8; 33], testnet: bool) -> String {
    let key_hash = Ripemd160::digest(Sha256::digest(public_key));
    let mut payload = vec![if testnet { 0x6f } else { 0x00 }];
    payload.extend_from_slice(&key_hash);
    base58check_encode(&payload)
}

fn base58check_encode(payload: &[u8]) -> String {
    let mut data = payload.to_vec();
    let checksum = Sha256::digest(Sha256::digest(&data));
    data.extend_from_slice(&checksum[..4]);
    base58_encode(&data)
}

fn base58_encode(data: &[u8]) -> String {
    const ALPHABET: &[u8] = b"123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";
    let zeroes = data.iter().take_while(|&&byte| byte == 0).count();
    let mut digits = Vec::<u8>::new();
    for &byte in &data[zeroes..] {
        let mut carry = u32::from(byte);
        for digit in &mut digits {
            carry += u32::from(*digit) << 8;
            *digit = (carry % 58) as u8;
            carry /= 58;
        }
        while carry > 0 {
            digits.push((carry % 58) as u8);
            carry /= 58;
        }
    }
    let mut result = String::with_capacity(zeroes + digits.len());
    result.extend(std::iter::repeat_n('1', zeroes));
    result.extend(
        digits
            .iter()
            .rev()
            .map(|digit| ALPHABET[*digit as usize] as char),
    );
    result
}

fn decode_wif_private_key(wif: &str) -> DerivedSecretKey {
    const ALPHABET: &[u8] = b"123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";
    let zeroes = wif.bytes().take_while(|&byte| byte == b'1').count();
    let mut bytes = Vec::<u8>::new();
    for character in wif.bytes().skip(zeroes) {
        let mut carry = ALPHABET
            .iter()
            .position(|&byte| byte == character)
            .expect("valid base58 test vector") as u32;
        for byte in &mut bytes {
            carry += u32::from(*byte) * 58;
            *byte = (carry & 0xff) as u8;
            carry >>= 8;
        }
        while carry > 0 {
            bytes.push((carry & 0xff) as u8);
            carry >>= 8;
        }
    }
    let mut decoded = vec![0u8; zeroes];
    decoded.extend(bytes.iter().rev());
    assert!(decoded.len() == 38 || decoded.len() == 37);
    let split = decoded.len() - 4;
    assert_eq!(
        Sha256::digest(Sha256::digest(&decoded[..split]))[..4],
        decoded[split..]
    );
    let secret: [u8; 32] = decoded[1..33].try_into().expect("WIF key length");
    DerivedSecretKey::from_zeroizing_bytes(Zeroizing::new(secret)).expect("valid WIF secret")
}

#[test]
fn bip47_official_vectors_notification_and_freeze_rule() {
    let alice = restore_mnemonic(
        "response seminar brave tip suit recall often sound stick owner lottery motion",
        "",
    )
    .expect("Alice BIP39 vector");
    let bob = restore_mnemonic(
        "reward upper indicate eight swift arch injury crystal super wrestle already dentist",
        "",
    )
    .expect("Bob BIP39 vector");
    let alice_wallet = Bip47Wallet::from_wallet(&alice, 0, 0).unwrap();
    let bob_wallet = Bip47Wallet::from_wallet(&bob, 0, 0).unwrap();
    let alice_code = alice_wallet.payment_code();
    let bob_code = bob_wallet.payment_code();
    assert_eq!(
        alice_code.to_base58(),
        "PM8TJTLJbPRGxSbc8EJi42Wrr6QbNSaSSVJ5Y3E4pbCYiTHUskHg13935Ubb7q8tx9GVbh2UuRnBc3WSyJHhUrw8KhprKnn9eDznYGieTzFcwQRya4GA"
    );
    assert_eq!(
        bob_code.to_base58(),
        "PM8TJS2JxQ5ztXUpBBRnpTbcUXbUHy2T1abfrb3KkAAtMEGNbey4oumH7Hc578WgQJhPjBxteQ5GHHToTYHE3A1w6p7tU6KSoFmWBVbFGjKPisZDbP97"
    );
    assert_eq!(
        PaymentCode::from_base58(&alice_code.to_base58()).unwrap(),
        *alice_code
    );
    let mut damaged_code = bob_code.to_base58().into_bytes();
    let last = damaged_code.len() - 1;
    damaged_code[last] = if damaged_code[last] == b'1' {
        b'2'
    } else {
        b'1'
    };
    assert!(PaymentCode::from_base58(std::str::from_utf8(&damaged_code).unwrap()).is_err());
    let mut unsupported_payload = bob_code.payload();
    unsupported_payload[1] = 1;
    assert!(PaymentCode::from_payload(&unsupported_payload).is_err());
    assert_eq!(
        alice_wallet.notification_key().public_key_sec1().unwrap(),
        array::<33>("0353883a146a23f988e0f381a9507cbdb3e3130cd81b3ce26daf2af088724ce683")
    );
    assert_eq!(
        bob_code.notification_public_key().unwrap(),
        array::<33>("024ce8e3b04ea205ff49f529950616c3db615b1e37753858cc60c1ce64d17e2ad8")
    );
    assert_eq!(
        alice_wallet
            .notification_address(Bip47Network::Mainnet)
            .unwrap(),
        "1JDdmqFLhpzcUwPeinhJbUPw4Co3aWLyzW"
    );
    assert_eq!(
        bob_wallet
            .notification_address(Bip47Network::Mainnet)
            .unwrap(),
        "1ChvUUvht2hUQufHBXF8NgLhW8SwE2ecGV"
    );

    let expected_addresses = [
        "141fi7TY3h936vRUKh1qfUZr8rSBuYbVBK",
        "12u3Uued2fuko2nY4SoSFGCoGLCBUGPkk6",
        "1FsBVhT5dQutGwaPePTYMe5qvYqqjxyftc",
        "1CZAmrbKL6fJ7wUxb99aETwXhcGeG3CpeA",
        "1KQvRShk6NqPfpr4Ehd53XUhpemBXtJPTL",
        "1KsLV2F47JAe6f8RtwzfqhjVa8mZEnTM7t",
        "1DdK9TknVwvBrJe7urqFmaxEtGF2TMWxzD",
        "16DpovNuhQJH7JUSZQFLBQgQYS4QB9Wy8e",
        "17qK2RPGZMDcci2BLQ6Ry2PDGJErrNojT5",
        "1GxfdfP286uE24qLZ9YRP3EWk2urqXgC4s",
    ];
    for (index, expected) in expected_addresses.iter().enumerate() {
        assert_eq!(
            alice_wallet
                .derive_payment_address(bob_code, index as u32, Bip47Network::Mainnet)
                .unwrap(),
            *expected,
            "Alice payment address {index}"
        );
        let private_key = bob_wallet
            .derive_private_payment_key(alice_code, index as u32)
            .unwrap();
        let public_key = private_key.public_key_sec1().unwrap();
        assert_eq!(p2pkh_address(&public_key, false), *expected);
    }

    let designated_input =
        decode_wif_private_key("Kx983SRhAZpAhj7Aac1wUXMJ6XZeyJKqCxJJ49dxEbYCT4a1ozRD");
    let outpoint_wire =
        array::<36>("86f411ab1c8e70ae8a0795ab7a6757aea6e4d5ae1826fc7b8f00c597d500609c01000000");
    let blinded = blind_notification_payload(
        alice_code,
        &outpoint_wire,
        &designated_input,
        &bob_code.notification_public_key().unwrap(),
    )
    .unwrap();
    assert_eq!(
        hex(&blinded),
        "010002063e4eb95e62791b06c50e1a3a942e1ecaaa9afbbeb324d16ae6821e091611fa96c0cf048f607fe51a0327f5e2528979311c78cb2de0d682c61e1180fc3d543b00000000000000000000000000"
    );
    assert_eq!(
        hex(&unblind_notification_payload(
            &blinded,
            &outpoint_wire,
            bob_wallet.notification_key(),
            &designated_input.public_key_sec1().unwrap(),
        )
        .unwrap()
        .payload()),
        hex(&alice_code.payload())
    );
    assert_eq!(
        notification_op_return_script(&blinded)[..3],
        [0x6a, 0x4c, 0x50]
    );
}

#[test]
fn bip47_catalog_import_freezes_notifications_and_requests_birthday_rescan() {
    let alice = restore_mnemonic(
        "response seminar brave tip suit recall often sound stick owner lottery motion",
        "",
    )
    .unwrap();
    let bob = restore_mnemonic(
        "reward upper indicate eight swift arch injury crystal super wrestle already dentist",
        "",
    )
    .unwrap();
    let alice_wallet = Bip47Wallet::from_wallet(&alice, 0, 0).unwrap();
    let bob_wallet = Bip47Wallet::from_wallet(&bob, 0, 0).unwrap();
    let designated_input =
        decode_wif_private_key("Kx983SRhAZpAhj7Aac1wUXMJ6XZeyJKqCxJJ49dxEbYCT4a1ozRD");
    let designated_outpoint =
        array::<36>("86f411ab1c8e70ae8a0795ab7a6757aea6e4d5ae1826fc7b8f00c597d500609c01000000");
    let blinded = blind_notification_payload(
        alice_wallet.payment_code(),
        &designated_outpoint,
        &designated_input,
        &bob_wallet.payment_code().notification_public_key().unwrap(),
    )
    .unwrap();
    let script = notification_op_return_script(&blinded);
    assert_eq!(
        parse_notification_op_return_script(&script).unwrap(),
        blinded
    );
    assert!(parse_notification_op_return_script(&script[..82]).is_err());

    let frozen = FrozenNotificationUtxo::new(&"22".repeat(32), 2, 546).unwrap();
    assert_eq!(frozen.outpoint_wire[32..], 2u32.to_le_bytes());
    assert!(!FrozenNotificationUtxo::new(&"zz".repeat(32), 2, 546).is_ok());
    let mut catalog = Bip47Catalog::new(123);
    let imported = catalog
        .import_notification(
            &bob_wallet,
            &blinded,
            &designated_outpoint,
            &designated_input.public_key_sec1().unwrap(),
            frozen.clone(),
            500,
            3,
            Bip47Network::Mainnet,
        )
        .unwrap();
    assert!(imported.contact_added);
    assert_eq!(imported.payment_code, *alice_wallet.payment_code());
    let rescan = imported.rescan.unwrap();
    assert_eq!(rescan.from_height, 123);
    assert_eq!(rescan.hints.len(), 3);
    for (index, hint) in rescan.hints.iter().enumerate() {
        assert_eq!(hint.payment_index, Some(index as u32));
        assert_eq!(
            hint.payment_code.as_deref(),
            Some(alice_wallet.payment_code().to_base58().as_str())
        );
        assert_eq!(hint.profile, harbor_net::Profile::Mainnet);
        assert_eq!(
            hint.address,
            bob_wallet
                .derive_payment_address(
                    alice_wallet.payment_code(),
                    index as u32,
                    Bip47Network::Mainnet
                )
                .unwrap()
        );
    }
    assert_eq!(catalog.frozen_notification_utxos(), vec![frozen.clone()]);
    assert!(
        reject_frozen_notification_inputs(
            &[frozen.outpoint_wire],
            &catalog.frozen_notification_utxos()
        )
        .is_err()
    );
    catalog
        .record_received_index(alice_wallet.payment_code(), 1)
        .unwrap();
    assert_eq!(
        catalog
            .watch_hints(&bob_wallet, 2, Bip47Network::Mainnet)
            .unwrap()
            .len(),
        4
    );
    assert_eq!(
        catalog
            .next_send_index(alice_wallet.payment_code())
            .unwrap(),
        0
    );
    catalog
        .record_sent_index(alice_wallet.payment_code(), 0)
        .unwrap();
    assert_eq!(
        catalog
            .next_send_index(alice_wallet.payment_code())
            .unwrap(),
        1
    );
    let duplicate = catalog
        .import_notification(
            &bob_wallet,
            &blinded,
            &designated_outpoint,
            &designated_input.public_key_sec1().unwrap(),
            frozen,
            500,
            3,
            Bip47Network::Mainnet,
        )
        .unwrap();
    assert!(!duplicate.contact_added);
    assert!(duplicate.rescan.is_none());
    assert_eq!(catalog.frozen_notification_utxos().len(), 1);
}

#[test]
fn bip47_legacy_testnet_constructor_tracks_the_active_profile() {
    let wallet = restore_mnemonic(
        "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about",
        "",
    )
    .unwrap();
    let active = Bip47Wallet::for_active_profile(&wallet, 2).unwrap();
    let legacy_name = Bip47Wallet::for_testnet4(&wallet, 2).unwrap();
    assert_eq!(active.coin_type(), harbor_net::COIN_TYPE);
    assert_eq!(active.identity_index(), 2);
    assert_eq!(legacy_name.payment_code(), active.payment_code());
    assert_eq!(
        active.active_notification_address().unwrap(),
        active
            .payment_code()
            .notification_address(Bip47Network::ActiveProfile)
            .unwrap()
    );
    let hint = active
        .notification_watch_hint(Bip47Network::ActiveProfile)
        .unwrap();
    assert_eq!(hint.profile, harbor_net::active());
    assert_eq!(hint.identity_index, 2);
    assert_eq!(hint.payment_code, None);
    assert_eq!(hint.payment_index, None);
    assert_eq!(hint.script_pubkey.len(), 25);
}
