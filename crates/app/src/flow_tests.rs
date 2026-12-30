//! Real controller flows with a temporary data directory and public test
//! vectors. These tests never open sockets or expose a generated secret.
use crate::model::*;
#[cfg(not(all(feature = "mainnet", feature = "external-mainnet-signer")))]
use wallet_state::settings::Settings;
#[cfg(not(all(feature = "mainnet", feature = "external-mainnet-signer")))]
use wallet_view::Mode;
use wallet_view::action;
const SAMPLE: &str =
    "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";
const PASSWORD: &str = "demo test only 4725";

fn controller(path: &std::path::Path) -> Controller {
    let mut c = Controller::new(path);
    if harbor_net::MAINNET {
        c.act(action::PRIMARY);
    }
    c
}
#[test]
fn restore_page_explains_silent_payment_history_recovery() {
    let dir = tempfile::tempdir().unwrap();
    let mut c = controller(dir.path());
    c.screen = Screen::Restore;
    let page = c.page();
    assert!(
        page.banner
            .contains("Silent Payment receipts and scan progress are not restored")
    );
    assert!(page.banner.contains("Blocks or Block API"));
    assert!(
        page.banner
            .contains("compact filters cannot find these payments")
    );
}
#[test]
fn mainnet_warning_blocks_shortcuts_and_reappears_in_a_new_process() {
    let dir = tempfile::tempdir().unwrap();
    let mut c = Controller::new(dir.path());
    if !harbor_net::MAINNET {
        assert!(c.risk_acknowledged);
        assert_ne!(c.page().heading, "Mainnet");
        return;
    }
    assert!(!c.risk_acknowledged);
    assert_eq!(c.page().heading, "Mainnet");
    for id in [
        20,
        21,
        23,
        26,
        36,
        60,
        67,
        68,
        73,
        139,
        190,
        action::SETTINGS,
    ] {
        assert_eq!(c.act(id), Effect::None);
        assert!(c.idle() && c.setup.words.is_empty() && !c.risk_acknowledged);
    }
    assert_eq!(c.act(action::SECONDARY), Effect::Exit);
    c.act(action::PRIMARY);
    assert!(c.risk_acknowledged);
    assert!(!Controller::new(dir.path()).risk_acknowledged);
}
fn prompt(e: Effect) {
    assert!(matches!(e, Effect::Prompt { .. }));
}
fn biometric_prompt_id(effect: Effect) -> i64 {
    match effect {
        Effect::Prompt {
            biometric: true,
            biometric_request: Some(request_id),
            ..
        } => request_id,
        other => panic!("expected a biometric wallet-password prompt, got {other:?}"),
    }
}
fn begin_biometric_answer(c: &mut Controller, prompt_id: i64) -> i64 {
    c.begin_biometric("approve", Some(prompt_id))
        .expect("the exact live wallet-password prompt can start biometric auth")
}
fn biometric_ticket(request_id: i64, grant: &[u8]) -> zeroize::Zeroizing<Vec<u8>> {
    biometric_response(request_id, grant)
}
fn begin_biometric_enrollment(c: &mut Controller) -> i64 {
    prompt(c.ask(
        Prompt::EnrollBiometry,
        "Enable wallet actions",
        "Authenticate to enable phone authorization.",
        "password",
        "",
    ));
    let request_id = match c.answer(PASSWORD) {
        Effect::BiometricRequest { op, request_id } if op == "enroll" => request_id,
        other => panic!("expected biometric enrollment request, got {other:?}"),
    };
    assert_eq!(
        c.begin_biometric("enroll", Some(request_id)),
        Some(request_id)
    );
    request_id
}
#[cfg(not(all(feature = "mainnet", feature = "external-mainnet-signer")))]
fn software(c: &mut Controller) {
    c.act(21);
    prompt(c.act(23));
    prompt(c.answer(SAMPLE));
    c.answer("");
    assert_eq!(c.screen, Screen::Password);
    assert!(c.sensitive());
    assert_eq!(c.setup.password.len(), 32);
    assert_eq!(c.page().value, c.setup.password.as_str());
    assert_eq!(
        c.page().qr,
        Some(airgap::encode_wallet_password_qr(&c.setup.password).unwrap())
    );
    assert!(
        c.setup
            .password
            .bytes()
            .all(|byte| { byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte) })
    );
    let previous = c.setup.password.clone();
    c.act(29);
    assert!(c.setup.password != previous);
    prompt(c.act(4));
    prompt(c.answer(PASSWORD));
    c.answer(PASSWORD);
    assert_eq!(c.screen, Screen::Home);
    assert!(c.setup.password.is_empty() && c.setup.words.is_empty());
}

#[cfg(not(all(feature = "mainnet", feature = "external-mainnet-signer")))]
fn create_single_sig_wallet(c: &mut Controller) -> zeroize::Zeroizing<String> {
    assert!(
        c.page()
            .items
            .iter()
            .any(|item| { item.label.as_str() == "Create a single-signature wallet" })
    );
    assert_eq!(c.act(20), Effect::None);
    assert_eq!(c.screen, Screen::Backup);
    assert!(wallet_keys::restore_mnemonic(&c.setup.words, "").is_ok());

    prompt(c.act(3));
    for challenge in 0..2 {
        let expected = c
            .setup
            .words
            .split_whitespace()
            .nth(c.setup.challenge)
            .unwrap()
            .to_owned();
        let effect = c.answer(&expected);
        if challenge == 0 {
            prompt(effect);
        } else {
            assert_eq!(effect, Effect::None);
        }
    }
    assert_eq!(c.screen, Screen::Password);
    let password = zeroize::Zeroizing::new(c.setup.password.to_string());
    assert!(c.setup.generated && !password.is_empty());
    prompt(c.act(3));
    assert_eq!(c.answer(&password), Effect::None);
    assert_eq!(c.screen, Screen::Home);
    assert!(c.session().unwrap().book().local);
    assert!(c.setup.password.is_empty() && c.setup.words.is_empty());
    password
}

#[cfg(not(all(feature = "mainnet", feature = "external-mainnet-signer")))]
fn create_electrum_single_sig_wallet(c: &mut Controller) -> zeroize::Zeroizing<String> {
    assert_eq!(c.act(26), Effect::None);
    assert_eq!(c.screen, Screen::ElectrumSeed);
    assert_eq!(c.act(3), Effect::None);
    assert_eq!(c.screen, Screen::Backup);
    assert!(wallet_keys::restore_electrum_mnemonic(&c.setup.words, "").is_ok());

    prompt(c.act(3));
    for challenge in 0..2 {
        let expected = c
            .setup
            .words
            .split_whitespace()
            .nth(c.setup.challenge)
            .unwrap()
            .to_owned();
        let effect = c.answer(&expected);
        if challenge == 0 {
            prompt(effect);
        } else {
            assert_eq!(effect, Effect::None);
        }
    }
    assert_eq!(c.screen, Screen::Password);
    let password = zeroize::Zeroizing::new(c.setup.password.to_string());
    assert!(c.setup.generated && !password.is_empty());
    prompt(c.act(3));
    assert_eq!(c.answer(&password), Effect::None);
    assert_eq!(c.screen, Screen::Home);
    assert!(c.session().unwrap().book().local);
    assert!(c.setup.password.is_empty() && c.setup.words.is_empty());
    password
}

#[cfg(not(all(feature = "mainnet", feature = "external-mainnet-signer")))]
fn sign_data_only_payment(c: &mut Controller, password: &str) {
    c.session_mut()
        .unwrap()
        .edit(|book| {
            book.at = wallet_state::Anchor {
                height: 50,
                hash: "44".repeat(32),
            };
            book.reported_tip = 50;
            book.last_sync = sync_engine::time();
            book.caught_up = true;
            let coin = wallet_state::Coin {
                txid: "33".repeat(32),
                vout: 0,
                value: 50_000,
                source: wallet_state::ledger::CoinSource::AccountPath {
                    path: wallet_state::Path {
                        branch: 0,
                        index: 0,
                    },
                },
                height: 42,
                coinbase: false,
                notification: false,
                spent_by: None,
            };
            book.coins.insert(coin.key(), coin);
            Ok(())
        })
        .unwrap();

    c.act(action::SEND);
    assert_eq!(c.act(56), Effect::Load { max: 1_000_000 });
    c.pause_for_picker();
    assert_eq!(c.imported(vec![1, 2, 3]), Effect::None);
    prompt(c.act(action::PRIMARY));
    c.answer(password);
    assert_eq!(c.screen, Screen::Send);
    assert_eq!(c.act(56), Effect::Load { max: 1_000_000 });
    assert_eq!(c.imported(vec![4; 84]), Effect::None);
    assert_eq!(c.act(action::PRIMARY), Effect::None);
    assert_eq!(c.screen, Screen::Review, "{}", c.page().banner);
    let items = c.page().items;
    assert_eq!(
        items
            .iter()
            .filter(|item| item.label.as_str().starts_with("OP_RETURN"))
            .count(),
        2
    );
    for (index, script) in c.transfer.data_scripts.iter().enumerate() {
        let row = items
            .iter()
            .find(|item| item.label.as_str() == format!("OP_RETURN output {}", index + 1))
            .expect("every OP_RETURN output has a review row");
        assert!(row.note.contains("Complete OP_RETURN script in hex"));
        assert!(row.note.contains(&hex::encode(script.as_slice())));
    }
    let input = c
        .transfer
        .draft
        .as_ref()
        .unwrap()
        .transaction_details()
        .unwrap()
        .inputs
        .remove(0);
    let input_row = items
        .iter()
        .find(|item| item.label.as_str().starts_with("PSBT input 1"))
        .expect("the reviewed input is visible even when ownership is not needed for display");
    assert!(
        input_row
            .note
            .contains(&format!("Outpoint {}:{}", input.txid, input.vout))
    );
    assert!(
        input_row
            .note
            .contains(&format!("Sequence {}", input.sequence))
    );
    assert!(input_row.note.contains(&hex::encode(input.script_pubkey)));
    assert!(items.iter().any(|item| item.label == "Verified change"));
    assert_eq!(c.page().primary, "Approve and sign");
    prompt(c.act(action::PRIMARY));
    assert_eq!(c.answer(password), Effect::None);
    assert_eq!(c.screen, Screen::Signed);
    let signed = chain::Transaction::parse(&c.transfer.signed).unwrap();
    assert_eq!(signed.outputs.len(), 3);
    assert_eq!(signed.outputs[0].script_pubkey, [0x6a, 3, 1, 2, 3]);
    assert_eq!(signed.outputs[1].value_sats, 0);
    assert!(signed.outputs[2].value_sats > 0);
    assert!(
        c.session()
            .unwrap()
            .book()
            .reserved
            .contains_key(&format!("{}:0", "33".repeat(32)))
    );
}

#[cfg(not(all(feature = "mainnet", feature = "external-mainnet-signer")))]
fn rbf_fixture(c: &mut Controller, sequence: u32) -> wallet_keys::Psbt {
    let account = c.session().unwrap().account().clone();
    let txid = "33".repeat(32);
    c.session_mut()
        .unwrap()
        .edit(|book| {
            book.at = wallet_state::Anchor {
                height: 50,
                hash: "44".repeat(32),
            };
            book.reported_tip = 50;
            book.last_sync = sync_engine::time();
            book.caught_up = true;
            let coin = wallet_state::Coin {
                txid: txid.clone(),
                vout: 0,
                value: 50_000,
                source: wallet_state::ledger::CoinSource::AccountPath {
                    path: wallet_state::Path {
                        branch: 0,
                        index: 0,
                    },
                },
                height: 42,
                coinbase: false,
                notification: false,
                spent_by: None,
            };
            book.coins.insert(coin.key(), coin);
            Ok(())
        })
        .unwrap();
    let psbt = wallet_keys::create_watch_psbt(
        &account,
        &[wallet_keys::Utxo::new(txid, 0, 50_000, 0, 0)],
        &[wallet_keys::Payment::new(
            account.address(0, 9).unwrap(),
            10_000,
        )],
        2,
        3,
    )
    .unwrap();
    set_first_input_sequence(&psbt, sequence)
}

#[cfg(not(all(feature = "mainnet", feature = "external-mainnet-signer")))]
fn signed_cpfp_parent(c: &mut Controller) -> wallet_keys::Psbt {
    let draft = rbf_fixture(c, u32::MAX - 2);
    let reviewed = wallet_state::Session::draft_id(&draft).unwrap();
    c.session_mut()
        .unwrap()
        .sign(&draft, reviewed, PASSWORD, sync_engine::time())
        .unwrap()
}

#[cfg(not(all(feature = "mainnet", feature = "external-mainnet-signer")))]
fn build_cpfp_from_cached_parent(
    c: &mut Controller,
    parent: wallet_keys::Psbt,
) -> (String, String) {
    let txid = parent.transaction_id();
    c.transfer.last_signed_psbt = Some(parent);
    c.act(action::SEND);
    prompt(c.act(61));
    prompt(c.answer("20"));
    assert_eq!(c.answer(&txid), Effect::None);
    assert_eq!(c.screen, Screen::Review, "{}", c.page().banner);
    assert!(c.transfer.cpfp_mode);
    let parent = c.transfer.cpfp_parent.as_ref().unwrap();
    let index = c.transfer.cpfp_parent_output_index.unwrap();
    let outpoint = format!("{}:{index}", parent.transaction_id());
    let child_txid = c.transfer.draft.as_ref().unwrap().transaction_id();
    (outpoint, child_txid)
}

#[cfg(not(all(feature = "mainnet", feature = "external-mainnet-signer")))]
fn psbt_compact_size(bytes: &[u8], position: &mut usize) -> usize {
    let first = bytes[*position];
    *position += 1;
    match first {
        0..=252 => usize::from(first),
        253 => {
            let value = u16::from_le_bytes(bytes[*position..*position + 2].try_into().unwrap());
            *position += 2;
            usize::from(value)
        }
        254 => {
            let value = u32::from_le_bytes(bytes[*position..*position + 4].try_into().unwrap());
            *position += 4;
            value as usize
        }
        255 => {
            let value = u64::from_le_bytes(bytes[*position..*position + 8].try_into().unwrap());
            *position += 8;
            usize::try_from(value).unwrap()
        }
    }
}

#[cfg(not(all(feature = "mainnet", feature = "external-mainnet-signer")))]
fn set_first_input_sequence(psbt: &wallet_keys::Psbt, sequence: u32) -> wallet_keys::Psbt {
    let mut bytes = psbt.serialize().unwrap();
    assert_eq!(&bytes[..5], b"psbt\xff");
    let mut position = 5;
    loop {
        let key_len = psbt_compact_size(&bytes, &mut position);
        if key_len == 0 {
            panic!("PSBT global unsigned transaction is missing");
        }
        let key = &bytes[position..position + key_len];
        position += key_len;
        let value_len = psbt_compact_size(&bytes, &mut position);
        if key == [0x00] {
            assert!(value_len >= 46);
            assert_eq!(bytes[position + 4], 1, "fixture uses one input");
            let sequence_offset = position + 42;
            bytes[sequence_offset..sequence_offset + 4].copy_from_slice(&sequence.to_le_bytes());
            return wallet_keys::parse_psbt(&bytes).unwrap();
        }
        position += value_len;
        assert!(position < bytes.len());
    }
}

#[cfg(not(all(feature = "mainnet", feature = "external-mainnet-signer")))]
#[test]
fn rbf_flow_reviews_replacement_and_requires_fresh_local_approval() {
    let root = tempfile::tempdir().unwrap();
    let mut c = controller(root.path());
    software(&mut c);
    let original_draft = rbf_fixture(&mut c, u32::MAX - 2);
    let original_txid = original_draft.transaction_id();
    let original = c
        .session_mut()
        .unwrap()
        .sign(
            &original_draft,
            wallet_state::Session::draft_id(&original_draft).unwrap(),
            PASSWORD,
            sync_engine::time(),
        )
        .unwrap();
    let outpoint = format!("{}:0", "33".repeat(32));
    assert_eq!(
        c.session().unwrap().book().reserved.get(&outpoint),
        Some(&original_txid)
    );
    let original_review =
        wallet_keys::review_psbt_with_account(&original, c.session().unwrap().account()).unwrap();
    let change_index = original_review
        .outputs
        .iter()
        .position(|output| output.change_verified)
        .unwrap();
    let original_change = original_review.outputs[change_index].amount_sats;

    c.act(action::SEND);
    prompt(c.act(60));
    assert_eq!(c.answer("20"), Effect::Load { max: 8_000_000 });
    assert_eq!(c.imported(original.serialize().unwrap()), Effect::None);
    assert_eq!(c.screen, Screen::Review);
    assert!(c.transfer.rbf_replacement);
    assert_eq!(c.page().heading, "Review fee replacement");
    assert!(
        c.page()
            .banner
            .contains("old transaction may still be relayed")
    );
    assert!(c.page().primary.contains("Approve and sign"));
    let replacement_page = c.page();
    let replacement_policy = replacement_page
        .items
        .iter()
        .find(|item| item.label == "Replacement policy")
        .expect("replacement fee policy is shown");
    assert!(replacement_policy.note.contains("Target 20 sat/vB"));
    assert!(
        replacement_policy
            .note
            .contains("assumes an incremental relay fee of 1 sat/vB")
    );
    assert!(!replacement_policy.note.contains("≈"));
    assert!(c.page().items.iter().any(|item| item.label == "Miner fee"));
    assert!(
        c.page()
            .items
            .iter()
            .any(|item| item.label == "Verified change")
    );

    let replacement_txid = c.transfer.draft.as_ref().unwrap().transaction_id();
    let exported_replacement = c.transfer.draft.as_ref().unwrap().serialize().unwrap();
    assert_eq!(c.import_psbt(&exported_replacement).unwrap(), Effect::None);
    assert_eq!(
        c.transfer.draft.as_ref().unwrap().transaction_id(),
        replacement_txid
    );
    assert_eq!(
        c.transfer.rbf_original.as_ref().unwrap().transaction_id(),
        original_txid
    );
    let replacement = c.transfer.draft.as_ref().unwrap();
    let replacement_review =
        wallet_keys::review_psbt_with_account(replacement, c.session().unwrap().account()).unwrap();
    assert!(replacement_review.fee_sats > original_review.fee_sats);
    assert!(replacement_review.outputs[change_index].amount_sats < original_change);
    assert_eq!(
        replacement_review.outputs[0].address,
        original_review.outputs[0].address
    );
    assert_eq!(
        replacement_review.outputs[0].amount_sats,
        original_review.outputs[0].amount_sats
    );
    assert!(!replacement.is_finalized());
    assert_eq!(
        replacement.transaction_details().unwrap().inputs[0].sequence,
        u32::MAX - 2
    );

    prompt(c.act(action::PRIMARY));
    assert_eq!(c.answer(PASSWORD), Effect::None);
    assert_eq!(c.screen, Screen::Signed);
    assert!(!c.transfer.rbf_replacement);
    assert!(c.page().intro.contains("has not sent this transaction"));
    let reservations = &c.session().unwrap().book().reserved;
    assert_eq!(reservations.get(&outpoint), Some(&replacement_txid));
    assert_ne!(reservations.get(&outpoint), Some(&original_txid));
}

#[cfg(not(all(feature = "mainnet", feature = "external-mainnet-signer")))]
#[test]
fn rbf_policy_shows_optional_fiat_estimates_per_vbyte() {
    let root = tempfile::tempdir().unwrap();
    let mut c = controller(root.path());
    software(&mut c);
    let original = rbf_fixture(&mut c, u32::MAX - 2);

    c.act(action::SETTINGS);
    c.act(crate::fiat_view::OPEN);
    c.act(401);
    prompt(c.act(404));
    assert_eq!(c.answer("1000000"), Effect::None);
    c.act(action::HOME);

    c.act(action::SEND);
    prompt(c.act(60));
    assert_eq!(c.answer("20"), Effect::Load { max: 8_000_000 });
    assert_eq!(c.imported(original.serialize().unwrap()), Effect::None);
    let replacement_page = c.page();
    let replacement_policy = replacement_page
        .items
        .iter()
        .find(|item| item.label == "Replacement policy")
        .expect("replacement fee policy is shown");
    assert!(
        replacement_policy
            .note
            .contains("Target 20 sat/vB · ≈ 0.20 USD/vB")
    );
    assert!(
        replacement_policy
            .note
            .contains("assumes an incremental relay fee of 1 sat/vB · ≈ 0.01 USD/vB")
    );
    assert_eq!(
        replacement_policy.note.contains("(test estimate)"),
        !harbor_net::MAINNET
    );
}

#[cfg(not(all(feature = "mainnet", feature = "external-mainnet-signer")))]
#[test]
fn rbf_flow_rejects_signer_psbt_that_differs_from_reviewed_replacement() {
    let root = tempfile::tempdir().unwrap();
    let mut c = controller(root.path());
    software(&mut c);
    let original = rbf_fixture(&mut c, u32::MAX - 2);

    c.act(action::SEND);
    prompt(c.act(60));
    assert_eq!(c.answer("20"), Effect::Load { max: 8_000_000 });
    assert_eq!(c.imported(original.serialize().unwrap()), Effect::None);
    let reviewed_txid = c.transfer.draft.as_ref().unwrap().transaction_id();
    let changed = wallet_keys::create_rbf_replacement(
        &original,
        c.session().unwrap().account(),
        1_000,
        30_000,
    )
    .unwrap();
    assert_ne!(changed.transaction_id(), reviewed_txid);
    assert!(
        c.session()
            .unwrap()
            .validate_replacement_spend(&changed, &original, sync_engine::time())
            .is_ok()
    );

    assert!(c.import_psbt(&changed.serialize().unwrap()).is_err());
    assert!(!c.transfer.rbf_replacement);
    assert!(c.transfer.rbf_original.is_none());
    assert!(c.transfer.draft.is_none());
    assert!(c.transfer.reviewed.is_none());
}

#[cfg(not(all(feature = "mainnet", feature = "external-mainnet-signer")))]
#[test]
fn cpfp_local_signing_revalidates_package_and_reserves_exact_parent_output() {
    let root = tempfile::tempdir().unwrap();
    let mut c = controller(root.path());
    software(&mut c);
    let parent = signed_cpfp_parent(&mut c);
    let (outpoint, child_txid) = build_cpfp_from_cached_parent(&mut c, parent.clone());

    assert_eq!(
        c.session().unwrap().book().reserved.get(&outpoint),
        Some(&child_txid)
    );
    assert!(c.page().banner.contains("Verify this exact parent"));
    assert!(
        c.page()
            .intro
            .contains("does not query or prove mempool membership")
    );
    let page = c.page();
    let package = page
        .items
        .iter()
        .find(|item| item.label == "CPFP package check")
        .expect("parent fee and target package rate are reviewed");
    assert!(package.note.contains(&parent.transaction_id()));
    assert!(package.note.contains("target 20 sat/vB"));
    assert!(c.page().primary.is_empty());
    assert_eq!(c.act(action::PRIMARY), Effect::None);
    assert!(c.warning.contains("confirm the review row"));
    assert_eq!(c.act(65), Effect::None);
    assert_eq!(c.page().primary, "Approve and sign");

    prompt(c.act(action::PRIMARY));
    assert_eq!(c.answer(PASSWORD), Effect::None);
    assert_eq!(c.screen, Screen::Signed);
    assert!(!c.transfer.cpfp_mode);
    assert_eq!(
        c.session().unwrap().book().reserved.get(&outpoint),
        Some(&child_txid)
    );
}

#[cfg(not(all(feature = "mainnet", feature = "external-mainnet-signer")))]
#[test]
fn cpfp_cancel_releases_unsigned_reservation_and_exported_child_requires_explicit_release() {
    let root = tempfile::tempdir().unwrap();
    let mut c = controller(root.path());
    software(&mut c);
    let parent = signed_cpfp_parent(&mut c);
    let (unsigned_outpoint, _) = build_cpfp_from_cached_parent(&mut c, parent.clone());
    c.cancel();
    assert_eq!(c.screen, Screen::Send);
    assert!(
        !c.session()
            .unwrap()
            .book()
            .reserved
            .contains_key(&unsigned_outpoint)
    );
    assert!(!c.transfer.cpfp_mode && c.transfer.draft.is_none());

    let (exported_outpoint, child_txid) = build_cpfp_from_cached_parent(&mut c, parent);
    assert!(matches!(c.act(4), Effect::Save { .. }));
    assert!(c.transfer.cpfp_exported);
    c.cancel();
    assert_eq!(
        c.session().unwrap().book().reserved.get(&exported_outpoint),
        Some(&child_txid)
    );
    assert_eq!(
        c.session().unwrap().pending_cpfp_reservations(),
        vec![(exported_outpoint.clone(), child_txid)]
    );
    assert_eq!(c.act(6_000), Effect::None);
    assert_eq!(c.screen, Screen::Release);
    assert!(c.page().banner.contains("signed child may already be"));
    assert_eq!(c.act(action::PRIMARY), Effect::None);
    assert!(
        !c.session()
            .unwrap()
            .book()
            .reserved
            .contains_key(&exported_outpoint)
    );
}

#[cfg(not(all(feature = "mainnet", feature = "external-mainnet-signer")))]
#[test]
fn cpfp_external_signer_return_requires_exact_unsigned_child() {
    let root = tempfile::tempdir().unwrap();
    let mut c = controller(root.path());
    software(&mut c);
    let parent = signed_cpfp_parent(&mut c);
    let parent_txid = parent.transaction_id();
    c.act(action::SEND);
    prompt(c.act(62));
    assert_eq!(c.answer("20"), Effect::Load { max: 8_000_000 });
    prompt(c.imported(parent.serialize().unwrap()));
    assert_eq!(c.answer(&parent_txid), Effect::None);
    assert_eq!(c.screen, Screen::Review);
    let parent_index = c.transfer.cpfp_parent_output_index.unwrap();
    let outpoint = format!("{parent_txid}:{parent_index}");
    let child_txid = c.transfer.draft.as_ref().unwrap().transaction_id();
    assert!(matches!(c.act(4), Effect::Save { .. }));
    let draft = c.transfer.draft.as_ref().unwrap().clone();
    let signer = wallet_keys::restore_mnemonic(SAMPLE, "").unwrap();
    let review = wallet_keys::review_psbt_with_account(&draft, signer.account()).unwrap();
    let approval = wallet_keys::approve_review(&review, true).unwrap();
    let mut signed = draft.clone();
    wallet_keys::sign_psbt(&signer, &mut signed, &approval).unwrap();
    wallet_keys::verify_psbt_signatures(&signed).unwrap();

    c.pause_for_picker();
    assert_eq!(c.screen, Screen::Locked);
    assert!(c.transfer.cpfp_mode && c.transfer.cpfp_exported);
    prompt(c.act(action::PRIMARY));
    assert_eq!(c.answer(PASSWORD), Effect::None);
    assert_eq!(c.screen, Screen::Review);
    assert_eq!(c.act(64), Effect::Load { max: 8_000_000 });
    c.pause_for_picker();
    assert_eq!(c.imported(signed.serialize().unwrap()), Effect::None);
    prompt(c.act(action::PRIMARY));
    assert_eq!(c.answer(PASSWORD), Effect::None);
    assert_eq!(c.screen, Screen::Review);
    assert_eq!(
        c.transfer.draft.as_ref().unwrap().transaction_id(),
        child_txid
    );
    assert!(c.page().primary.is_empty());
    assert_eq!(c.act(65), Effect::None);
    assert_eq!(c.page().primary, "Accept signed transaction");
    assert_eq!(c.act(action::PRIMARY), Effect::None);
    assert_eq!(c.screen, Screen::Signed);
    assert_eq!(
        c.session().unwrap().book().reserved.get(&outpoint),
        Some(&child_txid)
    );
}

#[cfg(not(all(feature = "mainnet", feature = "external-mainnet-signer")))]
#[test]
fn cpfp_parent_import_rejects_a_txid_not_verified_by_the_user() {
    let root = tempfile::tempdir().unwrap();
    let mut c = controller(root.path());
    software(&mut c);
    let parent = signed_cpfp_parent(&mut c);
    c.act(action::SEND);
    prompt(c.act(62));
    assert_eq!(c.answer("20"), Effect::Load { max: 8_000_000 });
    prompt(c.imported(parent.serialize().unwrap()));
    assert_eq!(c.answer(&"00".repeat(32)), Effect::None);
    assert!(!c.transfer.cpfp_mode);
    assert!(c.transfer.draft.is_none());
    assert!(c.warning.contains("differs from the signed PSBT"));
    assert!(c.session().unwrap().pending_cpfp_reservations().is_empty());
}

#[cfg(not(all(feature = "mainnet", feature = "external-mainnet-signer")))]
#[test]
fn rbf_flow_rejects_non_opt_in_and_clears_replacement_mode() {
    let root = tempfile::tempdir().unwrap();
    let mut c = controller(root.path());
    software(&mut c);
    let original = rbf_fixture(&mut c, u32::MAX);

    c.act(action::SEND);
    prompt(c.act(60));
    assert_eq!(c.answer("20"), Effect::Load { max: 8_000_000 });
    assert_eq!(c.imported(original.serialize().unwrap()), Effect::None);
    assert!(c.warning.contains("does not explicitly signal BIP125 RBF"));
    assert!(!c.transfer.rbf_replacement);

    assert_eq!(c.act(43), Effect::Load { max: 8_000_000 });
    assert_eq!(c.imported(original.serialize().unwrap()), Effect::None);
    assert_eq!(c.page().heading, "Review payment");
    assert!(!c.transfer.rbf_replacement);
}

#[cfg(not(all(feature = "mainnet", feature = "external-mainnet-signer")))]
#[test]
fn rbf_rate_and_file_picker_cancellation_clear_transient_mode() {
    let root = tempfile::tempdir().unwrap();
    let mut c = controller(root.path());
    software(&mut c);
    let _original = rbf_fixture(&mut c, u32::MAX - 2);
    c.act(action::SEND);
    prompt(c.act(60));
    assert!(c.transfer.rbf_replacement);
    assert_eq!(c.answer("0"), Effect::None);
    assert!(!c.transfer.rbf_replacement);

    prompt(c.act(60));
    assert!(c.transfer.rbf_replacement);
    assert_eq!(c.answer("20"), Effect::Load { max: 8_000_000 });
    c.cancel();
    assert_eq!(c.screen, Screen::Send);
    assert!(!c.transfer.rbf_replacement);
}

#[cfg(not(all(feature = "mainnet", feature = "external-mainnet-signer")))]
#[test]
fn rbf_sign_cancel_and_leaving_review_clear_the_predecessor() {
    let root = tempfile::tempdir().unwrap();
    let mut c = controller(root.path());
    software(&mut c);
    let original = rbf_fixture(&mut c, u32::MAX - 2);

    c.act(action::SEND);
    prompt(c.act(60));
    assert_eq!(c.answer("20"), Effect::Load { max: 8_000_000 });
    assert_eq!(c.imported(original.serialize().unwrap()), Effect::None);
    assert!(c.transfer.rbf_original.is_some());
    prompt(c.act(action::PRIMARY));
    c.cancel();
    assert_eq!(c.screen, Screen::Send);
    assert!(!c.transfer.rbf_replacement);
    assert!(c.transfer.rbf_original.is_none());
    assert!(c.transfer.draft.is_none());
    assert!(c.transfer.reviewed.is_none());

    c.act(action::SEND);
    prompt(c.act(60));
    assert_eq!(c.answer("20"), Effect::Load { max: 8_000_000 });
    assert_eq!(c.imported(original.serialize().unwrap()), Effect::None);
    assert!(c.transfer.rbf_original.is_some());
    c.act(action::SEND);
    assert_eq!(c.screen, Screen::Send);
    assert!(!c.transfer.rbf_replacement);
    assert!(c.transfer.rbf_original.is_none());
    assert!(c.transfer.draft.is_none());
}

#[cfg(not(all(feature = "mainnet", feature = "external-mainnet-signer")))]
#[test]
fn rbf_action_requires_a_current_wallet_ledger() {
    let root = tempfile::tempdir().unwrap();
    let mut c = controller(root.path());
    software(&mut c);
    c.act(action::SEND);
    assert_eq!(c.act(60), Effect::None);
    assert!(c.warning.contains("Sync the wallet before replacing a fee"));
    assert!(!c.transfer.rbf_replacement);
}

fn watch_only(c: &mut Controller) {
    let signer = wallet_keys::restore_mnemonic(SAMPLE, "").unwrap();
    let descriptor = signer.account().descriptor(0).unwrap();
    prompt(c.act(22));
    c.answer(&descriptor);
    assert_eq!(c.screen, Screen::Password);
    assert!(c.setup.words.is_empty());
}

#[test]
#[cfg(not(all(feature = "mainnet", feature = "external-mainnet-signer")))]
fn public_bip21_payment_scan_prefills_the_send_draft() {
    let root = tempfile::tempdir().unwrap();
    let mut c = controller(root.path());
    software(&mut c);

    c.act(action::SEND);
    assert_eq!(c.screen, Screen::Send);
    assert_eq!(c.act(202), Effect::Scan { seen: 0 });

    let script = hex::decode("0014751e76e8199196d454941c45d1b3a323f1433bd6").unwrap();
    let address = wallet_keys::script_pubkey_to_address(&script).unwrap();
    let uri = format!("bitcoin:{address}?amount=0.00001234");
    assert_eq!(c.frame_scanned(uri.as_bytes()), Effect::None);
    assert_eq!(c.transfer.destination, address);
    assert_eq!(c.transfer.amount, 1_234);

    // Opening ordinary send fields must preserve the payment scan draft.
    let Effect::Prompt { initial, .. } = c.act(40) else {
        panic!("recipient row did not open its input prompt")
    };
    assert_eq!(initial, address);
    c.cancel();
    let Effect::Prompt { initial, .. } = c.act(41) else {
        panic!("amount row did not open its input prompt")
    };
    assert_eq!(initial, "1234");
    assert_eq!(c.transfer.destination, address);
}

#[test]
fn generated_wallet_password_qr_and_typed_password_unlock_the_same_wallet() {
    let root = tempfile::tempdir().unwrap();
    let mut c = controller(root.path());
    watch_only(&mut c);

    let password = zeroize::Zeroizing::new(c.setup.password.to_string());
    let qr = zeroize::Zeroizing::new(airgap::encode_wallet_password_qr(&password).unwrap());
    prompt(c.act(3));
    c.answer(&password);
    assert_eq!(c.screen, Screen::Home);
    assert!(c.setup.password.is_empty());

    c.lock();
    assert_eq!(c.screen, Screen::Locked);
    assert!(
        c.page()
            .items
            .iter()
            .any(|item| item.action == 5 && item.label.as_str() == "Scan password QR")
    );

    // A well-formed QR for a different password must leave the wallet locked.
    let mut wrong_password = zeroize::Zeroizing::new(password.to_string());
    let replacement = if wrong_password.starts_with('0') {
        '1'
    } else {
        '0'
    };
    wrong_password.replace_range(0..1, &replacement.to_string());
    let wrong_qr =
        zeroize::Zeroizing::new(airgap::encode_wallet_password_qr(&wrong_password).unwrap());
    assert_eq!(c.act(5), Effect::Scan { seen: 0 });
    c.frame_scanned(wrong_qr.as_bytes());
    assert_eq!(c.screen, Screen::Locked);
    assert!(c.wallet.is_none());

    assert_eq!(c.act(5), Effect::Scan { seen: 0 });
    c.frame_scanned(qr.as_bytes());
    assert_eq!(c.screen, Screen::Home);
    assert!(c.wallet.is_some());

    // The exact same generated credential also works through typed entry.
    c.lock();
    prompt(c.act(wallet_view::action::PRIMARY));
    c.answer(&password);
    assert_eq!(c.screen, Screen::Home);
    assert!(c.wallet.is_some());
}

#[test]
fn user_entered_wallet_password_unlocks_the_same_wallet() {
    let root = tempfile::tempdir().unwrap();
    let mut c = controller(root.path());
    watch_only(&mut c);

    // The generated password is optional: the owner can replace it with a
    // password they choose and confirm before the wallet is created.
    prompt(c.act(4));
    prompt(c.answer(PASSWORD));
    c.answer(PASSWORD);
    assert_eq!(c.screen, Screen::Home);

    c.lock();
    assert_eq!(c.screen, Screen::Locked);
    prompt(c.act(wallet_view::action::PRIMARY));
    c.answer("incorrect test password");
    assert_eq!(c.screen, Screen::Locked);
    assert!(c.wallet.is_none());

    prompt(c.act(wallet_view::action::PRIMARY));
    c.answer(PASSWORD);
    assert_eq!(c.screen, Screen::Home);
    assert!(c.wallet.is_some());
}

#[cfg(feature = "unified-android")]
#[test]
fn unified_settings_returns_to_the_chain_picker() {
    let root = tempfile::tempdir().unwrap();
    let mut c = controller(root.path());
    software(&mut c);
    assert_eq!(c.act(wallet_view::action::SETTINGS), Effect::None);
    assert_eq!(c.act(61), Effect::None);
    assert!(
        c.page()
            .items
            .iter()
            .any(|item| { item.action == 77 && item.label.as_str() == "Bitcoin network" })
    );
    assert_eq!(c.act(77), Effect::SelectNetwork);
}

#[test]
#[cfg(not(all(feature = "mainnet", feature = "external-mainnet-signer")))]
fn no_secret_survives_screen_lock() {
    let root = tempfile::tempdir().unwrap();
    let mut c = controller(root.path());
    c.act(20);
    assert_eq!(c.screen, Screen::Backup);
    assert!(c.sensitive());
    assert!(!c.setup.electrum);
    prompt(c.act(3));
    assert!(c.page().value.is_empty());
    c.lock();
    assert!(c.setup.words.is_empty() && c.pending.is_none());
    assert_eq!(c.screen, Screen::Welcome);
    c.act(26);
    c.act(3);
    assert!(c.setup.electrum && c.sensitive());
    assert!(wallet_keys::restore_electrum_mnemonic(&c.setup.words, "").is_ok());
    c.lock();
    assert!(c.setup.words.is_empty());
    assert!(!wallet_state::Session::exists(root.path()));
}
#[test]
#[cfg(not(all(feature = "mainnet", feature = "external-mainnet-signer")))]
fn consent_is_durable_and_view_unlock_cannot_reveal_seed() {
    let dir = tempfile::tempdir().unwrap();
    let mut c = controller(dir.path());
    software(&mut c);
    assert!(!c.prefs.policy().mobile && !c.prefs.online && !c.prefs.overnight);
    c.act(action::SETTINGS);
    c.act(61);
    c.act(73);
    assert_eq!(c.page().mode, Mode::Warning);
    assert!(!c.prefs.policy().mobile);
    c.act(action::SECONDARY);
    assert!(!c.prefs.policy().mobile);
    c.act(73);
    c.act(action::PRIMARY);
    assert!(Settings::load(dir.path()).unwrap().policy().mobile);
    let grant = c.session().unwrap().view_grant(PASSWORD).unwrap();
    c.lock();
    assert!(c.wallet.is_none());
    assert_eq!(c.screen, Screen::Locked);
    c.bio = true;
    let request_id = match c.act(4) {
        Effect::BiometricRequest { op, request_id } if op == "unlock" => request_id,
        other => panic!("expected quick unlock request, got {other:?}"),
    };
    assert_eq!(
        c.begin_biometric("unlock", Some(request_id)),
        Some(request_id)
    );
    let response = biometric_ticket(request_id, &grant);
    c.biometric(&response);
    assert_eq!(c.screen, Screen::Home);
    c.act(action::SETTINGS);
    c.act(60);
    c.act(68);
    prompt(c.act(action::PRIMARY));
    c.answer("incorrect_password");
    assert_ne!(c.screen, Screen::Reveal);
    assert!(c.setup.words.is_empty());
    prompt(c.act(3));
    c.answer(PASSWORD);
    assert_eq!(c.screen, Screen::Reveal);
    assert!(c.sensitive());
    c.act(action::BACK);
    assert!(c.setup.words.is_empty());
    c.act(action::SETTINGS);
    c.act(61);
    c.act(73);
    assert!(!Settings::load(dir.path()).unwrap().policy().mobile);
    c.lock();
    assert!(c.take_output().is_empty());
}
#[test]
#[cfg(not(all(feature = "mainnet", feature = "external-mainnet-signer")))]
fn biometric_buttons_cover_wallet_passwords_but_not_seed_or_backup_passwords() {
    let dir = tempfile::tempdir().unwrap();
    let mut c = controller(dir.path());
    software(&mut c);
    c.bio_full = true;
    let unlock = c.ask(
        Prompt::Unlock,
        "Unlock Harbor",
        "Wallet password",
        "password",
        "",
    );
    assert!(matches!(
        unlock,
        Effect::Prompt {
            biometric: true,
            ..
        }
    ));
    c.cancel();
    let signing = c.ask(Prompt::Sign, "Approve and sign", "Review", "password", "");
    assert!(matches!(
        signing,
        Effect::Prompt {
            biometric: true,
            ..
        }
    ));
    c.cancel();
    let recovery = c.ask(
        Prompt::Passphrase,
        "Seed extension",
        "Different wallets use different passphrases.",
        "password",
        "",
    );
    assert!(matches!(
        recovery,
        Effect::Prompt {
            biometric: false,
            ..
        }
    ));
    c.cancel();
    let backup = c.ask(
        Prompt::BackupPassword,
        "Unlock backup",
        "This backup may have a different password.",
        "password",
        "",
    );
    assert!(matches!(
        backup,
        Effect::Prompt {
            biometric: false,
            ..
        }
    ));
}

#[test]
#[cfg(not(all(feature = "mainnet", feature = "external-mainnet-signer")))]
fn biometric_wallet_password_prompt_classification_is_exhaustive() {
    let dir = tempfile::tempdir().unwrap();
    let mut c = controller(dir.path());
    software(&mut c);
    c.bio_full = true;
    let cases = [
        (Prompt::Unlock, true),
        (Prompt::RevealPassword, true),
        (Prompt::EnrollBiometry, false),
        (Prompt::Recovery, false),
        (Prompt::AccountIndex, false),
        (Prompt::Passphrase, false),
        (Prompt::NewPassword, false),
        (Prompt::RepeatPassword, false),
        (Prompt::ConfirmWord, false),
        (Prompt::Watch, false),
        (Prompt::BackupPassword, false),
        (Prompt::Destination, false),
        (Prompt::Amount, false),
        (Prompt::Rate, false),
        (Prompt::FiatRate(wallet_state::fiat::Currency::Usd), false),
        (Prompt::Sign, true),
        (Prompt::MessageAddress, false),
        (Prompt::MessageText, false),
        (Prompt::MessageSignature, false),
        (Prompt::MessageSign, true),
        (Prompt::Txid, false),
        (Prompt::Peer, false),
        (Prompt::FilterA, false),
        (Prompt::FilterB, false),
        (Prompt::Electrum, false),
        (Prompt::Broadcast, false),
        (Prompt::Provider, false),
        (Prompt::BlockApi, false),
        (Prompt::ProofApi, false),
        (Prompt::CheckpointKey, false),
        (Prompt::Label, false),
        (Prompt::Height, false),
        (Prompt::RawHex, false),
        (Prompt::TowerPaste, false),
        (Prompt::TowerJoin, true),
        (Prompt::TowerStatus, true),
        (Prompt::TowerChallenge, true),
        (Prompt::TowerAuthorize, true),
        (Prompt::TowerHardwareSignature, false),
        (Prompt::TowerCancel, true),
        (Prompt::TowerRemove, true),
        (Prompt::PrivateCode, false),
        (Prompt::PrivateLabel, false),
        (Prompt::PrivateAmount, false),
        (Prompt::PrivatePassword, true),
        (Prompt::PasteRoute, false),
        (Prompt::ApproveRoute, true),
        (Prompt::ApproveRelay, true),
        (Prompt::ApproveI2p, true),
        (Prompt::ApprovePublic, true),
        (Prompt::ApproveWireguard, true),
        (Prompt::ForgetRoute, true),
        (Prompt::PersonalIpv4, false),
        (Prompt::PersonalI2p, false),
        (Prompt::PersonalSave, true),
        (Prompt::PersonalClear, true),
        (Prompt::PersonalStart, true),
        (Prompt::PeerRead(wallet_state::friend::Action::Scan), true),
        (Prompt::Friend(crate::friends::Confirm::Name), true),
        (Prompt::VaultRegister, true),
        (Prompt::ShareKey, true),
        (Prompt::ShareMember, false),
        (Prompt::ShareBsmsToken, false),
        (Prompt::ShareThreshold, false),
        (Prompt::ShareDescriptor, false),
        (Prompt::ShareCompare, false),
        (Prompt::ShareConfirm, true),
        (Prompt::ShareTo, false),
        (Prompt::ShareAmount, false),
        (Prompt::ShareFee, false),
        (Prompt::ShareSign, true),
        (Prompt::SharePaste, false),
    ];
    for (which, expected) in cases {
        let effect = c.ask(which, "Test prompt", "Synthetic test", "password", "");
        match effect {
            Effect::Prompt {
                biometric,
                biometric_request,
                ..
            } => {
                assert_eq!(biometric, expected, "{which:?}");
                assert_eq!(biometric_request.is_some(), expected, "{which:?}");
            }
            other => panic!("expected a prompt for {which:?}, got {other:?}"),
        }
        c.cancel();
    }
}

#[test]
fn biometric_callback_replacement_requires_a_strictly_newer_request() {
    let cases = [
        (None, 1, true),
        (Some(7), 8, true),
        (Some(8), 8, false),
        (Some(9), 8, false),
        (None, 0, false),
        (None, -1, false),
    ];
    for (current, candidate, expected) in cases {
        assert_eq!(
            biometric_callback_can_replace(current, candidate),
            expected,
            "current={current:?} candidate={candidate}"
        );
    }
}

#[test]
fn biometric_callback_marker_requires_the_matching_request_id() {
    let cases = [
        (Some(4), 4, true),
        (None, 4, false),
        (Some(5), 4, false),
        (Some(3), 4, false),
        (Some(4), 5, false),
    ];
    for (current, candidate, expected) in cases {
        assert_eq!(
            biometric_callback_is_current(current, candidate),
            expected,
            "current={current:?} candidate={candidate}"
        );
    }
}

#[test]
fn biometric_main_start_claim_is_exact_and_one_shot() {
    use std::sync::atomic::{AtomicI64, Ordering};

    let reservation = AtomicI64::new(41);
    assert!(!Controller::claim_biometric_start(&reservation, 40));
    assert!(Controller::claim_biometric_start(&reservation, 41));
    assert_eq!(reservation.load(Ordering::Acquire), -41);
    assert!(!Controller::claim_biometric_start(&reservation, 41));

    reservation.store(43, Ordering::Release);
    assert!(!Controller::claim_biometric_start(&reservation, 41));
    assert!(Controller::claim_biometric_start(&reservation, 43));
}

#[test]
#[cfg(not(all(feature = "mainnet", feature = "external-mainnet-signer")))]
fn cancellation_after_render_validation_invalidates_queued_main_start() {
    use std::sync::atomic::Ordering;

    let dir = tempfile::tempdir().unwrap();
    let mut c = controller(dir.path());
    software(&mut c);
    let request_id = begin_biometric_enrollment(&mut c);
    let reservation = c.biometric_start_reservation();
    assert_eq!(reservation.load(Ordering::Acquire), request_id);

    // This is the queued-render-to-main gap: the request validated on the
    // render thread, then the user canceled before the main handler starts it.
    c.cancel();

    assert_eq!(reservation.load(Ordering::Acquire), 0);
    assert!(!Controller::claim_biometric_start(&reservation, request_id));
}

#[test]
#[cfg(not(all(feature = "mainnet", feature = "external-mainnet-signer")))]
fn stale_biometric_start_cannot_replace_a_replacement_prompt_request() {
    let dir = tempfile::tempdir().unwrap();
    let mut c = controller(dir.path());
    software(&mut c);
    c.bio_full = true;
    let old_prompt =
        biometric_prompt_id(c.ask(Prompt::Sign, "Approve and sign", "Review", "password", ""));
    let old_request = begin_biometric_answer(&mut c, old_prompt);
    let new_prompt = biometric_prompt_id(c.ask(
        Prompt::RevealPassword,
        "Reveal recovery phrase",
        "Review",
        "password",
        "",
    ));

    assert_eq!(c.begin_biometric("approve", Some(old_prompt)), None);
    let new_request = begin_biometric_answer(&mut c, new_prompt);
    assert!(new_request > old_request);
    assert!(!biometric_callback_can_replace(
        Some(new_request),
        old_request
    ));
}

#[test]
#[cfg(not(all(feature = "mainnet", feature = "external-mainnet-signer")))]
fn matching_enrollment_persists_only_after_controller_acceptance() {
    let dir = tempfile::tempdir().unwrap();
    let mut c = controller(dir.path());
    software(&mut c);
    let request_id = begin_biometric_enrollment(&mut c);
    let envelope = vec![0x51; BIOMETRIC_WALLET_GRANT_MIN_LEN];
    let response = biometric_ticket(request_id, &envelope);

    c.biometric_state(&response, true);

    assert_eq!(
        std::fs::read(dir.path().join("biometric.wallet")).unwrap(),
        envelope
    );
    assert!(c.bio && c.bio_full);
}

#[test]
#[cfg(not(all(feature = "mainnet", feature = "external-mainnet-signer")))]
fn enrollment_refuses_to_rotate_an_existing_wallet_grant() {
    let dir = tempfile::tempdir().unwrap();
    let mut c = controller(dir.path());
    software(&mut c);
    let existing_envelope = vec![0x56; BIOMETRIC_WALLET_GRANT_MIN_LEN];
    std::fs::write(dir.path().join("biometric.wallet"), &existing_envelope).unwrap();

    prompt(c.ask(
        Prompt::EnrollBiometry,
        "Enable wallet actions",
        "Authenticate to enable phone authorization.",
        "password",
        "",
    ));
    let request_id = match c.answer(PASSWORD) {
        Effect::BiometricRequest { op, request_id } if op == "enroll" => request_id,
        other => panic!("expected biometric enrollment request, got {other:?}"),
    };
    assert_eq!(c.begin_biometric("enroll", Some(request_id)), None);

    assert_eq!(
        std::fs::read(dir.path().join("biometric.wallet")).unwrap(),
        existing_envelope
    );
    assert!(c.outgoing.is_empty());
}

#[test]
#[cfg(not(all(feature = "mainnet", feature = "external-mainnet-signer")))]
fn stale_or_canceled_enrollment_never_persists_wallet_grant() {
    let dir = tempfile::tempdir().unwrap();
    let mut c = controller(dir.path());
    software(&mut c);
    let request_id = begin_biometric_enrollment(&mut c);
    let original_screen = c.screen;
    let envelope = vec![0x52; BIOMETRIC_WALLET_GRANT_MIN_LEN];
    let stale_screen_response = biometric_ticket(request_id, &envelope);

    c.go(Screen::Settings);
    c.biometric_state(&stale_screen_response, true);
    c.go(original_screen);
    c.biometric_state(&stale_screen_response, true);
    assert!(!dir.path().join("biometric.wallet").exists());

    let request_id = begin_biometric_enrollment(&mut c);
    let canceled_response = biometric_ticket(request_id, &envelope);
    c.cancel();
    c.biometric_state(&canceled_response, true);
    assert!(!dir.path().join("biometric.wallet").exists());
    assert!(c.setup.words.is_empty());
}

#[test]
#[cfg(not(all(feature = "mainnet", feature = "external-mainnet-signer")))]
fn stale_enrollment_ticket_cannot_consume_or_replace_a_new_request() {
    let dir = tempfile::tempdir().unwrap();
    let mut c = controller(dir.path());
    software(&mut c);

    let stale_request = begin_biometric_enrollment(&mut c);
    let stale_envelope = vec![0x53; BIOMETRIC_WALLET_GRANT_MIN_LEN];
    let stale_response = biometric_ticket(stale_request, &stale_envelope);
    c.cancel();

    let live_request = begin_biometric_enrollment(&mut c);
    let live_envelope = vec![0x54; BIOMETRIC_WALLET_GRANT_MIN_LEN];
    let live_response = biometric_ticket(live_request, &live_envelope);
    assert!(live_request > stale_request);

    c.biometric_state(&stale_response, true);
    assert!(!dir.path().join("biometric.wallet").exists());
    c.biometric_state(&live_response, true);
    assert_eq!(
        std::fs::read(dir.path().join("biometric.wallet")).unwrap(),
        live_envelope
    );
}

#[test]
#[cfg(not(all(feature = "mainnet", feature = "external-mainnet-signer")))]
fn wallet_password_response_cannot_persist_as_biometric_enrollment() {
    let dir = tempfile::tempdir().unwrap();
    let mut c = controller(dir.path());
    software(&mut c);
    c.bio_full = true;
    let prompt_id =
        biometric_prompt_id(c.ask(Prompt::Sign, "Approve and sign", "Review", "password", ""));
    let request_id = begin_biometric_answer(&mut c, prompt_id);
    let unexpected_envelope = vec![0x55; BIOMETRIC_WALLET_GRANT_MIN_LEN];
    let response = biometric_ticket(request_id, &unexpected_envelope);

    c.biometric_state(&response, true);

    assert!(!dir.path().join("biometric.wallet").exists());
    assert_eq!(c.pending, Some(Prompt::Sign));
}

#[test]
#[cfg(not(all(feature = "mainnet", feature = "external-mainnet-signer")))]
fn biometric_response_is_bound_to_exact_prompt_and_consumed_once() {
    let dir = tempfile::tempdir().unwrap();
    let mut c = controller(dir.path());
    software(&mut c);
    c.bio_full = true;
    let grant = c
        .session()
        .unwrap()
        .wallet_password_grant(PASSWORD)
        .unwrap();
    let old_prompt =
        biometric_prompt_id(c.ask(Prompt::Sign, "Approve and sign", "Review", "password", ""));
    let old_request = begin_biometric_answer(&mut c, old_prompt);
    let old_response = biometric_ticket(old_request, &grant);

    let live_prompt = biometric_prompt_id(c.ask(
        Prompt::RevealPassword,
        "Reveal recovery phrase",
        "Confirm this exact action.",
        "password",
        "",
    ));
    assert_ne!(old_prompt, live_prompt);
    assert_eq!(c.biometric_answer(&old_response), Effect::None);
    assert_eq!(c.pending, Some(Prompt::RevealPassword));
    assert!(c.setup.words.is_empty());

    let live_request = begin_biometric_answer(&mut c, live_prompt);
    assert_ne!(old_request, live_request);
    let live_response = biometric_ticket(live_request, &grant);
    assert_eq!(c.biometric_answer(&live_response), Effect::None);
    assert_eq!(c.screen, Screen::Reveal);
    assert_eq!(c.setup.words.split_whitespace().count(), 12);
    assert_eq!(c.biometric_answer(&live_response), Effect::None);
    assert_eq!(c.screen, Screen::Reveal);
}

#[test]
#[cfg(not(all(feature = "mainnet", feature = "external-mainnet-signer")))]
fn biometric_response_is_rejected_after_cancel_or_lock() {
    let dir = tempfile::tempdir().unwrap();
    let mut c = controller(dir.path());
    software(&mut c);
    c.bio_full = true;
    let grant = c
        .session()
        .unwrap()
        .wallet_password_grant(PASSWORD)
        .unwrap();

    let prompt_id = biometric_prompt_id(c.ask(
        Prompt::RevealPassword,
        "Reveal recovery phrase",
        "Review",
        "password",
        "",
    ));
    let request_id = begin_biometric_answer(&mut c, prompt_id);
    let canceled = biometric_ticket(request_id, &grant);
    c.cancel();
    assert_eq!(c.biometric_answer(&canceled), Effect::None);
    assert!(c.setup.words.is_empty());
    assert!(c.pending.is_none());

    let prompt_id = biometric_prompt_id(c.ask(
        Prompt::RevealPassword,
        "Reveal recovery phrase",
        "Review",
        "password",
        "",
    ));
    let request_id = begin_biometric_answer(&mut c, prompt_id);
    let locked = biometric_ticket(request_id, &grant);
    c.lock();
    assert_eq!(c.biometric_answer(&locked), Effect::None);
    assert!(c.wallet.is_none());
    assert!(c.setup.words.is_empty());
    assert_eq!(c.screen, Screen::Locked);
}

#[test]
#[cfg(not(all(feature = "mainnet", feature = "external-mainnet-signer")))]
fn quick_unlock_response_is_bound_to_its_live_request() {
    let dir = tempfile::tempdir().unwrap();
    let mut c = controller(dir.path());
    software(&mut c);
    c.bio = true;
    c.bio_full = true;
    let grant = c
        .session()
        .unwrap()
        .wallet_password_grant(PASSWORD)
        .unwrap();
    c.lock();
    let request_id = match c.act(4) {
        Effect::BiometricRequest { op, request_id } if op == "unlock" => request_id,
        other => panic!("expected quick unlock request, got {other:?}"),
    };
    assert_eq!(
        c.begin_biometric("unlock", Some(request_id)),
        Some(request_id)
    );
    let response = biometric_ticket(request_id, &grant);

    let _typed = c.ask(
        Prompt::Unlock,
        "Unlock Harbor",
        "Wallet password",
        "password",
        "",
    );
    assert_eq!(c.biometric(&response), Effect::None);
    assert_eq!(c.screen, Screen::Locked);
    assert_eq!(c.pending, Some(Prompt::Unlock));
}

#[test]
#[cfg(not(all(feature = "mainnet", feature = "external-mainnet-signer")))]
fn matching_wallet_response_is_consumed_after_prompt_screen_changes() {
    let dir = tempfile::tempdir().unwrap();
    let mut c = controller(dir.path());
    software(&mut c);
    c.bio_full = true;
    let grant = c
        .session()
        .unwrap()
        .wallet_password_grant(PASSWORD)
        .unwrap();
    let original_screen = c.screen;
    let prompt_id = biometric_prompt_id(c.ask(
        Prompt::RevealPassword,
        "Reveal recovery phrase",
        "Review",
        "password",
        "",
    ));
    let request_id = begin_biometric_answer(&mut c, prompt_id);
    let response = biometric_ticket(request_id, &grant);

    c.go(Screen::Settings);
    assert_eq!(c.biometric_answer(&response), Effect::None);
    assert!(c.setup.words.is_empty());
    c.go(original_screen);
    assert_eq!(c.biometric_answer(&response), Effect::None);
    assert!(c.setup.words.is_empty());
    assert_eq!(c.pending, Some(Prompt::RevealPassword));
}

#[test]
#[cfg(not(all(feature = "mainnet", feature = "external-mainnet-signer")))]
fn matching_quick_unlock_response_is_consumed_after_screen_changes() {
    let dir = tempfile::tempdir().unwrap();
    let mut c = controller(dir.path());
    software(&mut c);
    c.bio = true;
    c.bio_full = true;
    let grant = c
        .session()
        .unwrap()
        .wallet_password_grant(PASSWORD)
        .unwrap();
    c.lock();
    let request_id = match c.act(4) {
        Effect::BiometricRequest { op, request_id } if op == "unlock" => request_id,
        other => panic!("expected quick unlock request, got {other:?}"),
    };
    assert_eq!(
        c.begin_biometric("unlock", Some(request_id)),
        Some(request_id)
    );
    let response = biometric_ticket(request_id, &grant);

    c.go(Screen::Home);
    assert_eq!(c.biometric(&response), Effect::None);
    c.go(Screen::Locked);
    assert_eq!(c.biometric(&response), Effect::None);
    assert_eq!(c.screen, Screen::Locked);
    assert!(c.wallet.is_none());
}

#[test]
#[cfg(not(all(feature = "mainnet", feature = "external-mainnet-signer")))]
fn wallet_biometric_grant_cannot_replace_seed_or_backup_passwords() {
    let dir = tempfile::tempdir().unwrap();
    let mut c = controller(dir.path());
    software(&mut c);
    let grant = c
        .session()
        .unwrap()
        .wallet_password_grant(PASSWORD)
        .unwrap();
    c.bio_full = true;

    let signing_prompt = c.ask(
        Prompt::Sign,
        "Approve and sign",
        "Review the transaction.",
        "password",
        "",
    );
    let signing_prompt_id = biometric_prompt_id(signing_prompt);
    let request_id = begin_biometric_answer(&mut c, signing_prompt_id);
    let grant = biometric_ticket(request_id, &grant);

    let passphrase_prompt = c.ask(
        Prompt::Passphrase,
        "Seed extension",
        "This is a separate wallet derivation secret.",
        "password",
        "",
    );
    assert!(matches!(
        passphrase_prompt,
        Effect::Prompt {
            biometric: false,
            biometric_request: None,
            ..
        }
    ));
    assert_eq!(c.biometric_answer(&grant), Effect::None);
    assert_eq!(c.pending, Some(Prompt::Passphrase));
    assert!(c.setup.pass.is_empty());

    let backup_prompt = c.ask(
        Prompt::BackupPassword,
        "Unlock backup",
        "This backup may use a different password.",
        "password",
        "",
    );
    assert!(matches!(
        backup_prompt,
        Effect::Prompt {
            biometric: false,
            biometric_request: None,
            ..
        }
    ));
    assert_eq!(c.biometric_answer(&grant), Effect::None);
    assert_eq!(c.pending, Some(Prompt::BackupPassword));
    assert!(c.wallet.is_some());
}
#[test]
#[cfg(not(all(feature = "mainnet", feature = "external-mainnet-signer")))]
fn biometric_password_grant_unlocks_from_the_password_dialog() {
    let dir = tempfile::tempdir().unwrap();
    let mut c = controller(dir.path());
    software(&mut c);
    let grant = c
        .session()
        .unwrap()
        .wallet_password_grant(PASSWORD)
        .unwrap();
    c.lock();
    c.bio_full = true;
    let prompt_id = biometric_prompt_id(c.ask(
        Prompt::Unlock,
        "Unlock Harbor",
        "Wallet password",
        "password",
        "",
    ));
    let request_id = begin_biometric_answer(&mut c, prompt_id);
    let response = biometric_ticket(request_id, &grant);
    assert_eq!(c.biometric_answer(&response), Effect::None);
    assert_eq!(c.screen, Screen::Home);
    assert!(c.wallet.is_some());
    assert_eq!(c.biometric_answer(&response), Effect::None);
}
#[test]
#[cfg(not(all(feature = "mainnet", feature = "external-mainnet-signer")))]
fn biometric_password_grant_is_consumed_by_a_pending_recovery_action() {
    let dir = tempfile::tempdir().unwrap();
    let mut c = controller(dir.path());
    software(&mut c);
    std::fs::write(dir.path().join("biometric.wallet"), [1]).unwrap();
    c.bio_full = true;
    c.go(Screen::RevealWarning);
    let prompt_id = biometric_prompt_id(c.ask(
        Prompt::RevealPassword,
        "Reveal recovery phrase",
        "Use a private place.",
        "password",
        "",
    ));
    let request_id = begin_biometric_answer(&mut c, prompt_id);
    let grant = c
        .session()
        .unwrap()
        .wallet_password_grant(PASSWORD)
        .unwrap();
    let response = biometric_ticket(request_id, &grant);
    assert_eq!(c.biometric_answer(&response), Effect::None);
    assert_eq!(c.screen, Screen::Reveal);
    assert_eq!(c.setup.words.split_whitespace().count(), 12);
    assert_eq!(c.biometric_answer(&response), Effect::None);
    assert_eq!(c.screen, Screen::Reveal);
    c.lock();
    assert!(c.setup.words.is_empty());
}
#[test]
#[cfg(not(all(feature = "mainnet", feature = "external-mainnet-signer")))]
fn biometric_password_mismatch_keeps_manual_password_fallback() {
    let dir = tempfile::tempdir().unwrap();
    let mut c = controller(dir.path());
    software(&mut c);
    std::fs::write(dir.path().join("biometric.wallet"), [1]).unwrap();
    c.bio_full = true;
    c.go(Screen::RevealWarning);
    let prompt_id = biometric_prompt_id(c.ask(
        Prompt::RevealPassword,
        "Reveal recovery phrase",
        "Use a private place.",
        "password",
        "",
    ));
    let request_id = begin_biometric_answer(&mut c, prompt_id);
    let wrong = biometric_ticket(request_id, b"wrong wallet grant");
    assert_eq!(c.biometric_answer(&wrong), Effect::None);
    assert_eq!(c.pending, Some(Prompt::RevealPassword));
    assert!(c.warning.contains("did not match this wallet"));
    c.answer(PASSWORD);
    assert_eq!(c.screen, Screen::Reveal);
}
#[test]
#[cfg(not(all(feature = "mainnet", feature = "external-mainnet-signer")))]
fn shared_plan_requires_an_independent_address_check() {
    let dir = tempfile::tempdir().unwrap();
    let mut c = controller(dir.path());
    software(&mut c);
    c.act(action::SETTINGS);
    assert!(c.page().items.iter().any(|item| item.action == 139));
    c.act(139);
    prompt(c.act(140));
    c.answer(PASSWORD);
    assert_eq!(c.screen, Screen::SharedKeys);
    let other = wallet_keys::restore_electrum_multisig_mnemonic(
        "hedgehog sunset update estate number jungle amount piano friend donate upper wool",
        "",
    )
    .unwrap();
    prompt(c.act(153));
    c.answer(&other.to_vpub());
    c.act(action::PRIMARY);
    assert_eq!(c.screen, Screen::SharedConfirm);
    let address = c.page().value;
    assert!(address.starts_with(&format!("{}1q", harbor_net::HRP)));
    prompt(c.act(3));
    c.answer("mismatch");
    assert!(c.session().unwrap().book().shared.is_none());
    prompt(c.act(3));
    prompt(c.answer(&address[address.len() - 8..]));
    c.answer(PASSWORD);
    assert_eq!(c.screen, Screen::SharedHome);
    c.act(141);
    assert_eq!(c.page().value, address);
    c.act(4);
    assert_ne!(c.page().value, address);
    c.act(action::BACK);
    assert!(matches!(c.act(146), Effect::Save { .. }));
    c.pause_for_picker();
    assert!(c.wallet.is_none());
    let backup = c.take_output();
    let text = std::str::from_utf8(&backup).unwrap();
    assert_eq!(text.lines().count(), 2);
    assert!(
        text.contains(harbor_net::XPUB_TEXT) && !text.contains(SAMPLE) && !text.contains(PASSWORD)
    );
}

#[test]
#[cfg(not(all(feature = "mainnet", feature = "external-mainnet-signer")))]
fn shared_cosigner_flow_imports_a_verified_bsms_round_one_record() {
    let dir = tempfile::tempdir().unwrap();
    let mut c = controller(dir.path());
    software(&mut c);
    c.act(139);
    prompt(c.act(140));
    c.answer(PASSWORD);
    assert_eq!(c.screen, Screen::SharedKeys);

    let signer = wallet_keys::restore_electrum_multisig_mnemonic(
        "hedgehog sunset update estate number jungle amount piano friend donate upper wool",
        "",
    )
    .unwrap();
    let record = multisig::BsmsKeyRecord::create(
        &signer,
        &multisig::BsmsToken::no_encryption(),
        "External cosigner",
        true,
    )
    .unwrap()
    .export()
    .unwrap();
    prompt(c.act(153));
    c.answer(&record);
    assert_eq!(c.shared.members.len(), 2);
    assert!(c.shared.members.iter().any(|member| {
        multisig::account(member)
            .is_ok_and(|account| account.account_xpub() == signer.account_xpub())
    }));
}

#[test]
#[cfg(not(all(feature = "mainnet", feature = "external-mainnet-signer")))]
fn shared_cosigner_flow_imports_encrypted_bsms_after_token_verification() {
    let dir = tempfile::tempdir().unwrap();
    let mut c = controller(dir.path());
    software(&mut c);
    c.act(139);
    prompt(c.act(140));
    c.answer(PASSWORD);
    assert_eq!(c.screen, Screen::SharedKeys);

    let signer = wallet_keys::restore_electrum_multisig_mnemonic(
        "hedgehog sunset update estate number jungle amount piano friend donate upper wool",
        "",
    )
    .unwrap();
    let token = multisig::BsmsToken::extended([0x55; 16]);
    let encrypted = multisig::BsmsKeyRecord::create(&signer, &token, "External cosigner", true)
        .unwrap()
        .export()
        .unwrap();

    prompt(c.act(153));
    prompt(c.answer(&encrypted));
    assert_eq!(c.pending, Some(Prompt::ShareBsmsToken));
    assert!(c.shared.members.len() == 1);
    assert!(c.shared.pending_bsms_dat.is_some());

    let wrong_token = multisig::BsmsToken::extended([0x54; 16]).to_hex();
    prompt(c.answer(&wrong_token));
    assert_eq!(c.pending, Some(Prompt::ShareBsmsToken));
    assert!(c.shared.members.len() == 1);
    assert!(c.shared.pending_bsms_dat.is_some());

    let token_hex = token.to_hex();
    assert_eq!(c.answer(&token_hex), Effect::None);
    assert_eq!(c.pending, None);
    assert!(c.shared.pending_bsms_dat.is_none());
    assert!(c.shared.members.iter().any(|member| {
        multisig::account(member)
            .is_ok_and(|account| account.account_xpub() == signer.account_xpub())
    }));

    prompt(c.act(153));
    prompt(c.answer(&encrypted));
    assert!(c.shared.pending_bsms_dat.is_some());
    c.cancel();
    assert_eq!(c.pending, None);
    assert!(c.shared.pending_bsms_dat.is_none());
}
#[test]
#[cfg(not(all(feature = "mainnet", feature = "external-mainnet-signer")))]
fn new_wallet_uses_neutrino_and_explicit_utreexo_survives_unlock() {
    use wallet_state::Source;
    let dir = tempfile::tempdir().unwrap();
    let mut c = controller(dir.path());
    software(&mut c);
    assert_eq!(c.prefs.source, Source::Filters);
    assert_eq!(c.session().unwrap().book().source, Source::Filters);
    c.act(36);
    c.act(71);
    assert_eq!(c.screen, Screen::Backend);
    let page = c.page();
    assert_eq!(page.items[0].action, 81);
    assert_eq!(page.items[0].label, "Neutrino");
    assert_eq!(page.items[1].action, 190);
    assert_eq!(page.items[1].label, "Utreexo");
    assert!(page.intro.contains("BIP157/158"));
    c.act(190);
    assert_eq!(c.screen, Screen::Switch);
    assert_eq!(c.prefs.source, Source::Filters);
    c.act(action::PRIMARY);
    assert_eq!(c.prefs.source, Source::Accumulator);
    assert!(c.prefs.accumulator.is_none() && !c.prefs.online && !c.prefs.overnight);
    c.lock();
    assert_eq!(
        Settings::load(dir.path()).unwrap().source,
        Source::Accumulator
    );
    let saved = wallet_state::Session::open(dir.path(), PASSWORD).unwrap();
    assert_eq!(saved.book().source, Source::Accumulator);
    assert!(!saved.book().current(1_800_000_000));
}

#[test]
#[cfg(not(all(feature = "mainnet", feature = "external-mainnet-signer")))]
fn animated_public_setup_returns_to_review_and_cannot_silently_enroll() {
    use airgap::{Deck, Format};
    let dir = tempfile::tempdir().unwrap();
    let mut c = controller(dir.path());
    software(&mut c);
    c.act(139);
    assert_eq!(c.screen, Screen::SharedHome);
    prompt(c.act(140));
    c.answer(PASSWORD);
    assert_eq!(c.screen, Screen::SharedKeys);
    c.act(210);
    assert!(c.is_playing());
    let f = c.page().qr.unwrap();
    assert!(f.starts_with("UR:CRYPTO-HDKEY/"));
    c.act(3);
    assert!(!c.next_frame());
    c.act(212);
    assert_ne!(f, c.page().qr.unwrap());
    c.act(211);
    assert_eq!(f, c.page().qr.unwrap());
    let old = c.frame_interval_ms();
    c.act(213);
    assert!(c.frame_interval_ms() > old);
    c.act(4);
    assert_eq!(c.screen, Screen::SharedKeys);
    assert!(!c.is_playing());
    let other = wallet_keys::restore_bip48_multisig_mnemonic(SAMPLE, "public QA only").unwrap();
    let mut key = Deck::cosigner(&multisig::public_cosigner(&other), Format::Ur).unwrap();
    assert_eq!(c.act(207), Effect::Scan { seen: 0 });
    for _ in 0..key.progress().1 {
        c.frame_scanned(key.frame().as_bytes());
        key.advance(true);
    }
    assert_eq!(c.shared.members.len(), 2);
    c.act(action::PRIMARY);
    assert_eq!(c.screen, Screen::SharedConfirm);
    let address = c.page().value;
    for id in [208, 209] {
        c.act(id);
        assert_eq!(c.screen, Screen::QrExport);
        assert!(c.is_playing());
        let mut frames = vec![c.page().qr.unwrap()];
        for _ in 0..128 {
            assert!(c.next_frame());
            let part = c.page().qr.unwrap();
            if frames[0] == part {
                break;
            }
            frames.push(part)
        }
        assert!((2..128).contains(&frames.len()));
        c.act(action::BACK);
        assert_eq!(c.screen, Screen::SharedConfirm);
        assert_eq!(c.page().value, address);
        c.go(Screen::SharedHome);
        assert_eq!(c.act(206), Effect::Scan { seen: 0 });
        for data in frames.iter().rev() {
            c.frame_scanned(data.as_bytes());
        }
        assert_eq!(c.screen, Screen::SharedConfirm);
        assert_eq!(c.page().value, address);
        assert!(c.session().unwrap().book().shared.is_none());
    }
    c.act(208);
    c.lock();
    assert!(c.optical.scan.is_none() && !c.is_playing());
    assert_eq!(c.frame_scanned(f.as_bytes()), Effect::None);
    assert_eq!(c.screen, Screen::Locked);
}

#[test]
#[cfg(not(all(feature = "mainnet", feature = "external-mainnet-signer")))]
fn fiat_estimates_are_optional_and_use_the_same_rate_in_home_send_and_workbench() {
    let root = tempfile::tempdir().unwrap();
    let mut c = controller(root.path());
    software(&mut c);
    assert_eq!(c.page().value, "0 sats");
    c.act(action::SETTINGS);
    c.act(crate::fiat_view::OPEN);
    assert_eq!(c.page().heading, "Fiat display");
    assert_eq!(c.act(action::PRIMARY), Effect::None);
    c.act(401);
    prompt(c.act(404));
    c.answer("50000.25");
    c.act(action::HOME);
    assert!(c.page().value.contains("≈ 0.00 USD"));
    assert_eq!(
        c.page().value.contains("(test estimate)"),
        !harbor_net::MAINNET
    );
    c.act(action::SEND);
    assert!(c.page().caption.contains("≈ 0.00 USD"));
    c.import_raw(crate::workbench::template()).unwrap();
    assert!(c.page().items.iter().any(|r| r.tail.contains("≈ 0.50 USD")));
    c.lock();
    prompt(c.act(action::PRIMARY));
    c.answer(PASSWORD);
    assert!(c.page().value.contains("≈ 0.00 USD"));
    c.act(action::SETTINGS);
    c.act(crate::fiat_view::OPEN);
    c.act(403);
    assert_eq!(c.act(action::PRIMARY), Effect::None);
    assert!(c.page().banner.contains("Enable network access"));
    c.act(401);
    c.act(action::HOME);
    assert_eq!(c.page().value, "0 sats");
}

#[test]
#[cfg(not(all(feature = "mainnet", feature = "external-mainnet-signer")))]
fn workbench_appends_data_outputs_after_file_picker_relocks_the_wallet() {
    let root = tempfile::tempdir().unwrap();
    let mut c = controller(root.path());
    software(&mut c);
    c.import_raw(crate::workbench::template()).unwrap();
    let start = c.transfer.raw.clone();
    let original = chain::Transaction::parse(&start).unwrap();
    assert_eq!(c.act(55), Effect::Load { max: 1_000_000 });
    c.pause_for_picker();
    assert!(c.transfer.raw.is_empty());
    let payload = vec![3; 100_001];
    assert_eq!(c.imported(payload.clone()), Effect::None);
    assert_eq!(c.screen, Screen::Locked);
    prompt(c.act(action::PRIMARY));
    c.answer(PASSWORD);
    assert_eq!(c.screen, Screen::Raw);
    assert!(c.picker_draft.is_none());
    assert!(c.page().banner.contains("default relay size limits"));
    assert_eq!(c.act(55), Effect::Load { max: 1_000_000 });
    assert_eq!(c.imported(b"second".to_vec()), Effect::None);
    let result = chain::Transaction::parse(&c.transfer.raw).unwrap();
    assert_eq!(result.version, original.version);
    assert_eq!(result.lock_time, original.lock_time);
    assert_eq!(
        result.inputs[0].previous_output,
        original.inputs[0].previous_output
    );
    assert_eq!(result.outputs.len(), original.outputs.len() + 2);
    assert_eq!(result.outputs[original.outputs.len()].value_sats, 0);
    assert_eq!(
        result.outputs[original.outputs.len()].script_pubkey,
        crate::workbench::op_return_script(&payload).unwrap()
    );
    assert_eq!(
        result.outputs.last().unwrap().script_pubkey,
        crate::workbench::op_return_script(b"second").unwrap()
    );
    let before_rejection = c.transfer.raw.clone();
    assert_eq!(c.act(55), Effect::Load { max: 1_000_000 });
    assert_eq!(c.imported(vec![7; 1_000_000]), Effect::None);
    assert_eq!(c.transfer.raw, before_rejection);
    assert!(c.picker_draft.is_none());
    assert!(!c.page().banner.is_empty());
    assert_eq!(c.act(55), Effect::Load { max: 1_000_000 });
    c.pause_for_picker();
    c.cancel();
    assert!(c.picker_draft.is_none());
}

#[test]
#[cfg(not(all(feature = "mainnet", feature = "external-mainnet-signer")))]
fn send_reviews_and_signs_a_data_only_payment_with_verified_change() {
    let root = tempfile::tempdir().unwrap();
    let mut c = controller(root.path());
    let password = create_single_sig_wallet(&mut c);
    sign_data_only_payment(&mut c, password.as_str());
}

#[test]
#[cfg(not(all(feature = "mainnet", feature = "external-mainnet-signer")))]
fn selected_bip84_account_one_survives_creation_and_phone_signing() {
    let root = tempfile::tempdir().unwrap();
    let mut c = controller(root.path());
    assert!(
        c.page()
            .items
            .iter()
            .any(|item| { item.action == 30 && item.label.as_str() == "BIP84 account index" })
    );
    prompt(c.act(30));
    assert_eq!(c.answer("1"), Effect::None);
    assert_eq!(c.setup.account_index, 1);

    let password = create_single_sig_wallet(&mut c);
    let account = c.session().unwrap().account();
    assert_eq!(account.account_index(), Some(1));
    assert_eq!(
        account.derivation_path(),
        &[
            84 | (1 << 31),
            harbor_net::COIN_TYPE | (1 << 31),
            1 | (1 << 31),
        ]
    );
    sign_data_only_payment(&mut c, password.as_str());
    assert_eq!(c.screen, Screen::Signed);
    assert!(!c.transfer.signed.is_empty());
}

#[test]
#[cfg(not(all(feature = "mainnet", feature = "external-mainnet-signer")))]
fn account_index_prompt_enforces_the_unhardened_bip32_range() {
    let root = tempfile::tempdir().unwrap();
    let mut c = controller(root.path());

    prompt(c.act(30));
    assert_eq!(c.answer("1"), Effect::None);
    assert_eq!(c.setup.account_index, 1);

    prompt(c.act(30));
    assert_eq!(c.answer("2147483648"), Effect::None);
    assert!(c.warning.contains("0 through 2,147,483,647"));
    assert_eq!(c.setup.account_index, 1);

    prompt(c.act(30));
    assert_eq!(c.answer("2147483647"), Effect::None);
    assert_eq!(c.setup.account_index, 2_147_483_647);
}

#[test]
#[cfg(not(all(feature = "mainnet", feature = "external-mainnet-signer")))]
fn restored_account_one_uses_the_selected_bip84_path() {
    let root = tempfile::tempdir().unwrap();
    let mut c = controller(root.path());
    assert_eq!(c.act(21), Effect::None);
    assert!(
        c.page()
            .items
            .iter()
            .any(|item| { item.action == 26 && item.label.as_str() == "BIP84 account index" })
    );
    prompt(c.act(26));
    assert_eq!(c.answer("1"), Effect::None);
    let expected = wallet_keys::restore_mnemonic(SAMPLE, "")
        .unwrap()
        .account_at(1)
        .unwrap();

    software(&mut c);
    let account = c.session().unwrap().account();
    assert_eq!(account.account_index(), Some(1));
    assert_eq!(account.account_xpub(), expected.account_xpub());
    assert_eq!(
        account.address(0, 7).unwrap(),
        expected.address(0, 7).unwrap()
    );
}

#[test]
#[cfg(not(all(feature = "mainnet", feature = "external-mainnet-signer")))]
fn imported_account_one_descriptor_opens_a_watch_only_wallet() {
    let root = tempfile::tempdir().unwrap();
    let signer = wallet_keys::restore_mnemonic(SAMPLE, "")
        .unwrap()
        .account_at(1)
        .unwrap();
    let descriptor = signer.account().descriptor(0).unwrap();
    let expected_address = signer.address(0, 7).unwrap();

    let mut c = controller(root.path());
    prompt(c.act(22));
    assert_eq!(c.answer(&descriptor), Effect::None);
    assert_eq!(c.screen, Screen::Password);
    prompt(c.act(4));
    prompt(c.answer(PASSWORD));
    assert_eq!(c.answer(PASSWORD), Effect::None);
    assert_eq!(c.screen, Screen::Home);

    let session = c.session().unwrap();
    assert!(!session.book().local);
    assert_eq!(session.account().account_index(), Some(1));
    assert_eq!(session.account().address(0, 7).unwrap(), expected_address);
}

#[test]
#[cfg(not(all(feature = "mainnet", feature = "external-mainnet-signer")))]
fn electrum_seed_wallet_signs_a_data_only_payment_on_the_phone() {
    let root = tempfile::tempdir().unwrap();
    let mut c = controller(root.path());
    let password = create_electrum_single_sig_wallet(&mut c);
    sign_data_only_payment(&mut c, password.as_str());
}

#[cfg(all(feature = "mainnet", feature = "external-mainnet-signer"))]
#[test]
fn external_mainnet_profile_blocks_local_seeds_and_creates_watch_only_wallets() {
    let root = tempfile::tempdir().unwrap();
    let mut c = controller(root.path());
    assert_eq!(c.page().heading, "Mainnet · Hardware only");
    assert!(
        c.page()
            .items
            .iter()
            .any(|item| { item.label.as_str() == "Import a watch-only wallet" })
    );
    assert!(
        c.page()
            .items
            .iter()
            .any(|item| { item.label.as_str() == "Use a hardware signer" })
    );
    assert!(
        !c.page()
            .items
            .iter()
            .any(|item| { item.label.as_str() == "Create a single-signature wallet" })
    );

    for action in [20, 26, 27] {
        assert_eq!(c.act(action), Effect::None);
        assert_eq!(c.screen, Screen::Welcome);
        assert!(c.setup.words.is_empty());
        assert!(c.pending.is_none());
        assert!(c.warning.contains("external hardware signer"));
    }

    let signer = wallet_keys::restore_mnemonic(SAMPLE, "").unwrap();
    let descriptor = signer.account().descriptor(0).unwrap();
    prompt(c.act(22));
    assert_eq!(c.answer(&descriptor), Effect::None);
    assert_eq!(c.screen, Screen::Password);
    assert!(c.setup.words.is_empty());
    assert!(c.setup.password.len() >= 12);
    assert!(c.page().intro.contains("watch-only wallet profile"));

    let password = zeroize::Zeroizing::new(c.setup.password.to_string());
    prompt(c.act(3));
    assert_eq!(c.answer(&password), Effect::None);
    assert_eq!(c.screen, Screen::Home);
    assert!(c.session().is_ok_and(|session| !session.book().local));
    assert!(c.setup.words.is_empty() && c.setup.password.is_empty());
}
