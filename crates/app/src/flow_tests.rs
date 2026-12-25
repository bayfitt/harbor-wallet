//! Real controller flows with a temporary data directory and public test
//! vectors. These tests never open sockets or expose a generated secret.
use crate::model::*;
use wallet_state::settings::Settings;
use wallet_view::{Mode, action};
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

fn watch_only(c: &mut Controller) {
    let signer = wallet_keys::restore_mnemonic(SAMPLE, "").unwrap();
    let descriptor = signer.account().descriptor(0).unwrap();
    prompt(c.act(22));
    c.answer(&descriptor);
    assert_eq!(c.screen, Screen::Password);
    assert!(c.setup.words.is_empty());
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
    c.biometric(&grant);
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
    c.ask(
        Prompt::Unlock,
        "Unlock Harbor",
        "Wallet password",
        "password",
        "",
    );
    assert_eq!(c.biometric_answer(&grant), Effect::None);
    assert_eq!(c.screen, Screen::Home);
    assert!(c.wallet.is_some());
}
#[test]
fn biometric_password_grant_is_consumed_by_a_pending_recovery_action() {
    let dir = tempfile::tempdir().unwrap();
    let mut c = controller(dir.path());
    software(&mut c);
    std::fs::write(dir.path().join("biometric.wallet"), [1]).unwrap();
    c.bio_full = true;
    c.go(Screen::RevealWarning);
    c.ask(
        Prompt::RevealPassword,
        "Reveal recovery phrase",
        "Use a private place.",
        "password",
        "",
    );
    let grant = c
        .session()
        .unwrap()
        .wallet_password_grant(PASSWORD)
        .unwrap();
    assert_eq!(c.biometric_answer(&grant), Effect::None);
    assert_eq!(c.screen, Screen::Reveal);
    assert_eq!(c.setup.words.split_whitespace().count(), 12);
    c.lock();
    assert!(c.setup.words.is_empty());
}
#[test]
fn biometric_password_mismatch_keeps_manual_password_fallback() {
    let dir = tempfile::tempdir().unwrap();
    let mut c = controller(dir.path());
    software(&mut c);
    std::fs::write(dir.path().join("biometric.wallet"), [1]).unwrap();
    c.bio_full = true;
    c.go(Screen::RevealWarning);
    c.ask(
        Prompt::RevealPassword,
        "Reveal recovery phrase",
        "Use a private place.",
        "password",
        "",
    );
    assert_eq!(c.biometric_answer(b"wrong wallet grant"), Effect::None);
    assert_eq!(c.pending, Some(Prompt::RevealPassword));
    assert!(c.warning.contains("did not match this wallet"));
    c.answer(PASSWORD);
    assert_eq!(c.screen, Screen::Reveal);
}
#[test]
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
fn send_reviews_and_signs_a_data_only_payment_with_verified_change() {
    let root = tempfile::tempdir().unwrap();
    let mut c = controller(root.path());
    let password = create_single_sig_wallet(&mut c);
    sign_data_only_payment(&mut c, password.as_str());
}

#[test]
fn electrum_seed_wallet_signs_a_data_only_payment_on_the_phone() {
    let root = tempfile::tempdir().unwrap();
    let mut c = controller(root.path());
    let password = create_electrum_single_sig_wallet(&mut c);
    sign_data_only_payment(&mut c, password.as_str());
}
