//! Public BIP39 test vector only. Never use these words in a funded wallet.
use wallet_keys::{Payment, create_watch_psbt, extract_signed_transaction, restore_mnemonic};
use wallet_state::{
    Anchor, Batch, Creation, Delta, Error, Observation, Path, Session, Source, inbox,
};
const WORDS: &str =
    "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";
const PW: &str = "fixture wallet test only 456";
const NOW: u64 = 1800000000;
fn software() -> Creation<'static> {
    Creation::Software {
        words: WORDS,
        passphrase: "",
    }
}

fn deposit(session: &Session) -> Batch {
    let watch = session.watch().unwrap();
    let path = Path {
        branch: 0,
        index: 0,
    };
    let script_hex = hex::encode(path.script(session.account()).unwrap());
    Batch {
        window: watch.window,
        source: watch.source,
        generation: watch.generation,
        sequence: watch.sequence,
        after: watch.after,
        end: Anchor {
            height: 101,
            hash: "77".repeat(32),
        },
        reported_tip: 101,
        caught_up: true,
        replace: false,
        reorg: None,
        time: NOW,
        events: vec![Delta {
            height: 1,
            txid: "11".repeat(32),
            coinbase: true,
            spent: vec![],
            received: vec![Observation {
                path,
                vout: 0,
                value: 80_000,
                script_hex,
                notification: false,
            }],
        }],
    }
}
fn deliver(wallet: &mut Session, batch: &Batch) -> wallet_state::Result<()> {
    let packet = inbox::seal_for_watch(&wallet.watch()?, &serde_json::to_vec(batch).unwrap())?;
    wallet.accept(&packet)
}
#[test]
fn encrypt_lock_restore_scan_sign_and_reserve() {
    let d = tempfile::tempdir().unwrap();
    let root = d.path();
    assert!(matches!(
        Session::create(root, software(), "123"),
        Err(Error::Password)
    ));
    let session = Session::create(root, software(), PW).unwrap();
    assert!(matches!(Session::open(root, PW), Err(Error::Busy)));
    let addr = session.book().address(session.account()).unwrap();
    let grant = session.view_grant(PW).unwrap();
    assert_eq!(grant.len(), 100);
    assert!(!String::from_utf8_lossy(&grant).contains("abandon"));
    let wallet_bytes = session.encrypted_backup().unwrap();
    let descriptor = session.book().descriptor.clone();
    let stored = String::from_utf8_lossy(&wallet_bytes);
    for secret in [WORDS, PW, &addr, &descriptor, "abandon"] {
        assert!(!stored.contains(secret));
    }
    let scan = serde_json::to_string(&session.watch().unwrap()).unwrap();
    for secret in [
        WORDS,
        PW,
        &addr,
        &descriptor,
        "abandon",
        harbor_net::XPUB_TEXT,
    ] {
        assert!(!scan.contains(secret))
    }
    drop(session);
    assert!(matches!(
        Session::create(root, software(), PW),
        Err(Error::Exists)
    ));
    assert!(matches!(Session::open(root, "bad"), Err(Error::Unlock)));
    let mut forged_grant = grant.clone();
    forged_grant[50] ^= 1;
    assert!(Session::open_view(root, &forged_grant).is_err());
    let mut session = Session::open_view(root, &grant).unwrap();
    assert!(session.recovery_words("wrong password").is_err());
    assert_eq!(session.recovery_words(PW).unwrap().0.as_str(), WORDS);
    assert_eq!(session.book().address(session.account()).unwrap(), addr);
    let batch = deposit(&session);
    let mut malformed = batch.clone();
    malformed.events[0].received[0].script_hex = "51".into();
    assert!(matches!(
        deliver(&mut session, &malformed),
        Err(Error::Mismatch)
    ));
    assert_eq!(session.book().balance().unwrap(), 0);
    deliver(&mut session, &batch).unwrap();
    assert!(matches!(deliver(&mut session, &batch), Err(Error::Stale)));
    assert_eq!(session.book().balance().unwrap(), 80000);
    assert_ne!(session.book().address(session.account()).unwrap(), addr);
    let mut refresh = batch.clone();
    refresh.window = session.book().window();
    refresh.after = refresh.end.clone();
    refresh.events.clear();
    refresh.sequence = 1;
    deliver(&mut session, &refresh).unwrap();
    let payment = Payment::new(session.account().address(0, 4).unwrap(), 40_000);
    let coin = session.book().coins.values().next().unwrap().clone();
    let draft = create_watch_psbt(
        session.account(),
        &[coin.as_account_input().unwrap()],
        std::slice::from_ref(&payment),
        2,
        0,
    )
    .unwrap();
    let id = Session::draft_id(&draft).unwrap();
    let mut forged = coin.as_account_input().unwrap();
    forged.value_sats += 1000;
    let false_amount = create_watch_psbt(session.account(), &[forged], &[payment], 2, 0).unwrap();
    assert!(matches!(
        session.validate_spend(&false_amount, NOW),
        Err(Error::Spend)
    ));
    assert!(matches!(
        session.validate_spend(&draft, NOW + 86401),
        Err(Error::Stale)
    ));
    assert!(matches!(
        session.sign(&draft, [0; 32], PW, NOW),
        Err(Error::Consent)
    ));
    session
        .edit(|b| {
            b.frozen.insert(coin.key());
            Ok(())
        })
        .unwrap();
    assert!(matches!(
        session.sign(&draft, id, PW, NOW),
        Err(Error::Spend)
    ));
    session
        .edit(|b| {
            b.frozen.remove(&coin.key());
            Ok(())
        })
        .unwrap();
    let signed = session.sign(&draft, id, PW, NOW).unwrap();
    let raw = extract_signed_transaction(&signed).unwrap();
    assert_eq!(
        chain::Transaction::parse(&raw).unwrap().txid.to_string(),
        draft.transaction_id()
    );
    assert_eq!(session.book().balance().unwrap(), 0);
    drop(session);
    let session = Session::open(root, PW).unwrap();
    assert!(session.book().reserved.contains_key(&coin.key()));
    let mut backup = session.encrypted_backup().unwrap();
    let restore = tempfile::tempdir().unwrap();
    let last = backup.len() - 1;
    backup[last] ^= 1;
    assert!(Session::import_backup(restore.path(), &backup, PW).is_err());
    assert!(!Session::exists(restore.path()));
    backup[last] ^= 1;
    let restored = Session::import_backup(restore.path(), &backup, PW).unwrap();
    assert_eq!(restored.account_id(), session.account_id());
    assert!(!restored.book().current(NOW));
    assert_eq!(restored.book().source, Source::Filters);
}
#[test]
fn android_password_grant_is_wallet_bound_and_opens_the_existing_wallet() {
    let first = tempfile::tempdir().unwrap();
    let second = tempfile::tempdir().unwrap();
    let session = Session::create(first.path(), software(), PW).unwrap();
    let grant = session.wallet_password_grant(PW).unwrap();
    assert_eq!(&grant[..4], b"HBP1");
    assert_eq!(&grant[38..], PW.as_bytes());
    assert_eq!(session.password_from_grant(&grant).unwrap().as_str(), PW);
    let mut forged = grant.clone();
    forged[4] ^= 1;
    assert!(session.password_from_grant(&forged).is_err());
    let mut wrong_password = grant.clone();
    *wrong_password.last_mut().unwrap() ^= 1;
    assert!(session.password_from_grant(&wrong_password).is_err());
    let other = Session::create(second.path(), software(), PW).unwrap();
    assert!(other.password_from_grant(&grant).is_err());
    drop(other);
    drop(session);
    let opened = Session::open_grant(first.path(), &grant).unwrap();
    let expected = restore_mnemonic(WORDS, "")
        .unwrap()
        .account()
        .descriptor(0)
        .unwrap();
    assert_eq!(opened.account().descriptor(0).unwrap(), expected);
}
#[test]
fn watch_only_never_materializes_signer() {
    let signer = restore_mnemonic(WORDS, "").unwrap();
    let descriptor = signer.account().descriptor(0).unwrap();
    let d = tempfile::tempdir().unwrap();
    let session = Session::create(
        d.path(),
        Creation::Watch {
            descriptor_or_tpub: &descriptor,
        },
        PW,
    )
    .unwrap();
    assert!(!session.book().local);
    assert_eq!(
        session.account().address(0, 1).unwrap(),
        signer.address(0, 1).unwrap()
    );
    assert_eq!(session.book().descriptor, descriptor);
}

#[test]
fn shared_ledger_gap_approval_and_reservation() {
    use multisig::{Input, Packet, Policy, public_cosigner};
    let temp = tempfile::tempdir().unwrap();
    let mut session = Session::create(temp.path(), software(), PW).unwrap();
    let before = deposit(&session);
    let local_key = session.public_cosigner(PW).unwrap();
    let other = wallet_keys::restore_electrum_multisig_mnemonic(
        "snow nest raise royal more walk demise rotate smooth spirit canyon gun",
        "",
    )
    .unwrap();
    let policy = Policy::new(2, &[local_key, public_cosigner(&other)]).unwrap();
    assert!(matches!(
        session.join_shared(&policy, PW, &policy.address(0, 1).unwrap()),
        Err(Error::Consent)
    ));
    session
        .join_shared(&policy, PW, &policy.address(0, 0).unwrap())
        .unwrap();
    assert!(matches!(deliver(&mut session, &before), Err(Error::Stale)));
    let plan = session.watch().unwrap();
    // Neutrino prefetches a second local gap for each of the four branches.
    assert_eq!(session.book().source, Source::Filters);
    assert_eq!(session.book().window(), [40; 4]);
    assert_eq!(plan.scripts.len(), 160);
    for branch in 0..4 {
        let count = plan
            .scripts
            .values()
            .filter(|path| path.branch == branch)
            .count();
        assert_eq!(count, 40);
    }
    assert!(
        !serde_json::to_string(&plan)
            .unwrap()
            .contains(harbor_net::XPUB_TEXT)
    );
    let mut batch = deposit(&session);
    let o = &mut batch.events[0].received[0];
    // Use the last address of the first gap so discovery must expand.
    let boundary = 19;
    o.path = Path {
        branch: 2,
        index: boundary,
    };
    o.script_hex = hex::encode(policy.derive(0, boundary).unwrap().script_pubkey);
    deliver(&mut session, &batch).unwrap();
    assert_eq!(session.book().balance().unwrap(), 0);
    assert_eq!(session.book().shared_balance().unwrap(), 80_000);
    let coin = session.book().coins.values().next().unwrap();
    assert!(!session.book().eligible(coin));
    let input = Input {
        txid: coin.txid.clone(),
        vout: coin.vout,
        value: coin.value,
        branch: 0,
        index: boundary,
    };
    let address = session.account().address(0, 2).unwrap();
    let packet = Packet::payment(
        &policy,
        std::slice::from_ref(&input),
        &address,
        40_000,
        500,
        0,
    )
    .unwrap();
    let review = packet.review().unwrap();
    assert!(matches!(
        session.validate_shared(&packet, NOW),
        Err(Error::Stale)
    ));
    // A later overnight batch scanned with the old window cannot clear this condition.
    batch.after = batch.end.clone();
    batch.events.clear();
    batch.sequence += 1;
    deliver(&mut session, &batch).unwrap();
    assert!(!session.book().current(NOW));
    batch.sequence += 1;
    batch.window = session.book().window();
    deliver(&mut session, &batch).unwrap();
    assert!(session.book().current(NOW));
    let mut wrong = input.clone();
    wrong.value += 1;
    let forged = Packet::payment(&policy, &[wrong], &address, 40_000, 500, 0).unwrap();
    assert!(matches!(
        session.validate_shared(&forged, NOW),
        Err(Error::Spend)
    ));
    assert!(matches!(
        session.sign_shared(&packet, [0; 32], PW, NOW),
        Err(Error::Consent)
    ));
    let local = session.sign_shared(&packet, review.id, PW, NOW).unwrap();
    assert_eq!(session.book().shared_balance().unwrap(), 0);
    let different = Packet::payment(&policy, &[input], &address, 30_000, 500, 0).unwrap();
    assert!(matches!(
        session.validate_shared(&different, NOW),
        Err(Error::Spend)
    ));
    let done = local
        .combine(&packet.sign(&other, review.id).unwrap())
        .unwrap();
    let r = session.validate_shared(&done, NOW).unwrap();
    assert_eq!(r.signatures, 2);
    session.reserve_shared(&done, r.id, NOW).unwrap();
    let raw = done.extract().unwrap();
    assert_eq!(
        chain::Transaction::parse(&raw).unwrap().txid.to_string(),
        r.txid
    );
    drop(session);
    let restored = Session::open(temp.path(), PW).unwrap();
    assert_eq!(
        restored.shared_policy().unwrap().address(0, 1).unwrap(),
        policy.address(0, 1).unwrap()
    );
    assert_eq!(restored.book().reserved.len(), 1);
}

#[test]
fn watchtower_delivery_is_one_use_password_gated_and_not_part_of_view_grant() {
    use wallet_state::towers::{Delivery, Invitation};
    let root = tempfile::tempdir().unwrap();
    let session = Session::create(root.path(), software(), PW).unwrap();
    let view = session.view_grant(PW).unwrap();
    drop(session);
    let mut wallet = Session::open_view(root.path(), &view).unwrap();
    let token = "a8".repeat(32);
    let inv=Invitation::parse(serde_json::json!({
        "network":harbor_net::NAME,"service":"clawback",
        "onion":"mempoolhqx4isw62xs7abwphsq7ldayuidyx2v2oethdhhj6mlo2r6ad.onion",
        "tenant_id":"alice", "claim_token_hex":token,
        "server_pubkey_hex":"0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798",
        "event_pubkey_hex":"02c6047f9441ed7d6d3045406e95c07cd85c778e4b8cef3ca7abac09b95c709ee5"
    }).to_string().as_bytes()).unwrap();
    assert!(wallet.join_tower(&inv, "invalid password", NOW).is_err());
    assert!(wallet.book().towers.is_empty());
    let key = wallet.join_tower(&inv, PW, NOW).unwrap();
    let id = wallet.book().towers[0].identity();
    let auth = wallet.book().towers[0].auth_pubkey_hex.clone();
    let envelope = std::fs::read_dir(root.path().join("deliveries"))
        .unwrap()
        .next()
        .unwrap()
        .unwrap();
    let raw = std::fs::read(envelope.path()).unwrap();
    assert!(
        !raw.windows(64)
            .any(|w| w == token.as_bytes() || w == key.as_bytes())
    );
    assert!(!raw.windows(5).any(|w| w == b"alice"));
    assert!(Delivery::take(root.path(), &"0c".repeat(32), NOW).is_err());
    let job = Delivery::take(root.path(), &key, NOW).unwrap();
    assert!(Delivery::take(root.path(), &key, NOW).is_err());
    let wire = std::str::from_utf8(&job.request.wire).unwrap();
    assert!(wire.starts_with("POST /v1/enroll HTTP/1.1"));
    assert!(wire.contains(&token));
    assert!(!wire.contains(WORDS) && !wire.contains(PW));
    job.deliver(
        root.path(),
        b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\n{}",
    )
    .unwrap();
    assert!(wallet.consume_towers(NOW + 1).is_err());
    assert!(!wallet.tower(&id).unwrap().enrolled);
    let restored_dir = tempfile::tempdir().unwrap();
    let mut restored =
        Session::import_backup(restored_dir.path(), &wallet.encrypted_backup().unwrap(), PW)
            .unwrap();
    assert!(restored.tower(&id).unwrap().pending.is_none());
    let ticket = restored.refresh_tower(id, PW, NOW + 10).unwrap();
    assert_eq!(restored.tower(&id).unwrap().auth_pubkey_hex, auth);
    assert!(Delivery::take(restored_dir.path(), &ticket, NOW + 911).is_err());
    assert!(Delivery::take(restored_dir.path(), &ticket, NOW + 10).is_err());
    restored.forget_tower(id, PW).unwrap();
    assert!(restored.book().towers.is_empty());
}
