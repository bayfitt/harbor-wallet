//! Focused controller coverage for Harbor's BIP322 sign / verify message flow.

#[cfg(not(all(feature = "mainnet", feature = "external-mainnet-signer")))]
mod local_wallet_tests {
    use crate::model::{Controller, Effect, MessageOutcome, Prompt, Screen};
    use wallet_state::{Creation, Session};
    use wallet_view::action;

    const WORDS: &str = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";
    const PASSWORD: &str = "message-flow-test-password";

    fn local_controller() -> (tempfile::TempDir, Controller) {
        let root = tempfile::tempdir().unwrap();
        let session = Session::create(
            root.path(),
            Creation::Software {
                words: WORDS,
                passphrase: "",
            },
            PASSWORD,
        )
        .unwrap();
        let mut controller = Controller::new(root.path());
        controller.wallet = Some(session);
        controller.screen = Screen::Home;
        controller.risk_acknowledged = true;
        (root, controller)
    }

    fn expect_prompt(effect: Effect) {
        assert!(matches!(effect, Effect::Prompt { .. }));
    }

    fn verify_from_ui(controller: &mut Controller, address: &str, message: &str, signature: &str) {
        expect_prompt(controller.act(253));
        assert_eq!(controller.pending, Some(Prompt::MessageAddress));
        expect_prompt(controller.answer(address));
        assert_eq!(controller.pending, Some(Prompt::MessageText));
        expect_prompt(controller.answer(message));
        assert_eq!(controller.pending, Some(Prompt::MessageSignature));
        assert_eq!(controller.answer(signature), Effect::None);
        assert_eq!(controller.screen, Screen::MessageVerified);
    }

    #[test]
    fn sign_review_cancel_password_retry_and_export_roundtrip() {
        let (_root, mut controller) = local_controller();
        let address = controller
            .session()
            .unwrap()
            .account()
            .address(0, 0)
            .unwrap();
        let message = "Harbor signs these exact bytes\nwith the shown address.";

        assert!(
            controller
                .page()
                .items
                .iter()
                .any(|item| item.action == 251)
        );
        assert_eq!(controller.act(251), Effect::None);
        assert_eq!(controller.screen, Screen::MessageMenu);
        expect_prompt(controller.act(252));
        assert_eq!(controller.pending, Some(Prompt::MessageText));
        assert_eq!(controller.answer(message), Effect::None);
        assert_eq!(controller.screen, Screen::MessageReview);
        let review = controller.page();
        assert_eq!(review.value, message);
        assert!(review.items.iter().any(|item| item.note == address));

        // Select the change chain to ensure the chosen branch/index stays bound into signing.
        assert_eq!(controller.act(254), Effect::None);
        assert_eq!(controller.screen, Screen::MessageAddresses);
        assert_eq!(controller.act(2198), Effect::None);
        assert_eq!(controller.message_flow.branch, 1);
        assert_eq!(controller.act(2200), Effect::None);
        assert_eq!(controller.screen, Screen::MessageReview);
        let signing_address = controller.message_flow.address.clone();
        assert_eq!(
            signing_address,
            controller
                .session()
                .unwrap()
                .account()
                .address(1, 0)
                .unwrap()
        );
        assert_ne!(signing_address, address);

        expect_prompt(controller.act(action::PRIMARY));
        assert_eq!(controller.pending, Some(Prompt::MessageSign));
        controller.cancel();
        assert_eq!(controller.screen, Screen::MessageReview);
        assert!(controller.message_flow.approval.is_none());
        assert!(controller.message_flow.signature.is_empty());

        expect_prompt(controller.act(action::PRIMARY));
        assert_eq!(controller.answer("wrong wallet password"), Effect::None);
        assert_eq!(controller.screen, Screen::MessageReview);
        assert!(!controller.warning.is_empty());
        assert!(controller.message_flow.signature.is_empty());

        expect_prompt(controller.act(action::PRIMARY));
        assert_eq!(controller.answer(PASSWORD), Effect::None);
        assert_eq!(controller.screen, Screen::MessageSigned);
        let signed = controller.page();
        let signature = controller.message_flow.signature.clone();
        assert!(signature.starts_with("smp"));
        assert_eq!(signed.value, signature);
        assert_eq!(
            controller.act(action::PRIMARY),
            Effect::Copy {
                value: signature.clone()
            }
        );
        assert!(matches!(
            controller.act(action::SECONDARY),
            Effect::Save { .. }
        ));
        let exported = controller.take_output();
        assert_eq!(exported.as_slice(), signature.as_bytes());

        controller.act(action::BACK);
        assert_eq!(controller.screen, Screen::MessageMenu);
        verify_from_ui(&mut controller, &signing_address, message, &signature);
        assert!(matches!(
            controller.message_flow.outcome,
            Some(MessageOutcome::Valid)
        ));
        assert_eq!(
            controller.page().message,
            "Valid BIP322 simple signature for this address and exact message."
        );
    }

    #[test]
    fn verify_shows_invalid_and_unsupported_without_claiming_success() {
        let (_root, mut controller) = local_controller();
        let address = controller
            .session()
            .unwrap()
            .account()
            .address(0, 0)
            .unwrap();
        let message = b"message to sign";
        let approval = wallet_keys::approve_bip322_message(&address, message, true).unwrap();
        let signature = controller
            .session()
            .unwrap()
            .sign_bip322_message(&address, 0, 0, message, &approval, PASSWORD)
            .unwrap();

        controller.act(251);
        verify_from_ui(&mut controller, &address, "wrong message", &signature);
        assert!(matches!(
            controller.message_flow.outcome,
            Some(MessageOutcome::Invalid)
        ));
        assert!(controller.page().banner.contains("does not verify"));
        assert_ne!(controller.page().value, "VALID");

        controller.act(action::PRIMARY);
        let mut p2wsh = vec![0, 0x20];
        p2wsh.extend_from_slice(&[0x42; 32]);
        let unsupported_address = wallet_keys::script_pubkey_to_address(&p2wsh).unwrap();
        verify_from_ui(&mut controller, &unsupported_address, "message", "smpAA==");
        assert!(matches!(
            controller.message_flow.outcome,
            Some(MessageOutcome::CannotVerify(_))
        ));
        let page = controller.page();
        assert_eq!(page.value, "UNSUPPORTED\nsmpAA==");
        assert!(
            page.banner
                .contains("only native P2WPKH and Taproot key-path")
        );
        assert!(page.message.is_empty());
    }
}
