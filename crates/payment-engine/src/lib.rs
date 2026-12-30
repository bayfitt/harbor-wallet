//! Active-profile Bitcoin payment planning, silent-payment scanning, PSBT review, and air-gap IO.
//!
//! The empty feature set selects Testnet4 through `harbor-net`. This crate prepares and signs
//! transactions locally; it does not access a node or broadcast transactions.

use wallet_keys::{
    Account, Payment, Psbt, PsbtReview, SigningApproval, SigningWallet, TaprootSigningInput,
    TaprootUtxo, Utxo, WalletError, approve_review, create_psbt, create_taproot_psbt,
    extract_signed_transaction, parse_psbt, review_psbt_with_account, sign_psbt, sign_taproot_psbt,
};

pub use harbor_net::{self, Profile};
pub use private_payments::{
    Bip47Catalog, Bip47CatalogEntry, Bip47Network, Bip47NotificationImport, Bip47RescanRequest,
    Bip47Wallet, Bip47WatchHint, FrozenNotificationUtxo, InputKind, PaymentCode, PaymentRequest,
    ScanInput, ScanTransaction, SenderInput, SilentPaymentAddress, SilentPaymentKeys,
    SilentPaymentTweakData, SilentPaymentWatchOnlyScanner, WatchOnlyFoundSilentPayment,
    WatchOnlyFoundSilentPayment as SilentPaymentMatch, blind_notification_payload,
    create_silent_payment_outputs, derive_watch_only_match_key,
    derive_watch_only_match_signing_key, notification_op_return_script, ordinary_spendable_balance,
    parse_notification_op_return_script, reject_frozen_notification_inputs,
    scan_silent_payment_transaction as scan_silent_payment_transaction_with_spend_keys,
    scan_silent_payment_transaction_watch_only as scan_silent_payment_transaction_private,
    unblind_notification_payload,
};
pub use qr_codec::{
    BbqrDecoder, BbqrEncoder, BbqrEncoding, BbqrFile, BbqrFileType, CryptoAccount, QrCodecError,
    UrDecoder, UrEncoder, UrPayload, encode_crypto_account, encode_crypto_psbt,
};
pub use wallet_keys::{
    Account as WalletAccount, DerivedSecretKey as ProtocolSecretKey, Payment as WalletPayment,
    Psbt as PartiallySignedTransaction, PsbtReview as TransactionReview,
    SigningApproval as TransactionApproval, SigningWallet as LocalSigner,
    TaprootSigningInput as TaprootInputKey, TaprootUtxo as TaprootWalletUtxo, Utxo as WalletUtxo,
};

/// Public `harbor-net` profile selected for this build.
pub const fn active_profile() -> Profile {
    harbor_net::active()
}

/// A transaction and the review that must be shown before signing.
pub struct PreparedPsbt {
    pub psbt: Psbt,
    pub review: PsbtReview,
}

/// Builds an ordinary PSBT after excluding BIP47 notification funds from selected inputs.
pub fn prepare_send(
    wallet: &SigningWallet,
    utxos: &[Utxo],
    payments: &[Payment],
    fee_rate_sat_vbyte: u64,
    change_index: u32,
    frozen_notifications: &[FrozenNotificationUtxo],
) -> Result<PreparedPsbt, PaymentEngineError> {
    reject_selected_frozen_utxos(utxos, frozen_notifications)?;
    let psbt = create_psbt(wallet, utxos, payments, fee_rate_sat_vbyte, change_index)?;
    let review = review_psbt_with_account(&psbt, wallet.account())?;
    Ok(PreparedPsbt { psbt, review })
}

/// Builds and reviews a PSBT spending recovered Taproot outputs with native SegWit change.
pub fn prepare_taproot_send(
    account: &Account,
    utxos: &[TaprootUtxo],
    payments: &[Payment],
    fee_rate_sat_vbyte: u64,
    change_index: u32,
) -> Result<PreparedPsbt, PaymentEngineError> {
    let psbt = create_taproot_psbt(account, utxos, payments, fee_rate_sat_vbyte, change_index)?;
    let review = review_psbt_with_account(&psbt, account)?;
    Ok(PreparedPsbt { psbt, review })
}

/// Approves and signs a reviewed Taproot key-path PSBT with scan-only match recovery keys.
pub fn approve_and_sign_taproot(
    account: &Account,
    psbt: &mut Psbt,
    review: &PsbtReview,
    signing_inputs: Vec<TaprootSigningInput>,
    user_confirmed: bool,
) -> Result<SigningApproval, PaymentEngineError> {
    let approval = approve_review(review, user_confirmed)?;
    sign_taproot_psbt(account, psbt, signing_inputs, &approval)?;
    Ok(approval)
}

/// Builds a PSBT with BIP352 Taproot outputs derived from the selected native SegWit inputs.
///
/// The silent-payment derivation receives every selected outpoint and key. BIP352 sorts outputs
/// by amount within each scan-key group and increments `k` for repeated payments. BIP47 frozen
/// notification outpoints are rejected before either protocol sees the inputs.
pub fn prepare_silent_payment_send(
    wallet: &SigningWallet,
    utxos: &[Utxo],
    normal_payments: &[Payment],
    silent_requests: &[PaymentRequest],
    fee_rate_sat_vbyte: u64,
    change_index: u32,
    frozen_notifications: &[FrozenNotificationUtxo],
) -> Result<PreparedPsbt, PaymentEngineError> {
    reject_selected_frozen_utxos(utxos, frozen_notifications)?;
    if silent_requests.is_empty() {
        return prepare_send(
            wallet,
            utxos,
            normal_payments,
            fee_rate_sat_vbyte,
            change_index,
            frozen_notifications,
        );
    }
    let mut inputs = Vec::with_capacity(utxos.len());
    for utxo in utxos {
        let outpoint_wire = outpoint_wire(utxo)?;
        let mut path = wallet.account().derivation_path().to_vec();
        path.push(utxo.branch);
        path.push(utxo.index);
        let key = wallet
            .derive_secret_path(&path)
            .map_err(PaymentEngineError::Wallet)?;
        inputs.push(SenderInput::new(outpoint_wire, InputKind::P2wpkh, key));
    }
    let silent_outputs = create_silent_payment_outputs(inputs, silent_requests)?;
    let mut payments = normal_payments.to_vec();
    for output in silent_outputs {
        let request = silent_requests
            .get(output.request_index)
            .ok_or(PaymentEngineError::InvalidSilentPaymentRequest)?;
        let script = request.address.taproot_script_pubkey(output.xonly_pubkey);
        let address =
            wallet_keys::script_pubkey_to_address(&script).map_err(PaymentEngineError::Wallet)?;
        payments.push(Payment::new(address, request.amount_sats));
    }
    prepare_send(
        wallet,
        utxos,
        &payments,
        fee_rate_sat_vbyte,
        change_index,
        frozen_notifications,
    )
}

/// Parses and reviews a hardware or externally supplied PSBT against an account descriptor.
pub fn review_imported_psbt(
    bytes: &[u8],
    account: &Account,
) -> Result<PreparedPsbt, PaymentEngineError> {
    let psbt = parse_psbt(bytes)?;
    let review = review_psbt_with_account(&psbt, account)?;
    Ok(PreparedPsbt { psbt, review })
}

/// Signs only after the supplied review is explicitly approved. Signing rechecks the review
/// digest against the PSBT so edits made after the review invalidate approval.
pub fn approve_and_sign(
    wallet: &SigningWallet,
    psbt: &mut Psbt,
    review: &PsbtReview,
    user_confirmed: bool,
) -> Result<SigningApproval, PaymentEngineError> {
    let approval = approve_review(review, user_confirmed)?;
    sign_psbt(wallet, psbt, &approval)?;
    Ok(approval)
}

/// Extracts a fully signed transaction, verifying its final P2WPKH witnesses first.
pub fn extract_transaction(psbt: &Psbt) -> Result<Vec<u8>, PaymentEngineError> {
    extract_signed_transaction(psbt).map_err(PaymentEngineError::Wallet)
}

/// Constructs the online BIP352 scanner with a scan scalar and spend public key only.
pub fn watch_only_silent_payment_scanner(
    scan_key: wallet_keys::DerivedSecretKey,
    spend_public_key: [u8; 33],
    labels: Vec<u32>,
) -> Result<SilentPaymentWatchOnlyScanner, PaymentEngineError> {
    SilentPaymentWatchOnlyScanner::new(scan_key, spend_public_key, labels)
        .map_err(PaymentEngineError::PrivatePayments)
}

/// Derives BIP352 keys from the wallet seed and moves only the scan scalar to the online scanner.
pub fn watch_only_scanner_from_wallet(
    wallet: &SigningWallet,
    account: u32,
    labels: Vec<u32>,
) -> Result<SilentPaymentWatchOnlyScanner, PaymentEngineError> {
    SilentPaymentKeys::from_wallet(wallet, account)?
        .into_watch_only_scanner(labels)
        .map_err(PaymentEngineError::PrivatePayments)
}

/// Scans a caller-supplied transaction candidate for this wallet's BIP352 outputs.
///
/// This helper does not validate consensus, transaction inclusion, or prevout authenticity.
/// Treat the result as a candidate match; credit confirmed wallet value only after binding it to
/// an output in a block accepted by Harbor's validated-block path.
pub fn scan_silent_payment_transaction(
    scanner: &SilentPaymentWatchOnlyScanner,
    transaction: &ScanTransaction,
) -> Result<Vec<WatchOnlyFoundSilentPayment>, PaymentEngineError> {
    scanner
        .scan(transaction)
        .map_err(PaymentEngineError::PrivatePayments)
}

/// Converts PSBT bytes to Blockchain Commons `crypto-psbt` UR frames.
pub fn psbt_ur_encoder(
    psbt: &[u8],
    max_fragment_bytes: usize,
) -> Result<UrEncoder, PaymentEngineError> {
    encode_crypto_psbt(psbt, max_fragment_bytes).map_err(PaymentEngineError::Qr)
}

/// Converts PSBT bytes to animated BBQr frames for hardware wallets that use that format.
pub fn psbt_bbqr_encoder(
    psbt: &[u8],
    encoding: BbqrEncoding,
    max_frame_chars: usize,
) -> Result<BbqrEncoder, PaymentEngineError> {
    BbqrEncoder::new(psbt, BbqrFileType::Psbt, encoding, max_frame_chars)
        .map_err(PaymentEngineError::Qr)
}

fn reject_selected_frozen_utxos(
    utxos: &[Utxo],
    frozen_notifications: &[FrozenNotificationUtxo],
) -> Result<(), PaymentEngineError> {
    let mut outpoints = Vec::with_capacity(utxos.len());
    for utxo in utxos {
        outpoints.push(outpoint_wire(utxo)?);
    }
    reject_frozen_notification_inputs(&outpoints, frozen_notifications)
        .map_err(PaymentEngineError::PrivatePayments)
}

fn outpoint_wire(utxo: &Utxo) -> Result<[u8; 36], PaymentEngineError> {
    if utxo.txid.len() != 64 {
        return Err(PaymentEngineError::InvalidOutpoint);
    }
    let mut result = [0u8; 36];
    for (index, pair) in utxo.txid.as_bytes().as_chunks::<2>().0.iter().enumerate() {
        let high = hex_digit(pair[0]).ok_or(PaymentEngineError::InvalidOutpoint)?;
        let low = hex_digit(pair[1]).ok_or(PaymentEngineError::InvalidOutpoint)?;
        result[31 - index] = high << 4 | low;
    }
    result[32..].copy_from_slice(&utxo.vout.to_le_bytes());
    Ok(result)
}

fn hex_digit(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}

#[derive(Debug)]
pub enum PaymentEngineError {
    Wallet(WalletError),
    PrivatePayments(private_payments::PaymentError),
    Qr(QrCodecError),
    InvalidOutpoint,
    InvalidSilentPaymentRequest,
}

impl From<WalletError> for PaymentEngineError {
    fn from(error: WalletError) -> Self {
        Self::Wallet(error)
    }
}

impl From<private_payments::PaymentError> for PaymentEngineError {
    fn from(error: private_payments::PaymentError) -> Self {
        Self::PrivatePayments(error)
    }
}

impl core::fmt::Display for PaymentEngineError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::Wallet(error) => error.fmt(f),
            Self::PrivatePayments(error) => error.fmt(f),
            Self::Qr(error) => error.fmt(f),
            Self::InvalidOutpoint => f.write_str("invalid wallet outpoint"),
            Self::InvalidSilentPaymentRequest => f.write_str("invalid silent payment request"),
        }
    }
}

impl std::error::Error for PaymentEngineError {}

#[cfg(test)]
mod tests {
    use super::*;
    use private_payments::{FrozenNotificationUtxo, PaymentError};
    use wallet_keys::{restore_mnemonic, script_pubkey_to_address};

    const VECTOR_MNEMONIC: &str = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";

    #[test]
    fn outpoint_wire_reverses_display_txid_and_encodes_vout_little_endian() {
        let utxo = Utxo::new(
            "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f",
            0x01020304,
            50_000,
            0,
            0,
        );
        let outpoint = outpoint_wire(&utxo).unwrap();
        assert_eq!(
            &outpoint[..32],
            &[
                31, 30, 29, 28, 27, 26, 25, 24, 23, 22, 21, 20, 19, 18, 17, 16, 15, 14, 13, 12, 11,
                10, 9, 8, 7, 6, 5, 4, 3, 2, 1, 0
            ]
        );
        assert_eq!(&outpoint[32..], &[4, 3, 2, 1]);
        assert!(outpoint_wire(&Utxo::new("zz", 0, 1, 0, 0)).is_err());
    }

    #[test]
    fn silent_payment_send_reviews_exports_signs_and_extracts_locally() {
        let wallet = restore_mnemonic(VECTOR_MNEMONIC, "").unwrap();
        let keys = SilentPaymentKeys::from_wallet(&wallet, 0).unwrap();
        let recipient = keys.address(None).unwrap();
        let request = PaymentRequest::new(recipient, 12_000);
        let input = Utxo::new("11".repeat(32), 1, 100_000, 0, 0);
        let mut prepared =
            prepare_silent_payment_send(&wallet, &[input], &[], &[request], 2, 0, &[]).unwrap();
        assert!(
            prepared.review.outputs[0]
                .address
                .starts_with(&format!("{}1p", harbor_net::HRP))
        );
        assert_eq!(prepared.review.outputs[0].amount_sats, 12_000);

        let bytes = prepared.psbt.serialize().unwrap();
        let imported = review_imported_psbt(&bytes, wallet.account()).unwrap();
        assert_eq!(imported.review.fee_sats, prepared.review.fee_sats);
        let mut ur = psbt_ur_encoder(&bytes, 32).unwrap();
        assert!(ur.is_multipart());
        assert!(ur.next_part().unwrap().starts_with("ur:crypto-psbt/"));

        approve_and_sign(&wallet, &mut prepared.psbt, &prepared.review, true).unwrap();
        let transaction = extract_transaction(&prepared.psbt).unwrap();
        assert!(!transaction.is_empty());
    }

    #[test]
    fn bip47_notification_outpoints_are_rejected_before_payment_derivation() {
        let wallet = restore_mnemonic(VECTOR_MNEMONIC, "").unwrap();
        let input = Utxo::new("22".repeat(32), 3, 50_000, 0, 0);
        let frozen = FrozenNotificationUtxo {
            outpoint_wire: outpoint_wire(&input).unwrap(),
            value_sats: 50_000,
        };
        let payment = Payment::new(wallet.address(0, 1).unwrap(), 10_000);
        let result = prepare_send(&wallet, &[input], &[payment], 1, 0, &[frozen]);
        assert!(matches!(
            result,
            Err(PaymentEngineError::PrivatePayments(
                PaymentError::FrozenNotificationUtxo
            ))
        ));
    }

    #[test]
    fn scan_only_wallet_helper_discards_the_online_spend_scalar() {
        let wallet = restore_mnemonic(VECTOR_MNEMONIC, "").unwrap();
        let scanner = watch_only_scanner_from_wallet(&wallet, 0, vec![1, 2]).unwrap();
        assert!(
            scanner
                .scan(&ScanTransaction {
                    has_taproot_output: true,
                    spends_future_segwit: false,
                    inputs: vec![],
                    taproot_outputs: vec![[0; 32]],
                })
                .unwrap()
                .is_empty()
        );

        // Keep profile address conversion in this crate's public send surface.
        let script = [0x51, 0x20]
            .into_iter()
            .chain([3u8; 32])
            .collect::<Vec<_>>();
        assert!(
            script_pubkey_to_address(&script)
                .unwrap()
                .starts_with(harbor_net::HRP)
        );
    }

    #[test]
    fn watch_only_silent_payment_match_can_be_spent_with_recovered_taproot_key() {
        let wallet = restore_mnemonic(VECTOR_MNEMONIC, "").unwrap();
        let receiver_keys = SilentPaymentKeys::from_wallet(&wallet, 0).unwrap();
        let request = PaymentRequest::new(receiver_keys.address(None).unwrap(), 12_000);

        let sender_utxo = Utxo::new("44".repeat(32), 0, 50_000, 0, 0);
        let sender_outpoint = outpoint_wire(&sender_utxo).unwrap();
        let mut sender_path = wallet.account().derivation_path().to_vec();
        sender_path.extend_from_slice(&[0, 0]);
        let sender_key = wallet.derive_secret_path(&sender_path).unwrap();
        let sender_public = sender_key.public_key_sec1().unwrap();
        let generated = create_silent_payment_outputs(
            vec![SenderInput::new(
                sender_outpoint,
                InputKind::P2wpkh,
                sender_key,
            )],
            &[request],
        )
        .unwrap();
        let expected_output = generated[0].xonly_pubkey;

        // The online scanner moves in the scan secret and keeps only the spend public key.
        let online_keys = SilentPaymentKeys::from_wallet(&wallet, 0).unwrap();
        let scanner = online_keys.into_watch_only_scanner(Vec::new()).unwrap();
        let transaction = ScanTransaction {
            has_taproot_output: true,
            spends_future_segwit: false,
            inputs: vec![
                ScanInput::new(sender_outpoint, InputKind::P2wpkh, sender_public).unwrap(),
            ],
            taproot_outputs: vec![expected_output],
        };
        let found = scanner.scan(&transaction).unwrap();
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].output_xonly_pubkey, expected_output);

        // A separate offline key context reconstructs the output scalar and spends the P2TR coin.
        let offline_keys = SilentPaymentKeys::from_wallet(&wallet, 0).unwrap();
        let signing_key = offline_keys
            .derive_watch_only_match_signing_key(&found[0])
            .unwrap();
        let taproot_utxo =
            TaprootWalletUtxo::new("66".repeat(32), 1, 50_000, found[0].output_xonly_pubkey);
        let mut prepared = prepare_taproot_send(
            wallet.account(),
            &[taproot_utxo],
            &[Payment::new(wallet.address(0, 1).unwrap(), 12_000)],
            2,
            0,
        )
        .unwrap();
        assert_eq!(prepared.review.outputs[0].amount_sats, 12_000);
        approve_and_sign_taproot(
            wallet.account(),
            &mut prepared.psbt,
            &prepared.review,
            vec![TaprootInputKey {
                input_index: 0,
                secret_key: signing_key,
            }],
            true,
        )
        .unwrap();
        assert!(!extract_transaction(&prepared.psbt).unwrap().is_empty());
        let imported = parse_psbt(&prepared.psbt.serialize().unwrap()).unwrap();
        wallet_keys::verify_psbt_signatures(&imported).unwrap();
    }
}
