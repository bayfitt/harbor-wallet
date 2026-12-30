//! Phone-side private payment actions. BIP352 signing stays inside the wallet
//! process; worker inputs are limited to BIP47 public script/index hints.

use crate::{
    model::{Controller, Effect, Invalid, Prompt, Result, Screen},
    pages::{heading, short},
};
use private_payments::{PaymentCode, PaymentRequest, SilentPaymentAddress};
use std::str::FromStr;
use sync_engine::time;
use wallet_state::ledger::private::{
    BIP352_SCAN_MAX_BLOCKS, Bip352ReceiptState, default_bip47_gap_limit,
};
use wallet_view::{Icon as I, Mode, Page};

const SHOW_SILENT_ADDRESS: i32 = 251;
const SEND_SILENT: i32 = 252;
const SHOW_PAYMENT_CODE: i32 = 253;
const ADD_PAYMENT_CODE: i32 = 254;
const SCAN_SILENT_PAYMENTS: i32 = 255;
const SPEND_RECEIVED_SILENT_PAYMENT: i32 = 256;
const REAUTHORIZE_SILENT_SCAN: i32 = 257;
const CONTACT_ACTION_START: i32 = 260;
const CONTACT_ACTION_END: i32 = 279;
const CONTACT_PAGE_LIMIT: usize = (CONTACT_ACTION_END - CONTACT_ACTION_START + 1) as usize;

#[derive(Default)]
pub(crate) struct Private {
    pending: Option<PrivatePending>,
}

enum PrivatePending {
    ShowSilentAddress,
    StartSilentScan,
    ResumeSilentScan,
    ShowPaymentCode,
    AddPaymentCode,
    AddContactLabel { payment_code: String },
    AddContactPassword { payment_code: String, label: String },
    ContactPaymentAddress { payment_code: String },
    SendSilentAddress,
    SendSilentAmount { address: String },
    SendSilentPassword { address: String, amount_sats: u64 },
    SpendReceivedAddress,
    SpendReceivedAmount { address: String },
}

impl Controller {
    pub(crate) fn clear_private_pending(&mut self) {
        self.private.pending = None;
    }

    pub(crate) fn private_page(&self) -> Result<Page> {
        let session = self.session()?;
        let state = session.private_book();
        let scan_supported = matches!(
            session.book().source,
            wallet_state::Source::Blocks | wallet_state::Source::BlockApi
        );
        let mut page = heading("Private payments");
        page.unlocked = true;
        page.mode = Mode::Page;
        page.intro = format!("Active network: {}", harbor_net::LABEL);
        page.banner = "BIP352 receive matching stays on this device. A first scan checks full blocks from the wallet birthday through the current tip; the selected block source sees those block requests, and the scan key never leaves this app. Historical scans resume as bounded work. BIP47 notifications are never spendable.".into();
        page.row(
            SHOW_SILENT_ADDRESS,
            I::Receive,
            "Show Silent Payment address",
            "BIP352 · reserve a unique receive label",
            "",
            0,
        );
        let scan = session.bip352_receive_scan_status();
        let scan_pending = scan.as_ref().is_some_and(|status| !status.complete);
        page.row(
            SCAN_SILENT_PAYMENTS,
            I::Receive,
            if scan_pending {
                "Resume Silent Payment scan"
            } else {
                "Scan for Silent Payments"
            },
            if !scan_supported {
                "Choose Blocks or Block API as the sync source first"
            } else if self.running() {
                "Wait for the current sync to stop before starting or resuming this scan"
            } else if scan_pending {
                "Resumes the local birthday-to-tip full-block scan"
            } else {
                "Scans from the wallet birthday through the current tip"
            },
            "Scan",
            0,
        );
        if scan.as_ref().is_some_and(|status| status.complete) {
            page.row(
                REAUTHORIZE_SILENT_SCAN,
                I::Lock,
                "Reauthorize previous scan",
                "Keep its approved range available for chain reorganization recovery",
                "",
                0,
            );
        }
        if let Some(status) = scan {
            page.caption = if status.complete {
                format!(
                    "Silent Payment scan complete through block {} · {} receipts.",
                    status.through_height, status.receipt_count
                )
            } else {
                format!(
                    "Silent Payment scan: next block {} of {} · {} receipts.",
                    status.next_height, status.through_height, status.receipt_count
                )
            };
        }
        let pending_receipts = session
            .bip352_receive_receipts()
            .iter()
            .filter(|receipt| receipt.state() == Bip352ReceiptState::NeedsRevalidation)
            .count();
        if pending_receipts > 0 {
            page.row(
                0,
                I::Alert,
                format!(
                    "{pending_receipts} legacy Silent Payment receipt{} need revalidation",
                    if pending_receipts == 1 { "" } else { "s" }
                ),
                "Excluded from balance and spending until matching authenticated blocks are replayed.",
                "",
                2,
            );
        }
        page.row(
            SEND_SILENT,
            I::Send,
            "Send to Silent Payment address",
            "Uses the current confirmed wallet UTXOs",
            "",
            0,
        );
        let has_spendable_receipt = session
            .book()
            .coins
            .values()
            .any(|coin| session.book().eligible_bip352(coin));
        if has_spendable_receipt && wallet_state::EXTERNAL_MAINNET_SIGNER_ONLY {
            let note = "Mainnet spending needs an external signer with BIP352 support.";
            if page.caption.is_empty() {
                page.caption =
                    format!("Matched Silent Payment receipts are in the wallet balance. {note}");
            } else {
                page.caption.push_str(&format!(" · {note}"));
            }
        } else if has_spendable_receipt {
            page.row(
                SPEND_RECEIVED_SILENT_PAYMENT,
                I::Coins,
                "Spend received Silent Payment",
                "Use matched Taproot receipts as reviewed inputs",
                "",
                0,
            );
        }
        page.row(
            SHOW_PAYMENT_CODE,
            I::Copy,
            "Copy my BIP47 payment code",
            "Public contact code",
            "",
            0,
        );
        page.row(
            ADD_PAYMENT_CODE,
            I::Plus,
            "Add BIP47 contact",
            "Import a payment code and choose a label",
            "",
            0,
        );
        if let Some(height) = state.bip47_rescan_from_height {
            page.caption = format!(
                "BIP47 rescan is pending from wallet birthday block {height}. The current worker cannot complete this scan yet."
            );
        }
        if !state.bip47_contacts.is_empty() {
            page.section = "BIP47 contacts".into();
            for (index, contact) in state
                .bip47_contacts
                .iter()
                .take(CONTACT_PAGE_LIMIT)
                .enumerate()
            {
                page.row(
                    CONTACT_ACTION_START + index as i32,
                    I::People,
                    if contact.label.is_empty() {
                        short(&contact.payment_code)
                    } else {
                        contact.label.clone()
                    },
                    format!(
                        "Next payment index {} · received through {}",
                        contact.next_send_index,
                        contact.next_receive_index.saturating_sub(1)
                    ),
                    "Reserve address",
                    0,
                );
            }
            if state.bip47_contacts.len() > CONTACT_PAGE_LIMIT {
                page.caption
                    .push_str(" Only the first 20 contacts are shown here.");
            }
        }
        Ok(page)
    }

    pub(crate) fn private_action(&mut self, id: i32) -> Result<Effect> {
        match id {
            SHOW_SILENT_ADDRESS => {
                self.private.pending = Some(PrivatePending::ShowSilentAddress);
                Ok(self.ask(
                    Prompt::PrivatePassword,
                    "Show Silent Payment address",
                    "Enter your wallet password to reserve the next unique active-profile BIP352 receive address.",
                    "password",
                    "",
                ))
            }
            SCAN_SILENT_PAYMENTS => {
                if !matches!(
                    self.session()?.book().source,
                    wallet_state::Source::Blocks | wallet_state::Source::BlockApi
                ) {
                    return Err(Invalid(
                        "Choose Blocks or Block API as the sync source before scanning.",
                    ));
                }
                self.ensure_silent_scan_worker_idle()?;
                let resume = self
                    .session()?
                    .bip352_receive_scan_status()
                    .is_some_and(|status| !status.complete);
                self.private.pending = Some(if resume {
                    PrivatePending::ResumeSilentScan
                } else {
                    PrivatePending::StartSilentScan
                });
                Ok(self.ask(
                    Prompt::PrivatePassword,
                    if resume {
                        "Resume Silent Payment scan"
                    } else {
                        "Scan for Silent Payments"
                    },
                    "Enter your wallet password to authorize a local birthday-to-tip BIP352 scan. It downloads full blocks from your selected Blocks or Block API source.",
                    "password",
                    "",
                ))
            }
            REAUTHORIZE_SILENT_SCAN => {
                if !self
                    .session()?
                    .bip352_receive_scan_status()
                    .is_some_and(|status| status.complete)
                {
                    return Err(Invalid("No completed Silent Payment scan is available."));
                }
                self.ensure_silent_scan_worker_idle()?;
                self.private.pending = Some(PrivatePending::ResumeSilentScan);
                Ok(self.ask(
                    Prompt::PrivatePassword,
                    "Reauthorize previous BIP352 scan",
                    "Enter your wallet password to restore local matching for the previously approved scan range and any pending reorganization replay.",
                    "password",
                    "",
                ))
            }
            SEND_SILENT => {
                self.private.pending = Some(PrivatePending::SendSilentAddress);
                Ok(self.ask(
                    Prompt::PrivateCode,
                    "Silent Payment recipient",
                    "Paste a BIP352 address for the active network.",
                    "text",
                    "",
                ))
            }
            SPEND_RECEIVED_SILENT_PAYMENT => {
                if wallet_state::EXTERNAL_MAINNET_SIGNER_ONLY {
                    return Err(Invalid(
                        "Mainnet receipt spending needs an external signer with BIP352 support.",
                    ));
                }
                let has_spendable_receipt = {
                    let book = self.session()?.book();
                    book.coins.values().any(|coin| book.eligible_bip352(coin))
                };
                if !has_spendable_receipt {
                    return Err(Invalid(
                        "No confirmed, unspent Silent Payment receipts are available.",
                    ));
                }
                self.private.pending = Some(PrivatePending::SpendReceivedAddress);
                Ok(self.ask(
                    Prompt::PrivateCode,
                    "Bitcoin recipient",
                    "Paste a Bitcoin address for the active network.",
                    "text",
                    "",
                ))
            }
            SHOW_PAYMENT_CODE => {
                self.private.pending = Some(PrivatePending::ShowPaymentCode);
                Ok(self.ask(
                    Prompt::PrivatePassword,
                    "Copy BIP47 payment code",
                    "Enter your wallet password to derive your active-profile contact code.",
                    "password",
                    "",
                ))
            }
            ADD_PAYMENT_CODE => {
                self.private.pending = Some(PrivatePending::AddPaymentCode);
                Ok(self.ask(
                    Prompt::PrivateCode,
                    "Import BIP47 payment code",
                    "Paste a version-one public payment code.",
                    "text",
                    "",
                ))
            }
            id if (CONTACT_ACTION_START..=CONTACT_ACTION_END).contains(&id) => {
                let index = (id - CONTACT_ACTION_START) as usize;
                let contact = self
                    .session()?
                    .private_book()
                    .contacts()
                    .get(index)
                    .ok_or(Invalid("Contact is no longer available."))?;
                self.private.pending = Some(PrivatePending::ContactPaymentAddress {
                    payment_code: contact.payment_code.clone(),
                });
                Ok(self.ask(
                    Prompt::PrivatePassword,
                    "Reserve BIP47 address",
                    "Enter your wallet password. The next one-time payment index is reserved before it is shown.",
                    "password",
                    "",
                ))
            }
            _ => Ok(Effect::None),
        }
    }

    pub(crate) fn private_input(&mut self, prompt: Prompt, value: &str) -> Result<Effect> {
        match prompt {
            Prompt::PrivateCode => self.private_code_input(value),
            Prompt::PrivateLabel => self.private_label_input(value),
            Prompt::PrivateAmount => self.private_amount_input(value),
            Prompt::PrivatePassword => self.private_password_input(value),
            _ => Err(Invalid("Unexpected private payment input.")),
        }
    }

    fn private_code_input(&mut self, value: &str) -> Result<Effect> {
        match self.private.pending.take() {
            Some(PrivatePending::AddPaymentCode) => {
                let code = PaymentCode::from_base58(value.trim())
                    .map_err(|_| Invalid("Invalid BIP47 payment code."))?
                    .to_base58();
                self.private.pending = Some(PrivatePending::AddContactLabel { payment_code: code });
                Ok(self.ask(
                    Prompt::PrivateLabel,
                    "Label BIP47 contact",
                    "Add a local label, or leave it blank.",
                    "text",
                    "",
                ))
            }
            Some(PrivatePending::SendSilentAddress) => {
                let address = SilentPaymentAddress::from_str(value.trim())
                    .map_err(|_| Invalid("Invalid active-profile Silent Payment address."))?;
                self.private.pending = Some(PrivatePending::SendSilentAmount {
                    address: address.to_string(),
                });
                Ok(self.ask(
                    Prompt::PrivateAmount,
                    "Silent Payment amount",
                    "Enter the amount in satoshis.",
                    "number",
                    "",
                ))
            }
            Some(PrivatePending::SpendReceivedAddress) => {
                let address = value.trim();
                wallet_keys::testnet_address_to_script_pubkey(address)
                    .map_err(|_| Invalid("Invalid active-profile Bitcoin address."))?;
                self.private.pending = Some(PrivatePending::SpendReceivedAmount {
                    address: address.to_owned(),
                });
                Ok(self.ask(
                    Prompt::PrivateAmount,
                    "Bitcoin payment amount",
                    "Enter the amount in satoshis.",
                    "number",
                    "",
                ))
            }
            _ => Err(Invalid("Private payment operation expired.")),
        }
    }

    fn private_label_input(&mut self, value: &str) -> Result<Effect> {
        let Some(PrivatePending::AddContactLabel { payment_code }) = self.private.pending.take()
        else {
            return Err(Invalid("Private payment operation expired."));
        };
        if value.len() > 256 {
            return Err(Invalid("Contact label is too long."));
        }
        self.private.pending = Some(PrivatePending::AddContactPassword {
            payment_code,
            label: value.trim().to_owned(),
        });
        Ok(self.ask(
            Prompt::PrivatePassword,
            "Save BIP47 contact",
            "Enter your wallet password. New public script hints request a scan from the wallet birthday.",
            "password",
            "",
        ))
    }

    fn private_amount_input(&mut self, value: &str) -> Result<Effect> {
        let amount = parse_amount(value.trim())?;
        match self.private.pending.take() {
            Some(PrivatePending::SendSilentAmount { address }) => {
                self.private.pending = Some(PrivatePending::SendSilentPassword {
                    address,
                    amount_sats: amount,
                });
                Ok(self.ask(
                    Prompt::PrivatePassword,
                    "Review Silent Payment",
                    "Enter your wallet password to build a BIP352 transaction from current confirmed wallet coins.",
                    "password",
                    "",
                ))
            }
            Some(PrivatePending::SpendReceivedAmount { address }) => {
                self.build_received_silent_payment_spend(&address, amount)
            }
            _ => Err(Invalid("Private payment operation expired.")),
        }
    }

    fn private_password_input(&mut self, password: &str) -> Result<Effect> {
        let pending = self
            .private
            .pending
            .take()
            .ok_or(Invalid("Private payment operation expired."))?;
        match pending {
            PrivatePending::ShowSilentAddress => {
                let reserved = self
                    .session_mut()?
                    .bip352_reserve_receive_address(password, 0)?;
                self.message = format!(
                    "BIP352 label {} reserved. Receipt scanning waits for validated block evidence.",
                    reserved.label
                );
                Ok(Effect::Copy {
                    value: reserved.address,
                })
            }
            PrivatePending::StartSilentScan => {
                self.ensure_silent_scan_worker_idle()?;
                let (birthday, tip) = {
                    let book = self.session()?.book();
                    (book.birthday.max(1), book.at.height)
                };
                let status = if tip >= birthday {
                    self.session_mut()?
                        .bip352_start_historical_receive_scan(password, 0, birthday, tip)?
                } else {
                    let from_height = tip.checked_add(1).ok_or(Invalid(
                        "The wallet is already at the maximum block height.",
                    ))?;
                    let through_height = from_height
                        .saturating_add(BIP352_SCAN_MAX_BLOCKS.saturating_sub(1))
                        .min(u32::MAX - 1);
                    self.session_mut()?.bip352_start_receive_scan(
                        password,
                        0,
                        from_height,
                        through_height,
                    )?
                };
                self.refresh_watch()?;
                let effect = self.start_sync()?;
                self.message = format!(
                    "Local BIP352 {} scan queued from block {} through {}.",
                    if status.historical {
                        "birthday-to-tip"
                    } else {
                        "forward"
                    },
                    status.from_height,
                    status.through_height
                );
                Ok(effect)
            }
            PrivatePending::ResumeSilentScan => {
                self.ensure_silent_scan_worker_idle()?;
                let status = self
                    .session_mut()?
                    .bip352_resume_receive_scan(password, 0)?;
                self.refresh_watch()?;
                let effect = self.start_sync()?;
                self.message = if status.complete {
                    format!(
                        "Previous local BIP352 scan authorized again through block {} for chain reorganization recovery.",
                        status.through_height
                    )
                } else {
                    format!(
                        "Resuming local BIP352 scan at block {} of {}.",
                        status.next_height, status.through_height
                    )
                };
                Ok(effect)
            }
            PrivatePending::ShowPaymentCode => {
                let code = self.session()?.bip47_own_payment_code(password, 0)?;
                self.message = "BIP47 payment code copied. Notification transaction creation is not available in this build.".into();
                Ok(Effect::Copy { value: code })
            }
            PrivatePending::AddContactPassword {
                payment_code,
                label,
            } => {
                let rescan = self.session_mut()?.bip47_add_contact(
                    password,
                    0,
                    &payment_code,
                    &label,
                    default_bip47_gap_limit(),
                )?;
                if let Some(request) = rescan {
                    self.message = format!(
                        "Contact saved. Rescan from block {} is pending; the current worker cannot scan BIP47 hints yet.",
                        request.from_height
                    );
                } else {
                    self.message = "Contact is already saved.".into();
                }
                Ok(Effect::None)
            }
            PrivatePending::ContactPaymentAddress { payment_code } => {
                let reserved =
                    self.session_mut()?
                        .bip47_reserve_payment(password, 0, &payment_code)?;
                self.message = format!(
                    "Reserved BIP47 payment index {}. Use only after the notification exchange is complete.",
                    reserved.payment_index
                );
                Ok(Effect::Copy {
                    value: reserved.address,
                })
            }
            PrivatePending::SendSilentPassword {
                address,
                amount_sats,
            } => self.build_silent_payment_send(password, &address, amount_sats),
            PrivatePending::AddPaymentCode
            | PrivatePending::AddContactLabel { .. }
            | PrivatePending::SendSilentAddress
            | PrivatePending::SendSilentAmount { .. } => {
                Err(Invalid("Finish the private payment details first."))
            }
            PrivatePending::SpendReceivedAddress | PrivatePending::SpendReceivedAmount { .. } => {
                Err(Invalid("Finish the receipt payment details first."))
            }
        }
    }

    fn ensure_silent_scan_worker_idle(&self) -> Result<()> {
        if self.running() {
            return Err(Invalid(
                "A network sync is already active. Wait for it to stop before starting or resuming the Silent Payment scan.",
            ));
        }
        Ok(())
    }

    fn build_silent_payment_send(
        &mut self,
        password: &str,
        address_text: &str,
        amount_sats: u64,
    ) -> Result<Effect> {
        let address = SilentPaymentAddress::from_str(address_text)
            .map_err(|_| Invalid("Invalid active-profile Silent Payment address."))?;
        let payment = PaymentRequest::new(address, amount_sats);
        let (candidates, change_index) = {
            let session = self.session()?;
            if !session.book().current(time()) {
                return Err(Invalid("Finish syncing before spending."));
            }
            let book = session.book();
            let candidates = if self.transfer.inputs.is_empty() {
                let mut values = book
                    .coins
                    .values()
                    .filter(|coin| book.eligible(coin) && coin.value >= amount_sats)
                    .filter_map(|coin| coin.as_account_input())
                    .collect::<Vec<_>>();
                values.sort_by_key(|utxo| utxo.value_sats);
                values
            } else {
                self.transfer
                    .inputs
                    .iter()
                    .map(|key| {
                        book.coins
                            .get(key)
                            .filter(|coin| book.eligible(coin))
                            .and_then(|coin| coin.as_account_input())
                            .ok_or(Invalid("Review selected coins again."))
                    })
                    .collect::<Result<Vec<_>>>()?
            };
            (candidates, book.change)
        };
        if candidates.is_empty() {
            return Err(Invalid("No confirmed wallet coins are available."));
        }
        let rate = self.transfer.rate.max(1);
        let mut prepared = None;
        for utxo in &candidates {
            match self.session()?.bip352_prepare_send(
                password,
                std::slice::from_ref(utxo),
                &[],
                std::slice::from_ref(&payment),
                rate,
                change_index,
                time(),
            ) {
                Ok(value) => {
                    prepared = Some(value);
                    break;
                }
                Err(wallet_state::Error::Wallet(wallet_keys::WalletError::InsufficientFunds))
                    if self.transfer.inputs.is_empty() => {}
                Err(error) => return Err(error.into()),
            }
        }
        let prepared = prepared.ok_or(Invalid(
            "No single confirmed coin covers this amount and fee. Choose a larger coin first.",
        ))?;
        self.session_mut()?.edit(|book| book.advance_change())?;
        self.refresh_watch()?;
        self.transfer.draft = Some(prepared.psbt);
        self.transfer.reviewed = None;
        self.transfer.receipt_spend = false;
        self.transfer.amount = amount_sats;
        self.transfer.rate = rate;
        self.transfer.destination = address_text.to_owned();
        self.go(Screen::Review);
        Ok(Effect::None)
    }

    fn build_received_silent_payment_spend(
        &mut self,
        address_text: &str,
        amount_sats: u64,
    ) -> Result<Effect> {
        if wallet_state::EXTERNAL_MAINNET_SIGNER_ONLY {
            return Err(Invalid(
                "Mainnet receipt spending needs an external signer with BIP352 support.",
            ));
        }
        let address = address_text.trim();
        wallet_keys::testnet_address_to_script_pubkey(address)
            .map_err(|_| Invalid("Invalid active-profile Bitcoin address."))?;
        let (mut candidates, change_index) = {
            let session = self.session()?;
            if !session.book().current(time()) {
                return Err(Invalid("Finish syncing before spending."));
            }
            let book = session.book();
            let mut candidates = book
                .coins
                .values()
                .filter(|coin| book.eligible_bip352(coin))
                .map(|coin| (coin.value, coin.key()))
                .collect::<Vec<_>>();
            candidates.sort_by_key(|(value, _)| *value);
            (candidates, book.change)
        };
        if candidates.is_empty() {
            return Err(Invalid(
                "No confirmed, unspent Silent Payment receipts are available.",
            ));
        }

        let rate = self.transfer.rate.max(1);
        let payment = wallet_keys::Payment::new(address, amount_sats);
        let mut prepared = None;
        for (_, outpoint) in &candidates {
            match self.session()?.bip352_prepare_received_spend(
                std::slice::from_ref(outpoint),
                std::slice::from_ref(&payment),
                rate,
                change_index,
                time(),
            ) {
                Ok(value) => {
                    prepared = Some(value);
                    break;
                }
                Err(wallet_state::Error::Wallet(wallet_keys::WalletError::InsufficientFunds)) => {}
                Err(error) => return Err(error.into()),
            }
        }
        if prepared.is_none() {
            candidates.sort_by_key(|(value, _)| std::cmp::Reverse(*value));
            let mut selected = Vec::new();
            for (_, outpoint) in candidates.iter().take(128) {
                selected.push(outpoint.clone());
                match self.session()?.bip352_prepare_received_spend(
                    &selected,
                    std::slice::from_ref(&payment),
                    rate,
                    change_index,
                    time(),
                ) {
                    Ok(value) => {
                        prepared = Some(value);
                        break;
                    }
                    Err(wallet_state::Error::Wallet(
                        wallet_keys::WalletError::InsufficientFunds,
                    )) => {}
                    Err(error) => return Err(error.into()),
                }
            }
        }
        let prepared = prepared.ok_or(Invalid(
            "Confirmed Silent Payment receipts do not cover this amount and fee.",
        ))?;
        self.session_mut()?.edit(|book| book.advance_change())?;
        self.refresh_watch()?;
        self.transfer.draft = Some(prepared.psbt);
        self.transfer.reviewed = None;
        self.transfer.receipt_spend = true;
        self.transfer.inputs.clear();
        self.transfer.amount = amount_sats;
        self.transfer.rate = rate;
        self.transfer.destination = address.to_owned();
        self.go(Screen::Review);
        Ok(Effect::None)
    }
}

fn parse_amount(text: &str) -> Result<u64> {
    if text.is_empty() || text.len() > 16 || !text.bytes().all(|byte| byte.is_ascii_digit()) {
        return Err(Invalid("Enter an amount in whole satoshis."));
    }
    let value = text
        .parse::<u64>()
        .map_err(|_| Invalid("Enter a valid amount."))?;
    if !(1..=wallet_policy::MAX_MONEY).contains(&value) {
        return Err(Invalid("Invalid amount."));
    }
    Ok(value)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{Controller, Effect, Screen};
    use wallet_state::{
        Anchor, Creation, Session, Source,
        inbox::{HistoricalBip352Envelope, ScanEnvelope, seal_for_watch},
        ledger::{Batch, Bip352ScanBlock},
        settings::Settings,
    };

    const TEST_WORDS: &str = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";
    const TEST_PASSWORD: &str = "bip352 app test password";

    fn controller_with_full_block_source(root: &std::path::Path, source: Source) -> Controller {
        let mut controller = Controller::new(root);
        controller.risk_acknowledged = true;
        let mut wallet = Session::create(
            root,
            Creation::Software {
                words: TEST_WORDS,
                passphrase: "",
            },
            TEST_PASSWORD,
        )
        .unwrap();
        let anchor = Anchor {
            height: 1,
            hash: "11".repeat(32),
        };
        wallet
            .edit(|book| {
                book.source = source;
                book.birthday = 1;
                book.at = anchor;
                book.reported_tip = 1;
                Ok(())
            })
            .unwrap();
        controller.wallet = Some(wallet);
        controller.screen = Screen::PrivateHome;

        let mut settings = Settings::default();
        settings.online = true;
        settings.source = source;
        match source {
            Source::Blocks => settings.block_peer = Some("127.0.0.1".into()),
            Source::BlockApi => settings.block_api = Some("https://example.invalid".into()),
            _ => unreachable!("test helper is only for full-block sources"),
        }
        settings.save(root).unwrap();
        controller.prefs = settings;
        controller
    }

    #[test]
    fn private_scan_starts_full_block_worker_and_persists_authenticated_progress() {
        if wallet_state::EXTERNAL_MAINNET_SIGNER_ONLY {
            return;
        }
        for source in [Source::Blocks, Source::BlockApi] {
            let root = tempfile::tempdir().unwrap();
            let mut controller = controller_with_full_block_source(root.path(), source);

            assert!(matches!(
                controller.act(SCAN_SILENT_PAYMENTS),
                Effect::Prompt {
                    biometric: false,
                    ..
                }
            ));
            assert!(matches!(
                controller.answer(TEST_PASSWORD),
                Effect::Run { ref job, ref data } if job == "sync" && data.is_empty()
            ));

            let watch = controller.session().unwrap().watch().unwrap();
            let range = watch.bip352_scan.expect("scan range is passed to worker");
            assert_eq!(range.from_height, 1);
            assert_eq!(range.next_height, 1);
            assert_eq!(range.through_height, 1);
            assert!(watch.recipient_xwing.is_some());
            assert_eq!(
                controller
                    .session()
                    .unwrap()
                    .bip352_receive_scan_status()
                    .unwrap()
                    .next_height,
                1
            );

            let session = controller.session_mut().unwrap();
            let book = session.book();
            let anchor = book.at.clone();
            let status = session.bip352_receive_scan_status().unwrap();
            let batch = Batch {
                window: book.window(),
                generation: book.generation,
                sequence: book.sequence,
                after: anchor.clone(),
                end: anchor.clone(),
                reported_tip: anchor.height,
                time: sync_engine::time(),
                source,
                caught_up: false,
                events: Vec::new(),
                replace: false,
                reorg: None,
            };
            let envelope = ScanEnvelope {
                batch,
                bip352_blocks: vec![Bip352ScanBlock {
                    height: status.next_height,
                    block_hash: "22".repeat(32),
                    tweaks: Vec::new(),
                    spent: Vec::new(),
                }],
                historical_bip352: Some(HistoricalBip352Envelope {
                    scan_id: status.scan_id,
                    generation: book.generation,
                    sequence: book.sequence,
                    anchor,
                    first_height: status.next_height,
                    last_height: status.next_height,
                }),
            };
            let bytes = serde_json::to_vec(&envelope).unwrap();
            let wire = seal_for_watch(&watch, &bytes).unwrap();
            session.accept(&wire).unwrap();
            let status = session.bip352_receive_scan_status().unwrap();
            assert!(status.complete);
            assert_eq!(status.next_height, 2);

            controller.lock();
            let mut reopened = Session::open(root.path(), TEST_PASSWORD).unwrap();
            let status = reopened.bip352_receive_scan_status().unwrap();
            assert!(status.complete, "scan cursor must survive wallet reopen");
            assert!(reopened.watch().unwrap().bip352_scan.is_none());
            reopened
                .bip352_resume_receive_scan(TEST_PASSWORD, 0)
                .unwrap();
            assert!(reopened.watch().unwrap().bip352_scan.is_some());
        }
    }

    #[test]
    fn private_scan_does_not_stop_an_active_network_worker() {
        if wallet_state::EXTERNAL_MAINNET_SIGNER_ONLY {
            return;
        }
        let root = tempfile::tempdir().unwrap();
        let mut controller = controller_with_full_block_source(root.path(), Source::Blocks);
        controller.status.running = true;
        controller.status.updated = time();

        assert_eq!(controller.act(SCAN_SILENT_PAYMENTS), Effect::None);
        assert!(
            controller
                .warning
                .contains("network sync is already active")
        );
        assert!(
            controller
                .session()
                .unwrap()
                .bip352_receive_scan_status()
                .is_none()
        );
    }

    #[cfg(feature = "testnet4")]
    struct EmptyUtxos;

    #[cfg(feature = "testnet4")]
    impl chain::UtxoLookup for EmptyUtxos {
        fn get_coin(&self, _outpoint: &chain::OutPoint) -> chain::Result<Option<chain::Coin>> {
            Ok(None)
        }
    }

    /// The previous scan test fabricated a candidate block hash. This test
    /// derives the envelope candidate from a real Testnet4 block only after
    /// the selected chain header and full block pass the public validation
    /// path used by sync-engine. The fixture is coinbase-only, so it exercises
    /// the real empty-block receipt boundary rather than a successful payment
    /// match; BIP352 matching vectors remain covered by private-payments.
    #[cfg(feature = "testnet4")]
    #[test]
    fn private_scan_accepts_authenticated_candidate_from_validated_block() {
        let raw = include_bytes!(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../fixtures/testnet4/block-1.bin"
        ));
        let block = chain::block::Block::parse(raw).unwrap();
        let mut headers = chain::headers::HeaderChain::testnet4().unwrap();
        headers.append(block.header, 2_000_000_000).unwrap();
        let anchor = Anchor {
            height: 1,
            hash: block.hash().to_string(),
        };

        let verified = wallet_state::private_worker::verified_silent_payment_block(
            &block,
            1,
            &headers,
            &EmptyUtxos,
            &anchor,
        )
        .expect("the Testnet4 fixture is consensus-valid and anchored");
        assert_eq!(verified.height(), 1);
        assert_eq!(verified.block_hash(), block.hash().to_string());
        assert_eq!(verified.wallet_anchor(), &anchor);
        assert!(
            verified.tweaks().is_empty(),
            "block 1 has no eligible transactions"
        );
        let wrong_anchor = Anchor {
            height: anchor.height,
            hash: "00".repeat(32),
        };
        assert!(
            wallet_state::private_worker::verified_silent_payment_block(
                &block,
                1,
                &headers,
                &EmptyUtxos,
                &wrong_anchor,
            )
            .is_err(),
            "scan evidence must be bound to the wallet's selected chain anchor"
        );

        let mut invalid_block = block.clone();
        invalid_block.header.nonce = invalid_block.header.nonce.wrapping_add(1);
        assert!(
            wallet_state::private_worker::verified_silent_payment_block(
                &invalid_block,
                1,
                &headers,
                &EmptyUtxos,
                &anchor,
            )
            .is_err(),
            "an uncommitted header must not produce a verified scan block"
        );

        let root = tempfile::tempdir().unwrap();
        let mut controller = controller_with_full_block_source(root.path(), Source::Blocks);
        controller
            .session_mut()
            .unwrap()
            .edit(|book| {
                book.at = anchor.clone();
                book.reported_tip = anchor.height;
                Ok(())
            })
            .unwrap();

        assert!(matches!(
            controller.act(SCAN_SILENT_PAYMENTS),
            Effect::Prompt {
                biometric: false,
                ..
            }
        ));
        assert!(matches!(
            controller.answer(TEST_PASSWORD),
            Effect::Run { ref job, ref data } if job == "sync" && data.is_empty()
        ));

        let session = controller.session_mut().unwrap();
        let watch = session.watch().unwrap();
        let status = session.bip352_receive_scan_status().unwrap();
        assert_eq!(status.next_height, 1);
        let book = session.book();
        let batch = Batch {
            window: book.window(),
            generation: book.generation,
            sequence: book.sequence,
            after: anchor.clone(),
            end: anchor.clone(),
            reported_tip: anchor.height,
            time: sync_engine::time(),
            source: Source::Blocks,
            caught_up: false,
            events: Vec::new(),
            replace: false,
            reorg: None,
        };
        let scan_block = Bip352ScanBlock {
            height: 1,
            block_hash: block.hash().to_string(),
            tweaks: verified
                .tweaks()
                .iter()
                .map(|tweak| wallet_state::ledger::Bip352Tweak {
                    txid: tweak.txid().to_owned(),
                    aggregate_input: tweak.tweak_data().as_bytes().to_vec(),
                    outputs: tweak
                        .taproot_outputs()
                        .iter()
                        .map(|output| wallet_state::ledger::Bip352TaprootOutput {
                            vout: output.vout(),
                            value_sats: output.value_sats(),
                            xonly_pubkey: *output.xonly_pubkey(),
                        })
                        .collect(),
                })
                .collect(),
            spent: Vec::new(),
        };
        let envelope = ScanEnvelope {
            batch,
            bip352_blocks: vec![scan_block],
            historical_bip352: Some(HistoricalBip352Envelope {
                scan_id: status.scan_id,
                generation: book.generation,
                sequence: book.sequence,
                anchor,
                first_height: status.next_height,
                last_height: status.next_height,
            }),
        };
        let envelope_bytes = serde_json::to_vec(&envelope).unwrap();
        assert!(
            session.accept(&envelope_bytes).is_err(),
            "the wallet must reject an unsealed worker envelope"
        );
        assert_eq!(
            session.bip352_receive_scan_status().unwrap().next_height,
            1,
            "rejected input must not advance the scan cursor"
        );

        let wire = seal_for_watch(&watch, &envelope_bytes).unwrap();
        session.accept(&wire).unwrap();

        let status = session.bip352_receive_scan_status().unwrap();
        assert!(status.complete);
        assert_eq!(status.next_height, 2);
        assert_eq!(status.receipt_count, 0);
    }

    #[cfg(feature = "regtest")]
    struct RegtestPrevout {
        outpoint: chain::OutPoint,
        coin: chain::Coin,
    }

    #[cfg(feature = "regtest")]
    impl chain::UtxoLookup for RegtestPrevout {
        fn get_coin(&self, outpoint: &chain::OutPoint) -> chain::Result<Option<chain::Coin>> {
            Ok((outpoint == &self.outpoint).then(|| self.coin.clone()))
        }
    }

    #[cfg(feature = "regtest")]
    fn regtest_block_spending_one_p2wpkh_prevout(
        spend_raw: &[u8],
        outpoint: chain::OutPoint,
        script_pubkey: Vec<u8>,
        value_sats: u64,
    ) -> (
        chain::Block,
        chain::headers::HeaderChain,
        Anchor,
        RegtestPrevout,
    ) {
        use chain::headers::{BlockHeader, HeaderChain};
        use chain::{Hash256, Network, Transaction, block::compute_merkle_root};

        let spend = Transaction::parse_with_limit(spend_raw, chain::block::MAX_BLOCK_BYTES)
            .expect("signed Regtest transaction parses");
        assert_eq!(spend.inputs.len(), 1);
        assert_eq!(spend.inputs[0].previous_output, outpoint);
        assert!(spend.has_witness());

        // Build a height-one Regtest coinbase with the BIP141 witness reserve and commitment.
        let witness_root =
            compute_merkle_root(&[Hash256::ZERO, spend.wtxid.0]).expect("witness merkle root");
        let mut commitment_preimage = Vec::with_capacity(64);
        commitment_preimage.extend_from_slice(&witness_root.0);
        commitment_preimage.extend_from_slice(&[0; 32]);
        let commitment = chain::sha256d(&commitment_preimage);

        let mut coinbase = Vec::new();
        coinbase.extend_from_slice(&1i32.to_le_bytes());
        coinbase.extend_from_slice(&[0, 1]); // SegWit marker and flag.
        coinbase.push(1); // One coinbase input.
        coinbase.extend_from_slice(&[0; 32]);
        coinbase.extend_from_slice(&u32::MAX.to_le_bytes());
        coinbase.extend_from_slice(&[2, 0x51, 0x51]); // OP_1 height plus a valid extra opcode.
        coinbase.extend_from_slice(&u32::MAX.to_le_bytes());
        coinbase.push(1); // One subsidy output.
        coinbase.extend_from_slice(&(50 * 100_000_000u64).to_le_bytes());
        coinbase.push(38); // OP_RETURN PUSH36 aa21a9ed <commitment>.
        coinbase.extend_from_slice(&[0x6a, 0x24, 0xaa, 0x21, 0xa9, 0xed]);
        coinbase.extend_from_slice(&commitment.0);
        coinbase.extend_from_slice(&[1, 32]); // One 32-byte witness reserve.
        coinbase.extend_from_slice(&[0; 32]);
        coinbase.extend_from_slice(&0u32.to_le_bytes());
        let coinbase_tx = Transaction::parse_with_limit(&coinbase, chain::block::MAX_BLOCK_BYTES)
            .expect("Regtest coinbase parses");

        let merkle_root = compute_merkle_root(&[coinbase_tx.txid.0, spend.txid.0])
            .expect("transaction merkle root");
        let mut headers = HeaderChain::for_network(Network::Regtest).unwrap();
        let genesis = BlockHeader::for_network(Network::Regtest);
        let block_time = genesis.time + 600;
        let mut header_bytes = Vec::with_capacity(80);
        header_bytes.extend_from_slice(&4i32.to_le_bytes());
        header_bytes.extend_from_slice(&headers.tip().hash.0);
        header_bytes.extend_from_slice(&merkle_root.0);
        header_bytes.extend_from_slice(&block_time.to_le_bytes());
        header_bytes.extend_from_slice(&genesis.bits.to_le_bytes());
        header_bytes.extend_from_slice(&0u32.to_le_bytes());

        let mut mined = None;
        for nonce in 0..=u32::MAX {
            header_bytes[76..80].copy_from_slice(&nonce.to_le_bytes());
            let header = BlockHeader::parse(&header_bytes).expect("80-byte Regtest header");
            if header.has_valid_proof_of_work_for(Network::Regtest) {
                mined = Some(header);
                break;
            }
        }
        let header = mined.expect("Regtest proof of work found");
        headers
            .append(header, u64::from(block_time) + 2 * 60 * 60)
            .expect("Regtest header connects to genesis");

        let mut raw_block = header_bytes;
        raw_block.push(2); // Coinbase plus one signed spend.
        raw_block.extend_from_slice(&coinbase);
        raw_block.extend_from_slice(spend_raw);
        let block = chain::Block::parse(&raw_block).expect("Regtest block merkle root matches");
        let anchor = Anchor {
            height: 1,
            hash: block.hash().to_string(),
        };
        (
            block,
            headers,
            anchor,
            RegtestPrevout {
                outpoint,
                coin: chain::Coin {
                    value_sats,
                    script_pubkey,
                    creation_height: 0,
                    is_coinbase: false,
                },
            },
        )
    }

    #[cfg(feature = "regtest")]
    fn append_regtest_coinbase_only_block(
        headers: &mut chain::headers::HeaderChain,
    ) -> chain::Block {
        use chain::headers::BlockHeader;

        let height = headers.tip().height + 1;
        assert!((1..=16).contains(&height));
        let mut coinbase = Vec::new();
        coinbase.extend_from_slice(&1i32.to_le_bytes());
        coinbase.push(1); // One legacy coinbase input.
        coinbase.extend_from_slice(&[0; 32]);
        coinbase.extend_from_slice(&u32::MAX.to_le_bytes());
        coinbase.extend_from_slice(&[2, (0x50 + height) as u8, 0x51]);
        coinbase.extend_from_slice(&u32::MAX.to_le_bytes());
        coinbase.push(1); // One subsidy output.
        coinbase.extend_from_slice(&(50 * 100_000_000u64).to_le_bytes());
        coinbase.extend_from_slice(&[1, 0x51]); // OP_TRUE output script.
        coinbase.extend_from_slice(&0u32.to_le_bytes());
        let coinbase_tx =
            chain::Transaction::parse_with_limit(&coinbase, chain::block::MAX_BLOCK_BYTES)
                .expect("coinbase-only Regtest transaction parses");
        let merkle_root = chain::block::compute_merkle_root(&[coinbase_tx.txid.0])
            .expect("coinbase-only merkle root");

        let previous = headers.tip().hash;
        let time = headers.tip().header.time + 600;
        let bits = headers.tip().header.bits;
        let mut bytes = Vec::with_capacity(80);
        bytes.extend_from_slice(&4i32.to_le_bytes());
        bytes.extend_from_slice(&previous.0);
        bytes.extend_from_slice(&merkle_root.0);
        bytes.extend_from_slice(&time.to_le_bytes());
        bytes.extend_from_slice(&bits.to_le_bytes());
        bytes.extend_from_slice(&0u32.to_le_bytes());

        for nonce in 0..=u32::MAX {
            bytes[76..80].copy_from_slice(&nonce.to_le_bytes());
            let header = BlockHeader::parse(&bytes).expect("80-byte Regtest coinbase header");
            if header.has_valid_proof_of_work_for(headers.network()) {
                headers
                    .append(header, u64::from(time) + 2 * 60 * 60)
                    .expect("coinbase-only Regtest block header connects to chain");
                let mut raw_block = bytes;
                raw_block.push(1); // One coinbase transaction.
                raw_block.extend_from_slice(&coinbase);
                return chain::Block::parse(&raw_block)
                    .expect("coinbase-only Regtest block parses");
            }
        }
        panic!("Regtest proof of work found for coinbase-only block");
    }

    #[cfg(feature = "regtest")]
    fn accept_verified_bip352_block(
        session: &mut Session,
        verified: &wallet_state::private_worker::VerifiedSilentPaymentBlock,
    ) {
        accept_verified_bip352_blocks(session, &[verified]);
    }

    #[cfg(feature = "regtest")]
    fn accept_verified_bip352_blocks(
        session: &mut Session,
        verified: &[&wallet_state::private_worker::VerifiedSilentPaymentBlock],
    ) {
        use wallet_state::inbox::{HistoricalBip352Envelope, ScanEnvelope, seal_for_watch};
        use wallet_state::ledger::{Bip352ScanBlock, Bip352TaprootOutput, Bip352Tweak};

        assert!(!verified.is_empty());
        let status = session.bip352_receive_scan_status().unwrap();
        let book = session.book();
        let anchor = verified[0].wallet_anchor().clone();
        assert!(
            verified
                .iter()
                .all(|block| block.wallet_anchor() == &anchor)
        );
        let first_height = status.next_height;
        let last_height = first_height
            .checked_add(u32::try_from(verified.len() - 1).unwrap())
            .unwrap();
        let batch = Batch {
            window: book.window(),
            generation: book.generation,
            sequence: book.sequence,
            after: anchor.clone(),
            end: anchor.clone(),
            reported_tip: anchor.height,
            time: sync_engine::time(),
            source: Source::Blocks,
            caught_up: false,
            events: Vec::new(),
            replace: false,
            reorg: None,
        };
        let blocks = verified
            .iter()
            .map(|verified| Bip352ScanBlock {
                height: verified.height(),
                block_hash: verified.block_hash().to_owned(),
                tweaks: verified
                    .tweaks()
                    .iter()
                    .map(|tweak| Bip352Tweak {
                        txid: tweak.txid().to_owned(),
                        aggregate_input: tweak.tweak_data().as_bytes().to_vec(),
                        outputs: tweak
                            .taproot_outputs()
                            .iter()
                            .map(|output| Bip352TaprootOutput {
                                vout: output.vout(),
                                value_sats: output.value_sats(),
                                xonly_pubkey: *output.xonly_pubkey(),
                            })
                            .collect(),
                    })
                    .collect(),
                spent: Vec::new(),
            })
            .collect();
        let envelope = ScanEnvelope {
            batch,
            bip352_blocks: blocks,
            historical_bip352: Some(HistoricalBip352Envelope {
                scan_id: status.scan_id,
                generation: book.generation,
                sequence: book.sequence,
                anchor,
                first_height,
                last_height,
            }),
        };
        let bytes = serde_json::to_vec(&envelope).unwrap();
        let wire = seal_for_watch(&session.watch().unwrap(), &bytes).unwrap();
        session.accept(&wire).unwrap();
    }

    #[cfg(feature = "regtest")]
    #[test]
    fn private_scan_records_restores_rescans_and_spends_validated_silent_payment() {
        use private_payments::{
            InputKind, PaymentRequest, SenderInput, create_silent_payment_outputs,
        };

        let sender = wallet_keys::restore_mnemonic(TEST_WORDS, "").unwrap();
        let receiver_words =
            "legal winner thank year wave sausage worth useful legal winner thank yellow";
        let utxo_txid = "42".repeat(32);
        let utxo = wallet_keys::Utxo::new(utxo_txid.clone(), 0, 100_000, 0, 0);
        let mut derivation = sender.account().derivation_path().to_vec();
        derivation.extend([0, 0]);
        let sender_key = sender.derive_secret_path(&derivation).unwrap();
        let txid_wire = chain::Txid::from_display_hex(&utxo_txid).unwrap();
        let mut sender_outpoint = [0; 36];
        sender_outpoint[..32].copy_from_slice(txid_wire.0.as_wire_bytes());
        sender_outpoint[32..].copy_from_slice(&0u32.to_le_bytes());

        let root = tempfile::tempdir().unwrap();
        let mut receiver = Session::create(
            root.path(),
            Creation::Software {
                words: receiver_words,
                passphrase: "",
            },
            TEST_PASSWORD,
        )
        .unwrap();
        let reserved = receiver
            .bip352_reserve_receive_address(TEST_PASSWORD, 0)
            .unwrap();
        let recipient: private_payments::SilentPaymentAddress = reserved.address.parse().unwrap();
        let output = create_silent_payment_outputs(
            vec![SenderInput::new(
                sender_outpoint,
                InputKind::P2wpkh,
                sender_key,
            )],
            &[PaymentRequest::new(recipient.clone(), 50_000)],
        )
        .unwrap();
        let script = recipient.taproot_script_pubkey(output[0].xonly_pubkey);
        let payment_address = wallet_keys::script_pubkey_to_address(&script).unwrap();
        let mut psbt = wallet_keys::create_psbt(
            &sender,
            &[utxo],
            &[wallet_keys::Payment::new(payment_address, 50_000)],
            1,
            0,
        )
        .unwrap();
        let review = wallet_keys::review_psbt_with_account(&psbt, sender.account()).unwrap();
        let approval = wallet_keys::approve_review(&review, true).unwrap();
        wallet_keys::sign_psbt(&sender, &mut psbt, &approval).unwrap();
        let spend_raw = wallet_keys::extract_signed_transaction(&psbt).unwrap();
        let spend = chain::Transaction::parse(&spend_raw).unwrap();
        let prevout_script = sender.account().script_pubkey(0, 0).unwrap();

        let (block, headers, anchor, prevout) = regtest_block_spending_one_p2wpkh_prevout(
            &spend_raw,
            spend.inputs[0].previous_output,
            prevout_script,
            100_000,
        );
        let verified = wallet_state::private_worker::verified_silent_payment_block(
            &block, 1, &headers, &prevout, &anchor,
        )
        .expect("the signed payment block passes active Regtest consensus validation");
        assert_eq!(verified.tweaks().len(), 1);
        assert_eq!(verified.tweaks()[0].txid(), spend.txid.to_string());

        receiver
            .edit(|book| {
                book.source = Source::Blocks;
                book.birthday = 1;
                book.at = anchor.clone();
                book.reported_tip = 1;
                book.last_sync = sync_engine::time();
                book.caught_up = true;
                Ok(())
            })
            .unwrap();
        receiver
            .bip352_start_historical_receive_scan(TEST_PASSWORD, 0, 1, 1)
            .unwrap();
        accept_verified_bip352_block(&mut receiver, &verified);
        assert_eq!(receiver.bip352_receive_receipts().len(), 1);
        let receipt = &receiver.bip352_receive_receipts()[0];
        assert_eq!(receipt.txid(), spend.txid.to_string());
        let expected_vout = verified.tweaks()[0]
            .taproot_outputs()
            .iter()
            .find(|candidate| {
                candidate.value_sats() == 50_000
                    && candidate.xonly_pubkey() == &output[0].xonly_pubkey
            })
            .expect("verified block contains the requested silent-payment output")
            .vout();
        assert_eq!(receipt.vout(), expected_vout);
        assert_eq!(receipt.value_sats(), 50_000);
        let received_vout = receipt.vout();
        assert_eq!(receiver.book().balance().unwrap(), 50_000);
        assert!(receiver.bip352_receive_scan_status().unwrap().complete);

        drop(receiver);
        let mut restored = Session::open(root.path(), TEST_PASSWORD).unwrap();
        assert_eq!(restored.bip352_receive_receipts().len(), 1);
        restored
            .bip352_start_historical_receive_scan(TEST_PASSWORD, 0, 1, 1)
            .unwrap();
        accept_verified_bip352_block(&mut restored, &verified);
        assert_eq!(restored.bip352_receive_receipts().len(), 1);
        assert_eq!(restored.book().balance().unwrap(), 50_000);
        restored
            .bip352_resume_receive_scan(TEST_PASSWORD, 0)
            .unwrap();

        let destination = sender.account().address(0, 1).unwrap();
        let outpoint = format!("{}:{received_vout}", spend.txid);
        let prepared = restored
            .bip352_prepare_received_spend(
                &[outpoint],
                &[wallet_keys::Payment::new(destination, 10_000)],
                1,
                0,
                sync_engine::time(),
            )
            .unwrap();
        let reviewed = Session::draft_id(&prepared.psbt).unwrap();
        let signed = restored
            .bip352_sign_received_spend(
                &prepared.psbt,
                reviewed,
                TEST_PASSWORD,
                sync_engine::time(),
            )
            .unwrap();
        wallet_keys::verify_psbt_signatures(&signed).unwrap();
        assert!(signed.is_finalized());
    }

    #[cfg(feature = "regtest")]
    #[test]
    fn private_scan_reorg_rolls_back_old_receipt_and_credits_replacement_block() {
        use private_payments::{
            InputKind, PaymentRequest, SenderInput, create_silent_payment_outputs,
        };

        let sender = wallet_keys::restore_mnemonic(TEST_WORDS, "").unwrap();
        let receiver_words =
            "legal winner thank year wave sausage worth useful legal winner thank yellow";
        let root = tempfile::tempdir().unwrap();
        let mut receiver = Session::create(
            root.path(),
            Creation::Software {
                words: receiver_words,
                passphrase: "",
            },
            TEST_PASSWORD,
        )
        .unwrap();
        let reserved = receiver
            .bip352_reserve_receive_address(TEST_PASSWORD, 0)
            .unwrap();
        let recipient: private_payments::SilentPaymentAddress = reserved.address.parse().unwrap();

        let utxo_txid = "42".repeat(32);
        let mut derivation = sender.account().derivation_path().to_vec();
        derivation.extend([0, 0]);
        let txid_wire = chain::Txid::from_display_hex(&utxo_txid).unwrap();
        let mut sender_outpoint = [0; 36];
        sender_outpoint[..32].copy_from_slice(txid_wire.0.as_wire_bytes());
        sender_outpoint[32..].copy_from_slice(&0u32.to_le_bytes());
        let sign_payment = |amount_sats| {
            let sender_key = sender.derive_secret_path(&derivation).unwrap();
            let output = create_silent_payment_outputs(
                vec![SenderInput::new(
                    sender_outpoint,
                    InputKind::P2wpkh,
                    sender_key,
                )],
                &[PaymentRequest::new(recipient.clone(), amount_sats)],
            )
            .unwrap();
            let script = recipient.taproot_script_pubkey(output[0].xonly_pubkey);
            let address = wallet_keys::script_pubkey_to_address(&script).unwrap();
            let utxo = wallet_keys::Utxo::new(utxo_txid.clone(), 0, 100_000, 0, 0);
            let mut psbt = wallet_keys::create_psbt(
                &sender,
                &[utxo],
                &[wallet_keys::Payment::new(address, amount_sats)],
                1,
                0,
            )
            .unwrap();
            let review = wallet_keys::review_psbt_with_account(&psbt, sender.account()).unwrap();
            let approval = wallet_keys::approve_review(&review, true).unwrap();
            wallet_keys::sign_psbt(&sender, &mut psbt, &approval).unwrap();
            wallet_keys::extract_signed_transaction(&psbt).unwrap()
        };

        let original_spend_raw = sign_payment(50_000);
        let original_spend = chain::Transaction::parse(&original_spend_raw).unwrap();
        let prevout_script = sender.account().script_pubkey(0, 0).unwrap();
        let (original_block, original_headers, original_anchor, original_prevout) =
            regtest_block_spending_one_p2wpkh_prevout(
                &original_spend_raw,
                original_spend.inputs[0].previous_output,
                prevout_script.clone(),
                100_000,
            );
        let original_verified = wallet_state::private_worker::verified_silent_payment_block(
            &original_block,
            1,
            &original_headers,
            &original_prevout,
            &original_anchor,
        )
        .expect("original signed payment is consensus-validated on Regtest");

        receiver
            .edit(|book| {
                book.source = Source::Blocks;
                book.birthday = 1;
                book.at = original_anchor.clone();
                book.reported_tip = original_anchor.height;
                book.last_sync = sync_engine::time();
                book.caught_up = true;
                Ok(())
            })
            .unwrap();
        receiver
            .bip352_start_historical_receive_scan(TEST_PASSWORD, 0, 1, 1)
            .unwrap();
        accept_verified_bip352_block(&mut receiver, &original_verified);
        assert_eq!(receiver.bip352_receive_receipts().len(), 1);
        assert_eq!(
            receiver.bip352_receive_receipts()[0].txid(),
            original_spend.txid.to_string()
        );
        assert_eq!(
            receiver.bip352_receive_receipts()[0].state(),
            wallet_state::ledger::private::Bip352ReceiptState::Verified
        );
        assert_eq!(receiver.bip352_receive_receipts()[0].value_sats(), 50_000);
        assert_eq!(receiver.book().balance().unwrap(), 50_000);

        let replacement_spend_raw = sign_payment(40_000);
        let replacement_spend = chain::Transaction::parse(&replacement_spend_raw).unwrap();
        assert_ne!(replacement_spend.txid, original_spend.txid);
        let (replacement_block, mut replacement_candidate, _, replacement_prevout) =
            regtest_block_spending_one_p2wpkh_prevout(
                &replacement_spend_raw,
                replacement_spend.inputs[0].previous_output,
                prevout_script,
                100_000,
            );
        let empty_block = append_regtest_coinbase_only_block(&mut replacement_candidate);
        let replacement_anchor = Anchor {
            height: replacement_candidate.tip().height,
            hash: replacement_candidate.tip().hash.to_string(),
        };
        let mut selected_headers = original_headers.clone();
        assert!(
            selected_headers
                .adopt_if_more_work(replacement_candidate)
                .unwrap()
        );
        let replacement_verified = wallet_state::private_worker::verified_silent_payment_block(
            &replacement_block,
            1,
            &selected_headers,
            &replacement_prevout,
            &replacement_anchor,
        )
        .expect("replacement payment block is bound to the selected higher-work branch");
        let empty_verified = wallet_state::private_worker::verified_silent_payment_block(
            &empty_block,
            2,
            &selected_headers,
            &replacement_prevout,
            &replacement_anchor,
        )
        .expect("replacement branch's empty height-two block is consensus-validated");
        assert!(empty_verified.tweaks().is_empty());

        let old_anchor = receiver.book().at.clone();
        let book = receiver.book();
        let reorg = Batch {
            window: book.window(),
            generation: book.generation,
            sequence: book.sequence,
            after: old_anchor.clone(),
            end: replacement_anchor.clone(),
            reported_tip: replacement_anchor.height,
            time: sync_engine::time(),
            source: Source::Blocks,
            caught_up: true,
            events: Vec::new(),
            replace: true,
            reorg: Some(wallet_state::ledger::ReorgTransition {
                fork: Anchor::genesis(),
                old_tip: old_anchor,
                existing_at_fork: std::collections::BTreeSet::new(),
            }),
        };
        let reorg_envelope = ScanEnvelope {
            batch: reorg,
            bip352_blocks: Vec::new(),
            historical_bip352: None,
        };
        let wire = seal_for_watch(
            &receiver.watch().unwrap(),
            &serde_json::to_vec(&reorg_envelope).unwrap(),
        )
        .unwrap();
        receiver.accept(&wire).unwrap();
        assert_eq!(receiver.book().at, replacement_anchor);
        assert!(receiver.bip352_receive_receipts().is_empty());
        assert_eq!(receiver.book().balance().unwrap(), 0);
        let rewound = receiver.bip352_receive_scan_status().unwrap();
        assert_eq!(rewound.next_height, 1);
        assert!(!rewound.complete);

        accept_verified_bip352_block(&mut receiver, &replacement_verified);
        assert_eq!(receiver.bip352_receive_receipts().len(), 1);
        let replacement_receipt = &receiver.bip352_receive_receipts()[0];
        assert_eq!(
            replacement_receipt.txid(),
            replacement_spend.txid.to_string()
        );
        assert_eq!(replacement_receipt.value_sats(), 40_000);
        assert_eq!(
            replacement_receipt.block_hash(),
            replacement_block.hash().to_string()
        );
        assert!(receiver.bip352_receive_scan_status().unwrap().complete);
        assert_eq!(receiver.book().balance().unwrap(), 0);

        receiver
            .bip352_start_historical_receive_scan(TEST_PASSWORD, 0, 1, 2)
            .unwrap();
        assert_eq!(receiver.book().balance().unwrap(), 0);
        accept_verified_bip352_blocks(&mut receiver, &[&replacement_verified, &empty_verified]);
        assert_eq!(receiver.bip352_receive_receipts().len(), 1);
        assert_eq!(receiver.bip352_receive_receipts()[0].value_sats(), 40_000);
        assert_eq!(receiver.book().balance().unwrap(), 40_000);
        assert!(receiver.bip352_receive_scan_status().unwrap().complete);
    }
}
