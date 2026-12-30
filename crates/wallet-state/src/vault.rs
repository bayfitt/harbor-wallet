use crate::{Batch, Book, Error, Result, Watch, files, inbox, ledger::CoinSource};
use chacha20poly1305::{
    XChaCha20Poly1305, XNonce,
    aead::{Aead, KeyInit, Payload},
};
use private_payments::SilentPaymentWatchOnlyScanner;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    collections::BTreeMap,
    fs::File,
    io::Read,
    path::{Path, PathBuf},
};
use wallet_keys::{
    Account, MAX_WALLET_PASSWORD_BYTES, Payment, Psbt, SigningWallet, TaprootSigningInput,
    TaprootUtxo,
};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

#[path = "towers.rs"]
pub mod towers;

const MAGIC: &[u8; 8] = &harbor_net::file_magic(*b"HBR4WLT1", 3);
const MAX_WALLET: usize = 32 * 1024 * 1024;
const MAX_WRAPPED: usize = 32 * 1024;
const WALLET_FILE: &str = "harbor.wallet";
const MAX_FEE: u64 = 100_000;
const RBF_INCREMENTAL_RELAY_FEE_SAT_PER_KVB: u64 = 1_000;
const PASSWORD_GRANT_HEADER_LEN: usize = 38;

fn is_password_grant(grant: &[u8]) -> bool {
    (PASSWORD_GRANT_HEADER_LEN..=PASSWORD_GRANT_HEADER_LEN + MAX_WALLET_PASSWORD_BYTES)
        .contains(&grant.len())
        && grant.starts_with(b"HBP1")
}

fn map_taproot_payment_error(error: payment_engine::PaymentEngineError) -> Error {
    match error {
        payment_engine::PaymentEngineError::Wallet(error) => Error::Wallet(error),
        _ => Error::Mismatch,
    }
}

fn validate_review_policy(review: &wallet_keys::PsbtReview) -> Result<()> {
    if !review.warnings.is_empty()
        || review
            .outputs
            .iter()
            .any(|output| output.change_candidate && !output.change_verified)
    {
        return Err(Error::Mismatch);
    }
    if wallet_policy::available_change(
        review.input_total_sats,
        review.output_total_sats,
        review.fee_sats,
        MAX_FEE,
    ) != Some(0)
        || review.fee_sats > review.estimated_vbytes.saturating_mul(1000)
    {
        return Err(Error::Amount);
    }
    Ok(())
}

fn validate_bip352_receipt_input(book: &Book, input: &TaprootUtxo) -> Result<()> {
    let key = format!("{}:{}", input.txid, input.vout);
    let coin = book.coins.get(&key).ok_or(Error::Spend)?;
    if !book.eligible_bip352(coin) || coin.as_taproot_input().as_ref() != Some(input) {
        return Err(Error::Spend);
    }
    let CoinSource::Bip352Taproot {
        account,
        output_xonly_pubkey,
    } = &coin.source
    else {
        return Err(Error::Spend);
    };
    let receipt = book
        .private
        .bip352_receipts()
        .iter()
        .find(|receipt| receipt.txid() == input.txid.as_str() && receipt.vout() == input.vout)
        .ok_or(Error::Mismatch)?;
    if receipt.account() != *account
        || receipt.state() != crate::ledger::private::Bip352ReceiptState::Verified
        || receipt.height() != coin.height
        || receipt.value_sats() != coin.value
        || receipt.output_xonly_pubkey() != output_xonly_pubkey
    {
        return Err(Error::Mismatch);
    }
    Ok(())
}

fn expected_bip352_scan_range(
    status: Option<&crate::ledger::private::Bip352ScanStatus>,
    batch: &Batch,
) -> Result<Option<(u32, u32)>> {
    let Some(status) = status else {
        return Ok(None);
    };
    if status.historical {
        // Historical blocks use a separate envelope whose no-op batch does
        // not advance the canonical chain cursor.
        return Ok(None);
    }
    if status.from_height == 0
        || status.through_height < status.from_height
        || status.next_height < status.from_height
        || status.next_height > status.through_height.saturating_add(1)
    {
        return Err(Error::Mismatch);
    }
    if batch.reorg.is_none() {
        let first_batch_height = batch.after.height.checked_add(1).ok_or(Error::Mismatch)?;
        if status.next_height < first_batch_height {
            return Err(Error::Unsupported);
        }
    }
    let last = status.through_height.min(batch.end.height);
    Ok((status.next_height <= last).then_some((status.next_height, last)))
}

#[derive(Clone, Copy)]
pub enum Creation<'a> {
    Software {
        words: &'a str,
        passphrase: &'a str,
    },
    SoftwareAt {
        words: &'a str,
        passphrase: &'a str,
        account_index: u32,
    },
    Electrum {
        words: &'a str,
        passphrase: &'a str,
    },
    Watch {
        descriptor_or_tpub: &'a str,
    },
}

#[derive(Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
struct Secret {
    metadata: [u8; 32],
    inbox: [u8; 32],
    #[serde(default)]
    tower_key: Option<[u8; 32]>,
    words: String,
    passphrase: String,
    #[serde(default)]
    electrum: bool,
    #[serde(default)]
    account_index: u32,
}
impl Secret {
    fn decrypt(wrapped: &[u8], password: &str) -> Result<Self> {
        if password.len() > MAX_WALLET_PASSWORD_BYTES {
            return Err(Error::Unlock);
        }
        let bytes = wallet_keys::decrypt_secret(wrapped, password).map_err(|_| Error::Unlock)?;
        serde_json::from_slice(&bytes).map_err(|_| Error::Corrupt)
    }
    fn signer(&self) -> Result<SigningWallet> {
        if self.words.is_empty() {
            return Err(Error::WatchOnly);
        }
        if self.electrum {
            return Ok(wallet_keys::restore_electrum_mnemonic(
                &self.words,
                &self.passphrase,
            )?);
        }
        let signer = wallet_keys::restore_mnemonic(&self.words, &self.passphrase)?;
        Ok(signer.account_at(self.account_index)?)
    }
}

pub(crate) fn random<const N: usize>() -> Result<[u8; N]> {
    let mut data = [0; N];
    getrandom::fill(&mut data).map_err(|_| Error::Entropy)?;
    Ok(data)
}

/// Only metadata and incoming data keys remain while the UI is unlocked.
/// Decrypting the spending seed again requires a separate password prompt.
pub struct Session {
    root: PathBuf,
    _lock: File,
    wrapped: Vec<u8>,
    key: Zeroizing<[u8; 32]>,
    inbox_seed: Zeroizing<[u8; 32]>,
    account: Account,
    book: Book,
    /// A scan-only key is retained only after the user explicitly starts or
    /// resumes BIP352 scanning with the wallet password. It never enters a
    /// worker plan or serialized wallet state.
    pub(crate) bip352_scanner: Option<(u32, SilentPaymentWatchOnlyScanner)>,
    /// Server-verified challenges are short-lived and deliberately remain
    /// session-only; unlocking again requires a fresh signed challenge.
    pub(crate) verified_tower_challenges: BTreeMap<[u8; 32], towers::VerifiedChallenge>,
}
impl Session {
    pub fn exists(root: &Path) -> bool {
        root.join(WALLET_FILE).exists()
    }
    pub(crate) fn validate_wallet_header(root: &Path) -> Result<()> {
        let mut file = File::open(root.join(WALLET_FILE))?;
        let length = file.metadata()?.len();
        if length < 52 {
            return Err(Error::Corrupt);
        }
        if length > MAX_WALLET as u64 {
            return Err(Error::Size);
        }
        let mut header = [0u8; 12];
        file.read_exact(&mut header).map_err(|error| {
            if error.kind() == std::io::ErrorKind::UnexpectedEof {
                Error::Corrupt
            } else {
                Error::Storage(error)
            }
        })?;
        if &header[..8] != MAGIC {
            return Err(Error::Corrupt);
        }
        let wrapped = u32::from_le_bytes(header[8..12].try_into().unwrap()) as usize;
        if wrapped > MAX_WRAPPED || wrapped + 52 > length as usize {
            return Err(Error::Corrupt);
        }
        Ok(())
    }
    fn writer(root: &Path) -> Result<File> {
        std::fs::create_dir_all(root)?;
        files::exclusive(&root.join("unlock.lck"))
    }
    pub fn create(root: &Path, kind: Creation<'_>, password: &str) -> Result<Self> {
        if crate::EXTERNAL_MAINNET_SIGNER_ONLY && !matches!(kind, Creation::Watch { .. }) {
            return Err(Error::ExternalSignerRequired);
        }
        if password.chars().count() < 12 || password.len() > MAX_WALLET_PASSWORD_BYTES {
            return Err(Error::Password);
        }
        let guard = Self::writer(root)?;
        if Self::exists(root) {
            return Err(Error::Exists);
        }
        let mut secret = Secret {
            metadata: random()?,
            inbox: random()?,
            tower_key: Some(random()?),
            words: String::new(),
            passphrase: String::new(),
            electrum: matches!(kind, Creation::Electrum { .. }),
            account_index: match kind {
                Creation::SoftwareAt { account_index, .. } => account_index,
                _ => 0,
            },
        };
        let account = match kind {
            Creation::Software { words, passphrase }
            | Creation::SoftwareAt {
                words, passphrase, ..
            }
            | Creation::Electrum { words, passphrase } => {
                if words.len() > 1024 || passphrase.len() > 512 {
                    return Err(Error::Size);
                }
                secret.words = words.split_whitespace().collect::<Vec<_>>().join(" ");
                secret.passphrase = passphrase.to_owned();
                secret.signer()?.account().clone()
            }
            Creation::Watch { descriptor_or_tpub } => {
                let value = descriptor_or_tpub.trim();
                if value.len() > 2048 {
                    return Err(Error::Size);
                }
                if value.starts_with(harbor_net::XPUB_TEXT) {
                    Account::from_tpub(value)?
                } else {
                    Account::from_descriptor(value)?
                }
            }
        };
        let book = Book::new(&account, !secret.words.is_empty())?;
        let plain = Zeroizing::new(serde_json::to_vec(&secret).map_err(|_| Error::Corrupt)?);
        let wrapped = wallet_keys::encrypt_secret(&plain, password)?;
        let session = Self {
            root: root.into(),
            _lock: guard,
            wrapped,
            key: Zeroizing::new(secret.metadata),
            inbox_seed: Zeroizing::new(secret.inbox),
            account,
            book,
            bip352_scanner: None,
            verified_tower_challenges: BTreeMap::new(),
        };
        session.write(&session.book, false)?;
        Ok(session)
    }
    pub fn open(root: &Path, password: &str) -> Result<Self> {
        Self::read_session(root, Some(password), None)
    }

    /// Material sealed by an Android Keystore per-use biometric key. This
    /// contains neither the password nor the key that decrypts the seed.
    /// Grant version, encrypted-secret fingerprint, view key, inbox key.
    pub fn view_grant(&self, password: &str) -> Result<Zeroizing<Vec<u8>>> {
        let secret = Secret::decrypt(&self.wrapped, password)?;
        let mut grant = Zeroizing::new(Vec::with_capacity(100));
        grant.extend(b"HBV1");
        grant.extend(Sha256::digest(&self.wrapped));
        grant.extend(secret.metadata);
        grant.extend(secret.inbox);
        Ok(grant)
    }
    /// Material sealed by an Android Keystore per-use user-authentication key.
    /// This is a password credential vault: the wallet password is only
    /// released to the app after Android authenticates the user. It is never
    /// persisted in plaintext by Harbor.
    pub fn wallet_password_grant(&self, password: &str) -> Result<Zeroizing<Vec<u8>>> {
        Secret::decrypt(&self.wrapped, password)?;
        let password_bytes = password.as_bytes();
        if password_bytes.is_empty() || password_bytes.len() > MAX_WALLET_PASSWORD_BYTES {
            return Err(Error::Password);
        }
        let size = u16::try_from(password_bytes.len()).map_err(|_| Error::Password)?;
        let mut grant = Zeroizing::new(Vec::with_capacity(
            PASSWORD_GRANT_HEADER_LEN + password_bytes.len(),
        ));
        grant.extend(b"HBP1");
        grant.extend(Sha256::digest(&self.wrapped));
        grant.extend(size.to_le_bytes());
        grant.extend(password_bytes);
        Ok(grant)
    }
    /// Recover a wallet password from an authenticated grant, but only for
    /// this exact encrypted wallet. Callers must immediately consume and drop
    /// the returned zeroizing value.
    pub fn password_from_grant(&self, grant: &[u8]) -> Result<Zeroizing<String>> {
        Self::decode_password_grant(&self.wrapped, grant)
    }
    /// Open a wallet from an Android-authenticated password grant. Legacy
    /// view-only grants remain supported for installations upgrading from the
    /// earlier alpha.
    pub fn open_grant(root: &Path, grant: &[u8]) -> Result<Self> {
        let view = grant.len() == 100 && grant.starts_with(b"HBV1");
        let password = is_password_grant(grant);
        if view || password {
            return Self::read_session(root, None, Some(grant));
        }
        Err(Error::Unlock)
    }
    fn decode_password_grant(wrapped: &[u8], grant: &[u8]) -> Result<Zeroizing<String>> {
        if !is_password_grant(grant) {
            return Err(Error::Unlock);
        }
        if grant[4..36] != Sha256::digest(wrapped)[..] {
            return Err(Error::Unlock);
        }
        let size = u16::from_le_bytes(grant[36..38].try_into().unwrap()) as usize;
        if size == 0
            || size > MAX_WALLET_PASSWORD_BYTES
            || grant.len() != PASSWORD_GRANT_HEADER_LEN + size
        {
            return Err(Error::Unlock);
        }
        let password = std::str::from_utf8(&grant[38..]).map_err(|_| Error::Unlock)?;
        Secret::decrypt(wrapped, password)?;
        Ok(Zeroizing::new(password.to_owned()))
    }
    pub fn open_view(root: &Path, grant: &[u8]) -> Result<Self> {
        Self::read_session(root, None, Some(grant))
    }
    fn read_session(root: &Path, password: Option<&str>, grant: Option<&[u8]>) -> Result<Self> {
        let guard = Self::writer(root)?;
        let data = files::read(&root.join(WALLET_FILE), MAX_WALLET)?;
        if data.len() < 52 || &data[..8] != MAGIC {
            return Err(Error::Corrupt);
        }
        let n = u32::from_le_bytes(data[8..12].try_into().unwrap()) as usize;
        if n > MAX_WRAPPED || n + 52 > data.len() {
            return Err(Error::Corrupt);
        }
        let wrapped = data[12..12 + n].to_vec();
        let (secret, password_authenticated) = match (password, grant) {
            (Some(password), None) => (Secret::decrypt(&wrapped, password)?, true),
            (None, Some(bytes)) if is_password_grant(bytes) => {
                let password = Self::decode_password_grant(&wrapped, bytes)?;
                (Secret::decrypt(&wrapped, &password)?, true)
            }
            (None, Some(bytes))
                if bytes.len() == 100
                    && bytes.starts_with(b"HBV1")
                    && bytes[4..36] == Sha256::digest(&wrapped)[..] =>
            {
                (
                    Secret {
                        metadata: bytes[36..68].try_into().unwrap(),
                        inbox: bytes[68..100].try_into().unwrap(),
                        tower_key: None,
                        electrum: false,
                        account_index: 0,
                        words: String::new(),
                        passphrase: String::new(),
                    },
                    false,
                )
            }
            _ => return Err(Error::Unlock),
        };
        let (head, body) = data.split_at(12 + n);
        let cipher =
            XChaCha20Poly1305::new_from_slice(&secret.metadata).map_err(|_| Error::Corrupt)?;
        let nonce = XNonce::try_from(&body[..24]).map_err(|_| Error::Corrupt)?;
        let plain = Zeroizing::new(
            cipher
                .decrypt(
                    &nonce,
                    Payload {
                        msg: &body[24..],
                        aad: head,
                    },
                )
                .map_err(|_| Error::Corrupt)?,
        );
        let book: Book = serde_json::from_slice(&plain).map_err(|_| Error::Corrupt)?;
        if crate::EXTERNAL_MAINNET_SIGNER_ONLY && book.local {
            return Err(Error::ExternalSignerRequired);
        }
        book.private.validate_for_anchor(&book.at)?;
        let account = Account::from_descriptor(&book.descriptor)?;
        if password_authenticated
            && (book.local == secret.words.is_empty()
                || (book.local && secret.signer()?.account().descriptor(0)? != book.descriptor))
        {
            return Err(Error::Mismatch);
        }
        Ok(Self {
            root: root.into(),
            _lock: guard,
            wrapped,
            key: Zeroizing::new(secret.metadata),
            inbox_seed: Zeroizing::new(secret.inbox),
            account,
            book,
            bip352_scanner: None,
            verified_tower_challenges: BTreeMap::new(),
        })
    }
    fn write(&self, book: &Book, replace: bool) -> Result<()> {
        if book.descriptor != self.account.descriptor(0)?
            || book.local != self.book.local
            || self.wrapped.len() > MAX_WRAPPED
        {
            return Err(Error::Mismatch);
        }
        book.private.validate_for_anchor(&book.at)?;
        let plain = Zeroizing::new(serde_json::to_vec(book).map_err(|_| Error::Corrupt)?);
        let mut wire = Vec::new();
        wire.extend(MAGIC);
        wire.extend((self.wrapped.len() as u32).to_le_bytes());
        wire.extend(&self.wrapped);
        let nonce = XNonce::from(random::<24>()?);
        let cipher =
            XChaCha20Poly1305::new_from_slice(self.key.as_ref()).map_err(|_| Error::Corrupt)?;
        let sealed = cipher
            .encrypt(
                &nonce,
                Payload {
                    msg: &plain,
                    aad: &wire,
                },
            )
            .map_err(|_| Error::Corrupt)?;
        if wire.len() + 24 + sealed.len() > MAX_WALLET {
            return Err(Error::Size);
        }
        wire.extend(nonce);
        wire.extend(sealed);
        files::atomic(&self.root.join(WALLET_FILE), &wire, replace)
    }
    pub fn electrum_seed(&self) -> bool {
        self.account.derivation_path() == [0x80000000]
    }
    pub fn account(&self) -> &Account {
        &self.account
    }

    /// Reopens the signing seed only for an explicitly authorized private-payment operation.
    pub(crate) fn private_signer(&self, password: &str) -> Result<SigningWallet> {
        if crate::EXTERNAL_MAINNET_SIGNER_ONLY {
            return Err(Error::ExternalSignerRequired);
        }
        let secret = Secret::decrypt(&self.wrapped, password)?;
        let signer = secret.signer()?;
        if signer.account().descriptor(0)? != self.book.descriptor {
            return Err(Error::Mismatch);
        }
        Ok(signer)
    }

    /// Signs an already reviewed BIP322 simple message for an owned account path.
    ///
    /// The exact address and message must have been bound into `approval` by the UI. The seed is
    /// decrypted only here, after password validation, and never leaves this wallet-state layer.
    pub fn sign_bip322_message(
        &self,
        address: &str,
        branch: u32,
        index: u32,
        message: &[u8],
        approval: &wallet_keys::MessageApproval,
        password: &str,
    ) -> Result<String> {
        if crate::EXTERNAL_MAINNET_SIGNER_ONLY {
            return Err(Error::ExternalSignerRequired);
        }
        if !self.book.local {
            return Err(Error::WatchOnly);
        }
        if self.account.address(branch, index)? != address {
            return Err(Error::Mismatch);
        }
        let signer = self.private_signer(password)?;
        if signer.address(branch, index)? != address {
            return Err(Error::Mismatch);
        }
        Ok(wallet_keys::sign_bip322_simple(
            &signer, branch, index, message, approval,
        )?)
    }

    pub fn book(&self) -> &Book {
        &self.book
    }
    pub fn root(&self) -> &Path {
        &self.root
    }
    pub fn edit<T>(&mut self, change: impl FnOnce(&mut Book) -> Result<T>) -> Result<T> {
        let mut candidate = self.book.clone();
        let response = change(&mut candidate)?;
        self.write(&candidate, true)?;
        self.book = candidate;
        Ok(response)
    }
    pub fn watch(&self) -> Result<Watch> {
        let mut watch = self
            .book
            .watch(&self.account, inbox::public(&self.inbox_seed))?;
        watch.recipient_version = 2;
        watch.recipient_xwing = Some(inbox::public_xwing(&self.inbox_seed)?);
        if self.bip352_scanner.is_none() {
            watch.bip352_scan = None;
        }
        Ok(watch)
    }
    pub fn accept(&mut self, wire: &[u8]) -> Result<()> {
        let plain = inbox::open(&self.inbox_seed, wire)?;
        let (batch, bip352_blocks, historical_bip352) =
            match serde_json::from_slice::<inbox::ScanEnvelope>(&plain) {
                Ok(envelope) => (
                    envelope.batch,
                    envelope.bip352_blocks,
                    envelope.historical_bip352,
                ),
                Err(_) => (
                    serde_json::from_slice::<Batch>(&plain).map_err(|_| Error::Corrupt)?,
                    Vec::new(),
                    None,
                ),
            };

        if let Some(binding) = historical_bip352 {
            return self.accept_historical_bip352(batch, binding, &bip352_blocks);
        }

        let current_scan = self.book.private.bip352_scan_status();
        let mut candidate = self.book.applied(&self.account, &batch)?;
        // Reorg application rewinds the private cursor to the first authorized
        // replacement-branch block. Validate the envelope against that
        // candidate cursor, not the old-chain cursor.
        let candidate_scan = candidate.private.bip352_scan_status();
        let expected_range = expected_bip352_scan_range(candidate_scan.as_ref(), &batch)?;
        let scan_active_before = current_scan.as_ref().is_some_and(|status| !status.complete);
        let scan_active_after = candidate_scan
            .as_ref()
            .is_some_and(|status| !status.complete);
        if (scan_active_before || scan_active_after)
            && !matches!(
                batch.source,
                crate::Source::Blocks | crate::Source::BlockApi
            )
        {
            return Err(Error::Unsupported);
        }
        let expected_scan_blocks = if let Some((first, last)) = expected_range {
            usize::try_from(last - first + 1).map_err(|_| Error::Size)?
        } else {
            0
        };
        if bip352_blocks.len() != expected_scan_blocks {
            return Err(Error::Stale);
        }
        if let Some((first, last)) = expected_range {
            for (offset, block) in bip352_blocks.iter().enumerate() {
                let expected_height = first
                    .checked_add(u32::try_from(offset).map_err(|_| Error::Size)?)
                    .ok_or(Error::Size)?;
                if block.height != expected_height || block.height > last {
                    return Err(Error::Stale);
                }
            }
            if self.bip352_scanner.is_none() {
                return Err(Error::Consent);
            }
            let (account, scanner) = self.bip352_scanner.as_ref().ok_or(Error::Consent)?;
            candidate.private.scan_authenticated_bip352_blocks(
                *account,
                &batch.end,
                scanner,
                &bip352_blocks,
            )?;
            for block in &bip352_blocks {
                candidate.apply_bip352_scan_block(block)?;
            }
        }
        self.write(&candidate, true)?;
        self.book = candidate;
        if batch.reorg.is_none()
            && self
                .book
                .private
                .bip352_scan_status()
                .is_some_and(|status| status.complete && !status.historical)
        {
            self.bip352_scanner = None;
        }
        Ok(())
    }

    fn accept_historical_bip352(
        &mut self,
        batch: Batch,
        binding: inbox::HistoricalBip352Envelope,
        blocks: &[crate::ledger::Bip352ScanBlock],
    ) -> Result<()> {
        let anchor = &self.book.at;
        let status = self
            .book
            .private
            .bip352_scan_status()
            .ok_or(Error::Mismatch)?;
        let range_len = binding
            .last_height
            .checked_sub(binding.first_height)
            .and_then(|span| span.checked_add(1))
            .ok_or(Error::Mismatch)?;
        if !status.historical
            || status.complete
            || status.scan_id != binding.scan_id
            || binding.generation != self.book.generation
            || binding.generation != batch.generation
            || binding.sequence != self.book.sequence
            || binding.sequence != batch.sequence
            || binding.anchor != *anchor
            || batch.after != *anchor
            || batch.end != *anchor
            || batch.source != self.book.source
            || !matches!(
                batch.source,
                crate::Source::Blocks | crate::Source::BlockApi
            )
            || batch.reported_tip != anchor.height
            || batch.caught_up
            || batch.window != self.book.window()
            || !batch.events.is_empty()
            || batch.replace
            || batch.reorg.is_some()
            || binding.first_height != status.next_height
            || binding.first_height == 0
            || binding.last_height > status.through_height
            || binding.last_height > status.chunk_through_height
            || binding.last_height > anchor.height
            || range_len > crate::ledger::private::BIP352_SCAN_MAX_BLOCKS
            || usize::try_from(range_len).map_err(|_| Error::Size)? != blocks.len()
            || blocks.iter().enumerate().any(|(offset, block)| {
                u32::try_from(offset)
                    .ok()
                    .and_then(|offset| binding.first_height.checked_add(offset))
                    != Some(block.height)
                    || block.height > binding.last_height
            })
        {
            return Err(Error::Stale);
        }

        let (account, scanner) = self.bip352_scanner.as_ref().ok_or(Error::Consent)?;
        if self.book.private.bip352_scan_account() != Some(*account) {
            return Err(Error::Mismatch);
        }
        let mut candidate = self.book.clone();
        candidate.private.scan_authenticated_bip352_blocks(
            *account,
            &binding.anchor,
            scanner,
            blocks,
        )?;
        for block in blocks {
            candidate.apply_bip352_scan_block(block)?;
        }
        // Consume this exact worker sequence while leaving the canonical chain
        // anchor, sync timestamp and reported-tip state untouched.
        candidate.sequence = candidate.sequence.checked_add(1).ok_or(Error::Size)?;
        self.write(&candidate, true)?;
        self.book = candidate;
        Ok(())
    }
    pub fn encrypted_backup(&self) -> Result<Vec<u8>> {
        files::read(&self.root.join(WALLET_FILE), MAX_WALLET)
    }
    pub fn import_backup(root: &Path, wire: &[u8], password: &str) -> Result<Self> {
        if wire.len() > MAX_WALLET {
            return Err(Error::Size);
        }
        let guard = Self::writer(root)?;
        if Self::exists(root) {
            return Err(Error::Exists);
        }
        let temp = root.join(format!(".restore-{}", hex::encode(random::<16>()?)));
        std::fs::create_dir(&temp)?;
        let attempt = (|| -> Result<()> {
            files::atomic(&temp.join(WALLET_FILE), wire, false)?;
            let mut session = Self::open(&temp, password)?;
            // Yesterday's balance is not evidence of current spendability.
            session.edit(|b| {
                for link in &mut b.towers {
                    link.pending = None;
                    link.verified_at = 0;
                }
                b.reset(b.source, None)
            })?;
            files::atomic(&root.join(WALLET_FILE), &session.encrypted_backup()?, false)
        })();
        let _ = std::fs::remove_dir_all(&temp);
        attempt?;
        drop(guard);
        Self::open(root, password)
    }
    pub fn pin(&mut self, bytes: &[u8], key: &str, now: u64) -> Result<()> {
        if self
            .book
            .trust
            .as_ref()
            .is_some_and(|tp| !tp.key.eq_ignore_ascii_case(key.trim()))
        {
            return Err(Error::Mismatch);
        }
        let floor =
            (self.book.at.height > 0).then_some((self.book.at.height, self.book.at.digest()?));
        let cp = bootstrap::verify(bytes, &bootstrap::parse_public(key)?, now, floor)?;
        let trust = crate::Track {
            key: cp.signer(),
            base: crate::Anchor {
                height: cp.height(),
                hash: cp.tip().to_string(),
            },
            accepted_id: cp.id(),
            includes_coins: cp.commitments().coins.is_some(),
        };
        files::atomic(
            &self.root.join(format!("{}.hbr", hex::encode(cp.id()))),
            bytes,
            true,
        )?;
        self.edit(|book| book.reset(book.source, Some(trust)))
    }
    /// Audit every PSBT input against the actual local outpoint ledger. No
    /// remote amount, keypath hint, or "change" label is authoritative.
    pub fn draft_id(psbt: &Psbt) -> Result<[u8; 32]> {
        Ok(Sha256::digest(psbt.serialize()?).into())
    }
    pub fn validate_spend(&self, psbt: &Psbt, now: u64) -> Result<()> {
        self.validate_spend_with_reservation(psbt, now, None)
    }
    /// Validate a fee replacement against its exact predecessor PSBT while
    /// allowing inputs reserved by that transaction. Ordered input details,
    /// sequences, and account derivations must match. Non-change outputs and
    /// the verified change position are preserved, and the fee increase must
    /// meet the configured 1 sat/vB incremental relay floor. Every coin is
    /// checked against the current ledger.
    pub fn validate_replacement_spend(&self, psbt: &Psbt, original: &Psbt, now: u64) -> Result<()> {
        let original_txid = original.transaction_id();
        if original.psbt_version() != 0
            || psbt.psbt_version() != 0
            || original_txid == psbt.transaction_id()
        {
            return Err(Error::Mismatch);
        }
        let original_details = original.transaction_details()?;
        let replacement_details = psbt.transaction_details()?;
        if !original_details
            .inputs
            .iter()
            .any(|input| input.sequence < u32::MAX - 1)
            || original_details.inputs != replacement_details.inputs
            || original.input_utxos_for_account(&self.account)?
                != psbt.input_utxos_for_account(&self.account)?
        {
            return Err(Error::Mismatch);
        }

        let original_review = wallet_keys::review_psbt_with_account(original, &self.account)?;
        let replacement_review = wallet_keys::review_psbt_with_account(psbt, &self.account)?;
        let verified_change_index = |review: &wallet_keys::PsbtReview| {
            if !review.warnings.is_empty() {
                return None;
            }
            let mut change_index = None;
            for (index, output) in review.outputs.iter().enumerate() {
                if output.change_candidate
                    && (!output.change_verified || change_index.replace(index).is_some())
                {
                    return None;
                }
            }
            change_index
        };
        let change_index = match (
            verified_change_index(&original_review),
            verified_change_index(&replacement_review),
        ) {
            (Some(original_index), Some(replacement_index))
                if original_index == replacement_index =>
            {
                original_index
            }
            _ => return Err(Error::Mismatch),
        };
        if original_details.outputs.len() != replacement_details.outputs.len()
            || original_review.outputs.len() != replacement_review.outputs.len()
        {
            return Err(Error::Mismatch);
        }
        for (index, (original_output, replacement_output)) in original_details
            .outputs
            .iter()
            .zip(&replacement_details.outputs)
            .enumerate()
        {
            if original_output.index != index
                || replacement_output.index != index
                || original_output.script_pubkey != replacement_output.script_pubkey
            {
                return Err(Error::Mismatch);
            }
            if index == change_index {
                if replacement_output.value_sats >= original_output.value_sats {
                    return Err(Error::Mismatch);
                }
            } else if original_output != replacement_output {
                return Err(Error::Mismatch);
            }
        }
        let fee_increase = replacement_review
            .fee_sats
            .checked_sub(original_review.fee_sats)
            .ok_or(Error::Amount)?;
        // The app's configured Core default is 1 sat/vB (1,000 sat/kvB).
        let required_incremental_fee = replacement_review
            .estimated_vbytes
            .checked_mul(RBF_INCREMENTAL_RELAY_FEE_SAT_PER_KVB)
            .ok_or(Error::Amount)?
            .div_ceil(1_000);
        if fee_increase < required_incremental_fee {
            return Err(Error::Amount);
        }
        self.validate_spend_with_reservation(psbt, now, Some(&original_txid))
    }
    fn validate_spend_with_reservation(
        &self,
        psbt: &Psbt,
        now: u64,
        original_txid: Option<&str>,
    ) -> Result<()> {
        if !self.book.current(now) || now.saturating_sub(self.book.last_sync) > 300 {
            return Err(Error::Stale);
        }
        let review = wallet_keys::review_psbt_with_account(psbt, &self.account)?;
        if !review.warnings.is_empty()
            || review
                .outputs
                .iter()
                .any(|o| o.change_candidate && !o.change_verified)
        {
            return Err(Error::Mismatch);
        }
        if wallet_policy::available_change(
            review.input_total_sats,
            review.output_total_sats,
            review.fee_sats,
            MAX_FEE,
        ) != Some(0)
            || review.fee_sats > review.estimated_vbytes.saturating_mul(1000)
        {
            return Err(Error::Amount);
        }
        let inputs = psbt.input_utxos_for_account(&self.account)?;
        if inputs.len() != review.input_sequences.len() {
            return Err(Error::Mismatch);
        }
        let mut seen = std::collections::BTreeSet::new();
        for input in inputs {
            let key = format!("{}:{}", input.txid, input.vout);
            if !seen.insert(key.clone()) {
                return Err(Error::Mismatch);
            }
            let coin = self.book.coins.get(&key).ok_or(Error::Spend)?;
            let eligible = original_txid.map_or_else(
                || self.book.eligible(coin),
                |txid| self.book.eligible_for_replacement(coin, txid),
            );
            if !eligible || coin.as_account_input().as_ref() != Some(&input) {
                return Err(Error::Spend);
            }
        }
        Ok(())
    }
    /// The UI stores this digest immediately after a complete vertical review.
    /// Passing a different PSBT (even with the same fee) fails authorization.
    pub fn sign(
        &mut self,
        psbt: &Psbt,
        reviewed: [u8; 32],
        password: &str,
        now: u64,
    ) -> Result<Psbt> {
        if crate::EXTERNAL_MAINNET_SIGNER_ONLY {
            return Err(Error::ExternalSignerRequired);
        }
        if reviewed != Self::draft_id(psbt)? {
            return Err(Error::Consent);
        }
        self.validate_spend(psbt, now)?;
        let secret = Secret::decrypt(&self.wrapped, password)?;
        let wallet = secret.signer()?;
        if wallet.account().descriptor(0)? != self.book.descriptor {
            return Err(Error::Mismatch);
        }
        let review = wallet_keys::review_psbt_with_account(psbt, &self.account)?;
        let approval = wallet_keys::approve_review(&review, true)?;
        let mut signed = psbt.clone();
        wallet_keys::sign_psbt(&wallet, &mut signed, &approval)?;
        wallet_keys::verify_psbt_signatures(&signed)?;
        self.reserve(&signed)?;
        Ok(signed)
    }
    /// Atomically transfer a fully verified replacement's reservations from
    /// its exact predecessor after the caller has reviewed the replacement.
    pub fn reserve_replacement_spend(
        &mut self,
        psbt: &Psbt,
        original: &Psbt,
        now: u64,
    ) -> Result<()> {
        self.validate_replacement_spend(psbt, original, now)?;
        if !psbt.is_finalized() {
            return Err(Error::Mismatch);
        }
        wallet_keys::verify_psbt_signatures(psbt)?;
        self.reserve_replacement(psbt, &original.transaction_id())
    }
    /// Sign a reviewed fee replacement and atomically transfer its input
    /// reservations from the predecessor transaction to the replacement.
    pub fn sign_replacement(
        &mut self,
        psbt: &Psbt,
        reviewed: [u8; 32],
        original: &Psbt,
        password: &str,
        now: u64,
    ) -> Result<Psbt> {
        if crate::EXTERNAL_MAINNET_SIGNER_ONLY {
            return Err(Error::ExternalSignerRequired);
        }
        if reviewed != Self::draft_id(psbt)? {
            return Err(Error::Consent);
        }
        self.validate_replacement_spend(psbt, original, now)?;
        let secret = Secret::decrypt(&self.wrapped, password)?;
        let wallet = secret.signer()?;
        if wallet.account().descriptor(0)? != self.book.descriptor {
            return Err(Error::Mismatch);
        }
        let review = wallet_keys::review_psbt_with_account(psbt, &self.account)?;
        let approval = wallet_keys::approve_review(&review, true)?;
        let mut signed = psbt.clone();
        wallet_keys::sign_psbt(&wallet, &mut signed, &approval)?;
        wallet_keys::verify_psbt_signatures(&signed)?;
        self.reserve_replacement_spend(&signed, original, now)?;
        Ok(signed)
    }
    pub fn reserve(&mut self, psbt: &Psbt) -> Result<()> {
        let txid = psbt.transaction_id();
        let inputs = psbt.input_utxos_for_account(&self.account)?;
        self.edit(|book| {
            for input in inputs {
                let key = format!("{}:{}", input.txid, input.vout);
                let coin = book.coins.get(&key).ok_or(Error::Spend)?;
                if coin.as_account_input().as_ref() != Some(&input) || !book.eligible(coin) {
                    return Err(Error::Spend);
                }
                book.reserved.insert(key, txid.clone());
            }
            Ok(())
        })
    }

    /// Validate a CPFP parent and child against the current wallet ledger.
    ///
    /// This proves account ownership of the selected parent output and checks
    /// that every parent input belongs to this wallet. It does not query a
    /// mempool or prove that the parent is currently relayable. The caller
    /// must make that limitation clear and ask the user to verify the exact
    /// parent with their chosen server.
    pub fn validate_cpfp_spend(
        &self,
        parent: (&Psbt, &str, usize),
        child: &Psbt,
        now: u64,
    ) -> Result<()> {
        let (parent, expected_parent_txid, parent_output_index) = parent;
        if !self.book.current(now) {
            return Err(Error::Stale);
        }
        let parent_txid = parent.transaction_id();
        if parent.psbt_version() != 0
            || expected_parent_txid != parent_txid
            || !parent.is_finalized()
        {
            return Err(Error::Mismatch);
        }
        // Extraction verifies the final witness signatures and rejects parent
        // PSBTs which cannot produce the exact transaction being reviewed.
        let _ = wallet_keys::extract_signed_transaction(parent)?;
        let parent_review = wallet_keys::review_psbt_with_account(parent, &self.account)?;
        validate_review_policy(&parent_review)?;
        let verified_change = parent_review
            .outputs
            .iter()
            .enumerate()
            .filter_map(|(index, output)| output.change_verified.then_some(index))
            .collect::<Vec<_>>();
        if verified_change.as_slice() != [parent_output_index] {
            return Err(Error::Mismatch);
        }

        let parent_details = parent.transaction_details()?;
        let parent_output = parent_details
            .outputs
            .get(parent_output_index)
            .ok_or(Error::Mismatch)?;
        let parent_vout = u32::try_from(parent_output.index).map_err(|_| Error::Mismatch)?;
        let parent_outpoint = format!("{parent_txid}:{}", parent_output.index);
        let child_txid = child.transaction_id();
        if self
            .book
            .reserved
            .get(&parent_outpoint)
            .is_some_and(|owner| owner != &child_txid)
        {
            return Err(Error::Spend);
        }

        let child_details = child.transaction_details()?;
        let child_inputs = child.input_utxos_for_account(&self.account)?;
        if child.psbt_version() != 0
            || child_details.inputs.len() != 1
            || child_inputs.len() != 1
            || child_details.outputs.len() != 1
            || child_details.inputs[0].txid != parent_txid
            || child_details.inputs[0].vout != parent_vout
            || child_details.inputs[0].value_sats != parent_output.value_sats
            || child_details.inputs[0].script_pubkey != parent_output.script_pubkey
        {
            return Err(Error::Mismatch);
        }
        let child_review = wallet_keys::review_psbt_with_account(child, &self.account)?;
        validate_review_policy(&child_review)?;
        if child_review.outputs.len() != 1
            || !child_review.outputs[0].change_verified
            || child_inputs[0].txid != parent_txid
            || child_inputs[0].vout != parent_vout
            || child_inputs[0].value_sats != parent_output.value_sats
        {
            return Err(Error::Mismatch);
        }

        // If the parent output is already in the confirmed ledger, revalidate
        // its exact amount and derivation and ensure it is still unspent. If
        // it is absent, the PSBT proves the account derivation but only the
        // user's chosen server can prove the transaction is currently in its
        // mempool.
        if let Some(coin) = self.book.coins.get(&parent_outpoint)
            && (coin.value != parent_output.value_sats
                || coin.spent_by.is_some()
                || coin.as_account_input().as_ref() != Some(&child_inputs[0])
                || !self.book.eligible_for_replacement(coin, &child_txid))
        {
            return Err(Error::Spend);
        }
        Ok(())
    }

    /// Persist a reservation for the exact parent output used by a CPFP child.
    /// This prevents Harbor from constructing a second child for the same
    /// outpoint. It does not check node or mempool state.
    pub fn reserve_cpfp_spend(
        &mut self,
        parent: (&Psbt, &str, usize),
        child: &Psbt,
        now: u64,
    ) -> Result<()> {
        self.validate_cpfp_spend(parent, child, now)?;
        let (parent, _, parent_output_index) = parent;
        let parent_txid = parent.transaction_id();
        let parent_details = parent.transaction_details()?;
        let parent_output = parent_details
            .outputs
            .get(parent_output_index)
            .ok_or(Error::Mismatch)?;
        let outpoint = format!("{parent_txid}:{}", parent_output.index);
        let child_txid = child.transaction_id();
        self.edit(|book| {
            if book
                .reserved
                .get(&outpoint)
                .is_some_and(|owner| owner != &child_txid)
            {
                return Err(Error::Spend);
            }
            book.reserved.insert(outpoint, child_txid);
            Ok(())
        })
    }

    /// Sign a freshly reviewed CPFP child only while its exact parent output
    /// remains reserved for that child. Parent membership is still external
    /// information and must not be inferred from this method's success.
    pub fn sign_cpfp_spend(
        &mut self,
        parent: (&Psbt, &str, usize),
        child: &Psbt,
        reviewed: [u8; 32],
        password: &str,
        now: u64,
    ) -> Result<Psbt> {
        if crate::EXTERNAL_MAINNET_SIGNER_ONLY {
            return Err(Error::ExternalSignerRequired);
        }
        if reviewed != Self::draft_id(child)? {
            return Err(Error::Consent);
        }
        self.validate_cpfp_spend(parent, child, now)?;
        let (parent_psbt, expected_parent_txid, parent_output_index) = parent;
        let parent_output = parent
            .0
            .transaction_details()?
            .outputs
            .get(parent_output_index)
            .ok_or(Error::Mismatch)?
            .clone();
        let reservation_key = format!("{}:{}", parent_psbt.transaction_id(), parent_output.index);
        let child_txid = child.transaction_id();
        if self.book.reserved.get(&reservation_key) != Some(&child_txid) {
            return Err(Error::Spend);
        }
        let secret = Secret::decrypt(&self.wrapped, password)?;
        let wallet = secret.signer()?;
        if wallet.account().descriptor(0)? != self.book.descriptor {
            return Err(Error::Mismatch);
        }
        let review = wallet_keys::review_psbt_with_account(child, &self.account)?;
        let approval = wallet_keys::approve_review(&review, true)?;
        let mut signed = child.clone();
        wallet_keys::sign_psbt(&wallet, &mut signed, &approval)?;
        wallet_keys::verify_psbt_signatures(&signed)?;
        self.reserve_cpfp_spend(
            (parent_psbt, expected_parent_txid, parent_output_index),
            &signed,
            now,
        )?;
        Ok(signed)
    }

    /// Release only the reservation that still belongs to this exact child.
    /// A caller should expose this through an explicit warning because the
    /// signed child may already have left the device.
    pub fn release_cpfp_reservation(&mut self, outpoint: &str, child_txid: &str) -> Result<()> {
        self.edit(|book| {
            if book.reserved.get(outpoint).map(String::as_str) != Some(child_txid) {
                return Err(Error::Spend);
            }
            book.reserved.remove(outpoint);
            Ok(())
        })
    }

    /// Reservations for unconfirmed outputs have no ledger coin row. Expose
    /// those rows so the user can inspect and explicitly release abandoned
    /// CPFP reservations after verifying transaction status.
    pub fn pending_cpfp_reservations(&self) -> Vec<(String, String)> {
        self.book
            .reserved
            .iter()
            .filter(|(outpoint, _)| !self.book.coins.contains_key(*outpoint))
            .map(|(outpoint, owner)| (outpoint.clone(), owner.clone()))
            .collect()
    }
    fn reserve_replacement(&mut self, psbt: &Psbt, original_txid: &str) -> Result<()> {
        let replacement_txid = psbt.transaction_id();
        if replacement_txid == original_txid {
            return Err(Error::Mismatch);
        }
        let inputs = psbt.input_utxos_for_account(&self.account)?;
        self.edit(|book| {
            let mut seen = std::collections::BTreeSet::new();
            for input in &inputs {
                let key = format!("{}:{}", input.txid, input.vout);
                if !seen.insert(key.clone()) {
                    return Err(Error::Mismatch);
                }
                let coin = book.coins.get(&key).ok_or(Error::Spend)?;
                if coin.as_account_input().as_ref() != Some(input)
                    || !book.eligible_for_replacement(coin, original_txid)
                {
                    return Err(Error::Spend);
                }
            }
            let prior_reservations: std::collections::BTreeSet<_> = book
                .reserved
                .iter()
                .filter_map(|(key, owner)| (owner == original_txid).then_some(key.clone()))
                .collect();
            if !prior_reservations.is_empty() && prior_reservations != seen {
                return Err(Error::Mismatch);
            }
            for input in inputs {
                let key = format!("{}:{}", input.txid, input.vout);
                book.reserved.insert(key, replacement_txid.clone());
            }
            Ok(())
        })
    }

    /// Builds a Taproot-only PSBT from selected, currently spendable BIP352
    /// receipt outpoints. Receipt keys remain inside the encrypted wallet.
    pub fn bip352_prepare_received_spend(
        &self,
        outpoints: &[String],
        payments: &[Payment],
        fee_rate_sat_vbyte: u64,
        change_index: u32,
        now: u64,
    ) -> Result<payment_engine::PreparedPsbt> {
        if !self.book.current(now) {
            return Err(Error::Stale);
        }
        if outpoints.is_empty() || outpoints.len() > crate::ledger::MAX_EVENTS {
            return Err(Error::Size);
        }
        let mut seen = std::collections::BTreeSet::new();
        let inputs = outpoints
            .iter()
            .map(|key| {
                if !seen.insert(key.as_str()) {
                    return Err(Error::Mismatch);
                }
                let coin = self.book.coins.get(key).ok_or(Error::Spend)?;
                if !self.book.eligible_bip352(coin) {
                    return Err(Error::Spend);
                }
                let input = coin.as_taproot_input().ok_or(Error::Spend)?;
                validate_bip352_receipt_input(&self.book, &input)?;
                Ok(input)
            })
            .collect::<Result<Vec<_>>>()?;
        let prepared = payment_engine::prepare_taproot_send(
            &self.account,
            &inputs,
            payments,
            fee_rate_sat_vbyte,
            change_index,
        )
        .map_err(map_taproot_payment_error)?;
        self.bip352_validate_received_spend(&prepared.psbt, now)?;
        Ok(prepared)
    }

    /// Rechecks every P2TR input against a locally scanned, eligible receipt
    /// and applies the normal transaction review policy.
    pub fn bip352_validate_received_spend(&self, psbt: &Psbt, now: u64) -> Result<()> {
        if !self.book.current(now) {
            return Err(Error::Stale);
        }
        let review = wallet_keys::review_psbt_with_account(psbt, &self.account)?;
        validate_review_policy(&review)?;
        let inputs = psbt.taproot_input_utxos()?;
        if inputs.is_empty() {
            return Err(Error::Spend);
        }
        for input in &inputs {
            validate_bip352_receipt_input(&self.book, input)?;
        }
        Ok(())
    }

    /// Signs the exact reviewed Taproot receipt spend and reserves its inputs
    /// only after all final key-path signatures verify.
    pub fn bip352_sign_received_spend(
        &mut self,
        psbt: &Psbt,
        reviewed_digest: [u8; 32],
        password: &str,
        now: u64,
    ) -> Result<Psbt> {
        if crate::EXTERNAL_MAINNET_SIGNER_ONLY {
            return Err(Error::ExternalSignerRequired);
        }
        if reviewed_digest != Self::draft_id(psbt)? {
            return Err(Error::Consent);
        }
        self.bip352_validate_received_spend(psbt, now)?;
        let signer = self.private_signer(password)?;
        if signer.account().descriptor(0)? != self.book.descriptor {
            return Err(Error::Mismatch);
        }
        let inputs = psbt.taproot_input_utxos()?;
        let mut signing_inputs = Vec::with_capacity(inputs.len());
        for (input_index, input) in inputs.iter().enumerate() {
            let coin = self
                .book
                .coins
                .get(&format!("{}:{}", input.txid, input.vout))
                .ok_or(Error::Spend)?;
            let CoinSource::Bip352Taproot { account, .. } = &coin.source else {
                return Err(Error::Spend);
            };
            let secret = self.book.private.derive_bip352_receipt_signing_key(
                &signer,
                *account,
                &input.txid,
                input.vout,
            )?;
            signing_inputs.push(TaprootSigningInput {
                input_index,
                secret_key: secret,
            });
        }

        let review = wallet_keys::review_psbt_with_account(psbt, &self.account)?;
        let mut signed = psbt.clone();
        payment_engine::approve_and_sign_taproot(
            &self.account,
            &mut signed,
            &review,
            signing_inputs,
            true,
        )
        .map_err(map_taproot_payment_error)?;
        wallet_keys::verify_psbt_signatures(&signed)?;
        if !signed.is_finalized() {
            return Err(Error::Spend);
        }
        self.bip352_reserve_received_spend(&signed, now)?;
        Ok(signed)
    }

    /// Reserves only a finalized, signature-verified Taproot receipt spend.
    pub fn bip352_reserve_received_spend(&mut self, psbt: &Psbt, now: u64) -> Result<()> {
        self.bip352_validate_received_spend(psbt, now)?;
        if !psbt.is_finalized() {
            return Err(Error::Spend);
        }
        wallet_keys::verify_psbt_signatures(psbt)?;
        let txid = psbt.transaction_id();
        let inputs = psbt.taproot_input_utxos()?;
        self.edit(|book| {
            for input in &inputs {
                validate_bip352_receipt_input(book, input)?;
                let key = format!("{}:{}", input.txid, input.vout);
                book.reserved.insert(key, txid.clone());
            }
            Ok(())
        })
    }

    /// Decrypt the mnemonic only for an explicit short-lived, secure display.
    /// Seed extensions are deliberately not included in the word list.
    pub fn recovery_words(&self, password: &str) -> Result<(Zeroizing<String>, bool)> {
        if crate::EXTERNAL_MAINNET_SIGNER_ONLY {
            return Err(Error::ExternalSignerRequired);
        }
        if !self.book.local {
            return Err(Error::WatchOnly);
        }
        let mut secret = Secret::decrypt(&self.wrapped, password)?;
        if secret.signer()?.account().descriptor(0)? != self.book.descriptor {
            return Err(Error::Mismatch);
        }
        Ok((
            Zeroizing::new(std::mem::take(&mut secret.words)),
            !secret.passphrase.is_empty(),
        ))
    }
    pub fn account_id(&self) -> String {
        hex::encode(&Sha256::digest(self.account.account_xpub().as_bytes())[..6])
    }
}

impl Session {
    fn shared_signer(&self, password: &str) -> Result<wallet_keys::ElectrumMultisigKeystore> {
        if crate::EXTERNAL_MAINNET_SIGNER_ONLY {
            return Err(Error::ExternalSignerRequired);
        }
        let secret = Secret::decrypt(&self.wrapped, password)?;
        if !self.book.local || secret.words.is_empty() {
            return Err(Error::WatchOnly);
        }
        if secret.signer()?.account().descriptor(0)? != self.book.descriptor {
            return Err(Error::Mismatch);
        }
        if secret.electrum {
            Ok(wallet_keys::restore_electrum_multisig_mnemonic(
                &secret.words,
                &secret.passphrase,
            )?)
        } else {
            Ok(wallet_keys::restore_bip48_multisig_mnemonic(
                &secret.words,
                &secret.passphrase,
            )?)
        }
    }
    /// Only a public multisig account key + key origin leave this method.
    pub fn public_cosigner(&self, password: &str) -> Result<String> {
        Ok(multisig::public_cosigner(&self.shared_signer(password)?))
    }
    /// Add a separate account. An existing multisig backup is never replaced.
    /// A signing wallet must be an actual cosigner of this exact policy.
    pub fn join_shared(
        &mut self,
        policy: &multisig::Policy,
        password: &str,
        checked_address: &str,
    ) -> Result<()> {
        if self.book.shared.is_some() {
            return Err(Error::Exists);
        }
        if policy.address(0, 0)? != checked_address {
            return Err(Error::Consent);
        }
        if self.book.local {
            if !policy.has_signer(&self.shared_signer(password)?) {
                return Err(Error::Mismatch);
            }
        } else {
            Secret::decrypt(&self.wrapped, password)?;
        }
        self.edit(|b| {
            b.shared = Some(crate::SharedAccount {
                descriptor: policy.descriptor(0)?,
                receive: 0,
                change: 0,
            });
            // Invalidate every in-flight result for the old script set.
            // Keep the locally validated chainstate for UTXO rediscovery.
            b.reset(b.source, b.trust.clone())
        })
    }
    pub fn shared_policy(&self) -> Result<multisig::Policy> {
        self.book.shared.as_ref().ok_or(Error::Mismatch)?.policy()
    }
    pub fn validate_shared(&self, packet: &multisig::Packet, now: u64) -> Result<multisig::Review> {
        if !self.book.current(now) {
            return Err(Error::Stale);
        }
        let policy = self.shared_policy()?;
        let review = multisig::Packet::parse(&policy, &packet.serialize()?)?.review()?;
        if review.fee > MAX_FEE || review.fee > review.size_bound as u64 * 1000 {
            return Err(Error::Amount);
        }
        for input in &review.inputs {
            let k = format!("{}:{}", input.txid, input.vout);
            let c = self.book.coins.get(&k).ok_or(Error::Spend)?;
            let Some(path) = c.account_path() else {
                return Err(Error::Spend);
            };
            if !self.book.eligible_shared(c, Some(&review.txid))
                || c.value != input.value
                || input.branch + 2 != path.branch
                || path.index != input.index
            {
                return Err(Error::Spend);
            }
        }
        for out in &review.outputs {
            if let Some(n) = out.change_index
                && n >= self.book.window()[3]
            {
                return Err(Error::Gap);
            }
        }
        Ok(review)
    }
    /// A cosigner can finish exactly the reserved transaction. Any different
    /// unsigned transaction stays blocked even if it spends the same inputs.
    pub fn reserve_shared(
        &mut self,
        packet: &multisig::Packet,
        reviewed: [u8; 32],
        now: u64,
    ) -> Result<()> {
        let review = self.validate_shared(packet, now)?;
        if review.id != reviewed || review.signatures == 0 {
            return Err(Error::Consent);
        }
        self.edit(|b| {
            for i in review.inputs {
                b.reserved
                    .insert(format!("{}:{}", i.txid, i.vout), review.txid.clone());
            }
            let shared = b.shared.as_mut().ok_or(Error::Mismatch)?;
            for out in review.outputs {
                if let Some(index) = out.change_index {
                    if index >= crate::ledger::MAX_INDEX - 1 {
                        return Err(Error::AddressLimit);
                    }
                    shared.change = shared.change.max(index + 1);
                }
            }
            Ok(())
        })
    }
    pub fn sign_shared(
        &mut self,
        packet: &multisig::Packet,
        reviewed: [u8; 32],
        password: &str,
        now: u64,
    ) -> Result<multisig::Packet> {
        if crate::EXTERNAL_MAINNET_SIGNER_ONLY {
            return Err(Error::ExternalSignerRequired);
        }
        let review = self.validate_shared(packet, now)?;
        if review.id != reviewed || review.signatures >= review.required {
            return Err(Error::Consent);
        }
        let signed = packet.sign(&self.shared_signer(password)?, reviewed)?;
        self.reserve_shared(&signed, signed.review()?.id, now)?;
        Ok(signed)
    }
}

#[cfg(test)]
mod password_grant_tests {
    use super::*;

    #[test]
    fn password_grant_envelope_length_matches_u16_password_limit() {
        let mut max = vec![0; PASSWORD_GRANT_HEADER_LEN + MAX_WALLET_PASSWORD_BYTES];
        max[..4].copy_from_slice(b"HBP1");
        assert!(is_password_grant(&max));

        max.pop();
        assert!(is_password_grant(&max));

        let mut too_long = vec![0; PASSWORD_GRANT_HEADER_LEN + MAX_WALLET_PASSWORD_BYTES + 1];
        too_long[..4].copy_from_slice(b"HBP1");
        assert!(!is_password_grant(&too_long));
        assert!(!is_password_grant(b"HBP1"));
    }
}

#[cfg(test)]
mod bip84_account_tests {
    use super::*;

    const WORDS: &str = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";
    const PASSWORD: &str = "account-index-test-password";

    #[test]
    fn local_account_one_survives_reopen_and_descriptor_watch_import() {
        let local_root = tempfile::tempdir().unwrap();
        let local = Session::create(
            local_root.path(),
            Creation::SoftwareAt {
                words: WORDS,
                passphrase: "",
                account_index: 1,
            },
            PASSWORD,
        )
        .unwrap();
        let expected_address = local.account().address(0, 7).unwrap();
        let descriptor = local.book().descriptor.clone();
        assert_eq!(local.account().account_index(), Some(1));

        drop(local);
        let reopened = Session::open(local_root.path(), PASSWORD).unwrap();
        assert_eq!(reopened.account().account_index(), Some(1));
        assert_eq!(reopened.account().address(0, 7).unwrap(), expected_address);

        let watch_root = tempfile::tempdir().unwrap();
        let watch = Session::create(
            watch_root.path(),
            Creation::Watch {
                descriptor_or_tpub: &descriptor,
            },
            PASSWORD,
        )
        .unwrap();
        assert!(!watch.book().local);
        assert_eq!(watch.account().account_index(), Some(1));
        assert_eq!(watch.account().address(0, 7).unwrap(), expected_address);
        assert_eq!(
            watch.book().address(watch.account()).unwrap(),
            watch.account().address(0, 0).unwrap()
        );
    }
}

#[cfg(all(
    test,
    not(all(feature = "mainnet", feature = "external-mainnet-signer"))
))]
mod bip322_message_tests {
    use super::*;

    const WORDS: &str = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";
    const PASSWORD: &str = "bip322-wallet-test-password";

    #[test]
    fn message_signing_checks_password_and_exact_owned_path() {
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
        let address = session.account().address(0, 0).unwrap();
        let other_address = session.account().address(0, 1).unwrap();
        let message = b"wallet-state BIP322 signing test";
        let approval = wallet_keys::approve_bip322_message(&address, message, true).unwrap();

        assert!(matches!(
            session.sign_bip322_message(
                &address,
                0,
                0,
                message,
                &approval,
                "incorrect wallet password"
            ),
            Err(Error::Unlock)
        ));
        assert!(matches!(
            session.sign_bip322_message(&address, 0, 1, message, &approval, PASSWORD),
            Err(Error::Mismatch)
        ));
        assert!(matches!(
            session.sign_bip322_message(&other_address, 0, 0, message, &approval, PASSWORD),
            Err(Error::Mismatch)
        ));

        let signature = session
            .sign_bip322_message(&address, 0, 0, message, &approval, PASSWORD)
            .unwrap();
        assert!(signature.starts_with("smp"));
        assert!(wallet_keys::verify_bip322_simple(&address, message, &signature).unwrap());
    }
}

#[cfg(all(feature = "mainnet", feature = "external-mainnet-signer"))]
#[cfg(test)]
mod external_signer_profile_tests {
    use super::*;

    #[test]
    fn local_seed_wallet_creation_is_rejected_before_persisting_any_wallet() {
        let root = tempfile::tempdir().unwrap();
        let creations = [
            Creation::Software {
                words: "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about",
                passphrase: "",
            },
            Creation::Electrum {
                words: "hedgehog sunset update estate number jungle amount piano friend donate upper wool",
                passphrase: "",
            },
        ];

        for kind in creations {
            assert!(matches!(
                Session::create(root.path(), kind, "test password only"),
                Err(Error::ExternalSignerRequired)
            ));
            assert!(!Session::exists(root.path()));
        }
    }
}
