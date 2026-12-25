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
    Software { words: &'a str, passphrase: &'a str },
    Electrum { words: &'a str, passphrase: &'a str },
    Watch { descriptor_or_tpub: &'a str },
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
        Ok(wallet_keys::restore_mnemonic(
            &self.words,
            &self.passphrase,
        )?)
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
        };
        let account = match kind {
            Creation::Software { words, passphrase } | Creation::Electrum { words, passphrase } => {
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
        if !self.book.current(now) {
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
        let mut seen = std::collections::BTreeSet::new();
        for input in psbt.input_utxos_for_account(&self.account)? {
            let key = format!("{}:{}", input.txid, input.vout);
            if !seen.insert(key.clone()) {
                return Err(Error::Mismatch);
            }
            let coin = self.book.coins.get(&key).ok_or(Error::Spend)?;
            if !self.book.eligible(coin) || coin.as_account_input().as_ref() != Some(&input) {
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
