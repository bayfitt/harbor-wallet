//! Durable, watch-only invoice state for the companion checkout service.
//!
//! The store accepts only an active-profile BIP84 receive descriptor. It keeps
//! no signing material and records chain observations as replaceable snapshots
//! supplied by the chain adapter.

use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
    path::{Path, PathBuf},
    thread,
    time::{Duration, Instant},
};

use serde::{Deserialize, Serialize};
use wallet_keys::WatchOnly;

use crate::{CompanionError, Network, Result, WriterLock};

use super::MAX_CONFIRMATIONS;

const STATE_FILE: &str = "checkout.json";
const SCHEMA_VERSION: u32 = 1;
const MAX_STATE_BYTES: u64 = 16 * 1024 * 1024;
const MAX_INVOICES: usize = 25_000;
const MAX_DESCRIPTOR_BYTES: usize = 4_096;
const MAX_MONEY_SATS: u64 = 2_100_000_000_000_000;
const HARDENED: u32 = 1 << 31;
const SATS_PER_BTC: u64 = 100_000_000;

/// A point-in-time snapshot supplied by a chain adapter.
///
/// `confirmed_sats` must include only outputs whose confirmation evidence has
/// met the store's configured threshold. A newer snapshot may reduce either
/// amount after a reorganization.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Observation {
    pub observed_sats: u64,
    pub confirmed_sats: u64,
    pub updated_at: u64,
    pub tip_height: u32,
}

/// Current public status derived from invoice terms and its latest observation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Status {
    Awaiting,
    Partial,
    Processing,
    Settled,
    Expired,
}

/// A public invoice record. Its address and URI are receive-only; no private
/// key or signing capability is retained by this type or its store.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Invoice {
    pub id: String,
    pub address: String,
    pub amount_sats: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub display_fiat: Option<String>,
    pub created_at: u64,
    pub expires_at: u64,
    #[serde(default)]
    pub observation: Option<Observation>,
}

impl Invoice {
    /// Returns a Bitcoin payment URI with the amount rendered in BTC and no redundant
    /// trailing fractional zeroes.
    pub fn bitcoin_uri(&self) -> String {
        self.uri_for_amount(self.amount_sats)
    }

    pub(super) fn uri_for_amount(&self, sats: u64) -> String {
        format!("bitcoin:{}?amount={}", self.address, btc_amount(sats))
    }

    /// Derives status without allowing an unconfirmed payment to settle.
    ///
    /// A payment detected after expiry remains visible as partial or
    /// processing. Expiry describes an unpaid invoice, not a cutoff on chain
    /// observation.
    pub fn status(&self, now: u64) -> Status {
        let observation = self.observation.unwrap_or(Observation {
            observed_sats: 0,
            confirmed_sats: 0,
            updated_at: 0,
            tip_height: 0,
        });
        if observation.confirmed_sats >= self.amount_sats {
            Status::Settled
        } else if observation.observed_sats >= self.amount_sats {
            Status::Processing
        } else if observation.observed_sats > 0 {
            Status::Partial
        } else if now >= self.expires_at {
            Status::Expired
        } else {
            Status::Awaiting
        }
    }
}

pub(super) fn btc_amount(sats: u64) -> String {
    let whole = sats / SATS_PER_BTC;
    let fraction = sats % SATS_PER_BTC;
    if fraction == 0 {
        return whole.to_string();
    }
    format!("{whole}.{fraction:08}")
        .trim_end_matches('0')
        .to_owned()
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct InvoiceRecord {
    child_index: u32,
    invoice: Invoice,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct State {
    schema_version: u32,
    network: Network,
    public_descriptor: String,
    next_index: u32,
    confirmations: u32,
    invoices: BTreeMap<String, InvoiceRecord>,
}

/// On-disk watch-only checkout state. Each operation reloads the file while
/// holding the companion writer lock, so independently opened stores serialize
/// invoice allocation and observation updates.
#[derive(Debug, Clone)]
pub struct Store {
    root: PathBuf,
}

impl Store {
    /// Initializes a new private checkout directory using a checksummed BIP84
    /// receive descriptor for the active Harbor network profile.
    pub fn initialize(
        root: &Path,
        public_descriptor: &str,
        start_index: u32,
        confirmations: u32,
    ) -> Result<Self> {
        validate_descriptor(public_descriptor)?;
        validate_index(start_index)?;
        validate_confirmations(confirmations)?;

        match fs::symlink_metadata(root) {
            Ok(metadata) => {
                if !metadata.file_type().is_dir() || fs::read_dir(root)?.next().is_some() {
                    return Err(invalid(
                        "checkout data directory must be new, empty, and not a symlink",
                    ));
                }
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                fs::create_dir_all(root)?;
            }
            Err(error) => return Err(error.into()),
        }
        crate::restrict_directory(root)?;

        let _lock = acquire_lock(root)?;
        let state_path = root.join(STATE_FILE);
        match fs::symlink_metadata(&state_path) {
            Ok(_) => return Err(invalid("checkout data directory is already initialized")),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => return Err(error.into()),
        }
        let state = State {
            schema_version: SCHEMA_VERSION,
            network: Network::active(),
            public_descriptor: public_descriptor.to_owned(),
            next_index: start_index,
            confirmations,
            invoices: BTreeMap::new(),
        };
        save_state(&state_path, &state)?;
        Ok(Self {
            root: root.to_path_buf(),
        })
    }

    /// Opens and validates an existing checkout directory for the active
    /// network profile.
    pub fn open(root: &Path) -> Result<Self> {
        crate::check_private_directory(root)?;
        let _lock = acquire_lock(root)?;
        let _ = load_state(&root.join(STATE_FILE))?;
        Ok(Self {
            root: root.to_path_buf(),
        })
    }

    /// Allocates the next receive child and atomically persists both the
    /// invoice and incremented derivation index before returning it.
    pub fn create_invoice(
        &self,
        amount_sats: u64,
        now: u64,
        expires_in: u64,
        display_fiat: Option<String>,
    ) -> Result<Invoice> {
        validate_amount(amount_sats)?;
        validate_fiat(display_fiat.as_deref())?;
        if expires_in == 0 {
            return Err(invalid("invoice expiry duration must be positive"));
        }
        let expires_at = now
            .checked_add(expires_in)
            .ok_or_else(|| invalid("invoice expiry timestamp overflow"))?;

        let _lock = acquire_lock(&self.root)?;
        let path = self.root.join(STATE_FILE);
        let mut state = load_state(&path)?;
        if state.invoices.len() >= MAX_INVOICES {
            return Err(invalid("checkout invoice limit reached"));
        }
        validate_index(state.next_index)?;

        let watch_only = parse_descriptor(&state.public_descriptor)?;
        let address = watch_only
            .account()
            .address(0, state.next_index)
            .map_err(|_| invalid("could not derive BIP84 receive address"))?;
        let id = new_invoice_id(&state.invoices)?;
        let invoice = Invoice {
            id: id.clone(),
            address,
            amount_sats,
            display_fiat,
            created_at: now,
            expires_at,
            observation: None,
        };
        let next_index = state
            .next_index
            .checked_add(1)
            .ok_or_else(|| invalid("BIP84 receive index exhausted"))?;
        state.invoices.insert(
            id,
            InvoiceRecord {
                child_index: state.next_index,
                invoice: invoice.clone(),
            },
        );
        state.next_index = next_index;
        save_state(&path, &state)?;
        Ok(invoice)
    }

    /// Loads one invoice by its opaque hexadecimal ID.
    pub fn invoice(&self, id: &str) -> Result<Option<Invoice>> {
        let _lock = acquire_lock(&self.root)?;
        let state = load_state(&self.root.join(STATE_FILE))?;
        Ok(state.invoices.get(id).map(|record| record.invoice.clone()))
    }

    /// Returns invoices in creation-time order, breaking ties by ID.
    pub fn list(&self) -> Result<Vec<Invoice>> {
        let _lock = acquire_lock(&self.root)?;
        let state = load_state(&self.root.join(STATE_FILE))?;
        let mut invoices = state
            .invoices
            .into_values()
            .map(|record| record.invoice)
            .collect::<Vec<_>>();
        invoices.sort_by(|left, right| {
            left.created_at
                .cmp(&right.created_at)
                .then_with(|| left.id.cmp(&right.id))
        });
        Ok(invoices)
    }

    /// Returns the confirmation threshold recorded at initialization.
    pub fn confirmations(&self) -> Result<u32> {
        let _lock = acquire_lock(&self.root)?;
        Ok(load_state(&self.root.join(STATE_FILE))?.confirmations)
    }

    /// Replaces observations as an atomic batch. Older snapshots and
    /// conflicting snapshots with the same timestamp are rejected; an exact
    /// same-timestamp retry is idempotent.
    pub fn record_observations(&self, observations: &[(String, Observation)]) -> Result<()> {
        if observations.len() > MAX_INVOICES {
            return Err(invalid("observation batch exceeds invoice limit"));
        }
        let mut ids = BTreeSet::new();
        for (id, observation) in observations {
            validate_invoice_id(id)?;
            validate_observation(observation)?;
            if !ids.insert(id.as_str()) {
                return Err(invalid("observation batch contains duplicate invoice IDs"));
            }
        }
        if observations.is_empty() {
            return Ok(());
        }

        let _lock = acquire_lock(&self.root)?;
        let path = self.root.join(STATE_FILE);
        let mut state = load_state(&path)?;
        let mut changed = false;
        for (id, observation) in observations {
            let record = state
                .invoices
                .get_mut(id)
                .ok_or_else(|| invalid("observation references an unknown invoice"))?;
            match record.invoice.observation {
                Some(previous) if observation.updated_at < previous.updated_at => {
                    return Err(invalid("stale invoice observation"));
                }
                Some(previous) if observation.updated_at == previous.updated_at => {
                    if *observation != previous {
                        return Err(invalid("conflicting invoice observation timestamp"));
                    }
                }
                _ => {
                    record.invoice.observation = Some(*observation);
                    changed = true;
                }
            }
        }
        if changed {
            save_state(&path, &state)?;
        }
        Ok(())
    }
}

fn validate_descriptor(descriptor: &str) -> Result<()> {
    if descriptor.is_empty()
        || descriptor.len() > MAX_DESCRIPTOR_BYTES
        || !descriptor.is_ascii()
        || descriptor
            .bytes()
            .any(|byte| byte.is_ascii_control() || byte.is_ascii_whitespace())
    {
        return Err(invalid("invalid BIP84 receive descriptor"));
    }
    let (body, checksum) = descriptor
        .split_once('#')
        .ok_or_else(|| invalid("BIP84 receive descriptor requires a checksum"))?;
    // The BIP380 checksum alphabet includes punctuation; the wallet-keys
    // parser below validates its exact checksum value and alphabet.
    if checksum.len() != 8 {
        return Err(invalid("invalid BIP84 receive descriptor checksum"));
    }
    if !body.starts_with("wpkh(") || !body.ends_with("/0/*)") {
        return Err(invalid(
            "checkout descriptor must be a BIP84 native-SegWit receive descriptor",
        ));
    }
    let account = parse_descriptor(descriptor)?;
    let path = account.account().derivation_path();
    let expected = [84 | HARDENED, harbor_net::COIN_TYPE | HARDENED, HARDENED];
    if path != expected {
        return Err(invalid(
            "checkout descriptor is not a BIP84 account descriptor",
        ));
    }
    Ok(())
}

fn parse_descriptor(descriptor: &str) -> Result<WatchOnly> {
    WatchOnly::from_descriptor(descriptor)
        .map_err(|_| invalid("invalid active-profile BIP84 receive descriptor"))
}

fn validate_index(index: u32) -> Result<()> {
    if index >= HARDENED {
        return Err(invalid("BIP84 receive index is exhausted"));
    }
    Ok(())
}

fn validate_next_index(index: u32) -> Result<()> {
    if index > HARDENED {
        return Err(invalid(
            "BIP84 receive index is outside the non-hardened range",
        ));
    }
    Ok(())
}

fn validate_confirmations(confirmations: u32) -> Result<()> {
    if !(1..=MAX_CONFIRMATIONS).contains(&confirmations) {
        return Err(invalid("confirmation threshold must be in 1..=2016"));
    }
    Ok(())
}

fn validate_amount(amount_sats: u64) -> Result<()> {
    if amount_sats == 0 || amount_sats > MAX_MONEY_SATS {
        return Err(invalid("invoice amount is outside the Bitcoin money range"));
    }
    Ok(())
}

fn validate_fiat(label: Option<&str>) -> Result<()> {
    let Some(label) = label else {
        return Ok(());
    };
    let error = || invalid("use a fiat label such as USD 10.00");
    let (currency, amount) = label.split_once(' ').ok_or_else(error)?;
    let (whole, fraction) = amount.split_once('.').unwrap_or((amount, ""));
    if currency.len() != 3
        || !currency.bytes().all(|byte| byte.is_ascii_uppercase())
        || !(1..=12).contains(&whole.len())
        || !whole.bytes().all(|byte| byte.is_ascii_digit())
        || fraction.len() > 3
        || amount.ends_with('.')
        || !fraction.bytes().all(|byte| byte.is_ascii_digit())
    {
        return Err(error());
    }
    Ok(())
}

fn validate_observation(observation: &Observation) -> Result<()> {
    if observation.confirmed_sats > observation.observed_sats
        || observation.observed_sats > MAX_MONEY_SATS
        || observation.confirmed_sats > MAX_MONEY_SATS
    {
        return Err(invalid(
            "invoice observation amount is outside the Bitcoin money range",
        ));
    }
    Ok(())
}

fn validate_invoice_id(id: &str) -> Result<()> {
    if id.len() != 32
        || !id
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
    {
        return Err(invalid("invalid invoice ID"));
    }
    Ok(())
}

fn new_invoice_id(invoices: &BTreeMap<String, InvoiceRecord>) -> Result<String> {
    for _ in 0..8 {
        let id = crate::random_hex(16)?;
        if !invoices.contains_key(&id) {
            return Ok(id);
        }
    }
    Err(invalid("could not allocate a unique invoice ID"))
}

fn load_state(path: &Path) -> Result<State> {
    let bytes = crate::read_secure_file(path, MAX_STATE_BYTES)?;
    let state: State = serde_json::from_slice(&bytes)?;
    validate_state(&state)?;
    Ok(state)
}

fn validate_state(state: &State) -> Result<()> {
    if state.schema_version != SCHEMA_VERSION {
        return Err(invalid("unsupported checkout state version"));
    }
    if state.network != Network::active() {
        return Err(invalid(
            "checkout data belongs to a different network profile",
        ));
    }
    if state.invoices.len() > MAX_INVOICES {
        return Err(invalid("checkout invoice limit reached"));
    }
    validate_next_index(state.next_index)?;
    validate_confirmations(state.confirmations)?;
    validate_descriptor(&state.public_descriptor)?;
    let mut used_indices = BTreeSet::new();
    let mut used_addresses = BTreeSet::new();
    let mut minimum_next_index = 0;
    for (id, record) in &state.invoices {
        validate_invoice_id(id)?;
        validate_index(record.child_index)?;
        validate_invoice(&record.invoice)?;
        if &record.invoice.id != id {
            return Err(invalid("stored invoice ID does not match its record key"));
        }
        if !used_indices.insert(record.child_index)
            || !used_addresses.insert(&record.invoice.address)
        {
            return Err(invalid("duplicate checkout child index or address"));
        }
        minimum_next_index = minimum_next_index.max(record.child_index + 1);
    }
    if state.next_index < minimum_next_index {
        return Err(invalid("checkout next index would reuse an issued address"));
    }
    Ok(())
}

fn validate_invoice(invoice: &Invoice) -> Result<()> {
    validate_invoice_id(&invoice.id)?;
    validate_amount(invoice.amount_sats)?;
    validate_fiat(invoice.display_fiat.as_deref())?;
    if invoice.expires_at <= invoice.created_at {
        return Err(invalid("invoice expiry must follow its creation time"));
    }
    if let Some(observation) = invoice.observation {
        validate_observation(&observation)?;
    }
    let script = wallet_keys::address_to_script_pubkey(&invoice.address)
        .map_err(|_| invalid("stored invoice address is invalid for the active profile"))?;
    if script.len() != 22 || script[..2] != [0x00, 0x14] {
        return Err(invalid("stored invoice address is not native SegWit v0"));
    }
    Ok(())
}

fn save_state(path: &Path, state: &State) -> Result<()> {
    let encoded = serde_json::to_vec_pretty(state)?;
    if encoded.len() as u64 > MAX_STATE_BYTES {
        return Err(invalid("checkout state file exceeds its size limit"));
    }
    crate::write_json_atomic(path, state)
}

fn acquire_lock(root: &Path) -> Result<WriterLock> {
    let deadline = Instant::now() + Duration::from_secs(30);
    loop {
        match WriterLock::acquire(root) {
            Ok(lock) => return Ok(lock),
            Err(CompanionError::Invalid(message))
                if message == "another writer holds writer.lock" =>
            {
                if Instant::now() >= deadline {
                    return Err(invalid("timed out waiting for the checkout writer lock"));
                }
                thread::sleep(Duration::from_millis(10));
            }
            Err(error) => return Err(error),
        }
    }
}

fn invalid(message: &str) -> CompanionError {
    CompanionError::Invalid(message.to_owned())
}

#[cfg(test)]
mod tests {
    use std::{
        sync::{Arc, Barrier},
        thread,
    };

    use super::*;
    use wallet_keys::restore_mnemonic;

    const TEST_MNEMONIC: &str = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";

    fn descriptor() -> String {
        restore_mnemonic(TEST_MNEMONIC, "")
            .expect("fixed BIP39 test vector is valid")
            .descriptors()
            .expect("BIP84 descriptors derive")
            .0
    }

    fn store() -> (tempfile::TempDir, Store) {
        let directory = tempfile::tempdir().expect("temporary checkout directory");
        let store = Store::initialize(directory.path(), &descriptor(), 7, 2)
            .expect("initialize watch-only checkout store");
        (directory, store)
    }

    #[test]
    fn initialization_rejects_change_branch_and_invalid_threshold() {
        let change_descriptor = restore_mnemonic(TEST_MNEMONIC, "")
            .expect("fixed BIP39 test vector is valid")
            .descriptors()
            .expect("BIP84 descriptors derive")
            .1;
        let directory = tempfile::tempdir().expect("temporary checkout directory");
        assert!(Store::initialize(directory.path(), &change_descriptor, 0, 1).is_err());

        let another_directory = tempfile::tempdir().expect("temporary checkout directory");
        assert!(Store::initialize(another_directory.path(), &descriptor(), 0, 0).is_err());
    }

    #[test]
    fn allocates_unique_receive_addresses_and_exact_bitcoin_uri() {
        let (_directory, store) = store();
        let first = store
            .create_invoice(123_450_000, 1_700_000_000, 300, Some("USD 150.00".into()))
            .expect("first invoice");
        let second = store
            .create_invoice(1, 1_700_000_001, 60, None)
            .expect("second invoice");

        assert_ne!(first.address, second.address);
        assert_eq!(
            first.bitcoin_uri(),
            format!("bitcoin:{}?amount=1.2345", first.address)
        );
        assert_eq!(
            second.bitcoin_uri(),
            format!("bitcoin:{}?amount=0.00000001", second.address)
        );
        assert_eq!(first.status(1_700_000_001), Status::Awaiting);
        assert_eq!(first.display_fiat.as_deref(), Some("USD 150.00"));
        assert!(
            store
                .create_invoice(1, 10, 60, Some("USD invalid".into()))
                .is_err()
        );
    }

    #[test]
    fn restart_preserves_invoices_and_confirmation_threshold() {
        let (directory, store) = store();
        let expected = store
            .create_invoice(50_000, 10, 100, None)
            .expect("create invoice");
        drop(store);

        let reopened = Store::open(directory.path()).expect("reopen checkout store");
        assert_eq!(reopened.confirmations().expect("threshold"), 2);
        assert_eq!(
            reopened.invoice(&expected.id).expect("lookup"),
            Some(expected.clone())
        );
        assert_eq!(reopened.list().expect("list"), vec![expected]);
    }

    #[test]
    fn settlement_can_roll_back_and_old_observations_are_rejected() {
        let (_directory, store) = store();
        let mut invoice = store
            .create_invoice(50_000, 10, 100, None)
            .expect("create invoice");
        let paid = Observation {
            observed_sats: 50_000,
            confirmed_sats: 50_000,
            updated_at: 20,
            tip_height: 100,
        };
        store
            .record_observations(&[(invoice.id.clone(), paid)])
            .expect("record confirmed amount");
        invoice.observation = Some(paid);
        assert_eq!(invoice.status(21), Status::Settled);

        let reorganized = Observation {
            observed_sats: 50_000,
            confirmed_sats: 0,
            updated_at: 21,
            tip_height: 99,
        };
        store
            .record_observations(&[(invoice.id.clone(), reorganized)])
            .expect("record reorganization rollback");
        invoice.observation = Some(reorganized);
        assert_eq!(invoice.status(22), Status::Processing);
        assert!(
            store
                .record_observations(&[(invoice.id.clone(), paid)])
                .is_err()
        );
    }

    #[test]
    fn detects_payments_after_invoice_expiration() {
        let (_directory, store) = store();
        let mut invoice = store
            .create_invoice(100_000, 10, 1, None)
            .expect("create invoice");
        assert_eq!(invoice.status(12), Status::Expired);
        let late_payment = Observation {
            observed_sats: 1,
            confirmed_sats: 0,
            updated_at: 12,
            tip_height: 500,
        };
        store
            .record_observations(&[(invoice.id.clone(), late_payment)])
            .expect("record late payment");
        invoice.observation = Some(late_payment);
        assert_eq!(invoice.status(12), Status::Partial);
    }

    #[test]
    fn concurrent_stores_do_not_reuse_child_indexes() {
        let (directory, _initial) = store();
        let barrier = Arc::new(Barrier::new(3));
        let mut threads = Vec::new();
        for now in [100, 101] {
            let path = directory.path().to_path_buf();
            let barrier = Arc::clone(&barrier);
            threads.push(thread::spawn(move || {
                let store = Store::open(&path).expect("open independent store");
                barrier.wait();
                store
                    .create_invoice(1_000, now, 60, None)
                    .expect("allocate invoice concurrently")
            }));
        }
        barrier.wait();
        let first = threads.remove(0).join().expect("first writer");
        let second = threads.remove(0).join().expect("second writer");
        assert_ne!(first.address, second.address);
    }

    #[test]
    fn rejects_unconfirmed_settlement_and_malformed_observation_batch() {
        let (_directory, store) = store();
        let invoice = store
            .create_invoice(50_000, 10, 100, None)
            .expect("create invoice");
        let unconfirmed = Observation {
            observed_sats: 50_000,
            confirmed_sats: 0,
            updated_at: 20,
            tip_height: 100,
        };
        store
            .record_observations(&[(invoice.id.clone(), unconfirmed)])
            .expect("record mempool amount");
        assert_eq!(
            store
                .invoice(&invoice.id)
                .expect("lookup")
                .expect("invoice")
                .status(21),
            Status::Processing
        );

        let invalid = Observation {
            observed_sats: 1,
            confirmed_sats: 2,
            updated_at: 21,
            tip_height: 101,
        };
        assert!(
            store
                .record_observations(&[(invoice.id.clone(), invalid)])
                .is_err()
        );
        assert_eq!(
            store
                .invoice(&invoice.id)
                .expect("lookup after rejected batch")
                .expect("invoice")
                .observation,
            Some(unconfirmed)
        );
    }

    #[test]
    fn observation_batches_are_atomic_when_a_later_entry_is_stale() {
        let (_directory, store) = store();
        let first = store
            .create_invoice(20_000, 10, 100, None)
            .expect("first invoice");
        let second = store
            .create_invoice(30_000, 11, 100, None)
            .expect("second invoice");
        let previous = Observation {
            observed_sats: 1,
            confirmed_sats: 0,
            updated_at: 20,
            tip_height: 5,
        };
        store
            .record_observations(&[(second.id.clone(), previous)])
            .expect("record second invoice baseline");
        let candidate = Observation {
            observed_sats: 10,
            confirmed_sats: 0,
            updated_at: 21,
            tip_height: 6,
        };
        assert!(
            store
                .record_observations(&[
                    (first.id.clone(), candidate),
                    (
                        second.id.clone(),
                        Observation {
                            updated_at: 19,
                            ..previous
                        }
                    )
                ])
                .is_err()
        );
        assert_eq!(
            store
                .invoice(&first.id)
                .expect("first lookup")
                .expect("first")
                .observation,
            None
        );
        assert_eq!(
            store
                .invoice(&second.id)
                .expect("second lookup")
                .expect("second")
                .observation,
            Some(previous)
        );
    }
}
