//! Watch-only on-chain invoice observation over an explicitly selected
//! Electrum endpoint.
//!
//! Electrum history is treated as untrusted input. Confirmed entries count
//! only when their transaction is locally parsed, pays the exact invoice
//! script, and has a Merkle path to a header in Harbor's validated active
//! header chain. The first pass keeps headers in memory, so a process restart
//! re-downloads and revalidates them from genesis.

use std::{
    collections::{BTreeMap, BTreeSet},
    net::{Ipv4Addr, SocketAddrV4, TcpStream},
    path::{Path, PathBuf},
    time::Duration,
};

use chain::{
    Transaction, Txid,
    electrum::ElectrumClient,
    headers::{BlockHeader, HeaderChain},
};
use transport::{Duplex, Endpoint, Gate, Role, Router};
use wallet_policy::{Conditions, NetworkPolicy};

use super::{HistoryReadiness, Invoice, Observation};
use crate::{CompanionError, Result};

const MAX_MONEY_SATS: u64 = 2_100_000_000_000_000;
const MAX_INVOICES_PER_POLL: usize = 25_000;
const MAX_HISTORY_ENTRIES_PER_POLL: usize = 100_000;
const MAX_TRANSACTIONS_PER_POLL: usize = 50_000;
const MAX_TRANSACTION_CAPTURE_BYTES: usize = 64 * 1024 * 1024;
const MAX_CHAIN_HEIGHT: u32 = 2_000_000;
const COINBASE_MATURITY: u32 = 100;
const LOOPBACK_PREFIX: &str = "tcp://127.0.0.1:";

/// Supplies replaceable point-in-time invoice observations.
///
/// Implementations must return an error for any incomplete or inconsistent
/// poll. Callers can then mark the payment source unavailable instead of
/// mistaking a partial response for a zero balance.
pub trait HistorySource {
    fn observe(
        &mut self,
        invoices: &[Invoice],
        confirmations: u32,
        now: u64,
    ) -> Result<Vec<(String, Observation)>>;
}

/// Electrum-backed invoice history source with an active-profile validated
/// header chain. This type stores no wallet keys or signing capability.
pub struct Electrum {
    client: Option<ElectrumClient<Box<dyn Duplex>>>,
    endpoint: EndpointRoute,
    readiness: HistoryReadiness,
    root: PathBuf,
    // Keep the Router alive for the lifetime of Tor-backed streams.
    _router: Option<Router>,
    headers: HeaderChain,
}

enum EndpointRoute {
    Loopback(SocketAddrV4),
    Routed(Endpoint),
}

impl Electrum {
    /// Connects to an active-profile Electrum server.
    ///
    /// Plain TCP is accepted only for the explicit IPv4 loopback form
    /// `tcp://127.0.0.1:PORT`. Other endpoints use Harbor's Tor Router and
    /// network gate; `ssl://` uses verified TLS and `tcp://` is limited by the
    /// transport parser to v3 onion hosts. There is no direct-network fallback.
    pub fn open(endpoint: &str, root: &Path, readiness: HistoryReadiness) -> Result<Self> {
        crate::check_private_directory(root)?;
        let headers = HeaderChain::active().map_err(chain_error)?;
        let endpoint = endpoint_route(endpoint)?;
        if matches!(&readiness, HistoryReadiness::LocalRbitcoin { .. })
            && !matches!(&endpoint, EndpointRoute::Loopback(_))
        {
            return Err(invalid(
                "local rbitcoin index readiness requires a loopback Electrum endpoint",
            ));
        }
        let mut source = Self {
            client: None,
            endpoint,
            readiness,
            root: root.to_path_buf(),
            _router: None,
            headers,
        };
        source.reconnect()?;
        Ok(source)
    }

    fn reconnect(&mut self) -> Result<()> {
        let stream: Box<dyn Duplex> = match &self.endpoint {
            EndpointRoute::Loopback(address) => {
                let stream = TcpStream::connect_timeout(
                    &std::net::SocketAddr::V4(*address),
                    Duration::from_secs(10),
                )?;
                stream.set_read_timeout(Some(Duration::from_secs(30)))?;
                stream.set_write_timeout(Some(Duration::from_secs(30)))?;
                Box::new(stream)
            }
            EndpointRoute::Routed(endpoint) => {
                if self._router.is_none() {
                    let gate = acquire_history_gate()?;
                    self._router = Some(Router::bootstrap(&self.root, gate).map_err(|error| {
                        invalid(format!("Electrum Tor bootstrap failed: {error}"))
                    })?);
                }
                match self
                    ._router
                    .as_mut()
                    .ok_or_else(|| invalid("Electrum router is unavailable"))?
                    .connect(Role::History, endpoint)
                {
                    Ok(stream) => stream,
                    Err(error) => {
                        self._router = None;
                        return Err(invalid(format!("Electrum route failed: {error}")));
                    }
                }
            }
        };
        match ElectrumClient::connect_active(stream) {
            Ok(client) => {
                self.client = Some(client);
                Ok(())
            }
            Err(error) => {
                self.client = None;
                self._router = None;
                Err(chain_error(error))
            }
        }
    }

    fn client_mut(&mut self) -> Result<&mut ElectrumClient<Box<dyn Duplex>>> {
        if self.client.is_none() {
            self.reconnect()?;
        }
        self.client
            .as_mut()
            .ok_or_else(|| invalid("Electrum connection is unavailable"))
    }

    fn subscribe_and_sync(&mut self, now: u64) -> Result<(u32, BlockHeader)> {
        let (height, header) = self
            .client_mut()?
            .subscribe_headers()
            .map_err(chain_error)?;
        if height > MAX_CHAIN_HEIGHT {
            return Err(invalid("Electrum tip exceeds the local header-chain limit"));
        }
        self.sync_to(height, header, now)?;
        Ok((height, header))
    }

    /// Advances or replaces the locally validated chain. Replacement is
    /// assembled from the last common prefix and adopted only by HeaderChain
    /// when it has strictly more cumulative work.
    fn sync_to(&mut self, target_height: u32, target: BlockHeader, now: u64) -> Result<()> {
        let local_height = self.headers.tip().height;
        if target_height == local_height && target.hash() == self.headers.tip().hash {
            return Ok(());
        }

        let boundary = target_height.min(local_height);
        let remote_boundary = if boundary == target_height {
            target
        } else {
            self.remote_header(boundary)?
        };
        let local_boundary = self
            .headers
            .at_height(boundary)
            .ok_or_else(|| invalid("local header chain is missing its comparison height"))?;

        if remote_boundary.hash() == local_boundary.hash {
            if target_height < local_height {
                return Err(invalid("Electrum server is behind the validated chain"));
            }
            self.append_extension(local_height, target_height, target, now)?;
        } else {
            self.reorganize_from_common_prefix(boundary, target_height, target, now)?;
        }

        let tip = self.headers.tip();
        if tip.height != target_height || tip.hash != target.hash() {
            return Err(invalid(
                "Electrum tip does not match the validated header chain",
            ));
        }
        Ok(())
    }

    fn append_extension(
        &mut self,
        local_height: u32,
        target_height: u32,
        target: BlockHeader,
        now: u64,
    ) -> Result<()> {
        if target_height == local_height {
            return Err(invalid(
                "Electrum returned a conflicting header at the local tip",
            ));
        }
        let mut next = local_height
            .checked_add(1)
            .ok_or_else(|| invalid("header height overflow"))?;
        while next <= target_height {
            let count = (target_height - next + 1).min(2_016);
            let headers = self.remote_headers(next, count)?;
            for header in headers {
                self.headers.append(header, now).map_err(chain_error)?;
                next = next
                    .checked_add(1)
                    .ok_or_else(|| invalid("header height overflow"))?;
            }
        }
        if self.headers.tip().header != target {
            return Err(invalid(
                "Electrum subscription changed while headers were syncing",
            ));
        }
        Ok(())
    }

    fn reorganize_from_common_prefix(
        &mut self,
        boundary: u32,
        target_height: u32,
        target: BlockHeader,
        now: u64,
    ) -> Result<()> {
        let remote_genesis = self.remote_header(0)?;
        if remote_genesis != BlockHeader::active_genesis() {
            return Err(invalid(
                "Electrum header stream has the wrong active genesis",
            ));
        }

        // Header histories have a common prefix by definition. Genesis was
        // checked at connect and above; binary search finds the last locally
        // validated height shared with this server.
        let mut common = 0u32;
        let mut divergent = boundary;
        while divergent.saturating_sub(common) > 1 {
            let middle = common + (divergent - common) / 2;
            let remote = self.remote_header(middle)?;
            let local = self
                .headers
                .at_height(middle)
                .ok_or_else(|| invalid("local header chain has a gap"))?;
            if remote.hash() == local.hash {
                common = middle;
            } else {
                divergent = middle;
            }
        }

        let prefix_len = usize::try_from(common)
            .ok()
            .and_then(|height| height.checked_add(1))
            .ok_or_else(|| invalid("header prefix length overflow"))?;
        let mut candidate = self
            .headers
            .iter()
            .take(prefix_len)
            .map(|entry| entry.header)
            .collect::<Vec<_>>();
        if candidate.len() != prefix_len {
            return Err(invalid("local header chain is missing its common prefix"));
        }
        let mut next = common
            .checked_add(1)
            .ok_or_else(|| invalid("header height overflow"))?;
        while next <= target_height {
            let count = (target_height - next + 1).min(2_016);
            let headers = self.remote_headers(next, count)?;
            let received = u32::try_from(headers.len())
                .map_err(|_| invalid("header response count overflow"))?;
            candidate.extend(headers);
            next = next
                .checked_add(received)
                .ok_or_else(|| invalid("header height overflow"))?;
        }
        if candidate.last().copied() != Some(target) {
            return Err(invalid(
                "Electrum subscription changed while replacing headers",
            ));
        }
        if !self
            .headers
            .reorganize(&candidate, now)
            .map_err(chain_error)?
        {
            return Err(invalid(
                "Electrum replacement chain does not have more validated work",
            ));
        }
        Ok(())
    }

    fn remote_header(&mut self, height: u32) -> Result<BlockHeader> {
        self.remote_headers(height, 1)?
            .into_iter()
            .next()
            .ok_or_else(|| invalid("Electrum returned no requested header"))
    }

    fn remote_headers(&mut self, start: u32, count: u32) -> Result<Vec<BlockHeader>> {
        let headers = self
            .client_mut()?
            .get_headers(start, count)
            .map_err(chain_error)?;
        if headers.len() != count as usize {
            return Err(invalid("Electrum returned an incomplete header range"));
        }
        Ok(headers)
    }
}

impl HistorySource for Electrum {
    fn observe(
        &mut self,
        invoices: &[Invoice],
        confirmations: u32,
        now: u64,
    ) -> Result<Vec<(String, Observation)>> {
        let result = self.observe_poll(invoices, confirmations, now);
        if result.is_err() {
            // A protocol or chain failure can leave an RPC stream midway
            // through a response. Keep the validated headers, but force the
            // next poll to open and genesis-check a fresh connection.
            self.client = None;
        }
        result
    }
}

impl Electrum {
    fn observe_poll(
        &mut self,
        invoices: &[Invoice],
        confirmations: u32,
        now: u64,
    ) -> Result<Vec<(String, Observation)>> {
        if !(1..=super::MAX_CONFIRMATIONS).contains(&confirmations) {
            return Err(invalid("confirmation threshold is outside the local limit"));
        }
        if invoices.len() > MAX_INVOICES_PER_POLL {
            return Err(invalid("invoice batch exceeds the local limit"));
        }
        validate_invoice_batch(invoices)?;

        let (tip_height, subscribed_tip) = self.subscribe_and_sync(now)?;
        let expected_hash = subscribed_tip.hash().to_display_hex();
        self.readiness.check_through(tip_height, &expected_hash)?;
        let mut tx_cache = BTreeMap::<Txid, Transaction>::new();
        let mut tx_heights = BTreeMap::<Txid, i64>::new();
        let mut verified_merkle = BTreeSet::<(Txid, u32)>::new();
        let mut captured_bytes = 0usize;
        let mut history_count = 0usize;
        let mut output = Vec::with_capacity(invoices.len());

        for invoice in invoices {
            let script = wallet_keys::address_to_script_pubkey(&invoice.address)
                .map_err(|_| invalid("invoice address is invalid for the active profile"))?;
            let history = self
                .client_mut()?
                .script_history(&script)
                .map_err(chain_error)?;
            history_count = history_count
                .checked_add(history.len())
                .ok_or_else(|| invalid("Electrum history count overflow"))?;
            if history_count > MAX_HISTORY_ENTRIES_PER_POLL {
                return Err(invalid("Electrum history exceeds the poll limit"));
            }

            let mut observed_sats = 0u64;
            let mut confirmed_sats = 0u64;
            for entry in history {
                if entry.height < -1 {
                    return Err(invalid(
                        "Electrum history has an unsupported negative height",
                    ));
                }
                if entry.height > i64::from(tip_height) {
                    return Err(invalid("Electrum history is ahead of its subscribed tip"));
                }
                if let Some(previous) = tx_heights.insert(entry.txid, entry.height)
                    && previous != entry.height
                {
                    return Err(invalid(
                        "Electrum returned conflicting heights for one transaction",
                    ));
                }
                if !tx_cache.contains_key(&entry.txid) {
                    if tx_cache.len() >= MAX_TRANSACTIONS_PER_POLL {
                        return Err(invalid("Electrum transaction count exceeds the poll limit"));
                    }
                    let transaction = self
                        .client_mut()?
                        .get_transaction(entry.txid)
                        .map_err(chain_error)?;
                    validate_transaction_amounts(&transaction)?;
                    captured_bytes = captured_bytes
                        .checked_add(estimate_transaction_storage(&transaction)?)
                        .ok_or_else(|| invalid("transaction capture size overflow"))?;
                    if captured_bytes > MAX_TRANSACTION_CAPTURE_BYTES {
                        return Err(invalid(
                            "Electrum transaction capture exceeds the memory limit",
                        ));
                    }
                    tx_cache.insert(entry.txid, transaction);
                }
                let transaction = tx_cache
                    .get(&entry.txid)
                    .ok_or_else(|| invalid("transaction cache entry disappeared"))?;
                let received = matching_output_amount(transaction, &script)?;
                if received == 0 {
                    continue;
                }
                observed_sats = add_money(observed_sats, received)?;

                if entry.height > 0 {
                    let block_height = u32::try_from(entry.height)
                        .map_err(|_| invalid("invalid confirmed transaction height"))?;
                    let header = self
                        .headers
                        .at_height(block_height)
                        .map(|entry| entry.header)
                        .ok_or_else(|| invalid("confirmed transaction header is unavailable"))?;
                    if !verified_merkle.contains(&(entry.txid, block_height)) {
                        let proof = self
                            .client_mut()?
                            .get_merkle(entry.txid, block_height)
                            .map_err(chain_error)?;
                        if !proof.verify(&header) {
                            return Err(invalid("Electrum transaction Merkle proof is invalid"));
                        }
                        verified_merkle.insert((entry.txid, block_height));
                    }
                    let depth = tip_height
                        .checked_sub(block_height)
                        .and_then(|value| value.checked_add(1))
                        .ok_or_else(|| invalid("confirmed transaction depth overflow"))?;
                    let mature = !is_coinbase(transaction) || depth >= COINBASE_MATURITY;
                    if depth >= confirmations && mature {
                        confirmed_sats = add_money(confirmed_sats, received)?;
                    }
                }
            }
            output.push((
                invoice.id.clone(),
                Observation {
                    observed_sats,
                    confirmed_sats,
                    updated_at: now,
                    tip_height,
                },
            ));
        }

        let (final_height, final_header) = self
            .client_mut()?
            .subscribe_headers()
            .map_err(chain_error)?;
        if final_height != tip_height || final_header != subscribed_tip {
            return Err(invalid("Electrum tip changed during the payment poll"));
        }
        self.readiness.check_through(tip_height, &expected_hash)?;
        Ok(output)
    }
}

fn loopback_port(endpoint: &str) -> Result<Option<u16>> {
    let Some(port) = endpoint.strip_prefix(LOOPBACK_PREFIX) else {
        if endpoint.starts_with("tcp://127.0.0.1") {
            return Err(invalid("invalid loopback Electrum port"));
        }
        return Ok(None);
    };
    if port.is_empty() || !port.bytes().all(|byte| byte.is_ascii_digit()) {
        return Err(invalid("invalid loopback Electrum port"));
    }
    let port = port
        .parse::<u16>()
        .map_err(|_| invalid("invalid loopback Electrum port"))?;
    if port == 0 {
        return Err(invalid("loopback Electrum port must be nonzero"));
    }
    Ok(Some(port))
}

fn endpoint_route(endpoint: &str) -> Result<EndpointRoute> {
    if let Some(port) = loopback_port(endpoint)? {
        return Ok(EndpointRoute::Loopback(SocketAddrV4::new(
            Ipv4Addr::LOCALHOST,
            port,
        )));
    }
    let endpoint = Endpoint::parse(endpoint).map_err(|_| invalid("invalid Electrum endpoint"))?;
    Ok(EndpointRoute::Routed(endpoint))
}

fn acquire_history_gate() -> Result<Gate> {
    Gate::acquire(
        NetworkPolicy::default(),
        Conditions {
            link: wallet_policy::Link::Wifi,
            ..Default::default()
        },
        true,
    )
    .map_err(|error| invalid(format!("Electrum network gate refused: {error}")))
}

fn validate_invoice_batch(invoices: &[Invoice]) -> Result<()> {
    let mut ids = BTreeSet::new();
    let mut addresses = BTreeSet::new();
    for invoice in invoices {
        if invoice.id.len() != 32
            || !invoice.id.bytes().all(|byte| byte.is_ascii_hexdigit())
            || invoice.address.is_empty()
            || invoice.address.len() > 128
            || invoice.amount_sats == 0
            || invoice.amount_sats > MAX_MONEY_SATS
            || invoice.expires_at <= invoice.created_at
        {
            return Err(invalid(
                "invoice terms are malformed or outside money limits",
            ));
        }
        if !ids.insert(invoice.id.as_str()) || !addresses.insert(invoice.address.as_str()) {
            return Err(invalid("invoice batch repeats an ID or receive address"));
        }
    }
    Ok(())
}

fn validate_transaction_amounts(transaction: &Transaction) -> Result<()> {
    let mut total = 0u64;
    for txout in &transaction.outputs {
        if txout.value_sats > MAX_MONEY_SATS {
            return Err(invalid(
                "transaction output exceeds the Bitcoin money limit",
            ));
        }
        total = add_money(total, txout.value_sats)?;
    }
    Ok(())
}

fn estimate_transaction_storage(transaction: &Transaction) -> Result<usize> {
    let mut size = std::mem::size_of::<Transaction>()
        .checked_add(
            transaction
                .inputs
                .len()
                .checked_mul(std::mem::size_of::<chain::TxInput>())
                .ok_or_else(|| invalid("transaction input storage size overflow"))?,
        )
        .and_then(|size| {
            transaction
                .outputs
                .len()
                .checked_mul(std::mem::size_of::<chain::TxOutput>())
                .and_then(|outputs| size.checked_add(outputs))
        })
        .ok_or_else(|| invalid("transaction storage size overflow"))?;
    for input in &transaction.inputs {
        size = size
            .checked_add(input.script_sig.len())
            .ok_or_else(|| invalid("transaction input storage size overflow"))?;
        size = size
            .checked_add(
                input
                    .witness
                    .len()
                    .checked_mul(std::mem::size_of::<Vec<u8>>())
                    .ok_or_else(|| invalid("transaction witness storage size overflow"))?,
            )
            .ok_or_else(|| invalid("transaction witness storage size overflow"))?;
        for item in &input.witness {
            size = size
                .checked_add(item.len())
                .ok_or_else(|| invalid("transaction witness storage size overflow"))?;
        }
    }
    for output in &transaction.outputs {
        size = size
            .checked_add(output.script_pubkey.len())
            .ok_or_else(|| invalid("transaction output storage size overflow"))?;
    }
    // Allow for vector growth capacity and the BTreeMap node used by the poll cache.
    size.checked_mul(2)
        .and_then(|size| size.checked_add(128))
        .ok_or_else(|| invalid("transaction capture size overflow"))
}

fn matching_output_amount(transaction: &Transaction, script: &[u8]) -> Result<u64> {
    let mut amount = 0u64;
    for txout in &transaction.outputs {
        if txout.script_pubkey == script {
            amount = add_money(amount, txout.value_sats)?;
        }
    }
    Ok(amount)
}

fn add_money(current: u64, increment: u64) -> Result<u64> {
    let total = current
        .checked_add(increment)
        .ok_or_else(|| invalid("observed amount overflow"))?;
    if total > MAX_MONEY_SATS {
        return Err(invalid("observed amount exceeds the Bitcoin money limit"));
    }
    Ok(total)
}

fn is_coinbase(transaction: &Transaction) -> bool {
    transaction.inputs.len() == 1
        && transaction.inputs[0].previous_output.txid.0 == chain::Hash256::ZERO
        && transaction.inputs[0].previous_output.vout == u32::MAX
}

fn chain_error(error: chain::Error) -> CompanionError {
    invalid(format!(
        "Electrum response or chain validation failed: {error}"
    ))
}

fn invalid(message: impl Into<String>) -> CompanionError {
    CompanionError::Invalid(message.into())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[cfg(feature = "regtest")]
    use chain::{Hash256, Network as ChainNetwork, headers::HEADER_BYTES};
    #[cfg(feature = "regtest")]
    use serde_json::{Value, json};
    #[cfg(feature = "regtest")]
    use std::{
        io::{BufRead, BufReader, Cursor, Read, Write},
        net::TcpListener,
        thread,
    };

    #[test]
    fn loopback_endpoint_is_explicit_and_strict() {
        assert_eq!(
            loopback_port("tcp://127.0.0.1:50001").unwrap(),
            Some(50_001)
        );
        assert!(loopback_port("tcp://127.0.0.1:0").is_err());
        assert!(loopback_port("tcp://127.0.0.1:abc").is_err());
        assert!(loopback_port("tcp://127.0.0.1:50001/extra").is_err());
        assert_eq!(loopback_port("tcp://v3-address.onion:50001").unwrap(), None);
        assert_eq!(loopback_port("ssl://electrum.example:50002").unwrap(), None);
    }

    #[cfg(feature = "regtest")]
    #[test]
    fn loopback_stream_reconnects_after_a_poll_failure() {
        let genesis = BlockHeader::active_genesis();
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let port = listener.local_addr().unwrap().port();
        let server = thread::spawn(move || {
            let (mut first, _) = listener.accept().unwrap();
            first
                .set_read_timeout(Some(Duration::from_secs(5)))
                .unwrap();
            reply_once(&mut first, json!(["fixture", "1.4"]));
            reply_once(&mut first, json!(hex::encode(genesis.serialize())));
            drop(first); // simulate the server closing an idle connection

            let (mut second, _) = listener.accept().unwrap();
            second
                .set_read_timeout(Some(Duration::from_secs(5)))
                .unwrap();
            reply_once(&mut second, json!(["fixture", "1.4"]));
            reply_once(&mut second, json!(hex::encode(genesis.serialize())));
            reply_once(&mut second, subscribe(0, genesis));
            reply_once(&mut second, subscribe(0, genesis));
        });
        let root = tempfile::tempdir().unwrap();
        crate::restrict_directory(root.path()).unwrap();
        let mut source = Electrum::open(
            &format!("tcp://127.0.0.1:{port}"),
            root.path(),
            HistoryReadiness::ExplicitlyTrusted,
        )
        .unwrap();

        assert!(
            source
                .observe(
                    &[],
                    1,
                    u64::from(ChainNetwork::active().params().genesis_time) + 10
                )
                .is_err()
        );
        let recovered = source
            .observe(
                &[],
                1,
                u64::from(ChainNetwork::active().params().genesis_time) + 11,
            )
            .unwrap();
        assert!(recovered.is_empty());
        server.join().unwrap();
    }

    #[cfg(feature = "regtest")]
    #[test]
    fn behind_local_index_cannot_report_an_empty_invoice_as_awaiting() {
        let genesis = BlockHeader::active_genesis();
        let (invoice, _) = invoice_fixture(10_000);
        let mut source = source_with(vec![
            json!(hex::encode(genesis.serialize())),
            subscribe(0, genesis),
        ]);
        source.readiness = HistoryReadiness::AlwaysBehind;

        let error = source
            .observe(
                &[invoice],
                1,
                u64::from(ChainNetwork::active().params().genesis_time) + 10,
            )
            .unwrap_err();

        assert!(
            error.to_string().contains("scripthash index is behind"),
            "unexpected error: {error}"
        );
        assert!(
            source.client.is_none(),
            "failed poll discards the Electrum stream"
        );
    }

    #[cfg(feature = "regtest")]
    #[test]
    fn regtest_mempool_and_confirmed_receipts_are_separate() {
        let (invoice, script) = invoice_fixture(50_000);
        let raw = transaction(&[(script.clone(), 50_000)], false);
        let parsed = Transaction::parse(&raw).unwrap();

        let mut mempool = source_with(vec![
            json!(hex::encode(BlockHeader::active_genesis().serialize())),
            subscribe(0, BlockHeader::active_genesis()),
            json!([{"tx_hash": parsed.txid.to_display_hex(), "height": 0}]),
            json!(hex::encode(&raw)),
            subscribe(0, BlockHeader::active_genesis()),
        ]);
        let pending = mempool
            .observe(
                std::slice::from_ref(&invoice),
                1,
                u64::from(ChainNetwork::active().params().genesis_time) + 10,
            )
            .unwrap();
        assert_eq!(pending[0].1.observed_sats, 50_000);
        assert_eq!(pending[0].1.confirmed_sats, 0);

        let header = mine_header(
            BlockHeader::active_genesis(),
            parsed.txid.0,
            ChainNetwork::active().params().genesis_time + 1,
        );
        let mut confirmed = source_with(vec![
            json!(hex::encode(BlockHeader::active_genesis().serialize())),
            subscribe(1, header),
            headers(&[BlockHeader::active_genesis()]),
            headers(&[header]),
            json!([{"tx_hash": parsed.txid.to_display_hex(), "height": 1}]),
            json!(hex::encode(&raw)),
            json!({"block_height": 1, "pos": 0, "merkle": []}),
            subscribe(1, header),
        ]);
        let paid = confirmed
            .observe(
                std::slice::from_ref(&invoice),
                1,
                u64::from(ChainNetwork::active().params().genesis_time) + 11,
            )
            .unwrap();
        assert_eq!(paid[0].1.observed_sats, 50_000);
        assert_eq!(paid[0].1.confirmed_sats, 50_000);
        assert_eq!(paid[0].1.tip_height, 1);
    }

    #[cfg(feature = "regtest")]
    #[test]
    fn matching_script_and_merkle_path_are_required() {
        let (invoice, script) = invoice_fixture(50_000);
        let decoy_script = [0x51];
        let raw = transaction(
            &[(decoy_script.to_vec(), 900_000), (script.clone(), 50_000)],
            false,
        );
        let parsed = Transaction::parse(&raw).unwrap();
        let header = mine_header(
            BlockHeader::active_genesis(),
            parsed.txid.0,
            ChainNetwork::active().params().genesis_time + 1,
        );

        let mut valid = source_with(vec![
            json!(hex::encode(BlockHeader::active_genesis().serialize())),
            subscribe(1, header),
            headers(&[BlockHeader::active_genesis()]),
            headers(&[header]),
            json!([{"tx_hash": parsed.txid.to_display_hex(), "height": 1}]),
            json!(hex::encode(&raw)),
            json!({"block_height": 1, "pos": 0, "merkle": []}),
            subscribe(1, header),
        ]);
        let result = valid
            .observe(
                std::slice::from_ref(&invoice),
                1,
                u64::from(ChainNetwork::active().params().genesis_time) + 12,
            )
            .unwrap();
        assert_eq!(result[0].1.confirmed_sats, 50_000);

        let mut invalid_proof = source_with(vec![
            json!(hex::encode(BlockHeader::active_genesis().serialize())),
            subscribe(1, header),
            headers(&[BlockHeader::active_genesis()]),
            headers(&[header]),
            json!([{"tx_hash": parsed.txid.to_display_hex(), "height": 1}]),
            json!(hex::encode(&raw)),
            json!({"block_height": 1, "pos": 0, "merkle": [hex::encode([0x55; 32])]}),
            subscribe(1, header),
        ]);
        assert!(
            invalid_proof
                .observe(
                    std::slice::from_ref(&invoice),
                    1,
                    u64::from(ChainNetwork::active().params().genesis_time) + 12,
                )
                .is_err()
        );
    }

    #[cfg(feature = "regtest")]
    #[test]
    fn immature_coinbase_is_observed_but_not_settled() {
        let (invoice, script) = invoice_fixture(50_000);
        let raw = transaction(&[(script, 50_000)], true);
        let parsed = Transaction::parse(&raw).unwrap();
        let header = mine_header(
            BlockHeader::active_genesis(),
            parsed.txid.0,
            ChainNetwork::active().params().genesis_time + 1,
        );
        let mut source = source_with(vec![
            json!(hex::encode(BlockHeader::active_genesis().serialize())),
            subscribe(1, header),
            headers(&[BlockHeader::active_genesis()]),
            headers(&[header]),
            json!([{"tx_hash": parsed.txid.to_display_hex(), "height": 1}]),
            json!(hex::encode(&raw)),
            json!({"block_height": 1, "pos": 0, "merkle": []}),
            subscribe(1, header),
        ]);
        let result = source
            .observe(
                std::slice::from_ref(&invoice),
                1,
                u64::from(ChainNetwork::active().params().genesis_time) + 13,
            )
            .unwrap();
        assert_eq!(result[0].1.observed_sats, 50_000);
        assert_eq!(result[0].1.confirmed_sats, 0);
    }

    #[cfg(feature = "regtest")]
    #[test]
    fn longer_valid_reorg_replaces_payment_view() {
        let (invoice, script) = invoice_fixture(50_000);
        let raw = transaction(&[(script, 50_000)], false);
        let paid = Transaction::parse(&raw).unwrap();
        let genesis = BlockHeader::active_genesis();
        let first = mine_header(
            genesis,
            paid.txid.0,
            ChainNetwork::active().params().genesis_time + 1,
        );
        let fork_first = mine_header(
            genesis,
            Hash256([0x42; 32]),
            ChainNetwork::active().params().genesis_time + 2,
        );
        let fork_second = mine_header(
            fork_first,
            Hash256([0x43; 32]),
            ChainNetwork::active().params().genesis_time + 3,
        );

        let mut source = source_with(vec![
            json!(hex::encode(genesis.serialize())),
            // First poll: a confirmed payment on the original branch.
            subscribe(1, first),
            headers(&[genesis]),
            headers(&[first]),
            json!([{"tx_hash": paid.txid.to_display_hex(), "height": 1}]),
            json!(hex::encode(&raw)),
            json!({"block_height": 1, "pos": 0, "merkle": []}),
            subscribe(1, first),
            // Second poll: a longer branch invalidates the old payment block.
            subscribe(2, fork_second),
            headers(&[fork_first]),
            headers(&[genesis]),
            headers(&[fork_first, fork_second]),
            json!([]),
            subscribe(2, fork_second),
        ]);
        let now = u64::from(ChainNetwork::active().params().genesis_time);
        let first_result = source
            .observe(std::slice::from_ref(&invoice), 1, now + 14)
            .unwrap();
        assert_eq!(first_result[0].1.confirmed_sats, 50_000);
        let after_reorg = source
            .observe(std::slice::from_ref(&invoice), 1, now + 15)
            .unwrap();
        assert_eq!(after_reorg[0].1.observed_sats, 0);
        assert_eq!(after_reorg[0].1.confirmed_sats, 0);
        assert_eq!(after_reorg[0].1.tip_height, 2);
    }

    #[cfg(feature = "regtest")]
    struct Fixture {
        input: Cursor<Vec<u8>>,
        output: Vec<u8>,
    }

    #[cfg(feature = "regtest")]
    impl Read for Fixture {
        fn read(&mut self, bytes: &mut [u8]) -> std::io::Result<usize> {
            self.input.read(bytes)
        }
    }

    #[cfg(feature = "regtest")]
    impl Write for Fixture {
        fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
            self.output.extend_from_slice(bytes);
            Ok(bytes.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    #[cfg(feature = "regtest")]
    fn source_with(responses: Vec<Value>) -> Electrum {
        let mut lines = Vec::new();
        // Every active Electrum connection negotiates `server.version` before
        // asking for the selected network's genesis header.
        let mut results = vec![json!(["fixture", "1.4"])];
        results.extend(responses);
        for (index, result) in results.into_iter().enumerate() {
            let id = index + 1;
            lines.extend_from_slice(
                serde_json::to_string(&json!({"id": id, "result": result}))
                    .unwrap()
                    .as_bytes(),
            );
            lines.push(b'\n');
        }
        let fixture = Fixture {
            input: Cursor::new(lines),
            output: Vec::new(),
        };
        let stream: Box<dyn Duplex> = Box::new(fixture);
        let client = ElectrumClient::connect_active(stream).unwrap();
        Electrum {
            client: Some(client),
            endpoint: EndpointRoute::Loopback(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 1)),
            readiness: HistoryReadiness::ExplicitlyTrusted,
            root: PathBuf::new(),
            _router: None,
            headers: HeaderChain::active().unwrap(),
        }
    }

    #[cfg(feature = "regtest")]
    fn invoice_fixture(amount_sats: u64) -> (Invoice, Vec<u8>) {
        let mut script = vec![0x00, 0x14];
        script.extend_from_slice(&[0x24; 20]);
        let address = wallet_keys::script_pubkey_to_address(&script).unwrap();
        (
            Invoice {
                id: "11".repeat(16),
                address,
                amount_sats,
                created_at: 1,
                expires_at: 100,
                display_fiat: None,
                observation: None,
            },
            script,
        )
    }

    #[cfg(feature = "regtest")]
    fn transaction(outputs: &[(Vec<u8>, u64)], coinbase: bool) -> Vec<u8> {
        let mut raw = Vec::new();
        raw.extend_from_slice(&1i32.to_le_bytes());
        raw.push(1); // input count
        raw.extend_from_slice(if coinbase { &[0; 32] } else { &[0x77; 32] });
        raw.extend_from_slice(&if coinbase { u32::MAX } else { 0 }.to_le_bytes());
        if coinbase {
            raw.push(2);
            raw.extend_from_slice(&[1, 1]);
        } else {
            raw.push(0);
        }
        raw.extend_from_slice(&u32::MAX.to_le_bytes());
        raw.push(u8::try_from(outputs.len()).unwrap());
        for (script, value) in outputs {
            raw.extend_from_slice(&value.to_le_bytes());
            raw.push(u8::try_from(script.len()).unwrap());
            raw.extend_from_slice(script);
        }
        raw.extend_from_slice(&0u32.to_le_bytes());
        raw
    }

    #[cfg(feature = "regtest")]
    fn mine_header(previous: BlockHeader, merkle_root: Hash256, time: u32) -> BlockHeader {
        let mut raw = [0u8; HEADER_BYTES];
        raw[..4].copy_from_slice(&4i32.to_le_bytes());
        raw[4..36].copy_from_slice(&previous.hash().0);
        raw[36..68].copy_from_slice(&merkle_root.0);
        raw[68..72].copy_from_slice(&time.to_le_bytes());
        raw[72..76].copy_from_slice(&ChainNetwork::active().params().genesis_bits.to_le_bytes());
        for nonce in 0..=u32::MAX {
            raw[76..80].copy_from_slice(&nonce.to_le_bytes());
            let header = BlockHeader::parse(&raw).unwrap();
            if header.has_valid_proof_of_work_for(ChainNetwork::active()) {
                return header;
            }
        }
        unreachable!("regtest nonce space exhausted")
    }

    #[cfg(feature = "regtest")]
    fn subscribe(height: u32, header: BlockHeader) -> Value {
        json!({
            "height": height,
            "hex": hex::encode(header.serialize()),
        })
    }

    #[cfg(feature = "regtest")]
    fn headers(headers: &[BlockHeader]) -> Value {
        json!({
            "count": headers.len(),
            "hex": headers
                .iter()
                .map(|header| hex::encode(header.serialize()))
                .collect::<String>(),
        })
    }

    #[cfg(feature = "regtest")]
    fn reply_once(stream: &mut TcpStream, result: Value) {
        let mut reader = BufReader::new(stream.try_clone().unwrap());
        let mut line = String::new();
        reader.read_line(&mut line).unwrap();
        let request: Value = serde_json::from_str(&line).unwrap();
        let response = json!({
            "id": request["id"],
            "result": result,
        });
        let mut bytes = serde_json::to_vec(&response).unwrap();
        bytes.push(b'\n');
        stream.write_all(&bytes).unwrap();
        stream.flush().unwrap();
    }
}
