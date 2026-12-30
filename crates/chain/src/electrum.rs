//! Electrum JSON-RPC over a caller-owned synchronous Read + Write stream.
//! The transport performs no dialing, TLS, Tor, or certificate policy.
//! Requests have an absolute response deadline, but the caller must configure
//! finite per-I/O timeouts because a generic blocking stream cannot be
//! interrupted while `Read` or `Write` is in progress.
//! History and heights remain untrusted; sync_script verifies transaction IDs
//! and matching output scripts but does not prove block inclusion.

use crate::{
    Error, Hash256, Network, Result, Transaction, Txid,
    hash::{decode_hex, encode_hex},
    headers::{BlockHeader, MerkleProof},
};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::io::{self, BufRead, BufReader, ErrorKind, Read, Write};
use std::time::{Duration, Instant};

const MAX_RPC_LINE_BYTES: usize = 2 * 1024 * 1024;
const MAX_RPC_RESPONSE_BYTES: usize = 16 * 1024 * 1024;
const MAX_HISTORY_ENTRIES: usize = 100_000;
const MAX_NOTIFICATIONS_PER_CALL: usize = 1_000;
const MAX_HEADERS_PER_CALL: u32 = 2_016;
const RPC_RESPONSE_TIMEOUT: Duration = Duration::from_secs(120);

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct HistoryEntry {
    pub txid: Txid,
    pub height: i64,
}

/// Output whose txid and exact script were checked locally. history_height is
/// an Electrum claim until separately proven by a merkle/header check.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PaymentOutput {
    pub txid: Txid,
    pub vout: u32,
    pub value_sats: u64,
    pub script_pubkey: Vec<u8>,
    pub history_height: i64,
}

pub struct ElectrumClient<S> {
    reader: BufReader<S>,
    next_id: u64,
    network: Network,
    network_checked: bool,
    negotiated_version: Option<(String, String)>,
    received_bytes: u64,
}

impl<S: Read + Write> ElectrumClient<S> {
    pub fn new(stream: S) -> Self {
        Self::for_network(Network::active(), stream)
    }

    pub fn for_network(network: Network, stream: S) -> Self {
        Self {
            reader: BufReader::new(stream),
            next_id: 1,
            network,
            network_checked: false,
            negotiated_version: None,
            received_bytes: 0,
        }
    }

    /// Creates a client and pins its connection to Testnet4 before returning.
    pub fn connect_testnet4(stream: S) -> Result<Self> {
        let mut client = Self::for_network(Network::Testnet4, stream);
        client.check_testnet4()?;
        Ok(client)
    }

    /// Creates a client and checks its server against the build-selected genesis.
    pub fn connect_active(stream: S) -> Result<Self> {
        let mut client = Self::new(stream);
        client.check_active()?;
        Ok(client)
    }

    pub fn network(&self) -> Network {
        self.network
    }

    /// Number of response bytes consumed from this server connection.
    pub fn received_bytes(&self) -> u64 {
        self.received_bytes
    }

    pub fn into_inner(self) -> S {
        self.reader.into_inner()
    }

    pub fn server_version(
        &mut self,
        client_name: &str,
        protocol_version: &str,
    ) -> Result<(String, String)> {
        if let Some(version) = &self.negotiated_version {
            return Ok(version.clone());
        }
        let value = self.request("server.version", json!([client_name, protocol_version]))?;
        let array = value
            .as_array()
            .ok_or(Error::InvalidData("server.version must return a pair"))?;
        if array.len() != 2 {
            return Err(Error::InvalidData("server.version must return a pair"));
        }
        let version = (
            array[0]
                .as_str()
                .ok_or(Error::InvalidData("invalid Electrum server name"))?
                .to_owned(),
            array[1]
                .as_str()
                .ok_or(Error::InvalidData("invalid Electrum protocol version"))?
                .to_owned(),
        );
        if version.1 != "1.4" && !version.1.starts_with("1.4.") {
            return Err(Error::InvalidData(
                "Electrum server did not negotiate the supported 1.4 protocol",
            ));
        }
        self.negotiated_version = Some(version.clone());
        Ok(version)
    }

    /// Pins the server connection to the build-selected network genesis.
    pub fn check_active(&mut self) -> Result<()> {
        self.check_network(Network::active())
    }

    /// Pins the server connection to Testnet4 by checking the canonical genesis header.
    pub fn check_testnet4(&mut self) -> Result<()> {
        self.check_network(Network::Testnet4)
    }

    fn check_network(&mut self, network: Network) -> Result<()> {
        self.network_checked = false;
        // Electrum Protocol 1.6 requires version negotiation to be the first
        // request on the wire. Pin the compatible 1.4 shape so older servers
        // remain usable; get_headers also accepts the 1.6+ `headers` form.
        self.server_version("Harbor", "1.4")?;
        let value = self.request("blockchain.block.header", json!([0]))?;
        let header = parse_header_value(&value)?;
        if header.hash() != network.params().genesis_hash {
            return Err(Error::InvalidData("Electrum server genesis mismatch"));
        }
        self.network = network;
        self.network_checked = true;
        Ok(())
    }

    /// Subscribes to chain-tip notifications and returns the current height/header.
    pub fn subscribe_headers(&mut self) -> Result<(u32, BlockHeader)> {
        self.require_active()?;
        let value = self.request("blockchain.headers.subscribe", json!([]))?;
        let height = value
            .get("height")
            .and_then(Value::as_u64)
            .and_then(|height| u32::try_from(height).ok())
            .ok_or(Error::InvalidData("invalid Electrum header height"))?;
        let header = parse_header_value(&value)?;
        Ok((height, header))
    }

    /// Fetches at most 2016 serialized headers beginning at the requested height.
    pub fn get_headers(&mut self, start: u32, count: u32) -> Result<Vec<BlockHeader>> {
        self.require_active()?;
        if count == 0 || count > MAX_HEADERS_PER_CALL {
            return Err(Error::InvalidData(
                "header request count must be between 1 and 2016",
            ));
        }
        start.checked_add(count - 1).ok_or(Error::Overflow)?;
        let value = self.request("blockchain.block.headers", json!([start, count]))?;
        let actual = value
            .get("count")
            .and_then(Value::as_u64)
            .and_then(|count| u32::try_from(count).ok())
            .ok_or(Error::InvalidData("invalid Electrum header response count"))?;
        if actual > count {
            return Err(Error::InvalidData(
                "Electrum returned more headers than requested",
            ));
        }
        let headers = match (value.get("hex"), value.get("headers")) {
            (Some(_), Some(_)) => {
                return Err(Error::InvalidData(
                    "Electrum header response has conflicting encodings",
                ));
            }
            (Some(hex), None) => {
                let hex = hex
                    .as_str()
                    .ok_or(Error::InvalidData("header response hex is not a string"))?;
                if hex.len() != actual as usize * crate::headers::HEADER_BYTES * 2 {
                    return Err(Error::InvalidData(
                        "header response byte count does not match count",
                    ));
                }
                let raw = decode_hex(hex)?;
                raw.as_chunks::<{ crate::headers::HEADER_BYTES }>()
                    .0
                    .iter()
                    .map(|chunk| BlockHeader::parse(chunk))
                    .collect::<Result<Vec<_>>>()?
            }
            (None, Some(headers)) => {
                let headers = headers.as_array().ok_or(Error::InvalidData(
                    "header response headers is not an array",
                ))?;
                if headers.len() != actual as usize {
                    return Err(Error::InvalidData(
                        "header response byte count does not match count",
                    ));
                }
                headers
                    .iter()
                    .map(|header| {
                        let hex = header.as_str().ok_or(Error::InvalidData(
                            "header response contains a non-string header",
                        ))?;
                        if hex.len() != crate::headers::HEADER_BYTES * 2 {
                            return Err(Error::InvalidData(
                                "header response contains a header with invalid length",
                            ));
                        }
                        let raw = decode_hex(hex)?;
                        let bytes: [u8; crate::headers::HEADER_BYTES] = raw
                            .try_into()
                            .map_err(|_| Error::InvalidData("invalid Electrum header length"))?;
                        BlockHeader::parse(&bytes)
                    })
                    .collect::<Result<Vec<_>>>()?
            }
            (None, None) => {
                return Err(Error::InvalidData(
                    "header response has neither hex nor headers",
                ));
            }
        };
        if headers.len() != actual as usize {
            return Err(Error::InvalidData(
                "header response byte count does not match count",
            ));
        }
        Ok(headers)
    }

    /// Fetches an Electrum merkle branch. The server omits total transaction
    /// count, so the returned proof can prove the path to a header root but
    /// cannot independently check tree width or mutation.
    pub fn get_merkle(&mut self, txid: Txid, height: u32) -> Result<MerkleProof> {
        self.require_active()?;
        let value = self.request(
            "blockchain.transaction.get_merkle",
            json!([txid.to_display_hex(), height]),
        )?;
        let block_height = value
            .get("block_height")
            .and_then(Value::as_u64)
            .and_then(|height| u32::try_from(height).ok())
            .ok_or(Error::InvalidData("invalid Electrum merkle height"))?;
        if block_height != height {
            return Err(Error::InvalidData(
                "Electrum merkle response height mismatch",
            ));
        }
        let transaction_index = value
            .get("pos")
            .and_then(Value::as_u64)
            .and_then(|pos| u32::try_from(pos).ok())
            .ok_or(Error::InvalidData("invalid Electrum transaction position"))?;
        let branch = value
            .get("merkle")
            .and_then(Value::as_array)
            .ok_or(Error::InvalidData(
                "Electrum merkle branch must be an array",
            ))?;
        if branch.len() > 32 {
            return Err(Error::InvalidData(
                "Electrum merkle branch exceeds depth limit",
            ));
        }
        let branch = branch
            .iter()
            .map(|hash| {
                Hash256::from_display_hex(
                    hash.as_str()
                        .ok_or(Error::InvalidData("invalid Electrum merkle hash"))?,
                )
            })
            .collect::<Result<Vec<_>>>()?;
        Ok(MerkleProof {
            txid,
            transaction_index,
            total_transactions: None,
            branch,
        })
    }

    /// Returns history for raw scriptPubKey bytes. Electrum uses reversed SHA256(script).
    pub fn script_history(&mut self, script_pubkey: &[u8]) -> Result<Vec<HistoryEntry>> {
        self.require_active()?;
        let value = self.request(
            "blockchain.scripthash.get_history",
            json!([electrum_scripthash(script_pubkey)]),
        )?;
        let entries = value
            .as_array()
            .ok_or(Error::InvalidData("Electrum history must be an array"))?;
        if entries.len() > MAX_HISTORY_ENTRIES {
            return Err(Error::InvalidData("Electrum history exceeds local limit"));
        }
        let mut out = Vec::with_capacity(entries.len());
        let mut seen = std::collections::HashSet::with_capacity(entries.len());
        for entry in entries {
            let txid = Txid::from_display_hex(
                entry
                    .get("tx_hash")
                    .and_then(Value::as_str)
                    .ok_or(Error::InvalidData("history entry has no tx_hash"))?,
            )?;
            let height = entry
                .get("height")
                .and_then(Value::as_i64)
                .ok_or(Error::InvalidData("history entry has no height"))?;
            if !seen.insert(txid) {
                return Err(Error::InvalidData(
                    "duplicate transaction in Electrum history",
                ));
            }
            out.push(HistoryEntry { txid, height });
        }
        Ok(out)
    }

    /// Fetches a transaction, parses it, and checks its txid against the request.
    pub fn get_transaction(&mut self, txid: Txid) -> Result<Transaction> {
        self.require_active()?;
        let value = self.request("blockchain.transaction.get", json!([txid.to_display_hex()]))?;
        let hex = value.as_str().ok_or(Error::InvalidData(
            "transaction.get must return raw transaction hex",
        ))?;
        if hex.len() > crate::transaction::MAX_TRANSACTION_BYTES * 2 {
            return Err(Error::InvalidData(
                "remote transaction exceeds local size limit",
            ));
        }
        let raw = decode_hex(hex)?;
        let transaction = Transaction::parse(&raw)?;
        if transaction.txid != txid {
            return Err(Error::InvalidData(
                "Electrum transaction bytes do not match requested txid",
            ));
        }
        Ok(transaction)
    }

    /// Resolves server history into outputs with the exact requested scriptPubKey.
    pub fn sync_script(&mut self, script_pubkey: &[u8]) -> Result<Vec<PaymentOutput>> {
        let history = self.script_history(script_pubkey)?;
        let mut payments = Vec::new();
        for entry in history {
            let transaction = self.get_transaction(entry.txid)?;
            for (vout, output) in transaction.outputs.iter().enumerate() {
                if output.script_pubkey == script_pubkey {
                    payments.push(PaymentOutput {
                        txid: transaction.txid,
                        vout: u32::try_from(vout).map_err(|_| Error::Overflow)?,
                        value_sats: output.value_sats,
                        script_pubkey: output.script_pubkey.clone(),
                        history_height: entry.height,
                    });
                }
            }
        }
        Ok(payments)
    }

    /// Submits a parsed transaction and checks the returned txid.
    pub fn broadcast_transaction(&mut self, raw_transaction: &[u8]) -> Result<Txid> {
        self.require_active()?;
        let transaction = Transaction::parse(raw_transaction)?;
        let value = self.request(
            "blockchain.transaction.broadcast",
            json!([encode_hex(raw_transaction)]),
        )?;
        let returned = Txid::from_display_hex(
            value
                .as_str()
                .ok_or(Error::InvalidData("broadcast must return a txid string"))?,
        )?;
        if returned != transaction.txid {
            return Err(Error::InvalidData(
                "Electrum broadcast returned a different txid",
            ));
        }
        Ok(returned)
    }

    fn require_active(&self) -> Result<()> {
        if self.network_checked && self.network == Network::active() {
            Ok(())
        } else {
            Err(Error::InvalidData(
                "Electrum connection must pass active-genesis check first",
            ))
        }
    }

    fn request(&mut self, method: &str, params: Value) -> Result<Value> {
        let id = self.next_id;
        self.next_id = self.next_id.checked_add(1).ok_or(Error::Overflow)?;
        let deadline = Instant::now() + RPC_RESPONSE_TIMEOUT;
        let mut request =
            serde_json::to_vec(&json!({"id": id, "method": method, "params": params}))?;
        request.push(b'\n');
        self.reader.get_mut().write_all(&request)?;
        self.reader.get_mut().flush()?;
        let mut notifications = 0usize;
        let mut response_bytes = 0usize;
        loop {
            let line = read_bounded_line(&mut self.reader, MAX_RPC_LINE_BYTES, deadline)?;
            response_bytes = response_bytes
                .checked_add(line.len())
                .ok_or(Error::Overflow)?;
            self.received_bytes = self
                .received_bytes
                .checked_add(u64::try_from(line.len()).map_err(|_| Error::Overflow)?)
                .ok_or(Error::Overflow)?;
            if response_bytes > MAX_RPC_RESPONSE_BYTES {
                return Err(Error::InvalidData("Electrum response exceeds byte budget"));
            }
            let message: Value = serde_json::from_slice(&line)?;
            let Some(response_id) = message.get("id") else {
                notifications += 1;
                if notifications > MAX_NOTIFICATIONS_PER_CALL {
                    return Err(Error::InvalidData(
                        "too many Electrum notifications during request",
                    ));
                }
                continue;
            };
            if response_id != &Value::from(id) {
                return Err(Error::InvalidData("unexpected Electrum response id"));
            }
            if let Some(error) = message.get("error").filter(|value| !value.is_null()) {
                let code = error.get("code").and_then(Value::as_i64).unwrap_or(-1);
                return Err(Error::Rpc { code });
            }
            return message
                .get("result")
                .cloned()
                .ok_or(Error::InvalidData("Electrum response has no result"));
        }
    }
}

fn parse_header_value(value: &Value) -> Result<BlockHeader> {
    let hex = value
        .as_str()
        .or_else(|| value.get("hex").and_then(Value::as_str))
        .ok_or(Error::InvalidData("Electrum header response has no hex"))?;
    let raw = decode_hex(hex)?;
    BlockHeader::parse(&raw)
}

pub fn electrum_scripthash(script_pubkey: &[u8]) -> String {
    let mut hash = Sha256::digest(script_pubkey).to_vec();
    hash.reverse();
    encode_hex(&hash)
}

fn read_bounded_line<R: BufRead>(
    reader: &mut R,
    limit: usize,
    deadline: Instant,
) -> Result<Vec<u8>> {
    let mut out = Vec::new();
    loop {
        check_response_deadline(deadline)?;
        let available = reader.fill_buf()?;
        check_response_deadline(deadline)?;
        if available.is_empty() {
            return Err(Error::InvalidData(
                "Electrum stream ended before a response line",
            ));
        }
        let count = available
            .iter()
            .position(|byte| *byte == b'\n')
            .map_or(available.len(), |index| index + 1);
        if out.len().checked_add(count).ok_or(Error::Overflow)? > limit {
            return Err(Error::InvalidData(
                "Electrum response line exceeds local size limit",
            ));
        }
        let ends_line = available.get(count.saturating_sub(1)) == Some(&b'\n');
        out.extend_from_slice(&available[..count]);
        reader.consume(count);
        if ends_line {
            out.pop();
            if out.last() == Some(&b'\r') {
                out.pop();
            }
            return Ok(out);
        }
    }
}

fn check_response_deadline(deadline: Instant) -> Result<()> {
    if Instant::now() >= deadline {
        return Err(
            io::Error::new(ErrorKind::TimedOut, "Electrum response deadline exceeded").into(),
        );
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{Cursor, Read, Write};
    #[derive(Debug)]
    struct Fixture {
        input: Cursor<Vec<u8>>,
        output: Vec<u8>,
    }
    impl Read for Fixture {
        fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
            self.input.read(buf)
        }
    }
    impl Write for Fixture {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            self.output.extend_from_slice(buf);
            Ok(buf.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    #[derive(Debug)]
    struct SlowDripFixture {
        input: Cursor<Vec<u8>>,
        delay: Duration,
    }

    impl Read for SlowDripFixture {
        fn read(&mut self, output: &mut [u8]) -> std::io::Result<usize> {
            std::thread::sleep(self.delay);
            let count = output.len().min(1);
            self.input.read(&mut output[..count])
        }
    }

    impl Write for SlowDripFixture {
        fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
            Ok(bytes.len())
        }

        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    #[test]
    fn scripthash_is_sha256_reversed() {
        assert_eq!(
            electrum_scripthash(b""),
            "55b852781b9995a44c939b64e441ae2724b96f99c8f4fb9a141cfc9842c4b0e3"
        );
    }
    #[test]
    fn rejects_wrong_response_id() {
        let stream = Fixture {
            input: Cursor::new(b"{\"id\":9,\"result\":\"00\"}\n".to_vec()),
            output: vec![],
        };
        assert!(ElectrumClient::new(stream).check_testnet4().is_err());
    }
    #[test]
    fn testnet4_genesis_check_gates_chain_methods() {
        let header = BlockHeader::testnet4_genesis();
        let response = format!(
            "{{\"id\":1,\"result\":[\"fixture\",\"1.4\"]}}\n{{\"id\":2,\"result\":\"{}\"}}\n",
            encode_hex(&header.serialize())
        );
        let stream = Fixture {
            input: Cursor::new(response.into_bytes()),
            output: vec![],
        };
        let mut client = ElectrumClient::new(stream);
        assert!(client.script_history(&[0x51]).is_err());
        client.check_testnet4().unwrap();
        assert!(client.network_checked);
        assert_eq!(client.network(), Network::Testnet4);
    }

    #[test]
    fn active_genesis_check_unlocks_only_the_compiled_profile() {
        let header = BlockHeader::active_genesis();
        let response = format!(
            "{{\"id\":1,\"result\":[\"fixture\",\"1.4\"]}}\n{{\"id\":2,\"result\":\"{}\"}}\n{{\"id\":3,\"result\":[]}}\n",
            encode_hex(&header.serialize())
        );
        let stream = Fixture {
            input: Cursor::new(response.into_bytes()),
            output: vec![],
        };
        let mut client = ElectrumClient::new(stream);
        client.check_active().unwrap();
        assert_eq!(client.network(), Network::active());
        assert!(client.script_history(&[0x51]).unwrap().is_empty());
    }

    #[test]
    fn active_check_does_not_accept_a_testnet4_genesis_on_other_profiles() {
        if Network::active() == Network::Testnet4 {
            return;
        }
        let header = BlockHeader::testnet4_genesis();
        let response = format!(
            "{{\"id\":1,\"result\":[\"fixture\",\"1.4\"]}}\n{{\"id\":2,\"result\":\"{}\"}}\n",
            encode_hex(&header.serialize())
        );
        let stream = Fixture {
            input: Cursor::new(response.into_bytes()),
            output: vec![],
        };
        assert!(ElectrumClient::new(stream).check_active().is_err());
    }

    #[test]
    fn header_range_accepts_protocol_1_6_headers_array() {
        let header = BlockHeader::active_genesis();
        let response = format!(
            "{{\"id\":1,\"result\":[\"fixture\",\"1.4\"]}}\n{{\"id\":2,\"result\":\"{}\"}}\n{{\"id\":3,\"result\":{{\"count\":1,\"headers\":[\"{}\"],\"max\":2016}}}}\n",
            encode_hex(&header.serialize()),
            encode_hex(&header.serialize())
        );
        let stream = Fixture {
            input: Cursor::new(response.into_bytes()),
            output: vec![],
        };
        let mut client = ElectrumClient::new(stream);
        client.check_active().unwrap();
        assert_eq!(client.get_headers(0, 1).unwrap(), vec![header]);
    }

    #[test]
    fn genesis_check_sends_version_negotiation_first() {
        let header = BlockHeader::active_genesis();
        let response = format!(
            "{{\"id\":1,\"result\":[\"fixture\",\"1.4\"]}}\n{{\"id\":2,\"result\":\"{}\"}}\n",
            encode_hex(&header.serialize())
        );
        let stream = Fixture {
            input: Cursor::new(response.into_bytes()),
            output: vec![],
        };
        let mut client = ElectrumClient::new(stream);
        client.check_active().unwrap();
        let output = String::from_utf8(client.into_inner().output).unwrap();
        let mut lines = output.lines();
        let first: Value = serde_json::from_str(lines.next().unwrap()).unwrap();
        let second: Value = serde_json::from_str(lines.next().unwrap()).unwrap();
        assert_eq!(first["method"], "server.version");
        assert_eq!(first["params"], json!(["Harbor", "1.4"]));
        assert_eq!(second["method"], "blockchain.block.header");
    }
    #[test]
    fn request_uses_electrum_line_protocol() {
        let stream = Fixture {
            input: Cursor::new(b"{\"id\":1,\"result\":[\"fixture\",\"1.4\"]}\n".to_vec()),
            output: vec![],
        };
        let mut client = ElectrumClient::new(stream);
        assert_eq!(
            client.server_version("wallet", "1.4").unwrap(),
            ("fixture".into(), "1.4".into())
        );
        assert_eq!(
            client.into_inner().output,
            b"{\"id\":1,\"method\":\"server.version\",\"params\":[\"wallet\",\"1.4\"]}\n"
        );
    }

    #[test]
    fn response_deadline_stops_slow_drip_line() {
        let stream = SlowDripFixture {
            input: Cursor::new(b"{}\n".to_vec()),
            delay: Duration::from_millis(10),
        };
        let mut reader = BufReader::new(stream);
        let error = read_bounded_line(
            &mut reader,
            MAX_RPC_LINE_BYTES,
            Instant::now() + Duration::from_millis(15),
        )
        .unwrap_err();
        assert!(matches!(error, Error::Io(ref io_error) if io_error.kind() == ErrorKind::TimedOut));
    }

    #[test]
    fn notification_budget_stops_unrelated_server_messages() {
        let mut input = b"{}\n".repeat(MAX_NOTIFICATIONS_PER_CALL + 1);
        input.extend_from_slice(b"{\"id\":1,\"result\":[] }\n");
        let stream = Fixture {
            input: Cursor::new(input),
            output: vec![],
        };
        let mut client = ElectrumClient::new(stream);
        assert!(matches!(
            client.request("fixture", json!([])),
            Err(Error::InvalidData(
                "too many Electrum notifications during request"
            ))
        ));
    }

    #[test]
    fn response_byte_budget_stops_large_notification_batches() {
        let payload_len = MAX_RPC_LINE_BYTES - 40;
        let notification = format!(
            "{{\"method\":\"notice\",\"params\":\"{}\"}}\n",
            "x".repeat(payload_len)
        );
        assert!(notification.len() <= MAX_RPC_LINE_BYTES);
        let mut input = notification
            .repeat(MAX_RPC_RESPONSE_BYTES / notification.len() + 1)
            .into_bytes();
        input.extend_from_slice(b"{\"id\":1,\"result\":[]}\n");
        let stream = Fixture {
            input: Cursor::new(input),
            output: vec![],
        };
        let mut client = ElectrumClient::new(stream);
        assert!(matches!(
            client.request("fixture", json!([])),
            Err(Error::InvalidData("Electrum response exceeds byte budget"))
        ));
        assert!(client.received_bytes() > MAX_RPC_RESPONSE_BYTES as u64);
    }
}
