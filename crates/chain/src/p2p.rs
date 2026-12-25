//! Bitcoin P2P over a caller-owned stream, including a Tor stream.
//! The session sends version with relay disabled, requests only headers,
//! blocks, and compact filters, and never requests or relays transactions.
//! Inbound tx/inv messages are consumed and ignored. Response reads have
//! absolute deadlines and ignored-frame budgets. The caller owns dialing,
//! Tor isolation, finite per-I/O timeouts, and peer authentication/reputation.

use crate::{
    Error, Hash256, Network, Result,
    block::{Block, MAX_BLOCK_BYTES},
    filter::{BASIC_FILTER_TYPE, BasicFilter},
    hash::sha256d,
    headers::{BlockHeader, HEADER_BYTES},
};
use std::io::{self, ErrorKind, Read, Write};
use std::time::{Duration, Instant};

const PROTOCOL_VERSION: i32 = 70_016;
const MAX_FRAME_BYTES: usize = 4_000_000;
const MAX_HEADER_COUNT: u64 = 2_000;
const MAX_FILTER_HASHES: u64 = 2_000;
const MAX_CHECKPOINTS: u64 = 10_000;
const MSG_WITNESS_BLOCK: u32 = 0x4000_0002;
const NODE_WITNESS: u64 = 1 << 3;
const NODE_COMPACT_FILTERS: u64 = 1 << 6;
/// Upper bound on out-of-order witness blocks held by one `getdata` batch.
pub const MAX_BLOCK_BATCH: usize = 8;
const HANDSHAKE_RESPONSE_TIMEOUT: Duration = Duration::from_secs(30);
const RESPONSE_TIMEOUT: Duration = Duration::from_secs(120);
const BLOCK_RESPONSE_TIMEOUT: Duration = Duration::from_secs(300);
const MAX_IGNORED_RESPONSE_FRAMES: usize = 64;

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CfHeaders {
    pub stop_hash: Hash256,
    pub previous_filter_header: Hash256,
    pub filter_hashes: Vec<Hash256>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CfCheckpoints {
    pub stop_hash: Hash256,
    pub filter_headers: Vec<Hash256>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CompactFilterResponse {
    pub block_hash: Hash256,
    pub filter: BasicFilter,
}

pub struct P2pClient<S> {
    stream: S,
    network: Network,
    local_nonce: Option<u64>,
    peer_services: u64,
    peer_version: i32,
    handshaken: bool,
    pending_response_deadline: Option<Instant>,
}

/// A single absolute deadline and ignored-frame allowance for a response
/// operation. Checking the clock between reads defeats slow-drip peers when
/// the supplied stream has a finite per-read timeout.
struct ResponseBudget {
    deadline: Instant,
    ignored_frames: usize,
}

impl ResponseBudget {
    fn new(timeout: Duration) -> Self {
        Self {
            deadline: Instant::now() + timeout,
            ignored_frames: 0,
        }
    }

    fn check(&self) -> Result<()> {
        if Instant::now() >= self.deadline {
            return Err(
                io::Error::new(ErrorKind::TimedOut, "P2P response deadline exceeded").into(),
            );
        }
        Ok(())
    }

    fn ignore(&mut self) -> Result<()> {
        self.ignored_frames += 1;
        if self.ignored_frames > MAX_IGNORED_RESPONSE_FRAMES {
            return Err(Error::InvalidData("too many ignored P2P response frames"));
        }
        self.check()
    }
}

fn read_exact_before<R: Read>(
    reader: &mut R,
    mut output: &mut [u8],
    budget: &ResponseBudget,
) -> Result<()> {
    while !output.is_empty() {
        budget.check()?;
        match reader.read(output) {
            Ok(0) => {
                return Err(
                    io::Error::new(ErrorKind::UnexpectedEof, "P2P stream ended in frame").into(),
                );
            }
            Ok(count) => {
                let (_, rest) = output.split_at_mut(count);
                output = rest;
                budget.check()?;
            }
            Err(error) if error.kind() == ErrorKind::Interrupted => continue,
            Err(error) => return Err(error.into()),
        }
    }
    Ok(())
}

impl<S: Read + Write> P2pClient<S> {
    pub fn new(stream: S, network: Network) -> Result<Self> {
        Ok(Self {
            stream,
            network,
            local_nonce: None,
            peer_services: 0,
            peer_version: 0,
            handshaken: false,
            pending_response_deadline: None,
        })
    }

    pub fn into_inner(self) -> S {
        self.stream
    }
    pub const fn peer_services(&self) -> u64 {
        self.peer_services
    }
    pub const fn peer_version(&self) -> i32 {
        self.peer_version
    }

    /// Performs a minimal P2P handshake with relay disabled. Supply a fresh
    /// random nonce from the runtime and current Unix time.
    pub fn handshake(&mut self, local_nonce: u64, timestamp: i64) -> Result<()> {
        if self.handshaken {
            return Err(Error::InvalidData("P2P handshake already completed"));
        }
        self.local_nonce = Some(local_nonce);
        self.send_message("version", &version_payload(local_nonce, timestamp))?;
        let mut budget = ResponseBudget::new(HANDSHAKE_RESPONSE_TIMEOUT);
        let mut remote_version = false;
        let mut remote_verack = false;
        for _ in 0..64 {
            let frame = self.read_frame(&budget)?;
            match frame.command.as_str() {
                "ping" => {
                    budget.ignore()?;
                    if frame.payload.len() != 8 {
                        return Err(Error::InvalidData("invalid ping payload"));
                    }
                    self.send_message("pong", &frame.payload)?;
                }
                "version" => {
                    let (version, services, nonce) = parse_version(&frame.payload)?;
                    if Some(nonce) == self.local_nonce {
                        return Err(Error::InvalidData("peer echoed local version nonce"));
                    }
                    if remote_version {
                        return Err(Error::InvalidData("duplicate P2P version message"));
                    }
                    self.peer_services = services;
                    self.peer_version = version;
                    remote_version = true;
                    self.send_message("verack", &[])?;
                }
                "verack" => {
                    if !frame.payload.is_empty() {
                        return Err(Error::InvalidData("verack payload must be empty"));
                    }
                    remote_verack = true;
                }
                "tx" | "inv" => budget.ignore()?,
                _ => budget.ignore()?,
            }
            if remote_version && remote_verack {
                self.handshaken = true;
                return Ok(());
            }
        }
        Err(Error::InvalidData("P2P handshake did not complete"))
    }

    /// Collect transient BIP157 hints from a Bitcoin seed peer. We do not
    /// send sendaddrv2, so only the bounded legacy addr layout is accepted.
    /// These are untrusted hints. The transport rejects reserved destinations
    /// and the caller rechecks services, prefix diversity and chain identity.
    pub fn filter_hints(&mut self, port: u16, now: u64) -> Result<Vec<std::net::Ipv4Addr>> {
        self.require_handshake()?;
        self.send_message("getaddr", &[])?;
        let mut budget = ResponseBudget::new(RESPONSE_TIMEOUT);
        for _ in 0..32 {
            let frame = self.next_frame(&mut budget)?;
            if frame.command == "addr" {
                return parse_filter_hints(&frame.payload, port, now);
            }
            budget.ignore()?;
        }
        Err(Error::InvalidData("missing address response"))
    }

    /// Requests block headers after one or more block locators.
    pub fn request_headers(
        &mut self,
        locator_hashes: &[Hash256],
        stop_hash: Hash256,
    ) -> Result<()> {
        self.require_handshake()?;
        if locator_hashes.is_empty() || locator_hashes.len() > 101 {
            return Err(Error::InvalidData("getheaders requires 1 to 101 locators"));
        }
        let mut payload = Vec::with_capacity(4 + 9 + locator_hashes.len() * 32 + 32);
        payload.extend_from_slice(&PROTOCOL_VERSION.to_le_bytes());
        put_compact_size(locator_hashes.len() as u64, &mut payload);
        for hash in locator_hashes {
            payload.extend_from_slice(&hash.0);
        }
        payload.extend_from_slice(&stop_hash.0);
        self.send_message("getheaders", &payload)?;
        self.pending_response_deadline = Some(Instant::now() + RESPONSE_TIMEOUT);
        Ok(())
    }

    pub fn read_headers(&mut self) -> Result<Vec<BlockHeader>> {
        self.require_handshake()?;
        let mut budget = self.response_budget(RESPONSE_TIMEOUT);
        loop {
            let frame = self.next_frame(&mut budget)?;
            if frame.command != "headers" {
                budget.ignore()?;
                continue;
            }
            return parse_headers(&frame.payload);
        }
    }

    /// Requests and parses a full witness block using MSG_WITNESS_BLOCK only.
    pub fn get_block(&mut self, expected_hash: Hash256) -> Result<Block> {
        self.fetch_block_payload(expected_hash)
            .map(|(_, block)| block)
    }

    /// Downloads and returns the full serialized witness block for the
    /// consensus layer after header hash and merkle-root checks.
    pub fn get_block_bytes(&mut self, expected_hash: Hash256) -> Result<Vec<u8>> {
        self.fetch_block_payload(expected_hash).map(|(raw, _)| raw)
    }

    /// Requests up to [`MAX_BLOCK_BATCH`] witness blocks in one `getdata`
    /// message. Peers may return blocks in any order; the result is aligned
    /// with `expected_hashes`. Duplicate requests, unsolicited blocks,
    /// duplicate responses, and `notfound` responses are rejected. The caller
    /// must configure a finite per-read timeout on its stream: the absolute
    /// response deadline is checked between reads and after each read returns,
    /// but cannot interrupt an arbitrary blocking `Read` implementation.
    pub fn get_blocks_bytes(&mut self, expected_hashes: &[Hash256]) -> Result<Vec<Vec<u8>>> {
        self.require_handshake()?;
        if expected_hashes.is_empty() || expected_hashes.len() > MAX_BLOCK_BATCH {
            return Err(Error::InvalidData("block batch must contain 1 to 8 hashes"));
        }
        for (index, hash) in expected_hashes.iter().enumerate() {
            if expected_hashes[..index].contains(hash) {
                return Err(Error::InvalidData("duplicate block hash in request batch"));
            }
        }
        if self.peer_version < 70_012 || self.peer_services & NODE_WITNESS == 0 {
            return Err(Error::InvalidData("peer does not advertise NODE_WITNESS"));
        }

        let mut payload = Vec::with_capacity(9 + expected_hashes.len() * 36);
        put_compact_size(expected_hashes.len() as u64, &mut payload);
        for hash in expected_hashes {
            payload.extend_from_slice(&MSG_WITNESS_BLOCK.to_le_bytes());
            payload.extend_from_slice(&hash.0);
        }
        self.send_message("getdata", &payload)?;

        let mut budget = ResponseBudget::new(BLOCK_RESPONSE_TIMEOUT);
        let mut received = (0..expected_hashes.len()).map(|_| None).collect::<Vec<_>>();
        let mut received_count = 0usize;
        while received_count < expected_hashes.len() {
            let frame = self.next_frame(&mut budget)?;
            match frame.command.as_str() {
                "block" => {
                    if frame.payload.len() > MAX_BLOCK_BYTES {
                        return Err(Error::InvalidData("block frame exceeds local size limit"));
                    }
                    let block = Block::parse(&frame.payload)?;
                    let block_hash = block.hash();
                    let Some(index) = expected_hashes.iter().position(|hash| *hash == block_hash)
                    else {
                        return Err(Error::InvalidData("peer returned an unrequested block"));
                    };
                    if received[index].is_some() {
                        return Err(Error::InvalidData("peer returned a duplicate block"));
                    }
                    received[index] = Some(frame.payload);
                    received_count += 1;
                }
                "notfound" => {
                    let inventory = parse_notfound(&frame.payload)?;
                    for (inventory_type, hash) in &inventory {
                        if *inventory_type != MSG_WITNESS_BLOCK && *inventory_type != 2 {
                            return Err(Error::InvalidData(
                                "peer returned a non-block notfound inventory",
                            ));
                        }
                        if !expected_hashes.contains(hash) {
                            return Err(Error::InvalidData(
                                "peer returned an unrequested notfound inventory",
                            ));
                        }
                    }
                    if inventory.is_empty() {
                        return Err(Error::InvalidData("empty notfound response"));
                    }
                    return Err(Error::InvalidData("peer could not provide requested block"));
                }
                _ => budget.ignore()?,
            }
        }
        received
            .into_iter()
            .map(|block| block.ok_or(Error::InvalidData("incomplete block batch response")))
            .collect()
    }

    fn fetch_block_payload(&mut self, expected_hash: Hash256) -> Result<(Vec<u8>, Block)> {
        self.require_handshake()?;
        if self.peer_version < 70_012 || self.peer_services & NODE_WITNESS == 0 {
            return Err(Error::InvalidData("peer does not advertise NODE_WITNESS"));
        }
        let mut payload = Vec::with_capacity(37);
        put_compact_size(1, &mut payload);
        payload.extend_from_slice(&MSG_WITNESS_BLOCK.to_le_bytes());
        payload.extend_from_slice(&expected_hash.0);
        self.send_message("getdata", &payload)?;
        let mut budget = ResponseBudget::new(BLOCK_RESPONSE_TIMEOUT);
        loop {
            let frame = self.next_frame(&mut budget)?;
            if frame.command != "block" {
                budget.ignore()?;
                continue;
            }
            if frame.payload.len() > MAX_BLOCK_BYTES {
                return Err(Error::InvalidData("block frame exceeds local size limit"));
            }
            let block = Block::parse(&frame.payload)?;
            if block.hash() != expected_hash {
                return Err(Error::InvalidData("peer returned a different block hash"));
            }
            return Ok((frame.payload, block));
        }
    }

    /// Requests BIP157 basic filters for an inclusive block-height range.
    /// Read each response with read_compact_filter and verify its block hash.
    pub fn request_compact_filters(&mut self, start_height: u32, stop_hash: Hash256) -> Result<()> {
        self.require_handshake()?;
        self.require_compact_filters()?;
        let mut payload = Vec::with_capacity(37);
        payload.push(BASIC_FILTER_TYPE);
        payload.extend_from_slice(&start_height.to_le_bytes());
        payload.extend_from_slice(&stop_hash.0);
        self.send_message("getcfilters", &payload)?;
        self.pending_response_deadline = Some(Instant::now() + RESPONSE_TIMEOUT);
        Ok(())
    }

    pub fn read_compact_filter(
        &mut self,
        expected_block_hash: Hash256,
    ) -> Result<CompactFilterResponse> {
        self.require_handshake()?;
        let mut budget = self.response_budget(RESPONSE_TIMEOUT);
        loop {
            let frame = self.next_frame(&mut budget)?;
            if frame.command != "cfilter" {
                budget.ignore()?;
                continue;
            }
            let (filter_type, block_hash, bytes) = parse_cfilter(&frame.payload)?;
            if filter_type != BASIC_FILTER_TYPE {
                return Err(Error::InvalidData(
                    "peer returned unsupported compact filter type",
                ));
            }
            if block_hash != expected_block_hash {
                return Err(Error::InvalidData("compact filter block hash mismatch"));
            }
            return Ok(CompactFilterResponse {
                block_hash,
                filter: BasicFilter::parse(block_hash, bytes)?,
            });
        }
    }

    pub fn get_cfheaders(&mut self, start_height: u32, stop_hash: Hash256) -> Result<CfHeaders> {
        self.require_handshake()?;
        self.require_compact_filters()?;
        let mut request = Vec::with_capacity(37);
        request.push(BASIC_FILTER_TYPE);
        request.extend_from_slice(&start_height.to_le_bytes());
        request.extend_from_slice(&stop_hash.0);
        self.send_message("getcfheaders", &request)?;
        let mut budget = ResponseBudget::new(RESPONSE_TIMEOUT);
        loop {
            let frame = self.next_frame(&mut budget)?;
            if frame.command != "cfheaders" {
                budget.ignore()?;
                continue;
            }
            return parse_cfheaders(&frame.payload, stop_hash);
        }
    }

    pub fn get_cfcheckpt(&mut self, stop_hash: Hash256) -> Result<CfCheckpoints> {
        self.require_handshake()?;
        self.require_compact_filters()?;
        let mut request = Vec::with_capacity(33);
        request.push(BASIC_FILTER_TYPE);
        request.extend_from_slice(&stop_hash.0);
        self.send_message("getcfcheckpt", &request)?;
        let mut budget = ResponseBudget::new(RESPONSE_TIMEOUT);
        loop {
            let frame = self.next_frame(&mut budget)?;
            if frame.command != "cfcheckpt" {
                budget.ignore()?;
                continue;
            }
            return parse_cfcheckpt(&frame.payload, stop_hash);
        }
    }

    fn require_handshake(&self) -> Result<()> {
        if self.handshaken {
            Ok(())
        } else {
            Err(Error::InvalidData("P2P handshake required"))
        }
    }

    fn response_budget(&mut self, timeout: Duration) -> ResponseBudget {
        ResponseBudget {
            deadline: self
                .pending_response_deadline
                .take()
                .unwrap_or_else(|| Instant::now() + timeout),
            ignored_frames: 0,
        }
    }

    fn require_compact_filters(&self) -> Result<()> {
        if self.peer_version >= 70_015 && self.peer_services & NODE_COMPACT_FILTERS != 0 {
            Ok(())
        } else {
            Err(Error::InvalidData(
                "peer does not support BIP157 compact filters",
            ))
        }
    }

    fn next_frame(&mut self, budget: &mut ResponseBudget) -> Result<Frame> {
        loop {
            let frame = self.read_frame(budget)?;
            match frame.command.as_str() {
                "ping" => {
                    budget.ignore()?;
                    if frame.payload.len() != 8 {
                        return Err(Error::InvalidData("invalid ping payload"));
                    }
                    self.send_message("pong", &frame.payload)?;
                }
                "tx" | "inv" => budget.ignore()?,
                _ => return Ok(frame),
            }
        }
    }

    fn read_frame(&mut self, budget: &ResponseBudget) -> Result<Frame> {
        let mut header = [0u8; 24];
        read_exact_before(&mut self.stream, &mut header, budget)?;
        if header[..4] != self.network.params().magic {
            return Err(Error::InvalidData("wrong network P2P message magic"));
        }
        let command_end = header[4..16]
            .iter()
            .position(|byte| *byte == 0)
            .unwrap_or(12);
        if command_end == 0 || header[4 + command_end..16].iter().any(|byte| *byte != 0) {
            return Err(Error::InvalidData("invalid P2P command field"));
        }
        // V1 P2P accepts printable ASCII followed by zero padding. A peer
        // can advertise BIP155 sendaddrv2 before its verack. Do not reject
        // that handshake or treat the advertisement as a request for addrs.
        if !header[4..4 + command_end]
            .iter()
            .all(|byte| (0x20..=0x7e).contains(byte))
        {
            return Err(Error::InvalidData("invalid P2P command bytes"));
        }
        let command = std::str::from_utf8(&header[4..4 + command_end])
            .map_err(|_| Error::InvalidData("invalid P2P command encoding"))?
            .to_owned();
        let length = u32::from_le_bytes(
            header[16..20]
                .try_into()
                .map_err(|_| Error::InvalidData("invalid P2P length"))?,
        ) as usize;
        if length > command_limit(&command) {
            return Err(Error::InvalidData("P2P message exceeds command size limit"));
        }
        let mut payload = vec![0u8; length];
        read_exact_before(&mut self.stream, &mut payload, budget)?;
        let checksum = sha256d(&payload);
        if header[20..24] != checksum.0[..4] {
            return Err(Error::InvalidData("P2P message checksum mismatch"));
        }
        Ok(Frame { command, payload })
    }

    fn send_message(&mut self, command: &str, payload: &[u8]) -> Result<()> {
        if command.is_empty()
            || command.len() > 12
            || !command.bytes().all(|byte| byte.is_ascii_lowercase())
        {
            return Err(Error::InvalidData("invalid outbound P2P command"));
        }
        if payload.len() > command_limit(command) {
            return Err(Error::InvalidData(
                "outbound P2P payload exceeds size limit",
            ));
        }
        let mut header = [0u8; 24];
        header[..4].copy_from_slice(&self.network.params().magic);
        header[4..4 + command.len()].copy_from_slice(command.as_bytes());
        header[16..20].copy_from_slice(&(payload.len() as u32).to_le_bytes());
        header[20..24].copy_from_slice(&sha256d(payload).0[..4]);
        self.stream.write_all(&header)?;
        self.stream.write_all(payload)?;
        self.stream.flush()?;
        Ok(())
    }
}

#[derive(Clone, Debug)]
struct Frame {
    command: String,
    payload: Vec<u8>,
}

fn version_payload(nonce: u64, timestamp: i64) -> Vec<u8> {
    let mut payload = Vec::with_capacity(112);
    payload.extend_from_slice(&PROTOCOL_VERSION.to_le_bytes());
    payload.extend_from_slice(&0u64.to_le_bytes());
    payload.extend_from_slice(&timestamp.to_le_bytes());
    put_address(&mut payload);
    put_address(&mut payload);
    payload.extend_from_slice(&nonce.to_le_bytes());
    let user_agent = b"/testnet4-chain:0.1/";
    put_compact_size(user_agent.len() as u64, &mut payload);
    payload.extend_from_slice(user_agent);
    payload.extend_from_slice(&(-1i32).to_le_bytes());
    payload.push(0); // relay=false
    payload
}

fn put_address(out: &mut Vec<u8>) {
    out.extend_from_slice(&0u64.to_le_bytes());
    out.extend_from_slice(&[0; 16]);
    out.extend_from_slice(&0u16.to_be_bytes());
}

fn parse_version(payload: &[u8]) -> Result<(i32, u64, u64)> {
    if payload.len() < 80 {
        return Err(Error::InvalidData("truncated P2P version payload"));
    }
    let version = i32::from_le_bytes(
        payload[..4]
            .try_into()
            .map_err(|_| Error::InvalidData("truncated P2P version"))?,
    );
    if version < 70_001 {
        return Err(Error::InvalidData("peer protocol version is too old"));
    }
    let services = u64::from_le_bytes(
        payload[4..12]
            .try_into()
            .map_err(|_| Error::InvalidData("truncated P2P service flags"))?,
    );
    let nonce = u64::from_le_bytes(
        payload[72..80]
            .try_into()
            .map_err(|_| Error::InvalidData("truncated P2P nonce"))?,
    );
    Ok((version, services, nonce))
}

fn command_limit(command: &str) -> usize {
    match command {
        "version" => 4_096,
        "verack" | "sendheaders" | "wtxidrelay" | "sendaddrv2" => 0,
        "ping" | "pong" => 8,
        "getaddr" => 0,
        "addr" => 9 + 1000 * 30,
        "headers" => 9 + MAX_HEADER_COUNT as usize * (HEADER_BYTES + 3),
        "cfheaders" => 1 + 32 + 32 + 9 + MAX_FILTER_HASHES as usize * 32,
        "cfcheckpt" => 1 + 32 + 9 + MAX_CHECKPOINTS as usize * 32,
        "cfilter" => 1 + 32 + 9 + 2_000_000,
        "block" | "tx" => MAX_BLOCK_BYTES,
        "inv" | "getdata" | "notfound" => 9 + 50_000 * 36,
        _ => MAX_FRAME_BYTES,
    }
}

fn parse_filter_hints(payload: &[u8], port: u16, now: u64) -> Result<Vec<std::net::Ipv4Addr>> {
    let (count, prefix) = read_compact_size(payload)?;
    if count > 1000 || payload.len() != prefix + 30 * count as usize {
        return Err(Error::InvalidData("invalid addr message"));
    }
    let mut peers = Vec::new();
    for row in payload[prefix..].as_chunks::<30>().0 {
        let seen = u32::from_le_bytes(row[0..4].try_into().expect("record")) as u64;
        let services = u64::from_le_bytes(row[4..12].try_into().expect("record"));
        if services & NODE_COMPACT_FILTERS == 0
            || services & 1 == 0
            || row[28..] != port.to_be_bytes()
            || seen > now.saturating_add(600)
            || now.saturating_sub(seen) > 30 * 86_400
        {
            continue;
        }
        let ip = std::net::Ipv6Addr::from(<[u8; 16]>::try_from(&row[12..28]).expect("record"));
        if let Some(ip) = ip.to_ipv4_mapped()
            && !peers.contains(&ip)
        {
            peers.push(ip)
        }
        if peers.len() >= 128 {
            break;
        }
    }
    Ok(peers)
}
fn parse_notfound(payload: &[u8]) -> Result<Vec<(u32, Hash256)>> {
    let (count, prefix) = read_compact_size(payload)?;
    if count > 50_000 {
        return Err(Error::InvalidData("too many notfound inventory entries"));
    }
    let entries_len = usize::try_from(count)
        .map_err(|_| Error::Overflow)?
        .checked_mul(36)
        .ok_or(Error::Overflow)?;
    if prefix.checked_add(entries_len).ok_or(Error::Overflow)? != payload.len() {
        return Err(Error::InvalidData("notfound inventory length mismatch"));
    }
    let mut entries = Vec::with_capacity(count as usize);
    let mut position = prefix;
    for _ in 0..count {
        let entry = payload
            .get(position..position + 36)
            .ok_or(Error::InvalidData("truncated notfound inventory"))?;
        let inventory_type = u32::from_le_bytes(
            entry[..4]
                .try_into()
                .map_err(|_| Error::InvalidData("invalid notfound inventory type"))?,
        );
        let mut hash = [0u8; 32];
        hash.copy_from_slice(&entry[4..]);
        entries.push((inventory_type, Hash256(hash)));
        position += 36;
    }
    Ok(entries)
}

fn parse_headers(payload: &[u8]) -> Result<Vec<BlockHeader>> {
    let (count, prefix) = read_compact_size(payload)?;
    if count > MAX_HEADER_COUNT {
        return Err(Error::InvalidData("too many headers in P2P response"));
    }
    let mut position = prefix;
    let mut headers = Vec::with_capacity(count as usize);
    for _ in 0..count {
        let end = position.checked_add(HEADER_BYTES).ok_or(Error::Overflow)?;
        let header = BlockHeader::parse(
            payload
                .get(position..end)
                .ok_or(Error::InvalidData("truncated P2P header response"))?,
        )?;
        position = end;
        let (tx_count, size) = read_compact_size(&payload[position..])?;
        if tx_count != 0 {
            return Err(Error::InvalidData(
                "headers response entry has nonzero transaction count",
            ));
        }
        position += size;
        headers.push(header);
    }
    if position != payload.len() {
        return Err(Error::InvalidData("trailing bytes in P2P headers response"));
    }
    Ok(headers)
}

fn parse_cfilter(payload: &[u8]) -> Result<(u8, Hash256, &[u8])> {
    if payload.len() < 34 {
        return Err(Error::InvalidData("truncated compact filter response"));
    }
    let filter_type = payload[0];
    let mut block = [0u8; 32];
    block.copy_from_slice(&payload[1..33]);
    let (length, prefix) = read_compact_size(&payload[33..])?;
    let start = 33usize.checked_add(prefix).ok_or(Error::Overflow)?;
    let length = usize::try_from(length).map_err(|_| Error::Overflow)?;
    let end = start.checked_add(length).ok_or(Error::Overflow)?;
    if end != payload.len() {
        return Err(Error::InvalidData("compact filter length mismatch"));
    }
    Ok((filter_type, Hash256(block), &payload[start..end]))
}

fn parse_cfheaders(payload: &[u8], requested_stop: Hash256) -> Result<CfHeaders> {
    if payload.len() < 65 {
        return Err(Error::InvalidData(
            "truncated compact filter headers response",
        ));
    }
    if payload[0] != BASIC_FILTER_TYPE {
        return Err(Error::InvalidData("unsupported compact filter header type"));
    }
    let mut stop = [0u8; 32];
    stop.copy_from_slice(&payload[1..33]);
    let stop_hash = Hash256(stop);
    if stop_hash != requested_stop {
        return Err(Error::InvalidData(
            "compact filter headers stop hash mismatch",
        ));
    }
    let mut previous = [0u8; 32];
    previous.copy_from_slice(&payload[33..65]);
    let (count, prefix) = read_compact_size(&payload[65..])?;
    if count > MAX_FILTER_HASHES {
        return Err(Error::InvalidData("too many compact filter hashes"));
    }
    let start = 65usize.checked_add(prefix).ok_or(Error::Overflow)?;
    let bytes = usize::try_from(count)
        .map_err(|_| Error::Overflow)?
        .checked_mul(32)
        .ok_or(Error::Overflow)?;
    if start.checked_add(bytes).ok_or(Error::Overflow)? != payload.len() {
        return Err(Error::InvalidData("compact filter header count mismatch"));
    }
    let mut filter_hashes = Vec::with_capacity(count as usize);
    for chunk in payload[start..].as_chunks::<32>().0 {
        let mut hash = [0u8; 32];
        hash.copy_from_slice(chunk);
        filter_hashes.push(Hash256(hash));
    }
    Ok(CfHeaders {
        stop_hash,
        previous_filter_header: Hash256(previous),
        filter_hashes,
    })
}

fn parse_cfcheckpt(payload: &[u8], requested_stop: Hash256) -> Result<CfCheckpoints> {
    if payload.len() < 34 {
        return Err(Error::InvalidData(
            "truncated compact filter checkpoints response",
        ));
    }
    if payload[0] != BASIC_FILTER_TYPE {
        return Err(Error::InvalidData(
            "unsupported compact filter checkpoint type",
        ));
    }
    let mut stop = [0u8; 32];
    stop.copy_from_slice(&payload[1..33]);
    let stop_hash = Hash256(stop);
    if stop_hash != requested_stop {
        return Err(Error::InvalidData(
            "compact filter checkpoints stop hash mismatch",
        ));
    }
    let (count, prefix) = read_compact_size(&payload[33..])?;
    if count > MAX_CHECKPOINTS {
        return Err(Error::InvalidData("too many compact filter checkpoints"));
    }
    let start = 33usize.checked_add(prefix).ok_or(Error::Overflow)?;
    let bytes = usize::try_from(count)
        .map_err(|_| Error::Overflow)?
        .checked_mul(32)
        .ok_or(Error::Overflow)?;
    if start.checked_add(bytes).ok_or(Error::Overflow)? != payload.len() {
        return Err(Error::InvalidData(
            "compact filter checkpoint count mismatch",
        ));
    }
    let mut filter_headers = Vec::with_capacity(count as usize);
    for chunk in payload[start..].as_chunks::<32>().0 {
        let mut hash = [0u8; 32];
        hash.copy_from_slice(chunk);
        filter_headers.push(Hash256(hash));
    }
    Ok(CfCheckpoints {
        stop_hash,
        filter_headers,
    })
}

fn put_compact_size(value: u64, out: &mut Vec<u8>) {
    match value {
        0..=0xfc => out.push(value as u8),
        0xfd..=0xffff => {
            out.push(0xfd);
            out.extend_from_slice(&(value as u16).to_le_bytes());
        }
        0x1_0000..=0xffff_ffff => {
            out.push(0xfe);
            out.extend_from_slice(&(value as u32).to_le_bytes());
        }
        _ => {
            out.push(0xff);
            out.extend_from_slice(&value.to_le_bytes());
        }
    }
}

fn read_compact_size(bytes: &[u8]) -> Result<(u64, usize)> {
    let Some(prefix) = bytes.first().copied() else {
        return Err(Error::InvalidData("missing CompactSize"));
    };
    match prefix {
        0..=0xfc => Ok((u64::from(prefix), 1)),
        0xfd => {
            let value = u16::from_le_bytes(
                bytes
                    .get(1..3)
                    .ok_or(Error::InvalidData("truncated CompactSize"))?
                    .try_into()
                    .map_err(|_| Error::InvalidData("truncated CompactSize"))?,
            ) as u64;
            if value < 0xfd {
                return Err(Error::InvalidData("noncanonical CompactSize"));
            }
            Ok((value, 3))
        }
        0xfe => {
            let value = u32::from_le_bytes(
                bytes
                    .get(1..5)
                    .ok_or(Error::InvalidData("truncated CompactSize"))?
                    .try_into()
                    .map_err(|_| Error::InvalidData("truncated CompactSize"))?,
            ) as u64;
            if value <= 0xffff {
                return Err(Error::InvalidData("noncanonical CompactSize"));
            }
            Ok((value, 5))
        }
        0xff => {
            let value = u64::from_le_bytes(
                bytes
                    .get(1..9)
                    .ok_or(Error::InvalidData("truncated CompactSize"))?
                    .try_into()
                    .map_err(|_| Error::InvalidData("truncated CompactSize"))?,
            );
            if value <= 0xffff_ffff {
                return Err(Error::InvalidData("noncanonical CompactSize"));
            }
            Ok((value, 9))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{Cursor, Read, Write};

    #[derive(Debug)]
    struct MemoryStream {
        input: Cursor<Vec<u8>>,
        output: Vec<u8>,
    }
    impl Read for MemoryStream {
        fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
            self.input.read(buf)
        }
    }
    impl Write for MemoryStream {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            self.output.extend_from_slice(buf);
            Ok(buf.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    fn encoded_message(command: &str, payload: &[u8]) -> Vec<u8> {
        let mut out = vec![0u8; 24];
        out[..4].copy_from_slice(&Network::Testnet4.params().magic);
        out[4..4 + command.len()].copy_from_slice(command.as_bytes());
        out[16..20].copy_from_slice(&(payload.len() as u32).to_le_bytes());
        out[20..24].copy_from_slice(&sha256d(payload).0[..4]);
        out.extend_from_slice(payload);
        out
    }

    fn outbound_message(bytes: &[u8], position: usize) -> (String, &[u8], usize) {
        let command_end = bytes[position + 4..position + 16]
            .iter()
            .position(|byte| *byte == 0)
            .unwrap_or(12);
        let command = std::str::from_utf8(&bytes[position + 4..position + 4 + command_end])
            .unwrap()
            .to_owned();
        let length =
            u32::from_le_bytes(bytes[position + 16..position + 20].try_into().unwrap()) as usize;
        let payload_start = position + 24;
        let payload_end = payload_start + length;
        (command, &bytes[payload_start..payload_end], payload_end)
    }

    #[test]
    fn version_disables_transaction_relay_and_hides_wallet_height() {
        let payload = version_payload(42, 1_700_000_000);
        assert_eq!(payload.last(), Some(&0));
        assert_eq!(
            &payload[payload.len() - 5..payload.len() - 1],
            &(-1i32).to_le_bytes()
        );
        assert_eq!(parse_version(&payload).unwrap(), (PROTOCOL_VERSION, 0, 42));
    }

    #[test]
    fn headers_parser_requires_zero_transaction_counts() {
        let genesis = BlockHeader::testnet4_genesis();
        let mut payload = vec![1];
        payload.extend_from_slice(&genesis.serialize());
        payload.push(0);
        assert_eq!(parse_headers(&payload).unwrap(), vec![genesis]);
        *payload.last_mut().unwrap() = 1;
        assert!(parse_headers(&payload).is_err());
    }

    #[test]
    fn getdata_inventory_is_block_only() {
        let mut payload = Vec::new();
        put_compact_size(1, &mut payload);
        payload.extend_from_slice(&MSG_WITNESS_BLOCK.to_le_bytes());
        payload.extend_from_slice(&Hash256::ZERO.0);
        assert_eq!(payload.len(), 37);
        assert_eq!(
            u32::from_le_bytes(payload[1..5].try_into().unwrap()),
            0x4000_0002
        );
    }

    #[test]
    fn v1_command_padding_and_printability_are_enforced() {
        let mut invalid = encoded_message("sendaddrv2", &[]);
        invalid[15] = b'x';
        let cases = [
            invalid,
            encoded_message("ping\u{007f}", &[]),
            encoded_message("a\u{001f}b", &[]),
            encoded_message("sendaddrv2", &[1]),
        ];
        for input in cases {
            let stream = MemoryStream {
                input: Cursor::new(input),
                output: Vec::new(),
            };
            let mut client = P2pClient::new(stream, Network::Testnet4).unwrap();
            assert!(
                client
                    .read_frame(&ResponseBudget::new(RESPONSE_TIMEOUT))
                    .is_err()
            );
        }
    }

    #[derive(Debug)]
    struct SlowDripStream {
        input: Cursor<Vec<u8>>,
        output: Vec<u8>,
        delay: Duration,
    }

    impl Read for SlowDripStream {
        fn read(&mut self, output: &mut [u8]) -> std::io::Result<usize> {
            std::thread::sleep(self.delay);
            let count = output.len().min(1);
            self.input.read(&mut output[..count])
        }
    }

    impl Write for SlowDripStream {
        fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
            self.output.extend_from_slice(bytes);
            Ok(bytes.len())
        }

        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    #[test]
    fn absolute_response_deadline_stops_slow_drip_frame() {
        let stream = SlowDripStream {
            input: Cursor::new(encoded_message("verack", &[])),
            output: Vec::new(),
            delay: Duration::from_millis(2),
        };
        let mut client = P2pClient::new(stream, Network::Testnet4).unwrap();
        let error = client
            .read_frame(&ResponseBudget::new(Duration::from_millis(10)))
            .unwrap_err();
        assert!(matches!(error, Error::Io(ref io_error) if io_error.kind() == ErrorKind::TimedOut));
    }

    #[test]
    fn ignored_frame_budget_stops_unrelated_peer_noise() {
        let mut input = Vec::new();
        for _ in 0..=MAX_IGNORED_RESPONSE_FRAMES {
            input.extend_from_slice(&encoded_message("sendheaders", &[]));
        }
        let mut client = ready_client(input);
        assert!(matches!(
            client.read_headers(),
            Err(Error::InvalidData("too many ignored P2P response frames"))
        ));
    }

    #[test]
    fn handshake_disables_relay_and_requests_witness_blocks_only() {
        let ping = encoded_message("ping", &[9, 0, 0, 0, 0, 0, 0, 0]);
        let mut remote_version = version_payload(99, 1_700_000_000);
        remote_version[4..12].copy_from_slice(&(NODE_WITNESS | NODE_COMPACT_FILTERS).to_le_bytes());
        let mut input = ping;
        input.extend_from_slice(&encoded_message("version", &remote_version));
        input.extend_from_slice(&encoded_message("wtxidrelay", &[]));
        input.extend_from_slice(&encoded_message("sendaddrv2", &[]));
        input.extend_from_slice(&encoded_message("verack", &[]));
        let stream = MemoryStream {
            input: Cursor::new(input),
            output: Vec::new(),
        };
        let mut client = P2pClient::new(stream, Network::Testnet4).unwrap();
        client.handshake(42, 1_700_000_000).unwrap();
        assert_eq!(client.peer_services(), NODE_WITNESS | NODE_COMPACT_FILTERS);
        assert_eq!(client.peer_version(), PROTOCOL_VERSION);

        // EOF after the outbound request is expected in this local fixture.
        assert!(client.get_block_bytes(Hash256::ZERO).is_err());
        let stream = client.into_inner();
        let (command, version, mut position) = outbound_message(&stream.output, 0);
        assert_eq!(command, "version");
        assert_eq!(version.last(), Some(&0));
        assert_eq!(
            &version[version.len() - 5..version.len() - 1],
            &(-1i32).to_le_bytes()
        );
        let (command, _, next) = outbound_message(&stream.output, position);
        assert_eq!(command, "pong");
        position = next;
        let (command, _, next) = outbound_message(&stream.output, position);
        assert_eq!(command, "verack");
        position = next;
        let (command, getdata, next) = outbound_message(&stream.output, position);
        assert_eq!(command, "getdata");
        assert_eq!(getdata.len(), 37);
        assert_eq!(
            u32::from_le_bytes(getdata[1..5].try_into().unwrap()),
            MSG_WITNESS_BLOCK
        );
        assert_eq!(next, stream.output.len());
    }

    fn ready_client(input: Vec<u8>) -> P2pClient<MemoryStream> {
        P2pClient {
            stream: MemoryStream {
                input: Cursor::new(input),
                output: Vec::new(),
            },
            network: Network::Testnet4,
            local_nonce: Some(42),
            peer_services: NODE_WITNESS,
            peer_version: PROTOCOL_VERSION,
            handshaken: true,
            pending_response_deadline: None,
        }
    }

    #[test]
    fn block_batch_accepts_out_of_order_responses_and_returns_requested_order() {
        let first = include_bytes!("../../../fixtures/testnet4/block-1.bin").to_vec();
        let second = include_bytes!("../../../fixtures/testnet4/block-2.bin").to_vec();
        let first_hash = Block::parse(&first).unwrap().hash();
        let second_hash = Block::parse(&second).unwrap().hash();
        let mut input = encoded_message("block", &second);
        input.extend_from_slice(&encoded_message("block", &first));

        let mut client = ready_client(input);
        let received = client.get_blocks_bytes(&[first_hash, second_hash]).unwrap();
        assert_eq!(received, vec![first, second]);
        let stream = client.into_inner();
        let (command, request, end) = outbound_message(&stream.output, 0);
        assert_eq!(command, "getdata");
        assert_eq!(request[0], 2);
        for (index, hash) in [first_hash, second_hash].iter().enumerate() {
            let offset = 1 + index * 36;
            assert_eq!(
                u32::from_le_bytes(request[offset..offset + 4].try_into().unwrap()),
                MSG_WITNESS_BLOCK
            );
            assert_eq!(&request[offset + 4..offset + 36], hash.0);
        }
        assert_eq!(end, stream.output.len());
    }

    #[test]
    fn block_batch_rejects_missing_duplicate_and_unrequested_responses() {
        let first = include_bytes!("../../../fixtures/testnet4/block-1.bin");
        let second = include_bytes!("../../../fixtures/testnet4/block-2.bin");
        let first_hash = Block::parse(first).unwrap().hash();
        let second_hash = Block::parse(second).unwrap().hash();

        let mut missing = Vec::new();
        put_compact_size(1, &mut missing);
        missing.extend_from_slice(&MSG_WITNESS_BLOCK.to_le_bytes());
        missing.extend_from_slice(&second_hash.0);
        let client = ready_client(encoded_message("notfound", &missing));
        let mut client = client;
        assert!(client.get_blocks_bytes(&[first_hash, second_hash]).is_err());

        let mut duplicate_input = encoded_message("block", first);
        duplicate_input.extend_from_slice(&encoded_message("block", first));
        let mut client = ready_client(duplicate_input);
        assert!(client.get_blocks_bytes(&[first_hash, second_hash]).is_err());

        let mut client = ready_client(encoded_message("block", second));
        assert!(client.get_blocks_bytes(&[first_hash]).is_err());
    }

    #[test]
    fn block_batch_bounds_count_and_rejects_duplicate_requests() {
        let mut client = ready_client(Vec::new());
        assert!(client.get_blocks_bytes(&[]).is_err());
        assert!(
            client
                .get_blocks_bytes(&[Hash256::ZERO, Hash256::ZERO])
                .is_err()
        );
        let hashes = vec![Hash256::ZERO; MAX_BLOCK_BATCH + 1];
        assert!(client.get_blocks_bytes(&hashes).is_err());
        assert!(client.into_inner().output.is_empty());
    }
}

#[cfg(test)]
mod hints_tests {
    use super::*;
    #[test]
    fn addr_requires_exact_counts_compact_service_port_and_freshness() {
        let mut v = vec![1u8];
        v.extend_from_slice(&10_000_000u32.to_le_bytes());
        v.extend_from_slice(&0x49u64.to_le_bytes());
        let public = std::net::Ipv4Addr::new(1, 2, 3, 4);
        v.extend_from_slice(&public.to_ipv6_mapped().octets());
        v.extend_from_slice(&48333u16.to_be_bytes());
        let parse = |b: &[u8]| parse_filter_hints(b, 48333, 10_000_001);
        assert_eq!(parse(&v).unwrap(), vec![public]);
        assert!(parse_filter_hints(&v, 8333, 10_000_001).unwrap().is_empty());
        assert!(
            parse_filter_hints(&v, 48333, 20_000_001)
                .unwrap()
                .is_empty()
        );
        assert!(parse_filter_hints(&v, 48333, 5).unwrap().is_empty());
        for i in 0..v.len() {
            assert!(parse(&v[..i]).is_err())
        }
        v[5] = 9;
        assert!(parse(&v).unwrap().is_empty());
        v[0] = 2;
        assert!(parse(&v).is_err());
        assert!(parse(&[253, 233, 3]).is_err());
    }
}
