//! A deterministic, single-peer WireGuard + TCP tunnel core.
//!
//! The crate is sans-I/O: callers provide datagrams, stream bytes, and
//! monotonic virtual time. It never opens sockets, performs IP routing, or
//! exposes a public address. A Harbor client may connect only to
//! `100.64.0.1:443`; each hub instance serves one assigned client at
//! `100.64.0.<octet>/32`. A standard peer client may connect only to one
//! configured Bitcoin P2P address and the active profile's concrete port.

#![forbid(unsafe_code)]

use core::fmt;
use smoltcp::{
    iface::{Config as IfaceConfig, Interface, Route, SocketHandle, SocketSet, SocketStorage},
    phy::{self, Device, DeviceCapabilities, Medium},
    socket::tcp,
    time::Instant as TcpInstant,
    wire::{
        HardwareAddress, IpAddress, IpCidr, IpProtocol, Ipv4Address, Ipv4Cidr, Ipv4Packet,
        TcpPacket,
    },
};
use std::{
    collections::VecDeque,
    net::Ipv4Addr,
    time::{SystemTime, UNIX_EPOCH},
};
use thiserror::Error;
use wirefeather::{Action, Device as WireDevice, Error as WireError, PeerId, Rng, Tai64n};
use x25519_dalek::{PublicKey, StaticSecret};
use zeroize::{Zeroize, Zeroizing};

const HUB_IP: Ipv4Address = Ipv4Address::from_octets(peer_wire::HUB_IP);
const HUB_PORT: u16 = 443;
const FIRST_CLIENT_OCTET: u8 = 2;
const LAST_CLIENT_OCTET: u8 = 254;
const INNER_MTU: usize = 1_280;
const TCP_BUFFER_BYTES: usize = 8 * 1024;
const MAX_QUEUED_PACKETS: usize = 16;
const MAX_DATAGRAMS_PER_POLL: usize = 16;
const MAX_STREAM_BYTES_PER_CALL: usize = 64 * 1024;
const MAX_WIREGUARD_DATAGRAM: usize = wirefeather::MAX_DATAGRAM_LEN;
const WG_HANDSHAKE_TIMEOUT_MS: u64 = 30_000;
const TCP_HANDSHAKE_TIMEOUT_MS: u64 = 30_000;
const EPHEMERAL_PORT_MIN: u16 = 49_152;

/// The active Harbor Bitcoin profile's default peer-to-peer port.
pub const BITCOIN_PORT: u16 = harbor_net::PORT;

/// Error from constructing or driving a tunnel. Protocol/authentication
/// failures received from the network are reported as [`DatagramStatus::Dropped`]
/// so a bad datagram never discloses key or peer state.
#[derive(Clone, Copy, Debug, Error, Eq, PartialEq)]
pub enum TunnelError {
    #[error("operating-system randomness is unavailable")]
    Entropy,
    #[error("the preshared key must be explicitly configured and nonzero")]
    PresharedKey,
    #[error("static key or peer key is invalid")]
    Key,
    #[error("assigned client address must be between 100.64.0.2 and 100.64.0.254")]
    ClientAddress,
    #[error("standard tunnel addresses must be distinct unicast IPv4 addresses")]
    StandardAddress,
    #[error("Bitcoin port must match the active network's default P2P port")]
    BitcoinPort,
    #[error("tunnel has been closed")]
    Closed,
    #[error("virtual time moved backwards or exceeds the TCP clock range")]
    Time,
    #[error("bounded packet queue is full")]
    QueueFull,
    #[error("input exceeds the per-call size limit")]
    InputLimit,
    #[error("TCP socket is not ready for this operation")]
    Socket,
}

/// Build a WireGuard TAI64N timestamp using the system's real clock.
pub fn tai64n_now() -> Result<Tai64n, TunnelError> {
    const TAI64_UNIX_OFFSET: u64 = 0x4000_0000_0000_000a;
    let elapsed = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| TunnelError::Time)?;
    let seconds = TAI64_UNIX_OFFSET
        .checked_add(elapsed.as_secs())
        .ok_or(TunnelError::Time)?;
    let mut timestamp = [0u8; 12];
    timestamp[..8].copy_from_slice(&seconds.to_be_bytes());
    timestamp[8..].copy_from_slice(&elapsed.subsec_nanos().to_be_bytes());
    Ok(timestamp)
}

/// OS-backed randomness for WireGuard. Each fill is a direct fallible
/// `getrandom` request, so the tunnel keeps no userspace RNG state. Since
/// wirefeather's RNG trait is infallible, failures are latched and checked
/// immediately after every operation that can consume randomness.
pub struct SystemRng {
    healthy: bool,
}
impl SystemRng {
    pub fn from_os() -> Result<Self, TunnelError> {
        let mut probe = [0u8; 32];
        getrandom::fill(&mut probe).map_err(|_| TunnelError::Entropy)?;
        probe.zeroize();
        Ok(Self { healthy: true })
    }
    fn check(&self) -> Result<(), TunnelError> {
        self.healthy.then_some(()).ok_or(TunnelError::Entropy)
    }
}
impl Rng for SystemRng {
    fn fill_bytes(&mut self, dest: &mut [u8]) {
        if getrandom::fill(dest).is_err() {
            dest.fill(0);
            self.healthy = false;
        }
    }
}

/// A WireGuard static key pair. The secret is redacted and zeroized on drop.
pub struct KeyPair {
    private: [u8; 32],
    public: [u8; 32],
}
impl KeyPair {
    pub fn generate() -> Result<Self, TunnelError> {
        let mut private = [0u8; 32];
        getrandom::fill(&mut private).map_err(|_| TunnelError::Entropy)?;
        Self::from_private(private)
    }
    pub fn from_private(mut private: [u8; 32]) -> Result<Self, TunnelError> {
        if private.iter().all(|b| *b == 0) {
            private.zeroize();
            return Err(TunnelError::Key);
        }
        let secret = StaticSecret::from(private);
        let public = PublicKey::from(&secret).to_bytes();
        let pair = Self { private, public };
        private.zeroize();
        Ok(pair)
    }
    pub fn private_key(&self) -> &[u8; 32] {
        &self.private
    }
    pub const fn public_key(&self) -> [u8; 32] {
        self.public
    }
}
impl Drop for KeyPair {
    fn drop(&mut self) {
        self.private.zeroize();
    }
}
impl fmt::Debug for KeyPair {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("KeyPair(..)")
    }
}

pub struct ClientConfig {
    pub key_pair: KeyPair,
    pub hub_public_key: [u8; 32],
    pub preshared_key: [u8; 32],
    /// The final octet in the assigned 100.64.0.0/24; /32 routing is used.
    pub assigned_client_octet: u8,
}

pub struct HubConfig {
    pub key_pair: KeyPair,
    pub client_public_key: [u8; 32],
    pub preshared_key: [u8; 32],
    /// This hub instance accepts exactly one assigned 100.64.0.x/32 client.
    pub assigned_client_octet: u8,
}

/// Configuration for a client-only standard WireGuard peer.
///
/// `bitcoin_ip` and `bitcoin_port` identify the sole inner TCP destination.
/// The outer UDP endpoint belongs to the caller and is selected using the
/// opaque [`PeerHint`] returned with outgoing datagrams.
pub struct StandardConfig {
    pub key_pair: KeyPair,
    pub peer_public_key: [u8; 32],
    pub preshared_key: Option<[u8; 32]>,
    pub local_ip: Ipv4Addr,
    pub bitcoin_ip: Ipv4Addr,
    pub bitcoin_port: u16,
}

/// Opaque caller-owned mapping key for routing returned datagrams to a UDP or
/// DERP destination. It contains no address and has no formatter.
#[derive(Clone, Copy, Eq, PartialEq, Hash)]
pub struct PeerHint([u8; 16]);

/// One WireGuard datagram emitted by [`Tunnel::poll`].
pub struct OutboundDatagram {
    pub peer_hint: PeerHint,
    pub bytes: Vec<u8>,
}

pub struct PollOutput {
    pub datagrams: Vec<OutboundDatagram>,
    pub connected: bool,
    pub closed: bool,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum DatagramStatus {
    Accepted,
    Dropped,
}

#[derive(Clone, Copy, Eq, PartialEq)]
enum Side {
    Client,
    Hub,
    StandardClient,
}

struct BuildConfig {
    peer_public_key: [u8; 32],
    preshared_key: Option<[u8; 32]>,
    side: Side,
    local_ip: Ipv4Address,
    remote_ip: Ipv4Address,
    remote_port: u16,
    now_ms: u64,
}

/// A single WireGuard peer and one smoltcp TCP stream.
pub struct Tunnel {
    side: Side,
    wire: WireDevice<1>,
    peer: PeerId,
    public_key: [u8; 32],
    mini_peer: Option<peer_wire::Peer>,
    peer_hint: PeerHint,
    local_ip: Ipv4Address,
    remote_ip: Ipv4Address,
    local_port: u16,
    remote_port: u16,
    interface: Interface,
    device: PacketDevice,
    sockets: SocketSet<'static>,
    tcp_handle: SocketHandle,
    rng: SystemRng,
    outbound: VecDeque<Vec<u8>>,
    last_now_ms: u64,
    wg_started_ms: Option<u64>,
    tcp_started_ms: Option<u64>,
    ever_tcp_connected: bool,
    confirmation_sent: bool,
    closed: bool,
}

impl Tunnel {
    pub fn new_client(mut config: ClientConfig, now_ms: u64) -> Result<Self, TunnelError> {
        let preshared_key = core::mem::take(&mut config.preshared_key);
        let client_ip = client_ip(config.assigned_client_octet)?;
        Self::build(
            config.key_pair,
            BuildConfig {
                peer_public_key: config.hub_public_key,
                preshared_key: Some(preshared_key),
                side: Side::Client,
                local_ip: client_ip,
                remote_ip: HUB_IP,
                remote_port: HUB_PORT,
                now_ms,
            },
        )
    }

    pub fn new_hub(mut config: HubConfig, now_ms: u64) -> Result<Self, TunnelError> {
        let preshared_key = core::mem::take(&mut config.preshared_key);
        let remote_ip = client_ip(config.assigned_client_octet)?;
        Self::build(
            config.key_pair,
            BuildConfig {
                peer_public_key: config.client_public_key,
                preshared_key: Some(preshared_key),
                side: Side::Hub,
                local_ip: HUB_IP,
                remote_ip,
                remote_port: HUB_PORT,
                now_ms,
            },
        )
    }

    /// Builds a client-only standard WireGuard tunnel to one Bitcoin P2P
    /// socket. The returned UDP payloads use standard WireGuard framing and
    /// are suitable for sending directly to the caller-selected UDP peer.
    pub fn new_standard_client(
        mut config: StandardConfig,
        now_ms: u64,
    ) -> Result<Self, TunnelError> {
        if config.local_ip.is_unspecified()
            || config.local_ip.is_multicast()
            || config.local_ip.is_broadcast()
            || config.bitcoin_ip.is_unspecified()
            || config.bitcoin_ip.is_multicast()
            || config.bitcoin_ip.is_broadcast()
            || config.local_ip == config.bitcoin_ip
        {
            return Err(TunnelError::StandardAddress);
        }
        if config.bitcoin_port != harbor_net::PORT {
            return Err(TunnelError::BitcoinPort);
        }
        let preshared_key = config.preshared_key.take();
        Self::build(
            config.key_pair,
            BuildConfig {
                peer_public_key: config.peer_public_key,
                preshared_key,
                side: Side::StandardClient,
                local_ip: ipv4_to_smoltcp(config.local_ip),
                remote_ip: ipv4_to_smoltcp(config.bitcoin_ip),
                remote_port: config.bitcoin_port,
                now_ms,
            },
        )
    }

    fn build(key_pair: KeyPair, config: BuildConfig) -> Result<Self, TunnelError> {
        let BuildConfig {
            peer_public_key,
            preshared_key,
            side,
            local_ip,
            remote_ip,
            remote_port,
            now_ms,
        } = config;
        let has_preshared_key = preshared_key.is_some();
        let preshared_key = Zeroizing::new(preshared_key.unwrap_or([0; 32]));
        if side != Side::StandardClient && !has_preshared_key {
            return Err(TunnelError::PresharedKey);
        }
        if has_preshared_key && preshared_key.iter().all(|b| *b == 0) {
            // A configured all-zero PSK is almost certainly a setup mistake;
            // an absent PSK is represented by `None` instead.
            return Err(TunnelError::PresharedKey);
        }
        if peer_public_key.iter().all(|b| *b == 0) {
            return Err(TunnelError::Key);
        }
        let mut private = *key_pair.private_key();
        let secret = StaticSecret::from(private);
        private.zeroize();
        if !secret
            .diffie_hellman(&PublicKey::from(peer_public_key))
            .was_contributory()
        {
            return Err(TunnelError::Key);
        }

        let mut rng = SystemRng::from_os()?;
        let mut peer_hint = [0u8; 16];
        rng.fill_bytes(&mut peer_hint);
        rng.check()?;
        let mut random_seed = [0u8; 8];
        rng.fill_bytes(&mut random_seed);
        rng.check()?;
        let random_seed = u64::from_le_bytes(random_seed);
        let local_port = if side != Side::Hub {
            let mut random_port = [0u8; 2];
            rng.fill_bytes(&mut random_port);
            rng.check()?;
            EPHEMERAL_PORT_MIN
                + u16::from_le_bytes(random_port) % (u16::MAX - EPHEMERAL_PORT_MIN + 1)
        } else {
            HUB_PORT
        };

        let mut static_private = *key_pair.private_key();
        let public_key = key_pair.public_key();
        let mut wire = WireDevice::<1>::new(static_private);
        static_private.zeroize();
        let mut wire_psk =
            (side != Side::StandardClient || has_preshared_key).then_some(*preshared_key);
        let peer_result = wire.add_peer(peer_public_key, wire_psk);
        if let Some(key) = wire_psk.as_mut() {
            key.zeroize();
        }
        let peer = peer_result.map_err(|_| TunnelError::Key)?;
        wire.set_initiating(peer, side != Side::Hub)
            .map_err(|_| TunnelError::Key)?;

        let mut device = PacketDevice::new();
        let mut iface_config = IfaceConfig::new(HardwareAddress::Ip);
        iface_config.random_seed = random_seed;
        let mut interface = Interface::new(
            iface_config,
            &mut device,
            TcpInstant::from_millis(tcp_millis(now_ms)?),
        );
        interface.update_ip_addrs(|addrs| {
            addrs
                .push(IpCidr::Ipv4(Ipv4Cidr::new(local_ip, 32)))
                .expect("single fixed IP fits the interface address table");
        });
        interface.set_any_ip(false);
        interface.routes_mut().update(|routes| {
            routes
                .push(Route {
                    cidr: IpCidr::Ipv4(Ipv4Cidr::new(remote_ip, 32)),
                    via_router: IpAddress::Ipv4(remote_ip),
                    preferred_until: None,
                    expires_at: None,
                })
                .expect("single host route fits the route table");
        });

        let mut sockets = SocketSet::new(Vec::<SocketStorage<'static>>::new());
        let tcp_socket = tcp::Socket::new(
            tcp::SocketBuffer::new(vec![0; TCP_BUFFER_BYTES]),
            tcp::SocketBuffer::new(vec![0; TCP_BUFFER_BYTES]),
        );
        let tcp_handle = sockets.add(tcp_socket);
        match side {
            Side::Client | Side::StandardClient => sockets
                .get_mut::<tcp::Socket>(tcp_handle)
                .connect(
                    interface.context(),
                    (remote_ip, remote_port),
                    (local_ip, local_port),
                )
                .map_err(|_| TunnelError::Socket)?,
            Side::Hub => sockets
                .get_mut::<tcp::Socket>(tcp_handle)
                .listen(HUB_PORT)
                .map_err(|_| TunnelError::Socket)?,
        }
        rng.check()?;
        Ok(Self {
            side,
            wire,
            peer,
            public_key,
            mini_peer: match side {
                Side::StandardClient => None,
                Side::Client => Some(peer_wire::Peer {
                    key: public_key,
                    ip: local_ip.octets(),
                }),
                Side::Hub => Some(peer_wire::Peer {
                    key: peer_public_key,
                    ip: remote_ip.octets(),
                }),
            },
            peer_hint: PeerHint(peer_hint),
            local_ip,
            remote_ip,
            local_port,
            remote_port,
            interface,
            device,
            sockets,
            tcp_handle,
            rng,
            outbound: VecDeque::with_capacity(MAX_QUEUED_PACKETS),
            last_now_ms: now_ms,
            wg_started_ms: None,
            tcp_started_ms: None,
            ever_tcp_connected: false,
            confirmation_sent: false,
            closed: false,
        })
    }

    pub const fn public_key(&self) -> [u8; 32] {
        self.public_key
    }
    pub const fn peer_hint(&self) -> PeerHint {
        self.peer_hint
    }
    pub fn is_connected(&self) -> bool {
        if self.closed
            || !self
                .wire
                .is_connected(self.peer, wirefeather::Instant(self.last_now_ms))
        {
            return false;
        }
        matches!(
            self.sockets.get::<tcp::Socket>(self.tcp_handle).state(),
            tcp::State::Established | tcp::State::CloseWait
        )
    }
    pub fn is_closed(&self) -> bool {
        self.closed
            || (self.ever_tcp_connected
                && matches!(
                    self.sockets.get::<tcp::Socket>(self.tcp_handle).state(),
                    tcp::State::Closed | tcp::State::TimeWait
                ))
    }

    /// Bytes accepted by smoltcp from [`Tunnel::feed_stream`] but not yet
    /// acknowledged by the remote TCP endpoint.
    pub fn outstanding(&self) -> usize {
        self.sockets
            .get::<tcp::Socket>(self.tcp_handle)
            .send_queue()
    }

    /// Starts the client's WireGuard handshake. A hub is strictly passive.
    pub fn start_handshake(&mut self, now_ms: u64, timestamp: &Tai64n) -> Result<(), TunnelError> {
        self.update_time(now_ms)?;
        if self.closed {
            return Err(TunnelError::Closed);
        }
        if self.side == Side::Hub || self.wg_started_ms.is_some() {
            return Err(TunnelError::Socket);
        }
        let mut out = [0u8; MAX_WIREGUARD_DATAGRAM];
        let len = self
            .wire
            .start_handshake(
                self.peer,
                wirefeather::Instant(now_ms),
                timestamp,
                &mut self.rng,
                &mut out,
            )
            .map_err(map_wire_error)?;
        self.rng.check()?;
        self.queue_datagram(&out[..len])?;
        self.wg_started_ms = Some(now_ms);
        Ok(())
    }

    /// Authenticates and processes one incoming WireGuard datagram. Invalid,
    /// replayed, wrong-peer, or out-of-policy packets are dropped silently.
    pub fn feed_datagram(
        &mut self,
        datagram: &[u8],
        now_ms: u64,
    ) -> Result<DatagramStatus, TunnelError> {
        self.update_time(now_ms)?;
        if self.closed {
            return Err(TunnelError::Closed);
        }
        if datagram.is_empty() || datagram.len() > MAX_WIREGUARD_DATAGRAM {
            return Ok(DatagramStatus::Dropped);
        }
        let mut out = [0u8; MAX_WIREGUARD_DATAGRAM];
        let action = match self.wire.handle_udp_from_peer(
            self.peer,
            datagram,
            wirefeather::Instant(now_ms),
            &mut self.rng,
            &mut out,
        ) {
            Ok(action) => action,
            Err(_) => return Ok(DatagramStatus::Dropped),
        };
        self.rng.check()?;
        match action {
            Action::Send { data, .. } => {
                self.queue_datagram(data)?;
                if self.wg_started_ms.is_none() {
                    self.wg_started_ms = Some(now_ms);
                }
            }
            Action::Receive { packet, .. } => {
                if !self.packet_allowed(packet, false) || self.device.push_rx(packet).is_err() {
                    return Ok(DatagramStatus::Dropped);
                }
                if self.wg_started_ms.is_none() {
                    self.wg_started_ms = Some(now_ms);
                }
            }
            Action::Authenticated { .. } => {
                if self.wg_started_ms.is_none() {
                    self.wg_started_ms = Some(now_ms);
                }
                // The responder confirms the initiator's new WireGuard
                // session immediately; otherwise an idle TCP SYN is blocked
                // until wirefeather's ordinary keepalive timer fires.
                if self.side == Side::Hub && !self.confirmation_sent {
                    self.send_keepalive(now_ms)?;
                    self.confirmation_sent = true;
                }
            }
            Action::None => {}
        }
        Ok(DatagramStatus::Accepted)
    }

    /// Adds as many bytes as fit in the one TCP transmit buffer and returns
    /// the accepted count. Each call is capped to 64 KiB.
    pub fn feed_stream(&mut self, bytes: &[u8]) -> Result<usize, TunnelError> {
        if bytes.len() > MAX_STREAM_BYTES_PER_CALL {
            return Err(TunnelError::InputLimit);
        }
        if self.is_closed() {
            return Err(TunnelError::Closed);
        }
        self.sockets
            .get_mut::<tcp::Socket>(self.tcp_handle)
            .send_slice(bytes)
            .map_err(|_| TunnelError::Socket)
    }

    /// Reads bytes received from the remote application through the TCP stream.
    pub fn read_stream(&mut self, bytes: &mut [u8]) -> Result<usize, TunnelError> {
        if bytes.len() > MAX_STREAM_BYTES_PER_CALL {
            return Err(TunnelError::InputLimit);
        }
        if self.is_closed() {
            return Err(TunnelError::Closed);
        }
        self.sockets
            .get_mut::<tcp::Socket>(self.tcp_handle)
            .recv_slice(bytes)
            .map_err(|_| TunnelError::Socket)
    }

    /// Advances virtual time, the WireGuard timers, and smoltcp. Returns at
    /// most sixteen bounded UDP/DERP payloads for the caller to transmit.
    pub fn poll(&mut self, now_ms: u64, timestamp: &Tai64n) -> Result<PollOutput, TunnelError> {
        self.update_time(now_ms)?;
        if self.closed {
            return Ok(self.poll_output(Vec::new()));
        }
        if self.wg_started_ms.is_some_and(|started| {
            now_ms.saturating_sub(started) >= WG_HANDSHAKE_TIMEOUT_MS
                && !self
                    .wire
                    .is_connected(self.peer, wirefeather::Instant(now_ms))
        }) {
            self.close_internal();
            return Ok(self.poll_output(Vec::new()));
        }
        let mut datagrams = self.drain_outbound(MAX_DATAGRAMS_PER_POLL);
        if self.closed {
            return Ok(self.poll_output(datagrams));
        }

        if self.side != Side::Hub && self.wg_started_ms.is_some() {
            let mut out = [0u8; MAX_WIREGUARD_DATAGRAM];
            if let Action::Send { data, .. } = self.wire.poll_handshakes(
                wirefeather::Instant(now_ms),
                timestamp,
                &mut self.rng,
                &mut out,
            ) {
                self.rng.check()?;
                if datagrams.len() < MAX_DATAGRAMS_PER_POLL {
                    datagrams.push(self.outbound_datagram(data));
                } else {
                    self.queue_datagram(data)?;
                }
            }
        }
        let mut out = [0u8; MAX_WIREGUARD_DATAGRAM];
        if let Action::Send { data, .. } = self
            .wire
            .poll_timers(wirefeather::Instant(now_ms), &mut out)
        {
            if datagrams.len() < MAX_DATAGRAMS_PER_POLL {
                datagrams.push(self.outbound_datagram(data));
            } else {
                self.queue_datagram(data)?;
            }
        }

        self.interface.poll(
            TcpInstant::from_millis(tcp_millis(now_ms)?),
            &mut self.device,
            &mut self.sockets,
        );
        self.check_tcp_timer(now_ms);
        if self.closed {
            return Ok(self.poll_output(datagrams));
        }

        for packet in self
            .device
            .take_tx(MAX_DATAGRAMS_PER_POLL - datagrams.len())
        {
            if !self.packet_allowed(&packet, true) {
                self.close_internal();
                return Err(TunnelError::Socket);
            }
            match self
                .wire
                .encapsulate(self.peer, &packet, wirefeather::Instant(now_ms), &mut out)
            {
                Ok(Action::Send { data, .. }) => {
                    datagrams.push(self.outbound_datagram(data));
                }
                Ok(_) => {}
                Err(WireError::NoSession | WireError::Unconfirmed) => {
                    // Retain bounded TCP packets until the authenticated
                    // WireGuard session is confirmed.
                    self.device.requeue_tx(packet)?;
                    break;
                }
                Err(_) => continue,
            }
        }
        datagrams.extend(self.drain_outbound(MAX_DATAGRAMS_PER_POLL - datagrams.len()));
        Ok(self.poll_output(datagrams))
    }

    pub fn close(&mut self) {
        self.close_internal();
    }

    fn poll_output(&self, datagrams: Vec<OutboundDatagram>) -> PollOutput {
        PollOutput {
            datagrams,
            connected: self.is_connected(),
            closed: self.is_closed(),
        }
    }

    fn update_time(&mut self, now_ms: u64) -> Result<(), TunnelError> {
        if tcp_millis(now_ms)? < tcp_millis(self.last_now_ms)? || now_ms < self.last_now_ms {
            return Err(TunnelError::Time);
        }
        self.last_now_ms = now_ms;
        Ok(())
    }

    fn check_tcp_timer(&mut self, now_ms: u64) {
        let state = self.sockets.get::<tcp::Socket>(self.tcp_handle).state();
        if state == tcp::State::Established {
            self.ever_tcp_connected = true;
            self.tcp_started_ms = None;
        } else if self
            .wire
            .is_connected(self.peer, wirefeather::Instant(now_ms))
            && matches!(state, tcp::State::SynSent | tcp::State::SynReceived)
        {
            let since = *self.tcp_started_ms.get_or_insert(now_ms);
            if now_ms.saturating_sub(since) >= TCP_HANDSHAKE_TIMEOUT_MS {
                self.close_internal();
            }
        }
        if self.ever_tcp_connected && matches!(state, tcp::State::Closed | tcp::State::TimeWait) {
            self.closed = true;
        }
    }

    fn send_keepalive(&mut self, now_ms: u64) -> Result<(), TunnelError> {
        let mut out = [0u8; MAX_WIREGUARD_DATAGRAM];
        match self
            .wire
            .encapsulate(self.peer, &[], wirefeather::Instant(now_ms), &mut out)
        {
            Ok(Action::Send { data, .. }) => self.queue_datagram(data),
            Ok(_) => Ok(()),
            Err(error) => Err(map_wire_error(error)),
        }
    }

    fn queue_datagram(&mut self, bytes: &[u8]) -> Result<(), TunnelError> {
        if bytes.is_empty() || bytes.len() > MAX_WIREGUARD_DATAGRAM {
            return Err(TunnelError::QueueFull);
        }
        if self.outbound.len() >= MAX_QUEUED_PACKETS {
            return Err(TunnelError::QueueFull);
        }
        self.outbound.push_back(bytes.to_vec());
        Ok(())
    }

    fn outbound_datagram(&self, bytes: &[u8]) -> OutboundDatagram {
        OutboundDatagram {
            peer_hint: self.peer_hint,
            bytes: bytes.to_vec(),
        }
    }

    fn drain_outbound(&mut self, limit: usize) -> Vec<OutboundDatagram> {
        let count = limit.min(self.outbound.len());
        let mut out = Vec::with_capacity(count);
        for _ in 0..count {
            if let Some(bytes) = self.outbound.pop_front() {
                out.push(OutboundDatagram {
                    peer_hint: self.peer_hint,
                    bytes,
                });
            }
        }
        out
    }

    fn packet_allowed(&self, packet: &[u8], outgoing: bool) -> bool {
        if packet.len() > INNER_MTU || packet.len() < 20 {
            return false;
        }
        let Ok(ip) = Ipv4Packet::new_checked(packet) else {
            return false;
        };
        if usize::from(ip.total_len()) != packet.len()
            || ip.header_len() < 20
            || !ip.verify_checksum()
            || ip.next_header() != IpProtocol::Tcp
            || ip.frag_offset() != 0
            || ip.more_frags()
        {
            return false;
        }
        let (source, destination) = if outgoing {
            (self.local_ip, self.remote_ip)
        } else {
            (self.remote_ip, self.local_ip)
        };
        if ip.src_addr() != source || ip.dst_addr() != destination {
            return false;
        }
        // The authenticated WireGuard peer has a single Reader-style /32
        // assignment. It can only speak to the in-process hub, never another
        // client. Standard Bitcoin peers use the explicit socket policy above.
        if let Some(peer) = &self.mini_peer
            && !peer_wire::allows_hub_traffic(
                core::slice::from_ref(peer),
                &peer.key,
                ip.src_addr().octets(),
                ip.dst_addr().octets(),
            )
        {
            return false;
        }
        let src: IpAddress = ip.src_addr().into();
        let dst: IpAddress = ip.dst_addr().into();
        let Ok(tcp) = TcpPacket::new_checked(ip.payload()) else {
            return false;
        };
        if !tcp.verify_checksum(&src, &dst) {
            return false;
        }
        let src_port = tcp.src_port();
        let dst_port = tcp.dst_port();
        match (self.side, outgoing) {
            (Side::Client | Side::StandardClient, true) => {
                src_port == self.local_port && dst_port == self.remote_port
            }
            (Side::Client | Side::StandardClient, false) => {
                src_port == self.remote_port && dst_port == self.local_port
            }
            (Side::Hub, true) => {
                src_port == HUB_PORT
                    && self
                        .sockets
                        .get::<tcp::Socket>(self.tcp_handle)
                        .remote_endpoint()
                        .is_some_and(|endpoint| endpoint.port == dst_port)
            }
            (Side::Hub, false) => {
                (EPHEMERAL_PORT_MIN..=u16::MAX).contains(&src_port) && dst_port == HUB_PORT
            }
        }
    }

    fn close_internal(&mut self) {
        self.closed = true;
        self.sockets.get_mut::<tcp::Socket>(self.tcp_handle).abort();
        self.device.clear();
        self.outbound.clear();
    }
}

fn tcp_millis(now_ms: u64) -> Result<i64, TunnelError> {
    i64::try_from(now_ms).map_err(|_| TunnelError::Time)
}

fn client_ip(octet: u8) -> Result<Ipv4Address, TunnelError> {
    if !(FIRST_CLIENT_OCTET..=LAST_CLIENT_OCTET).contains(&octet) {
        return Err(TunnelError::ClientAddress);
    }
    Ok(Ipv4Address::new(100, 64, 0, octet))
}

fn ipv4_to_smoltcp(ip: Ipv4Addr) -> Ipv4Address {
    let [a, b, c, d] = ip.octets();
    Ipv4Address::new(a, b, c, d)
}

fn map_wire_error(error: WireError) -> TunnelError {
    match error {
        WireError::BufferTooSmall | WireError::TooManyPeers => TunnelError::QueueFull,
        WireError::Unconfirmed | WireError::NoSession => TunnelError::Socket,
        _ => TunnelError::Socket,
    }
}

struct PacketDevice {
    rx: VecDeque<Vec<u8>>,
    tx: VecDeque<Vec<u8>>,
}
impl PacketDevice {
    fn new() -> Self {
        Self {
            rx: VecDeque::with_capacity(MAX_QUEUED_PACKETS),
            tx: VecDeque::with_capacity(MAX_QUEUED_PACKETS),
        }
    }
    fn push_rx(&mut self, packet: &[u8]) -> Result<(), ()> {
        if packet.len() > INNER_MTU || self.rx.len() >= MAX_QUEUED_PACKETS {
            return Err(());
        }
        self.rx.push_back(packet.to_vec());
        Ok(())
    }
    fn take_tx(&mut self, limit: usize) -> Vec<Vec<u8>> {
        let count = limit.min(self.tx.len());
        let mut packets = Vec::with_capacity(count);
        for _ in 0..count {
            if let Some(packet) = self.tx.pop_front() {
                packets.push(packet);
            }
        }
        packets
    }
    fn requeue_tx(&mut self, packet: Vec<u8>) -> Result<(), TunnelError> {
        if self.tx.len() >= MAX_QUEUED_PACKETS {
            return Err(TunnelError::QueueFull);
        }
        self.tx.push_front(packet);
        Ok(())
    }
    fn clear(&mut self) {
        self.rx.clear();
        self.tx.clear();
    }
}
impl Device for PacketDevice {
    type RxToken<'a>
        = PacketRxToken
    where
        Self: 'a;
    type TxToken<'a>
        = PacketTxToken<'a>
    where
        Self: 'a;

    fn receive(
        &mut self,
        _timestamp: TcpInstant,
    ) -> Option<(Self::RxToken<'_>, Self::TxToken<'_>)> {
        if self.tx.len() >= MAX_QUEUED_PACKETS {
            return None;
        }
        let packet = self.rx.pop_front()?;
        Some((
            PacketRxToken(packet),
            PacketTxToken {
                queue: &mut self.tx,
            },
        ))
    }
    fn transmit(&mut self, _timestamp: TcpInstant) -> Option<Self::TxToken<'_>> {
        (self.tx.len() < MAX_QUEUED_PACKETS).then_some(PacketTxToken {
            queue: &mut self.tx,
        })
    }
    fn capabilities(&self) -> DeviceCapabilities {
        let mut capabilities = DeviceCapabilities::default();
        capabilities.medium = Medium::Ip;
        capabilities.max_transmission_unit = INNER_MTU;
        capabilities
    }
}

struct PacketRxToken(Vec<u8>);
impl phy::RxToken for PacketRxToken {
    fn consume<R, F>(self, f: F) -> R
    where
        F: FnOnce(&[u8]) -> R,
    {
        f(&self.0)
    }
}
struct PacketTxToken<'a> {
    queue: &'a mut VecDeque<Vec<u8>>,
}
impl phy::TxToken for PacketTxToken<'_> {
    fn consume<R, F>(self, len: usize, f: F) -> R
    where
        F: FnOnce(&mut [u8]) -> R,
    {
        let mut packet = vec![0u8; len];
        let result = f(&mut packet);
        if packet.len() <= INNER_MTU && self.queue.len() < MAX_QUEUED_PACKETS {
            self.queue.push_back(packet);
        }
        result
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const PSK: [u8; 32] = [0x5a; 32];

    fn timestamp(now_ms: u64) -> Tai64n {
        let seconds = 0x4000_0000_0000_000a_u64 + 1_700_000_000 + now_ms / 1_000;
        let nanos = ((now_ms % 1_000) as u32) * 1_000_000;
        let mut bytes = [0; 12];
        bytes[..8].copy_from_slice(&seconds.to_be_bytes());
        bytes[8..].copy_from_slice(&nanos.to_be_bytes());
        bytes
    }

    fn pair() -> (Tunnel, Tunnel) {
        let client_key = KeyPair::from_private([7; 32]).unwrap();
        let hub_key = KeyPair::from_private([9; 32]).unwrap();
        let client_public_key = client_key.public_key();
        let hub_public_key = hub_key.public_key();
        let client = Tunnel::new_client(
            ClientConfig {
                key_pair: client_key,
                hub_public_key,
                preshared_key: PSK,
                assigned_client_octet: 42,
            },
            0,
        )
        .unwrap();
        let hub = Tunnel::new_hub(
            HubConfig {
                key_pair: hub_key,
                client_public_key,
                preshared_key: PSK,
                assigned_client_octet: 42,
            },
            0,
        )
        .unwrap();
        (client, hub)
    }

    fn standard_tunnel(preshared_key: Option<[u8; 32]>) -> Tunnel {
        Tunnel::new_standard_client(
            StandardConfig {
                key_pair: KeyPair::from_private([11; 32]).unwrap(),
                peer_public_key: KeyPair::from_private([13; 32]).unwrap().public_key(),
                preshared_key,
                local_ip: Ipv4Addr::new(10, 20, 0, 1),
                bitcoin_ip: Ipv4Addr::new(10, 20, 0, 2),
                bitcoin_port: harbor_net::PORT,
            },
            0,
        )
        .unwrap()
    }

    fn packet_checksum(bytes: &[u8]) -> u16 {
        let mut sum = 0u32;
        for chunk in bytes.chunks(2) {
            let word = if chunk.len() == 2 {
                u16::from_be_bytes([chunk[0], chunk[1]])
            } else {
                u16::from_be_bytes([chunk[0], 0])
            };
            sum += u32::from(word);
        }
        while sum >> 16 != 0 {
            sum = (sum & 0xffff) + (sum >> 16);
        }
        !(sum as u16)
    }

    fn tcp_packet(src: Ipv4Addr, dst: Ipv4Addr, src_port: u16, dst_port: u16) -> Vec<u8> {
        let mut packet = vec![0u8; 40];
        packet[0] = 0x45;
        packet[2..4].copy_from_slice(&40u16.to_be_bytes());
        packet[8] = 64;
        packet[9] = 6;
        packet[12..16].copy_from_slice(&src.octets());
        packet[16..20].copy_from_slice(&dst.octets());
        let ip_checksum = packet_checksum(&packet[..20]);
        packet[10..12].copy_from_slice(&ip_checksum.to_be_bytes());

        packet[20..22].copy_from_slice(&src_port.to_be_bytes());
        packet[22..24].copy_from_slice(&dst_port.to_be_bytes());
        packet[32] = 0x50;
        packet[33] = 0x10;
        packet[34..36].copy_from_slice(&u16::MAX.to_be_bytes());
        let mut pseudo = Vec::with_capacity(32);
        pseudo.extend_from_slice(&src.octets());
        pseudo.extend_from_slice(&dst.octets());
        pseudo.extend_from_slice(&[0, 6]);
        pseudo.extend_from_slice(&20u16.to_be_bytes());
        pseudo.extend_from_slice(&packet[20..]);
        let tcp_checksum = packet_checksum(&pseudo);
        packet[36..38].copy_from_slice(&tcp_checksum.to_be_bytes());
        packet
    }

    fn relay(from: &mut Tunnel, to: &mut Tunnel, now_ms: u64, reverse: bool, drop_next: &mut bool) {
        let mut output = from.poll(now_ms, &timestamp(now_ms)).unwrap().datagrams;
        if reverse {
            output.reverse();
        }
        for datagram in output {
            if *drop_next {
                *drop_next = false;
                continue;
            }
            assert_eq!(
                to.feed_datagram(&datagram.bytes, now_ms).unwrap(),
                DatagramStatus::Accepted
            );
        }
    }

    fn pump(
        client: &mut Tunnel,
        hub: &mut Tunnel,
        now_ms: u64,
        reverse_client_packets: bool,
        drop_client_packet: &mut bool,
    ) {
        relay(
            client,
            hub,
            now_ms,
            reverse_client_packets,
            drop_client_packet,
        );
        relay(hub, client, now_ms, false, &mut false);
    }

    fn establish(client: &mut Tunnel, hub: &mut Tunnel) {
        client.start_handshake(0, &timestamp(0)).unwrap();
        let mut drop_none = false;
        for now_ms in 1..=500 {
            pump(client, hub, now_ms, false, &mut drop_none);
            if client.is_connected() && hub.is_connected() {
                return;
            }
        }
        panic!(
            "connection did not establish: client={:?} hub={:?}",
            client.sockets.get::<tcp::Socket>(client.tcp_handle).state(),
            hub.sockets.get::<tcp::Socket>(hub.tcp_handle).state()
        );
    }

    #[test]
    fn key_and_assignment_policy_is_enforced() {
        assert!(matches!(
            KeyPair::from_private([0; 32]),
            Err(TunnelError::Key)
        ));
        let client_key = KeyPair::from_private([3; 32]).unwrap();
        assert!(matches!(
            Tunnel::new_client(
                ClientConfig {
                    key_pair: client_key,
                    hub_public_key: [4; 32],
                    preshared_key: [0; 32],
                    assigned_client_octet: 42,
                },
                0,
            ),
            Err(TunnelError::PresharedKey)
        ));

        let client_key = KeyPair::from_private([3; 32]).unwrap();
        assert!(matches!(
            Tunnel::new_client(
                ClientConfig {
                    key_pair: client_key,
                    hub_public_key: [4; 32],
                    preshared_key: PSK,
                    assigned_client_octet: 1,
                },
                0,
            ),
            Err(TunnelError::ClientAddress)
        ));

        let client_key = KeyPair::from_private([3; 32]).unwrap();
        assert!(matches!(
            Tunnel::new_client(
                ClientConfig {
                    key_pair: client_key,
                    hub_public_key: [0; 32],
                    preshared_key: PSK,
                    assigned_client_octet: 42,
                },
                0,
            ),
            Err(TunnelError::Key)
        ));
    }

    #[test]
    fn standard_peer_is_pinned_to_one_active_profile_bitcoin_destination() {
        let tunnel = standard_tunnel(None);
        assert_eq!(tunnel.local_ip, Ipv4Address::new(10, 20, 0, 1));
        assert_eq!(tunnel.remote_ip, Ipv4Address::new(10, 20, 0, 2));
        assert_eq!(tunnel.remote_port, harbor_net::PORT);
        assert_ne!(tunnel.local_port, 0);

        let outbound = tcp_packet(
            Ipv4Addr::new(10, 20, 0, 1),
            Ipv4Addr::new(10, 20, 0, 2),
            tunnel.local_port,
            harbor_net::PORT,
        );
        assert!(tunnel.packet_allowed(&outbound, true));
        let inbound = tcp_packet(
            Ipv4Addr::new(10, 20, 0, 2),
            Ipv4Addr::new(10, 20, 0, 1),
            harbor_net::PORT,
            tunnel.local_port,
        );
        assert!(tunnel.packet_allowed(&inbound, false));

        assert!(!tunnel.packet_allowed(
            &tcp_packet(
                Ipv4Addr::new(10, 20, 0, 1),
                Ipv4Addr::new(10, 20, 0, 3),
                tunnel.local_port,
                harbor_net::PORT,
            ),
            true
        ));
        assert!(!tunnel.packet_allowed(
            &tcp_packet(
                Ipv4Addr::new(10, 20, 0, 1),
                Ipv4Addr::new(10, 20, 0, 2),
                tunnel.local_port,
                harbor_net::PORT.wrapping_add(1),
            ),
            true
        ));
        assert!(!tunnel.packet_allowed(
            &tcp_packet(
                Ipv4Addr::new(10, 20, 0, 3),
                Ipv4Addr::new(10, 20, 0, 1),
                harbor_net::PORT,
                tunnel.local_port,
            ),
            false
        ));
    }

    #[test]
    fn standard_peer_validates_addresses_port_and_optional_psk() {
        assert!(standard_tunnel(None).public_key() != [0; 32]);
        assert!(standard_tunnel(Some(PSK)).public_key() != [0; 32]);

        let wrong_port = Tunnel::new_standard_client(
            StandardConfig {
                key_pair: KeyPair::from_private([21; 32]).unwrap(),
                peer_public_key: KeyPair::from_private([22; 32]).unwrap().public_key(),
                preshared_key: None,
                local_ip: Ipv4Addr::new(10, 20, 0, 1),
                bitcoin_ip: Ipv4Addr::new(10, 20, 0, 2),
                bitcoin_port: harbor_net::PORT.wrapping_add(1),
            },
            0,
        );
        assert!(matches!(wrong_port, Err(TunnelError::BitcoinPort)));

        for (local_ip, bitcoin_ip) in [
            (Ipv4Addr::UNSPECIFIED, Ipv4Addr::new(10, 20, 0, 2)),
            (Ipv4Addr::new(10, 20, 0, 1), Ipv4Addr::UNSPECIFIED),
            (Ipv4Addr::new(10, 20, 0, 1), Ipv4Addr::new(10, 20, 0, 1)),
            (Ipv4Addr::new(224, 0, 0, 1), Ipv4Addr::new(10, 20, 0, 2)),
        ] {
            let result = Tunnel::new_standard_client(
                StandardConfig {
                    key_pair: KeyPair::from_private([21; 32]).unwrap(),
                    peer_public_key: KeyPair::from_private([22; 32]).unwrap().public_key(),
                    preshared_key: None,
                    local_ip,
                    bitcoin_ip,
                    bitcoin_port: harbor_net::PORT,
                },
                0,
            );
            assert!(matches!(result, Err(TunnelError::StandardAddress)));
        }

        let zero_psk = Tunnel::new_standard_client(
            StandardConfig {
                key_pair: KeyPair::from_private([21; 32]).unwrap(),
                peer_public_key: KeyPair::from_private([22; 32]).unwrap().public_key(),
                preshared_key: Some([0; 32]),
                local_ip: Ipv4Addr::new(10, 20, 0, 1),
                bitcoin_ip: Ipv4Addr::new(10, 20, 0, 2),
                bitcoin_port: harbor_net::PORT,
            },
            0,
        );
        assert!(matches!(zero_psk, Err(TunnelError::PresharedKey)));
    }

    #[test]
    fn client_and_passive_hub_exchange_bidirectional_tcp_stream() {
        let (mut client, mut hub) = pair();
        establish(&mut client, &mut hub);
        assert_eq!(client.outstanding(), 0);
        assert_eq!(hub.outstanding(), 0);

        let request = b"client-to-hub request";
        assert_eq!(client.feed_stream(request).unwrap(), request.len());
        let mut received = Vec::new();
        for now_ms in 501..=600 {
            pump(&mut client, &mut hub, now_ms, false, &mut false);
            let mut chunk = [0; 128];
            let n = hub.read_stream(&mut chunk).unwrap();
            received.extend_from_slice(&chunk[..n]);
            if received.len() == request.len() {
                break;
            }
        }
        assert_eq!(received, request);

        let response = b"hub-to-client response";
        assert_eq!(hub.feed_stream(response).unwrap(), response.len());
        let mut received = Vec::new();
        for now_ms in 601..=700 {
            pump(&mut client, &mut hub, now_ms, false, &mut false);
            let mut chunk = [0; 128];
            let n = client.read_stream(&mut chunk).unwrap();
            received.extend_from_slice(&chunk[..n]);
            if received.len() == response.len() {
                break;
            }
        }
        assert_eq!(received, response);
        pump(&mut client, &mut hub, 701, false, &mut false);
        assert_eq!(client.outstanding(), 0);
        assert_eq!(hub.outstanding(), 0);
    }

    #[test]
    fn tcp_recovers_from_dropped_and_reordered_wireguard_datagrams() {
        let (mut client, mut hub) = pair();
        establish(&mut client, &mut hub);
        let payload: Vec<u8> = (0..3_000).map(|n| (n % 239) as u8).collect();
        assert_eq!(client.feed_stream(&payload).unwrap(), payload.len());
        let mut received = Vec::new();
        let mut drop_next = true;
        for step in 0..=150 {
            let now_ms = 501 + step * 100;
            pump(&mut client, &mut hub, now_ms, step == 0, &mut drop_next);
            let mut chunk = [0; 512];
            loop {
                let n = hub.read_stream(&mut chunk).unwrap();
                if n == 0 {
                    break;
                }
                received.extend_from_slice(&chunk[..n]);
            }
            if received.len() == payload.len() {
                break;
            }
        }
        assert_eq!(received, payload);
    }

    #[test]
    fn datagram_and_stream_bounds_and_handshake_timeout_are_enforced() {
        let (mut client, _hub) = pair();
        assert_eq!(
            client.feed_datagram(&[], 0).unwrap(),
            DatagramStatus::Dropped
        );
        assert_eq!(
            client
                .feed_datagram(&vec![0; MAX_WIREGUARD_DATAGRAM + 1], 0)
                .unwrap(),
            DatagramStatus::Dropped
        );
        assert!(matches!(
            client.feed_stream(&vec![0; MAX_STREAM_BYTES_PER_CALL + 1]),
            Err(TunnelError::InputLimit)
        ));
        assert!(client.peer_hint() == client.peer_hint());
        client.start_handshake(0, &timestamp(0)).unwrap();
        let output = client.poll(30_000, &timestamp(30_000)).unwrap();
        assert!(output.closed);
        assert!(client.is_closed());
    }
}
