//! Only the single in-process virtual TCP connection is carried. No application
//! traffic leaves the encrypted channel before server and device authentication.
use super::*;
use harbor_control::Permission;
use harbor_derp::{Client, Event, PublicKey, SecretKey};
use harbor_tunnel::{ClientConfig, KeyPair, Tunnel, tai64n_now};
use hmac::{Hmac, KeyInit, Mac};
use sha2::Sha384;
use std::{
    net::SocketAddr,
    time::{Instant, SystemTime, UNIX_EPOCH},
};
use tokio::{
    io::DuplexStream,
    net::{TcpStream, UdpSocket},
    time::timeout,
};
use zeroize::Zeroizing;

pub(super) const RELAY: &[u8] = b"harbor-derp/2";
pub(super) const PACKET: usize = 1600;
pub(super) const HEADER: usize = 1 + 24 + 48;
const TICK: Duration = Duration::from_millis(8);

fn failure<E>(_: E) -> io::Error {
    io::Error::new(
        io::ErrorKind::ConnectionAborted,
        "Private tunnel disconnected",
    )
}
pub(super) fn seconds() -> io::Result<u64> {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|t| t.as_secs())
        .map_err(failure)
}

/// Per-attempt demultiplexing outside WireGuard. The MAC is verified before
/// allocating connection state. WireGuard independently checks the datagram.
pub(super) struct Tag {
    pub slot: u8,
    pub session: [u8; 24],
    pub key: Zeroizing<[u8; 32]>,
}
impl Tag {
    fn generate(a: &Access) -> io::Result<Self> {
        let mut session = [0; 24];
        session[..8].copy_from_slice(&seconds()?.to_be_bytes());
        getrandom::fill(&mut session[8..]).map_err(failure)?;
        Ok(Self {
            slot: a.member.slot,
            session,
            key: a.datagram_key()?,
        })
    }
    fn mac(&self, server: bool, packet: &[u8]) -> io::Result<Hmac<Sha384>> {
        let mut mac = Hmac::<Sha384>::new_from_slice(self.key.as_slice()).map_err(failure)?;
        mac.update(b"Harbor/2/WireGuard/UDP");
        mac.update(&[u8::from(server), self.slot]);
        mac.update(&self.session);
        mac.update(packet);
        Ok(mac)
    }
    pub fn frame(&self, server: bool, packet: &[u8]) -> io::Result<Vec<u8>> {
        if !(1..=PACKET).contains(&packet.len()) {
            return Err(malformed());
        }
        let digest = self.mac(server, packet)?.finalize().into_bytes();
        Ok([&[self.slot][..], &self.session, &digest, packet].concat())
    }
    pub fn open<'a>(&self, server: bool, frame: &'a [u8]) -> Option<&'a [u8]> {
        if !(HEADER + 1..=HEADER + PACKET).contains(&frame.len())
            || frame[0] != self.slot
            || frame[1..25] != self.session
        {
            return None;
        }
        let packet = &frame[HEADER..];
        self.mac(server, packet)
            .ok()?
            .verify_slice(&frame[25..HEADER])
            .ok()?;
        Some(packet)
    }
}
pub(super) enum Carrier {
    Standard {
        socket: UdpSocket,
        gate: Gate,
    },
    Direct {
        socket: UdpSocket,
        tag: Tag,
    },
    #[cfg(feature = "onion-host")]
    Listener {
        socket: std::sync::Arc<UdpSocket>,
        destination: SocketAddr,
        tag: Tag,
        packets: tokio::sync::mpsc::Receiver<Vec<u8>>,
    },
    Relay {
        client: Client,
        destination: PublicKey,
    },
}
impl Carrier {
    async fn open(a: &Access, addr: SocketAddr, relay: bool) -> io::Result<Self> {
        if relay {
            let raw = TcpStream::connect(addr).await?;
            raw.set_nodelay(true)?;
            let stream = authenticate(raw, a, RELAY).await.map_err(|_| denied())?;
            let destination = a.pins.destination()?.into();
            let client = Client::connect(
                stream,
                a.pins.derp()?.into(),
                SecretKey::from_bytes(*a.derp()?),
                destination,
            )
            .await
            .map_err(|_| denied())?;
            Ok(Self::Relay {
                client,
                destination,
            })
        } else {
            let socket = UdpSocket::bind((Ipv4Addr::UNSPECIFIED, 0)).await?;
            socket.connect(addr).await?;
            Ok(Self::Direct {
                socket,
                tag: Tag::generate(a)?,
            })
        }
    }
    async fn send(&self, bytes: &[u8]) -> io::Result<()> {
        match self {
            Self::Standard { socket, gate } => {
                gate.check()?;
                let n = socket.send(bytes).await?;
                gate.add(false, n);
                if n != bytes.len() {
                    return Err(failure(()));
                }
            }
            Self::Direct { socket, tag } => {
                socket.send(&tag.frame(false, bytes)?).await?;
            }
            #[cfg(feature = "onion-host")]
            Self::Listener {
                socket,
                destination,
                tag,
                ..
            } => {
                socket
                    .send_to(&tag.frame(true, bytes)?, *destination)
                    .await?;
            }
            Self::Relay {
                client,
                destination,
            } => client.send(*destination, bytes).await?,
        }
        Ok(())
    }
    async fn recv(&mut self) -> io::Result<Vec<u8>> {
        match self {
            Self::Standard { socket, gate } => {
                let mut buf = [0; PACKET + 1];
                loop {
                    gate.check()?;
                    let n = socket.recv(&mut buf).await?;
                    gate.add(true, n);
                    if (1..=PACKET).contains(&n) {
                        return Ok(buf[..n].to_vec());
                    }
                }
            }
            Self::Direct { socket, tag } => {
                let mut buf = [0; HEADER + PACKET + 1];
                loop {
                    let n = socket.recv(&mut buf).await?;
                    if let Some(bytes) = tag.open(true, &buf[..n]) {
                        return Ok(bytes.to_vec());
                    }
                }
            }
            #[cfg(feature = "onion-host")]
            Self::Listener { packets, .. } => packets.recv().await.ok_or_else(|| failure(())),
            Self::Relay {
                client,
                destination,
            } => loop {
                match client.recv().await? {
                    Event::Packet(pkt)
                        if pkt.source == *destination
                            && (1..=PACKET).contains(&pkt.bytes.len()) =>
                    {
                        return Ok(pkt.bytes);
                    }
                    Event::KeepAlive | Event::Ping(_) | Event::Pong(_) => (),
                    _ => return Err(failure(())),
                }
            },
        }
    }
}

// Mini registration and application tunnels reuse the selected transport.
// Tag new WireGuard packets so a delayed bootstrap retransmission can never
// be interpreted as application traffic. This marker grants no authority.
const LEASED: &[u8; 4] = b"HML1";

pub(super) struct Driver {
    lease: Option<(u64, Instant)>,
    start: Instant,
    tunnel: Tunnel,
    carrier: Carrier,
}
impl Driver {
    pub fn new(tunnel: Tunnel, carrier: Carrier) -> Self {
        Self {
            lease: None,
            start: Instant::now(),
            tunnel,
            carrier,
        }
    }
    fn ms(&self) -> u64 {
        self.start.elapsed().as_millis() as u64
    }
    fn leased(self, tunnel: Tunnel, expires: u64) -> io::Result<Self> {
        let ttl = expires
            .saturating_sub(seconds()?)
            .min(wallet_policy::LEASE_SECONDS);
        if ttl == 0 {
            return Err(denied());
        }
        let mut d = Self::new(tunnel, self.carrier);
        d.lease = Some((expires, d.start + Duration::from_secs(ttl)));
        Ok(d)
    }
    fn input(&mut self, bytes: &[u8]) -> io::Result<()> {
        let packet = if self.lease.is_some() {
            let Some(raw) = bytes.strip_prefix(LEASED) else {
                // Discard late packets from the registration tunnel.
                return Ok(());
            };
            raw
        } else {
            bytes
        };
        self.tunnel
            .feed_datagram(packet, self.ms())
            .map_err(failure)?;
        Ok(())
    }
    async fn advance(&mut self) -> io::Result<bool> {
        if let Some((expires, deadline)) = self.lease
            && (Instant::now() >= deadline || seconds()? >= expires)
        {
            return Err(denied());
        }
        let out = self
            .tunnel
            .poll(self.ms(), &tai64n_now().map_err(failure)?)
            .map_err(failure)?;
        for packet in out.datagrams {
            if self.lease.is_some() {
                self.carrier
                    .send(&[LEASED.as_slice(), &packet.bytes].concat())
                    .await?;
            } else {
                self.carrier.send(&packet.bytes).await?;
            }
        }
        if out.closed {
            return Err(failure(()));
        }
        Ok(out.connected)
    }
    pub async fn ready(&mut self) -> io::Result<()> {
        while !self.advance().await? {
            if let Ok(bytes) = timeout(TICK, self.carrier.recv()).await {
                self.input(&bytes?)?;
            }
        }
        Ok(())
    }

    /// Private Reader's bounded big-endian length and signed Mini envelope.
    /// The bootstrap tunnel never has an HTTP backend or wallet data stream.
    pub(super) async fn write_control(&mut self, wire: &[u8]) -> io::Result<()> {
        if self.lease.is_some() || !(1..=control_proto::MAX_FRAME).contains(&wire.len()) {
            return Err(malformed());
        }
        let len = u16::try_from(wire.len())
            .map_err(|_| malformed())?
            .to_be_bytes();
        let frame = [len.as_slice(), wire].concat();
        if self.tunnel.feed_stream(&frame).map_err(failure)? != frame.len() {
            return Err(failure(()));
        }
        self.advance().await?;
        Ok(())
    }
    pub(super) async fn read_control(&mut self) -> io::Result<Vec<u8>> {
        if self.lease.is_some() {
            return Err(denied());
        }
        let mut frame = [0u8; control_proto::MAX_FRAME + 2];
        let (mut filled, mut need) = (0, 2);
        loop {
            if !self.advance().await? {
                return Err(failure(()));
            }
            let count = self
                .tunnel
                .read_stream(&mut frame[filled..need])
                .map_err(failure)?;
            filled += count;
            if filled == need {
                if need > 2 {
                    return Ok(frame[2..need].to_vec());
                }
                let n = usize::from(u16::from_be_bytes([frame[0], frame[1]]));
                if !(1..=control_proto::MAX_FRAME).contains(&n) {
                    return Err(malformed());
                }
                need = n + 2;
                continue;
            }
            if count == 0
                && let Ok(packet) = timeout(TICK, self.carrier.recv()).await
            {
                self.input(&packet?)?;
            }
        }
    }
    /// Keep TCP retransmission active until the client has the complete
    /// signed lease. Only a new WireGuard initiation may trigger the switch.
    #[cfg(feature = "onion-host")]
    pub(super) async fn accept_lease(mut self, tunnel: Tunnel, expires: u64) -> io::Result<Self> {
        loop {
            self.advance().await?;
            let Ok(bytes) = timeout(TICK, self.carrier.recv()).await else {
                continue;
            };
            let bytes = bytes?;
            if let Some(raw) = bytes.strip_prefix(LEASED) {
                if raw.len() != 148 || !raw.starts_with(&[1, 0, 0, 0]) {
                    return Err(malformed());
                }
                let mut driver = self.leased(tunnel, expires)?;
                driver.input(&bytes)?;
                return Ok(driver);
            }
            self.input(&bytes)?;
        }
    }

    /// One 8 KiB TCP window in either direction. Backpressure from the
    /// local endpoint never allocates an unbounded packet or byte queue.
    pub async fn pump(mut self, io: DuplexStream) -> io::Result<()> {
        let mut tx = [0u8; 8192];
        let (mut from, mut end) = (0, 0);
        let mut rx = [0u8; 8192];
        let (mut pos, mut size) = (0, 0);
        let mut eof = None;
        let (mut reader, mut writer) = tokio::io::split(io);
        loop {
            if from != end {
                from += self.tunnel.feed_stream(&tx[from..end]).map_err(failure)?;
            }
            if !self.advance().await? {
                return Err(failure(()));
            }
            if pos == size {
                pos = 0;
                size = self.tunnel.read_stream(&mut rx).map_err(failure)?;
            }
            if let Some(since) = eof
                && (self.tunnel.outstanding() == 0 || self.ms() - since >= 2000)
            {
                return Ok(());
            }
            tokio::select! {
                read=reader.read(&mut tx), if from==end && eof.is_none() => {
                    from=0;
                    end=read?;
                    if end==0 {eof=Some(self.ms());}
                }
                written=writer.write(&rx[pos..size]),if pos<size=>{
                    let n=written?;
                    if n==0 {return Err(failure(()))}
                    pos+=n;
                }
                bytes=self.carrier.recv()=>{
                    self.input(&bytes?)?;
                }
                _=tokio::time::sleep(TICK)=>()
            }
        }
    }
}
/// This path has no Harbor wrapper. The outer socket is connected to the
/// single configured UDP endpoint. The inner addresses and TCP port are
/// enforced separately by the tunnel. No OS routes or DNS are installed.
pub(super) async fn bitcoin_driver(
    config: harbor_tunnel::StandardConfig,
    addr: SocketAddr,
    gate: &Gate,
) -> io::Result<Driver> {
    gate.check()?;
    let mut tunnel = Tunnel::new_standard_client(config, 0).map_err(failure)?;
    let socket = UdpSocket::bind((Ipv4Addr::UNSPECIFIED, 0)).await?;
    socket.connect(addr).await?;
    tunnel
        .start_handshake(0, &tai64n_now().map_err(failure)?)
        .map_err(failure)?;
    let mut driver = Driver::new(
        tunnel,
        Carrier::Standard {
            socket,
            gate: gate.clone(),
        },
    );
    driver.ready().await?;
    Ok(driver)
}

fn client_tunnel(a: &Access, psk: &Zeroizing<[u8; 32]>) -> io::Result<Tunnel> {
    let mut tunnel = Tunnel::new_client(
        ClientConfig {
            key_pair: KeyPair::from_private(*a.wireguard()?).map_err(failure)?,
            hub_public_key: a.pins.hub()?,
            preshared_key: **psk,
            assigned_client_octet: a.member.slot,
        },
        0,
    )
    .map_err(failure)?;
    tunnel
        .start_handshake(0, &tai64n_now().map_err(failure)?)
        .map_err(failure)?;
    Ok(tunnel)
}

async fn begin(a: &Access, addr: SocketAddr, path: Permission) -> io::Result<Driver> {
    let (offer, request) = mini::Pending::start(a, path)?;
    let carrier = Carrier::open(a, addr, path == Permission::Derp).await?;
    let mut control = Driver::new(client_tunnel(a, &a.psk()?)?, carrier);
    control.ready().await?;
    control.write_control(&request).await?;
    let reply = control.read_control().await?;
    let keys = offer.finish(&reply, seconds()?)?;
    let mut driver = control.leased(client_tunnel(a, &keys.psk)?, keys.expires)?;
    driver.ready().await?;
    Ok(driver)
}

pub(super) async fn connect(
    a: &Access,
    mode: Mode,
    gate: &Gate,
    request: &[u8],
    addr: SocketAddr,
) -> io::Result<Option<(Vec<u8>, &'static str)>> {
    let Some((driver, route)) = route_driver(a, mode, gate, addr).await? else {
        return Ok(None);
    };
    let (app, bridge) = tokio::io::duplex(16384);
    tokio::select! {
        reply=exchange(app,a,gate,request)=>reply.map(|v|Some((v,route))),
        err=driver.pump(bridge)=>Err(err.err().unwrap_or_else(||failure(()))),
    }
}
pub(super) async fn route_driver(
    a: &Access,
    mode: Mode,
    gate: &Gate,
    addr: SocketAddr,
) -> io::Result<Option<(Driver, &'static str)>> {
    if mode == Mode::Peer {
        gate.check()?;
        if !a.member.policy.grants.has(Permission::WideWireguard) {
            return Err(denied());
        }
        let d = timeout(
            Duration::from_secs(15),
            begin(a, addr, Permission::WideWireguard),
        )
        .await??;
        return Ok(Some((d, "WireGuard peer")));
    }
    if !matches!(mode, Mode::Automatic | Mode::Relay) {
        return Err(denied());
    }
    for (route, permission, seconds) in [
        ("WireGuard", Permission::Direct, 4),
        ("WireGuard via DERP", Permission::Derp, 8),
    ] {
        let relay = permission == Permission::Derp;
        if mode == Mode::Tor
            || (mode == Mode::Relay && !relay)
            || !a.member.policy.grants.has(permission)
        {
            continue;
        }
        gate.check()?;
        let driver = match timeout(Duration::from_secs(seconds), begin(a, addr, permission)).await {
            Ok(Ok(d)) => d,
            Ok(Err(e))
                if matches!(
                    e.kind(),
                    io::ErrorKind::PermissionDenied | io::ErrorKind::InvalidData
                ) =>
            {
                return Err(e);
            }
            _ => continue,
        };
        return Ok(Some((driver, route)));
    }
    Ok(None)
}
