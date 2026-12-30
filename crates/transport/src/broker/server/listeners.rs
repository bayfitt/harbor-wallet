//! Optional LAN entry points for a single app service. The UDP socket is
//! split by authenticated session and sender. Each DERP connection gets a
//! two-party relay so two different friends cannot see or reach each other.
use super::*;
use crate::broker::lan::{self, Carrier, Driver, Tag};
use harbor_control::Permission;
use harbor_derp::{Client, PublicKey, Relay, SecretKey};
use harbor_tunnel::{HubConfig, KeyPair, Tunnel};
use tokio::{net::UdpSocket, sync::mpsc};

const MAX_LIVE: usize = 16;
const MAX_RECENT: usize = 4096;

struct Flow {
    packets: mpsc::Sender<Vec<u8>>,
    from: SocketAddr,
    tag: Tag,
    credential: Arc<Access>,
}
impl Identity {
    fn key(&self, name: &[u8]) -> io::Result<Zeroizing<[u8; 32]>> {
        derive(&self.secret, &context(self.kind, b"identity"), name)
    }
}

impl Server {
    pub(super) async fn local(&self, ip: Ipv4Addr, port: u16) -> io::Result<SocketAddr> {
        let (udp, tcp) = if port == 0 {
            let mut sockets = None;
            for _ in 0..16 {
                // Hold the TCP port while reserving its UDP counterpart. A
                // close-and-rebind sequence can let another test or process
                // claim the port between reservation and server startup.
                let tcp = TcpListener::bind((ip, 0)).await?;
                let addr = tcp.local_addr()?;
                match UdpSocket::bind(addr).await {
                    Ok(udp) => {
                        sockets = Some((udp, tcp));
                        break;
                    }
                    Err(error) if error.kind() == io::ErrorKind::AddrInUse => continue,
                    Err(error) => return Err(error),
                }
            }
            sockets.ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::AddrNotAvailable,
                    "could not reserve a shared TCP and UDP port",
                )
            })?
        } else {
            let udp = UdpSocket::bind((ip, port)).await?;
            let tcp = TcpListener::bind((ip, port)).await?;
            (udp, tcp)
        };
        let addr = tcp.local_addr()?;
        let relay = TlsAcceptor::from(mesh::pinned_server(&self.identity.primary, lan::RELAY)?);
        tokio::spawn(self.clone().datagrams(Arc::new(udp), Permission::Direct));
        tokio::spawn(self.clone().relays(tcp, relay));
        Ok(addr)
    }
    pub(super) async fn wide(&self, ip: Ipv4Addr, port: u16, routes: &Routes) -> io::Result<()> {
        if routes.wireguard.is_some() {
            let udp = UdpSocket::bind((ip, port)).await?;
            tokio::spawn(
                self.clone()
                    .datagrams(Arc::new(udp), Permission::WideWireguard),
            );
        }
        if routes.clearnet.is_some() {
            let tcp = TcpListener::bind((ip, port)).await?;
            tokio::spawn(self.dedicated(Entrance::Clear)?.listen(tcp));
        }
        Ok(())
    }
    async fn invalidated(&self, access: &Arc<Access>) {
        let mut roster = self.roster.clone();
        loop {
            if !roster
                .borrow_and_update()
                .get(&access.member.slot)
                .is_some_and(|v| Arc::ptr_eq(v, access))
            {
                return;
            }
            if roster.changed().await.is_err() {
                return;
            }
        }
    }

    async fn datagrams(self, socket: Arc<UdpSocket>, permission: Permission) {
        let mut bytes = [0; lan::HEADER + lan::PACKET + 1];
        let mut flows = BTreeMap::<(u8, [u8; 24]), Flow>::new();
        let mut recent = BTreeMap::<(u8, [u8; 24]), u64>::new();
        loop {
            let Ok((n, from)) = socket.recv_from(&mut bytes).await else {
                tokio::time::sleep(Duration::from_millis(50)).await;
                continue;
            };
            let allowed = match permission {
                Permission::Direct => local_source(from),
                Permission::WideWireguard => public_source(from),
                _ => false,
            };
            if !(lan::HEADER + 1..=lan::HEADER + lan::PACKET).contains(&n) || !allowed {
                continue;
            }
            let slot = bytes[0];
            let session = bytes[1..25].try_into().expect("checked frame");
            let session_id = (slot, session);
            let Ok(access) = self.lookup(slot) else {
                continue;
            };
            if !access.member.policy.grants.has(permission) {
                continue;
            }
            let frame = &bytes[..n];
            if let Some(flow) = flows.get(&session_id) {
                if flow.from == from
                    && Arc::ptr_eq(&flow.credential, &access)
                    && let Some(payload) = flow.tag.open(false, frame)
                {
                    let _ = flow.packets.try_send(payload.to_vec());
                }
                continue;
            }
            // Only the first authenticated WireGuard HandshakeInitiation may
            // create a socket, leaving ordinary packets cheap to discard.
            if n != lan::HEADER + 148 || frame[lan::HEADER..lan::HEADER + 4] != [1, 0, 0, 0] {
                continue;
            }
            let Ok(now) = lan::seconds() else { continue };
            let created = u64::from_be_bytes(session[..8].try_into().expect("fixed timestamp"));
            let Some(expiry) =
                wallet_policy::new_datagram_session(now, created, recent.contains_key(&session_id))
            else {
                continue;
            };
            let Ok(key) = access.datagram_key() else {
                continue;
            };
            let tag = Tag { slot, session, key };
            let Some(initial) = tag.open(false, frame) else {
                continue;
            };
            flows.retain(|_, flow| !flow.packets.is_closed());
            recent.retain(|_, expires| *expires >= now);
            if flows.len() >= MAX_LIVE
                || recent.len() >= MAX_RECENT
                || flows.keys().filter(|(s, _)| *s == slot).count() >= 4
            {
                continue;
            }
            let (send, packets) = mpsc::channel(32);
            if send.try_send(initial.to_vec()).is_err() {
                continue;
            }
            let Ok(key) = access.datagram_key() else {
                continue;
            };
            recent.insert(session_id, expiry);
            flows.insert(
                session_id,
                Flow {
                    packets: send,
                    from,
                    tag,
                    credential: access.clone(),
                },
            );
            let carrier = Carrier::Listener {
                socket: socket.clone(),
                destination: from,
                tag: Tag { slot, session, key },
                packets,
            };
            let srv = self.clone();
            tokio::spawn(async move {
                let _ = timeout(SESSION, srv.tunnel(carrier, access, permission)).await;
            });
        }
    }
    async fn relays(self, listener: TcpListener, acceptor: TlsAcceptor) {
        let capacity = Arc::new(Semaphore::new(MAX_LIVE));
        loop {
            let Ok((stream, addr)) = listener.accept().await else {
                tokio::time::sleep(Duration::from_millis(100)).await;
                continue;
            };
            if !local_source(addr) {
                continue;
            }
            let Ok(permit) = capacity.clone().try_acquire_owned() else {
                continue;
            };
            let _ = stream.set_nodelay(true);
            let service = self.clone();
            let relay = Self {
                acceptor: acceptor.clone(),
                ..self.clone()
            };
            tokio::spawn(async move {
                let _permit = permit;
                let _ = timeout(SESSION, service.relay(stream, relay)).await;
            });
        }
    }
    async fn relay(&self, socket: TcpStream, outer: Self) -> io::Result<()> {
        let (stream, access) = timeout(
            Duration::from_secs(8),
            outer.authenticate(socket, lan::RELAY, None),
        )
        .await??;
        if !access.member.policy.grants.has(Permission::Derp) {
            return Err(denied());
        }
        let destination = PublicKey::from_bytes(public(&*access.derp()?));
        let relay_secret = SecretKey::from_bytes(*self.identity.key(b"DERP relay")?);
        let hub_secret = SecretKey::from_bytes(*self.identity.key(b"DERP hub")?);
        let relay = Relay::new(relay_secret, hub_secret.public_key(), [destination])?;
        let pin = relay.public_key();
        let (inside, hub) = tokio::io::duplex(32 * 1024);
        let inbound = relay.accept(inside);
        tokio::pin!(inbound);
        let client = tokio::select! {
            _=self.invalidated(&access)=>return Err(denied()),
            result=&mut inbound=>return result,
            result=Client::connect_hub(hub,pin,hub_secret,[destination])=>result?,
        };
        let deliver = async {
            self.tunnel(
                Carrier::Relay {
                    client,
                    destination,
                },
                access.clone(),
                Permission::Derp,
            )
            .await
        };
        // Register the in-process destination before the phone can send
        // its first handshake. Cancellation drops both halves of the relay.
        tokio::select! {
            biased;
            _=self.invalidated(&access)=>Err(denied()),
            r=&mut inbound=>r,
            r=deliver=>r,
            r=relay.accept(stream)=>r,
        }
    }
    fn hub_tunnel(&self, access: &Access, psk: &Zeroizing<[u8; 32]>) -> io::Result<Tunnel> {
        Tunnel::new_hub(
            HubConfig {
                key_pair: KeyPair::from_private(*self.identity.key(b"WireGuard")?)
                    .map_err(|_| denied())?,
                client_public_key: public(&*access.wireguard()?),
                preshared_key: **psk,
                assigned_client_octet: access.member.slot,
            },
            0,
        )
        .map_err(|_| denied())
    }

    async fn register(
        &self,
        carrier: Carrier,
        access: &Arc<Access>,
        path: Permission,
    ) -> io::Result<Driver> {
        let mut driver = Driver::new(self.hub_tunnel(access, &access.psk()?)?, carrier);
        driver.ready().await?;
        let wire = driver.read_control().await?;
        let pin = self.identity.key(b"Headscale Mini lease")?;
        let root = self.identity.key(b"Headscale Mini session PSK")?;
        let credential = access.clone();
        let (keys, reply) = tokio::task::spawn_blocking(move || {
            mini::issue(&credential, path, &wire, &pin, &root, lan::seconds()?)
        })
        .await
        .map_err(|_| denied())??;
        if !Arc::ptr_eq(&self.lookup(access.member.slot)?, access) {
            return Err(denied());
        }
        driver.write_control(&reply).await?;
        let mut data = driver
            .accept_lease(self.hub_tunnel(access, &keys.psk)?, keys.expires)
            .await?;
        data.ready().await?;
        Ok(data)
    }

    async fn tunnel(
        &self,
        carrier: Carrier,
        access: Arc<Access>,
        path: Permission,
    ) -> io::Result<()> {
        let live = async {
            let driver = timeout(
                Duration::from_secs(15),
                self.register(carrier, &access, path),
            )
            .await??;
            let (app, bridge) = tokio::io::duplex(16 * 1024);
            tokio::try_join!(
                self.serve(app, Some(access.member.slot), forward),
                driver.pump(bridge)
            )?;
            Ok(())
        };
        tokio::select! {
            biased;
            _=self.invalidated(&access)=>Err(denied()),
            r=live=>r,
        }
    }
}

pub(super) fn public_source(from: SocketAddr) -> bool {
    matches!(from,SocketAddr::V4(v) if harbor_control::public_v4(*v.ip()) || cfg!(test)&&v.ip().is_loopback())
}
fn local_source(from: SocketAddr) -> bool {
    matches!(from, SocketAddr::V4(v) if v.ip().is_private() || cfg!(test) && v.ip().is_loopback())
}
