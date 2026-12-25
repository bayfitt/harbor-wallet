//! The broker lives inside the companion process. Each instance owns
//! exactly one role, profile and roster. The loopback backend is fixed.
use super::*;
use ed25519_dalek::SigningKey;
use harbor_control::{derive, public};
use std::{collections::BTreeMap, fmt, net::SocketAddr, sync::Arc};
use tokio::{
    net::{TcpListener, TcpStream},
    sync::{Semaphore, watch},
    time::timeout,
};
use tokio_rustls::{TlsAcceptor, server::TlsStream};
use zeroize::Zeroizing;

mod advertise;
pub use advertise::prepare_routes;
use harbor_control::Permission;
mod files;
mod listeners;
use files::Files;

const SESSION: Duration = Duration::from_secs(harbor_control::archive::LIFETIME);
type Roster = BTreeMap<u8, Arc<Access>>;
struct Identity {
    secret: Zeroizing<[u8; 32]>,
    primary: SigningKey,
    second: proof::Identity,
    pins: Pins,
    kind: Tower,
    lan: Option<Ipv4Addr>,
    routes: Routes,
}
impl Identity {
    fn new(kind: Tower, secret: Zeroizing<[u8; 32]>, lan: Option<Ipv4Addr>) -> io::Result<Self> {
        if let Some(addr) = lan {
            harbor_control::validate_lan(addr)?;
        }
        if *secret == [0; 32] {
            return Err(denied());
        }
        let scope = context(kind, b"identity");
        let key = |label: &[u8]| derive(&secret, &scope, label);
        let primary = SigningKey::from_bytes(&*key(b"Ed25519")?);
        let second = proof::Identity::from_seed(&*key(b"ML-DSA-65")?);
        let pins = Pins {
            ed25519: hex::encode(primary.verifying_key().to_bytes()),
            mini_lease: Some(hex::encode(control_proto::public(&*key(
                b"Headscale Mini lease",
            )?))),
            ml_dsa_65: hex::encode(second.pin()),
            wireguard: hex::encode(public(&*key(b"WireGuard")?)),
            relay: hex::encode(public(&*key(b"DERP relay")?)),
            relay_hub: hex::encode(public(&*key(b"DERP hub")?)),
        };
        pins.validate()?;
        Ok(Self {
            secret,
            primary,
            second,
            pins,
            kind,
            lan,
            routes: Routes::default(),
        })
    }

    fn issue(&self, member: Member) -> io::Result<Access> {
        if member.role != self.kind || member.onion.parse::<tor_hscrypto::pk::HsId>().is_err() {
            return Err(denied());
        }
        let mut access = Access::issue(&self.secret, member, self.pins.clone(), self.lan)?;
        access.routes = self.routes.clone();
        access.validate()?;
        Ok(access)
    }
}

pub struct Hub {
    files: Files,
    identity: Arc<Identity>,
    roster: watch::Sender<Arc<Roster>>,
    _runtime: tokio::runtime::Runtime,
}
impl fmt::Debug for Hub {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Hub(<redacted>)")
    }
}
impl Hub {
    /// Configure before taking requests. The caller must supply the same
    /// private master on restart. Binding failure is fatal to startup.
    pub fn start(
        kind: Tower,
        master: &[u8; 32],
        lan: Option<Ipv4Addr>,
        members: Vec<Member>,
    ) -> io::Result<Self> {
        Self::start_inner(kind, master, lan, members, Files::default(), None)
    }

    pub fn start_with_archive(
        kind: Tower,
        master: &[u8; 32],
        lan: Option<Ipv4Addr>,
        members: Vec<Member>,
        directory: &std::path::Path,
    ) -> io::Result<Self> {
        let settings = advertise::Settings::load(directory.parent().ok_or_else(denied)?)?;
        Self::start_inner(
            kind,
            master,
            lan,
            members,
            Files::open(directory)?,
            settings,
        )
    }
    pub fn enrolled(&mut self, tenant: &str, auth_pubkey_hex: &str) -> io::Result<()> {
        if !self
            .roster
            .borrow()
            .values()
            .any(|a| a.member.tenant == tenant)
        {
            return Err(denied());
        }
        self.files.enrolled(tenant, auth_pubkey_hex)
    }
    fn start_inner(
        kind: Tower,
        master: &[u8; 32],
        lan: Option<Ipv4Addr>,
        members: Vec<Member>,
        files: Files,
        settings: Option<advertise::Settings>,
    ) -> io::Result<Self> {
        let mut identity = Identity::new(kind, Zeroizing::new(*master), lan)?;
        let mut i2p = None;
        if let Some(settings) = settings {
            identity.routes = settings.routes;
            i2p = settings.key;
        }
        let identity = Arc::new(identity);
        let mut existing = Roster::new();
        for member in members {
            if existing
                .insert(member.slot, Arc::new(identity.issue(member)?))
                .is_some()
            {
                return Err(denied());
            }
        }
        let (roster, rx) = watch::channel(Arc::new(existing));
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .max_blocking_threads(4)
            .thread_name("harbor-app-hub")
            .enable_all()
            .build()?;
        let acceptor = TlsAcceptor::from(mesh::pinned_server(&identity.primary, SERVICE)?);
        let listener = runtime.block_on(TcpListener::bind((Ipv4Addr::LOCALHOST, port(kind))))?;
        let service = Server {
            files: files.clone(),
            identity: identity.clone(),
            roster: rx,
            acceptor,
            entrance: Entrance::Standard,
        };
        if let Some(ip) = lan {
            runtime.block_on(service.local(ip, port(kind)))?;
        }
        let routes = &identity.routes;
        if routes.clearnet.is_some() || routes.wireguard.is_some() {
            let ip = lan.ok_or_else(denied)?;
            runtime.block_on(service.wide(ip, public_port(kind), routes))?;
        }
        if let Some(secret) = i2p {
            let endpoint = service.dedicated(Entrance::I2p)?;
            runtime.spawn(endpoint.serve_i2p(secret));
        }
        runtime.spawn(service.listen(listener));
        Ok(Self {
            identity,
            roster,
            files,
            _runtime: runtime,
        })
    }
    pub fn pins(&self) -> &Pins {
        &self.identity.pins
    }
    pub fn kind(&self) -> Tower {
        self.identity.kind
    }
    pub fn issue(&self, member: Member) -> io::Result<Access> {
        if self.roster.borrow().contains_key(&member.slot) {
            return Err(denied());
        }
        self.identity.issue(member)
    }
    /// Called by the single-writer tenant registry only after durable commit.
    pub fn admit(&mut self, access: Access) -> io::Result<()> {
        if self.issue(access.member.clone())? != access {
            return Err(denied());
        }
        self.roster.send_modify(|peers| {
            Arc::make_mut(peers).insert(access.member.slot, Arc::new(access));
        });
        Ok(())
    }
    pub fn update(&mut self, tenant: &str, policy: &harbor_control::Policy) {
        self.roster.send_modify(|peers| {
            for a in Arc::make_mut(peers).values_mut() {
                if a.member.tenant == tenant {
                    Arc::make_mut(a).member.policy = policy.clone();
                }
            }
        });
    }
    pub fn revoke(&mut self, tenant: &str) {
        self.files.remove(tenant);
        self.roster.send_if_modified(|peers| {
            let count = peers.len();
            Arc::make_mut(peers).retain(|_, a| a.member.tenant != tenant);
            count != peers.len()
        });
    }
}
#[derive(Clone, Copy, PartialEq)]
enum Entrance {
    Standard,
    Clear,
    I2p,
}
impl Entrance {
    fn protocol(self) -> &'static [u8] {
        match self {
            Self::Standard => SERVICE,
            Self::Clear => CLEAR,
            Self::I2p => I2P,
        }
    }
    fn permission(self) -> Option<Permission> {
        match self {
            Self::Standard => None,
            Self::Clear => Some(Permission::Clearnet),
            Self::I2p => Some(Permission::I2p),
        }
    }
}
#[derive(Clone)]
struct Server {
    entrance: Entrance,
    files: Files,
    identity: Arc<Identity>,
    roster: watch::Receiver<Arc<Roster>>,
    acceptor: TlsAcceptor,
}

impl Server {
    fn dedicated(&self, entrance: Entrance) -> io::Result<Self> {
        let acceptor = TlsAcceptor::from(mesh::pinned_server(
            &self.identity.primary,
            entrance.protocol(),
        )?);
        Ok(Self {
            entrance,
            acceptor,
            ..self.clone()
        })
    }
    async fn serve_i2p(self, secret: Zeroizing<String>) {
        let capacity = Arc::new(Semaphore::new(8));
        loop {
            if let Ok(node) = crate::i2p::service(Some(secret.clone())).await {
                if self.identity.routes.i2p.as_deref() != Some(node.hostname()) {
                    return;
                }
                while let Ok(stream) = node.accept().await {
                    let Ok(permit) = capacity.clone().try_acquire_owned() else {
                        continue;
                    };
                    let peer = self.clone();
                    tokio::spawn(async move {
                        let _permit = permit;
                        let _ = timeout(SESSION, peer.serve(stream, None, forward)).await;
                    });
                }
            }
            // No downgrade on outages. Other listeners remain independent.
            tokio::time::sleep(Duration::from_secs(30)).await;
        }
    }
    async fn listen(self, listener: TcpListener) {
        let capacity = Arc::new(Semaphore::new(8));
        loop {
            let Ok((stream, addr)) = listener.accept().await else {
                tokio::time::sleep(Duration::from_millis(200)).await;
                continue;
            };
            let allowed = match self.entrance {
                Entrance::Standard => addr.ip().is_loopback(),
                Entrance::Clear => listeners::public_source(addr),
                Entrance::I2p => false,
            };
            if !allowed {
                continue;
            }
            let Ok(permit) = capacity.clone().try_acquire_owned() else {
                continue;
            };
            let peer = self.clone();
            tokio::spawn(async move {
                let _permit = permit;
                let _ = timeout(SESSION, peer.serve(stream, None, forward)).await;
            });
        }
    }

    fn lookup(&self, slot: u8) -> io::Result<Arc<Access>> {
        self.roster.borrow().get(&slot).cloned().ok_or_else(denied)
    }
    async fn authenticate<S: AsyncRead + AsyncWrite + Unpin>(
        &self,
        stream: S,
        protocol: &[u8],
        required_slot: Option<u8>,
    ) -> io::Result<(TlsStream<S>, Arc<Access>)> {
        let mut tls = self.acceptor.accept(stream).await.map_err(|_| denied())?;
        let (_, server) = tls.get_ref();
        if server.alpn_protocol() != Some(protocol)
            || server.negotiated_key_exchange_group().map(|g| g.name()) != Some(harbor_pq::GROUP)
        {
            return Err(denied());
        }
        let ctx = context(self.identity.kind, protocol);
        let exporter = server
            .export_keying_material([0u8; 48], proof::EXPORTER, Some(&ctx))
            .map_err(|_| denied())?;
        let proof = self.identity.second.sign(&exporter)?;
        tls.write_all(&proof).await?;
        tls.flush().await?;
        let mut tag = [0u8; 49];
        tls.read_exact(&mut tag).await?;
        if required_slot.is_some_and(|s| s != tag[0]) {
            return Err(denied());
        }
        let access = self.lookup(tag[0])?;
        access
            .verify(false, &exporter, &tag[1..])
            .map_err(|_| denied())?;
        if self
            .entrance
            .permission()
            .is_some_and(|p| !access.member.policy.grants.has(p))
        {
            return Err(denied());
        }
        tls.write_all(&access.authenticate(true, &exporter)?)
            .await?;
        tls.flush().await?;
        Ok((tls, access))
    }
    async fn serve<S, F, Fut>(&self, stream: S, slot: Option<u8>, backend: F) -> io::Result<()>
    where
        S: AsyncRead + AsyncWrite + Unpin,
        F: FnOnce(Tower, Zeroizing<Vec<u8>>) -> Fut,
        Fut: std::future::Future<Output = io::Result<Zeroizing<Vec<u8>>>>,
    {
        let (mut tls, access) = timeout(
            TIMEOUT,
            self.authenticate(stream, self.entrance.protocol(), slot),
        )
        .await??;
        let mut once = Some(backend);
        let mut reading = false;
        loop {
            let request = timeout(TIMEOUT, async {
                let size = tls.read_u32().await? as usize;
                if reading && size == 0 {
                    return Ok(Zeroizing::new(Vec::new()));
                }
                if !(1..=MAX).contains(&size)
                    || (reading && size != harbor_control::archive::QUERY_SIZE)
                {
                    return Err(malformed());
                }
                let mut request = Zeroizing::new(vec![0; size]);
                tls.read_exact(&mut request).await?;
                check_request(&access.member, &request)?;
                Ok(request)
            })
            .await??;
            if request.is_empty() {
                return tls.shutdown().await;
            }
            if !Arc::ptr_eq(&self.lookup(access.member.slot)?, &access) {
                return Err(denied());
            }
            let reply = if request.starts_with(harbor_control::archive::MAGIC) {
                reading = true;
                let response = timeout(TIMEOUT, self.files.read(&access, &request)).await??;
                if !Arc::ptr_eq(&self.lookup(access.member.slot)?, &access) {
                    return Err(denied());
                }
                response
            } else {
                if reading {
                    return Err(denied());
                }
                timeout(
                    TIMEOUT,
                    once.take().ok_or_else(denied)?(self.identity.kind, request),
                )
                .await??
            };
            if !(1..=MAX).contains(&reply.len()) {
                return Err(malformed());
            }
            timeout(TIMEOUT, async {
                tls.write_u32(reply.len() as u32).await?;
                tls.write_all(&reply).await?;
                tls.flush().await
            })
            .await??;
            if !reading {
                return tls.shutdown().await;
            }
        }
    }
}

async fn forward(kind: Tower, request: Zeroizing<Vec<u8>>) -> io::Result<Zeroizing<Vec<u8>>> {
    let addr = SocketAddr::from((Ipv4Addr::LOCALHOST, mesh::local_port(role(kind))?));
    let mut backend = timeout(Duration::from_secs(3), TcpStream::connect(addr)).await??;
    backend.write_all(&request).await?;
    backend.flush().await?;
    let mut reply = Zeroizing::new(Vec::new());
    backend
        .take((MAX + 1) as u64)
        .read_to_end(&mut reply)
        .await?;
    Ok(reply)
}

#[cfg(test)]
mod tests;
