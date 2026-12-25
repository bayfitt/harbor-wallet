//! Tor by default. Dedicated transports require explicit route selection.
//! System DNS is restricted to fixed public I2P reseed sites on the I2P path.
//! Connections are blocking for callers so that the parser can be tested
//! against std::io::Cursor without a runtime or a network.
#![forbid(unsafe_code)]
#[cfg(feature = "onion-host")]
pub mod hosting;
mod http;
mod i2p;
pub use http::tower_frame;
pub mod broker;
pub mod mempool;
pub mod mesh;
mod seed;
use arti_client::{DataStream, HasKind, StreamPrefs, TorClient, config::TorClientConfigBuilder};
use futures::io::{AsyncReadExt, AsyncWriteExt};
use rustls::pki_types::ServerName;
pub use seed::Candidate;
use std::{
    collections::HashMap,
    future::Future,
    io::{self, ErrorKind, Read, Write},
    path::Path,
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicU64, Ordering},
    },
    time::{Duration, Instant},
};
use tokio::runtime::Runtime;
use tor_rtcompat::PreferredRuntime;
use wallet_policy::{Conditions, NetworkPolicy, Usage};

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Endpoint {
    host: String,
    port: u16,
    tls: bool,
}
impl Endpoint {
    /// Clear transport is permitted only inside an authenticated v3 onion service.
    /// Names are not resolved on the phone.
    pub fn parse(value: &str) -> io::Result<Self> {
        let bad = || {
            io::Error::new(
                ErrorKind::InvalidInput,
                "Use ssl://host:port or tcp://v3-address.onion:port",
            )
        };
        if value.len() > 275 || !value.is_ascii() {
            return Err(bad());
        }
        let (scheme, addr) = value.split_once("://").ok_or_else(bad)?;
        let tls = match scheme {
            "ssl" => true,
            "tcp" => false,
            _ => return Err(bad()),
        };
        let (name, port) = addr.rsplit_once(':').ok_or_else(bad)?;
        let host = name.to_ascii_lowercase();
        if !port.bytes().all(|b| b.is_ascii_digit()) {
            return Err(bad());
        }
        let port: u16 = port.parse().map_err(|_| bad())?;
        if port == 0
            || host.len() > 253
            || !host.contains('.')
            || host.split('.').any(|part| {
                part.is_empty()
                    || part.len() > 63
                    || part.starts_with('-')
                    || part.ends_with('-')
                    || !part.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'-')
            })
            || host.ends_with(".local")
            || host.ends_with(".localhost")
            || host.parse::<std::net::IpAddr>().is_ok()
        {
            return Err(bad());
        }
        if let Some(onion) = host.strip_suffix(".onion") {
            if onion.len() != 56
                || !onion
                    .bytes()
                    .all(|b| b.is_ascii_lowercase() || (b'2'..=b'7').contains(&b))
            {
                return Err(bad());
            }
        } else if !tls {
            return Err(bad());
        }
        Ok(Self { host, port, tls })
    }
    pub fn hostname(&self) -> &str {
        &self.host
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug, Hash)]
pub enum Role {
    History,
    Filters(u8),
    Block,
    Accumulator,
    Broadcast,
    Notifications,
    SilentPayment(u8),
    JadePin,
    Recovery,
    Cancellation,
    CoordinatorInput,
    CoordinatorOutput,
    FeeEstimates,
    FiatQuotes,
    TransactionStatus,
    Snapshot,
    BlockApi,
}

#[derive(Clone, Default)]
pub struct Gate(Arc<GateState>);
#[derive(Default)]
struct GateState {
    deadline: std::sync::OnceLock<(Instant, u64)>,
    live: AtomicBool,
    vpn: AtomicBool,
    local_wifi: AtomicBool,
    rx: AtomicU64,
    tx: AtomicU64,
}
impl Gate {
    /// Never reactivate a lease; resuming requires a fresh policy decision.
    pub fn acquire(policy: NetworkPolicy, state: Conditions, manual: bool) -> io::Result<Self> {
        if !state.may_run(policy, manual) {
            return Err(paused());
        }
        let fresh = Self::default();
        fresh.0.vpn.store(state.link.is_vpn(), Ordering::Release);
        fresh.0.local_wifi.store(
            matches!(
                state.link,
                wallet_policy::Link::Wifi | wallet_policy::Link::MeteredWifi
            ),
            Ordering::Release,
        );
        fresh.0.live.store(true, Ordering::Release);
        Ok(fresh)
    }
    pub fn cancel(&self) {
        self.0.live.store(false, Ordering::Release);
    }
    pub(crate) fn restrict(&self, until: u64) -> io::Result<()> {
        let now = epoch_seconds()?;
        let remaining = until.checked_sub(now).ok_or_else(paused)?;
        let end = Instant::now()
            .checked_add(Duration::from_secs(remaining))
            .ok_or_else(paused)?;
        self.0.deadline.set((end, until)).map_err(|_| paused())?;
        self.check()
    }
    pub fn check(&self) -> io::Result<()> {
        if let Some((end, until)) = self.0.deadline.get()
            && (Instant::now() >= *end || epoch_seconds()? >= *until)
        {
            self.cancel();
        }
        if self.0.live.load(Ordering::Acquire) {
            Ok(())
        } else {
            Err(paused())
        }
    }
    /// Application socket bytes. Android UID counters include Tor bootstrapping,
    /// transports, framing and retries and are reported separately.
    pub fn usage(&self) -> Usage {
        Usage {
            rx: self.0.rx.load(Ordering::Relaxed),
            tx: self.0.tx.load(Ordering::Relaxed),
        }
    }
    fn add(&self, receive: bool, size: usize) {
        let counter = if receive { &self.0.rx } else { &self.0.tx };
        let _ = counter.try_update(Ordering::Relaxed, Ordering::Relaxed, |n| {
            Some(n.saturating_add(size as u64))
        });
    }
}
fn epoch_seconds() -> io::Result<u64> {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .map_err(|_| paused())
}
fn paused() -> io::Error {
    io::Error::new(
        ErrorKind::PermissionDenied,
        "Network paused by device policy",
    )
}
fn timed_out() -> io::Error {
    io::Error::new(ErrorKind::TimedOut, "Tor operation timed out")
}

fn wait<T>(
    runtime: &Runtime,
    gate: &Gate,
    limit: Duration,
    task: impl Future<Output = io::Result<T>>,
) -> io::Result<T> {
    gate.check()?;
    runtime.block_on(async {
        let now = Instant::now();
        tokio::pin!(task);
        loop {
            gate.check()?;
            let left = limit.checked_sub(now.elapsed()).ok_or_else(timed_out)?;
            if let Ok(value) =
                tokio::time::timeout(left.min(Duration::from_millis(200)), task.as_mut()).await
            {
                gate.check()?;
                return value;
            }
        }
    })
}

pub struct Router {
    root: Arc<TorClient<PreferredRuntime>>,
    lanes: HashMap<Role, Arc<TorClient<PreferredRuntime>>>,
    gate: Gate,
    runtime: Arc<Runtime>,
}
impl Router {
    /// Call from a worker thread. The Android network process must already be
    /// pinned to the allowed Network and terminated on policy revocation.
    pub fn bootstrap(path: &Path, gate: Gate) -> io::Result<Self> {
        gate.check()?;
        static TLS: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
        let installed =
            TLS.get_or_init(|| harbor_pq::compatible_provider().install_default().is_ok());
        if !installed {
            return Err(io::Error::other("Unexpected TLS provider"));
        }
        let runtime = Arc::new(
            tokio::runtime::Builder::new_multi_thread()
                .enable_all()
                .worker_threads(2)
                .build()?,
        );
        let builder =
            TorClientConfigBuilder::from_directories(path.join("state"), path.join("cache"));
        #[cfg(all(feature = "onion-host", target_os = "linux"))]
        let builder = hosting::isolated_storage(builder, path)?;
        let cfg = builder
            .build()
            .map_err(|_| io::Error::other("Invalid Tor directory settings"))?;
        let root = wait(&runtime, &gate, Duration::from_secs(150), async {
            TorClient::create_bootstrapped(cfg).await.map_err(|_| {
                io::Error::other("Tor bootstrap failed. Check connectivity and the device clock.")
            })
        })?;
        Ok(Self {
            root,
            lanes: HashMap::new(),
            gate,
            runtime,
        })
    }
    fn dial(&mut self, role: Role, host: &str, port: u16) -> io::Result<Socket> {
        self.dial_with_timeout(role, host, port, Duration::from_secs(60))
    }
    fn dial_with_timeout(
        &mut self,
        role: Role,
        host: &str,
        port: u16,
        limit: Duration,
    ) -> io::Result<Socket> {
        let handle = self
            .lanes
            .entry(role)
            .or_insert_with(|| self.root.isolated_client());
        let mut prefs = StreamPrefs::new();
        if matches!(
            role,
            Role::Broadcast | Role::JadePin | Role::CoordinatorOutput
        ) {
            prefs.isolate_every_stream();
        }
        let raw = wait(&self.runtime, &self.gate, limit, async {
            handle
                .connect_with_prefs((host, port), &prefs)
                .await
                .map_err(|error| {
                    io::Error::other(format!(
                        "Tor connection failed ({:?}). No fallback was used.",
                        error.kind()
                    ))
                })
        })?;
        Ok(Socket {
            handshake: None,
            raw,
            gate: self.gate.clone(),
            runtime: self.runtime.clone(),
        })
    }
    pub fn connect(&mut self, role: Role, dst: &Endpoint) -> io::Result<Box<dyn Duplex>> {
        let mut socket = self.dial(role, &dst.host, dst.port)?;
        if !dst.tls {
            return Ok(Box::new(socket));
        }
        let roots = rustls::RootCertStore::from_iter(webpki_roots::TLS_SERVER_ROOTS.to_vec());
        let cfg =
            rustls::ClientConfig::builder_with_provider(Arc::new(harbor_pq::compatible_provider()))
                .with_safe_default_protocol_versions()
                .map_err(|_| io::Error::other("TLS protocol versions unavailable"))?
                .with_root_certificates(roots)
                .with_no_client_auth();
        let name = ServerName::try_from(dst.host.clone())
            .map_err(|_| io::Error::other("Invalid server name"))?;
        let mut client = rustls::ClientConnection::new(Arc::new(cfg), name)
            .map_err(|_| io::Error::other("TLS setup failed"))?;
        while client.is_handshaking() {
            client.complete_io(&mut socket)?;
        }
        Ok(Box::new(rustls::StreamOwned::new(client, socket)))
    }
    /// Bitcoin P2P does not use TLS. Its own magic, PoW and message
    /// commitments must be checked, including when reached via a Tor circuit.
    pub fn bitcoin_peer(&mut self, role: Role, host: &str) -> io::Result<Box<dyn Duplex>> {
        if !matches!(role, Role::Filters(_) | Role::Block | Role::Accumulator) {
            return Err(io::Error::new(ErrorKind::InvalidInput, "Wrong peer role"));
        }
        let peer = Endpoint::parse(&format!("ssl://{host}:{}", harbor_net::PORT))?;
        Ok(Box::new(self.dial(role, &peer.host, peer.port)?))
    }
}
pub trait Duplex: Read + Write + Send {}
impl<T: Read + Write + Send> Duplex for T {}

struct Socket {
    handshake: Option<(Instant, Arc<std::sync::atomic::AtomicU8>)>,
    raw: DataStream,
    gate: Gate,
    runtime: Arc<Runtime>,
}
impl Socket {
    fn io_limit(&self) -> io::Result<Duration> {
        if let Some((until, state)) = &self.handshake
            && state.load(Ordering::Acquire) != 2
        {
            let left = until
                .checked_duration_since(Instant::now())
                .ok_or_else(timed_out)?;
            return Ok(left.min(Duration::from_secs(10)));
        }
        Ok(Duration::from_secs(45))
    }
}
impl Read for Socket {
    fn read(&mut self, b: &mut [u8]) -> io::Result<usize> {
        let n = wait(
            &self.runtime,
            &self.gate,
            self.io_limit()?,
            self.raw.read(b),
        )?;
        self.gate.add(true, n);
        Ok(n)
    }
}
impl Write for Socket {
    fn write(&mut self, b: &[u8]) -> io::Result<usize> {
        let n = wait(
            &self.runtime,
            &self.gate,
            self.io_limit()?,
            self.raw.write(b),
        )?;
        self.gate.add(false, n);
        Ok(n)
    }
    fn flush(&mut self) -> io::Result<()> {
        wait(
            &self.runtime,
            &self.gate,
            self.io_limit()?,
            self.raw.flush(),
        )
    }
}

/// Rejection sampling so that delays have an unbiased distribution. A
/// cancellation request is always due immediately.
pub fn next_due(role: Role, now: u64, min: u32, max: u32) -> io::Result<u64> {
    if role == Role::Cancellation {
        return Ok(now);
    }
    if max < min || max > 86400 {
        return Err(io::Error::new(ErrorKind::InvalidInput, "Bad delay window"));
    }
    let span = max - min + 1;
    let cutoff = u32::MAX - u32::MAX % span;
    loop {
        let word = getrandom::u32().map_err(|_| io::Error::other("System entropy unavailable"))?;
        if word < cutoff {
            return Ok(now.saturating_add(u64::from(min + (word % span))));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use wallet_policy::Link;
    #[test]
    fn no_clearnet_downgrades_or_endpoint_injection() {
        for bad in [
            "host:80",
            "tcp://example.org:50001",
            "ssl://localhost:50002",
            "ssl://foo.local:80",
            "ssl://user@host.com:55",
            "ssl://127.0.0.1:80",
            "ssl://evil.onion:0",
            "tcp://wrong.onion:22",
            "ssl://a.b:1\n",
            "ssl://foo.com:1/a",
            "https://a.b:80",
        ] {
            assert!(Endpoint::parse(bad).is_err(), "{bad}");
        }
        assert!(Endpoint::parse("ssl://testnet4-electrum.mineracks.com:50002").is_ok());
        assert!(Endpoint::parse(&format!("tcp://{}.onion:50001", "a".repeat(56))).is_ok());
    }
    #[test]
    fn cancellation_revokes_inflight_operations_and_new_jobs() {
        let c = Conditions {
            link: Link::Mobile,
            ..Default::default()
        };
        assert!(Gate::acquire(NetworkPolicy::default(), c, true).is_err());
        let g = Gate::acquire(
            NetworkPolicy {
                mobile: true,
                metered_wifi: false,
            },
            c,
            true,
        )
        .unwrap();
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_time()
            .build()
            .unwrap();
        let signal = g.clone();
        let task = async move {
            signal.cancel();
            Ok(1)
        };
        assert_eq!(
            wait(&runtime, &g, Duration::from_secs(1), task)
                .unwrap_err()
                .kind(),
            ErrorKind::PermissionDenied
        );
        assert!(g.check().is_err());
    }
    #[test]
    fn data_and_schedules() {
        let g = Gate::default();
        g.add(true, 5);
        g.add(false, 6);
        assert_eq!(g.usage().total(), 11);
        assert_eq!(next_due(Role::Cancellation, 42, 3, 30).unwrap(), 42);
        assert!((12..=17).contains(&next_due(Role::History, 10, 2, 7).unwrap()));
        assert!(next_due(Role::History, 0, 3, 1).is_err());
    }
}
