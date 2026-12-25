//! Optional embedded I2P, without a TCP SAM port.
#![forbid(unsafe_code)]
pub mod reseed;
mod runtime;
fn invalid() -> std::io::Error {
    std::io::Error::new(std::io::ErrorKind::InvalidData, "Invalid I2P data")
}

use base64::{Engine, engine::general_purpose::STANDARD};
use data_encoding::BASE32_NOPAD;
use emissary_core::{BandwidthConfig, Config, Ntcp2Config, SamConfig, router::RouterBuilder};
use runtime::{Runtime, SAM};
use sha2::{Digest, Sha256};
use std::{io, sync::Arc, time::Duration};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt, DuplexStream},
    sync::{mpsc, oneshot},
    time::timeout,
};
use zeroize::Zeroizing;

/// Return false to stop the router. Counts NTCP2 bytes, including cover
/// traffic and overhead, but not IP/TCP framing.
pub type Meter = Arc<dyn Fn(usize, usize) -> bool + Send + Sync>;
type Channel = mpsc::Sender<DuplexStream>;

pub enum Identity {
    /// A fresh unpublished destination for one operation.
    Client,
    /// A published destination. A missing secret requests a fresh identity.
    Service(Option<Zeroizing<String>>),
}

fn disconnected() -> io::Error {
    io::Error::new(io::ErrorKind::ConnectionAborted, "I2P router unavailable")
}
fn elapsed(_: tokio::time::error::Elapsed) -> io::Error {
    io::Error::new(io::ErrorKind::TimedOut, "I2P route timed out")
}
pub fn valid_host(name: &str) -> bool {
    let Some(raw) = name.strip_suffix(".b32.i2p") else {
        return false;
    };
    raw.len() == 52
        && raw
            .bytes()
            .all(|b| b.is_ascii_lowercase() || (b'2'..=b'7').contains(&b))
        && BASE32_NOPAD
            .decode(raw.to_ascii_uppercase().as_bytes())
            .is_ok_and(|d| d.len() == 32)
}
fn decode(s: &str) -> io::Result<Zeroizing<Vec<u8>>> {
    if s.len() > 2048
        || s.is_empty()
        || s.bytes()
            .any(|b| !b.is_ascii_alphanumeric() && !b"-~=".contains(&b))
    {
        return Err(invalid());
    }
    let canonical = Zeroizing::new(s.replace('-', "+"));
    let canonical = Zeroizing::new(canonical.replace('~', "/"));
    STANDARD
        .decode(canonical.as_bytes())
        .map(Zeroizing::new)
        .map_err(|_| invalid())
}
fn host(bytes: &[u8]) -> io::Result<String> {
    if !(387..=1024).contains(&bytes.len()) {
        return Err(invalid());
    }
    Ok(format!(
        "{}.b32.i2p",
        BASE32_NOPAD
            .encode(&Sha256::digest(bytes))
            .to_ascii_lowercase()
    ))
}

/// Create the same Ed25519 destination and unused legacy padding as SAM
/// DEST GENERATE. This needs no network and must be kept outside invitations.
pub fn generate_service() -> io::Result<(String, Zeroizing<String>)> {
    use emissary_core::{
        crypto::{SigningPrivateKey, base64_encode},
        primitives::Destination,
    };
    let seed = Zeroizing::new(random_bytes::<32>().map_err(|_| invalid())?);
    let signing = SigningPrivateKey::from_bytes(&seed[..]).ok_or_else(invalid)?;
    let public = Destination::new::<Runtime>(signing.public()).serialize();
    let mut file = Zeroizing::new(Vec::with_capacity(679));
    file.extend_from_slice(&public);
    file.extend_from_slice(&random_bytes::<256>().map_err(|_| invalid())?);
    file.extend_from_slice(&seed[..]);
    let secret = Zeroizing::new(base64_encode(&file[..]));
    Ok((service_host(&secret)?, secret))
}
pub fn service_host(secret: &str) -> io::Result<String> {
    use emissary_core::{crypto::SigningPrivateKey, primitives::Destination};
    let data = decode(secret)?;
    if data.len() != 679 || data[384..391] != [5, 0, 4, 0, 7, 0, 0] {
        return Err(invalid());
    }
    let dest = Destination::parse(&data[..391]).map_err(|_| invalid())?;
    let signing = SigningPrivateKey::from_bytes(&data[647..]).ok_or_else(invalid)?;
    if dest.verifying_key() != &signing.public()
        || dest.private_key_length() != 256
        || dest.signing_key_length() != 32
    {
        return Err(invalid());
    }
    host(&data[..391])
}

/// Do not use a buffered reader. The first byte of the binary stream may
/// arrive in the same message as a SAM reply. Never log a SAM line.
async fn line(socket: &mut DuplexStream) -> io::Result<Zeroizing<String>> {
    let mut out = Zeroizing::new(String::with_capacity(3072));
    while out.len() < 3072 {
        match socket.read_u8().await? {
            b'\n' => return Ok(out),
            b @ 32..=126 => out.push(b as char),
            _ => return Err(invalid()),
        }
    }
    Err(invalid())
}
async fn open(tx: &Channel) -> io::Result<DuplexStream> {
    let (mut socket, server) = tokio::io::duplex(64 * 1024);
    tx.send(server).await.map_err(|_| disconnected())?;
    socket.write_all(b"HELLO VERSION MIN=3.2 MAX=3.2\n").await?;
    if line(&mut socket).await?.as_str() != "HELLO REPLY RESULT=OK VERSION=3.2" {
        return Err(invalid());
    }
    Ok(socket)
}
async fn stream(tx: &Channel, dst: Option<&str>) -> io::Result<DuplexStream> {
    let mut socket = open(tx).await?;
    if let Some(dst) = dst {
        if !valid_host(dst) {
            return Err(invalid());
        }
        socket
            .write_all(
                format!("STREAM CONNECT ID=harbor DESTINATION={dst} SILENT=false\n").as_bytes(),
            )
            .await?;
    } else {
        socket
            .write_all(b"STREAM ACCEPT ID=harbor SILENT=false\n")
            .await?;
    }
    if line(&mut socket).await?.as_str() != "STREAM STATUS RESULT=OK" {
        return Err(disconnected());
    }
    if dst.is_none() {
        // SAM 3.2 prepends a destination line. It confers no privileges.
        let peer = line(&mut socket).await?;
        host(&decode(
            peer.split_ascii_whitespace().next().ok_or_else(invalid)?,
        )?)?;
    }
    Ok(socket)
}
struct Control {
    channel: Channel,
    _control: DuplexStream,
    hostname: String,
    secret: Option<Zeroizing<String>>,
    serving: bool,
}
async fn boot(seeds: reseed::Seeds, identity: Identity) -> io::Result<Control> {
    if seeds.len() < 20 || seeds.signers() < 2 {
        return Err(invalid());
    }
    let config = Config {
        ntcp2: Some(Ntcp2Config {
            ipv4: true,
            ipv4_host: None,
            ipv6: false,
            ipv6_host: None,
            key: random_bytes().map_err(|_| invalid())?,
            iv: random_bytes().map_err(|_| invalid())?,
            port: 10000 + u16::from_le_bytes(random_bytes().map_err(|_| invalid())?) % 50000,
            publish: false,
            ml_kem: None,
            disable_pq: false,
        }),
        samv3_config: Some(SamConfig {
            host: "127.0.0.1".into(),
            tcp_port: SAM,
            udp_port: SAM - 1,
        }),
        bandwidth: Some(BandwidthConfig {
            bandwidth: 256000,
            share_ratio: 0.0,
        }),
        refresh_interval: Some(5),
        routers: seeds.into_routers(),
        transit: None,
        ..Config::default()
    };
    let (tx, res) = runtime::bridge(RouterBuilder::<Runtime>::new(config).build()).await;
    let (router, mut events, _) = res.map_err(|_| disconnected())?;
    tokio::spawn(router);
    tokio::spawn(async move {
        loop {
            tokio::time::sleep(Duration::from_secs(5)).await;
            while let Some(status) = events.router_status() {
                #[cfg(test)]
                if let emissary_core::events::Event::RouterStatus {
                    transport, tunnel, ..
                } = status
                {
                    eprintln!(
                        "I2P peers={} tunnels={} failed={}",
                        transport.num_connected_routers,
                        tunnel.num_tunnels_built,
                        tunnel.num_tunnel_build_failures
                    );
                }
                #[cfg(not(test))]
                let _ = status;
            }
        }
    });
    let serving = matches!(identity, Identity::Service(_));
    let key = match &identity {
        Identity::Service(Some(k)) => {
            service_host(k)?;
            k.as_str()
        }
        _ => "TRANSIENT",
    };
    let mut control = open(&tx).await?;
    #[cfg(test)]
    eprintln!("SAM negotiation completed, service={serving}");
    let cmd = Zeroizing::new(format!(
        "SESSION CREATE STYLE=STREAM ID=harbor DESTINATION={key} SIGNATURE_TYPE=7 i2cp.leaseSetEncType=6,4 i2cp.dontPublishLeaseSet={} inbound.length=3 outbound.length=3\n",
        !serving
    ));
    control.write_all(cmd.as_bytes()).await?;
    let reply = line(&mut control).await?;
    #[cfg(test)]
    eprintln!("SAM session reply, service={serving}");
    let issued = reply
        .strip_prefix("SESSION STATUS RESULT=OK DESTINATION=")
        .ok_or_else(disconnected)?;
    let raw = decode(issued)?;
    if raw.len() != 391 + 256 + 32 {
        return Err(invalid());
    }
    let hostname = host(&raw[..391])?;
    if let Identity::Service(Some(k)) = &identity
        && k.as_str() != issued
    {
        return Err(invalid());
    }
    let secret =
        matches!(identity, Identity::Service(None)).then(|| Zeroizing::new(issued.to_string()));
    Ok(Control {
        channel: tx,
        _control: control,
        hostname,
        secret,
        serving,
    })
}

/// Owner of one transient router. Cancelling startup or dropping the handle
/// tears down its runtime and all Emissary tasks, including background peers.
pub struct Node {
    state: Control,
    _lifetime: oneshot::Sender<()>,
}
impl Node {
    pub async fn start(seeds: reseed::Seeds, identity: Identity, meter: Meter) -> io::Result<Node> {
        let (life, stop) = oneshot::channel();
        let wait = Self::spawn_router(seeds, identity, meter, stop)?;
        let state = wait.await.map_err(|_| disconnected())??;
        Ok(Self {
            state,
            _lifetime: life,
        })
    }
    // Keep the complete router runtime on this side of the crate boundary.
    // Callers only instantiate the tiny readiness and lifetime channels.
    #[inline(never)]
    fn spawn_router(
        seeds: reseed::Seeds,
        identity: Identity,
        meter: Meter,
        mut stop: oneshot::Receiver<()>,
    ) -> io::Result<oneshot::Receiver<io::Result<Control>>> {
        let (ready, wait) = oneshot::channel();
        std::thread::Builder::new()
            .name("harbor-i2p".into())
            .stack_size(6 * 1024 * 1024)
            .spawn(move || {
                let Ok(rt) = tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()
                else {
                    return;
                };
                runtime::metering(meter.clone());
                #[cfg(test)]
                let _diag = std::env::var_os("HARBOR_ROUTER_DIAGNOSTICS")
                    .map(|_| tracing::subscriber::set_default(tests::Events));
                rt.block_on(async move {
                    let run = async {
                        let result = timeout(Duration::from_secs(420), boot(seeds, identity))
                            .await
                            .map_err(elapsed)
                            .and_then(|v| v);
                        let live = result.is_ok();
                        if ready.send(result).is_ok() && live {
                            std::future::pending::<()>().await
                        }
                    };
                    let cancel = async {
                        while meter(0, 0) {
                            tokio::time::sleep(Duration::from_millis(250)).await;
                        }
                    };
                    tokio::select! {_=&mut stop=>{},_=cancel=>{},_=run=>{}}
                })
            })?;
        Ok(wait)
    }
    pub fn hostname(&self) -> &str {
        &self.state.hostname
    }
    pub fn take_service_key(&mut self) -> Option<Zeroizing<String>> {
        self.state.secret.take()
    }
    pub async fn connect(&self, host: &str) -> io::Result<DuplexStream> {
        if self.state.serving || !valid_host(host) {
            return Err(invalid());
        }
        timeout(
            Duration::from_secs(90),
            stream(&self.state.channel, Some(host)),
        )
        .await
        .map_err(elapsed)?
    }
    pub async fn accept(&self) -> io::Result<DuplexStream> {
        if !self.state.serving {
            return Err(invalid());
        }
        stream(&self.state.channel, None).await
    }
}

fn random_bytes<const N: usize>() -> Result<[u8; N], getrandom::Error> {
    let mut data = [0; N];
    getrandom::fill(&mut data)?;
    Ok(data)
}
#[cfg(test)]
mod tests {
    use super::*;

    // Location-only diagnostic. Do not record fields, identities, addresses,
    // SAM messages, usernames or secrets from the router dependency.
    pub(super) struct Events;
    impl tracing::Subscriber for Events {
        fn enabled(&self, m: &tracing::Metadata<'_>) -> bool {
            m.target().starts_with("emissary::sam")
                || (m.target().starts_with("emissary::tunnel")
                    && *m.level() <= tracing::Level::WARN)
        }
        fn new_span(&self, _: &tracing::span::Attributes<'_>) -> tracing::Id {
            tracing::Id::from_u64(1)
        }
        fn record(&self, _: &tracing::Id, _: &tracing::span::Record<'_>) {}
        fn record_follows_from(&self, _: &tracing::Id, _: &tracing::Id) {}
        fn enter(&self, _: &tracing::Id) {}
        fn exit(&self, _: &tracing::Id) {}
        fn event(&self, e: &tracing::Event<'_>) {
            let m = e.metadata();
            eprintln!("diag {}:{}", m.target(), m.line().unwrap_or_default());
        }
    }
    #[test]
    fn generated_service_names_are_bound_to_the_private_signing_key() {
        let (a, secret) = generate_service().unwrap();
        let (b, other) = generate_service().unwrap();
        assert_ne!(a, b);
        assert_ne!(secret.as_str(), other.as_str());
        assert_eq!(service_host(&secret).unwrap(), a);
        let mut bad = decode(&secret).unwrap();
        bad[678] ^= 1;
        assert!(service_host(&emissary_core::crypto::base64_encode(&bad[..])).is_err());
        assert!(service_host("TRANSIENT").is_err());
    }
    #[test]
    fn canonical_names_and_private_key_alphabet() {
        let name = host(&[1; 391]).unwrap();
        assert!(valid_host(&name));
        for bad in [
            "foo.i2p",
            &name.to_uppercase(),
            &format!("{name}\n"),
            &format!("{name}:80"),
            &format!("{}b.b32.i2p", "a".repeat(51)),
        ] {
            assert!(!valid_host(bad));
        }
        for bad in ["", "abc", "////", "AAAA\n", "====", "a.b"] {
            assert!(decode(bad).is_err())
        }
        assert_eq!(&**decode("-~~~").unwrap(), &[251, 255, 255]);
    }
    #[tokio::test]
    async fn bounded_sam_line_preserves_first_data() {
        let (mut a, mut b) = tokio::io::duplex(8192);
        b.write_all(b"OK\n\x01\xff").await.unwrap();
        assert_eq!(line(&mut a).await.unwrap().as_str(), "OK");
        assert_eq!(a.read_u16().await.unwrap(), 511);
        b.write_all(&[b'x'; 3072]).await.unwrap();
        assert!(line(&mut a).await.is_err());
    }
    fn seeds() -> reseed::Seeds {
        let path = std::env::var("HARBOR_RESEED_DIR").unwrap();
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs();
        let mut all = reseed::Seeds::default();
        for f in std::fs::read_dir(path).unwrap().flatten() {
            let Ok(bytes) = std::fs::read(f.path()) else {
                continue;
            };
            if let Ok(n) = all.add(&bytes, now) {
                eprintln!("new routers: {n}");
            }
        }
        assert!(
            all.len() >= 32,
            "insufficient authenticated bootstrap records"
        );
        all
    }
    #[tokio::test]
    #[ignore = "starts two real I2P routers using signed SU3 reseeds from HARBOR_RESEED_DIR"]
    async fn live_private_echo() {
        let meter: Meter = Arc::new(|_, _| true);
        let (s, c) = tokio::join!(
            Node::start(seeds(), Identity::Service(None), meter.clone()),
            Node::start(seeds(), Identity::Client, meter.clone())
        );
        let mut service = s.expect("service startup");
        let client = c.expect("client startup");
        let key = service
            .take_service_key()
            .expect("private service identity");
        assert!(service.take_service_key().is_none());
        assert_eq!(
            host(&decode(&key).unwrap()[..391]).unwrap(),
            service.hostname()
        );
        assert!(client.accept().await.is_err());
        eprintln!("destinations ready");
        let receive = async {
            let mut stream = service.accept().await.expect("accept");
            eprintln!("inbound connected");
            let mut b = [0; 32];
            stream.read_exact(&mut b).await.unwrap();
            stream.write_all(&b).await.unwrap();
            let _ = stream.read_u8().await;
        };
        let dial = async {
            let mut stream = loop {
                tokio::time::sleep(Duration::from_secs(15)).await;
                if let Ok(stream) = client.connect(service.hostname()).await {
                    break stream;
                }
                eprintln!("retrying stream");
            };
            let challenge: [u8; 32] = random_bytes().unwrap();
            stream.write_all(&challenge).await.unwrap();
            let mut b = [0; 32];
            stream.read_exact(&mut b).await.unwrap();
            assert_eq!(b, challenge);
            stream.write_u8(1).await.unwrap();
        };
        timeout(Duration::from_secs(240), async {
            tokio::join!(receive, dial);
        })
        .await
        .unwrap();
    }
}
