//! Only Bitcoin wire bytes, scoped to a single explicitly paired peer.
//! No route updates, DNS, system VPN, app relay, HTTP, or automatic fallback.
use super::{denied, lan};
use crate::{Gate, wait};
use std::{
    io,
    net::{Ipv4Addr, SocketAddrV4},
    sync::atomic::Ordering,
    time::Duration,
};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt},
    runtime::Runtime,
    task::JoinSet,
};

/// The peer address, profile and WireGuard key pair are bound by the sealed
/// one-use worker ticket. Reject a stale ticket even if the app clock changes
/// during bootstrap. Nothing on this path tries a second destination.
pub fn bitcoin_dial(
    gate: &Gate,
    dial: harbor_control::personal::Dial,
) -> io::Result<Box<dyn crate::Duplex>> {
    use harbor_control::personal::{Endpoint, ScanSource};
    let (ctx, profile, secrets) = dial.into_parts();
    gate.check()?;
    profile.validate()?;
    let now = lan::seconds()?;
    if ctx.network != profile.network
        || ctx.source != ScanSource::Blocks
        || ctx.profile_id != profile.id
        || ctx.issued_at > now.saturating_add(30)
        || ctx.expires_at <= now
        || ctx.expires_at <= ctx.issued_at
        || ctx.expires_at - ctx.issued_at > wallet_policy::LEASE_SECONDS
    {
        return Err(denied());
    }
    gate.restrict(ctx.expires_at)?;
    let socket = match profile.endpoint {
        Endpoint::BitcoinIpv4(endpoint) => Socket::tcp(gate, endpoint.address)?,
        Endpoint::I2pB32 { address } => Socket::i2p(gate, &address)?,
        Endpoint::WireGuard(wg) => {
            check_outer(gate, wg.outer.address)?;
            let endpoint = SocketAddrV4::new(wg.outer.address, wg.outer.port);
            let key_pair = harbor_tunnel::KeyPair::from_private(
                *secrets.wireguard_private_key().ok_or_else(denied)?,
            )
            .map_err(|_| denied())?;
            let cfg = harbor_tunnel::StandardConfig {
                key_pair,
                peer_public_key: wg.peer_public_key,
                local_ip: wg.local_ip,
                bitcoin_ip: wg.bitcoin_ip,
                bitcoin_port: wg.bitcoin_port,
                preshared_key: secrets.preshared_key().copied(),
            };
            drop(secrets);
            Socket::wireguard(gate, cfg, endpoint)?
        }
    };
    gate.check()?;
    Ok(Box::new(socket))
}

const DATA: Duration = Duration::from_secs(55);
type Tasks = JoinSet<io::Result<()>>;
trait Io: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send> Io for T {}
struct Socket {
    stream: Box<dyn Io>,
    gate: Gate,
    _driver: Tasks,
    _router: Option<harbor_i2p::Node>,
    runtime: Runtime,
    count_tcp: bool,
}
fn runtime() -> io::Result<Runtime> {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
}
fn check_outer(gate: &Gate, ip: Ipv4Addr) -> io::Result<()> {
    gate.check()?;
    if ip.is_private() && gate.0.local_wifi.load(Ordering::Acquire) {
        return harbor_control::validate_lan(ip);
    }
    if !harbor_control::public_v4(ip) {
        return Err(denied());
    }
    Ok(())
}

impl Socket {
    fn wireguard(
        gate: &Gate,
        config: harbor_tunnel::StandardConfig,
        endpoint: SocketAddrV4,
    ) -> io::Result<Self> {
        let rt = runtime()?;
        let (app, tasks) = wait(&rt, gate, Duration::from_secs(35), async {
            let driver = lan::bitcoin_driver(config, endpoint.into(), gate).await?;
            let (app, bridge) = tokio::io::duplex(16384);
            let mut tasks = JoinSet::new();
            tasks.spawn(driver.pump(bridge));
            Ok((app, tasks))
        })?;
        Ok(Self {
            stream: Box::new(app),
            gate: gate.clone(),
            _driver: tasks,
            _router: None,
            runtime: rt,
            count_tcp: false,
        })
    }
    fn tcp(gate: &Gate, ip: Ipv4Addr) -> io::Result<Self> {
        check_outer(gate, ip)?;
        let rt = runtime()?;
        let raw = wait(
            &rt,
            gate,
            Duration::from_secs(20),
            tokio::net::TcpStream::connect((ip, harbor_net::PORT)),
        )?;
        raw.set_nodelay(true)?;
        Ok(Self {
            stream: Box::new(raw),
            gate: gate.clone(),
            _driver: JoinSet::new(),
            _router: None,
            runtime: rt,
            count_tcp: true,
        })
    }
    fn i2p(gate: &Gate, host: &str) -> io::Result<Self> {
        let rt = runtime()?;
        let (router, stream) = wait(&rt, gate, crate::i2p::START, crate::i2p::client(gate, host))?;
        Ok(Self {
            stream: Box::new(stream),
            gate: gate.clone(),
            _driver: JoinSet::new(),
            _router: Some(router),
            runtime: rt,
            count_tcp: false,
        })
    }
}
impl io::Read for Socket {
    fn read(&mut self, b: &mut [u8]) -> io::Result<usize> {
        let n = wait(&self.runtime, &self.gate, DATA, self.stream.read(b))?;
        if self.count_tcp {
            self.gate.add(true, n);
        }
        Ok(n)
    }
}
impl io::Write for Socket {
    fn write(&mut self, b: &[u8]) -> io::Result<usize> {
        let n = wait(&self.runtime, &self.gate, DATA, self.stream.write(b))?;
        if self.count_tcp {
            self.gate.add(false, n);
        }
        Ok(n)
    }
    fn flush(&mut self) -> io::Result<()> {
        wait(&self.runtime, &self.gate, DATA, self.stream.flush())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use wallet_policy::{Conditions, Link, NetworkPolicy};
    fn gate(link: Link) -> Gate {
        Gate::acquire(
            NetworkPolicy {
                mobile: true,
                metered_wifi: true,
            },
            Conditions {
                link,
                ..Default::default()
            },
            true,
        )
        .unwrap()
    }
    #[test]
    fn private_lan_requires_real_wifi_even_when_cellular_is_authorized() {
        let wifi = gate(Link::Wifi);
        let mobile = gate(Link::Mobile);
        let ip = Ipv4Addr::new(192, 168, 0, 13);
        assert!(check_outer(&wifi, ip).is_ok());
        assert!(check_outer(&mobile, ip).is_err());
        for bad in [
            "127.0.0.1",
            "100.100.100.100",
            "0.0.0.0",
            "10.0.0.255",
            "169.254.169.254",
            "224.0.0.1",
        ] {
            assert!(check_outer(&wifi, bad.parse().unwrap()).is_err());
        }
        assert!(check_outer(&mobile, "1.1.1.1".parse().unwrap()).is_ok());
        wifi.cancel();
        assert!(check_outer(&wifi, ip).is_err())
    }
    #[test]
    #[ignore = "qa/wireguard-standard/check-bitcoin.sh only"]
    fn local_wireguard_to_bitcoin_core() {
        use chain::{Hash256, Network, p2p::P2pClient};
        use harbor_tunnel::{KeyPair, StandardConfig};
        use std::{
            env,
            io::{BufRead, BufReader, Write},
            process::{Command, Stdio},
        };
        assert_eq!(Network::active(), Network::Testnet4);
        assert_eq!(env::var("HARBOR_QA_OFFLINE_TESTNET4").unwrap(), "1");
        let key_pair = KeyPair::generate().unwrap();
        let mut helper = Command::new(env::var_os("WG_GO_HELPER").unwrap())
            .args([
                hex::encode(key_pair.public_key()),
                harbor_net::PORT.to_string(),
            ])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        let mut line = String::new();
        BufReader::new(helper.stdout.take().unwrap())
            .read_line(&mut line)
            .unwrap();
        let fields = line.split_whitespace().collect::<Vec<_>>();
        let ["READY", port, public] = fields.as_slice() else {
            panic!("No independent QA responder")
        };
        let endpoint = SocketAddrV4::new(Ipv4Addr::LOCALHOST, port.parse().unwrap());
        let mut peer_public_key = [0; 32];
        hex::decode_to_slice(public, &mut peer_public_key).unwrap();
        let cfg = StandardConfig {
            key_pair,
            peer_public_key,
            preshared_key: None,
            local_ip: "10.20.0.1".parse().unwrap(),
            bitcoin_ip: "10.20.0.2".parse().unwrap(),
            bitcoin_port: harbor_net::PORT,
        };
        let g = gate(Link::Wifi);
        // Only this test passes a loopback endpoint directly to the driver.
        let socket = Socket::wireguard(&g, cfg, endpoint).unwrap();
        let network = Network::active();
        let mut peer = P2pClient::new(socket, network).unwrap();
        let now = lan::seconds().unwrap();
        peer.handshake(getrandom::u64().unwrap(), now as i64)
            .unwrap();
        peer.request_headers(&[network.params().genesis_hash], Hash256::ZERO)
            .unwrap();
        let headers = peer.read_headers().unwrap();
        assert_eq!(headers.len(), 8);
        let mut links = chain::headers::HeaderChain::for_network(network).unwrap();
        for (i, h) in headers.into_iter().enumerate() {
            let hash = h.hash();
            links.append(h, now).unwrap();
            let raw = peer.get_block_bytes(hash).unwrap();
            let fixture =
                std::fs::read(format!("../../fixtures/testnet4/block-{}.bin", i + 1)).unwrap();
            assert!(raw == fixture);
        }
        assert!(g.usage().rx > 2000 && g.usage().tx > 100);
        g.cancel();
        assert!(
            peer.request_headers(&[network.params().genesis_hash], Hash256::ZERO)
                .is_err()
        );
        drop(peer);
        helper.stdin.take().unwrap().write_all(b"\n").unwrap();
        assert!(helper.wait().unwrap().success());
    }
}
