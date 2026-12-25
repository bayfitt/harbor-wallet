//! Remote DNS seed answers are untrusted public-peer hints. Candidates
//! cannot be made from arbitrary literals, persisted or dialed without Arti.
use super::{Duplex, Endpoint, Role, Router, wait};
use std::{
    hash::{Hash, Hasher},
    io,
    net::IpAddr,
    sync::{
        Arc,
        atomic::{AtomicU8, Ordering},
    },
    time::{Duration, Instant},
};

/// Equality identifies a socket peer independent of the seed or circuit.
/// No IP formatter, serializer or public constructor is provided.
#[derive(Clone)]
pub struct Candidate {
    addr: IpAddr,
    role: Role,
    attempt: Arc<AtomicU8>,
}
impl PartialEq for Candidate {
    fn eq(&self, other: &Self) -> bool {
        self.addr == other.addr
    }
}
impl Eq for Candidate {}
impl Hash for Candidate {
    fn hash<H: Hasher>(&self, state: &mut H) {
        self.addr.hash(state)
    }
}
impl Candidate {
    fn begin(&self) -> io::Result<()> {
        self.attempt
            .compare_exchange(0, 1, Ordering::AcqRel, Ordering::Acquire)
            .map(|_| ())
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "Stale peer candidate"))
    }
    /// Lift the initial I/O deadline only after the requested services and
    /// chain identity have been checked. Clones represent the same attempt.
    pub fn handshake_complete(&self) {
        let _ = self
            .attempt
            .compare_exchange(1, 2, Ordering::AcqRel, Ordering::Acquire);
    }
    pub fn diverse_from(&self, other: &Self) -> bool {
        match (self.addr, other.addr) {
            (IpAddr::V4(a), IpAddr::V4(b)) => a.octets()[..2] != b.octets()[..2],
            (IpAddr::V6(a), IpAddr::V6(b)) => a.octets()[..4] != b.octets()[..4],
            _ => true,
        }
    }
}
fn eligible(addr: IpAddr) -> bool {
    match addr {
        IpAddr::V4(a) => {
            let [x, y, z, _] = a.octets();
            !matches!(
                (x, y, z),
                (0 | 10 | 127 | 224..=255, _, _)
                    | (100, 64..=127, _)
                    | (169, 254, _)
                    | (172, 16..=31, _)
                    | (192, 0, 0 | 2)
                    | (192, 88, 99)
                    | (192, 168, _)
                    | (198, 18 | 19, _)
                    | (198, 51, 100)
                    | (203, 0, 113)
            )
        }
        IpAddr::V6(a) => {
            let [x, y, ..] = a.segments();
            (0x2000..=0x3fff).contains(&x)
                && !matches!(
                    (x, y),
                    (0x2001, 0..=0x1ff | 0x0db8) | (0x2002, _) | (0x3fff, 0..=0x0fff)
                )
        }
    }
}
fn validate(role: Role, host: &str) -> io::Result<()> {
    if !matches!(role, Role::Block | Role::Filters(0 | 1))
        || host.len() > 253
        || !host.is_ascii()
        || host != host.to_ascii_lowercase()
        || !host.contains('.')
        || host.ends_with(".onion")
        || host.ends_with(".arpa")
        || host
            .rsplit('.')
            .next()
            .is_none_or(|last| !last.bytes().all(|b| b.is_ascii_alphabetic()))
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "Invalid peer discovery source",
        ));
    }
    Endpoint::parse(&format!("ssl://{host}:{}", harbor_net::PORT)).map(|_| ())
}
impl Router {
    /// Use the specific peer lane. DNS resolution is performed by a Tor exit.
    pub fn resolve_seed(&mut self, role: Role, host: &str) -> io::Result<Vec<Candidate>> {
        validate(role, host)?;
        self.gate.check()?;
        let handle = self
            .lanes
            .entry(role)
            .or_insert_with(|| self.root.isolated_client());
        let addresses = wait(&self.runtime, &self.gate, Duration::from_secs(20), async {
            handle
                .resolve(host)
                .await
                .map_err(|_| io::Error::other("Tor peer discovery failed"))
        })?;
        let mut out = Vec::new();
        for addr in addresses.into_iter().take(96).filter(|ip| eligible(*ip)) {
            let peer = Candidate {
                addr,
                role,
                attempt: Arc::default(),
            };
            if !out.contains(&peer) {
                out.push(peer)
            }
            if out.len() >= 32 {
                break;
            }
        }
        // Avoid giving the first answer exclusive priority on every phone.
        if !out.is_empty() {
            let n = getrandom::u32().map_err(|_| io::Error::other("Entropy unavailable"))? as usize
                % out.len();
            out.rotate_left(n);
        }
        Ok(out)
    }
    /// Pinned Bitcoin Core v32.1 fallback for Tor exits returning very few
    /// addresses. No caller-supplied literal, port or file is accepted.
    pub fn fixed_testnet4(&self, role: Role) -> io::Result<Vec<Candidate>> {
        self.gate.check()?;
        if harbor_net::ACTIVE != harbor_net::Profile::Testnet4
            || !matches!(role, Role::Filters(0 | 1) | Role::Block)
        {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        let mut pool = testnet4_hints(role);
        for i in (1..pool.len()).rev() {
            let random =
                getrandom::u32().map_err(|_| io::Error::other("Entropy unavailable"))? as usize;
            pool.swap(i, random % (i + 1));
        }
        Ok(pool)
    }
    /// Never dial a raw advertised port or let a peer redirect a block,
    /// wallet, broadcast, or admin role. Only this network's Bitcoin P2P
    /// port is used for a compact-filter handshake over its isolated lane.
    pub fn filter_candidates(
        &self,
        role: Role,
        addrs: &[std::net::Ipv4Addr],
    ) -> io::Result<Vec<Candidate>> {
        self.gate.check()?;
        if !matches!(role, Role::Filters(0 | 1)) || addrs.len() > 128 {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        let mut hints = addrs
            .iter()
            .copied()
            .map(IpAddr::V4)
            .filter(|&a| eligible(a))
            .map(|addr| Candidate {
                addr,
                role,
                attempt: Arc::default(),
            })
            .collect::<Vec<_>>();
        for i in (1..hints.len()).rev() {
            let r = getrandom::u32().map_err(|_| io::Error::other("Entropy unavailable"))? as usize;
            hints.swap(i, r % (i + 1))
        }
        Ok(hints)
    }
    pub fn connect_candidate(
        &mut self,
        role: Role,
        candidate: &Candidate,
    ) -> io::Result<Box<dyn Duplex>> {
        if candidate.role != role || !eligible(candidate.addr) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "Wrong peer lane",
            ));
        }
        self.gate.check()?;
        candidate.begin()?;
        let mut socket = self.dial_with_timeout(
            role,
            &candidate.addr.to_string(),
            harbor_net::PORT,
            Duration::from_secs(14),
        )?;
        socket.handshake = Some((
            Instant::now() + Duration::from_secs(25),
            candidate.attempt.clone(),
        ));
        Ok(Box::new(socket))
    }
}
fn testnet4_hints(role: Role) -> Vec<Candidate> {
    let raw = include_str!("../../../fixtures/bitcoin-core-v32.1/nodes_testnet4.txt");
    raw.lines()
        .filter_map(|line| {
            let peer = line
                .split_whitespace()
                .next()?
                .parse::<std::net::SocketAddrV4>()
                .ok()?;
            let addr = IpAddr::V4(*peer.ip());
            (peer.port() == 48333 && eligible(addr)).then(|| Candidate {
                addr,
                role,
                attempt: Arc::default(),
            })
        })
        .collect()
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn seed_fallback_is_the_audited_release_file() {
        use sha2::{Digest, Sha256};
        let raw = include_bytes!("../../../fixtures/bitcoin-core-v32.1/nodes_testnet4.txt");
        assert_eq!(
            hex::encode(Sha256::digest(raw)),
            "8636b88159b1e1b4b6567ebec3064e7f39b5f3f3ebfc675108a038b07d142724"
        );
        let pool = testnet4_hints(Role::Block);
        assert!(
            pool.len() >= 45
                && pool
                    .iter()
                    .all(|p| eligible(p.addr) && p.role == Role::Block)
        );
    }

    #[test]
    fn rejects_local_reserved_and_embedded_routes() {
        for s in [
            "0.0.0.0",
            "10.1.1.1",
            "192.168.1.2",
            "192.0.2.2",
            "100.100.100.100",
            "169.254.1.1",
            "172.17.0.1",
            "127.0.0.2",
            "198.19.0.2",
            "198.51.100.1",
            "203.0.113.5",
            "224.0.0.1",
            "255.255.255.255",
            "::",
            "::1",
            "::ffff:1.1.1.1",
            "fd7a:115c:a1e0::1",
            "fe80::11",
            "64:ff9b::1",
            "2001::ab",
            "2001:db8:1::3",
            "2002::1",
            "3fff:300::1",
            "ff02::3",
        ] {
            assert!(!eligible(s.parse().unwrap()), "reserved {s}")
        }
        for s in ["1.1.1.1", "8.8.8.8", "2606:4700:4700::1111"] {
            assert!(eligible(s.parse().unwrap()))
        }
        let make = |addr: &str, role| Candidate {
            attempt: Arc::default(),
            addr: addr.parse().unwrap(),
            role,
        };
        let a = make("1.1.3.2", Role::Block);
        a.handshake_complete();
        a.begin().unwrap();
        assert!(a.clone().begin().is_err());
        a.handshake_complete();
        assert_eq!(a.attempt.load(Ordering::Acquire), 2);
        assert!(a.begin().is_err());
        assert!(a == make("1.1.3.2", Role::Filters(0)));
        assert!(!a.diverse_from(&make("1.1.2.1", Role::Filters(0))));
        assert!(a.diverse_from(&make("2.1.3.2", Role::Filters(0))));
        for host in [
            "127.0.0.1",
            "localhost",
            "a.local",
            "seed.onion",
            "seed.arpa",
            "a.b:80",
            "foo..com",
        ] {
            assert!(validate(Role::Block, host).is_err())
        }
        assert!(validate(Role::Filters(1), "x49.seed.example.org").is_ok());
        assert!(validate(Role::Recovery, "x49.seed.example.org").is_err());
    }
}
