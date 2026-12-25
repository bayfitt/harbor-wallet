//! A single paired tower. Tenant traffic only. Never proxy a caller-supplied
//! address or the administration listener. The real tower checks every nonce.
use super::*;
use crate::hosting::Service;
use ed25519_dalek::{SigningKey, pkcs8::EncodePrivateKey};
use rustls::{
    ServerConfig, ServerConnection,
    pki_types::{PrivateKeyDer, PrivatePkcs8KeyDer},
    server::AlwaysResolvesServerRawPublicKeys,
    sign::CertifiedKey,
};
#[cfg(unix)]
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::{
    fs,
    net::TcpListener,
    path::Path,
    sync::{Mutex, mpsc},
    thread,
};
use zeroize::Zeroizing;

fn protect(metadata: &fs::Metadata) -> io::Result<()> {
    #[cfg(unix)]
    if metadata.mode() & 0o077 != 0 || (metadata.is_file() && metadata.nlink() != 1) {
        return Err(io::Error::new(
            ErrorKind::PermissionDenied,
            "Use a private, unshared directory and umask 077",
        ));
    }
    Ok(())
}
fn private(folder: &Path) -> io::Result<()> {
    let metadata = folder.symlink_metadata()?;
    if !metadata.is_dir() {
        return Err(invalid());
    }
    protect(&metadata)
}
pub fn create_key(folder: &Path) -> io::Result<()> {
    private(folder)?;
    let mut seed = Zeroizing::new([0u8; 32]);
    getrandom::fill(&mut seed[..]).map_err(tls_error)?;
    let mut opts = fs::OpenOptions::new();
    opts.create_new(true).write(true);
    #[cfg(unix)]
    opts.mode(0o600);
    let mut file = opts.open(folder.join("mesh.key"))?;
    protect(&file.metadata()?)?;
    file.write_all(&seed[..])?;
    file.sync_all()?;
    fs::File::open(folder)?.sync_all()
}
fn load(folder: &Path) -> io::Result<SigningKey> {
    private(folder)?;
    let name = folder.join("mesh.key");
    let md = name.symlink_metadata()?;
    if !md.is_file() || md.len() != 32 {
        return Err(invalid());
    }
    protect(&md)?;
    let mut opts = fs::OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    opts.custom_flags(rustix::fs::OFlags::NOFOLLOW.bits() as i32);
    let mut file = opts.open(name)?;
    let md = file.metadata()?;
    if !md.is_file() || md.len() != 32 {
        return Err(invalid());
    }
    protect(&md)?;
    let mut seed = Zeroizing::new([0u8; 32]);
    file.read_exact(&mut seed[..])?;
    Ok(SigningKey::from_bytes(&seed))
}
fn server_config(key: &SigningKey, route: &Route) -> io::Result<Arc<ServerConfig>> {
    if key.verifying_key().to_bytes() != route.public {
        return Err(security());
    }
    pinned_server(key, PROTOCOL)
}
pub(crate) fn pinned_server(key: &SigningKey, alpn: &[u8]) -> io::Result<Arc<ServerConfig>> {
    let spki = key
        .verifying_key()
        .to_public_key_der()
        .map_err(tls_error)?
        .as_bytes()
        .to_vec();
    let provider = harbor_pq::required_provider();
    let der = key.to_pkcs8_der().map_err(tls_error)?;
    let der = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(der.as_bytes()));
    let signer = provider
        .key_provider
        .load_private_key(der.clone_key())
        .map_err(tls_error)?;
    let key = CertifiedKey::new(vec![CertificateDer::from(spki)], signer);
    let mut cfg = ServerConfig::builder_with_provider(Arc::new(provider))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(tls_error)?
        .with_no_client_auth()
        .with_cert_resolver(Arc::new(AlwaysResolvesServerRawPublicKeys::new(Arc::new(
            key,
        ))));
    cfg.alpn_protocols = vec![alpn.to_vec()];
    cfg.send_tls13_tickets = 0;
    cfg.max_early_data_size = 0;
    Ok(Arc::new(cfg))
}

fn relay(
    stream: TcpStream,
    cfg: Arc<ServerConfig>,
    route: &Route,
    backend: impl FnOnce(&[u8]) -> io::Result<Vec<u8>>,
) -> io::Result<()> {
    let mut socket = Timed::new(stream, None);
    let mut conn = ServerConnection::new(cfg).map_err(tls_error)?;
    while conn.is_handshaking() {
        conn.complete_io(&mut socket).map_err(tls_error)?;
    }
    if conn.alpn_protocol() != Some(PROTOCOL) {
        return Err(security());
    }
    let mut peer = StreamOwned::new(conn, socket);
    peer.write_all(&route.binding())?;
    peer.flush()?;
    let mut len = [0u8; 4];
    peer.read_exact(&mut len)?;
    let len = u32::from_be_bytes(len) as usize;
    if !(1..=LIMIT).contains(&len) {
        return Err(invalid());
    }
    let mut payload = Zeroizing::new(vec![0u8; len]);
    peer.read_exact(&mut payload)?;
    let response = Zeroizing::new(backend(&payload)?);
    if response.is_empty() || response.len() > LIMIT {
        return Err(invalid());
    }
    peer.write_all(&response)?;
    peer.conn.send_close_notify();
    peer.flush()
}
fn forward(service: Service, bytes: &[u8]) -> io::Result<Vec<u8>> {
    let mut socket = Timed::new(
        TcpStream::connect_timeout(&service.destination(), Duration::from_secs(3))?,
        None,
    );
    socket.write_all(bytes)?;
    socket.flush()?;
    let mut response = Vec::new();
    socket.take((LIMIT + 1) as u64).read_to_end(&mut response)?;
    Ok(response)
}
fn identity(service: Service, folder: &Path, ip: IpAddr) -> io::Result<(Route, SigningKey)> {
    let key = load(folder)?;
    let file = folder.join("hostname");
    let md = file.symlink_metadata()?;
    if !md.is_file() || md.len() > 64 {
        return Err(invalid());
    }
    protect(&md)?;
    let onion = fs::read_to_string(file)?;
    let route = Route::new(
        service.role(),
        onion.trim_end(),
        ip,
        key.verifying_key().to_bytes(),
    )?;
    Ok((route, key))
}
pub fn read_card(service: Service, folder: &Path, ip: IpAddr) -> io::Result<String> {
    Ok(identity(service, folder, ip)?.0.card())
}
pub fn probe_gateway(service: Service, folder: &Path, ip: IpAddr) -> io::Result<()> {
    let (route, _) = identity(service, folder, ip)?;
    let gate = Gate::default();
    gate.0
        .live
        .store(true, std::sync::atomic::Ordering::Release);
    gate.0.vpn.store(true, std::sync::atomic::Ordering::Release);
    let request = b"GET /health HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n";
    let raw = deliver_private(&route, &gate, request)?
        .ok_or_else(|| io::Error::other("Private service unavailable"))?;
    let body = crate::http::read_body(io::Cursor::new(raw), 2048)?;
    service.check_reply(&body)
}
pub fn run_gateway(service: Service, folder: &Path, ip: IpAddr) -> io::Result<()> {
    let (route, key) = identity(service, folder, ip)?;
    service.probe()?;
    let cfg = server_config(&key, &route)?;
    let listener = TcpListener::bind(route.address)?;
    let (tx, rx) = mpsc::sync_channel::<TcpStream>(8);
    let rx = Arc::new(Mutex::new(rx));
    for _ in 0..4 {
        let (cfg, rx, route) = (cfg.clone(), rx.clone(), route.clone());
        thread::Builder::new()
            .name("tower-gateway".into())
            .spawn(move || {
                loop {
                    let tcp = match rx.lock() {
                        Ok(rx) => rx.recv(),
                        Err(_) => break,
                    };
                    let Ok(tcp) = tcp else { break };
                    // Avoid disclosing private addresses, headers, tickets or requests in logs.
                    let _ = relay(tcp, cfg.clone(), &route, |bytes| forward(service, bytes));
                }
            })?;
    }
    for incoming in listener.incoming() {
        match incoming {
            Ok(tcp) if tcp.peer_addr().is_ok_and(|p| private_ip(p.ip())) => {
                if let Err(mpsc::TrySendError::Disconnected(_)) = tx.try_send(tcp) {
                    return Err(io::Error::other("Private gateway stopped"));
                }
            }
            Ok(_) => (),
            Err(e) if e.kind() == ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use wallet_policy::{Conditions, Link, NetworkPolicy};
    const A: &str = "aeaqcaibaeaqcaibaeaqcaibaeaqcaibaeaqcaibaeaqcaibaea37ead.onion";
    const B: &str = "aibaeaqcaibaeaqcaibaeaqcaibaeaqcaibaeaqcaibaeaqcaibejsqd.onion";
    fn gate(link: Link) -> Gate {
        Gate::acquire(
            NetworkPolicy::default(),
            Conditions {
                link,
                ..Default::default()
            },
            true,
        )
        .unwrap()
    }
    fn pair(n: u8) -> (Route, SigningKey) {
        let key = SigningKey::from_bytes(&[n; 32]);
        (
            Route::new(
                Role::Recovery,
                A,
                "100.64.12.89".parse().unwrap(),
                key.verifying_key().to_bytes(),
            )
            .unwrap(),
            key,
        )
    }
    #[test]
    fn address_range_purpose_and_onion_are_restricted() {
        let (route, _) = pair(8);
        for ip in [
            "127.0.0.1",
            "0.0.0.0",
            "1.1.1.1",
            "192.168.0.3",
            "100.63.255.255",
            "100.128.0.1",
            "100.100.100.100",
            "::1",
            "::ffff:100.65.34.9",
            "fd7a:115c:a1e0::53",
            "fd7a:115c:a1e1::2",
            "fe80::10",
        ] {
            assert!(!private_ip(ip.parse().unwrap()), "{ip}")
        }
        for ip in ["100.64.0.1", "100.127.255.254", "fd7a:115c:a1e0::2"] {
            assert!(private_ip(ip.parse().unwrap()), "{ip}")
        }
        let card = route.card();
        assert!(Route::parse(&card, Role::Recovery, A).unwrap() == route);
        for bad in [
            card.replace(harbor_net::NAME, "another"),
            card.replace("100.64.12.89", "100.64.12.89:8788"),
            card.replace("100.64.12.89", "example.org"),
            card.replace(A, B),
            card.clone() + "/admin",
            card.replace(&route.pin(), &"00".repeat(32)),
        ] {
            assert!(Route::parse(&bad, Role::Recovery, A).is_err());
        }
        assert!(Route::parse(&card, Role::Cancellation, A).is_err());
        assert!(Route::parse(&card, Role::JadePin, A).is_err());
        assert!(Route::new(Role::History, A, route.address.ip(), route.public).is_err());
        assert!(
            Route::new(
                Role::Recovery,
                &A.replace("ead.", "bad."),
                route.address.ip(),
                route.public
            )
            .is_err()
        );
    }
    #[test]
    fn fall_back_only_before_sending() {
        let (route, _) = pair(7);
        let wifi = gate(Link::Wifi);
        assert!(
            try_private(&route, &wifi, b"anything", |_| panic!("no VPN"))
                .unwrap()
                .is_none()
        );
        let vpn = gate(Link::VpnWifi);
        assert!(
            try_private(&route, &vpn, b"anything", |_| Err(
                ErrorKind::NetworkUnreachable.into()
            ))
            .unwrap()
            .is_none()
        );
        assert!(
            try_private(&route, &vpn, b"anything", |_| Err(
                ErrorKind::PermissionDenied.into()
            ))
            .is_err()
        );
        vpn.cancel();
        assert!(try_private(&route, &vpn, b"anything", |_| panic!("canceled")).is_err());
    }
    #[test]
    fn real_tls_pins_key_and_backend_before_forwarding_one_byte() {
        for case in 0..=4 {
            let (real, key) = pair(11);
            let cfg = server_config(&key, &real).unwrap();
            let mut client = real.clone();
            match case {
                1 => client = pair(12).0,
                2 => client.onion = B.to_owned(),
                3 => client.role = Role::Cancellation,
                _ => (),
            }
            let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
            let address = listener.local_addr().unwrap();
            let count = Arc::new(AtomicUsize::new(0));
            let n = count.clone();
            let server = thread::spawn(move || {
                relay(listener.accept().unwrap().0, cfg, &real, |bytes| {
                    assert_eq!(bytes, b"one signed envelope");
                    n.fetch_add(1, Ordering::SeqCst);
                    if case == 4 {
                        return Err(ErrorKind::ConnectionReset.into());
                    }
                    Ok(b"one signed response".to_vec())
                })
            });
            let lease = gate(Link::VpnWifi);
            let response = try_private(&client, &lease, b"one signed envelope", |_| {
                TcpStream::connect(address)
            });
            let served = server.join().unwrap();
            if case == 0 {
                assert_eq!(response.unwrap().unwrap(), b"one signed response");
                served.unwrap();
                assert_eq!(lease.usage().rx, 19);
                assert_eq!(lease.usage().tx, 19);
            } else {
                assert!(
                    served.is_err() && response.is_err(),
                    "case {case} must not allow replay"
                );
            }
            assert_eq!(
                count.load(Ordering::SeqCst),
                usize::from(case == 0 || case == 4)
            );
        }
    }
}
