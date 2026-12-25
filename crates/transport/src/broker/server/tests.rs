use super::*;
use std::sync::atomic::{AtomicUsize, Ordering};
use wallet_policy::{Conditions, Link, NetworkPolicy};

const HOST: &str = "mempoolhqx4isw62xs7abwphsq7ldayuidyx2v2oethdhhj6mlo2r6ad.onion";
fn member(slot: u8) -> Member {
    Member {
        role: Tower::Recovery,
        onion: HOST.into(),
        tenant: format!("friend-{slot}"),
        slot,
        server: format!("02{}", "11".repeat(32)),
        observer: format!("03{}", "12".repeat(32)),
        policy: harbor_control::Policy {
            revision: 1,
            grants: "status".parse().unwrap(),
        },
    }
}
fn identity(n: u8) -> Arc<Identity> {
    Arc::new(
        Identity::new(
            Tower::Recovery,
            Zeroizing::new([n; 32]),
            Some(Ipv4Addr::new(192, 168, 20, 40)),
        )
        .unwrap(),
    )
}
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
fn status(m: &Member) -> Vec<u8> {
    format!("GET /v1/tenant/status HTTP/1.1\r\nHost: {}\r\nx-companion-tenant: {}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",m.onion,m.tenant).into_bytes()
}
fn server(id: &Arc<Identity>, a: &Access) -> (Server, watch::Sender<Arc<Roster>>) {
    let acceptor = TlsAcceptor::from(mesh::pinned_server(&id.primary, SERVICE).unwrap());
    let (tx, roster) = watch::channel(Arc::new(BTreeMap::from([(
        a.member.slot,
        Arc::new(a.clone()),
    )])));
    (
        Server {
            entrance: Entrance::Standard,
            files: Files::default(),
            identity: id.clone(),
            roster,
            acceptor,
        },
        tx,
    )
}
#[test]
fn exact_role_account_and_http_scope() {
    let m = member(2);
    let s = String::from_utf8(status(&m)).unwrap();
    check_request(&m, s.as_bytes()).unwrap();
    for bad in [
        s.replace("friend-2", "friend-3"),
        s.replace("/v1/tenant/status", "/admin/clients"),
        s.replace(HOST, "localhost"),
        s.replace("Content-Length: 0", "Content-Length: 1"),
        s.replace(
            "Content-Length: 0",
            "Content-Length: 0\r\nContent-Length: 0",
        ),
        s.replace("Connection: close", "Transfer-Encoding: chunked"),
        format!("{s}{s}"),
    ] {
        assert!(check_request(&m, bad.as_bytes()).is_err());
    }
    let mut m2 = m.clone();
    m2.role = Tower::Clawback;
    assert!(identity(7).issue(m2).is_err());
    for addr in [
        "0.0.0.0",
        "127.0.0.1",
        "169.254.169.254",
        "100.64.0.1",
        "8.8.8.8",
        "239.0.0.1",
        "192.168.8.255",
    ] {
        assert!(harbor_control::validate_lan(addr.parse().unwrap()).is_err());
    }
}

#[test]
fn different_accounts_roles_and_directions_never_share_network_keys() {
    let id = identity(23);
    let a = id.issue(member(2)).unwrap();
    let b = id.issue(member(3)).unwrap();
    assert_ne!(a.wireguard().unwrap(), b.wireguard().unwrap());
    assert_ne!(a.psk().unwrap(), b.psk().unwrap());
    assert_ne!(a.derp().unwrap(), a.wireguard().unwrap());
    assert_ne!(a.datagram_key().unwrap(), a.psk().unwrap());
    let tag = a.authenticate(false, &[32; 48]).unwrap();
    assert!(a.verify(true, &[32; 48], &tag).is_err());
    assert!(a.verify(false, &[33; 48], &tag).is_err());
    assert!(b.verify(false, &[32; 48], &tag).is_err());
    assert_eq!(format!("{a:?}"), "Access(<redacted>)");
    let s = serde_json::to_vec(&a).unwrap();
    let reloaded: Access = serde_json::from_slice(&s).unwrap();
    assert_eq!(reloaded, a);
    assert_eq!(a.fingerprint(), reloaded.fingerprint());
}

#[test]
fn full_channel_rejects_wrong_peers_before_backend_and_does_not_replay() {
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    rt.block_on(async {
        let id = identity(23);
        let other = identity(41);
        let a = id.issue(member(2)).unwrap();
        let lease = gate(Link::Wifi);
        for case in 0..=8 {
            let (srv, roster) = server(&id, &a);
            let mut client = a.clone();
            let mut slot = None;
            match case {
                1 => client.pins.ed25519 = other.pins.ed25519.clone(),
                2 => client.pins.ml_dsa_65 = other.pins.ml_dsa_65.clone(),
                3 => client.member.role = Tower::Clawback,
                4 => client = Access::issue(&[90; 32], member(2), a.pins.clone(), a.lan).unwrap(),
                5 => slot = Some(3),
                6 => {
                    roster.send_replace(Arc::new(Roster::new()));
                }
                7 => client.member.tenant = "another".into(),
                _ => (),
            }
            let request = status(&client.member);
            let seen = AtomicUsize::new(0);
            let (phone, hub) = tokio::io::duplex(1024);
            let request = &request;
            let seen = &seen;
            let run = async {
                tokio::join!(
                    exchange(phone, &client, &lease, request),
                    srv.serve(hub, slot, |kind, raw| async move {
                        assert_eq!(kind, Tower::Recovery);
                        assert_eq!(&*raw, request);
                        seen.fetch_add(1, Ordering::SeqCst);
                        if case == 8 {
                            return Err(io::ErrorKind::ConnectionAborted.into());
                        }
                        Ok(Zeroizing::new(b"signed-receipt".to_vec()))
                    })
                )
            };
            let (phone, server) = timeout(Duration::from_secs(6), run).await.unwrap();
            if case == 0 {
                assert_eq!(phone.unwrap(), b"signed-receipt");
                server.unwrap();
            } else {
                assert!(phone.is_err() && server.is_err(), "case {case}")
            }
            assert_eq!(
                seen.load(Ordering::SeqCst),
                usize::from(case == 0 || case == 8),
                "case {case}"
            );
        }
    })
}

#[test]
fn no_local_dial_on_tor_mobile_or_os_vpn() {
    let access = identity(23).issue(member(2)).unwrap();
    for link in [Link::Mobile, Link::VpnWifi, Link::VpnMobile] {
        let lease = gate(link);
        assert!(
            try_local(&access, Mode::Automatic, &lease, &status(&access.member))
                .unwrap()
                .is_none()
        );
        lease.cancel();
        assert!(try_local(&access, Mode::Automatic, &lease, &status(&access.member)).is_err());
    }
    assert!(
        try_local(
            &access,
            Mode::Tor,
            &gate(Link::Wifi),
            &status(&access.member)
        )
        .unwrap()
        .is_none()
    )
}

use harbor_control::archive::{Asset, CHUNK, Lease, Query};
use k256::ecdsa::{Signature, SigningKey as Login, signature::hazmat::PrehashSigner};

fn lease(a: &Access, key: &Login, assets: &[Asset], when: u64) -> Lease {
    Lease::sign(&a.member, assets, when, |digest| {
        let sig: Signature = key.sign_prehash(&digest).unwrap();
        Ok(sig.normalize_s().to_bytes().into())
    })
    .unwrap()
}
fn publish(path: &std::path::Path, bytes: &[u8]) {
    use std::os::unix::fs::PermissionsExt;
    std::fs::write(path, bytes).unwrap();
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600)).unwrap();
}
fn register(files: &Files, a: &Access, key: &Login) {
    let public = hex::encode(key.verifying_key().to_sec1_point(true).as_bytes());
    files.enrolled(&a.member.tenant, &public).unwrap();
}

#[tokio::test]
async fn only_an_enrolled_tenant_may_read_their_current_grants() {
    use std::{fs, os::unix::fs::symlink};
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path().join("published");
    let files = Files::open(&dir).unwrap();
    let mut m = member(2);
    m.policy.grants = "headers,filters,blocks".parse().unwrap();
    let mut a = identity(23).issue(m).unwrap();
    let key = Login::from_slice(&[19; 32]).unwrap();
    let now = lan::seconds().unwrap();
    let issue = |assets: &[Asset], time: u64| lease(&a, &key, assets, time);
    let q = issue(&[Asset::Headers], now)
        .query(Asset::Headers, 8, 150)
        .unwrap();
    let file = dir.join("headers.bin");
    publish(&file, &[9; 160]);
    assert!(files.read(&a, &q).await.is_err());
    register(&files, &a, &key);
    let reply = files.read(&a, &q).await.unwrap();
    assert_eq!(
        Query::decode(&q).unwrap().parse_reply(&reply).unwrap(),
        (160, &[9u8; 150][..])
    );
    for i in [0, 4, 8, 21, 29, 37, 38, 100] {
        let mut forged = q.clone();
        forged[i] ^= 1;
        assert!(files.read(&a, &forged).await.is_err(), "{i}");
    }
    assert!(
        issue(&[Asset::Headers], now)
            .query(Asset::Block(1), 0, 16)
            .is_err()
    );
    assert!(Lease::sign(&a.member, &[Asset::Coins], now, |_| unreachable!()).is_err());
    for time in [now - 900, now + 120] {
        let expired = issue(&[Asset::Headers], time)
            .query(Asset::Headers, 0, 80)
            .unwrap();
        assert!(files.read(&a, &expired).await.is_err());
    }
    let other = Login::from_slice(&[30; 32]).unwrap();
    let wrong = lease(&a, &other, &[Asset::Headers], now)
        .query(Asset::Headers, 0, 80)
        .unwrap();
    assert!(files.read(&a, &wrong).await.is_err());
    let target = tmp.path().join("secret");
    fs::rename(&file, &target).unwrap();
    symlink(&target, &file).unwrap();
    assert!(files.read(&a, &q).await.is_err());
    fs::remove_file(&file).unwrap();
    fs::hard_link(&target, &file).unwrap();
    assert!(files.read(&a, &q).await.is_err());
    fs::remove_file(&file).unwrap();
    fs::rename(&target, &file).unwrap();
    a.member.policy.revision += 1;
    assert!(files.read(&a, &q).await.is_err());
    a.member.policy.revision -= 1;
    a.member.policy.grants = "filters".parse().unwrap();
    assert!(files.read(&a, &q).await.is_err());
}

#[tokio::test]
async fn changing_permissions_on_an_authenticated_connection_blocks_dispatch() {
    let id = identity(23);
    let a = id.issue(member(2)).unwrap();
    let (srv, roster) = server(&id, &a);
    let (phone, hub) = tokio::io::duplex(16384);
    let session = tokio::spawn(async move {
        srv.serve(hub, None, |_, _| async {
            panic!("stale request reached backend")
        })
        .await
    });
    let mut stream = authenticate(phone, &a, SERVICE).await.unwrap();
    let request = status(&a.member);
    stream.write_u32(request.len() as u32).await.unwrap();
    roster.send_modify(|map| {
        let unshared = Arc::make_mut(map).get_mut(&2).unwrap();
        let policy = &mut Arc::make_mut(unshared).member.policy;
        policy.revision += 1;
        policy.grants = Default::default();
    });
    stream.write_all(&request).await.unwrap();
    stream.flush().await.unwrap();
    assert_eq!(
        session.await.unwrap().unwrap_err().kind(),
        io::ErrorKind::PermissionDenied
    );
}

#[tokio::test]
async fn real_udp_and_derp_sockets_deliver_a_large_enrolled_read() {
    let id = identity(23);
    let mut m = member(2);
    m.policy.grants = "headers,direct,derp".parse().unwrap();
    let a = id.issue(m).unwrap();
    let (mut srv, _roster) = server(&id, &a);
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path().join("published");
    srv.files = Files::open(&dir).unwrap();
    let key = Login::from_slice(&[19; 32]).unwrap();
    let now = lan::seconds().unwrap();
    let q = lease(&a, &key, &[Asset::Headers], now)
        .query(Asset::Headers, 0, CHUNK)
        .unwrap();
    let data = (0..(80 * 4096))
        .map(|i| (i % 251) as u8)
        .collect::<Vec<_>>();
    publish(&dir.join("headers.bin"), &data);
    register(&srv.files, &a, &key);
    let tmp_listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let addr = tmp_listener.local_addr().unwrap();
    drop(tmp_listener);
    srv.local(Ipv4Addr::LOCALHOST, addr.port()).await.unwrap();
    for (mode, expected) in [
        (Mode::Automatic, "WireGuard"),
        (Mode::Relay, "WireGuard via DERP"),
    ] {
        let g = gate(Link::Wifi);
        let (reply, route) = timeout(
            Duration::from_secs(25),
            lan::connect(&a, mode, &g, &q, addr),
        )
        .await
        .unwrap()
        .unwrap()
        .expect("available local route");
        assert_eq!(route, expected);
        let (len, bytes) = Query::decode(&q).unwrap().parse_reply(&reply).unwrap();
        assert_eq!(len, data.len() as u64);
        assert_eq!(bytes, &data[..CHUNK as usize]);
        assert_eq!(g.usage().tx, q.len() as u64);
        assert_eq!(g.usage().rx, reply.len() as u64);
    }
}

#[test]
fn reads_reuse_the_same_wireguard_connection_until_the_server_revokes_them() {
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .unwrap();
    let mut m = member(4);
    m.policy.grants = "blocks,direct,derp".parse().unwrap();
    let id = identity(77);
    let a = id.issue(m).unwrap();
    let (mut srv, roster) = server(&id, &a);
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path().join("archive");
    srv.files = Files::open(&dir).unwrap();
    let key = Login::from_slice(&[31; 32]).unwrap();
    register(&srv.files, &a, &key);
    publish(&dir.join("00005000.block"), &[4; 550]);
    let issued = lease(&a, &key, &[Asset::Block(5000)], lan::seconds().unwrap());
    let addr = rt.block_on(async {
        let reserved = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let addr = reserved.local_addr().unwrap();
        drop(reserved);
        srv.local(Ipv4Addr::LOCALHOST, addr.port()).await.unwrap();
        addr
    });
    let g = gate(Link::Wifi);
    let mut d = Reader::local_at(&a, Mode::Automatic, &g, addr)
        .unwrap()
        .unwrap();
    let mut r = Reader::local_at(&a, Mode::Relay, &g, addr)
        .unwrap()
        .unwrap();
    assert_eq!(d.route, "WireGuard");
    assert_eq!(r.route, "WireGuard via DERP");
    for client in [&mut d, &mut r] {
        for pos in [0, 200, 400] {
            let (len, bytes) = client.fetch(&issued, Asset::Block(5000), pos, 200).unwrap();
            assert_eq!(len, 550);
            assert_eq!(bytes, vec![4; (550 - pos).min(200) as usize]);
        }
    }
    d.finish();
    roster.send_replace(Arc::new(Roster::new()));
    assert!(r.fetch(&issued, Asset::Block(5000), 0, 1).is_err());
    assert!(r.fetch(&issued, Asset::Block(5000), 0, 1).is_err());
}

#[test]
fn selected_routes_never_fall_back_or_resolve_untrusted_hosts() {
    let id = identity(53);
    let mut a = id.issue(member(2)).unwrap();
    let old = a.fingerprint();
    let alias = format!("{}.b32.i2p", "a".repeat(52));
    a.routes = Routes {
        clearnet: Some(Ipv4Addr::new(8, 8, 8, 8)),
        wireguard: Some(Ipv4Addr::new(1, 1, 1, 1)),
        i2p: Some(alias.clone()),
    };
    assert_ne!(old, a.fingerprint());
    a.validate().unwrap();
    for bad in [
        "",
        "site.i2p",
        &alias.to_uppercase(),
        &format!("{alias}:443"),
        &format!("{}b.b32.i2p", "a".repeat(51)),
    ] {
        a.routes.i2p = Some(bad.to_owned());
        assert!(a.validate().is_err())
    }
    a.routes.i2p = Some(alias);
    for ip in [
        "0.0.0.0",
        "10.0.1.1",
        "100.64.0.1",
        "127.0.0.1",
        "169.254.169.254",
        "192.0.2.1",
        "192.168.0.1",
        "203.0.113.6",
        "240.10.1.1",
        "224.0.0.1",
    ] {
        let mut bad = a.clone();
        bad.routes.clearnet = Some(ip.parse().unwrap());
        assert!(bad.validate().is_err());
        bad.routes.wireguard = bad.routes.clearnet.take();
        assert!(bad.validate().is_err());
    }
    for mode in [Mode::Peer, Mode::Clearnet, Mode::I2p] {
        assert!(!mode.allows_onion_fallback());
        assert!(!a.supports(mode));
        let g = gate(Link::Mobile);
        assert!(Reader::local(&a, mode, &g).is_err());
        assert!(try_local(&a, mode, &g, &status(&a.member)).is_err());
        assert_eq!(g.usage().tx, 0);
    }
    for (mode, grant) in [
        (Mode::I2p, "i2p"),
        (Mode::Clearnet, "clearnet"),
        (Mode::Peer, "peer-wireguard"),
    ] {
        a.member.policy.grants = grant.parse().unwrap();
        assert!(a.supports(mode));
        let g = gate(Link::Wifi);
        g.cancel();
        assert!(try_local(&a, mode, &g, &status(&a.member)).is_err());
        assert_eq!(g.usage().tx, 0);
    }
}

#[tokio::test]
async fn each_authenticated_entrance_has_its_own_grant_and_alpn() {
    let id = identity(34);
    for (entrance, right, wrong) in [
        (Entrance::Clear, "clearnet", "i2p"),
        (Entrance::I2p, "i2p", "clearnet"),
    ] {
        for case in 0..3 {
            let mut a = id.issue(member(2)).unwrap();
            a.member.policy.grants = if case == 1 { wrong } else { right }.parse().unwrap();
            let (srv, _) = server(&id, &a);
            let srv = srv.dedicated(entrance).unwrap();
            let (client, peer) = tokio::io::duplex(1024);
            let protocol = if case == 2 {
                SERVICE
            } else {
                entrance.protocol()
            };
            let (client, peer) = tokio::join!(
                authenticate(client, &a, protocol),
                srv.authenticate(peer, entrance.protocol(), None)
            );
            assert_eq!(client.is_ok(), case == 0);
            assert_eq!(peer.is_ok(), case == 0);
        }
    }
}

#[tokio::test]
async fn opt_in_wide_wireguard_and_ip_tls_use_distinct_sockets_and_credentials() {
    let id = identity(56);
    let mut m = member(2);
    m.policy.grants = "headers,peer-wireguard,clearnet".parse().unwrap();
    let mut a = id.issue(m).unwrap();
    let ip = Ipv4Addr::new(9, 9, 9, 9);
    a.routes = Routes {
        clearnet: Some(ip),
        wireguard: Some(ip),
        i2p: None,
    };
    let (mut srv, roster) = server(&id, &a);
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path().join("published");
    srv.files = Files::open(&dir).unwrap();
    let key = Login::from_slice(&[19; 32]).unwrap();
    let q = lease(&a, &key, &[Asset::Headers], lan::seconds().unwrap())
        .query(Asset::Headers, 0, CHUNK)
        .unwrap();
    let data = vec![7; 80 * 4096];
    publish(&dir.join("headers.bin"), &data);
    register(&srv.files, &a, &key);
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let addr = listener.local_addr().unwrap();
    drop(listener);
    srv.wide(Ipv4Addr::LOCALHOST, addr.port(), &a.routes)
        .await
        .unwrap();
    let g = gate(Link::Mobile);
    let (response, route) = lan::connect(&a, Mode::Peer, &g, &q, addr)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(route, "WireGuard peer");
    assert_eq!(
        Query::decode(&q).unwrap().parse_reply(&response).unwrap().1,
        &data[..CHUNK as usize]
    );
    let mut clear = authenticate(TcpStream::connect(addr).await.unwrap(), &a, CLEAR)
        .await
        .unwrap();
    let reply = send_frame(&mut clear, &g, &q, true).await.unwrap();
    assert_eq!(reply, response);
    let mut downgraded = a.clone();
    downgraded.member.policy.grants = "headers,direct,derp".parse().unwrap();
    roster.send_replace(Arc::new(BTreeMap::from([(
        a.member.slot,
        Arc::new(downgraded),
    )])));
    assert!(send_frame(&mut clear, &g, &q, true).await.is_err());
    assert!(
        authenticate(TcpStream::connect(addr).await.unwrap(), &a, CLEAR)
            .await
            .is_err()
    );
}

#[tokio::test]
#[ignore = "two independent I2P routers, real reseeds and a disposable private service identity"]
async fn live_i2p_authenticated_service() {
    let id = identity(53);
    let mut m = member(2);
    m.policy.grants = "status,i2p".parse().unwrap();
    let mut a = id.issue(m).unwrap();
    let (host, sec) = harbor_i2p::generate_service().unwrap();
    a.routes.i2p = Some(host.clone());
    a.validate().unwrap();
    let (srv, _registry) = server(&id, &a);
    let srv = srv.dedicated(Entrance::I2p).unwrap();
    let g = gate(Link::Wifi);
    let (server, client) = tokio::join!(
        crate::i2p::service(Some(sec)),
        crate::i2p::client_router(&g)
    );
    let server = server.expect("published service");
    assert_eq!(server.hostname(), host);
    let client = client.expect("private client connection");
    let request = status(&a.member);
    let phone = async {
        let raw = loop {
            tokio::time::sleep(Duration::from_secs(15)).await;
            if let Ok(stream) = client.connect(&host).await {
                break stream;
            }
        };
        let mut tls = authenticate(raw, &a, I2P).await.unwrap();
        let reply = send_frame(&mut tls, &g, &request, false).await.unwrap();
        assert_eq!(reply, b"enrolled");
        assert!(g.usage().rx > reply.len() as u64 && g.usage().tx > request.len() as u64);
    };
    let host = async {
        let raw = server.accept().await.unwrap();
        srv.serve(raw, None, |_, raw| {
            let request = &request;
            async move {
                assert_eq!(&*raw, request);
                Ok(Zeroizing::new(b"enrolled".to_vec()))
            }
        })
        .await
        .unwrap()
    };
    timeout(Duration::from_secs(180), async {
        tokio::join!(phone, host);
    })
    .await
    .unwrap()
}

#[test]
fn reader_mini_leases_are_private_to_device_route_and_fresh_offer() {
    use harbor_control::Permission::{Derp, Direct, WideWireguard};
    let id = identity(42);
    let grant = |slot| {
        let mut m = member(slot);
        m.policy.grants = "direct,derp,headers".parse().unwrap();
        id.issue(m).unwrap()
    };
    let a = grant(2);
    let b = grant(3);
    let now = 1_800_000_000;
    let scope = context(id.kind, b"identity");
    let signer = derive(&id.secret, &scope, b"Headscale Mini lease").unwrap();
    let root = derive(&id.secret, &scope, b"Headscale Mini session PSK").unwrap();
    let issue =
        |credential, path, body: &[u8]| mini::issue(credential, path, body, &signer, &root, now);
    let (pending, wire) = mini::Pending::start(&a, Direct).unwrap();
    assert!(wire.starts_with(b"PRC1"));
    let (hub, reply) = issue(&a, Direct, &wire).unwrap();
    assert!(reply.starts_with(b"PRC1"));
    assert!(issue(&b, Direct, &wire).is_err());
    assert!(issue(&a, Derp, &wire).is_err());
    assert!(issue(&a, WideWireguard, &wire).is_err());
    assert!(mini::Pending::start(&a, WideWireguard).is_err());
    assert!(mini::issue(&a, Direct, &wire, &[3; 32], &root, now).is_err());
    for cut in [0, 1, wire.len() - 1] {
        assert!(issue(&a, Direct, &wire[..cut]).is_err());
    }
    let phone = pending.finish(&reply, now).unwrap();
    assert_eq!(phone.expires, now + wallet_policy::LEASE_SECONDS);
    assert!(*phone.psk == *hub.psk);
    assert!(*phone.psk != *a.psk().unwrap());
    let (next, second) = mini::Pending::start(&a, Direct).unwrap();
    let (replacement, _) = issue(&a, Direct, &second).unwrap();
    assert!(*phone.psk != *replacement.psk);
    assert!(next.finish(&reply, now).is_err());
    let (late, wire) = mini::Pending::start(&a, Direct).unwrap();
    let (_, expiry) = issue(&a, Direct, &wire).unwrap();
    assert!(
        late.finish(&expiry, now + wallet_policy::LEASE_SECONDS)
            .is_err()
    );
    let (client, wire) = mini::Pending::start(&a, Derp).unwrap();
    let (_, mut bad) = issue(&a, Derp, &wire).unwrap();
    *bad.last_mut().unwrap() ^= 1;
    assert!(client.finish(&bad, now).is_err());
    let mut old = a.clone();
    old.pins.mini_lease = None;
    assert_ne!(old.fingerprint(), a.fingerprint());
    assert!(old.supports(Mode::Tor));
    assert!(!old.supports(Mode::Automatic));
    assert!(mini::Pending::start(&old, Direct).is_err());
}
