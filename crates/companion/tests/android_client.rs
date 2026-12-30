//! The executable, actual admin and tenant sockets, and the Rust part of the
//! Android client. Only the connection is substituted with loopback, never
//! HTTP bytes, credentials, signatures, enrollment or persistent state.
#![forbid(unsafe_code)]
use companion::{AuthorizationPolicy, Network, SpendKind, SpendTemplate, VaultConfig};
use std::{
    io::{Read, Write},
    net::{SocketAddr, TcpListener, TcpStream},
    path::Path,
    process::{Child, Command, Stdio},
    time::{Duration, Instant},
};
use wallet_state::{
    Creation, Session,
    towers::{Delivery, Invitation, MAX_RESPONSE},
};

const PASSWORD: &str = "example phone test 55555";
const NOW: u64 = 1790000000;
const SERVER: &str = env!("CARGO_BIN_EXE_companion");
const EVENT: &str = "02c6047f9441ed7d6d3045406e95c07cd85c778e4b8cef3ca7abac09b95c709ee5";
const HARDWARE: &str = "0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798";
const TEST_NAME: &str = "mempoolhqx4isw62xs7abwphsq7ldayuidyx2v2oethdhhj6mlo2r6ad.onion";
struct Process(Child);
impl Drop for Process {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}
fn cmd(dir: &Path, verb: &str) -> Command {
    let mut c = Command::new(SERVER);
    c.arg(verb).arg("--data-dir").arg(dir);
    c
}
struct Fixture {
    data: tempfile::TempDir,
    admin: SocketAddr,
    public: SocketAddr,
}
impl Fixture {
    fn new() -> Self {
        let data = tempfile::tempdir().unwrap();
        assert!(cmd(data.path(), "init").output().unwrap().status.success());
        let public = TcpListener::bind("127.0.0.1:0").unwrap();
        let admin = TcpListener::bind("127.0.0.1:0").unwrap();
        Self {
            data,
            admin: admin.local_addr().unwrap(),
            public: public.local_addr().unwrap(),
        }
    }
    fn run(&self) -> Process {
        let mut child = Process(
            cmd(self.data.path(), "serve")
                .arg("--listen")
                .arg(self.public.to_string())
                .arg("--admin-listen")
                .arg(self.admin.to_string())
                .stdout(Stdio::null())
                .spawn()
                .unwrap(),
        );
        let start = Instant::now();
        while TcpStream::connect(self.public).is_err() || TcpStream::connect(self.admin).is_err() {
            assert!(
                start.elapsed() < Duration::from_secs(10) && child.0.try_wait().unwrap().is_none()
            );
            std::thread::sleep(Duration::from_millis(20));
        }
        child
    }
    fn admin(&self, action: &str, id: &str) -> Command {
        let mut c = cmd(self.data.path(), action);
        c.arg("--admin-listen")
            .arg(self.admin.to_string())
            .arg("--tenant-id")
            .arg(id);
        c
    }
    fn invite(&self, id: &str) -> Invitation {
        let out = self
            .admin("invite", id)
            .args([
                "--label",
                id,
                "--service",
                "clawback",
                "--event-pubkey",
                EVENT,
                "--onion",
                TEST_NAME,
            ])
            .output()
            .unwrap();
        assert!(out.status.success(), "operator invitation failed");
        Invitation::parse(&out.stdout).unwrap()
    }
    fn exchange(&self, wire: &[u8]) -> Vec<u8> {
        let mut socket = TcpStream::connect_timeout(&self.public, Duration::from_secs(3)).unwrap();
        socket
            // Keep the test client deadline above the service's five-second
            // I/O deadline. On a shared host, a slow scheduler must not make
            // both peers time out at the same instant and hide the response.
            .set_read_timeout(Some(Duration::from_secs(15)))
            .unwrap();
        socket
            .set_write_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        socket.write_all(wire).unwrap();
        socket.flush().unwrap();
        let mut body = vec![];
        let request_line = wire.split(|byte| *byte == b'\n').next().unwrap_or_default();
        socket
            .take(MAX_RESPONSE as u64 + 1)
            .read_to_end(&mut body)
            .unwrap_or_else(|error| {
                panic!(
                    "failed reading Companion response for {:?}: {error}",
                    String::from_utf8_lossy(request_line)
                )
            });
        assert!(body.len() <= MAX_RESPONSE);
        body
    }
    fn reply(&self, s: &mut Session, ticket: &str) -> wallet_state::Result<usize> {
        let job = Delivery::take(s.root(), ticket, NOW)?;
        assert_eq!(job.request.onion, TEST_NAME);
        let raw = self.exchange(&job.request.wire);
        job.deliver(s.root(), &raw)?;
        s.consume_towers(NOW)
    }
}

fn policy(link: &wallet_state::towers::Link) -> VaultConfig {
    // A public, unspendable fixture solely for structural policy and account
    // separation. Real signature verification is covered by the vault oracle.
    let tx = format!(
        "0200000001{}0000000000ffffffff012823000000000000015200000000",
        "11".repeat(32)
    );
    let txid = companion::transaction_id(&tx).unwrap();
    VaultConfig {
        network: Network::active(),
        id: "v1".into(),
        label: "private emergency".into(),
        authorization: AuthorizationPolicy::PhoneHardware,
        phone_pubkey_hex: link.auth_pubkey_hex.clone(),
        hardware_pubkey_hex: Some(HARDWARE.into()),
        server_pubkey_hex: link.server_pubkey_hex.clone(),
        cold_script_pubkey_hex: "52".into(),
        allowed_script_pubkeys_hex: vec!["51".into()],
        max_amount_sats: 10000,
        max_fee_sats: 2000,
        max_fee_rate_sat_vb: 30,
        max_cpfp_fee_sats: 1000,
        templates: vec![SpendTemplate {
            id: "emergency".into(),
            kind: SpendKind::CancelToCold,
            txid,
            raw_tx_hex: tx,
            psbt_hex: None,
            input_value_sats: 10_000,
            vsize: 61,
        }],
        script_policy: None,
        recovery_watch: None,
    }
}
#[test]
fn android_login_policy_isolation_persistence_and_revocation() {
    let server = Fixture::new();
    let daemon = server.run();
    let dir = tempfile::tempdir().unwrap();
    let mut wallet=Session::create(dir.path(),Creation::Software{
    words:"abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about",passphrase:""
 },PASSWORD).unwrap();
    for user in ["alpha", "bravo"] {
        let invite = server.invite(user);
        let ticket = wallet.join_tower(&invite, PASSWORD, NOW).unwrap();
        assert_eq!(server.reply(&mut wallet, &ticket).unwrap(), 1);
    }
    let a = wallet.book().towers[0].identity();
    let b = wallet.book().towers[1].identity();
    assert_ne!(
        wallet.tower(&a).unwrap().auth_pubkey_hex,
        wallet.tower(&b).unwrap().auth_pubkey_hex
    );
    let vault = policy(wallet.tower(&a).unwrap());
    assert!(wallet.register_vault(b, &vault, PASSWORD, NOW).is_err());
    let submit = wallet.register_vault(a, &vault, PASSWORD, NOW).unwrap();
    assert_eq!(server.reply(&mut wallet, &submit).unwrap(), 1);
    assert_eq!(wallet.tower(&a).unwrap().vault_count, 1);
    drop(daemon);
    drop(wallet);
    let _daemon = server.run();
    let mut wallet = Session::open(dir.path(), PASSWORD).unwrap();
    for (id, count) in [(a, 1), (b, 0)] {
        let ticket = wallet.refresh_tower(id, PASSWORD, NOW).unwrap();
        let job = Delivery::take(wallet.root(), &ticket, NOW).unwrap();
        let reply = server.exchange(&job.request.wire);
        assert!(reply.starts_with(b"HTTP/1.1 200 "));
        let replay = server.exchange(&job.request.wire);
        assert!(!replay.starts_with(b"HTTP/1.1 200 "));
        job.deliver(wallet.root(), &reply).unwrap();
        assert_eq!(wallet.consume_towers(NOW).unwrap(), 1);
        assert_eq!(wallet.tower(&id).unwrap().vault_count, count);
    }
    assert!(
        server
            .admin("revoke", "alpha")
            .output()
            .unwrap()
            .status
            .success()
    );
    let denied = wallet.refresh_tower(a, PASSWORD, NOW).unwrap();
    assert!(server.reply(&mut wallet, &denied).is_err());
    let still_ok = wallet.refresh_tower(b, PASSWORD, NOW).unwrap();
    assert_eq!(server.reply(&mut wallet, &still_ok).unwrap(), 1);
}
