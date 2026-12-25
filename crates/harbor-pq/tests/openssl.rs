//! External interoperability oracle only. No FFI, no public network, no
//! real credentials. The only child processes are the local OpenSSL CLI.
#![forbid(unsafe_code)]
use harbor_pq::{GROUP, proof, required_provider};
use rustls::{
    ClientConfig, ClientConnection, RootCertStore, ServerConfig, ServerConnection, StreamOwned,
    pki_types::{CertificateDer, PrivatePkcs8KeyDer, ServerName, pem::PemObject},
};
use std::{
    fs,
    io::{Read, Write},
    net::{TcpListener, TcpStream},
    path::Path,
    process::{Child, Command, Stdio},
    sync::Arc,
    thread,
    time::{Duration, Instant},
};
use tempfile::TempDir;

fn openssl(dir: &Path, args: &[&str]) {
    let out = Command::new("openssl")
        .args(args)
        .current_dir(dir)
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{args:?}: {}",
        String::from_utf8_lossy(&out.stderr)
    );
}
struct Guard(Child);
impl Drop for Guard {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}
fn peer(dir: &Path, args: &[&str]) -> Guard {
    Guard(
        Command::new("openssl")
            .args(args)
            .current_dir(dir)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap(),
    )
}
fn identity() -> TempDir {
    let d = tempfile::tempdir().unwrap();
    fs::write(d.path().join("test.ext"),"basicConstraints=critical,CA:FALSE\nsubjectAltName=DNS:localhost\nkeyUsage=critical,digitalSignature\nextendedKeyUsage=serverAuth\n").unwrap();
    openssl(
        d.path(),
        &[
            "req",
            "-x509",
            "-newkey",
            "ed25519",
            "-noenc",
            "-subj",
            "/CN=Harbor ephemeral QA CA",
            "-keyout",
            "ca.key",
            "-out",
            "ca.pem",
            "-days",
            "1",
            "-addext",
            "basicConstraints=critical,CA:TRUE",
        ],
    );
    openssl(
        d.path(),
        &[
            "req",
            "-new",
            "-newkey",
            "ed25519",
            "-noenc",
            "-subj",
            "/CN=localhost",
            "-keyout",
            "local.key",
            "-out",
            "cert.csr",
        ],
    );
    openssl(
        d.path(),
        &[
            "x509",
            "-req",
            "-in",
            "cert.csr",
            "-CA",
            "ca.pem",
            "-CAkey",
            "ca.key",
            "-days",
            "1",
            "-set_serial",
            "2",
            "-out",
            "cert.pem",
            "-extfile",
            "test.ext",
        ],
    );
    d
}
fn socket(tcp: TcpStream) -> TcpStream {
    let d = Some(Duration::from_secs(6));
    tcp.set_read_timeout(d).unwrap();
    tcp.set_write_timeout(d).unwrap();
    tcp
}

#[test]
#[ignore = "Requires OpenSSL 3.5+ with X25519MLKEM768"]
fn hybrid_client_and_classical_only_server_rejection() {
    let d = identity();
    let mut roots = RootCertStore::empty();
    roots
        .add(CertificateDer::from_pem_file(d.path().join("ca.pem")).unwrap())
        .unwrap();
    let cfg = Arc::new(
        ClientConfig::builder_with_provider(required_provider().into())
            .with_protocol_versions(&[&rustls::version::TLS13])
            .unwrap()
            .with_root_certificates(roots)
            .with_no_client_auth(),
    );
    for group in ["X25519MLKEM768", "X25519"] {
        let address = TcpListener::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap();
        let mut _server = peer(
            d.path(),
            &[
                "s_server",
                "-accept",
                &address.to_string(),
                "-naccept",
                "1",
                "-rev",
                "-quiet",
                "-cert",
                "cert.pem",
                "-key",
                "local.key",
                "-tls1_3",
                "-groups",
                group,
            ],
        );
        let until = Instant::now() + Duration::from_secs(5);
        let mut tcp = loop {
            if let Ok(tcp) = TcpStream::connect(address) {
                break socket(tcp);
            }
            assert!(Instant::now() < until, "s_server did not start");
            thread::sleep(Duration::from_millis(20));
        };
        let mut conn =
            ClientConnection::new(cfg.clone(), ServerName::try_from("localhost").unwrap()).unwrap();
        let handshake = conn.complete_io(&mut tcp);
        if group == "X25519" {
            assert!(handshake.is_err());
            assert!(conn.is_handshaking());
            continue;
        }
        handshake.unwrap();
        assert_eq!(conn.negotiated_key_exchange_group().unwrap().name(), GROUP);
        let mut tls = StreamOwned::new(conn, tcp);
        tls.write_all(b"Harbor\n").unwrap();
        tls.flush().unwrap();
        let mut answer = [0; 7];
        tls.read_exact(&mut answer).unwrap();
        assert_eq!(&answer, b"robraH\n");
    }
}

#[test]
#[ignore = "Requires OpenSSL 3.5+ with X25519MLKEM768"]
fn hybrid_server() {
    let dir = identity();
    let cert = CertificateDer::from_pem_file(dir.path().join("cert.pem")).unwrap();
    let key = PrivatePkcs8KeyDer::from_pem_file(dir.path().join("local.key")).unwrap();
    let cfg = ServerConfig::builder_with_provider(required_provider().into())
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(vec![cert], key.into())
        .unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    listener.set_nonblocking(true).unwrap();
    let mut client = peer(
        dir.path(),
        &[
            "s_client",
            "-connect",
            &listener.local_addr().unwrap().to_string(),
            "-verify_return_error",
            "-verify_hostname",
            "localhost",
            "-CAfile",
            "ca.pem",
            "-tls1_3",
            "-groups",
            "X25519MLKEM768",
            "-quiet",
        ],
    );
    let until = Instant::now() + Duration::from_secs(6);
    let mut tcp = loop {
        if let Ok((tcp, _)) = listener.accept() {
            tcp.set_nonblocking(false).unwrap();
            break socket(tcp);
        }
        assert!(Instant::now() < until, "s_client did not start");
        thread::sleep(Duration::from_millis(20));
    };
    let mut conn = ServerConnection::new(cfg.into()).unwrap();
    conn.complete_io(&mut tcp).unwrap();
    assert_eq!(conn.negotiated_key_exchange_group().unwrap().name(), GROUP);
    client
        .0
        .stdin
        .as_mut()
        .unwrap()
        .write_all(b"phone\n")
        .unwrap();
    let mut tls = StreamOwned::new(conn, tcp);
    let mut request = [0; 6];
    tls.read_exact(&mut request).unwrap();
    assert_eq!(&request, b"phone\n");
    tls.write_all(b"tower\n").unwrap();
    tls.conn.send_close_notify();
    tls.flush().unwrap();
    drop(tls);
    while client.0.try_wait().unwrap().is_none() {
        assert!(Instant::now() < until, "s_client did not exit");
        thread::sleep(Duration::from_millis(20));
    }
    let mut response = Vec::new();
    client
        .0
        .stdout
        .take()
        .unwrap()
        .read_to_end(&mut response)
        .unwrap();
    assert_eq!(response, b"tower\n");
}

#[test]
#[ignore = "Requires OpenSSL 3.5+ with ML-DSA"]
fn channel_proof_in_both_directions() {
    use ml_dsa::{
        MlDsa65, VerifyingKey,
        pkcs8::{DecodePublicKey, EncodePublicKey},
    };
    use sha2::{Digest, Sha384};
    let dir = tempfile::tempdir().unwrap();
    let d = dir.path();
    let exporter = [42; 48];
    let id = proof::Identity::from_seed(&[33; 32]);
    let raw = id.sign(&exporter).unwrap();
    let (pk, sig) = raw.split_at(proof::PUBLIC);
    let key = VerifyingKey::<MlDsa65>::decode(pk.try_into().unwrap());
    fs::write(
        d.join("vk.der"),
        key.to_public_key_der().unwrap().as_bytes(),
    )
    .unwrap();
    fs::write(d.join("sig"), sig).unwrap();
    fs::write(d.join("exporter"), exporter).unwrap();
    let ctx = "context-string:Harbor broker server / TLS exporter / v2";
    openssl(
        d,
        &[
            "pkeyutl", "-verify", "-pubin", "-inkey", "vk.der", "-keyform", "DER", "-rawin", "-in",
            "exporter", "-sigfile", "sig", "-pkeyopt", ctx,
        ],
    );
    openssl(
        d,
        &["genpkey", "-algorithm", "ML-DSA-65", "-out", "dsa.key"],
    );
    openssl(
        d,
        &[
            "pkey", "-in", "dsa.key", "-pubout", "-outform", "DER", "-out", "dsa.der",
        ],
    );
    openssl(
        d,
        &[
            "pkeyutl", "-sign", "-inkey", "dsa.key", "-rawin", "-in", "exporter", "-out",
            "dsa.sig", "-pkeyopt", ctx,
        ],
    );
    let key = VerifyingKey::<MlDsa65>::from_public_key_der(&fs::read(d.join("dsa.der")).unwrap())
        .unwrap();
    let mut proof = key.encode().to_vec();
    let pin = Sha384::digest(&proof).into();
    proof.extend(fs::read(d.join("dsa.sig")).unwrap());
    proof::verify(&pin, &exporter, &proof).unwrap();
    assert!(proof::verify(&pin, &[40; 48], &proof).is_err());
}
