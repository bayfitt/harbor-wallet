//! A paired tower may use a numeric IP on an existing Tailscale interface.
//! WireGuard and DERP are selected by the OS VPN. IP classification alone is
//! never proof of identity. Require a pinned TLS 1.3 raw key (RFC 7250) even
//! on the private network. All enrollment and response checks still apply.
use crate::{Gate, Role};
use ed25519_dalek::{VerifyingKey, pkcs8::EncodePublicKey};
use rustls::{
    ClientConfig, ClientConnection, DigitallySignedStruct, Error as TlsError, SignatureScheme,
    StreamOwned,
    client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier},
    pki_types::{CertificateDer, ServerName, SubjectPublicKeyInfoDer, UnixTime},
};
use std::{
    io::{self, ErrorKind, Read, Write},
    net::{IpAddr, SocketAddr, TcpStream},
    sync::Arc,
    time::{Duration, Instant},
};
use tor_hscrypto::pk::HsId;

#[cfg(feature = "onion-host")]
mod gateway;
#[cfg(feature = "onion-host")]
pub(crate) use gateway::pinned_server;
#[cfg(feature = "onion-host")]
pub use gateway::{create_key, probe_gateway, read_card, run_gateway};

const PROTOCOL: &[u8] = b"harbor-private/1";
const LIMIT: usize = 512_000 + 4096;
const DIAL: Duration = Duration::from_secs(8);
const EXCHANGE: Duration = Duration::from_secs(22);
fn invalid() -> io::Error {
    io::Error::new(
        ErrorKind::InvalidInput,
        "Invalid or mismatched private tower route",
    )
}
fn security() -> io::Error {
    io::Error::new(
        ErrorKind::PermissionDenied,
        "Private route authentication failed",
    )
}
fn tls_error<T>(_: T) -> io::Error {
    security()
}

/// Host and client share a profile-dependent port table. There is no way
/// for a client to supply a port, admin address, proxy, or DNS name.
pub fn local_port(role: Role) -> io::Result<u16> {
    use harbor_net::Profile;
    let offset = match harbor_net::ACTIVE {
        Profile::Testnet4 => 0,
        Profile::Mainnet => 100,
        Profile::Signet => 200,
        Profile::Regtest => 300,
    };
    Ok(offset
        + match role {
            Role::Recovery => 8787,
            Role::Cancellation => 8797,
            Role::JadePin => 8807,
            Role::Accumulator => 8817,
            _ => return Err(invalid()),
        })
}
fn label(role: Role) -> io::Result<&'static str> {
    match role {
        Role::Recovery => Ok("recovery"),
        Role::Cancellation => Ok("clawback"),
        _ => Err(invalid()),
    }
}
fn private_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            let n = u32::from(v4);
            (n >> 22 == u32::from_be_bytes([100, 64, 0, 0]) >> 22)
                && !matches!(
                    v4.octets(),
                    [100, 64, 0, 0] | [100, 127, 255, 255] | [100, 100, 100, 100]
                )
        }
        IpAddr::V6(v6) => {
            v6.octets()[..6] == [0xfd, 0x7a, 0x11, 0x5c, 0xa1, 0xe0]
                && v6.segments()[3..] != [0, 0, 0, 0, 0]
                && v6.segments()[3..] != [0, 0, 0, 0, 0x53]
        }
    }
}
fn check_onion(name: &str) -> io::Result<()> {
    if name.len() != 62
        || !name.is_ascii()
        || name != name.to_ascii_lowercase()
        || name.parse::<HsId>().is_err()
    {
        Err(invalid())
    } else {
        Ok(())
    }
}

/// The private routing card is exported separately from the invitation.
/// Import requires a pre-existing tower, matching role, onion and network.
#[derive(Clone, PartialEq, Eq)]
pub struct Route {
    role: Role,
    onion: String,
    address: SocketAddr,
    public: [u8; 32],
}
impl Route {
    fn new(role: Role, onion: &str, ip: IpAddr, public: [u8; 32]) -> io::Result<Self> {
        label(role)?;
        check_onion(onion)?;
        let key = VerifyingKey::from_bytes(&public).map_err(|_| invalid())?;
        if !private_ip(ip) || key.is_weak() {
            return Err(invalid());
        }
        Ok(Self {
            role,
            onion: onion.to_owned(),
            address: SocketAddr::new(ip, local_port(role)? + 10_000),
            public,
        })
    }
    pub fn parse(card: &str, role: Role, onion: &str) -> io::Result<Self> {
        if card.len() > 384 || !card.is_ascii() {
            return Err(invalid());
        }
        let fields: Vec<_> = card.split('/').collect();
        let ["harbor-mesh-1", network, service, host, ip, pin] = fields.as_slice() else {
            return Err(invalid());
        };
        if *network != harbor_net::NAME || *service != label(role)? || *host != onion {
            return Err(invalid());
        }
        let mut public = [0; 32];
        hex::decode_to_slice(pin, &mut public).map_err(|_| invalid())?;
        let value = Self::new(role, onion, ip.parse().map_err(|_| invalid())?, public)?;
        if value.card() != card {
            return Err(invalid());
        }
        Ok(value)
    }
    pub fn card(&self) -> String {
        format!(
            "harbor-mesh-1/{}/{}/{}/{}/{}",
            harbor_net::NAME,
            label(self.role).expect("validated tower role"),
            self.onion,
            self.address.ip(),
            self.pin()
        )
    }
    pub fn pin(&self) -> String {
        hex::encode(self.public)
    }
    pub fn address(&self) -> SocketAddr {
        self.address
    }
    fn binding(&self) -> Vec<u8> {
        format!(
            "harbor/1/{}/{}/{}",
            harbor_net::GENESIS,
            label(self.role).expect("validated tower role"),
            self.onion
        )
        .into_bytes()
    }
}

// Only the exact pinned Ed25519 SPKI is accepted. Rustls still verifies
// CertificateVerify over the transcript and the Finished message.
struct Pin(Vec<u8>);
impl std::fmt::Debug for Pin {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Pin(..)")
    }
}
impl ServerCertVerifier for Pin {
    fn verify_server_cert(
        &self,
        cert: &CertificateDer<'_>,
        others: &[CertificateDer<'_>],
        _server: &ServerName<'_>,
        ocsp: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, TlsError> {
        if others.is_empty() && ocsp.is_empty() && self.0 == cert.as_ref() {
            Ok(ServerCertVerified::assertion())
        } else {
            Err(TlsError::InvalidCertificate(
                rustls::CertificateError::ApplicationVerificationFailure,
            ))
        }
    }
    fn verify_tls12_signature(
        &self,
        _: &[u8],
        _: &CertificateDer<'_>,
        _: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, TlsError> {
        Err(TlsError::General("TLS 1.3 required".into()))
    }
    fn verify_tls13_signature(
        &self,
        msg: &[u8],
        cert: &CertificateDer<'_>,
        sig: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, TlsError> {
        if self.0 != cert.as_ref() || sig.scheme != SignatureScheme::ED25519 {
            return Err(TlsError::InvalidCertificate(
                rustls::CertificateError::BadSignature,
            ));
        }
        rustls::crypto::verify_tls13_signature_with_raw_key(
            msg,
            &SubjectPublicKeyInfoDer::from(cert.as_ref()),
            sig,
            &harbor_pq::required_provider().signature_verification_algorithms,
        )
    }
    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        vec![SignatureScheme::ED25519]
    }
    fn requires_raw_public_keys(&self) -> bool {
        true
    }
}

struct Timed<'a> {
    stream: TcpStream,
    deadline: Instant,
    gate: Option<&'a Gate>,
}
impl<'a> Timed<'a> {
    fn new(stream: TcpStream, gate: Option<&'a Gate>) -> Self {
        Self {
            stream,
            deadline: Instant::now() + EXCHANGE,
            gate,
        }
    }
    fn left(&self) -> io::Result<Duration> {
        if let Some(g) = self.gate {
            g.check()?;
        }
        self.deadline
            .checked_duration_since(Instant::now())
            .filter(|t| !t.is_zero())
            .ok_or_else(|| io::Error::new(ErrorKind::TimedOut, "Private exchange timed out"))
    }
}
impl Read for Timed<'_> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        self.stream.set_read_timeout(Some(self.left()?))?;
        self.stream.read(buf)
    }
}
impl Write for Timed<'_> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.stream.set_write_timeout(Some(self.left()?))?;
        self.stream.write(buf)
    }
    fn flush(&mut self) -> io::Result<()> {
        self.left()?;
        self.stream.flush()
    }
}

pub(crate) fn pinned_client(public: [u8; 32], alpn: &[u8]) -> io::Result<Arc<ClientConfig>> {
    let key = VerifyingKey::from_bytes(&public).map_err(tls_error)?;
    if key.is_weak() {
        return Err(security());
    }
    let spki = key
        .to_public_key_der()
        .map_err(tls_error)?
        .as_bytes()
        .to_vec();
    let mut cfg = ClientConfig::builder_with_provider(Arc::new(harbor_pq::required_provider()))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(tls_error)?
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(Pin(spki)))
        .with_no_client_auth();
    cfg.enable_sni = false;
    cfg.alpn_protocols = vec![alpn.to_vec()];
    cfg.resumption = rustls::client::Resumption::disabled();
    Ok(Arc::new(cfg))
}
fn exchange(stream: TcpStream, route: &Route, gate: &Gate, request: &[u8]) -> io::Result<Vec<u8>> {
    if request.is_empty() || request.len() > LIMIT {
        return Err(invalid());
    }
    gate.check()?;
    let mut conn = ClientConnection::new(
        pinned_client(route.public, PROTOCOL)?,
        ServerName::IpAddress(route.address.ip().into()),
    )
    .map_err(tls_error)?;
    let mut socket = Timed::new(stream, Some(gate));
    while conn.is_handshaking() {
        conn.complete_io(&mut socket).map_err(tls_error)?;
    }
    if conn.alpn_protocol() != Some(PROTOCOL) {
        return Err(security());
    }
    gate.check()?;
    let mut secure = StreamOwned::new(conn, socket);
    // Keep the onion and chain out of the cleartext ClientHello. Bind the
    // encrypted channel to this specific backend before sending any ticket.
    let expected = route.binding();
    let mut binding = vec![0u8; expected.len()];
    secure.read_exact(&mut binding).map_err(tls_error)?;
    if binding != expected {
        return Err(security());
    }
    gate.check()?;
    secure.write_all(&(request.len() as u32).to_be_bytes())?;
    secure.write_all(request)?;
    secure.flush()?;
    gate.add(false, request.len());
    let mut response = Vec::new();
    secure.take((LIMIT + 1) as u64).read_to_end(&mut response)?;
    gate.add(true, response.len());
    gate.check()?;
    if response.is_empty() || response.len() > LIMIT {
        return Err(invalid());
    }
    Ok(response)
}

/// Either we have never sent application data, or we return a terminal
/// result. A failed handshake, write or receipt must never cause replay.
fn try_private(
    route: &Route,
    gate: &Gate,
    request: &[u8],
    dial: impl FnOnce(SocketAddr) -> io::Result<TcpStream>,
) -> io::Result<Option<Vec<u8>>> {
    gate.check()?;
    if !gate.0.vpn.load(std::sync::atomic::Ordering::Acquire) {
        return Ok(None);
    }
    match dial(route.address) {
        Ok(stream) => exchange(stream, route, gate, request).map(Some),
        Err(err)
            if matches!(
                err.kind(),
                ErrorKind::NetworkUnreachable
                    | ErrorKind::HostUnreachable
                    | ErrorKind::ConnectionRefused
                    | ErrorKind::TimedOut
                    | ErrorKind::AddrNotAvailable
                    | ErrorKind::NetworkDown
                    | ErrorKind::WouldBlock
            ) =>
        {
            gate.check()?;
            Ok(None)
        }
        Err(err) => Err(err),
    }
}

/// Ok(None) allows the caller to make its first and only attempt over Arti.
pub fn deliver_private(route: &Route, gate: &Gate, request: &[u8]) -> io::Result<Option<Vec<u8>>> {
    try_private(route, gate, request, |addr| {
        TcpStream::connect_timeout(&addr, DIAL)
    })
}
