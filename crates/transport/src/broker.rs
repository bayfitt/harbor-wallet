//! App-scoped single-hub control and delivery. No VPN client, TUN device,
//! system DNS, system route or root access. A route only supplies a stream.
//! All routes carry an identical authenticated, hybrid TLS 1.3 session.
use crate::{Gate, Role, Router, mesh, wait};
pub use harbor_control::{Access, Member, Mode, Pins, Routes, Tower};
use harbor_pq::proof::{self, Export};
use rustls::pki_types::ServerName;
use std::{io, net::Ipv4Addr, time::Duration};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio_rustls::{TlsConnector, client::TlsStream};

mod bitcoin;
pub use bitcoin::bitcoin_dial;
mod lan;
mod mini;
mod reader;
pub use reader::Reader;
#[cfg(feature = "onion-host")]
mod server;
#[cfg(feature = "onion-host")]
pub use server::{Hub, prepare_routes};

const SERVICE: &[u8] = b"harbor-app/2";
const CLEAR: &[u8] = b"harbor-app-net/2";
const I2P: &[u8] = b"harbor-app-i2p/2";
const MAX: usize = 512_000 + 4096;
const TIMEOUT: Duration = Duration::from_secs(45);

fn denied() -> io::Error {
    io::Error::new(
        io::ErrorKind::PermissionDenied,
        "Private app authentication failed",
    )
}
fn malformed() -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, "Invalid app request or reply")
}

pub fn role(kind: Tower) -> Role {
    match kind {
        Tower::Recovery => Role::Recovery,
        Tower::Clawback => Role::Cancellation,
    }
}
pub fn port(kind: Tower) -> u16 {
    mesh::local_port(role(kind)).expect("fixed tower role") + 10_000
}
pub fn public_port(kind: Tower) -> u16 {
    port(kind) + 20_000
}
fn context(kind: Tower, protocol: &[u8]) -> Vec<u8> {
    [
        b"Harbor/2/".as_slice(),
        harbor_net::GENESIS.as_bytes(),
        b"/",
        kind.name().as_bytes(),
        b"/",
        protocol,
    ]
    .concat()
}
fn check(access: &Access) -> io::Result<()> {
    access.validate()?;
    access
        .member
        .onion
        .parse::<tor_hscrypto::pk::HsId>()
        .map_err(|_| denied())?;
    Ok(())
}

/// The TLS CertificateVerify proves possession of the pinned Ed25519 key.
/// The additional ML-DSA-65 proof signs this exact connection's exporter.
/// Send no account number, credential, hostname or request before both pass.
async fn establish<S: AsyncRead + AsyncWrite + Unpin>(
    stream: S,
    pins: &Pins,
    kind: Tower,
    protocol: &[u8],
) -> io::Result<(TlsStream<S>, Export)> {
    pins.validate()?;
    let cfg = mesh::pinned_client(pins.ed()?, protocol)?;
    let name = ServerName::IpAddress(Ipv4Addr::new(100, 64, 0, 1).into());
    let mut tls = TlsConnector::from(cfg)
        .connect(name, stream)
        .await
        .map_err(|_| denied())?;
    let (_, client) = tls.get_ref();
    if client.alpn_protocol() != Some(protocol)
        || client.negotiated_key_exchange_group().map(|g| g.name()) != Some(harbor_pq::GROUP)
    {
        return Err(denied());
    }
    let ctx = context(kind, protocol);
    let exporter = client
        .export_keying_material([0u8; 48], proof::EXPORTER, Some(&ctx))
        .map_err(|_| denied())?;
    let mut raw = vec![0u8; proof::SIZE];
    tls.read_exact(&mut raw).await?;
    proof::verify(&pins.pq()?, &exporter, &raw)?;
    Ok((tls, exporter))
}

async fn authenticate<S: AsyncRead + AsyncWrite + Unpin>(
    stream: S,
    access: &Access,
    protocol: &[u8],
) -> io::Result<TlsStream<S>> {
    check(access)?;
    let (mut tls, exporter) = establish(stream, &access.pins, access.member.role, protocol).await?;
    let mut tag = [0u8; 49];
    tag[0] = access.member.slot;
    tag[1..].copy_from_slice(&access.authenticate(false, &exporter)?);
    tls.write_all(&tag).await?;
    tls.flush().await?;
    let mut ack: Export = [0; 48];
    tls.read_exact(&mut ack).await?;
    access.verify(true, &exporter, &ack).map_err(|_| denied())?;
    Ok(tls)
}

async fn exchange<S: AsyncRead + AsyncWrite + Unpin>(
    stream: S,
    access: &Access,
    gate: &Gate,
    request: &[u8],
) -> io::Result<Vec<u8>> {
    gate.check()?;
    check_request(&access.member, request)?;
    let mut tls = authenticate(stream, access, SERVICE).await?;
    gate.check()?;
    send_frame(&mut tls, gate, request, true).await
}
async fn send_frame<S: AsyncRead + AsyncWrite + Unpin>(
    tls: &mut S,
    gate: &Gate,
    request: &[u8],
    count_payload: bool,
) -> io::Result<Vec<u8>> {
    gate.check()?;
    // From this point on *no* transport failure is retryable. The peer may
    // already have executed the request even if its receipt never arrives.
    tls.write_u32(request.len() as u32).await?;
    tls.write_all(request).await?;
    tls.flush().await?;
    if count_payload {
        gate.add(false, request.len());
    }
    let n = tls.read_u32().await? as usize;
    if !(1..=MAX).contains(&n) {
        return Err(malformed());
    }
    let mut response = vec![0; n];
    tls.read_exact(&mut response).await?;
    if count_payload {
        gate.add(true, n);
    }
    gate.check()?;
    Ok(response)
}

/// Restrict the proxy to a single signed request for its assigned tenant.
/// The companion independently parses it, verifies enrollment or the nonce
/// and signature, and applies the actual authorization policy.
fn check_request(member: &Member, request: &[u8]) -> io::Result<()> {
    if request.len() > MAX {
        return Err(malformed());
    }
    if request.starts_with(harbor_control::archive::MAGIC) {
        harbor_control::archive::Query::decode(request)?;
        return Ok(());
    }
    let mut fields = [httparse::EMPTY_HEADER; 12];
    let mut http = httparse::Request::new(&mut fields);
    let start = match http.parse(request).map_err(|_| malformed())? {
        httparse::Status::Complete(n) if n <= 4096 && http.version == Some(1) => n,
        _ => return Err(malformed()),
    };
    let body = &request[start..];
    let mut host = None;
    let mut tenant = None;
    let mut length = None;
    for field in http.headers.iter() {
        match field.name.to_ascii_lowercase().as_str() {
            "host" if host.is_none() => host = Some(field.value),
            "x-companion-tenant" if tenant.is_none() => tenant = Some(field.value),
            "content-length" if length.is_none() => length = Some(field.value),
            "connection" if field.value == b"close" => (),
            "x-companion-nonce" | "x-companion-signature" | "content-type" => (),
            _ => return Err(malformed()),
        }
    }
    if host != Some(member.onion.as_bytes()) || length != Some(body.len().to_string().as_bytes()) {
        return Err(denied());
    }
    match (http.method, http.path) {
        (Some("POST"), Some("/v1/enroll")) if tenant.is_none() => {
            #[derive(serde::Deserialize)]
            struct Enrollment {
                tenant_id: String,
            }
            let info: Enrollment = serde_json::from_slice(body).map_err(|_| malformed())?;
            if info.tenant_id != member.tenant {
                return Err(denied());
            }
        }
        (
            Some("GET"),
            Some("/v1/tenant/status" | "/v1/vaults" | "/v1/permissions" | "/v1/peers"),
        )
        | (
            Some("POST"),
            Some(
                "/v1/vaults"
                | "/v1/challenge"
                | "/v1/authorize"
                | "/v1/events"
                | "/v1/cpfp-budget"
                | "/v1/peers/invite"
                | "/v1/peers/permissions"
                | "/v1/peers/revoke",
            ),
        ) if tenant == Some(member.tenant.as_bytes()) => (),
        _ => return Err(denied()),
    }
    Ok(())
}

impl Router {
    #[cfg(feature = "onion-host")]
    pub(crate) fn probe_app(&mut self, kind: Tower, host: &str, pins: &Pins) -> io::Result<()> {
        let stream = self.dial(role(kind), host, 443)?;
        wait(&self.runtime, &self.gate, TIMEOUT, async {
            let _ = establish(stream.raw, pins, kind, SERVICE).await?;
            Ok(())
        })
    }

    /// Tor hides the source address; the additional hybrid authentication
    /// is end-to-end even through the onion proxy. No clear HTTP fallback.
    pub fn app_onion(&mut self, access: &Access, request: &[u8]) -> io::Result<Vec<u8>> {
        check(access)?;
        self.gate.check()?;
        check_request(&access.member, request)?;
        let stream = self.dial(role(access.member.role), &access.member.onion, 443)?;
        wait(
            &self.runtime,
            &self.gate,
            TIMEOUT,
            exchange(stream.raw, access, &self.gate, request),
        )
    }
}

/// Returning None indicates that no request was sent. Treat every error
/// after an authenticated connection as terminal to prevent silent replay.
pub fn try_local(
    access: &Access,
    mode: Mode,
    gate: &Gate,
    request: &[u8],
) -> io::Result<Option<(Vec<u8>, &'static str)>> {
    use std::sync::atomic::Ordering;
    gate.check()?;
    check(access)?;
    check_request(&access.member, request)?;
    if !mode.allows_onion_fallback() {
        let reader = Reader::local(access, mode, gate)?.ok_or_else(denied)?;
        let route = reader.route;
        return reader.request(request).map(|bytes| Some((bytes, route)));
    }
    if mode == Mode::Tor || !gate.0.local_wifi.load(Ordering::Acquire) || access.lan.is_none() {
        return Ok(None);
    }
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?;
    let address = (access.lan.ok_or_else(denied)?, port(access.member.role)).into();
    wait(
        &rt,
        gate,
        TIMEOUT + Duration::from_secs(15),
        lan::connect(access, mode, gate, request, address),
    )
}
