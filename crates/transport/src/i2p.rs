//! Only used after explicit I2P selection. Cold bootstrap contacts a small
//! set of public HTTPS reseeders. They can see the source IP. No destination,
//! account, address or other wallet data ever goes to a reseeder or DNS.
use super::{Gate, http};
use harbor_i2p::{
    Identity, Node,
    reseed::{MAX, Seeds},
};
use rustls::{ClientConfig, RootCertStore, pki_types::ServerName};
use std::{
    io,
    sync::{Arc, Mutex},
    time::{Duration, SystemTime, UNIX_EPOCH},
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpStream, lookup_host},
    time::timeout,
};
use tokio_rustls::TlsConnector;

const SITES: [&str; 7] = [
    "reseed.stormycloud.org",
    "www2.mk16.de",
    "reseed-pl.i2pd.xyz",
    "reseed.diva.exchange",
    "i2p.novg.net",
    "reseed.onion.im",
    "reseed2.i2p.net",
];
const LIMIT: u64 = MAX as u64 + 32768;
pub(crate) const START: Duration = Duration::from_secs(615);
fn unavailable() -> io::Error {
    io::Error::new(io::ErrorKind::NotConnected, "I2P bootstrapping unavailable")
}

async fn fetch(host: &'static str, gate: Option<&Gate>) -> io::Result<Vec<u8>> {
    let root = RootCertStore::from_iter(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    let mut tls = ClientConfig::builder_with_provider(Arc::new(harbor_pq::compatible_provider()))
        .with_safe_default_protocol_versions()
        .map_err(|_| unavailable())?
        .with_root_certificates(root)
        .with_no_client_auth();
    tls.alpn_protocols = vec![b"http/1.1".to_vec()];
    let address = lookup_host((host, 443))
        .await?
        .find(|a| matches!(a.ip(),std::net::IpAddr::V4(ip) if harbor_control::public_v4(ip)))
        .ok_or_else(unavailable)?;
    if let Some(g) = gate {
        g.check()?;
    }
    let stream = TcpStream::connect(address).await?;
    let mut stream = TlsConnector::from(Arc::new(tls))
        .connect(
            ServerName::try_from(host).map_err(|_| unavailable())?,
            stream,
        )
        .await?;
    if let Some(g) = gate {
        g.check()?;
    }
    let req = format!(
        "GET /i2pseeds.su3 HTTP/1.1\r\nHost: {host}\r\nUser-Agent: Wget/1.11.4\r\nAccept-Encoding: identity\r\nConnection: close\r\n\r\n"
    );
    stream.write_all(req.as_bytes()).await?;
    if let Some(g) = gate {
        g.add(false, req.len());
    }
    let mut buf = Vec::new();
    let mut scratch = [0; 8192];
    while buf.len() as u64 <= LIMIT {
        if let Some(g) = gate {
            g.check()?;
        }
        match stream.read(&mut scratch).await {
            Ok(0) => break,
            Ok(n) => {
                if let Some(g) = gate {
                    g.add(true, n);
                }
                buf.extend_from_slice(&scratch[..n]);
            }
            Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => break,
            Err(e) => return Err(e),
        }
    }
    if buf.len() as u64 > LIMIT {
        return Err(unavailable());
    }
    // EOF truncation also fails the independent RSA signature/length check.
    http::read_body(io::Cursor::new(buf), MAX)
}

// Only the original public signed blobs are cached. New routers verify them
// again on every use and never share destinations, leases or session keys.
static CACHE: Mutex<Option<(u64, Vec<Vec<u8>>)>> = Mutex::new(None);
async fn seeds(gate: Option<&Gate>) -> io::Result<Seeds> {
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| unavailable())?
        .as_secs();
    let mut seeds = Seeds::default();
    let cached = CACHE.lock().map_err(|_| unavailable())?.clone();
    if let Some((when, docs)) = cached
        && now >= when
        && now - when < 1800
    {
        for doc in docs {
            let _ = seeds.add(&doc, now);
        }
        if seeds.signers() >= 2 && seeds.len() >= 60 {
            return Ok(seeds);
        }
        seeds = Seeds::default();
    }
    let mut keep = vec![];
    let mut offset = [0u8];
    getrandom::fill(&mut offset).map_err(|_| unavailable())?;
    for i in 0..SITES.len() {
        if let Some(g) = gate {
            g.check()?;
        }
        let host = SITES[(offset[0] as usize + i) % SITES.len()];
        let Ok(Ok(raw)) = timeout(Duration::from_secs(9), fetch(host, gate)).await else {
            continue;
        };
        if seeds.add(&raw, now).is_ok_and(|n| n != 0) {
            keep.push(raw);
        }
        if seeds.len() >= 180 && seeds.signers() >= 3 {
            break;
        }
    }
    if seeds.signers() < 2 || seeds.len() < 60 {
        return Err(unavailable());
    }
    *CACHE.lock().map_err(|_| unavailable())? = Some((now, keep));
    Ok(seeds)
}
pub(crate) async fn client(gate: &Gate, host: &str) -> io::Result<(Node, tokio::io::DuplexStream)> {
    if !harbor_i2p::valid_host(host) {
        return Err(unavailable());
    }
    let node = client_router(gate).await?;
    let stream = node.connect(host).await?;
    Ok((node, stream))
}
pub(crate) async fn client_router(gate: &Gate) -> io::Result<Node> {
    gate.check()?;
    let g = gate.clone();
    let meter = Arc::new(move |rx, tx| {
        if rx != 0 {
            g.add(true, rx);
        }
        if tx != 0 {
            g.add(false, tx);
        }
        g.check().is_ok()
    });
    Node::start(seeds(Some(gate)).await?, Identity::Client, meter).await
}
#[cfg(feature = "onion-host")]
pub(crate) async fn service(secret: Option<zeroize::Zeroizing<String>>) -> io::Result<Node> {
    Node::start(
        seeds(None).await?,
        Identity::Service(secret),
        Arc::new(|_, _| true),
    )
    .await
}

#[cfg(test)]
mod tests {
    use super::*;
    #[tokio::test]
    #[ignore = "uses public HTTPS reseeders, no wallet data"]
    async fn live_signed_bootstrap() {
        let live = seeds(None).await.unwrap();
        assert!(live.signers() >= 2 && live.len() >= 60);
        let other = seeds(None).await.unwrap();
        assert_eq!((live.signers(), live.len()), (other.signers(), other.len()));
    }
}
