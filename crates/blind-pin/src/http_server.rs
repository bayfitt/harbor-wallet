//! Small HTTP adapter for the experimental Jade v2 oracle.
//!
//! The listener is intentionally IPv4 loopback only. An external onion
//! service may forward to this fixed local port, but this crate does not bind
//! a public or wildcard address and does not start Tor itself.

use crate::oracle::{Oracle, PinStore};
use std::{
    collections::BTreeMap,
    io::{self, ErrorKind, Read, Write},
    net::{Ipv4Addr, SocketAddr, SocketAddrV4, TcpListener, TcpStream},
    time::Duration,
};

const MAX_HEADER_BYTES: usize = 4 * 1024;
const MAX_BODY_BYTES: usize = 16 * 1024;
const IO_TIMEOUT: Duration = Duration::from_secs(10);

/// Profile-specific backend port shared with `transport::mesh::local_port`'s
/// `Role::JadePin` table.
pub const fn jade_pin_port() -> u16 {
    let profile_offset = match harbor_net::ACTIVE {
        harbor_net::Profile::Testnet4 => 0,
        harbor_net::Profile::Mainnet => 100,
        harbor_net::Profile::Signet => 200,
        harbor_net::Profile::Regtest => 300,
    };
    8_807 + profile_offset
}

/// Binds only `127.0.0.1` at the profile's Jade PIN backend port.
pub fn bind_loopback() -> io::Result<TcpListener> {
    TcpListener::bind(SocketAddrV4::new(Ipv4Addr::LOCALHOST, jade_pin_port()))
}

/// Serves one Jade HTTP request on an already accepted AF_INET loopback
/// connection. The function is public for embedding and loopback tests.
pub fn serve_connection<S: PinStore>(
    mut stream: TcpStream,
    oracle: &mut Oracle<S>,
) -> io::Result<()> {
    let peer = stream.peer_addr()?;
    if !matches!(peer, SocketAddr::V4(address) if address.ip().is_loopback()) {
        return Err(io::Error::new(
            ErrorKind::PermissionDenied,
            "Jade PIN listener accepts IPv4 loopback only",
        ));
    }
    stream.set_read_timeout(Some(IO_TIMEOUT))?;
    stream.set_write_timeout(Some(IO_TIMEOUT))?;
    let response = match read_request(&mut stream) {
        Ok(request) => route_request(oracle, &request.method, &request.path, &request.body),
        Err(_) => HttpResponse::json(400, br#"{"error":"invalid request"}"#.to_vec()),
    };
    write_response(&mut stream, response)
}

/// Runs the single-writer server loop. The listener must already be bound to
/// an IPv4 loopback address; processing is serial so a file-backed store never
/// has concurrent writers in this process.
pub fn serve_listener<S: PinStore>(
    listener: TcpListener,
    oracle: &mut Oracle<S>,
) -> io::Result<()> {
    if !matches!(listener.local_addr()?, SocketAddr::V4(address) if address.ip().is_loopback()) {
        return Err(io::Error::new(
            ErrorKind::PermissionDenied,
            "Jade PIN listener must bind IPv4 loopback only",
        ));
    }
    for incoming in listener.incoming() {
        match incoming {
            Ok(stream) => {
                // A malformed peer gets a generic HTTP error; it cannot
                // terminate the daemon or expose oracle internals.
                let _ = serve_connection(stream, oracle);
            }
            Err(error) if error.kind() == ErrorKind::Interrupted => continue,
            Err(error) => return Err(error),
        }
    }
    Ok(())
}

struct HttpRequest {
    method: String,
    path: String,
    body: Vec<u8>,
}

struct HttpResponse {
    status: u16,
    reason: &'static str,
    body: Vec<u8>,
}

impl HttpResponse {
    fn json(status: u16, body: Vec<u8>) -> Self {
        let reason = match status {
            200 => "OK",
            400 => "Bad Request",
            404 => "Not Found",
            405 => "Method Not Allowed",
            413 => "Content Too Large",
            500 => "Internal Server Error",
            _ => "Error",
        };
        Self {
            status,
            reason,
            body,
        }
    }
}

fn route_request<S: PinStore>(
    oracle: &mut Oracle<S>,
    method: &str,
    path: &str,
    body: &[u8],
) -> HttpResponse {
    if method == "GET" && path == "/health" {
        let body = format!(
            "{{\"ok\":true,\"network\":\"{}\",\"service\":\"pin\"}}",
            harbor_net::NAME
        )
        .into_bytes();
        return HttpResponse::json(200, body);
    }
    if method != "POST" {
        return HttpResponse::json(405, b"{\"error\":\"method not allowed\"}".to_vec());
    }
    match oracle.handle_http(path, body) {
        Ok(response) => HttpResponse::json(200, response),
        Err(crate::oracle::OracleError::InvalidRequest) => {
            HttpResponse::json(400, b"{\"error\":\"invalid request\"}".to_vec())
        }
        Err(_) => HttpResponse::json(500, b"{\"error\":\"oracle unavailable\"}".to_vec()),
    }
}

fn read_request(stream: &mut TcpStream) -> io::Result<HttpRequest> {
    let mut header = Vec::with_capacity(512);
    let mut byte = [0u8; 1];
    while !header.ends_with(b"\r\n\r\n") {
        if header.len() >= MAX_HEADER_BYTES {
            return Err(io::Error::new(
                ErrorKind::InvalidData,
                "HTTP header too large",
            ));
        }
        if stream.read(&mut byte)? == 0 {
            return Err(io::Error::new(
                ErrorKind::UnexpectedEof,
                "HTTP header ended",
            ));
        }
        header.push(byte[0]);
    }
    let header_text = std::str::from_utf8(&header)
        .map_err(|_| io::Error::new(ErrorKind::InvalidData, "invalid HTTP header"))?;
    let mut lines = header_text[..header_text.len() - 4].split("\r\n");
    let mut request_line = lines
        .next()
        .ok_or_else(|| io::Error::new(ErrorKind::InvalidData, "missing request line"))?
        .split_ascii_whitespace();
    let method = request_line.next().unwrap_or_default();
    let path = request_line.next().unwrap_or_default();
    let version = request_line.next().unwrap_or_default();
    if request_line.next().is_some()
        || !matches!(version, "HTTP/1.0" | "HTTP/1.1")
        || method.is_empty()
        || path.is_empty()
        || !path.starts_with('/')
        || !path.is_ascii()
        || path.bytes().any(|byte| byte.is_ascii_control())
    {
        return Err(io::Error::new(
            ErrorKind::InvalidData,
            "invalid request line",
        ));
    }
    let mut headers = BTreeMap::new();
    for line in lines {
        let (name, value) = line
            .split_once(':')
            .ok_or_else(|| io::Error::new(ErrorKind::InvalidData, "invalid HTTP header"))?;
        if name.is_empty()
            || !name
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
            || value
                .bytes()
                .any(|byte| byte.is_ascii_control() && byte != b'\t')
        {
            return Err(io::Error::new(
                ErrorKind::InvalidData,
                "invalid HTTP header",
            ));
        }
        let key = name.to_ascii_lowercase();
        if headers.insert(key, value.trim().to_owned()).is_some() {
            return Err(io::Error::new(
                ErrorKind::InvalidData,
                "duplicate HTTP header",
            ));
        }
    }
    if headers.contains_key("transfer-encoding") || headers.contains_key("expect") {
        return Err(io::Error::new(
            ErrorKind::InvalidData,
            "unsupported HTTP framing",
        ));
    }
    let body_length = match headers.get("content-length") {
        Some(length) => length
            .parse::<usize>()
            .map_err(|_| io::Error::new(ErrorKind::InvalidData, "invalid content length"))?,
        None if method == "GET" => 0,
        None => {
            return Err(io::Error::new(
                ErrorKind::InvalidData,
                "missing content length",
            ));
        }
    };
    if body_length > MAX_BODY_BYTES {
        return Err(io::Error::new(
            ErrorKind::InvalidData,
            "HTTP body too large",
        ));
    }
    let mut body = vec![0u8; body_length];
    stream.read_exact(&mut body)?;
    Ok(HttpRequest {
        method: method.to_owned(),
        path: path.to_owned(),
        body,
    })
}

fn write_response(stream: &mut TcpStream, response: HttpResponse) -> io::Result<()> {
    let header = format!(
        "HTTP/1.1 {} {}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nCache-Control: no-store\r\nConnection: close\r\n\r\n",
        response.status,
        response.reason,
        response.body.len()
    );
    stream.write_all(header.as_bytes())?;
    stream.write_all(&response.body)?;
    stream.flush()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::oracle::{MemoryPinStore, Oracle};
    use std::{io::Read, net::TcpStream, thread};

    fn send(address: SocketAddr, request: &[u8]) -> Vec<u8> {
        let mut stream = TcpStream::connect(address).unwrap();
        stream.write_all(request).unwrap();
        stream.shutdown(std::net::Shutdown::Write).unwrap();
        let mut response = Vec::new();
        stream.read_to_end(&mut response).unwrap();
        response
    }

    #[test]
    fn only_ipv4_loopback_listener_serves_probe_and_jade_v2_routes() {
        let listener = TcpListener::bind(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0)).unwrap();
        let address = listener.local_addr().unwrap();
        assert!(matches!(address, SocketAddr::V4(socket) if socket.ip().is_loopback()));
        let oracle = Oracle::with_store([0x31; 32], MemoryPinStore::default()).unwrap();
        let server = thread::spawn(move || {
            let mut oracle = oracle;
            for _ in 0..2 {
                let (stream, peer) = listener.accept().unwrap();
                assert!(matches!(peer, SocketAddr::V4(socket) if socket.ip().is_loopback()));
                serve_connection(stream, &mut oracle).unwrap();
            }
        });

        let health = send(address, b"GET /health HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n");
        assert!(String::from_utf8_lossy(&health).contains(&format!(
            "{{\"ok\":true,\"network\":\"{}\",\"service\":\"pin\"}}",
            harbor_net::NAME
        )));
        let jade_body = br#"{"data":"AA=="}"#;
        let jade_request = format!(
            "POST /get_pin HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n",
            jade_body.len()
        );
        let mut wire = jade_request.into_bytes();
        wire.extend_from_slice(jade_body);
        let invalid = send(address, &wire);
        assert!(String::from_utf8_lossy(&invalid).starts_with("HTTP/1.1 400 Bad Request"));
        server.join().unwrap();
    }
}
