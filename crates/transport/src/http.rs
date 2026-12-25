//! A constrained HTTP/1 client for fixed wallet APIs. No redirect following,
//! connection sharing, cookies, compression, environment proxies or DNS.
use super::{Duplex, Endpoint};
use std::io::{self, BufRead, BufReader, ErrorKind, Read};

const HEAD_LIMIT: usize = 16 * 1024;
const CHUNK_COUNT: usize = 4096;

fn invalid() -> io::Error {
    io::Error::new(ErrorKind::InvalidData, "Malformed or oversized HTTP reply")
}

fn line(r: &mut impl BufRead, cap: usize) -> io::Result<Vec<u8>> {
    let mut out = Vec::new();
    r.take(cap as u64).read_until(b'\n', &mut out)?;
    if !out.ends_with(b"\r\n") {
        return Err(invalid());
    }
    Ok(out)
}

/// One authenticated tower response, verbatim, including its signed
/// HTTP headers. A Tor END cell may arrive after a complete frame. Never
/// require a clean transport EOF and never accept a truncated body.
pub fn tower_frame(stream: impl Read) -> io::Result<Vec<u8>> {
    const HEAD: usize = 4096;
    const BODY: usize = 512_000;
    let mut r = BufReader::new(stream);
    let mut wire = Vec::new();
    while !wire.ends_with(b"\r\n\r\n") {
        wire.extend(line(&mut r, HEAD - wire.len())?);
    }
    let mut headers = [httparse::EMPTY_HEADER; 48];
    let mut response = httparse::Response::new(&mut headers);
    if response.parse(&wire).map_err(|_| invalid())? != httparse::Status::Complete(wire.len())
        || response.version != Some(1)
    {
        return Err(invalid());
    }
    let mut length = None;
    for h in response.headers.iter() {
        if h.name.eq_ignore_ascii_case("transfer-encoding") {
            return Err(invalid());
        }
        if h.name.eq_ignore_ascii_case("content-length") {
            if length.is_some() || h.value.is_empty() || !h.value.iter().all(u8::is_ascii_digit) {
                return Err(invalid());
            }
            let n = std::str::from_utf8(h.value)
                .map_err(|_| invalid())?
                .parse::<usize>()
                .map_err(|_| invalid())?;
            if n > BODY {
                return Err(invalid());
            }
            length = Some(n);
        }
    }
    let start = wire.len();
    wire.resize(start + length.ok_or_else(invalid)?, 0);
    r.read_exact(&mut wire[start..])?;
    if !r.buffer().is_empty() {
        return Err(invalid());
    }
    Ok(wire)
}
pub(crate) fn get(
    stream: &mut impl Duplex,
    endpoint: &Endpoint,
    path: &str,
    limit: usize,
) -> io::Result<Vec<u8>> {
    if !path.starts_with('/')
        || !path
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"/._-".contains(&b))
        || path.len() > 512
    {
        return Err(io::Error::new(ErrorKind::InvalidInput, "Invalid API path"));
    }
    let mut host = endpoint.host.clone();
    if endpoint.port != if endpoint.tls { 443 } else { 80 } {
        host.push_str(&format!(":{}", endpoint.port));
    }
    write!(
        stream,
        "GET {path} HTTP/1.1\r\nHost: {host}\r\nAccept: */*\r\nAccept-Encoding: identity\r\nConnection: close\r\n\r\n"
    )?;
    stream.flush()?;
    read_body(BufReader::new(stream), limit)
}

pub(crate) fn read_body(mut r: impl BufRead, limit: usize) -> io::Result<Vec<u8>> {
    let mut head = Vec::new();
    while !head.ends_with(b"\r\n\r\n") {
        head.extend(line(&mut r, HEAD_LIMIT - head.len())?);
    }
    let mut headers = [httparse::EMPTY_HEADER; 64];
    let mut response = httparse::Response::new(&mut headers);
    if response.parse(&head).map_err(|_| invalid())?.is_partial() {
        return Err(invalid());
    }
    match response.code {
        Some(200) => (),
        Some(404) => {
            return Err(io::Error::new(
                ErrorKind::NotFound,
                "No result from selected provider",
            ));
        }
        Some(429) => return Err(io::Error::other("Provider rate limit. Try again later.")),
        _ => {
            return Err(io::Error::other(
                "Provider request failed. Redirects are disabled.",
            ));
        }
    }
    let mut length = None;
    let mut chunked = false;
    for h in response.headers.iter() {
        if h.name.eq_ignore_ascii_case("content-length") {
            if length.is_some() || !h.value.iter().all(u8::is_ascii_digit) {
                return Err(invalid());
            }
            let len: usize = std::str::from_utf8(h.value)
                .map_err(|_| invalid())?
                .parse()
                .map_err(|_| invalid())?;
            if len > limit {
                return Err(invalid());
            }
            length = Some(len);
        }
        if h.name.eq_ignore_ascii_case("transfer-encoding") {
            if chunked || !h.value.eq_ignore_ascii_case(b"chunked") {
                return Err(invalid());
            }
            chunked = true;
        }
        if h.name.eq_ignore_ascii_case("content-encoding")
            && !h.value.eq_ignore_ascii_case(b"identity")
        {
            return Err(invalid());
        }
    }
    if chunked && length.is_some() {
        return Err(invalid());
    }
    if let Some(size) = length {
        let mut data = vec![0; size];
        r.read_exact(&mut data)?;
        return Ok(data);
    }
    let mut data = Vec::new();
    if !chunked {
        r.take(limit as u64 + 1).read_to_end(&mut data)?;
        return if data.len() > limit {
            Err(invalid())
        } else {
            Ok(data)
        };
    }
    for _ in 0..CHUNK_COUNT {
        let bytes = line(&mut r, 80)?;
        let digits = &bytes[..bytes.len() - 2];
        if !digits.iter().all(u8::is_ascii_hexdigit) {
            return Err(invalid());
        }
        let size = usize::from_str_radix(std::str::from_utf8(digits).map_err(|_| invalid())?, 16)
            .map_err(|_| invalid())?;
        if size == 0 {
            if line(&mut r, 2)? != b"\r\n" {
                return Err(invalid());
            }
            return Ok(data);
        }
        if size > limit - data.len() {
            return Err(invalid());
        }
        let begin = data.len();
        data.resize(begin + size, 0);
        r.read_exact(&mut data[begin..])?;
        if line(&mut r, 2)? != b"\r\n" {
            return Err(invalid());
        }
    }
    Err(invalid())
}

#[cfg(test)]
mod tests {
    use super::*;
    fn request(head: &str, data: &str) -> io::Result<Vec<u8>> {
        let bytes = format!("HTTP/1.1 200 OK\r\n{head}\r\n\r\n{data}");
        read_body(bytes.as_bytes(), 5)
    }
    #[test]
    fn tower_frame_uses_exact_wire_length() {
        struct EndError(&'static [u8]);
        impl Read for EndError {
            fn read(&mut self, b: &mut [u8]) -> io::Result<usize> {
                if self.0.is_empty() {
                    return Err(io::Error::other("Tor END"));
                }
                self.0.read(b)
            }
        }
        let valid = b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nOK";
        assert_eq!(&tower_frame(EndError(valid)).unwrap(), valid);
        for bad in [
            "Content-Length: 3",
            "Content-Length: 1",
            "Content-Length: 512001",
            "Content-Length: 2\r\nContent-Length: 2",
            "Transfer-Encoding: chunked",
            "Content-Length: +2",
            "x: test",
        ] {
            let wire = format!("HTTP/1.1 200 OK\r\n{bad}\r\n\r\nOK");
            assert!(tower_frame(wire.as_bytes()).is_err())
        }
    }
    #[test]
    fn strict_framing() {
        assert_eq!(request("Content-Length: 5", "hello").unwrap(), b"hello");
        assert_eq!(
            request(
                "Transfer-Encoding: chunked",
                "2\r\nhe\r\n3\r\nllo\r\n0\r\n\r\n"
            )
            .unwrap(),
            b"hello"
        );
        for (head, data) in [
            ("Content-Length: 6", "hello!"),
            ("Content-Length: 5", "hell"),
            ("Content-Length: 3\r\nContent-Length: 3", "bad"),
            (
                "Transfer-Encoding: chunked\r\nContent-Length: 1",
                "0\r\n\r\n",
            ),
            ("Transfer-Encoding: gzip", "bad"),
            ("Content-Encoding: br", "bad"),
            ("Transfer-Encoding: chunked", "ffffffffffffffff\r\n"),
            ("Transfer-Encoding: chunked", "1\r\nX\r\n0\r\n"),
        ] {
            assert!(request(head, data).is_err(), "{head}");
        }
        assert!(
            read_body(
                &b"HTTP/1.1 302 Redirect\r\nLocation: http://bad\r\n\r\n"[..],
                5
            )
            .is_err()
        );
        assert!(read_body(&vec![b'A'; HEAD_LIMIT * 2][..], 5).is_err());
    }
}
