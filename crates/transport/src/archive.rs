//! Optional read-only proof archive. A fixed loopback listener serves only
//! immutable public block-hash sidecars. No directory listing, range request,
//! private signing file, arbitrary route or upload API is supported.
use super::Service;
use std::{
    fs::File,
    io::{self, Read, Write},
    net::{TcpListener, TcpStream},
    path::Path,
    sync::{Arc, Mutex, mpsc},
    time::Duration,
};
const LIMIT: u64 = 16 * 1024 * 1024;

fn proof_name(path: &str) -> Option<&str> {
    let file = path
        .strip_prefix(harbor_net::PROOF_PATH)?
        .strip_prefix('/')?;
    let id = file.strip_suffix(".up")?;
    (id.len() == 64
        && id
            .bytes()
            .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase()))
    .then_some(file)
}

fn send(stream: &mut TcpStream, status: &str, size: u64) -> io::Result<()> {
    write!(
        stream,
        "HTTP/1.1 {status}\r\nContent-Length: {size}\r\nContent-Type: application/octet-stream\r\nConnection: close\r\n\r\n"
    )
}
fn serve(dir: &File, mut stream: TcpStream) -> io::Result<()> {
    let timeout = Some(Duration::from_secs(8));
    stream.set_read_timeout(timeout)?;
    stream.set_write_timeout(timeout)?;
    let started = std::time::Instant::now();
    let mut input = [0; 4096];
    let mut n = 0;
    while !input[..n].ends_with(b"\r\n\r\n") {
        if n == input.len() || started.elapsed().as_secs() > 10 {
            return send(&mut stream, "400 Bad Request", 0);
        }
        let got = stream.read(&mut input[n..])?;
        if got == 0 {
            return Ok(());
        }
        n += got;
    }
    let mut h = [httparse::EMPTY_HEADER; 32];
    let mut req = httparse::Request::new(&mut h);
    if req.parse(&input[..n]) != Ok(httparse::Status::Complete(n))
        || req.method != Some("GET")
        || req.version != Some(1)
        || req.headers.iter().any(|h| {
            h.name.eq_ignore_ascii_case("transfer-encoding")
                || h.name.eq_ignore_ascii_case("content-length")
        })
    {
        return send(&mut stream, "400 Bad Request", 0);
    }
    let path = req.path.unwrap_or_default();
    if path == "/health" {
        let health = serde_json::to_vec(
            &serde_json::json!({"ok":true,"network":harbor_net::NAME,"service":"proofs","broadcast":false}),
        )?;
        send(&mut stream, "200 OK", health.len() as u64)?;
        return stream.write_all(&health);
    }
    let Some(name) = proof_name(path) else {
        return send(&mut stream, "404 Not Found", 0);
    };
    use rustix::fs::{Mode, OFlags, openat};
    let Ok(fd) = openat(
        dir,
        name,
        OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC | OFlags::NONBLOCK,
        Mode::empty(),
    ) else {
        return send(&mut stream, "404 Not Found", 0);
    };
    let file = File::from(fd);
    let md = file.metadata()?;
    if !md.is_file() || !(52..=LIMIT).contains(&md.len()) {
        return send(&mut stream, "404 Not Found", 0);
    }
    let mut header = [0; 44];
    let mut reader = file.take(md.len());
    reader.read_exact(&mut header)?;
    header[12..].reverse();
    if &header[..8] != b"HBR4UP01" || hex::encode(&header[12..]) != name[..64] {
        return send(&mut stream, "404 Not Found", 0);
    }
    header[12..].reverse();
    send(&mut stream, "200 OK", md.len())?;
    stream.write_all(&header)?;
    io::copy(&mut reader, &mut stream)?;
    Ok(())
}

pub fn serve_proofs(directory: &Path) -> io::Result<()> {
    if !directory.symlink_metadata()?.is_dir() {
        return Err(io::Error::other(
            "Select the public proof archive directory",
        ));
    }
    let root = Arc::new(File::open(directory)?);
    let listener = TcpListener::bind(Service::Proofs.destination())?;
    let (sender, receiver) = mpsc::sync_channel::<TcpStream>(8);
    let shared = Arc::new(Mutex::new(receiver));
    for _ in 0..4 {
        let channel = shared.clone();
        let dir = root.clone();
        std::thread::spawn(move || {
            loop {
                let next = match channel.lock() {
                    Ok(c) => c.recv(),
                    Err(_) => return,
                };
                let Ok(socket) = next else { return };
                let _ = serve(&dir, socket);
            }
        });
    }
    for incoming in listener.incoming() {
        let _ = sender.try_send(incoming?);
    }
    Ok(())
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn only_exact_canonical_proof_paths() {
        assert!(
            proof_name(&format!(
                "{}/{}.up",
                harbor_net::PROOF_PATH,
                "af".repeat(32)
            ))
            .is_some()
        );
        for p in [
            "..",
            "admin.token",
            "/etc/passwd",
            "x%00",
            "../keys/",
            "stump.bin",
            "headers.bin",
        ] {
            assert!(proof_name(&format!("{}/{p}.up", harbor_net::PROOF_PATH)).is_none());
        }
        assert!(
            proof_name(&format!(
                "{}/{}.up",
                harbor_net::PROOF_PATH,
                "AA".repeat(32)
            ))
            .is_none()
        );
    }
}
