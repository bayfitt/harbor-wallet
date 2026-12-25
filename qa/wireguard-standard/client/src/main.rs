use harbor_tunnel::{KeyPair, StandardConfig, Tunnel, TunnelError, tai64n_now};
use std::{
    io::{BufRead, BufReader, Write},
    net::{Ipv4Addr, SocketAddr, UdpSocket},
    process::{Command, Stdio},
    thread,
    time::{Duration, Instant},
};

const CLIENT_PRIVATE: [u8; 32] = [11; 32];
const CLIENT_IP: Ipv4Addr = Ipv4Addr::new(10, 20, 0, 1);
const BITCOIN_IP: Ipv4Addr = Ipv4Addr::new(10, 20, 0, 2);
const BITCOIN_PORT: u16 = harbor_tunnel::BITCOIN_PORT;
const REQUEST: &[u8] = b"standard UDP tunnel";
const EXPECTED: &[u8] = b"wg-go:standard UDP tunnel";

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let helper = std::env::var("WG_GO_HELPER")?;
    let client_key = KeyPair::from_private(CLIENT_PRIVATE)?;
    let client_public = client_key.public_key();
    let mut helper = Command::new(helper)
        .arg(hex(&client_public))
        .arg(BITCOIN_PORT.to_string())
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::inherit())
        .spawn()?;
    let helper_stdout = helper.stdout.take().ok_or("missing helper stdout")?;
    let mut helper_stdin = helper.stdin.take().ok_or("missing helper stdin")?;
    let mut line = String::new();
    BufReader::new(helper_stdout).read_line(&mut line)?;
    let mut fields = line.split_whitespace();
    if fields.next() != Some("READY") {
        return Err(format!("unexpected helper response: {}", line.trim()).into());
    }
    let server_port: u16 = fields.next().ok_or("missing UDP port")?.parse()?;
    let server_public = parse_hex_32(fields.next().ok_or("missing public key")?)?;
    if fields.next().is_some() {
        return Err("extra fields in helper response".into());
    }

    let mut tunnel = Tunnel::new_standard_client(
        StandardConfig {
            key_pair: client_key,
            peer_public_key: server_public,
            preshared_key: None,
            local_ip: CLIENT_IP,
            bitcoin_ip: BITCOIN_IP,
            bitcoin_port: BITCOIN_PORT,
        },
        0,
    )?;
    let socket = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))?;
    socket.set_read_timeout(Some(Duration::from_millis(10)))?;
    let endpoint = SocketAddr::from((Ipv4Addr::LOCALHOST, server_port));

    tunnel.start_handshake(0, &tai64n_now()?)?;
    let handshake_deadline = Instant::now() + Duration::from_secs(10);
    let mut connected = false;
    for tick in 0..1000u64 {
        exchange_once(&mut tunnel, &socket, endpoint, tick * 10)?;
        if tunnel.is_connected() {
            connected = true;
            break;
        }
        if Instant::now() >= handshake_deadline {
            break;
        }
    }
    if !connected {
        return Err("wireguard-go handshake or TCP connect timed out".into());
    }

    let accepted = tunnel.feed_stream(REQUEST)?;
    if accepted != REQUEST.len() {
        return Err(format!("only {accepted} of {} request bytes accepted", REQUEST.len()).into());
    }
    let mut received = Vec::new();
    let data_deadline = Instant::now() + Duration::from_secs(5);
    for tick in 1000..1500u64 {
        exchange_once(&mut tunnel, &socket, endpoint, tick * 10)?;
        let mut chunk = [0u8; 128];
        let n = tunnel.read_stream(&mut chunk)?;
        received.extend_from_slice(&chunk[..n]);
        if received.len() >= EXPECTED.len() || Instant::now() >= data_deadline {
            break;
        }
    }
    if received != EXPECTED {
        return Err(format!("unexpected response bytes: {}", String::from_utf8_lossy(&received)).into());
    }

    writeln!(helper_stdin, "STOP")?;
    let status = helper.wait()?;
    if !status.success() {
        return Err(format!("wireguard-go helper exited with {status}").into());
    }
    println!("standard WireGuard handshake and Bitcoin-port TCP stream passed against wireguard-go");
    Ok(())
}

fn exchange_once(
    tunnel: &mut Tunnel,
    socket: &UdpSocket,
    endpoint: SocketAddr,
    now_ms: u64,
) -> Result<(), TunnelError> {
    let output = tunnel.poll(now_ms, &tai64n_now()?)?;
    for datagram in output.datagrams {
        if now_ms == 0 && !datagram.bytes.starts_with(&[1, 0, 0, 0]) {
            return Err(TunnelError::Socket);
        }
        socket.send_to(&datagram.bytes, endpoint).map_err(|_| TunnelError::Socket)?;
    }

    let mut packet = [0u8; 4096];
    loop {
        match socket.recv_from(&mut packet) {
            Ok((length, source)) => {
                if source != endpoint {
                    return Err(TunnelError::Socket);
                }
                let _ = tunnel.feed_datagram(&packet[..length], now_ms)?;
            }
            Err(error)
                if matches!(
                    error.kind(),
                    std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
                ) =>
            {
                break;
            }
            Err(_) => return Err(TunnelError::Socket),
        }
    }
    thread::yield_now();
    Ok(())
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

fn parse_hex_32(text: &str) -> Result<[u8; 32], Box<dyn std::error::Error>> {
    if text.len() != 64 {
        return Err("WireGuard public key must be 32-byte hex".into());
    }
    let mut output = [0u8; 32];
    for (index, byte) in output.iter_mut().enumerate() {
        *byte = u8::from_str_radix(&text[index * 2..index * 2 + 2], 16)?;
    }
    Ok(output)
}
