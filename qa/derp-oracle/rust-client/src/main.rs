use harbor_derp::{Client, Event, PublicKey, SecretKey};
use tokio::net::TcpStream;

#[tokio::main]
async fn main() -> std::io::Result<()> {
    let port = std::env::args().nth(1).expect("loopback server address");
    let server_key = SecretKey::from_bytes([1; 32]).public_key();
    let hub_key = SecretKey::from_bytes([2; 32]).public_key();
    let client_secret = SecretKey::from_bytes([3; 32]);
    let stream = TcpStream::connect(port).await?;
    let mut client = Client::connect(stream, server_key, client_secret, hub_key).await?;
    assert_eq!(client.server_info().version, harbor_derp::PROTOCOL_VERSION);
    client.ping(*b"RUST-GO!").await?;
    loop {
        match client.recv().await? {
            Event::Pong(nonce) if nonce == *b"RUST-GO!" => break,
            _ => continue,
        }
    }
    println!("RUST_CLIENT_GO_DERP_OK server={:?}", PublicKey::from_bytes(server_key.to_bytes()));
    client.close().await?;
    Ok(())
}
