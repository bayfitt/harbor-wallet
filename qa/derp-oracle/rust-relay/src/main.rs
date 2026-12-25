use harbor_derp::{PublicKey, Relay, SecretKey};
use tokio::net::TcpListener;

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

#[tokio::main]
async fn main() -> std::io::Result<()> {
    let server = SecretKey::from_bytes([1; 32]);
    let hub = SecretKey::from_bytes([2; 32]);
    let peer = SecretKey::from_bytes([3; 32]);
    let relay = Relay::new(server, hub.public_key(), [peer.public_key()])?;
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let port = listener.local_addr()?.port();
    println!("READY {port} {} {}", hex(relay.public_key().as_bytes()), hex(PublicKey::from_bytes(peer.public_key().to_bytes()).as_bytes()));
    let (stream, _) = listener.accept().await?;
    let result = relay.accept(stream).await;
    println!("RESULT {result:?}");
    Ok(())
}
