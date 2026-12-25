use std::{collections::HashSet, io, time::Duration};

use serde::{Deserialize, Serialize};
use tokio::{
    io::{AsyncRead, AsyncWrite, WriteHalf, split},
    sync::{mpsc, oneshot},
    task::JoinHandle,
};

use crate::{MAX_ALLOWED_CLIENTS, MAX_PACKET_SIZE, crypto::CryptoError};
use crate::{
    crypto::{PublicKey, SecretKey},
    frame::{
        self, CLIENT_INFO, HEALTH, KEEP_ALIVE, KEY_LEN, MAGIC, MAX_INFO_LEN, NONCE_LEN, PEER_GONE,
        PING, PONG, RECV_PACKET, SEND_PACKET, SERVER_INFO, SERVER_KEY,
    },
    http_upgrade,
};

const CLIENT_EVENT_QUEUE: usize = 16;
const CLIENT_WRITE_QUEUE: usize = 4;
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
const MAX_HEALTH_MESSAGE: usize = 4096;

/// An authenticated packet delivered to this client.
pub struct Packet {
    /// The DERP sender address.
    pub source: PublicKey,
    /// The opaque packet bytes.
    pub bytes: Vec<u8>,
}

/// Events received from the relay. Ping frames are acknowledged automatically.
pub enum Event {
    Packet(Packet),
    KeepAlive,
    Ping([u8; 8]),
    Pong([u8; 8]),
    PeerGone { peer: PublicKey, reason: u8 },
    Health(String),
}

/// The authenticated ServerInfo supplied during the DERP v2 handshake.
#[derive(Clone, Debug, Default, Deserialize, Eq, PartialEq)]
pub struct ServerInfo {
    #[serde(default)]
    pub version: u8,
    #[serde(default, rename = "TokenBucketBytesPerSecond")]
    pub token_bucket_bytes_per_second: u64,
    #[serde(default, rename = "TokenBucketBytesBurst")]
    pub token_bucket_bytes_burst: u64,
}

#[derive(Serialize)]
struct ClientInfo {
    version: u8,
    #[serde(rename = "CanAckPings")]
    can_ack_pings: bool,
}

#[derive(Deserialize)]
struct ServerInfoWire {
    #[serde(default)]
    version: u8,
    #[serde(default, rename = "TokenBucketBytesPerSecond")]
    token_bucket_bytes_per_second: u64,
    #[serde(default, rename = "TokenBucketBytesBurst")]
    token_bucket_bytes_burst: u64,
}

enum SendScope {
    Client { hub: PublicKey },
    Hub { clients: HashSet<PublicKey> },
}

impl SendScope {
    fn allows(&self, peer: PublicKey) -> bool {
        match self {
            Self::Client { hub } => peer == *hub,
            Self::Hub { clients } => clients.contains(&peer),
        }
    }
}

/// A full-duplex DERP client over an already TLS-protected async stream.
///
/// Reads run in a dedicated actor. `recv` only drains a bounded event channel,
/// so cancelling a receive future cannot interrupt a partially read DERP frame.
/// Writes are serialized by a separate bounded actor.
pub struct Client {
    public_key: PublicKey,
    server_key: PublicKey,
    server_info: ServerInfo,
    scope: SendScope,
    write_tx: mpsc::Sender<WriteCommand>,
    events: mpsc::Receiver<io::Result<Event>>,
    reader_task: JoinHandle<()>,
    writer_task: JoinHandle<()>,
}

enum WriteCommand {
    Frame {
        typ: u8,
        payload: Vec<u8>,
        complete: oneshot::Sender<io::Result<()>>,
    },
    Close(oneshot::Sender<io::Result<()>>),
}

impl Client {
    /// Connect a single client to its configured hub.
    ///
    /// The stream must already be protected by TLS or an equivalent
    /// authenticated channel. The DERP ServerKey must match `server_key_pin`
    /// and authenticate ServerInfo through NaCl `crypto_box` before this
    /// function succeeds.
    pub async fn connect<S>(
        mut stream: S,
        server_key_pin: PublicKey,
        client_secret: SecretKey,
        hub_key: PublicKey,
    ) -> io::Result<Self>
    where
        S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        if server_key_pin == hub_key {
            return Err(frame::invalid_data("hub and relay keys must differ"));
        }
        let inner = handshake_client(&mut stream, server_key_pin, client_secret, |local| {
            if local == hub_key || local == server_key_pin {
                Err(frame::invalid_data(
                    "client, hub, and relay keys must differ",
                ))
            } else {
                Ok(SendScope::Client { hub: hub_key })
            }
        })
        .await?;
        Ok(Self::from_handshake(stream, inner))
    }

    /// Connect the hub side of a private relay. It may send only to the
    /// explicitly listed clients and accepts packets only from those clients.
    pub async fn connect_hub<S, I>(
        mut stream: S,
        server_key_pin: PublicKey,
        hub_secret: SecretKey,
        allowed_clients: I,
    ) -> io::Result<Self>
    where
        S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
        I: IntoIterator<Item = PublicKey>,
    {
        let local_key = hub_secret.public_key();
        let clients = checked_client_set(allowed_clients, local_key, server_key_pin)?;
        if local_key == server_key_pin {
            return Err(frame::invalid_data("hub and relay keys must differ"));
        }
        let inner = handshake_client(&mut stream, server_key_pin, hub_secret, move |local| {
            if local != local_key {
                return Err(frame::invalid_data("hub key changed during handshake"));
            }
            Ok(SendScope::Hub { clients })
        })
        .await?;
        Ok(Self::from_handshake(stream, inner))
    }

    fn from_handshake<S>(stream: S, inner: ClientHandshake) -> Self
    where
        S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        let (reader, writer) = split(stream);
        let (write_tx, write_rx) = mpsc::channel(CLIENT_WRITE_QUEUE);
        let (event_tx, events) = mpsc::channel(CLIENT_EVENT_QUEUE);
        let reader_write_tx = write_tx.clone();
        let allowed_sources = inner.scope_source_keys();
        let reader_task = tokio::spawn(run_reader(
            reader,
            reader_write_tx,
            event_tx,
            allowed_sources,
        ));
        let writer_task = tokio::spawn(run_writer(writer, write_rx));
        Self {
            public_key: inner.public_key,
            server_key: inner.server_key,
            server_info: inner.server_info,
            scope: inner.scope,
            write_tx,
            events,
            reader_task,
            writer_task,
        }
    }

    /// Returns this endpoint's DERP address.
    pub const fn public_key(&self) -> PublicKey {
        self.public_key
    }

    /// Returns the authenticated DERP relay key.
    pub const fn server_key(&self) -> PublicKey {
        self.server_key
    }

    /// Returns ServerInfo authenticated with the pinned relay key during setup.
    pub fn server_info(&self) -> &ServerInfo {
        &self.server_info
    }

    /// Send an opaque packet to the configured hub or an allowlisted hub peer.
    pub async fn send(&self, destination: PublicKey, packet: &[u8]) -> io::Result<()> {
        if !self.scope.allows(destination) {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "DERP destination is outside the configured peer allowlist",
            ));
        }
        if packet.len() > MAX_PACKET_SIZE {
            return Err(frame::invalid_data("DERP packet exceeds 64 KiB"));
        }
        let mut payload = Vec::with_capacity(KEY_LEN + packet.len());
        payload.extend_from_slice(destination.as_bytes());
        payload.extend_from_slice(packet);
        self.write_frame(SEND_PACKET, payload).await
    }

    /// Send a DERP ping. Incoming pings are acknowledged automatically.
    pub async fn ping(&self, nonce: [u8; 8]) -> io::Result<()> {
        self.write_frame(PING, nonce.to_vec()).await
    }

    /// Send a zero-length DERP keepalive frame.
    pub async fn keep_alive(&self) -> io::Result<()> {
        self.write_frame(KEEP_ALIVE, Vec::new()).await
    }

    /// Wait for the next event. Cancelling this future is safe.
    pub async fn recv(&mut self) -> io::Result<Event> {
        self.events.recv().await.unwrap_or_else(|| {
            Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "DERP reader actor stopped",
            ))
        })
    }

    /// Gracefully shuts down this stream.
    pub async fn close(self) -> io::Result<()> {
        self.reader_task.abort();
        let (complete, result) = oneshot::channel();
        self.write_tx
            .send(WriteCommand::Close(complete))
            .await
            .map_err(|_| io::Error::new(io::ErrorKind::BrokenPipe, "DERP writer stopped"))?;
        result
            .await
            .map_err(|_| io::Error::other("DERP writer task failed"))?
    }

    async fn write_frame(&self, typ: u8, payload: Vec<u8>) -> io::Result<()> {
        let (complete, result) = oneshot::channel();
        self.write_tx
            .send(WriteCommand::Frame {
                typ,
                payload,
                complete,
            })
            .await
            .map_err(|_| io::Error::new(io::ErrorKind::BrokenPipe, "DERP writer stopped"))?;
        result
            .await
            .map_err(|_| io::Error::new(io::ErrorKind::BrokenPipe, "DERP write result lost"))?
    }
}

impl Drop for Client {
    fn drop(&mut self) {
        self.reader_task.abort();
        self.writer_task.abort();
    }
}

struct ClientHandshake {
    public_key: PublicKey,
    server_key: PublicKey,
    scope: SendScope,
    server_info: ServerInfo,
}

impl ClientHandshake {
    fn scope_source_keys(&self) -> HashSet<PublicKey> {
        match &self.scope {
            SendScope::Client { hub } => HashSet::from([*hub]),
            SendScope::Hub { clients } => clients.clone(),
        }
    }
}

async fn handshake_client<S, F>(
    stream: &mut S,
    server_key_pin: PublicKey,
    client_secret: SecretKey,
    scope: F,
) -> io::Result<ClientHandshake>
where
    S: AsyncRead + AsyncWrite + Unpin,
    F: FnOnce(PublicKey) -> io::Result<SendScope>,
{
    http_upgrade::client_upgrade(stream).await?;
    let greeting = tokio::time::timeout(HANDSHAKE_TIMEOUT, frame::read_frame(stream, 1024))
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "DERP ServerKey timed out"))??;
    if greeting.typ != SERVER_KEY || greeting.payload.len() < MAGIC.len() + KEY_LEN {
        return Err(frame::invalid_data("invalid DERP ServerKey frame"));
    }
    if &greeting.payload[..MAGIC.len()] != MAGIC {
        return Err(frame::invalid_data("invalid DERP ServerKey magic"));
    }
    let server_key = PublicKey::from_bytes(
        greeting.payload[MAGIC.len()..MAGIC.len() + KEY_LEN]
            .try_into()
            .expect("checked ServerKey length"),
    );
    if server_key != server_key_pin {
        return Err(frame::invalid_data(
            "DERP ServerKey does not match pinned key",
        ));
    }
    let public_key = client_secret.public_key();
    let scope = scope(public_key)?;
    let info = serde_json::to_vec(&ClientInfo {
        version: crate::PROTOCOL_VERSION,
        can_ack_pings: true,
    })
    .map_err(|error| frame::invalid_data(format!("encode DERP ClientInfo: {error}")))?;
    let sealed = client_secret
        .seal(server_key, &info)
        .map_err(crypto_error)?;
    let mut client_info = Vec::with_capacity(KEY_LEN + sealed.len());
    client_info.extend_from_slice(public_key.as_bytes());
    client_info.extend_from_slice(&sealed);
    frame::write_frame(stream, CLIENT_INFO, &client_info).await?;

    let server_frame = tokio::time::timeout(
        HANDSHAKE_TIMEOUT,
        frame::read_frame(stream, NONCE_LEN + MAX_INFO_LEN),
    )
    .await
    .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "DERP ServerInfo timed out"))??;
    if server_frame.typ != SERVER_INFO {
        return Err(frame::invalid_data(
            "expected DERP ServerInfo after ClientInfo",
        ));
    }
    let server_info = client_secret
        .open(server_key, &server_frame.payload)
        .map_err(crypto_error)?;
    let server_info: ServerInfoWire = serde_json::from_slice(&server_info)
        .map_err(|error| frame::invalid_data(format!("decode DERP ServerInfo: {error}")))?;
    if server_info.version != crate::PROTOCOL_VERSION {
        return Err(frame::invalid_data(format!(
            "DERP server protocol version {} is not v2",
            server_info.version
        )));
    }
    let server_info = ServerInfo {
        version: server_info.version,
        token_bucket_bytes_per_second: server_info.token_bucket_bytes_per_second,
        token_bucket_bytes_burst: server_info.token_bucket_bytes_burst,
    };
    Ok(ClientHandshake {
        public_key,
        server_key,
        scope,
        server_info,
    })
}

fn checked_client_set<I>(
    allowed_clients: I,
    hub_key: PublicKey,
    server_key_pin: PublicKey,
) -> io::Result<HashSet<PublicKey>>
where
    I: IntoIterator<Item = PublicKey>,
{
    let mut clients = HashSet::new();
    for peer in allowed_clients {
        if peer == hub_key || peer == server_key_pin || !clients.insert(peer) {
            return Err(frame::invalid_data(
                "hub peer list contains the hub or relay key, or a duplicate",
            ));
        }
        if clients.len() > MAX_ALLOWED_CLIENTS {
            return Err(frame::invalid_data(format!(
                "hub client allowlist exceeds {MAX_ALLOWED_CLIENTS} peers"
            )));
        }
    }
    Ok(clients)
}

fn crypto_error(error: CryptoError) -> io::Error {
    frame::invalid_data(error.to_string())
}

async fn run_writer<W>(mut writer: WriteHalf<W>, mut commands: mpsc::Receiver<WriteCommand>)
where
    W: AsyncRead + AsyncWrite + Unpin,
{
    while let Some(command) = commands.recv().await {
        match command {
            WriteCommand::Frame {
                typ,
                payload,
                complete,
            } => {
                let result = frame::write_frame(&mut writer, typ, &payload).await;
                let failed = result.is_err();
                let _ = complete.send(result);
                if failed {
                    break;
                }
            }
            WriteCommand::Close(complete) => {
                let result = tokio::io::AsyncWriteExt::shutdown(&mut writer).await;
                let _ = complete.send(result);
                break;
            }
        }
    }
}

async fn run_reader<R>(
    mut reader: tokio::io::ReadHalf<R>,
    write_tx: mpsc::Sender<WriteCommand>,
    events: mpsc::Sender<io::Result<Event>>,
    allowed_sources: HashSet<PublicKey>,
) where
    R: AsyncRead + AsyncWrite + Unpin,
{
    loop {
        let frame = match frame::read_frame(&mut reader, KEY_LEN + crate::MAX_PACKET_SIZE).await {
            Ok(frame) => frame,
            Err(error) => {
                let _ = events.send(Err(error)).await;
                return;
            }
        };
        let event = match frame.typ {
            RECV_PACKET => {
                if frame.payload.len() < KEY_LEN || frame.payload.len() > KEY_LEN + MAX_PACKET_SIZE
                {
                    let _ = events
                        .send(Err(frame::invalid_data("invalid DERP packet length")))
                        .await;
                    return;
                }
                let source = PublicKey::from_bytes(
                    frame.payload[..KEY_LEN]
                        .try_into()
                        .expect("checked DERP source key"),
                );
                if !allowed_sources.contains(&source) {
                    let _ = events
                        .send(Err(io::Error::new(
                            io::ErrorKind::PermissionDenied,
                            "DERP packet source is outside the configured peer allowlist",
                        )))
                        .await;
                    return;
                }
                Event::Packet(Packet {
                    source,
                    bytes: frame.payload[KEY_LEN..].to_vec(),
                })
            }
            KEEP_ALIVE if frame.payload.is_empty() => Event::KeepAlive,
            KEEP_ALIVE => {
                let _ = events
                    .send(Err(frame::invalid_data("invalid DERP keepalive length")))
                    .await;
                return;
            }
            PING if frame.payload.len() == 8 => {
                let ping: [u8; 8] = frame.payload.try_into().expect("checked ping length");
                let (complete, result) = oneshot::channel();
                if write_tx
                    .send(WriteCommand::Frame {
                        typ: PONG,
                        payload: ping.to_vec(),
                        complete,
                    })
                    .await
                    .is_err()
                {
                    let _ = events
                        .send(Err(io::Error::new(
                            io::ErrorKind::BrokenPipe,
                            "DERP writer stopped",
                        )))
                        .await;
                    return;
                }
                if let Ok(Err(error)) = result.await {
                    let _ = events.send(Err(error)).await;
                    return;
                }
                Event::Ping(ping)
            }
            PING => {
                let _ = events
                    .send(Err(frame::invalid_data("invalid DERP ping length")))
                    .await;
                return;
            }
            PONG if frame.payload.len() == 8 => {
                Event::Pong(frame.payload.try_into().expect("checked pong length"))
            }
            PONG => {
                let _ = events
                    .send(Err(frame::invalid_data("invalid DERP pong length")))
                    .await;
                return;
            }
            PEER_GONE if frame.payload.len() == KEY_LEN || frame.payload.len() == KEY_LEN + 1 => {
                Event::PeerGone {
                    peer: PublicKey::from_bytes(
                        frame.payload[..KEY_LEN]
                            .try_into()
                            .expect("checked peer-gone key"),
                    ),
                    reason: frame.payload.get(KEY_LEN).copied().unwrap_or(0),
                }
            }
            PEER_GONE => {
                let _ = events
                    .send(Err(frame::invalid_data("invalid DERP peer-gone length")))
                    .await;
                return;
            }
            HEALTH if frame.payload.len() <= MAX_HEALTH_MESSAGE => {
                Event::Health(String::from_utf8_lossy(&frame.payload).into_owned())
            }
            HEALTH => {
                let _ = events
                    .send(Err(frame::invalid_data(
                        "DERP health message exceeds 4 KiB",
                    )))
                    .await;
                return;
            }
            _ => continue,
        };
        if events.send(Ok(event)).await.is_err() {
            return;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Relay, SecretKey};
    use tokio::io::duplex;

    fn key(byte: u8) -> SecretKey {
        SecretKey::from_bytes([byte; 32])
    }

    async fn start_pair() -> (Client, Client, Relay) {
        let relay_secret = key(1);
        let hub_secret = key(2);
        let client_secret = key(3);
        let client_key = client_secret.public_key();
        let (client_stream, relay_stream) = duplex(64 * 1024);
        let relay = Relay::new(relay_secret, hub_secret.public_key(), [client_key]).unwrap();
        let relay_for_task = relay.clone();
        tokio::spawn(async move {
            let _ = relay_for_task.accept(relay_stream).await;
        });
        let client = Client::connect(
            client_stream,
            relay.public_key(),
            client_secret,
            hub_secret.public_key(),
        )
        .await
        .unwrap();
        let (hub_stream, hub_relay_stream) = duplex(64 * 1024);
        let relay_for_hub = relay.clone();
        tokio::spawn(async move {
            let _ = relay_for_hub.accept(hub_relay_stream).await;
        });
        let hub = Client::connect_hub(hub_stream, relay.public_key(), hub_secret, [client_key])
            .await
            .unwrap();
        (client, hub, relay)
    }

    #[tokio::test]
    async fn client_and_hub_exchange_packets_and_ping() {
        let (mut client, mut hub, _relay) = start_pair().await;
        assert_eq!(client.server_info().version, crate::PROTOCOL_VERSION);
        assert_eq!(hub.server_info().version, crate::PROTOCOL_VERSION);
        let client_key = client.public_key();
        let hub_key = hub.public_key();
        client.send(hub_key, b"to hub").await.unwrap();
        match hub.recv().await.unwrap() {
            Event::Packet(packet) => {
                assert_eq!(packet.source, client_key);
                assert_eq!(packet.bytes, b"to hub");
            }
            _ => panic!("expected packet"),
        }
        hub.send(client_key, b"from hub").await.unwrap();
        match client.recv().await.unwrap() {
            Event::Packet(packet) => {
                assert_eq!(packet.source, hub_key);
                assert_eq!(packet.bytes, b"from hub");
            }
            _ => panic!("expected packet"),
        }
        assert!(
            tokio::time::timeout(Duration::from_millis(1), client.recv())
                .await
                .is_err()
        );
        hub.send(client_key, b"after cancelled recv").await.unwrap();
        match client.recv().await.unwrap() {
            Event::Packet(packet) => assert_eq!(packet.bytes, b"after cancelled recv"),
            _ => panic!("expected packet after cancelled receive"),
        }
        client.ping(*b"12345678").await.unwrap();
        assert!(matches!(
            client.recv().await.unwrap(),
            Event::Pong([b'1', ..])
        ));
        hub.keep_alive().await.unwrap();
    }

    #[tokio::test]
    async fn client_scope_rejects_other_destinations_and_oversized_packets() {
        let (client, _hub, _relay) = start_pair().await;
        assert_eq!(
            client
                .send(PublicKey::from_bytes([9; 32]), b"no")
                .await
                .unwrap_err()
                .kind(),
            io::ErrorKind::PermissionDenied
        );
        let hub_key = SecretKey::from_bytes([2; 32]).public_key();
        assert_eq!(
            client
                .send(hub_key, &vec![0u8; MAX_PACKET_SIZE + 1])
                .await
                .unwrap_err()
                .kind(),
            io::ErrorKind::InvalidData
        );
    }

    #[tokio::test]
    async fn wrong_server_pin_fails_before_client_info() {
        let relay_secret = key(1);
        let client_secret = key(4);
        let hub_secret = key(2);
        let (client_stream, relay_stream) = duplex(4096);
        let relay = Relay::new(
            relay_secret,
            hub_secret.public_key(),
            [client_secret.public_key()],
        )
        .unwrap();
        let relay_for_task = relay.clone();
        let relay_task = tokio::spawn(async move { relay_for_task.accept(relay_stream).await });
        let result = Client::connect(
            client_stream,
            SecretKey::from_bytes([5; 32]).public_key(),
            client_secret,
            hub_secret.public_key(),
        )
        .await;
        assert!(matches!(result, Err(error) if error.kind() == io::ErrorKind::InvalidData));
        relay_task.abort();
    }

    #[tokio::test]
    async fn rejects_server_info_not_authenticated_by_pinned_server_key() {
        let server_secret = key(41);
        let rogue_secret = key(42);
        let client_secret = key(43);
        let hub_secret = key(44);
        let server_public = server_secret.public_key();
        let (client_stream, mut fake_server) = duplex(4096);
        let server_task = tokio::spawn(async move {
            http_upgrade::server_upgrade(&mut fake_server).await?;
            let mut greeting = Vec::from(MAGIC.as_slice());
            greeting.extend_from_slice(server_public.as_bytes());
            frame::write_frame(&mut fake_server, SERVER_KEY, &greeting).await?;
            let client_frame =
                frame::read_frame(&mut fake_server, KEY_LEN + NONCE_LEN + 4096).await?;
            let client_public = PublicKey::from_bytes(
                client_frame.payload[..KEY_LEN]
                    .try_into()
                    .expect("client key in ClientInfo"),
            );
            let forged = rogue_secret
                .seal(client_public, br#"{"version":2}"#)
                .unwrap();
            frame::write_frame(&mut fake_server, SERVER_INFO, &forged).await
        });
        let result = Client::connect(
            client_stream,
            server_public,
            client_secret,
            hub_secret.public_key(),
        )
        .await;
        assert!(matches!(result, Err(error) if error.kind() == io::ErrorKind::InvalidData));
        server_task.await.unwrap().unwrap();
    }

    #[tokio::test]
    async fn hub_allowlist_is_bounded() {
        let many = (0..MAX_ALLOWED_CLIENTS + 2)
            .map(|n| PublicKey::from_bytes([n as u8; 32]))
            .collect::<Vec<_>>();
        assert!(
            checked_client_set(
                many,
                PublicKey::from_bytes([255; 32]),
                PublicKey::from_bytes([254; 32]),
            )
            .is_err()
        );
    }
}
