use std::{
    collections::{HashMap, HashSet},
    io,
    sync::{
        Arc, Mutex, RwLock,
        atomic::{AtomicU64, Ordering},
    },
    time::Duration,
};

use serde::{Deserialize, Serialize};
use tokio::{
    io::{AsyncRead, AsyncWrite, WriteHalf, split},
    sync::{mpsc, watch},
    time::{Instant, MissedTickBehavior},
};

use crate::{MAX_ALLOWED_CLIENTS, MAX_PACKET_SIZE};
use crate::{
    crypto::{CryptoError, PublicKey, SecretKey},
    frame::{
        self, CLIENT_INFO, KEEP_ALIVE, KEY_LEN, MAGIC, NONCE_LEN, NOTE_PREFERRED, PEER_GONE, PING,
        PONG, RECV_PACKET, SEND_PACKET, SERVER_INFO, SERVER_KEY,
    },
    http_upgrade,
};

const RELAY_QUEUE: usize = 2;
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
const FRAME_BODY_TIMEOUT: Duration = Duration::from_secs(20);
const KEEP_ALIVE_INTERVAL: Duration = Duration::from_secs(60);

/// An in-process DERP relay policy. The relay accepts only the configured hub
/// and up to 253 client public keys; clients can route only to that hub.
///
/// This type has no listener or TLS functionality. Callers provide an accepted
/// TLS stream to [`Relay::accept`].
pub struct Relay {
    inner: Arc<RelayInner>,
}

struct RelayInner {
    server_secret: SecretKey,
    server_key: PublicKey,
    hub_key: PublicKey,
    allowed_clients: RwLock<HashSet<PublicKey>>,
    sessions: Mutex<HashMap<PublicKey, Session>>,
    next_session: AtomicU64,
}

struct Session {
    id: u64,
    tx: mpsc::Sender<frame::Frame>,
    cancel: watch::Sender<bool>,
}

impl Clone for Relay {
    fn clone(&self) -> Self {
        Self {
            inner: Arc::clone(&self.inner),
        }
    }
}

impl Relay {
    /// Creates an in-process relay with one hub and up to 253 allowed clients.
    pub fn new<I>(
        server_secret: SecretKey,
        hub_key: PublicKey,
        allowed_clients: I,
    ) -> io::Result<Self>
    where
        I: IntoIterator<Item = PublicKey>,
    {
        let server_key = server_secret.public_key();
        if server_key == hub_key {
            return Err(frame::invalid_data("relay server and hub keys must differ"));
        }
        let mut clients = HashSet::new();
        for client in allowed_clients {
            if client == hub_key || client == server_key || !clients.insert(client) {
                return Err(frame::invalid_data(
                    "relay peer list contains the hub, server, or a duplicate key",
                ));
            }
            if clients.len() > MAX_ALLOWED_CLIENTS {
                return Err(frame::invalid_data(format!(
                    "relay client allowlist exceeds {MAX_ALLOWED_CLIENTS} peers"
                )));
            }
        }
        Ok(Self {
            inner: Arc::new(RelayInner {
                server_secret,
                server_key,
                hub_key,
                allowed_clients: RwLock::new(clients),
                sessions: Mutex::new(HashMap::new()),
                next_session: AtomicU64::new(1),
            }),
        })
    }

    /// Returns the public key that clients must pin during connection setup.
    pub fn public_key(&self) -> PublicKey {
        self.inner.server_key
    }

    /// Adds a client to the live relay allowlist.
    pub fn allow_client(&self, client: PublicKey) -> io::Result<bool> {
        if client == self.inner.hub_key || client == self.inner.server_key {
            return Err(frame::invalid_data("hub and relay keys cannot be clients"));
        }
        let mut allowed = self
            .inner
            .allowed_clients
            .write()
            .map_err(|_| io::Error::other("relay allowlist lock poisoned"))?;
        if allowed.contains(&client) {
            return Ok(false);
        }
        if allowed.len() >= MAX_ALLOWED_CLIENTS {
            return Err(frame::invalid_data(format!(
                "relay client allowlist exceeds {MAX_ALLOWED_CLIENTS} peers"
            )));
        }
        allowed.insert(client);
        Ok(true)
    }

    /// Removes a client immediately and cancels its active stream, if present.
    pub fn remove_client(&self, client: PublicKey) -> io::Result<bool> {
        let removed = self
            .inner
            .allowed_clients
            .write()
            .map_err(|_| io::Error::other("relay allowlist lock poisoned"))?
            .remove(&client);
        if !removed {
            return Ok(false);
        }
        let session = self
            .inner
            .sessions
            .lock()
            .map_err(|_| io::Error::other("relay session lock poisoned"))?
            .remove(&client);
        if let Some(session) = session {
            let _ = session.cancel.send(true);
        }
        self.notify_gone(self.inner.hub_key, client, 0)?;
        Ok(true)
    }

    /// Performs HTTP upgrade, the authenticated DERP v2 handshake, and then
    /// relays frames for one already TLS-protected stream until it closes.
    pub async fn accept<S>(&self, mut stream: S) -> io::Result<()>
    where
        S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        http_upgrade::server_upgrade(&mut stream).await?;
        let mut greeting = Vec::with_capacity(MAGIC.len() + KEY_LEN);
        greeting.extend_from_slice(MAGIC);
        greeting.extend_from_slice(self.inner.server_key.as_bytes());
        frame::write_frame(&mut stream, SERVER_KEY, &greeting).await?;

        let client_frame = tokio::time::timeout(
            HANDSHAKE_TIMEOUT,
            frame::read_frame(&mut stream, KEY_LEN + NONCE_LEN + 64 * 1024),
        )
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "DERP ClientInfo timed out"))??;
        if client_frame.typ != CLIENT_INFO || client_frame.payload.len() < KEY_LEN + NONCE_LEN + 16
        {
            return Err(frame::invalid_data("invalid DERP ClientInfo frame"));
        }
        let client_key = PublicKey::from_bytes(
            client_frame.payload[..KEY_LEN]
                .try_into()
                .expect("checked ClientInfo key length"),
        );
        let role = if client_key == self.inner.hub_key {
            Role::Hub
        } else {
            if !self.is_allowed(client_key)? {
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    "DERP client key is not allowlisted",
                ));
            }
            Role::Client
        };
        let client_info = self
            .inner
            .server_secret
            .open(client_key, &client_frame.payload[KEY_LEN..])
            .map_err(crypto_error)?;
        let client_info: ClientInfoWire = serde_json::from_slice(&client_info)
            .map_err(|error| frame::invalid_data(format!("decode DERP ClientInfo: {error}")))?;
        if client_info.version != crate::PROTOCOL_VERSION {
            return Err(frame::invalid_data(format!(
                "DERP client protocol version {} is not v2",
                client_info.version
            )));
        }
        let _can_ack_pings = client_info.can_ack_pings;

        let server_info = serde_json::to_vec(&ServerInfoWire {
            version: crate::PROTOCOL_VERSION,
            token_bucket_bytes_per_second: 0,
            token_bucket_bytes_burst: 0,
        })
        .map_err(|error| frame::invalid_data(format!("encode DERP ServerInfo: {error}")))?;
        let sealed_server_info = self
            .inner
            .server_secret
            .seal(client_key, &server_info)
            .map_err(crypto_error)?;
        frame::write_frame(&mut stream, SERVER_INFO, &sealed_server_info).await?;

        let id = self.inner.next_session.fetch_add(1, Ordering::Relaxed);
        let (out_tx, out_rx) = mpsc::channel(RELAY_QUEUE);
        let (cancel_tx, cancel_rx) = watch::channel(false);
        {
            let mut sessions = self
                .inner
                .sessions
                .lock()
                .map_err(|_| io::Error::other("relay session lock poisoned"))?;
            if sessions.contains_key(&client_key) {
                return Err(io::Error::new(
                    io::ErrorKind::AlreadyExists,
                    "DERP public key already has a live connection",
                ));
            }
            sessions.insert(
                client_key,
                Session {
                    id,
                    tx: out_tx.clone(),
                    cancel: cancel_tx.clone(),
                },
            );
        }
        let (reader, writer) = split(stream);
        let writer_cancel = cancel_tx.subscribe();
        let writer_cancel_tx = cancel_tx.clone();
        let writer_task = tokio::spawn(async move {
            run_relay_writer(writer, out_rx, writer_cancel, writer_cancel_tx).await;
        });
        let mut reader_cancel = cancel_rx;
        let read_result = self
            .read_client_frames(reader, client_key, role, out_tx, &mut reader_cancel)
            .await;
        let _ = cancel_tx.send(true);
        self.remove_session(client_key, id, role)?;
        let _ = writer_task.await;
        read_result
    }

    fn is_allowed(&self, peer: PublicKey) -> io::Result<bool> {
        self.inner
            .allowed_clients
            .read()
            .map(|allowed| allowed.contains(&peer))
            .map_err(|_| io::Error::other("relay allowlist lock poisoned"))
    }

    fn remove_session(&self, peer: PublicKey, id: u64, role: Role) -> io::Result<()> {
        let (removed, hub_tx, client_txs) = {
            let mut sessions = self
                .inner
                .sessions
                .lock()
                .map_err(|_| io::Error::other("relay session lock poisoned"))?;
            let removed = sessions
                .get(&peer)
                .is_some_and(|session| session.id == id)
                .then(|| sessions.remove(&peer))
                .flatten();
            let hub_tx = sessions
                .get(&self.inner.hub_key)
                .map(|session| session.tx.clone());
            let clients = if role == Role::Hub {
                sessions
                    .iter()
                    .filter(|(key, _)| **key != self.inner.hub_key)
                    .map(|(_, session)| session.tx.clone())
                    .collect::<Vec<_>>()
            } else {
                Vec::new()
            };
            (removed, hub_tx, clients)
        };
        if removed.is_some() {
            if role == Role::Client {
                if let Some(tx) = hub_tx {
                    let _ = tx.try_send(peer_gone(peer, 0));
                }
            } else {
                for tx in client_txs {
                    let _ = tx.try_send(peer_gone(peer, 0));
                }
            }
        }
        Ok(())
    }

    fn notify_gone(&self, destination: PublicKey, gone: PublicKey, reason: u8) -> io::Result<()> {
        let tx = self
            .inner
            .sessions
            .lock()
            .map_err(|_| io::Error::other("relay session lock poisoned"))?
            .get(&destination)
            .map(|session| session.tx.clone());
        if let Some(tx) = tx {
            let _ = tx.try_send(peer_gone(gone, reason));
        }
        Ok(())
    }

    async fn read_client_frames<R>(
        &self,
        mut reader: tokio::io::ReadHalf<R>,
        sender: PublicKey,
        role: Role,
        self_tx: mpsc::Sender<frame::Frame>,
        cancel: &mut watch::Receiver<bool>,
    ) -> io::Result<()>
    where
        R: AsyncRead + AsyncWrite + Unpin,
    {
        loop {
            let incoming = frame::read_frame_cancellable_deadline(
                &mut reader,
                KEY_LEN + MAX_PACKET_SIZE,
                cancel,
                FRAME_BODY_TIMEOUT,
            )
            .await?;
            match incoming.typ {
                SEND_PACKET => {
                    if incoming.payload.len() < KEY_LEN
                        || incoming.payload.len() > KEY_LEN + MAX_PACKET_SIZE
                    {
                        return Err(frame::invalid_data("invalid DERP send packet length"));
                    }
                    let destination = PublicKey::from_bytes(
                        incoming.payload[..KEY_LEN]
                            .try_into()
                            .expect("checked send destination"),
                    );
                    self.route(
                        sender,
                        role,
                        destination,
                        &incoming.payload[KEY_LEN..],
                        &self_tx,
                    )?;
                }
                PING if incoming.payload.len() == 8 => {
                    self_tx
                        .try_send(frame::Frame {
                            typ: PONG,
                            payload: incoming.payload,
                        })
                        .map_err(|_| {
                            io::Error::new(io::ErrorKind::BrokenPipe, "DERP relay writer stopped")
                        })?;
                }
                PONG if incoming.payload.len() == 8 => {}
                PONG => return Err(frame::invalid_data("invalid DERP pong length")),
                KEEP_ALIVE if incoming.payload.is_empty() => {}
                KEEP_ALIVE => return Err(frame::invalid_data("invalid DERP keepalive length")),
                NOTE_PREFERRED if incoming.payload.len() == 1 => {}
                NOTE_PREFERRED => {
                    return Err(frame::invalid_data("invalid DERP preferred-note length"));
                }
                _ => {}
            }
        }
    }

    fn route(
        &self,
        sender: PublicKey,
        role: Role,
        destination: PublicKey,
        packet: &[u8],
        sender_tx: &mpsc::Sender<frame::Frame>,
    ) -> io::Result<()> {
        let permitted = match role {
            Role::Hub => self.is_allowed(destination)?,
            Role::Client => destination == self.inner.hub_key,
        };
        if !permitted {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "DERP relay destination violates hub-only routing policy",
            ));
        }
        if role == Role::Client && sender == destination {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "DERP clients may send only to the hub",
            ));
        }
        let target = self
            .inner
            .sessions
            .lock()
            .map_err(|_| io::Error::other("relay session lock poisoned"))?
            .get(&destination)
            .map(|session| session.tx.clone());
        let Some(target) = target else {
            let _ = sender_tx.try_send(peer_gone(destination, 1));
            return Ok(());
        };
        let mut payload = Vec::with_capacity(KEY_LEN + packet.len());
        payload.extend_from_slice(sender.as_bytes());
        payload.extend_from_slice(packet);
        match target.try_send(frame::Frame {
            typ: RECV_PACKET,
            payload,
        }) {
            Ok(()) | Err(mpsc::error::TrySendError::Full(_)) => Ok(()),
            Err(mpsc::error::TrySendError::Closed(_)) => {
                let _ = sender_tx.try_send(peer_gone(destination, 1));
                Ok(())
            }
        }
    }
}

#[derive(Clone, Copy, Eq, PartialEq)]
enum Role {
    Hub,
    Client,
}

#[derive(Deserialize)]
struct ClientInfoWire {
    #[serde(default)]
    version: u8,
    #[serde(default, rename = "CanAckPings")]
    can_ack_pings: bool,
}

#[derive(Serialize)]
struct ServerInfoWire {
    version: u8,
    #[serde(rename = "TokenBucketBytesPerSecond", skip_serializing_if = "is_zero")]
    token_bucket_bytes_per_second: u64,
    #[serde(rename = "TokenBucketBytesBurst", skip_serializing_if = "is_zero")]
    token_bucket_bytes_burst: u64,
}

fn is_zero(value: &u64) -> bool {
    *value == 0
}

async fn run_relay_writer<W>(
    mut writer: WriteHalf<W>,
    mut outbound: mpsc::Receiver<frame::Frame>,
    mut cancel: watch::Receiver<bool>,
    cancel_tx: watch::Sender<bool>,
) where
    W: AsyncRead + AsyncWrite + Unpin,
{
    let mut keepalive =
        tokio::time::interval_at(Instant::now() + KEEP_ALIVE_INTERVAL, KEEP_ALIVE_INTERVAL);
    keepalive.set_missed_tick_behavior(MissedTickBehavior::Delay);
    loop {
        tokio::select! {
            biased;
            changed = cancel.changed() => {
                if changed.is_err() || *cancel.borrow() {
                    break;
                }
            }
            outgoing = outbound.recv() => {
                let Some(outgoing) = outgoing else { break; };
                if frame::write_frame(&mut writer, outgoing.typ, &outgoing.payload).await.is_err() {
                    break;
                }
            }
            _ = keepalive.tick() => {
                if frame::write_frame(&mut writer, KEEP_ALIVE, &[]).await.is_err() {
                    break;
                }
            }
        }
    }
    let _ = tokio::io::AsyncWriteExt::shutdown(&mut writer).await;
    let _ = cancel_tx.send(true);
}

fn peer_gone(peer: PublicKey, reason: u8) -> frame::Frame {
    let mut payload = Vec::with_capacity(KEY_LEN + 1);
    payload.extend_from_slice(peer.as_bytes());
    payload.push(reason);
    frame::Frame {
        typ: PEER_GONE,
        payload,
    }
}

fn crypto_error(error: CryptoError) -> io::Error {
    frame::invalid_data(error.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Client, Event, Packet};
    use tokio::io::duplex;

    fn key(byte: u8) -> SecretKey {
        SecretKey::from_bytes([byte; 32])
    }

    #[tokio::test]
    async fn two_clients_route_only_through_hub() {
        let server_key = key(1);
        let hub_secret = key(2);
        let first_secret = key(3);
        let second_secret = key(4);
        let first_key = first_secret.public_key();
        let second_key = second_secret.public_key();
        let relay =
            Relay::new(server_key, hub_secret.public_key(), [first_key, second_key]).unwrap();
        let (hub_stream, hub_server) = duplex(1024 * 1024);
        let relay_hub = relay.clone();
        tokio::spawn(async move { relay_hub.accept(hub_server).await });
        let mut hub = Client::connect_hub(
            hub_stream,
            relay.public_key(),
            hub_secret,
            [first_key, second_key],
        )
        .await
        .unwrap();
        let (first_stream, first_server) = duplex(1024 * 1024);
        let relay_first = relay.clone();
        tokio::spawn(async move { relay_first.accept(first_server).await });
        let first = Client::connect(
            first_stream,
            relay.public_key(),
            first_secret,
            hub.public_key(),
        )
        .await
        .unwrap();
        let (second_stream, second_server) = duplex(1024 * 1024);
        let relay_second = relay.clone();
        tokio::spawn(async move { relay_second.accept(second_server).await });
        let mut second = Client::connect(
            second_stream,
            relay.public_key(),
            second_secret,
            hub.public_key(),
        )
        .await
        .unwrap();

        first.send(hub.public_key(), b"to hub").await.unwrap();
        let incoming = hub.recv().await.unwrap();
        assert!(
            matches!(incoming, Event::Packet(Packet { source, bytes }) if source == first_key && bytes == b"to hub")
        );
        hub.send(second_key, b"to second").await.unwrap();
        let incoming = second.recv().await.unwrap();
        assert!(
            matches!(incoming, Event::Packet(Packet { source, bytes }) if source == hub.public_key() && bytes == b"to second")
        );
        assert_eq!(
            first
                .send(second_key, b"forbidden")
                .await
                .unwrap_err()
                .kind(),
            io::ErrorKind::PermissionDenied
        );
    }

    #[tokio::test]
    async fn allowlist_can_attach_and_detach_live_clients() {
        let relay = Relay::new(key(11), key(12).public_key(), []).unwrap();
        let client = key(13).public_key();
        assert!(relay.allow_client(client).unwrap());
        assert!(!relay.allow_client(client).unwrap());
        assert!(relay.remove_client(client).unwrap());
        assert!(!relay.remove_client(client).unwrap());
    }

    #[tokio::test]
    async fn removing_an_active_client_closes_its_stream() {
        let relay = Relay::new(key(14), key(15).public_key(), []).unwrap();
        let client_secret = key(16);
        let client_key = client_secret.public_key();
        relay.allow_client(client_key).unwrap();
        let (client_stream, relay_stream) = duplex(4096);
        let relay_for_task = relay.clone();
        let relay_task = tokio::spawn(async move { relay_for_task.accept(relay_stream).await });
        let mut client = Client::connect(
            client_stream,
            relay.public_key(),
            client_secret,
            key(15).public_key(),
        )
        .await
        .unwrap();
        assert!(relay.remove_client(client_key).unwrap());
        let received = tokio::time::timeout(Duration::from_secs(1), client.recv())
            .await
            .expect("detached client closed promptly");
        assert!(received.is_err());
        let _ = relay_task.await;
    }

    #[tokio::test(start_paused = true)]
    async fn relay_writer_emits_periodic_keepalive() {
        let (mut peer, stream) = tokio::io::duplex(64);
        let (_reader, writer) = split(stream);
        let (_out_tx, outbound) = mpsc::channel(1);
        let (cancel_tx, cancel_rx) = watch::channel(false);
        let writer_task = tokio::spawn(run_relay_writer(
            writer,
            outbound,
            cancel_rx,
            cancel_tx.clone(),
        ));
        tokio::task::yield_now().await;
        tokio::time::advance(KEEP_ALIVE_INTERVAL).await;
        tokio::task::yield_now().await;
        let keepalive =
            tokio::time::timeout(Duration::from_secs(1), frame::read_frame(&mut peer, 0))
                .await
                .expect("keepalive deadline")
                .unwrap();
        assert_eq!(keepalive.typ, KEEP_ALIVE);
        assert!(keepalive.payload.is_empty());
        let _ = cancel_tx.send(true);
        writer_task.await.unwrap();
    }

    #[tokio::test]
    async fn rejects_invalid_allowlist_sizes_and_duplicates() {
        let server = key(21);
        let hub = key(22);
        let clients = (0..=u8::MAX)
            .map(|n| PublicKey::from_bytes([n; 32]))
            .collect::<Vec<_>>();
        assert!(Relay::new(server, hub.public_key(), clients).is_err());
        let duplicate = key(23).public_key();
        assert!(Relay::new(key(24), key(25).public_key(), [duplicate, duplicate]).is_err());
    }
}
