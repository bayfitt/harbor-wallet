# harbor-tunnel

`harbor-tunnel` is a bounded, sans-I/O WireGuard peer with one IPv4 TCP
connection. It does not create sockets, discover peers, route IP traffic, or
select a UDP/DERP destination. The caller supplies datagrams and virtual
monotonic time, sends returned datagrams, and reads or writes the stream.

Harbor mode keeps its existing client and hub APIs. The client uses
`100.64.0.<assigned_client_octet>/32` and connects only to `100.64.0.1:443`. A
hub instance accepts one configured client public key and that client's
`/32`; only IPv4 TCP packets for that pair and port 443 pass the inner-packet
checks.

Standard mode is client-only. `Tunnel::new_standard_client(StandardConfig,
now_ms)` accepts one peer key, optional PSK, local `/32`, and one Bitcoin node
IPv4 address. It connects only to `bitcoin_ip:bitcoin_port`, where the port
must equal [`BITCOIN_PORT`] for the active build profile (Testnet4 48333,
Signet 38333, Regtest 18444, or Mainnet 8333). It emits ordinary WireGuard
datagrams with no Harbor envelope; the caller maps the opaque `PeerHint` to its
configured standard UDP endpoint. `None` selects the standard no-PSK mode; an
explicit all-zero PSK is rejected.

Both modes have one fixed host route, one WireGuard peer, and one TCP socket.
The endpoint hint is an opaque random label for the caller's address mapping,
not an address.

## Driving a tunnel

Construct Harbor clients and passive hubs with distinct `KeyPair`s, matching
public keys, the same explicit nonzero preshared key, and the same assigned
client octet. Construct a standard client with `StandardConfig`; its outer UDP
endpoint remains caller-owned. Call `start_handshake` on a client with the
current monotonic time and a current TAI64N timestamp. Repeatedly call `poll`
and deliver returned `OutboundDatagram.bytes` to the peer's standard UDP
endpoint and incoming bytes to `feed_datagram`. Once `is_connected()` is true,
`feed_stream` accepts as many bytes as fit and returns that count;
`read_stream` drains received bytes. `outstanding()` reports the queued TCP send
bytes until acknowledged.

Pass time in nondecreasing milliseconds from one monotonic clock. Keep TAI64N
timestamps current for client handshake/rekey messages; `tai64n_now()` is a
fallible system-clock helper. The tunnel has no coordinator, live network
integration, peer discovery, or persistent key storage.

## Bounds and verification

The implementation caps packet queues, per-poll datagrams, inner IP MTU,
TCP buffers, and stream bytes per call. It rejects zero PSKs, invalid or
non-contributory peer keys, invalid client octets, oversized datagrams,
fragmented/non-IPv4/non-TCP inner packets, unexpected IPs, and unexpected
ports. `SystemRng` uses direct fallible OS randomness and latches failures
because WireFeather's RNG trait is infallible. Secret key and PSK copies are
zeroized where owned by this crate.

`cargo test -p harbor-tunnel` covers local client/hub handshaking, bidirectional
TCP data, TCP recovery after a dropped and reordered datagram, standard peer
address/port policy, input bounds, and handshake timeout. The separate
`qa/wireguard-standard/run.sh` smoke test checks the standard mode against
upstream `wireguard-go` in a local userspace network stack and verifies a
Bitcoin-port TCP echo. No public peer, external service, kernel tunnel, or
mobile-target run is involved.

WireFeather is pinned at `=0.3.0` with its default `fast-curve25519` feature.
The `accelerated-crypto`/`ring` feature is not enabled. smoltcp is pinned at
`=0.14.0` with only `std`, `medium-ip`, `proto-ipv4`, and `socket-tcp` features.
