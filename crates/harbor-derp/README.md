# harbor-derp

`harbor-derp` implements the Tailscale DERP v2 stream protocol in pure Rust.
It provides an authenticated client and an in-process, hub-and-spoke relay.
The caller supplies the async stream; this crate does not create listeners,
perform TLS, or deploy a relay. Pass a TLS-protected stream (or an equivalent
authenticated channel) to the client or relay APIs.

The wire handshake uses DERP's HTTP upgrade at `/derp`, pins the relay's
X25519 public key, and authenticates the `ClientInfo` and `ServerInfo` JSON
frames using NaCl `crypto_box` compatible authenticated encryption. The
implementation uses RustCrypto's `crypto_secretbox` and `x25519-dalek`
primitives. Secret keys are not printable and are zeroized on drop.

## Client

```rust,ignore
let client = harbor_derp::Client::connect(
    tls_stream,
    relay_key_pin,
    client_secret,
    hub_key,
)
.await?;
client.send(hub_key, encrypted_packet).await?;
```

For the hub endpoint, `Client::connect_hub` takes the relay key pin, the hub
secret key, and the allowed client public keys. It can send only to those
clients, and accepts packets only from that set. Client event reads are
cancellation-safe; independent bounded reader and writer tasks support
simultaneous sends and receives. Call `allow_client` or `remove_client` on a
relay to update its allowlist while it is running.

## Relay

```rust,ignore
let relay = harbor_derp::Relay::new(relay_secret, hub_key, allowed_clients)?;
relay.accept(accepted_tls_stream).await?;
```

Call `accept` for each already accepted, TLS-protected stream. The relay only
routes packets between its single configured hub and an allowlisted client;
it never routes client-to-client traffic. The limit is 253 clients alongside
the hub. Packet payloads are capped at 64 KiB, frame lengths are checked before
allocation, handshake/header reads have deadlines, and per-peer queues are
bounded to provide backpressure.

This crate implements DERP protocol v2 as described by Tailscale's
[`derp.go`](https://github.com/tailscale/tailscale/blob/main/derp/derp.go),
[`derp_client.go`](https://github.com/tailscale/tailscale/blob/main/derp/derp_client.go),
and [`derphttp`](https://github.com/tailscale/tailscale/tree/main/derp/derphttp).
The checked-in [`qa/derp-oracle`](../../qa/derp-oracle/README.md) harness runs
both the upstream Go client against this relay and this client against the
upstream Go server on loopback.
