# Experimental Jade Blind PIN

`blind-pin` contains an opt-in Rust relay for Blockstream Jade's Blind PIN v2
messages and an experimental v2 oracle implementation. The default build does
not enable either protocol feature. This code has not been tested against Jade
hardware and is not ready to protect a wallet holding funds.

## Android relay API

Enable `experimental-jade`. The relay does not open a socket, pick a server,
store a PIN, or parse Jade's encrypted payload. Pass the full JSON-RPC reply
from Jade's `auth_user` request and an exact URL from the `urls` field:

```rust,ignore
use blind_pin::{prepare_oracle_request, apply_oracle_response};

let request = prepare_oracle_request(&jade_reply, selected_jade_url)?;
// Route request.url and request.body through the caller's selected Tor/HTTP client.
let jade_pin_rpc = apply_oracle_response(&request, &response_body)?;
// Send jade_pin_rpc back to Jade as its `pin` method reply.
```

`prepare_oracle_request` accepts only a Jade request marked `POST`, `accept:
json`, and `on-reply: pin`. It requires the selected URL to be one Jade offered,
supports the v2 base64 `data` envelope, and never falls back to a default host.
`apply_oracle_response` validates the encrypted v2 reply length and creates
the matching Jade `pin` request. `cancellation_message` creates the Jade
`cancel` method message when the user aborts the unlock.

The caller owns endpoint selection, Tor isolation, TLS policy, timeouts, and
request cancellation. The URL supplied by Jade may be an onion URL, an HTTPS
URL, or an IPv4 loopback HTTP URL for a self-hosted oracle. The relay accepts
`http://127.0.0.1/...` and `.onion` HTTP endpoints, but rejects `localhost`,
IPv6 loopback, and other cleartext hosts. Use a distinct, one-shot network lane
for each user-started unlock. The app must show which endpoint was selected
before sending the opaque request.

The relay currently supports protocol v2 only. It rejects v1's separate
`start_handshake` flow and rejects malformed or oversized data before transport.
The Jade payload is ciphertext from Jade to its oracle; the phone does not know
the PIN or seed. These boundaries match Jade's documented `auth_user`/`pin`
exchange and the Blockstream server's one-roundtrip v2 envelope.

## Optional Rust oracle core

Enable `experimental-server` to use `oracle::Oracle`. `Oracle::from_private_key`
loads a 32-byte static server key, `public_key_hex` returns the compressed key
to pin on Jade, and `handle_http` accepts `/set_pin` or `/get_pin` plus the
Blockstream JSON request body. The implementation uses secp256k1 ECDH,
Blockstream's BIP341-tweaked ephemeral key, HMAC-SHA512 key derivation,
AES-256-CBC, and HMAC-SHA256. The oracle stores only a hash of the PIN secret
and encrypted per-device records, enforces a monotonic replay counter, and
removes a record after three failed PIN attempts.

`Oracle::initialize` creates a new static key file with mode 0600 and a private
record directory with mode 0700; `Oracle::open_from_files` reopens them.
`FilePinStore` persists the encrypted reference-format records atomically, but
does not coordinate multiple processes. A server adapter must keep one writer
or provide an external process lock and must commit state before replying.
`MemoryPinStore` exists for tests only. This crate provides no HTTP listener or
server binary. Do not deploy the in-memory store or run multiple file-store
writers against the same directory.

## Verification boundary

The Rust tests cover payload validation, encrypted record integrity, and the
oracle's protocol transitions. They do not establish compatibility with Jade
firmware, secure hardware behavior, operator storage safety, or parity with all
Blockstream production server cases. Until independent review and hardware
interoperability testing are complete, use Jade's supported reference oracle
or recovery phrase for real wallets.

## Experimental IPv4 loopback daemon

With `experimental-server`, the `harbor-pin` binary provides a serial, single
writer HTTP service for `/get_pin`, `/set_pin`, and `/health`. It binds only
`127.0.0.1` at the profile-specific Jade PIN port used by the transport service
probe: 8807 on Testnet4, 8907 on Mainnet, 9007 on Signet, and 9107 on Regtest.
The health response is `{"ok":true,"network":"<profile>","service":"pin"}`.

```sh
cargo run -p blind-pin --features experimental-server --bin harbor-pin -- serve \
  --private-key /private/path/oracle.key \
  --records-dir /private/path/pins
```

The daemon requires an existing owner-only 32-byte private key and an owner-only
records directory. It never generates credentials. An onion service can forward
to this loopback port; the oracle process itself does not listen on a LAN or
public address and does not launch Tor. Only one process should write to a
records directory at a time.

References:

- [Blockstream Blind PIN server](https://github.com/Blockstream/blind_pin_server)
- [Jade `auth_user` and `pin` protocol](https://github.com/Blockstream/Jade/blob/master/docs/index.rst)
- [Jade Blind PIN client](https://github.com/Blockstream/Jade/blob/master/main/process/pinclient.c)
