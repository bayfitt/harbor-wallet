# Active-profile hosted companion

`companion` is a Rust CLI and private multi-tenant watchtower service bound to
the build-selected `harbor-net` profile. Testnet4 is the default; Regtest and
Signet are opt-in, and Mainnet is labelled `MAINNET`. Each profile has
an isolated data directory and profile-specific signature domains. Each tenant
has separate keys, state, vaults, event sequence, and replay ledger. The
default service never broadcasts transactions or signs Bitcoin input scripts.
The optional observer has a separate, explicit cold-cancellation relay mode;
Mainnet requires its own exact acknowledgement phrase.

Select one network feature per build (a conflicting feature union fails closed
to Testnet4): `regtest`, `signet`, or `mainnet`. For example,
`cargo run -p companion --features 'observer,mainnet' -- relay-ack` prints the
exact Mainnet cancellation phrase. Keep separate profile builds and data
directories; the CLI places state under `<base>/<profile>` except when it is
reading a pre-existing unscoped Testnet4 store for migration.

## Create and run the service

```sh
cargo run -p companion -- --help
cargo run -p companion -- init --data-dir "$HOME/.local/share/netac-companion"
cargo run -p companion -- serve \
  --data-dir "$HOME/.local/share/netac-companion" \
  --listen 127.0.0.1:8787 \
  --admin-listen 127.0.0.1:8788
```

The tenant API binds only to loopback. A separately managed onion service can
forward its typed tenant requests to `127.0.0.1:8787`; it must never forward to
the administration socket at `127.0.0.1:8788`. The server does not create an
onion service or choose an outbound route. The tenant listener uses eight
workers and a bounded queue of 32 connections; when that capacity is full, new
requests receive HTTP 503. The administration listener processes one request
at a time. Both listeners apply an absolute five-second read deadline and a
separate absolute five-second response-write deadline. Trickling bytes cannot
restart those deadlines and monopolize a worker or the administration
listener.

`init` creates a private data directory and a 32-byte random local admin token
at `admin.token`. Keep it local. Administration commands read that file and
send it only to the separately bound loopback admin listener. It is not an API
credential and is not accepted on the tenant port.

For a user-level systemd daemon, install the binary at
`~/.local/bin/companion`, copy `companion.service` to
`~/.config/systemd/user/companion.service`, then run
`systemctl --user enable --now companion.service` after `init`.

## Invite and enroll tenants

Create a private one-time invitation through the local admin port:

```sh
companion invite --data-dir "$HOME/.local/share/netac-companion" \
  --tenant-id alice --label "Alice wallet"
```

For a wallet-ready invite that pins the independent observer key before a
tenant claims it, supply all three optional fields together:

```sh
companion invite --data-dir "$HOME/.local/share/netac-companion" \
  --tenant-id alice --label "Alice wallet" \
  --service recovery \
  --onion "<56-char-v3-service>.onion" \
  --event-pubkey "$OBSERVER_EVENT_PUBKEY"
```

`--service` accepts `recovery` or `clawback`; `--onion` must be a 56-character
lowercase v3 onion hostname without a port. The CLI validates all values before
creating the invitation. When all three are supplied, it prints one combined
JSON object with `network`, `service`, `onion`, `tenant_id`,
`claim_token_hex`, `server_pubkey_hex`, and `event_pubkey_hex`. The observer
event key is pinned in private tenant metadata and is independent of the phone
authentication key.

For the optional Linux observer, keep the corresponding private event key in a
separate local file with mode 0600, then import it by tenant ID:

```sh
install -d -m 700 "$HOME/.config/netac-companion"
companion generate-observer-key \
  --key-file "$HOME/.config/netac-companion/alice-event.key" \
  > "$HOME/.config/netac-companion/alice-event.pub"
EVENT_PUBKEY=$(cat "$HOME/.config/netac-companion/alice-event.pub")

companion invite --data-dir "$HOME/.local/share/netac-companion" \
  --tenant-id alice --label "Alice wallet" \
  --event-pubkey "$EVENT_PUBKEY"

companion import-observer-key \
  --data-dir "$HOME/.local/share/netac-companion" \
  --tenant-id alice \
  --key-file "$HOME/.config/netac-companion/alice-event.key"
```

`generate-observer-key` prints only the public key hex; the private 0600 key is
written atomically to a new file. If it is generated directly in
`observer-keys/<tenant>.key`, the import step is unnecessary. Otherwise, import
the source key after inviting the tenant. The import checks that the key
matches the event public key pinned in the invitation and writes it to the
private `observer-keys/` directory. Keep a different event key file for every
tenant. The event signing key is separate from the server's per-tenant response
key.

The response contains `tenant_id`, a 32-byte random `claim_token_hex`, and that
tenant's compressed SEC1 `server_pubkey_hex`. Transfer this invitation over a
private channel and pin the server key from the same receipt. The token is
shown once. The service stores only
`SHA256("netac-companion-invite-v1\0" || token_bytes)` in private
`admin.json`; it does not store the bearer token itself. A tenant ID cannot be
reused after revocation.

The phone chooses a fresh 16–64-byte nonce and sends this JSON to
`POST /v1/enroll`:

```json
{
  "tenant_id": "alice",
  "claim_token_hex": "<one-time 32-byte token>",
  "auth_pubkey_hex": "<phone SEC1 public key>",
  "event_pubkey_hex": "<trusted event signer SEC1 public key>",
  "nonce_hex": "<16–64 random bytes as hex>",
  "signature_hex": "<64-byte low-S ECDSA r||s signature as hex>"
}
```

`signature_hex` is over this SHA-256 prehash:

```text
SHA256(
  "netac-companion-enroll-v1\0" ||
  u32be(len(tenant_id)) || tenant_id_utf8 ||
  SHA256("netac-companion-invite-v1\0" || token_bytes) ||
  u16be(len(auth_sec1)) || auth_sec1 ||
  u16be(len(event_sec1)) || event_sec1 ||
  u16be(len(nonce)) || nonce_bytes
)
```

On success, the service returns an enrollment receipt signed with the pinned
tenant server key. Verify the `X-Companion-Response-Signature` against the key
from the private invitation, then confirm the receipt's tenant, network, and
server key. If the invitation pinned an event key, the enrollment key must
match it. If the response is lost after the one-time claim, use the phone key
to query `GET /v1/tenant/status`; do not reuse the token to create another
tenant. `companion::client::enrollment_request` and
`verify_enrollment_response` implement this flow.

## Signed tenant API

Only `GET /health` and `POST /v1/enroll` are unauthenticated. Every other path
on the tenant listener requires these headers:

```text
X-Companion-Tenant: alice
X-Companion-Nonce: <fresh 16–64-byte nonce as lowercase hex>
X-Companion-Signature: <64-byte low-S ECDSA r||s signature as hex>
```

The request signature is over `SHA256` of this exact UTF-8 message, using
uppercase method, exact path, lowercase body hash and lowercase nonce hex:

```text
netac-companion-http-v1\0{METHOD}\n{PATH}\n{hex(SHA256(body_bytes))}\n{tenant_id}\n{nonce_hex}
```

The server verifies the signature under the enrolled phone key, then persists
the nonce before running the operation. Failed or unknown signed operations
also consume their nonce. Replays are rejected across restarts. Each tenant has
its own 100,000-entry replay limit; at the cap, requests fail closed. The client
must generate unpredictable nonces; the library accepts the nonce as input and
does not supply an entropy source.

Authenticated responses include `X-Companion-Response-Signature`. The server
signs the exact response body bytes and binds the tenant, request method/path,
request nonce, status code, and lowercase hex SHA-256 body hash:

```text
SHA256(
  "netac-companion-response-v1\0" ||
  u16be(status) ||
  u32be(len(tenant_id)) || tenant_id_utf8 ||
  u16be(len(method)) || method_ascii ||
  u16be(len(path)) || path_ascii ||
  u16be(len(nonce)) || nonce_bytes ||
  hex(SHA256(response_body_bytes))_ascii
)
```

The response key is the tenant-specific key supplied by the invite receipt.
HTTP Host and Content-Type are not signed; method, path, exact body bytes,
tenant ID, and nonce are signed. The server accepts HTTP/1.1 `GET` and `POST`,
up to 4 KB of headers and 512 KB of body, requires one Host and exact
Content-Length, rejects duplicate headers, transfer-encoding, content
compression, pipelining, and trailing bytes, and closes every connection.

| Method and path | Purpose |
| --- | --- |
| `GET /health` | Liveness and active profile; `ordinary_transaction_broadcast` is always false, while `pinned_cancel_to_cold_relay_configured` reports whether the explicitly configured observer may relay only operator-pinned cold-cancel templates |
| `POST /v1/enroll` | Claim a one-time invitation with the phone signature |
| `GET /v1/tenant/status` | Tenant-specific height, event sequence, vault count and pinned keys |
| `GET /v1/vaults` | List only this tenant's vault policy summaries |
| `POST /v1/vaults` | Add one bounded tenant vault policy |
| `POST /v1/challenge` | Compute the digest for an exact pinned transaction and nonce |
| `POST /v1/authorize` | Check configured phone/hardware policy and return the exact pinned transaction |
| `POST /v1/events` | Verify and apply a signed mempool or block event |
| `POST /v1/cpfp-budget` | Calculate a bounded fee budget; does not build a child |

The `/health` relay field is a configuration snapshot, not a continuing
observer-thread liveness check or a receipt that a cancellation was accepted
or included. Only the separately configured observer can relay a pinned
`CancelToCold` template; the ordinary tenant API does not broadcast arbitrary
transactions.

Admin-only routes exist exclusively on the admin listener:

| Method and path | Purpose |
| --- | --- |
| `POST /admin/invite` | Create a one-time tenant invitation |
| `POST /admin/revoke` | Disable the selected tenant and release its runtime writer lock |
| `GET /admin/clients` | List non-secret tenant metadata |

`companion::client::TenantClient` constructs the signed routes and verifies
responses. It does not open sockets. Use `encode_http1(Some("<onion-host>"))`
or configure `with_host_header` with the onion hostname without a port; the
transport may also add Host. No Authorization bearer token is used on the
tenant API.

Example client API flow:

```rust,ignore
let client = TenantClient::new("alice", &invitation.server_pubkey_hex, phone_signer)?
    .with_host_header("<56-char-v3-service>.onion")?;
let request = client.get_status(&nonce_hex)?;
let wire = request.encode_http1(None)?;
// Send `wire` through the caller's explicitly selected transport.
let response = parse_http1_response(&received_bytes)?;
let status: TenantStatus = request.verify_json_response(&response, 200)?;
```

The client crate also has `add_vault`, `challenge`, `authorize`, `submit_event`,
and `cpfp_budget`. `TenantClient::validate_vault_config` performs the exact
server-side vault checks locally, including confirming its phone key matches
the authenticated tenant signer, before `add_vault` builds an upload request.
`ClientSigner` is a caller-owned interface, so phone key storage and hardware
signing remain outside the companion library.

## Vault policies, events, and limits

Vault onboarding supplies exact, already signed transaction templates and the
operator-established input value sum. The companion checks parsed txid/raw-byte
consistency, duplicate inputs, allowed output scripts, a fixed cold script for
cancellation templates, configured amount/fee/rate caps, and optional PSBT v0
structural consistency. It does not prove prevout values, execute Bitcoin
scripts, verify transaction signatures, or establish consensus validity.

The policies are `phone_hardware`, `phone_server`, or `all`. The phone and
hardware signatures authorize the same transaction-bound prehash. A companion
server signature is an application authorization receipt; it is **not** a
Bitcoin input signature. The service returns only the exact pinned transaction
bytes and never broadcasts them. `cancel_to_cold` is restricted to the fixed
cold script. CPFP output is arithmetic subject to fee caps and is not a child
transaction.

For server-side P2WSH cancellation verification, `VaultConfig` may include an
optional `script_policy` object with `hot_pubkey_hex`, `unvault_pubkey_hex`,
`cold_pubkey_hex`, and `delay_blocks`. Older/watch-only payloads deserialize
with this field absent. The optional recovery countdown delay must equal the
script's CSV delay. Missing script metadata is permitted for ordinary
authorization/watch-only use, but the observer will refuse to relay a
cancellation for that vault.

Signed event payloads contain the active profile name, a strictly increasing
sequence, `kind` (`mempool`, `block`, `reorg_start` or `reorg_commit`), optional
block height/hash (required for blocks and reorganization boundaries), up to
500 txids, up to 500 input-spend observations, optional versioned reorganization
anchors, and `observed_at`. Reorganization start atomically rolls the tenant
cursor back to the common fork and persists a replay marker. Replay block events
must carry the same anchors; commit is accepted only at the signed target. The
observer rechecks tenant cursors against the locally validated active chain on
startup and restarts replay when a persisted cursor is stale. `signature_hex` covers the
`netac-companion-event-v1\0` domain prefix, the active profile name, and the
Rust `serde_json` serialization of the `event` value. The event public key is selected at
enrollment. Sequence and block height checks are enforced; provider history is
not made trustworthy by a signature alone. Run a trusted observer adapter
that validates the active profile's chain source before signing events.

`recovery_watch` returns `max(confirmation_height + delay_blocks - height, 0)`
with `advisory_only: true`. It is a reminder only. Because the watch stores no
transaction ID or confirmation block hash, a reorganization permanently sets
`reorganization_recheck_required` on countdowns and `recovery_watch_recheck_required`
in tenant status. The operator must independently verify the new-chain
confirmation and re-establish the watch; the current API does not clear that
flag in place. The daemon does not execute Liana scripts or construct recovery
transactions. No mainnet value or live-fund guarantee is implied.

The optional Rust `observer` feature adds `advance_header_chain` and
`observe_spends` over the chain crate's active-profile Electrum client. It uses
the optional `transport` dependency through an explicit `Recovery` role and has
no `sync-engine` dependency. Confirmed observations require a locally
validated header at the reported height and a matching transaction Merkle
proof. Start from the locally validated genesis chain for full ancestry, or
provide a distinctly labeled trusted snapshot context. Electrum height and
mempool claims remain remote claims; mempool membership has no inclusion proof.
The observer bounds each tenant to 256 watched outpoints and each scan to
20,000 history candidates, and fails closed when parent transactions or trusted
headers are unavailable. Confirmed spends require validated headers and a
matching Merkle proof. Mempool status remains an Electrum server claim. Each
tenant's separate event key must be imported from an owner-only key file and
match its invitation-pinned event public key. `companion import-observer-key`
installs that key under `observer-keys/<tenant>.key` with mode 0600; the key is
never accepted over HTTP or as a CLI argument.

With `--features observer`, `serve --observe-electrum <endpoint> --arti-dir
<dir>` starts a background observer using `transport::Role::Recovery` and
checks the active-profile genesis before serving requests. It signs its own event feed
with the per-tenant observer key and persists events through the tenant's
watchpoints/templates. The default observer does not construct a broadcast
connection. It rebuilds and validates headers from active-profile genesis after
restart; an out-of-range or stale header source fails closed.

An operator can separately enable cold-cancel relay by also supplying distinct
`--cancel-electrum` and `--broadcast-electrum` endpoints and the exact phrase
printed by `companion relay-ack`. The Testnet4 example is:

```sh
cargo run -p companion --features observer -- serve \
  --data-dir "$HOME/.local/share/netac-companion" \
  --observe-electrum "tcp://<56-char-v3-service>.onion:50001" \
  --arti-dir "$HOME/.local/share/netac-companion/arti" \
  --observer-key-dir "$HOME/.local/share/netac-companion/observer-keys" \
  --cancel-electrum "tcp://<56-char-v3-cancel-service>.onion:50001" \
  --broadcast-electrum "tcp://<56-char-v3-broadcast-service>.onion:50001" \
  --auto-cancel-ack "BROADCAST PRE-SIGNED CANCELLATIONS ON TESTNET4"
```

All three endpoints are independently parsed and must be distinct. Before a
relay, the observer verifies the signed mempool event, fetches the parent and
actual conflicting transaction by their real txids, checks that the conflict
spends the observed outpoint, and fetches every conflict input's parent output.
The cancellation transaction must be the sole pinned `cancel_to_cold`
one-input template for that outpoint, pay only the configured cold script, and
have a matching optional `script_policy`. The P2WSH checker verifies the BIP143
signature, witness branch, actual prevout value/script, destination, amount,
sequence, fee, and fee rate. It is a narrow known-script verifier, not a
general Bitcoin Script interpreter or a proof of mempool acceptance. Missing,
confirmed, mismatched, or unverifiable data results in no broadcast.

**Mainnet safety gate:** Electrum height-zero history and transaction bytes are
remote claims. Distinct URLs do not establish independent operators, and a
false claim can trigger an immediate relay to the configured cold destination.
The pinned template limits the destination, but this can still move funds
prematurely, incur fees, or disrupt the intended spend. Harbor now rejects
Mainnet auto-cancel authorization in code. The status phrase printed by
`relay-ack` is diagnostic and cannot authorize a broadcast. Re-enable Mainnet
auto-cancel only after a
consensus-validating node confirms the conflicting transaction in its mempool
and that result is checked at the shared relay boundary.

Immediately before relay, a tenant-scoped deterministic action ID is durably
claimed. Repeated and restarted processing does not retry a claimed action,
including when a prior relay's response was ambiguous. The receipt reports
acceptance by the selected Electrum endpoint only; it never claims confirmation.
This mode can broadcast on Testnet4, Regtest and Signet when explicitly enabled.
The Mainnet profile rejects the authorization before the relay path can run.
Tests use local mock streams and never contact a live endpoint or move funds.

Each tenant resides below `tenants/<tenant_id>/` with separate `state.json`,
`server.key`, and compatibility API token. The service refuses non-loopback
listeners. On Unix, data directories are mode 0700 and files 0600. A root writer
lock prevents multiple daemon writers; each active tenant state also has its
own nonblocking kernel file lock. The owner-only `writer.lock` inode is kept on
disk across restarts and is never unlinked by a live writer; the OS releases
the advisory lock when a process exits or is killed. Concurrent writers fail
closed. Read-only `status` does not acquire those locks. Revocation persists
before closing the runtime tenant store, so the tenant remains revoked after
restart. Revocation does not erase archived tenant data.

## Commands and verification

```sh
companion status --data-dir "$HOME/.local/share/netac-companion"
companion list-clients --data-dir "$HOME/.local/share/netac-companion"
companion revoke --data-dir "$HOME/.local/share/netac-companion" --tenant-id alice
cargo test -p companion
cargo clippy -p companion --all-targets -- -D warnings
cargo test -p companion --features observer
cargo clippy -p companion --all-targets --features observer -- -D warnings
cargo test -p vault --lib
cargo clippy -p vault --all-targets -- -D warnings
cargo fmt --check -p companion -p vault
```
