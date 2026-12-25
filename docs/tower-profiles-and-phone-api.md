# Harbor watchtower profiles and phone API

This guide covers Harbor's staged vault and its native watchtower protocol. The [Revault compatibility rows](wallet-feature-tracker.md#revault-covenant-watchtower) track the upstream Miradord protocol and transaction formats.

## Network profiles

The watchtower API is compiled for one `harbor-net` profile. The empty feature
set selects Testnet4. `regtest`, `signet`, and `mainnet` select their named
profile. Cargo feature unions fail closed to Testnet4; use one profile feature
per build. Mainnet reports `MAINNET` and remains an explicitly
experimental build.

Companion state is isolated under a profile-specific data root. Vault policy,
invitation, enrollment, challenge, authorization, event, and response messages
carry the selected network. Companion and tower-link signature/HMAC domains
include the profile name, so Testnet4 signatures and local state cannot be
reused by a Regtest, Signet, or Mainnet build. Network-bound vault transactions
are still standard Bitcoin transactions; the wallet must select and verify the
matching profile before signing or relaying them.

The default companion never broadcasts. Mainnet automatic cancellation needs
the exact phrase printed by `companion relay-ack`:

```text
BROADCAST PRE-SIGNED CANCELLATIONS ON MAINNET
```

The cancellation permit is bound to the active build profile. A Testnet4,
Regtest, or Signet phrase cannot authorize a Mainnet relay. The relay accepts
only a locally pinned cold-cancellation template after rechecking the active
Electrum chain, conflicting transaction, prevout, script policy, signature,
destination, and fee limits.

## Phone enrollment and authorization

Use `tower-link` on the phone. Its methods return a `Dispatch` containing the
onion destination and signed HTTP request; the caller owns the Tor transport
and executes exactly that request. Response methods verify the invitation's
pinned server key, tenant ID, nonce, active profile, request context, and
transaction bytes before updating the link.

```rust,ignore
let invitation = Invitation::parse(qr_bytes)?;
let (mut link, enroll) = Link::enroll(&invitation, &wallet_root, now)?;
let response = transport.send(&enroll.onion, &enroll.wire)?;
link.accept(&response, now)?;

let status = link.status(&wallet_root, now)?;
let response = transport.send(&status.onion, &status.wire)?;
link.accept(&response, now)?;

let registration = link.register(&wallet_root, now, &vault_config)?;
let response = transport.send(&registration.onion, &registration.wire)?;
link.accept(&response, now)?;

let spend_nonce = fresh_nonce();
let challenge = link.challenge(&wallet_root, now, &vault_config, "withdraw", &spend_nonce)?;
let response = transport.send(&challenge.onion, &challenge.wire)?;
let checked = link.accept_challenge(&response, now)?;
let digest: [u8; 32] = hex::decode(&checked.digest_hex)?.try_into()?;
let phone_signature_hex = hex::encode(phone_signer.sign_digest(digest)?);
let hardware_signature_hex = jade_signer.sign_digest(digest)?
    .map(hex::encode);
let request = AuthorizationRequest {
    network: checked.network,
    vault_id: checked.vault_id.clone(),
    template_id: checked.template_id.clone(),
    nonce_hex: checked.nonce_hex.clone(),
    phone_signature_hex,
    hardware_signature_hex,
};
let authorize = link.authorize(&wallet_root, now, &vault_config, &request)?;
let response = transport.send(&authorize.onion, &authorize.wire)?;
let receipt = link.accept_authorization(&response, now)?;
assert!(!receipt.broadcast);

let cancel = link.cancel(&wallet_root, now, &vault_config, &cold_cancel_authorization)?;
let response = transport.send(&cancel.onion, &cancel.wire)?;
let cold_cancel = link.accept_cancel(&response, now)?;
assert!(!cold_cancel.broadcast);
```

If the server consumed an invitation but its enrollment response was lost,
`Link::status` can issue an authenticated read-only probe before the phone has
verified an enrollment receipt. It is allowed only when the persisted link has
the invitation-pinned server key and the wallet-root-derived auth key. The
response must be signed by that server key and match tenant ID, auth key, event
key, profile, and active enrollment state before the link is marked enrolled.
Registration and every spend mutation still require an accepted enrollment.

`Link::cancel` is a separate phone API for an exact `cancel_to_cold` template.
It submits the same transaction-bound authorization request and
`accept_cancel` verifies the returned bytes against the local template. The
phone API never broadcasts. The distinct, opt-in observer relay is configured
only on the companion server with separate Recovery, Cancellation, and
Broadcast endpoints plus the active-profile acknowledgement.

The enrollment invitation binds service role (`recovery` or `clawback`), onion
hostname, tenant ID, server public key, independent event public key, and a
single-use claim token. A phone should show the profile badge and pinned server
identity before claiming. Each tenant has isolated state and replay counters;
each role/account gets an independent phone login key.

## Build profiles

Examples for individual builds:

```sh
cargo test -p companion -p vault -p tower-link --offline
cargo test -p companion -p vault -p tower-link --features regtest --offline
cargo test -p companion -p vault -p tower-link --features signet --offline
cargo test -p companion -p vault -p tower-link --features mainnet --offline
```

All profile tests use local fixtures and mock streams. They do not contact
public Electrum servers, relay transactions, or touch live funds.
