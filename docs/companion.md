# Private companion on Debian

For an x86_64 musl package that runs in an Alpine container, see
[Alpine Companion](companion-alpine.md).

Harbor’s recovery and clawback services use separate tenant data, observer keys, Tor onion identities and TLS pins. They share the host, power and Internet connection. Keep the installation on encrypted persistent storage.

The default installation accepts enrollment and serves signed status. Automatic watchtower protection also needs a live, monitored chain observer and a tested response policy. See [the tower protocol](tower-profiles-and-phone-api.md).

## Install a profile

Use a private directory owned by the account that runs Harbor. The user needs a working systemd user manager. The example assumes an owner-only directory under a mounted volume at `/srv/your-volume/harbor-private`.

```sh
umask 077
export HARBOR_PRIVATE=/srv/your-volume/harbor-private
network=testnet4
cargo build --locked --profile server -p companion -p transport -p harbor-publish \
  --features "companion/observer,companion/broker,companion/checkout,transport/onion-host,transport/$network,harbor-publish/$network"
scripts/install-native.sh "$network" "${CARGO_TARGET_DIR:-target}/server" "$HARBOR_PRIVATE"
host="$HARBOR_PRIVATE/companion-host.sh"
"$host" "$network" recovery probe
"$host" "$network" recovery tor-probe
```

Repeat the probes for `clawback`. Each role has a tenant service and an Arti onion service. Allow time for the first Tor bootstrap and onion publication. The unit checks the storage mount, uses an owner-only umask and restricts writable paths. Review `systemctl --user list-units 'harbor-*.service'` after installation.

| Profile | Tenant loopback ports | App hub base ports | Admin loopback ports |
|---|---|---|---|
| Testnet4 | 8787, 8797 | 18787, 18797 | 28787, 28797 |
| Mainnet | 8887, 8897 | 18887, 18897 | 28887, 28897 |
| Signet | 8987, 8997 | 18987, 18997 | 28987, 28997 |
| Regtest | 9087, 9097 | 19087, 19097 | 29087, 29097 |

Run the same build and install commands with `network=mainnet` for an isolated Mainnet profile. Keep the administrator API on loopback. To pause a role, stop its `-tenant.service` and `-onion.service` user units. The persistent wallet and tenant data remain available the next time they start.

## Host an on-chain checkout

The same Companion binary can serve individual payment links. It assigns a new receive address to each invoice and shows a Bitcoin QR, an open-wallet link and confirmation status. The merchant issues invoices locally. The payer's page and status endpoint are read-only. The checkout needs only a checksummed public `wpkh(.../0/*)` descriptor from a dedicated BIP84 wallet at account zero for the binary's network. Keep the seed and spending keys in the wallet or signer. [BTCPay on-chain invoice reference](https://docs.btcpayserver.org/Users/invoices/) · [Bitcoin payment URI](https://github.com/bitcoin/bips/blob/master/bip-0321.mediawiki)

Use a new receive branch for the checkout so prior payments cannot be assigned to fresh invoices. The following example uses a matching Regtest build and an Electrum index on the same host.

```sh
umask 077
cargo build --locked --profile server -p companion --features checkout,regtest
companion_bin="${CARGO_TARGET_DIR:-target}/server/companion"
merchant_dir="$HARBOR_PRIVATE/merchant"
"$companion_bin" checkout --data-dir "$merchant_dir" init \
  --descriptor-file /private/merchant-receive.desc --confirmations 2
"$companion_bin" checkout --data-dir "$merchant_dir" invoice \
  --amount-sats 10000 --expires-in-seconds 900 --display-fiat 'USD 10.00'
"$companion_bin" checkout --data-dir "$merchant_dir" serve \
  --listen 127.0.0.1:8789 --electrum tcp://127.0.0.1:50001 \
  --rbitcoin-cli /usr/local/bin/rbitcoin-cli \
  --rbitcoin-data-dir "$RBITCOIN_DATADIR"
```

The optional fiat figure is entered by the merchant. The QR and settlement always use the exact satoshi total. Check `http://127.0.0.1:8789/healthz` for `payment_source_ready`. Open the invoice path printed by the CLI. Add `/status.json` to read its status programmatically. To share a payer link outside the host, use a dedicated HTTPS origin and reverse proxy only `/invoice/` and `/assets/checkout-fruit.png` to this listener. Treat the opaque invoice URL as a private link if it contains customer payment information. Keep it out of shared access logs. Review saved invoices with `companion checkout --data-dir "$merchant_dir" list`. Back up the private checkout state with the wallet backup instructions, including its next address index.

For local rbitcoin, the companion asks `rbitcoin-cli getindexinfo scripthashindex` before and after each poll, and checks `getblockhash` at the captured height against the validated Electrum header. It refuses to publish an observation if the index status is missing, malformed, unsynced, behind the tip, or on a different chain. The CLI, datadir, and loopback Electrum listener must belong to the same rbitcoin node; the operator owns that configuration binding. The node RPC must be enabled, and the same service user must be able to access its local RPC token. The checked path was exercised with upstream rbitcoin 0.10.99 at [commit `d684cf3e2cb97565ca224df75a427b1dd7f1856b`](https://github.com/rbitcoin-org/rbitcoin/commit/d684cf3e2cb97565ca224df75a427b1dd7f1856b). This is an upstream development build, not a tagged release. The tagged 0.10.5 RPC implementation does not expose `scripthashindex` and returns `{}` for that query, so it fails closed and cannot use this checked mode. Use a later tagged release only after verifying that it returns the required readiness fields.

For a public Electrum server or another local implementation, use `--trust-electrum-history-completeness` only after choosing to trust that server not to omit history. Standard Electrum cannot prove completeness: Harbor still validates headers and Merkle inclusion for returned payments, but an empty history remains a statement from the selected server. The trust choice does not authenticate the server's completeness. Remote endpoints use the selected Arti route to a TLS hostname or v3 onion. Initial sync and a restart validate headers from genesis in memory. This release polls each issued invoice and targets low-volume checkout. No independent Mainnet checkout security review has been completed.

For local verification, run the [Regtest acceptance harness](../qa/checkout/acceptance.py) with the matching Companion binary, Bitcoin Core 32.1, the rbitcoin 0.10.99 development build at the commit above, and the [public test descriptor](../qa/checkout/regtest-receive.desc) in a loopback-only network namespace. Select `--rbitcoin-index-readiness` to exercise the checked local-node path. The harness mints synthetic funds, pays in two steps, exercises a higher-work replacement chain, and checks recovery after restarting the service and the index. Its separate `--trust-electrum-history-completeness` mode tests legacy Electrum operation without a completeness proof and is not evidence for the checked local-node path.

## Enable a private Wi-Fi route

To offer the application’s direct WireGuard and DERP routes, set `HARBOR_APP_LAN` to the companion’s actual private IPv4 address before running the installer. New invitations carry the signed lease authority and private route. The phone and companion run WireGuard in userspace inside Harbor. Installing the app requires no OS VPN enrollment, TUN interface, firewall changes or upstream Headscale server.

Harbor uses [the Headscale Mini wire crates ported from Private Reader](../ports/headscale_mini/README.md). For direct and DERP, the companion issues a 15-minute lease pinned to the selected address and the enrolled device. A fresh X-Wing offer protects the WireGuard session key. Pinned hybrid TLS authenticates the service on the application connection. The DERP relay is hosted by the companion and needs to be reachable on the selected private route. Tor-only mode uses Arti. On Tor fallback, Harbor can try the onion after a connection fails before authentication or request delivery. Review signed status before retrying a write with a missing receipt.

A connection on direct Wi-Fi or DERP exposes the phone’s network address to the selected service or relay. Invitations from earlier versions can still use Tor. Request a fresh invitation for Headscale Mini capabilities.

## Pair a phone

1. Create a new Testnet4 wallet on the phone. Enable networking for Wi-Fi in **Settings → Network and privacy**. Keep the phone’s wallet credentials in its own onboarding flow.
2. Choose a fresh tenant ID. For your own phone and a limited Wi-Fi and chain-data account, run `"$host" "$network" recovery invite-owner my-phone status,direct,derp,headers,blocks,filter-headers,filters,utreexo-proofs`. This creates a one-use invitation in `$HARBOR_PRIVATE/run/$network/recovery/` and a separate observer event key. Use `invite` for a friend who does not need account administration.
3. Transfer the invitation privately. Verify the onion and public keys with the operator. Open it under **Settings → Watchtowers** and confirm enrollment. Initial enrollment uses Arti. Delete copies of the invitation after enrollment. Back up the phone’s encrypted wallet to retain its connection credentials.
4. Use `"$host" "$network" recovery list` to review accounts or `"$host" "$network" recovery revoke my-phone` to revoke an account. Friend permissions can be changed individually. Keep the admin token, wallet seed, backup and signing keys private.

## Serve blocks and verify a deployment

The private companion can serve headers, filters, blocks and Utreexo proof sidecars from a validated local archive. With contiguous files named `00000000.block`, `00000001.block` and so on, run `"$host" "$network" recovery publish-blocks /path/to/raw-blocks 500`. The publisher checks the selected profile and the existing prefix before extending the archive. Check its reported tip height. A prefix stops at its own tip until the operator publishes more blocks. The publisher runs offline.

For a real Testnet4 transport check, create an owner invitation starting with `qa-` and give it `status,direct,derp` grants. Run `cargo run --locked -p sync-engine --example check-companion --features testnet4 -- INVITE_FILE` with a private Wi-Fi address and a nonempty Testnet4 archive in place. It uses a temporary test wallet to exercise Tor enrollment, signed status, direct WireGuard, DERP, friend permission replacement and sync from the archive. Revoke the QA owner and its guest afterward and delete the disposable invitation. The test does not use funds.
