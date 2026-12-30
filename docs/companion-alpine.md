# Alpine Companion package

Harbor Companion builds one Bitcoin network per image. Testnet4 is the
default. The pinned Alpine 3.22 image contains the statically linked
x86_64 `companion`, `harbor-onion`, and `harbor-publish` programs.
Companion keeps its state and credentials in private runtime volumes.
`harbor-publish` imports validated block archives into Companion's hosted
chain data. Run `proof-node` separately to serve Utreexo proofs.
The package includes the optional [on-chain checkout](companion.md#host-an-on-chain-checkout).
To run it in its own container process, override the entry point with
`/usr/local/bin/companion` and pass the same `checkout` arguments. Give it
an owner-only volume for the merchant state.

## Build and package

Use Rust 1.99.1, the repository lockfile, and the Debian `musl-tools` package.
Fetch the locked dependencies first. The helper uses one Cargo job and
keeps its target, build report and binaries under `.local` by default.

```sh
cargo fetch --locked
scripts/build-companion-alpine.sh testnet4
```

The helper prints its exact artifact directory. It records the selected
network, target triple, Rust/Cargo versions, Cargo.lock hash, features, and
SHA-256/size for every binary. It creates a private source snapshot, verifies
the snapshot digest against the checkout, compiles from that snapshot, and
checks that it stayed unchanged through the build. The temporary copy is
removed when the build exits; the report keeps the source identity and binary
hashes. Package that output and optionally create a private Docker-compatible
archive with Podman. The package contains Harbor's MIT license, the generated
third-party report, and Slint's royalty-free terms. This format retains the Containerfile healthcheck,
including the selected `COMPANION_LISTEN` port:

```sh
scripts/package-companion-alpine.sh testnet4 ARTIFACT_DIRECTORY \
  .local/companion-alpine-testnet4/package \
  --docker-archive dist/companion/testnet4/harbor-companion-testnet4.tar
```

For Signet, Regtest, or Mainnet, repeat the build with exactly one
matching `network` value and pass it to the packaging script. If you set
`HARBOR_NETWORK`, use the profile compiled into the image.

## First run on Debian

Choose a new private directory on persistent storage for Testnet4 data.
The container runs as UID 10001 and initializes the data directory on first
start. Back up the private volume separately from the image.

Both listeners default to loopback. On Linux, host networking lets a local
reverse proxy or operator command reach the API. Choose unused loopback
ports and keep the admin listener local. Load the archive with Podman.

```sh
podman load --input dist/companion/testnet4/harbor-companion-testnet4.tar
```

Set a new path for the runtime volume.

```sh
private_data=/path/to/private/harbor-testnet4
test ! -e "$private_data"
install -d -m 700 "$private_data"
podman run -d --name harbor-testnet4-companion --restart unless-stopped \
  --network host \
  --userns=keep-id:uid=10001 \
  -e HARBOR_NETWORK=testnet4 \
  -e COMPANION_LISTEN=127.0.0.1:38787 \
  -e COMPANION_ADMIN_LISTEN=127.0.0.1:38788 \
  -v "$private_data:/var/lib/harbor-companion" \
  localhost/harbor-companion:testnet4
```

Check the health endpoint after startup.

```sh
curl --noproxy '*' http://127.0.0.1:38787/health
```

The response should report `ok: true`, `network: testnet4`,
`ordinary_transaction_broadcast: false`, and
`pinned_cancel_to_cold_relay_configured: false` for the default entry point.
The `observer_required` and `observer_running` fields report live observer
state separately from cancellation-relay configuration. If a required observer
stops, `/health` returns HTTP 503 and the tenant listener exits with failure so
the service manager can restart it. The container health check polls this
endpoint. Only the operator-pinned cold-cancel path may relay, not arbitrary
transactions. The admin token is in
`$private_data/testnet4/admin.token`. Read it only from the private host and
use the CLI inside the container for administration.

## Private routes

The default entry point starts the loopback Companion API and admin
listener. Configure `harbor-onion` separately and keep its Arti identity
directory on private persistent storage.

The optional app hub can issue Headscale Mini and DERP route material when
`COMPANION_APP_HUB=recovery` or `clawback` is configured. Direct and DERP also
need `COMPANION_APP_LAN` set to a private host IPv4 address and host networking.
App-hub ports are specific to the network and role. Use one active hub per
network and role on each host.

Existing Debian Testnet4 phone routes use separate recovery and clawback
services with matching Arti services and app-hub routes. A separate
container needs its own state directory, available listener ports and an
available app-hub role if configured.
