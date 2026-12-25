# Building Harbor

Use Linux x86-64 and Rust 1.99.1. The product source and cryptographic backends are Rust. Android still needs a target linker, Android libraries, Java build tools and the Android framework. The reference clients used in interoperability tests are outside the shipped dependency graph.

## Phone

Use a JDK 21 environment with Android platform 36, build tools 36.0.0 and NDK 27.1.12297006. The minimum platform is Android 11, API 30. This floor is required for per-operation Android Keystore authentication with either a strong biometric or the device credential. The normal target is 64-bit ARM. Use one owner-controlled signing identity for the unified Harbor package and keep a private encrypted backup. Once the first production build is released, every update must use that same certificate.

```sh
export ANDROID_HOME=/path/to/android-sdk
rustup target add aarch64-linux-android
cargo fetch --locked
scripts/build-phone.sh unified
export HARBOR_SIGNING_DIR="$HOME/.local/share/harbor-signing"
# The directory must contain the owner-controlled unified.p12 and unified.pass files.
# Never generate a replacement key for the unified app.
scripts/sign-release.sh unified
```

The output is `dist/unified/Harbor.apk` (version 1.0.0, package `org.harbor.wallet`). The launcher name is `Harbor`, and the production package ID no longer carries the Alpha label. This package ID is different from earlier `org.harbor.alpha` test installs, so Android installs it as a separate app. Keep the old install until each wallet has been exported from it, imported into Harbor, and checked; Android cannot carry app-private wallet data across package IDs. The unified signer is pinned to certificate SHA-256 `40e2b8efc11b20cd65118d0d899f98a30c7430f59bbf9ec68ea2de0d59b3e356`; signing fails if the private key or resulting APK has a different certificate. Keep the signing key and password in a private encrypted backup. Updates to the new Harbor package require the same package ID and signer.

The unified app offers Testnet4, Regtest, Signet and Mainnet in one install. On every profile, the user can create or restore a local single-signature software wallet and sign supported transactions on the phone. Watch-only wallets and PSBT file/QR exchange with a separate signer are additional choices. Each profile uses its own native library, wallet directory and sync process within the shared Android app sandbox. The app measures per-profile data use during active sync sessions. Neutrino is the default sync backend. Single-profile builds also allow local single-signature signing. Hardware wallets use the supported PSBT exchange; direct USB/HID device support is not included. The app warns that Mainnet uses real bitcoin and that Harbor has not had an independent security audit. Regtest requires your own peers or server.

The published phone app is the `unified` build, which offers Testnet4, Regtest, Signet and Mainnet from one install. Single-profile build variants remain available for focused QA, but are not separate wallet releases. The unified build verifies the Mainnet signing-policy marker inside the APK and writes a source/APK-hash attestation. Signing requires that fresh attestation, the documented Rust/JDK/Android tool versions and a repeat check of the marker inside the exact unsigned APK. Keep the attestation with the signed APK and release evidence. The Rust profile selector falls back to Testnet4 when build features conflict.

The Rust generator emits the Android entry points. A small Android launcher selects the profile's native library using the process declared in the manifest. Packaging checks every JNI export and genesis marker, native library dependencies and load alignment. It fixes file order and timestamps, compresses the unified package's native libraries and runs zipalign. The signing script checks package name, version, target ABI and signing result. Set `INCLUDE_EMULATOR=1` and install the `x86_64-linux-android` Rust target to add an emulator ABI.

## Linux headless debug build

The headless example runs the wallet controller and Slint renderer with a disposable Testnet4 watch-only wallet. It checks import, address and QR agreement, address advancement, and locking. It writes three PPM frames and a JSON report into a fresh output directory.

```sh
cargo build --locked -p app --example harbor-headless --features testnet4
target/debug/examples/harbor-headless ./headless-output
```

## Companion

Use the [Alpine Companion build](companion-alpine.md) for a headless Debian deployment. The server image selects one Bitcoin network at build time. The wallet can connect to a compatible public backend or a private Companion route.

Companion build reports include the source-tree SHA-256, the Git commit when
one exists, the compiler and feature set, the workspace and lockfile hashes,
and hashes for each binary. The packaging step recomputes the source-tree
digest and refuses a report if the source changed after compilation. A digest
identifies the exact included source files; it does not replace a published
Git revision or independent release review.

## Reproducibility

The [Nix expression](../nix/profile.nix) contains build identities and tool versions. With Snix, Iets, Nix, jq and the Cargo sources available, run `scripts/check-nix.sh`. The script normalizes the evaluators' JSON, requires byte agreement and compares package IDs, genesis hashes and versions to the Android generator. Agreement here tests the profile selection. An independent compiler build is a separate check.

Historical evaluator-only evidence from before the release package identity
and version update: on 2026-12-22, Snix CLI eval 0.1.0, Iets
0.4.1 and Nix 2.26.3 with `nix/profile.nix` SHA-256
`1fe66155ff5775594f489f5a1833b21fd6d0ec112353ec24b4186cb9ab09def4`.
Canonical JSON matched for all four profiles. The output hashes were
Testnet4 `ce0d6dd828d15901cdfece6ffc18a6891acd12193cfe1f16f35a248956c487e5`,
Signet `f59c46e16a660bb6534e294840edcf889aded5116e05e553910cafb735fcfef2`,
Regtest `28b8b7366ed91f5b4fc2a20629b5327b4a6bce87387dcb0cf5d4525861ba31f5`,
and Mainnet `4d70dec105ded45c30237090ed1c144b9efeac13a2405656f232edde04241e16`.
This evaluator-only run did not execute the Rust Android generator comparison
inside `scripts/check-nix.sh`; rerun that script against the current source
before relying on the old hashes.

The native [flake](../flake.nix) has a locked nixpkgs revision and uses the workspace Cargo.lock. Run `nix build .#testnet4` for a native companion, onion gateway, block publisher and node. The flake does not install Android SDKs or create identities. To compare unsigned phone artifacts, use separate clean working directories, the same SDK, NDK, host tools, dependency versions and Rust compiler, and distinct Cargo target directories. Compare SHA-256 of `harbor-unsigned.apk` before signing. Archive the build logs and compare the signing certificate separately.

## Local quality gates

```sh
cargo fmt --all -- --check
python3 -m unittest discover -s qa/build-provenance -v
bash -n scripts/build-companion-alpine.sh
cargo test --locked --workspace --features companion/observer,companion/broker,companion/checkout,transport/onion-host,app/android-check,blind-pin/experimental-server
cargo clippy --locked --workspace --all-targets --no-deps --features companion/observer,companion/broker,companion/checkout,transport/onion-host,app/android-check,blind-pin/experimental-server -- -D warnings
cargo run --locked -p fruit-pack -- --check
```

For the complete four-profile matrix, run `scripts/check-workspace-matrix.sh`. It selects the same profile in `harbor-net` and every workspace package that defines that profile feature, then runs the locked workspace tests and strict Clippy for Testnet4, Regtest, Signet and Mainnet. Profile-independent Wycheproof crypto vectors run once before the network-specific tests. This keeps profile-specific fixtures aligned with the active genesis without repeating the same primitive tests four times. For a single alternate profile, pass the matching profile feature to participating packages, including `app/mainnet`, `sync-engine/mainnet`, `proof-node/mainnet` and `harbor-publish/mainnet`.

The full raw-key BIP352 transaction vectors run in the Testnet4 matrix entry because the vector math is network-independent. Every profile still runs its active silent-payment HRP and wallet derivation checks; Mainnet additionally checks the official Mainnet address encoding vector.

The GitHub Actions workflow at [`.github/workflows/rust-quality.yml`](../.github/workflows/rust-quality.yml) runs that same matrix on Ubuntu 24.04 with Rust 1.99.1, plus the pinned Kani and Lean checks described in [the proof instructions](../proofs/README.md). These are host-side tests and proofs; they do not sign or install an APK, exercise Android authentication, or establish consensus parity beyond the tests and properties they cover.

The [verification notes](verification.md) describe additional reference tests.
