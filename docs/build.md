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

The output is `dist/unified/Harbor.apk` (version 1.0.0, package `org.harbor.wallet`). The launcher name is `Harbor` and the production package ID is `org.harbor.wallet`. Earlier `org.harbor.alpha` test installs use a different package ID, so Android installs Harbor as a separate app. Keep the old install until each wallet has been exported from it, imported into Harbor, and checked; Android cannot carry app-private wallet data across package IDs. The unified signer is pinned to certificate SHA-256 `40e2b8efc11b20cd65118d0d899f98a30c7430f59bbf9ec68ea2de0d59b3e356`; signing fails if the private key or resulting APK has a different certificate. Keep the signing key and password in a private encrypted backup. Updates to the new Harbor package require the same package ID and signer. Packaging writes a fresh `SHA256SUMS` for the unsigned APK. Signing replaces it with checksums for both the signed APK and its unsigned input. Verify it from the output directory with `sha256sum -c SHA256SUMS`.

The unified app offers Testnet4, Regtest, Signet and Mainnet in one install. On every profile, the user can create or restore a local single-signature software wallet and sign supported transactions on the phone. Watch-only wallets and PSBT file/QR exchange with a separate signer are additional choices. Each profile uses its own native library, wallet directory and sync process within the shared Android app sandbox. The app measures per-profile data use during active sync sessions. Neutrino is the default sync backend. Single-profile builds also allow local single-signature signing. Hardware wallets use the supported PSBT exchange; direct USB/HID device support is not included. The app warns that Mainnet uses real bitcoin and that Harbor has not had an independent security audit. Regtest requires your own peers or server.

The unified build is the intended phone release, offering Testnet4, Regtest, Signet and Mainnet from one install; it has not been published as a public release. Single-profile build variants remain available for focused QA, but are not separate wallet releases. The unified build verifies the Mainnet signing-policy marker inside the APK and writes an attestation containing the source-tree SHA-256, Git HEAD, dirty-tree bit, unsigned APK SHA-256 and toolchain versions. Signing requires that fresh attestation, the documented Rust/JDK/Android tool versions and a repeat check of the marker inside the exact unsigned APK. Keep the attestation with the signed APK and release evidence. The Rust profile selector falls back to Testnet4 when build features conflict.

The Rust generator emits the Android entry points. A small Android launcher selects the profile's native library using the process declared in the manifest. Packaging checks every JNI export and genesis marker, native library dependencies and load alignment. It fixes file order and timestamps, compresses the unified package's native libraries and runs zipalign. The signing script checks package name, version, target ABI and signing result. Set `INCLUDE_EMULATOR=1` and install the `x86_64-linux-android` Rust target to add an emulator ABI.

## Third-party notices

Harbor's original code is MIT licensed. Android APKs and Companion build
contexts include the generated dependency-license report, Harbor's MIT text,
the Fruit and Lato notices, and Slint's royalty-free license text. Generate the
Cargo inventory with the pinned `cargo-about` version, after fetching the
workspace dependencies:

```sh
cargo install --locked --version 0.9.3 cargo-about
scripts/generate-third-party-licenses.sh
```

The inventory covers Android ARM64 and x86-64, Linux musl, and Linux GNU
workspace dependency graphs. The Slint license text is kept as a separate
file because cargo-about does not emit this project-specific LicenseRef text.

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

## Optional profile cross-checks

Nix, Snix and Iets profile comparison is an optional development check. It is not required for building or releasing Harbor. When those tools and Cargo sources are already available, `scripts/check-nix.sh` compares profile metadata against the Android generator. This checks profile selection only and does not replace an independent compiler build.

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
inside `scripts/check-nix.sh`. Use the later full-script results below for
current package identity evidence.

On 2026-12-27, `scripts/check-nix.sh` passed on the current checkout with Snix
CLI eval 0.1.0, Iets 0.4.1 and Nix 2.26.3. For `nix/profile.nix` SHA-256
`6f4a06f2ed858453a9cd70411dccd8d2ca979443a77c4787a909e76bc4dbf5e3`, all
three evaluators produced matching canonical profile JSON, and the Rust
Android generator matched the package ID, genesis and version for each
profile. Output hashes: Testnet4
`3d51e7e1f87c96d65bc767d95b31341fbb5cddbedf60502f5c570be586b703d3`, Signet
`94b06bc17307e10190a3259935fda1afcf3e2392333e9143e3f9589d6dac61d1`, Regtest
`858061fc21f3bc5bf08c9407a0a71e73a62ddde9047497d33939c8a6a4903870`, and
Mainnet `a5f1901c6b8058e89ddae007dfebd54bf87c0ed3f7c4651ebeaa74783cd71f16`.
This is profile configuration evidence only; it does not establish APK
reproducibility or network runtime behavior.

The optional native [flake](../flake.nix) can build a Testnet4 Companion, onion gateway, block publisher and node. It does not install Android SDKs or create identities. To compare unsigned phone artifacts, use separate clean working directories, the same SDK, NDK, host tools, dependency versions and Rust compiler, and distinct Cargo target directories. Compare SHA-256 of `harbor-unsigned.apk` before signing. Archive the build logs and compare the signing certificate separately.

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

## Isolated firmware core

`firmware/harbor-wallet-core` is a separate `no_std` crate, outside the main Cargo workspace. It parses Harbor's unlock QR text and provides an experimental encrypted device-key envelope. It does not provision keys, persist or recover them, parse PSBTs, sign transactions, or target a board/HAL. The envelope uses a fixed Argon2id profile and XChaCha20-Poly1305, but this code has not had independent security review or physical-board timing and memory validation. Treat it as development code, not as a hardware signer.

Run its host checks separately from the workspace matrix:

```sh
cd firmware/harbor-wallet-core
cargo fmt -- --check
cargo test --locked
cargo clippy --locked --all-targets -- -D warnings
```

The Rust quality workflow runs these same checks. They validate parser and envelope behavior on the host; they do not establish entropy quality, zeroization on a physical device, firmware integration, secure boot, or hardware signing.

The GitHub Actions workflow at [`.github/workflows/rust-quality.yml`](../.github/workflows/rust-quality.yml) runs that same matrix on Ubuntu 24.04 with Rust 1.99.1, plus the pinned Kani and Lean checks described in [the proof instructions](../proofs/README.md). These are host-side tests and proofs; they do not sign or install an APK, exercise Android authentication, or establish consensus parity beyond the tests and properties they cover.

The [verification notes](verification.md) describe additional reference tests.

## Reproducible source identity

`scripts/source-tree-digest.py` uses a versioned digest over included paths, file bytes and symlink targets. Version 3 records executable intent with one canonical marker and ignores read/write permission differences, which can vary with a host's umask. Changing a file between executable and non-executable still changes the digest. The source-archive tests verify that an archive round-trips to the same digest. Earlier verification entries record version-2 digests from runs made before this normalization.
