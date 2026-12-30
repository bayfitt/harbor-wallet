# Security status

No version has been independently approved for custody of funds. The unified phone app requires explicit Mainnet selection and confirmation. It offers local single-signature software signing for supported wallet paths on Testnet4, Regtest, Signet and Mainnet, plus PSBT exchange with an external signer. The standard single-profile Mainnet build also permits local signing. An optional `external-mainnet-signer` build feature disables local Mainnet signing. Local signing uses key material in the app process; it is not hardware-wallet signing. Losing a password, passphrase, cosigner, recovery policy or presigned transaction can cause permanent loss.

Use private vulnerability reporting on the project's GitHub page when available. Otherwise open a minimal request for a private contact channel. Do not post keys, QR images, descriptors, invitation files, wallet data, addresses, private service names, phone logs or exploit details publicly. Use disposable Regtest or Testnet4 fixtures for reproductions.

## Trust boundaries

- The Android app sandbox and Keystore are the OS trust boundary. The network worker runs in another process with the same application UID. There is no separate phone kernel, hypervisor or guarantee against a compromised OS. The worker receives public scan material and single-use tower messages. A compromised same-UID process can still damage state or observe metadata.
- Strong biometric or device-credential quick access is a convenience. It is not a Bitcoin signing key inside a secure element. Hardware-backed storage depends on the phone. A local software signature uses secret material in app memory. Screen protection does not secure a malicious keyboard or compromised OS.
- QR frames, PSBTs, descriptors, BIP21 requests, files, peers and coordinator replies are untrusted. Review outputs, amounts, change and fees on each signer. A device may display a different transaction. Keep a separate verified backup of the complete wallet policy.
- The companion is an availability dependency for enrolled services. A signed receipt attests to a response, not future monitoring or enforcement. A delayed or unavailable tower can miss a deadline. Use independently operated watchers. The default native deployment does not run an observer or broadcast cancellation transactions.
- A user-selected checkpoint, wallet birth height and peer set can hide history. Untrusted fee estimates, mempool reports and server balances are never evidence of finality. Testnet4 and Signet can share address formats. Verify the genesis independently.
- The custom Rust consensus implementation and local dependency ports require review. No claim is made of consensus parity, side-channel resistance across devices, zero leakage, perfect randomness or lossless recovery. Read the [verification scope](docs/verification.md).

## Dependency advisory triage

The pinned workspace lockfile includes three dependencies covered by RustSec advisories. `scripts/check-cargo-audit.sh` permits only these three IDs after the source-path and feature-graph review below; it continues to report unmaintained-crate warnings.

- `RUSTSEC-2026-0387` (`crypto-bigint 0.5.5`) is present only through `emissary-core 0.4.0` and its `p256 0.13.2` implementation in Harbor's I2P transport. The pinned source parses P-256 public keys and verifies signatures; it has no P-256 private-key signing path. Harbor's Bitcoin signer uses `k256 0.14.0`, which resolves to the fixed `crypto-bigint 0.7.12` line. Re-evaluate this exception if the P-256 path or dependency graph changes. [RustSec advisory](https://rustsec.org/advisories/RUSTSEC-2026-0387)
- `RUSTSEC-2026-0620` (`curve25519-dalek 4.1.3`) is present through `x25519-dalek 2.0.1`, including the pinned `wirefeather 0.3.0` dependency. These uses perform X25519-only operations; RustSec explicitly identifies x-only multiplication as unaffected. The advisory's 4.0–4.1.3 AVX-512 condition also requires a nightly build and compatible runtime CPU, while the release toolchain is pinned to stable Rust 1.99.1. Re-evaluate this exception if the curve backend, toolchain, or X25519 use changes. [RustSec advisory](https://rustsec.org/advisories/RUSTSEC-2026-0620)
- `RUSTSEC-2026-0724` (`zbus 5.19.2`) remains in `Cargo.lock` as an optional dependency of Slint 1.19.1's `i-slint-backend-winit`. Harbor selects the software renderer; `cargo tree --workspace --all-features` confirms neither `zbus` nor `i-slint-backend-winit` is in the Android ARM64, Android x86-64, Linux musl Companion or Linux GNU workspace graphs. Cargo audit scans the lockfile and cannot apply this feature reachability filter, so the script ignores the advisory only after asserting those four graphs. Re-evaluate if Harbor enables the winit backend or changes Slint. The advisory affects zbus versions below 6.9.0. [RustSec advisory](https://rustsec.org/advisories/RUSTSEC-2026-0724)

The 2026-12-30 audit also found `RUSTSEC-2026-0740` on zbus 5.19.0 and
`RUSTSEC-2026-0741` on zvariant 5.15.1. The lockfile was updated to zbus 5.19.2,
zbus_macros 5.19.2, zvariant 5.15.2 and zvariant_utils 4.2.1. The audit no
longer reports either vulnerability. `zvariant` and related packages still
produce the separate unmaintained warnings below.

These dispositions are dependency-scope evidence, not an independent cryptographic audit or custody approval. The advisory IDs remain visible to downstream scanners unless they apply the same reviewed exception.

On 2026-12-27, `scripts/check-cargo-audit.sh` passed on Windows WSL using
`cargo-audit 0.23.0` against 918 locked crate dependencies before the zbus
advisory was published. A later local run verified the zbus feature boundary
and passed after applying the three documented exceptions; it reported eight
unmaintained-crate warnings and no non-excepted vulnerability findings.
This dependency check does not establish reachability safety for every build
feature or replace an independent security review.

On 2026-12-28, Windows WSL reran `scripts/check-cargo-audit.sh` against source
tree `c55f8dbf9bb09c72c52857c8fcb98fcdb1af93cafc9f941412565697a40829b1` with
`cargo-audit 0.23.0`. It passed with the same three documented exceptions and
reported nine allowed unmaintained or yanked dependency warnings. This remains
dependency triage, not a cryptographic audit.

On 2026-12-29, Doran WSL reran `scripts/check-cargo-audit.sh` with
`cargo-audit 0.23.0` against the current lockfile SHA-256
`38154144c601bfea6a479355279cd530fd35a427cedf0dc6afe46772f52c759c` and the
1,709-advisory database. Cargo scanned 919 locked dependencies. The check
passed with the three documented exceptions, found no other vulnerability
advisories, and reported eight unmaintained crates and the yanked
`field-offset 0.3.6` warning. It also rechecked the four shipped target graphs
and the inactive optional `zbus` boundary. The log SHA-256 is
`56259769ff4a9d0e53ac3083ca70137a7fedc4bfd4a6efe80c95042a5c934e36`. This
updates dependency triage only; it does not replace independent security
review or custody approval.

On 2026-12-30, Doran WSL reran the script against lockfile SHA-256
`b8f17878ca8e94aa0191d255bf9def40dc760582f5f3eb022c83fc25a2947f4c`. The
0.23.0 scanner loaded 1,711 advisories and checked 919 locked dependencies. It
passed with the same three documented exceptions and reported nine allowed
warnings for unmaintained crates and the yanked `field-offset 0.3.6`. All four
shipped target graphs and the optional Slint `zbus` boundary were checked. This
is dependency triage for the recorded lockfile, not a review of Harbor's
cryptographic design or a security endorsement of unmaintained crates.
