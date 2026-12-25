# RustCrypto dependency port

This directory contains four Arti crates at 0.49.0, from [upstream commit 1feb307b](https://gitlab.torproject.org/tpo/core/arti/-/tree/1feb307b60d84e6e87d5477728d2465b785e2f42). Their upstream MIT and Apache 2.0 licenses are included. The testdata directories contain upstream public test fixtures. The archives were verified against the crates.io hashes below before extraction.

| Archive | SHA-256 |
|---|---|
| tor-dirmgr-0.49.0.crate | ceed9e6665621160a7065f3bb56f7bbc77b85aff362f0950415dd882e8c22af9 |
| tor-llcrypto-0.49.0.crate | e1f114c13c14b0b2668304e2c9f102534ef95a2a004d1294ede969211c9bc60d |
| tor-key-forge-0.49.0.crate | 2788d37b8b723a83da9c3f22ee44530ffef4bf0fb13588bd88f44c90cdaa9bae |
| tor-keymgr-0.49.0.crate | 119f0f26e6b2a11cd0868374a2287c786e97f22330cd8a8ff69cee96b08670cb |

## Why this exists

The released Arti manifests pull in rsa 0.9.10 and the SSH format fork with the old RustCrypto 0.13 curve stack. These entries triggered [RUSTSEC-2023-0071](https://rustsec.org/advisories/RUSTSEC-2023-0071.html) and [RUSTSEC-2026-0387](https://rustsec.org/advisories/RUSTSEC-2026-0387.html) in the wallet lockfile. A lockfile finding alone does not establish a reachable timing attack. The phone uses k256 for Bitcoin. This port upgrades the dependencies without suppressing either advisory.

- tor-llcrypto now uses rsa 0.10.0, the native rand_core API, BoxedUint and bit_width, and the library's canonical PKCS#1 public key encoder. The obsolete rand_core 0.6 adapter was removed. Legacy Tor key sizes and unprefixed signature checks remain upstream behavior.
- tor-key-forge and tor-keymgr use ssh-key 0.7.0 with the matching public and private key types.
- tor-dirmgr uses a redb directory cache with SHA3 integrity checks and owned UTF-8 buffers. Harbor creates its own cache alongside any upstream Arti cache. Each Android network worker opens the cache with exclusive locking. The other targets use redb's single-writer mode with concurrent readers. Test a real bootstrap and a warm restart for both clients and onion services.
- Only the normalized Cargo manifests are used. Cargo's original manifest copies, nested crate lockfiles, nested local cargo settings and VCS metadata are omitted. The standalone test workspace here is independent of the application lockfile.

Run the isolated upstream tests with `cargo test --manifest-path ports/arti/Cargo.toml --features tor-keymgr/keymgr`. Run the parent workspace checks and a fresh anonymous Testnet4 connection after any update. Compare SSH key load and save behavior before rolling forward a long-lived onion identity. This port is local, has no independent audit, and should be removed once upstream has compatible releases.
