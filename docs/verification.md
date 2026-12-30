# Verification

The [wallet feature tracker](wallet-feature-tracker.md) records Harbor's coverage against Sparrow, Liana, Wasabi, Electrum, Cake Wallet's Bitcoin features, and upstream Revault/Miradord. This page records build, runtime, and proof evidence.

> **Developer testing status, 2026-12-30:** The Android app label is `Harbor`; no Alpha designation appears in the launcher or version string. The four-profile workspace matrix, Companion Regtest checkout and isolated firmware-core checks below passed on their recorded source snapshots. This is developer-testing evidence, not production readiness. Harbor still lacks full historical Bitcoin Core differential consensus validation, Mainnet watchtower auto-cancel, an independent whole-source cryptographic review, a current-source APK signed by the pinned production identity, and full physical Android acceptance. Companion backup/restore and parts of Sparrow, Liana, Wasabi, Electrum, Cake Bitcoin and Revault remain partial or open. Do not use this build for savings or call it production-ready.

## Current Doran WSL validation — 2026-12-29

The evidence in this section applies to the exact 591-file source snapshot
`b3b03059b047f87e8b0b32576bcc6f68b1f6cd9b312c2bf874f26b1f757ebd84`
(17,686,687 bytes; base commit
`eea1d988d7295eda19e1f1b46af8ac93f02dfc80`). Rust and Cargo were 1.99.1.
The subsequent edits to this file only record that evidence; no runtime source
changed after the tested snapshot.

- The four-profile workspace matrix passed offline with strict Clippy:
  Testnet4 566/0/27, Regtest 565/0/26, Signet 550/0/26 and Mainnet 556/0/26
  (2,237 passed, 0 failed, 105 ignored). Shared crypto conformance passed 8/8;
  the Fruit validator checked 28 sprites and the Android lighthouse. Full logs
  are retained privately on Doran WSL.
- Kani 0.68.0 / CBMC 6.11.0 passed all 16 `wallet-policy` harnesses. Lean 4.36.0
  regenerated the translation byte-for-byte and verified five public policy
  statements with only `propext`, `Classical.choice` and `Quot.sound` axioms.
  These bounded properties do not prove general wallet or consensus correctness.
- The PQ test log records zero failed tests and successful checksum checks for
  the pinned ML-KEM, ML-DSA, X25519 and X-Wing vectors and OpenSSL hybrid cases.
  Its wrapper exited while writing a status file because of shell quoting; treat
  the log's test results as evidence, not a clean wrapper exit code.
- Nine selected Bitcoin Core 32.1.0 Regtest oracle cases passed: two consensus
  cases, one 102-header/block replay, and six spend cases. This does not cover
  complete historical Mainnet validation, all activation/retarget boundaries,
  or fork-choice parity.
- The unified Android package built unsigned for ARM64 and x86-64 with API 36,
  min API 30, package `org.harbor.wallet`, version 1.0.0/code 3, and launcher
  label `Harbor`. Unsigned APK SHA-256:
  `140d4ad54507cf11159804da60cf3832ef73ba772dfe5bb499f42c2b59d08c96`.
  A disposable QA-signed package was installed on the Doran API 36 x86-64
  emulator; its SHA-256 was
  `a31f5808a8151722ae8485f58c24d991d96630276dfb56f603dabc8eb5a3f670` and its
  signer fingerprint was
  `103a225980a03b56bc47f47562dc11f4c108c5bd80dafa94cf0f267ba71a39b6`.
  That is not the pinned production signer. Harbor's package and network picker
  were verified live; the synthetic wallet data and test instrumentation were
  removed after the run. This is emulator evidence, not physical-phone or
  biometric, camera, hardware-wallet, or release-signer acceptance. The Harbor
  emulator used SwiftShader, so this run did not verify GPU acceleration.
- Current Companion unit and local-loopback suites passed under the matrix. The
  current-source live checkout attempt and its incomplete backend-reconnection
  result are documented below. No backup/restore rehearsal was completed.

The test matrix, Kani, Lean, Android build, Core oracle and Companion checks
remain bounded evidence. They do not close the production blockers in the
release gate above.

## Current-source Companion checkout validation — 2026-12-29

The harness and Companion were staged on Doran WSL from source digest
`9d4cc8f33a91f5b8ecd39f86c99336a25baadb92c1b663d276204f40965cc1f8`
(591 files, 17,692,540 bytes; base commit
`eea1d988d7295eda19e1f1b46af8ac93f02dfc80`). Rust/Cargo were 1.99.1. The
optimized `server` profile built with `cargo build --locked --offline
--profile server -p companion --features checkout,regtest`; executable SHA-256:
`504436eff94a77cdb535dc49f7c9185d7343fdf6d50fc44e291915800c3a55e3`.
The harness used checksum-verified Bitcoin Core 32.1.0 and rbitcoin 0.10.3
release binaries, loopback-only Regtest, 300-second subprocess limits, and a
1,800-second maximum for history-backend reconnection. The local run log is
outside the repository at `/home/home/.cache/harbor-qa/checkout-9d4cc8f3/run.log`.

The full harness passed: it served the invoice page and SVG QR, observed a
4,000-sat partial payment, confirmed the 10,000-sat payment in block 102,
reversed settlement on a higher-work fork, settled again on the replacement
chain, expired a separate invoice, reported `checking` with no totals while the
backend was stopped, and returned to `settled` after the backend restarted and
reconnected. The first run with the default 20-second reconnect wait stopped
at `checking`; rerunning with the explicit larger ceiling completed
successfully.

This pass does not prove complete address history during index catch-up. During
the run, the rbitcoin tip reached height 101 while its log still reported
`sh: apply h=31` with a 70-block lag; Harbor served an `awaiting` observation
for a newly issued address. That address had no earlier payment, so this did
not demonstrate an omitted transaction. A live `getindexinfo` response later
reported a synced `txindex` at height 106, but exposed no scripthash-index
watermark. The pinned rbitcoin release's `sh_history_available` predicate
checks that the index is enabled and neither degraded nor frozen; the Electrum
server uses that predicate before scripthash reads. It does not compare the
scripthash indexed-through watermark with the requested chain height in either
[v0.10.3](https://github.com/rbitcoin-org/rbitcoin/blob/v0.10.3/crates/rbitcoin-query/src/lib.rs#L2229-L2233)
or [the current v0.10.5 release](https://github.com/rbitcoin-org/rbitcoin/blob/v0.10.5/crates/rbitcoin-query/src/lib.rs#L2280-L2284). The
Electrum dispatch gate is visible in
[v0.10.5 server.rs](https://github.com/rbitcoin-org/rbitcoin/blob/v0.10.5/crates/rbitcoin-electrum/src/server.rs#L3486-L3491).
Harbor verifies the chain and Merkle proof for returned transactions, but an
Electrum server can omit history, and a successful empty response cannot prove
there was no earlier payment. Production checkout still needs a documented
server-completeness trust boundary and a local-node readiness contract that
does not equate a caught-up block tip with a caught-up scripthash index.

## OP_RETURN size

The workbench accepts a binary payload and adds one push to one zero-value OP_RETURN output. Add another file to create another output. The encoded payload, script and transaction framing count against Bitcoin's 4,000,000-WU block budget. The draft must also leave room for the block header, compact transaction count and a coinbase. A signed SegWit spend needs extra space for its own witness and the coinbase witness commitment. The exact space available depends on the final spend and target block. See [BIP141](https://bips.dev/141/) and [Bitcoin Core consensus constants](https://github.com/bitcoin/bitcoin/blob/v32.1/src/consensus/consensus.h).

The app reports when a draft exceeds the 400,000-WU standard transaction threshold or the 100,000-byte aggregate data-carrier script budget used by default with Bitcoin Core 30 and later. Peers and miners can apply different policies. Signatures, fee rate, previous outputs and other policy checks determine whether they will accept any particular transaction. See [Bitcoin Core 30.0 relay changes](https://bitcoincore.org/en/releases/30.0/) and [Bitcoin Core policy constants](https://github.com/bitcoin/bitcoin/blob/v32.1/src/policy/policy.h).

The [spend fixture](../crates/core-oracle/tests/spends.rs) reviewed and signed two data outputs. Core 32.1 accepted the small transaction under its standard relay policy. A transaction with a 998,000-byte data payload was rejected for relay and accepted in a directly generated Regtest block.

Run the isolated spend tests with `HARBOR_BITCOIN_DIR` pointing to the verified Core 32.1 binary directory.

```sh
cargo test --locked -p core-oracle --features regtest --test spends -- --ignored --test-threads=1
```

On 2026-12-27, all five ignored spend-oracle tests passed against Bitcoin Core
32.1.0 using the isolated, network-disabled Regtest helper. Coverage included
BIP84 and Electrum P2WPKH, independent multisig, RBF replacement policy,
OP_RETURN relay-versus-block behavior, and Taproot key-path signing. The new
Taproot case checks Core acceptance of Harbor's already-signed transaction and
rejection after a signature byte is changed. Core finalization returns the same
transaction bytes; this is an idempotency check, not independent Core signing
evidence. It is one direct-key, single-input key-path fixture and does not cover
Taproot script-path spends, arbitrary tweaks, BIP352 derivation, or BIP322.
The downloaded `x86_64-linux-gnu` archive checksum matched the signed
`SHA256SUMS`; the fanquake signature verified with fingerprint
`E777299FC265DD04793070EB944D35F9AC3DB76A`, which the [official Bitcoin Core
download instructions](https://bitcoincore.org/en/download/) publish. Seven
other signatures in that file were not checked because their public keys were
not imported. This is selected Regtest
differential coverage, not a full consensus audit or proof that either
implementation is bug-free.

## BIP322 message signing

Harbor signs the BIP322 `simple` form for a locally owned native P2WPKH address. Verification supports native P2WPKH and Taproot key-path proofs. The app reviews the exact address and message, then requires the wallet password before signing. It emits the required `smp` prefix; verification also accepts prefixless simple proofs for compatibility.

On 2026-12-27, `scripts/check-workspace-matrix.sh` passed for Testnet4, Regtest, Signet and Mainnet with Rust/Cargo 1.99.1. The Mainnet-profile `wallet-keys/tests/message.rs` suite passed published P2WPKH vectors, including an uncompressed-public-key case, and a Taproot key-path vector. The Taproot test covers both prefixed and prefixless forms. Wallet-state tests checked password and exact owned derivation-path enforcement. App tests checked review, cancellation, password retry, export round-trip, valid/invalid results and unsupported scripts.

This is a supported subset, not general BIP322 or Sparrow/Cake/Electrum message-tool parity. Harbor does not yet sign or verify P2WSH/multisig, does not implement legacy message signing or encrypted-message tools, and has no message-proof hardware or QR workflow. The signer round-trip tests are not an independent implementation check; no Bitcoin Core/reference differential test, external crypto audit or Android runtime test has been completed for this feature.

## Fiat estimate display

Fiat estimates are opt-in and appear beside satoshi amounts only when the selected manual or fresh market quote is available. They are display estimates and do not affect transaction construction, signing or fee policy. Non-Mainnet profiles label estimates as test-network values. Market refresh is a separate explicit Tor request; historical price charts are not implemented by this evidence.

On 2026-12-29, Rust 1.99.1 ran the complete Testnet4 app library suite at source-tree digest `f81759684860cad79762596190ac4552b619f4320883e80a5cde284e180a2e15`: 72 passed, 0 failed, 0 ignored. The suite includes a rendered CPFP package-check regression proving that its target fee rate now uses the same optional fiat/vB formatter as the RBF and fee-estimate views. `cargo clippy --locked --offline -p app --features testnet4,android-check,unified-android --all-targets -- -D warnings` also passed. Complete stdout is retained in the private QA archive, outside the public source tree. The existing flow tests cover Home, Send, workbench and RBF estimates.

A call-site review found the shared `money` formatter in Home balance and activity, transaction detail, Send, coin list/detail, PSBT review, shared/multisig review, tower/vault review and fee estimates. This source review does not replace a rendered assertion for each page. Page-specific assertions for history/detail, coin detail, multisig review and vault review remain open. The public quote network path and stale/missing quote cases need separate runtime coverage; this run did not exercise an external market API or historical rates.

## Test boundaries

- [Build gates](build.md) cover locked Rust builds, Clippy, formatting, the Android native bridge and the independent Nix profile comparison.
- [Kani and generated Lean proofs](../proofs/README.md) cover the stated bounded Rust and mathematical properties. Their results apply to those properties and assumptions.
- **Latest four-profile host matrix:** On 2026-12-29, `scripts/check-workspace-matrix.sh` passed with Rust/Cargo 1.99.1 on source digest `f6a54963498a682afc3a657193d0459facc704a711438a4ff5ac7c7c6b07af6` (584 files, 17,662,209 bytes; base commit `eea1d988d7295eda19e1f1b46af8ac93f02dfc80`). Testnet4 reported 566 passed / 0 failed / 27 ignored, Regtest 565 / 0 / 26, Signet 550 / 0 / 26 and Mainnet 540 / 0 / 26: 2,221 passed, 0 failed and 105 ignored across profiles. Strict Clippy passed for every profile; shared crypto conformance passed 8/8; Fruit validation checked 28 sprites and the Android lighthouse. After this matrix, the only reconciled source file was the QA helper `scripts/package-phone-checks.sh`; the non-firmware source-tree digest at Android build time was `859d589757e3d9c2c1939577a5b1fb55991b4aaef7a1a7ea9bf6ed72fba121fa`. The matrix was not rerun after that helper reconciliation, and later documentation edits mean neither digest describes the current dirty checkout. Its full log SHA-256 is `ce03bfe0b9293c1d8ea605574ee0fb6aa4ffdf00fcda3875910cd438570cb646`. Tests intentionally marked ignored remain unrun. This is Linux x86-64 host evidence, not Android release acceptance.
- **Earlier formal policy checks:** At source digest `8cec6c84…`, Kani 0.68.0 with CBMC 6.11.0 passed all 16 `wallet-policy` harnesses. Kani emitted an unsupported `caller_location`/foreign-function warning if reachable; no selected harness failed. Lean 4.36.0 regenerated the Rust translation byte-for-byte and verified all five public statements with only `propext`, `Classical.choice` and `Quot.sound`. These bounded checks do not prove BIP322, the signing backend, the custom consensus implementation or Android runtime behavior.
- **Latest dependency audit:** On 2026-12-29, Doran WSL ran `scripts/check-cargo-audit.sh` with `cargo-audit 0.23.0` against the current lockfile SHA-256 `38154144c601bfea6a479355279cd530fd35a427cedf0dc6afe46772f52c759c`. The audit database contained 1,709 advisories and Cargo scanned 919 locked dependencies. It passed with the three reviewed exceptions, found no other vulnerability advisories, and reported eight unmaintained-crate warnings plus one yanked version (`field-offset 0.3.6`). The script also checked Android ARM64, Android x86_64, Linux musl and Linux GNU feature graphs, including the documented inactive `zbus` boundary. Log SHA-256: `56259769ff4a9d0e53ac3083ca70137a7fedc4bfd4a6efe80c95042a5c934e36`. This is dependency triage, not an independent cryptographic audit.
- **Current advisory-scope tests:** On 2026-12-29, `PYTHONDONTWRITEBYTECODE=1 python3 -m unittest discover -s qa/security -v` passed 4/4 tests for the three reviewed exception IDs, their documented source paths and stable release-toolchain policy. Log SHA-256: `b59eb297bf563e33abd15b07791b484a4e17e49ecefd35fe2e6dd7a02d701fe1`.
- **Current dependency-license inventory:** On 2026-12-29, Doran WSL ran `scripts/generate-third-party-licenses.sh` with `cargo-about 0.9.3`, Rust 1.99.1, the current lockfile above and all four shipped targets. Generation passed with `--fail`; the regenerated report SHA-256 is `92136cf907fd25153e1a8a6217b55e85820bc05a6c7c6b0b1d14b6d8ac238492`. It added `pbkdf2 0.13.0` to the Apache-2.0 inventory, correcting the old report's package count. Cargo-about warned that the eight Slint crates do not contain a license file for Harbor's selected `LicenseRef`; the reviewed Slint text is included in `docs/LicenseRef-Slint-Royalty-free-2.0.md`, linked from the generated report, and hash-checked by the packaging tests. CI now regenerates the report and rejects a generated diff.
- **Current build-provenance and license packaging tests:** On 2026-12-29, `PYTHONDONTWRITEBYTECODE=1 python3 -m unittest discover -s qa/build-provenance -p 'test_*.py' -v` passed all 16 tests on the current checkout. Coverage includes unified/Mainnet clean-tree signing guards, source snapshot digest and immutable archive behavior, the selected Slint license text, license report entries, and byte-for-byte Headscale Mini notices in Android and Companion packages. This validates those checks and notices; it does not prove a production signature or a second independent build environment.
- **Current working-tree release checks:** On 2026-12-29, Gitleaks 8.30.1 scanned a temporary index containing every tracked and untracked checkout change with the reviewed `.gitleaks.toml`; it found zero secrets. The build-provenance/license suite passed 16/16, the advisory-scope suite passed 4/4, and `git diff --check` passed. The exact source-tree digest and command output are retained in the local release-evidence archive. This scan covers the current working-tree delta; it does not replace the separate clean-source/history scan above or establish production readiness.
- **Current Kani and Lean policy proof refresh:** Doran WSL ran the 16 Kani wallet-policy harnesses with Rust 1.99.1, Kani 0.68.0 and CBMC 6.11.0; all 16 passed. The Kani run warned about one unsupported `caller_location` and one foreign-function construct, neither reachable from the selected harnesses. Charon/Aeneas regenerated `HarborRules.lean` byte-for-byte, and Lean 4.36.0 checked the five public theorems with only the documented `propext`, `Classical.choice` and `Quot.sound` axioms. The WSL source snapshot digest is `6d7a7eb8a8e2dfc4426f5d7ab501aa45382798ce77cb614de16b8ed5cdd7caf4`; SHA-256 checks confirmed the lockfile, manifest, wallet-policy Rust inputs, Lean specs and proof scripts match this checkout. Log SHA-256 values are recorded in the private release-evidence archive. These proofs cover bounded wallet-policy properties; they do not verify cryptographic libraries, the complete wallet, Android execution or Bitcoin consensus.
- **Earlier Companion checkout acceptance:** The Companion built from source digest `8cec6c84…` passed `qa/checkout/acceptance.py` with Bitcoin Core 32.1.0 and rbitcoin 0.10.3 inside a loopback-only network namespace. It created and served an invoice with payer page and QR; a two-part 10,000-sat payment moved through partial, processing and confirmed settlement. A higher-work fork reverted settlement, a replacement chain settled again, restart recovered the state, expiry worked, backend loss hid the payment URI and showed `checking`, and reconnection restored settlement. This is isolated Regtest acceptance, not Mainnet security or consensus proof. The Core archive matched its recorded digest and official checksum-file entry; that checksum file's PGP signature was not independently verified in this run. The rbitcoin release assets matched upstream release metadata.
- [Sparrow reference exchange](../scripts/check-sparrow.sh) uses the SHA-256-pinned 2.5.7 distribution. It exercises the fixtures in [Interop.java](../qa/sparrow/Interop.java) offline.
- [Bitcoin Core differential tests](../crates/core-oracle/tests) use a verified Bitcoin Core binary as a separate executable. The isolated local Regtest node uses public test material and has networking disabled.
- **Core Regtest differential runs:** The earlier 2026-12-29 run at digest `454483dcc37c335cf411bb8978d56478f10a2ba68c438bd26ff3a47ea2aea023` passed nine selected tests across `consensus_regtest`, `core_block_replay` and `spends`; its block-body replay used `test_only_for_block` and did not validate headers. A follow-up at source digest `0c1b8838e5a29b154f6f93643e6f2d8a3a27287cd5f31c77cbf4721129b75c40`, with Rust/Cargo 1.99.1 and Bitcoin Core 32.1.0, passed `core_regtest_headers_and_block_transitions_match_core_utxos`: 102 consecutive Core-mined headers were appended to Harbor's `HeaderChain`, and each block was checked using `ConsensusContext::from_validated_header_chain` before comparing UTXO transitions with Core `gettxout`. This exercises proof of work, ancestry, median-time-past and expected bits at those heights. Retargets, competing-branch fork choice, historical Mainnet activation boundaries, broad activation coverage and full consensus equivalence remain unverified. See [the replay test](../crates/core-oracle/tests/core_block_replay.rs).
- **BIP352 forward-scan regression:** An earlier isolated Linux run used Rust 1.99.1 for `cargo test --locked --offline -p sync-engine --features testnet4` at source digest `5dfc018f1b7b12b5f0fcc9142ce2c25a62022e0bfaf7f4e3458067bb0c1e572a`; 16 tests passed and 1 was ignored, including `forward_bip352_candidate_spend_requires_an_earlier_receipt`. This older revision is not the current four-profile matrix.
- **Utreexo Empty-root semantics:** An earlier isolated Testnet4 run at source digest `c62e9430feec7cfc5489617b927d417b1a2522b1165fcd2f2079351629878fce` and Cargo.lock digest `480f3a97cea6de85085fbfe26c89864b9191bb3e3094bde2231c4ef66870af94` passed 6 `bootstrap` tests and 10 `proof-node` tests. It covered empty stump/root transitions, checkpoint reopen and membership proofs near an empty spent subtree. This does not establish full-chain consensus or all Utreexo proof cases.
- **Phone-local single-signature controller flows:** An earlier Linux run at source digest `968d911bcf0c85668ffa5227e779eb5872cd0882ccae8003ed6a4c093fda2182` passed formatting, strict app Clippy and BIP39/Electrum-seed controller tests for Testnet4, Regtest, Signet and Mainnet. This was host controller evidence, not APK installation or Android runtime signing evidence.
- Harbor's custom consensus verifier is not complete Bitcoin consensus. It implements Taproot script-path and Tapscript signature checks, but this implementation has not completed a broad Bitcoin Core differential audit across historical activations and all script forms. A mismatch can stop replay of a valid block or accept an invalid one. Neutrino filter matching is a light-client path and does not prove full-chain validity or filter completeness. Do not describe either mode as a fully validating Bitcoin node.
- [Historical BIP30 fixtures](../fixtures/mainnet/BIP30.md) cover the exact mainnet exceptions at heights 91842 and 91880, including the UTXO replacement and the outpoints requested for Utreexo membership proofs. This is targeted exception coverage, not a full historical mainnet replay.
- [Wycheproof cases](../fixtures/wycheproof/README.md), [X-Wing fixtures](../qa/pq/XWING-VECTORS.md) and [post-quantum checks](../scripts/check-pq.sh) cover specific cryptographic primitives and interoperability.
- **Post-quantum vector and TLS interoperability run:** On 2026-12-25,
  `RUSTUP_TOOLCHAIN=stable scripts/check-pq.sh` verified the SHA-256 manifest
  for all 14 cached ACVP/Wycheproof/X-Wing files. The Rust checks passed
  16 `control-proto`, 6 `harbor-pq`, 5 `peer-wire`, 3 `reader-kem` and 6
  `reader-kem` handshake tests. The explicit ignored-vector run passed all
  ML-DSA 65, ML-KEM 768, X25519 and X-Wing fixtures, including 518 X25519,
  210 ML-DSA verify, and the pinned ACVP ML-DSA and ML-KEM sets. The final
  ignored OpenSSL interoperability run passed all three tests against OpenSSL
  3.5.10. This validates the tested hybrid transport and key-encapsulation
  paths, not Bitcoin transaction signatures or the complete wallet.
- A successful host build can exercise the Android JNI code with `app/android-check`. A signed build, installation, hardware-backed unlock, real camera exchange and prolonged phone sync each require separate evidence. Device testing on one model covers that device and software version.

## PSBT, multisig and animated QR evidence

- **PSBT v0/v2:** `wallet-keys` has BIP174 v0 signing/review/finalization tests and BIP370 required-fields and all-fields vectors that parse and serialize byte-for-byte. The v2 tests also cover locktime/sequence requirements, modifiable flags, signing and signed round trips. On 2026-12-25, the Windows WSL host's `x86_64-pc-windows-msvc` host used Rust/Cargo 1.99.1 to run `cargo test --locked -p wallet-keys --features testnet4`, repeating it with `regtest`, `signet` and `mainnet` as the `--features` value. Each profile passed 34 tests, including new two-input P2WPKH and Taproot failure-atomicity regressions. `cargo fmt --all -- --check` and Testnet4 strict wallet-keys Clippy passed. The tested `crates/wallet-keys/src/psbt.rs` SHA-256 was `ca1a93170db0d0d72a80056f2a66907701d3ae07c8e7bdae81dd51f5dd9abba0`. This is a focused host check, not GitHub CI or Android device evidence. It does not establish arbitrary descriptor support or hardware-signer compatibility. The account signer currently covers BIP84/Electrum P2WPKH and Taproot key-path cases; Taproot script-path and Miniscript policies remain outside that scope.
- **Multisig/BSMS:** `multisig/src/bsms.rs` implements BIP129 Round 1 xpub records, BIP-322 `simple` signing and both `simple` and legacy verification for the record's native P2WPKH key challenge. It implements BIP129's PBKDF2-HMAC-SHA512, AES-256-CTR and HMAC-SHA256 `.dat` transport, with 64-bit and 128-bit tokens. The Testnet4 `multisig` suite passed 13 tests; a focused Mainnet test decrypted, authenticated, verified and re-encrypted the official BIP129 STANDARD-mode `.dat` vector byte-for-byte. The app imports unencrypted `.bsms` Round 1 text/QR and accepts encrypted `.dat` as bounded hex pasted into the cosigner flow. It requests the token separately, authenticates and decrypts before adding the xpub, and permits a wrong-token retry. Headless app flow tests cover retry, success and cancellation cleanup. Raw encrypted `.dat` QR scanning, a UI export path, direct-key policy support, Round 2 script families beyond the current native sortedmulti family, and live Sparrow/Nunchuk/hardware interoperability remain open. The HMAC dependency's keyed internal state is library-managed and is not explicitly zeroized by Harbor. These checks do not replace external cryptographic review. See [BIP129](https://github.com/bitcoin/bips/blob/master/bip-0129.mediawiki), [BIP174](https://github.com/bitcoin/bips/blob/master/bip-0174.mediawiki), [BIP370](https://github.com/bitcoin/bips/blob/master/bip-0370.mediawiki) and [BIP371](https://github.com/bitcoin/bips/blob/master/bip-0371.mediawiki).
- **Animated QR:** `qr-codec/tests/conformance.rs` covers UR `crypto-psbt` single/fountain exchange, a published SeedSigner fountain stream, the BCR crypto-account vector, BBQr encodings, ordering, malformed/conflicting parts and limits. `airgap/src/tests.rs` additionally renders generated QR frames into synthetic pixels and reassembles PSBT and multisig payloads. These are transport and synthetic-image tests, not a real camera exchange with every signer. The UI routes scanned PSBT bytes through `parse_psbt` and wallet-specific review; receiving a complete QR stream alone is not approval or validation of a spend.
- **Interoperability limit:** the pinned Sparrow harness exercises its listed public fixtures. It does not prove parity with every Sparrow workflow, Electrum PSBT variant, hardware model, firmware or QR profile. File exchange and independent device review still need per-device acceptance evidence.

## Secret scalar temporaries

On 2026-12-25, `wallet-keys` changed its secp256k1 scalar parser to return
`Zeroizing<Scalar>`. BIP32 child derivation, private-key tweaks, ECDH, and
BIP352 label-key operations now keep explicit parsed scalar objects in those
wrappers. `private-payments` applies the same boundary to BIP352 shared-secret
and BIP47 tweaks, including the BIP352 shared-secret hash and encoded tweak
bytes retained during scanning. The pinned `k256` 0.14.0 `Scalar` type implements
`DefaultIsZeroes`, which supplies the zeroization used by `Zeroizing`.

This clears the explicit wrapped objects on drop. It does not establish erasure
of every compiler-generated copy, CPU register, temporary inside signing
internals, or side-channel behavior. `k256::Scalar::from_repr` accepts its
field by value and returns a `CtOption<Scalar>`, so its internal by-value
candidate and arithmetic/encoding copies are outside these wrappers. WabiSabi
and Blind PIN scalar paths were not changed by this patch and need their own
review. Do not treat this as an independent cryptographic audit or a
production approval.

With Rust 1.99.1, `wallet-keys` passed 34 tests on each of Testnet4, Regtest,
Signet and Mainnet. `private-payments` passed its unit and enabled conformance
tests on those profiles, and strict Clippy passed for both crates in every
profile. The 4,097-label over-cap regression passed. The 100,000-label BIP352
stress test remains ignored in ordinary runs, but the explicit optimized
Testnet4 command below passed in 4.55 seconds. Its first explicit run exposed a
pre-existing dispatch bug when the large-label precompute list was empty. The
scanner now takes the hash-index path in that case. The existing stress test
also checks recovered labels on its four-output vector.

```sh
RUSTUP_TOOLCHAIN=stable cargo test --release --locked -p private-payments \
  --features testnet4 --test conformance \
  bip352_watch_only_scanner_reuses_index_for_100k_labels -- --ignored --exact
```

## Taproot script-path consensus regression

On 2026-12-25, the local source added BIP342 ordering regressions. Tapscript
decoding now detects `OP_SUCCESSx` before applying initial-stack resource
limits, and Tapscript no longer inherits the legacy 10,000-byte script ceiling.
Tests cover success before malformed trailing bytes, success with an oversized
initial stack, and a valid script over 10,000 bytes. The official rule is in
[BIP342](https://github.com/bitcoin/bips/blob/master/bip-0342.mediawiki).

With Rust 1.99.1, the post-edit Mainnet command below passed 36 `consensus`
tests and 34 `wallet-keys` tests. The run includes BIP340 signing, PSBT signing,
Taproot script-path and official control-block vectors. The explicitly created
`k256::FieldBytes` signing temporaries in the BIP340 and P2WPKH paths are now
wrapped in `Zeroizing`. This does not prove erasure of copies inside compiler,
CPU, or cryptographic-library internals. The workspace matrix completed all
four profile test and Clippy stages, though it had started before these final
signing-buffer edits. The focused command below ran after those edits and
therefore is the evidence for these two changed crates.

```sh
RUSTUP_TOOLCHAIN=stable cargo test --locked -p wallet-keys -p consensus \
  --features wallet-keys/mainnet,consensus/mainnet
```

`cargo fmt --all -- --check`, `git diff --check`, and
`cargo run --locked -p fruit-pack -- --check` also passed after the edits. The
last command checked 28 Fruit sprites and the Android lighthouse. The focused
source hashes were `1e844605488152e3fcfa0d9dc9966c4989c7c236b84b3587f1d893e9ee976b42`
for `consensus/src/script.rs`,
`07665d5434999d2c48ed0a315a5da5ab4820f60dadb61f4358345c6bbc36905c` for
`wallet-keys/src/bip32.rs`, and
`0fa151781cc8458530218649a438080d178f5e9fd278d8e6945b3491c1ba7e00` for
`wallet-keys/src/psbt.rs`. They are local dirty-tree files based on checkout
`eea1d988d7295eda19e1f1b46af8ac93f02dfc80`, not a clean published release.

On 2026-12-25, `RUSTUP_TOOLCHAIN=stable scripts/check-workspace-matrix.sh`
passed the full locked workspace tests and strict Clippy for Testnet4,
Regtest, Signet and Mainnet. The script also passed its shared Wycheproof
conformance run and fruit-asset check. The workspace gate leaves its declared
ignored tests unexecuted, including live-oracle cases. After the large-label
scanner fix and Taproot ordering regressions,
`INCLUDE_EMULATOR=1 scripts/build-phone.sh unified` rebuilt the then-current-source
unsigned Android package for ARM64 and x86_64 and verified the Mainnet
local-signing marker. `scripts/sign-release.sh unified` produced
`dist/unified/Harbor.apk`, verified with APK v3 and the existing installed
signing certificate. The package metadata is `org.harbor.wallet` version
`1.0.0` (version code 3), minimum API 30 and target API 36.
The signed APK is a dirty-source validation artifact. Its pinned certificate
fingerprint matches the release pin, but the non-visible signing-certificate
subject retains a legacy test label; this is not the launcher name. This artifact is not tied to the current source tree and was not
installed or runtime-tested on Android in that earlier run because the WSL
environment had no usable accelerator at the time; its forced-TCG attempt
crashed. Later WHPX evidence is recorded separately below. The earlier unsigned-only
artifact was pruned after this replacement.

On 2026-12-25, the expanded BIP342 regression cases were tested after the
script-path parser and stack-order changes. The `consensus` crate passed 39
tests under each of Testnet4, Regtest, Signet and Mainnet, including the
well-formed 521-byte push followed by `OP_SUCCESSx`, a truncated push whose
payload contains an `OP_SUCCESSx` byte, an executed oversized push with no
success opcode, and success before initial-stack resource checks. Strict
Clippy passed for `consensus` under all four profiles. These commands cover
the changed crate and do not replace the full workspace, Android runtime, or
broad Bitcoin Core differential gates.

```sh
for profile in testnet4 regtest signet mainnet; do
  RUSTUP_TOOLCHAIN=stable cargo test --locked -p consensus --features "$profile"
  RUSTUP_TOOLCHAIN=stable cargo clippy --locked -p consensus --all-targets \
    --features "$profile" -- -D warnings
done
```

## Wallet password QR acceptance

The wallet has a generated 128-bit password QR and a Locked-screen scan action.
It also lets the owner replace the generated credential with a user-entered
password. Acceptance tests cover generator shape, generated QR unlock, and
typed custom-password unlock under the Mainnet Android profile.
Keep the full release gate open until the following are verified:

- The generator obtains exactly 16 bytes from the OS CSPRNG. The same
  canonical credential appears in the visible text and a versioned QR payload.
  A scan and manual entry unlock the same disposable wallet; a changed byte,
  wrong wallet, or unrelated QR fails closed. Verify both the Rust model path
  and the Android camera path on a device/emulator.
- Long user passwords share a 65,535-byte UTF-8 bound across Android input,
  wallet encryption, vault-open, and authenticated-grant formats. This matches
  the grant's 16-bit length field; reject over-limit input before Argon2 work.
  Do not claim literal unlimited length.
- The credential QR is an alternate input for the wallet password. It is not a
  recovery phrase, payment request, PSBT, Bitcoin signing approval, or a second
  authentication factor. Biometric or device-credential unlock remains a
  separate convenience path when enabled.
- The generated password and QR payload enter UI property/image storage for
  display. Harbor now zeroizes the transient page text and QR payload buffers
  after constructing the UI value and image. The Slint text/image copies remain
  while visible and are cleared on the next page; this does not prove allocator
  or renderer-buffer zeroization. Android screenshot blocking does not change
  that memory boundary. Keep independent review and device validation open
  before calling the password display path production ready.
- No plaintext credential is written to logs, wallet metadata, clipboard, or
  network traffic. Camera frames and decoded temporary bytes are cleared on
  success, cancellation, and failure; OS screenshot protection is confirmed on
  the tested Android build.

The source-pinned host profile matrix runs the Rust and host UI-model tests for
the generator, QR, limits, and typed/unlock flows. `android/qa/PhoneChecks.java`
adds API 30+ device scenarios: `setup` creates an encrypted wallet using a
synthetic user-entered password and verifies pause/resume locking; after that,
`wallet-password-qr-good` scans a canonical synthetic password QR and checks
unlock, while `wallet-password-qr-wrong` scans a different synthetic password
and checks that manual entry can still unlock the wallet. The QR fixtures are
in `android/qa/qr/`. Run the setup scenario first on an empty disposable AVD;
run the QR scenarios on that same disposable AVD with the corresponding fixture
fed to the emulator's Camera2 image source. Both APKs must be signed with the
same test key for the instrumentation package to launch the app.

These are test definitions, not camera or Keystore runtime evidence until they
have completed on a recorded emulator/device. On 2026-12-25, no `adb` device or
emulator was attached, so the new camera scenarios had not been run. The host
model and instrumentation cannot prove UI-side secret zeroization or
screenshot protection. Record those separately with the exact APK and
disposable device/API details.

## Windows WSL and disposable Android runtime update

On 2026-12-28, a Windows Debian WSL host was reachable over the existing SSH
connection and reported Rust/Cargo 1.99.1, Kani 0.68.0, and 867 GiB free in its
WSL filesystem. The full four-profile workspace matrix passed on source-tree
SHA-256
`c55f8dbf9bb09c72c52857c8fcb98fcdb1af93cafc9f941412565697a40829b1` and commit
`7e45e45b9959df8b179946a1f10b958fedf6f646`. The run log remains in private QA
storage outside this source release.
Focused Android tests passed 75 tests with 0 failures, and strict Clippy
passed; Kani passed 16/16 and the pinned Lean checks passed 5/5. The Companion
checkout acceptance and eight Bitcoin Core Regtest differential tests also
passed in the recorded WSL run. These are bounded checks on that source
snapshot, not a complete consensus audit or independent cryptographic review.

A separate, newly created `HarborReleaseQA` AVD ran under Windows WHPX on
Android API 36, x86_64. It used an ephemeral QA certificate, not the pinned
release certificate. The single APK exposed Testnet4, Regtest, Signet, and
Mainnet choices. Testnet4 setup and password/lock instrumentation passed;
Regtest and Mainnet activities loaded their corresponding native profile
libraries, and Mainnet displayed the explicit unaudited-code/real-bitcoin
warning before entry. This confirms those tested profile launches on this AVD;
it does not prove profile consensus correctness, ARM64 phone behavior,
biometric unlock, payment checkout, or transaction signing. The existing
`HarborQA` AVD was not modified.

The wallet-password QR runtime scenario did not complete. The first attempt
stopped at Android's camera permission prompt. After granting permission on
the disposable AVD, two attempts remained in the scanner until timeout. The
AVD had `hw.camera.back=emulated`; the virtual-scene image injection therefore
did not establish that the fixture reached Camera2. A restart with the
virtual-scene override did not produce a booted AVD. Treat camera QR acceptance
as unverified, not as a confirmed scanner defect or pass. The animated PSBT,
multisig QR, companion checkout QR, hardware-signer, and biometric flows remain
unverified on Android runtime.

No production-signed APK was produced. The temporary QA key and artifacts
must not be reused or published; the pinned signing key is still required for
a release build. The earlier historical emulator notes below describe older
states and are superseded for current WHPX availability by this update.

On 2026-12-27, a dirty unified diagnostic APK built from source tree
`5b9f0c9f55c719b60b37935ec03bf76410afb7a7617fe83b4282641c9d529db5` was
installed on the Windows/WHPX API 36 x86_64 emulator (unsigned APK
SHA-256 `ca8dde4a573bf23ccf76eeb3a5f8ffcc1290b582a148954e2cbe4badf59c0a4e`,
disposable test-signed APK SHA-256
`19ba409a0f7cbbed6e4183168a6ad7c60f8fe2b395592554612be537d965a5ff`). The four
profile choices launched Testnet4, Regtest, Signet and Mainnet activities in
one APK.
Temporary content-free render telemetry recorded a complete Slint frame, a
nonblack software buffer and a completed Android bitmap copy for each profile;
Mainnet stayed behind its explicit real-bitcoin confirmation and unaudited-code
warning. ADB screenshots of the wallet activity were black because Harbor sets
Android `FLAG_SECURE`; the network picker remained capturable. This explains the
black screenshot and rules out a blank renderer for this build, but does not
establish visual legibility, touch workflow correctness, signing, sync or
payment behavior. The diagnostic APK was test-signed and must not be used as a
release artifact.

## Android artifact acceptance

`scripts/package-android.sh` produces an unsigned APK. It checks the selected profile and genesis markers, JNI exports, ABI, native dependency allowlist, load alignment, package ID, exact version code and version name, minimum and target API, launcher, non-debuggable manifest, zip alignment, and absence of a valid APK signature. An unsigned packaging pass does not establish signing identity or Android runtime behavior.

Compare two outputs from separate clean builds with the same pinned SDK, NDK, host tools and Rust compiler:

```sh
android/qa/check-release-pair.sh unified /path/first/harbor-unsigned.apk /path/second/harbor-unsigned.apk
```

For a signed release candidate, pass both independently signed copies as the last two arguments. The checker verifies the signature and reports the public signer-certificate SHA-256; set `HARBOR_EXPECTED_SIGNER_SHA256` only when comparing against a previously approved public certificate fingerprint. The script never signs an APK or reads a keystore. It checks that both signed files have the same package/version and certificate, while independent clean build provenance still needs to be recorded separately.

Launch, lock/unlock and biometric/device-credential checks require the separate test-only instrumentation package and an empty disposable emulator running Android 11/API 30 or later. They must use synthetic wallet data and the exact APK under evaluation. The runtime authenticator prompt must show the system-provided choice between a strong biometric and device credential, and successful authentication must complete the `CryptoObject` operation for the wallet grant. Do not infer device behavior from `app/android-check`, manifest inspection or a stale APK in `dist/`.

## Windows emulator and Linux headless run

On 2026-12-25, the Windows build host had an Android SDK under
`%LOCALAPPDATA%\Android\Sdk`, including platform-tools, emulator, an API 36.1
system image and the `HarborApi36` AVD. It was subsequently provisioned with
Microsoft OpenJDK 21.0.13.1, Android platform 36, Build Tools 36.0.0 and NDK
27.1.12297006. Java and all three SDK components were verified on the Windows
host. Rust 1.99.1 is installed there and its `aarch64-linux-android` and
`x86_64-linux-android` targets were added. Harbor's current Android build
script still expects the Linux NDK layout and POSIX packaging tools, so a
Windows cross-build has not been validated. Emulator 37.3.10 initially
reported no usable CPU accelerator. Its diagnostic enumerated the GTX 1070 as
a Vulkan device, which only helps graphics and cannot replace CPU
virtualization. A forced TCG
software boot exited with Windows status `0xC0000005`; no app runtime result is
claimed. `gsudo` cannot elevate from this SSH session because Windows reports
that an interactive window station is required. No system feature or boot
setting was changed. For Windows, Android now recommends Microsoft WHPX, which
requires enabling Windows Hypervisor Platform and may require a reboot. The
Android Emulator hypervisor driver is scheduled to sunset on 2026-12-31.
[Official Windows acceleration guidance](https://developer.android.com/studio/run/emulator-acceleration)
Debian remains the host used for the current APK build.

**Live WHPX and app runtime check, 2026-12-26 03:01 ET:** the Windows WSL host's
`emulator.exe -accel-check` reported WHPX installed and usable. `adb` showed
`emulator-5554` as connected, `sys.boot_completed=1`, and Android's package and
activity services present. `org.harbor.wallet` was installed and running with
its Regtest activity resumed. SurfaceFlinger and `nvidia-smi` reported the
GeForce GTX 1070 renderer. No reboot, wipe, install, or guest change was made.
This confirms an accelerated emulator and a foreground Harbor process, but it
does not identify the installed APK's source revision or prove biometric,
Camera2, PSBT, or payment-checkout behavior. The Companion Regtest health
endpoint was healthy and the separate onion process was running. Enrollment
and checkout pairing remain untested.

A 2026-12-26 source audit found that `android/qa/PhoneChecks.java` currently
has no biometric or payment-signing scenario, its launcher selects Testnet4,
and the repository has no checked-in AVD/instrumentation runner. The existing
QR fixtures cover wallet-password input only. A live Harbor activity therefore
does not count as completion of those missing runtime checks.

The Linux host path was rebuilt with Rust 1.99.1 and run with
`target/debug/examples/harbor-headless` using a fresh output directory. Its
Testnet4 report passed watch-only import, receive QR/address agreement,
address advancement, and locking. It rendered welcome, wallet, and receive
frames at 390x790. This exercises Harbor's Rust controller and Slint renderer
on Linux. It does not exercise Android Keystore, Camera2, Android lifecycle,
or emulator behavior.

The same checkout passed these host test commands with Rust 1.99.1 on
2026-12-25. The app suite passed 35 tests. The Companion suite passed 62 tests,
including the Android-client protocol integration test against its local
server. This integration test is not an Android runtime test.

```sh
RUSTUP_TOOLCHAIN=stable cargo test --locked -p app \
  --features android-check,unified-android,testnet4
RUSTUP_TOOLCHAIN=stable cargo test --locked -p companion \
  --features observer,broker,checkout,testnet4,transport/onion-host
```

On 2026-12-26, the current working tree passed the unified app host test suite
under each network profile with Rust 1.99.1. Test counts were 35 for Testnet4,
and 34 each for Regtest, Signet and Mainnet. These tests exercise Rust app and
controller behavior. They do not establish Android Keystore, Camera2,
instrumentation, package-install or signed-release behavior. The checkout was
dirty, so these results are not bound to a clean release commit or the APK in
`dist/`.

The opt-in `android-check,mainnet,external-mainnet-signer` profile also passed
21 app tests and doc tests with Rust 1.99.1, and strict Clippy passed for that
profile. Its controller test verifies the hardware-only Mainnet screen, rejects
local BIP39/Electrum/multisig seed-creation shortcuts, and creates a watch-only
wallet from a public descriptor. Thirteen local-secret wallet-flow tests are
compiled only for profiles that permit local signing. The standard
`android-check,mainnet` profile still passed all 33 of its app tests. These are
host controller tests, not proof of a real hardware-signer device exchange.
The same external-only profile passed all 38 `wallet-state` unit tests, both
watchtower integration tests, all three applicable wallet integration tests,
and strict `wallet-state` Clippy. Those tests use public watch-only descriptors
where local signing is unavailable and retain a negative test for direct local
seed-wallet creation.

```sh
cargo +stable test --locked -p app \
  --features android-check,mainnet,external-mainnet-signer
cargo +stable clippy --locked -p app --all-targets \
  --features android-check,mainnet,external-mainnet-signer -- -D warnings
cargo +stable test --locked -p app --features android-check,mainnet
```

On 2026-12-26, `cargo test --locked -p companion --features checkout,regtest`
passed 61 library tests, 3 binary tests, and 1 Android-client integration test.
The checkout cases cover invoice-state safety, exact payment URIs and QR
payloads, simulated Regtest observations, and reorganization behavior. This is
host test evidence. The live checkout acceptance harness was not run because
Bitcoin Core 32.1 and rbitcoin 0.10.3 executables were not available on
Debian's `PATH`, and no Regtest node/Electrum listener was available. No real
invoice or payment was created.

```sh
for network in testnet4 regtest signet mainnet; do
  RUSTUP_TOOLCHAIN=stable cargo test --locked -p app \
    --features "android-check,unified-android,$network"
done
```

## Source snapshot inputs

On 2026-12-26, the shared source-digest and archive filter was tightened to
exclude the local `.tmp` tree, ignored PEM and staging-key files, root `result`
outputs, `.result*` artifacts, and the nested Arti workspace lockfile. The
parent `Cargo.lock` remains included. This matches the Arti port note that its
nested crate lockfiles are omitted from the application source input. All
seven source-snapshot Python tests passed, including a regression that proves
these ignored artifacts do not change the digest.

```sh
python3 qa/build-provenance/test_source_snapshot.py
```

## 2026-12-27 live release checks

The current Linux headless Testnet4 run records its public receive address in
the JSON report. ZBar 0.23.93 independently decoded the rendered receive
screen PNG and the decoded payload matched that address exactly. The same run
passed watch-only import, address advancement and locking. This verifies the
rendered single-address QR on Linux; it does not exercise Android Camera2,
animated PSBT or multisig exchange, signer interoperability or Android
authentication.

The Windows peer was online over the private mesh VPN, but the SSH connection reset
during key exchange before authentication. The separate WSL peer was offline;
no command reached Windows or WSL, and no remote service configuration changed.

Debian now has Android command-line tools, platform 36, build tools 36.0.0,
NDK 27.1.12297006, platform-tools 37.0.3 and JDK 21.0.13.1. The unified
Android QA package built successfully for Testnet4, Regtest, Signet and Mainnet
with ARM64 and x86_64 native libraries. `aapt2 dump badging` reports package
`org.harbor.wallet`, version 1.0.0, label `Harbor`, minimum SDK 30 and target
SDK 36. The Mainnet library carries the expected local-signing policy marker.
The package is unsigned. The Android Emulator binary is not installed locally,
and no Android install or runtime result is claimed. See the private release
evidence report for the artifact hash and source-bound Mainnet policy
attestation.

## P2SH scriptSig size regression

On 2026-12-27, `verify_p2sh` was missing the legacy 10,000-byte script limit
for the unlocking script because this path extracts push data without calling
the shared legacy script executor. It now rejects P2SH `scriptSig` values over
10,000 bytes before parsing them. The boundary regression constructs a true
`OP_1` redeem script with a 10,000-byte push-only unlocking script and verifies
that it succeeds, then checks that an otherwise equivalent 10,001-byte script
is rejected.

With Rust/Cargo 1.99.1, the full `consensus` crate suite passed 40 tests under
Testnet4, Regtest, Signet and Mainnet, and strict Clippy passed for all four
profiles. The test suite also ran the pinned Bitcoin Core v32.1 non-signature
script vectors. The new size-boundary case is a Harbor regression test; no
Bitcoin Core executable was available on Debian for a live differential run.
This fixes one identified script-rule mismatch and does not establish full
Bitcoin consensus parity or independent review.

The exact source was `crates/consensus/src/script.rs` with SHA-256
`5162435d65ca2c2bdfde7f1d693758aec98fc3a9f7930be2fb2a9e11716f4c22`. The
associated log is kept in the local validation archive, outside the public
source tree.

## Tapscript empty public-key rule

BIP342 requires a zero-length public key to fail immediately, even when the
signature operand is empty. `check_tapscript_signature` now checks the public
key before returning false for an empty signature. The regression exercises
`OP_CHECKSIG OP_NOT` with both operands empty and expects failure. A paired
case confirms that an empty signature with a non-empty 32-byte public key is
still false and may be negated by the script.

The complete `consensus` suite passed 42 tests for each of Testnet4, Regtest,
Signet and Mainnet, strict Clippy passed for all four profiles, and formatting
passed with Rust/Cargo 1.99.1. The pinned Core v32.1 script fixture contains a
`TAPSCRIPT_EMPTY_PUBKEY` case, but the general Core-vector runner does not
execute signature-opcode cases; no Bitcoin Core executable was available for
a live differential run. See [BIP342](https://github.com/bitcoin/bips/blob/master/bip-0342.mediawiki#rules-for-signature-opcodes).

The tested `crates/consensus/src/script.rs` SHA-256 is
`5871d0561d55f841b2562a0954686d030c7eca578dad5ac6d84514424b2d8dba`. Its
profile matrix log is kept in the local validation archive, outside the public
source tree.

## Full workspace matrix — 2026-12-27

Ran `RUSTUP_TOOLCHAIN=stable scripts/check-workspace-matrix.sh` with Rust and
Cargo 1.99.1. The complete workspace tests passed for Testnet4 (534 passed,
25 ignored), Regtest (529 passed, 24 ignored), Signet (518 passed, 24 ignored),
and Mainnet (523 passed, 24 ignored). Strict Clippy passed for each profile,
shared crypto conformance passed 8/8, and `fruit-pack --check` validated 28
sprites and the Android lighthouse. The script exited successfully. The full
log is kept in the local validation archive, outside the public source tree
(SHA-256 `42dd218617fa604fac821a6f0eb074cd281044de4a415cd962a7067deeb36a83`).

`cargo fmt --all -- --check` and `git diff --check` passed afterward. This is
host-side Rust test and lint evidence; it does not establish full Bitcoin Core
consensus equivalence, Android runtime correctness, signer continuity, or
production readiness.

## Current-worktree Linux headless smoke — 2026-12-27

Built `app/examples/harbor-headless.rs` with Rust 1.99.1 and ran it against a
disposable Testnet4 watch-only wallet. The generated report confirms watch-only
import, receive QR/address agreement, address advancement and lock. The
rendered receive frame shows the `Harbor` label and black UI. Artifacts are
kept in the private validation archive, outside the
public source tree.
This validates the Linux controller and renderer only; it does not validate
Android lifecycle, biometric or device-credential behavior, camera scanning,
hardware-wallet communication or phone resource limits.

## Zero-sequence PSBT review and Silent Payments receive — 2026-12-27

The PSBT review path previously rejected every input sequence of zero. That was
stricter than Bitcoin transaction finality when `nLockTime` is zero. Harbor now
preserves and reviews zero sequence in PSBTv0 and PSBTv2. The wallet-key suites
passed under all four profiles: Testnet4 (52 unit tests and 5 message tests),
Regtest (52 and 5), Signet (52 and 5), and Mainnet (52 and 7). The four
machine logs are kept in the local validation archive, outside the public
source tree.

The isolated Bitcoin Core 32.1.0 spend oracle passed six Regtest cases. The
new zero-sequence case submitted the exact signed transaction to Core's
mempool, relayed it locally, and confirmed it in a generated block. The test binary SHA-256 was `f904c19125e87e465297298ac3ba5060af30d1273f11c98de1dc1a21266b84f5`;
the daemon binary SHA-256 was `580ac61190154da31aac3f82d13c4254ef453d70e1bf2c39d338dac5129c92ac`.
The machine log is kept in the local validation archive, outside the public
source tree.
This is selected Regtest differential evidence, not full transaction or block
consensus equivalence.

The BIP352 conformance integration also passed under all four network profiles: Testnet4 7/7, Regtest 4/4, Signet 4/4, and Mainnet 5/5. The Testnet4 run includes the official receiver-vector test over 32 records, official sending vectors and the indexed watch-only scan. Each profile left one optimized 100,000-label stress case ignored. Machine logs are kept in the local validation archive, outside the public source tree.

The app Regtest suite passed 53/53 tests. Its positive BIP352 receive test
constructs a valid height-one Regtest block with a signed P2WPKH spend, checks
the block through Harbor's consensus validator with an explicit prevout,
reserves a distinct receiver address, matches and stores a Silent Payment
receipt, reopens the wallet file, reapplies the previously validated scan
evidence idempotently, and signs a follow-on PSBT spending the receipt. It
does not fetch from Bitcoin Core or an external block provider, restore from
seed, exercise Android QR/camera, test a long scan, or establish independent
cryptographic review. The machine log is kept in the local validation archive,
outside the public source tree.

The new Regtest reorg test creates two competing locally mined branches and
selects the strictly higher-work replacement header chain. It accepts a
wallet reorg transition, confirms the old receipt and balance roll back,
replays the replacement Silent Payment receipt, and verifies the wallet keeps
the 40,000-sat receipt out of balance until the scan covers the new height-two
tip. After validating and replaying the empty height-two block, the balance
becomes 40,000 sats. This test manually constructs the wallet `ReorgTransition`;
it does not prove live sync-engine reorg orchestration, external-provider
completeness, long-history replay or Android behavior. The focused test log is
kept in the local validation archive, outside the public source tree.

`cargo clippy --locked -p app --features regtest --all-targets -- -D warnings`,
`cargo fmt --all -- --check`, and `git diff --check` passed with Rust/Cargo
1.99.1. The app Clippy log is kept in the local validation archive, outside
the public source tree.

## Full workspace matrix after reorg and listener regressions — 2026-12-27

The current worktree passed `scripts/check-workspace-matrix.sh` with Rust/Cargo 1.99.1. Workspace suites
reported Testnet4 535 passed / 0 failed / 26 ignored, Regtest 532 / 0 / 25,
Signet 519 / 0 / 25, and Mainnet 524 / 0 / 25. Strict Clippy passed for all
four profiles, shared crypto conformance passed 8/8, and the final
`fruit-pack --check` validated 28 sprites and the Android lighthouse. The full
log is kept in the local validation archive, outside the public source tree
(SHA-256 `c1dc6360619e564037d67f9d494ea88f29c6edc7d1e1f27ba280a2262c830005`).

The Regtest app suite includes the Silent Payments higher-work reorg regression
above. All profiles include the transport listener test that keeps a TCP
ephemeral reservation while it acquires the matching UDP port, closing the
close-and-rebind race. The transport crate reported 32 passed and 3 ignored in
each profile. Ignored tests, live external-provider operation, complete Bitcoin
Core differential coverage, Android runtime behavior, and independent
cryptographic review remain outside this evidence.

## Windows WSL full workspace matrix — 2026-12-28

Ran `scripts/check-workspace-matrix.sh` in Windows Debian WSL from a source-only
snapshot of the current dirty worktree. The source was checkout
`eea1d988d7295eda19e1f1b46af8ac93f02dfc80`, digest
`dc67f43b92f1b16632e2f62c736c92006975802e653b79dc06d8179f2a3bc54b`
(589 files, 17,569,192 bytes). Rust and Cargo were both 1.99.1.

Testnet4 reported 545 passed / 0 failed / 26 ignored, Regtest 544 / 0 / 25,
Signet 529 / 0 / 25, and Mainnet 535 / 0 / 25. Strict Clippy passed for each
profile, shared crypto conformance passed 8/8, and `fruit-pack --check`
validated 28 Fruit sprites and the Android lighthouse. The normalized full log
is kept in private QA storage outside the public source tree (SHA-256
`46440ae490f76cc23b6b0337ceb0688c425209d06eba97ee2d41411a0ddef406`).

This is Linux x86_64 host evidence. It did not build or run an Android APK,
rerun Kani or Lean, or execute the 101 tests marked ignored by the workspace
matrix. The pinned post-quantum vector runner, Android ARM64 build and device
flows remain separate release gates. These results do not establish full
Bitcoin Core consensus equivalence or independent cryptographic review.

## Windows WSL follow-up release gates — 2026-12-28

The follow-up ran against source-only snapshot digest
`c55f8dbf9bb09c72c52857c8fcb98fcdb1af93cafc9f941412565697a40829b1` (589 files,
17,611,422 bytes) with Rust and Cargo 1.99.1. Build and test logs are retained
in local QA archives outside the public source tree.

- `scripts/check-workspace-matrix.sh` passed for Testnet4, Regtest, Signet and
  Mainnet, including strict Clippy, shared crypto conformance and Fruit asset
  validation. The focused Android app suite passed 75/75 tests.
- Kani 0.68.0 with CBMC 6.11.0 passed all 16 wallet-policy harnesses. The
  pinned Lean check regenerated the Rust translation byte-for-byte and checked
  all five policy theorems with only the documented Lean axioms.
- Eight ignored Bitcoin Core Regtest oracle tests passed against Core 32.1.0:
  BIP84 and Electrum spends, independent multisig signers, RBF, OP_RETURN,
  Taproot key-path signing, zero-sequence finality, CLTV/CSV, and Rust block
  transitions. These cases ran with network access disabled.
- Companion checkout acceptance passed with both debug and optimized release
  binaries against Bitcoin Core 32.1.0 and rbitcoin 0.10.3 in a loopback-only
  network namespace. It covered the invoice page and QR, partial payment,
  confirmation, higher-work reorg, restart persistence, expiry and backend
  reconnection.
- The optimized BIP352 100,000-label watch-only scan passed. `scripts/check-pq.sh`
  passed the pinned ML-KEM, ML-DSA, X25519 and X-Wing vectors plus all three
  OpenSSL hybrid TLS/channel-proof tests using OpenSSL 3.5.10.
- `scripts/check-cargo-audit.sh` passed with the three documented advisory
  exceptions and reported nine unmaintained or yanked dependency warnings.
  Gitleaks found no secrets in the 589-file public-source candidate or the
  one-commit Git history. The build-provenance and license-packaging Python
  suite passed 16/16 tests.
- For this 2026-12-28 WSL validation snapshot, the unified Android APK built
  unsigned as `org.harbor.wallet`, label `Harbor`, version `1.0.0` / code 3,
  min API 30 / target API 36, for ARM64 and x86-64. SHA-256:
  `685e6c794369786236eef477a13eca52a0af67239bdbcbda4b57494648c0d0b9`.
  This snapshot was not signed or installed because its build run did not have
  the pinned Harbor signing key available. It is separate from the older
  dirty-source signed artifact documented above. The installed emulator
  package was left intact.

This remains host and Regtest evidence. It does not establish complete Bitcoin
consensus parity, an independent cryptographic audit, signed Android runtime
behavior, camera or biometric acceptance, mainnet payment behavior, or
Companion backup/restore and unattended-service recovery. Other ignored live
Tor/I2P and Testnet discovery cases remain unrun. Rebuild and sign from the
final reviewed source commit before publishing a release artifact.

## Mainnet observer auto-cancel hard-deny — 2026-12-28

A partial source review found that an Electrum height-zero history claim and
transaction bytes could trigger relay of a pinned `CancelToCold` transaction
without a consensus-validating node confirming that the conflict was accepted
to its mempool. Distinct Electrum URLs do not establish independent providers.
Harbor now rejects Mainnet cancellation authorization at the shared permit
constructor, including the specialized Mainnet helper. The CLI's Mainnet
`relay-ack` text is diagnostic only; the observer rejects the configuration
before it starts serving. A fresh read-only review traced all permit
constructors and Companion relay callers and found no alternate route.

This is a fail-closed availability trade-off, not a validating-node
implementation: automatic Mainnet cancellation is unavailable until a
consensus-validating node's mempool result is checked at the relay boundary.
Testnet4, Regtest and Signet retain their explicit opt-in Electrum path and its
remote-mempool trust limitation. In the Mainnet profile, the positive relay
fixtures return after asserting that no permit can be created; they do not
claim to test a successful Mainnet cancellation.

The exact source-only snapshot tested in Windows WSL had digest
`46129770b7d32769ab53f3dcf72547cc12b096e6d5dd48e4e4355ecea1074727` (589
files, 17,619,326 bytes; base commit
`eea1d988d7295eda19e1f1b46af8ac93f02dfc80`). Rust and Cargo were 1.99.1.
`scripts/check-workspace-matrix.sh` completed successfully for Testnet4,
Regtest, Signet and Mainnet, including `cargo fmt --check`, shared crypto
conformance (8/8), strict Clippy for every profile, and `fruit-pack --check`
(28 Fruit sprites and Android lighthouse). Every executed test passed; the
matrix includes intentionally ignored cases that were not run. The complete
log is retained outside the public source tree (SHA-256
`cd83bb01b5ec44c47298a84214162b52f0b8e6a1cd91921a93084d34b0aa09cc`).

This host matrix does not establish full historical Bitcoin Core consensus
equivalence, validating-node-backed mempool behavior, Android runtime or
authentication correctness, an independent cryptographic audit, or production
signer continuity. Existing production release blockers remain open.

## Companion private-file startup recovery — 2026-12-28

`write_private_file` now uses a random, create-new, mode-0600 temporary path,
removes that path on ordinary write errors, and best-effort removes the legacy
fixed `<name>.tmp` path after a successful write. This prevents an interrupted
`broker.key` write from permanently blocking a later app-hub startup. The
`private_file_write_recovers_from_legacy_stale_temp` regression test creates
the old stale path, writes the new key, then checks the target and stale-path
cleanup.

Against source snapshot digest
`a0d8e48f92b17c24082f26756a0d1212c1046e2ec27bd183323e5e355dc6e2a1` (589
files, 17,627,250 bytes), Windows WSL Rust 1.99.1 passed
`cargo fmt --all -- --check` and
`cargo test --locked --offline -p companion`: 35 library tests, 3 binary tests
and 1 Android-client integration test passed, with no failures.

## Silent Payment scanner candidate contract — 2026-12-28

The public `payment-engine::scan_silent_payment_transaction` helper now says
that it scans a caller-supplied transaction candidate. It does not validate
consensus, block inclusion, or prevout authenticity. A result must be bound to
an output from Harbor's validated-block path before it is credited as confirmed
wallet value. That path's checks remain bounded by Harbor's documented
consensus limitations; this wording change does not claim full Bitcoin Core
equivalence.

On source snapshot digest
`81ef813204aac5bda27319302a63ea714d6669eed5aa1d7be7bbabc623c12511` (589
files, 17,628,386 bytes; base commit
`eea1d988d7295eda19e1f1b46af8ac93f02dfc80`), Windows WSL passed
`cargo fmt --all -- --check` and
`cargo test --locked --offline -p payment-engine --features payment-engine/testnet4`:
5 tests passed, 0 failed, 0 ignored; doc-tests had 0 cases. That run used the
`stable` alias, which resolved to Rust/Cargo 1.101.0, so it is not evidence for
the pinned 1.99.1 toolchain. This focused check does not validate Bitcoin
consensus or the other network profiles.

## Windows WSL production matrix — 2026-12-28

The complete `scripts/check-workspace-matrix.sh` run passed in Windows WSL
against a source-only snapshot of the dirty worktree: base commit
`eea1d988d7295eda19e1f1b46af8ac93f02dfc80`, 589 files, 17,629,937 bytes,
source digest
`897f0dbea20e71f6ede56156b8d9da8755e1513ddbd4ce1f9b4c7c28721e06d8`. The
compiler and Cargo were pinned to 1.99.1. Cargo ran offline with an isolated
Cargo home and the stable Harbor target directory. Testnet4, Regtest, Signet
and Mainnet workspace tests completed without failures; strict Clippy passed
for every profile, shared crypto conformance passed 8/8, and
`fruit-pack --check` validated 28 Fruit sprites and the Android lighthouse.
This included the Companion Android-client integration under all four network
profiles.

The full log is retained outside the public source tree (SHA-256
`041ffa42177e38531a0d1a69b92a39313a4ba836b98cae192633bd07b501e850`).
Tests marked ignored by the matrix remain unrun, including Bitcoin Core
differential tests requiring a verified `HARBOR_BITCOIN_DIR`, the full
Testnet4 prefix fixture, live Tor/I2P cases and dedicated post-quantum vector
scripts.

This is Linux x86_64 host evidence. It did not build or run an Android APK,
rerun Kani or Lean, or provide independent cryptographic review. It does not
establish full historical Bitcoin Core consensus equivalence, Android camera,
biometric or hardware-wallet acceptance, or mainnet payment behavior. Harbor
is still not production-ready; the production release gates at the top of
this file remain open.

## Unified Android package build — 2026-12-28

Using the same 589-file source snapshot as the WSL matrix above (17,629,937
bytes, SHA-256
`897f0dbea20e71f6ede56156b8d9da8755e1513ddbd4ce1f9b4c7c28721e06d8`, base
commit `eea1d988d7295eda19e1f1b46af8ac93f02dfc80`),
`scripts/build-phone.sh unified` completed with Rust 1.99.1, JDK 21.0.13.1,
Android platform/build tools 36/36.0.0, and NDK 27.1.12297006. Cargo used
frozen offline dependencies. The packaging script and explicit `aapt dump
badging` and `zipalign -c 4` checks passed.

The phone-oriented ARM64 APK is kept in private QA storage, outside this source
release: 69,247,851 bytes, SHA-256
`cbbbf243bb354b833e1067c627a200f1d5fc20def091b76875651326af7551a3`. Its
manifest reports package `org.harbor.wallet`, label `Harbor`, version 1.0.0
(code 3), minimum API 30, and target API 36. It contains four native Rust
libraries, one for each selectable network: Mainnet, Regtest, Signet, and
Testnet4. The build verified the Mainnet local-signing policy marker. The
attestation records the exact source hash and toolchain but also
`source_tree_dirty=1`; it is an unsigned QA artifact, not a release-signed
APK. Its complete build log is kept in private QA storage outside this source
release (SHA-256
`8c7b17f50d178ba6e0134979dfb4d3fafa38f446235e4df932822fe126ddc9bb`).

The optional universal ARM64+x86-64 build was 140,772,586 bytes because it
includes all eight profile/ABI libraries; that larger QA package was removed
after validation. The ARM64-only package is still about 69 MB, a material
size cost of bundling four network-specific Rust builds. The WSL SDK had no
Linux emulator binary, but Windows SDK did have `emulator.exe`; its
`-accel-check` reported WHPX installed and usable. The `HarborQA` AVD config
has `hw.gpu.enabled=no`. Windows ADB saw two API 36 emulator instances:
`emulator-5554` already has `org.harbor.wallet` installed and was left
untouched; `emulator-5556` reports boot complete but its package service is
unavailable. Windows had 3.6 GB free RAM during this check, so no third
emulator was started. The current-source APK was not installed or launched.
This remains packaging evidence and does not establish signing continuity,
biometric/camera behavior, or an on-device transaction flow.

## Unified Android emulator credential acceptance — 2026-12-29

On Windows WSL, the unified APK was built from source-tree SHA-256
`8cec6c84aefacba67f09d253b46e8eec5c2f89c80ae9585bb66af86b2c1c8818` with
Rust/Cargo 1.99.1, JDK 21.0.13.1, Android platform/build tools 36/36.0.0, and
NDK 27.1.12297006. The package is `org.harbor.wallet`, version 1.0.0 (code 3),
label `Harbor`; it bundles Testnet4, Regtest, Signet, and Mainnet libraries for
ARM64 and x86_64. The unsigned universal APK was 140,773,100 bytes with
SHA-256
`659b5f18ece994fbc784866fb8fd8103ae2eab4f95d09dc6924c53d32df0502c`. Its
test-signed copy was 140,785,856 bytes with SHA-256
`333c26dfbf2f68d386eb906e29c3d6d2bb2823ae08a76dbb820409c12ea58464`; the
ephemeral test certificate fingerprint was
`a2f2e765c6d57aa64ad7005715b1f25779487b827cc7809020da3e134123add5`.

A fresh Windows WHPX API 36 x86_64 emulator ran setup, wrong/correct wallet
password, lock/reopen, and no-automatic-network checks. The wallet-password
authenticator scenario first could not proceed because the fresh AVD had no
device credential. After setting a disposable device PIN, PhoneChecks passed
the system device-credential authorization path for a wallet action, two
credential unlocks, cancellation, and manual wallet-password fallback. This
proves the Android device-credential route on this emulator. It does not prove
fingerprint enrollment or recognition, physical-phone behavior, or biometric
hardware behavior.

After the run, Harbor's app data was cleared, the disposable device credential
was removed, PhoneChecks was uninstalled, and its temporary Windows APK copy
was deleted. Harbor remains installed on the otherwise clean QA emulator. The
test-signed APK was built from a dirty source tree and is not a release
artifact. Live Companion QR capture, physical-device acceptance, fingerprint
biometrics, hardware signing, and a current-source production-signed APK remain
open. The older APK bundle was later pruned after the current QA package was
built; its checksums and emulator result remain recorded here. A separate raw
instrumentation transcript was not archived.

## Android Camera2 Companion Regtest checkout QR — 2026-12-29

The earlier Testnet4-only fixture scan used an older package and source snapshot. The later Windows WHPX API 36 x86_64 run used the unified QA-signed APK SHA-256 `238642f143bb5586778c2a977439747778c1f5567b8b7c93b2f45912d60a57c9`, built from source-tree digest `859d589757e3d9c2c1939577a5b1fb55991b4aaef7a1a7ea9bf6ed72fba121fa`. Its Android package is `org.harbor.wallet`, label `Harbor`, version 1.0.0/code 3, with ARM64 and x86_64 libraries. The signing certificate was disposable QA identity `CN=Harbor-Disposable-QA`, SHA-256 fingerprint `fc41b6b01f6f74b1369f6d4c5262d9ca1406b8fa13407b6cf1b6ad4078bcbefc`; it is not a production signature. The matching unsigned package SHA-256 is `1c37867831536195d6bd93ba0c746e27da9150f270940910972ad8ad04fafb9a`.

PhoneChecks passed setup and wallet password handling, Camera2 QR decode, exact recipient and 10,000-sat amount prefill, pause/resume lock, wrong-password rejection and correct-password unlock. The BIP21 URI came from a Companion-created Regtest invoice (`bcrt1q6rz28mcfaxtmd6v789l9rrlrusdprr9pz3cppk`, 10,000 sats) and was rendered into a local imagefile camera fixture; the test did not capture the QR directly from the live Companion display. Camera permission was pre-granted, so the permission-prompt UX was not tested. The harness's no-automatic-network assertion checked for absence of Arti state; this was not a packet-capture or network-isolation test. The fixture SHA-256 is `9ec85dbf3b69f502a02b5252c71c2ef0633e45e173726f96c3a47f269bd2feda`; PhoneChecks APK SHA-256 is `042e542adb33a3f5aac73df820b694495bae242ebe68f1ca3e77e1f602596681`; instrumentation log SHA-256 is `d1299137c68e7846cfff261d72938a25583cc8ab6d65f3745f36294aab837b30`.

This verifies invoice QR parsing and payment-field prefill on one emulator. It does not verify live-server QR capture, transaction signing or broadcast from Harbor, invoice confirmation, physical Android, fingerprint biometrics or production-signing continuity. After the run, Harbor app data was cleared and PhoneChecks was uninstalled; Harbor remains installed on the dedicated QA emulator. The full Android build log SHA-256 is `5d447c16ce945a1b9372bf62df32b2a8048e5bbbe8ed12b151a98724dd1e083c`.

## Unified package default and stale-index regression preparation — 2026-12-30

The source snapshot before this evidence entry was added was 592 files and
17,709,133 bytes, digest
`9a732f29db739ed684ebe54c19cc482efd6c33127ab297c7a8a31acee759a62d`, based
on Git commit `eea1d988d7295eda19e1f1b46af8ac93f02dfc80`. The Android packaging
script now defaults to the unified `org.harbor.wallet` product; single-network
QA builds still select their network explicitly. The release-integrity test
guards this default. The current Python build-provenance/license suite passed
17/17 tests, including that guard. `bash -n` passed for the phone/package/sign
scripts, `git diff --check` passed, and a local fake-CLI check verified that the
checkout acceptance wrapper emits an unsynced scripthash-index response while
forwarding unrelated rbitcoin RPC calls.

The Companion acceptance harness now includes a negative check that starts the
checkout with a deliberately stale local index and expects `checking`, no
payment URI or QR, and `payment_source_ready:false` before starting the normal
payment flow. This full Regtest scenario has not run against the current
snapshot. Doran's WSL guest is available for follow-up; its HarborApi36 Android
emulator remains running and was left untouched. No Cargo process was active at
the last check. The previous 71-test Companion result is earlier evidence and
does not cover this new acceptance case. Do not treat this section as a
production release gate closure.

## Bitcoin Core Regtest dependency provenance — 2026-12-30

The Bitcoin Core 32.1 Linux archive downloaded for a pending compatibility
test matched the published checksum
`61545c17c3120fb7412f896d248b11993af04ec8817aad3649c55b2afb044963`. GPG
verified the release `SHA256SUMS.asc` with exit status 0 and eight good
signature blocks, with no bad-signature markers. The builder keys came from
the upstream [Bitcoin Core guix.sigs builder-key repository](https://github.com/bitcoin-core/guix.sigs/tree/main/builder-keys);
Michael Ford/fanquake's primary fingerprint `E777299FC265DD04793070EB944D35F9AC3DB76A`
matches Bitcoin Core's [published contact key list](https://bitcoincore.org/en/contact/).
The official [32.1 release directory](https://bitcoincore.org/bin/bitcoin-core-32.1/)
and [download verification instructions](https://bitcoincore.org/en/download/)
were used as references. Lightweight checksum and GPG evidence is retained in
the private QA archive; the temporary archive, extracted binaries, cloned key
repository and temporary keyrings were pruned. The separate active Nix Bitcoin
Core Regtest process was left running.

This verifies the external Bitcoin Core test dependency only. It does not close
Harbor's current-source Companion acceptance, consensus-equivalence, Android
release-signing or production-readiness gates.

## Current RustSec dependency check — 2026-12-30

After the advisory database added `RUSTSEC-2026-0740` and
`RUSTSEC-2026-0741`, `Cargo.lock` was updated from zbus 5.19.0 to 5.19.2 and
zvariant 5.15.1 to 5.15.2, with their compatible macro/utilities updates. The
lockfile SHA-256 is
`b8f17878ca8e94aa0191d255bf9def40dc760582f5f3eb022c83fc25a2947f4c`. With
Rust/Cargo 1.99.1 and cargo-audit 0.23.0,
`RUSTUP_TOOLCHAIN=stable scripts/check-cargo-audit.sh` passed: 919 dependencies
scanned, only the three documented vulnerability exceptions, and nine
unmaintained or yanked warnings. The audit log SHA-256 is
`b29995521a1b78196f036cfb4b7545dc1a38e1ae2c330e41a1109bfd0895b162` in the
private QA archive. This is dependency triage, not full source security review
or production readiness.

## Current-source secret scan — 2026-12-30

Gitleaks 8.30.1 scanned a sanitized source snapshot at base commit
`eea1d988d7295eda19e1f1b46af8ac93f02dfc80`: 592 files, 17,713,081 bytes,
source-tree digest
`64345053b4f030ab26a15643c8c57b1c88a514861edec6ecba1313a0ddc06126`. The
scan exited 0 with zero findings. The redacted summary report SHA-256 is
`8d2a58f7cae2214fdc207c33a08eeb1ab5c52e388a597cdc5d9a8d01507cdd34` and is
retained in the private QA archive. This is a scan of the sanitized current
source snapshot; it does not scan all Git history or establish that every file
is suitable for public release. Codex Security Deep Scan did not start because
the runtime requires a managed filesystem permission profile that this session
does not provide; no whole-source independent security review is claimed. The
repository has no configured Git remote and has unreviewed local changes, so
publication remains blocked.

## Current-source Companion checkout validation — 2026-12-30

The isolated loopback Regtest acceptance used the exact 592-file Harbor source
snapshot `bbaf8d240c757ea1aaebf9cef5c2ae338e076ba85fb38b8cec01241166ebc8ce`
(17,716,636 bytes; base commit
`eea1d988d7295eda19e1f1b46af8ac93f02dfc80`). Rust/Cargo were 1.99.1. The
Companion executable was built from that source with SHA-256
`d2bfc9b37e8821155031aed0171e5f69340f04a2d43296ea2bdccba62effb387`. The
acceptance harness SHA-256 was
`cf39df773ce1453a5e546f1804afe3ffa5314328c5a33d1345794d062a75f410`. It used
Bitcoin Core 32.1.0 and the rbitcoin 0.10.99 development build at commit
`d684cf3e2cb97565ca224df75a427b1dd7f1856b`; the rbitcoin build is not a
released, independently audited node.

With `--rbitcoin-index-readiness`, the acceptance passed stale scripthash-index
fail-closed handling, invoice page and SVG QR, partial 4,000-sat and settled
10,000-sat payments, settlement reversal on a higher-work reorg, settlement on
the replacement chain, expiry, restart recovery and index reconnection. The
Core and rbitcoin services were confined to loopback Regtest. This is a
bounded local acceptance, not Mainnet evidence or a proof that public Electrum
servers provide complete history.

## Current-source workspace matrix — 2026-12-30

The exact-source `scripts/check-workspace-matrix.sh` run passed on Doran WSL
with Rust/Cargo 1.99.1 and `CARGO_BUILD_JOBS=1`. It covered formatting, shared
crypto conformance, all four network profiles, strict Clippy and Fruit asset
validation. Testnet4, Regtest, Signet and Mainnet totals were 571/0/27,
571/0/26, 555/0/26 and 561/0/26 (passed/failed/ignored), respectively: 2,258
passed, 0 failed and 105 ignored. Shared crypto conformance passed 8/8; all
four strict Clippy checks passed; and 28 Fruit sprites plus the Android
lighthouse validated. The test log SHA-256 is
`fbc7a4792e2bb61b3a9bfab22d898714fdfc3299e2c4712124155617aab120e6`.

The matrix snapshot was 592 files and 17,716,636 bytes, digest
`bbaf8d240c757ea1aaebf9cef5c2ae338e076ba85fb38b8cec01241166ebc8ce`, based on
commit `eea1d988d7295eda19e1f1b46af8ac93f02dfc80`. The standalone
`firmware/harbor-wallet-core` crate is outside that matrix. Its current source
passed formatting, 7 unit tests and strict Clippy on Doran WSL with Rust/Cargo
1.99.1. Coverage includes canonical unlock-QR parsing and frame clearing,
debug redaction, envelope round-trip/profile encoding, wrong-password and
ciphertext tampering, and malformed-input boundaries. This is host-only
evidence; the crate has no board/HAL or PSBT signing integration, and there is
no physical-device timing, memory or entropy validation. The public workflow
now runs these separate firmware-core checks.

`scripts/check-cargo-audit.sh` passed against the current 919-dependency lock
file with the three documented RustSec exceptions and nine allowed
unmaintained/yanked warnings. `scripts/generate-third-party-licenses.sh`
passed with cargo-about 0.9.3; the generated inventory SHA-256 is
`6cc153531bae96d712bbe05d7fa1ab007129df7396453881b9d4fa90ccfab9c1`. The
generated report includes the separately supplied Slint royalty-free license
text.

The workspace matrix does not establish full historical Bitcoin Core
differential consensus parity, independent cryptographic review, production
signing-key availability, Android Keystore behavior, physical Android
acceptance or complete Sparrow/Liana/Wasabi/Electrum/Cake/Revault feature
parity. Companion restore still drops Silent Payment receipts and scan
progress; the app now warns users to rescan from a birthday using Blocks or
Block API. These gaps remain outside the claims made by the host test results.

The final committed tree uses source-digest v3, which canonicalizes executable
intent and ignores access-mode differences from host umasks. The committed
Debian checkout and a fresh Doran WSL clone produced the same digest. The
Companion and workspace evidence above records the v2 digest used by those
completed runs; v3 changes provenance normalization only, not wallet or
Companion runtime code.
