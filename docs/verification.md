# Verification

The [wallet feature tracker](wallet-feature-tracker.md) records Harbor's coverage against Sparrow, Liana, Wasabi, Electrum, Cake Wallet's Bitcoin features, and upstream Revault/Miradord. This page records build, runtime, and proof evidence.

## OP_RETURN size

The workbench accepts a binary payload and adds one push to one zero-value OP_RETURN output. Add another file to create another output. The encoded payload, script and transaction framing count against Bitcoin's 4,000,000-WU block budget. The draft must also leave room for the block header, compact transaction count and a coinbase. A signed SegWit spend needs extra space for its own witness and the coinbase witness commitment. The exact space available depends on the final spend and target block. See [BIP141](https://bips.dev/141/) and [Bitcoin Core consensus constants](https://github.com/bitcoin/bitcoin/blob/v32.1/src/consensus/consensus.h).

The app reports when a draft exceeds the 400,000-WU standard transaction threshold or the 100,000-byte aggregate data-carrier script budget used by default with Bitcoin Core 30 and later. Peers and miners can apply different policies. Signatures, fee rate, previous outputs and other policy checks determine whether they will accept any particular transaction. See [Bitcoin Core 30.0 relay changes](https://bitcoincore.org/en/releases/30.0/) and [Bitcoin Core policy constants](https://github.com/bitcoin/bitcoin/blob/v32.1/src/policy/policy.h).

The [spend fixture](../crates/core-oracle/tests/spends.rs) reviewed and signed two data outputs. Core 32.1 accepted the small transaction under its standard relay policy. A transaction with a 998,000-byte data payload was rejected for relay and accepted in a directly generated Regtest block.

Run the isolated spend tests with `HARBOR_BITCOIN_DIR` pointing to the verified Core 32.1 binary directory.

```sh
cargo test --locked -p core-oracle --features regtest --test spends -- --ignored --test-threads=1
```

## Test boundaries

- [Build gates](build.md) cover locked Rust builds, Clippy, formatting, the Android native bridge and the independent Nix profile comparison.
- [Kani and generated Lean proofs](../proofs/README.md) cover the stated bounded Rust and mathematical properties. Their results apply to those properties and assumptions.
- [Sparrow reference exchange](../scripts/check-sparrow.sh) uses the SHA-256-pinned 2.5.7 distribution. It exercises the fixtures in [Interop.java](../qa/sparrow/Interop.java) offline.
- [Bitcoin Core differential tests](../crates/core-oracle/tests) use a verified Bitcoin Core binary as a separate executable. The isolated local Regtest node uses public test material and has networking disabled.
- **BIP352 forward-scan regression:** On 2026-12-23, Modal ran `cargo test --locked --offline -p sync-engine --features testnet4` with Rust 1.99.1 on Debian 13.7. The source-tree SHA-256 was `5dfc018f1b7b12b5f0fcc9142ce2c25a62022e0bfaf7f4e3458067bb0c1e572a`; 16 tests passed, 0 failed, and 1 was ignored, including `forward_bip352_candidate_spend_requires_an_earlier_receipt`. The tested Rust code matches this revision; later source changes were documentation and comments only. The four-profile workspace matrix remains a separate gate.
- **Utreexo Empty-root semantics:** Modal run `utreexo-c62e9430feec-1798080206314308867` tested source-tree SHA-256 `c62e9430feec7cfc5489617b927d417b1a2522b1165fcd2f2079351629878fce` and Cargo.lock SHA-256 `480f3a97cea6de85085fbfe26c89864b9191bb3e3094bde2231c4ef66870af94`, using Rust/Cargo 1.99.1 on Debian 13.7. The pinned Testnet4 commands passed 6 `bootstrap` tests and 10 `proof-node` tests. They cover an empty genesis stump, empty roots after spends, checkpoint import/reopen, and membership proofs beside an empty spent subtree. `Placeholder` roots remain rejected; this evidence confirms that `Empty` roots are valid state markers in those tested transitions. It does not establish full-chain consensus or all Utreexo proof cases. The full report is preserved under the ignored local `.local/production-validation/utreexo-c62e9430feec-1798080206314308867/` directory.
- **Phone-local single-signature controller flows:** Modal run `20261224T021526Z-f8036542e71a` used Rust/Cargo 1.99.1 and tested source-tree SHA-256 `968d911bcf0c85668ffa5227e779eb5872cd0882ccae8003ed6a4c093fda2182` with Cargo.lock SHA-256 `480f3a97cea6de85085fbfe26c89864b9191bb3e3094bde2231c4ef66870af94`. `cargo fmt --all -- --check`, `cargo test --locked -p app --features app/android-check,app/unified-android,<profile>`, and strict app Clippy passed for Testnet4, Regtest, Signet and Mainnet. The Electrum-seed test `electrum_seed_wallet_signs_a_data_only_payment_on_the_phone` passed under every profile; the BIP39 local-signing flow also passed. This is host controller evidence, not APK installation or Android runtime signing evidence. The report and complete Cargo log are preserved in the local ignored `.local/production-validation/android-build/modal-result-20261224T021526Z-f8036542e71a/` directory.
- Harbor's custom consensus verifier is not complete Bitcoin consensus. It implements Taproot script-path and Tapscript signature checks, but this implementation has not completed a broad Bitcoin Core differential audit across historical activations and all script forms. A mismatch can stop replay of a valid block or accept an invalid one. Neutrino filter matching is a light-client path and does not prove full-chain validity or filter completeness. Do not describe either mode as a fully validating Bitcoin node.
- [Historical BIP30 fixtures](../fixtures/mainnet/BIP30.md) cover the exact mainnet exceptions at heights 91842 and 91880, including the UTXO replacement and the outpoints requested for Utreexo membership proofs. This is targeted exception coverage, not a full historical mainnet replay.
- [Wycheproof cases](../fixtures/wycheproof/README.md), [X-Wing fixtures](../qa/pq/XWING-VECTORS.md) and [post-quantum checks](../scripts/check-pq.sh) cover specific cryptographic primitives and interoperability.
- A successful host build can exercise the Android JNI code with `app/android-check`. A signed build, installation, hardware-backed unlock, real camera exchange and prolonged phone sync each require separate evidence. Device testing on one model covers that device and software version.

## PSBT, multisig and animated QR evidence

- **PSBT v0/v2:** `wallet-keys` has BIP174 v0 signing/review/finalization tests and BIP370 required-fields and all-fields vectors that parse and serialize byte-for-byte. The v2 tests also cover locktime/sequence requirements, modifiable flags, signing and signed round trips. The last focused `wallet-keys` runs passed 31 tests on each of Testnet4 and Mainnet. This does not establish arbitrary descriptor support or hardware-signer compatibility. The account signer currently covers BIP84/Electrum P2WPKH and Taproot key-path cases; Taproot script-path and Miniscript policies remain outside that scope.
- **Multisig/BSMS:** `multisig/tests/policy.rs` covers a native P2WSH sortedmulti PSBT exchange, a 1-of-2 threshold spend, and the official BIP129 Mainnet 2-of-2 Round-2 descriptor-template vector. The latest Testnet4 run passed 5 tests after the 1-of-N regression was added; the preceding Mainnet run passed 5 tests before that addition, so the fresh four-profile matrix should recheck Mainnet. This is a bounded public descriptor workflow, not the complete encrypted BSMS setup protocol: Round 1 key records/encryption and other script/descriptor families are not implemented here. See [BIP129](https://github.com/bitcoin/bips/blob/master/bip-0129.mediawiki), [BIP174](https://github.com/bitcoin/bips/blob/master/bip-0174.mediawiki), [BIP370](https://github.com/bitcoin/bips/blob/master/bip-0370.mediawiki) and [BIP371](https://github.com/bitcoin/bips/blob/master/bip-0371.mediawiki).
- **Animated QR:** `qr-codec/tests/conformance.rs` covers UR `crypto-psbt` single/fountain exchange, a published SeedSigner fountain stream, the BCR crypto-account vector, BBQr encodings, ordering, malformed/conflicting parts and limits. `airgap/src/tests.rs` additionally renders generated QR frames into synthetic pixels and reassembles PSBT and multisig payloads. These are transport and synthetic-image tests, not a real camera exchange with every signer. The UI routes scanned PSBT bytes through `parse_psbt` and wallet-specific review; receiving a complete QR stream alone is not approval or validation of a spend.
- **Interoperability limit:** the pinned Sparrow harness exercises its listed public fixtures. It does not prove parity with every Sparrow workflow, Electrum PSBT variant, hardware model, firmware or QR profile. File exchange and independent device review still need per-device acceptance evidence.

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

The source-pinned Modal profile matrix runs the Rust and host UI-model tests for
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
have completed on a recorded emulator/device. The current available host has no
`adb` device or emulator attached, so the new camera scenarios have not been
run here. The host model and instrumentation cannot prove UI-side secret
zeroization or screenshot protection. Record those separately with the exact
APK and disposable device/API details.

## Android artifact acceptance

`scripts/package-android.sh` produces an unsigned APK. It checks the selected profile and genesis markers, JNI exports, ABI, native dependency allowlist, load alignment, package ID, exact version code and version name, minimum and target API, launcher, non-debuggable manifest, zip alignment, and absence of a valid APK signature. An unsigned packaging pass does not establish signing identity or Android runtime behavior.

Compare two outputs from separate clean builds with the same pinned SDK, NDK, host tools and Rust compiler:

```sh
android/qa/check-release-pair.sh unified /path/first/harbor-unsigned.apk /path/second/harbor-unsigned.apk
```

For a signed release candidate, pass both independently signed copies as the last two arguments. The checker verifies the signature and reports the public signer-certificate SHA-256; set `HARBOR_EXPECTED_SIGNER_SHA256` only when comparing against a previously approved public certificate fingerprint. The script never signs an APK or reads a keystore. It checks that both signed files have the same package/version and certificate, while independent clean build provenance still needs to be recorded separately.

Launch, lock/unlock and biometric/device-credential checks require the separate test-only instrumentation package and an empty disposable emulator running Android 11/API 30 or later. They must use synthetic wallet data and the exact APK under evaluation. The runtime authenticator prompt must show the system-provided choice between a strong biometric and device credential, and successful authentication must complete the `CryptoObject` operation for the wallet grant. Do not infer device behavior from `app/android-check`, manifest inspection or a stale APK in `dist/`.
