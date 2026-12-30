# Gitleaks fixture exceptions

The repository extends Gitleaks' default rules and suppresses only the
`generic-api-key` and `private-key` detections in the exact paths listed in
[`../../.gitleaks.toml`](../../.gitleaks.toml). These are public vectors,
deterministic interoperability fixtures, and upstream test files. They do not
contain wallet seeds, signing keys, or user credentials.

| Paths | Provenance and reason |
| --- | --- |
| `crates/private-payments/tests/vectors/bip352.json` | Official BIP352 conformance vectors; test scalars and shared-secret examples are part of the published test material. |
| `crates/consensus/tests/data/bip341_wallet_test_vectors.json` | Bitcoin BIPs wallet vectors pinned to commit `60f5b33b0a7be3cf09b933d97b78071d684db7d1`; includes test-only private-key inputs. |
| `fixtures/wycheproof/*.json` | Unmodified C2SP Wycheproof vectors pinned to `cb2308fa39a7451e03405ef4796d62dc9924d82d`; see [`fixtures/wycheproof/README.md`](../../fixtures/wycheproof/README.md). |
| `ports/arti/tor-keymgr-0.49.0/testdata/*.private` | Public Arti 0.49.0 test fixtures from upstream commit `1feb307b60d84e6e87d5477728d2465b785e2f42`; several are deliberately malformed. |
| `qa/wabisabi/fixtures/nwabisabi-852affa-managed-session.json` | Deterministic managed WalletWasabi client/issuer interoperability session; its provenance and regeneration procedure are in [`qa/wabisabi/README.md`](../wabisabi/README.md). |
| `ports/arti/Cargo.toml`, `ports/arti/tor-keymgr-0.49.0/src/key_specifier.rs`, `crates/airgap/src/tests.rs`, `android/qa/PhoneChecks.java` | Static test or build text that matched a generic detector; these paths are reviewed test/config sources rather than runtime credentials. |

Each exception is path-specific and applies to only two detector IDs. Adding a
path or moving a fixture requires a fresh provenance review. Never add a broad
test-directory exception or a real credential to make a scan pass.
