# Harbor

**Harbor Wallet** is one Android app for on-chain Bitcoin, with local signing, watch-only accounts, animated PSBT exchange and multisig. **Harbor Companion** is an optional Linux server that the wallet can connect to for persistent services. The wallet can also sync from Bitcoin peers or a compatible public server you select.

**Mainnet uses real bitcoin. You could lose the entire balance.** The consensus engine, signing workflows, Arti ports and service integrations have no independent security audit. Do not store savings or import an existing funded seed. Start with a new Testnet4 wallet. If you test Mainnet, use a separate wallet and an amount you can afford to lose. Fees can exceed a small payment.

[![Made with Slint](docs/assets/made-with-slint.png)](https://slint.dev/)

## Start here

- **Phone** — install the [unified Android app](docs/build.md). Its launcher offers Testnet4, Regtest, Signet and Mainnet. The app never changes chains in response to a QR, backup or server.
- **Private service** — the [native deployment guide](docs/companion.md) covers distinct recovery and clawback towers, private enrollment, the in-app Headscale Mini port, DERP and Arti. Running a server is optional.
- **Signing** — the phone can hold a dedicated seed or exchange partially signed Bitcoin transactions with a separate signer. Compare the entire receive address, descriptor and change policy on a second trusted device. Never send a recovery phrase to the companion.
- **Feature tracker** — [Wallet and upstream Revault watchtower coverage](docs/wallet-feature-tracker.md), with Android and companion placement for each workflow.
- **Verification** — see [checks and limitations](docs/verification.md), the [Lean and Kani proof boundary](proofs/README.md) and [security notes](SECURITY.md).

## Choosing a sync method

Networking starts off. Wi-Fi is the normal choice. Enabling cellular data needs an explicit warning acknowledgment and stays enabled until switched off. The usage page shows the app's measured bytes. The carrier can count VPN and link overhead differently.

| Method | Local work | Trade-off |
|---|---|---|
| Neutrino, default | Check proof of work and filter headers. Match compact filters and inspect candidate blocks on the phone. | Two filter sources can collude or omit matches. A separate peer observes block requests. This is light-client verification. |
| Electrum | Request script history, check the active chain and verify inclusion for confirmed transactions. | The selected server can link script queries or withhold history. Tor conceals the direct client IP but cannot prevent correlation. |
| Blocks only | Download whole blocks over P2P or from a selected block API. Check rules implemented locally and prune block data. | The UTXO database and synchronization traffic still grow. Harbor does not implement every historical consensus rule. |
| Utreexo, optional | Verify compact accumulator proofs using Rustreexo and apply local block checks. | Requires compatible proof sidecars. Proof availability, I/O and full-history traffic are substantial. An imported root requires trust in its source. |

See [Bitcoin BIP157](https://bips.dev/157/) and [BIP158](https://bips.dev/158/) for the filter protocol. None of these modes guarantees a full, independently verified history in a few GB on every phone. An authenticated checkpoint authenticates **who supplied the state**. It does not prove that omitted history was valid. The node stops on unsupported validation instead of automatically switching to a weaker source.

## Source and licensing

The product code is Rust, including the Android bridge generator, wallet, cryptography integrations, sync engine and companion. Android still supplies the system APIs, runtime, native system libraries, Keystore and biometric prompt. Harbor runs its app-only WireGuard routes and the companion’s relay in userspace. The [Sparrow reference harness](qa/sparrow/Interop.java), Android instrumentation and Bitcoin Core oracle are external test tools. They do not ship as wallet cryptography.

Harbor's original source is [MIT licensed](LICENSE). Existing third-party components retain their own terms. See the generated [third-party dependency notices](docs/third-party-licenses.html), [Slint's royalty-free terms](docs/LicenseRef-Slint-Royalty-free-2.0.md), [the local Arti changes](ports/arti/README.md), [Fruit artwork and attribution](crates/view/art/README.md), [Lato](crates/view/assets/Lato.COPYRIGHT) and [Wycheproof fixtures](fixtures/wycheproof/README.md). The [attribution badge](https://github.com/slint-ui/slint/tree/master/logo) is provided by Slint.
