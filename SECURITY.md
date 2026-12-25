# Security status

No version has been independently approved for custody of funds. The unified phone app requires explicit Mainnet selection and confirmation. It offers local single-signature software signing for supported wallet paths on Testnet4, Regtest, Signet and Mainnet, plus PSBT exchange with an external signer. The single-profile Mainnet build is external-signer-only. Local signing uses key material in the app process; it is not hardware-wallet signing. Losing a password, passphrase, cosigner, recovery policy or presigned transaction can cause permanent loss.

Use private vulnerability reporting on the project's GitHub page when available. Otherwise open a minimal request for a private contact channel. Do not post keys, QR images, descriptors, invitation files, wallet data, addresses, private service names, phone logs or exploit details publicly. Use disposable Regtest or Testnet4 fixtures for reproductions.

## Trust boundaries

- The Android app sandbox and Keystore are the OS trust boundary. The network worker runs in another process with the same application UID. There is no separate phone kernel, hypervisor or guarantee against a compromised OS. The worker receives public scan material and single-use tower messages. A compromised same-UID process can still damage state or observe metadata.
- Strong biometric or device-credential quick access is a convenience. It is not a Bitcoin signing key inside a secure element. Hardware-backed storage depends on the phone. A local software signature uses secret material in app memory. Screen protection does not secure a malicious keyboard or compromised OS.
- QR frames, PSBTs, descriptors, BIP21 requests, files, peers and coordinator replies are untrusted. Review outputs, amounts, change and fees on each signer. A device may display a different transaction. Keep a separate verified backup of the complete wallet policy.
- The companion is an availability dependency for enrolled services. A signed receipt attests to a response, not future monitoring or enforcement. A delayed or unavailable tower can miss a deadline. Use independently operated watchers. The default native deployment does not run an observer or broadcast cancellation transactions.
- A user-selected checkpoint, wallet birth height and peer set can hide history. Untrusted fee estimates, mempool reports and server balances are never evidence of finality. Testnet4 and Signet can share address formats. Verify the genesis independently.
- The custom Rust consensus implementation and local dependency ports require review. No claim is made of consensus parity, side-channel resistance across devices, zero leakage, perfect randomness or lossless recovery. Read the [verification scope](docs/verification.md).
