# wallet-keys

Pure Rust wallet key, address, secret-envelope, and PSBT code for Harbor's Bitcoin network
profiles. The crate uses the active profile's BIP32 versions and witness-address prefix. It never
broadcasts transactions and does not use `rust-bitcoin`, `secp256k1`, C, or FFI Bitcoin
cryptography.

## Keys and watch-only accounts

`generate_mnemonic()` creates a 12-word English BIP39 mnemonic from 128 bits of operating-system
randomness. Keep the returned string private. `restore_mnemonic(phrase, passphrase)` validates the
phrase and derives a BIP84 account at `m/84'/<coin_type>'/0'` (`0` on Mainnet and `1` on
Testnet4, Signet, and Regtest). The account uses the active profile's BIP32 `xpub` or `tpub`
serialization.
The signer avoids `Debug` and `Clone`, stores private byte arrays in zeroizing wrappers, and only
derives normal branch/index children below the account.

`SigningWallet::descriptors()` returns checksummed external and change descriptors for `/0/*` and
`/1/*`. `Account::from_descriptor()` verifies the checksum, network-specific account key, origin
fingerprint, and recognized origin path. `Account::from_tpub()` derives addresses but has no master fingerprint; hardware
PSBT creation needs a descriptor account or `Account::from_tpub_with_fingerprint()`.

`generate_electrum_mnemonic()` creates a native Electrum English SegWit seed phrase. It uses
Electrum's seed-version HMAC and excludes phrases that also pass the Electrum-wordlist BIP39
checksum. Restore it with `restore_electrum_mnemonic(words, passphrase)`; Electrum text normalization
and PBKDF2-HMAC-SHA512 (2,048 rounds) are applied before deriving the account at `m/0'`. Receive
and change children follow `m/0'/0/i` and `m/0'/1/i`. `account_xpub()` and output descriptors use
the active profile's canonical `xpub` or `tpub` serialization; `to_vpub()` is available for
standalone Electrum export.
Electrum descriptors retain `[fingerprint/0h]` origin information and can be parsed with
`Account::from_descriptor()`; `Account::from_vpub()` imports a bare public account key. The parser
also reads older checksummed descriptors that use vpub directly.

Electrum native multisig seed phrases use `restore_electrum_multisig_mnemonic()` and derive one
network-specific `Vpub` at `m/1'`, with normal public receive/change branches `/0/i` and `/1/i`. BIP39
hardware cosigners use `restore_bip48_multisig_mnemonic()` at `m/48'/<coin_type>'/0'/2'`. Both return a
multisig-only signer exposing its account xpub, master fingerprint, derived public child keys, and
low-S `sign_digest()`; neither can be passed to the single-sig PSBT builder.
Their `account_xpub()` is canonical tpub; call `to_vpub()` to export the standalone multisig key.
`ElectrumMultisigAccount::from_extended_key()` imports supported tpub/Vpub multisig account keys.
`descriptor_checksum(body)` exposes BIP380 checksum generation for checksum-free descriptor text.

`Account::address(branch, index)` and `script_pubkey(branch, index)` accept branch `0` (receive) or
`1` (change). Descriptor checksums use BIP380. Address helpers strictly encode and decode
profile-specific P2PKH, P2SH, witness v0 P2WPKH/P2WSH, and witness v1 P2TR addresses with Base58Check, Bech32, and
Bech32m as applicable. The transaction signer spends wallet-owned BIP84 or native Electrum
P2WPKH inputs.

## Encrypted secret envelopes

`encrypt_secret(bytes, password)` uses Argon2id v19 with fixed parameters (64 MiB, three passes,
four lanes) and XChaCha20-Poly1305. The versioned envelope authenticates the parameters, salt, and
nonce. `decrypt_secret(envelope, password)` returns `Zeroizing<Vec<u8>>`; failed authentication
returns a generic error. This is a byte envelope so callers can choose whether to store a mnemonic,
seed, or another wallet secret.

## PSBT flow

```rust,ignore
let wallet = restore_mnemonic(phrase, passphrase)?;
let psbt = create_psbt(&wallet, &selected_utxos, &payments, fee_rate_sat_vbyte, change_index)?;
let review = review_psbt_with_account(&psbt, wallet.account())?;
// Display every output, amount, fee, and any warnings before obtaining user approval.
let approval = approve_review(&review, user_confirmed)?;
let mut psbt = parse_psbt(&psbt.serialize()?)?;
sign_psbt(&wallet, &mut psbt, &approval)?;
let raw_testnet_transaction = extract_signed_transaction(&psbt)?;
```

`create_watch_psbt()` takes an `Account` and produces the same unsigned PSBT without a private
signer. Each `Utxo::new(txid, vout, value_sats, branch, index)` takes the txid in display order;
serialization reverses it for the transaction outpoint. Before approving an imported PSBT, compare
`Psbt::input_utxos_for_account(account)` to the wallet's independently obtained UTXO ledger.
`input_utxos()` performs structural BIP84 or Electrum keyhash/path checks when no account is
available.

`review_psbt()` flags all claimed change derivations as unverified. Pass the active account to
`review_psbt_with_account()` to validate the key fingerprint, derived public key, and exact change
script. Signing rejects unverified change claims. The approval token is tied to the unsigned
transaction, input witness UTXOs, key paths, and sighash type; signing recomputes that digest before
using the key. Signatures use BIP143 `SIGHASH_ALL`, are normalized to low-S, and are verified before
finalization and again before raw transaction extraction. P2WPKH and Taproot signing stage all
changes on a copy and replace the caller's PSBT only after every requested input succeeds and the
result passes signature verification. An error leaves the caller's PSBT unchanged.

PSBT versions 0 and 2 are supported. Fee calculation uses the selected
inputs only, a conservative P2WPKH input size, serialized output sizes, a 1,000 sat/vB safety cap,
and standard dust floors. Recipient outputs can use the supported testnet legacy and witness
formats; change is always the wallet's P2WPKH branch.

The crate tests include upstream BIP39, Electrum seed/PBKDF2 and account-key, BIP84, BIP173, BIP350,
and BIP380 vectors, plus negative tests for checksum, network, tampering, outpoint byte order,
amount/fee rules, approval mismatch, and failure-atomic multi-input P2WPKH and Taproot signing.
