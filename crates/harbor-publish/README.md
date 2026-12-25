# harbor-publish

`harbor-publish` turns a local raw-block directory into a profile-specific,
validated archive. It makes no peer connections and does not create wallet or
spending data.

```sh
cargo run --offline -p harbor-publish -- \
  --input /path/to/raw-blocks \
  --output /path/to/public-chain \
  --batch-size 100
```

The input directory must contain one contiguous prefix beginning at genesis:
`00000000.block`, `00000001.block`, and so on. Each file contains one Bitcoin
block in wire format. The selected profile comes from Cargo features; the
default is Testnet4. Use exactly one of `--features testnet4`, `signet`,
`regtest`, or `mainnet` when building for another profile.

The output directory is restricted to mode `0700`; an existing output
directory must already have private permissions. The publisher verifies the
genesis block, validates each subsequent header and block with the local chain
validator and `proof-node::bridge::Bridge`, then constructs BIP158 basic
filters and their BIP157 filter-header chain. A restart replays the local
prefix to restore the bridge's UTXO forest, checks all existing bytes, and
publishes at most the requested number of new height records. Mismatched or
partial committed artifacts stop the run.

Artifacts use eight decimal height digits. `headers.bin` contains 80-byte
headers including genesis; `filter-headers.bin` contains 32-byte raw filter
headers including genesis. Each height has a raw `.block` and BIP158 `.filter`.
Non-genesis heights also have a `.proof` encoded by `proof-node::Evidence::encode`
(the profile-scoped `HBR4UP01` frame). Genesis has no accumulator proof. This
publisher does not emit `checkpoint.bin` or `coins.bin`.

Heights are limited to 10,000,000. Local parser limits cap blocks at 4 MB,
filters at 2 MB, and proof evidence at 16 MiB. Transport chunking is handled
separately from these archive files.
