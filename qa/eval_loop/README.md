# Harbor source-change evaluation loop

This watcher runs the source-pinned Modal gates from `qa/reorg-eval` once for
each distinct, stable source digest. The gates cover Testnet4, Regtest, Signet
and Mainnet. The Mainnet package set includes BIP352 sender and receiver
vectors, the official `sp` address vector, and the Mainnet coin-type derivation
path regression.

```sh
# One bounded evaluation of the current source snapshot.
python3 qa/eval_loop/watch.py

# Watch for source revisions for up to 30 minutes, at most eight evaluations.
python3 qa/eval_loop/watch.py --watch-seconds 1800 --max-iterations 8

# Evaluate only the deployed-mainnet profile.
python3 qa/eval_loop/watch.py --network-profile mainnet
```

The watcher waits for three matching source digests before each run. It uses a
fresh `modal run` process per digest, so Modal receives the revision being
tested. Reports and full logs are written with private file modes under
`.local/production-validation/eval-loop/`; `.local` is excluded from the source
digest and public source archive. A digest runs at most once per watcher
process. A failure does not trigger a repeated run against unchanged source;
the watcher waits for a new digest when watch mode is enabled. It never edits
source automatically or converts a failing gate into a pass.

The loop uses the shared Modal Volume v2, with Cargo data under the dedicated
stable path `/vol/cargo/harbor-wallet-eval-loop`. The production build cache is
separate. A private OS lock allows only one watcher from this checkout to write
the shared Cargo cache at a time. The lock is released automatically if the
watcher exits or crashes. If separate checkouts or machines use the same Modal
cache, coordinate them so only one evaluation loop writes there at once.

Unit checks for the pass predicate use only Python's standard library:

```sh
python3 -m unittest discover -s qa/eval_loop -v
```

## Wallet credential QR acceptance

The profile matrix includes `wallet-keys`, `airgap`, `wallet-view`, and `app`
workspace tests; it does not exercise a live Android camera. Named acceptance
patterns require exact 128-bit generation, canonical QR/text round trips,
long-password bounds, local QR rendering, and both QR and typed unlock flows.
The Mainnet QR and manual-entry checks also run with `app/unified-android`,
which enforces watch-only Mainnet wallet setup. Wrong-wallet QR rejection and
UI secret-redaction coverage remain open. Verify Camera2 scan and typed unlock
separately on a disposable Android device or emulator with synthetic wallet
data. A passing Modal matrix alone must not be reported as proving the camera,
screen-capture protection, UI-side secret zeroization, or Android Keystore
behavior.
