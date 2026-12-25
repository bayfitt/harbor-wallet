# Harbor reorg evaluation loop

This focused loop checks the header, sync, wallet-state, proof-node and
private-payments packages for one Bitcoin profile at a time. It does not run
the workspace matrix. The Regtest run includes deterministic competing-branch
acceptance checks; the other profiles catch profile-gating and compile/test
regressions. The Mainnet run also requires official BIP352 sender, receiver,
address and profile-derivation checks.

## Run

Use the shared Modal Volume v2 cache. The runner expects the pinned Rust 1.99.1
toolchain under `/vol/rustup/harbor-wallet-production` and uses the dedicated
cache `/vol/cargo/harbor-wallet-eval-loop`.

```sh
modal run qa/reorg-eval/modal_eval.py
modal run qa/reorg-eval/modal_eval.py --network-profile regtest
```

The default runs Testnet4, Regtest, Signet and Mainnet sequentially. A
single-profile run is a partial iteration: it can pass its selected gates, but
cannot produce an all-profile pass. Each profile runs the focused package set
from `acceptance.json` separately, with that package's explicit profile
feature. Requirements with `test_filter` also run a focused command with the
listed extra features. The maximum-k BIP352 receiving-vector test is skipped
in the unoptimized four-profile package runs and executed once in the
optimized Mainnet test profile; repeating its CPU-heavy curve operations for
each network adds no network-specific coverage. The Mainnet app flows compile
with `app/unified-android`, so watch-only QR and typed-password unlock are
exercised under the external-signer restriction. Each
invocation snapshots the source directory into the Modal image,
checks that its SHA-256 agrees with the local source tree, records the Cargo
lock hash and tool versions, and checks the remote source digest again after
the gates finish. It writes a compact JSON report under
`~/.cache/harbor-reorg-eval/` on the Debian host; Cargo output stays in Modal
logs. The report includes each profile/package command, exit code, test count,
matching acceptance cases and output digest.

After fixing a failed case, rerun the loop. Each iteration gets a new source
digest and report. Do not reuse a previous pass as evidence for a changed
source snapshot. A selected-profile iteration exits successfully when its
requested package gates and matching acceptance cases pass; only the default
four-profile run can set `all_profile_complete`. The loop uses its own stable
Cargo cache and runs commands serially so a concurrent Modal job cannot corrupt
that cache.

## Acceptance cases

`acceptance.json` maps named requirements to the regression test output that
must execute. A requirement with a `null` test pattern is intentionally unmet;
the report includes its `pending_reason` and the full evaluation remains red
until an explicit regression test is added and its exact name is entered in
the manifest. The required cases cover:

- candidate branch construction from a common ancestor and strict greater-work
  selection;
- unchanged state for equal/lower-work and invalid candidates;
- trusted-context and accepted-checkpoint preservation;
- stale transition rejection and replacement of old-branch wallet activity;
- P2P common-ancestor locator selection, durable header/state-anchor reopen,
  accepted-checkpoint-tip preservation, and accumulator checkpoint header
  history reopen;
- deterministic block-state rebuild, wallet replay, old-output removal, and
  encrypted-session reopen;
- BIP352 sender and receiver vectors, Mainnet Silent Payment address encoding,
  and profile-specific key derivation under the Mainnet feature;
- exact 128-bit password generation, generated-password QR unlock, and
  user-entered password confirmation and typed unlock under the Mainnet
  Android profile;
- local single-signature creation and transaction signing through the Mainnet
  Android profile;
- all four network-profile package gates on the same source snapshot.

The suite does not infer crash safety from a JSON-only ledger round-trip. The
current sync-engine pass covers durable header plus state-anchor replacement
and reopen, rejects a candidate that crosses an accepted checkpoint tip,
checks a non-tip common ancestor in the stepped locator, and tests a
genesis-based accumulator history across a checkpoint reorg. Its deterministic
block-source regression rebuilds chainstate, removes old-branch outputs and
activity, replays replacement receives, and verifies an encrypted-session
reopen at the new tip. Replacement spend behavior is checked by the separate
wallet-state transition regression.

## Repeat-on-change evaluation loop

`qa/eval_loop/watch.py` wraps this Modal evaluation. It runs the current stable
source digest once, records Modal output and report metadata under
`.local/production-validation/eval-loop/`, and can watch for later source
digests. It debounces edits before launching, never repeats a digest that
already ran, and starts a fresh Modal invocation per digest so the remote source
snapshot cannot silently stay stale.

```sh
python3 qa/eval_loop/watch.py
python3 qa/eval_loop/watch.py --watch-seconds 1800 --max-iterations 8
python3 -m unittest discover -s qa/eval_loop -v
```

The default is one bounded all-profile evaluation. Watch mode exits after its
time or iteration limit; it does not change source or retry a failing digest.
An unchanged-source failure remains a failure until a code change produces a
new digest. A pass is tied to the exact local and Modal source and lockfile
hashes printed in its report.
