# Anneal on the coin-selection rule

Anneal captured `rules::selectable` directly from Harbor's
`crates/wallet-policy/src/lib.rs` and `rules.rs`. The Lean specification
allows exactly `(true, true, false, false, false, false)` for the ordered flags
`ours`, `confirmed`, `frozen`, `spent`, `notification` and `reserved`.
The existing [Aeneas and Kani checks](../README.md) provide independent evidence
on the same rule.

## Verified results

- **Correct specification.** Anneal returned `selected_unit_verified` for
  `rules::selectable`. The receipt records one verified body, zero `sorry`s,
  `propext` and 2,180 replayed kernel declarations. The artifact inspection
  verified all 49 retained files. Receipt SHA-256
  `04640074f4238e9fd5bbce5a855a084c0268bfaeb1634905fde735ce212f24f8`.
- **Negative control.** Anneal returned `proof_failed` in the audit phase,
  with exit code 1. The modified specification allowed the otherwise eligible
  coin when `reserved=true`. The captured Rust body returns false for that
  input. Receipt SHA-256
  `b1f0b8b8045509518ab3b6dbde3b10634fc91de16623ccfd1c0405d8ccb6b79b`.
- **Release compiler cross-check.** A temporary exhaustive Rust test compiled
  with 1.99.1 called the source function with all 64 flag combinations. It
  passed and observed only the tuple specified above.

The alpha check used captured unoptimized Rust MIR on x86-64 Linux, edition
2024, with overflow checks enabled and panic unwinding. It used the bundled
Lean 4.35 checker and the `linux_bwrap` sandbox. Its assurance covers the one
selected function and depends on the pinned capture compiler, experimental
MIR semantics, Lean kernel, specification and host environment. The archived
receipt digests identify the inspected run. Replay regenerates the proof
artifacts and receipts.

## Reproduce the pilot

Start from the Harbor checkout on x86-64 Linux with glibc, Rust 1.99.1,
curl, SHA-256 utilities, several GiB for the toolchain and a working
bubblewrap sandbox. The release archive is approximately 909 MB. The
installer and outputs in the example live in a private scratch directory
under the checkout's ignored `.local` tree.

Anneal version `0.2.0-alpha.18` points to commit
`f0489d845663878455604fc70e83fcebf484de7a`. The crates.io package digest is
`c67e9eb754adedb1c37a4e0078dbf9b57e40aa1671f806921ca2a5b27dd11897`.
[Anneal release](https://github.com/google/anneal/releases/tag/anneal-v0.2.0-alpha.18),
[toolchain release](https://github.com/google/anneal/releases/tag/anneal-toolchain-f0489d845663-6f5c841a7b2cddad)
and [pinned alpha instructions](https://github.com/google/anneal/blob/f0489d845663878455604fc70e83fcebf484de7a/docs/alpha.md)

```sh
(
    set -eu
    umask 077
    harbor_repo=$(pwd -P)
    sha256sum --check <<'SOURCES'
83a15181682f0683a466f4eab510890387505116a1fdb878fcee263a5d2bee64  crates/wallet-policy/src/lib.rs
65b7f758fd495c13036efbacb85ee29ede5967854e81b32c9d09d5f282048ca4  crates/wallet-policy/src/rules.rs
SOURCES

    mkdir -p "$harbor_repo/.local"
    anneal_work=$(mktemp -d "$harbor_repo/.local/anneal-alpha18.XXXXXX")
    cd "$anneal_work"
    export CARGO_HOME="$anneal_work/cargo"
    export XDG_CACHE_HOME="$anneal_work/cache"

    archive=anneal-toolchain-linux-x86_64.tar.zst
    release=https://github.com/google/anneal/releases/download/anneal-toolchain-f0489d845663-6f5c841a7b2cddad
    curl --fail --location --output "$archive" "$release/$archive"
    printf '%s  %s\n' \
        6f5c841a7b2cddada1d3663f88cf8001212da41b31d082b90ed6f9f8881e63b7 \
        "$archive" | sha256sum --check -

    cargo +1.99.1 install --debug --jobs 1 --root "$anneal_work/tools" \
        --locked --version 0.2.0-alpha.18 cargo-anneal
    anneal="$anneal_work/tools/bin/cargo-anneal"
    "$anneal" setup --local-archive "$anneal_work/$archive"

    "$anneal" verify --request "$harbor_repo/proofs/anneal/request.json" \
        --receipt-out "$anneal_work/selectable.receipt.json" \
        --artifacts "$anneal_work/selectable-artifacts"
    "$anneal" inspect "$anneal_work/selectable.receipt.json" \
        --allow-anneal-unstable=capture_alpha,mir_ast,mir_semantics \
        --verify-artifacts "$anneal_work/selectable-artifacts"

    if "$anneal" verify --request "$harbor_repo/proofs/anneal/request-wrong-spec.json" \
        --receipt-out "$anneal_work/wrong-spec.receipt.json" \
        --artifacts "$anneal_work/wrong-spec-artifacts"; then
        printf '%s\n' 'The incorrect reservation rule unexpectedly verified.' >&2
        exit 1
    else
        test "$?" -eq 1
    fi
    "$anneal" inspect "$anneal_work/wrong-spec.receipt.json" \
        --passive --verify-artifacts "$anneal_work/wrong-spec-artifacts"

    printf 'Receipts and artifacts are in %s\n' "$anneal_work"
)
```

The requests select one function and compile the original Rust files with
explicit settings. This keeps workspace profile and patch settings outside
the alpha's Cargo shortcut. The negative receipt records an audit-phase
proof failure, which distinguishes a rejected contract from a setup or
capture error.
