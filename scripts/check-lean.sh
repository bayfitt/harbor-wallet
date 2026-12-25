#!/usr/bin/env bash
# Independently regenerate typed Rust terms, compare bytes, compile Lean,
# and check each exported proof for placeholders and extra axioms.
set -euo pipefail
umask 077
cd "$(dirname "$0")/.."
repo=$PWD
root=$(realpath "${PROOF_DIR:-$PWD/.local/proof-tools}")
backend="$root/backends/lean"
export RUSTUP_TOOLCHAIN=nightly-2026-11-25
export PATH="$root/lean-4.36.0-linux/bin:$root:$PATH"
export LEAN_NUM_THREADS="${LEAN_NUM_THREADS:-1}"
export LD_LIBRARY_PATH="$(rustc --print sysroot)/lib:$root/lib${LD_LIBRARY_PATH:+:$LD_LIBRARY_PATH}"
scratch=$(mktemp -d "${TMPDIR:-/tmp}/harbor-lean.XXXXXXXX")
trap 'rm -rf -- "$scratch"' EXIT
test -x "$root/aeneas" && test -x "$root/charon" && test -d "$backend/.lake/build/lib/lean"
lean --version | grep 'version 4.36.0'
charon rustc --sysroot default --preset aeneas --dest-file "$scratch/harbor_rules.llbc" -- \
  --crate-name harbor_rules --crate-type lib --edition 2024 crates/wallet-policy/src/rules.rs
aeneas -backend lean -dest "$scratch" "$scratch/harbor_rules.llbc"
cmp "$scratch/HarborRules.lean" "$repo/proofs/lean/HarborRules.lean"
export LEAN_PATH="$scratch:$backend/.lake/build/lib/lean"
for d in "$backend"/.lake/packages/*/.lake/build/lib/lean;do LEAN_PATH="$LEAN_PATH:$d";done
cd "$repo/proofs/lean"
lean -o "$scratch/HarborRules.olean" HarborRules.lean
lean -o "$scratch/Harbor.olean" Harbor.lean |tee "$scratch/axioms"
for name in mobile_consent coin_selection progress low_s exact_change;do
    grep -F "'HarborProofs.$name' depends on axioms: " "$scratch/axioms" | \
        grep -E '\[(propext|Classical\.choice|Quot\.sound)(, (propext|Classical\.choice|Quot\.sound))*\]$' >/dev/null
done
if grep -Eq 'sorryAx|admit|declaration uses .sorry.' "$scratch/axioms";then exit 1;fi
echo "Verified five public policy statements against regenerated Rust translations."
