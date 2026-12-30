#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."

# Exact, reviewed transitive exceptions and their evidence are documented in
# SECURITY.md. All other known vulnerabilities remain fatal to cargo-audit.
# zbus is present in Cargo.lock through Slint's optional winit backend, but the
# released renderer does not enable that backend on any shipped target.
for target in aarch64-linux-android x86_64-linux-android x86_64-unknown-linux-musl x86_64-unknown-linux-gnu; do
  graph=$(cargo tree --locked --workspace --all-features --target "$target")
  if grep -Eq '(^|[[:space:]])(zbus|i-slint-backend-winit) v' <<<"$graph"; then
    echo "The optional Slint winit/zbus dependency is active for $target; review RUSTSEC-2026-0724" >&2
    exit 2
  fi
done

cargo audit \
  --ignore RUSTSEC-2026-0387 \
  --ignore RUSTSEC-2026-0620 \
  --ignore RUSTSEC-2026-0724
