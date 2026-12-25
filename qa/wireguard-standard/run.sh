#!/usr/bin/env bash
set -euo pipefail

qa_dir="$(cd -- "$(dirname -- "$0")" && pwd)"
repo_dir="$(cd -- "$qa_dir/../.." && pwd)"
scratch="$(mktemp -d "${TMPDIR:-/tmp}/harbor-wg-go-interop.XXXXXX")"
trap 'rm -rf -- "$scratch"' EXIT

cd "$qa_dir"
GOTOOLCHAIN=local GOPROXY=off GOSUMDB=off go build -mod=readonly -o "$scratch/wg-go-local" .
cd "$repo_dir"
export WG_GO_HELPER="$scratch/wg-go-local"
export CARGO_BUILD_JOBS=1
cargo run --offline --manifest-path "$qa_dir/client/Cargo.toml"
