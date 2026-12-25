#!/usr/bin/env bash
set -euo pipefail

if [[ $# -gt 2 ]]; then
  echo "Use build-companion-alpine.sh [NETWORK] [ARTIFACT_DIRECTORY]" >&2
  exit 2
fi

network=${1:-testnet4}
case "$network" in testnet4|regtest|signet|mainnet) ;; *) echo "Invalid network profile" >&2; exit 2 ;; esac

repo=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
job="$repo/.local/companion-alpine-$network"
mkdir -m 700 -p "$job"

lock="$repo/.local/build-slot.lock"
exec 9>"$lock"
flock -x 9

target=x86_64-unknown-linux-musl
rust_version=$(rustc --version)
[[ "$rust_version" == rustc\ 1.99.1\ * ]] || { echo "Expected Rust 1.99.1, found: $rust_version" >&2; exit 2; }
command -v readelf >/dev/null
if ! rustup target list --installed | grep -Fxq "$target"; then
  rustup target add "$target"
fi

run_dir=$(mktemp -d "$job/local-build-XXXXXXXX")
chmod 700 "$run_dir"
artifacts=${2:-"$run_dir/artifacts"}
if [[ $# == 2 ]]; then
  artifacts=$(realpath -m "$artifacts")
  [[ ! -e "$artifacts" && ! -L "$artifacts" ]] || { echo "Artifact output already exists" >&2; exit 2; }
fi

target_dir=${CARGO_TARGET_DIR:-"$job/target"}
mkdir -m 700 -p "$target_dir"
target_dir=$(realpath "$target_dir")
features="companion/observer,companion/broker,companion/checkout,transport/onion-host,transport/$network,harbor-publish/$network"
source_snapshot="$run_dir/source"
cleanup_source_snapshot() {
  if [[ -n "${source_snapshot:-}" && "$source_snapshot" == "$run_dir/source" && -d "$source_snapshot" && ! -L "$source_snapshot" ]]; then
    rm -rf -- "$source_snapshot"
  fi
}
trap cleanup_source_snapshot EXIT
source_tree_report=$(python3 "$repo/scripts/source-snapshot.py" "$repo" "$source_snapshot")
build_repo="$source_snapshot"
source_tree_before=$(python3 -c 'import json,sys; print(json.dumps(json.loads(sys.stdin.read())["source_tree"], sort_keys=True))' <<<"$source_tree_report")
source_tree_sha256=$(python3 -c 'import json,sys; print(json.loads(sys.stdin.read())["source_tree"]["sha256"])' <<<"$source_tree_report")
cargo_lock_before=$(sha256sum "$build_repo/Cargo.lock" | awk '{print $1}')
workspace_manifest_before=$(sha256sum "$build_repo/Cargo.toml" | awk '{print $1}')
if [[ -n "${CARGO_HOME:-}" ]]; then
  export CARGO_HOME
else
  unset CARGO_HOME
fi
export CARGO_TARGET_DIR="$target_dir"
export CARGO_BUILD_JOBS=1
export CARGO_INCREMENTAL=0
cmd=(cargo build --manifest-path "$build_repo/Cargo.toml" --frozen --profile server --target "$target" -p companion -p transport -p harbor-publish --features "$features")
printf 'Building %s for %s with %s\n' "$network" "$target" "$rust_version"
printf 'Command: %q ' "${cmd[@]}"
printf '\n'
nice -n 12 "${cmd[@]}" 2>&1 | tee "$run_dir/cargo.log"

build_dir="$target_dir/$target/server"
for name in companion harbor-onion harbor-publish; do
  binary="$build_dir/$name"
  [[ -f "$binary" && -x "$binary" ]] || { echo "Missing build output: $name" >&2; exit 1; }
  readelf -h "$binary" | grep -Eq 'Machine:[[:space:]]+Advanced Micro Devices X86-64' || { echo "$name is not x86_64" >&2; exit 1; }
  if readelf -l "$binary" | grep -q 'INTERP'; then
    echo "$name has a dynamic ELF interpreter" >&2
    exit 1
  fi
done
source_tree_after=$(python3 "$repo/scripts/source-tree-digest.py" "$repo")
snapshot_tree_after=$(python3 "$repo/scripts/source-tree-digest.py" "$build_repo")
snapshot_sha256_after=$(python3 -c 'import json,sys; print(json.loads(sys.stdin.read())["sha256"])' <<<"$snapshot_tree_after")
[[ "$source_tree_before" == "$source_tree_after" && "$source_tree_sha256" == "$snapshot_sha256_after" ]] || {
  echo "Source tree changed during the companion build" >&2
  exit 2
}
"$build_dir/companion" --help >/dev/null
"$build_dir/harbor-onion" check recovery >/dev/null
"$build_dir/harbor-onion" check clawback >/dev/null
"$build_dir/harbor-publish" --help >/dev/null

if [[ $# == 1 || $# == 0 ]]; then
  artifacts="$run_dir/artifacts"
fi
mkdir -m 700 -p "$artifacts"
for name in companion harbor-onion harbor-publish; do
  install -m 755 "$build_dir/$name" "$artifacts/$name"
done
install -m 600 "$run_dir/cargo.log" "$artifacts/cargo.log"

python3 - "$artifacts" "$network" "$target" "$rust_version" "$features" \
  "$source_tree_before" "$cargo_lock_before" "$workspace_manifest_before" <<'PY'
import hashlib, json, pathlib, subprocess, sys

artifacts = pathlib.Path(sys.argv[1])
network, target, rustc, features = sys.argv[2:6]
source_tree = json.loads(sys.argv[6])
cargo_lock_sha256 = sys.argv[7]
workspace_manifest_sha256 = sys.argv[8]

def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()

outputs = {}
for name in ("companion", "harbor-onion", "harbor-publish"):
    path = artifacts / name
    outputs[name] = {"sha256": digest(path), "bytes": path.stat().st_size}
report = {
    "network": network,
    "target": target,
    "toolchain": rustc,
    "cargo": __import__("subprocess").check_output(["cargo", "--version"], text=True).strip(),
    "features": features,
    "cargo_lock_sha256": cargo_lock_sha256,
    "workspace_manifest_sha256": workspace_manifest_sha256,
    "source_tree": source_tree,
    "returncode": 0,
    "outputs": outputs,
}
(artifacts / "report.json").write_text(json.dumps(report, indent=2, sort_keys=True) + "\n")
PY
chmod 644 "$artifacts/report.json"
printf 'Artifacts: %s\n' "$artifacts"
