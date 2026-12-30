#!/usr/bin/env bash
set -euo pipefail
umask 077

if [[ $# -lt 2 || $# -gt 5 ]]; then
  echo "Use package-companion-alpine.sh NETWORK ARTIFACT_DIRECTORY [OUTPUT_DIRECTORY] [--docker-archive PRIVATE_ARCHIVE]" >&2
  exit 2
fi

network=$1
case "$network" in testnet4|regtest|signet|mainnet) ;; *) echo "Invalid network profile" >&2; exit 2 ;; esac

repo=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
artifacts=$(realpath "$2")
out_arg=${3:-"$repo/.local/companion-alpine-$network/package"}
[[ "$out_arg" == /* ]] || out_arg="$repo/$out_arg"
out_parent=$(realpath -m "$(dirname "$out_arg")")
out="$out_parent/$(basename "$out_arg")"
image_archive=
if [[ $# -gt 3 ]]; then
  [[ $# == 5 && $4 == --docker-archive ]] || { echo "Expected --docker-archive PRIVATE_ARCHIVE" >&2; exit 2; }
  command -v podman >/dev/null || { echo "Podman is required for Docker-compatible archive output" >&2; exit 2; }
  archive_arg=$5
  [[ "$archive_arg" == /* ]] || archive_arg="$repo/$archive_arg"
  archive_parent=$(realpath -m "$(dirname "$archive_arg")")
  image_archive="$archive_parent/$(basename "$5")"
  [[ ! -e "$image_archive" && ! -L "$image_archive" ]] || { echo "Image archive already exists" >&2; exit 2; }
fi

[[ -d "$artifacts" && ! -L "$artifacts" ]] || { echo "Artifact directory must be a real directory" >&2; exit 2; }
[[ -f "$artifacts/report.json" && ! -L "$artifacts/report.json" ]] || { echo "Missing build report" >&2; exit 2; }
[[ ! -e "$out" && ! -L "$out" ]] || { echo "Output already exists; choose a fresh private directory" >&2; exit 2; }
command -v python3 >/dev/null
command -v readelf >/dev/null

python3 - "$artifacts/report.json" "$artifacts" "$network" "$repo" <<'PY'
import hashlib, json, pathlib, subprocess, sys

report_path, artifact_dir, network, repo = (
    pathlib.Path(sys.argv[1]),
    pathlib.Path(sys.argv[2]),
    sys.argv[3],
    pathlib.Path(sys.argv[4]),
)
report = json.loads(report_path.read_text())
if report.get("network") != network or report.get("target") != "x86_64-unknown-linux-musl":
    raise SystemExit("Build report does not match the requested profile and musl target")
source_tree = json.loads(
    subprocess.check_output(
        [sys.executable, str(repo / "scripts/source-tree-digest.py"), str(repo)],
        text=True,
    )
)
if report.get("source_tree") != source_tree:
    raise SystemExit("Source tree changed since the companion binaries were built")
for name in ("companion", "harbor-onion", "harbor-publish"):
    path = artifact_dir / name
    record = report.get("outputs", {}).get(name)
    if not path.is_file() or path.is_symlink() or not isinstance(record, dict):
        raise SystemExit(f"Missing or invalid artifact: {name}")
    digest = hashlib.sha256(path.read_bytes()).hexdigest()
    if digest != record.get("sha256") or path.stat().st_size != record.get("bytes"):
        raise SystemExit(f"Build report mismatch: {name}")
PY

for name in companion harbor-onion harbor-publish; do
  binary="$artifacts/$name"
  readelf -h "$binary" | grep -Eq 'Machine:[[:space:]]+Advanced Micro Devices X86-64' || {
    echo "$name is not an x86_64 binary" >&2; exit 2;
  }
  if readelf -l "$binary" | grep -q 'INTERP'; then
    echo "$name has a dynamic ELF interpreter; refusing Alpine package" >&2
    exit 2
  fi
done

mkdir -m 700 -p "$out/bin" "$out/share/licenses"
install -m 755 "$artifacts/companion" "$out/bin/companion"
install -m 755 "$artifacts/harbor-onion" "$out/bin/harbor-onion"
install -m 755 "$artifacts/harbor-publish" "$out/bin/harbor-publish"
install -m 755 "$repo/deploy/alpine/entrypoint.sh" "$out/entrypoint.sh"
install -m 644 "$repo/deploy/alpine/Containerfile" "$out/Dockerfile"
install -m 644 "$artifacts/report.json" "$out/share/build-report.json"
install -m 644 "$repo/LICENSE" "$out/share/LICENSE"
install -m 644 "$repo/ports/headscale_mini/LICENSE" "$out/share/licenses/headscale-mini-mit.txt"
install -m 644 "$repo/docs/third-party-licenses.html" "$out/share/licenses/third-party-licenses.html"
install -m 644 "$repo/docs/LicenseRef-Slint-Royalty-free-2.0.md" \
  "$out/share/licenses/LicenseRef-Slint-Royalty-free-2.0.md"
cmp -s "$repo/ports/headscale_mini/LICENSE" "$out/share/licenses/headscale-mini-mit.txt" || {
  echo 'Headscale Mini MIT notice was not copied byte-for-byte' >&2
  exit 2
}
printf '%s\n' "$network" > "$out/network"
chmod 644 "$out/network"

(
  cd "$out"
  sha256sum Dockerfile entrypoint.sh network bin/companion bin/harbor-onion bin/harbor-publish \
    share/build-report.json share/LICENSE share/licenses/third-party-licenses.html \
    share/licenses/LicenseRef-Slint-Royalty-free-2.0.md \
    share/licenses/headscale-mini-mit.txt > SHA256SUMS
)
chmod 644 "$out/SHA256SUMS"
echo "Created private Alpine build context: $out"

if [[ -n "$image_archive" ]]; then
  image="localhost/harbor-companion:$network"
  podman build --format docker --pull=missing --timestamp 1704067200 --file "$out/Dockerfile" --tag "$image" "$out"
  mkdir -m 700 -p "$(dirname "$image_archive")"
  staging=$(mktemp -d "$(dirname "$image_archive")/.harbor-image.XXXXXXXX")
  trap 'rm -rf -- "$staging"' EXIT
  podman save --format docker-archive --output "$staging/image.tar" "$image"
  chmod 600 "$staging/image.tar"
  mv -T --no-clobber "$staging/image.tar" "$image_archive"
  [[ ! -e "$staging/image.tar" ]] || { echo "Image archive already exists" >&2; exit 2; }
  printf 'Created Docker-compatible archive %s\n' "$image_archive"
fi
