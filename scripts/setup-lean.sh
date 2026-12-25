#!/usr/bin/env bash
# Linux x86-64. Needs rustup, git, curl, tar, zstd and sha256sum.
set -euo pipefail
umask 077
cd "$(dirname "$0")/.."
repo=$PWD
root="${PROOF_DIR:-$PWD/.local/proof-tools}"
mkdir -p "$root"
root=$(realpath "$root")
export RUSTUP_TOOLCHAIN=nightly-2026-11-25
rustup toolchain install "$RUSTUP_TOOLCHAIN" --profile minimal --component rustc-dev,llvm-tools-preview,rust-src
fetch() {
  local url="$1" sha="$2" file="$root/${1##*/}"
  if [[ ! -s "$file" ]];then
    curl --proto '=https' --proto-redir '=https' -fsSL --retry 4 --max-time 1200 "$url" -o "$file.part"
    mv "$file.part" "$file"
  fi
  printf '%s  %s\n' "$sha" "$file"|sha256sum -c -
  tar xf "$file" --no-same-owner -C "$root"
}
release=https://github.com/AeneasVerif/aeneas/releases/download/nightly-2026.12.15-b89ab1e
fetch "$release/aeneas-linux-x86_64.tar.gz" a1362b9955f1cd5540984419cb855776828a4ff938abc87139e9030473c2bbc2
fetch "$release/lean-build-aeneas-x86_64-unknown-linux-gnu.tar.gz" 2982a449aee4fb902564390e8d09eab9df7839c88ba70ee763ffaddeaf2abccd
fetch https://github.com/leanprover/lean4/releases/download/v4.36.0/lean-4.36.0-linux.tar.zst 2b7ab1ed8b92d2e6abfaf41344823b510064dbc9c0260cac73eb496ab2dea6eb
export PATH="$root/lean-4.36.0-linux/bin:$root:$PATH"
export LEAN_NUM_THREADS="${LEAN_NUM_THREADS:-2}"
export LAKE_JOBS="${LAKE_JOBS:-1}"
cd "$root/backends/lean"
export GIT_TERMINAL_PROMPT=0
python3 - <<'PY'
import os,subprocess,json,pathlib
base=pathlib.Path('.lake/packages')
base.mkdir(exist_ok=True)
for p in json.load(open('lake-manifest.json'))['packages']:
 d = base/p['name']
 assert p['url'].startswith("https://github.com/") and p['type']=='git'
 if not d.is_dir():
  subprocess.run(['git','init','-q',str(d)],check=True)
  subprocess.run(['git','remote','add','origin',p['url']],cwd=d,check=True)
 if subprocess.run(['git','rev-parse','--verify','HEAD'],capture_output=True,cwd=d).stdout.decode().strip()==p['rev']:continue
 print('Acquiring',p['name'],p['rev'])
 for attempt in range(3):
  r=subprocess.run(['git','-c','http.version=HTTP/1.1','fetch','-q','--depth=1','origin',p['rev']],cwd=d)
  if r.returncode==0:break
 else: raise Exception(p['url'])
 subprocess.run(['git','checkout','-q','--detach',p['rev']],cwd=d,check=True)
 assert subprocess.check_output(['git','rev-parse','HEAD'],cwd=d).decode().strip()==p['rev']
 print('Verified',p['name'])
PY
mapfile -t modules <"$repo/proofs/lean/modules.txt"
lake exe cache get --cache-from=master "${modules[@]}"
