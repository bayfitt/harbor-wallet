#!/usr/bin/env bash
set -euo pipefail

repo=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
cargo_about=${CARGO_ABOUT:-cargo-about}
expected_version='cargo-about 0.9.3'
actual_version=$("$cargo_about" --version)
[[ "$actual_version" == "$expected_version" ]] || {
  echo "Expected $expected_version, found $actual_version" >&2
  exit 2
}

cd "$repo"
"$cargo_about" generate --fail --all-features --workspace --offline --locked \
  --target aarch64-linux-android \
  --target x86_64-linux-android \
  --target x86_64-unknown-linux-musl \
  --target x86_64-unknown-linux-gnu \
  --config about.toml \
  --output-file docs/third-party-licenses.html \
  about.hbs

# Cargo-about preserves line endings and trailing spaces from bundled license
# texts. Normalize presentation-only whitespace so the generated HTML is stable
# across hosts and passes the repository whitespace check without changing text.
python3 - <<'PY'
from pathlib import Path

path = Path("docs/third-party-licenses.html")
with path.open("r", encoding="utf-8", newline=None) as source:
    lines = source.read().splitlines()
normalized = "\n".join(line.rstrip(" \t") for line in lines) + "\n"
with path.open("w", encoding="utf-8", newline="\n") as output:
    output.write(normalized)
PY

test -s docs/third-party-licenses.html
test -s docs/LicenseRef-Slint-Royalty-free-2.0.md
slint_checksum=$(sha256sum docs/LicenseRef-Slint-Royalty-free-2.0.md | cut -d ' ' -f 1)
[[ "$slint_checksum" == '5167f5056e850419106ab6265efbdca7cba4d99c849d1445ca0bbf6a1e2315fe' ]] || {
  echo 'Slint royalty-free license text changed from the reviewed 2.0 text' >&2
  exit 2
}
grep -Fq 'LicenseRef-Slint-Royalty-free-2.0.md' docs/third-party-licenses.html
for crate in i-slint-backend-selector i-slint-common i-slint-compiler i-slint-core \
  i-slint-core-macros i-slint-renderer-software slint slint-macros; do
  grep -Fq "$crate" docs/third-party-licenses.html || {
    echo "Slint notice is missing $crate" >&2
    exit 2
  }
done
