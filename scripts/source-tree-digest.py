#!/usr/bin/env python3
"""Print a stable digest of the source tree used for build provenance."""

from __future__ import annotations

import hashlib
import json
import os
import stat
import subprocess
import sys
from pathlib import Path


EXCLUDED_COMPONENTS = {
    ".git",
    ".local",
    ".agents",
    "target",
    "dist",
    "node_modules",
    "__pycache__",
    ".pytest_cache",
    ".mypy_cache",
    ".tmp",
}
EXCLUDED_SUFFIXES = {
    ".aab",
    ".apk",
    ".db",
    ".idsig",
    ".invite",
    ".jks",
    ".key",
    ".keystore",
    ".log",
    ".onion",
    ".p12",
    ".pass",
    ".pem",
    ".private.new",
    ".qr-backup",
    ".secret",
    ".secrets",
    ".seed",
    ".token",
    ".tmp",
    ".wallet",
}


def excluded(relative: Path) -> bool:
    if any(part in EXCLUDED_COMPONENTS for part in relative.parts):
        return True
    # Arti's isolated compatibility workspace intentionally omits nested
    # crate lockfiles. The parent Harbor workspace lockfile remains an input.
    if relative.parts[:2] == ("ports", "arti") and relative.name == "Cargo.lock":
        return True
    # These are ignored local build/research artifacts, not source inputs.
    if relative.parts == ("result",) or relative.name.startswith(".result"):
        return True
    # These are generated outputs from the offline managed compatibility oracle,
    # already ignored by the repository's /qa/**/{bin,obj}/ rules. Keep them out
    # of build provenance so a local .NET run cannot silently change the source ID.
    if relative.parts[:1] == ("qa",) and any(
        part in {"bin", "obj"} for part in relative.parts[1:]
    ):
        return True
    # This ignored local route configuration can contain private peer names or
    # endpoints. It must never affect a public source digest or build archive.
    if relative.parts == ("app-routes.json",):
        return True
    name = relative.name
    if name == ".env" or name.startswith(".env."):
        return True
    return name.endswith(tuple(EXCLUDED_SUFFIXES))


def source_digest(root: Path) -> dict[str, int | str | None]:
    digest = hashlib.sha256(b"harbor-source-tree-v2\0")
    file_count = 0
    total_bytes = 0
    paths: list[Path] = []
    for current, directories, files in os.walk(root, followlinks=False):
        parent = Path(current)
        retained_directories = []
        for name in directories:
            path = parent / name
            if excluded(path.relative_to(root)):
                continue
            if path.is_symlink():
                paths.append(path)
            else:
                retained_directories.append(name)
        directories[:] = sorted(retained_directories)
        paths.extend(
            parent / name
            for name in files
            if not excluded((parent / name).relative_to(root))
        )
    paths.sort(key=lambda path: path.relative_to(root).as_posix())
    for path in paths:
        relative = path.relative_to(root)
        if excluded(relative):
            continue
        if path.is_symlink():
            kind = b"symlink"
            data = os.fsencode(os.readlink(path))
            mode = 0
            size = len(data)
        elif path.is_dir():
            continue
        elif path.is_file():
            kind = b"file"
            metadata = path.stat()
            # Build archives may normalize write bits according to the packaging
            # umask. Keep read and executable bits in the identity, but omit
            # write permissions because they do not change the build inputs.
            mode = stat.S_IMODE(metadata.st_mode) & 0o555
            size = metadata.st_size
            data = None
        else:
            continue

        encoded_path = relative.as_posix().encode("utf-8")
        digest.update(len(encoded_path).to_bytes(8, "big"))
        digest.update(encoded_path)
        digest.update(kind + b"\0")
        digest.update(mode.to_bytes(4, "big"))
        digest.update(size.to_bytes(8, "big"))
        if data is not None:
            digest.update(data)
        else:
            with path.open("rb") as source:
                while chunk := source.read(1024 * 1024):
                    digest.update(chunk)
        file_count += 1
        total_bytes += size

    commit = subprocess.run(
        ["git", "-C", str(root), "rev-parse", "--verify", "HEAD"],
        check=False,
        capture_output=True,
        text=True,
    )
    git_commit = commit.stdout.strip() if commit.returncode == 0 else None
    return {
        "sha256": digest.hexdigest(),
        "files": file_count,
        "bytes": total_bytes,
        "git_commit": git_commit,
    }


def main() -> int:
    if len(sys.argv) != 2:
        print(f"Usage: {Path(sys.argv[0]).name} REPOSITORY_ROOT", file=sys.stderr)
        return 2
    root = Path(sys.argv[1]).resolve()
    if not root.is_dir():
        print("Repository root must be a directory", file=sys.stderr)
        return 2
    print(json.dumps(source_digest(root), sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
