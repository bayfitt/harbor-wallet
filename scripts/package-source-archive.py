#!/usr/bin/env python3
"""Create a deterministic, filtered source archive for remote builds."""

from __future__ import annotations

import gzip
import hashlib
import json
import os
from pathlib import Path
import runpy
import stat
import sys
import tarfile
import tempfile


def digest_module() -> dict[str, object]:
    return runpy.run_path(str(Path(__file__).with_name("source-tree-digest.py")))


def package(source: Path, destination: Path) -> dict[str, object]:
    module = digest_module()
    excluded = module["excluded"]
    source_digest = module["source_digest"]
    if not callable(excluded) or not callable(source_digest):
        raise RuntimeError("source digest helper is missing required functions")

    source = Path(os.path.abspath(source))
    if source.is_symlink() or not source.is_dir():
        raise ValueError("source root must be a real directory")
    source = source.resolve(strict=True)
    destination = Path(os.path.abspath(destination))
    if destination.exists() or destination.is_symlink():
        raise FileExistsError("source archive destination already exists")
    destination.parent.mkdir(parents=True, exist_ok=True)
    tree = source_digest(source)

    entries: list[Path] = []
    for current, directories, files in os.walk(source, followlinks=False):
        parent = Path(current)
        retained: list[str] = []
        for name in sorted(directories):
            path = parent / name
            relative = path.relative_to(source)
            if excluded(relative):
                continue
            entries.append(path)
            if not path.is_symlink():
                retained.append(name)
        directories[:] = retained
        entries.extend(
            parent / name
            for name in sorted(files)
            if not excluded((parent / name).relative_to(source))
        )
    entries.sort(key=lambda path: path.relative_to(source).as_posix())

    temporary: Path | None = None
    try:
        with tempfile.NamedTemporaryFile(
            prefix=f".{destination.name}.", dir=destination.parent, delete=False
        ) as raw:
            temporary = Path(raw.name)
            with gzip.GzipFile(fileobj=raw, mode="wb", filename="", mtime=0) as compressed:
                with tarfile.open(fileobj=compressed, mode="w", format=tarfile.PAX_FORMAT) as archive:
                    for path in entries:
                        relative = path.relative_to(source).as_posix()
                        info = tarfile.TarInfo(relative)
                        info.uid = info.gid = 0
                        info.uname = info.gname = ""
                        info.mtime = 0
                        if path.is_symlink():
                            target = path.resolve(strict=True)
                            try:
                                target_relative = target.relative_to(source)
                            except ValueError as error:
                                raise ValueError(f"source symlink escapes the checkout: {relative}") from error
                            if excluded(target_relative):
                                raise ValueError(f"source symlink points into excluded input: {relative}")
                            info.type = tarfile.SYMTYPE
                            info.linkname = os.readlink(path)
                            info.mode = 0
                            archive.addfile(info)
                        elif path.is_dir():
                            info.type = tarfile.DIRTYPE
                            info.mode = 0o555
                            archive.addfile(info)
                        elif path.is_file():
                            metadata = path.stat()
                            info.type = tarfile.REGTYPE
                            info.mode = stat.S_IMODE(metadata.st_mode) & 0o555
                            info.size = metadata.st_size
                            with path.open("rb") as stream:
                                archive.addfile(info, stream)
                        else:
                            raise ValueError(f"unsupported source input: {relative}")
        if destination.exists() or destination.is_symlink():
            raise FileExistsError("source archive destination already exists")
        os.rename(temporary, destination)
        temporary = None
        with destination.open("rb") as stream:
            archive_sha256 = hashlib.file_digest(stream, "sha256").hexdigest()
        return {"source_tree": tree, "archive_sha256": archive_sha256}
    finally:
        if temporary is not None:
            temporary.unlink(missing_ok=True)


def main() -> int:
    if len(sys.argv) != 3:
        print("Usage: package-source-archive.py SOURCE_ROOT DESTINATION.tar.gz", file=sys.stderr)
        return 2
    try:
        result = package(Path(sys.argv[1]), Path(sys.argv[2]))
    except (OSError, ValueError, RuntimeError) as error:
        print(f"Unable to package source archive: {error}", file=sys.stderr)
        return 1
    print(json.dumps(result, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
