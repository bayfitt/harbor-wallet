#!/usr/bin/env python3
"""Create a build input snapshot whose tree digest matches the checkout."""

from __future__ import annotations

import json
import os
import runpy
import shutil
import sys
from pathlib import Path


def _digest_module() -> dict[str, object]:
    script = Path(__file__).with_name("source-tree-digest.py")
    return runpy.run_path(str(script))


def create_snapshot(source: Path, destination: Path) -> dict[str, object]:
    module = _digest_module()
    excluded = module["excluded"]
    source_digest = module["source_digest"]
    if not callable(excluded) or not callable(source_digest):
        raise RuntimeError("source digest helper is missing its required functions")

    source = Path(os.path.abspath(source))
    if source.is_symlink() or not source.is_dir():
        raise ValueError("source root must be a real directory")
    source = source.resolve(strict=True)
    destination = Path(os.path.abspath(destination))
    if destination.exists() or destination.is_symlink():
        raise FileExistsError("snapshot destination already exists")
    if destination == source or source in destination.parents:
        relative = destination.relative_to(source)
        if not excluded(relative):
            raise ValueError("snapshot destination inside source must be excluded from its digest")

    expected = source_digest(source)
    destination.mkdir(parents=True, mode=0o700)
    paths: list[Path] = []
    try:
        for current, directories, files in os.walk(source, followlinks=False):
            parent = Path(current)
            retained: list[str] = []
            for name in sorted(directories):
                path = parent / name
                relative = path.relative_to(source)
                if excluded(relative):
                    continue
                if path.is_symlink():
                    paths.append(path)
                else:
                    retained.append(name)
            directories[:] = retained
            paths.extend(
                parent / name
                for name in sorted(files)
                if not excluded((parent / name).relative_to(source))
            )

        paths.sort(key=lambda path: path.relative_to(source).as_posix())
        for path in paths:
            relative = path.relative_to(source)
            target = destination / relative
            target.parent.mkdir(parents=True, exist_ok=True)
            if path.is_symlink():
                resolved = path.resolve(strict=True)
                try:
                    resolved_relative = resolved.relative_to(source)
                except ValueError as error:
                    raise ValueError(f"source symlink escapes the checkout: {relative}") from error
                if excluded(resolved_relative):
                    raise ValueError(f"source symlink points into excluded input: {relative}")
                os.symlink(os.readlink(path), target)
            elif path.is_file():
                shutil.copy2(path, target, follow_symlinks=False)
            else:
                raise ValueError(f"unsupported source input: {relative}")

        copied = source_digest(destination)
        identity = ("sha256", "files", "bytes")
        if any(copied[key] != expected[key] for key in identity):
            raise RuntimeError("checkout changed or snapshot copy was incomplete")
        return {
            "source_tree": expected,
            "snapshot_tree": {
                "sha256": copied["sha256"],
                "files": copied["files"],
                "bytes": copied["bytes"],
            },
            "snapshot": str(destination),
        }
    except BaseException:
        shutil.rmtree(destination, ignore_errors=True)
        raise


def main() -> int:
    if len(sys.argv) != 3:
        print("Usage: source-snapshot.py SOURCE_ROOT DESTINATION", file=sys.stderr)
        return 2
    try:
        result = create_snapshot(Path(sys.argv[1]), Path(sys.argv[2]))
    except (OSError, ValueError, RuntimeError) as error:
        print(f"Unable to create source snapshot: {error}", file=sys.stderr)
        return 1
    print(json.dumps(result, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
