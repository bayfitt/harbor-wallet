from __future__ import annotations

import json
import os
from pathlib import Path
import stat
import subprocess
import sys
import tempfile
import unittest


ROOT = Path(__file__).resolve().parents[2]
SNAPSHOT = ROOT / "scripts" / "source-snapshot.py"
DIGEST = ROOT / "scripts" / "source-tree-digest.py"
BUILDER = ROOT / "scripts" / "build-companion-alpine.sh"
PACKAGE = ROOT / "scripts" / "package-source-archive.py"


def source_digest(path: Path) -> dict[str, object]:
    result = subprocess.run(
        [sys.executable, str(DIGEST), str(path)],
        check=True,
        capture_output=True,
        text=True,
    )
    return json.loads(result.stdout)


class SourceSnapshotTests(unittest.TestCase):
    def test_digest_omits_local_build_outputs_private_candidates_and_nested_arti_lock(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            source = Path(temporary) / "source"
            source.mkdir()
            (source / "Cargo.lock").write_text("parent lock is a build input\n")
            (source / "src.rs").write_text("pub fn value() -> u8 { 7 }\n")
            original = source_digest(source)["sha256"]

            (source / ".tmp" / "cargo").mkdir(parents=True)
            (source / ".tmp" / "cargo" / "tmp.c").write_text("generated compiler input\n")
            (source / "ports" / "arti").mkdir(parents=True)
            (source / "ports" / "arti" / "Cargo.lock").write_text("nested lock omitted\n")
            (source / "private.pem").write_text("local key candidate\n")
            (source / "identity.private.new").write_text("staged key candidate\n")
            (source / "app-routes.json").write_text('{"private_peer":"local-only"}\n')
            (source / ".result-cache").write_text("local result\n")
            (source / "result").write_text("local result link\n")

            self.assertEqual(source_digest(source)["sha256"], original)

    def test_digest_normalizes_access_bits_but_binds_executable_intent(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            source = Path(temporary) / "source"
            source.mkdir()
            file = source / "input.rs"
            file.write_text("pub fn value() -> u8 { 7 }\n")

            original = source_digest(source)["sha256"]
            file.chmod(0o444)
            self.assertEqual(source_digest(source)["sha256"], original)

            file.chmod(0o544)
            executable = source_digest(source)["sha256"]
            self.assertNotEqual(executable, original)

            file.chmod(0o755)
            self.assertEqual(source_digest(source)["sha256"], executable)

    def test_source_archive_is_reproducible_and_round_trips_to_the_tree_digest(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            base = Path(temporary)
            source = base / "source"
            source.mkdir()
            (source / "Cargo.lock").write_text("version = 4\n")
            executable = source / "scripts" / "run.sh"
            executable.parent.mkdir()
            executable.write_text("#!/bin/sh\nexit 0\n")
            executable.chmod(0o775)
            (source / ".local").mkdir()
            (source / ".local" / "private.key").write_text("not an input\n")
            (source / "app-routes.json").write_text('{"private_peer":"local-only"}\n')
            first = base / "first.tar.gz"
            second = base / "second.tar.gz"

            for destination in (first, second):
                subprocess.run(
                    [sys.executable, str(PACKAGE), str(source), str(destination)],
                    check=True,
                    capture_output=True,
                    text=True,
                )
            self.assertEqual(first.read_bytes(), second.read_bytes())

            extracted = base / "extracted"
            extracted.mkdir()
            import tarfile

            with tarfile.open(first, "r:gz") as archive:
                archive.extractall(extracted, filter="data")
            self.assertEqual(source_digest(source)["sha256"], source_digest(extracted)["sha256"])
            self.assertFalse((extracted / ".local").exists())
            self.assertFalse((extracted / "app-routes.json").exists())
            self.assertTrue(os.access(extracted / "scripts" / "run.sh", os.X_OK))

    def test_snapshot_matches_checkout_excludes_local_outputs_and_is_immutable(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            base = Path(temporary)
            source = base / "source"
            destination = base / "snapshot"
            (source / "crates" / "demo").mkdir(parents=True)
            (source / "crates" / "demo" / "lib.rs").write_text("pub fn value() -> u8 { 7 }\n")
            executable = source / "scripts" / "run.sh"
            executable.parent.mkdir()
            executable.write_text("#!/bin/sh\nexit 0\n")
            executable.chmod(executable.stat().st_mode | stat.S_IXUSR)
            (source / ".local").mkdir()
            (source / ".local" / "ignored.secret").write_text("private\n")
            (source / "target").mkdir()
            (source / "target" / "ignored.rlib").write_bytes(b"artifact")
            (source / "private.token").write_text("ignored\n")
            os.symlink("crates/demo/lib.rs", source / "lib-alias.rs")

            created = subprocess.run(
                [sys.executable, str(SNAPSHOT), str(source), str(destination)],
                check=True,
                capture_output=True,
                text=True,
            )
            report = json.loads(created.stdout)
            before = source_digest(source)
            copied = source_digest(destination)
            self.assertEqual(report["source_tree"]["sha256"], before["sha256"])
            self.assertEqual(report["snapshot_tree"]["sha256"], copied["sha256"])
            self.assertEqual(before["sha256"], copied["sha256"])
            self.assertFalse((destination / ".local").exists())
            self.assertFalse((destination / "target").exists())
            self.assertFalse((destination / "private.token").exists())
            self.assertTrue((destination / "lib-alias.rs").is_symlink())
            self.assertTrue(os.access(destination / "scripts" / "run.sh", os.X_OK))

            (source / "crates" / "demo" / "lib.rs").write_text("pub fn value() -> u8 { 8 }\n")
            self.assertEqual(
                (destination / "crates" / "demo" / "lib.rs").read_text(),
                "pub fn value() -> u8 { 7 }\n",
            )

    def test_snapshot_rejects_symlinks_that_escape_checkout_and_cleans_up(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            base = Path(temporary)
            source = base / "source"
            source.mkdir()
            outside = base / "outside"
            outside.write_text("outside input\n")
            os.symlink(outside, source / "external.rs")
            destination = base / "snapshot"

            result = subprocess.run(
                [sys.executable, str(SNAPSHOT), str(source), str(destination)],
                capture_output=True,
                text=True,
            )
            self.assertNotEqual(result.returncode, 0)
            self.assertIn("escapes the checkout", result.stderr)
            self.assertFalse(destination.exists())

    def test_snapshot_under_excluded_local_directory_matches_checkout(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            source = Path(temporary) / "source"
            source.mkdir()
            (source / "Cargo.lock").write_text("version = 4\n")
            (source / "src").mkdir()
            (source / "src" / "lib.rs").write_text("pub fn ready() -> bool { true }\n")
            destination = source / ".local" / "build" / "source"

            created = subprocess.run(
                [sys.executable, str(SNAPSHOT), str(source), str(destination)],
                check=True,
                capture_output=True,
                text=True,
            )
            report = json.loads(created.stdout)
            self.assertEqual(report["source_tree"]["sha256"], source_digest(source)["sha256"])
            self.assertEqual(report["snapshot_tree"]["sha256"], source_digest(destination)["sha256"])

    def test_companion_builder_compiles_the_verified_snapshot(self) -> None:
        builder = BUILDER.read_text()
        self.assertIn('source-snapshot.py" "$repo" "$source_snapshot"', builder)
        self.assertIn('build_repo="$source_snapshot"', builder)
        self.assertIn('--manifest-path "$build_repo/Cargo.toml"', builder)
        self.assertNotIn('--manifest-path "$repo/Cargo.toml"', builder)
        self.assertIn('snapshot_sha256_after', builder)
        self.assertIn(
            '[[ "$source_tree_before" == "$source_tree_after" '
            '&& "$source_tree_sha256" == "$snapshot_sha256_after" ]]',
            builder,
        )
        self.assertIn(
            '"$source_tree_before" "$cargo_lock_before" "$workspace_manifest_before"',
            builder,
        )
        self.assertIn("trap cleanup_source_snapshot EXIT", builder)


if __name__ == "__main__":
    unittest.main()
