from pathlib import Path
import os
import stat
import subprocess
import sys
import tempfile
import unittest

from watch import iteration_passed, watcher_lock


def passing_output(
    source: str = "src",
    lock: str = "lock",
    all_profiles: bool = True,
    modal_source: str | None = None,
    modal_lock: str | None = None,
) -> str:
    modal_source = source if modal_source is None else modal_source
    modal_lock = lock if modal_lock is None else modal_lock
    result = (
        f'LOCAL_SOURCE_TREE {{"sha256":"{modal_source}"}}\n'
        f"LOCAL_CARGO_LOCK_SHA256 {modal_lock}\n"
        f'LOCAL_SOURCE_AFTER {{"sha256":"{modal_source}"}}\n'
        f"LOCAL_CARGO_LOCK_SHA256_AFTER {modal_lock}\n"
        "EVAL_ITERATION_PASSED true\n"
    )
    if all_profiles:
        result += "ALL_PROFILE_COMPLETE true\n"
    return result


class IterationPassedTests(unittest.TestCase):
    def test_requires_modal_success_marker(self):
        self.assertTrue(
            iteration_passed(0, passing_output(), "all", "src", "src", "lock", "lock")
        )
        self.assertFalse(iteration_passed(0, "success\n", "all", "src", "src", "lock", "lock"))

    def test_rejects_failed_process_or_changed_source(self):
        output = passing_output()
        self.assertFalse(iteration_passed(1, output, "all", "src", "src", "lock", "lock"))
        self.assertFalse(iteration_passed(0, output, "all", "src-a", "src-b", "lock", "lock"))
        self.assertFalse(iteration_passed(0, output, "all", "src", "src", "lock-a", "lock-b"))

    def test_mainnet_profile_does_not_claim_all_profiles_complete(self):
        output = passing_output(all_profiles=False)
        self.assertTrue(iteration_passed(0, output, "mainnet", "src", "src", "lock", "lock"))
        self.assertFalse(iteration_passed(0, output, "all", "src", "src", "lock", "lock"))

    def test_rejects_modal_snapshot_or_lockfile_mismatch(self):
        self.assertFalse(
            iteration_passed(
                0,
                passing_output(modal_source="other"),
                "all",
                "src",
                "src",
                "lock",
                "lock",
            )
        )
        self.assertFalse(
            iteration_passed(
                0,
                passing_output(modal_lock="other"),
                "all",
                "src",
                "src",
                "lock",
                "lock",
            )
        )


class WatcherLockTests(unittest.TestCase):
    def test_lock_blocks_a_second_process_and_releases_after_owner_exits(self):
        child_script = """
import sys
from pathlib import Path
sys.path.insert(0, sys.argv[1])
from watch import WatcherAlreadyRunning, watcher_lock
try:
    with watcher_lock(Path(sys.argv[2])):
        print('acquired')
except WatcherAlreadyRunning:
    print('busy')
    raise SystemExit(7)
"""
        module_directory = str(Path(__file__).resolve().parent)
        with tempfile.TemporaryDirectory() as directory:
            lock_path = Path(directory) / ".eval-loop.lock"
            with watcher_lock(lock_path):
                blocked = subprocess.run(
                    [sys.executable, "-c", child_script, module_directory, str(lock_path)],
                    capture_output=True,
                    text=True,
                    check=False,
                )
                self.assertEqual(blocked.returncode, 7, blocked.stderr)
                self.assertEqual(blocked.stdout.strip(), "busy")
                if os.name != "nt":
                    self.assertEqual(stat.S_IMODE(lock_path.stat().st_mode), 0o600)

            acquired = subprocess.run(
                [sys.executable, "-c", child_script, module_directory, str(lock_path)],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(acquired.returncode, 0, acquired.stderr)
            self.assertEqual(acquired.stdout.strip(), "acquired")


if __name__ == "__main__":
    unittest.main()
