from __future__ import annotations

import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest


ROOT = Path(__file__).resolve().parents[2]
SIGN_RELEASE = ROOT / "scripts" / "sign-release.sh"
PACKAGE_ANDROID = ROOT / "scripts" / "package-android.sh"
UPDATE_CHECKSUMS = ROOT / "scripts" / "update-apk-checksums.sh"


def run(command: list[str], *, cwd: Path, env: dict[str, str] | None = None) -> subprocess.CompletedProcess[str]:
    return subprocess.run(command, cwd=cwd, env=env, capture_output=True, text=True)


class AndroidReleaseIntegrityTests(unittest.TestCase):
    def test_android_packager_defaults_to_the_unified_product(self) -> None:
        script = PACKAGE_ANDROID.read_text()
        self.assertIn('profile="${NETWORK:-unified}"', script)
        self.assertIn("expected_package=org.harbor.wallet", script)

    def make_checkout(self, parent: Path) -> Path:
        checkout = parent / "checkout"
        scripts = checkout / "scripts"
        scripts.mkdir(parents=True)
        shutil.copy2(SIGN_RELEASE, scripts / "sign-release.sh")
        (scripts / "android-env.sh").write_text(
            "#!/usr/bin/env bash\necho android-env-was-reached >&2\n"
        )
        (checkout / "tracked.txt").write_text("committed input\n")
        subprocess.run(["git", "init", "-q", str(checkout)], check=True)
        subprocess.run(["git", "-C", str(checkout), "config", "user.name", "Release test"], check=True)
        subprocess.run(
            ["git", "-C", str(checkout), "config", "user.email", "release-test@example.invalid"],
            check=True,
        )
        subprocess.run(["git", "-C", str(checkout), "add", "scripts", "tracked.txt"], check=True)
        subprocess.run(["git", "-C", str(checkout), "commit", "-qm", "fixture"], check=True)
        return checkout

    def clean_test_environment(self) -> dict[str, str]:
        env = os.environ.copy()
        for key in ("ANDROID_HOME", "ANDROID_NDK_HOME", "HARBOR_SIGNING_DIR", "OUT_DIR", "CREATE_RELEASE_KEY"):
            env.pop(key, None)
        return env

    def test_unified_and_mainnet_refuse_tracked_and_untracked_changes_before_signer_setup(self) -> None:
        for network in ("unified", "mainnet"):
            for change_kind in ("tracked", "staged", "untracked"):
                with self.subTest(network=network, change_kind=change_kind), tempfile.TemporaryDirectory() as temporary:
                    parent = Path(temporary)
                    checkout = self.make_checkout(parent)
                    if change_kind == "tracked":
                        (checkout / "tracked.txt").write_text("modified input\n")
                    elif change_kind == "staged":
                        (checkout / "tracked.txt").write_text("staged input\n")
                        subprocess.run(
                            ["git", "-C", str(checkout), "add", "tracked.txt"], check=True
                        )
                    else:
                        (checkout / "untracked.rs").write_text("untracked input\n")

                    result = run(
                        ["bash", "scripts/sign-release.sh", network],
                        cwd=checkout,
                        env=self.clean_test_environment(),
                    )
                    self.assertEqual(result.returncode, 2, result.stderr)
                    self.assertIn("dirty source tree", result.stderr)
                    self.assertNotIn("android-env-was-reached", result.stderr)
                    self.assertNotIn("HARBOR_SIGNING_DIR", result.stderr)

    def test_unified_refuses_a_source_directory_without_git_provenance(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            checkout = Path(temporary) / "checkout"
            scripts = checkout / "scripts"
            scripts.mkdir(parents=True)
            shutil.copy2(SIGN_RELEASE, scripts / "sign-release.sh")
            (scripts / "android-env.sh").write_text("#!/usr/bin/env bash\nexit 99\n")

            result = run(
                ["bash", "scripts/sign-release.sh", "unified"],
                cwd=checkout,
                env=self.clean_test_environment(),
            )
            self.assertEqual(result.returncode, 2, result.stderr)
            self.assertIn("not inside a Git worktree", result.stderr)
            self.assertNotIn("HARBOR_SIGNING_DIR", result.stderr)

    def test_testnet_signet_and_regtest_do_not_use_the_mainnet_clean_tree_gate(self) -> None:
        versions = {
            "testnet4": "1.0.0-testnet4",
            "signet": "1.0.0-signet",
            "regtest": "1.0.0-regtest",
        }
        for network, version in versions.items():
            with self.subTest(network=network), tempfile.TemporaryDirectory() as temporary:
                parent = Path(temporary)
                checkout = self.make_checkout(parent)
                (checkout / "untracked.txt").write_text("allowed for non-mainnet profile\n")

                tools = parent / "tools"
                tools.mkdir()
                aapt2 = tools / "aapt2"
                package = {
                    "testnet4": "org.harbor.testnet",
                    "signet": "org.harbor.signet",
                    "regtest": "org.harbor.regtest",
                }[network]
                aapt2.write_text(
                    "#!/usr/bin/env bash\n"
                    "printf \"package: name='%s' versionCode='1' versionName='%s'\\n\" "
                    f"'{package}' '{version}'\n"
                    "echo \"native-code: 'arm64-v8a'\"\n"
                )
                aapt2.chmod(0o755)
                keys = parent / "keys"
                keys.mkdir(mode=0o700)
                env = self.clean_test_environment()
                env["PATH"] = f"{tools}{os.pathsep}{env['PATH']}"
                env["HARBOR_SIGNING_DIR"] = str(keys)

                result = run(
                    ["bash", "scripts/sign-release.sh", network],
                    cwd=checkout,
                    env=env,
                )
                self.assertNotEqual(result.returncode, 0)
                self.assertIn("First signing requires CREATE_RELEASE_KEY=1", result.stderr)
                self.assertNotIn("dirty source tree", result.stderr)
                self.assertFalse(any(keys.iterdir()))

    def test_checksum_manifest_uses_paths_relative_to_output_directory(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            output = Path(temporary) / "release output"
            output.mkdir()
            (output / "Harbor.apk").write_bytes(b"signed fixture apk\n")
            (output / "harbor-unsigned.apk").write_bytes(b"unsigned fixture apk\n")

            subprocess.run(
                [
                    str(UPDATE_CHECKSUMS),
                    str(output),
                    "Harbor.apk",
                    "harbor-unsigned.apk",
                ],
                check=True,
                capture_output=True,
                text=True,
            )
            manifest = (output / "SHA256SUMS").read_text()
            self.assertIn("  Harbor.apk\n", manifest)
            self.assertIn("  harbor-unsigned.apk\n", manifest)
            self.assertNotIn("release output/", manifest)
            subprocess.run(
                ["sha256sum", "-c", "SHA256SUMS"],
                cwd=output,
                check=True,
                capture_output=True,
                text=True,
            )


if __name__ == "__main__":
    unittest.main()
