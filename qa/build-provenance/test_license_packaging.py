from __future__ import annotations

import hashlib
from pathlib import Path
import shlex
import subprocess
import tempfile
import unittest


ROOT = Path(__file__).resolve().parents[2]
SLINT_LICENSE = ROOT / "docs" / "LicenseRef-Slint-Royalty-free-2.0.md"
SLINT_SHA256 = "5167f5056e850419106ab6265efbdca7cba4d99c849d1445ca0bbf6a1e2315fe"
HEADSCALE_MINI_LICENSE = ROOT / "ports" / "headscale_mini" / "LICENSE"
SLINT_CRATES = (
    "i-slint-backend-selector",
    "i-slint-common",
    "i-slint-compiler",
    "i-slint-core",
    "i-slint-core-macros",
    "i-slint-renderer-software",
    "slint",
    "slint-macros",
)


class LicensePackagingTests(unittest.TestCase):
    def test_slint_text_is_the_reviewed_royalty_free_license(self) -> None:
        self.assertEqual(hashlib.sha256(SLINT_LICENSE.read_bytes()).hexdigest(), SLINT_SHA256)

    def test_dependency_report_names_all_selected_slint_packages_and_links_the_text(self) -> None:
        report = (ROOT / "docs" / "third-party-licenses.html").read_text()
        for name in (*SLINT_CRATES, "LicenseRef-Slint-Royalty-free-2.0.md"):
            with self.subTest(name=name):
                self.assertIn(name, report)
        self.assertIn("slint 1.19.1", report)

    def test_license_policy_selects_the_documented_slint_option(self) -> None:
        policy = (ROOT / "about.toml").read_text()
        self.assertIn('"LicenseRef-Slint-Royalty-free-2.0"', policy)
        self.assertNotIn("GPL-3.0-only", policy)
        self.assertNotIn("LicenseRef-Slint-Software-3.0", policy)

    def test_android_and_companion_package_scripts_copy_both_notices(self) -> None:
        android = (ROOT / "scripts" / "package-android.sh").read_text()
        companion = (ROOT / "scripts" / "package-companion-alpine.sh").read_text()
        container = (ROOT / "deploy" / "alpine" / "Containerfile").read_text()
        for text in (android, companion):
            with self.subTest(script="package script"):
                self.assertIn("third-party-licenses.html", text)
                self.assertIn("LicenseRef-Slint-Royalty-free-2.0.md", text)
        self.assertIn("share/licenses/", container)

    def test_headscale_mini_notice_is_copied_byte_for_byte_to_both_packages(self) -> None:
        source_notice = HEADSCALE_MINI_LICENSE.read_text()
        self.assertIn("Copyright (c) 2026 Private Reader contributors", source_notice)

        android = (ROOT / "scripts" / "package-android.sh").read_text()
        companion = (ROOT / "scripts" / "package-companion-alpine.sh").read_text()
        android_flat = " ".join(android.replace("\\\n", " ").split())

        self.assertIn(
            'install -Dm0644 ports/headscale_mini/LICENSE '
            '"$work/apk/assets/licenses/headscale-mini-mit.txt"',
            android,
        )
        self.assertIn(
            'unzip -p "$work/unsigned.apk" assets/licenses/headscale-mini-mit.txt | '
            'cmp -s - ports/headscale_mini/LICENSE',
            android_flat,
        )
        self.assertIn(
            'install -m 644 "$repo/ports/headscale_mini/LICENSE" '
            '"$out/share/licenses/headscale-mini-mit.txt"',
            companion,
        )
        self.assertIn(
            'cmp -s "$repo/ports/headscale_mini/LICENSE" '
            '"$out/share/licenses/headscale-mini-mit.txt"',
            companion,
        )
        self.assertIn("share/licenses/headscale-mini-mit.txt", companion)

        with tempfile.TemporaryDirectory(prefix="harbor-license-package-test-") as temp:
            temp_root = Path(temp)
            android_install = next(
                line
                for line in android.splitlines()
                if line.startswith("install -Dm0644 ports/headscale_mini/LICENSE ")
            )
            android_command = [
                part.replace("$work", str(temp_root / "android"))
                for part in shlex.split(android_install)
            ]
            subprocess.run(android_command, cwd=ROOT, check=True)
            android_copy = temp_root / "android" / "apk" / "assets" / "licenses" / "headscale-mini-mit.txt"

            companion_root = temp_root / "companion"
            (companion_root / "share" / "licenses").mkdir(parents=True)
            companion_install = next(
                line
                for line in companion.splitlines()
                if line.startswith(
                    'install -m 644 "$repo/ports/headscale_mini/LICENSE" '
                )
            )
            companion_command = [
                part.replace("$repo", str(ROOT)).replace("$out", str(companion_root))
                for part in shlex.split(companion_install)
            ]
            subprocess.run(companion_command, cwd=ROOT, check=True)
            companion_copy = (
                companion_root / "share" / "licenses" / "headscale-mini-mit.txt"
            )

            for package_notice in (android_copy, companion_copy):
                with self.subTest(package_notice=package_notice):
                    self.assertEqual(package_notice.read_bytes(), HEADSCALE_MINI_LICENSE.read_bytes())


if __name__ == "__main__":
    unittest.main()
