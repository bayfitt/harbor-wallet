from __future__ import annotations

import os
import re
import tomllib
import unittest
from pathlib import Path


ROOT = Path(__file__).resolve().parents[2]


class ReviewedAdvisoryScopeTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        lock = tomllib.loads((ROOT / "Cargo.lock").read_text(encoding="utf-8"))
        cls.packages = lock["package"]

    def package(self, name: str, version: str) -> dict:
        matches = [
            package
            for package in self.packages
            if package["name"] == name and package["version"] == version
        ]
        self.assertEqual(len(matches), 1, f"expected one locked {name} {version}")
        return matches[0]

    def dependents(self, name: str, version: str) -> set[tuple[str, str]]:
        wanted = f"{name} {version}"
        return {
            (package["name"], package["version"])
            for package in self.packages
            if wanted in package.get("dependencies", [])
        }

    def registry_file(self, pattern: str) -> Path:
        cargo_home = Path(os.environ.get("CARGO_HOME", Path.home() / ".cargo"))
        matches = list((cargo_home / "registry" / "src").glob(pattern))
        self.assertEqual(len(matches), 1, f"expected one fetched source matching {pattern}")
        return matches[0]

    def test_crypto_bigint_055_is_confined_to_public_i2p_p256_verification(self) -> None:
        self.package("crypto-bigint", "0.5.5")
        self.assertEqual(
            self.dependents("crypto-bigint", "0.5.5"),
            {("elliptic-curve", "0.13.8")},
        )
        self.assertEqual(
            self.dependents("p256", "0.13.2"), {("emissary-core", "0.4.0")}
        )
        self.assertIn("crypto-bigint 0.7.12", self.package("elliptic-curve", "0.14.3")["dependencies"])
        self.assertIn("elliptic-curve 0.14.3", self.package("k256", "0.14.0")["dependencies"])

        source_path = self.registry_file("*/emissary-core-0.4.0/src/crypto/mod.rs")
        source = source_path.read_text(encoding="utf-8")
        private_enum = re.search(
            r"pub enum SigningPrivateKey\s*\{(.*?)\n\}", source, re.DOTALL
        )
        self.assertIsNotNone(private_enum)
        assert private_enum is not None
        self.assertIn("Ed25519(ed25519_dalek::SigningKey)", private_enum.group(1))
        self.assertNotIn("P256", private_enum.group(1))
        self.assertIn(
            "P256(p256::EncodedPoint, p256::ecdsa::VerifyingKey)", source
        )
        self.assertIn("Self::P256(_, vk)", source)
        self.assertIn("vk.verify(message, &signature)", source)

    def test_curve25519_413_is_used_only_by_x25519_dalek_201(self) -> None:
        self.package("curve25519-dalek", "4.1.3")
        self.assertEqual(
            self.dependents("curve25519-dalek", "4.1.3"),
            {("x25519-dalek", "2.0.1")},
        )
        source_path = self.registry_file("*/x25519-dalek-2.0.1/src/x25519.rs")
        source = source_path.read_text(encoding="utf-8")
        self.assertIn("pub struct PublicKey(pub(crate) MontgomeryPoint)", source)
        self.assertIn("their_public.0.mul_clamped(self.0)", source)
        self.assertIn("EdwardsPoint::mul_base_clamped(secret.0).to_montgomery()", source)
        self.assertNotIn("EdwardsPoint::mul_clamped(", source)

    def test_release_toolchain_is_stable_and_overrides_are_cleared(self) -> None:
        toolchain = tomllib.loads((ROOT / "rust-toolchain.toml").read_text())
        self.assertEqual(toolchain["toolchain"]["channel"], "1.99.1")
        build = (ROOT / "scripts/build-phone.sh").read_text(encoding="utf-8")
        self.assertIn("unset RUSTFLAGS CARGO_ENCODED_RUSTFLAGS", build)
        self.assertIn('== 1.99.1', build)
        self.assertNotIn("target-cpu=native", build)

    def test_only_the_three_reviewed_advisories_are_ignored(self) -> None:
        script = (ROOT / "scripts/check-cargo-audit.sh").read_text(encoding="utf-8")
        ignored = re.findall(r"--ignore\s+(RUSTSEC-[0-9-]+)", script)
        self.assertEqual(
            ignored,
            ["RUSTSEC-2026-0387", "RUSTSEC-2026-0620", "RUSTSEC-2026-0724"],
        )
        self.assertIn("cargo tree --locked --workspace --all-features --target", script)
        self.assertIn("zbus|i-slint-backend-winit", script)


if __name__ == "__main__":
    unittest.main()
