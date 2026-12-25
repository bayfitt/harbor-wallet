from __future__ import annotations

import datetime as dt
import hashlib
import json
import os
import platform
import re
import subprocess
from pathlib import Path
from typing import Any

import modal


REMOTE_SOURCE = Path("/workspace")
SOURCE = (
    REMOTE_SOURCE
    if REMOTE_SOURCE.is_dir()
    else Path(__file__).resolve().parents[2]
)
SPEC = SOURCE / "qa/reorg-eval/acceptance.json"
PROFILES = ("testnet4", "regtest", "signet", "mainnet")
PACKAGES = tuple(json.loads(SPEC.read_text())["packages"])
RUST_HOME = "/vol/rustup/harbor-wallet-production"
TOOLCHAIN = f"{RUST_HOME}/toolchains/1.99.1-x86_64-unknown-linux-gnu/bin"
CACHE = "/vol/cargo/harbor-wallet-eval-loop"
VOLUME = modal.Volume.from_name("snixos-build-vol", create_if_missing=True, version=2)

image = (
    modal.Image.debian_slim(python_version="3.12")
    .apt_install(
        "build-essential",
        "clang",
        "cmake",
        "git",
        "libclang-dev",
        "libdbus-1-dev",
        "libfontconfig1-dev",
        "libfreetype6-dev",
        "libsqlite3-dev",
        "libssl-dev",
        "libudev-dev",
        "libxkbcommon-dev",
        "libzstd-dev",
        "pkg-config",
        "protobuf-compiler",
        "zlib1g-dev",
    )
    .add_local_dir(
        str(SOURCE),
        remote_path="/workspace",
        copy=True,
        ignore=[
            ".git",
            ".git/**",
            ".agents",
            ".agents/**",
            ".local",
            ".local/**",
            "target",
            "target/**",
            "dist",
            "dist/**",
            "__pycache__",
            "**/__pycache__/**",
            "error.log",
        ],
    )
)

app = modal.App("harbor-wallet-reorg-eval")


def source_tree(root: Path) -> dict[str, Any]:
    result = subprocess.run(
        ["python3", "scripts/source-tree-digest.py", str(root)],
        cwd=root,
        check=True,
        capture_output=True,
        text=True,
    )
    return json.loads(result.stdout)


def sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as source:
        for chunk in iter(lambda: source.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def command_result(
    cargo: str,
    source: Path,
    env: dict[str, str],
    profile: str,
    package: str,
    extra_features: tuple[str, ...] = (),
    test_filter: str | None = None,
    test_args: tuple[str, ...] = (),
    optimized_test: bool = False,
) -> dict[str, Any]:
    features = (f"{package}/{profile}", *extra_features)
    command = [cargo, "test", "--locked"]
    if optimized_test:
        command.append("--release")
    command.extend(["-p", package, "--features", ",".join(features)])
    if test_filter or test_args:
        command.append("--")
        if test_filter:
            command.append(test_filter)
        command.extend(test_args)
    label = f"{package} / {profile}"
    if extra_features:
        label += " / " + ",".join(extra_features)
    if test_filter:
        label += f" / filter={test_filter}"
    if optimized_test:
        label += " / optimized test profile"
    print(f"\n=== {label} ===", flush=True)
    print("+ " + " ".join(command), flush=True)
    started = dt.datetime.now(dt.timezone.utc)
    process = subprocess.Popen(
        command,
        cwd=source,
        env=env,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
        bufsize=1,
    )
    if process.stdout is None:
        raise RuntimeError("cargo output pipe was not created")
    output_lines: list[str] = []
    for line in process.stdout:
        print(line, end="", flush=True)
        output_lines.append(line)
    exit_code = process.wait()
    output = "".join(output_lines)
    if output and not output.endswith("\n"):
        print(flush=True)
    names = [
        match.group(1)
        for match in re.finditer(r"(?m)^test ([^\s]+) \.\.\. ok$", output)
    ]
    failures = [
        match.group(1)
        for match in re.finditer(r"(?m)^test ([^\s]+) \.\.\. FAILED$", output)
    ]
    return {
        "profile": profile,
        "package": package,
        "extra_features": list(extra_features),
        "test_filter": test_filter,
        "test_args": list(test_args),
        "optimized_test": optimized_test,
        "command": command,
        "exit_code": exit_code,
        "started_utc": started.isoformat(),
        "duration_seconds": (dt.datetime.now(dt.timezone.utc) - started).total_seconds(),
        "passed_test_count": len(names),
        "failed_tests": failures,
        "passed_tests": names,
        "stdout_sha256": hashlib.sha256(output.encode()).hexdigest(),
        "stdout_tail": output[-24000:],
    }


@app.function(image=image, volumes={"/vol": VOLUME}, cpu=4, memory=8192, timeout=5400)
def evaluate(expected_source_sha256: str, expected_lock_sha256: str, profiles: list[str]) -> dict[str, Any]:
    VOLUME.reload()
    Path(CACHE).mkdir(parents=True, exist_ok=True)
    env = os.environ.copy()
    env["RUSTUP_HOME"] = RUST_HOME
    env["CARGO_HOME"] = CACHE
    env["CARGO_TARGET_DIR"] = f"{CACHE}/target"
    env["CARGO_BUILD_JOBS"] = "4"
    env["CARGO_TERM_COLOR"] = "never"
    env["SLINT_EMBED_RESOURCES"] = "true"
    env["PROOF_DIR"] = "/tmp/harbor-proofs"
    env["PATH"] = f"{TOOLCHAIN}:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"
    source = Path("/workspace")
    cargo = f"{TOOLCHAIN}/cargo"
    rustc = f"{TOOLCHAIN}/rustc"

    try:
        before = source_tree(source)
        lock_sha256 = sha256(source / "Cargo.lock")
        metadata = {
            "base_os": Path("/etc/os-release").read_text().replace("\n", "; "),
            "architecture": platform.machine(),
            "platform": platform.platform(),
            "rustc": subprocess.check_output([rustc, "-Vv"], cwd=source, env=env, text=True),
            "cargo": subprocess.check_output([cargo, "-V"], cwd=source, env=env, text=True).strip(),
            "source_before": before,
            "cargo_lock_sha256": lock_sha256,
            "cache_root": CACHE,
            "profiles_requested": profiles,
            "packages": list(PACKAGES),
        }
        print("EVAL_METADATA " + json.dumps(metadata, sort_keys=True), flush=True)
        source_matches = before.get("sha256") == expected_source_sha256
        lock_matches = lock_sha256 == expected_lock_sha256
        outcomes: list[dict[str, Any]] = []
        spec = json.loads((source / "qa/reorg-eval/acceptance.json").read_text())
        if source_matches and lock_matches:
            for profile in profiles:
                for package in PACKAGES:
                    # The maximum-k BIP352 receiving vector is deliberately
                    # run once below with optimized code. Re-running that
                    # CPU-heavy vector in every network profile adds no
                    # network-specific coverage; profile-specific derivation
                    # and address tests still run in each complete package
                    # suite.
                    test_args = (
                        ("--skip", "bip352_official_receiving_vectors_and_k8")
                        if package == "private-payments"
                        else ()
                    )
                    outcomes.append(
                        command_result(
                            cargo,
                            source,
                            env,
                            profile,
                            package,
                            test_args=test_args,
                        )
                    )
            for requirement in spec["requirements"]:
                if requirement["profile"] not in profiles or not requirement.get("test_filter"):
                    continue
                outcomes.append(
                    command_result(
                        cargo,
                        source,
                        env,
                        requirement["profile"],
                        requirement["package"],
                        tuple(requirement.get("extra_features", ())),
                        requirement["test_filter"],
                        optimized_test=requirement.get("optimized_test", False),
                    )
                )
        else:
            print(
                "ERROR local and Modal source/lock hashes differ; refusing to test a different snapshot",
                flush=True,
            )

        after = source_tree(source)
        print("SOURCE_TREE_AFTER " + json.dumps(after, sort_keys=True), flush=True)
        targeted_count = sum(
            1
            for requirement in spec["requirements"]
            if requirement["profile"] in profiles and requirement.get("test_filter")
        )
        iteration_passed = (
            source_matches
            and lock_matches
            and after == before
            and len(outcomes) == len(profiles) * len(PACKAGES) + targeted_count
            and all(
                item["exit_code"] == 0 and item["passed_test_count"] > 0
                for item in outcomes
            )
        )
        coverage: list[dict[str, Any]] = []
        passed: dict[tuple[str, str], list[str]] = {}
        for item in outcomes:
            passed.setdefault((item["profile"], item["package"]), []).extend(
                item["passed_tests"]
            )
        for requirement in spec["requirements"]:
            tests = passed.get((requirement["profile"], requirement["package"]), [])
            pattern = requirement.get("test_pattern")
            matches = [name for name in tests if pattern and re.search(pattern, name)]
            coverage.append(
                {
                    "id": requirement["id"],
                    "profile": requirement["profile"],
                    "package": requirement["package"],
                    "evidence": requirement["evidence"],
                    "pending_reason": requirement.get("pending_reason"),
                    "matching_tests": matches,
                    "passed": bool(matches),
                }
            )
        selected_coverage = [item for item in coverage if item["profile"] in profiles]
        iteration_passed = iteration_passed and all(item["passed"] for item in selected_coverage)
        all_profile_complete = iteration_passed and tuple(profiles) == PROFILES
        return {
            "iteration_passed": iteration_passed,
            "all_profile_complete": all_profile_complete,
            "source_matches_local": source_matches,
            "lock_matches_local": lock_matches,
            "source_unchanged_during_run": after == before,
            "metadata": metadata,
            "source_after": after,
            "outcomes": outcomes,
            "coverage": coverage,
        }
    finally:
        VOLUME.commit()


@app.local_entrypoint()
def main(network_profile: str = "all") -> None:
    if network_profile == "all":
        profiles = list(PROFILES)
    elif network_profile in PROFILES:
        profiles = [network_profile]
    else:
        raise SystemExit(f"network-profile must be one of {', '.join(PROFILES)} or 'all'")

    local_source = source_tree(SOURCE)
    local_lock_sha256 = sha256(SOURCE / "Cargo.lock")
    run_started = dt.datetime.now(dt.timezone.utc).isoformat()
    print("LOCAL_SOURCE_TREE " + json.dumps(local_source, sort_keys=True), flush=True)
    print(f"LOCAL_CARGO_LOCK_SHA256 {local_lock_sha256}", flush=True)
    report = evaluate.remote(local_source["sha256"], local_lock_sha256, profiles)
    local_source_after = source_tree(SOURCE)
    local_lock_sha256_after = sha256(SOURCE / "Cargo.lock")
    local_unchanged = local_source_after == local_source and local_lock_sha256_after == local_lock_sha256
    report["iteration_passed"] = report["iteration_passed"] and local_unchanged
    report["all_profile_complete"] = report["all_profile_complete"] and local_unchanged
    report["local_source"] = local_source
    report["local_source_after"] = local_source_after
    report["local_cargo_lock_sha256"] = local_lock_sha256
    report["local_cargo_lock_sha256_after"] = local_lock_sha256_after
    report["source_unchanged_on_local_during_run"] = local_unchanged
    report["started_utc"] = run_started
    report["completed_utc"] = dt.datetime.now(dt.timezone.utc).isoformat()
    print("LOCAL_SOURCE_AFTER " + json.dumps(local_source_after, sort_keys=True), flush=True)
    print(f"LOCAL_CARGO_LOCK_SHA256_AFTER {local_lock_sha256_after}", flush=True)

    report_root = Path.home() / ".cache" / "harbor-reorg-eval"
    report_root.mkdir(parents=True, exist_ok=True)
    run_id = dt.datetime.now(dt.timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    report_path = report_root / f"{local_source['sha256']}-{run_id}.json"
    report_path.write_text(json.dumps(report, indent=2, sort_keys=True) + "\n")
    print(f"EVAL_REPORT {report_path}", flush=True)
    print(f"EVAL_ITERATION_PASSED {str(report['iteration_passed']).lower()}", flush=True)
    print(f"ALL_PROFILE_COMPLETE {str(report['all_profile_complete']).lower()}", flush=True)
    if not report["iteration_passed"]:
        raise SystemExit(1)
