from __future__ import annotations

import argparse
from contextlib import contextmanager
from datetime import datetime, timezone
import errno
import hashlib
import json
import os
from pathlib import Path
import signal
import subprocess
import sys
import time
from typing import Any, Iterator


ROOT = Path(__file__).resolve().parents[2]
EVALUATOR = Path("qa/reorg-eval/modal_eval.py")
REPORT_ROOT = ROOT / ".local/production-validation/eval-loop"
LOCK_PATH = REPORT_ROOT / ".watcher.lock"


class WatcherAlreadyRunning(RuntimeError):
    pass


@contextmanager
def watcher_lock(path: Path = LOCK_PATH) -> Iterator[None]:
    """Hold a same-checkout lock so only one watcher writes the shared Cargo cache."""
    path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    os.chmod(path.parent, 0o700)
    descriptor = os.open(path, os.O_RDWR | os.O_CREAT, 0o600)
    locked = False
    windows_lock = None
    try:
        os.chmod(path, 0o600)
        if os.name == "nt":
            import msvcrt

            windows_lock = msvcrt
            if os.fstat(descriptor).st_size == 0:
                os.write(descriptor, b"\0")
            os.lseek(descriptor, 0, os.SEEK_SET)
            try:
                msvcrt.locking(descriptor, msvcrt.LK_NBLCK, 1)
            except OSError as error:
                raise WatcherAlreadyRunning(
                    "another eval watcher holds this checkout's Modal cache lock"
                ) from error
        else:
            import fcntl

            try:
                fcntl.flock(descriptor, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except OSError as error:
                if error.errno not in {errno.EACCES, errno.EAGAIN}:
                    raise
                raise WatcherAlreadyRunning(
                    "another eval watcher holds this checkout's Modal cache lock"
                ) from error
        locked = True
        os.ftruncate(descriptor, 0)
        os.write(descriptor, f"pid={os.getpid()}\n".encode())
        os.fsync(descriptor)
        yield
    finally:
        if locked:
            if windows_lock is not None:
                os.lseek(descriptor, 0, os.SEEK_SET)
                windows_lock.locking(descriptor, windows_lock.LK_UNLCK, 1)
            else:
                import fcntl

                fcntl.flock(descriptor, fcntl.LOCK_UN)
        os.close(descriptor)


def source_snapshot() -> dict[str, Any]:
    result = subprocess.run(
        [sys.executable, "scripts/source-tree-digest.py", str(ROOT)],
        cwd=ROOT,
        check=True,
        capture_output=True,
        text=True,
    )
    return json.loads(result.stdout)


def file_sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as source:
        for chunk in iter(lambda: source.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def wait_for_stable_snapshot(
    poll_seconds: float,
    stable_samples: int,
    timeout_seconds: float,
) -> dict[str, Any]:
    started = time.monotonic()
    candidate = source_snapshot()
    stable = 1
    while stable < stable_samples:
        remaining = timeout_seconds - (time.monotonic() - started)
        if remaining <= 0:
            raise TimeoutError("source tree did not remain stable long enough")
        time.sleep(min(poll_seconds, remaining))
        current = source_snapshot()
        if current["sha256"] == candidate["sha256"]:
            stable += 1
        else:
            candidate = current
            stable = 1
    return candidate


def json_marker(output: str, marker: str) -> dict[str, Any] | None:
    prefix = marker + " "
    for line in output.splitlines():
        if line.startswith(prefix):
            try:
                value = json.loads(line[len(prefix) :])
            except json.JSONDecodeError:
                return None
            return value if isinstance(value, dict) else None
    return None


def iteration_passed(
    return_code: int,
    output: str,
    network_profile: str,
    source_before: str,
    source_after: str,
    lock_before: str,
    lock_after: str,
) -> bool:
    modal_source_before = json_marker(output, "LOCAL_SOURCE_TREE")
    modal_source_after = json_marker(output, "LOCAL_SOURCE_AFTER")
    modal_lock_before = next(
        (line.removeprefix("LOCAL_CARGO_LOCK_SHA256 ") for line in output.splitlines()
         if line.startswith("LOCAL_CARGO_LOCK_SHA256 ")),
        None,
    )
    modal_lock_after = next(
        (line.removeprefix("LOCAL_CARGO_LOCK_SHA256_AFTER ") for line in output.splitlines()
         if line.startswith("LOCAL_CARGO_LOCK_SHA256_AFTER ")),
        None,
    )
    return (
        return_code == 0
        and any(line.strip() == "EVAL_ITERATION_PASSED true" for line in output.splitlines())
        and (
            network_profile != "all"
            or any(line.strip() == "ALL_PROFILE_COMPLETE true" for line in output.splitlines())
        )
        and source_before == source_after
        and modal_source_before is not None
        and modal_source_after is not None
        and modal_source_before.get("sha256") == source_before
        and modal_source_after.get("sha256") == source_before
        and lock_before == lock_after
        and modal_lock_before == lock_before
        and modal_lock_after == lock_before
    )


def write_report(path: Path, report: dict[str, Any]) -> None:
    temporary = path.with_suffix(".json.tmp")
    temporary.write_text(json.dumps(report, indent=2, sort_keys=True) + "\n")
    os.chmod(temporary, 0o600)
    os.replace(temporary, path)


def interrupt_handler(signum: int, frame: Any) -> None:
    raise KeyboardInterrupt


def reconcile_abandoned_reports() -> None:
    if not REPORT_ROOT.exists():
        return
    for report_path in REPORT_ROOT.glob("*/report.json"):
        try:
            report = json.loads(report_path.read_text())
        except (OSError, json.JSONDecodeError):
            continue
        if report.get("status") != "running":
            continue
        pid = report.get("runner_pid")
        command_line = ""
        if isinstance(pid, int):
            try:
                command_line = Path(f"/proc/{pid}/cmdline").read_bytes().replace(b"\0", b" ").decode()
            except OSError:
                pass
        if "qa/eval_loop/watch.py" in command_line:
            continue
        report["status"] = "interrupted"
        report["interruption_reason"] = "evaluation process was absent when a later loop resumed"
        report["reconciled_utc"] = datetime.now(timezone.utc).isoformat()
        write_report(report_path, report)


def run_iteration(
    network_profile: str,
    source: dict[str, Any],
) -> dict[str, Any]:
    source_digest = str(source["sha256"])
    lock_path = ROOT / "Cargo.lock"
    lock_before = file_sha256(lock_path)
    started = datetime.now(timezone.utc)
    run_id = f"{started.strftime('%Y%m%dT%H%M%S')}-{time.time_ns()}-{source_digest[:12]}"
    run_dir = REPORT_ROOT / run_id
    run_dir.mkdir(parents=True, exist_ok=False, mode=0o700)
    os.chmod(run_dir, 0o700)

    command = [
        "modal",
        "run",
        EVALUATOR.as_posix(),
        "--network-profile",
        network_profile,
    ]
    record: dict[str, Any] = {
        "run_id": run_id,
        "started_utc": started.isoformat(),
        "network_profile": network_profile,
        "command": command,
        "runner_pid": os.getpid(),
        "status": "running",
        "source_before": source,
        "cargo_lock_sha256_before": lock_before,
    }
    report_path = run_dir / "report.json"
    log_path = run_dir / "modal.log"
    write_report(report_path, record)
    print(
        f"EVAL_LOOP_START {json.dumps({'run_id': run_id, 'source_sha256': source_digest})}",
        flush=True,
    )
    print("+ " + " ".join(command), flush=True)
    output_lines: list[str] = []
    process: subprocess.Popen[str] | None = None
    try:
        process = subprocess.Popen(
            command,
            cwd=ROOT,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True,
            bufsize=1,
            start_new_session=True,
        )
        if process.stdout is None:
            raise RuntimeError("Modal output pipe was not created")
        with log_path.open("w") as log:
            os.chmod(log_path, 0o600)
            for line in process.stdout:
                sys.stdout.write(line)
                sys.stdout.flush()
                log.write(line)
                log.flush()
                output_lines.append(line)
        return_code = process.wait()
    except KeyboardInterrupt:
        if process is not None and process.poll() is None:
            try:
                os.killpg(process.pid, signal.SIGINT)
                process.wait(timeout=15)
            except (OSError, subprocess.TimeoutExpired):
                try:
                    os.killpg(process.pid, signal.SIGKILL)
                except OSError:
                    pass
                process.wait()
        record.update(
            {
                "status": "interrupted",
                "return_code": process.returncode if process is not None else 130,
                "completed_utc": datetime.now(timezone.utc).isoformat(),
                "output_sha256": hashlib.sha256("".join(output_lines).encode()).hexdigest(),
            }
        )
        write_report(report_path, record)
        return record
    except OSError as error:
        output_lines.append(f"failed to start Modal CLI: {error}\n")
        log_path.write_text("".join(output_lines))
        os.chmod(log_path, 0o600)
        return_code = 127

    output = "".join(output_lines)

    source_after = source_snapshot()
    lock_after = file_sha256(lock_path)
    passed = iteration_passed(
        return_code,
        output,
        network_profile,
        source_digest,
        str(source_after["sha256"]),
        lock_before,
        lock_after,
    )
    record.update(
        {
            "completed_utc": datetime.now(timezone.utc).isoformat(),
            "return_code": return_code,
            "status": "passed" if passed else "failed",
            "passed": passed,
            "source_after": source_after,
            "cargo_lock_sha256_after": lock_after,
            "output_sha256": hashlib.sha256(output.encode()).hexdigest(),
        }
    )
    write_report(report_path, record)
    print("EVAL_LOOP_RESULT " + json.dumps(record, sort_keys=True), flush=True)
    return record


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Run Harbor's Modal gates once per stable source digest.")
    parser.add_argument(
        "--network-profile",
        choices=("all", "testnet4", "regtest", "signet", "mainnet"),
        default="all",
    )
    parser.add_argument("--watch-seconds", type=float, default=0.0)
    parser.add_argument("--max-iterations", type=int, default=8)
    parser.add_argument("--poll-seconds", type=float, default=2.0)
    parser.add_argument("--stable-samples", type=int, default=3)
    parser.add_argument("--stability-timeout-seconds", type=float, default=120.0)
    return parser.parse_args()


def run_watch(args: argparse.Namespace) -> int:
    started = time.monotonic()
    deadline = started + args.watch_seconds if args.watch_seconds else None
    reconcile_abandoned_reports()
    completed: dict[str, bool] = {}
    last_pass: bool | None = None
    iterations = 0

    while iterations < args.max_iterations:
        try:
            snapshot = wait_for_stable_snapshot(
                args.poll_seconds,
                args.stable_samples,
                args.stability_timeout_seconds,
            )
        except TimeoutError as error:
            print(f"EVAL_LOOP_ERROR {error}", file=sys.stderr, flush=True)
            return 2

        digest = str(snapshot["sha256"])
        if digest not in completed:
            report = run_iteration(args.network_profile, snapshot)
            if report["status"] == "interrupted":
                return 130
            completed[digest] = bool(report["passed"])
            last_pass = bool(report["passed"])
            iterations += 1
            if not last_pass and not args.watch_seconds:
                return 1
        else:
            last_pass = completed[digest]
        if deadline is None or iterations >= args.max_iterations:
            break

        while time.monotonic() < deadline:
            current = source_snapshot()
            if current["sha256"] != digest:
                break
            time.sleep(min(args.poll_seconds, max(0.0, deadline - time.monotonic())))
        if time.monotonic() >= deadline:
            break

    return 0 if last_pass else 1


def main() -> int:
    signal.signal(signal.SIGINT, interrupt_handler)
    signal.signal(signal.SIGTERM, interrupt_handler)
    args = parse_args()
    if args.watch_seconds < 0 or args.max_iterations < 1:
        raise SystemExit("watch-seconds must be nonnegative and max-iterations must be positive")
    if args.poll_seconds <= 0 or args.stable_samples < 2 or args.stability_timeout_seconds <= 0:
        raise SystemExit("poll-seconds and stability-timeout must be positive; stable-samples must be at least 2")

    try:
        with watcher_lock():
            return run_watch(args)
    except WatcherAlreadyRunning as error:
        print(f"EVAL_LOOP_ERROR {error}", file=sys.stderr, flush=True)
        return 3


if __name__ == "__main__":
    raise SystemExit(main())
