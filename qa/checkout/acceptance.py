#!/usr/bin/env python3
"""Exercise the real checkout against Core and rbitcoin on isolated Regtest."""

import argparse
import hashlib
import http.client
import json
import os
from contextlib import ExitStack
from pathlib import Path
import re
import subprocess
import tempfile
import time
from urllib.parse import parse_qs, urlsplit


def run(command, *args):
    result = subprocess.run(
        [*command, *args], check=True, capture_output=True, text=True, timeout=15
    )
    return result.stdout.strip()


def require_version(executable, label, pattern):
    output = run([executable], "--version")
    if not re.search(pattern, output):
        first_line = output.splitlines()[0] if output else "no version output"
        raise RuntimeError(f"{label} version does not match the acceptance pin: {first_line}")
    print(output.splitlines()[0], flush=True)


def stop(process):
    if process.poll() is None:
        process.terminate()
        try:
            process.wait(timeout=12)
        except subprocess.TimeoutExpired:
            process.kill()
            process.wait(timeout=5)


def start(stack, command, log_path):
    log = stack.enter_context(log_path.open("a"))
    process = subprocess.Popen(command, stdout=log, stderr=subprocess.STDOUT)
    stack.callback(stop, process)
    return process


def eventually(read, predicate, label, timeout=20):
    deadline = time.monotonic() + timeout
    last = None
    while time.monotonic() < deadline:
        try:
            last = read()
        except (OSError, subprocess.CalledProcessError, http.client.HTTPException) as error:
            last = error
        if predicate(last):
            return last
        time.sleep(0.15)
    raise RuntimeError(f"{label}: {last!r}")


def request(path, method="GET"):
    connection = http.client.HTTPConnection("127.0.0.1", 18789, timeout=3)
    try:
        connection.request(method, path, body=b"{}" if method == "POST" else None)
        response = connection.getresponse()
        return response.status, response.headers, response.read()
    finally:
        connection.close()


def wait_status(invoice, status, seen, confirmed):
    def read():
        code, _, data = request(invoice["status_path"])
        if code != 200:
            return None
        return json.loads(data)

    result = eventually(
        read,
        lambda view: isinstance(view, dict)
        and (view["status"], view["observed_sats"], view["confirmed_sats"])
        == (status, seen, confirmed),
        f"checkout reaches {status}",
    )
    print(f"{status}: observed={seen} confirmed={confirmed}", flush=True)
    return result


def test_checkout(args, root, stack):
    core_version = r"(?<![0-9.])32\.1(?:\.0)?(?![0-9.])"
    rbitcoin_version = r"(?<![0-9.])0\.10\.3(?![0-9.])"
    require_version(args.bitcoind, "Bitcoin Core node", core_version)
    require_version(args.bitcoin_cli, "Bitcoin Core CLI", core_version)
    require_version(args.rbitcoin_node, "rbitcoin node", rbitcoin_version)
    require_version(args.rbitcoin_cli, "rbitcoin CLI", rbitcoin_version)

    core_dir = root / "core"
    core_dir.mkdir()
    start(
        stack,
        [
            args.bitcoind,
            f"-datadir={core_dir}",
            "-regtest",
            "-txindex=1",
            "-listen=0",
            "-networkactive=0",
            "-rpcbind=127.0.0.1",
            "-rpcport=18443",
            "-dbcache=32",
            "-par=1",
        ],
        root / "core.log",
    )
    core = [args.bitcoin_cli, "-regtest", f"-datadir={core_dir}", "-rpcport=18443"]
    eventually(lambda: run(core, "getblockcount"), lambda value: value == "0", "Core RPC")
    run(core, "createwallet", "payer")
    payer = [*core, "-rpcwallet=payer"]
    mine = run(payer, "getnewaddress")
    fork_mine = run(payer, "getnewaddress")

    rbitcoin_dir = root / "rbitcoin"
    rbitcoin_dir.mkdir(mode=0o700)
    rb = [args.rbitcoin_cli, "--datadir", str(rbitcoin_dir), "--network", "regtest"]
    backend_command = [
        args.rbitcoin_node, "--datadir", str(rbitcoin_dir), "--network", "regtest",
        "--no-seeds", "--no-listen", "--no-discover", "--sh-index",
        "--max-outbound", "1", "--rpc", "--electrum-listen", "127.0.0.1:15001",
    ]
    backend = start(stack, backend_command, root / "rbitcoin.log")
    eventually(lambda: run(rb, "getblockcount"), lambda value: value == "0", "rbitcoin RPC")

    def mirror(blocks, *, competing=False):
        for block in blocks:
            raw = run(core, "getblock", block, "0")
            result = run(rb, "submitblock", raw).strip('"')
            if not (result in ("", "null") or (competing and result == "inconclusive")):
                raise RuntimeError(f"rbitcoin rejected block {block}: {result}")
        assert run(rb, "getbestblockhash") == run(core, "getbestblockhash")

    mirror(json.loads(run(core, "generatetoaddress", "101", mine)))

    companion = [args.companion, "checkout", "--data-dir", str(root / "merchant")]
    run(companion, "init", "--descriptor-file", args.descriptor, "--confirmations", "2")
    invoice = json.loads(
        run(companion, "invoice", "--amount-sats", "10000", "--display-fiat", "USD 10.00")
    )
    public_descriptor = Path(args.descriptor).read_text().strip()
    expected = json.loads(run(core, "deriveaddresses", public_descriptor, "[0,1]"))
    assert invoice["network"] == "regtest"
    assert invoice["display_fiat"] == "USD 10.00"
    assert invoice["payment_uri"] == f"bitcoin:{expected[0]}?amount=0.0001"

    def serve():
        return start(
            stack,
            [
                *companion, "serve", "--listen", "127.0.0.1:18789",
                "--electrum", "tcp://127.0.0.1:15001", "--poll-seconds", "1",
            ],
            root / "checkout.log",
        )

    checkout = serve()
    awaiting = wait_status(invoice, "awaiting", 0, 0)
    assert awaiting["address"] == expected[0]
    assert awaiting["display_fiat"] == "USD 10.00"
    path = invoice["invoice_path"]
    code, headers, page = request(path)
    assert code == 200 and headers["Content-Type"].startswith("text/html")
    assert headers["Cache-Control"] == "no-store"
    assert headers["Referrer-Policy"] == "no-referrer"
    assert public_descriptor.split("]")[1].split("/")[0].encode() not in page
    assert invoice["payment_uri"].encode() in page
    assert b"USD 10.00" in page
    assert b"Waiting for payment" in page
    code, headers, svg = request(f"{path}/qr.svg")
    assert code == 200 and headers["Content-Type"] == "image/svg+xml" and b"<svg" in svg
    code, headers, fruit = request("/assets/checkout-fruit.png")
    assert code == 200 and headers["Content-Type"] == "image/png" and fruit.startswith(b"\x89PNG")
    if args.sample_directory:
        sample = Path(args.sample_directory)
        (sample / path.lstrip("/")).mkdir(parents=True, exist_ok=True)
        (sample / f"{path.lstrip('/')}/index.html").write_bytes(page)
        (sample / f"{path.lstrip('/')}/qr.svg").write_bytes(svg)
        (sample / "assets").mkdir(exist_ok=True)
        (sample / "assets/checkout-fruit.png").write_bytes(fruit)
    assert request(path, "POST")[0] == 405
    assert request(f"/invoice/{'0' * 32}")[0] == 404
    assert request("/v1/admin/status")[0] == 404
    print(f"payer page and QR served, qr_sha256={hashlib.sha256(svg).hexdigest()}", flush=True)

    def pay(amount):
        txid = run(
            payer, "-named", "sendtoaddress",
            f"address={expected[0]}", f"amount={amount}", "fee_rate=2",
        )
        raw = run(core, "getrawtransaction", txid)
        assert run(rb, "sendrawtransaction", raw) == txid
        return txid

    first = pay("0.00004000")
    partial = wait_status(invoice, "partial", 4_000, 0)
    remaining = parse_qs(urlsplit(partial["payment_uri"]).query)
    assert remaining == {"amount": ["0.00006"]}
    assert request(f"{path}/qr.svg")[2] != svg
    second = pay("0.00006000")
    processing = wait_status(invoice, "processing", 10_000, 0)
    assert processing["payment_uri"] is None
    assert request(f"{path}/qr.svg")[0] == 404

    [payment_block] = json.loads(run(core, "generatetoaddress", "1", mine))
    mirror([payment_block])
    block = json.loads(run(core, "getblock", payment_block, "1"))
    assert block["height"] == 102 and {first, second} <= set(block["tx"])
    wait_status(invoice, "processing", 10_000, 0)
    mirror(json.loads(run(core, "generatetoaddress", "1", mine)))
    wait_status(invoice, "settled", 10_000, 10_000)
    print(f"both payments verified in block 102: {first} {second}", flush=True)

    run(core, "invalidateblock", payment_block)
    fork = [json.loads(run(core, "generateblock", fork_mine, "[]"))["hash"] for _ in range(3)]
    mirror(fork, competing=True)
    assert run(rb, "getblockcount") == "104"
    wait_status(invoice, "processing", 10_000, 0)
    print("higher-work fork reversed settlement", flush=True)
    mirror(json.loads(run(core, "generatetoaddress", "2", mine)))
    wait_status(invoice, "settled", 10_000, 10_000)

    stop(checkout)
    serve()
    wait_status(invoice, "settled", 10_000, 10_000)
    listed = json.loads(run(companion, "list"))
    assert listed[0]["status_from_saved_observation"] == "settled"
    expired = json.loads(
        run(companion, "invoice", "--amount-sats", "5000", "--expires-in-seconds", "2")
    )
    assert expired["payment_uri"] == f"bitcoin:{expected[1]}?amount=0.00005"
    wait_status(expired, "expired", 0, 0)
    assert request(f"{expired['invoice_path']}/qr.svg")[0] == 404
    stop(backend)
    stale = wait_status(invoice, "checking", None, None)
    assert stale["payment_uri"] is None
    assert b'"payment_source_ready":false' in request("/healthz")[2]
    start(stack, backend_command, root / "rbitcoin.log")
    wait_status(invoice, "settled", 10_000, 10_000)
    print("restart, index persistence, expiry and backend reconnection passed", flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for option in ("companion", "bitcoind", "bitcoin-cli", "rbitcoin-node", "rbitcoin-cli", "descriptor"):
        parser.add_argument(f"--{option}", required=True)
    parser.add_argument("--sample-directory", help="Save the synthetic payer page and images")
    args = parser.parse_args()
    os.umask(0o077)
    with tempfile.TemporaryDirectory(prefix="harbor-checkout-") as directory:
        root = Path(directory)
        try:
            with ExitStack() as stack:
                test_checkout(args, root, stack)
        except Exception as error:
            if isinstance(error, subprocess.CalledProcessError) and error.stderr:
                print(error.stderr[-1500:])
            for log in (root / "core.log", root / "rbitcoin.log", root / "checkout.log"):
                if log.exists():
                    print(f"== {log.name} ==\n{log.read_text(errors='replace')[-2500:]}")
            raise


if __name__ == "__main__":
    main()
