#!/bin/sh
set -eu

qa_dir=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
oracle_tmpdir=$(mktemp -d)
relay_pid=
go_server_pid=

cleanup() {
	if [ -n "$relay_pid" ]; then
		kill "$relay_pid" 2>/dev/null || true
		wait "$relay_pid" 2>/dev/null || true
	fi
	if [ -n "$go_server_pid" ]; then
		kill "$go_server_pid" 2>/dev/null || true
		wait "$go_server_pid" 2>/dev/null || true
	fi
	rm -rf "$oracle_tmpdir"
}
trap cleanup EXIT HUP INT TERM

wait_for_ready() {
	ready_log=$1
	ready_pid=$2
	index=0
	while [ "$index" -lt 200 ]; do
		if grep -q '^READY ' "$ready_log"; then
			return 0
		fi
		if ! kill -0 "$ready_pid" 2>/dev/null; then
			cat "$ready_log" >&2
			return 1
		fi
		index=$((index + 1))
		sleep 0.1
	done
	cat "$ready_log" >&2
	return 1
}

echo "Checking Tailscale Go DERP HTTP client against Harbor relay"
cargo run --manifest-path "$qa_dir/rust-relay/Cargo.toml" >"$oracle_tmpdir/rust-relay.log" 2>&1 &
relay_pid=$!
wait_for_ready "$oracle_tmpdir/rust-relay.log" "$relay_pid"
relay_port=$(sed -n 's/^READY \([0-9][0-9]*\).*/\1/p' "$oracle_tmpdir/rust-relay.log" | head -n 1)
(
	cd "$qa_dir"
	GOWORK=off go run ./oracle.go "$relay_port"
)
wait "$relay_pid"
relay_pid=

echo "Checking Harbor client against Tailscale Go DERP server"
(
	cd "$qa_dir"
	GOWORK=off go run ./go-server.go
) >"$oracle_tmpdir/go-server.log" 2>&1 &
go_server_pid=$!
wait_for_ready "$oracle_tmpdir/go-server.log" "$go_server_pid"
go_server_addr=$(awk '$1 == "READY" { print $2; exit }' "$oracle_tmpdir/go-server.log")
cargo run --manifest-path "$qa_dir/rust-client/Cargo.toml" -- "$go_server_addr"

echo "DERP v2 Go oracle interoperability passed"
