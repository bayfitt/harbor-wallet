#!/usr/bin/env bash
# An offline Testnet4 node with a tiny real chain. No wallet or host routes.
set -euo pipefail
umask 077
qa=$(cd "$(dirname "$0")" && pwd)
cd "$qa/../.."
: "$HARBOR_BITCOIN_DIR"
node="$HARBOR_BITCOIN_DIR/bitcoind"
cli="$HARBOR_BITCOIN_DIR/bitcoin-cli"
scratch=$(mktemp -d)
core=(-testnet4 -datadir="$scratch" -rpcport=55332)
started=0
cleanup(){
    if [[ "$started" == 1 ]]; then
        "$cli" "${core[@]}" stop >/dev/null || kill -TERM "$pid" 2>/dev/null || true
        wait "$pid" || true
    fi
    rm -r -- "$scratch"
}
trap cleanup EXIT
(
    cd "$qa"
    GOTOOLCHAIN=local GOPROXY=off GOSUMDB=off go build -mod=readonly -o "$scratch/responder" .
)
export HARBOR_QA_OFFLINE_TESTNET4=1
export WG_GO_HELPER="$scratch/responder"
"$node" "${core[@]}" -listen=1 -listenonion=0 -connect=0 -dnsseed=0 -fixedseeds=0 \
    -bind=127.0.0.1:55333 -port=55333 -par=1 -dbcache=32 -maxconnections=20 \
    -minimumchainwork=0 -maxtipage=315360000 -v2transport=0 -blocksonly=1 \
    -onlynet=ipv4 -disablewallet -printtoconsole=0 -daemon=0 &
pid=$!
started=1
"$cli" "${core[@]}" -rpcwait -rpcwaittimeout=30 getblockcount | grep -Fxq 0
for i in $(seq 1 8); do
    wire=$(python3 -c 'import pathlib,sys;print(pathlib.Path(sys.argv[1]).read_bytes().hex())' "fixtures/testnet4/block-$i.bin")
    "$cli" "${core[@]}" submitblock "$wire"
    "$cli" "${core[@]}" getblockcount | grep -Fxq "$i"
done
echo 'Bitcoin Core accepted eight Testnet4 blocks on an isolated loopback node.'
cargo test --locked --offline -p transport --features testnet4 --lib local_wireguard_to_bitcoin_core -- --ignored --nocapture
