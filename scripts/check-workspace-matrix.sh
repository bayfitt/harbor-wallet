#!/usr/bin/env bash
# Run the locked workspace test and lint gates on each supported Bitcoin profile.
set -euo pipefail
umask 077
cd "$(dirname "$0")/.."

required_rust=1.99.1
actual_rust=$(rustc --version | awk '{print $2}')
if [[ "$actual_rust" != "$required_rust" ]]; then
    printf 'Rust %s required; found %s\n' "$required_rust" "$actual_rust" >&2
    exit 2
fi

common_features='companion/observer,companion/broker,companion/checkout,transport/onion-host,app/android-check,app/unified-android,blind-pin/experimental-server'
profiles=(testnet4 regtest signet mainnet)

printf 'Rust: %s\n' "$(rustc --version)"
printf 'Cargo: %s\n' "$(cargo --version)"
cargo fmt --all -- --check

# These published primitive vectors do not depend on a Bitcoin network profile.
# Run them once, then keep the profile matrix focused on network-sensitive code.
printf '\n== shared crypto conformance ==\n'
cargo test --locked -p crypto-conformance

for profile in "${profiles[@]}"; do
    features="$common_features,harbor-net/$profile"
    for manifest in crates/*/Cargo.toml; do
        grep -Eq "^${profile}[[:space:]]*=" "$manifest" || continue
        package=$(sed -n 's/^name = "\([^"]*\)"/\1/p' "$manifest" | head -n 1)
        if [[ -n "$package" && "$package" != harbor-net ]]; then
            features+=",$package/$profile"
        fi
    done
    printf '\n== %s workspace tests ==\n' "$profile"
    cargo test --locked --workspace --exclude crypto-conformance --features "$features"
    printf '\n== %s strict Clippy ==\n' "$profile"
    cargo clippy --locked --workspace --all-targets --no-deps \
        --features "$features" -- -D warnings
done

printf '\n== Fruit asset validation ==\n'
cargo run --locked -p fruit-pack -- --check
