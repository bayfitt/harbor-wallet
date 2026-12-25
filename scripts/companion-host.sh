#!/usr/bin/env bash
# Run from an owner-only deployment directory, normally via the user service.
# Requests have fixed loopback destinations. No inbound route to admin exists.
set -euo pipefail
umask 077
root=$(dirname "$(realpath "$0")")
cd "$root"
[[ -O . && "$(stat -c %a .)" == 700 ]] || { echo "Expected an owner-only installation" >&2; exit 2; }
[[ $# -ge 3 ]] || { echo "Use companion-host.sh NETWORK ROLE COMMAND [TENANT]" >&2; exit 2; }
net="$1"
role="$2"
cmd="$3"
case "$net" in
  testnet4) offset=0 ;;
  mainnet) offset=100 ;;
  signet) offset=200 ;;
  regtest) offset=300 ;;
  *) exit 2 ;;
esac
case "$role" in
  recovery) port=$((8787 + offset)) ;;
  clawback) port=$((8797 + offset)) ;;
  *) exit 2 ;;
esac
export HOME="$root/runtime/$net/$role"
export XDG_CACHE_HOME="$HOME/.cache"
export XDG_CONFIG_HOME="$HOME/.config"
tmp="$root/run/$net/$role"
data="$root/state/$role/$net"
arti="$root/arti"
svc="$arti/$net/$role"
admin="127.0.0.1:$((port+20000))"
bin="$root/bin/$net/companion"
proxy="$root/bin/$net/harbor-onion"
# Check the binary selection even if an operator copies a different profile.
"$proxy" check "$role" |grep -F "to 127.0.0.1:$port " >/dev/null
case "$cmd" in
  init)
    mkdir -p "$HOME" "$tmp" "$svc"
    if [[ ! -e "$data/admin.json" ]]; then "$bin" init --data-dir "$data" >/dev/null; fi
    [[ -f "$data/admin.token" && -f "$data/admin.json" ]]

    ;;
  publish-blocks)
    [[ $# == 5 && -d "$4" && -O "$data" && "$5" =~ ^[0-9]{1,5}$ ]]
    exec "$root/bin/$net/harbor-publish" --input "$4" --output "$data/public-chain" --batch-size "$5"
    ;;
  prepare-routes)
    [[ $# == 6 && -f "$data/admin.json" && -O "$data" && "$(stat -c %a "$data")" == 700 ]]
    # Independent literal public IPv4 addresses for TCP and UDP, then I2P.
    # Use "off" in either address slot. This never touches a firewall or NAT.
    exec "$proxy" prepare-routes "$data" "$4" "$5" "$6"
    ;;
  tenant)
    params=(--app-hub "$role")
    if [[ -s "$root/bin/$net/private-ip" ]];then
        read -r addr <"$root/bin/$net/private-ip"
        params+=(--app-lan "$addr")
    fi
    exec "$bin" serve --data-dir "$data" --listen "127.0.0.1:$port" --admin-listen "$admin" "${params[@]}"
    ;;
  onion)
    # The tenant may still be loading its protected registry and keys when
    # systemd starts both user processes at login.
    for ((i=0;i<100;i++));do
        if "$proxy" probe "$role" >/dev/null 2>&1;then break;fi
        sleep 0.2
    done
    exec "$proxy" serve-private "$role" "$arti"
    ;;
  probe) exec "$proxy" probe "$role" ;;
  tor-probe)
    install -m600 "$data/broker.pins" "$svc/broker.pins"
    exec "$proxy" tor-probe "$role" "$arti"
    ;;
  grant-names) exec "$bin" grant-names ;;
  permissions)
    [[ ( $# == 4 || $# == 6 ) && "$4" =~ ^[a-z0-9][a-z0-9_-]{0,30}$ ]]
    change=()
    if [[ $# == 6 ]];then change=(--expected "$5" --grants "$6");fi
    exec "$bin" permissions --data-dir "$data" --admin-listen "$admin" --tenant-id "$4" "${change[@]}"
    ;;
  list) exec "$bin" list-clients --data-dir "$data" --admin-listen "$admin" ;;
  invite|invite-owner)
    # Write this one-use credential only into a new private file.
    [[ ( $# == 4 || $# == 5 ) && "$4" =~ ^[a-z0-9][a-z0-9_-]{0,30}$ ]]
    name=$(cat "$svc/hostname")
    [[ "$name" =~ ^[a-z2-7]{56}\.onion$ ]]
    dest="$tmp/$4.invite"
    [[ ! -e "$dest" && ! -L "$dest" ]]
    key="$data/observer-keys/$4.key"
    [[ ! -e "$key" && ! -L "$key" ]]
    grant="${5:-none}"
    owner=()
    if [[ "$cmd" == invite-owner ]];then owner=(--owner);fi
    # Parse all options before creating an observer key.
    if [[ "$grant" != none ]];then
        [[ "$grant" =~ ^[a-z0-9-]+(,[a-z0-9-]+)*$ ]]
        IFS=, read -ra selected <<<"$grant"
        declare -A seen
        options=$("$bin" grant-names)
        for item in "${selected[@]}";do
            [[ ! -v seen[$item] ]]
            seen[$item]=1
            grep -Fxq "$item" <<<"$options"
        done
    fi
    pub=$("$bin" generate-observer-key --key-file "$key")
    set -C
    "$bin" invite --app --grants "$grant" "${owner[@]}" --data-dir "$data" --admin-listen "$admin" --service "$role" \
      --tenant-id "$4" --label "$4" --onion "$name" --event-pubkey "$pub" >"$dest"
    echo "Created a private invitation for $net / $role. Transfer the invite through a confidential channel."
    ;;
  revoke)
    [[ $# == 4 && "$4" =~ ^[a-z0-9][a-z0-9_-]{0,30}$ ]]
    exec "$bin" revoke --data-dir "$data" --admin-listen "$admin" --tenant-id "$4"
    ;;
  *) echo 'Use init, publish-blocks, prepare-routes, tenant, onion, probe, tor-probe, list, grant-names, permissions, invite, invite-owner or revoke.' >&2;exit 2 ;;
esac
