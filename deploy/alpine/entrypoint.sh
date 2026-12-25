#!/bin/sh
set -eu

profile_file=/usr/local/share/harbor/network
if [ ! -r "$profile_file" ]; then
    echo "Harbor build profile is missing" >&2
    exit 2
fi
profile=$(cat "$profile_file")
case "$profile" in
    testnet4|regtest|signet|mainnet) ;;
    *) echo "Unsupported Harbor build profile" >&2; exit 2 ;;
esac

requested_profile=${HARBOR_NETWORK:-$profile}
if [ "$requested_profile" != "$profile" ]; then
    echo "This image is built for $profile; HARBOR_NETWORK cannot change a compiled profile" >&2
    exit 2
fi

data_dir=${COMPANION_DATA_DIR:-/var/lib/harbor-companion/$profile}
case "$data_dir" in
    /*) ;;
    *) echo "COMPANION_DATA_DIR must be absolute" >&2; exit 2 ;;
esac
if [ -L "$data_dir" ]; then
    echo "Companion data directory must not be a symlink" >&2
    exit 2
fi
mkdir -p "$data_dir"
chmod 0700 "$data_dir"

admin_json=$data_dir/admin.json
admin_token=$data_dir/admin.token
state_json=$data_dir/state.json
if [ -L "$admin_json" ] || [ -L "$admin_token" ] || [ -L "$state_json" ]; then
    echo "Companion state files must not be symlinks" >&2
    exit 2
fi
if [ -e "$admin_json" ] || [ -e "$admin_token" ] || [ -e "$state_json" ]; then
    if [ ! -f "$admin_json" ] || [ ! -f "$admin_token" ] || { [ -e "$state_json" ] && [ ! -f "$state_json" ]; }; then
        echo "Companion state is incomplete; refusing to initialize over existing data" >&2
        exit 2
    fi
else
    /usr/local/bin/companion init --data-dir "$data_dir" >/dev/null
fi

set -- serve \
    --data-dir "$data_dir" \
    --listen "${COMPANION_LISTEN:-127.0.0.1:8787}" \
    --admin-listen "${COMPANION_ADMIN_LISTEN:-127.0.0.1:8788}"

if [ -n "${COMPANION_APP_HUB:-}" ]; then
    case "$COMPANION_APP_HUB" in recovery|clawback) ;;
        *) echo "COMPANION_APP_HUB must be recovery or clawback" >&2; exit 2 ;;
    esac
    set -- "$@" --app-hub "$COMPANION_APP_HUB"
    if [ -n "${COMPANION_APP_LAN:-}" ]; then
        set -- "$@" --app-lan "$COMPANION_APP_LAN"
    fi
elif [ -n "${COMPANION_APP_LAN:-}" ]; then
    echo "COMPANION_APP_LAN requires COMPANION_APP_HUB" >&2
    exit 2
fi

/usr/local/bin/companion "$@" &
companion_pid=$!

forward_signal() {
    signal=$1
    exit_code=$2
    trap - TERM INT
    kill -"$signal" "$companion_pid" 2>/dev/null || true
    wait "$companion_pid" 2>/dev/null || true
    exit "$exit_code"
}

trap 'forward_signal TERM 143' TERM
trap 'forward_signal INT 130' INT
if wait "$companion_pid"; then
    exit 0
else
    exit "$?"
fi
