#!/usr/bin/env bash
# Separate private Linux user services. No sudo, VPN enrollment, firewall,
# scheduled job or account changes. Install one network at a time.
set -euo pipefail
umask 077
if [[ $# != 3 ]];then echo 'Use install-native.sh NETWORK BINARY_DIRECTORY PRIVATE_DIRECTORY' >&2;exit 2;fi
net=$1
case "$net" in testnet4|signet|mainnet|regtest);;*)exit 2;;esac
bin=$(realpath "$2")
src=$(realpath "$(dirname "$0")")
mkdir -p "$3"
[[ -d "$3" && -O "$3" && ! -L "$3" && "$(stat -c %a "$3")" == 700 ]]
root=$(realpath "$3")
[[ "$root" =~ ^/[a-zA-Z0-9_./-]+$ ]] || { echo 'Use a simple absolute path without whitespace' >&2;exit 2; }
case "$root/" in "$src/../"*|"$(dirname "$src")/"*|/home/*|/tmp/*|/run/*) echo 'Select persistent private storage outside home, temporary storage and the checkout' >&2;exit 2;;esac
mp=$(findmnt -n -T "$root" -o TARGET)
[[ "$mp" =~ ^/[a-zA-Z0-9_./-]*$ ]]
units="$HOME/.config/systemd/user"
mkdir -p "$units" "$root/bin/$net"
for file in companion harbor-onion harbor-publish;do
    test -x "$bin/$file"
done
# Check the profile before replacing any previous binary.
case "$net" in testnet4) port=8787;;mainnet) port=8887;;signet) port=8987;;regtest) port=9087;;esac
"$bin/harbor-onion" check recovery |grep -F "to 127.0.0.1:$port " >/dev/null
"$bin/companion" relay-ack |grep -Fi "$net" >/dev/null
"$bin/companion" grant-names |grep -Fx 'derp' >/dev/null
if [[ -n "${HARBOR_APP_LAN:-}" && "$HARBOR_APP_LAN" != off ]];then
    [[ "$HARBOR_APP_LAN" =~ ^(10[.]|192[.]168[.]|172[.](1[6-9]|2[0-9]|3[01])[.])[0-9.]+$ ]]
    ip -o -4 addr show scope global |grep -F " inet $HARBOR_APP_LAN/" >/dev/null
fi
for role in recovery clawback;do
    for part in tenant onion;do
        file="$units/harbor-$net-$role-$part.service"
        if [[ -e "$file" || -L "$file" ]]; then
            [[ -f "$file" && ! -L "$file" ]] && grep -Fxq "# Harbor installation $root" "$file" || {
                echo "Service name already in use" >&2;exit 2;
            }
        fi
    done
done
for file in companion harbor-onion harbor-publish;do
    install -m700 "$bin/$file" "$root/bin/$net/.$file.next"
    mv -fT "$root/bin/$net/.$file.next" "$root/bin/$net/$file"
done
if [[ -n "${HARBOR_APP_LAN:-}" ]];then
    part="$root/bin/$net/private-ip"
    if [[ "$HARBOR_APP_LAN" == off ]];then : >"$part.next"
    else printf '%s\n' "$HARBOR_APP_LAN" >"$part.next";fi
    mv -fT "$part.next" "$part"
fi
install -m700 "$src/companion-host.sh" "$root/.host.next"
mv -fT "$root/.host.next" "$root/companion-host.sh"
for role in recovery clawback;do
    "$root/companion-host.sh" "$net" "$role" init
    base="harbor-$net-$role"
    # Retire only an old Harbor system-VPN gateway owned by this installation.
    old="$units/$base-mesh.service"
    if [[ -f "$old" && ! -L "$old" ]] && grep -Fxq "# Harbor installation $root" "$old";then
        systemctl --user disable --now --quiet "$base-mesh.service"
    fi
    for part in tenant onion;do
        file="$units/$base-$part.service"
        case "$part" in
            tenant) data="$root/state/$role/$net"; extra="InaccessiblePaths=$root/arti";after="" ;;
            onion) data="$root/arti/$net/$role"; extra="InaccessiblePaths=$root/state";after="After=$base-tenant.service" ;;

        esac
        {
          echo "# Harbor installation $root"
          echo '[Unit]'
          echo "Description=Harbor $net $role $part"
          if [[ "$mp" != / ]];then echo "ConditionPathIsMountPoint=$mp";fi
          echo "ConditionPathExists=$root/companion-host.sh"
          echo "$after"
          echo 'StartLimitIntervalSec=0'
          echo '[Service]'
          echo 'Type=simple'
          if [[ "$part" == onion && "$root" == /srv/* ]];then echo 'Environment=HARBOR_READONLY_SRV=1';fi
          echo "WorkingDirectory=$root"
          echo "ExecStart=$root/companion-host.sh $net $role $part"
          echo 'Restart=on-failure'
          echo 'RestartSec=30'
          echo 'TimeoutStopSec=20'
          echo 'UMask=0077'
          echo 'LimitCORE=0'
          echo 'NoNewPrivileges=yes'
          echo 'ProtectSystem=strict'
          echo 'ProtectHome=yes'
          echo 'PrivateTmp=yes'
          echo 'ProtectKernelTunables=yes'
          echo 'ProtectControlGroups=yes'
          echo 'LockPersonality=yes'
          echo 'RestrictSUIDSGID=yes'
          echo 'RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX AF_NETLINK'
          echo 'MemoryDenyWriteExecute=yes'
          echo "$extra"
          echo "ReadWritePaths=$data"
          echo "ReadWritePaths=$root/runtime/$net/$role"
          echo '[Install]'
          echo 'WantedBy=default.target'
        } > "$file.next"
        mv -fT "$file.next" "$file"
    done
done
systemctl --user daemon-reload
for role in recovery clawback;do
    for part in tenant onion;do
        unit="harbor-$net-$role-$part.service"
        systemctl --user enable --quiet "$unit"
        systemctl --user restart "$unit"
    done
done
echo "$net private watchtower services started. Probe each route before sharing invitations."
