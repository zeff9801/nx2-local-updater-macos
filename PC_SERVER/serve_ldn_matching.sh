#!/usr/bin/env bash
set -euo pipefail

DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
IFACE="auto"
NO_SUDO=0

ARGS=("$@")
for ((i = 0; i < ${#ARGS[@]}; i++)); do
    arg="${ARGS[i]}"
    case "${arg}" in
        --iface)
            if [[ $((i + 1)) -lt ${#ARGS[@]} ]]; then
                IFACE="${ARGS[i + 1]}"
            fi
            ;;
        --iface=*)
            IFACE="${arg#--iface=}"
            ;;
        --list-ifaces|--detect-iface|--self-test|-h|--help)
            NO_SUDO=1
            ;;
    esac
done

if [[ "${NO_SUDO}" -eq 1 ]]; then
    exec python3 -u "${DIR}/nx2_ldn_server.py" "$@"
fi

if [[ "${IFACE}" == "auto" ]]; then
    IFACE="$(python3 "${DIR}/nx2_ldn_server.py" --detect-iface)"
    echo "Auto-selected Wi-Fi adapter: ${IFACE}"
fi

if [[ "${EUID}" -ne 0 ]]; then
    echo "Elevating via sudo for nl80211 AP mode on ${IFACE}..."
    exec sudo bash "$0" "$@"
fi

WAS_MANAGED=0
cleanup() {
    if [[ "${WAS_MANAGED}" -eq 1 ]] && command -v nmcli >/dev/null 2>&1; then
        nmcli device set "${IFACE}" managed yes 2>/dev/null || true
    fi
}
trap cleanup EXIT

if command -v nmcli >/dev/null 2>&1; then
    STATE="$(nmcli -t -f DEVICE,STATE device status | awk -F: -v d="${IFACE}" '$1 == d { print $2; exit }')"
    if [[ -n "${STATE}" && "${STATE}" != "unmanaged" ]]; then
        WAS_MANAGED=1
        echo "Temporarily unmanaging ${IFACE} in NetworkManager (other interfaces untouched)..."
        nmcli device set "${IFACE}" managed no
        sleep 0.5
    fi
fi

if command -v ufw >/dev/null 2>&1 && ufw status | grep -q "Status: active"; then
    ufw allow in on "${IFACE}" proto tcp from 169.254.0.0/16 to any port 55555:55556 >/dev/null 2>&1 || true
    ufw allow in on ldn-tap proto tcp from 169.254.0.0/16 to any port 55555:55556 >/dev/null 2>&1 || true
fi

exec python3 -u "${DIR}/nx2_ldn_server.py" "$@" --iface "${IFACE}"
