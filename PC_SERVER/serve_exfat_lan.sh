#!/usr/bin/env bash
# Cross-platform LAN / exFAT server launcher compatible with Switch 2 nx2-exfat-installer.nro ([X]).
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

if [[ -z "${FW_DIR:-}" ]]; then
    FW_DIR="$(find "$SCRIPT_DIR/firmwares" -mindepth 1 -maxdepth 1 -type d 2>/dev/null | sort | head -n1 || true)"
fi
if [[ -z "${PROD_KEYS:-}" && -f "$SCRIPT_DIR/prod.keys" ]]; then
    PROD_KEYS="$SCRIPT_DIR/prod.keys"
fi
if [[ -z "${NX1_FW:-}" ]]; then
    for cand in "$SCRIPT_DIR/NX1_FW" "$SCRIPT_DIR"/NX1_FW*.zip "$SCRIPT_DIR"/Firmware*.zip; do
        if [[ -e "$cand" ]]; then
            NX1_FW="$cand"
            break
        fi
    done
fi

MODE_FLAG="--exfat-only"
EXTRA_ARGS=()
for arg in "$@"; do
    if [[ "$arg" == "--full" ]]; then
        MODE_FLAG=""
    else
        EXTRA_ARGS+=("$arg")
    fi
done

CMD=(python3 "$SCRIPT_DIR/nx2_pc_server.py")
[[ -n "${FW_DIR:-}" ]]    && CMD+=(--fw-dir "$FW_DIR")
[[ -n "$MODE_FLAG" ]]     && CMD+=("$MODE_FLAG")
[[ -n "${PROD_KEYS:-}" ]] && CMD+=(--prod-keys "$PROD_KEYS")
[[ -n "${NX1_FW:-}" ]]    && CMD+=(--nx1-fw "$NX1_FW")
CMD+=("${EXTRA_ARGS[@]}")

echo "=== NX2 PC LAN Server (for Switch 2 nx2-exfat-installer [X]) ==="
echo "Firmware dir : ${FW_DIR:-<unset: pass --fw-dir>}"
echo "Mode         : ${MODE_FLAG:-full firmware}"
echo "Switch 1 keys: ${PROD_KEYS:-<unset: pass --prod-keys>}"
echo "Switch 1 FW  : ${NX1_FW:-<unset: pass --nx1-fw>}"
echo "Note: ensure UDP/TCP 55555 and TCP 55556 are allowed in your firewall."
echo ""

exec "${CMD[@]}"
