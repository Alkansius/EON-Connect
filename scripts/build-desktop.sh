#!/usr/bin/env bash
# Build the EON OS desktop daemon (`eon-connect`) inside the Alpine 3.25 musl container
# and install it into EON-DE/build/bin/eon-connect (if present) and ./build/eon-connect.
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
EON_DE_DIR="${EON_DE_DIR:-$(cd "${ROOT_DIR}/../EON-DE" 2>/dev/null && pwd || true)}"

if [ ! -f /etc/alpine-release ]; then
    [ -n "${EON_DE_DIR}" ] && [ -x "${EON_DE_DIR}/scripts/dev-shell.sh" ] \
        || { echo "[eon-connect] ERROR: EON-DE dev-shell.sh not found" >&2; exit 1; }
    exec "${EON_DE_DIR}/scripts/dev-shell.sh" /eon-connect/scripts/build-desktop.sh "$@"
fi

PROFILE="release"
CARGO_FLAGS=(--release)
if [ "${1:-}" = "--debug" ]; then
    PROFILE="debug"
    CARGO_FLAGS=()
fi

cd /eon-connect
cargo build -p eon-connect "${CARGO_FLAGS[@]}"

SRC_BIN="${CARGO_TARGET_DIR:-/eon-connect/target}/${PROFILE}/eon-connect"
mkdir -p /eon-connect/build
cp "${SRC_BIN}" /eon-connect/build/eon-connect.new
chmod 755 /eon-connect/build/eon-connect.new
mv -f /eon-connect/build/eon-connect.new /eon-connect/build/eon-connect
echo "[eon-connect] Built: /eon-connect/build/eon-connect"

if [ -d /workspace/build/bin ]; then
    cp "${SRC_BIN}" /workspace/build/bin/eon-connect.new
    chmod 755 /workspace/build/bin/eon-connect.new
    mv -f /workspace/build/bin/eon-connect.new /workspace/build/bin/eon-connect
    echo "[eon-connect] Synced -> /workspace/build/bin/eon-connect"
fi
