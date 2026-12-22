#!/usr/bin/env bash
# Build an installable Sailfish OS 5.x RPM (`harbour-eon-connect`) for aarch64, armv7hl, or x86_64.
set -euo pipefail

ARCH="${1:-armv7hl}"
case "$ARCH" in
    aarch64) RUST_TARGET="aarch64-unknown-linux-musl" ;;
    armv7hl) RUST_TARGET="armv7-unknown-linux-musleabihf" ;;
    x86_64)  RUST_TARGET="x86_64-unknown-linux-musl" ;;
    *) echo "Usage: $0 [armv7hl|aarch64|x86_64]" >&2; exit 1 ;;
esac

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
PKG_DIR="${ROOT_DIR}/Sailfish-client"
OUT_DIR="${ROOT_DIR}/rpm"
STAGE_DIR="$(mktemp -d)"
trap 'rm -rf "${STAGE_DIR}"' EXIT

echo "[eon-connect] Building eon-connect-sailfish for ${RUST_TARGET}..."
cargo build --release --manifest-path "${PKG_DIR}/daemon/Cargo.toml" --target "${RUST_TARGET}"
BIN_PATH="${CARGO_TARGET_DIR:-${PKG_DIR}/daemon/target}/${RUST_TARGET}/release/eon-connect-sailfish"

mkdir -p "${STAGE_DIR}"/{SOURCES,SPECS,BUILD,RPMS,SRPMS} "${OUT_DIR}"
cp "${BIN_PATH}" "${STAGE_DIR}/SOURCES/eon-connect-sailfish"
cp -a "${PKG_DIR}/qml" "${PKG_DIR}/icons" "${PKG_DIR}/systemd" "${PKG_DIR}/settings" "${STAGE_DIR}/SOURCES/"
cp "${PKG_DIR}/rpm/harbour-eon-connect.spec" "${STAGE_DIR}/SPECS/"

rpmbuild -bb \
    --target "${ARCH}" \
    --define "_topdir ${STAGE_DIR}" \
    --define "_userunitdir /usr/lib/systemd/user" \
    --define "__os_install_post %{nil}" \
    --define "debug_package %{nil}" \
    "${STAGE_DIR}/SPECS/harbour-eon-connect.spec"

cp "${STAGE_DIR}/RPMS/${ARCH}/"*.rpm "${OUT_DIR}/"
echo "[eon-connect] Built Sailfish OS RPM -> $(ls "${OUT_DIR}/"*.rpm)"
