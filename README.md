# EON Connect

End-to-end encrypted local Wi-Fi / Hotspot Bridge companion suite (`eon-connect/1`: X25519 + ChaCha20-Poly1305) connecting **EON OS (EON-DE)** desktops with **Sailfish OS 5.x** smartphones.

## Structure
- `protocol/` — shared Rust protocol library (`eon-connect-proto`)
- `EON OS-client/` — desktop daemon (`eon-connect`) for EON-DE (Alpine Linux / musl)
- `Sailfish-client/` — Sailfish OS 5.2+ daemon + native Jolla System Settings (`Connectivity → Мій комп'ютер`) Silica QML plugin & RPM spec
- `rpm/` — built `harbour-eon-connect` RPM packages (`armv7hl`, `aarch64`)

## Build
- Desktop daemon (Alpine 3.25 musl): `./scripts/build-desktop.sh`
- Sailfish OS RPM: `./scripts/build-sailfish-rpm.sh armv7hl` (or `aarch64`)
