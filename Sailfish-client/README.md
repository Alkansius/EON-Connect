# EON Connect for Sailfish OS (`harbour-eon-connect`)

Native Sailfish OS client for **EON-DE** using the custom **`eon-connect/1`** local Wi-Fi protocol (UDP LAN discovery + X25519 ECDH + ChaCha20-Poly1305 AEAD, zero cloud servers, zero OpenSSL ABI dependencies).

## Features
- **Encrypted Pairing**: 6-digit visual PIN verification between Sailfish OS and **EON-DE Settings → My Phone**.
- **Live Notification Sync**: watches Sailfish OS Lipstick D-Bus notifications and mirrors them directly into **EON Control Center → Notifications**.
- **Wireless File Manager Integration**: advertises Sailfish OS SFTP (`/home/defaultuser`) so **EON-DE Files (Nautilus)** mounts phone storage over Wi-Fi in one click.
- **Media & Volume Remote**: controls **EON Music** (MPRIS2) and system volume (triggering the animated pink dock ring).
- **Shared Clipboard, File Transfer & Find My Phone**.

## Building the Sailfish OS RPM
```bash
# Add Rust musl cross-target once (for 64-bit Sailfish OS devices like Xperia 10 II/III/IV/V):
rustup target add aarch64-unknown-linux-musl

# Build the installable RPM package:
./scripts/build-sailfish-rpm.sh aarch64
```

## Installing on Sailfish OS
Copy `build/sailfish-rpm/harbour-eon-connect-0.1.0-1.aarch64.rpm` to your phone and install:
```bash
devel-su pkcon install-local harbour-eon-connect-0.1.0-1.aarch64.rpm
```
Ensure **Developer Mode → Remote connection (SSH)** is enabled on Sailfish OS if you want wireless **Browse Files** (SFTP) in Nautilus.
