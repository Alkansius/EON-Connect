//! Shared `eon-connect/1` protocol, pure-Rust X25519 + ChaCha20-Poly1305 authenticated
//! transport, UDP LAN discovery, and persistent peer store for EON-DE and Sailfish OS.

pub mod crypto;
pub mod packet;
pub mod store;
pub mod transport;

pub const PROTOCOL_VERSION: &str = "eon-connect/1";
pub const DEFAULT_DISCOVERY_PORT: u16 = 17170;
pub const DEFAULT_TCP_PORT: u16 = 17171;
pub const MAX_FRAME_BYTES: usize = 12 * 1024 * 1024;
