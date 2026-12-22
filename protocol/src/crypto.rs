//! Pure-Rust X25519 key agreement, deterministic 6-digit pairing PIN, and ChaCha20-Poly1305
//! authenticated framing (zero OpenSSL / C ABI dependencies — portable across Alpine musl & Sailfish OS).

use std::fs;
use std::io;
use std::path::Path;

use chacha20poly1305::aead::{Aead, KeyInit};
use chacha20poly1305::{ChaCha20Poly1305, Key, Nonce};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use x25519_dalek::{PublicKey, StaticSecret};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StoredIdentity {
    pub device_id: String,
    pub device_name: String,
    pub platform: String,
    pub secret_hex: String,
}

#[derive(Clone)]
pub struct DeviceIdentity {
    pub device_id: String,
    pub device_name: String,
    pub platform: String,
    secret_bytes: [u8; 32],
    public_bytes: [u8; 32],
}

impl DeviceIdentity {
    pub fn load_or_create(path: &Path, default_name: &str, platform: &str) -> io::Result<Self> {
        if let Ok(raw) = fs::read_to_string(path)
            && let Ok(stored) = serde_json::from_str::<StoredIdentity>(&raw)
            && let Some(secret_bytes) = hex_decode_32(&stored.secret_hex)
        {
            let secret = StaticSecret::from(secret_bytes);
            let public = PublicKey::from(&secret);
            return Ok(Self {
                device_id: stored.device_id,
                device_name: stored.device_name,
                platform: stored.platform,
                secret_bytes,
                public_bytes: public.to_bytes(),
            });
        }

        let mut secret_bytes = [0u8; 32];
        let mut id_bytes = [0u8; 16];
        getrandom::getrandom(&mut secret_bytes)
            .map_err(|e| io::Error::other(format!("getrandom failed: {e}")))?;
        getrandom::getrandom(&mut id_bytes)
            .map_err(|e| io::Error::other(format!("getrandom failed: {e}")))?;

        let secret = StaticSecret::from(secret_bytes);
        let public = PublicKey::from(&secret);
        let device_id = format!(
            "{}-{}-{}-{}",
            hex_encode(&id_bytes[0..4]),
            hex_encode(&id_bytes[4..6]),
            hex_encode(&id_bytes[6..8]),
            hex_encode(&id_bytes[8..14])
        );

        let stored = StoredIdentity {
            device_id: device_id.clone(),
            device_name: default_name.to_string(),
            platform: platform.to_string(),
            secret_hex: hex_encode(&secret_bytes),
        };
        if let Some(parent) = path.parent() {
            let _ = fs::create_dir_all(parent);
        }
        let json = serde_json::to_string_pretty(&stored).map_err(io::Error::other)?;
        fs::write(path, json)?;

        Ok(Self {
            device_id,
            device_name: stored.device_name,
            platform: stored.platform,
            secret_bytes,
            public_bytes: public.to_bytes(),
        })
    }

    pub fn public_bytes(&self) -> [u8; 32] {
        self.public_bytes
    }

    pub fn public_hex(&self) -> String {
        hex_encode(&self.public_bytes)
    }

    pub fn static_dh(&self, peer_public: &[u8; 32]) -> [u8; 32] {
        let secret = StaticSecret::from(self.secret_bytes);
        let peer = PublicKey::from(*peer_public);
        secret.diffie_hellman(&peer).to_bytes()
    }
}

pub struct EphemeralKeypair {
    secret: StaticSecret,
    public: PublicKey,
}

impl EphemeralKeypair {
    pub fn generate() -> io::Result<Self> {
        let mut bytes = [0u8; 32];
        getrandom::getrandom(&mut bytes)
            .map_err(|e| io::Error::other(format!("getrandom failed: {e}")))?;
        let secret = StaticSecret::from(bytes);
        let public = PublicKey::from(&secret);
        Ok(Self { secret, public })
    }

    pub fn public_hex(&self) -> String {
        hex_encode(self.public.as_bytes())
    }

    pub fn dh(&self, peer_ephemeral: &[u8; 32]) -> [u8; 32] {
        self.secret
            .diffie_hellman(&PublicKey::from(*peer_ephemeral))
            .to_bytes()
    }
}

/// Deterministic order-independent 6-digit pairing verification code derived from both static pubkeys.
pub fn pairing_pin(pub_a: &[u8; 32], pub_b: &[u8; 32]) -> String {
    let (first, second) = if pub_a <= pub_b {
        (pub_a, pub_b)
    } else {
        (pub_b, pub_a)
    };
    let mut h = Sha256::new();
    h.update(b"eon-connect/1:pairing-pin:");
    h.update(first);
    h.update(second);
    let digest = h.finalize();
    let num = u32::from_be_bytes([digest[0], digest[1], digest[2], digest[3]]) % 1_000_000;
    format!("{num:06}")
}

/// Derive directional ChaCha20-Poly1305 session keys `(tx_key, rx_key)` from static + ephemeral DH.
pub fn derive_session_keys(
    static_shared: &[u8; 32],
    ephemeral_shared: &[u8; 32],
    is_initiator: bool,
) -> ([u8; 32], [u8; 32]) {
    let derive = |label: &[u8]| -> [u8; 32] {
        let mut h = Sha256::new();
        h.update(b"eon-connect/1:session:");
        h.update(label);
        h.update(static_shared);
        h.update(ephemeral_shared);
        let d = h.finalize();
        let mut out = [0u8; 32];
        out.copy_from_slice(&d);
        out
    };
    let i2r = derive(b"initiator-to-responder");
    let r2i = derive(b"responder-to-initiator");
    if is_initiator {
        (i2r, r2i)
    } else {
        (r2i, i2r)
    }
}

pub struct SessionCipher {
    tx: ChaCha20Poly1305,
    rx: ChaCha20Poly1305,
    tx_seq: u64,
    rx_seq: u64,
}

impl SessionCipher {
    pub fn new(tx_key: [u8; 32], rx_key: [u8; 32]) -> Self {
        Self {
            tx: ChaCha20Poly1305::new(Key::from_slice(&tx_key)),
            rx: ChaCha20Poly1305::new(Key::from_slice(&rx_key)),
            tx_seq: 1,
            rx_seq: 1,
        }
    }

    pub fn encrypt(&mut self, plaintext: &[u8]) -> io::Result<Vec<u8>> {
        let nonce_bytes = seq_nonce(self.tx_seq);
        self.tx_seq = self
            .tx_seq
            .checked_add(1)
            .ok_or_else(|| io::Error::other("tx nonce exhausted"))?;
        self.tx
            .encrypt(Nonce::from_slice(&nonce_bytes), plaintext)
            .map_err(|_| io::Error::other("aead encrypt failed"))
    }

    pub fn decrypt(&mut self, ciphertext: &[u8]) -> io::Result<Vec<u8>> {
        let nonce_bytes = seq_nonce(self.rx_seq);
        self.rx_seq = self
            .rx_seq
            .checked_add(1)
            .ok_or_else(|| io::Error::other("rx nonce exhausted"))?;
        self.rx
            .decrypt(Nonce::from_slice(&nonce_bytes), ciphertext)
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "aead decrypt failed"))
    }
}

fn seq_nonce(seq: u64) -> [u8; 12] {
    let mut n = [0u8; 12];
    n[4..12].copy_from_slice(&seq.to_be_bytes());
    n
}

pub fn sha256_hex(data: &[u8]) -> String {
    let mut h = Sha256::new();
    h.update(data);
    hex_encode(&h.finalize())
}

pub fn hex_encode(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

pub fn hex_decode_32(hex: &str) -> Option<[u8; 32]> {
    let s = hex.trim();
    if s.len() != 64 {
        return None;
    }
    let mut out = [0u8; 32];
    for (i, slot) in out.iter_mut().enumerate() {
        *slot = u8::from_str_radix(&s[i * 2..i * 2 + 2], 16).ok()?;
    }
    Some(out)
}

pub fn base64_encode(input: &[u8]) -> String {
    const T: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    for chunk in input.chunks(3) {
        let b0 = chunk[0] as u32;
        let b1 = chunk.get(1).copied().unwrap_or(0) as u32;
        let b2 = chunk.get(2).copied().unwrap_or(0) as u32;
        let v = (b0 << 16) | (b1 << 8) | b2;
        out.push(T[((v >> 18) & 63) as usize] as char);
        out.push(T[((v >> 12) & 63) as usize] as char);
        if chunk.len() > 1 {
            out.push(T[((v >> 6) & 63) as usize] as char);
        } else {
            out.push('=');
        }
        if chunk.len() > 2 {
            out.push(T[(v & 63) as usize] as char);
        } else {
            out.push('=');
        }
    }
    out
}

pub fn base64_decode(input: &str) -> Option<Vec<u8>> {
    fn val(b: u8) -> Option<u32> {
        match b {
            b'A'..=b'Z' => Some((b - b'A') as u32),
            b'a'..=b'z' => Some((b - b'a' + 26) as u32),
            b'0'..=b'9' => Some((b - b'0' + 52) as u32),
            b'+' => Some(62),
            b'/' => Some(63),
            _ => None,
        }
    }
    let bytes: Vec<u8> = input
        .bytes()
        .filter(|b| !b.is_ascii_whitespace())
        .collect();
    if bytes.len() % 4 != 0 {
        return None;
    }
    let mut out = Vec::with_capacity((bytes.len() / 4) * 3);
    for chunk in bytes.chunks_exact(4) {
        let c0 = val(chunk[0])?;
        let c1 = val(chunk[1])?;
        let pad1 = chunk[2] == b'=';
        let pad2 = chunk[3] == b'=';
        let c2 = if pad1 { 0 } else { val(chunk[2])? };
        let c3 = if pad2 { 0 } else { val(chunk[3])? };
        let v = (c0 << 18) | (c1 << 12) | (c2 << 6) | c3;
        out.push(((v >> 16) & 0xff) as u8);
        if !pad1 {
            out.push(((v >> 8) & 0xff) as u8);
        }
        if !pad2 {
            out.push((v & 0xff) as u8);
        }
    }
    Some(out)
}
