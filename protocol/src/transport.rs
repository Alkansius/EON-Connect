//! Length-prefixed TCP framing + X25519 handshake + ChaCha20-Poly1305 encrypted transport.

use std::collections::HashSet;
use std::fs;
use std::io::{self, Read, Write};
use std::net::{Ipv4Addr, SocketAddr, TcpStream, UdpSocket};
use std::time::Duration;

use crate::crypto::{
    DeviceIdentity, EphemeralKeypair, SessionCipher, derive_session_keys, hex_decode_32,
    pairing_pin,
};
use crate::packet::{DiscoveryBeacon, Handshake, Packet};
use crate::{MAX_FRAME_BYTES, PROTOCOL_VERSION};

pub struct PeerSessionInfo {
    pub device_id: String,
    pub device_name: String,
    pub platform: String,
    pub pubkey_hex: String,
    pub pin: String,
    pub peer_addr: SocketAddr,
}

pub struct EncryptedConnection {
    stream: TcpStream,
    cipher: SessionCipher,
    pub peer: PeerSessionInfo,
}

impl EncryptedConnection {
    pub fn connect(
        addr: SocketAddr,
        identity: &DeviceIdentity,
        timeout: Duration,
    ) -> io::Result<Self> {
        let stream = TcpStream::connect_timeout(&addr, timeout)?;
        Self::handshake(stream, addr, identity, true)
    }

    pub fn accept(
        stream: TcpStream,
        peer_addr: SocketAddr,
        identity: &DeviceIdentity,
    ) -> io::Result<Self> {
        Self::handshake(stream, peer_addr, identity, false)
    }

    fn handshake(
        mut stream: TcpStream,
        peer_addr: SocketAddr,
        identity: &DeviceIdentity,
        is_initiator: bool,
    ) -> io::Result<Self> {
        let _ = stream.set_nodelay(true);
        let _ = stream.set_read_timeout(Some(Duration::from_secs(10)));
        let _ = stream.set_write_timeout(Some(Duration::from_secs(10)));

        let eph = EphemeralKeypair::generate()?;
        let my_hs = Handshake {
            proto: PROTOCOL_VERSION.to_string(),
            device_id: identity.device_id.clone(),
            device_name: identity.device_name.clone(),
            platform: identity.platform.clone(),
            static_pubkey_hex: identity.public_hex(),
            ephemeral_pubkey_hex: eph.public_hex(),
        };
        let my_bytes = serde_json::to_vec(&my_hs).map_err(io::Error::other)?;

        let peer_bytes = if is_initiator {
            write_raw_frame(&mut stream, &my_bytes)?;
            read_raw_frame(&mut stream)?
        } else {
            let b = read_raw_frame(&mut stream)?;
            write_raw_frame(&mut stream, &my_bytes)?;
            b
        };

        let peer_hs: Handshake = serde_json::from_slice(&peer_bytes)
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
        if peer_hs.proto != PROTOCOL_VERSION {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("unsupported protocol: {}", peer_hs.proto),
            ));
        }

        let peer_static = hex_decode_32(&peer_hs.static_pubkey_hex)
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "invalid static pubkey"))?;
        let peer_eph = hex_decode_32(&peer_hs.ephemeral_pubkey_hex)
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "invalid ephemeral pubkey"))?;

        let static_shared = identity.static_dh(&peer_static);
        let eph_shared = eph.dh(&peer_eph);
        let (tx_key, rx_key) = derive_session_keys(&static_shared, &eph_shared, is_initiator);
        let pin = pairing_pin(&identity.public_bytes(), &peer_static);

        let _ = stream.set_read_timeout(Some(Duration::from_secs(60)));
        let _ = stream.set_write_timeout(Some(Duration::from_secs(15)));

        Ok(Self {
            stream,
            cipher: SessionCipher::new(tx_key, rx_key),
            peer: PeerSessionInfo {
                device_id: peer_hs.device_id,
                device_name: peer_hs.device_name,
                platform: peer_hs.platform,
                pubkey_hex: peer_hs.static_pubkey_hex,
                pin,
                peer_addr,
            },
        })
    }

    pub fn set_read_timeout(&self, timeout: Option<Duration>) -> io::Result<()> {
        self.stream.set_read_timeout(timeout)
    }

    pub fn send(&mut self, packet: &Packet) -> io::Result<()> {
        let plain = serde_json::to_vec(packet).map_err(io::Error::other)?;
        let ct = self.cipher.encrypt(&plain)?;
        write_raw_frame(&mut self.stream, &ct)
    }

    pub fn recv(&mut self) -> io::Result<Packet> {
        let ct = read_raw_frame(&mut self.stream)?;
        let plain = self.cipher.decrypt(&ct)?;
        serde_json::from_slice(&plain).map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))
    }
}

fn is_local_bridge_iface(iface: &str) -> bool {
    iface == "tether"
        || iface.starts_with("ap")
        || iface.starts_with("softap")
        || iface.starts_with("rndis")
        || iface.starts_with("usb")
        || iface.starts_with("wlan")
        || iface.starts_with("wlp")
        || iface.starts_with("eth")
        || iface.starts_with("en")
        || iface.starts_with("br")
}

fn parse_proc_ipv4_hex(hex: &str) -> Option<Ipv4Addr> {
    let val = u32::from_str_radix(hex.trim(), 16).ok()?;
    let b = val.to_le_bytes();
    Some(Ipv4Addr::new(b[0], b[1], b[2], b[3]))
}

/// Collects directed subnet broadcasts, default gateways (crucial when laptop is on phone's
/// Sailfish Wi-Fi hotspot), and active ARP neighbors (crucial when Sailfish phone hosts a
/// `tether` hotspot while cellular data is its default route).
pub fn discovery_target_ips() -> Vec<Ipv4Addr> {
    let mut targets: HashSet<Ipv4Addr> = HashSet::new();
    targets.insert(Ipv4Addr::BROADCAST);

    // 1. Parse /proc/net/route for local subnet broadcasts & default gateways
    if let Ok(route_txt) = fs::read_to_string("/proc/net/route") {
        for line in route_txt.lines().skip(1) {
            let cols: Vec<&str> = line.split_whitespace().collect();
            if cols.len() < 8 {
                continue;
            }
            let iface = cols[0];
            if iface == "lo" {
                continue;
            }
            let Some(dest) = parse_proc_ipv4_hex(cols[1]) else {
                continue;
            };
            let Some(gw) = parse_proc_ipv4_hex(cols[2]) else {
                continue;
            };
            let Some(mask) = parse_proc_ipv4_hex(cols[7]) else {
                continue;
            };

            // Default gateway on Wi-Fi / USB tether -> when laptop connects to phone hotspot,
            // the gateway IP (e.g. 172.28.172.1) IS the Sailfish phone!
            if dest.is_unspecified() && !gw.is_unspecified() && is_local_bridge_iface(iface) {
                targets.insert(gw);
            }

            // Local directly-connected subnet route -> compute directed subnet broadcast
            let mask_u32 = u32::from(mask);
            if gw.is_unspecified()
                && !dest.is_unspecified()
                && mask_u32 != 0
                && mask_u32 != u32::MAX
                && is_local_bridge_iface(iface)
            {
                let bcast = Ipv4Addr::from(u32::from(dest) | !mask_u32);
                if !bcast.is_loopback() && !bcast.is_unspecified() {
                    targets.insert(bcast);
                }
            }
        }
    }

    // 2. Parse /proc/net/arp for live peers on hotspot (`tether`), Wi-Fi, or USB (`rndis0`)
    if let Ok(arp_txt) = fs::read_to_string("/proc/net/arp") {
        for line in arp_txt.lines().skip(1) {
            let cols: Vec<&str> = line.split_whitespace().collect();
            if cols.len() < 6 {
                continue;
            }
            let ip_s = cols[0];
            let flags = cols[2];
            let iface = cols[5];
            if flags == "0x0" || !is_local_bridge_iface(iface) {
                continue;
            }
            if let Ok(ip) = ip_s.parse::<Ipv4Addr>()
                && !ip.is_loopback()
                && !ip.is_unspecified()
            {
                targets.insert(ip);
            }
        }
    }

    targets.into_iter().collect()
}

/// Detects if this host is currently serving a local hotspot or USB bridge interface
/// (e.g., Sailfish OS `tether` at `172.28.172.1` or `rndis0` at `192.168.2.15`).
pub fn detect_local_bridge() -> Option<(String, String)> {
    let route_txt = fs::read_to_string("/proc/net/route").ok()?;
    for line in route_txt.lines().skip(1) {
        let cols: Vec<&str> = line.split_whitespace().collect();
        if cols.len() < 8 {
            continue;
        }
        let iface = cols[0];
        let is_hotspot = iface == "tether" || iface.starts_with("ap") || iface.starts_with("softap");
        let is_usb = iface.starts_with("rndis") || iface.starts_with("usb");
        if !is_hotspot && !is_usb {
            continue;
        }
        let Some(dest) = parse_proc_ipv4_hex(cols[1]) else {
            continue;
        };
        let Some(mask) = parse_proc_ipv4_hex(cols[7]) else {
            continue;
        };
        if dest.is_unspecified() || u32::from(mask) == 0 {
            continue;
        }
        // Standard ConnMan tether IP is network + 1 (e.g. 172.28.172.0 -> 172.28.172.1);
        // refine with `ip -4 -o addr show dev <iface>` if available.
        let mut ip_str = Ipv4Addr::from(u32::from(dest) | 1).to_string();
        if let Ok(out) = std::process::Command::new("ip")
            .args(["-4", "-o", "addr", "show", "dev", iface])
            .output()
        {
            let text = String::from_utf8_lossy(&out.stdout);
            for tok in text.split_whitespace() {
                if let Some((ip_part, _prefix)) = tok.split_once('/')
                    && ip_part.parse::<Ipv4Addr>().is_ok()
                {
                    ip_str = ip_part.to_string();
                    break;
                }
            }
        }
        let label = if is_hotspot {
            "Wi-Fi Hotspot".to_string()
        } else {
            "USB Bridge".to_string()
        };
        return Some((label, ip_str));
    }
    None
}

pub fn broadcast_beacon(identity: &DeviceIdentity, tcp_port: u16, discovery_port: u16) {
    let beacon = DiscoveryBeacon {
        proto: PROTOCOL_VERSION.to_string(),
        device_id: identity.device_id.clone(),
        device_name: identity.device_name.clone(),
        platform: identity.platform.clone(),
        tcp_port,
        pubkey_hex: identity.public_hex(),
    };
    let Ok(payload) = serde_json::to_vec(&beacon) else {
        return;
    };
    if let Ok(sock) = UdpSocket::bind("0.0.0.0:0") {
        let _ = sock.set_broadcast(true);
        for target in discovery_target_ips() {
            let _ = sock.send_to(&payload, (target, discovery_port));
        }
    }
}

fn write_raw_frame(stream: &mut TcpStream, data: &[u8]) -> io::Result<()> {
    if data.len() > MAX_FRAME_BYTES {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, "frame too large"));
    }
    let len = (data.len() as u32).to_be_bytes();
    stream.write_all(&len)?;
    stream.write_all(data)?;
    stream.flush()
}

fn read_raw_frame(stream: &mut TcpStream) -> io::Result<Vec<u8>> {
    // Wait for the first byte using the caller's poll timeout so idle timeouts consume 0 bytes.
    let mut len_buf = [0u8; 4];
    stream.read_exact(&mut len_buf[..1])?;

    let prev_timeout = stream.read_timeout().ok().flatten();
    let _ = stream.set_read_timeout(Some(Duration::from_secs(15)));

    let res = (|| -> io::Result<Vec<u8>> {
        stream.read_exact(&mut len_buf[1..4])?;
        let len = u32::from_be_bytes(len_buf) as usize;
        if len == 0 || len > MAX_FRAME_BYTES {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("invalid frame length: {len}"),
            ));
        }
        let mut buf = vec![0u8; len];
        stream.read_exact(&mut buf)?;
        Ok(buf)
    })();

    let _ = stream.set_read_timeout(prev_timeout);
    res
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::TcpListener;
    use std::thread;

    #[test]
    fn encrypted_roundtrip_and_matching_pin() {
        let dir = std::env::temp_dir().join("eon-connect-proto-test");
        let _ = std::fs::remove_dir_all(&dir);
        let pc = DeviceIdentity::load_or_create(&dir.join("pc.json"), "EON-PC", "eon-de").unwrap();
        let phone =
            DeviceIdentity::load_or_create(&dir.join("phone.json"), "Xperia-SFOS", "sailfish")
                .unwrap();

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();

        let phone_id = phone.clone();
        let srv = thread::spawn(move || {
            let (stream, peer_addr) = listener.accept().unwrap();
            let mut conn = EncryptedConnection::accept(stream, peer_addr, &phone_id).unwrap();
            let pkt = conn.recv().unwrap();
            match pkt {
                Packet::Notification { title, .. } => assert_eq!(title, "Hello from Sailfish"),
                other => panic!("unexpected packet: {other:?}"),
            }
            conn.send(&Packet::Ping {
                message: Some("pong".to_string()),
            })
            .unwrap();
            conn.peer.pin
        });

        let mut client =
            EncryptedConnection::connect(addr, &pc, Duration::from_secs(3)).unwrap();
        client
            .send(&Packet::Notification {
                id: "n1".into(),
                app: "Messages".into(),
                title: "Hello from Sailfish".into(),
                body: "Testing encrypted EON Connect!".into(),
                timestamp: 123456,
                avatar_b64: None,
            })
            .unwrap();
        match client.recv().unwrap() {
            Packet::Ping { message } => assert_eq!(message.as_deref(), Some("pong")),
            other => panic!("unexpected reply: {other:?}"),
        }

        let srv_pin = srv.join().unwrap();
        assert_eq!(client.peer.pin, srv_pin);
        assert_eq!(srv_pin.len(), 6);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn large_contacts_sync_survives_short_poll_timeout() {
        use crate::packet::ContactEntry;

        let dir = std::env::temp_dir().join("eon-connect-proto-large-test");
        let _ = std::fs::remove_dir_all(&dir);
        let pc = DeviceIdentity::load_or_create(&dir.join("pc.json"), "EON-PC", "eon-de").unwrap();
        let phone =
            DeviceIdentity::load_or_create(&dir.join("phone.json"), "Xperia-SFOS", "sailfish")
                .unwrap();

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();

        let avatar_chunk = "A".repeat(40_000);
        let contacts: Vec<ContactEntry> = (0..32)
            .map(|i| ContactEntry {
                name: format!("Contact {i}"),
                number: format!("+38050123{:04}", i),
                avatar_b64: Some(avatar_chunk.clone()),
            })
            .collect();
        let expected_len = contacts.len();

        let phone_id = phone.clone();
        let srv = thread::spawn(move || {
            let (stream, peer_addr) = listener.accept().unwrap();
            let mut conn = EncryptedConnection::accept(stream, peer_addr, &phone_id).unwrap();
            conn.set_read_timeout(Some(Duration::from_millis(20))).unwrap();
            // Simulate an idle timeout before the frame starts, consuming 0 bytes.
            let idle_err = conn.recv().unwrap_err();
            assert!(
                idle_err.kind() == io::ErrorKind::WouldBlock
                    || idle_err.kind() == io::ErrorKind::TimedOut
            );
            // Wait until sender begins writing a trickled >1.2 MB frame.
            let deadline = std::time::Instant::now() + Duration::from_secs(5);
            loop {
                match conn.recv() {
                    Ok(Packet::ContactsSync { contacts }) => return contacts.len(),
                    Ok(other) => panic!("unexpected packet: {other:?}"),
                    Err(e)
                        if (e.kind() == io::ErrorKind::WouldBlock
                            || e.kind() == io::ErrorKind::TimedOut)
                            && std::time::Instant::now() < deadline =>
                    {
                        continue;
                    }
                    Err(e) => panic!("recv failed mid-frame: {e}"),
                }
            }
        });

        let mut client =
            EncryptedConnection::connect(addr, &pc, Duration::from_secs(3)).unwrap();
        let pkt = Packet::ContactsSync { contacts };
        let plain = serde_json::to_vec(&pkt).unwrap();
        let ct = client.cipher.encrypt(&plain).unwrap();
        assert!(ct.len() > 1_200_000);
        let len_bytes = (ct.len() as u32).to_be_bytes();
        // Trickle length header and body across intervals longer than the receiver's 20ms timeout.
        thread::sleep(Duration::from_millis(45));
        client.stream.write_all(&len_bytes[..2]).unwrap();
        client.stream.flush().unwrap();
        thread::sleep(Duration::from_millis(50));
        client.stream.write_all(&len_bytes[2..]).unwrap();
        for chunk in ct.chunks(256 * 1024) {
            thread::sleep(Duration::from_millis(45));
            client.stream.write_all(chunk).unwrap();
            client.stream.flush().unwrap();
        }

        assert_eq!(srv.join().unwrap(), expected_len);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
