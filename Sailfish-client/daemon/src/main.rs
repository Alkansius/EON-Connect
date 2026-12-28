//! EON Connect mobile daemon for Sailfish OS (`eon-connect-sailfish`).
//! Shares the exact `eon-connect/1` X25519 + ChaCha20-Poly1305 protocol with EON-DE,
//! forwards Sailfish OS Lipstick D-Bus notifications, reports battery/SFTP status,
//! and exposes a localhost JSON API (127.0.0.1:17172) for the native Silica QML UI.

use std::collections::HashMap;
use std::fs::{self, File};
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream, UdpSocket};
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::mpsc::{self, Receiver, Sender};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use eon_connect_proto::crypto::{DeviceIdentity, base64_decode, base64_encode, sha256_hex};
use eon_connect_proto::packet::{
    CallAction, CallHistoryEntry, CallState, ContactEntry, DiscoveryBeacon, Packet,
};
use eon_connect_proto::store::{PeerRecord, PeerStore};
use eon_connect_proto::transport::{
    EncryptedConnection, broadcast_beacon, detect_local_bridge,
};
use eon_connect_proto::{DEFAULT_DISCOVERY_PORT, DEFAULT_TCP_PORT, PROTOCOL_VERSION};
use serde::{Deserialize, Serialize};

const LOCAL_UI_PORT: u16 = 17172;

#[derive(Debug, Clone, Serialize, Deserialize)]
struct PcDeviceView {
    device_id: String,
    device_name: String,
    platform: String,
    ip: String,
    tcp_port: u16,
    pubkey_hex: String,
    paired: bool,
    connected: bool,
    pending_pair: bool,
    pin: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct ActiveCallInfo {
    call_id: String,
    state: CallState,
    number: String,
    contact_name: Option<String>,
    audio_on_laptop: bool,
    #[serde(default)]
    avatar_b64: Option<String>,
}

#[derive(Debug, Clone, Default, Serialize)]
struct HotspotState {
    enabled: bool,
    ssid: String,
    passphrase: String,
    bridge_ip: Option<String>,
    bridge_kind: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
struct UiState {
    device_id: String,
    device_name: String,
    sftp_enabled: bool,
    sftp_user: String,
    battery_pct: Option<u8>,
    charging: bool,
    last_clipboard: String,
    active_call: Option<ActiveCallInfo>,
    hotspot_enabled: bool,
    hotspot_ssid: String,
    hotspot_passphrase: String,
    bridge_ip: Option<String>,
    bridge_kind: Option<String>,
    devices: Vec<PcDeviceView>,
}

struct MobileState {
    identity: DeviceIdentity,
    store: PeerStore,
    tcp_port: u16,
    discovery_port: u16,
    sftp_enabled: bool,
    sftp_user: String,
    last_clipboard: String,
    active_call: Option<ActiveCallInfo>,
    pending_dial_on_laptop: bool,
    devices: HashMap<String, PcDeviceView>,
    sessions: HashMap<String, Sender<Packet>>,
    pending_pair_replies: HashMap<String, Sender<bool>>,
}

impl MobileState {
    fn ui_state(&self) -> UiState {
        let (battery_pct, charging) = read_battery();
        let hs = read_sailfish_hotspot();
        let mut devices: Vec<PcDeviceView> = self.devices.values().cloned().collect();
        devices.sort_by(|a, b| {
            b.connected
                .cmp(&a.connected)
                .then(b.paired.cmp(&a.paired))
                .then(a.device_name.to_lowercase().cmp(&b.device_name.to_lowercase()))
        });
        UiState {
            device_id: self.identity.device_id.clone(),
            device_name: self.identity.device_name.clone(),
            sftp_enabled: self.sftp_enabled,
            sftp_user: self.sftp_user.clone(),
            battery_pct,
            charging,
            last_clipboard: self.last_clipboard.clone(),
            active_call: self.active_call.clone(),
            hotspot_enabled: hs.enabled,
            hotspot_ssid: hs.ssid,
            hotspot_passphrase: hs.passphrase,
            bridge_ip: hs.bridge_ip,
            bridge_kind: hs.bridge_kind,
            devices,
        }
    }

    fn broadcast_to_paired(&self, pkt: Packet) {
        for tx in self.sessions.values() {
            let _ = tx.send(pkt.clone());
        }
    }
}

fn config_dir() -> PathBuf {
    if let Ok(cfg) = std::env::var("XDG_CONFIG_HOME")
        && !cfg.trim().is_empty()
    {
        return PathBuf::from(cfg).join("harbour-eon-connect");
    }
    let home = std::env::var("HOME").unwrap_or_else(|_| "/home/defaultuser".to_string());
    PathBuf::from(home).join(".config").join("harbour-eon-connect")
}

fn downloads_dir() -> PathBuf {
    let home = std::env::var("HOME").unwrap_or_else(|_| "/home/defaultuser".to_string());
    let dl = PathBuf::from(home).join("Downloads");
    let _ = fs::create_dir_all(&dl);
    dl
}

fn phone_name() -> String {
    if let Ok(name) = std::env::var("EON_MOBILE_NAME")
        && !name.trim().is_empty()
    {
        return name;
    }
    if let Ok(hw) = fs::read_to_string("/etc/hw-release") {
        for line in hw.lines() {
            if let Some(val) = line.strip_prefix("NAME=") {
                let clean = val.trim().trim_matches('"').trim_matches('\'').trim();
                if !clean.is_empty() {
                    return clean.to_string();
                }
            }
        }
    }
    fs::read_to_string("/etc/hostname")
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty() && !s.eq_ignore_ascii_case("localhost"))
        .unwrap_or_else(|| "Sailfish OS".to_string())
}

fn current_username() -> String {
    std::env::var("USER")
        .ok()
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "defaultuser".to_string())
}

fn now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn read_battery() -> (Option<u8>, bool) {
    let Ok(entries) = fs::read_dir("/sys/class/power_supply") else {
        return (None, false);
    };
    for entry in entries.flatten() {
        let p = entry.path();
        let is_bat = fs::read_to_string(p.join("type"))
            .map(|s| s.trim() == "Battery")
            .unwrap_or(false);
        if !is_bat {
            continue;
        }
        let pct = fs::read_to_string(p.join("capacity"))
            .ok()
            .and_then(|s| s.trim().parse::<u8>().ok())
            .map(|v| v.min(100));
        let charging = fs::read_to_string(p.join("status"))
            .map(|s| matches!(s.trim(), "Charging" | "Full"))
            .unwrap_or(false);
        if pct.is_some() {
            return (pct, charging);
        }
    }
    (None, false)
}

fn trigger_sailfish_notification(summary: &str, body: &str) {
    let _ = Command::new("notificationtool")
        .args(["-o", "add", "--application=EON Connect", summary, body])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn();
}

fn trigger_find_my_phone_ring() {
    trigger_sailfish_notification("Find My Phone", "EON-DE is ringing your phone");
    let _ = Command::new("paplay")
        .arg("/usr/share/sounds/jolla-ringtones/stereo/jolla-ringtone.wav")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn();
}

fn install_authorized_ssh_key(pubkey: &str) -> bool {
    let clean = pubkey.trim();
    if clean.is_empty()
        || clean.contains('\n')
        || clean.contains('\r')
        || !(clean.starts_with("ssh-ed25519 ")
            || clean.starts_with("ssh-rsa ")
            || clean.starts_with("ecdsa-sha2-"))
    {
        return false;
    }
    let home = std::env::var("HOME").unwrap_or_else(|_| "/home/defaultuser".to_string());
    let ssh_dir = PathBuf::from(&home).join(".ssh");
    if fs::create_dir_all(&ssh_dir).is_err() {
        return false;
    }
    let _ = fs::set_permissions(&ssh_dir, fs::Permissions::from_mode(0o700));

    let ak_path = ssh_dir.join("authorized_keys");
    let existing = fs::read_to_string(&ak_path).unwrap_or_default();
    if !existing.lines().any(|l| l.trim() == clean) {
        let mut content = existing;
        if !content.is_empty() && !content.ends_with('\n') {
            content.push('\n');
        }
        content.push_str(clean);
        content.push('\n');
        if fs::write(&ak_path, content).is_err() {
            return false;
        }
    }
    let _ = fs::set_permissions(&ak_path, fs::Permissions::from_mode(0o600));
    true
}

/// Read native Sailfish OS ConnMan Wi-Fi tethering (Hotspot Bridge) state & credentials.
fn read_sailfish_hotspot() -> HotspotState {
    let mut hs = HotspotState::default();
    if let Some((kind, ip)) = detect_local_bridge() {
        hs.bridge_kind = Some(kind);
        hs.bridge_ip = Some(ip);
    }
    let Ok(out) = Command::new("dbus-send")
        .args([
            "--system",
            "--print-reply",
            "--dest=net.connman",
            "/net/connman/technology/wifi",
            "net.connman.Technology.GetProperties",
        ])
        .stdin(Stdio::null())
        .stderr(Stdio::null())
        .output()
    else {
        return hs;
    };
    let text = String::from_utf8_lossy(&out.stdout);
    let mut pending_key: Option<&str> = None;
    for raw_line in text.lines() {
        let line = raw_line.trim();
        if let Some(rest) = line.strip_prefix("string \"")
            && let Some(val) = rest.strip_suffix('"')
        {
            if pending_key.is_none()
                && matches!(val, "Tethering" | "TetheringIdentifier" | "TetheringPassphrase")
            {
                pending_key = Some(match val {
                    "Tethering" => "Tethering",
                    "TetheringIdentifier" => "TetheringIdentifier",
                    _ => "TetheringPassphrase",
                });
                continue;
            }
        }
        if let Some(key) = pending_key {
            if key == "Tethering" {
                if line.contains("boolean true") {
                    hs.enabled = true;
                    pending_key = None;
                } else if line.contains("boolean false") {
                    hs.enabled = false;
                    pending_key = None;
                }
            } else if let Some(pos) = line.find("string \"") {
                let tail = &line[pos + 8..];
                if let Some(end) = tail.rfind('"') {
                    let val = tail[..end].to_string();
                    if key == "TetheringIdentifier" {
                        hs.ssid = val;
                    } else if key == "TetheringPassphrase" {
                        hs.passphrase = val;
                    }
                    pending_key = None;
                }
            }
        }
    }
    hs
}

/// Enable or disable Sailfish OS ConnMan Wi-Fi Hotspot so the laptop can connect directly
/// to the phone outside of Wi-Fi range and share internet + encrypted EON Connect sync.
fn set_sailfish_hotspot(enable: bool) -> bool {
    let cur = read_sailfish_hotspot();
    if enable {
        if cur.ssid.trim().is_empty() {
            let default_ssid = format!("EON-{}", phone_name().replace(' ', "-"));
            let _ = Command::new("dbus-send")
                .args([
                    "--system",
                    "--print-reply",
                    "--dest=net.connman",
                    "/net/connman/technology/wifi",
                    "net.connman.Technology.SetProperty",
                    "string:TetheringIdentifier",
                    &format!("variant:string:{default_ssid}"),
                ])
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .status();
        }
        if cur.passphrase.trim().len() < 8 {
            let _ = Command::new("dbus-send")
                .args([
                    "--system",
                    "--print-reply",
                    "--dest=net.connman",
                    "/net/connman/technology/wifi",
                    "net.connman.Technology.SetProperty",
                    "string:TetheringPassphrase",
                    "variant:string:eonconnect2026",
                ])
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .status();
        }
    }
    Command::new("dbus-send")
        .args([
            "--system",
            "--print-reply",
            "--dest=net.connman",
            "/net/connman/technology/wifi",
            "net.connman.Technology.SetProperty",
            "string:Tethering",
            if enable {
                "variant:boolean:true"
            } else {
                "variant:boolean:false"
            },
        ])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .map(|s| s.success())
        .unwrap_or(false)
}

fn send_status_and_sftp(state: &Arc<Mutex<MobileState>>, tx: &Sender<Packet>) {
    let (battery_pct, charging) = read_battery();
    let hs = read_sailfish_hotspot();
    let (sftp_enabled, user) = {
        let st = state.lock().unwrap();
        (st.sftp_enabled, st.sftp_user.clone())
    };
    let net_label = if hs.enabled {
        match &hs.bridge_ip {
            Some(ip) => format!("Wi-Fi Hotspot ({ip})"),
            None => "Wi-Fi Hotspot".to_string(),
        }
    } else if let (Some(kind), Some(ip)) = (&hs.bridge_kind, &hs.bridge_ip) {
        format!("{kind} ({ip})")
    } else {
        "Wi-Fi".to_string()
    };
    let _ = tx.send(Packet::Status {
        battery_pct,
        charging,
        network: Some(net_label),
        model: Some(phone_name()),
        sftp_ready: sftp_enabled,
    });
    let home = std::env::var("HOME").unwrap_or_else(|_| format!("/home/{user}"));
    let _ = tx.send(Packet::SftpInfo {
        enabled: sftp_enabled,
        host: String::new(),
        port: 22,
        username: user,
        root_path: home,
    });
    if !hs.ssid.is_empty() || hs.enabled {
        let _ = tx.send(Packet::HotspotInfo {
            enabled: hs.enabled,
            ssid: hs.ssid,
            passphrase: hs.passphrase,
            bridge_ip: hs.bridge_ip,
        });
    }
}

fn handle_session(state: Arc<Mutex<MobileState>>, mut conn: EncryptedConnection, is_initiator: bool) {
    let peer_id = conn.peer.device_id.clone();
    let peer_name = conn.peer.device_name.clone();
    let peer_platform = conn.peer.platform.clone();
    let peer_pubkey = conn.peer.pubkey_hex.clone();
    let peer_pin = conn.peer.pin.clone();
    let peer_ip = conn.peer.peer_addr.ip().to_string();

    let trusted = state.lock().unwrap().store.is_trusted(&peer_id, &peer_pubkey);
    let auto_accept = std::env::var("EON_MOBILE_AUTO_ACCEPT").is_ok_and(|v| v == "1");

    if !trusted {
        if is_initiator {
            if conn.send(&Packet::PairRequest { pin: peer_pin.clone() }).is_err() {
                return;
            }
            {
                let mut st = state.lock().unwrap();
                if let Some(d) = st.devices.get_mut(&peer_id) {
                    d.pending_pair = true;
                    d.pin = peer_pin.clone();
                }
            }
            match conn.recv() {
                Ok(Packet::PairResponse { accepted: true }) => {
                    let mut st = state.lock().unwrap();
                    let tcp_port = st
                        .devices
                        .get(&peer_id)
                        .map(|d| d.tcp_port)
                        .unwrap_or(DEFAULT_TCP_PORT);
                    st.store.upsert(PeerRecord {
                        device_id: peer_id.clone(),
                        device_name: peer_name.clone(),
                        platform: peer_platform.clone(),
                        pubkey_hex: peer_pubkey.clone(),
                        last_ip: peer_ip.clone(),
                        tcp_port,
                        paired_at: now_secs(),
                        allow_notifications: true,
                        allow_clipboard: true,
                        allow_media: true,
                        allow_sftp: true,
                        allow_wallpaper: true,
                        hotspot_ssid: None,
                        hotspot_passphrase: None,
                    });
                }
                _ => return,
            }
        } else {
            match conn.recv() {
                Ok(Packet::PairRequest { .. }) => {
                    let accepted = if auto_accept {
                        true
                    } else {
                        let (rtx, rrx) = mpsc::channel::<bool>();
                        {
                            let mut st = state.lock().unwrap();
                            let dev = st.devices.entry(peer_id.clone()).or_insert_with(|| {
                                PcDeviceView {
                                    device_id: peer_id.clone(),
                                    device_name: peer_name.clone(),
                                    platform: peer_platform.clone(),
                                    ip: peer_ip.clone(),
                                    tcp_port: DEFAULT_TCP_PORT,
                                    pubkey_hex: peer_pubkey.clone(),
                                    paired: false,
                                    connected: false,
                                    pending_pair: true,
                                    pin: peer_pin.clone(),
                                }
                            });
                            dev.pending_pair = true;
                            dev.pin = peer_pin.clone();
                            st.pending_pair_replies.insert(peer_id.clone(), rtx);
                        }
                        trigger_sailfish_notification(
                            &format!("Pair with {peer_name}?"),
                            &format!("PIN: {peer_pin}"),
                        );
                        let ok = rrx.recv_timeout(Duration::from_secs(60)).unwrap_or(false);
                        state.lock().unwrap().pending_pair_replies.remove(&peer_id);
                        ok
                    };
                    let _ = conn.send(&Packet::PairResponse { accepted });
                    if !accepted {
                        return;
                    }
                    let mut st = state.lock().unwrap();
                    st.store.upsert(PeerRecord {
                        device_id: peer_id.clone(),
                        device_name: peer_name.clone(),
                        platform: peer_platform.clone(),
                        pubkey_hex: peer_pubkey.clone(),
                        last_ip: peer_ip.clone(),
                        tcp_port: DEFAULT_TCP_PORT,
                        paired_at: now_secs(),
                        allow_notifications: true,
                        allow_clipboard: true,
                        allow_media: true,
                        allow_sftp: true,
                        allow_wallpaper: true,
                        hotspot_ssid: None,
                        hotspot_passphrase: None,
                    });
                }
                _ => return,
            }
        }
    }

    let (tx, rx): (Sender<Packet>, Receiver<Packet>) = mpsc::channel();
    {
        let mut st = state.lock().unwrap();
        let dev = st.devices.entry(peer_id.clone()).or_insert_with(|| PcDeviceView {
            device_id: peer_id.clone(),
            device_name: peer_name.clone(),
            platform: peer_platform.clone(),
            ip: peer_ip.clone(),
            tcp_port: DEFAULT_TCP_PORT,
            pubkey_hex: peer_pubkey.clone(),
            paired: true,
            connected: true,
            pending_pair: false,
            pin: peer_pin.clone(),
        });
        dev.paired = true;
        dev.connected = true;
        dev.pending_pair = false;
        st.sessions.insert(peer_id.clone(), tx.clone());
    }

    send_status_and_sftp(&state, &tx);
    {
        let tx_sync = tx.clone();
        thread::spawn(move || send_phone_sync(&tx_sync, true));
    }

    let _ = conn.set_read_timeout(Some(Duration::from_millis(250)));
    let mut incoming_files: HashMap<String, (PathBuf, File, Vec<u8>)> = HashMap::new();
    let mut last_status = now_secs();

    'session: loop {
        while let Ok(pkt) = rx.try_recv() {
            if let Err(e) = conn.send(&pkt) {
                eprintln!("[eon-connect-sailfish] send error: {e}");
                break 'session;
            }
        }
        if now_secs().saturating_sub(last_status) >= 30 {
            last_status = now_secs();
            send_status_and_sftp(&state, &tx);
            let tx_sync = tx.clone();
            thread::spawn(move || send_phone_sync(&tx_sync, false));
        }

        match conn.recv() {
            Ok(pkt) => match pkt {
                Packet::Ping { message } => {
                    trigger_sailfish_notification(
                        &peer_name,
                        message.as_deref().unwrap_or("Ping from EON-DE"),
                    );
                }
                Packet::FindMyPhone => trigger_find_my_phone_ring(),
                Packet::Clipboard { text } => {
                    state.lock().unwrap().last_clipboard = text;
                    trigger_sailfish_notification(
                        &peer_name,
                        "Clipboard synced — tap Copy in Settings → EON Connect",
                    );
                }
                Packet::WallpaperSync {
                    filename,
                    sha256_hex: expected_hash,
                    data_b64,
                } => {
                    if let Some(bytes) = base64_decode(&data_b64)
                        && !bytes.is_empty()
                        && bytes.len() <= 6 * 1024 * 1024
                    {
                        let digest = sha256_hex(&bytes);
                        if expected_hash.is_empty() || digest == expected_hash {
                            let ext = Path::new(&filename)
                                .extension()
                                .and_then(|e| e.to_str())
                                .map(|e| e.to_ascii_lowercase())
                                .filter(|e| matches!(e.as_str(), "jpg" | "jpeg" | "png" | "webp"))
                                .unwrap_or_else(|| "jpg".to_string());
                            let dir = config_dir();
                            let dst = dir.join(format!("shared-wallpaper.{ext}"));
                            if fs::write(&dst, &bytes).is_ok() {
                                apply_sailfish_wallpaper(&dst);
                                trigger_sailfish_notification(
                                    &peer_name,
                                    "Wallpaper synced from EON-DE",
                                );
                            }
                        }
                    }
                }
                Packet::RequestWallpaperSync => {
                    let st_c = Arc::clone(&state);
                    thread::spawn(move || send_sailfish_wallpaper(&st_c));
                }
                Packet::CallCommand { call_id, action } => {
                    handle_call_command(&state, &call_id, action);
                }
                Packet::DialRequest {
                    number,
                    audio_on_laptop,
                } => {
                    handle_dial_request(&state, &number, audio_on_laptop);
                }
                Packet::RequestPhoneSync => {
                    let tx_sync = tx.clone();
                    thread::spawn(move || send_phone_sync(&tx_sync, true));
                }
                Packet::SshAuthorizeKey { public_key } => {
                    let allow = state.lock().unwrap().sftp_enabled;
                    let ok = allow && install_authorized_ssh_key(&public_key);
                    let _ = tx.send(Packet::SshKeyAuthorized { ok });
                    if ok {
                        send_status_and_sftp(&state, &tx);
                    }
                }
                Packet::FileOffer {
                    transfer_id,
                    filename,
                    ..
                } => {
                    let safe = Path::new(&filename)
                        .file_name()
                        .map(|s| s.to_string_lossy().into_owned())
                        .filter(|s| !s.is_empty())
                        .unwrap_or_else(|| format!("eon-{transfer_id}"));
                    let dst = downloads_dir().join(&safe);
                    if let Ok(f) = File::create(&dst) {
                        incoming_files.insert(transfer_id, (dst, f, Vec::new()));
                    }
                }
                Packet::FileChunk {
                    transfer_id,
                    data_b64,
                    ..
                } => {
                    if let Some((_, f, buf)) = incoming_files.get_mut(&transfer_id)
                        && let Some(bytes) = base64_decode(&data_b64)
                    {
                        let _ = f.write_all(&bytes);
                        buf.extend_from_slice(&bytes);
                    }
                }
                Packet::FileDone {
                    transfer_id,
                    sha256_hex: expected,
                } => {
                    if let Some((path, mut f, buf)) = incoming_files.remove(&transfer_id) {
                        let _ = f.flush();
                        let ok = expected.is_empty() || sha256_hex(&buf) == expected;
                        trigger_sailfish_notification(
                            "File received",
                            &format!(
                                "{}{}",
                                path.display(),
                                if ok { "" } else { " (checksum mismatch)" }
                            ),
                        );
                    }
                }
                Packet::Unpair => {
                    let mut st = state.lock().unwrap();
                    st.store.remove(&peer_id);
                    if let Some(d) = st.devices.get_mut(&peer_id) {
                        d.paired = false;
                        d.connected = false;
                    }
                    break;
                }
                _ => {}
            },
            Err(e)
                if e.kind() == std::io::ErrorKind::WouldBlock
                    || e.kind() == std::io::ErrorKind::TimedOut =>
            {
                continue;
            }
            Err(_) => break,
        }
    }

    let mut st = state.lock().unwrap();
    st.sessions.remove(&peer_id);
    if let Some(d) = st.devices.get_mut(&peer_id) {
        d.connected = false;
    }
}

/// Normalize a phone number to its trailing 9 digits for reliable local/international matching.
fn digits_tail(s: &str) -> String {
    let digits: String = s.chars().filter(|c| c.is_ascii_digit()).collect();
    if digits.len() > 9 {
        digits[digits.len() - 9..].to_string()
    } else {
        digits
    }
}

fn percent_decode_path(raw: &str) -> String {
    let bytes = raw.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%'
            && i + 2 < bytes.len()
            && let Ok(hex) = std::str::from_utf8(&bytes[i + 1..i + 3])
            && let Ok(v) = u8::from_str_radix(hex, 16)
        {
            out.push(v);
            i += 3;
            continue;
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn read_avatar_b64(url_or_path: &str) -> Option<String> {
    let trimmed = url_or_path.trim();
    if trimmed.is_empty() {
        return None;
    }
    let stripped = trimmed
        .strip_prefix("file://")
        .unwrap_or(trimmed);
    let path_str = percent_decode_path(stripped);
    let p = Path::new(&path_str);
    let meta = fs::metadata(p).ok()?;
    if !meta.is_file() || meta.len() == 0 || meta.len() > 65_000 {
        return None;
    }
    let bytes = fs::read(p).ok()?;
    Some(base64_encode(&bytes))
}

fn copy_sqlite_bundle_to_tmp(db_path: &Path) -> Option<(PathBuf, PathBuf)> {
    static SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1);
    let n = SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let tmp_dir = PathBuf::from(format!("/tmp/eon-connect-sql-{}-{n}", std::process::id()));
    fs::create_dir_all(&tmp_dir).ok()?;
    let fname = db_path.file_name()?;
    let dst = tmp_dir.join(fname);
    // Copying directly from this setgid-privileged Rust process preserves `privileged` read access
    // and avoids WAL/SHM locking failures when external sqlite3/python3 runs.
    fs::copy(db_path, &dst).ok()?;
    for suffix in ["-wal", "-shm"] {
        let side = PathBuf::from(format!("{}{suffix}", db_path.to_string_lossy()));
        if side.is_file() {
            let dst_side = PathBuf::from(format!("{}{suffix}", dst.to_string_lossy()));
            let _ = fs::copy(&side, &dst_side);
        }
    }
    Some((tmp_dir, dst))
}

fn with_sqlite_conn<T, F>(db_path: &Path, f: F) -> Result<T, String>
where
    F: FnOnce(&rusqlite::Connection) -> Result<T, String>,
{
    if !db_path.is_file() {
        return Err(format!("db not found: {}", db_path.display()));
    }
    let tmp_bundle = copy_sqlite_bundle_to_tmp(db_path);
    let (target, opened_copy) = match tmp_bundle.as_ref() {
        Some((_, p)) => (p.as_path(), true),
        None => (db_path, false),
    };

    // Open private /tmp copy READ_WRITE so embedded SQLite 3 replays uncheckpointed -wal frames
    // without touching the live Sailfish DB; fall back to direct READ_ONLY if copy failed.
    let conn_res = if opened_copy {
        let flags =
            rusqlite::OpenFlags::SQLITE_OPEN_READ_WRITE | rusqlite::OpenFlags::SQLITE_OPEN_NO_MUTEX;
        rusqlite::Connection::open_with_flags(target, flags).or_else(|_| {
            let ro = rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY
                | rusqlite::OpenFlags::SQLITE_OPEN_NO_MUTEX;
            rusqlite::Connection::open_with_flags(target, ro)
        })
    } else {
        let ro =
            rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY | rusqlite::OpenFlags::SQLITE_OPEN_NO_MUTEX;
        rusqlite::Connection::open_with_flags(target, ro)
    };

    let result = conn_res
        .map_err(|e| format!("open {} failed: {e}", target.display()))
        .and_then(|conn| f(&conn));

    if let Some((tmp_dir, _)) = tmp_bundle {
        let _ = fs::remove_dir_all(&tmp_dir);
    }
    result
}

fn list_tables(conn: &rusqlite::Connection) -> std::collections::HashSet<String> {
    let mut out = std::collections::HashSet::new();
    let Ok(mut stmt) = conn.prepare("SELECT name FROM sqlite_master WHERE type='table'") else {
        return out;
    };
    let Ok(rows) = stmt.query_map([], |r| r.get::<_, String>(0)) else {
        return out;
    };
    for name in rows.flatten() {
        out.insert(name);
    }
    out
}

fn table_columns(conn: &rusqlite::Connection, table: &str) -> std::collections::HashSet<String> {
    let mut out = std::collections::HashSet::new();
    let pragma = format!("PRAGMA table_info({table})");
    let Ok(mut stmt) = conn.prepare(&pragma) else {
        return out;
    };
    let Ok(rows) = stmt.query_map([], |r| r.get::<_, String>(1)) else {
        return out;
    };
    for name in rows.flatten() {
        out.insert(name);
    }
    out
}

fn run_sqlite_query_diag(db_path: &Path, sql: &str) -> Result<String, String> {
    with_sqlite_conn(db_path, |conn| {
        let mut stmt = conn.prepare(sql).map_err(|e| format!("prepare failed: {e}"))?;
        let col_count = stmt.column_count();
        let mut rows = stmt.query([]).map_err(|e| format!("query failed: {e}"))?;
        let mut out = String::new();
        while let Some(row) = rows.next().map_err(|e| format!("step failed: {e}"))? {
            for i in 0..col_count {
                if i > 0 {
                    out.push('\t');
                }
                let val = match row.get_ref(i) {
                    Ok(rusqlite::types::ValueRef::Null) => String::new(),
                    Ok(rusqlite::types::ValueRef::Integer(v)) => v.to_string(),
                    Ok(rusqlite::types::ValueRef::Real(v)) => v.to_string(),
                    Ok(rusqlite::types::ValueRef::Text(b)) => {
                        String::from_utf8_lossy(b).replace(['\t', '\n', '\r'], " ")
                    }
                    Ok(rusqlite::types::ValueRef::Blob(_)) => String::new(),
                    Err(_) => String::new(),
                };
                out.push_str(&val);
            }
            out.push('\n');
        }
        Ok(out)
    })
}

/// Native Sailfish OS fallback: export contacts using `vcardconverter --export` when SQLite CLI/Python are unavailable.
fn load_contacts_via_vcardconverter() -> Vec<ContactEntry> {
    let tmp = PathBuf::from(format!("/tmp/eon-connect-vcards-{}.vcf", std::process::id()));
    let _ = fs::remove_file(&tmp);
    let ok = Command::new("vcardconverter")
        .args(["--export", &tmp.to_string_lossy()])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .map(|s| s.success())
        .unwrap_or(false);
    if !ok {
        let _ = fs::remove_file(&tmp);
        return Vec::new();
    }
    let raw = fs::read_to_string(&tmp).unwrap_or_default();
    let _ = fs::remove_file(&tmp);

    let mut out = Vec::new();
    let mut seen = std::collections::HashSet::new();
    let mut cur_name = String::new();
    let mut cur_phones: Vec<String> = Vec::new();
    let mut cur_photo: Option<String> = None;

    // Unfold RFC 2426 / 6350 folded lines (leading space/tab continues previous line)
    let mut unfolded: Vec<String> = Vec::new();
    for line in raw.lines() {
        let l = line.trim_end_matches('\r');
        if (l.starts_with(' ') || l.starts_with('\t')) && !unfolded.is_empty() {
            if let Some(last) = unfolded.last_mut() {
                last.push_str(&l[1..]);
            }
        } else {
            unfolded.push(l.to_string());
        }
    }

    for line in unfolded {
        let upper = line.to_ascii_uppercase();
        if upper == "BEGIN:VCARD" {
            cur_name.clear();
            cur_phones.clear();
            cur_photo = None;
        } else if upper == "END:VCARD" {
            for phone in cur_phones.drain(..) {
                let num = phone.trim().to_string();
                if num.is_empty() {
                    continue;
                }
                let name = if cur_name.trim().is_empty() {
                    num.clone()
                } else {
                    cur_name.trim().to_string()
                };
                let key = format!("{}|{}", name.to_lowercase(), digits_tail(&num));
                if seen.insert(key) {
                    out.push(ContactEntry {
                        name,
                        number: num,
                        avatar_b64: cur_photo.clone(),
                    });
                }
            }
        } else if let Some((k, v)) = line.split_once(':') {
            let ku = k.to_ascii_uppercase();
            if ku == "FN" || ku.starts_with("FN;") {
                if !v.trim().is_empty() {
                    cur_name = v.trim().to_string();
                }
            } else if (ku == "N" || ku.starts_with("N;")) && cur_name.is_empty() {
                let parts: Vec<&str> = v.split(';').map(|s| s.trim()).filter(|s| !s.is_empty()).collect();
                if !parts.is_empty() {
                    cur_name = parts.into_iter().rev().collect::<Vec<_>>().join(" ");
                }
            } else if ku == "TEL" || ku.starts_with("TEL;") {
                let tel = v.trim().strip_prefix("tel:").unwrap_or(v.trim());
                if !tel.is_empty() {
                    cur_phones.push(tel.to_string());
                }
            } else if (ku == "PHOTO" || ku.starts_with("PHOTO;")) && cur_photo.is_none() {
                let val = v.trim();
                if val.starts_with("file://") || val.starts_with('/') {
                    cur_photo = read_avatar_b64(val);
                } else if ku.contains("BASE64") || ku.contains("ENCODING=B") {
                    if val.len() > 32 && val.len() < 320_000 {
                        cur_photo = Some(val.to_string());
                    }
                }
            }
        }
    }
    out.sort_by(|a, b| a.name.to_lowercase().cmp(&b.name.to_lowercase()));
    out.truncate(300);
    out
}

fn find_contacts_db() -> Option<PathBuf> {
    let home = std::env::var("HOME").unwrap_or_else(|_| "/home/defaultuser".to_string());
    let candidates = [
        PathBuf::from(&home).join(".local/share/system/privileged/Contacts/qtcontacts-sqlite/contacts.db"),
        PathBuf::from("/home/defaultuser/.local/share/system/privileged/Contacts/qtcontacts-sqlite/contacts.db"),
        PathBuf::from("/home/nemo/.local/share/system/privileged/Contacts/qtcontacts-sqlite/contacts.db"),
    ];
    candidates.into_iter().find(|p| p.is_file())
}

fn find_commhistory_db() -> Option<PathBuf> {
    let home = std::env::var("HOME").unwrap_or_else(|_| "/home/defaultuser".to_string());
    let candidates = [
        PathBuf::from(&home).join(".local/share/system/privileged/CommHistory/commhistory.db"),
        PathBuf::from(&home).join(".local/share/commhistory/commhistory.db"),
        PathBuf::from("/home/defaultuser/.local/share/system/privileged/CommHistory/commhistory.db"),
        PathBuf::from("/home/defaultuser/.local/share/commhistory/commhistory.db"),
        PathBuf::from("/home/nemo/.local/share/commhistory/commhistory.db"),
    ];
    candidates.into_iter().find(|p| p.is_file())
}

fn query_sailfish_contacts_from_conn(
    conn: &rusqlite::Connection,
    with_avatars: bool,
) -> Result<Vec<ContactEntry>, String> {
    let tables = list_tables(conn);
    if !tables.contains("Contacts") || !tables.contains("PhoneNumbers") {
        return Err("missing Contacts or PhoneNumbers table".to_string());
    }
    let c_cols = table_columns(conn, "Contacts");
    let p_cols = table_columns(conn, "PhoneNumbers");

    let phone_col = if p_cols.contains("phoneNumber") {
        "phoneNumber"
    } else if p_cols.contains("number") {
        "number"
    } else if p_cols.contains("normalizedNumber") {
        "normalizedNumber"
    } else {
        return Err("PhoneNumbers table has no recognized phone column".to_string());
    };

    let mut joins = String::from(" JOIN PhoneNumbers p ON p.contactId = c.contactId");
    let mut name_exprs: Vec<String> = Vec::new();

    if tables.contains("DisplayLabels") {
        let dl_cols = table_columns(conn, "DisplayLabels");
        if dl_cols.contains("displayLabel") {
            joins.push_str(" LEFT JOIN DisplayLabels dl ON dl.contactId = c.contactId");
            name_exprs.push("NULLIF(TRIM(dl.displayLabel), '')".to_string());
        }
    }
    if c_cols.contains("displayLabel") {
        name_exprs.push("NULLIF(TRIM(c.displayLabel), '')".to_string());
    }
    if tables.contains("Names") {
        let nm_cols = table_columns(conn, "Names");
        let has_first = nm_cols.contains("firstName");
        let has_last = nm_cols.contains("lastName");
        if has_first || has_last {
            joins.push_str(" LEFT JOIN Names nm ON nm.contactId = c.contactId");
            let f = if has_first { "COALESCE(nm.firstName,'')" } else { "''" };
            let l = if has_last { "COALESCE(nm.lastName,'')" } else { "''" };
            name_exprs.push(format!("NULLIF(TRIM({f} || ' ' || {l}), '')"));
        }
    }
    if c_cols.contains("firstName") || c_cols.contains("lastName") {
        let f = if c_cols.contains("firstName") { "COALESCE(c.firstName,'')" } else { "''" };
        let l = if c_cols.contains("lastName") { "COALESCE(c.lastName,'')" } else { "''" };
        name_exprs.push(format!("NULLIF(TRIM({f} || ' ' || {l}), '')"));
    }
    name_exprs.push(format!("p.{phone_col}"));
    let name_sql = format!("COALESCE({})", name_exprs.join(", "));

    let avatar_sql = if tables.contains("Avatars") {
        let a_cols = table_columns(conn, "Avatars");
        if a_cols.contains("imageUrl") {
            joins.push_str(" LEFT JOIN Avatars a ON a.contactId = c.contactId");
            "COALESCE(a.imageUrl, '')"
        } else if a_cols.contains("avatarUrl") {
            joins.push_str(" LEFT JOIN Avatars a ON a.contactId = c.contactId");
            "COALESCE(a.avatarUrl, '')"
        } else {
            "''"
        }
    } else {
        "''"
    };

    let deleted_filter = if c_cols.contains("deleted") {
        "(c.deleted IS NULL OR c.deleted = '')"
    } else if c_cols.contains("isDeleted") {
        "COALESCE(c.isDeleted, 0) = 0"
    } else {
        "1=1"
    };

    let order_sql = if c_cols.contains("syncTarget") {
        "CASE WHEN c.syncTarget = 'aggregate' THEN 0 WHEN c.syncTarget = 'local' THEN 1 ELSE 2 END, 1 COLLATE NOCASE ASC"
    } else if c_cols.contains("collectionId") && tables.contains("Collections") {
        let col_cols = table_columns(conn, "Collections");
        if col_cols.contains("name") {
            joins.push_str(" LEFT JOIN Collections col ON col.collectionId = c.collectionId");
            "CASE WHEN LOWER(COALESCE(col.name,'')) = 'aggregate' OR c.collectionId = 1 THEN 0 WHEN LOWER(COALESCE(col.name,'')) = 'local' THEN 1 ELSE 2 END, 1 COLLATE NOCASE ASC"
        } else {
            "CASE WHEN c.collectionId = 1 THEN 0 ELSE 1 END, 1 COLLATE NOCASE ASC"
        }
    } else if c_cols.contains("collectionId") {
        "CASE WHEN c.collectionId = 1 THEN 0 ELSE 1 END, 1 COLLATE NOCASE ASC"
    } else {
        "1 COLLATE NOCASE ASC"
    };

    let sql = format!(
        "SELECT {name_sql}, p.{phone_col}, {avatar_sql} FROM Contacts c{joins} \
         WHERE {deleted_filter} AND p.{phone_col} IS NOT NULL AND TRIM(p.{phone_col}) != '' \
         ORDER BY {order_sql} LIMIT 2000;"
    );

    let mut stmt = conn.prepare(&sql).map_err(|e| format!("prepare contacts failed: {e}"))?;
    let mut rows = stmt.query([]).map_err(|e| format!("query contacts failed: {e}"))?;

    let mut out: Vec<ContactEntry> = Vec::new();
    let mut by_tail: HashMap<String, usize> = HashMap::new();
    let mut by_name_tail: std::collections::HashSet<String> = std::collections::HashSet::new();
    let mut avatar_bytes_budget: usize = 1_200_000;

    while let Some(row) = rows.next().map_err(|e| format!("step contacts failed: {e}"))? {
        let col_text = |idx: usize| -> String {
            match row.get_ref(idx) {
                Ok(rusqlite::types::ValueRef::Text(b)) => {
                    String::from_utf8_lossy(b).replace(['\t', '\n', '\r'], " ")
                }
                Ok(rusqlite::types::ValueRef::Integer(v)) => v.to_string(),
                _ => String::new(),
            }
        };
        let raw_name = col_text(0).trim().to_string();
        let number = col_text(1).trim().to_string();
        let avatar_url = col_text(2).trim().to_string();
        if number.is_empty() {
            continue;
        }
        let name = if raw_name.is_empty() {
            number.clone()
        } else {
            raw_name
        };
        let tail = digits_tail(&number);
        let name_is_num = digits_tail(&name) == tail && !tail.is_empty();
        let key = format!("{}|{}", name.to_lowercase(), tail);

        let load_av = |budget: &mut usize| -> Option<String> {
            if with_avatars && !avatar_url.is_empty() && *budget > 0 {
                read_avatar_b64(&avatar_url).and_then(|b64| {
                    if b64.len() <= *budget {
                        *budget -= b64.len();
                        Some(b64)
                    } else {
                        None
                    }
                })
            } else {
                None
            }
        };

        // Collapse duplicates for the same trailing phone digits, preferring non-numeric names and avatars.
        if tail.len() >= 6
            && let Some(&idx) = by_tail.get(&tail)
        {
            let existing = &mut out[idx];
            let existing_is_num = digits_tail(&existing.name) == tail;
            if existing_is_num && !name_is_num {
                existing.name = name;
            }
            if existing.avatar_b64.is_none() {
                existing.avatar_b64 = load_av(&mut avatar_bytes_budget);
            }
            continue;
        }
        if !by_name_tail.insert(key) {
            continue;
        }
        let avatar_b64 = load_av(&mut avatar_bytes_budget);
        let idx = out.len();
        if tail.len() >= 6 {
            by_tail.insert(tail, idx);
        }
        out.push(ContactEntry {
            name,
            number,
            avatar_b64,
        });
    }

    out.sort_by(|a, b| a.name.to_lowercase().cmp(&b.name.to_lowercase()));
    Ok(out)
}

fn load_sailfish_contacts_diag(with_avatars: bool) -> (Vec<ContactEntry>, Option<String>) {
    let mut last_err: Option<String> = None;
    if let Some(db) = find_contacts_db() {
        match with_sqlite_conn(&db, |conn| query_sailfish_contacts_from_conn(conn, with_avatars)) {
            Ok(out) if !out.is_empty() => return (out, None),
            Ok(_) => {}
            Err(e) => {
                eprintln!("[eon-connect-sailfish] contacts query failed: {e}");
                last_err = Some(e);
            }
        }
    } else {
        last_err = Some("contacts.db not found".to_string());
    }
    let fallback = load_contacts_via_vcardconverter();
    (fallback, last_err)
}

fn load_sailfish_contacts(with_avatars: bool) -> Vec<ContactEntry> {
    load_sailfish_contacts_diag(with_avatars).0
}

fn load_sailfish_call_history_diag(
    contacts: &[ContactEntry],
) -> (Vec<CallHistoryEntry>, Option<String>) {
    let Some(db) = find_commhistory_db() else {
        return (Vec::new(), Some("commhistory.db not found".to_string()));
    };
    let sql = "SELECT remoteUid, direction, isMissedCall, startTime, endTime \
               FROM Events \
               WHERE type = 3 AND remoteUid IS NOT NULL AND remoteUid != '' \
               ORDER BY startTime DESC LIMIT 60;";
    let raw = match run_sqlite_query_diag(&db, sql) {
        Ok(r) => r,
        Err(e) => {
            eprintln!("[eon-connect-sailfish] history query failed: {e}");
            return (Vec::new(), Some(e));
        }
    };
    let mut out = Vec::new();
    for line in raw.lines() {
        let mut cols = line.split('\t');
        let number = cols.next().unwrap_or("").trim().to_string();
        let dir_num: i32 = cols.next().unwrap_or("1").trim().parse().unwrap_or(1);
        let missed: i32 = cols.next().unwrap_or("0").trim().parse().unwrap_or(0);
        let start_ts: u64 = cols.next().unwrap_or("0").trim().parse().unwrap_or(0);
        let end_ts: u64 = cols.next().unwrap_or("0").trim().parse().unwrap_or(0);
        if number.is_empty() {
            continue;
        }
        let direction = if missed != 0 {
            "missed"
        } else if dir_num == 2 {
            "outgoing"
        } else {
            "incoming"
        };
        let tail = digits_tail(&number);
        let contact_name = if tail.len() >= 6 {
            contacts
                .iter()
                .find(|c| digits_tail(&c.number) == tail)
                .map(|c| c.name.clone())
        } else {
            None
        };
        out.push(CallHistoryEntry {
            number,
            contact_name,
            direction: direction.to_string(),
            timestamp: start_ts,
            duration_secs: end_ts.saturating_sub(start_ts),
        });
    }
    (out, None)
}

fn load_sailfish_call_history(contacts: &[ContactEntry]) -> Vec<CallHistoryEntry> {
    load_sailfish_call_history_diag(contacts).0
}

fn lookup_contact_by_number(number: &str) -> (Option<String>, Option<String>) {
    let tail = digits_tail(number);
    if tail.len() < 5 {
        return (None, None);
    }
    let (contacts, _) = load_sailfish_contacts_diag(true);
    for c in contacts {
        if digits_tail(&c.number) == tail {
            let cname = (!c.name.is_empty()).then_some(c.name);
            return (cname, c.avatar_b64);
        }
    }
    (None, None)
}

fn lookup_avatar_by_query(query: &str) -> Option<String> {
    let q = query.trim();
    if q.is_empty() {
        return None;
    }
    let (_, by_num) = lookup_contact_by_number(q);
    if by_num.is_some() {
        return by_num;
    }
    let q_low = q.to_lowercase();
    let (contacts, _) = load_sailfish_contacts_diag(true);
    contacts
        .into_iter()
        .find(|c| c.name.to_lowercase() == q_low && c.avatar_b64.is_some())
        .and_then(|c| c.avatar_b64)
}

static PHONE_SYNC_BUSY: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);
static LAST_PHONE_DIGEST: std::sync::OnceLock<Mutex<String>> = std::sync::OnceLock::new();

struct PhoneSyncGuard;
impl Drop for PhoneSyncGuard {
    fn drop(&mut self) {
        PHONE_SYNC_BUSY.store(false, std::sync::atomic::Ordering::Release);
    }
}

fn send_phone_sync(tx: &Sender<Packet>, force: bool) {
    if PHONE_SYNC_BUSY
        .compare_exchange(
            false,
            true,
            std::sync::atomic::Ordering::AcqRel,
            std::sync::atomic::Ordering::Acquire,
        )
        .is_err()
    {
        return;
    }
    let _guard = PhoneSyncGuard;

    let (contacts, c_err) = load_sailfish_contacts_diag(true);
    let (history, h_err) = load_sailfish_call_history_diag(&contacts);

    let mut digest_src = String::new();
    for c in &contacts {
        digest_src.push_str(&c.name);
        digest_src.push('|');
        digest_src.push_str(&c.number);
        digest_src.push('\n');
    }
    digest_src.push_str("---\n");
    for h in &history {
        digest_src.push_str(&h.number);
        digest_src.push('|');
        digest_src.push_str(&h.direction);
        digest_src.push('|');
        digest_src.push_str(&h.timestamp.to_string());
        digest_src.push('\n');
    }
    let digest = sha256_hex(digest_src.as_bytes());
    let slot = LAST_PHONE_DIGEST.get_or_init(|| Mutex::new(String::new()));
    if !force && *slot.lock().unwrap() == digest {
        return;
    }

    eprintln!(
        "[eon-connect-sailfish] phone sync (force={force}): contacts={} (err={:?}), history={} (err={:?})",
        contacts.len(),
        c_err,
        history.len(),
        h_err
    );
    if !contacts.is_empty() || !history.is_empty() {
        *slot.lock().unwrap() = digest;
    }
    if !contacts.is_empty() {
        let _ = tx.send(Packet::ContactsSync { contacts });
    }
    if !history.is_empty() {
        let _ = tx.send(Packet::CallHistorySync { entries: history });
    }
}

fn detect_ofono_modem() -> String {
    if let Ok(out) = Command::new("dbus-send")
        .args([
            "--system",
            "--print-reply",
            "--dest=org.ofono",
            "/",
            "org.ofono.Manager.GetModems",
        ])
        .stdin(Stdio::null())
        .stderr(Stdio::null())
        .output()
        && out.status.success()
    {
        let txt = String::from_utf8_lossy(&out.stdout);
        for line in txt.lines() {
            let t = line.trim();
            if let Some(p) = t
                .strip_prefix("object path \"")
                .and_then(|s| s.strip_suffix('"'))
                && p.starts_with('/')
                && p.len() > 1
            {
                return p.to_string();
            }
        }
    }
    "/ril_0".to_string()
}

fn read_sailfish_wallpaper_path() -> Option<PathBuf> {
    let out = Command::new("dconf")
        .args(["read", "/desktop/jolla/background/portrait/home_picture_filename"])
        .stdin(Stdio::null())
        .stderr(Stdio::null())
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    let raw = String::from_utf8_lossy(&out.stdout)
        .trim()
        .trim_matches('\'')
        .to_string();
    let stripped = raw.strip_prefix("file://").unwrap_or(&raw);
    let path = PathBuf::from(percent_decode_path(stripped));
    path.is_file().then_some(path)
}

fn apply_sailfish_wallpaper(path: &Path) {
    let quoted = format!("'{}'", path.display());
    for key in [
        "/desktop/jolla/background/portrait/home_picture_filename",
        "/desktop/jolla/background/portrait/app_picture_filename",
    ] {
        let _ = Command::new("dconf")
            .args(["write", key, &quoted])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status();
    }
}

fn send_sailfish_wallpaper(state: &Arc<Mutex<MobileState>>) {
    let Some(path) = read_sailfish_wallpaper_path() else {
        eprintln!("[eon-connect-sailfish] wallpaper sync: could not read dconf home_picture_filename");
        return;
    };
    let Ok(bytes) = fs::read(&path) else {
        return;
    };
    if bytes.is_empty() || bytes.len() > 6 * 1024 * 1024 {
        eprintln!("[eon-connect-sailfish] wallpaper sync: skipped (size={} bytes)", bytes.len());
        return;
    }
    let digest = sha256_hex(&bytes);
    let filename = path
        .file_name()
        .map(|s| s.to_string_lossy().into_owned())
        .unwrap_or_else(|| "wallpaper.jpg".to_string());
    let data_b64 = base64_encode(&bytes);
    state.lock().unwrap().broadcast_to_paired(Packet::WallpaperSync {
        filename,
        sha256_hex: digest,
        data_b64,
    });
}

fn enable_bt_hfp_audio() {
    let script = r#"
for mac in $(bluetoothctl devices Connected 2>/dev/null | awk '/^Device /{print $2}'); do
    bluetoothctl connect "$mac" >/dev/null 2>&1 || true
done
card=$(pactl list short cards 2>/dev/null | awk '/bluez_card/{print $2; exit}')
if [ -n "$card" ]; then
    cur=$(pactl list cards 2>/dev/null | awk -v c="$card" '$1=="Name:"{in_c=($2==c)} in_c && $1=="Active" && $2=="Profile:"{print $3; exit}')
    case "$cur" in
        *handsfree*|*headset*|*hfp*|*audio-gateway*) ;;
        *)
            for prof in handsfree_head_unit headset_head_unit hfp_hf hfp_ag audio-gateway; do
                pactl set-card-profile "$card" "$prof" >/dev/null 2>&1 && break
            done
            ;;
    esac
fi
for snk in $(pactl list short sinks 2>/dev/null | awk '/bluez_/{print $2}'); do
    pactl set-sink-mute "$snk" 0 >/dev/null 2>&1 || true
done
for src in $(pactl list short sources 2>/dev/null | awk '/bluez_/{print $2}' | grep -v '\.monitor$'); do
    pactl set-source-mute "$src" 0 >/dev/null 2>&1 || true
done
"#;
    let _ = Command::new("sh")
        .args(["-c", script])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn();
}

/// Place an outgoing voice call on Sailfish OS via `org.ofono.VoiceCallManager.Dial`.
fn handle_dial_request(state: &Arc<Mutex<MobileState>>, number: &str, audio_on_laptop: bool) {
    let clean: String = number
        .chars()
        .filter(|c| c.is_ascii_digit() || matches!(c, '+' | '*' | '#'))
        .collect();
    if clean.is_empty() {
        return;
    }
    let (contact_name, avatar_b64) = lookup_contact_by_number(&clean);
    let modem = detect_ofono_modem();

    {
        let mut st = state.lock().unwrap();
        st.pending_dial_on_laptop = audio_on_laptop;
        let info = ActiveCallInfo {
            call_id: format!("{modem}/dialing"),
            state: CallState::Dialing,
            number: clean.clone(),
            contact_name: contact_name.clone(),
            audio_on_laptop,
            avatar_b64: avatar_b64.clone(),
        };
        st.active_call = Some(info.clone());
        st.broadcast_to_paired(Packet::CallEvent {
            call_id: info.call_id,
            state: CallState::Dialing,
            number: info.number,
            contact_name: info.contact_name,
            audio_on_laptop,
            avatar_b64,
        });
    }

    if audio_on_laptop {
        enable_bt_hfp_audio();
    }

    let _ = Command::new("dbus-send")
        .args([
            "--system",
            "--print-reply",
            "--dest=org.ofono",
            &modem,
            "org.ofono.VoiceCallManager.Dial",
            &format!("string:{clean}"),
            "string:",
        ])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn();
}

/// Execute incoming call commands from EON-DE via Sailfish OS `oFono` D-Bus API.
fn handle_call_command(state: &Arc<Mutex<MobileState>>, call_id: &str, action: CallAction) {
    let call_path = if call_id.starts_with('/') {
        call_id.to_string()
    } else {
        state
            .lock()
            .unwrap()
            .active_call
            .as_ref()
            .map(|c| c.call_id.clone())
            .unwrap_or_else(|| call_id.to_string())
    };
    let is_real_ofono = call_path.starts_with('/');

    match action {
        CallAction::Answer | CallAction::AnswerOnLaptop => {
            let on_laptop = action == CallAction::AnswerOnLaptop;
            if is_real_ofono {
                let _ = Command::new("dbus-send")
                    .args([
                        "--system",
                        "--print-reply",
                        "--dest=org.ofono",
                        &call_path,
                        "org.ofono.VoiceCall.Answer",
                    ])
                    .stdin(Stdio::null())
                    .stdout(Stdio::null())
                    .stderr(Stdio::null())
                    .spawn();
            }
            if on_laptop {
                enable_bt_hfp_audio();
            }
            let mut st = state.lock().unwrap();
            if let Some(ref mut c) = st.active_call {
                c.state = CallState::Active;
                c.audio_on_laptop = on_laptop;
                let pkt = Packet::CallEvent {
                    call_id: c.call_id.clone(),
                    state: CallState::Active,
                    number: c.number.clone(),
                    contact_name: c.contact_name.clone(),
                    audio_on_laptop: on_laptop,
                    avatar_b64: c.avatar_b64.clone(),
                };
                st.broadcast_to_paired(pkt);
            }
        }
        CallAction::Reject | CallAction::Hangup => {
            if is_real_ofono {
                let _ = Command::new("dbus-send")
                    .args([
                        "--system",
                        "--print-reply",
                        "--dest=org.ofono",
                        &call_path,
                        "org.ofono.VoiceCall.Hangup",
                    ])
                    .stdin(Stdio::null())
                    .stdout(Stdio::null())
                    .stderr(Stdio::null())
                    .spawn();
            }
            let mut st = state.lock().unwrap();
            let prev = st.active_call.take();
            st.pending_dial_on_laptop = false;
            let (cid, num, name) = prev
                .map(|c| (c.call_id, c.number, c.contact_name))
                .unwrap_or_else(|| (call_path, String::new(), None));
            st.broadcast_to_paired(Packet::CallEvent {
                call_id: cid,
                state: CallState::Ended,
                number: num,
                contact_name: name,
                audio_on_laptop: false,
                avatar_b64: None,
            });
            let state_sync = Arc::clone(state);
            thread::spawn(move || {
                thread::sleep(Duration::from_secs(2));
                let contacts = load_sailfish_contacts(true);
                let history = load_sailfish_call_history(&contacts);
                let st = state_sync.lock().unwrap();
                if !history.is_empty() {
                    st.broadcast_to_paired(Packet::CallHistorySync { entries: history });
                }
            });
        }
        CallAction::Mute | CallAction::Unmute => {
            let muted = if action == CallAction::Mute {
                "true"
            } else {
                "false"
            };
            let modem = call_path
                .split('/')
                .nth(1)
                .filter(|s| !s.is_empty())
                .map(|m| format!("/{m}"))
                .unwrap_or_else(|| "/ril_0".to_string());
            let _ = Command::new("dbus-send")
                .args([
                    "--system",
                    "--dest=org.ofono",
                    &modem,
                    "org.ofono.CallVolume.SetProperty",
                    "string:Muted",
                    &format!("variant:boolean:{muted}"),
                ])
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .spawn();
        }
    }
}

/// Watch Sailfish OS `oFono` voice calls via `dbus-monitor --system` (zero C libdbus dependency).
fn spawn_ofono_call_watcher(state: Arc<Mutex<MobileState>>) {
    thread::spawn(move || {
        let Ok(mut child) = Command::new("dbus-monitor")
            .args([
                "--system",
                "type='signal',interface='org.ofono.VoiceCallManager'",
                "type='signal',interface='org.ofono.VoiceCall',member='PropertyChanged'",
            ])
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
        else {
            return;
        };
        let Some(stdout) = child.stdout.take() else {
            return;
        };
        let reader = BufReader::new(stdout);

        #[derive(PartialEq)]
        enum EvKind {
            None,
            CallAdded,
            CallRemoved,
            PropChanged,
        }

        let mut ev = EvKind::None;
        let mut sig_path = String::new();
        let mut call_path = String::new();
        let mut cur_key = String::new();
        let mut number = String::new();
        let mut name: Option<String> = None;
        let mut call_state: Option<CallState> = None;

        let flush_call_added =
            |st_arc: &Arc<Mutex<MobileState>>, path: &str, num: &str, cname: &Option<String>, cst: CallState| {
                if path.is_empty() {
                    return;
                }
                let (looked_name, avatar_b64) = lookup_contact_by_number(num);
                let resolved_name = cname.clone().or(looked_name);
                let mut st = st_arc.lock().unwrap();
                let audio_laptop = if cst == CallState::Dialing {
                    let v = st.pending_dial_on_laptop;
                    st.pending_dial_on_laptop = false;
                    v
                } else {
                    false
                };
                let info = ActiveCallInfo {
                    call_id: path.to_string(),
                    state: cst,
                    number: if num.is_empty() {
                        "Unknown".to_string()
                    } else {
                        num.to_string()
                    },
                    contact_name: resolved_name,
                    audio_on_laptop: audio_laptop,
                    avatar_b64: avatar_b64.clone(),
                };
                let pkt = Packet::CallEvent {
                    call_id: info.call_id.clone(),
                    state: info.state,
                    number: info.number.clone(),
                    contact_name: info.contact_name.clone(),
                    audio_on_laptop: audio_laptop,
                    avatar_b64,
                };
                st.active_call = Some(info);
                st.broadcast_to_paired(pkt);
            };

        for line in reader.lines().map_while(Result::ok) {
            let t = line.trim();
            if t.starts_with("signal ") {
                if ev == EvKind::CallAdded && !call_path.is_empty() {
                    flush_call_added(
                        &state,
                        &call_path,
                        &number,
                        &name,
                        call_state.unwrap_or(CallState::Ringing),
                    );
                }
                call_path.clear();
                cur_key.clear();
                number.clear();
                name = None;
                call_state = None;
                sig_path.clear();
                if let Some(pidx) = t.find("path=") {
                    sig_path = t[pidx + 5..]
                        .split(';')
                        .next()
                        .unwrap_or("")
                        .trim()
                        .to_string();
                }
                ev = if t.contains("member=CallAdded") {
                    EvKind::CallAdded
                } else if t.contains("member=CallRemoved") {
                    EvKind::CallRemoved
                } else if t.contains("member=PropertyChanged") {
                    EvKind::PropChanged
                } else {
                    EvKind::None
                };
                continue;
            }

            match ev {
                EvKind::CallRemoved => {
                    if let Some(p) = t
                        .strip_prefix("object path \"")
                        .and_then(|s| s.strip_suffix('"'))
                    {
                        let mut st = state.lock().unwrap();
                        let prev = st.active_call.take();
                        let (num, cname) = prev
                            .map(|c| (c.number, c.contact_name))
                            .unwrap_or_default();
                        st.broadcast_to_paired(Packet::CallEvent {
                            call_id: p.to_string(),
                            state: CallState::Ended,
                            number: num,
                            contact_name: cname,
                            audio_on_laptop: false,
                            avatar_b64: None,
                        });
                        ev = EvKind::None;
                    }
                }
                EvKind::CallAdded => {
                    if let Some(p) = t
                        .strip_prefix("object path \"")
                        .and_then(|s| s.strip_suffix('"'))
                    {
                        call_path = p.to_string();
                    } else if let Some(val) = t
                        .strip_prefix("string \"")
                        .and_then(|s| s.strip_suffix('"'))
                    {
                        cur_key = val.to_string();
                    } else if let Some(val) = t
                        .strip_prefix("variant             string \"")
                        .or_else(|| t.strip_prefix("variant string \""))
                        .and_then(|s| s.strip_suffix('"'))
                    {
                        match cur_key.as_str() {
                            "LineIdentification" => number = val.to_string(),
                            "Name" if !val.is_empty() => name = Some(val.to_string()),
                            "State" => {
                                call_state = match val {
                                    "incoming" | "waiting" => Some(CallState::Ringing),
                                    "dialing" | "alerting" => Some(CallState::Dialing),
                                    "active" => Some(CallState::Active),
                                    "disconnected" => Some(CallState::Ended),
                                    _ => None,
                                };
                            }
                            _ => {}
                        }
                    } else if t == "]" && !call_path.is_empty() {
                        flush_call_added(
                            &state,
                            &call_path,
                            &number,
                            &name,
                            call_state.unwrap_or(CallState::Ringing),
                        );
                        ev = EvKind::None;
                    }
                }
                EvKind::PropChanged => {
                    if let Some(val) = t
                        .strip_prefix("string \"")
                        .and_then(|s| s.strip_suffix('"'))
                    {
                        cur_key = val.to_string();
                    } else if cur_key == "State"
                        && let Some(val) = t
                            .strip_prefix("variant             string \"")
                            .or_else(|| t.strip_prefix("variant string \""))
                            .and_then(|s| s.strip_suffix('"'))
                    {
                        let next = match val {
                            "incoming" | "waiting" => Some(CallState::Ringing),
                            "dialing" | "alerting" => Some(CallState::Dialing),
                            "active" => Some(CallState::Active),
                            "disconnected" => Some(CallState::Ended),
                            _ => None,
                        };
                        if let Some(cst) = next {
                            let mut st = state.lock().unwrap();
                            let audio_laptop = st
                                .active_call
                                .as_ref()
                                .map(|c| c.audio_on_laptop)
                                .unwrap_or(false);
                            let (num, cname, av) = st
                                .active_call
                                .as_ref()
                                .map(|c| {
                                    (c.number.clone(), c.contact_name.clone(), c.avatar_b64.clone())
                                })
                                .unwrap_or_default();
                            if cst == CallState::Ended {
                                st.active_call = None;
                            } else if let Some(ref mut c) = st.active_call {
                                c.state = cst;
                            }
                            st.broadcast_to_paired(Packet::CallEvent {
                                call_id: sig_path.clone(),
                                state: cst,
                                number: num,
                                contact_name: cname,
                                audio_on_laptop: audio_laptop && cst == CallState::Active,
                                avatar_b64: av,
                            });
                        }
                        ev = EvKind::None;
                    }
                }
                EvKind::None => {}
            }
        }
    });
}

/// Watch Sailfish OS Lipstick D-Bus notifications via `dbus-monitor` (zero C libdbus ABI dependency).
fn spawn_lipstick_notification_watcher(state: Arc<Mutex<MobileState>>) {
    thread::spawn(move || {
        let Ok(mut child) = Command::new("dbus-monitor")
            .args([
                "--session",
                "type='method_call',interface='org.freedesktop.Notifications',member='Notify'",
            ])
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
        else {
            return;
        };
        let Some(stdout) = child.stdout.take() else {
            return;
        };
        let reader = BufReader::new(stdout);
        let mut strings: Vec<String> = Vec::new();
        let mut in_notify = false;
        let mut seq: u64 = 1;

        for line in reader.lines().map_while(Result::ok) {
            let trimmed = line.trim();
            if trimmed.contains("member=Notify") {
                in_notify = true;
                strings.clear();
                continue;
            }
            if !in_notify {
                continue;
            }
            if let Some(rest) = trimmed.strip_prefix("string \"")
                && let Some(val) = rest.strip_suffix('"')
            {
                strings.push(val.to_string());
                if strings.len() >= 4 {
                    let app = strings[0].clone();
                    let title = strings[2].clone();
                    let body = strings[3].clone();
                    if app != "EON Connect" && (!title.is_empty() || !body.is_empty()) {
                        let id = format!("sfos-{}-{seq}", now_secs());
                        seq += 1;
                        let icon_hint = strings.get(1).map(|s| s.as_str()).unwrap_or("");
                        let avatar_b64 = read_avatar_b64(icon_hint)
                            .or_else(|| lookup_avatar_by_query(&title));
                        state.lock().unwrap().broadcast_to_paired(Packet::Notification {
                            id,
                            app,
                            title,
                            body,
                            timestamp: now_secs(),
                            avatar_b64,
                        });
                    }
                    in_notify = false;
                    strings.clear();
                }
            }
        }
    });
}

fn handle_http_ui_request(state: &Arc<Mutex<MobileState>>, mut stream: TcpStream) {
    let _ = stream.set_read_timeout(Some(Duration::from_millis(400)));
    let mut raw = Vec::new();
    let mut chunk = [0u8; 4096];
    let mut content_len: usize = 0;
    let mut header_end: Option<usize> = None;
    loop {
        match stream.read(&mut chunk) {
            Ok(0) => break,
            Ok(n) => {
                raw.extend_from_slice(&chunk[..n]);
                if header_end.is_none()
                    && let Some(pos) = raw.windows(4).position(|w| w == b"\r\n\r\n")
                {
                    header_end = Some(pos + 4);
                    let hdr = String::from_utf8_lossy(&raw[..pos]);
                    for line in hdr.lines() {
                        if let Some((k, v)) = line.split_once(':')
                            && k.trim().eq_ignore_ascii_case("content-length")
                        {
                            content_len = v.trim().parse().unwrap_or(0);
                        }
                    }
                }
                if let Some(end) = header_end
                    && raw.len() >= end + content_len
                {
                    break;
                }
                if raw.len() > 64 * 1024 {
                    break;
                }
            }
            Err(_) => break,
        }
    }
    let req = String::from_utf8_lossy(&raw);
    let first_line = req.lines().next().unwrap_or("");
    let path = first_line.split_whitespace().nth(1).unwrap_or("/");
    let body = header_end
        .and_then(|end| req.get(end..))
        .unwrap_or("")
        .trim();

    let (status_code, resp_json) = match path {
        "/status" => {
            let ui = state.lock().unwrap().ui_state();
            ("200 OK", serde_json::to_string(&ui).unwrap_or_else(|_| "{}".into()))
        }
        "/debug-sync" => {
            let contacts_db = find_contacts_db();
            let history_db = find_commhistory_db();
            let (tables, contacts_columns, phonenumbers_columns) = if let Some(ref db) = contacts_db {
                with_sqlite_conn(db, |conn| {
                    let mut tbls: Vec<String> = list_tables(conn).into_iter().collect();
                    tbls.sort();
                    let mut ccols: Vec<String> = table_columns(conn, "Contacts").into_iter().collect();
                    ccols.sort();
                    let mut pcols: Vec<String> = table_columns(conn, "PhoneNumbers").into_iter().collect();
                    pcols.sort();
                    Ok((tbls, ccols, pcols))
                })
                .unwrap_or_default()
            } else {
                Default::default()
            };
            let (contacts, contacts_error) = load_sailfish_contacts_diag(false);
            let (history, history_error) = load_sailfish_call_history_diag(&contacts);
            let sample_contacts: Vec<String> = contacts.iter().take(3).map(|c| c.name.clone()).collect();
            let payload = serde_json::json!({
                "version": env!("CARGO_PKG_VERSION"),
                "contacts_db": contacts_db.map(|p| p.display().to_string()),
                "contacts_count": contacts.len(),
                "sample_contacts": sample_contacts,
                "contacts_error": contacts_error,
                "tables": tables,
                "contacts_columns": contacts_columns,
                "phonenumbers_columns": phonenumbers_columns,
                "history_db": history_db.map(|p| p.display().to_string()),
                "history_count": history.len(),
                "history_error": history_error,
            });
            ("200 OK", payload.to_string())
        }
        "/sync-phone" => {
            let txs: Vec<Sender<Packet>> = state.lock().unwrap().sessions.values().cloned().collect();
            for tx in txs {
                thread::spawn(move || send_phone_sync(&tx, true));
            }
            ("200 OK", r#"{"ok":true}"#.to_string())
        }
        "/sync-wallpaper" => {
            let st_c = Arc::clone(state);
            thread::spawn(move || send_sailfish_wallpaper(&st_c));
            ("200 OK", r#"{"ok":true}"#.to_string())
        }
        "/scan" => {
            let (id, tcp, disc) = {
                let st = state.lock().unwrap();
                (st.identity.clone(), st.tcp_port, st.discovery_port)
            };
            broadcast_beacon(&id, tcp, disc);
            ("200 OK", r#"{"ok":true}"#.to_string())
        }
        p if p.starts_with("/pair/") => {
            let dev_id = p.trim_start_matches("/pair/").to_string();
            let target = {
                let st = state.lock().unwrap();
                st.devices
                    .get(&dev_id)
                    .map(|d| (format!("{}:{}", d.ip, d.tcp_port), st.identity.clone()))
            };
            if let Some((addr_s, id)) = target {
                let st_c = Arc::clone(state);
                thread::spawn(move || {
                    if let Ok(addr) = addr_s.parse::<SocketAddr>()
                        && let Ok(conn) =
                            EncryptedConnection::connect(addr, &id, Duration::from_secs(5))
                    {
                        handle_session(st_c, conn, true);
                    }
                });
            }
            ("200 OK", r#"{"ok":true}"#.to_string())
        }
        p if p.starts_with("/accept/") => {
            let dev_id = p.trim_start_matches("/accept/");
            if let Some(tx) = state.lock().unwrap().pending_pair_replies.remove(dev_id) {
                let _ = tx.send(true);
            }
            ("200 OK", r#"{"ok":true}"#.to_string())
        }
        p if p.starts_with("/reject/") => {
            let dev_id = p.trim_start_matches("/reject/");
            if let Some(tx) = state.lock().unwrap().pending_pair_replies.remove(dev_id) {
                let _ = tx.send(false);
            }
            ("200 OK", r#"{"ok":true}"#.to_string())
        }
        p if p.starts_with("/connect-ip/") => {
            let ip_port = p.trim_start_matches("/connect-ip/");
            let addr_s = if ip_port.contains(':') {
                ip_port.to_string()
            } else {
                format!("{ip_port}:{DEFAULT_TCP_PORT}")
            };
            let id = state.lock().unwrap().identity.clone();
            let st_c = Arc::clone(state);
            thread::spawn(move || {
                if let Ok(addr) = addr_s.parse::<SocketAddr>()
                    && let Ok(conn) =
                        EncryptedConnection::connect(addr, &id, Duration::from_secs(5))
                {
                    handle_session(st_c, conn, true);
                }
            });
            ("200 OK", r#"{"ok":true}"#.to_string())
        }
        p if p.starts_with("/media/") => {
            let action = p.trim_start_matches("/media/").to_string();
            state
                .lock()
                .unwrap()
                .broadcast_to_paired(Packet::MediaCmd { action });
            ("200 OK", r#"{"ok":true}"#.to_string())
        }
        "/ping" => {
            state.lock().unwrap().broadcast_to_paired(Packet::Ping {
                message: Some("Ping from Sailfish OS".to_string()),
            });
            ("200 OK", r#"{"ok":true}"#.to_string())
        }
        "/call/simulate" => {
            #[derive(Deserialize)]
            struct SimCall {
                #[serde(default = "default_sim_num")]
                number: String,
                contact_name: Option<String>,
            }
            fn default_sim_num() -> String {
                "+380 67 123 45 67".to_string()
            }
            let req = serde_json::from_str::<SimCall>(body).unwrap_or(SimCall {
                number: default_sim_num(),
                contact_name: Some("Sailfish Test Call".to_string()),
            });
            let cid = format!("sim-call-{}", now_secs());
            let (_, avatar_b64) = lookup_contact_by_number(&req.number);
            let info = ActiveCallInfo {
                call_id: cid.clone(),
                state: CallState::Ringing,
                number: req.number.clone(),
                contact_name: req.contact_name.clone(),
                audio_on_laptop: false,
                avatar_b64: avatar_b64.clone(),
            };
            let mut st = state.lock().unwrap();
            st.active_call = Some(info);
            st.broadcast_to_paired(Packet::CallEvent {
                call_id: cid,
                state: CallState::Ringing,
                number: req.number,
                contact_name: req.contact_name,
                audio_on_laptop: false,
                avatar_b64,
            });
            ("200 OK", r#"{"ok":true}"#.to_string())
        }
        "/notify" => {
            #[derive(Deserialize)]
            struct ReqNotif {
                app: String,
                title: String,
                body: String,
            }
            if let Ok(n) = serde_json::from_str::<ReqNotif>(body) {
                let avatar_b64 = lookup_avatar_by_query(&n.title);
                state
                    .lock()
                    .unwrap()
                    .broadcast_to_paired(Packet::Notification {
                        id: format!("manual-{}", now_secs()),
                        app: n.app,
                        title: n.title,
                        body: n.body,
                        timestamp: now_secs(),
                        avatar_b64,
                    });
            }
            ("200 OK", r#"{"ok":true}"#.to_string())
        }
        "/clipboard" => {
            if !body.is_empty() {
                state
                    .lock()
                    .unwrap()
                    .broadcast_to_paired(Packet::Clipboard {
                        text: body.to_string(),
                    });
            }
            ("200 OK", r#"{"ok":true}"#.to_string())
        }
        "/sftp/toggle" => {
            let txs: Vec<Sender<Packet>> = {
                let mut st = state.lock().unwrap();
                st.sftp_enabled = !st.sftp_enabled;
                st.sessions.values().cloned().collect()
            };
            for tx in txs {
                send_status_and_sftp(state, &tx);
            }
            ("200 OK", r#"{"ok":true}"#.to_string())
        }
        "/hotspot/toggle" | "/hotspot/enable" | "/hotspot/disable" => {
            let target = match path {
                "/hotspot/enable" => true,
                "/hotspot/disable" => false,
                _ => !read_sailfish_hotspot().enabled,
            };
            let ok = set_sailfish_hotspot(target);
            let (id, tcp, disc, txs) = {
                let st = state.lock().unwrap();
                (
                    st.identity.clone(),
                    st.tcp_port,
                    st.discovery_port,
                    st.sessions.values().cloned().collect::<Vec<_>>(),
                )
            };
            for tx in txs {
                send_status_and_sftp(state, &tx);
            }
            if target {
                thread::spawn(move || {
                    for delay in [800u64, 2000, 3500] {
                        thread::sleep(Duration::from_millis(delay));
                        broadcast_beacon(&id, tcp, disc);
                    }
                });
            }
            (
                "200 OK",
                format!(r#"{{"ok":{ok},"enabled":{target}}}"#),
            )
        }
        p if p.starts_with("/unpair/") => {
            let dev_id = p.trim_start_matches("/unpair/");
            let mut st = state.lock().unwrap();
            if let Some(tx) = st.sessions.get(dev_id) {
                let _ = tx.send(Packet::Unpair);
            }
            st.store.remove(dev_id);
            if let Some(d) = st.devices.get_mut(dev_id) {
                d.paired = false;
                d.connected = false;
            }
            ("200 OK", r#"{"ok":true}"#.to_string())
        }
        _ => ("404 Not Found", r#"{"error":"not-found"}"#.to_string()),
    };

    let response = format!(
        "HTTP/1.1 {status_code}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
        resp_json.len(),
        resp_json
    );
    let _ = stream.write_all(response.as_bytes());
}

fn main() {
    let tcp_port: u16 = std::env::var("EON_MOBILE_TCP_PORT")
        .ok()
        .and_then(|s| s.parse().ok())
        .unwrap_or(DEFAULT_TCP_PORT);
    let disc_port: u16 = std::env::var("EON_MOBILE_DISCOVERY_PORT")
        .ok()
        .and_then(|s| s.parse().ok())
        .unwrap_or(DEFAULT_DISCOVERY_PORT);
    let ui_port: u16 = std::env::var("EON_MOBILE_UI_PORT")
        .ok()
        .and_then(|s| s.parse().ok())
        .unwrap_or(LOCAL_UI_PORT);

    let cfg = config_dir();
    let identity =
        DeviceIdentity::load_or_create(&cfg.join("identity.json"), &phone_name(), "sailfish")
            .expect("failed to load or create mobile identity");
    let store = PeerStore::load(&cfg.join("peers.json"));

    let mut initial_devices = HashMap::new();
    for rec in store.all() {
        initial_devices.insert(
            rec.device_id.clone(),
            PcDeviceView {
                device_id: rec.device_id,
                device_name: rec.device_name,
                platform: rec.platform,
                ip: rec.last_ip,
                tcp_port: rec.tcp_port,
                pubkey_hex: rec.pubkey_hex,
                paired: true,
                connected: false,
                pending_pair: false,
                pin: String::new(),
            },
        );
    }

    let state = Arc::new(Mutex::new(MobileState {
        identity: identity.clone(),
        store,
        tcp_port,
        discovery_port: disc_port,
        sftp_enabled: true,
        sftp_user: current_username(),
        last_clipboard: String::new(),
        active_call: None,
        pending_dial_on_laptop: false,
        devices: initial_devices,
        sessions: HashMap::new(),
        pending_pair_replies: HashMap::new(),
    }));

    // 1. Lipstick D-Bus notification watcher + oFono voice call watcher
    spawn_lipstick_notification_watcher(Arc::clone(&state));
    spawn_ofono_call_watcher(Arc::clone(&state));

    // 2. UDP LAN discovery listener
    let st_udp = Arc::clone(&state);
    thread::spawn(move || {
        let Ok(sock) = UdpSocket::bind(("0.0.0.0", disc_port)) else {
            return;
        };
        let mut buf = [0u8; 4096];
        loop {
            let Ok((n, src)) = sock.recv_from(&mut buf) else {
                continue;
            };
            let Ok(beacon) = serde_json::from_slice::<DiscoveryBeacon>(&buf[..n]) else {
                continue;
            };
            if beacon.proto != PROTOCOL_VERSION {
                continue;
            }
            let auto_connect_target = {
                let mut st = st_udp.lock().unwrap();
                if beacon.device_id == st.identity.device_id {
                    continue;
                }
                let trusted = st.store.is_trusted(&beacon.device_id, &beacon.pubkey_hex);
                let connected = st.sessions.contains_key(&beacon.device_id);
                let dev = st
                    .devices
                    .entry(beacon.device_id.clone())
                    .or_insert_with(|| PcDeviceView {
                        device_id: beacon.device_id.clone(),
                        device_name: beacon.device_name.clone(),
                        platform: beacon.platform.clone(),
                        ip: src.ip().to_string(),
                        tcp_port: beacon.tcp_port,
                        pubkey_hex: beacon.pubkey_hex.clone(),
                        paired: trusted,
                        connected,
                        pending_pair: false,
                        pin: String::new(),
                    });
                dev.device_name = beacon.device_name;
                dev.ip = src.ip().to_string();
                dev.tcp_port = beacon.tcp_port;
                dev.pubkey_hex = beacon.pubkey_hex;
                dev.paired = trusted;
                if trusted && !connected {
                    Some((
                        SocketAddr::new(src.ip(), beacon.tcp_port),
                        st.identity.clone(),
                    ))
                } else {
                    None
                }
            };
            if let Some((addr, id_c)) = auto_connect_target {
                let st_c = Arc::clone(&st_udp);
                thread::spawn(move || {
                    if let Ok(conn) =
                        EncryptedConnection::connect(addr, &id_c, Duration::from_secs(4))
                    {
                        handle_session(st_c, conn, true);
                    }
                });
            }
        }
    });

    // 3. Periodic discovery broadcaster
    let id_b = identity.clone();
    thread::spawn(move || {
        loop {
            broadcast_beacon(&id_b, tcp_port, disc_port);
            thread::sleep(Duration::from_secs(10));
        }
    });

    // 4. Encrypted TCP listener for incoming EON-DE connections
    let st_tcp = Arc::clone(&state);
    thread::spawn(move || {
        let Ok(listener) = TcpListener::bind(("0.0.0.0", tcp_port)) else {
            return;
        };
        for incoming in listener.incoming().flatten() {
            let Ok(peer_addr) = incoming.peer_addr() else {
                continue;
            };
            let st_c = Arc::clone(&st_tcp);
            let id_c = identity.clone();
            thread::spawn(move || {
                if let Ok(conn) = EncryptedConnection::accept(incoming, peer_addr, &id_c) {
                    handle_session(st_c, conn, false);
                }
            });
        }
    });

    // 5. Localhost HTTP JSON API for Sailfish Silica QML UI
    let ui_listener =
        TcpListener::bind(("127.0.0.1", ui_port)).expect("failed to bind localhost UI API");
    for conn in ui_listener.incoming().flatten() {
        let st_ui = Arc::clone(&state);
        thread::spawn(move || handle_http_ui_request(&st_ui, conn));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_legacy_sailfish_3_schema() {
        let conn = rusqlite::Connection::open_in_memory().unwrap();
        conn.execute_batch(
            "CREATE TABLE Contacts (contactId INTEGER PRIMARY KEY, displayLabel TEXT, firstName TEXT, lastName TEXT, syncTarget TEXT);
             CREATE TABLE PhoneNumbers (contactId INTEGER, phoneNumber TEXT);
             CREATE TABLE Avatars (contactId INTEGER, imageUrl TEXT);
             INSERT INTO Contacts VALUES (1, 'Olena Koval', 'Olena', 'Koval', 'aggregate');
             INSERT INTO Contacts VALUES (2, 'Olena Koval', 'Olena', 'Koval', 'local');
             INSERT INTO Contacts VALUES (3, '', 'Taras', 'Shevchenko', 'local');
             INSERT INTO PhoneNumbers VALUES (1, '+380501112233');
             INSERT INTO PhoneNumbers VALUES (2, '0501112233');
             INSERT INTO PhoneNumbers VALUES (3, '+380671234567');",
        )
        .unwrap();

        let contacts = query_sailfish_contacts_from_conn(&conn, false).unwrap();
        assert_eq!(contacts.len(), 2);
        assert_eq!(contacts[0].name, "Olena Koval");
        assert_eq!(contacts[0].number, "+380501112233");
        assert_eq!(contacts[1].name, "Taras Shevchenko");
    }

    #[test]
    fn reads_modern_sailfish_4_5_schema_and_filters_deleted() {
        let conn = rusqlite::Connection::open_in_memory().unwrap();
        conn.execute_batch(
            "CREATE TABLE Collections (collectionId INTEGER PRIMARY KEY, name TEXT);
             CREATE TABLE Contacts (contactId INTEGER PRIMARY KEY, collectionId INTEGER, deleted TEXT);
             CREATE TABLE DisplayLabels (contactId INTEGER, displayLabel TEXT);
             CREATE TABLE Names (contactId INTEGER, firstName TEXT, lastName TEXT);
             CREATE TABLE PhoneNumbers (contactId INTEGER, number TEXT);
             CREATE TABLE Avatars (contactId INTEGER, imageUrl TEXT);
             INSERT INTO Collections VALUES (1, 'aggregate');
             INSERT INTO Collections VALUES (2, 'local');
             INSERT INTO Contacts VALUES (10, 1, NULL);
             INSERT INTO Contacts VALUES (11, 2, '');
             INSERT INTO Contacts VALUES (12, 2, '2026-01-01T00:00:00Z');
             INSERT INTO Contacts VALUES (13, 2, NULL);
             INSERT INTO DisplayLabels VALUES (10, 'Andrii Melnyk');
             INSERT INTO Names VALUES (11, 'Andrii', 'M');
             INSERT INTO DisplayLabels VALUES (12, 'Deleted User');
             INSERT INTO Names VALUES (13, 'Sofiia', 'Kravets');
             INSERT INTO PhoneNumbers VALUES (10, '+380991112233');
             INSERT INTO PhoneNumbers VALUES (11, '099 111 22 33');
             INSERT INTO PhoneNumbers VALUES (12, '+380990000000');
             INSERT INTO PhoneNumbers VALUES (13, '+380631234567');",
        )
        .unwrap();

        let contacts = query_sailfish_contacts_from_conn(&conn, false).unwrap();
        assert_eq!(contacts.len(), 2);
        assert_eq!(contacts[0].name, "Andrii Melnyk");
        assert_eq!(contacts[0].number, "+380991112233");
        assert_eq!(contacts[1].name, "Sofiia Kravets");
    }
}
