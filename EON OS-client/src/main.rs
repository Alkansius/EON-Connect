//! EON Connect desktop daemon (`eon-connect`) for EON-DE.
//! Implements custom `eon-connect/1` protocol (UDP discovery + X25519 + ChaCha20-Poly1305)
//! to synchronize Sailfish OS smartphones with EON Control Center, Files (Nautilus SFTP),
//! clipboard, and EON Music (MPRIS2).

use std::collections::HashMap;
use std::fs::{self, File};
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, UdpSocket};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::mpsc::{self, Receiver, Sender};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use eon_connect_proto::crypto::{DeviceIdentity, base64_decode, base64_encode, sha256_hex};
use eon_connect_proto::packet::{CallAction, CallState, DiscoveryBeacon, Packet};
use eon_connect_proto::store::{PeerRecord, PeerStore};
use eon_connect_proto::transport::{EncryptedConnection, broadcast_beacon};
use eon_connect_proto::{DEFAULT_DISCOVERY_PORT, DEFAULT_TCP_PORT, PROTOCOL_VERSION};
use serde::{Deserialize, Serialize};

const SOCK_CONNECT: &str = "eon-connect.sock";
const SOCK_CONTROL: &str = "eon-control.sock";
const STATE_FILE: &str = "eon-connect-state.json";
const PHONE_DATA_FILE: &str = "eon-connect-phone.json";
const MAX_CLIPBOARD_BYTES: usize = 64 * 1024;
const MAX_WALLPAPER_BYTES: usize = 6 * 1024 * 1024;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DeviceView {
    pub device_id: String,
    pub device_name: String,
    pub platform: String,
    pub ip: String,
    pub tcp_port: u16,
    pub pubkey_hex: String,
    pub paired: bool,
    pub connected: bool,
    pub pending_pair: bool,
    pub pin: String,
    pub battery_pct: Option<u8>,
    pub charging: bool,
    pub network: Option<String>,
    pub model: Option<String>,
    pub sftp_url: Option<String>,
    pub allow_notifications: bool,
    pub allow_clipboard: bool,
    pub allow_media: bool,
    pub allow_sftp: bool,
    #[serde(default = "default_true")]
    pub allow_wallpaper: bool,
    #[serde(default)]
    pub hotspot_enabled: bool,
    #[serde(default)]
    pub hotspot_ssid: Option<String>,
    #[serde(default)]
    pub hotspot_passphrase: Option<String>,
    #[serde(default)]
    pub bridge_ip: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ActiveCallView {
    pub device_id: String,
    pub device_name: String,
    pub call_id: String,
    pub state: CallState,
    pub number: String,
    pub contact_name: Option<String>,
    pub audio_on_laptop: bool,
    pub muted: bool,
    #[serde(default)]
    pub avatar_path: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CachedContact {
    pub name: String,
    pub number: String,
    #[serde(default)]
    pub avatar_path: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CachedCallHistory {
    pub number: String,
    #[serde(default)]
    pub contact_name: Option<String>,
    pub direction: String,
    pub timestamp: u64,
    #[serde(default)]
    pub duration_secs: u64,
    #[serde(default)]
    pub avatar_path: Option<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct PhoneDataSnapshot {
    pub contacts: Vec<CachedContact>,
    pub history: Vec<CachedCallHistory>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ConnectStateSnapshot {
    pub device_id: String,
    pub device_name: String,
    pub pubkey_short: String,
    pub tcp_port: u16,
    #[serde(default)]
    pub contacts_count: usize,
    #[serde(default)]
    pub history_count: usize,
    pub active_call: Option<ActiveCallView>,
    pub devices: Vec<DeviceView>,
}

struct LiveSession {
    tx: Sender<Packet>,
}

struct DaemonState {
    identity: DeviceIdentity,
    store: PeerStore,
    tcp_port: u16,
    discovery_port: u16,
    active_call: Option<ActiveCallView>,
    phone_data: PhoneDataSnapshot,
    devices: HashMap<String, DeviceView>,
    sessions: HashMap<String, LiveSession>,
    pending_pair_replies: HashMap<String, Sender<bool>>,
    last_clipboard_hash: String,
    last_wallpaper_hash: String,
}

fn default_true() -> bool {
    true
}

impl DaemonState {
    fn snapshot(&self) -> ConnectStateSnapshot {
        let mut devices: Vec<DeviceView> = self.devices.values().cloned().collect();
        devices.sort_by(|a, b| {
            b.connected
                .cmp(&a.connected)
                .then(b.paired.cmp(&a.paired))
                .then(a.device_name.to_lowercase().cmp(&b.device_name.to_lowercase()))
        });
        let pub_hex = self.identity.public_hex();
        ConnectStateSnapshot {
            device_id: self.identity.device_id.clone(),
            device_name: self.identity.device_name.clone(),
            pubkey_short: pub_hex.chars().take(12).collect(),
            tcp_port: self.tcp_port,
            contacts_count: self.phone_data.contacts.len(),
            history_count: self.phone_data.history.len(),
            active_call: self.active_call.clone(),
            devices,
        }
    }

    fn persist_snapshot(&self) {
        let path = runtime_path(STATE_FILE);
        if let Ok(json) = serde_json::to_string_pretty(&self.snapshot()) {
            let tmp = path.with_extension("json.tmp");
            if fs::write(&tmp, &json).is_ok() {
                let _ = fs::rename(&tmp, &path);
            } else {
                let _ = fs::write(&path, &json);
            }
        }
    }

    fn persist_phone_data(&self) {
        let path = runtime_path(PHONE_DATA_FILE);
        if let Ok(json) = serde_json::to_string(&self.phone_data) {
            let tmp = path.with_extension("json.tmp");
            if fs::write(&tmp, &json).is_ok() {
                let _ = fs::rename(&tmp, &path);
            } else {
                let _ = fs::write(&path, &json);
            }
            // Also persist across restarts in ~/.cache/eon-de/eon-connect-phone.json
            let cache_p = phone_data_cache_path();
            if let Some(parent) = cache_p.parent() {
                let _ = fs::create_dir_all(parent);
            }
            let _ = fs::write(&cache_p, &json);
        }
    }

    fn lookup_cached_avatar(&self, number: Option<&str>, name: Option<&str>) -> Option<String> {
        if let Some(num) = number {
            let tail = digits_tail(num);
            if tail.len() >= 5
                && let Some(c) = self
                    .phone_data
                    .contacts
                    .iter()
                    .find(|c| c.avatar_path.is_some() && digits_tail(&c.number) == tail)
            {
                return c.avatar_path.clone();
            }
        }
        if let Some(nm) = name {
            let low = nm.trim().to_lowercase();
            if !low.is_empty()
                && let Some(c) = self
                    .phone_data
                    .contacts
                    .iter()
                    .find(|c| c.avatar_path.is_some() && c.name.to_lowercase() == low)
            {
                return c.avatar_path.clone();
            }
        }
        None
    }
}

fn digits_tail(s: &str) -> String {
    let digits: String = s.chars().filter(|c| c.is_ascii_digit()).collect();
    if digits.len() > 9 {
        digits[digits.len() - 9..].to_string()
    } else {
        digits
    }
}

fn phone_data_cache_path() -> PathBuf {
    let base = std::env::var("XDG_CACHE_HOME")
        .ok()
        .filter(|s| !s.trim().is_empty())
        .map(PathBuf::from)
        .or_else(|| {
            std::env::var("HOME")
                .ok()
                .map(|h| PathBuf::from(h).join(".cache"))
        })
        .unwrap_or_else(|| PathBuf::from("/tmp"));
    base.join("eon-de").join("eon-connect-phone.json")
}

fn load_cached_phone_data() -> PhoneDataSnapshot {
    let p = phone_data_cache_path();
    fs::read_to_string(&p)
        .ok()
        .and_then(|raw| serde_json::from_str::<PhoneDataSnapshot>(&raw).ok())
        .unwrap_or_default()
}

fn avatars_cache_dir() -> PathBuf {
    let base = std::env::var("XDG_CACHE_HOME")
        .ok()
        .filter(|s| !s.trim().is_empty())
        .map(PathBuf::from)
        .or_else(|| {
            std::env::var("HOME")
                .ok()
                .filter(|s| !s.trim().is_empty())
                .map(|h| PathBuf::from(h).join(".cache"))
        })
        .unwrap_or_else(|| PathBuf::from("/tmp"));
    let dir = base.join("eon-connect").join("avatars");
    let _ = fs::create_dir_all(&dir);
    dir
}

fn save_avatar_b64(b64: &str) -> Option<String> {
    if b64.trim().is_empty() {
        return None;
    }
    let bytes = base64_decode(b64)?;
    if bytes.len() < 16 || bytes.len() > 512_000 {
        return None;
    }
    let ext = if bytes.starts_with(b"\x89PNG") {
        "png"
    } else if bytes.starts_with(b"\xFF\xD8\xFF") {
        "jpg"
    } else if bytes.starts_with(b"RIFF") {
        "webp"
    } else {
        "img"
    };
    let hash = sha256_hex(&bytes);
    let path = avatars_cache_dir().join(format!("{}.{ext}", &hash[..16]));
    if !path.is_file() {
        let _ = fs::write(&path, &bytes);
    }
    Some(path.to_string_lossy().into_owned())
}

fn runtime_dir() -> PathBuf {
    let dir = std::env::var("XDG_RUNTIME_DIR").unwrap_or_else(|_| "/tmp".to_string());
    PathBuf::from(dir)
}

fn runtime_path(name: &str) -> PathBuf {
    runtime_dir().join(name)
}

fn config_dir() -> PathBuf {
    if let Ok(cfg) = std::env::var("XDG_CONFIG_HOME")
        && !cfg.trim().is_empty()
    {
        return PathBuf::from(cfg).join("eon-de");
    }
    if let Ok(home) = std::env::var("HOME")
        && !home.trim().is_empty()
    {
        return PathBuf::from(home).join(".config").join("eon-de");
    }
    PathBuf::from("/tmp/eon-de-connect")
}

fn downloads_dir() -> PathBuf {
    if let Ok(home) = std::env::var("HOME")
        && !home.trim().is_empty()
    {
        let dl = PathBuf::from(home).join("Downloads");
        let _ = fs::create_dir_all(&dl);
        return dl;
    }
    PathBuf::from("/tmp")
}

fn hostname_str() -> String {
    fs::read_to_string("/etc/hostname")
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "EON-DE".to_string())
}

fn now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn send_ipc(socket_name: &str, msg: &str) {
    let path = runtime_path(socket_name);
    if let Ok(mut s) = UnixStream::connect(&path) {
        let _ = s.set_write_timeout(Some(Duration::from_millis(200)));
        let _ = s.write_all(msg.as_bytes());
    }
}

fn send_ipc_with_reply(socket_name: &str, msg: &str) -> Option<String> {
    let path = runtime_path(socket_name);
    let mut s = UnixStream::connect(&path).ok()?;
    let _ = s.set_write_timeout(Some(Duration::from_millis(500)));
    let _ = s.set_read_timeout(Some(Duration::from_secs(3)));
    s.write_all(msg.as_bytes()).ok()?;
    let _ = s.shutdown(std::net::Shutdown::Write);
    let mut out = String::new();
    let _ = s.read_to_string(&mut out);
    Some(out)
}

fn push_control_notification(
    id: &str,
    source: &str,
    app: &str,
    title: &str,
    body: &str,
    ts: u64,
    avatar_path: Option<&str>,
) {
    let payload = serde_json::json!({
        "id": id,
        "source": source,
        "app": app,
        "title": title,
        "body": body,
        "timestamp": ts,
        "avatar_path": avatar_path,
    });
    send_ipc(SOCK_CONTROL, &format!("notif:add:{payload}"));
}

fn dismiss_control_notification(id: &str) {
    send_ipc(SOCK_CONTROL, &format!("notif:dismiss:{id}"));
}

fn push_control_call(call: Option<&ActiveCallView>, _auto_open: bool) {
    match call {
        Some(c) => {
            if let Ok(json) = serde_json::to_string(c) {
                // Slides out the dedicated top-left Call Banner automatically in eon-control
                send_ipc(SOCK_CONTROL, &format!("call:update:{json}"));
            }
        }
        None => send_ipc(SOCK_CONTROL, "call:clear"),
    }
}

fn ensure_local_ssh_pubkey() -> Option<String> {
    let home = std::env::var("HOME").ok()?;
    let ssh_dir = PathBuf::from(&home).join(".ssh");
    let _ = fs::create_dir_all(&ssh_dir);
    let key_path = ssh_dir.join("id_ed25519");
    let pub_path = ssh_dir.join("id_ed25519.pub");

    if !pub_path.is_file() {
        let _ = Command::new("ssh-keygen")
            .args([
                "-t",
                "ed25519",
                "-N",
                "",
                "-C",
                "eon-connect@eon-de",
                "-f",
                &key_path.to_string_lossy(),
            ])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status();
    }
    let line = fs::read_to_string(&pub_path).ok()?;
    let trimmed = line.lines().next()?.trim().to_string();
    if trimmed.starts_with("ssh-") || trimmed.starts_with("ecdsa-") {
        Some(trimmed)
    } else {
        None
    }
}

/// Register the connected Sailfish OS phone in Nautilus's sidebar bookmarks (`gtk-3.0/bookmarks`),
/// trust its SSH host key in `~/.ssh/known_hosts`, and trigger a non-blocking `gio mount` so it
/// shows up right in Files (Nautilus) and on the top-right desktop automatically.
fn ensure_sftp_bookmark_and_mount(url: &str, name: &str, host: &str, port: u16) {
    let home = std::env::var("HOME").unwrap_or_else(|_| "/root".to_string());
    let bm_path = PathBuf::from(&home).join(".config/gtk-3.0/bookmarks");
    if let Some(parent) = bm_path.parent() {
        let _ = fs::create_dir_all(parent);
    }
    let existing = fs::read_to_string(&bm_path).unwrap_or_default();
    let host_tag = format!("@{host}:");
    let mut lines: Vec<String> = existing
        .lines()
        .filter(|l| !l.contains(&host_tag) && !l.starts_with(url))
        .map(String::from)
        .collect();
    lines.push(format!("{url} {name}"));
    let _ = fs::write(&bm_path, format!("{}\n", lines.join("\n")));

    let url_s = url.to_string();
    let host_s = host.to_string();
    thread::spawn(move || {
        let ssh_dir = PathBuf::from(&home).join(".ssh");
        let _ = fs::create_dir_all(&ssh_dir);
        let kh_path = ssh_dir.join("known_hosts");
        let kh_existing = fs::read_to_string(&kh_path).unwrap_or_default();
        if !kh_existing.contains(&host_s) {
            if let Ok(out) = Command::new("ssh-keyscan")
                .args(["-T", "3", "-p", &port.to_string(), &host_s])
                .stdin(Stdio::null())
                .stderr(Stdio::null())
                .output()
            {
                let scanned = String::from_utf8_lossy(&out.stdout);
                if !scanned.trim().is_empty() {
                    if let Ok(mut f) = fs::OpenOptions::new()
                        .create(true)
                        .append(true)
                        .open(&kh_path)
                    {
                        let _ = f.write_all(scanned.as_bytes());
                    }
                }
            }
        }
        let _ = Command::new("gio")
            .args(["mount", &url_s])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status();
    });
}

fn remove_sftp_bookmark(url_opt: Option<&str>) {
    let Some(url) = url_opt else { return };
    let home = std::env::var("HOME").unwrap_or_else(|_| "/root".to_string());
    let bm_path = PathBuf::from(&home).join(".config/gtk-3.0/bookmarks");
    if let Ok(existing) = fs::read_to_string(&bm_path) {
        let kept: Vec<&str> = existing.lines().filter(|l| !l.starts_with(url)).collect();
        let _ = fs::write(
            &bm_path,
            if kept.is_empty() {
                String::new()
            } else {
                format!("{}\n", kept.join("\n"))
            },
        );
    }
    let u = url.to_string();
    thread::spawn(move || {
        let _ = Command::new("gio")
            .args(["mount", "-u", &u])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status();
    });
}

#[derive(Default)]
struct CallAudioBridge {
    loopback_ids: Vec<u32>,
    pw_loopback_children: Vec<std::process::Child>,
    active_gen: u64,
}

static CALL_AUDIO_BRIDGE: std::sync::OnceLock<Mutex<CallAudioBridge>> = std::sync::OnceLock::new();

fn call_audio_bridge() -> &'static Mutex<CallAudioBridge> {
    CALL_AUDIO_BRIDGE.get_or_init(|| Mutex::new(CallAudioBridge::default()))
}

fn pactl_output(args: &[&str]) -> Option<String> {
    let out = Command::new("pactl")
        .args(args)
        .stdin(Stdio::null())
        .stderr(Stdio::null())
        .output()
        .ok()?;
    if out.status.success() {
        Some(String::from_utf8_lossy(&out.stdout).into_owned())
    } else {
        None
    }
}

fn unload_call_loopbacks(ids: Vec<u32>, mut children: Vec<std::process::Child>) {
    for id in ids {
        let _ = Command::new("pactl")
            .args(["unload-module", &id.to_string()])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status();
    }
    for mut ch in children.drain(..) {
        let _ = ch.kill();
        let _ = ch.wait();
    }
}

/// Immediately tear down active Bluetooth HFP ↔ PC speaker/mic loopback bridges.
fn stop_call_audio_bridge() {
    let (ids, children) = {
        let mut br = call_audio_bridge().lock().unwrap();
        br.active_gen = br.active_gen.wrapping_add(1);
        (
            std::mem::take(&mut br.loopback_ids),
            std::mem::take(&mut br.pw_loopback_children),
        )
    };
    if !ids.is_empty() || !children.is_empty() {
        thread::spawn(move || unload_call_loopbacks(ids, children));
    }
}

/// Check if a PipeWire/PulseAudio `bluez_card` is already in an HFP/HSP call profile.
fn card_active_profile(cards_verbose: &str, card_name: &str) -> Option<String> {
    let mut in_card = false;
    for line in cards_verbose.lines() {
        let trimmed = line.trim();
        if let Some(rest) = trimmed.strip_prefix("Name:") {
            in_card = rest.trim() == card_name;
        } else if in_card && let Some(rest) = trimmed.strip_prefix("Active Profile:") {
            return Some(rest.trim().to_string());
        }
    }
    None
}

fn is_hfp_profile(prof: &str) -> bool {
    let low = prof.to_ascii_lowercase();
    low.contains("audio-gateway")
        || low.contains("headset-head-unit")
        || low.contains("headset_head_unit")
        || low.contains("handsfree")
        || low.contains("hfp")
}

/// Connect paired Sailfish OS phone via Bluetooth HFP and bridge both audio directions
/// in PipeWire (`bluez_input` -> PC speakers, PC microphone -> `bluez_output`).
fn prepare_laptop_hfp_audio(phone_name: &str) {
    let target = phone_name.to_ascii_lowercase();
    let phone_label = phone_name.to_string();
    let my_gen = {
        let mut br = call_audio_bridge().lock().unwrap();
        br.active_gen = br.active_gen.wrapping_add(1);
        br.active_gen
    };

    thread::spawn(move || {
        let has_pactl = Command::new("pactl")
            .arg("--version")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .map(|s| s.success())
            .unwrap_or(false);
        let has_pw_loopback = Command::new("pw-loopback")
            .arg("--version")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .map(|s| s.success())
            .unwrap_or(false);
        if !has_pactl && !has_pw_loopback {
            eprintln!(
                "[eon-connect] HFP CallAudioBridge unavailable: neither pactl (pulseaudio-utils) nor pw-loopback (pipewire-tools) is installed"
            );
            return;
        }

        // 1. Find paired Sailfish phone MAC and ensure Bluetooth HFP is connected
        let mut mac_opt: Option<String> = None;
        if let Ok(out) = Command::new("bluetoothctl")
            .args(["devices", "Paired"])
            .stdin(Stdio::null())
            .stderr(Stdio::null())
            .output()
        {
            let text = String::from_utf8_lossy(&out.stdout);
            for line in text.lines() {
                let mut parts = line.splitn(3, ' ');
                let _kw = parts.next();
                let Some(mac) = parts.next() else { continue };
                let name = parts.next().unwrap_or("").to_ascii_lowercase();
                if (!target.is_empty() && name.contains(&target))
                    || name.contains("xperia")
                    || name.contains("sailfish")
                    || name.contains("jolla")
                {
                    mac_opt = Some(mac.to_string());
                    let _ = Command::new("bluetoothctl")
                        .args(["connect", mac])
                        .stdin(Stdio::null())
                        .stdout(Stdio::null())
                        .stderr(Stdio::null())
                        .status();
                    break;
                }
            }
        }
        if mac_opt.is_none() {
            eprintln!("[eon-connect] HFP CallAudioBridge: no paired Sailfish phone matched '{phone_label}' (will scan any active bluez_card)");
        }

        let mac_tag = mac_opt
            .as_deref()
            .map(|m| m.replace(':', "_"))
            .unwrap_or_default();
        let mut switched_cards = std::collections::HashSet::new();

        // 2. Poll PipeWire/PulseAudio up to ~8s for the phone's HFP source/sink nodes
        for _ in 0..18 {
            if call_audio_bridge().lock().unwrap().active_gen != my_gen {
                return;
            }

            // Switch card profile ONCE per card so we never reset SCO negotiation every 450ms!
            if has_pactl
                && let Some(cards) = pactl_output(&["list", "short", "cards"])
            {
                let verbose = pactl_output(&["list", "cards"]).unwrap_or_default();
                let mut candidates: Vec<String> = cards
                    .lines()
                    .filter_map(|l| l.split('\t').nth(1).map(str::to_string))
                    .filter(|c| c.starts_with("bluez_card."))
                    .collect();
                // Prioritize matching MAC tag first
                candidates.sort_by_key(|c| !(!mac_tag.is_empty() && c.contains(&mac_tag)));
                for cname in candidates {
                    if switched_cards.contains(&cname) {
                        continue;
                    }
                    if let Some(active) = card_active_profile(&verbose, &cname)
                        && is_hfp_profile(&active)
                    {
                        switched_cards.insert(cname);
                        continue;
                    }
                    if !mac_tag.is_empty() && !cname.contains(&mac_tag) {
                        // Only switch an unmatched card if it explicitly exposes audio-gateway.
                        if !verbose.contains("audio-gateway") {
                            continue;
                        }
                    }
                    for prof in [
                        "headset-audio-gateway",
                        "audio-gateway",
                        "handsfree_head_unit",
                        "headset_head_unit",
                    ] {
                        if pactl_output(&["set-card-profile", &cname, prof]).is_some() {
                            eprintln!("[eon-connect] switched {cname} -> profile {prof}");
                            switched_cards.insert(cname.clone());
                            break;
                        }
                    }
                }
            }

            let find_bt_node = |list_kind: &str, prefix: &str, skip_monitor: bool| -> Option<String> {
                let txt = pactl_output(&["list", "short", list_kind])?;
                let mut matches: Vec<String> = txt
                    .lines()
                    .filter_map(|l| l.split('\t').nth(1))
                    .filter(|n| n.starts_with(prefix) && (!skip_monitor || !n.ends_with(".monitor")))
                    .map(str::to_string)
                    .collect();
                if !mac_tag.is_empty()
                    && let Some(exact) = matches.iter().find(|n| n.contains(&mac_tag))
                {
                    return Some(exact.clone());
                }
                matches.drain(..).next()
            };

            let bt_source = if has_pactl {
                find_bt_node("sources", "bluez_input.", true)
            } else {
                None
            };
            let bt_sink = if has_pactl {
                find_bt_node("sinks", "bluez_output.", false)
            } else {
                None
            };

            if bt_source.is_some() || bt_sink.is_some() {
                if let Some(ref src) = bt_source {
                    let _ = pactl_output(&["set-source-mute", src, "0"]);
                    let _ = pactl_output(&["set-source-volume", src, "100%"]);
                }
                if let Some(ref snk) = bt_sink {
                    let _ = pactl_output(&["set-sink-mute", snk, "0"]);
                    let _ = pactl_output(&["set-sink-volume", snk, "100%"]);
                }

                let mut loaded = Vec::new();
                let mut pw_children = Vec::new();

                // Phone voice -> Laptop speakers/headphones
                if let Some(ref src) = bt_source {
                    if let Some(id_str) = pactl_output(&[
                        "load-module",
                        "module-loopback",
                        &format!("source={src}"),
                        "sink=@DEFAULT_SINK@",
                        "latency_msec=30",
                        "source_dont_move=true",
                        "sink_dont_move=false",
                    ]) && let Ok(id) = id_str.trim().parse::<u32>()
                    {
                        loaded.push(id);
                    } else if has_pw_loopback
                        && let Ok(ch) = Command::new("pw-loopback")
                            .args([
                                "--capture-props",
                                &format!("node.target={src}"),
                                "--playback-props",
                                "media.class=Stream/Output/Audio",
                            ])
                            .stdin(Stdio::null())
                            .stdout(Stdio::null())
                            .stderr(Stdio::null())
                            .spawn()
                    {
                        pw_children.push(ch);
                    }
                }
                // Laptop microphone -> Phone call uplink
                if let Some(ref snk) = bt_sink {
                    if let Some(id_str) = pactl_output(&[
                        "load-module",
                        "module-loopback",
                        "source=@DEFAULT_SOURCE@",
                        &format!("sink={snk}"),
                        "latency_msec=30",
                        "source_dont_move=false",
                        "sink_dont_move=true",
                    ]) && let Ok(id) = id_str.trim().parse::<u32>()
                    {
                        loaded.push(id);
                    } else if has_pw_loopback
                        && let Ok(ch) = Command::new("pw-loopback")
                            .args([
                                "--playback-props",
                                &format!("node.target={snk}"),
                                "--capture-props",
                                "media.class=Stream/Input/Audio",
                            ])
                            .stdin(Stdio::null())
                            .stdout(Stdio::null())
                            .stderr(Stdio::null())
                            .spawn()
                    {
                        pw_children.push(ch);
                    }
                }

                if !loaded.is_empty() || !pw_children.is_empty() {
                    let (old_ids, old_children) = {
                        let mut br = call_audio_bridge().lock().unwrap();
                        if br.active_gen != my_gen {
                            drop(br);
                            unload_call_loopbacks(loaded, pw_children);
                            return;
                        }
                        (
                            std::mem::replace(&mut br.loopback_ids, loaded),
                            std::mem::replace(&mut br.pw_loopback_children, pw_children),
                        )
                    };
                    unload_call_loopbacks(old_ids, old_children);
                    eprintln!(
                        "[eon-connect] HFP CallAudioBridge active (src={bt_source:?}, sink={bt_sink:?})"
                    );
                    return;
                }
            }
            thread::sleep(Duration::from_millis(450));
        }
        eprintln!(
            "[eon-connect] HFP CallAudioBridge timed out waiting for bluez_input/bluez_output (mac_tag='{mac_tag}')"
        );
    });
}

fn handle_media_cmd(action: &str) {
    match action {
        "volume_up" => {
            let _ = Command::new("eon-dock")
                .arg("--volume-up")
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .spawn();
        }
        "volume_down" => {
            let _ = Command::new("eon-dock")
                .arg("--volume-down")
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .spawn();
        }
        "mute" => {
            let _ = Command::new("eon-dock")
                .arg("--volume-mute")
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .spawn();
        }
        "play_pause" | "next" | "previous" => {
            let method = match action {
                "play_pause" => "PlayPause",
                "next" => "Next",
                "previous" => "Previous",
                _ => return,
            };
            // Forward to active MPRIS2 player (EON Music / Firefox / Showtime) via gdbus
            let script = format!(
                r#"for name in $(gdbus call --session -d org.freedesktop.DBus -o /org/freedesktop/DBus -m org.freedesktop.DBus.ListNames 2>/dev/null | grep -oE 'org\.mpris\.MediaPlayer2\.[^'\''"]+'); do gdbus call --session -d "$name" -o /org/mpris/MediaPlayer2 -m org.mpris.MediaPlayer2.Player.{method} >/dev/null 2>&1 && break; done"#
            );
            let _ = Command::new("sh")
                .args(["-c", &script])
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .spawn();
        }
        _ => {}
    }
}

fn set_wayland_clipboard(text: &str) {
    if let Ok(mut child) = Command::new("wl-copy")
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
    {
        if let Some(mut stdin) = child.stdin.take() {
            let _ = stdin.write_all(text.as_bytes());
        }
        let _ = child.wait();
    }
}

fn broadcast_clipboard_from_pc(state: &Arc<Mutex<DaemonState>>, text: String) -> usize {
    if text.is_empty() || text.len() > MAX_CLIPBOARD_BYTES {
        return 0;
    }
    let digest = sha256_hex(text.as_bytes());
    let targets: Vec<Sender<Packet>> = {
        let mut st = state.lock().unwrap();
        if st.last_clipboard_hash == digest {
            return 0;
        }
        st.last_clipboard_hash = digest;
        st.sessions
            .iter()
            .filter(|(id, _)| {
                st.devices
                    .get(*id)
                    .map(|d| d.allow_clipboard)
                    .unwrap_or(true)
            })
            .map(|(_, s)| s.tx.clone())
            .collect()
    };
    let count = targets.len();
    for tx in targets {
        let _ = tx.send(Packet::Clipboard { text: text.clone() });
    }
    count
}

fn detect_wayland_display() -> Option<String> {
    if let Ok(val) = std::env::var("WAYLAND_DISPLAY")
        && !val.trim().is_empty()
    {
        return Some(val);
    }
    let rt = runtime_dir();
    let entries = fs::read_dir(rt).ok()?;
    for entry in entries.flatten() {
        let name = entry.file_name().to_string_lossy().into_owned();
        if name.starts_with("wayland-") && !name.ends_with(".lock") {
            return Some(name);
        }
    }
    None
}

fn spawn_wayland_clipboard_watcher() {
    let exe = std::env::current_exe().unwrap_or_else(|_| PathBuf::from("eon-connect"));
    thread::spawn(move || {
        loop {
            let Some(wl) = detect_wayland_display() else {
                thread::sleep(Duration::from_secs(2));
                continue;
            };
            match Command::new("wl-paste")
                .args(["--type", "text", "--no-newline", "--watch"])
                .arg(&exe)
                .arg("--push-clipboard")
                .env("WAYLAND_DISPLAY", &wl)
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .spawn()
            {
                Ok(mut child) => {
                    let _ = child.wait();
                }
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                    eprintln!("[eon-connect] wl-paste not found; PC->phone clipboard watcher disabled");
                    return;
                }
                Err(_) => {}
            }
            thread::sleep(Duration::from_secs(2));
        }
    });
}

fn wallpaper_cache_dir() -> PathBuf {
    let base = std::env::var("XDG_DATA_HOME")
        .ok()
        .filter(|s| !s.trim().is_empty())
        .map(PathBuf::from)
        .or_else(|| {
            std::env::var("HOME")
                .ok()
                .map(|h| PathBuf::from(h).join(".local/share"))
        })
        .unwrap_or_else(|| PathBuf::from("/tmp"));
    let dir = base.join("eon-de");
    let _ = fs::create_dir_all(&dir);
    dir
}

fn current_local_wallpaper() -> Option<PathBuf> {
    let saved = config_dir().join("wallpaper");
    if let Ok(raw) = fs::read_to_string(saved) {
        let p = PathBuf::from(raw.trim());
        if p.is_file() {
            return Some(p);
        }
    }
    None
}

fn apply_local_wallpaper(path: &Path) {
    let uri = format!("'file://{}'", path.display());
    for key in ["picture-uri", "picture-uri-dark"] {
        let _ = Command::new("gsettings")
            .args(["set", "org.gnome.desktop.background", key, &uri])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status();
    }
    let saved = config_dir().join("wallpaper");
    if let Some(parent) = saved.parent() {
        let _ = fs::create_dir_all(parent);
    }
    let _ = fs::write(saved, format!("{}\n", path.display()));
}

fn broadcast_wallpaper_from_pc(state: &Arc<Mutex<DaemonState>>, force: bool) -> usize {
    let Some(path) = current_local_wallpaper() else {
        return 0;
    };
    let Ok(bytes) = fs::read(&path) else {
        return 0;
    };
    if bytes.is_empty() || bytes.len() > MAX_WALLPAPER_BYTES {
        return 0;
    }
    let digest = sha256_hex(&bytes);
    let targets: Vec<Sender<Packet>> = {
        let mut st = state.lock().unwrap();
        if !force && st.last_wallpaper_hash == digest {
            return 0;
        }
        st.last_wallpaper_hash = digest.clone();
        st.sessions
            .iter()
            .filter(|(id, _)| {
                st.devices
                    .get(*id)
                    .map(|d| d.allow_wallpaper)
                    .unwrap_or(true)
            })
            .map(|(_, s)| s.tx.clone())
            .collect()
    };
    if targets.is_empty() {
        return 0;
    }
    let filename = path
        .file_name()
        .map(|s| s.to_string_lossy().into_owned())
        .unwrap_or_else(|| "wallpaper.jpg".to_string());
    let data_b64 = base64_encode(&bytes);
    let count = targets.len();
    for tx in targets {
        let _ = tx.send(Packet::WallpaperSync {
            filename: filename.clone(),
            sha256_hex: digest.clone(),
            data_b64: data_b64.clone(),
        });
    }
    count
}

fn spawn_wallpaper_watcher(state: Arc<Mutex<DaemonState>>) {
    thread::spawn(move || {
        loop {
            thread::sleep(Duration::from_secs(3));
            let has_sessions = !state.lock().unwrap().sessions.is_empty();
            if has_sessions {
                let _ = broadcast_wallpaper_from_pc(&state, false);
            }
        }
    });
}

fn handle_session_loop(
    state: Arc<Mutex<DaemonState>>,
    mut conn: EncryptedConnection,
    is_initiator: bool,
) {
    let peer_id = conn.peer.device_id.clone();
    let peer_name = conn.peer.device_name.clone();
    let peer_platform = conn.peer.platform.clone();
    let peer_pubkey = conn.peer.pubkey_hex.clone();
    let peer_pin = conn.peer.pin.clone();
    let peer_ip = conn.peer.peer_addr.ip().to_string();

    let trusted = {
        let st = state.lock().unwrap();
        st.store.is_trusted(&peer_id, &peer_pubkey)
    };

    if !trusted {
        if is_initiator {
            if conn.send(&Packet::PairRequest { pin: peer_pin.clone() }).is_err() {
                return;
            }
            {
                let mut st = state.lock().unwrap();
                if let Some(dev) = st.devices.get_mut(&peer_id) {
                    dev.pending_pair = true;
                    dev.pin = peer_pin.clone();
                }
                st.persist_snapshot();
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
                    if let Some(dev) = st.devices.get_mut(&peer_id) {
                        dev.paired = true;
                        dev.pending_pair = false;
                        dev.connected = true;
                    }
                    st.persist_snapshot();
                }
                _ => {
                    let mut st = state.lock().unwrap();
                    if let Some(dev) = st.devices.get_mut(&peer_id) {
                        dev.pending_pair = false;
                        dev.connected = false;
                    }
                    st.persist_snapshot();
                    return;
                }
            }
        } else {
            // Incoming connection from untrusted peer: wait for PairRequest
            match conn.recv() {
                Ok(Packet::PairRequest { .. }) => {
                    let (reply_tx, reply_rx) = mpsc::channel::<bool>();
                    {
                        let mut st = state.lock().unwrap();
                        let entry = st.devices.entry(peer_id.clone()).or_insert_with(|| DeviceView {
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
                            battery_pct: None,
                            charging: false,
                            network: None,
                            model: None,
                            sftp_url: None,
                            allow_notifications: true,
                            allow_clipboard: true,
                            allow_media: true,
                            allow_sftp: true,
                            allow_wallpaper: true,
                            hotspot_enabled: false,
                            hotspot_ssid: None,
                            hotspot_passphrase: None,
                            bridge_ip: None,
                        });
                        entry.pending_pair = true;
                        entry.pin = peer_pin.clone();
                        entry.ip = peer_ip.clone();
                        st.pending_pair_replies.insert(peer_id.clone(), reply_tx);
                        st.persist_snapshot();
                    }

                    push_control_notification(
                        &format!("pair-{peer_id}"),
                        "phone",
                        "My Phone",
                        &format!("Pair with {peer_name}?"),
                        &format!("PIN: {peer_pin} — open Settings -> My Phone to accept."),
                        now_secs(),
                        None,
                    );

                    let accepted = reply_rx
                        .recv_timeout(Duration::from_secs(60))
                        .unwrap_or(false);
                    {
                        let mut st = state.lock().unwrap();
                        st.pending_pair_replies.remove(&peer_id);
                    }
                    let _ = conn.send(&Packet::PairResponse { accepted });
                    if !accepted {
                        let mut st = state.lock().unwrap();
                        if let Some(dev) = st.devices.get_mut(&peer_id) {
                            dev.pending_pair = false;
                        }
                        st.persist_snapshot();
                        return;
                    }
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
                    if let Some(dev) = st.devices.get_mut(&peer_id) {
                        dev.paired = true;
                        dev.pending_pair = false;
                        dev.connected = true;
                    }
                    st.persist_snapshot();
                }
                _ => return,
            }
        }
    }

    // Authenticated session active!
    let (tx, rx): (Sender<Packet>, Receiver<Packet>) = mpsc::channel();
    {
        let mut st = state.lock().unwrap();
        let rec = st.store.get(&peer_id).cloned();
        let dev = st.devices.entry(peer_id.clone()).or_insert_with(|| DeviceView {
            device_id: peer_id.clone(),
            device_name: peer_name.clone(),
            platform: peer_platform.clone(),
            ip: peer_ip.clone(),
            tcp_port: rec.as_ref().map(|r| r.tcp_port).unwrap_or(DEFAULT_TCP_PORT),
            pubkey_hex: peer_pubkey.clone(),
            paired: true,
            connected: true,
            pending_pair: false,
            pin: peer_pin.clone(),
            battery_pct: None,
            charging: false,
            network: None,
            model: None,
            sftp_url: None,
            allow_notifications: rec.as_ref().map(|r| r.allow_notifications).unwrap_or(true),
            allow_clipboard: rec.as_ref().map(|r| r.allow_clipboard).unwrap_or(true),
            allow_media: rec.as_ref().map(|r| r.allow_media).unwrap_or(true),
            allow_sftp: rec.as_ref().map(|r| r.allow_sftp).unwrap_or(true),
            allow_wallpaper: rec.as_ref().map(|r| r.allow_wallpaper).unwrap_or(true),
            hotspot_enabled: false,
            hotspot_ssid: rec.as_ref().and_then(|r| r.hotspot_ssid.clone()),
            hotspot_passphrase: rec.as_ref().and_then(|r| r.hotspot_passphrase.clone()),
            bridge_ip: None,
        });
        dev.paired = true;
        dev.connected = true;
        dev.pending_pair = false;
        dev.ip = peer_ip.clone();
        st.sessions.insert(peer_id.clone(), LiveSession { tx: tx.clone() });
        st.persist_snapshot();
    }

    // Automatically authorize this PC's ed25519 SSH public key on the paired Sailfish OS phone
    // over our already-encrypted X25519+ChaCha20-Poly1305 channel so SFTP mounts with zero passwords.
    if let Some(pubkey) = ensure_local_ssh_pubkey() {
        let _ = tx.send(Packet::SshAuthorizeKey { public_key: pubkey });
    }
    let _ = tx.send(Packet::RequestPhoneSync);
    {
        let st_retry = Arc::clone(&state);
        let peer_retry = peer_id.clone();
        let tx_retry = tx.clone();
        thread::spawn(move || {
            thread::sleep(Duration::from_secs(4));
            let need_retry = {
                let st = st_retry.lock().unwrap();
                st.sessions.contains_key(&peer_retry) && st.phone_data.contacts.is_empty()
            };
            if need_retry {
                let _ = tx_retry.send(Packet::RequestPhoneSync);
            }
        });
    }

    let _ = conn.set_read_timeout(Some(Duration::from_millis(250)));

    struct ActiveTransfer {
        path: PathBuf,
        filename: String,
        file: File,
        buf_all: Vec<u8>,
    }
    let mut transfers: HashMap<String, ActiveTransfer> = HashMap::new();

    'session: loop {
        // Flush outbound packets
        while let Ok(pkt) = rx.try_recv() {
            if let Err(e) = conn.send(&pkt) {
                eprintln!("[eon-connect] send error to {peer_name}: {e}");
                break 'session;
            }
        }

        match conn.recv() {
            Ok(pkt) => {
                let perms = {
                    let st = state.lock().unwrap();
                    st.devices
                        .get(&peer_id)
                        .map(|d| (d.allow_notifications, d.allow_clipboard, d.allow_media, d.allow_sftp, d.allow_wallpaper))
                        .unwrap_or((true, true, true, true, true))
                };
                match pkt {
                    Packet::Status {
                        battery_pct,
                        charging,
                        network,
                        model,
                        ..
                    } => {
                        let mut st = state.lock().unwrap();
                        if let Some(dev) = st.devices.get_mut(&peer_id) {
                            dev.battery_pct = battery_pct;
                            dev.charging = charging;
                            dev.network = network;
                            dev.model = model;
                        }
                        st.persist_snapshot();
                    }
                    Packet::SftpInfo {
                        enabled,
                        host,
                        port,
                        username,
                        root_path,
                    } => {
                        let mut mount_action: Option<(String, String, String, u16)> = None;
                        let mut unmount_url: Option<String> = None;
                        {
                            let mut st = state.lock().unwrap();
                            if let Some(dev) = st.devices.get_mut(&peer_id) {
                                if enabled && perms.3 {
                                    let eff_host = if host.is_empty() || host == "0.0.0.0" {
                                        dev.ip.clone()
                                    } else {
                                        host
                                    };
                                    let url = format!(
                                        "sftp://{username}@{eff_host}:{port}{root_path}"
                                    );
                                    dev.sftp_url = Some(url.clone());
                                    mount_action =
                                        Some((url, dev.device_name.clone(), eff_host, port));
                                } else {
                                    unmount_url = dev.sftp_url.take();
                                }
                            }
                            st.persist_snapshot();
                        }
                        if let Some((url, dname, h, p)) = mount_action {
                            ensure_sftp_bookmark_and_mount(&url, &dname, &h, p);
                        } else if unmount_url.is_some() {
                            remove_sftp_bookmark(unmount_url.as_deref());
                        }
                    }
                    Packet::Notification {
                        id,
                        app,
                        title,
                        body,
                        timestamp,
                        avatar_b64,
                    } => {
                        if perms.0 {
                            let av = avatar_b64
                                .as_deref()
                                .and_then(save_avatar_b64)
                                .or_else(|| {
                                    state
                                        .lock()
                                        .unwrap()
                                        .lookup_cached_avatar(Some(&title), Some(&title))
                                });
                            push_control_notification(
                                &format!("phone:{peer_id}:{id}"),
                                "phone",
                                &format!("{peer_name} · {app}"),
                                &title,
                                &body,
                                if timestamp == 0 { now_secs() } else { timestamp },
                                av.as_deref(),
                            );
                        }
                    }
                    Packet::NotificationDismiss { id } => {
                        dismiss_control_notification(&format!("phone:{peer_id}:{id}"));
                    }
                    Packet::Clipboard { text } => {
                        if perms.1 && !text.is_empty() && text.len() <= MAX_CLIPBOARD_BYTES {
                            let digest = sha256_hex(text.as_bytes());
                            state.lock().unwrap().last_clipboard_hash = digest;
                            set_wayland_clipboard(&text);
                        }
                    }
                    Packet::WallpaperSync {
                        filename,
                        sha256_hex: expected_hash,
                        data_b64,
                    } => {
                        if perms.4
                            && let Some(bytes) = base64_decode(&data_b64)
                            && !bytes.is_empty()
                            && bytes.len() <= MAX_WALLPAPER_BYTES
                        {
                            let digest = sha256_hex(&bytes);
                            if expected_hash.is_empty() || digest == expected_hash {
                                let ext = Path::new(&filename)
                                    .extension()
                                    .and_then(|e| e.to_str())
                                    .map(|e| e.to_ascii_lowercase())
                                    .filter(|e| matches!(e.as_str(), "jpg" | "jpeg" | "png" | "webp"))
                                    .unwrap_or_else(|| "jpg".to_string());
                                let dst = wallpaper_cache_dir().join(format!("shared-wallpaper.{ext}"));
                                if fs::write(&dst, &bytes).is_ok() {
                                    state.lock().unwrap().last_wallpaper_hash = digest;
                                    apply_local_wallpaper(&dst);
                                    eprintln!("[eon-connect] applied shared wallpaper from {peer_name} -> {}", dst.display());
                                }
                            }
                        }
                    }
                    Packet::RequestWallpaperSync => {
                        if perms.4 {
                            let st_wp = Arc::clone(&state);
                            thread::spawn(move || {
                                let _ = broadcast_wallpaper_from_pc(&st_wp, true);
                            });
                        }
                    }
                    Packet::MediaCmd { action } => {
                        if perms.2 {
                            handle_media_cmd(&action);
                        }
                    }
                    Packet::Ping { message } => {
                        push_control_notification(
                            &format!("ping-{peer_id}-{}", now_secs()),
                            "phone",
                            &peer_name,
                            "Ping from Sailfish OS",
                            message.as_deref().unwrap_or("Your phone is connected!"),
                            now_secs(),
                            None,
                        );
                    }
                    Packet::FileOffer {
                        transfer_id,
                        filename,
                        ..
                    } => {
                        let safe_name = Path::new(&filename)
                            .file_name()
                            .map(|s| s.to_string_lossy().into_owned())
                            .filter(|s| !s.is_empty())
                            .unwrap_or_else(|| format!("eon-file-{transfer_id}"));
                        let dst = downloads_dir().join(&safe_name);
                        if let Ok(file) = File::create(&dst) {
                            transfers.insert(
                                transfer_id,
                                ActiveTransfer {
                                    path: dst,
                                    filename: safe_name,
                                    file,
                                    buf_all: Vec::new(),
                                },
                            );
                        }
                    }
                    Packet::FileChunk {
                        transfer_id,
                        data_b64,
                        ..
                    } => {
                        if let Some(tr) = transfers.get_mut(&transfer_id)
                            && let Some(bytes) = base64_decode(&data_b64)
                        {
                            let _ = tr.file.write_all(&bytes);
                            tr.buf_all.extend_from_slice(&bytes);
                        }
                    }
                    Packet::FileDone {
                        transfer_id,
                        sha256_hex: expected,
                    } => {
                        if let Some(mut tr) = transfers.remove(&transfer_id) {
                            let _ = tr.file.flush();
                            let actual = sha256_hex(&tr.buf_all);
                            let verified = expected.is_empty() || actual == expected;
                            let note = if verified {
                                format!("Saved to {}", tr.path.display())
                            } else {
                                format!("Checksum mismatch: {}", tr.path.display())
                            };
                            push_control_notification(
                                &format!("file-{transfer_id}"),
                                "phone",
                                &peer_name,
                                &format!("Received {}", tr.filename),
                                &note,
                                now_secs(),
                                None,
                            );
                        }
                    }
                    Packet::Unpair => {
                        let mut st = state.lock().unwrap();
                        st.store.remove(&peer_id);
                        if let Some(dev) = st.devices.get_mut(&peer_id) {
                            dev.paired = false;
                            dev.connected = false;
                            dev.sftp_url = None;
                        }
                        st.persist_snapshot();
                        break;
                    }
                    Packet::CallEvent {
                        call_id,
                        state: call_state,
                        number,
                        contact_name,
                        audio_on_laptop,
                        avatar_b64,
                    } => {
                        if matches!(call_state, CallState::Ringing | CallState::Active) {
                            handle_media_cmd("pause");
                        }
                        let inline_av = avatar_b64.as_deref().and_then(save_avatar_b64);
                        let mut st = state.lock().unwrap();
                        let resolved_av = inline_av
                            .or_else(|| {
                                st.active_call
                                    .as_ref()
                                    .filter(|c| c.call_id == call_id)
                                    .and_then(|c| c.avatar_path.clone())
                            })
                            .or_else(|| {
                                st.lookup_cached_avatar(Some(&number), contact_name.as_deref())
                            });
                        if matches!(call_state, CallState::Ended | CallState::Missed) {
                            st.active_call = None;
                            st.persist_snapshot();
                            drop(st);
                            stop_call_audio_bridge();
                            push_control_call(None, false);
                            if call_state == CallState::Missed {
                                let who = contact_name.as_deref().unwrap_or(&number);
                                push_control_notification(
                                    &format!("missed-call-{call_id}"),
                                    "phone",
                                    &peer_name,
                                    "Missed Call",
                                    who,
                                    now_secs(),
                                    resolved_av.as_deref(),
                                );
                            }
                        } else {
                            let prev_muted = st
                                .active_call
                                .as_ref()
                                .filter(|c| c.call_id == call_id)
                                .map(|c| c.muted)
                                .unwrap_or(false);
                            let view = ActiveCallView {
                                device_id: peer_id.clone(),
                                device_name: peer_name.clone(),
                                call_id,
                                state: call_state,
                                number,
                                contact_name,
                                audio_on_laptop,
                                muted: prev_muted,
                                avatar_path: resolved_av,
                            };
                            let should_open = call_state == CallState::Ringing;
                            let should_bridge =
                                call_state == CallState::Active && audio_on_laptop;
                            st.active_call = Some(view.clone());
                            st.persist_snapshot();
                            drop(st);
                            if should_bridge {
                                prepare_laptop_hfp_audio(&peer_name);
                            }
                            push_control_call(Some(&view), should_open);
                        }
                    }
                    Packet::ContactsSync { contacts } => {
                        let cached: Vec<CachedContact> = contacts
                            .into_iter()
                            .map(|c| CachedContact {
                                name: c.name,
                                number: c.number,
                                avatar_path: c.avatar_b64.as_deref().and_then(save_avatar_b64),
                            })
                            .collect();
                        let mut st = state.lock().unwrap();
                        if !cached.is_empty() {
                            st.phone_data.contacts = cached;
                            // Backfill avatars into existing history entries
                            let contacts_snap = st.phone_data.contacts.clone();
                            for h in &mut st.phone_data.history {
                                if h.avatar_path.is_none() {
                                    let tail = digits_tail(&h.number);
                                    if tail.len() >= 5 {
                                        h.avatar_path = contacts_snap
                                            .iter()
                                            .find(|c| {
                                                c.avatar_path.is_some()
                                                    && digits_tail(&c.number) == tail
                                            })
                                            .and_then(|c| c.avatar_path.clone());
                                    }
                                }
                            }
                            eprintln!(
                                "[eon-connect] synced {} contacts from {peer_name}",
                                st.phone_data.contacts.len()
                            );
                            st.persist_phone_data();
                            st.persist_snapshot();
                        }
                    }
                    Packet::CallHistorySync { entries } => {
                        let mut st = state.lock().unwrap();
                        let cached: Vec<CachedCallHistory> = entries
                            .into_iter()
                            .map(|e| {
                                let av = st.lookup_cached_avatar(
                                    Some(&e.number),
                                    e.contact_name.as_deref(),
                                );
                                CachedCallHistory {
                                    number: e.number,
                                    contact_name: e.contact_name,
                                    direction: e.direction,
                                    timestamp: e.timestamp,
                                    duration_secs: e.duration_secs,
                                    avatar_path: av,
                                }
                            })
                            .collect();
                        if !cached.is_empty() {
                            st.phone_data.history = cached;
                            eprintln!(
                                "[eon-connect] synced {} call history entries from {peer_name}",
                                st.phone_data.history.len()
                            );
                            st.persist_phone_data();
                            st.persist_snapshot();
                        }
                    }
                    Packet::HotspotInfo {
                        enabled,
                        ssid,
                        passphrase,
                        bridge_ip,
                    } => {
                        let mut st = state.lock().unwrap();
                        if let Some(dev) = st.devices.get_mut(&peer_id) {
                            dev.hotspot_enabled = enabled;
                            if !ssid.is_empty() {
                                dev.hotspot_ssid = Some(ssid.clone());
                            }
                            if !passphrase.is_empty() {
                                dev.hotspot_passphrase = Some(passphrase.clone());
                            }
                            dev.bridge_ip = bridge_ip;
                        }
                        if !ssid.is_empty()
                            && let Some(rec) = st.store.get_mut(&peer_id)
                        {
                            rec.hotspot_ssid = Some(ssid);
                            if !passphrase.is_empty() {
                                rec.hotspot_passphrase = Some(passphrase);
                            }
                            let _ = st.store.save();
                        }
                        st.persist_snapshot();
                    }
                    Packet::SshKeyAuthorized { ok: true } => {
                        let mount_info = {
                            let st = state.lock().unwrap();
                            st.devices.get(&peer_id).and_then(|d| {
                                d.sftp_url.as_ref().map(|u| {
                                    (u.clone(), d.device_name.clone(), d.ip.clone(), 22u16)
                                })
                            })
                        };
                        if let Some((url, dname, host, port)) = mount_info {
                            ensure_sftp_bookmark_and_mount(&url, &dname, &host, port);
                        }
                    }
                    Packet::SshAuthorizeKey { .. }
                    | Packet::SshKeyAuthorized { ok: false }
                    | Packet::CallCommand { .. }
                    | Packet::DialRequest { .. }
                    | Packet::RequestPhoneSync
                    | Packet::Heartbeat
                    | Packet::PairRequest { .. }
                    | Packet::PairResponse { .. }
                    | Packet::FindMyPhone => {}
                }
            }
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
    if let Some(dev) = st.devices.get_mut(&peer_id) {
        dev.connected = false;
    }
    st.persist_snapshot();
}

fn spawn_connect_to_device(state: Arc<Mutex<DaemonState>>, device_id: String) {
    let target = {
        let st = state.lock().unwrap();
        let identity = st.identity.clone();
        st.devices
            .get(&device_id)
            .map(|d| (format!("{}:{}", d.ip, d.tcp_port), identity))
    };
    let Some((addr_str, identity)) = target else {
        return;
    };
    thread::spawn(move || {
        let Ok(addr) = addr_str.parse::<SocketAddr>() else {
            return;
        };
        if let Ok(conn) = EncryptedConnection::connect(addr, &identity, Duration::from_secs(5)) {
            handle_session_loop(state, conn, true);
        }
    });
}

fn send_file_to_device(state: &Arc<Mutex<DaemonState>>, device_id: &str, file_path: &Path) -> String {
    let Ok(bytes) = fs::read(file_path) else {
        return "err:cannot-read-file".to_string();
    };
    let filename = file_path
        .file_name()
        .map(|s| s.to_string_lossy().into_owned())
        .unwrap_or_else(|| "file.bin".to_string());
    let transfer_id = format!("tx-{}", now_secs());
    let digest = sha256_hex(&bytes);
    let tx = {
        let st = state.lock().unwrap();
        st.sessions.get(device_id).map(|s| s.tx.clone())
    };
    let Some(tx) = tx else {
        return "err:not-connected".to_string();
    };
    let _ = tx.send(Packet::FileOffer {
        transfer_id: transfer_id.clone(),
        filename,
        size: bytes.len() as u64,
    });
    for (idx, chunk) in bytes.chunks(48 * 1024).enumerate() {
        let _ = tx.send(Packet::FileChunk {
            transfer_id: transfer_id.clone(),
            offset: (idx * 48 * 1024) as u64,
            data_b64: base64_encode(chunk),
        });
    }
    let _ = tx.send(Packet::FileDone {
        transfer_id,
        sha256_hex: digest,
    });
    "ok".to_string()
}

fn handle_ipc_command(state: &Arc<Mutex<DaemonState>>, cmd: &str) -> String {
    // Handle raw clipboard payload before splitting on `:` so URLs and multiline text stay intact.
    if let Some(text) = cmd.strip_prefix("clipboard:") {
        let sent = broadcast_clipboard_from_pc(state, text.to_string());
        return format!("ok:{sent}");
    }
    let parts: Vec<&str> = cmd.trim().splitn(4, ':').collect();
    match parts.first().copied().unwrap_or("") {
        "status" => {
            let snap = state.lock().unwrap().snapshot();
            serde_json::to_string(&snap).unwrap_or_else(|_| "{}".to_string())
        }
        "scan" => {
            let (id, tcp, disc) = {
                let st = state.lock().unwrap();
                (st.identity.clone(), st.tcp_port, st.discovery_port)
            };
            broadcast_beacon(&id, tcp, disc);
            "ok".to_string()
        }
        "connect_ip" => {
            let ip = parts.get(1).copied().unwrap_or("").trim();
            let port: u16 = parts
                .get(2)
                .and_then(|p| p.parse().ok())
                .unwrap_or(DEFAULT_TCP_PORT);
            if ip.is_empty() {
                return "err:missing-ip".to_string();
            }
            let addr_str = format!("{ip}:{port}");
            let identity = state.lock().unwrap().identity.clone();
            let st_clone = Arc::clone(state);
            thread::spawn(move || {
                if let Ok(addr) = addr_str.parse::<SocketAddr>()
                    && let Ok(conn) =
                        EncryptedConnection::connect(addr, &identity, Duration::from_secs(5))
                {
                    handle_session_loop(st_clone, conn, true);
                }
            });
            "ok".to_string()
        }
        "pair" => {
            let Some(dev_id) = parts.get(1).copied() else {
                return "err:missing-id".to_string();
            };
            spawn_connect_to_device(Arc::clone(state), dev_id.to_string());
            "ok".to_string()
        }
        "accept" => {
            let Some(dev_id) = parts.get(1).copied() else {
                return "err:missing-id".to_string();
            };
            if let Some(tx) = state.lock().unwrap().pending_pair_replies.remove(dev_id) {
                let _ = tx.send(true);
                return "ok".to_string();
            }
            "err:no-pending-pair".to_string()
        }
        "reject" => {
            let Some(dev_id) = parts.get(1).copied() else {
                return "err:missing-id".to_string();
            };
            if let Some(tx) = state.lock().unwrap().pending_pair_replies.remove(dev_id) {
                let _ = tx.send(false);
                return "ok".to_string();
            }
            "err:no-pending-pair".to_string()
        }
        "unpair" => {
            let Some(dev_id) = parts.get(1).copied() else {
                return "err:missing-id".to_string();
            };
            let mut st = state.lock().unwrap();
            if let Some(sess) = st.sessions.get(dev_id) {
                let _ = sess.tx.send(Packet::Unpair);
            }
            st.store.remove(dev_id);
            if let Some(dev) = st.devices.get_mut(dev_id) {
                dev.paired = false;
                dev.connected = false;
                dev.sftp_url = None;
            }
            st.persist_snapshot();
            "ok".to_string()
        }
        "ping" => {
            let Some(dev_id) = parts.get(1).copied() else {
                return "err:missing-id".to_string();
            };
            let tx = state.lock().unwrap().sessions.get(dev_id).map(|s| s.tx.clone());
            if let Some(tx) = tx {
                let _ = tx.send(Packet::Ping {
                    message: Some("Ping from EON-DE".to_string()),
                });
                "ok".to_string()
            } else {
                "err:not-connected".to_string()
            }
        }
        "find" => {
            let Some(dev_id) = parts.get(1).copied() else {
                return "err:missing-id".to_string();
            };
            let tx = state.lock().unwrap().sessions.get(dev_id).map(|s| s.tx.clone());
            if let Some(tx) = tx {
                let _ = tx.send(Packet::FindMyPhone);
                "ok".to_string()
            } else {
                "err:not-connected".to_string()
            }
        }
        "mount" => {
            let Some(dev_id) = parts.get(1).copied() else {
                return "err:missing-id".to_string();
            };
            let url = state
                .lock()
                .unwrap()
                .devices
                .get(dev_id)
                .and_then(|d| d.sftp_url.clone());
            let Some(url) = url else {
                return "err:no-sftp".to_string();
            };
            thread::spawn(move || {
                let _ = Command::new("gio")
                    .args(["mount", &url])
                    .stdin(Stdio::null())
                    .stdout(Stdio::null())
                    .stderr(Stdio::null())
                    .status();
                let _ = Command::new("nautilus")
                    .arg(&url)
                    .stdin(Stdio::null())
                    .stdout(Stdio::null())
                    .stderr(Stdio::null())
                    .spawn();
            });
            "ok".to_string()
        }
        "send" => {
            let Some(dev_id) = parts.get(1).copied() else {
                return "err:missing-id".to_string();
            };
            let Some(path_str) = parts.get(2).copied() else {
                return "err:missing-path".to_string();
            };
            send_file_to_device(state, dev_id, Path::new(path_str))
        }
        "dial" => {
            // dial:<dev_id_or_empty>:<number>:<audio_on_laptop_0_or_1>
            let dev_hint = parts.get(1).copied().unwrap_or("");
            let Some(number) = parts.get(2).copied().filter(|s| !s.trim().is_empty()) else {
                return "err:missing-number".to_string();
            };
            let on_laptop = parts
                .get(3)
                .copied()
                .map(|v| v == "1" || v == "true")
                .unwrap_or(true);
            let target = {
                let st = state.lock().unwrap();
                let picked_id = if !dev_hint.is_empty() && st.sessions.contains_key(dev_hint) {
                    Some(dev_hint.to_string())
                } else {
                    st.sessions.keys().next().cloned()
                };
                picked_id.and_then(|id| {
                    let tx = st.sessions.get(&id)?.tx.clone();
                    let dname = st
                        .devices
                        .get(&id)
                        .map(|d| d.device_name.clone())
                        .unwrap_or_default();
                    Some((tx, dname))
                })
            };
            if let Some((tx, dname)) = target {
                if on_laptop {
                    prepare_laptop_hfp_audio(&dname);
                }
                let _ = tx.send(Packet::DialRequest {
                    number: number.trim().to_string(),
                    audio_on_laptop: on_laptop,
                });
                "ok".to_string()
            } else {
                "err:not-connected".to_string()
            }
        }
        "sync-phone" => {
            let txs: Vec<Sender<Packet>> = state
                .lock()
                .unwrap()
                .sessions
                .values()
                .map(|s| s.tx.clone())
                .collect();
            for tx in txs {
                let _ = tx.send(Packet::RequestPhoneSync);
            }
            "ok".to_string()
        }
        "call" => {
            let (Some(action_str), Some(dev_id)) = (parts.get(1).copied(), parts.get(2).copied())
            else {
                return "err:invalid-call".to_string();
            };
            let call_id = parts.get(3).copied().unwrap_or("").to_string();
            let action = match action_str {
                "answer" => CallAction::Answer,
                "answer-laptop" => CallAction::AnswerOnLaptop,
                "reject" => CallAction::Reject,
                "hangup" => CallAction::Hangup,
                "mute" => CallAction::Mute,
                "unmute" => CallAction::Unmute,
                _ => return "err:unknown-call-action".to_string(),
            };
            let (tx, dev_name, effective_cid) = {
                let mut st = state.lock().unwrap();
                let cid = if call_id.is_empty() {
                    st.active_call
                        .as_ref()
                        .map(|c| c.call_id.clone())
                        .unwrap_or_default()
                } else {
                    call_id
                };
                if let Some(ref mut c) = st.active_call {
                    match action {
                        CallAction::Mute => c.muted = true,
                        CallAction::Unmute => c.muted = false,
                        CallAction::AnswerOnLaptop => {
                            c.audio_on_laptop = true;
                            c.state = CallState::Active;
                        }
                        CallAction::Answer => {
                            c.audio_on_laptop = false;
                            c.state = CallState::Active;
                        }
                        CallAction::Reject | CallAction::Hangup => {}
                    }
                }
                if matches!(action, CallAction::Reject | CallAction::Hangup) {
                    st.active_call = None;
                }
                let updated_call = st.active_call.clone();
                st.persist_snapshot();
                let dname = st
                    .devices
                    .get(dev_id)
                    .map(|d| d.device_name.clone())
                    .unwrap_or_default();
                let tx = st.sessions.get(dev_id).map(|s| s.tx.clone());
                drop(st);
                push_control_call(updated_call.as_ref(), false);
                (tx, dname, cid)
            };
            if action == CallAction::AnswerOnLaptop {
                prepare_laptop_hfp_audio(&dev_name);
            } else if matches!(action, CallAction::Reject | CallAction::Hangup | CallAction::Answer) {
                stop_call_audio_bridge();
            }
            if let Some(tx) = tx {
                let _ = tx.send(Packet::CallCommand {
                    call_id: effective_cid,
                    action,
                });
                "ok".to_string()
            } else {
                "err:not-connected".to_string()
            }
        }
        "call-audio" => {
            let on_laptop = parts.get(1).copied().unwrap_or("1") == "1";
            let dev_name = {
                let mut st = state.lock().unwrap();
                if let Some(ref mut c) = st.active_call {
                    c.audio_on_laptop = on_laptop;
                    let nm = c.device_name.clone();
                    st.persist_snapshot();
                    nm
                } else {
                    String::new()
                }
            };
            if on_laptop {
                prepare_laptop_hfp_audio(&dev_name);
            } else {
                stop_call_audio_bridge();
            }
            "ok".to_string()
        }
        "perm" => {
            let (Some(dev_id), Some(key), Some(val)) =
                (parts.get(1).copied(), parts.get(2).copied(), parts.get(3).copied())
            else {
                return "err:invalid-perm".to_string();
            };
            let enabled = val == "1" || val == "true";
            let mut st = state.lock().unwrap();
            if let Some(dev) = st.devices.get_mut(dev_id) {
                match key {
                    "notifications" => dev.allow_notifications = enabled,
                    "clipboard" => dev.allow_clipboard = enabled,
                    "media" => dev.allow_media = enabled,
                    "sftp" => dev.allow_sftp = enabled,
                    "wallpaper" => dev.allow_wallpaper = enabled,
                    _ => return "err:unknown-perm".to_string(),
                }
            }
            if let Some(rec) = st.store.get_mut(dev_id) {
                match key {
                    "notifications" => rec.allow_notifications = enabled,
                    "clipboard" => rec.allow_clipboard = enabled,
                    "media" => rec.allow_media = enabled,
                    "sftp" => rec.allow_sftp = enabled,
                    "wallpaper" => rec.allow_wallpaper = enabled,
                    _ => {}
                }
                let _ = st.store.save();
            }
            st.persist_snapshot();
            "ok".to_string()
        }
        "sync-wallpaper" => {
            let st_wp = Arc::clone(state);
            thread::spawn(move || {
                let _ = broadcast_wallpaper_from_pc(&st_wp, true);
            });
            "ok".to_string()
        }
        "bridge" => {
            let Some(dev_id) = parts.get(1).copied() else {
                return "err:missing-id".to_string();
            };
            let (ssid, pass, id_clone, tcp, disc) = {
                let st = state.lock().unwrap();
                let dev = st.devices.get(dev_id);
                let rec = st.store.get(dev_id);
                let ssid = dev
                    .and_then(|d| d.hotspot_ssid.clone())
                    .or_else(|| rec.and_then(|r| r.hotspot_ssid.clone()));
                let pass = dev
                    .and_then(|d| d.hotspot_passphrase.clone())
                    .or_else(|| rec.and_then(|r| r.hotspot_passphrase.clone()));
                (ssid, pass, st.identity.clone(), st.tcp_port, st.discovery_port)
            };
            let Some(ssid) = ssid.filter(|s| !s.is_empty()) else {
                return "err:no-hotspot-ssid".to_string();
            };
            let st_bg = Arc::clone(state);
            let dev_id_s = dev_id.to_string();
            thread::spawn(move || {
                let _ = Command::new("nmcli")
                    .args(["dev", "wifi", "rescan"])
                    .stdin(Stdio::null())
                    .stdout(Stdio::null())
                    .stderr(Stdio::null())
                    .status();
                thread::sleep(Duration::from_millis(900));
                let mut cmd = Command::new("nmcli");
                cmd.args(["dev", "wifi", "connect", &ssid]);
                if let Some(ref p) = pass
                    && !p.is_empty()
                {
                    cmd.args(["password", p]);
                }
                let ok = cmd
                    .stdin(Stdio::null())
                    .stdout(Stdio::null())
                    .stderr(Stdio::null())
                    .status()
                    .map(|s| s.success())
                    .unwrap_or(false);
                if ok {
                    for _ in 0..4 {
                        thread::sleep(Duration::from_millis(800));
                        broadcast_beacon(&id_clone, tcp, disc);
                    }
                    // Also proactively try the Sailfish ConnMan default bridge gateway if still offline
                    let still_offline = !st_bg.lock().unwrap().sessions.contains_key(&dev_id_s);
                    if still_offline {
                        for gw in eon_connect_proto::transport::discovery_target_ips() {
                            let oct = gw.octets();
                            if oct[3] == 1 && !gw.is_broadcast() {
                                let addr = SocketAddr::new(std::net::IpAddr::V4(gw), tcp);
                                if let Ok(conn) = EncryptedConnection::connect(
                                    addr,
                                    &id_clone,
                                    Duration::from_secs(3),
                                ) {
                                    handle_session_loop(Arc::clone(&st_bg), conn, true);
                                    break;
                                }
                            }
                        }
                    }
                }
            });
            "ok".to_string()
        }
        _ => "err:unknown-cmd".to_string(),
    }
}

fn run_daemon(tcp_port: u16, discovery_port: u16) {
    let cfg = config_dir();
    let identity = DeviceIdentity::load_or_create(
        &cfg.join("connect-identity.json"),
        &hostname_str(),
        "eon-de",
    )
    .expect("failed to load or create eon-connect identity");
    let store = PeerStore::load(&cfg.join("connect-peers.json"));

    let mut initial_devices = HashMap::new();
    for rec in store.all() {
        initial_devices.insert(
            rec.device_id.clone(),
            DeviceView {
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
                battery_pct: None,
                charging: false,
                network: None,
                model: None,
                sftp_url: None,
                allow_notifications: rec.allow_notifications,
                allow_clipboard: rec.allow_clipboard,
                allow_media: rec.allow_media,
                allow_sftp: rec.allow_sftp,
                allow_wallpaper: rec.allow_wallpaper,
                hotspot_enabled: false,
                hotspot_ssid: rec.hotspot_ssid,
                hotspot_passphrase: rec.hotspot_passphrase,
                bridge_ip: None,
            },
        );
    }

    let initial_phone_data = load_cached_phone_data();
    let state = Arc::new(Mutex::new(DaemonState {
        identity: identity.clone(),
        store,
        tcp_port,
        discovery_port,
        active_call: None,
        phone_data: initial_phone_data,
        devices: initial_devices,
        sessions: HashMap::new(),
        pending_pair_replies: HashMap::new(),
        last_clipboard_hash: String::new(),
        last_wallpaper_hash: String::new(),
    }));
    {
        let st = state.lock().unwrap();
        st.persist_snapshot();
        st.persist_phone_data();
    }

    // 1. UDP LAN discovery listener
    let st_udp = Arc::clone(&state);
    thread::spawn(move || {
        let Ok(sock) = UdpSocket::bind(("0.0.0.0", discovery_port)) else {
            eprintln!("[eon-connect] udp bind :{discovery_port} failed");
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
            let should_autoconnect = {
                let mut st = st_udp.lock().unwrap();
                if beacon.device_id == st.identity.device_id {
                    continue;
                }
                let trusted = st.store.is_trusted(&beacon.device_id, &beacon.pubkey_hex);
                let already_conn = st.sessions.contains_key(&beacon.device_id);
                let rec = st.store.get(&beacon.device_id).cloned();
                let entry = st
                    .devices
                    .entry(beacon.device_id.clone())
                    .or_insert_with(|| DeviceView {
                        device_id: beacon.device_id.clone(),
                        device_name: beacon.device_name.clone(),
                        platform: beacon.platform.clone(),
                        ip: src.ip().to_string(),
                        tcp_port: beacon.tcp_port,
                        pubkey_hex: beacon.pubkey_hex.clone(),
                        paired: trusted,
                        connected: already_conn,
                        pending_pair: false,
                        pin: String::new(),
                        battery_pct: None,
                        charging: false,
                        network: None,
                        model: None,
                        sftp_url: None,
                        allow_notifications: rec.as_ref().map(|r| r.allow_notifications).unwrap_or(true),
                        allow_clipboard: rec.as_ref().map(|r| r.allow_clipboard).unwrap_or(true),
                        allow_media: rec.as_ref().map(|r| r.allow_media).unwrap_or(true),
                        allow_sftp: rec.as_ref().map(|r| r.allow_sftp).unwrap_or(true),
                        allow_wallpaper: rec.as_ref().map(|r| r.allow_wallpaper).unwrap_or(true),
                        hotspot_enabled: false,
                        hotspot_ssid: rec.as_ref().and_then(|r| r.hotspot_ssid.clone()),
                        hotspot_passphrase: rec.as_ref().and_then(|r| r.hotspot_passphrase.clone()),
                        bridge_ip: None,
                    });
                entry.device_name = beacon.device_name;
                entry.platform = beacon.platform;
                entry.ip = src.ip().to_string();
                entry.tcp_port = beacon.tcp_port;
                entry.pubkey_hex = beacon.pubkey_hex;
                entry.paired = trusted;
                st.persist_snapshot();
                trusted && !already_conn
            };
            if should_autoconnect {
                spawn_connect_to_device(Arc::clone(&st_udp), beacon.device_id);
            }
        }
    });

    // 2. Periodic LAN discovery broadcaster
    let id_bcast = identity.clone();
    thread::spawn(move || {
        loop {
            broadcast_beacon(&id_bcast, tcp_port, discovery_port);
            thread::sleep(Duration::from_secs(10));
        }
    });

    // 3. Encrypted TCP server for incoming Sailfish OS connections
    let st_tcp = Arc::clone(&state);
    thread::spawn(move || {
        let Ok(listener) = TcpListener::bind(("0.0.0.0", tcp_port)) else {
            eprintln!("[eon-connect] tcp bind :{tcp_port} failed");
            return;
        };
        for incoming in listener.incoming().flatten() {
            let Ok(peer_addr) = incoming.peer_addr() else {
                continue;
            };
            let st_conn = Arc::clone(&st_tcp);
            let id_conn = identity.clone();
            thread::spawn(move || {
                if let Ok(conn) = EncryptedConnection::accept(incoming, peer_addr, &id_conn) {
                    handle_session_loop(st_conn, conn, false);
                }
            });
        }
    });

    // 4. Local Unix IPC server ($XDG_RUNTIME_DIR/eon-connect.sock)
    let sock_path = runtime_path(SOCK_CONNECT);
    let _ = fs::remove_file(&sock_path);
    let listener = UnixListener::bind(&sock_path).expect("failed to bind eon-connect.sock");

    // 5. Automatic PC -> Sailfish clipboard & shared wallpaper watchers
    spawn_wayland_clipboard_watcher();
    spawn_wallpaper_watcher(Arc::clone(&state));
    for conn in listener.incoming().flatten() {
        let mut stream = conn;
        let _ = stream.set_read_timeout(Some(Duration::from_millis(500)));
        let mut buf = String::new();
        if stream.read_to_string(&mut buf).is_ok() {
            let reply = handle_ipc_command(&state, &buf);
            let _ = stream.write_all(reply.as_bytes());
        }
    }
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if let Some(first) = args.first().map(String::as_str) {
        match first {
            "--push-clipboard" => {
                let mut buf = Vec::new();
                if std::io::stdin()
                    .take((MAX_CLIPBOARD_BYTES + 1) as u64)
                    .read_to_end(&mut buf)
                    .is_ok()
                    && !buf.is_empty()
                    && buf.len() <= MAX_CLIPBOARD_BYTES
                    && let Ok(text) = String::from_utf8(buf)
                {
                    let _ = send_ipc_with_reply(SOCK_CONNECT, &format!("clipboard:{text}"));
                }
                return;
            }
            "--status" => {
                if let Some(out) = send_ipc_with_reply(SOCK_CONNECT, "status") {
                    println!("{out}");
                }
                return;
            }
            "--scan" => {
                let _ = send_ipc_with_reply(SOCK_CONNECT, "scan");
                return;
            }
            "--connect-ip" if args.len() >= 2 => {
                let port = args.get(2).map(String::as_str).unwrap_or("17171");
                if let Some(out) =
                    send_ipc_with_reply(SOCK_CONNECT, &format!("connect_ip:{}:{port}", args[1]))
                {
                    println!("{out}");
                }
                return;
            }
            "--pair" if args.len() >= 2 => {
                if let Some(out) = send_ipc_with_reply(SOCK_CONNECT, &format!("pair:{}", args[1])) {
                    println!("{out}");
                }
                return;
            }
            "--accept" if args.len() >= 2 => {
                if let Some(out) =
                    send_ipc_with_reply(SOCK_CONNECT, &format!("accept:{}", args[1]))
                {
                    println!("{out}");
                }
                return;
            }
            "--reject" if args.len() >= 2 => {
                if let Some(out) =
                    send_ipc_with_reply(SOCK_CONNECT, &format!("reject:{}", args[1]))
                {
                    println!("{out}");
                }
                return;
            }
            "--unpair" if args.len() >= 2 => {
                if let Some(out) =
                    send_ipc_with_reply(SOCK_CONNECT, &format!("unpair:{}", args[1]))
                {
                    println!("{out}");
                }
                return;
            }
            "--mount" if args.len() >= 2 => {
                if let Some(out) = send_ipc_with_reply(SOCK_CONNECT, &format!("mount:{}", args[1]))
                {
                    println!("{out}");
                }
                return;
            }
            "--ping" if args.len() >= 2 => {
                if let Some(out) = send_ipc_with_reply(SOCK_CONNECT, &format!("ping:{}", args[1])) {
                    println!("{out}");
                }
                return;
            }
            "--find" if args.len() >= 2 => {
                if let Some(out) = send_ipc_with_reply(SOCK_CONNECT, &format!("find:{}", args[1])) {
                    println!("{out}");
                }
                return;
            }
            "--send" if args.len() >= 3 => {
                if let Some(out) = send_ipc_with_reply(
                    SOCK_CONNECT,
                    &format!("send:{}:{}", args[1], args[2]),
                ) {
                    println!("{out}");
                }
                return;
            }
            "--port" if args.len() >= 2 => {
                let tcp_port: u16 = args[1].parse().unwrap_or(DEFAULT_TCP_PORT);
                let disc_port: u16 = args
                    .get(3)
                    .and_then(|s| s.parse().ok())
                    .unwrap_or(DEFAULT_DISCOVERY_PORT);
                run_daemon(tcp_port, disc_port);
                return;
            }
            _ => {}
        }
    }

    let tcp_port: u16 = std::env::var("EON_CONNECT_PORT")
        .ok()
        .and_then(|s| s.parse().ok())
        .unwrap_or(DEFAULT_TCP_PORT);
    let disc_port: u16 = std::env::var("EON_CONNECT_DISCOVERY_PORT")
        .ok()
        .and_then(|s| s.parse().ok())
        .unwrap_or(DEFAULT_DISCOVERY_PORT);
    run_daemon(tcp_port, disc_port);
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_state() -> (Arc<Mutex<DaemonState>>, Receiver<Packet>, Receiver<Packet>) {
        let dir = std::env::temp_dir().join(format!("eon-connect-clip-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let identity = DeviceIdentity::load_or_create(&dir.join("id.json"), "PC", "eon-de").unwrap();
        let store = PeerStore::load(&dir.join("peers.json"));
        let (tx1, rx1) = mpsc::channel();
        let (tx2, rx2) = mpsc::channel();
        let mut devices = HashMap::new();
        for (id, allow_clip) in [("p1", true), ("p2", false)] {
            devices.insert(
                id.to_string(),
                DeviceView {
                    device_id: id.to_string(),
                    device_name: id.to_string(),
                    platform: "sailfish".to_string(),
                    ip: "127.0.0.1".to_string(),
                    tcp_port: DEFAULT_TCP_PORT,
                    pubkey_hex: "00".repeat(32),
                    paired: true,
                    connected: true,
                    pending_pair: false,
                    pin: String::new(),
                    battery_pct: None,
                    charging: false,
                    network: None,
                    model: None,
                    sftp_url: None,
                    allow_notifications: true,
                    allow_clipboard: allow_clip,
                    allow_media: true,
                    allow_sftp: true,
                    allow_wallpaper: true,
                    hotspot_enabled: false,
                    hotspot_ssid: None,
                    hotspot_passphrase: None,
                    bridge_ip: None,
                },
            );
        }
        let mut sessions = HashMap::new();
        sessions.insert("p1".to_string(), LiveSession { tx: tx1 });
        sessions.insert("p2".to_string(), LiveSession { tx: tx2 });
        let st = Arc::new(Mutex::new(DaemonState {
            identity,
            store,
            tcp_port: DEFAULT_TCP_PORT,
            discovery_port: DEFAULT_DISCOVERY_PORT,
            active_call: None,
            phone_data: PhoneDataSnapshot::default(),
            devices,
            sessions,
            pending_pair_replies: HashMap::new(),
            last_clipboard_hash: String::new(),
            last_wallpaper_hash: String::new(),
        }));
        let _ = fs::remove_dir_all(&dir);
        (st, rx1, rx2)
    }

    #[test]
    fn clipboard_anti_loop_and_multiline_url() {
        let (st, rx_allow, rx_deny) = test_state();
        let sample = "line 1\nhttps://example.com:8443/path?a=1:2\nline 3";
        assert_eq!(handle_ipc_command(&st, &format!("clipboard:{sample}")), "ok:1");
        match rx_allow.try_recv() {
            Ok(Packet::Clipboard { text }) => assert_eq!(text, sample),
            other => panic!("expected Clipboard packet, got {other:?}"),
        }
        assert!(rx_deny.try_recv().is_err());

        // Duplicate / echo of identical text must be suppressed.
        assert_eq!(handle_ipc_command(&st, &format!("clipboard:{sample}")), "ok:0");
        assert!(rx_allow.try_recv().is_err());
    }

    #[test]
    fn clipboard_rejects_oversized_payload() {
        let (st, rx_allow, _rx_deny) = test_state();
        let big = "x".repeat(MAX_CLIPBOARD_BYTES + 1);
        assert_eq!(handle_ipc_command(&st, &format!("clipboard:{big}")), "ok:0");
        assert!(rx_allow.try_recv().is_err());
    }

    #[test]
    fn hfp_card_profile_parser_detects_active_profile() {
        let sample = "\
Card #42
\tName: bluez_card.AA_BB_CC_DD_EE_FF
\tActive Profile: headset-audio-gateway
Card #43
\tName: alsa_card.pci-0000_00_1f.3
\tActive Profile: output:analog-stereo
";
        assert_eq!(
            card_active_profile(sample, "bluez_card.AA_BB_CC_DD_EE_FF").as_deref(),
            Some("headset-audio-gateway")
        );
        assert!(is_hfp_profile("headset-audio-gateway"));
        assert!(is_hfp_profile("handsfree_head_unit"));
        assert!(!is_hfp_profile("a2dp-sink"));
    }
}
