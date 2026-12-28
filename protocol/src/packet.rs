//! Wire packets for `eon-connect/1` (LAN discovery, X25519 handshake, and encrypted messages).

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DiscoveryBeacon {
    pub proto: String,
    pub device_id: String,
    pub device_name: String,
    pub platform: String,
    pub tcp_port: u16,
    pub pubkey_hex: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Handshake {
    pub proto: String,
    pub device_id: String,
    pub device_name: String,
    pub platform: String,
    pub static_pubkey_hex: String,
    pub ephemeral_pubkey_hex: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CallState {
    Ringing,
    Dialing,
    Active,
    Ended,
    Missed,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CallAction {
    Answer,
    AnswerOnLaptop,
    Reject,
    Hangup,
    Mute,
    Unmute,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ContactEntry {
    pub name: String,
    pub number: String,
    #[serde(default)]
    pub avatar_b64: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CallHistoryEntry {
    pub number: String,
    #[serde(default)]
    pub contact_name: Option<String>,
    pub direction: String,
    pub timestamp: u64,
    #[serde(default)]
    pub duration_secs: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum Packet {
    PairRequest {
        pin: String,
    },
    PairResponse {
        accepted: bool,
    },
    Unpair,
    Status {
        battery_pct: Option<u8>,
        charging: bool,
        network: Option<String>,
        model: Option<String>,
        sftp_ready: bool,
    },
    Notification {
        id: String,
        app: String,
        title: String,
        body: String,
        timestamp: u64,
        #[serde(default)]
        avatar_b64: Option<String>,
    },
    NotificationDismiss {
        id: String,
    },
    Clipboard {
        text: String,
    },
    FileOffer {
        transfer_id: String,
        filename: String,
        size: u64,
    },
    FileChunk {
        transfer_id: String,
        offset: u64,
        data_b64: String,
    },
    FileDone {
        transfer_id: String,
        sha256_hex: String,
    },
    SftpInfo {
        enabled: bool,
        host: String,
        port: u16,
        username: String,
        root_path: String,
    },
    HotspotInfo {
        enabled: bool,
        ssid: String,
        passphrase: String,
        #[serde(default)]
        bridge_ip: Option<String>,
    },
    SshAuthorizeKey {
        public_key: String,
    },
    SshKeyAuthorized {
        ok: bool,
    },
    MediaCmd {
        action: String,
    },
    CallEvent {
        call_id: String,
        state: CallState,
        number: String,
        contact_name: Option<String>,
        #[serde(default)]
        audio_on_laptop: bool,
        #[serde(default)]
        avatar_b64: Option<String>,
    },
    CallCommand {
        call_id: String,
        action: CallAction,
    },
    DialRequest {
        number: String,
        #[serde(default)]
        audio_on_laptop: bool,
    },
    ContactsSync {
        contacts: Vec<ContactEntry>,
    },
    CallHistorySync {
        entries: Vec<CallHistoryEntry>,
    },
    RequestPhoneSync,
    WallpaperSync {
        filename: String,
        sha256_hex: String,
        data_b64: String,
    },
    RequestWallpaperSync,
    Ping {
        message: Option<String>,
    },
    FindMyPhone,
    Heartbeat,
}
