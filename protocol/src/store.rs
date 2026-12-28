//! Persistent trusted peers & feature permissions store (`connect-peers.json`).

use std::collections::HashMap;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PeerRecord {
    pub device_id: String,
    pub device_name: String,
    pub platform: String,
    pub pubkey_hex: String,
    pub last_ip: String,
    pub tcp_port: u16,
    pub paired_at: u64,
    #[serde(default = "default_true")]
    pub allow_notifications: bool,
    #[serde(default = "default_true")]
    pub allow_clipboard: bool,
    #[serde(default = "default_true")]
    pub allow_media: bool,
    #[serde(default = "default_true")]
    pub allow_sftp: bool,
    #[serde(default = "default_true")]
    pub allow_wallpaper: bool,
    #[serde(default)]
    pub hotspot_ssid: Option<String>,
    #[serde(default)]
    pub hotspot_passphrase: Option<String>,
}

fn default_true() -> bool {
    true
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct PeerStoreData {
    pub peers: HashMap<String, PeerRecord>,
}

pub struct PeerStore {
    path: PathBuf,
    data: PeerStoreData,
}

impl PeerStore {
    pub fn load(path: &Path) -> Self {
        let data = fs::read_to_string(path)
            .ok()
            .and_then(|s| serde_json::from_str::<PeerStoreData>(&s).ok())
            .unwrap_or_default();
        Self {
            path: path.to_path_buf(),
            data,
        }
    }

    pub fn save(&self) -> io::Result<()> {
        if let Some(parent) = self.path.parent() {
            let _ = fs::create_dir_all(parent);
        }
        let json = serde_json::to_string_pretty(&self.data).map_err(io::Error::other)?;
        let tmp = self.path.with_extension("json.tmp");
        if fs::write(&tmp, &json).is_ok() {
            fs::rename(&tmp, &self.path)?;
        } else {
            fs::write(&self.path, &json)?;
        }
        Ok(())
    }

    pub fn is_trusted(&self, device_id: &str, pubkey_hex: &str) -> bool {
        self.data
            .peers
            .get(device_id)
            .is_some_and(|p| p.pubkey_hex == pubkey_hex)
    }

    pub fn get(&self, device_id: &str) -> Option<&PeerRecord> {
        self.data.peers.get(device_id)
    }

    pub fn get_mut(&mut self, device_id: &str) -> Option<&mut PeerRecord> {
        self.data.peers.get_mut(device_id)
    }

    pub fn upsert(&mut self, record: PeerRecord) {
        self.data.peers.insert(record.device_id.clone(), record);
        let _ = self.save();
    }

    pub fn remove(&mut self, device_id: &str) -> bool {
        let removed = self.data.peers.remove(device_id).is_some();
        if removed {
            let _ = self.save();
        }
        removed
    }

    pub fn all(&self) -> Vec<PeerRecord> {
        self.data.peers.values().cloned().collect()
    }
}
