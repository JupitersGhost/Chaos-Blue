use serde::Deserialize;
use std::{
    collections::HashSet,
    net::{IpAddr, SocketAddr},
    path::PathBuf,
};

#[derive(Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    pub http: SocketAddr,
    pub udp_ip: IpAddr,
    pub guitar_ports: Vec<u16>,
    #[allow(dead_code)]
    pub esp32_port: Option<u16>,
    pub esp32_serial: Option<PathBuf>,
    pub local_interval_ms: u64,
    pub export_dir: Option<PathBuf>,
    /// Optional: pool statistics written here every 10 s for bots (no pool bytes).
    pub status_json: Option<PathBuf>,
    /// Optional: append-only ML-DSA-87 signed semi-ledger for guitar/crystallize events.
    pub guitar_ledger: Option<PathBuf>,
    #[serde(default)]
    pub radio: RadioConfig,
    #[serde(default)]
    pub host: HostConfig,
    #[serde(default)]
    pub credit: CreditConfig,
    #[serde(default)]
    pub health: HealthConfig,
}
impl Config {
    pub fn load(path: &str) -> Result<Self, String> {
        let c: Self = toml::from_str(&std::fs::read_to_string(path).map_err(|e| e.to_string())?)
            .map_err(|e| e.to_string())?;
        if !http_bind_allowed(c.http.ip()) {
            return Err("HTTP must bind to loopback or an exact Headscale IPv4 (100.64.0.0/10)".into());
        }
        if !(10..=60_000).contains(&c.local_interval_ms) {
            return Err("local_interval_ms must be 10..60000".into());
        }
        let ports: Vec<_> = c.guitar_ports.iter().copied().collect();
        if ports.iter().any(|p| *p == 0 || (5005..=5009).contains(p))
            || ports.iter().collect::<HashSet<_>>().len() != ports.len()
        {
            return Err(
                "UDP ports must be unique, nonzero, and leave 5005..5009 to Python bots".into(),
            );
        }
        if c.guitar_ports.len() > 16 {
            return Err("at most 16 GuitaRNG inputs".into());
        }
        if c.esp32_serial.as_ref().is_some_and(|path| !serial_device_allowed(path)) {
            return Err("esp32_serial must be a /dev/serial/by-id/... path or /dev/ttyACM* or /dev/ttyUSB*".into());
        }
        if c.status_json.as_ref().is_some_and(|p| {
            !p.is_absolute()
                || p.extension().is_none_or(|e| e != "json")
                || p.components().any(|c| matches!(c, std::path::Component::ParentDir))
                || !p.parent().is_some_and(|d| d.is_dir())
        }) {
            return Err("status_json must be an absolute .json path in an existing directory".into());
        }
        if c.guitar_ledger.as_ref().is_some_and(|p| {
            !p.is_absolute()
                || p.extension().is_none_or(|e| e != "jsonl")
                || p.components().any(|c| matches!(c, std::path::Component::ParentDir))
                || !p.parent().is_some_and(|d| d.is_dir())
        }) {
            return Err("guitar_ledger must be an absolute .jsonl path in an existing directory".into());
        }
        if c.radio.wifi_interface.as_ref().is_some_and(|v| {
            v.is_empty()
                || v.len() > 15
                || !v
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"_.:-".contains(&b))
        }) {
            return Err(
                "wifi_interface must be a Linux interface name (1..15 safe characters)".into(),
            );
        }
        if !(1000..=60000).contains(&c.radio.interval_ms)
            || !(4..=64).contains(&c.radio.window_samples)
            || !(4..=c.radio.window_samples).contains(&c.radio.min_samples)
            || !(3..=15).contains(&c.radio.bluetooth_scan_seconds)
            || c.radio.stale_seconds
                < c.radio.interval_ms / 1000 + c.radio.bluetooth_scan_seconds + 3
            || c.radio.stale_seconds > 300
            || !c.radio.delta_db.is_finite()
            || !(1.0..=40.0).contains(&c.radio.delta_db)
            || !c.radio.stddev_db.is_finite()
            || !(0.5..=30.0).contains(&c.radio.stddev_db)
        {
            return Err("invalid radio timing, window or movement thresholds; see aoi.toml".into());
        }
        if !(1000..=60000).contains(&c.host.interval_ms)
            || [c.host.network_interface.as_deref(), c.host.disk_device.as_deref()]
                .into_iter().flatten().any(|s| s.is_empty() || s.len() > 32 ||
                    !s.bytes().all(|b| b.is_ascii_alphanumeric() || b"_.-".contains(&b)))
        {
            return Err("invalid host interval or interface/device name".into());
        }
        if !c.credit.audio_h_per_byte.is_finite()
            || !(0.0..=8.0).contains(&c.credit.audio_h_per_byte)
            || !c.credit.alpha_bits.is_finite()
            || !(20.0..=40.0).contains(&c.credit.alpha_bits)
        {
            return Err("invalid [credit] parameters: audio_h_per_byte must be 0..=8, alpha_bits 20..=40".into());
        }
        if !c.credit.guitar_h_per_byte.is_finite() || !(0.0..=8.0).contains(&c.credit.guitar_h_per_byte) {
            return Err("invalid [credit] guitar_h_per_byte: must be 0..=8 (0 = uncredited)".into());
        }
        if c.health.auto_reset_seconds != 0 && !(5..=3600).contains(&c.health.auto_reset_seconds) {
            return Err("invalid [health] auto_reset_seconds: 0 (off) or 5..=3600".into());
        }
        Ok(c)
    }
}

#[derive(Clone, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct RadioConfig {
    pub wifi_interface: Option<String>,
    pub bluetooth_enabled: bool,
    pub interval_ms: u64,
    pub bluetooth_scan_seconds: u64,
    pub stale_seconds: u64,
    pub window_samples: usize,
    pub min_samples: usize,
    pub delta_db: f64,
    pub stddev_db: f64,
}
impl Default for RadioConfig {
    fn default() -> Self {
        Self {
            wifi_interface: None,
            bluetooth_enabled: false,
            interval_ms: 2000,
            bluetooth_scan_seconds: 5,
            stale_seconds: 20,
            window_samples: 12,
            min_samples: 4,
            delta_db: 6.0,
            stddev_db: 3.0,
        }
    }
}

fn http_bind_allowed(ip: std::net::IpAddr) -> bool {
    ip.is_loopback() || matches!(ip, std::net::IpAddr::V4(v) if v.octets()[0] == 100 && (64..=127).contains(&v.octets()[1]))
}

// Defaults match the reference Pi 5 host; absent devices merely show as unavailable.
#[derive(Clone, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct HostConfig {
    pub audio_enabled: bool,
    pub network_interface: Option<String>,
    pub disk_device: Option<String>,
    pub interval_ms: u64,
}
impl Default for HostConfig {
    fn default() -> Self {
        Self {
            audio_enabled: true,
            network_interface: Some("eth0".into()),
            disk_device: Some("nvme0n1".into()),
            interval_ms: 2000,
        }
    }
}




/// Assessed physical entropy credit per source (bits/byte), from NIST SP 800-90B
/// ea_non_iid + ea_restart runs on this exact hardware. 0.0 = uncredited.
#[derive(Clone, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct CreditConfig {
    pub audio_h_per_byte: f64,
    /// Applies to every guitar-* UDP stream. Leave 0.0 until the guitar streams have
    /// their own SP 800-90B ea_non_iid + ea_restart assessment from raw dumps.
    pub guitar_h_per_byte: f64,
    pub alpha_bits: f64,
}
impl Default for CreditConfig {
    fn default() -> Self {
        Self {
            audio_h_per_byte: 0.0,
            guitar_h_per_byte: 0.0,
            alpha_bits: 30.0,
        }
    }
}

/// Quarantine recovery. A quarantined source admits 0 bytes; after this many
/// seconds it is reset automatically and must re-warm (1024 bytes) before credit.
#[derive(Clone, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct HealthConfig {
    /// 0 disables automatic recovery (manual POST /api/reset only).
    pub auto_reset_seconds: u64,
    /// Also auto-reset sources that carry SP 800-90B credit (audio, credited guitars).
    pub auto_reset_credited: bool,
}
impl Default for HealthConfig {
    fn default() -> Self {
        Self { auto_reset_seconds: 30, auto_reset_credited: false }
    }
}

fn serial_device_allowed(path: &std::path::Path) -> bool {
    let Some(raw) = path.to_str() else { return false; };
    let tty_number = raw.strip_prefix("/dev/ttyACM")
        .or_else(|| raw.strip_prefix("/dev/ttyUSB"))
        .is_some_and(|digits| !digits.is_empty() && digits.bytes().all(|b| b.is_ascii_digit()));
    let by_id = raw.strip_prefix("/dev/serial/by-id/").is_some_and(|name| {
        !name.is_empty() && name != "." && name != ".." &&
        name.bytes().all(|b| b.is_ascii_alphanumeric() || b"._:-".contains(&b))
    });
    tty_number || by_id
}


#[cfg(test)]
mod usb_serial_config_tests {
    use super::*;
    #[test]
    fn device_path_is_local_usb_tty() {
        assert!(serial_device_allowed(std::path::Path::new("/dev/serial/by-id/usb-Espressif_ABC-if00")));
        assert!(serial_device_allowed(std::path::Path::new("/dev/ttyACM0")));
        assert!(!serial_device_allowed(std::path::Path::new("/tmp/ttyACM0")));
        assert!(!serial_device_allowed(std::path::Path::new("/dev/serial/by-id/../ttyS0")));
    }
}
