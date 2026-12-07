use crate::{
    chaosfield::{self, Line},
    config::Config,
    entropy::Shared,
};
use hmac::{Hmac, Mac};
use serde::Deserialize;
use sha3::Sha3_256;
use std::{
    net::{SocketAddr, UdpSocket},
    thread,
    time::{Duration, Instant},
};
use std::fs::OpenOptions;
use std::path::PathBuf;
use zeroize::Zeroizing;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct EspPacket {
    version: u8,
    seq: u64,
    data_hex: String,
    mac_hex: String,
}
// HMAC covers exact binary encoding: domain || u64 big-endian sequence || raw bytes.
pub(crate) fn esp_decode_for_test(raw: &[u8], key: &[u8], last: Option<u64>) -> Result<(u64, Vec<u8>), String> {
    esp_decode(raw, key, last)
}
fn esp_decode(raw: &[u8], key: &[u8], last: Option<u64>) -> Result<(u64, Vec<u8>), String> {
    let p: EspPacket = serde_json::from_slice(raw).map_err(|_| "invalid ESP32 JSON")?;
    if p.version != 1 || last.is_some_and(|s| p.seq <= s) {
        return Err("version/replay rejected".into());
    }
    let data = hex::decode(&p.data_hex).map_err(|_| "invalid data hex")?;
    if !(32..=4096).contains(&data.len()) {
        return Err("ESP32 data length must be 32..4096".into());
    }
    let tag = hex::decode(&p.mac_hex).map_err(|_| "invalid MAC hex")?;
    let mut mac = Hmac::<Sha3_256>::new_from_slice(key).map_err(|_| "invalid HMAC key")?;
    mac.update(b"aoi/esp32/v1");
    mac.update(&p.seq.to_be_bytes());
    mac.update(&data);
    mac.verify_slice(&tag)
        .map_err(|_| "ESP32 authentication failed")?;
    Ok((p.seq, data))
}
pub fn start(c: &Config, engine: &Shared) {
    start_radios(c, engine);
    for (i, port) in c.guitar_ports.iter().enumerate() {
        let name = format!("guitar-{}", i + 1);
        engine.lock().unwrap().register(
            &name,
            &format!("GuitaRNG UDP port {port}; unauthenticated supplemental bytes"),
            "waiting",
        );
        if c.credit.guitar_h_per_byte > 0.0 {
            engine.lock().unwrap().configure_credit(&name, c.credit.guitar_h_per_byte, c.credit.alpha_bits);
        }
        spawn_udp(SocketAddr::new(c.udp_ip, *port), name, engine.clone(), None);
    }
    engine.lock().unwrap().register(
        "esp32",
        "ESP32 authenticated USB serial; optional device; no entropy estimate; legacy esp32_port ignored",
        "unconfigured",
    );
    if let Some(path) = c.esp32_serial.clone() {
        match std::env::var("AOI_ESP32_KEY")
            .ok()
            .and_then(|s| hex::decode(s).ok())
            .filter(|k| k.len() == 32)
        {
            Some(key) if cfg!(target_os = "linux") => {
                engine.lock().unwrap().status("esp32", "waiting", None);
                spawn_usb_serial(path, Zeroizing::new(key), engine.clone());
            }
            Some(_) => engine.lock().unwrap().status("esp32", "unsupported platform", None),
            None => engine.lock().unwrap().status(
                "esp32",
                "unconfigured",
                Some("set AOI_ESP32_KEY to 32 bytes of hex to enable USB serial".into()),
            ),
        }
    } else {
        engine.lock().unwrap().status("esp32", "unconfigured", Some(
            "set esp32_serial to the connected USB device when firmware is ready; esp32_port is ignored".into()
        ));
    }
    let engine = engine.clone();
    let delay = Duration::from_millis(c.local_interval_ms);
    thread::spawn(move || loop {
        let start = Instant::now();
        thread::sleep(delay);
        let elapsed = start.elapsed().as_nanos().to_le_bytes();
        let mut os = Zeroizing::new([0u8; 64]);
        let result = getrandom::getrandom(&mut *os);
        let mut e = engine.lock().unwrap();
        e.ingest("timing", &elapsed, false);
        match result {
            Ok(()) => e.ingest("os", &*os, false),
            Err(err) => e.status("os", "failed", Some(err.to_string())),
        }
    });
}
use chaosfield::SERIAL_MAX_LINE;

// Split a byte stream on LF without ever allowing an unbounded line.
// CRLF is accepted. Oversized input is discarded through the next LF.
#[derive(Default)]
struct SerialFrames {
    pending: Vec<u8>,
    dropping: bool,
}
impl SerialFrames {
    fn push(&mut self, chunk: &[u8]) -> (Vec<Vec<u8>>, usize) {
        let mut frames = Vec::new();
        let mut oversized = 0;
        for &byte in chunk {
            if byte == b'\n' {
                if !self.dropping {
                    if self.pending.last() == Some(&b'\r') { self.pending.pop(); }
                    if !self.pending.is_empty() { frames.push(std::mem::take(&mut self.pending)); }
                }
                self.pending.clear();
                self.dropping = false;
            } else if !self.dropping {
                if self.pending.len() >= SERIAL_MAX_LINE {
                    self.pending.clear(); self.dropping = true; oversized += 1;
                } else {
                    self.pending.push(byte);
                }
            }
        }
        (frames, oversized)
    }
}

const ESP32_STALL_RESET_SECS: u64 = 60;
const ESP32_RESET_COOLDOWN_SECS: u64 = 300;

#[cfg(target_os = "linux")]
fn serial_flush_rx(file: &std::fs::File) {
    use std::os::unix::io::AsRawFd;
    // SAFETY: valid open tty fd; TCIFLUSH discards buffered unread RX bytes.
    unsafe {
        libc::tcflush(file.as_raw_fd(), libc::TCIFLUSH);
    }
}

#[cfg(not(target_os = "linux"))]
fn serial_flush_rx(_file: &std::fs::File) {}

/// Equivalent of `stty 115200 raw -echo -hupcl min 0 time 10`, applied directly to the
/// already-open tty instead of spawning stty (which reopens the port) every attempt.
#[cfg(target_os = "linux")]
fn serial_configure(file: &std::fs::File) -> std::io::Result<()> {
    use std::os::unix::io::AsRawFd;
    let fd = file.as_raw_fd();
    // SAFETY: termios is plain data; tcgetattr fills it for a valid tty fd.
    unsafe {
        let mut t: libc::termios = std::mem::zeroed();
        if libc::tcgetattr(fd, &mut t) != 0 {
            return Err(std::io::Error::last_os_error());
        }
        // stty "raw" + "-echo"
        t.c_iflag &= !(libc::IGNBRK | libc::BRKINT | libc::IGNPAR | libc::PARMRK | libc::INPCK
            | libc::ISTRIP | libc::INLCR | libc::IGNCR | libc::ICRNL | libc::IXON | libc::IXOFF
            | libc::IXANY | libc::IMAXBEL | libc::IUCLC);
        t.c_oflag &= !libc::OPOST;
        t.c_lflag &= !(libc::ICANON | libc::ISIG | libc::IEXTEN | libc::ECHO | libc::ECHOE
            | libc::ECHOK | libc::ECHONL | libc::XCASE);
        t.c_cflag &= !(libc::CSIZE | libc::PARENB);
        t.c_cflag |= libc::CS8 | libc::CREAD;
        // stty "-hupcl": keep DTR/RTS on close so the ESP32 is not reset.
        t.c_cflag &= !libc::HUPCL;
        // stty "min 0 time 10": reads return after at most 1 s with whatever arrived.
        t.c_cc[libc::VMIN] = 0;
        t.c_cc[libc::VTIME] = 10;
        if libc::cfsetispeed(&mut t, libc::B115200) != 0 || libc::cfsetospeed(&mut t, libc::B115200) != 0 {
            return Err(std::io::Error::last_os_error());
        }
        if libc::tcsetattr(fd, libc::TCSANOW, &t) != 0 {
            return Err(std::io::Error::last_os_error());
        }
    }
    Ok(())
}

#[cfg(not(target_os = "linux"))]
fn serial_configure(_file: &std::fs::File) -> std::io::Result<()> {
    Err(std::io::Error::new(std::io::ErrorKind::Unsupported, "USB serial requires Linux"))
}

#[cfg(target_os = "linux")]
fn serial_pulse_reset(file: &std::fs::File) -> bool {
    use std::os::unix::io::AsRawFd;
    let fd = file.as_raw_fd();
    let mut bits: libc::c_int = 0;
    // SAFETY: TIOCMGET/TIOCMSET operate on a c_int bitmask for a valid tty fd.
    unsafe {
        if libc::ioctl(fd, libc::TIOCMGET, &mut bits) != 0 {
            return false;
        }
        // CP2102 NodeMCU-32S auto-reset circuit: DTR=0, RTS=1 pulls EN low.
        let mut reset_bits = (bits & !libc::TIOCM_DTR) | libc::TIOCM_RTS;
        if libc::ioctl(fd, libc::TIOCMSET, &mut reset_bits) != 0 {
            return false;
        }
        thread::sleep(Duration::from_millis(150));
        let mut run_bits = bits & !(libc::TIOCM_DTR | libc::TIOCM_RTS);
        let ok = libc::ioctl(fd, libc::TIOCMSET, &mut run_bits) == 0;
        libc::tcflush(fd, libc::TCIFLUSH);
        ok
    }
}

#[cfg(not(target_os = "linux"))]
fn serial_pulse_reset(_file: &std::fs::File) -> bool {
    false
}

fn spawn_usb_serial(path: PathBuf, key: Zeroizing<Vec<u8>>, engine: Shared) {
    thread::spawn(move || {
        let mut last_seq = None;
        let mut budget_start = Instant::now();
        let mut budget = 0;
        let mut last_reset: Option<Instant> = None;
        loop {
            let mut serial = match OpenOptions::new().read(true).write(true).open(&path) {
                Ok(file) => file,
                Err(error) => {
                    engine.lock().unwrap().status("esp32", "unavailable", Some(format!(
                        "{error}; check device path and permissions/dialout group"
                    )));
                    thread::sleep(Duration::from_secs(2));
                    continue;
                }
            };
            // Configure the tty in place (no external stty). No shell or network listener is used.
            if let Err(error) = serial_configure(&serial) {
                engine.lock().unwrap().status("esp32", "unavailable", Some(format!(
                    "USB serial configuration failed: {error}"
                )));
                thread::sleep(Duration::from_secs(2));
                continue;
            }
            serial_flush_rx(&serial);
            let mut frames = SerialFrames::default();
            engine.lock().unwrap().status("esp32", "waiting", None);
            let mut buf = [0u8; 512];
            let mut last_input = Instant::now();
            let mut last_valid = Instant::now();
            loop {
                if !path.exists() {
                    engine.lock().unwrap().status("esp32", "unavailable", Some("USB serial disconnected".into()));
                    break;
                }
                match serial.read(&mut buf) {
                    Ok(0) => {
                        if !frames.pending.is_empty() && last_input.elapsed() > Duration::from_secs(5) {
                            // Usually reset or bootloader text without LF; not an attack signal.
                            frames = SerialFrames::default();
                            engine.lock().unwrap().chaosfield.partial_lines += 1;
                        }
                        if last_valid.elapsed() >= Duration::from_secs(ESP32_STALL_RESET_SECS)
                            && last_reset.is_none_or(|t| t.elapsed() >= Duration::from_secs(ESP32_RESET_COOLDOWN_SECS))
                        {
                            last_reset = Some(Instant::now());
                            last_valid = Instant::now();
                            if serial_pulse_reset(&serial) {
                                frames = SerialFrames::default();
                                let mut e = engine.lock().unwrap();
                                e.chaosfield.resets += 1;
                                e.status("esp32", "waiting", Some("no valid ESP32 frames for 60s; pulsed USB serial reset".into()));
                            }
                        }
                        thread::sleep(Duration::from_millis(30));
                    }
                    Ok(n) => {
                        last_input = Instant::now();
                        let (complete, oversized) = frames.push(&buf[..n]);
                        for _ in 0..oversized { engine.lock().unwrap().reject("esp32", "oversized serial frame"); }
                        for line in complete {
                            // Only authenticated frames feed the pool. Status, comment
                            // and bootloader lines are telemetry and never rejections.
                            let wire = match chaosfield::classify(&line) {
                                Line::Frame(wire) => wire,
                                Line::Status(envelope) => {
                                    let mut e = engine.lock().unwrap();
                                    let before = e.chaosfield.summary()["updates"].as_u64().unwrap_or(0);
                                    e.chaosfield.status_line(envelope);
                                    if e.chaosfield.summary()["updates"].as_u64().unwrap_or(0) > before {
                                        last_valid = Instant::now();
                                    }
                                    continue;
                                }
                                Line::Comment(text) => {
                                    engine.lock().unwrap().chaosfield.comment_line(text);
                                    continue;
                                }
                                Line::Noise => {
                                    engine.lock().unwrap().chaosfield.ignored_line(&line);
                                    continue;
                                }
                            };
                            engine.lock().unwrap().chaosfield.frame_lines += 1;
                            if wire.len() > chaosfield::FRAME_MAX_LINE {
                                engine.lock().unwrap().reject("esp32", "oversized serial frame");
                                continue;
                            }
                            if budget_start.elapsed() >= Duration::from_secs(1) {
                                budget_start = Instant::now(); budget = 0;
                            }
                            budget += 1;
                            if budget > 100 {
                                engine.lock().unwrap().reject("esp32", "100 frames/s limit");
                                continue;
                            }
                            match esp_decode(wire, &key, last_seq) {
                                Ok((seq, data)) => {
                                    last_seq = Some(seq);
                                    last_valid = Instant::now();
                                    engine.lock().unwrap().ingest("esp32", &data, true);
                                },
                                Err(error) => engine.lock().unwrap().reject("esp32", &error),
                            }
                        }
                    }
                    Err(error) if error.kind() == std::io::ErrorKind::Interrupted => continue,
                    Err(error) => {
                        engine.lock().unwrap().status("esp32", "unavailable", Some(error.to_string()));
                        break;
                    }
                }
            }
            thread::sleep(Duration::from_secs(2));
        }
    });
}
fn spawn_udp(addr: SocketAddr, name: String, engine: Shared, key: Option<Zeroizing<Vec<u8>>>) {
    thread::spawn(move || {
        // Oversize datagrams are never accepted after truncation.
        let mut buf = [0u8; 16_384];
        let mut last_seq = None;
        let mut budget_start = Instant::now();
        let mut budget = 0;
        let mut backoff = Duration::from_secs(1);
        // Outer loop: (re)bind. The tailnet address may not exist yet at boot, or
        // may vanish briefly when Headscale/Tailscale flaps; never give up on a port.
        loop {
            let socket = match UdpSocket::bind(addr) {
                Ok(s) => s,
                Err(e) => {
                    engine.lock().unwrap().status(
                        &name,
                        "bind failed",
                        Some(format!("{e}; retrying in {}s", backoff.as_secs())),
                    );
                    thread::sleep(backoff);
                    backoff = (backoff * 2).min(Duration::from_secs(30));
                    continue;
                }
            };
            backoff = Duration::from_secs(1);
            {
                let mut e = engine.lock().unwrap();
                if e.sources.get(&name).is_some_and(|s| s.status == "bind failed" || s.status == "receive failed") {
                    e.status(&name, "waiting", None);
                }
            }
            let mut consecutive_errors = 0u32;
            loop {
                let n = match socket.recv_from(&mut buf) {
                    Ok((n, _)) => {
                        consecutive_errors = 0;
                        n
                    }
                    Err(err) if err.kind() == std::io::ErrorKind::Interrupted => continue,
                    Err(err) => {
                        consecutive_errors += 1;
                        engine.lock().unwrap().status(
                            &name,
                            "receive failed",
                            Some(format!("{err}; retrying")),
                        );
                        if consecutive_errors >= 5 {
                            // Persistent failure: drop the socket and rebind.
                            thread::sleep(Duration::from_secs(1));
                            break;
                        }
                        thread::sleep(Duration::from_millis(200));
                        continue;
                    }
                };
                if n >= 9000 {
                    engine
                        .lock()
                        .unwrap()
                        .reject(&name, "oversized wire datagram");
                    continue;
                }
                if budget_start.elapsed() >= Duration::from_secs(1) {
                    budget_start = Instant::now();
                    budget = 0;
                }
                budget += 1;
                if budget > 100 {
                    engine.lock().unwrap().reject(&name, "100 packet/s limit");
                    continue;
                }
                let data = match key.as_ref() {
                    Some(k) => match esp_decode(&buf[..n], k, last_seq) {
                        Ok((seq, data)) => {
                            last_seq = Some(seq);
                            data
                        }
                        Err(err) => {
                            engine.lock().unwrap().reject(&name, &err);
                            continue;
                        }
                    },
                    None if (32..=4096).contains(&n) => buf[..n].to_vec(),
                    None => {
                        engine
                            .lock()
                            .unwrap()
                            .reject(&name, "raw datagram must contain 32..4096 bytes");
                        continue;
                    }
                };
                engine.lock().unwrap().ingest(&name, &data, true);
            }
        }
    });
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn esp_auth_and_replay() {
        let key = [8u8; 32];
        let data = vec![7u8; 32];
        let mut mac = Hmac::<Sha3_256>::new_from_slice(&key).unwrap();
        mac.update(b"aoi/esp32/v1");
        mac.update(&5u64.to_be_bytes());
        mac.update(&data);
        let packet = serde_json::to_vec(&serde_json::json!({"version":1,"seq":5,"data_hex":hex::encode(data),"mac_hex":hex::encode(mac.finalize().into_bytes())})).unwrap();
        assert!(esp_decode(&packet, &key, None).is_ok());
        assert!(esp_decode(&packet, &key, Some(5)).is_err());
        assert!(esp_decode(&packet, &[9; 32], None).is_err());
    }
}

// Scalar radio observations have no credited entropy. Addresses are only tracking
// keys inside this worker; only changing RSSI deltas enter the conditioner.
use crate::{
    config::RadioConfig,
    entropy::{now, RadioMetrics},
};
use std::{
    collections::{BTreeMap, VecDeque},
    io::Read,
    process::{Command, Stdio},
};

struct RadioHistory {
    values: VecDeque<i16>,
    last_ms: u64,
}
#[derive(Default)]
struct RadioTracker {
    histories: BTreeMap<String, RadioHistory>,
    observations: u64,
}
impl RadioTracker {
    fn observe(
        &mut self,
        identity: &str,
        rssi: i16,
        tick_ms: u64,
        c: &RadioConfig,
    ) -> (RadioMetrics, Option<i16>) {
        self.histories
            .retain(|_, h| tick_ms.saturating_sub(h.last_ms) <= c.stale_seconds * 1000);
        if !self.histories.contains_key(identity) && self.histories.len() >= 64 {
            if let Some(oldest) = self
                .histories
                .iter()
                .min_by_key(|(_, h)| h.last_ms)
                .map(|(id, _)| id.clone())
            {
                self.histories.remove(&oldest);
            }
        }
        let h = self
            .histories
            .entry(identity.into())
            .or_insert_with(|| RadioHistory {
                values: VecDeque::new(),
                last_ms: tick_ms,
            });
        let delta = h.values.back().map(|prev| rssi - prev);
        h.values.push_back(rssi);
        h.last_ms = tick_ms;
        while h.values.len() > c.window_samples {
            h.values.pop_front();
        }
        self.observations += 1;
        // Report the strongest eligible variation window, never combine device identities.
        let mut selected = RadioMetrics::empty(c.stale_seconds);
        let mut selected_score = (-1i32, -1.0f64);
        for h in self.histories.values() {
            let n = h.values.len();
            let mean = h.values.iter().map(|v| *v as f64).sum::<f64>() / n as f64;
            let variance = h
                .values
                .iter()
                .map(|v| (*v as f64 - mean).powi(2))
                .sum::<f64>()
                / n as f64;
            let stddev = variance.sqrt();
            let values: Vec<_> = h.values.iter().copied().collect();
            let changes = values
                .windows(2)
                .rev()
                .take(3)
                .filter(|pair| (pair[1] - pair[0]).abs() as f64 >= c.delta_db)
                .count();
            let ready = n >= c.min_samples;
            let movement = ready && changes >= 2 && stddev >= c.stddev_db;
            let score = (
                if movement {
                    2
                } else if ready {
                    1
                } else {
                    0
                },
                stddev,
            );
            if score > selected_score {
                selected_score = score;
                selected.state = if movement {
                    "possible movement / RF variation"
                } else if ready {
                    "no strong RSSI variation"
                } else {
                    "warming up"
                }
                .into();
                selected.rssi_dbm = h.values.back().copied();
                selected.delta_db = if n >= 2 {
                    Some(values[n - 1] - values[n - 2])
                } else {
                    None
                };
                selected.stddev_db = (stddev * 100.0).round() / 100.0;
                selected.samples = n;
                // The selected transmitter may be older than the latest input.
                selected.age_seconds = Some(tick_ms.saturating_sub(h.last_ms) / 1000);
            }
        }
        selected.tracked_transmitters = self.histories.len();
        selected.observations = self.observations;
        (selected, delta.filter(|d| *d != 0))
    }
}
fn valid_address(s: &str) -> bool {
    let parts: Vec<_> = s.split(':').collect();
    parts.len() == 6
        && parts
            .iter()
            .all(|p| p.len() == 2 && p.bytes().all(|b| b.is_ascii_hexdigit()))
}
fn dbm(s: &str) -> Option<i16> {
    let v = s.parse::<f64>().ok()?;
    if v.is_finite() && (-127.0..=0.0).contains(&v) {
        Some(v.round() as i16)
    } else {
        None
    }
}
fn parse_wifi(text: &str) -> Vec<(String, i16)> {
    let identity = text.lines().find_map(|line| {
        line.trim()
            .strip_prefix("Connected to ")
            .and_then(|rest| rest.split_whitespace().next())
    });
    let rssi = text.lines().find_map(|line| {
        line.trim()
            .strip_prefix("signal:")
            .and_then(|rest| rest.split_whitespace().next())
            .and_then(dbm)
    });
    match (identity, rssi) {
        (Some(id), Some(rssi)) if valid_address(id) => vec![(id.to_ascii_lowercase(), rssi)],
        _ => vec![],
    }
}
fn strip_terminal(text: &str) -> String {
    let mut chars = text.chars().peekable();
    let mut out = String::new();
    while let Some(ch) = chars.next() {
        if ch == '\x1b' && chars.peek() == Some(&'[') {
            chars.next();
            for c in chars.by_ref() {
                if ('@'..='~').contains(&c) {
                    break;
                }
            }
        } else if ch == '\r' {
            out.push('\n');
        } else if !ch.is_control() || ch == '\n' || ch == '\t' {
            out.push(ch);
        }
    }
    out
}
fn parse_bluetooth(text: &str) -> Vec<(String, i16)> {
    let text = strip_terminal(text);
    let mut latest = BTreeMap::new();
    for line in text.lines() {
        let Some((left, right)) = line.split_once("RSSI:") else {
            continue;
        };
        let words: Vec<_> = left.split_whitespace().collect();
        let Some(id) = words
            .windows(2)
            .find(|w| w[0] == "Device" && valid_address(w[1]))
            .map(|w| w[1])
        else {
            continue;
        };
        // BlueZ versions emit either decimal or `0xffffffba (-70)`.
        let value = right.split_whitespace().next().and_then(dbm).or_else(|| {
            right
                .split_once('(')
                .and_then(|(_, r)| r.split_once(')'))
                .and_then(|(v, _)| dbm(v.trim()))
        });
        if let Some(value) = value {
            latest.insert(id.to_ascii_lowercase(), value);
        }
    }
    // One observation per transmitter per scan: repeated event bursts are not
    // independent temporal samples and cannot instantly finish warmup.
    latest.into_iter().collect()
}
/// Runs a command with a hard deadline. Returns the output and whether the deadline
/// was hit. With `keep_on_deadline`, output collected before the deadline is kept
/// (BlueZ can stall after emitting valid RSSI); otherwise a deadline is an error.
fn bounded_command(program: &str, args: &[&str], timeout: Duration, keep_on_deadline: bool) -> Result<(String, bool), String> {
    let mut child = Command::new(program)
        .args(args)
        .env("LC_ALL", "C")
        .env("TERM", "dumb")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|e| format!("{program} unavailable: {e}"))?;
    let stdout = child.stdout.take().ok_or("cannot capture command output")?;
    let reader = thread::spawn(move || {
        let mut bytes = Vec::new();
        stdout.take(65537).read_to_end(&mut bytes).map(|_| bytes)
    });
    let start = Instant::now();
    let mut hit_deadline = false;
    let result = loop {
        match child.try_wait() {
            Ok(Some(status)) => {
                break if status.success() {
                    Ok(())
                } else {
                    Err(format!(
                        "{program} failed; check adapter, interface and permissions"
                    ))
                }
            }
            Ok(None) if start.elapsed() < timeout => thread::sleep(Duration::from_millis(25)),
            Ok(None) => {
                let _ = child.kill();
                let _ = child.wait();
                hit_deadline = true;
                break if keep_on_deadline { Ok(()) } else { Err(format!("{program} timed out")) };
            }
            Err(e) => {
                let _ = child.kill();
                let _ = child.wait();
                break Err(format!("{program} wait failed: {e}"));
            }
        }
    };
    let bytes = reader
        .join()
        .map_err(|_| "command reader failed")?
        .map_err(|_| "command output read failed")?;
    result?;
    if bytes.len() > 65536 {
        return Err(format!("{program} output exceeded 64 KiB"));
    }
    if hit_deadline && bytes.is_empty() {
        return Err(format!("{program} timed out"));
    }
    String::from_utf8(bytes)
        .map(|text| (text, hit_deadline))
        .map_err(|_| format!("{program} output is not UTF-8"))
}
fn start_radios(c: &Config, engine: &Shared) {
    for (name, enabled, provenance) in [
        (
            "wifi",
            c.radio.wifi_interface.is_some(),
            "Linux iw connected-AP RSSI deltas; uncredited supplemental telemetry",
        ),
        (
            "bluetooth",
            c.radio.bluetooth_enabled,
            "Linux BlueZ discovery RSSI deltas; uncredited supplemental telemetry",
        ),
    ] {
        let mut e = engine.lock().unwrap();
        let status = if !enabled {
            "disabled"
        } else if cfg!(target_os = "linux") {
            "waiting"
        } else {
            "unsupported platform"
        };
        e.register(name, provenance, status);
        e.sources.get_mut(name).unwrap().radio = Some(RadioMetrics::empty(c.radio.stale_seconds));
        drop(e);
        if enabled && cfg!(target_os = "linux") {
            let e = engine.clone();
            let settings = c.radio.clone();
            thread::spawn(move || radio_loop(name, settings, e));
        }
    }
}
fn radio_loop(name: &str, c: RadioConfig, engine: Shared) {
    let mut tracker = RadioTracker::default();
    let started = Instant::now();
    loop {
        let output = if name == "wifi" {
            bounded_command(
                "iw",
                &["dev", c.wifi_interface.as_deref().unwrap_or(""), "link"],
                Duration::from_secs(3),
                false,
            )
        } else {
            bounded_command(
                "bluetoothctl",
                &[
                    "--timeout",
                    &c.bluetooth_scan_seconds.to_string(),
                    "scan",
                    "on",
                ],
                Duration::from_secs(c.bluetooth_scan_seconds + 2),
                true,
            )
        };
        match output {
            Err(error) => engine
                .lock()
                .unwrap()
                .status(name, "unavailable", Some(error)),
            Ok((text, hit_deadline)) => {
                if name == "bluetooth"
                    && [
                        "No default controller available",
                        "Failed to start discovery",
                        "org.bluez.Error",
                    ]
                    .iter()
                    .any(|message| text.contains(message))
                {
                    engine.lock().unwrap().status(name, "unavailable", Some("BlueZ discovery unavailable; check powered adapter, rfkill, daemon and permissions".into()));
                    thread::sleep(Duration::from_millis(c.interval_ms));
                    continue;
                }
                let samples = if name == "wifi" {
                    parse_wifi(&text)
                } else {
                    parse_bluetooth(&text)
                };
                let tick_ms = started.elapsed().as_millis().min(u64::MAX as u128) as u64;
                if samples.is_empty() {
                    let message = if name == "wifi" {
                        "no connected AP with valid RSSI"
                    } else {
                        "no fresh RSSI events; device may be quiet, absent, blocked or adapter unavailable"
                    };
                    engine
                        .lock()
                        .unwrap()
                        .status(name, "no fresh sample", Some(message.into()));
                } else {
                    for (identity, rssi) in samples {
                        let (metrics, delta) = tracker.observe(&identity, rssi, tick_ms, &c);
                        let mut e = engine.lock().unwrap();
                        if let Some(delta) = delta {
                            e.ingest(name, &delta.to_le_bytes(), false);
                        }
                        let s = e.sources.get_mut(name).unwrap();
                        s.last_seen = Some(now());
                        s.last_error = hit_deadline.then(|| {
                            format!("{name} scan hit its hard deadline; kept the valid RSSI it emitted")
                        });
                        s.status = "observing".into();
                        s.radio = Some(metrics);
                    }
                }
            }
        }
        thread::sleep(Duration::from_millis(c.interval_ms));
    }
}
#[cfg(test)]
mod radio_tests {
    use super::*;
    #[test]
    fn parses_iw_link_only() {
        assert_eq!(
            parse_wifi("Connected to 04:21:b0:e8:c8:8b (on wlan0)\n signal: -57 dBm"),
            vec![("04:21:b0:e8:c8:8b".into(), -57)]
        );
        assert!(parse_wifi("Not connected.\n signal: -57 dBm").is_empty());
        assert!(parse_wifi("Connected to 04:21:b0:e8:c8:8b\n signal: NaN dBm").is_empty());
    }
    #[test]
    fn bluez_decimal_hex_ansi_and_event_deduplication() {
        let fixture = "\x1b[0;93m[CHG]\x1b[0m Device AA:BB:CC:DD:EE:01 RSSI: -72\n[CHG] Device AA:BB:CC:DD:EE:01 RSSI: 0xffffffba (-70)\n[CHG] Device AA:BB:CC:DD:EE:02 RSSI: -61\n[CHG] Device AA:BB:CC:DD:EE:03 RSSI: 127\n";
        assert_eq!(
            parse_bluetooth(fixture),
            vec![
                ("aa:bb:cc:dd:ee:01".into(), -70),
                ("aa:bb:cc:dd:ee:02".into(), -61)
            ]
        );
    }
    #[test]
    fn stable_then_variation_and_new_identity_warmup() {
        let c = RadioConfig::default();
        let mut t = RadioTracker::default();
        for n in 0..4 {
            let (m, d) = t.observe("one", -50, n * 2000, &c);
            assert!(d.is_none());
            if n == 3 {
                assert_eq!(m.state, "no strong RSSI variation");
            }
        }
        t.observe("one", -65, 8000, &c);
        let (m, d) = t.observe("one", -49, 10000, &c);
        assert_eq!(d, Some(16));
        assert_eq!(m.state, "possible movement / RF variation");
        let mut fresh = RadioTracker::default();
        fresh.observe("one", -20, 0, &c);
        let (m, d) = fresh.observe("two", -85, 2000, &c);
        assert!(d.is_none());
        assert_eq!(m.state, "warming up");
    }
    #[test]
    fn silence_resets_baseline_and_tracking_is_bounded() {
        let c = RadioConfig::default();
        let mut t = RadioTracker::default();
        t.observe("one", -30, 0, &c);
        let (m, d) = t.observe("one", -90, 21000, &c);
        assert!(d.is_none());
        assert_eq!(m.samples, 1);
        assert_eq!(m.state, "warming up");
        for n in 0..100 {
            t.observe(&format!("device-{n}"), -50, 22000, &c);
        }
        assert_eq!(t.histories.len(), 64);
    }
    #[test]
    fn subprocess_is_bounded() {
        #[cfg(unix)]
        {
            let start = Instant::now();
            assert!(bounded_command("sleep", &["3"], Duration::from_millis(50), false)
                .unwrap_err()
                .contains("timed out"));
            // Deadline with no output still fails, even when partial output may be kept.
            assert!(bounded_command("sleep", &["3"], Duration::from_millis(50), true).is_err());
            // Deadline after valid output keeps the output and reports the deadline.
            let (text, hit) = bounded_command("sh", &["-c", "echo RSSI-line; exec sleep 3"], Duration::from_millis(300), true).unwrap();
            assert!(hit && text.contains("RSSI-line"));
            assert!(start.elapsed() < Duration::from_secs(2));
        }
    }
}

#[cfg(test)]
mod usb_frame_tests {
    use super::*;
    #[test]
    fn fragmented_crlf_and_oversize_recover() {
        let mut s = SerialFrames::default();
        assert!(s.push(b"hello").0.is_empty());
        assert_eq!(s.push(b"\r\n").0, vec![b"hello".to_vec()]);
        assert_eq!(s.push(&vec![b'x'; SERIAL_MAX_LINE + 1]).1, 1);
        assert_eq!(s.push(b"discard\nnext\n").0, vec![b"next".to_vec()]);
    }
}
