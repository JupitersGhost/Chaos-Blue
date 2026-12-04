//! Aoi-ChaosField shares one USB serial stream between several line types:
//!   AOI {...}   authenticated conditioned bytes (decoded by ingest::esp_decode)
//!   CF {...}    status JSON with a CRC32 over the body, about every 5 s
//!   # ...       human-readable summary, boot and FATAL lines
//!   other       ROM bootloader text and reset noise, ignored
//! CF and # lines are unauthenticated diagnostics for the dashboard only.
//! They never enter the pool and never change source health.
use crate::entropy::now;
use serde_json::{json, Value};
use std::{
    collections::{BTreeMap, VecDeque},
    time::{Duration, Instant},
};

/// The ESP32 USB contract keeps authenticated frames at 9000 bytes or less.
pub const FRAME_MAX_LINE: usize = 9000;
/// Status lines are larger (about 12 KB in firmware 2.1.1); this leaves room.
pub const SERIAL_MAX_LINE: usize = 32 * 1024;
/// 360 points at the firmware's 5 s status rate is 30 minutes of graphs.
const HISTORY_POINTS: usize = 360;
const MAX_SERIES: usize = 40;
const TEXT_MAX: usize = 400;
const STALE_SECONDS: u64 = 20;

pub enum Line<'a> {
    Frame(&'a [u8]),
    Status(&'a [u8]),
    Comment(&'a [u8]),
    Noise,
}

pub fn classify(line: &[u8]) -> Line<'_> {
    if let Some(rest) = line.strip_prefix(b"AOI ") {
        Line::Frame(rest)
    } else if line.first() == Some(&b'{') {
        // Bare JSON frames from the 0.5.0 contract stay accepted.
        Line::Frame(line)
    } else if let Some(rest) = line.strip_prefix(b"CF ") {
        Line::Status(rest)
    } else if line.first() == Some(&b'#') {
        Line::Comment(line)
    } else {
        Line::Noise
    }
}

/// CRC-32 (IEEE 802.3, same as zlib.crc32 and the firmware's pool::crc32).
pub fn crc32(bytes: &[u8]) -> u32 {
    let mut crc = !0u32;
    for &byte in bytes {
        crc ^= byte as u32;
        for _ in 0..8 {
            crc = (crc >> 1) ^ (0xEDB8_8320 & (crc & 1).wrapping_neg());
        }
    }
    !crc
}

/// Envelope is exactly `{"body":<body>,"crc32":"<8 hex>"}`. The CRC covers the
/// body bytes as sent, so it is checked before any JSON parsing.
pub fn verify_status(envelope: &[u8]) -> Result<Value, &'static str> {
    const HEAD: &[u8] = br#"{"body":"#;
    const TAIL_START: &[u8] = br#","crc32":""#;
    const TAIL_END: &[u8] = br#""}"#;
    let tail_len = TAIL_START.len() + 8 + TAIL_END.len();
    let rest = envelope.strip_prefix(HEAD).ok_or("CF envelope must start with body")?;
    if rest.len() < tail_len + 2 {
        return Err("CF line too short");
    }
    let (body, tail) = rest.split_at(rest.len() - tail_len);
    let digits = tail
        .strip_prefix(TAIL_START)
        .and_then(|t| t.strip_suffix(TAIL_END))
        .ok_or("CF envelope must end with crc32")?;
    let want = std::str::from_utf8(digits)
        .ok()
        .filter(|h| h.bytes().all(|b| b.is_ascii_hexdigit()))
        .and_then(|h| u32::from_str_radix(h, 16).ok())
        .ok_or("CF crc32 must be 8 hex digits")?;
    if crc32(body) != want {
        return Err("CF crc32 mismatch");
    }
    let value: Value = serde_json::from_slice(body).map_err(|_| "CF body is not JSON")?;
    let protocol_ok = value["protocol"]
        .as_str()
        .is_some_and(|p| p.starts_with("aoi-chaosfield/"));
    if !protocol_ok || value["type"] != "status" {
        return Err("CF body is not an aoi-chaosfield status");
    }
    Ok(value)
}

fn clean_text(raw: &[u8]) -> String {
    raw.iter()
        .map(|&b| if (0x20..0x7f).contains(&b) { b as char } else { '?' })
        .take(TEXT_MAX)
        .collect()
}

fn safe_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 40
        && name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
}

fn round4(v: f64) -> f64 {
    (v * 10_000.0).round() / 10_000.0
}

#[derive(Clone, Copy)]
struct Counters {
    boot: u64,
    uptime_us: f64,
    captured: f64,
    skipped: f64,
    frames: f64,
}

#[derive(Default)]
pub struct Telemetry {
    pub frame_lines: u64,
    status_lines: u64,
    status_rejected: u64,
    status_rate_limited: u64,
    comment_lines: u64,
    pub ignored_lines: u64,
    pub partial_lines: u64,
    pub resets: u64,
    last_error: Option<String>,
    latest: Option<Value>,
    received: Option<u64>,
    updates: u64,
    last_status_at: Option<Instant>,
    summary_line: Option<(u64, String)>,
    boot_line: Option<(u64, String)>,
    fatal_line: Option<(u64, String)>,
    other_comment: Option<(u64, String)>,
    last_ignored: Option<(u64, String)>,
    times: VecDeque<u64>,
    series: BTreeMap<String, VecDeque<Option<f64>>>,
    previous: Option<Counters>,
}

impl Telemetry {
    pub fn status_line(&mut self, envelope: &[u8]) {
        self.status_lines += 1;
        // The firmware sends one per 5 s. Anything faster is dropped cheaply.
        if self
            .last_status_at
            .is_some_and(|t| t.elapsed() < Duration::from_secs(1))
        {
            self.status_rate_limited += 1;
            return;
        }
        match verify_status(envelope) {
            Ok(body) => {
                self.last_status_at = Some(Instant::now());
                self.record(&body);
                self.latest = Some(body);
                self.received = Some(now());
                self.updates += 1;
                self.last_error = None;
            }
            Err(error) => {
                self.status_rejected += 1;
                self.last_error = Some(error.into());
            }
        }
    }

    pub fn ignored_line(&mut self, line: &[u8]) {
        self.ignored_lines += 1;
        self.last_ignored = Some((now(), clean_text(line)));
    }

    pub fn comment_line(&mut self, line: &[u8]) {
        self.comment_lines += 1;
        let text = clean_text(line);
        let slot = if text.contains("FATAL") {
            &mut self.fatal_line
        } else if text.starts_with("# aoi-chaosfield ") {
            &mut self.boot_line
        } else if text.starts_with("# up ") {
            &mut self.summary_line
        } else {
            &mut self.other_comment
        };
        *slot = Some((now(), text));
    }

    fn record(&mut self, body: &Value) {
        let points = extract(body, self.previous);
        self.previous = counters(body);
        let index = self.times.len();
        self.times.push_back(now());
        for (key, value) in points {
            if !self.series.contains_key(&key) && self.series.len() >= MAX_SERIES {
                continue;
            }
            let column = self.series.entry(key).or_insert_with(|| {
                std::iter::repeat_n(None, index).collect()
            });
            if column.len() == index {
                column.push_back(value.map(round4));
            }
        }
        for column in self.series.values_mut() {
            if column.len() == index {
                column.push_back(None);
            }
        }
        while self.times.len() > HISTORY_POINTS {
            self.times.pop_front();
            for column in self.series.values_mut() {
                column.pop_front();
            }
        }
        self.series.retain(|_, column| column.iter().any(Option::is_some));
    }

    /// Small summary for /api/status, polled every 2 s.
    pub fn summary(&self) -> Value {
        let body = self.latest.as_ref();
        let pick = |key: &str| body.map(|b| b[key].clone()).unwrap_or(Value::Null);
        let age = self.received.map(|t| now().saturating_sub(t));
        json!({
            "present": body.is_some(),
            "updates": self.updates,
            "age_seconds": age,
            "stale": age.is_none_or(|a| a > STALE_SECONDS),
            "device": pick("device"),
            "firmware": pick("firmware"),
            "boot": pick("boot"),
            "state": body.map(|b| b["output"]["state"].clone()).unwrap_or(Value::Null),
            "lines": {
                "frames": self.frame_lines,
                "status": self.status_lines,
                "status_rejected": self.status_rejected,
                "status_rate_limited": self.status_rate_limited,
                "comments": self.comment_lines,
                "ignored": self.ignored_lines,
                "partial": self.partial_lines,
            },
            "resets": self.resets,
            "last_error": self.last_error,
        })
    }

    /// Full detail for /api/chaosfield, fetched only when `updates` changes.
    pub fn detail(&self) -> Value {
        let text = |slot: &Option<(u64, String)>| {
            slot.as_ref().map(|(at, line)| json!({"at": at, "line": line}))
        };
        json!({
            "summary": self.summary(),
            "latest": self.latest,
            "text": {
                "summary": text(&self.summary_line),
                "boot": text(&self.boot_line),
                "fatal": text(&self.fatal_line),
                "other": text(&self.other_comment),
                "ignored": text(&self.last_ignored),
            },
            "history": {"t": self.times, "series": self.series},
        })
    }
}

fn counters(body: &Value) -> Option<Counters> {
    let f = |p: &str| body.pointer(p).and_then(Value::as_f64);
    Some(Counters {
        boot: body["boot"].as_u64()?,
        uptime_us: f("/uptime_us")?,
        captured: f("/acquisition/captured")?,
        skipped: f("/acquisition/skipped_slots")?,
        frames: f("/output/frames")?,
    })
}

/// Graph series from one status body. Keys are `<metric>/<name>`.
fn extract(body: &Value, previous: Option<Counters>) -> Vec<(String, Option<f64>)> {
    let f = |p: &str| body.pointer(p).and_then(Value::as_f64);
    let mut out = Vec::new();
    for source in body["sources"].as_array().into_iter().flatten().take(8) {
        let Some(name) = source["name"].as_str().filter(|n| safe_name(n)) else {
            continue;
        };
        let bits = source["symbol_bits"]
            .as_f64()
            .filter(|b| (1.0..=32.0).contains(b));
        let window = &source["last_window"];
        // Min-entropy as a fraction of symbol width, so 8 and 12 bit sources share an axis.
        let mcv = window["mcv_plugin_bits_per_symbol"].as_f64();
        out.push((format!("mcv/{name}"), mcv.zip(bits).map(|(m, b)| m / b)));
        if source["adc"] == true {
            out.push((format!("rail/{name}"), window["rail_fraction"].as_f64()));
        }
    }
    out.push((
        "mcv/conditioned_output".into(),
        f("/conditioned_output_last_window/mcv_plugin_bits_per_symbol").map(|m| m / 8.0),
    ));
    if let Some(pickups) = body["pickups"].as_object() {
        for (name, pickup) in pickups.iter().filter(|(n, _)| safe_name(n)).take(4) {
            let hum = &pickup["hum_removal_last_window"];
            out.push((format!("hum/{name}"), hum["hum_pp_codes"].as_f64()));
            out.push((format!("resid/{name}"), hum["residual_rms_codes"].as_f64()));
        }
    }
    for radio in ["wifi", "ble"] {
        let r = &body["movement"][radio];
        if r["available"] != true {
            continue;
        }
        out.push((format!("rssi/{radio}"), r["rssi_dbm"].as_f64()));
        out.push((format!("sd/{radio}"), r["stddev_db"].as_f64()));
        let moving = r["state"].as_str().map(|s| s.starts_with("possible movement"));
        out.push((format!("move/{radio}"), moving.map(|m| if m { 1.0 } else { 0.0 })));
    }
    out.push(("heap/free_kb".into(), f("/heap/free").map(|b| b / 1024.0)));
    // Rates need two reports from the same boot.
    let (mut skip, mut fps) = (None, None);
    if let (Some(a), Some(b)) = (previous, counters(body)) {
        if a.boot == b.boot && b.uptime_us > a.uptime_us {
            let slots = (b.captured - a.captured) + (b.skipped - a.skipped);
            if slots > 0.0 && b.skipped >= a.skipped {
                skip = Some(100.0 * (b.skipped - a.skipped) / slots);
            }
            if b.frames >= a.frames {
                fps = Some((b.frames - a.frames) / ((b.uptime_us - a.uptime_us) / 1e6));
            }
        }
    }
    out.push(("rate/skipped_pct".into(), skip));
    out.push(("rate/frames_per_s".into(), fps));
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn envelope(body: &str) -> Vec<u8> {
        format!(r#"{{"body":{body},"crc32":"{:08x}"}}"#, crc32(body.as_bytes())).into_bytes()
    }

    #[test]
    fn crc_matches_zlib() {
        assert_eq!(crc32(b"123456789"), 0xCBF4_3926);
    }

    #[test]
    fn classifies_every_line_type() {
        assert!(matches!(classify(b"AOI {\"a\":1}"), Line::Frame(b"{\"a\":1}")));
        assert!(matches!(classify(b"{\"version\":1}"), Line::Frame(_)));
        assert!(matches!(classify(b"CF {}"), Line::Status(b"{}")));
        assert!(matches!(classify(b"# up 5s"), Line::Comment(_)));
        assert!(matches!(classify(b"ets Jun  8 2016 00:22:57"), Line::Noise));
        assert!(matches!(classify(b"AOI{}"), Line::Noise));
    }

    #[test]
    fn status_envelope_is_checked_before_use() {
        let body = r#"{"protocol":"aoi-chaosfield/2","type":"status","boot":3}"#;
        assert_eq!(verify_status(&envelope(body)).unwrap()["boot"], 3);
        let mut bad = envelope(body);
        let i = bad.iter().position(|&b| b == b'3').unwrap();
        bad[i] = b'4';
        assert_eq!(verify_status(&bad).unwrap_err(), "CF crc32 mismatch");
        assert!(verify_status(&envelope(r#"{"type":"status"}"#)).is_err());
        assert!(verify_status(b"{\"body\":{}}").is_err());
        assert!(verify_status(b"").is_err());
    }

    #[test]
    fn history_is_bounded_and_rates_need_same_boot() {
        let mut t = Telemetry::default();
        for i in 0..(HISTORY_POINTS as u64 + 20) {
            let boot = if i < 10 { 1 } else { 2 };
            let body = json!({"protocol":"aoi-chaosfield/2","type":"status","boot":boot,
                "uptime_us": 5_000_000 * (i + 1), "heap": {"free": 40960},
                "acquisition": {"captured": 4900 * (i + 1), "skipped_slots": 100 * (i + 1)},
                "output": {"frames": 10 * (i + 1)}});
            t.record(&body);
        }
        assert_eq!(t.times.len(), HISTORY_POINTS);
        assert!(t.series.values().all(|c| c.len() == HISTORY_POINTS));
        let skip = &t.series["rate/skipped_pct"];
        assert_eq!(skip.back().copied().flatten(), Some(2.0));
        assert_eq!(t.series["rate/frames_per_s"].back().copied().flatten(), Some(2.0));
        assert_eq!(t.series["heap/free_kb"].back().copied().flatten(), Some(40.0));
    }

    #[test]
    fn ignored_line_is_sanitized_and_recorded() {
        let mut t = Telemetry::default();
        t.ignored_line(b"boot\x00noise");
        assert_eq!(t.ignored_lines, 1);
        assert_eq!(t.detail()["text"]["ignored"]["line"], "boot?noise");
    }

    #[test]
    fn series_count_is_capped() {
        let mut t = Telemetry::default();
        let sources: Vec<_> = (0..200)
            .map(|i| json!({"name": format!("s{i}"), "symbol_bits": 8, "adc": true,
                "last_window": {"mcv_plugin_bits_per_symbol": 4.0, "rail_fraction": 0.1}}))
            .collect();
        t.record(&json!({"sources": sources}));
        assert!(t.series.len() <= MAX_SERIES);
    }
}
