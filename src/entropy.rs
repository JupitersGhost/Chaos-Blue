use crate::health::Health;
use serde::Serialize;
use sha3::{Digest, Sha3_512};
use std::{
    collections::{BTreeMap, VecDeque},
    sync::{Arc, Mutex},
    time::{SystemTime, UNIX_EPOCH},
};
use zeroize::{Zeroize, Zeroizing};
pub type Shared = Arc<Mutex<Engine>>;
pub fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}
#[derive(Clone, Serialize)]
pub struct Source {
    pub provenance: String,
    pub status: String,
    pub accepted_bytes: u64,
    pub rejected_packets: u64,
    pub last_seen: Option<u64>,
    pub last_error: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub radio: Option<RadioMetrics>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub activity: Option<ActivityMetrics>,
    pub assessed_h: f64,
    pub effective_h: f64,
    pub credited_bits: f64,
    /// Times this source recovered automatically from quarantine ([health] auto_reset_seconds).
    pub auto_resets: u64,
    #[serde(skip)]
    quarantined_at: Option<u64>,
    #[serde(skip)]
    alpha_bits: f64,
    #[serde(skip)]
    pub(crate) health: Arc<Mutex<Health>>,
    #[serde(skip)]
    input: ByteWindow,
    #[serde(skip)]
    rate: RateWindow,
}
#[derive(Clone, Serialize)]
pub struct ActivityMetrics {
    pub incoming_bytes_per_sec: u64,
    pub outgoing_bytes_per_sec: u64,
    pub operations_per_sec: u64,
}
#[derive(Clone, Serialize)]
pub struct RadioMetrics {
    pub state: String,
    pub rssi_dbm: Option<i16>,
    pub delta_db: Option<i16>,
    pub stddev_db: f64,
    pub samples: usize,
    pub tracked_transmitters: usize,
    pub observations: u64,
    pub stale_after_seconds: u64,
    pub age_seconds: Option<u64>,
}
impl RadioMetrics {
    pub fn empty(stale: u64) -> Self {
        Self {
            state: "waiting: no movement assessment".into(),
            rssi_dbm: None,
            delta_db: None,
            stddev_db: 0.0,
            samples: 0,
            tracked_transmitters: 0,
            observations: 0,
            stale_after_seconds: stale,
            age_seconds: None,
        }
    }
}

pub struct Engine {
    pool: Zeroizing<[u8; 64]>,
    counter: u64,
    pub sources: BTreeMap<String, Source>,
    pub started: u64,
    pub outputs: u64,
    pub mints: u64,
    pub total_credited_bits: f64,
    pub credited_bits_since_mint: f64,
    pub last_mint: Option<String>,
    pub chaosfield: crate::chaosfield::Telemetry,
    pub ledger: crate::ledger::GuitarLedger,
    pub independence: crate::independence::IndependenceMonitor,
    pub kat_report: Option<crate::kat::KatReport>,
    pub attack_report: Option<crate::attack::SelfAttackReport>,
    /// Seconds before a quarantined source is reset automatically; 0 = manual only.
    pub auto_reset_secs: u64,
    /// Whether auto-reset also applies to SP 800-90B credited sources.
    pub auto_reset_credited: bool,
    all_inputs: ByteWindow,
    stream_inputs: ByteWindow,
    pool_state: ByteWindow,
    mix_rate: RateWindow,
    output_check: ByteWindow,
    all_rate: RateWindow,
    supplemental_rate: RateWindow,
    history: PoolHistory,
}
impl Engine {
    pub fn new() -> Result<Self, String> {
        let mut pool = Zeroizing::new([0u8; 64]);
        getrandom::getrandom(&mut *pool).map_err(|e| e.to_string())?;
        Ok(Self {
            pool,
            counter: 0,
            sources: BTreeMap::new(),
            started: now(),
            outputs: 0,
            mints: 0,
            total_credited_bits: 0.0,
            credited_bits_since_mint: 0.0,
            last_mint: None,
            chaosfield: Default::default(),
            ledger: Default::default(),
            independence: Default::default(),
            kat_report: None,
            attack_report: None,
            auto_reset_secs: 0,
            auto_reset_credited: false,
            all_inputs: ByteWindow::default(),
            pool_state: ByteWindow::default(),
            mix_rate: RateWindow::default(),
            stream_inputs: ByteWindow::default(),
            output_check: ByteWindow::default(),
            all_rate: RateWindow::default(),
            supplemental_rate: RateWindow::default(),
            history: PoolHistory::default(),
        })
    }
    pub fn register(&mut self, name: &str, provenance: &str, status: &str) {
        self.sources.insert(
            name.into(),
            Source {
                provenance: provenance.into(),
                status: status.into(),
                accepted_bytes: 0,
                rejected_packets: 0,
                last_seen: None,
                last_error: None,
                radio: None,
                activity: None,
                assessed_h: 0.0,
                effective_h: 0.0,
                credited_bits: 0.0,
                auto_resets: 0,
                quarantined_at: None,
                alpha_bits: 30.0,
                health: Arc::new(Mutex::new(Health::default())),
                input: ByteWindow::default(),
                rate: RateWindow::default(),
            },
        );
    }
    pub fn configure_credit(&mut self, name: &str, h_per_byte: f64, alpha_bits: f64) {
        if let Some(s) = self.sources.get_mut(name) {
            s.assessed_h = h_per_byte;
            s.alpha_bits = alpha_bits;
            s.effective_h = 0.0;
            s.health = Arc::new(Mutex::new(Health::new_90b(h_per_byte, alpha_bits)));
        }
    }
    pub fn reject(&mut self, name: &str, reason: &str) {
        if let Some(s) = self.sources.get_mut(name) {
            s.rejected_packets += 1;
            s.last_error = Some(reason.into());
        }
    }
    pub fn status(&mut self, name: &str, status: &str, error: Option<String>) {
        if let Some(s) = self.sources.get_mut(name) {
            s.status = status.into();
            s.last_error = error;
        }
    }
    pub fn ingest(&mut self, name: &str, bytes: &[u8], test: bool) {
        let Some(s) = self.sources.get_mut(name) else {
            return;
        };
        s.last_seen = Some(now());
        // Fully warmed up and passing health tests: eligible for SP 800-90B credit.
        let mut warmed = true;
        if test {
            // Automatic quarantine recovery: after the cooldown, the source gets fresh
            // health state and must pass the full 1024-byte warmup again before credit.
            if let Some(at) = s.quarantined_at {
                let allowed = self.auto_reset_secs > 0
                    && (s.assessed_h <= 0.0 || self.auto_reset_credited);
                if allowed && now().saturating_sub(at) >= self.auto_reset_secs {
                    s.health = Arc::new(Mutex::new(if s.assessed_h > 0.0 {
                        Health::new_90b(s.assessed_h, s.alpha_bits)
                    } else {
                        Health::default()
                    }));
                    s.quarantined_at = None;
                    s.auto_resets += 1;
                    s.last_error = Some(format!(
                        "auto-reset after {}s quarantine; re-warming",
                        self.auto_reset_secs
                    ));
                }
            }
            let result = s.health.lock().unwrap().check(bytes);
            match result {
                Err(e) => {
                    s.status = "quarantined".into();
                    s.effective_h = 0.0;
                    s.rejected_packets += 1;
                    s.last_error = Some(e.into());
                    if s.quarantined_at.is_none() {
                        s.quarantined_at = Some(now());
                    }
                    return;
                }
                // Warming up: the bytes passed RCT/APT so far, so they still enter the
                // pool, but they earn 0 credited bits until warmup completes.
                Ok(false) => warmed = false,
                Ok(true) => {}
            }
        }
        s.accepted_bytes += bytes.len() as u64;
        if warmed {
            s.status = "active".into();
            s.last_error = None;
        } else {
            s.status = "warming up".into();
            s.effective_h = 0.0;
        }
        // Statistics keep byte counts only, never the bytes that entered the pool.
        let t = now();
        s.input.push(bytes);
        s.rate.add(t, bytes.len());
        self.all_inputs.push(bytes);
        self.all_rate.add(t, bytes.len());
        if name != "os" {
            self.supplemental_rate.add(t, bytes.len());
        }
        // Health-tested sources are raw byte streams (audio, GuitaRNG, ESP32).
        // Counters, timing and RSSI deltas are zero-padded integers and stay out.
        if test {
            self.stream_inputs.push(bytes);
        }
        if warmed && s.assessed_h > 0.0 {
            if let Some(win) = s.input.last {
                let eff = s.assessed_h.min(win.mcv_bits_per_byte).max(0.0);
                s.effective_h = round3(eff);
                let bits = (bytes.len() as f64) * eff;
                s.credited_bits += bits;
                self.total_credited_bits += bits;
                self.credited_bits_since_mint += bits;
            } else {
                s.effective_h = 0.0;
            }
        }
        self.counter = self.counter.wrapping_add(1);
        let mut h = Sha3_512::new();
        h.update(b"aoi/mix/v1");
        h.update(*self.pool);
        h.update(self.counter.to_le_bytes());
        h.update((name.len() as u64).to_le_bytes());
        h.update(name.as_bytes());
        h.update((bytes.len() as u64).to_le_bytes());
        h.update(bytes);
        self.pool.copy_from_slice(&h.finalize());
        // The pool itself, sampled after every mix. Counts only; only completed
        // windows (128 superseded states) are ever reported, see pool_summary.
        self.pool_state.push(&*self.pool);
        self.mix_rate.add(t, 1);
        self.independence.push(name, t, bytes);
        if name.starts_with("guitar-") {
            self.ledger.note_guitar(name, bytes.len());
        }
    }
    pub fn output(&mut self, purpose: &[u8]) -> Result<Zeroizing<[u8; 64]>, String> {
        let out = self.derive(purpose)?;
        self.outputs += 1;
        Ok(out)
    }
    /// Aoi samples its own output, never served, so the dashboard can check the
    /// output path for bugs. Uniform SHA3 output is expected even with no input entropy.
    pub fn output_selftest(&mut self) {
        if let Ok(out) = self.derive(b"aoi/selftest/v1") {
            self.output_check.push(&*out);
        }
    }
    /// Bulk conditioned output for external statistical audits (dieharder/ent/rngtest).
    /// Domain-separated (aoi/audit-stream/v1), rekeys pool, and does not bump `outputs`.
    pub fn audit_stream(&mut self, bytes: usize) -> Result<Vec<u8>, String> {
        if bytes == 0 || bytes > 16 * 1024 * 1024 || bytes % 64 != 0 {
            return Err("audit-stream bytes must be a multiple of 64 in 64..=16777216".into());
        }
        let mut buf = Vec::with_capacity(bytes);
        while buf.len() < bytes {
            let block = self.derive_inner(b"aoi/audit-stream/v1", false)?;
            buf.extend_from_slice(&*block);
        }
        Ok(buf)
    }
    fn derive(&mut self, purpose: &[u8]) -> Result<Zeroizing<[u8; 64]>, String> {
        self.derive_inner(purpose, true)
    }
    fn derive_inner(&mut self, purpose: &[u8], record_stats: bool) -> Result<Zeroizing<[u8; 64]>, String> {
        // Fresh OS randomness is mandatory for EVERY output; no silent weak fallback.
        let mut os = Zeroizing::new([0u8; 64]);
        if let Err(e) = getrandom::getrandom(&mut *os) {
            self.status("os", "failed", Some(e.to_string()));
            return Err("OS randomness unavailable".into());
        }
        if record_stats {
            self.ingest("os", &*os, false);
        } else {
            // Mix OS CSPRNG directly into pool state without inflating OS/rate/independence telemetry.
            self.counter = self.counter.wrapping_add(1);
            let mut m = Sha3_512::new();
            m.update(b"aoi/mix/v1");
            m.update(*self.pool);
            m.update(self.counter.to_le_bytes());
            m.update((2u64).to_le_bytes());
            m.update(b"os");
            m.update((os.len() as u64).to_le_bytes());
            m.update(&*os);
            self.pool.copy_from_slice(&m.finalize());
        }
        let mut h = Sha3_512::new();
        h.update(b"aoi/output/v1");
        h.update(*self.pool);
        h.update((purpose.len() as u64).to_le_bytes());
        h.update(purpose);
        let out = Zeroizing::new(<[u8; 64]>::from(h.finalize()));
        let mut rekey = Sha3_512::new();
        rekey.update(b"aoi/rekey/v1");
        rekey.update(*self.pool);
        rekey.update(*out);
        self.pool.copy_from_slice(&rekey.finalize());
        Ok(out)
    }
    pub fn reset(&mut self, name: &str) -> Result<(), String> {
        let s = self.sources.get_mut(name).ok_or("unknown source")?;
        if ["os", "timing", "wifi", "bluetooth", "ethernet", "nvme"].contains(&name) {
            return Err("only supplemental input health can be reset".into());
        }
        s.health = Arc::new(Mutex::new(if s.assessed_h > 0.0 { Health::new_90b(s.assessed_h, s.alpha_bits) } else { Health::default() }));
        s.quarantined_at = None;
        s.effective_h = 0.0;
        s.status = "waiting".into();
        s.last_error = None;
        Ok(())
    }
    pub fn snapshot(&self) -> serde_json::Value {
        let mut sources = self.sources.clone();
        for s in sources.values_mut() {
            if let Some(radio) = s.radio.as_mut() {
                radio.age_seconds = s
                    .last_seen
                    .map(|t| now().saturating_sub(t) + radio.age_seconds.unwrap_or(0));
                if radio
                    .age_seconds
                    .is_some_and(|age| age > radio.stale_after_seconds)
                {
                    radio.state = "stale: no movement assessment".into();
                    s.status = "stale".into();
                } else if s.status != "active" && s.status != "observing" {
                    radio.state = format!("{}: no movement assessment", s.status);
                }
                continue;
            }
            let stale_active = s.status == "active" && s.last_seen.is_some_and(|t| now().saturating_sub(t) > 5);
            let stale_warmup = s.status == "warming up" && s.last_seen.is_some_and(|t| now().saturating_sub(t) > 15);
            if stale_active || stale_warmup {
                s.status = "stale".into();
            }
        }
        let t = now();
        let all_bps = self.all_rate.per_second(t);
        let mut sources = serde_json::to_value(&sources).unwrap_or_default();
        for (name, s) in &self.sources {
            let bps = s.rate.per_second(t);
            sources[name]["input_stats"] = serde_json::json!({
                "window": s.input.json(),
                "bytes_per_s_60s": round3(bps),
                "share_60s": if all_bps > 0.0 { Some(round3(bps / all_bps)) } else { None },
            });
            sources[name]["health_90b"] = serde_json::to_value(s.health.lock().unwrap().snapshot()).unwrap_or_default();
            sources[name]["credited_bits"] = serde_json::json!(round3(s.credited_bits));
        }
        serde_json::json!({"name":"aoi-harvest", "version": env!("CARGO_PKG_VERSION"), "started":self.started, "outputs":self.outputs,"mints":self.mints,
            "last_mint":self.last_mint,"sources":sources,"conditioner":"SHA3-512",
            "pool":self.pool_summary(),
            "chaosfield":self.chaosfield.summary(),
            "ledger":self.ledger.summary(),
            "kat_all_passed":self.kat_report.as_ref().map(|r| r.all_passed),
            "self_attack_all_defended":self.attack_report.as_ref().map(|r| r.all_defended),
            "entropy_claim": if self.sources.values().any(|s| s.assessed_h > 0.0) {
                "OS CSPRNG required floor + SP 800-90B assessed physical credit (credit = min(H_assessed, H_live)); unassessed sources credited 0 bits."
            } else {
                "Supplemental inputs have no credited entropy estimate; OS RNG required for every output."
            }})
    }
}
impl Engine {
    fn active_sources(&self, t: u64) -> Vec<String> {
        self.sources
            .iter()
            .filter(|(_, s)| s.rate.per_second(t) > 0.0)
            .map(|(name, _)| name.clone())
            .collect()
    }
    /// Pool health for /api/status, /api/pool, the dashboard and status_json.
    pub fn pool_summary(&self) -> serde_json::Value {
        let t = now();
        let active = self.active_sources(t);
        let supplemental: Vec<_> = active.iter().filter(|n| *n != "os").cloned().collect();
        serde_json::json!({
            "conditioner": "SHA3-512, 64-byte private state, fresh OS randomness mixed into every output",
            "credited": if self.sources.values().any(|s| s.assessed_h > 0.0) {
                "OS CSPRNG floor + SP 800-90B assessed physical credit (min(H_assessed, H_live))"
            } else {
                "OS CSPRNG only; supplemental inputs are credited 0 bits"
            },
            "physical_credit": {
                "total_bits": round3(self.total_credited_bits),
                "bits_since_last_mint": round3(self.credited_bits_since_mint),
                "credited_sources": self.sources.iter()
                    .filter(|(_, s)| s.assessed_h > 0.0)
                    .map(|(n, s)| serde_json::json!({
                        "name": n,
                        "assessed_h_90b": s.assessed_h,
                        "effective_h": s.effective_h,
                        "credited_bits": round3(s.credited_bits),
                        "status": s.status,
                    }))
                    .collect::<Vec<_>>(),
            },
            "window_bytes": WINDOW,
            "ideal_uniform": IDEAL,
            "pool_state": {
                "last_window": self.pool_state.last,
                "windows_completed": self.pool_state.completed,
                "partial_bytes": self.pool_state.n,
            },
            "pool_state_note": "The 64-byte SHA3-512 pool state itself, sampled after every mix. Only completed windows are shown, because a part-filled window would describe the current secret state. Uniform by construction: it shows the mixer works, not how much entropy went in.",
            "mixes_per_s_60s": round3(self.mix_rate.per_second(t)),
            "inputs_all": self.all_inputs.json(),
            "inputs_stream": self.stream_inputs.json(),
            "inputs_note": "inputs_all counts every byte mixed into the pool, including zero-padded counters and timing integers, so its byte-level MCV reads low by construction. inputs_stream counts only the health-tested raw byte streams (audio, GuitaRNG, ESP32).",
            "output_selftest": self.output_check.json(),
            "output_selftest_note": "Aoi samples its own SHA3-512 output every 2 s (domain aoi/selftest/v1, never served). Uniform output is expected even with zero input entropy, so this checks the output path for bugs, not entropy.",
            "rate_60s": {
                "all_bytes_per_s": round3(self.all_rate.per_second(t)),
                "supplemental_bytes_per_s": round3(self.supplemental_rate.per_second(t)),
                "sources_active": active.len(),
                "supplemental_sources_active": supplemental.len(),
                "active": active,
            },
            "outputs": self.outputs,
        })
    }
    pub fn record_history(&mut self) {
        let t = now();
        let active = self.active_sources(t);
        let points = [
            ("mcv/pool_state", self.pool_state.last.map(|w| w.mcv_bits_per_byte)),
            ("shannon/pool_state", self.pool_state.last.map(|w| w.shannon_bits_per_byte)),
            ("mcv/inputs_all", self.all_inputs.last.map(|w| w.mcv_bits_per_byte)),
            ("mcv/inputs_stream", self.stream_inputs.last.map(|w| w.mcv_bits_per_byte)),
            ("mcv/output_selftest", self.output_check.last.map(|w| w.mcv_bits_per_byte)),
            ("shannon/inputs_all", self.all_inputs.last.map(|w| w.shannon_bits_per_byte)),
            ("shannon/inputs_stream", self.stream_inputs.last.map(|w| w.shannon_bits_per_byte)),
            ("shannon/output_selftest", self.output_check.last.map(|w| w.shannon_bits_per_byte)),
            ("rate/all", Some(round3(self.all_rate.per_second(t)))),
            ("rate/supplemental", Some(round3(self.supplemental_rate.per_second(t)))),
            ("sources/active", Some(active.len() as f64)),
            ("sources/supplemental_active", Some(active.iter().filter(|n| *n != "os").count() as f64)),
        ];
        self.history.push(t, &points);
    }
    pub fn pool_detail(&self) -> serde_json::Value {
        let t = now();
        let by_source: BTreeMap<_, _> = self
            .sources
            .iter()
            .map(|(name, s)| {
                (name.clone(), serde_json::json!({
                    "status": s.status,
                    "window": s.input.json(),
                    "bytes_per_s_60s": round3(s.rate.per_second(t)),
                }))
            })
            .collect();
        serde_json::json!({
            "pool": self.pool_summary(),
            "by_source": by_source,
            "history": {"t": self.history.t, "series": self.history.series},
        })
    }
}

/// Non-overlapping windows of WINDOW bytes, like the firmware's metric windows.
pub const WINDOW: u32 = 8192;
/// Monte Carlo over 4000 windows of 8192 ideal uniform bytes: mean and 1st..99th percentile.
const IDEAL: IdealUniform = IdealUniform {
    shannon_bits_per_byte: 7.977,
    shannon_p1_p99: [7.972, 7.982],
    mcv_bits_per_byte: 7.384,
    mcv_p1_p99: [7.167, 7.508],
    chi_square: 255.4,
    chi_square_p1_p99: [204.4, 312.4],
    note: "Expected values for 8192 bytes of ideal uniform data. Plug-in estimates read below 8 at this window size; a value inside the band is ideal.",
};
#[derive(Serialize)]
struct IdealUniform {
    shannon_bits_per_byte: f64,
    shannon_p1_p99: [f64; 2],
    mcv_bits_per_byte: f64,
    mcv_p1_p99: [f64; 2],
    chi_square: f64,
    chi_square_p1_p99: [f64; 2],
    note: &'static str,
}

fn round3(v: f64) -> f64 {
    (v * 1000.0).round() / 1000.0
}

#[derive(Clone, Copy, Serialize)]
pub struct WindowStats {
    pub n: u32,
    pub shannon_bits_per_byte: f64,
    pub mcv_bits_per_byte: f64,
    pub chi_square: f64,
    pub mean: f64,
}
fn window_stats(counts: &[u32; 256], n: u32) -> WindowStats {
    let total = n as f64;
    let mut shannon = 0.0;
    let mut chi = 0.0;
    let mut sum = 0.0;
    let expected = total / 256.0;
    for (value, &c) in counts.iter().enumerate() {
        if c > 0 {
            let p = c as f64 / total;
            shannon -= p * p.log2();
        }
        chi += (c as f64 - expected).powi(2) / expected;
        sum += value as f64 * c as f64;
    }
    let max = counts.iter().copied().max().unwrap_or(0) as f64;
    WindowStats {
        n,
        shannon_bits_per_byte: round3(shannon),
        mcv_bits_per_byte: round3(-(max / total).log2()),
        chi_square: round3(chi),
        mean: round3(sum / total),
    }
}
#[derive(Clone)]
struct ByteWindow {
    counts: [u32; 256],
    n: u32,
    last: Option<WindowStats>,
    completed: u64,
}
impl Default for ByteWindow {
    fn default() -> Self {
        Self { counts: [0; 256], n: 0, last: None, completed: 0 }
    }
}
impl ByteWindow {
    fn push(&mut self, bytes: &[u8]) {
        for &b in bytes {
            self.counts[b as usize] += 1;
            self.n += 1;
            if self.n == WINDOW {
                self.last = Some(window_stats(&self.counts, self.n));
                self.completed += 1;
                self.counts = [0; 256];
                self.n = 0;
            }
        }
    }
    fn json(&self) -> serde_json::Value {
        serde_json::json!({
            "last_window": self.last,
            "windows_completed": self.completed,
            "partial_bytes": self.n,
            // Provisional numbers on a part-filled window are biased low; labeled as such.
            "partial_provisional": if self.n >= 1024 { Some(window_stats(&self.counts, self.n)) } else { None },
        })
    }
}
/// Bytes per second over the last 60 s, in one-second buckets.
#[derive(Clone, Default)]
struct RateWindow {
    buckets: VecDeque<(u64, u64)>,
}
impl RateWindow {
    fn add(&mut self, t: u64, len: usize) {
        match self.buckets.back_mut() {
            Some((at, bytes)) if *at == t => *bytes += len as u64,
            _ => self.buckets.push_back((t, len as u64)),
        }
        while self.buckets.front().is_some_and(|(at, _)| t.saturating_sub(*at) >= 60) {
            self.buckets.pop_front();
        }
    }
    fn per_second(&self, t: u64) -> f64 {
        let bytes: u64 = self
            .buckets
            .iter()
            .filter(|(at, _)| t.saturating_sub(*at) < 60)
            .map(|(_, b)| *b)
            .sum();
        bytes as f64 / 60.0
    }
}
/// One hour of pool points at the monitor's 10 s cadence.
const HISTORY_POINTS: usize = 360;
#[derive(Default)]
struct PoolHistory {
    t: VecDeque<u64>,
    series: BTreeMap<&'static str, VecDeque<Option<f64>>>,
}
impl PoolHistory {
    fn push(&mut self, t: u64, points: &[(&'static str, Option<f64>)]) {
        let index = self.t.len();
        self.t.push_back(t);
        for (key, value) in points {
            let column = self
                .series
                .entry(key)
                .or_insert_with(|| std::iter::repeat_n(None, index).collect());
            column.push_back(*value);
        }
        while self.t.len() > HISTORY_POINTS {
            self.t.pop_front();
            for column in self.series.values_mut() {
                column.pop_front();
            }
        }
    }
}

/// Background pool monitor: output self-test every 2 s, history and the
/// optional status file every 10 s. The file holds statistics only, no pool bytes.
pub fn record_ledger_event(
    engine: &Shared,
    pending: crate::ledger::PendingEvent,
    export_dir: Option<&std::path::Path>,
    passphrase: &str,
) -> Result<(crate::ledger::LedgerEntry, Option<serde_json::Value>), String> {
    let minted = if pending.allow_mint {
        match export_dir {
            Some(dir) if passphrase.len() >= 16 => Some(crate::pqc::mint(engine, dir, passphrase)?),
            _ => None,
        }
    } else {
        None
    };
    let key_id = minted
        .as_ref()
        .and_then(|v| v["id"].as_str())
        .map(str::to_string);
    let pqc_algorithms = if minted.is_some() {
        vec![
            "ML-KEM-1024".to_string(),
            "ML-DSA-87".to_string(),
            "SLH-DSA-SHAKE-256f".to_string(),
        ]
    } else {
        vec!["ML-DSA-87".to_string()]
    };
    // Hold engine lock atomically across chain-head read, ML-DSA-87 sign, hash, verify, and append
    // so concurrent guitar auto-events and manual /api/crystallize calls can never fork seq/prev_hash.
    let mut e = engine.lock().unwrap();
    let ledger_key = e.ledger.key().ok_or("persistent ledger key not initialized")?;
    let (seq, prev_hash) = e.ledger.next_chain_head();
    let pool_sources_active = e.active_sources(now());
    // Record only raw health-tested byte-stream stats (never SHA3 self-test output).
    let w = e.stream_inputs.last;
    let stream_mcv = w.map(|s| s.mcv_bits_per_byte);
    let stream_shannon = w.map(|s| s.shannon_bits_per_byte);
    let stream_chi_square = w.map(|s| s.chi_square);
    let timestamp = now();
    let payload_text = crate::ledger::canonical_payload(
        seq,
        &prev_hash,
        timestamp,
        &pending.event,
        &pending.mode,
        &pending.guitar_sources,
        pending.guitar_bytes,
        pending.duration_s,
        &pool_sources_active,
        stream_mcv,
        stream_shannon,
        stream_chi_square,
        key_id.as_deref(),
        &pqc_algorithms,
        &ledger_key.public_hex,
    );
    let signature_hex = ledger_key.sign(&payload_text)?;
    let entry_hash = crate::ledger::compute_entry_hash(&payload_text, &signature_hex);
    let mut entry = crate::ledger::LedgerEntry {
        seq,
        prev_hash: prev_hash.clone(),
        entry_hash,
        timestamp,
        event: pending.event,
        mode: pending.mode,
        guitar_sources: pending.guitar_sources,
        guitar_bytes: pending.guitar_bytes,
        duration_s: pending.duration_s,
        pool_sources_active,
        stream_mcv,
        stream_shannon,
        stream_chi_square,
        key_id,
        pqc_algorithms,
        signer_public_hex: ledger_key.public_hex.clone(),
        signature_hex,
        verified: false,
    };
    entry.verified = crate::ledger::verify_entry(&entry, seq, &prev_hash, Some(&ledger_key.public_hex));
    e.ledger.append(entry.clone())?;
    Ok((entry, minted))
}

pub fn start_monitor(
    engine: Shared,
    status_json: Option<std::path::PathBuf>,
    export_dir: Option<std::path::PathBuf>,
    passphrase: Zeroizing<String>,
) {
    std::thread::spawn(move || {
        let mut tick: u64 = 0;
        loop {
            std::thread::sleep(std::time::Duration::from_secs(2));
            tick += 1;
            let pending_guitar = {
                let mut e = engine.lock().unwrap();
                e.output_selftest();
                e.ledger.poll_trigger()
            };
            if let Some(pending) = pending_guitar {
                if let Err(err) = record_ledger_event(&engine, pending, export_dir.as_deref(), &passphrase) {
                    eprintln!("aoi-harvest: guitar ledger/crystallize failed: {err}");
                }
                // Write status immediately after a guitar ledger event so Discord sees it fast.
                if let Some(path) = status_json.as_ref() {
                    let mut value = engine.lock().unwrap().snapshot();
                    value["written_at"] = serde_json::json!(now());
                    let _ = write_status(path, &value);
                }
            }
            if tick % 5 != 0 {
                continue;
            }
            let snapshot = {
                let mut e = engine.lock().unwrap();
                e.record_history();
                status_json.as_ref().map(|_| e.snapshot())
            };
            if let (Some(path), Some(mut value)) = (status_json.as_ref(), snapshot) {
                value["written_at"] = serde_json::json!(now());
                if let Err(error) = write_status(path, &value) {
                    eprintln!("aoi-harvest: status_json write failed: {error}");
                }
            }
        }
    });
}
fn write_status(path: &std::path::Path, value: &serde_json::Value) -> std::io::Result<()> {
    use std::io::Write;
    let tmp = path.with_extension("json.tmp");
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o640);
    }
    let mut file = options.open(&tmp)?;
    file.write_all(serde_json::to_string_pretty(value).unwrap_or_default().as_bytes())?;
    file.write_all(b"\n")?;
    file.sync_all()?;
    // Rename is atomic, so a reader never sees a half-written file.
    std::fs::rename(&tmp, path)
}

impl Drop for Engine {
    fn drop(&mut self) {
        self.pool.zeroize();
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn audit_stream_does_not_bump_outputs_and_enforces_bounds() {
        let mut e = Engine::new().unwrap();
        e.register("os", "OS CSPRNG", "active");
        assert!(e.audit_stream(0).is_err());
        assert!(e.audit_stream(65).is_err());
        let data = e.audit_stream(256).unwrap();
        assert_eq!(data.len(), 256);
        assert_eq!(e.outputs, 0);
        assert_eq!(e.sources["os"].accepted_bytes, 0);
    }
    #[test]
    fn operates_without_devices() {
        let mut e = Engine::new().unwrap();
        e.register("os", "OS CSPRNG", "active");
        assert_ne!(*e.output(b"test").unwrap(), *e.output(b"test").unwrap());
    }
    #[test]
    fn stale_radio_cannot_report_movement() {
        let mut e = Engine::new().unwrap();
        e.register("wifi", "RSSI", "observing");
        let s = e.sources.get_mut("wifi").unwrap();
        s.last_seen = Some(now().saturating_sub(30));
        let mut radio = RadioMetrics::empty(20);
        radio.state = "possible movement / RF variation".into();
        s.radio = Some(radio);
        let snapshot = e.snapshot();
        assert_eq!(snapshot["sources"]["wifi"]["status"], "stale");
        assert_eq!(
            snapshot["sources"]["wifi"]["radio"]["state"],
            "stale: no movement assessment"
        );
    }
    #[test]
    fn windows_keep_counts_only_and_match_ideal_band() {
        let mut w = ByteWindow::default();
        let mut x: u32 = 1;
        for _ in 0..(WINDOW + 100) {
            // xorshift test pattern, not entropy
            x ^= x << 13; x ^= x >> 17; x ^= x << 5;
            w.push(&[(x >> 24) as u8]);
        }
        let last = w.last.unwrap();
        assert_eq!(w.completed, 1);
        assert_eq!(w.n, 100);
        assert!((7.95..8.0).contains(&last.shannon_bits_per_byte));
        assert!((7.0..7.6).contains(&last.mcv_bits_per_byte));
        let mut stuck = ByteWindow::default();
        stuck.push(&vec![7u8; WINDOW as usize]);
        assert_eq!(stuck.last.unwrap().shannon_bits_per_byte, 0.0);
        assert_eq!(stuck.last.unwrap().mcv_bits_per_byte, 0.0);
    }
    #[test]
    fn selftest_does_not_count_as_output_and_stream_window_is_tested_only() {
        let mut e = Engine::new().unwrap();
        e.register("os", "OS CSPRNG", "active");
        e.register("guitar-1", "test", "waiting");
        e.output_selftest();
        assert_eq!(e.outputs, 0);
        assert_eq!(e.output_check.n, 64);
        e.ingest("guitar-1", &[1, 2, 3, 4], false);
        assert_eq!(e.stream_inputs.n, 0);
        // two mixes so far (os inside selftest, then guitar-1), 64 state bytes each
        assert_eq!(e.pool_state.n, 128);
        assert!(e.pool_summary()["pool_state"].get("partial_provisional").is_none());
        assert_eq!(e.all_inputs.n, 64 + 4);
        let p = e.pool_summary();
        assert_eq!(p["rate_60s"]["supplemental_sources_active"], 1);
        assert_eq!(e.snapshot()["sources"]["guitar-1"]["input_stats"]["window"]["partial_bytes"], 4);
        e.record_history();
        assert_eq!(e.pool_detail()["history"]["t"].as_array().unwrap().len(), 1);
    }
    #[test]
    fn stale_warmup_transitions_to_stale() {
        let mut e = Engine::new().unwrap();
        e.register("esp32", "USB serial", "warming up");
        e.sources.get_mut("esp32").unwrap().last_seen = Some(now().saturating_sub(30));
        assert_eq!(e.snapshot()["sources"]["esp32"]["status"], "stale");
    }
    #[test]
    fn concurrent_ledger_events_preserve_chain() {
        let path = std::env::temp_dir().join(format!("aoi-conc-ledger-{}.jsonl", std::process::id()));
        let _ = std::fs::remove_file(&path);
        let key = Arc::new(crate::pqc::LedgerKey::from_seed([0x77u8; 32]));
        let mut e = Engine::new().unwrap();
        e.register("os", "OS", "active");
        e.ledger = crate::ledger::GuitarLedger::load(Some(path.clone()), Some(key.clone()));
        let shared = Arc::new(Mutex::new(e));
        let mut handles = Vec::new();
        for t_id in 0..2 {
            let s = shared.clone();
            handles.push(std::thread::spawn(move || {
                for _ in 0..20 {
                    let pending = crate::ledger::PendingEvent {
                        event: if t_id == 0 { "guitar_heightened".into() } else { "manual_crystallize".into() },
                        mode: "heightened".into(),
                        guitar_sources: vec!["guitar-1".into()],
                        guitar_bytes: 512,
                        duration_s: 1,
                        allow_mint: false,
                    };
                    record_ledger_event(&s, pending, None, "").unwrap();
                }
            }));
        }
        for h in handles {
            h.join().unwrap();
        }
        let reloaded = crate::ledger::GuitarLedger::load(Some(path.clone()), Some(key));
        assert!(reloaded.chain_verified);
        assert_eq!(reloaded.verification_errors, 0);
        assert_eq!(reloaded.total_entries, 40);
        let _ = std::fs::remove_file(&path);
    }
    #[test]
    fn calibrated_source_credits_min_of_assessed_and_live_and_zeros_on_quarantine() {
        let mut e = Engine::new().unwrap();
        e.register("os", "OS", "active");
        e.register("audio", "PCM2902", "waiting");
        e.configure_credit("audio", 2.0, 30.0);
        // Feed 10,240 pseudo-random varied bytes (> 1024 warmup + 8192 window)
        let mut x: u32 = 0x1357_9bdf;
        let mut batch = vec![0u8; 2048];
        for _ in 0..6 {
            for b in batch.iter_mut() {
                x ^= x << 13; x ^= x >> 17; x ^= x << 5;
                *b = (x >> 24) as u8;
            }
            e.ingest("audio", &batch, true);
        }
        assert!(e.total_credited_bits > 0.0);
        assert_eq!(e.sources["audio"].effective_h, 2.0);
        let before = e.total_credited_bits;
        // Inject stuck bytes -> quarantined, 0 new bits credited, effective_h drops to 0
        e.ingest("audio", &[0u8; 64], true);
        assert_eq!(e.sources["audio"].status, "quarantined");
        assert_eq!(e.sources["audio"].effective_h, 0.0);
        assert_eq!(e.total_credited_bits, before);
    }
    #[test]
    fn warmup_bytes_mix_uncredited_and_auto_reset_recovers() {
        let mut e = Engine::new().unwrap();
        e.register("guitar-1", "test", "waiting");
        let varied: Vec<u8> = (0..512u32).map(|n| (n.wrapping_mul(97) % 251) as u8).collect();
        let mixes = e.pool_state.n;
        e.ingest("guitar-1", &varied, true);
        // Warming up: bytes passed RCT/APT so far, so they are mixed, but not credited.
        assert_eq!(e.sources["guitar-1"].status, "warming up");
        assert_eq!(e.sources["guitar-1"].accepted_bytes, 512);
        assert_eq!(e.pool_state.n, mixes + 64);
        assert_eq!(e.total_credited_bits, 0.0);
        // Quarantine latches while auto-reset is off.
        e.ingest("guitar-1", &[9u8; 64], true);
        assert_eq!(e.sources["guitar-1"].status, "quarantined");
        e.ingest("guitar-1", &varied, true);
        assert_eq!(e.sources["guitar-1"].status, "quarantined");
        assert_eq!(e.sources["guitar-1"].accepted_bytes, 512);
        // Auto-reset on: before the cooldown it stays quarantined, after it recovers.
        e.auto_reset_secs = 30;
        e.ingest("guitar-1", &varied, true);
        assert_eq!(e.sources["guitar-1"].status, "quarantined");
        e.sources.get_mut("guitar-1").unwrap().quarantined_at = Some(now() - 31);
        e.ingest("guitar-1", &varied, true);
        assert_eq!(e.sources["guitar-1"].status, "warming up");
        assert_eq!(e.sources["guitar-1"].auto_resets, 1);
        assert_eq!(e.sources["guitar-1"].accepted_bytes, 1024);
    }
    #[test]
    fn credited_sources_auto_reset_only_when_allowed() {
        let mut e = Engine::new().unwrap();
        e.register("audio", "PCM2902", "waiting");
        e.configure_credit("audio", 2.0, 30.0);
        e.auto_reset_secs = 30;
        e.ingest("audio", &[0u8; 64], true);
        assert_eq!(e.sources["audio"].status, "quarantined");
        e.sources.get_mut("audio").unwrap().quarantined_at = Some(now() - 31);
        let varied: Vec<u8> = (0..512u32).map(|n| (n.wrapping_mul(97) % 251) as u8).collect();
        e.ingest("audio", &varied, true);
        assert_eq!(e.sources["audio"].status, "quarantined");
        e.auto_reset_credited = true;
        e.ingest("audio", &varied, true);
        assert_eq!(e.sources["audio"].status, "warming up");
    }
    #[test]
    fn quarantined_input_cannot_enter_pool() {
        let mut e = Engine::new().unwrap();
        e.register("device", "untrusted", "waiting");
        e.ingest("device", &[0; 1024], true);
        assert_eq!(e.sources["device"].accepted_bytes, 0);
        assert_eq!(e.sources["device"].status, "quarantined");
    }
}
