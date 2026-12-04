//! Pickup and pair diagnostics. Aggregates only: no individual samples or
//! event times ever leave the device. These never gate or credit entropy;
//! they exist to compare the grounded and floating pickups.

use crate::health::{RAIL_HIGH, RAIL_LOW, WINDOW};
use libm::{fmax, fmin, log2, sqrt};

pub const LAGS: [u32; 6] = [1, 2, 4, 8, 16, 32];
pub const DWELL_BINS: usize = 8;
/// Radio phase groups: 0 idle, 1 WiFi passive scan, 2 BLE passive scan.
pub const PHASES: usize = 3;
pub const PHASE_NAMES: [&str; PHASES] = ["idle", "wifi_scan", "ble_scan"];

#[derive(Clone, Copy, Default)]
pub struct PickupReport {
    pub n: u32,
    pub states: [u32; 3],
    pub transitions: [[u32; 3]; 3],
    pub dwell: [[u32; DWELL_BINS]; 3],
    pub longest_run: [u32; 3],
    pub interval_n: u32,
    pub phase_n: [u32; PHASES],
    pub phase_rail: [u32; PHASES],
    pub end_us: u64,
    pub interval_min_us: u64,
    pub interval_max_us: u64,
    pub interval_mean_us: f64,
    pub mean_abs_delta: f64,
    pub state_markov128: f64,
    pub lag_correlation: [f64; 6],
    pub lag_valid: [bool; 6],
    pub phase_mean: [f64; PHASES],
}

#[derive(Default)]
pub struct Pickup {
    current: PickupReport,
    pub last: PickupReport,
    ring: [u16; 32],
    previous: u16,
    pos: usize,
    have: u32,
    state: usize,
    run: u32,
    previous_us: u64,
    interval_sum: u64,
    abs_delta_sum: u64,
    phase_sum: [u64; PHASES],
    x: [u64; 6],
    y: [u64; 6],
    xx: [u64; 6],
    yy: [u64; 6],
    xy: [u64; 6],
    pairs: [u32; 6],
}

fn pearson(n: f64, x: f64, y: f64, xx: f64, yy: f64, xy: f64) -> Option<f64> {
    let vx = n * xx - x * x;
    let vy = n * yy - y * y;
    if n > 1.0 && vx > 0.0 && vy > 0.0 {
        Some(fmax(-1.0, fmin(1.0, (n * xy - x * y) / sqrt(vx * vy))))
    } else {
        None
    }
}

impl Pickup {
    fn finish_run(&mut self) {
        let mut b = 0usize;
        let mut n = self.run;
        while n > 1 && b < DWELL_BINS - 1 {
            n >>= 1;
            b += 1;
        }
        self.current.dwell[self.state][b] += 1;
        if self.run > self.current.longest_run[self.state] {
            self.current.longest_run[self.state] = self.run;
        }
    }

    /// Discontinuity: keep the last finished report, restart the window.
    pub fn gap(&mut self) {
        let last = self.last;
        *self = Pickup::default();
        self.last = last;
    }

    pub fn push(&mut self, value: u16, now: u64, phase: usize) {
        let phase = phase.min(PHASES - 1);
        let v = value as u32;
        let state = if v <= RAIL_LOW { 0 } else if v >= RAIL_HIGH { 2 } else { 1 };
        if self.current.n != 0 {
            self.current.transitions[self.state][state] += 1;
            if state == self.state {
                self.run += 1;
            } else {
                self.finish_run();
                self.run = 1;
            }
            let dt = now.saturating_sub(self.previous_us);
            if self.current.interval_n == 0 || dt < self.current.interval_min_us {
                self.current.interval_min_us = dt;
            }
            self.current.interval_max_us = self.current.interval_max_us.max(dt);
            self.interval_sum += dt;
            self.current.interval_n += 1;
            self.abs_delta_sum += value.abs_diff(self.previous) as u64;
        } else {
            self.run = 1;
        }
        self.state = state;
        self.previous = value;
        self.previous_us = now;
        self.current.states[state] += 1;
        self.current.phase_n[phase] += 1;
        self.phase_sum[phase] += v as u64;
        if state != 1 {
            self.current.phase_rail[phase] += 1;
        }
        for (k, &lag) in LAGS.iter().enumerate() {
            if self.have >= lag {
                let x = self.ring[(self.pos + 32 - lag as usize) % 32] as u64;
                let y = v as u64;
                self.x[k] += x;
                self.y[k] += y;
                self.xx[k] += x * x;
                self.yy[k] += y * y;
                self.xy[k] += x * y;
                self.pairs[k] += 1;
            }
        }
        self.ring[self.pos] = value;
        self.pos = (self.pos + 1) % 32;
        if self.have < 32 {
            self.have += 1;
        }
        self.current.n += 1;
        if self.current.n != WINDOW {
            return;
        }
        self.finish_run();
        let r = &mut self.current;
        r.end_us = now;
        let intervals = r.interval_n.max(1) as f64;
        r.interval_mean_us = self.interval_sum as f64 / intervals;
        r.mean_abs_delta = self.abs_delta_sum as f64 / intervals;
        for k in 0..LAGS.len() {
            let c = pearson(
                self.pairs[k] as f64,
                self.x[k] as f64,
                self.y[k] as f64,
                self.xx[k] as f64,
                self.yy[k] as f64,
                self.xy[k] as f64,
            );
            r.lag_valid[k] = c.is_some();
            r.lag_correlation[k] = c.unwrap_or(0.0);
        }
        let mut dp = [0.0f64; 3];
        let mut prob = [[0.0f64; 3]; 3];
        for a in 0..3 {
            dp[a] = r.states[a] as f64 / r.n as f64;
            let total: u32 = r.transitions[a].iter().sum();
            for b in 0..3 {
                prob[a][b] = if total > 0 { r.transitions[a][b] as f64 / total as f64 } else { 0.0 };
            }
        }
        for _ in 1..128 {
            let mut next = [0.0f64; 3];
            for (b, slot) in next.iter_mut().enumerate() {
                for a in 0..3 {
                    *slot = fmax(*slot, dp[a] * prob[a][b]);
                }
            }
            dp = next;
        }
        let path = fmax(dp[0], fmax(dp[1], dp[2]));
        r.state_markov128 = if path > 0.0 { -log2(path) / 128.0 } else { 0.0 };
        for i in 0..PHASES {
            if r.phase_n[i] != 0 {
                r.phase_mean[i] = self.phase_sum[i] as f64 / r.phase_n[i] as f64;
            }
        }
        // Copy aggregates out, then erase the raw ring and accumulators.
        let finished = *r;
        *self = Pickup::default();
        self.last = finished;
    }
}

/// Signed lag: GPIO35[n] versus GPIO34[n-lag]. Diagnostic, not independence.
pub const PAIR_LAGS: [i32; 7] = [-16, -8, -1, 0, 1, 8, 16];

#[derive(Clone, Copy, Default)]
pub struct PairReport {
    pub n: u32,
    pub end_us: u64,
    pub max_skew_us: u64,
    pub mean_skew_us: f64,
    pub correlation: [f64; 7],
    pub valid: [bool; 7],
}

#[derive(Default)]
pub struct Pair {
    pub last: PairReport,
    a: [u16; 32],
    b: [u16; 32],
    n: u32,
    pos: usize,
    skew_sum: u64,
    skew_max: u64,
    x: [u64; 7],
    y: [u64; 7],
    xx: [u64; 7],
    yy: [u64; 7],
    xy: [u64; 7],
    pairs: [u32; 7],
}

impl Pair {
    pub fn gap(&mut self) {
        let last = self.last;
        *self = Pair::default();
        self.last = last;
    }

    /// a = GPIO34 (J-bass), b = GPIO35 (P90); tb is read after ta.
    pub fn push(&mut self, a: u16, b: u16, ta: u64, tb: u64) {
        let skew = tb.saturating_sub(ta);
        self.skew_sum += skew;
        self.skew_max = self.skew_max.max(skew);
        self.a[self.pos] = a;
        self.b[self.pos] = b;
        for (k, &lag) in PAIR_LAGS.iter().enumerate() {
            let offset = lag.unsigned_abs();
            if self.n < offset {
                continue;
            }
            let old = (self.pos + 32 - offset as usize) % 32;
            let x = if lag >= 0 { self.a[old] } else { a } as u64;
            let y = if lag >= 0 { b } else { self.b[old] } as u64;
            self.x[k] += x;
            self.y[k] += y;
            self.xx[k] += x * x;
            self.yy[k] += y * y;
            self.xy[k] += x * y;
            self.pairs[k] += 1;
        }
        self.pos = (self.pos + 1) % 32;
        self.n += 1;
        if self.n != WINDOW {
            return;
        }
        let mut r = PairReport {
            n: self.n,
            end_us: tb,
            max_skew_us: self.skew_max,
            mean_skew_us: self.skew_sum as f64 / self.n as f64,
            ..Default::default()
        };
        for k in 0..PAIR_LAGS.len() {
            let c = pearson(
                self.pairs[k] as f64,
                self.x[k] as f64,
                self.y[k] as f64,
                self.xx[k] as f64,
                self.yy[k] as f64,
                self.xy[k] as f64,
            );
            r.valid[k] = c.is_some();
            r.correlation[k] = c.unwrap_or(0.0);
        }
        *self = Pair::default();
        self.last = r;
    }
}

// ---- Hum subtraction (diagnostics only; never feeds or gates the pool) ----
//
// At 1 kHz, 50 samples are exactly 3 cycles of 60 Hz. A 50-slot template of
// the recurring waveform, indexed by each sample's timestamp rounded to the
// nearest millisecond, learns the hum and all its harmonics (a comb filter).
// Each slot is an alpha-beta tracker (value + rate): mains frequency drift
// makes every slot slide slowly, and tracking the rate removes the lag a
// plain running average would leave (35 codes of error at 60.02 Hz).
// residual = sample - template[slot] is whatever is NOT steady mains hum.
// Clipped samples carry no residual information and are excluded entirely.

pub const HUM_SLOTS: usize = 50;
pub const HUM_WARM: u16 = 8;
/// Alpha-beta gains per slot visit (every 50 ms).
const HUM_ALPHA: f32 = 0.3;
const HUM_BETA: f32 = 0.05;
pub const RESID_LAGS: [u64; 5] = [1, 2, 8, 16, 50];
const RING: usize = 64;

#[derive(Clone, Copy, Default)]
pub struct HumReport {
    pub n: u32,
    pub valid: u32,
    pub clipped: u32,
    pub warming: u32,
    pub end_us: u64,
    pub hum_pp_codes: f32,
    pub hum_slots_ready: u32,
    pub resid_rms: f32,
    pub resid_mean_abs: f32,
    pub resid_clamped: u32,
    pub resid_shannon: f64,
    pub resid_mcv: f64,
    pub lag_r: [f64; 5],
    pub lag_valid: [bool; 5],
    pub phase_n: [u32; PHASES],
    pub phase_rms: [f32; PHASES],
}

pub struct Hum {
    pub last: HumReport,
    origin: Option<u64>,
    template: [f32; HUM_SLOTS],
    rate: [f32; HUM_SLOTS],
    count: [u16; HUM_SLOTS],
    // window accumulators
    n: u32,
    valid: u32,
    clipped: u32,
    warming: u32,
    sq: f64,
    abs: f64,
    clamped: u32,
    hist: [u16; 256],
    ring_k: [u64; RING],
    ring_v: [f32; RING],
    ring_ok: [bool; RING],
    lx: [f64; 5],
    ly: [f64; 5],
    lxx: [f64; 5],
    lyy: [f64; 5],
    lxy: [f64; 5],
    ln: [u32; 5],
    ph_n: [u32; PHASES],
    ph_sq: [f64; PHASES],
}

impl Default for Hum {
    fn default() -> Self {
        Hum {
            last: HumReport::default(),
            origin: None,
            template: [0.0; HUM_SLOTS],
            rate: [0.0; HUM_SLOTS],
            count: [0; HUM_SLOTS],
            n: 0,
            valid: 0,
            clipped: 0,
            warming: 0,
            sq: 0.0,
            abs: 0.0,
            clamped: 0,
            hist: [0; 256],
            ring_k: [u64::MAX; RING],
            ring_v: [0.0; RING],
            ring_ok: [false; RING],
            lx: [0.0; 5],
            ly: [0.0; 5],
            lxx: [0.0; 5],
            lyy: [0.0; 5],
            lxy: [0.0; 5],
            ln: [0; 5],
            ph_n: [0; PHASES],
            ph_sq: [0.0; PHASES],
        }
    }
}

impl Hum {
    /// `when` is the capture timestamp in microseconds.
    pub fn push(&mut self, value: u16, when: u64, phase: usize) {
        let phase = phase.min(PHASES - 1);
        let origin = *self.origin.get_or_insert(when);
        // Nearest millisecond since the first sample; robust to skipped
        // slots and to tens of microseconds of capture jitter.
        let k = (when.saturating_sub(origin) + 500) / 1000;
        let slot = (k % HUM_SLOTS as u64) as usize;
        let pos = (k % RING as u64) as usize;
        self.ring_k[pos] = k;
        self.ring_ok[pos] = false;
        self.n += 1;
        let v = value as u32;
        if v <= RAIL_LOW || v >= RAIL_HIGH {
            self.clipped += 1;
        } else {
            let x = value as f32;
            if self.count[slot] < HUM_WARM {
                // Warm the slot with a plain running mean first.
                let c = self.count[slot] as f32;
                self.template[slot] = (self.template[slot] * c + x) / (c + 1.0);
                self.count[slot] += 1;
                self.warming += 1;
            } else {
                let predicted = self.template[slot] + self.rate[slot];
                let r = x - predicted;
                self.template[slot] = predicted + HUM_ALPHA * r;
                self.rate[slot] += HUM_BETA * r;
                self.valid += 1;
                self.sq += (r as f64) * (r as f64);
                self.abs += libm::fabs(r as f64);
                self.ph_n[phase] += 1;
                self.ph_sq[phase] += (r as f64) * (r as f64);
                let q = libm::roundf(r) as i32;
                if !(-128..=127).contains(&q) {
                    self.clamped += 1;
                }
                let b = (q.clamp(-128, 127) + 128) as usize;
                self.hist[b] = self.hist[b].saturating_add(1);
                self.ring_v[pos] = r;
                self.ring_ok[pos] = true;
                for (i, &lag) in RESID_LAGS.iter().enumerate() {
                    if k < lag {
                        continue;
                    }
                    let p = ((k - lag) % RING as u64) as usize;
                    if self.ring_ok[p] && self.ring_k[p] == k - lag {
                        let a = self.ring_v[p] as f64;
                        let c = r as f64;
                        self.lx[i] += a;
                        self.ly[i] += c;
                        self.lxx[i] += a * a;
                        self.lyy[i] += c * c;
                        self.lxy[i] += a * c;
                        self.ln[i] += 1;
                    }
                }
            }
        }
        if self.n == WINDOW {
            self.finish(when);
        }
    }

    fn finish(&mut self, when: u64) {
        let mut r = HumReport {
            n: self.n,
            valid: self.valid,
            clipped: self.clipped,
            warming: self.warming,
            end_us: when,
            resid_clamped: self.clamped,
            ..Default::default()
        };
        let ready: alloc::vec::Vec<f32> =
            (0..HUM_SLOTS).filter(|&i| self.count[i] >= HUM_WARM).map(|i| self.template[i]).collect();
        r.hum_slots_ready = ready.len() as u32;
        if !ready.is_empty() {
            let hi = ready.iter().cloned().fold(f32::MIN, f32::max);
            let lo = ready.iter().cloned().fold(f32::MAX, f32::min);
            r.hum_pp_codes = hi - lo;
        }
        if self.valid > 0 {
            let n = self.valid as f64;
            r.resid_rms = libm::sqrt(self.sq / n) as f32;
            r.resid_mean_abs = (self.abs / n) as f32;
            let mut h = 0.0;
            let mut max = 0u16;
            for &c in self.hist.iter() {
                if c > 0 {
                    let p = c as f64 / n;
                    h -= p * log2(p);
                    max = max.max(c);
                }
            }
            r.resid_shannon = h;
            r.resid_mcv = -log2(max as f64 / n);
        }
        for i in 0..RESID_LAGS.len() {
            let c = pearson(self.ln[i] as f64, self.lx[i], self.ly[i], self.lxx[i], self.lyy[i], self.lxy[i]);
            r.lag_valid[i] = c.is_some();
            r.lag_r[i] = c.unwrap_or(0.0);
        }
        for p in 0..PHASES {
            r.phase_n[p] = self.ph_n[p];
            if self.ph_n[p] > 0 {
                r.phase_rms[p] = libm::sqrt(self.ph_sq[p] / self.ph_n[p] as f64) as f32;
            }
        }
        // Keep the learned template and time origin; reset window stats.
        let (origin, template, rate, count) = (self.origin, self.template, self.rate, self.count);
        *self = Hum::default();
        self.origin = origin;
        self.template = template;
        self.rate = rate;
        self.count = count;
        self.last = r;
    }
}
