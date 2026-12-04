//! Per-source health gates and diagnostic metrics.
//!
//! Engineering cutoffs, NOT calibrated SP 800-90B entropy claims. Every source
//! runs a repetition count test (RCT) and adaptive proportion test (APT) over
//! 512-symbol blocks. A block with any fault never reaches the pool. A source
//! needs two clean blocks after any fault before it is trusted again.

use libm::log2;
use sha3::{Digest, Sha3_512};

pub const WINDOW: u32 = 8192;
pub const APT_WINDOW: u32 = 512;
pub const STARTUP_CLEAN_WINDOWS: u32 = 2;

pub const N_SOURCES: usize = 4;
pub const SRC_JBASS: usize = 0; // GPIO34, jazz bass single coil, floating ground
pub const SRC_TRNG: usize = 1; // hardware RNG, RF-backed, required in every frame
pub const SRC_TIMING: usize = 2; // CPU cycles spent in the GPIO34 conversion
pub const SRC_P90: usize = 3; // GPIO35, P90/strat single coil, grounded
pub const NAMES: [&str; N_SOURCES] = [
    "jbass_gpio34_adc12",
    "trng_byte",
    "adc34_duration_cycles",
    "p90_gpio35_adc12",
];

pub const FAULT_RCT: u32 = 1;
pub const FAULT_APT: u32 = 2;
pub const FAULT_DRIVER: u32 = 8;
pub const FAULT_STALE: u32 = 16;
pub const FAULT_GAP: u32 = 32;
pub const FAULT_RANGE: u32 = 64;

/// ADC codes at or beyond these count as clipped to a rail.
pub const RAIL_LOW: u32 = 8;
pub const RAIL_HIGH: u32 = 4087;

#[derive(Clone, Copy, Default)]
pub struct Metrics {
    pub n: u32,
    pub lo: u32,
    pub hi: u32,
    pub rail: u32,
    pub max_run: u32,
    pub mean: f64,
    pub shannon: f64,
    pub mcv: f64,
    pub markov_lsb128: f64,
    pub chi_square: f64,
    pub lsb_ones: f64,
}

pub struct Source {
    pub id: usize,
    pub is_adc: bool,
    pub alphabet: u32,
    hist: &'static mut [u16],
    pub rct_cutoff: u32,
    pub apt_cutoff: u32,
    max_age_us: u64,
    run: u32,
    pub apt_n: u32,
    apt_hits: u32,
    pub clean_windows: u32,
    block_rail: u32,
    previous: u32,
    reference: u32,
    have_previous: bool,
    pub block_bad: bool,
    pub active: bool,
    pub samples: u64,
    pub failures: u64,
    pub blocks_ok: u64,
    pub blocks_rejected: u64,
    pub last_us: u64,
    pub last_failure_us: u64,
    pub pending_blocks: u64,
    pub rct_failures: u64,
    pub apt_failures: u64,
    pub clip_warning_blocks: u64,
    pub metrics_end_us: u64,
    pub metrics_windows: u64,
    pub discontinuities: u64,
    pub clip_warning: bool,
    pub pending_clip_warning: bool,
    pub block_faults: u32,
    pub last_faults: u32,
    block: Sha3_512,
    pending: Sha3_512,
    pub n: u32,
    rail: u32,
    window_run: u32,
    lo: u32,
    hi: u32,
    sum: u64,
    trans: [[u32; 2]; 2],
    bit_count: [u32; 2],
    last_bit: u32,
    have_bit: bool,
    pub metrics: Metrics,
}

fn inc(v: &mut u64) {
    *v = v.saturating_add(1);
}

impl Source {
    pub fn new(
        id: usize,
        is_adc: bool,
        hist: &'static mut [u16],
        rct_cutoff: u32,
        apt_cutoff: u32,
        max_age_us: u64,
    ) -> Self {
        let alphabet = hist.len() as u32;
        assert!(alphabet == 256 || alphabet == 4096);
        hist.fill(0);
        let mut s = Source {
            id,
            is_adc,
            alphabet,
            hist,
            rct_cutoff,
            apt_cutoff,
            max_age_us,
            run: 0,
            apt_n: 0,
            apt_hits: 0,
            clean_windows: 0,
            block_rail: 0,
            previous: 0,
            reference: 0,
            have_previous: false,
            block_bad: false,
            active: false,
            samples: 0,
            failures: 0,
            blocks_ok: 0,
            blocks_rejected: 0,
            last_us: 0,
            last_failure_us: 0,
            pending_blocks: 0,
            rct_failures: 0,
            apt_failures: 0,
            clip_warning_blocks: 0,
            metrics_end_us: 0,
            metrics_windows: 0,
            discontinuities: 0,
            clip_warning: false,
            pending_clip_warning: false,
            block_faults: 0,
            last_faults: 0,
            block: Sha3_512::new(),
            pending: Sha3_512::new(),
            n: 0,
            rail: 0,
            window_run: 0,
            lo: u32::MAX,
            hi: 0,
            sum: 0,
            trans: [[0; 2]; 2],
            bit_count: [0; 2],
            last_bit: 0,
            have_bit: false,
            metrics: Metrics::default(),
        };
        s.block_init();
        s.discard();
        s
    }

    pub fn max_age_us(&self) -> u64 {
        self.max_age_us
    }

    fn block_init(&mut self) {
        self.block = Sha3_512::new();
        self.block.update(b"CF2/source/512/u32le");
        self.block.update((self.id as u64).to_le_bytes());
    }

    /// Drop anything accepted but not yet absorbed by the pool.
    pub fn discard(&mut self) {
        self.pending = Sha3_512::new();
        self.pending.update(b"CF2/pending");
        self.pending.update((self.id as u64).to_le_bytes());
        self.pending_blocks = 0;
        self.pending_clip_warning = false;
    }

    /// Finish the pending chain; the caller absorbs it and the chain restarts.
    pub fn take_pending(&mut self) -> [u8; 64] {
        let digest = crate::pool::finish(&mut self.pending);
        self.discard();
        digest
    }

    fn reject(&mut self, now: u64, reason: u32) {
        if self.block_faults & reason == 0 {
            if reason == FAULT_RCT {
                inc(&mut self.rct_failures);
            }
            if reason == FAULT_APT {
                inc(&mut self.apt_failures);
            }
        }
        self.block_faults |= reason;
        self.last_faults = self.block_faults;
        if !self.block_bad {
            inc(&mut self.failures);
        }
        self.block_bad = true;
        self.active = false;
        self.clean_windows = 0;
        self.last_failure_us = now;
        self.discard();
    }

    /// Driver or acquisition failure for this source only.
    pub fn fail(&mut self, now: u64) {
        self.reject(now, FAULT_DRIVER);
    }

    fn restart_stream(&mut self) {
        self.apt_n = 0;
        self.apt_hits = 0;
        self.block_bad = false;
        self.block_faults = 0;
        self.block_rail = 0;
        self.have_previous = false;
        self.run = 0;
        self.block_init();
        self.clear_metrics();
    }

    pub fn expire(&mut self, now: u64) {
        if self.last_us != 0
            && now.saturating_sub(self.last_us) > self.max_age_us
            && (self.active || self.apt_n != 0 || self.clean_windows != 0 || self.pending_blocks != 0)
        {
            self.reject(now, FAULT_STALE);
            self.restart_stream();
        }
    }

    /// Time series broken (missed samples, stale capture). Restart the block.
    pub fn gap(&mut self, now: u64) {
        self.reject(now, FAULT_GAP);
        inc(&mut self.discontinuities);
        self.restart_stream();
    }

    pub fn preview(&self) -> Metrics {
        if self.n == 0 {
            return Metrics::default();
        }
        let n = self.n as f64;
        let mut h = 0.0;
        let mut square_sum = 0.0;
        let mut maximum = 0u32;
        for &c in self.hist.iter() {
            if c != 0 {
                let p = c as f64 / n;
                h -= p * log2(p);
                square_sum += (c as f64) * (c as f64);
                if c as u32 > maximum {
                    maximum = c as u32;
                }
            }
        }
        // Most likely 128-bit path in a first-order LSB model. Diagnostic
        // only: not the full 90B Markov estimator and not a lower bound.
        let mut dp = [0.0f64; 2];
        let mut p = [[0.0f64; 2]; 2];
        for a in 0..2 {
            dp[a] = self.bit_count[a] as f64 / n;
            let total = self.trans[a][0] as f64 + self.trans[a][1] as f64;
            for b in 0..2 {
                p[a][b] = if total > 0.0 { self.trans[a][b] as f64 / total } else { 0.0 };
            }
        }
        for _ in 1..128 {
            let mut next = [0.0f64; 2];
            for (b, slot) in next.iter_mut().enumerate() {
                *slot = libm::fmax(dp[0] * p[0][b], dp[1] * p[1][b]);
            }
            dp = next;
        }
        let path = libm::fmax(dp[0], dp[1]);
        Metrics {
            n: self.n,
            lo: self.lo,
            hi: self.hi,
            rail: self.rail,
            max_run: self.window_run,
            mean: self.sum as f64 / n,
            shannon: h,
            mcv: -log2(maximum as f64 / n),
            markov_lsb128: if path > 0.0 { -log2(path) / 128.0 } else { 0.0 },
            chi_square: square_sum * self.alphabet as f64 / n - n,
            lsb_ones: self.bit_count[1] as f64 / n,
        }
    }

    fn clear_metrics(&mut self) {
        self.hist.fill(0);
        self.trans = [[0; 2]; 2];
        self.bit_count = [0; 2];
        self.n = 0;
        self.lo = u32::MAX;
        self.hi = 0;
        self.rail = 0;
        self.sum = 0;
        self.window_run = 0;
        self.have_bit = false;
    }

    fn push_raw(&mut self, value: u32, symbol: usize, now: u64) {
        self.expire(now);
        self.last_us = now;
        inc(&mut self.samples);
        self.run = if self.have_previous && value == self.previous {
            self.run.saturating_add(1)
        } else {
            1
        };
        self.previous = value;
        self.have_previous = true;
        if self.run >= self.rct_cutoff {
            self.reject(now, FAULT_RCT);
        }
        if self.apt_n == 0 {
            self.reference = value;
            self.apt_hits = 0;
        }
        if value == self.reference {
            self.apt_hits += 1;
        }
        if self.apt_hits >= self.apt_cutoff {
            self.reject(now, FAULT_APT);
        }
        self.apt_n += 1;
        let rail = self.is_adc && (value <= RAIL_LOW || value >= RAIL_HIGH);
        self.block_rail += rail as u32;
        self.rail += rail as u32;
        self.hist[symbol] = self.hist[symbol].saturating_add(1);
        self.n += 1;
        self.sum += value as u64;
        self.lo = self.lo.min(value);
        self.hi = self.hi.max(value);
        self.window_run = self.window_run.max(self.run);
        let bit = value & 1;
        self.bit_count[bit as usize] += 1;
        if self.have_bit {
            self.trans[self.last_bit as usize][bit as usize] += 1;
        }
        self.last_bit = bit;
        self.have_bit = true;
        self.block.update(value.to_le_bytes());
        if self.apt_n == APT_WINDOW {
            // Clipping is an acquisition warning, never an entropy credit.
            self.clip_warning = self.is_adc && self.block_rail * 100 >= APT_WINDOW * 80;
            if self.clip_warning {
                inc(&mut self.clip_warning_blocks);
            }
            let mut digest = crate::pool::finish(&mut self.block);
            if !self.block_bad {
                inc(&mut self.blocks_ok);
                if self.clean_windows >= STARTUP_CLEAN_WINDOWS {
                    self.pending.update(digest);
                    inc(&mut self.pending_blocks);
                    self.pending_clip_warning |= self.clip_warning;
                } else {
                    self.clean_windows += 1;
                    if self.clean_windows == STARTUP_CLEAN_WINDOWS {
                        self.active = true;
                    }
                }
            } else {
                inc(&mut self.blocks_rejected);
            }
            crate::pool::wipe(&mut digest);
            self.apt_n = 0;
            self.block_rail = 0;
            self.block_bad = false;
            self.block_faults = 0;
            self.block_init();
        }
        if self.n == WINDOW {
            self.metrics = self.preview();
            self.clear_metrics();
            self.metrics_end_us = now;
            inc(&mut self.metrics_windows);
        }
    }

    pub fn push(&mut self, value: u32, now: u64) {
        if value >= self.alphabet {
            self.reject(now, FAULT_RANGE);
            return;
        }
        self.push_raw(value, value as usize, now);
    }

    /// Full 32-bit cycle count drives health and hashing; histogram uses low 12 bits.
    pub fn push_cycles(&mut self, cycles: u32, now: u64) {
        debug_assert!(self.alphabet == 4096);
        self.push_raw(cycles, (cycles & 4095) as usize, now);
    }

    /// Samples left before this source can contribute after startup or a fault.
    pub fn startup_remaining(&self) -> u32 {
        if self.clean_windows >= STARTUP_CLEAN_WINDOWS {
            0
        } else {
            (STARTUP_CLEAN_WINDOWS - self.clean_windows) * APT_WINDOW
                - if self.block_bad { 0 } else { self.apt_n }
        }
    }
}
