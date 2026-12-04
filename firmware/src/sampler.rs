//! 1 kHz acquisition and all harvesting state. Everything the pool touches is
//! owned by this one task, so no locks sit on the sampling path. Snapshots
//! and conditioned frames leave through a bounded channel to the UART task.

use crate::frame::{Msg, OutFrame, TX};
use crate::health::{
    N_SOURCES, SRC_JBASS, SRC_P90, SRC_TIMING, SRC_TRNG, Metrics, Source,
};
use crate::pickup::{Hum, HumReport, Pair, PairReport, Pickup, PickupReport};
use crate::pool::{Pool, Suppressed, wipe};
use crate::radio::PHASE;
use alloc::boxed::Box;
use core::sync::atomic::Ordering;
use embassy_time::{Instant, Timer};
use esp_hal::Blocking;
use esp_hal::analog::adc::{Adc, AdcPin};
use esp_hal::peripherals::{ADC1, GPIO34, GPIO35};
use esp_hal::rng::{Trng, TrngSource};

pub const SAMPLE_US: u64 = 1_000;
pub const OUTPUT_US: u64 = 500_000;
pub const STATUS_US: u64 = 5_000_000;
/// A capture this late means the executor stalled; restart fast sources.
const STALL_US: u64 = 100_000;
/// Fast sources expire after 2 s without data.
const FAST_MAX_AGE_US: u64 = 2_000_000;

/// Histograms live on the heap (the reclaimed bootloader RAM region), not in
/// static DRAM, which WiFi + BLE coexistence leaves very little of.
fn hist(len: usize) -> &'static mut [u16] {
    Box::leak(alloc::vec![0u16; len].into_boxed_slice())
}

pub struct Hardware {
    pub adc: Adc<'static, ADC1<'static>, Blocking>,
    pub jbass: AdcPin<GPIO34<'static>, ADC1<'static>>,
    pub p90: AdcPin<GPIO35<'static>, ADC1<'static>>,
    pub trng: Option<Trng>,
}

#[derive(Default)]
struct Capture {
    when: u64,
    aux_when: u64,
    cycles: u32,
    trng_word: u32,
    jbass: u16,
    p90: u16,
    jbass_ok: bool,
    p90_ok: bool,
    timing_ok: bool,
    trng_ok: bool,
    phase: usize,
}

fn read_adc<P: esp_hal::analog::adc::AdcChannel>(
    adc: &mut Adc<'static, ADC1<'static>, Blocking>,
    pin: &mut AdcPin<P, ADC1<'static>>,
) -> Option<u16> {
    for _ in 0..20_000 {
        match adc.read_oneshot(pin) {
            Ok(v) if v < 4096 => return Some(v),
            Ok(_) => return None,
            Err(nb::Error::WouldBlock) => continue,
            Err(nb::Error::Other(())) => return None,
        }
    }
    None
}

fn cycle_count() -> u32 {
    esp_hal::xtensa_lx::timer::get_cycle_count()
}

impl Hardware {
    fn capture(&mut self) -> Capture {
        let mut c = Capture { phase: PHASE.load(Ordering::Relaxed) as usize, ..Default::default() };
        // Discard the first conversion after switching channels to reduce mux
        // carryover. This does not fix an electrically floating input.
        let _ = read_adc(&mut self.adc, &mut self.jbass);
        let before = Instant::now().as_micros();
        let c0 = cycle_count();
        let jbass = read_adc(&mut self.adc, &mut self.jbass);
        let c1 = cycle_count();
        c.when = Instant::now().as_micros();
        c.jbass_ok = jbass.is_some();
        c.jbass = jbass.unwrap_or(0);
        // Unsigned subtraction handles one wrap; the 32-bit counter wraps after
        // about 17.9 s at 240 MHz, so the wall-time bound rules out ambiguity.
        c.cycles = c1.wrapping_sub(c0);
        c.timing_ok = c.jbass_ok && c.when.saturating_sub(before) < 1_000_000;
        if let Some(t) = self.trng.as_ref()
            && TrngSource::is_enabled()
        {
            c.trng_word = t.random();
            c.trng_ok = true;
        }
        let _ = read_adc(&mut self.adc, &mut self.p90);
        let p90 = read_adc(&mut self.adc, &mut self.p90);
        c.aux_when = Instant::now().as_micros();
        c.p90_ok = p90.is_some();
        c.p90 = p90.unwrap_or(0);
        c
    }
}

#[derive(Clone, Copy, Default)]
pub struct SourceStatus {
    pub active: bool,
    pub sampling: bool,
    pub quarantined: bool,
    pub clipped: bool,
    pub samples: u64,
    pub age_us: u64,
    pub failures: u64,
    pub good: u64,
    pub rejected: u64,
    pub last_failure_us: u64,
    pub partial_n: u32,
    pub last_faults: u32,
    pub current_faults: u32,
    pub startup_remaining: u32,
    pub rct_failures: u64,
    pub apt_failures: u64,
    pub clip_warnings: u64,
    pub metrics_end_us: u64,
    pub contributed: u64,
    pub absorbed: u64,
    pub last_absorbed_us: u64,
    pub discontinuities: u64,
    pub rct_cutoff: u32,
    pub apt_cutoff: u32,
    pub m: Metrics,
    pub preview: Metrics,
}

#[derive(Clone, Copy, Default)]
pub struct Counters {
    pub captured: u64,
    pub skipped_slots: u64,
    pub max_lateness_us: u64,
    pub stalls: u64,
    pub jbass_errors: u64,
    pub p90_errors: u64,
    pub timing_invalid: u64,
    pub trng_unavailable: u64,
    pub frames: u64,
    pub tx_drops: u64,
    pub status_drops: u64,
    pub suppressed_trng: u64,
}

pub struct Snapshot {
    pub now: u64,
    pub next_seq: u64,
    pub src: [SourceStatus; N_SOURCES],
    pub jbass: PickupReport,
    pub p90: PickupReport,
    pub pair: PairReport,
    pub jbass_hum: HumReport,
    pub p90_hum: HumReport,
    pub pool: Metrics,
    pub pool_partial: u32,
    pub pool_windows: u64,
    pub pool_updates: u64,
    pub ever_mask: u32,
    pub last_used: [u64; N_SOURCES],
    pub last_output_us: u64,
    pub output_bytes: u64,
    pub counters: Counters,
}

pub struct Core {
    sources: [Source; N_SOURCES],
    pool: Pool,
    pool_measure: Source,
    jbass: Pickup,
    p90: Pickup,
    pair: Pair,
    jbass_hum: Box<Hum>,
    p90_hum: Box<Hum>,
    session: [u8; 16],
    boot: u32,
    frame_index: u32,
    counters: Counters,
    contributed: [u64; N_SOURCES],
    last_used: [u64; N_SOURCES],
    last_output_us: u64,
    output_bytes: u64,
}

impl Core {
    pub fn new(session: [u8; 16], boot: u32) -> Self {
        let adc = |id, hist| Source::new(id, true, hist, 64, 480, FAST_MAX_AGE_US);
        Core {
            sources: [
                adc(SRC_JBASS, hist(4096)),
                Source::new(SRC_TRNG, false, hist(256), 6, 32, FAST_MAX_AGE_US),
                Source::new(SRC_TIMING, false, hist(4096), 64, 480, FAST_MAX_AGE_US),
                adc(SRC_P90, hist(4096)),
            ],
            pool: Pool::new(&session),
            // Measures the conditioned output itself; never feeds the pool.
            pool_measure: Source::new(SRC_TRNG, false, hist(256), 6, 32, u64::MAX),
            jbass: Pickup::default(),
            p90: Pickup::default(),
            pair: Pair::default(),
            jbass_hum: Box::default(),
            p90_hum: Box::default(),
            session,
            boot,
            frame_index: 0,
            counters: Counters::default(),
            contributed: [0; N_SOURCES],
            last_used: [0; N_SOURCES],
            last_output_us: 0,
            output_bytes: 0,
        }
    }

    fn stall(&mut self, now: u64) {
        for i in [SRC_JBASS, SRC_TIMING, SRC_P90, SRC_TRNG] {
            self.sources[i].gap(now);
        }
        self.jbass.gap();
        self.p90.gap();
        self.pair.gap();
    }

    fn ingest(&mut self, c: &Capture) {
        let k = &mut self.counters;
        k.captured += 1;
        if c.jbass_ok {
            self.sources[SRC_JBASS].push(c.jbass as u32, c.when);
            self.jbass.push(c.jbass, c.when, c.phase);
            self.jbass_hum.push(c.jbass, c.when, c.phase);
            if c.timing_ok {
                self.sources[SRC_TIMING].push_cycles(c.cycles, c.when);
            } else {
                k.timing_invalid += 1;
                self.sources[SRC_TIMING].gap(c.when);
                self.sources[SRC_TIMING].fail(c.when);
            }
        } else {
            k.jbass_errors += 1;
            for i in [SRC_JBASS, SRC_TIMING] {
                self.sources[i].gap(c.when);
                self.sources[i].fail(c.when);
            }
            self.jbass.gap();
        }
        if c.p90_ok {
            self.sources[SRC_P90].push(c.p90 as u32, c.aux_when);
            self.p90.push(c.p90, c.aux_when, c.phase);
            self.p90_hum.push(c.p90, c.aux_when, c.phase);
        } else {
            k.p90_errors += 1;
            self.sources[SRC_P90].gap(c.aux_when);
            self.sources[SRC_P90].fail(c.aux_when);
            self.p90.gap();
        }
        if c.jbass_ok && c.p90_ok {
            self.pair.push(c.jbass, c.p90, c.when, c.aux_when);
        } else {
            self.pair.gap();
        }
        if c.trng_ok {
            for b in c.trng_word.to_le_bytes() {
                self.sources[SRC_TRNG].push(b as u32, c.when);
            }
        } else {
            k.trng_unavailable += 1;
            self.sources[SRC_TRNG].gap(c.when);
            self.sources[SRC_TRNG].fail(c.when);
        }
    }

    fn emit(&mut self, now: u64) {
        let seq = ((self.boot as u64) << 32) | self.frame_index as u64;
        match self.pool.output(&mut self.sources, &self.session, seq, now) {
            Err(Suppressed::TrngNotReady) => self.counters.suppressed_trng += 1,
            Ok((mut data, used)) => {
                // The index advances even if the UART queue is full: Aoi only
                // needs strictly increasing sequence numbers, gaps are fine.
                self.frame_index = self.frame_index.saturating_add(1);
                let frame = OutFrame { seq, data };
                if TX.try_send(Msg::Frame(frame)).is_ok() {
                    for b in data {
                        self.pool_measure.push(b as u32, now);
                    }
                    self.counters.frames += 1;
                    self.output_bytes += 64;
                    self.last_output_us = now;
                    self.last_used = used;
                    for (total, u) in self.contributed.iter_mut().zip(used) {
                        *total += u;
                    }
                } else {
                    self.counters.tx_drops += 1;
                }
                wipe(&mut data);
            }
        }
    }

    fn snapshot(&mut self, now: u64) -> Box<Snapshot> {
        let mut src = [SourceStatus::default(); N_SOURCES];
        for (i, s) in self.sources.iter_mut().enumerate() {
            s.expire(now);
            let age = if s.last_us != 0 { now.saturating_sub(s.last_us) } else { u64::MAX };
            let d = &mut src[i];
            d.age_us = age;
            d.sampling = s.last_us != 0 && age <= s.max_age_us();
            d.active = s.active && d.sampling;
            d.quarantined = s.block_bad;
            d.clipped = s.clip_warning;
            d.samples = s.samples;
            d.failures = s.failures;
            d.good = s.blocks_ok;
            d.rejected = s.blocks_rejected;
            d.last_failure_us = s.last_failure_us;
            d.partial_n = s.n;
            d.last_faults = s.last_faults;
            d.current_faults = s.block_faults;
            d.startup_remaining = s.startup_remaining();
            d.rct_failures = s.rct_failures;
            d.apt_failures = s.apt_failures;
            d.clip_warnings = s.clip_warning_blocks;
            d.metrics_end_us = s.metrics_end_us;
            d.contributed = self.contributed[i];
            d.absorbed = self.pool.absorbed[i];
            d.last_absorbed_us = self.pool.last_absorbed_us[i];
            d.discontinuities = s.discontinuities;
            d.rct_cutoff = s.rct_cutoff;
            d.apt_cutoff = s.apt_cutoff;
            d.m = s.metrics;
            if s.n >= 64 {
                d.preview = s.preview();
            }
        }
        Box::new(Snapshot {
            now,
            next_seq: ((self.boot as u64) << 32) | self.frame_index as u64,
            src,
            jbass: self.jbass.last,
            p90: self.p90.last,
            pair: self.pair.last,
            jbass_hum: self.jbass_hum.last,
            p90_hum: self.p90_hum.last,
            pool: self.pool_measure.metrics,
            pool_partial: self.pool_measure.n,
            pool_windows: self.pool_measure.metrics_windows,
            pool_updates: self.pool.updates,
            ever_mask: self.pool.ever_mask,
            last_used: self.last_used,
            last_output_us: self.last_output_us,
            output_bytes: self.output_bytes,
            counters: self.counters,
        })
    }
}

#[embassy_executor::task]
pub async fn sampler_task(mut hw: Hardware, core: &'static mut Core) {
    let start = Instant::now().as_micros();
    let mut next = start + SAMPLE_US;
    let mut next_out = start + OUTPUT_US;
    let mut next_status = start + STATUS_US;
    loop {
        Timer::at(Instant::from_micros(next)).await;
        let now = Instant::now().as_micros();
        // Fixed phase: at most one observation for the latest elapsed slot.
        // No replayed or synthetic catch-up samples after a delay.
        let late = now.saturating_sub(next);
        let skipped = late / SAMPLE_US;
        core.counters.skipped_slots += skipped;
        core.counters.max_lateness_us = core.counters.max_lateness_us.max(late);
        next += (skipped + 1) * SAMPLE_US;
        if late > STALL_US {
            core.counters.stalls += 1;
            core.stall(now);
        }
        let capture = hw.capture();
        core.ingest(&capture);
        // Capture timestamps are taken after `now`, so every later check must
        // read the clock again. Passing the loop-top `now` made it look older
        // than the samples it was checking.
        let after = Instant::now().as_micros();
        if after >= next_out {
            next_out = after + OUTPUT_US;
            core.emit(after);
        }
        if after >= next_status {
            next_status = after + STATUS_US;
            let snap = core.snapshot(after);
            if TX.try_send(Msg::Status(snap)).is_err() {
                core.counters.status_drops += 1;
            }
        }
    }
}
