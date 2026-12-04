//! Serial output (USB via the NodeMCU's UART bridge) and frame sequencing.
//!
//! One task owns the UART. Three line types, one per line, 115200 8N1:
//!   AOI {...}   conditioned 64-byte block in Aoi's exact ESP32 packet JSON
//!               (version, seq, data_hex, mac_hex; HMAC-SHA3-256), 2 Hz
//!   CF {...}    full status JSON envelope with CRC32 over the body, 0.2 Hz
//!   # ...       short human-readable summary, 0.2 Hz
//! Anything else (ROM bootloader chatter after a reset) must be ignored.
//! CRC is integrity only; the AOI HMAC is the authentication.

use crate::health::{NAMES, SRC_JBASS, SRC_P90, SRC_TIMING, SRC_TRNG};
use crate::pickup::{HumReport, LAGS, PAIR_LAGS, PHASE_NAMES, PHASES, PickupReport, RESID_LAGS};
use crate::pool::{self, aoi_line, crc32, wipe};
use crate::radio::{self, Assessment, RadioReport};
use crate::sampler::{SAMPLE_US, Snapshot, SourceStatus};
use alloc::boxed::Box;
use alloc::string::String;
use core::fmt::Write as _;
use core::sync::atomic::{AtomicU32, Ordering};
use embassy_sync::blocking_mutex::raw::CriticalSectionRawMutex;
use embassy_sync::channel::Channel;
use esp_bootloader_esp_idf::partitions::{self, AppPartitionSubType, PartitionType};
use esp_hal::Async;
use esp_hal::uart::UartTx;
use esp_storage::FlashStorage;

pub const VERSION: &str = env!("CARGO_PKG_VERSION");

/// 32-byte HMAC key shared with Aoi's AOI_ESP32_KEY. Supplied at build time,
/// never stored in the source tree. A malformed key fails the build.
pub const AOI_KEY: [u8; 32] = parse_key(env!("AOI_ESP32_KEY"));

const fn nibble(c: u8) -> u8 {
    match c {
        b'0'..=b'9' => c - b'0',
        b'a'..=b'f' => c - b'a' + 10,
        b'A'..=b'F' => c - b'A' + 10,
        _ => panic!("AOI_ESP32_KEY must be exactly 64 hex characters"),
    }
}

const fn parse_key(s: &str) -> [u8; 32] {
    let b = s.as_bytes();
    if b.len() != 64 {
        panic!("AOI_ESP32_KEY must be exactly 64 hex characters");
    }
    let mut out = [0u8; 32];
    let mut i = 0;
    while i < 32 {
        out[i] = (nibble(b[2 * i]) << 4) | nibble(b[2 * i + 1]);
        i += 1;
    }
    out
}

pub struct OutFrame {
    pub seq: u64,
    pub data: [u8; 64],
}

pub enum Msg {
    Frame(OutFrame),
    Status(Box<Snapshot>),
}

pub static TX: Channel<CriticalSectionRawMutex, Msg, 8> = Channel::new();
/// Incremented after every frame or status write; watched by main's hardware WDT.
pub static TX_PROGRESS: AtomicU32 = AtomicU32::new(0);

// ---- Boot counter: persistent upper half of the Aoi sequence number. ----
// See pool::advance_counter for the record format and failure handling.
// The counter lives in the last two 4 KiB sectors of the factory app
// partition (far past this ~0.7 MB image; espflash only rewrites the sectors
// the image occupies). A full `espflash erase-flash` resets it: restart Aoi.

struct Flash<'a>(FlashStorage<'a>);

impl pool::Nor for Flash<'_> {
    fn read(&mut self, addr: u32, buf: &mut [u8]) -> Result<(), ()> {
        self.0.read_nor(addr, buf).map_err(|_| ())
    }
    fn write(&mut self, addr: u32, buf: &[u8]) -> Result<(), ()> {
        self.0.write_nor(addr, buf).map_err(|_| ())
    }
    fn erase_sector(&mut self, addr: u32) -> Result<(), ()> {
        self.0.erase(addr, addr + 4096).map_err(|_| ())
    }
}

/// Advance and return the boot counter (starts at 1). Call before the radios start.
pub fn advance_boot_counter(flash: esp_hal::peripherals::FLASH<'static>) -> Result<u32, &'static str> {
    let mut flash = FlashStorage::new(flash);
    let mut table = [0u8; partitions::PARTITION_TABLE_MAX_LEN];
    let pt = partitions::read_partition_table(&mut flash, &mut table).map_err(|_| "partition table unreadable")?;
    let app = pt
        .find_partition(PartitionType::App(AppPartitionSubType::Factory))
        .map_err(|_| "partition table invalid")?
        .ok_or("no factory app partition")?;
    if app.len() < 1024 * 1024 {
        return Err("factory partition too small for the boot counter");
    }
    let end = app.offset() + app.len();
    pool::advance_counter(&mut Flash(flash), [end - 2 * 4096, end - 4096])
}

// ---- Formatting helpers ----

fn f(out: &mut String, v: f64, digits: usize) {
    if v.is_finite() {
        let _ = write!(out, "{:.*}", digits, v);
    } else {
        out.push_str("null");
    }
}

fn b(v: bool) -> &'static str {
    if v { "true" } else { "false" }
}

fn metrics(out: &mut String, m: &crate::health::Metrics) {
    if m.n == 0 {
        out.push_str("null");
        return;
    }
    let n = m.n as f64;
    let _ = write!(out, "{{\"n\":{},\"min\":{},\"max\":{},\"mean\":", m.n, m.lo, m.hi);
    f(out, m.mean, 3);
    out.push_str(",\"rail_fraction\":");
    f(out, m.rail as f64 / n, 6);
    let _ = write!(out, ",\"max_run\":{},\"shannon_bits_per_symbol\":", m.max_run);
    f(out, m.shannon, 6);
    out.push_str(",\"mcv_plugin_bits_per_symbol\":");
    f(out, m.mcv, 6);
    out.push_str(",\"markov_lsb128_plugin_bits_per_bit\":");
    f(out, m.markov_lsb128, 6);
    out.push_str(",\"chi_square_uniform\":");
    f(out, m.chi_square, 3);
    out.push_str(",\"lsb_ones_fraction\":");
    f(out, m.lsb_ones, 6);
    out.push('}');
}

fn pickup(out: &mut String, p: &PickupReport) {
    if p.n == 0 {
        out.push_str("null");
        return;
    }
    let n = p.n as f64;
    let _ = write!(out, "{{\"n\":{},\"window_end_us\":{},\"state_order\":[\"low\",\"interior\",\"high\"],\"low_fraction\":", p.n, p.end_us);
    f(out, p.states[0] as f64 / n, 6);
    out.push_str(",\"high_fraction\":");
    f(out, p.states[2] as f64 / n, 6);
    out.push_str(",\"mean_abs_delta_codes\":");
    f(out, p.mean_abs_delta, 3);
    let _ = write!(out, ",\"interval_us\":{{\"min\":{},\"mean\":", p.interval_min_us);
    f(out, p.interval_mean_us, 3);
    let _ = write!(out, ",\"max\":{}}},\"state_markov128_plugin_bits_per_symbol\":", p.interval_max_us);
    f(out, p.state_markov128, 6);
    out.push_str(",\"transition_counts\":[");
    for a in 0..3 {
        let t = &p.transitions[a];
        let _ = write!(out, "{}[{},{},{}]", if a > 0 { "," } else { "" }, t[0], t[1], t[2]);
    }
    out.push_str("],\"dwell_bin_lower_samples\":[1,2,4,8,16,32,64,128],\"dwell_counts\":[");
    for a in 0..3 {
        out.push_str(if a > 0 { ",[" } else { "[" });
        for (i, d) in p.dwell[a].iter().enumerate() {
            let _ = write!(out, "{}{}", if i > 0 { "," } else { "" }, d);
        }
        out.push(']');
    }
    let _ = write!(
        out,
        "],\"dwell_boundary_runs_censored\":true,\"longest_run_samples\":[{},{},{}],\"lag_correlations\":[",
        p.longest_run[0], p.longest_run[1], p.longest_run[2]
    );
    for (k, lag) in LAGS.iter().enumerate() {
        let _ = write!(out, "{}{{\"lag_samples\":{},\"pearson_r\":", if k > 0 { "," } else { "" }, lag);
        if p.lag_valid[k] { f(out, p.lag_correlation[k], 6) } else { out.push_str("null") }
        out.push('}');
    }
    out.push_str("],\"radio_phase_groups\":[");
    for i in 0..PHASES {
        let _ = write!(out, "{}{{\"phase\":\"{}\",\"n\":{},\"rail_fraction\":", if i > 0 { "," } else { "" }, PHASE_NAMES[i], p.phase_n[i]);
        if p.phase_n[i] != 0 {
            f(out, p.phase_rail[i] as f64 / p.phase_n[i] as f64, 6);
            out.push_str(",\"mean_code\":");
            f(out, p.phase_mean[i], 3);
        } else {
            out.push_str("null,\"mean_code\":null");
        }
        out.push('}');
    }
    out.push_str("]}");
}

/// Age of the selected transmitter window, and whether it is too old to assess.
fn radio_age(r: &RadioReport, now_ms: u64) -> (Option<u64>, bool) {
    let age_ms = if r.samples > 0 { Some(now_ms.saturating_sub(r.selected_last_ms)) } else { None };
    (age_ms, age_ms.is_some_and(|a| a > radio::STALE_MS))
}

/// What the last window looks like electrically, independent of labels.
fn observed(p: &PickupReport) -> &'static str {
    if p.n == 0 {
        return "no_window_yet";
    }
    let n = p.n as f64;
    let low = p.states[0] as f64 / n;
    let high = p.states[2] as f64 / n;
    if low > 0.95 {
        "pinned_low (0 V: grounded or disconnected lead)"
    } else if high > 0.95 {
        "pinned_high (check wiring)"
    } else if low + high > 0.2 {
        "clipping (signal larger than ADC range, typically mains hum)"
    } else if (1000.0..=3000.0).contains(&overall_mean(p)) {
        "centered (in range, mid-rail)"
    } else {
        "in_range_offset"
    }
}

fn overall_mean(p: &PickupReport) -> f64 {
    let n: u32 = p.phase_n.iter().sum();
    if n == 0 {
        return 0.0;
    }
    (0..PHASES).map(|i| p.phase_mean[i] * p.phase_n[i] as f64).sum::<f64>() / n as f64
}

fn hum(out: &mut String, h: &HumReport) {
    if h.n == 0 {
        out.push_str("null");
        return;
    }
    let n = h.n as f64;
    let _ = write!(
        out,
        "{{\"method\":\"50-slot comb template (3 cycles of 60 Hz at 1 kHz), diagnostics only\",\"n\":{},\"window_end_us\":{},\"valid_fraction\":",
        h.n, h.end_us
    );
    f(out, h.valid as f64 / n, 4);
    out.push_str(",\"clipped_fraction\":");
    f(out, h.clipped as f64 / n, 4);
    out.push_str(",\"warming_fraction\":");
    f(out, h.warming as f64 / n, 4);
    let _ = write!(out, ",\"hum_slots_ready\":{},\"hum_pp_codes\":", h.hum_slots_ready);
    f(out, h.hum_pp_codes as f64, 1);
    out.push_str(",\"residual_rms_codes\":");
    if h.valid > 0 { f(out, h.resid_rms as f64, 2) } else { out.push_str("null") }
    out.push_str(",\"residual_mean_abs_codes\":");
    if h.valid > 0 { f(out, h.resid_mean_abs as f64, 2) } else { out.push_str("null") }
    out.push_str(",\"residual_clamped_fraction\":");
    if h.valid > 0 { f(out, h.resid_clamped as f64 / h.valid as f64, 4) } else { out.push_str("null") }
    out.push_str(",\"residual_shannon_bits\":");
    if h.valid > 0 { f(out, h.resid_shannon, 4) } else { out.push_str("null") }
    out.push_str(",\"residual_mcv_bits\":");
    if h.valid > 0 { f(out, h.resid_mcv, 4) } else { out.push_str("null") }
    out.push_str(",\"residual_lag_correlations\":[");
    for (k, lag) in RESID_LAGS.iter().enumerate() {
        let _ = write!(out, "{}{{\"lag_samples\":{},\"pearson_r\":", if k > 0 { "," } else { "" }, lag);
        if h.lag_valid[k] { f(out, h.lag_r[k], 4) } else { out.push_str("null") }
        out.push('}');
    }
    out.push_str("],\"residual_by_radio_phase\":[");
    for i in 0..PHASES {
        let _ = write!(out, "{}{{\"phase\":\"{}\",\"n\":{},\"rms_codes\":", if i > 0 { "," } else { "" }, PHASE_NAMES[i], h.phase_n[i]);
        if h.phase_n[i] > 0 { f(out, h.phase_rms[i] as f64, 2) } else { out.push_str("null") }
        out.push('}');
    }
    out.push_str("]}");
}

fn radio_json(out: &mut String, r: &RadioReport, now_ms: u64) {
    let (age_ms, stale) = radio_age(r, now_ms);
    let state = if stale { "stale: no movement assessment" } else { r.state.as_str() };
    let _ = write!(out, "{{\"available\":{},\"state\":\"{}\",\"rssi_dbm\":", b(r.available), state);
    match r.rssi_dbm { Some(v) => { let _ = write!(out, "{}", v); } None => out.push_str("null") }
    out.push_str(",\"delta_db\":");
    match r.delta_db { Some(v) => { let _ = write!(out, "{}", v); } None => out.push_str("null") }
    out.push_str(",\"stddev_db\":");
    f(out, r.stddev_db as f64, 2);
    let _ = write!(
        out,
        ",\"samples\":{},\"tracked_transmitters\":{},\"observations\":{},\"age_seconds\":",
        r.samples, r.tracked, r.observations
    );
    match age_ms { Some(a) => { let _ = write!(out, "{}", a / 1000); } None => out.push_str("null") }
    let _ = write!(
        out,
        ",\"stale_after_seconds\":{},\"scans\":{},\"errors\":{},\"last_scan_transmitters\":{},\"movement_assessments\":{},\"last_error\":",
        radio::STALE_MS / 1000, r.scans, r.errors, r.last_seen_count, r.movement_assessments
    );
    if r.last_error.is_empty() { out.push_str("null") } else { let _ = write!(out, "\"{}\"", r.last_error); }
    out.push('}');
}

fn source_state(s: &SourceStatus) -> &'static str {
    if s.quarantined {
        "quarantined"
    } else if !s.sampling {
        if s.samples > 0 { "stale" } else { "waiting_for_samples" }
    } else if s.active {
        "ready"
    } else {
        "warming_up"
    }
}

pub struct Identity {
    pub device_hex: String,
    pub session_hex: String,
    pub boot: u32,
}

fn status_body(out: &mut String, id: &Identity, s: &Snapshot) {
    let now_ms = s.now / 1000;
    let (wifi, ble) = radio::snapshot();
    let _ = write!(
        out,
        "{{\"protocol\":\"aoi-chaosfield/2\",\"firmware\":\"{}\",\"type\":\"status\",\"device\":\"{}\",\"session\":\"{}\",\"boot\":{},\"uptime_us\":{},\"next_seq\":{}",
        VERSION, id.device_hex, id.session_hex, id.boot, s.now, s.next_seq
    );
    let _ = write!(
        out,
        ",\"transport\":\"usb-serial\",\"conditioner\":\"SHA3-512\",\"mix_policy\":\"private-state-fresh-input\",\"required_source\":\"trng_byte\",\"credited_entropy_bits\":0,\"qualification\":\"unqualified\",\"raw_export\":false,\"radio_transmits\":false,\"rssi_in_pool\":false"
    );
    let _ = write!(
        out,
        ",\"health_profile\":{{\"metrics_window_symbols\":{},\"apt_window_symbols\":{},\"startup_clean_windows\":{},\"adc_clip_warning_fraction\":0.8}}",
        crate::health::WINDOW, crate::health::APT_WINDOW, crate::health::STARTUP_CLEAN_WINDOWS
    );
    let k = &s.counters;
    let _ = write!(
        out,
        ",\"heap\":{{\"used\":{},\"free\":{}}},\"acquisition\":{{\"target_hz\":{},\"captured\":{},\"skipped_slots\":{},\"max_lateness_us\":{},\"stalls\":{},\"jbass_adc_errors\":{},\"p90_adc_errors\":{},\"timing_invalid\":{},\"trng_unavailable\":{}}}",
        esp_alloc::HEAP.used(), esp_alloc::HEAP.free(), 1_000_000 / SAMPLE_US, k.captured, k.skipped_slots, k.max_lateness_us, k.stalls,
        k.jbass_errors, k.p90_errors, k.timing_invalid, k.trng_unavailable
    );
    let _ = write!(
        out,
        ",\"output\":{{\"frames\":{},\"bytes\":{},\"serial_drops\":{},\"status_drops\":{},\"suppressed_trng_not_ready\":{},\"pool_updates\":{},\"pool_ever_source_mask\":{},\"last_output_us\":{},\"state\":\"{}\",\"last_source_blocks\":[",
        k.frames, s.output_bytes, k.tx_drops, k.status_drops, k.suppressed_trng, s.pool_updates, s.ever_mask, s.last_output_us,
        if s.last_output_us == 0 || s.now.saturating_sub(s.last_output_us) > 2_000_000 { "waiting_for_fresh_trng" } else { "streaming" }
    );
    for (i, u) in s.last_used.iter().enumerate() {
        let _ = write!(out, "{}{}", if i > 0 { "," } else { "" }, u);
    }
    out.push_str("]},\"sources\":[");
    for (i, d) in s.src.iter().enumerate() {
        let is_adc = i == SRC_JBASS || i == SRC_P90;
        let role = match i {
            SRC_JBASS => "jazz bass single coil on GPIO34, floating ground",
            SRC_TRNG => "hardware RNG, RF-backed while WiFi is powered; required in every frame",
            SRC_TIMING => "CPU cycles spent in the GPIO34 conversion",
            _ => "P90/strat single coil on GPIO35, grounded",
        };
        let _ = write!(
            out,
            "{}{{\"name\":\"{}\",\"role\":\"{}\",\"symbol_bits\":{},\"metric_view\":\"{}\",\"state\":\"{}\",\"active\":{},\"sampling\":{},\"required\":{},\"samples\":{},\"age_us\":",
            if i > 0 { "," } else { "" }, NAMES[i], role, if i == SRC_TRNG { 8 } else { 12 },
            if i == SRC_TIMING { "cycles_lsb12" } else { "whole_symbol" }, source_state(d), b(d.active), b(d.sampling),
            b(i == SRC_TRNG), d.samples
        );
        if d.age_us == u64::MAX { out.push_str("null") } else { let _ = write!(out, "{}", d.age_us); }
        let _ = write!(
            out,
            ",\"rct_cutoff\":{},\"apt_cutoff\":{},\"good_blocks\":{},\"rejected_blocks\":{},\"failed_blocks\":{},\"rct_failed_blocks\":{},\"apt_failed_blocks\":{},\"clip_warning\":{},\"clip_warning_blocks\":{},\"adc\":{},\"last_failure_us\":{},\"last_fault_mask\":{},\"current_fault_mask\":{},\"discontinuities\":{},\"startup_clean_samples_remaining\":{},\"included_last_output\":{},\"contributed_blocks\":{},\"absorbed_blocks\":{},\"last_absorbed_us\":{},\"partial_metrics_symbols\":{},\"last_window_end_us\":{},\"last_window\":",
            d.rct_cutoff, d.apt_cutoff, d.good, d.rejected, d.failures, d.rct_failures, d.apt_failures, b(d.clipped), d.clip_warnings,
            b(is_adc), d.last_failure_us, d.last_faults, d.current_faults, d.discontinuities, d.startup_remaining,
            b(s.last_used[i] != 0), d.contributed, d.absorbed, d.last_absorbed_us, d.partial_n, d.metrics_end_us
        );
        metrics(out, &d.m);
        out.push_str(",\"partial_window_provisional\":");
        metrics(out, &d.preview);
        out.push('}');
    }
    out.push_str("],\"pickups\":{\"jbass_gpio34\":{\"gpio\":34,\"adc_unit\":1,\"adc_channel\":6,\"second_lead\":\"floating\",\"observed\":\"");
    out.push_str(observed(&s.jbass));
    out.push_str("\",\"diagnostics_last_window\":");
    pickup(out, &s.jbass);
    out.push_str(",\"hum_removal_last_window\":");
    hum(out, &s.jbass_hum);
    out.push_str("},\"p90_gpio35\":{\"gpio\":35,\"adc_unit\":1,\"adc_channel\":7,\"second_lead\":\"grounded\",\"observed\":\"");
    out.push_str(observed(&s.p90));
    out.push_str("\",\"diagnostics_last_window\":");
    pickup(out, &s.p90);
    out.push_str(",\"hum_removal_last_window\":");
    hum(out, &s.p90_hum);
    out.push_str("}},\"pickup_pair_last_window\":");
    let p = &s.pair;
    if p.n == 0 {
        out.push_str("null");
    } else {
        let _ = write!(out, "{{\"n\":{},\"window_end_us\":{},\"sequential\":true,\"mean_skew_us\":", p.n, p.end_us);
        f(out, p.mean_skew_us, 3);
        let _ = write!(out, ",\"max_skew_us\":{},\"lag_definition\":\"gpio35[n] vs gpio34[n-lag]\",\"correlations\":[", p.max_skew_us);
        for (k, lag) in PAIR_LAGS.iter().enumerate() {
            let _ = write!(out, "{}{{\"lag_samples\":{},\"pearson_r\":", if k > 0 { "," } else { "" }, lag);
            if p.valid[k] { f(out, p.correlation[k], 6) } else { out.push_str("null") }
            out.push('}');
        }
        out.push_str("]}");
    }
    out.push_str(",\"movement\":{\"note\":\"RSSI variation can be motion, interference or radio behavior; not a presence detector; never mixed into the pool\",\"cycle_seconds\":");
    let _ = write!(out, "{},\"window_samples\":{},\"min_samples\":{},\"delta_db\":", radio::CYCLE_MS / 1000, radio::WINDOW_SAMPLES, radio::MIN_SAMPLES);
    f(out, radio::DELTA_DB as f64, 1);
    out.push_str(",\"stddev_db\":");
    f(out, radio::STDDEV_DB as f64, 1);
    out.push_str(",\"wifi\":");
    radio_json(out, &wifi, now_ms);
    out.push_str(",\"ble\":");
    radio_json(out, &ble, now_ms);
    out.push_str("},\"conditioned_output_last_window\":");
    metrics(out, &s.pool);
    let _ = write!(
        out,
        ",\"conditioned_output_progress\":{{\"partial_bytes\":{},\"target_bytes\":{},\"completed_windows\":{}}}}}",
        s.pool_partial, crate::health::WINDOW, s.pool_windows
    );
}

fn short_state(s: &SourceStatus) -> &'static str {
    match source_state(s) {
        "quarantined" => "QUAR",
        "ready" => "ok",
        "warming_up" => "warm",
        "stale" => "stale",
        _ => "wait",
    }
}

fn human(out: &mut String, s: &Snapshot) {
    let (wifi, ble) = radio::snapshot();
    let _ = write!(out, "# up {}s | frames {} | ", s.now / 1_000_000, s.counters.frames);
    for (i, d) in s.src.iter().enumerate() {
        let label = ["jbass34", "trng", "timing", "p90_35"][i];
        let m = if d.m.n != 0 { &d.m } else { &d.preview };
        let _ = write!(out, "{} {}", label, short_state(d));
        if m.n != 0 {
            out.push_str(" H=");
            f(out, m.shannon, 2);
            if i == SRC_JBASS || i == SRC_P90 {
                out.push_str(" rail=");
                f(out, m.rail as f64 / m.n as f64, 2);
            }
        }
        out.push_str(" | ");
    }
    let lag16 = |p: &PickupReport| if p.n != 0 && p.lag_valid[4] { Some(p.lag_correlation[4]) } else { None };
    out.push_str("r@16 34=");
    match lag16(&s.jbass) { Some(v) => f(out, v, 2), None => out.push('-') }
    out.push_str(" 35=");
    match lag16(&s.p90) { Some(v) => f(out, v, 2), None => out.push('-') }
    // Hum-removed residual RMS in ADC codes, and hum peak-to-peak.
    for (name, h) in [(" | resid 34=", &s.jbass_hum), (" 35=", &s.p90_hum)] {
        out.push_str(name);
        if h.valid > 0 {
            f(out, h.resid_rms as f64, 1);
            out.push_str("/hum");
            f(out, h.hum_pp_codes as f64, 0);
        } else {
            out.push('-');
        }
    }
    for (name, r) in [("wifi", &wifi), ("ble", &ble)] {
        let tag = if radio_age(r, s.now / 1000).1 { "stale" } else { match r.state {
            Assessment::Disabled => "off",
            Assessment::Waiting => "wait",
            Assessment::WarmingUp => "warm",
            Assessment::NoStrongVariation => "calm",
            Assessment::PossibleMovement => "MOVE?",
        } };
        let _ = write!(out, " | {} {} tx={} sd=", name, tag, r.tracked);
        f(out, r.stddev_db as f64, 1);
    }
}

async fn write_all(uart: &mut UartTx<'static, Async>, mut bytes: &[u8]) {
    while !bytes.is_empty() {
        match uart.write_async(bytes).await {
            Ok(0) | Err(_) => return,
            Ok(n) => bytes = &bytes[n..],
        }
    }
}

#[embassy_executor::task]
pub async fn tx_task(mut uart: UartTx<'static, Async>, id: Identity, boot_line: String) {
    write_all(&mut uart, boot_line.as_bytes()).await;
    let mut line = String::with_capacity(12_288);
    let mut body = String::with_capacity(12_288);
    loop {
        line.clear();
        match TX.receive().await {
            Msg::Frame(mut fr) => {
                aoi_line(&mut line, &AOI_KEY, fr.seq, &fr.data);
                wipe(&mut fr.data);
                write_all(&mut uart, line.as_bytes()).await;
                // The hex copy of the block is wiped once it is on the wire.
                unsafe { wipe(line.as_bytes_mut()) };
                TX_PROGRESS.fetch_add(1, Ordering::Relaxed);
            }
            Msg::Status(snap) => {
                body.clear();
                status_body(&mut body, &id, &snap);
                let _ = writeln!(line, "CF {{\"body\":{},\"crc32\":\"{:08x}\"}}", body, crc32(body.as_bytes()));
                write_all(&mut uart, line.as_bytes()).await;
                line.clear();
                human(&mut line, &snap);
                line.push('\n');
                write_all(&mut uart, line.as_bytes()).await;
                TX_PROGRESS.fetch_add(1, Ordering::Relaxed);
            }
        }
    }
}
