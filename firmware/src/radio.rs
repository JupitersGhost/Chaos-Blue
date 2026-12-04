//! Radios are listeners only. WiFi stays powered for the whole run (that is
//! what keeps the hardware RNG RF-backed and true random); it never associates
//! and only passive-scans. BLE is a passive scanner time-sliced so it never
//! overlaps the WiFi scan. Nothing is ever transmitted by this node.
//!
//! RSSI is movement telemetry only. It is never mixed into the pool. The
//! movement rules match Aoi's so the two agree: per-transmitter window of 12,
//! at least 4 samples, possible movement needs two changes of 6 dB or more in
//! the last three steps AND 3 dB standard deviation. Addresses exist only in
//! RAM as tracking keys; they are never printed or hashed.

use alloc::collections::BTreeMap;
use alloc::collections::VecDeque;
use core::cell::RefCell;
use core::sync::atomic::{AtomicU8, Ordering};
use embassy_sync::blocking_mutex::{Mutex, raw::CriticalSectionRawMutex};
use embassy_time::{Duration, Instant, Timer, with_timeout};
use esp_radio::ble::controller::BleConnector;
use esp_radio::wifi::WifiController;
use esp_radio::wifi::scan::{ScanConfig, ScanTypeConfig};

pub const PHASE_IDLE: u8 = 0;
pub const PHASE_WIFI: u8 = 1;
pub const PHASE_BLE: u8 = 2;
/// Read by the 1 kHz sampler to group pickup readings by radio activity.
pub static PHASE: AtomicU8 = AtomicU8::new(PHASE_IDLE);

pub const CYCLE_MS: u64 = 10_000;
const WIFI_DWELL_MS: u64 = 120; // per channel; 13 channels is about 1.6 s
const BLE_START_MS: u64 = 2_500;
const BLE_SLICE_MS: u64 = 5_000;

pub const WINDOW_SAMPLES: usize = 12;
pub const MIN_SAMPLES: usize = 4;
pub const DELTA_DB: f32 = 6.0;
pub const STDDEV_DB: f32 = 3.0;
pub const STALE_MS: u64 = 35_000;
const MAX_TRACKED: usize = 64;

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Assessment {
    Disabled,
    Waiting,
    WarmingUp,
    NoStrongVariation,
    PossibleMovement,
}

impl Assessment {
    pub fn as_str(self) -> &'static str {
        match self {
            Assessment::Disabled => "disabled",
            Assessment::Waiting => "waiting: no movement assessment",
            Assessment::WarmingUp => "warming up",
            Assessment::NoStrongVariation => "no strong RSSI variation",
            Assessment::PossibleMovement => "possible movement / RF variation",
        }
    }
}

#[derive(Clone, Copy)]
pub struct RadioReport {
    pub available: bool,
    pub state: Assessment,
    pub rssi_dbm: Option<i16>,
    pub delta_db: Option<i16>,
    pub stddev_db: f32,
    pub samples: u16,
    pub tracked: u16,
    pub observations: u64,
    pub selected_last_ms: u64,
    pub last_update_ms: u64,
    pub scans: u64,
    pub errors: u64,
    pub last_seen_count: u16,
    pub movement_assessments: u64,
    pub last_error: &'static str,
}

impl RadioReport {
    const fn empty() -> Self {
        RadioReport {
            available: false,
            state: Assessment::Waiting,
            rssi_dbm: None,
            delta_db: None,
            stddev_db: 0.0,
            samples: 0,
            tracked: 0,
            observations: 0,
            selected_last_ms: 0,
            last_update_ms: 0,
            scans: 0,
            errors: 0,
            last_seen_count: 0,
            movement_assessments: 0,
            last_error: "",
        }
    }
}

pub struct RadioState {
    pub wifi: RadioReport,
    pub ble: RadioReport,
}

pub static RADIO: Mutex<CriticalSectionRawMutex, RefCell<RadioState>> =
    Mutex::new(RefCell::new(RadioState { wifi: RadioReport::empty(), ble: RadioReport::empty() }));

pub fn snapshot() -> (RadioReport, RadioReport) {
    RADIO.lock(|r| {
        let r = r.borrow();
        (r.wifi, r.ble)
    })
}

fn update(ble: bool, f: impl FnOnce(&mut RadioReport)) {
    RADIO.lock(|r| {
        let mut r = r.borrow_mut();
        f(if ble { &mut r.ble } else { &mut r.wifi });
    });
}

struct History {
    values: VecDeque<i16>,
    last_ms: u64,
}

#[derive(Default)]
struct Tracker {
    histories: BTreeMap<[u8; 7], History>,
    observations: u64,
}

impl Tracker {
    fn observe(&mut self, id: [u8; 7], rssi: i16, tick_ms: u64) {
        self.histories.retain(|_, h| tick_ms.saturating_sub(h.last_ms) <= STALE_MS);
        if !self.histories.contains_key(&id)
            && self.histories.len() >= MAX_TRACKED
            && let Some(oldest) = self.histories.iter().min_by_key(|(_, h)| h.last_ms).map(|(k, _)| *k)
        {
            self.histories.remove(&oldest);
        }
        let h = self
            .histories
            .entry(id)
            .or_insert_with(|| History { values: VecDeque::with_capacity(WINDOW_SAMPLES + 1), last_ms: tick_ms });
        h.values.push_back(rssi);
        h.last_ms = tick_ms;
        while h.values.len() > WINDOW_SAMPLES {
            h.values.pop_front();
        }
        self.observations += 1;
    }

    /// Strongest eligible per-transmitter window. Identities are never combined.
    fn assess(&self, r: &mut RadioReport) {
        let mut best: Option<(u8, f32)> = None;
        for h in self.histories.values() {
            let n = h.values.len();
            if n == 0 {
                continue;
            }
            let mean = h.values.iter().map(|v| *v as f32).sum::<f32>() / n as f32;
            let var = h.values.iter().map(|v| (*v as f32 - mean) * (*v as f32 - mean)).sum::<f32>() / n as f32;
            let stddev = libm::sqrtf(var);
            let changes = (1..n)
                .rev()
                .take(3)
                .filter(|&i| (h.values[i] - h.values[i - 1]).unsigned_abs() as f32 >= DELTA_DB)
                .count();
            let ready = n >= MIN_SAMPLES;
            let movement = ready && changes >= 2 && stddev >= STDDEV_DB;
            let tier = if movement { 2 } else if ready { 1 } else { 0 };
            let better = match best {
                None => true,
                Some((bt, bs)) => tier > bt || (tier == bt && stddev > bs),
            };
            if better {
                best = Some((tier, stddev));
                r.state = match tier {
                    2 => Assessment::PossibleMovement,
                    1 => Assessment::NoStrongVariation,
                    _ => Assessment::WarmingUp,
                };
                r.rssi_dbm = h.values.back().copied();
                r.delta_db = if n >= 2 { Some(h.values[n - 1] - h.values[n - 2]) } else { None };
                r.stddev_db = stddev;
                r.samples = n as u16;
                r.selected_last_ms = h.last_ms;
            }
        }
        if best.is_none() {
            r.state = Assessment::Waiting;
            r.rssi_dbm = None;
            r.delta_db = None;
            r.stddev_db = 0.0;
            r.samples = 0;
        }
        if r.state == Assessment::PossibleMovement {
            r.movement_assessments = r.movement_assessments.saturating_add(1);
        }
        r.tracked = self.histories.len() as u16;
        r.observations = self.observations;
    }
}

fn valid_dbm(v: i16) -> bool {
    (-127..=0).contains(&v)
}

// ---- Minimal raw HCI over the ESP32 VHCI (H4 framed). ----

const HCI_RESET: u16 = 0x0C03;
const HCI_SET_EVENT_MASK: u16 = 0x0C01;
const LE_SET_SCAN_PARAMS: u16 = 0x200B;
const LE_SET_SCAN_ENABLE: u16 = 0x200C;

async fn next_packet(c: &mut BleConnector<'static>, buf: &mut [u8]) -> usize {
    loop {
        if let Ok(n) = c.next(buf)
            && n > 0
        {
            return n;
        }
        Timer::after_millis(4).await;
    }
}

async fn hci_command(c: &mut BleConnector<'static>, opcode: u16, params: &[u8], buf: &mut [u8]) -> Result<(), &'static str> {
    let mut pkt = [0u8; 16];
    let len = params.len();
    pkt[0] = 0x01;
    pkt[1..3].copy_from_slice(&opcode.to_le_bytes());
    pkt[3] = len as u8;
    pkt[4..4 + len].copy_from_slice(params);
    if c.write_async(&pkt[..4 + len]).await.map_err(|_| "hci write failed")? != 4 + len {
        return Err("hci short write");
    }
    let op = opcode.to_le_bytes();
    with_timeout(Duration::from_secs(2), async {
        loop {
            let n = next_packet(c, buf).await;
            if n >= 7 && buf[0] == 0x04 && buf[1] == 0x0E && buf[4..6] == op {
                return if buf[6] == 0 { Ok(()) } else { Err("hci command rejected") };
            }
            if n >= 7 && buf[0] == 0x04 && buf[1] == 0x0F && buf[5..7] == op {
                return if buf[3] == 0 { Ok(()) } else { Err("hci command rejected") };
            }
        }
    })
    .await
    .map_err(|_| "hci command timeout")?
}

async fn ble_setup(c: &mut BleConnector<'static>, buf: &mut [u8]) -> Result<(), &'static str> {
    hci_command(c, HCI_RESET, &[], buf).await?;
    // Default mask plus bit 61 (LE Meta) so advertising reports are delivered.
    hci_command(c, HCI_SET_EVENT_MASK, &0x2000_1FFF_FFFF_FFFFu64.to_le_bytes(), buf).await?;
    // Passive, interval 50 ms, window 30 ms, public own address, accept all.
    hci_command(c, LE_SET_SCAN_PARAMS, &[0x00, 0x50, 0x00, 0x30, 0x00, 0x00, 0x00], buf).await
}

/// Parse one LE Advertising Report (single report per event).
fn parse_adv(pkt: &[u8]) -> Option<([u8; 7], i16)> {
    if pkt.len() < 15 || pkt[0] != 0x04 || pkt[1] != 0x3E || pkt[3] != 0x02 || pkt[4] != 1 {
        return None;
    }
    if pkt[2] as usize + 3 != pkt.len() {
        return None;
    }
    let data_len = pkt[13] as usize;
    let rssi_at = 14 + data_len;
    if rssi_at >= pkt.len() {
        return None;
    }
    let rssi = pkt[rssi_at] as i8 as i16;
    if rssi == 127 || !valid_dbm(rssi) {
        return None;
    }
    let mut id = [0u8; 7];
    id.copy_from_slice(&pkt[6..13]); // address type + 6 address bytes
    Some((id, rssi))
}

async fn ble_slice(c: &mut BleConnector<'static>, buf: &mut [u8], tracker: &mut Tracker) -> Result<u16, &'static str> {
    // One final reading per transmitter per slice, like Aoi: a burst of
    // repeated reports cannot finish warmup instantly.
    let mut latest: BTreeMap<[u8; 7], i16> = BTreeMap::new();
    hci_command(c, LE_SET_SCAN_ENABLE, &[0x01, 0x00], buf).await?;
    PHASE.store(PHASE_BLE, Ordering::Relaxed);
    let deadline = Instant::now() + Duration::from_millis(BLE_SLICE_MS);
    while Instant::now() < deadline {
        match with_timeout(Duration::from_millis(50), next_packet(c, buf)).await {
            Ok(n) => {
                if let Some((id, rssi)) = parse_adv(&buf[..n])
                    && (latest.len() < 128 || latest.contains_key(&id))
                {
                    latest.insert(id, rssi);
                }
            }
            Err(_) => continue,
        }
    }
    PHASE.store(PHASE_IDLE, Ordering::Relaxed);
    hci_command(c, LE_SET_SCAN_ENABLE, &[0x00, 0x00], buf).await?;
    let tick = Instant::now().as_millis();
    let count = latest.len() as u16;
    for (id, rssi) in latest {
        tracker.observe(id, rssi, tick);
    }
    Ok(count)
}

async fn wifi_scan(w: &mut WifiController<'static>, tracker: &mut Tracker) -> Result<u16, &'static str> {
    let cfg = ScanConfig::default()
        .with_show_hidden(true)
        .with_scan_type(ScanTypeConfig::Passive(esp_hal::time::Duration::from_millis(WIFI_DWELL_MS)))
        .with_max(64);
    PHASE.store(PHASE_WIFI, Ordering::Relaxed);
    let result = with_timeout(Duration::from_secs(6), w.scan_async(&cfg)).await;
    PHASE.store(PHASE_IDLE, Ordering::Relaxed);
    let aps = result.map_err(|_| "wifi scan timeout")?.map_err(|_| "wifi scan failed")?;
    let tick = Instant::now().as_millis();
    let mut count = 0u16;
    for ap in aps.iter() {
        let rssi = ap.signal_strength as i16;
        if valid_dbm(rssi) {
            let mut id = [0u8; 7];
            id[1..].copy_from_slice(&ap.bssid);
            tracker.observe(id, rssi, tick);
            count += 1;
        }
    }
    Ok(count)
}

#[embassy_executor::task]
pub async fn radio_task(mut wifi: Option<WifiController<'static>>, mut ble: Option<BleConnector<'static>>) {
    let mut buf = [0u8; 1024];
    let mut wifi_tracker = Tracker::default();
    let mut ble_tracker = Tracker::default();
    update(false, |r| {
        r.available = wifi.is_some();
        if wifi.is_none() {
            r.state = Assessment::Disabled;
            r.last_error = "wifi controller init failed";
        }
    });
    if let Some(c) = ble.as_mut()
        && let Err(e) = ble_setup(c, &mut buf).await
    {
        update(true, |r| {
            r.errors += 1;
            r.last_error = e;
        });
        ble = None;
    }
    update(true, |r| {
        r.available = ble.is_some();
        if ble.is_none() {
            r.state = Assessment::Disabled;
            if r.last_error.is_empty() {
                r.last_error = "ble controller init failed";
            }
        }
    });
    loop {
        let start = Instant::now();
        if let Some(w) = wifi.as_mut() {
            let result = wifi_scan(w, &mut wifi_tracker).await;
            let now = Instant::now().as_millis();
            update(false, |r| {
                match result {
                    Ok(n) => {
                        r.scans += 1;
                        r.last_seen_count = n;
                        r.last_error = "";
                    }
                    Err(e) => {
                        r.errors += 1;
                        r.last_error = e;
                    }
                }
                wifi_tracker.assess(r);
                r.last_update_ms = now;
            });
        }
        if let Some(c) = ble.as_mut() {
            Timer::at(start + Duration::from_millis(BLE_START_MS)).await;
            let result = ble_slice(c, &mut buf, &mut ble_tracker).await;
            PHASE.store(PHASE_IDLE, Ordering::Relaxed);
            if result.is_err() {
                // Leave the controller in a known state for the next slice.
                let _ = hci_command(c, LE_SET_SCAN_ENABLE, &[0x00, 0x00], &mut buf).await;
            }
            let now = Instant::now().as_millis();
            update(true, |r| {
                match result {
                    Ok(n) => {
                        r.scans += 1;
                        r.last_seen_count = n;
                        r.last_error = "";
                    }
                    Err(e) => {
                        r.errors += 1;
                        r.last_error = e;
                    }
                }
                ble_tracker.assess(r);
                r.last_update_ms = now;
            });
        }
        Timer::at(start + Duration::from_millis(CYCLE_MS)).await;
    }
}
