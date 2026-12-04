//! Aoi-ChaosField 2 (Embassy). Classic ESP32 NodeMCU-32S, USB-tethered.
//!
//! GPIO34: jazz bass single coil, floating ground.
//! GPIO35: P90/strat single coil, grounded.
//! Conditioned SHA3-512 frames go out over USB serial only. The radios are
//! listeners: WiFi stays powered so the hardware RNG is RF-backed, BLE and
//! WiFi passive scans measure RSSI variation for movement telemetry.
//! Raw observations never leave the device.

#![no_std]
#![no_main]

extern crate alloc;

mod frame;
mod health;
mod pickup;
mod pool;
mod radio;
mod sampler;

use alloc::string::String;
use core::fmt::Write as _;
use embassy_executor::Spawner;
use embassy_time::Timer;
use esp_backtrace as _;
use esp_hal::analog::adc::{Adc, AdcConfig, Attenuation};
use esp_hal::clock::CpuClock;
use esp_hal::rng::{Rng, Trng};
use core::sync::atomic::Ordering;
use esp_hal::timer::timg::{MwdtStage, TimerGroup};
use esp_hal::uart::{self, UartTx};
use static_cell::StaticCell;

esp_bootloader_esp_idf::esp_app_desc!();

/// Same range as v1.3 (about 0 to 3.1 V) so old and new data compare.
const ATTEN: Attenuation = Attenuation::_11dB;

static CORE: StaticCell<sampler::Core> = StaticCell::new();

async fn fatal(uart: &mut UartTx<'static, esp_hal::Async>, why: &str) -> ! {
    let mut line = String::new();
    let _ = writeln!(line, "# FATAL {why}; no frames will be emitted");
    loop {
        let _ = uart.write_async(line.as_bytes()).await;
        Timer::after_secs(5).await;
    }
}

#[esp_rtos::main]
async fn main(spawner: Spawner) -> ! {
    let peripherals = esp_hal::init(esp_hal::Config::default().with_cpu_clock(CpuClock::max()));
    esp_alloc::heap_allocator!(#[esp_hal::ram(reclaimed)] size: 98768);
    // WiFi + BLE coexistence needs the extra heap.
    esp_alloc::heap_allocator!(size: 64 * 1024);

    let mut timg0 = TimerGroup::new(peripherals.TIMG0);
    esp_rtos::start(timg0.timer0, peripherals.FROM_CPU_INTR0);

    let mut uart = UartTx::new(peripherals.UART0, uart::Config::default().with_baudrate(115_200))
        .expect("uart0")
        .with_tx(peripherals.GPIO1)
        .into_async();

    if !pool::selftest() {
        fatal(&mut uart, "SHA3-512 / HMAC-SHA3-256 known-answer test failed").await;
    }
    // Written before the radios start: flash writes stall the cache.
    let boot = match frame::advance_boot_counter(peripherals.FLASH) {
        Ok(b) => b,
        Err(e) => fatal(&mut uart, e).await,
    };

    let wifi = esp_radio::wifi::WifiController::new(peripherals.WIFI, Default::default()).ok();
    let ble = esp_radio::ble::controller::BleConnector::new(
        peripherals.BT,
        esp_radio::ble::Config::default().with_max_connections(1),
    )
    .ok();
    // RF-backed only: TrngSource would claim ADC1, which the pickups need.
    let trng = Trng::try_new().ok();

    let mut session = [0u8; 16];
    match trng.as_ref() {
        Some(t) => t.read(&mut session),
        None => Rng::new().read(&mut session),
    }
    let mac = esp_hal::efuse::base_mac_address();
    let mut id = frame::Identity { device_hex: String::new(), session_hex: String::new(), boot };
    for b in mac.as_bytes() {
        let _ = write!(id.device_hex, "{b:02x}");
    }
    for b in session {
        let _ = write!(id.session_hex, "{b:02x}");
    }

    let mut adc_config = AdcConfig::new();
    let jbass = adc_config.enable_pin(peripherals.GPIO34, ATTEN);
    let p90 = adc_config.enable_pin(peripherals.GPIO35, ATTEN);
    let adc = Adc::new(peripherals.ADC1, adc_config);

    let mut boot_line = String::new();
    let _ = writeln!(
        boot_line,
        "# aoi-chaosfield {} boot={} device={} selftest=ok wifi={} ble={} trng={} adc=gpio34+gpio35@11dB frames=AOI/v1 hmac=sha3-256 wdt=20s",
        frame::VERSION,
        boot,
        id.device_hex,
        if wifi.is_some() { "listening" } else { "FAILED" },
        if ble.is_some() { "listening" } else { "FAILED" },
        if trng.is_some() { "rf-backed" } else { "UNAVAILABLE(no frames)" },
    );

    let core = CORE.init(sampler::Core::new(session, boot));
    let hw = sampler::Hardware { adc, jbass, p90, trng };
    spawner.spawn(frame::tx_task(uart, id, boot_line).expect("tx task"));
    spawner.spawn(radio::radio_task(wifi, ble).expect("radio task"));
    spawner.spawn(sampler::sampler_task(hw, core).expect("sampler task"));

    // Hardware WDT: auto-reboot if panic-halted or if tx_task stops making progress.
    timg0.wdt.set_timeout(MwdtStage::Stage0, esp_hal::time::Duration::from_secs(20));
    timg0.wdt.enable();
    timg0.wdt.feed();
    let mut last_tx = frame::TX_PROGRESS.load(Ordering::Relaxed);
    loop {
        Timer::after_secs(3).await;
        let cur = frame::TX_PROGRESS.load(Ordering::Relaxed);
        if cur != last_tx {
            last_tx = cur;
            timg0.wdt.feed();
        }
    }
}
