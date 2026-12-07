//! Optional host observations. Audio is captured in memory; sysfs counters
//! are activity telemetry. Neither source receives an entropy estimate.
use crate::{config::Config, entropy::{ActivityMetrics, Shared}};
use std::{
    fs, io::Read, path::Path, process::{Command, Stdio}, thread,
    time::{Duration, Instant},
};
use zeroize::Zeroizing;

pub fn start(config: &Config, engine: &Shared) {
    for (name, description, enabled) in [
        ("audio", "USB 08bb:2902 PCM2902 continuous ch0 low bytes; raw PCM kept in memory; SP 800-90B calibrated when [credit] configured", config.host.audio_enabled),
        ("ethernet", "Linux Ethernet RX/TX counter changes; uncredited, predictable/network-controlled telemetry", config.host.network_interface.is_some()),
        ("nvme", "Linux NVMe I/O counter changes; uncredited, workload-dependent telemetry", config.host.disk_device.is_some()),
    ] {
        engine.lock().unwrap().register(name, description,
            if !enabled { "disabled" } else if cfg!(target_os = "linux") { "waiting" } else { "unsupported platform" });
    }
    if config.host.audio_enabled && config.credit.audio_h_per_byte > 0.0 {
        engine.lock().unwrap().configure_credit("audio", config.credit.audio_h_per_byte, config.credit.alpha_bits);
    }
    if !cfg!(target_os = "linux") { return; }
    if config.host.audio_enabled {
        let e = engine.clone();
        thread::spawn(move || audio_loop(e));
    }
    if let Some(interface) = config.host.network_interface.clone() {
        let e = engine.clone(); let interval = config.host.interval_ms;
        thread::spawn(move || counter_loop("ethernet", interface, interval, e));
    }
    if let Some(disk) = config.host.disk_device.clone() {
        let e = engine.clone(); let interval = config.host.interval_ms;
        thread::spawn(move || counter_loop("nvme", disk, interval, e));
    }
}

// Card numbers can change across boots. Resolve the USB vendor/product on
// every capture, so another sound card is never silently substituted.
fn pcm2902_card(root: &Path) -> Option<u8> {
    (0..=31).find(|card| {
        fs::read_to_string(root.join(format!("card{card}/usbid")))
            .is_ok_and(|id| id.trim().eq_ignore_ascii_case("08bb:2902"))
            && root.join(format!("card{card}/pcm0c")).exists()
    })
}

fn capture(card: u8) -> Result<Zeroizing<Vec<u8>>, String> {
    let mut child = Command::new("arecord")
        .args(["-q", "-D", &format!("plughw:{card},0"), "-f", "S16_LE",
            "-r", "48000", "-c", "2", "-t", "raw", "-d", "1"])
        .stdin(Stdio::null()).stdout(Stdio::piped()).stderr(Stdio::null())
        .spawn().map_err(|_| "arecord missing; install alsa-utils".to_string())?;
    let stdout = child.stdout.take().ok_or("audio pipe unavailable")?;
    // 48kHz stereo S16 for one second = 192000 bytes. Enforce a hard cap.
    let reader = thread::spawn(move || {
        let mut bytes = Zeroizing::new(Vec::new());
        stdout.take(192_001).read_to_end(&mut bytes).map(|_| bytes)
    });
    let started = Instant::now();
    let result: Result<(), String> = loop {
        match child.try_wait() {
            Ok(Some(code)) => break if code.success() { Ok(()) } else {
                Err("capture failed; check mic input, audio group, device busy, or format".into())
            },
            Ok(None) if started.elapsed() < Duration::from_secs(4) => thread::sleep(Duration::from_millis(20)),
            Ok(None) => { let _ = child.kill(); let _ = child.wait(); break Err("audio capture timed out".into()); },
            Err(_) => { let _ = child.kill(); let _ = child.wait(); break Err("audio capture wait failed".into()); },
        }
    };
    let bytes = reader.join().map_err(|_| "audio pipe thread failed")?
        .map_err(|_| "audio pipe read failed")?;
    result?;
    if !(4096..=192_000).contains(&bytes.len()) || bytes.len() % 4 != 0 {
        return Err("audio capture length/format invalid".into());
    }
    Ok(bytes)
}

/// Frames skipped at the start of each capture (~85 ms at 48 kHz) so the credited
/// slice comes from settled ADC output, not the device-open transient.
const AUDIO_SETTLE_FRAMES: usize = 4096;
/// Frames kept per capture (unchanged: 2048 low bytes per ~4 s cycle).
const AUDIO_KEEP_FRAMES: usize = 2048;

// Continuous ch0 (left channel) S16_LE low bytes, taken contiguously after the settling
// prefix, like the long continuous ea_non_iid dump (PCM2902 duplicates mono L=R).
fn audio_observation(raw: &[u8]) -> Option<Zeroizing<Vec<u8>>> {
    if raw.len() < 4096 || raw.len() % 4 != 0 { return None; }
    let frames = raw.len() / 4;
    // Short captures still yield their latest frames rather than nothing.
    let start = AUDIO_SETTLE_FRAMES.min(frames.saturating_sub(AUDIO_KEEP_FRAMES));
    let mut out = Zeroizing::new(Vec::with_capacity(AUDIO_KEEP_FRAMES));
    for frame in raw.chunks_exact(4).skip(start).take(AUDIO_KEEP_FRAMES) {
        out.push(frame[0]);
    }
    if out.len() < 512 { return None; }
    let mut counts = [0usize; 256];
    for &byte in out.iter() { counts[byte as usize] += 1; }
    if counts.iter().filter(|&&n| n > 0).count() < 4 || counts.iter().max().copied().unwrap_or(0) * 2 > out.len() {
        return None;
    }
    Some(out)
}

fn audio_loop(engine: Shared) {
    loop {
        match pcm2902_card(Path::new("/proc/asound")) {
            None => engine.lock().unwrap().status("audio", "unavailable", Some("PCM2902 (08bb:2902) capture device not present in ALSA".into())),
            Some(card) => match capture(card) {
                Err(error) => engine.lock().unwrap().status("audio", "unavailable", Some(error)),
                Ok(raw) => match audio_observation(&raw) {
                    None => engine.lock().unwrap().status("audio", "quiet", Some("capture is silent/steady; check attached microphone and input levels".into())),
                    Some(observation) => engine.lock().unwrap().ingest("audio", &observation, true),
                },
            },
        }
        thread::sleep(Duration::from_secs(3));
    }
}

fn counters(kind: &str, device: &str) -> Result<[u64; 4], String> {
    if kind == "ethernet" {
        let root = Path::new("/sys/class/net").join(device).join("statistics");
        let read = |name: &str| -> Result<u64, String> {
            fs::read_to_string(root.join(name)).ok()
                .and_then(|v| v.trim().parse().ok())
                .ok_or("network counter unavailable".to_string())
        };
        Ok([read("rx_bytes")?, read("tx_bytes")?, read("rx_packets")?, read("tx_packets")?])
    } else {
        let stat = fs::read_to_string(Path::new("/sys/block").join(device).join("stat"))
            .map_err(|_| "block counter unavailable".to_string())?;
        let fields: Vec<u64> = stat.split_whitespace().map(str::parse).collect::<Result<_,_>>()
            .map_err(|_| "block counter invalid".to_string())?;
        if fields.len() < 11 { return Err("block counter too short".into()); }
        Ok([fields[2].saturating_mul(512), fields[6].saturating_mul(512), fields[0], fields[4]])
    }
}

fn delta(previous: [u64; 4], current: [u64; 4]) -> Option<[u64; 4]> {
    Some([current[0].checked_sub(previous[0])?, current[1].checked_sub(previous[1])?,
        current[2].checked_sub(previous[2])?, current[3].checked_sub(previous[3])?])
}
fn counter_loop(kind: &'static str, device: String, interval_ms: u64, engine: Shared) {
    let mut previous: Option<([u64; 4], Instant)> = None;
    loop {
        match counters(kind, &device) {
            Err(error) => {
                previous = None;
                let mut e = engine.lock().unwrap();
                e.sources.get_mut(kind).unwrap().activity = None;
                e.status(kind, "unavailable", Some(error));
            },
            Ok(current) => {
                let now = Instant::now();
                if let Some((old, at)) = previous {
                    if let Some(changes) = delta(old, current) {
                        let secs = now.duration_since(at).as_secs_f64().max(0.001);
                        let mut e = engine.lock().unwrap();
                        let source = e.sources.get_mut(kind).unwrap();
                        source.activity = Some(ActivityMetrics {
                            incoming_bytes_per_sec: (changes[0] as f64 / secs) as u64,
                            outgoing_bytes_per_sec: (changes[1] as f64 / secs) as u64,
                            operations_per_sec: ((changes[2] + changes[3]) as f64 / secs) as u64,
                        });
                        if changes.iter().any(|v| *v != 0) {
                            // Structured workload counters are not tested as raw entropy.
                            e.ingest(kind, &changes.iter().flat_map(|v| v.to_le_bytes()).collect::<Vec<_>>(), false);
                        } else { e.status(kind, "idle", None); }
                    } else {
                        let mut e = engine.lock().unwrap();
                        e.sources.get_mut(kind).unwrap().activity = None;
                        e.status(kind, "waiting", Some("counter reset; establishing new baseline".into()));
                    }
                } else { engine.lock().unwrap().status(kind, "waiting", None); }
                previous = Some((current, now));
            }
        }
        thread::sleep(Duration::from_millis(interval_ms));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn audio_silence_is_skipped_and_usb_card_is_matched() {
        assert!(audio_observation(&[0; 192000]).is_none());
        let mut pcm = vec![0u8; 192000];
        for (i, sample) in pcm.chunks_exact_mut(2).enumerate() { sample[0] = (i % 251) as u8; }
        assert!(audio_observation(&pcm).is_some());
        // The settling prefix is skipped: a loud startup transient followed by settled
        // signal yields bytes only from the settled part (frame 4096 onward).
        let mut marked = pcm.clone();
        for frame in marked.chunks_exact_mut(4).take(AUDIO_SETTLE_FRAMES) { frame[0] = 0xFE; }
        let obs = audio_observation(&marked).unwrap();
        assert_eq!(obs.len(), AUDIO_KEEP_FRAMES);
        assert!(!obs.contains(&0xFE));
        assert_eq!(obs[0], marked[AUDIO_SETTLE_FRAMES * 4]);
        let dir = std::env::temp_dir().join(format!("aoi-audio-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(dir.join("card2/pcm0c")).unwrap();
        fs::write(dir.join("card2/usbid"), "08bb:2902\n").unwrap();
        assert_eq!(pcm2902_card(&dir), Some(2));
        fs::remove_dir_all(dir).unwrap();
    }
    #[test]
    fn counters_reject_reset() {
        assert_eq!(delta([1,2,3,4], [2,4,6,8]), Some([1,2,3,4]));
        assert_eq!(delta([2,2,3,4], [1,4,6,8]), None);
    }
}
