# Aoi-ChaosField 2 (Embassy)

Rust/Embassy port of Maya Chaos Field 1.3.0 for a classic ESP32 NodeMCU-32S on the wire terminal board, feeding Aoi (aoi-harvest). USB tethered: conditioned SHA3-512 frames go out over the USB serial port only. The radios are listeners; this node never transmits.

## Layout

```
Cargo.toml  Cargo.lock  rust-toolchain.toml  .cargo/config.toml  README.md
src/main.rs     init, self-tests, boot counter, task spawn
src/sampler.rs  1 kHz acquisition, all harvesting state, frame + status scheduling
src/health.rs   per-source RCT/APT gates and metrics (Shannon, MCV, Markov, chi-square)
src/pickup.rs   pickup diagnostics (rails, dwell, lag correlation) and GPIO34/35 pair correlation
src/pool.rs     SHA3-512 pool, HMAC, AOI line, CRC32, boot counter log, known-answer tests
src/radio.rs    WiFi passive scan + BLE passive scan, movement assessment
src/frame.rs    serial output task, status JSON, human summary
```

## Wiring

| Pin | Pickup | Ground |
|---|---|---|
| GPIO34 (ADC1 ch6) | Jazz bass single coil | floating (second lead not tied to GND) |
| GPIO35 (ADC1 ch7) | P90 / strat-size single coil, ceramic bar magnets | second lead to GND |

Both pins are input-only ADC1 pins, so WiFi does not conflict with them. Attenuation is 11 dB (about 0 to 3.1 V), the same as 1.3.0, so old and new data compare directly.

Why the grounded P90 reads 0: a pickup's signal is a few mV swinging around 0 V, and the ESP32 cannot read below 0 V, so with its second lead on GND the P90 reads 0 almost all the time and stays quarantined. That is expected with this wiring, not a fault. The `observed` field in the status JSON reports this from the data (`pinned_low`).

## Hum removal diagnostics (2.1)

Each pickup gets `hum_removal_last_window` in the status JSON, and the `#` summary shows `resid 34=<rms>/hum<pp> 35=...`.

- At 1 kHz, 50 samples are exactly 3 cycles of 60 Hz. A 50-slot template of the recurring waveform, indexed by each sample's timestamp, learns the hum and all its harmonics. The residual is each sample minus its slot's template value: whatever is not steady mains hum.
- Each slot tracks value and rate of change (alpha-beta filter), so normal mains frequency drift does not leave a lag error.
- Clipped samples carry no residual information and are excluded (`clipped_fraction`).
- `residual_by_radio_phase` compares the residual during idle, WiFi scan and BLE scan.
- Diagnostics only. The pool still receives the raw samples, which already contain everything the residual does; hum removal does not change the output.

Verified on the host against simulated signals: residual equals the injected noise (5.15 codes for 5), harmonics cancelled, 60.02 Hz drift 5.8 codes and 60.05 Hz drift 9 codes (a plain running average left 34 and 81), unaffected by 2% skipped samples and 60 us jitter. Known bias: the residual noise floor reads about 15% high, and bursts leak slightly into quiet periods, so radio-phase contrast is understated rather than overstated.

Known limitation, seen on hardware: slots are chosen by rounding each timestamp to the nearest millisecond. On a clipping, steep-edged signal like the floating J-bass (about 1 code per microsecond at the edges), normal wake-up latency of around 150 us adds on the order of 100+ codes of residual that is the ESP32's own timing jitter, not the room. First hardware run: J-bass residual 139 codes RMS, highest during WiFi scans (158) when interrupt latency is worst. Treat the J-bass residual as an upper bound until the hum model uses exact timestamps.

## Sources and policy

| Source | Role | In pool |
|---|---|---|
| `trng_byte` | Hardware RNG. RF-backed because WiFi stays powered the whole run. | **Required in every frame.** No fresh, health-passing TRNG block means no frame. |
| `jbass_gpio34_adc12` | GPIO34 12-bit samples at 1 kHz | Supplemental |
| `p90_gpio35_adc12` | GPIO35 12-bit samples at 1 kHz | Supplemental |
| `adc34_duration_cycles` | CPU cycles spent in the GPIO34 conversion | Supplemental |
| WiFi / BLE RSSI | Movement telemetry only | **Never** |

Why the TRNG is RF-backed: esp-hal's non-radio TRNG path (`TrngSource::new(RNG, ADC1)`) takes ADC1, which the pickups need. So the radio keeps it true random, and every TRNG read is gated on `TrngSource::is_enabled()`. If the radio ever drops, frames stop instead of going pseudo-random.

Thermal: the classic ESP32 has no usable on-die temperature sensor in esp-hal, so none is claimed.

Health gates (engineering cutoffs, not calibrated SP 800-90B claims): RCT and APT over 512-symbol blocks. ADC and timing sources use RCT 64 / APT 480; TRNG bytes use RCT 6 / APT 32. A block with any fault never reaches the pool. A source needs two clean blocks after any fault. Sources expire after 2 s without data. Metrics windows are 8192 symbols. `credited_entropy_bits` is always 0.

Pool: each emission absorbs the private state plus every ready source's pending chain. Output and ratchet use separate SHA3-512 domains, so the transmitted block never becomes the next state.

## Radios and movement

One 10 s cycle: WiFi passive scan (13 channels x 120 ms, about 1.6 s), then one 5 s BLE passive scan starting at 2.5 s. They never overlap. No association, no probe requests, no advertising.

Movement rules match Aoi's `[radio]` defaults so the two agree: per-transmitter window of 12, minimum 4 samples, possible movement needs two changes of 6 dB or more in the last three steps AND 3 dB standard deviation. One reading per transmitter per scan. Windows older than 35 s are reported as stale. Addresses exist only in RAM as tracking keys and are never printed.

Pickup diagnostics are split by radio phase (`idle`, `wifi_scan`, `ble_scan`) so you can see whether the pickups hear the node's own scanning.

Prediction for the floating J-bass: 60 Hz hum repeats every 16.7 samples at 1 kHz, so the lag-16 correlation (`r@16` in the summary) should sit near +0.97 if hum dominates. The grounded P90 should read much closer to 0 there.

## Serial output (115200 8N1)

One line per record. Anything without one of these prefixes (for example ROM bootloader text after a reset) must be ignored.

**`AOI {...}`** at 2 Hz: Aoi's exact ESP32 packet, same four fields its `deny_unknown_fields` struct accepts:

```
AOI {"version":1,"seq":12884902138,"data_hex":"<128 hex>","mac_hex":"<64 hex>"}
```

- `data_hex`: the 64-byte conditioned block
- `mac_hex`: HMAC-SHA3-256 over `aoi/esp32/v1` + seq (u64 big-endian) + the 64 raw bytes, key = `AOI_ESP32_KEY`
- `seq = boot_counter << 32 | frame_index`. The boot counter persists in flash, so seq keeps increasing across resets and Aoi never sees a replay. Gaps are normal (dropped or suppressed frames).

For the serial reader on Aoi: strip the 4-byte `AOI ` prefix and the newline, then pass the rest unchanged to the existing `esp_decode`.

**`CF {"body":{...},"crc32":"xxxxxxxx"}`** every 5 s: full status for the dashboard. CRC32 (zlib) is over the exact bytes of the `body` object. Top-level body keys: `protocol` (`aoi-chaosfield/2`), `firmware`, `device`, `session`, `boot`, `uptime_us`, `next_seq`, honesty flags (`credited_entropy_bits`, `rssi_in_pool`, `radio_transmits`, `raw_export`), `heap`, `acquisition`, `output`, `sources[4]` (state, gate counters, `last_window` and `partial_window_provisional` metrics), `pickups.jbass_gpio34` / `pickups.p90_gpio35` (rails, dwell, lag correlations, radio phase groups), `pickup_pair_last_window`, `movement.wifi` / `movement.ble` (same fields as Aoi's `RadioMetrics` plus scan counters), `conditioned_output_last_window`.

**`# ...`** every 5 s: human summary, for example:

```
# up 125s | frames 250 | jbass34 ok H=9.12 rail=0.41 | trng ok H=7.98 | timing ok H=3.20 | p90_35 QUAR | r@16 34=0.97 35=0.04 | wifi MOVE? tx=23 sd=4.2 | ble calm tx=41 sd=1.1
```

Also at boot: `# aoi-chaosfield 2.1.1 boot=N device=... wifi=listening ble=listening trng=rf-backed ...`. A `# FATAL ...` line means the self-test or boot counter failed and no frames will be emitted.

## Raspberry Pi setup (64-bit Raspberry Pi OS, CLI)

One time. Installs build tools, rustup, prebuilt aarch64 espup and espflash, and the exact Xtensa toolchain this was built and tested with (Rust 1.98.0.0, GCC 15.2.0_20251204):

```
sudo apt update && sudo apt install -y build-essential curl git unzip xz-utils pkg-config libudev-dev picocom python3 && \
curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh -s -- -y --profile minimal && \
. "$HOME/.cargo/env" && \
cd /tmp && \
curl -fLO https://github.com/esp-rs/espup/releases/latest/download/espup-aarch64-unknown-linux-gnu.zip && \
curl -fLO https://github.com/esp-rs/espflash/releases/latest/download/espflash-aarch64-unknown-linux-gnu.zip && \
unzip -o espup-aarch64-unknown-linux-gnu.zip && unzip -o espflash-aarch64-unknown-linux-gnu.zip && \
install -m 755 espup espflash "$HOME/.cargo/bin/" && \
espup install --targets esp32 --toolchain-version 1.98.0.0 --crosstool-toolchain-version 15.2.0_20251204 && \
sudo usermod -aG dialout "$USER" && \
echo "Done. Log out and back in once (dialout group), then: source ~/export-esp.sh"
```

Check: `source ~/export-esp.sh && rustup toolchain list` shows `esp`, and `espflash --version` runs. The first firmware build compiles core and alloc from source for Xtensa; expect several minutes on a Pi.

## Build and flash

Prerequisites: the Pi setup above (or any host with `espup install` done and espflash installed), then `source ~/export-esp.sh` in each new shell.

1. Make one shared key and keep it: `openssl rand -hex 32`
2. Put that same value in Aoi's environment as `AOI_ESP32_KEY`.
3. Build with it (the key is baked into the firmware image, never into the source):
   ```
   source ~/export-esp.sh
   AOI_ESP32_KEY=<your 64 hex chars> cargo build --release
   ```
   A missing or malformed key fails the build.
4. Flash and watch:
   ```
   espflash flash --chip esp32 --monitor target/xtensa-esp32-none-elf/release/aoi-chaosfield
   ```
   Or later, read-only: `picocom -b 115200 /dev/ttyUSB0`

Expect about 1 s after boot before the first `AOI` line (TRNG warmup is two 512-byte blocks).

After `espflash erase-flash` the boot counter restarts at 1: restart Aoi so its replay tracking resets too.

## Checking a frame by hand

Copy one `AOI` line's JSON (without the `AOI ` prefix) into this, with your key:

```
python3 -c 'import json,hmac,hashlib,sys; p=json.loads(sys.argv[2]); k=bytes.fromhex(sys.argv[1]); m=hmac.new(k,b"aoi/esp32/v1"+p["seq"].to_bytes(8,"big")+bytes.fromhex(p["data_hex"]),hashlib.sha3_256).hexdigest(); print("MAC OK" if m==p["mac_hex"] else "MAC BAD", "boot", p["seq"]>>32, "frame", p["seq"]&0xffffffff)' <key> '<json>'
```

## What was verified, and what was not

Verified here:
- Compiles and links for `xtensa-esp32-none-elf` with WiFi + BLE + coex (Xtensa Rust 1.98, esp-hal 1.2.2, esp-radio 1.0.0-beta.1). Main stack headroom 23.5 KB; histograms live on the heap to leave static DRAM for the radios.
- The firmware's own modules, compiled unchanged on the host, against Aoi's real `esp_decode` and `Health::check`: AOI lines accepted, replays / wrong key / tampered data rejected, a new boot's frame 0 beats the previous boot's last frame, 19,997 consecutive frames pass Aoi's diagnostics, the TRNG-required rule, gate behaviour (stuck input quarantined, warmup at exactly 1024 samples, gaps, expiry), zero false alarms over 2 M random bytes, 60 Hz hum giving lag-16 r = 0.969 (theory 0.969), boot counter strictly increasing over 3000 boots plus injected torn writes and torn erases, and the status JSON parsing cleanly (NaN rendered as null).
- Boot self-test: SHA3-512("abc") and an HMAC-SHA3-256 vector generated with Python.

Not yet verified (needs the board):
- WiFi + BLE coexistence at runtime on the classic ESP32. The boot line reports each radio. If `ble=FAILED` or scans error out, WiFi movement and the TRNG still work.
- ADC timing under radio load. Watch `acquisition.skipped_slots` and `stalls`. Metric windows are computed in software double precision, so a small burst of skipped slots every 8.2 s is expected.

Linker note: esp-rom-sys 0.1.5 is missing three ESP32 ROM symbols that the BLE controller library references. `.cargo/config.toml` defines them with the addresses from ESP-IDF's `components/esp_rom/esp32/ld/esp32.rom.ld`. They belong to classic Bluetooth paging, which is released and never used here.
