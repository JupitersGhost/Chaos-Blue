<p align="center"><img src="assets/header.png" alt="Jupiter Labs: Chaos Blue" width="100%"></p>

# Chaos Blue

**aoi-harvest, a compact physical entropy station with post-quantum key minting.**

> [!WARNING]
> **This is an ongoing work in progress.** Chaos Blue is an active, independent research project, not a finished or audited product. Interfaces, file formats and defaults can change between versions. It has not been through an external security review, and nothing here is FIPS 140-3 or SP 800-90B validated. Do not rely on it to protect anything that matters until you have reviewed it yourself. See [Known limitations](#known-limitations) for what is unfinished right now.

**You can't close source the universe.** Aoi is a Rust entropy station that harvests physical noise (guitar pickups, a USB audio codec, an ESP32 sensor node, RF signal variation, scheduler timing), conditions it with SHA3-512 alongside the OS CSPRNG, and mints post-quantum keys (ML-KEM-1024, ML-DSA-87, SLH-DSA-SHAKE-256f) into passphrase-sealed vaults. Every mint and guitar session is recorded in a hash-chained ledger signed with ML-DSA-87.

The point is that you do not have to trust it. Every cryptographic primitive is checked against fixed known-answer vectors at startup (NIST's own vectors wherever NIST publishes them), the defenses attack themselves on demand, the sources are tested for statistical independence, and the threat model says plainly what this does **not** do.

**Honest status:** the OS CSPRNG is a mandatory floor under every output. On top of it, a physical source can earn credit only after it has been assessed with NIST's SP 800-90B reference tools on real raw data from that exact device. On the reference host the PCM2902 audio source is assessed (`ea_non_iid` H_I = 2.5746 bits/byte, 1000x1000 `ea_restart` passed) and credited conservatively at 2.0 bits/byte, with RCT/APT cutoffs derived from that H. Every other physical source is credited **0 bits** until it is assessed the same way. The example config credits nothing: assess your own hardware. See [Roadmap](#roadmap) and [THREAT_MODEL.md](THREAT_MODEL.md).

Version 0.8.0. Thirteen Rust source files, one embedded HTML dashboard, Python tools, and the Aoi-ChaosField ESP32 firmware. A compact successor inspired by EntropicChaos MK2's conditioner, health/provenance and PQC pipeline. This is a new implementation, not a drop-in replacement for the large MK2 application or its historic serial firmware protocols.

## Why this matters now

Post-quantum migration has deadlines. U.S. Executive Order 14412 (June 2026) requires federal high-value systems to move key establishment to post-quantum cryptography by the end of 2030 and signatures by the end of 2031, and NIST's transition guidance deprecates quantum-vulnerable public-key algorithms after 2030 and disallows them after 2035. The stated reason is harvest now, decrypt later: encrypted data collected today can be read once a large quantum computer exists.

Almost all of that work is about swapping algorithms. Much less of it asks where the randomness that creates the new keys comes from. A post-quantum key is exactly as strong as the seed it was generated from, and post-quantum keys depend on the same entropy sources as the keys they replace. Chaos Blue is an experiment in making that seed auditable: physical noise you can inspect, assessed with NIST's SP 800-90B reference tools, with a signed record of what went into every key.

**Why three algorithms.** Each mint pairs ML-KEM-1024 with two signatures built on different mathematics: ML-DSA-87 (structured lattices) and SLH-DSA-SHAKE-256f (hash functions only). In November 2026, published research gave a new, asymptotically faster quantum algorithm for some of the structured-lattice problems behind ML-KEM and ML-DSA. Independent cryptographers assessed that it does not threaten either standard at the parameter sizes in use, and recommended the highest security levels available plus algorithms with different mathematical foundations. Chaos Blue already uses the Category 5 parameter sets, and every bundle carries an SLH-DSA signature that does not depend on lattices at all. Key establishment is still lattice-only; a hybrid KEM is on the [Roadmap](#roadmap).

Sources: [EO 14412](https://www.whitehouse.gov/presidential-actions/2026/06/securing-the-nation-against-advanced-cryptographic-attacks/), [NIST post-quantum cryptography](https://csrc.nist.gov/projects/post-quantum-cryptography), [World Economic Forum on entropy and PQC](https://www.weforum.org/stories/cybersecurity/global-race-quantum-safe-cybersecurity/), [coverage of the November 2026 lattice research and expert assessment](https://www.csoonline.com/article/4255093/anthropics-ai-driven-cryptography-breakthrough-puts-enterprise-crypto-agility-to-the-test.html).

## At a glance

| | |
|---|---|
| Status | Work in progress, version 0.8.0, not externally reviewed |
| Daemon | Rust (`aoi-harvest`), Linux, tested on a Raspberry Pi 5 |
| Firmware | Rust/Embassy on a classic ESP32 (`firmware/`) |
| Physical sources | Guitar and bass pickups (ESP32), USB audio codec, ESP32 TRNG, Wi-Fi/BLE RSSI, scheduler timing |
| Entropy assessment | NIST SP 800-90B reference tools (`ea_non_iid`, `ea_restart`); Section 4.4 RCT/APT from assessed H |
| Conditioning | SHA3-512 pool with a mandatory OS CSPRNG floor |
| Post-quantum algorithms | ML-KEM-1024 (FIPS 203), ML-DSA-87 (FIPS 204), SLH-DSA-SHAKE-256f (FIPS 205) |
| Self-verification | NIST ACVP and CAVP known-answer tests, self-attack suite, independence monitor, signed hash-chained ledger |
| License | Apache 2.0 |

## Verify it yourself

No hardware needed. Install stable Rust (tested with 1.98.1), then:

```sh
cargo build --release --locked
cargo test --locked
./target/release/aoi-harvest kat
```

`kat` checks the compiled primitives against fixed vectors and exits nonzero on any mismatch:

| Check | Source of the expected value |
|---|---|
| SHA3-512 (`"abc"` and `""`) | NIST FIPS 202 |
| HMAC-SHA3-256 | Independent Python `hashlib` vector |
| AES-256-GCM | NIST CAVP `gcmEncryptExtIV256.rsp` |
| ML-KEM-1024 keyGen | NIST ACVP ML-KEM keyGen tcId 51 (ek and dk) |
| ML-DSA-87 keyGen | NIST ACVP ML-DSA keyGen tcId 51 (pk) |
| SLH-DSA-SHAKE-256f keyGen | NIST ACVP SLH-DSA keyGen tcId 111 (pk) |

Then run the daemon with the example config and open the dashboard:

```sh
cp aoi.example.toml aoi.toml
./target/release/aoi-harvest aoi.toml
```

Open **http://127.0.0.1:8787**. Run `./target/release/aoi-harvest pairing-token` as the same Unix user running Aoi, then paste that token once to pair this browser. The HTTP Host must exactly match the configured address; `localhost` is deliberately not interchangeable. The default API bind is loopback-only; an exact Headscale IPv4 bind is also supported (see below). No ESP32, GuitaRNG sender, audio device, GPU, Python bot or external service is required to start or generate bytes.

From the dashboard you can rerun the KATs, fire the self-attack suite (one attack goes through the live ingest path), and watch the independence monitor.

## Repository layout

```
src/        the aoi-harvest daemon (Rust)
firmware/   Aoi-ChaosField 2, Embassy/Rust firmware for a classic ESP32 (see firmware/README.md)
tools/      anchor_ledger.py, bot.py, external_audit.py, echoing_decay.py, radio_smoke.py
README.md  THREAT_MODEL.md  LICENSE  aoi.example.toml  dashboard.html  Cargo.toml  Cargo.lock
```

`main.rs`: startup / CLI; `config.rs`: config validation; `health.rs`: diagnostics; `entropy.rs`: pool and provenance; `ingest.rs`: local/UDP/USB-serial/radio sources and movement windows; `host.rs`: PCM2902 audio, eth0, and NVMe collectors; `pqc.rs`: Tri-PQC key mint/sign/vault and persistent ledger key; `ledger.rs`: heightened guitar state and hash-chained ML-DSA-87 semi-ledger; `server.rs`: HTTP control; `chaosfield.rs`: Aoi-ChaosField serial line types and dashboard history; `kat.rs`: known-answer tests; `attack.rs`: self-attack suite; `independence.rs`: pairwise source independence monitor. `dashboard.html` is embedded in the binary.

Use the included Cargo.lock with `--locked`; it fixes the dependency versions actually tested.

## Sources and conditioning

| Source | Default | Treatment |
|---|---|---|
| OS CSPRNG | Required | Initial pool seed, periodic samples, and fresh 64 bytes before **every** output |
| Scheduler timing | Enabled | Observed sleep duration; supplemental, no credited entropy |
| GuitaRNG | UDP 5156–5160 | Five named raw-byte inputs; startup/stream diagnostics; untrusted supplemental bytes |
| ESP32 | Optional USB serial (`esp32_serial`) | HMAC-SHA3-256 authenticated JSON over USB serial; inactive until key & serial device are configured |
| Wi-Fi RSSI | Disabled | Connected-AP signal from Linux `iw`; nonzero per-AP changes only |
| Bluetooth RSSI | Disabled | Linux BlueZ discovery RSSI events; nonzero per-device changes only |

Ports **5005–5009 remain available for Python bot ping traffic**. The config rejects accidental use of those ports. Inputs and ports are configurable; UDP binding failures appear in source status without taking down the OS-backed engine.

SHA3-512 mixes framed source names, lengths, a counter, input bytes and private pool state. Output is domain-separated and rekeys the state. The PQC key seeds and ephemeral encapsulation coins come from this conditioned output, so accepted supplemental bytes influence them. The browser's random output uses a separate purpose label. Seeds and key material are never shown in telemetry.

Every output requires fresh OS randomness; failure blocks output rather than silently using supplemental data alone. The engine credits entropy only for sources configured in `[credit]` from an SP 800-90B assessment (see below), and does not claim independence between sources, inject kernel entropy, or claim NIST certification. A 64-byte output is not a claim of 512 bits of entropy/security. No unmeasured audio, GPU, thermal or RDSEED source is represented as active.

### Physical entropy credit

Set `audio_h_per_byte` in `[credit]` (see `aoi.example.toml`) to the assessed H of your own device, rounded down. Aoi then derives the SP 800-90B Section 4.4 cutoffs from it at `alpha_bits` (RCT: C = 1 + ceil(-log2(alpha) / H); APT over W = 512: C = 1 + CRITBINOM(512, 2^-H, 1 - alpha)). At H = 2.0 and alpha = 2^-30 that is RCT 16 and APT 190. While the source passes, each accepted byte earns min(assessed H, live MCV of its last 8192-byte window) bits; a quarantined source earns 0 and its effective H drops to 0. Credit is tracked per source, reported in `/api/status` under `pool.physical_credit`, and written into each mint's signed birth certificate. It is recorded, not yet used to gate output: the OS CSPRNG floor still applies to every derivation.

### Input diagnostics (uncredited sources)

Byte-symbol repetition limit: 32 equal consecutive bytes. Proportion limit: more than 64 occurrences of any byte in a 512-byte window. The checks retain state across datagrams; a failure quarantines the source (0 bytes admitted). It recovers by the authenticated reset action or, by default, automatically after `[health] auto_reset_seconds` (30 s; `0` = manual only). SP 800-90B credited sources recover automatically only with `auto_reset_credited = true`. The initial 1024 bytes warm up the checker; bytes that pass the checks during warmup are mixed into the pool but earn 0 credited bits until warmup completes. A source whose UDP bind or receive fails (for example, the tailnet address is not up yet at boot) retries with backoff instead of stopping. These are conservative **diagnostics**, not calibrated SP 800-90B RCT/APT thresholds or an entropy estimate. Passing deterministic patterns can still pass them. UDP inputs are capped at 100 packets/second each and 32–4096 payload bytes. Last-seen age over five seconds is shown as stale. A reset restarts health warmup and preserves cumulative counters.

### Host inputs

Alongside the OS CSPRNG, scheduler timing, Wi-Fi RSSI, Bluetooth discovery RSSI, GuitaRNG UDP and optional ESP32, Aoi registers three host sources. They never replace the mandatory OS RNG and receive no entropy credit.

| Source | Input | Behavior |
|---|---|---|
| audio | ALSA capture from USB ID `08bb:2902` (Texas Instruments PCM2902) | Finds card number each time, captures one second of 48 kHz stereo 16-bit PCM into memory every ~4 seconds, skips the first 4096 frames (~85 ms device-open settling), keeps the left-channel (ch0) low byte of the next 2048 contiguous frames, skips quiet/steady input, applies SP 800-90B RCT/APT health tests (calibrated when `[credit] audio_h_per_byte` is set) before mixing; stores no audio and does not stream it to the browser. |
| ethernet | `eth0` `/sys/class/net/.../statistics/` RX/TX bytes and packet counters | Reports RX/TX B/s and packets/s. Mixes changes as predictable, uncredited telemetry; idle periods do not get mixed. |
| nvme | `/sys/block/nvme0n1/stat` | Reports read/write B/s and I/O operations/s. Mixes counter changes as predictable, uncredited telemetry; no extra disk I/O is generated. |

The `[host]` configuration is optional. Defaults match the reference Raspberry Pi 5 host, so a config without it still loads. To configure or disable:

```toml
[host]
audio_enabled = true
network_interface = "eth0"
disk_device = "nvme0n1"
interval_ms = 2000
```

Setting `audio_enabled = false` disables capture. `arecord` from `alsa-utils` must be installed; run `arecord -l` to check whether the PCM2902 exposes a **capture** device. Run `cat /proc/asound/card*/usbid` to inspect its USB ID. The process user must have access to the capture device. If another process holds it exclusively, Aoi reports unavailable and retries. A USB enumeration from `lsusb` alone does not confirm that a microphone is plugged into the codec input or producing changing samples. Whether the external signal is a mic or line input depends on the physical adapter and wiring. A Pi 5 GPIO pin is digital; add an external ADC or use this USB codec for analog capture.

## Integrity tooling

**Known-answer tests** (`aoi-harvest kat`, `GET/POST /api/kat`): see [Verify it yourself](#verify-it-yourself). They also run once at daemon startup.

**Self-attack suite** (`GET/POST /api/self-attack`): the first attack injects a stuck-sensor payload into a registered `attack-canary` source through the live `Engine::ingest()` path, so the running daemon's health gate visibly quarantines it with 0 bytes admitted to the pool. The remaining rows are isolated defense unit checks: biased stream, cross-packet run smuggling, ESP32 replay and forged HMAC, ledger payload tamper, and rogue signer substitution.

**Independence monitor** (`GET /api/independence`): pairwise Pearson r and binned mutual information between raw byte streams (os, audio, esp32, guitar-*), aligned by one-second timestamp bucket, with a 200-trial permutation test so finite-sample bias is not reported as coupling. Zero-padded counters (timing, ethernet, nvme) are excluded. Credit later assumes independence between sources; this measures it instead of assuming it.

**External audit** (`tools/external_audit.py`, `GET /api/external-audit`): pulls conditioned output in one request from `GET /api/audit-stream?bytes=N` (multiple of 64, up to 16 MiB, own purpose label, does not touch pool statistics) and runs `ent`, `rngtest` (FIPS 140-2) and a dieharder subset that is flagged invalid if the file rewinds. These check the output pipeline for bugs, not input entropy. It also captures one continuous channel of raw PCM2902 audio and runs NIST's SP 800-90B reference tool (`ea_non_iid -i -a -v`, initial estimate only; restart test not included).
**Offline ledger verification** (`aoi-harvest verify-ledger <guitar-ledger.jsonl> [expected-fingerprint]`): checks a ledger file from genesis: sequence numbers, `prev_hash` links, SHA3-512 entry hashes, one consistent signer key, every ML-DSA-87 signature, and optionally a pinned key fingerprint. Exits nonzero on the first failure.

**Ledger anchoring** (`tools/anchor_ledger.py`): reads the verified chain head (from the API, or from a file through `verify-ledger`) and appends a checkpoint to an append-only log, refusing rewinds, same-sequence equivocation and signer key changes. `--git-repo DIR --git-push` commits the log to a separate git repository; `--ots` stamps it with OpenTimestamps if the `ots` CLI is installed. Checkpoints only protect against tampering once they leave the host; see [Known limitations](#known-limitations).

**Birth certificate** (`GET /api/birth-certificate`): returns the newest completed vault's signed birth certificate, whether its bundle signatures verify, and the ledger entry that sealed it.

## Pool statistics and bot access

<details><summary>Show pool statistics details</summary>

The dashboard opens with an Entropy pool panel. Aoi counts, per source, the bytes it actually mixed into the SHA3-512 pool, in non-overlapping 8192-byte windows, and reports Shannon, MCV (plug-in min-entropy) and chi-square for each window. Only counts are kept, never the bytes.

| Figure | What it measures |
|---|---|
| All pool inputs | Every byte mixed in, including zero-padded counters and timing integers, so it reads low by construction |
| Byte-stream sources | Only the health-tested raw streams: audio, GuitaRNG, ESP32 |
| Aoi output self-test | Aoi samples its own output every 2 s (domain `aoi/selftest/v1`, never served, not counted in output requests). SHA3 output looks uniform even with zero input entropy, so this catches bugs, not entropy |
| Ideal band | What 8192 bytes of perfect uniform data measure: MCV 7.17 to 7.51 (mean 7.38), Shannon 7.972 to 7.982, chi-square 204 to 312. Plug-in estimates read below 8 at this size |

Credited entropy: the OS CSPRNG floor, plus SP 800-90B assessed physical credit for sources configured in `[credit]`; all other supplemental inputs are credited 0 bits.

For bots and scripts there are three ways to read the same numbers:

- `GET /api/status` includes a `pool` block and per-source `input_stats`.
- `GET /api/pool` adds per-source windows and one hour of history at 10 s steps. Both need the bearer token, for example `python3 tools/bot.py pool` with `AOI_API_TOKEN` set to the pairing token.
- Optional file, no token needed: add a root-level line such as `status_json = "/home/YOUR_USER/aoi-harvest/aoi-status.json"` to `aoi.toml` before `[radio]`. Aoi rewrites it every 10 s (written to a temporary file, then renamed, so a reader never sees half a file) with mode 0640. It holds the same JSON as `/api/status` plus `written_at`, and never pool bytes or keys.

</details>

## Bot API

<details><summary>Show the full API reference</summary>

Bots use `Authorization: Bearer <token>`; paired browsers use their session cookie. No CORS headers are enabled. The exact Host and Origin checks reject cross-origin browser control. Keep browser pages and API callers on the configured exact URL.

| Method | Route | Body / result |
|---|---|---|
| POST | `/api/pair` | bearer token + exact Origin → persistent browser cookie |
| POST | `/api/logout` | authenticated request → deletes this browser cookie |
| GET | `/api/status` | source metrics, readiness, counters |
| GET | `/api/pool` | per-source windows and 1 h pool history |
| GET | `/api/chaosfield` | ChaosField ESP32 telemetry and 30 m graphs |
| GET | `/api/ledger` | persistent ML-DSA-87 signed guitar semi-ledger and chain verification status |
| GET / POST | `/api/kat` | last / fresh known-answer test report |
| GET / POST | `/api/self-attack` | last / fresh self-attack report |
| GET | `/api/independence` | pairwise source independence report |
| GET | `/api/external-audit` | last `external-audit.json` written by `tools/external_audit.py` |
| GET | `/api/birth-certificate` | newest vault's signed birth certificate, signature check and sealing ledger entry |
| GET | `/api/audit-stream?bytes=N` | raw conditioned bytes for external test suites |
| POST | `/api/random` | `{}` → 64 bytes as hex |
| POST | `/api/mint` | `{}` → Category-5 Tri-PQC public record and saved vault; 2-second cooldown |
| POST | `/api/crystallize` | `{}` → Category-5 Tri-PQC vault + signed semi-ledger entry; 2-second cooldown; 400 when minting is disabled (no `export_dir` or passphrase under 16 characters) |
| POST | `/api/reset` | `{"source":"guitar-1"}` → reset source diagnostics |

```sh
export AOI_API_TOKEN='<your token>'
python3 tools/bot.py status
python3 tools/bot.py pool
python3 tools/bot.py ledger
python3 tools/bot.py random
python3 tools/bot.py mint
python3 tools/bot.py crystallize
python3 tools/bot.py reset guitar-1
```

Configuration is read at startup. Minting runs synchronously in the small HTTP service; source collection continues in its own threads. This is a workstation/tailnet service, not a hardened multi-tenant network server. A slow local authenticated client can delay other control requests. Process memory and passphrases in the launch environment remain within the host's trust boundary. Protect the host, backups and passphrase independently.

`tools/echoing_decay.py` is a discord.py plugin for an existing bot (call `register(bot, owner_check)` and `start(bot)`), not a standalone program. It reads the status and audit JSON files and the local API. Set `CHANNEL_ECHOING_DECAY` and `AOI_LEDGER_FP` in its environment.

</details>

## PQC minting

### Enable PQC minting

1. Create a private directory on your encrypted disk.
2. Set `export_dir` in `aoi.toml` to that existing directory.
3. Set `AOI_VAULT_PASSPHRASE` to a strong passphrase (at least 16 characters).
4. Restart Aoi; press **Crystallize ML-KEM-1024 + ML-DSA-87 + SLH-DSA-256f**, or call the bot API.

Each mint creates a unique directory containing:

- `public.json`: exact signed metadata string (`aoi-public-v2`), ML-DSA-87 and SLH-DSA-SHAKE-256f public keys and detached signatures. Signed metadata includes ML-KEM-1024 public key and an encapsulation self-test ciphertext, plus the source snapshot.
- `secret.aoi-vault`: encrypted `AOIVLT02` 192-byte seed payload (32 B ML-DSA-87 + 64 B ML-KEM-1024 + 96 B SLH-DSA-SHAKE-256f; legacy `AOIVLT01` used 96 bytes) that reconstructs all three private keys.
- `COMPLETE`: written last. Treat directories without it as incomplete after a crash.

Private files use mode 0600 and the mint directory 0700 on Unix. Windows users must manage directory ACLs. Nothing writes plaintext private keys to disk or sends them over HTTP. Minting performs a KEM encapsulate/decapsulate roundtrip and DSA sign/verify check before exporting. The shared secret is discarded, not published. These are real RustCrypto algorithms, not placeholders.

```sh
./target/release/aoi-harvest verify /path/to/mint/public.json
AOI_VAULT_PASSPHRASE=... ./target/release/aoi-harvest check-vault /path/to/mint/public.json /path/to/mint/secret.aoi-vault
```

Verification establishes internal signature consistency; a self-signed bundle does not establish a trusted external identity. Pin the expected signer fingerprint in the consuming application when identity matters.

### Vault format (`AOIVLT02`) and recovery

New crystallizations (`POST /api/crystallize` or `POST /api/mint`) produce **NIST Category 5 Tri-PQC** bundles (`aoi-public-v2`) dual-signed by **ML-DSA-87** (FIPS 204) and **SLH-DSA-SHAKE-256f** (FIPS 205, context `aoi/pqc/v2`), paired with **ML-KEM-1024** (FIPS 203).

`secret.aoi-vault` (`AOIVLT02`, **244 bytes** total):
- `[0..8]`: ASCII magic `AOIVLT02` (legacy `AOIVLT01`, 148 bytes, remains supported by `verify` and `check-vault`)
- `[8..24]`: 16-byte Argon2id salt (default parameters)
- `[24..36]`: 12-byte AES-256-GCM nonce
- `[36..244]`: 192-byte encrypted seed + 16-byte GCM tag, with AAD = `SHA3-512(public.json)`
  - Seed `[0..32]`: ML-DSA-87 seed
  - Seed `[32..64]`: ML-KEM-1024 `d`
  - Seed `[64..96]`: ML-KEM-1024 `z`
  - Seed `[96..192]`: SLH-DSA-SHAKE-256f keygen seed (`SK.seed || SK.prf || PK.seed`)

Derive a 32-byte AES key with Argon2id v0x13, memory 19456 KiB, iterations 2, parallelism 1 (RustCrypto Argon2 defaults). AEAD associated data is SHA3-512 of the **exact bytes** of `public.json`, including whitespace. Preserve that file unchanged beside the vault. `SigningKey::<MlDsa87>::from_seed`, `MlKem1024::generate_deterministic`, and `slh_dsa_shake_256f::KG::try_keygen_with_rng` restore all three keys. `check-vault` verifies decryption and rederivation without exporting secrets.

## Persistent ML-DSA-87 guitar semi-ledger

- Configured via `guitar_ledger = "/home/YOUR_USER/aoi-harvest/guitar-ledger.jsonl"` in `aoi.toml`.
- Signed by a persistent long-lived ML-DSA-87 key stored at `~/.config/aoi-harvest/ledger-key` (mode `0600`, `O_NOFOLLOW`, 32-byte hex seed). Its fingerprint (`SHA3-512(pk)[..16]`) is displayed in `/api/ledger`, `aoi-status.json`, and the dashboard; active cryptographic pinning in `echoing_decay.py` requires `AOI_LEDGER_FP=<fingerprint>` in the bot's environment (which alerts `KEY PIN MISMATCH` if the key ever changes). Keep an offline backup of `ledger-key`.
- Each entry binds `signer_public_hex` inside the signed canonical payload and hashes `payload || "\n" || signature_hex` into `entry_hash` (`prev_hash` of the next entry). On startup, `GuitarLedger::load()` re-verifies the entire chain from genesis `#1`.
- Ledger entries record raw health-tested byte-stream stats (`inputs_stream`), never SHA3 self-test output.
- Active `guitar-1..5` UDP inputs place the pool into `heightened` mode, sealing ledger entries during play and auto-minting at most 1 Tri-PQC vault per 10-minute cooldown.
- Endpoints: `GET /api/ledger` and `POST /api/crystallize` (also available via `python3 tools/bot.py ledger` and `python3 tools/bot.py crystallize`).

## Browser pairing and tailnet access

<details><summary>Show pairing and tailnet setup</summary>

### Persistent browser pairing

Aoi remembers the browser using a **90-day HttpOnly, SameSite=Strict cookie**. Refreshing, reopening the same browser profile, or restarting Aoi does not require another token entry. A new phone, another browser profile, private browsing, deleted cookies, expiry, secret rotation, or a different dashboard IP/port requires pairing again. The login is independent of an SSH session: the browser proves possession of a pairing token, not your SSH identity.

Without `AOI_API_TOKEN`, Unix builds create a 32-random-byte token (hex encoded) in `~/.config/aoi-harvest/api-token`, owned by the user running Aoi, mode **0600**, inside a **0700** directory. The same file is loaded after restart. Insecure permissions, wrong ownership, symlinks and hard links are rejected. The home and `.config` directories must belong to that user and not be writable by group/others. Run the service consistently under the same Unix user; avoid running it with `sudo` just to work around a radio permission problem.

If you explicitly set `AOI_API_TOKEN`, its value takes precedence and must remain stable across restarts. It must contain 32–512 printable ASCII characters without spaces; use a cryptographically random value. Changing/removing that environment setting switches the secret and invalidates old sessions. Non-Unix builds require a stable `AOI_API_TOKEN`.

Retrieve the pairing token locally, only when needed:

```sh
./target/release/aoi-harvest pairing-token
```

The command must use the same account and environment as the running service. A token set only in a systemd unit is not automatically present in your SSH shell. The server no longer writes tokens to startup logs. The token is sent only for the pairing request and is never stored in localStorage or in a JavaScript global. Subsequent browser API requests use the HttpOnly cookie. Bots can continue sending `Authorization: Bearer <token>`.

Sessions are signed with HMAC-SHA3-256, bound to the exact configured HTTP origin, and have a fixed maximum age of 90 days (refreshing the page does not extend it). Pairing and cookie-authenticated state-changing requests require that exact Origin; Host checks remain enforced. Cookies have no Domain attribute and use `/api/` as their path. The cookie name includes the port, although cookies themselves are **not port-isolated** by browsers: host other services on that IP only if you trust them. Because this dashboard uses plain HTTP within Headscale, the cookie cannot carry the HTTPS-only `Secure` flag. Keep it on the intended trusted tailnet and do not expose it publicly.

**Log out this browser** removes its cookie. Stateless sessions do not maintain a server-side per-device revocation list: a copied cookie remains usable until expiry or global secret rotation. To revoke all sessions when using the generated file, stop Aoi, remove `~/.config/aoi-harvest/api-token`, and start Aoi again as the same user; it generates a new token. Update bot credentials and pair browsers again. When `AOI_API_TOKEN` is set, rotate that environment value and restart instead. Keep system time correct; sessions issued in the future or already expired are rejected.

### Direct Windows browser access over Headscale

Bind the HTTP setting to the **Pi's exact IPv4 address** reported by `tailscale ip -4`, e.g. `http = "100.100.10.20:8787"`. The address must be assigned to this host. Aoi permits loopback or IPv4 in `100.64.0.0/10` only; wildcard, LAN, public and non-loopback IPv6 addresses are rejected. The explicit IP in config opts into tailnet access; no SSH tunnel is required. `0.0.0.0` is intentionally not an allowed substitute.

Start Aoi with the updated config and browse on your Windows Headscale peer to `http://<Pi-Headscale-IP>:8787/` (or your configured port). Use that exact numeric IP and port, since the existing Host and Origin checks deliberately reject other names/aliases. Pair each browser once using the local pairing token. API routes require either a valid browser session or a bearer token; the initial static HTML page contains no token. Keep the existing API token/passphrase environment settings when restarting the service.

The Windows peer must be connected to the same Headscale network, and your tailnet ACLs and Pi firewall must permit that peer to the configured TCP port. The application is HTTP inside the encrypted tailnet connection; do not forward the dashboard through a public proxy or router. Restrict tailnet access to the intended peer(s). Binding a CGNAT-range address alone is not identity authentication; the actual Headscale interface, ACLs and bearer token provide the intended access boundary.

</details>

## ESP32: Aoi-ChaosField

The firmware lives in [`firmware/`](firmware/README.md): Embassy/Rust for a classic ESP32 NodeMCU-32S with guitar and bass pickups, a TRNG and passive Wi-Fi/BLE listeners. It sends conditioned SHA3-512 frames over USB serial only and never transmits on the radios.

### USB serial setup

ESP32 packets are read **only** from a locally attached USB serial device. `esp32_port` in older `aoi.toml` files remains parseable but is ignored; no ESP32 UDP socket is opened. Existing Aoi functions continue without ESP32 hardware, serial config or firmware.

Use `ls -l /dev/serial/by-id/` and `ls /dev/ttyACM* /dev/ttyUSB*` to identify the board's serial port. Prefer the persistent by-id path. Add **one** root-level `esp32_serial` line to the existing `aoi.toml`, before `[radio]` or `[host]`, for example:

```toml
esp32_serial = "/dev/serial/by-id/usb-Espressif_...-if00"
```

Set `AOI_ESP32_KEY` in the Aoi service environment to 64 hex characters (32 bytes). Provide the matching bytes to firmware securely (the firmware reads the same variable at build time). The Aoi user needs serial device access; on Raspberry Pi OS this commonly means membership in `dialout` (`id -nG aoi`), followed by a fresh login/service restart after adding the user. Only one process should open the serial device. Aoi sets 115200, raw, no echo, no hang-up-on-close directly on the open tty (termios, no external `stty`); USB CDC may ignore the baud value, but a UART bridge such as the NodeMCU's CP2102 does not.

### Serial line types

Aoi-ChaosField shares one USB serial stream between several line types. Aoi sorts them by prefix:

| Line | What it is | What Aoi does |
|---|---|---|
| `AOI {...}` | HMAC-authenticated conditioned frame, 2 per second | Strips `AOI `, then the contract below applies unchanged (9000-byte cap, HMAC, replay, health, 100 frames/s) |
| `{...}` | Bare frame from the 0.5.0 contract | Same as above |
| `CF {"body":{...},"crc32":"..."}` | Status JSON, about every 5 s, about 12 KB | CRC32 over the exact body bytes, then stored for the dashboard and `/api/chaosfield` |
| `# ...` | Human summary, boot and FATAL lines | Latest of each kept for the dashboard |
| anything else | ROM bootloader text, reset noise | Counted as ignored, never as a rejection |

The serial line cap is 32 KiB so status lines fit; frames still must stay under 9000 bytes. CF and `#` lines are CRC-checked but unauthenticated diagnostics: they never enter the pool and never change source health. Only the `esp32` row's accepted and rejected counts reflect authenticated frames. The dashboard keeps the last 30 minutes of Chaos Field graphs in memory while Aoi runs. Aoi must be the only program holding the port, so close `espflash monitor` or picocom before starting Aoi.

### Frame contract

Aoi runs normally without hardware or firmware. `esp32` stays unconfigured until `esp32_serial` is set and `AOI_ESP32_KEY` contains a **32-byte key represented as 64 hex characters**. A missing or unplugged device reports unavailable, and the collector reconnects. No synthetic ESP32 data is generated by the application.

For each sample the firmware emits **one UTF-8 JSON object followed by LF** over USB serial. CRLF is accepted. Frame length is capped at 9000 bytes; one frame contains 32–4096 raw sample bytes as hex. Aoi retries after unplugging, rejects malformed/replayed frames, and never sends these frames over UDP.

```json
{"version":1,"seq":42,"data_hex":"<32..4096 bytes as hex>","mac_hex":"<32-byte HMAC as hex>"}
```

MAC algorithm: **HMAC-SHA3-256**, key decoded from `AOI_ESP32_KEY`.
Authenticated bytes, in exact order:

1. ASCII `aoi/esp32/v1` (no trailing NUL).
2. Sequence number as unsigned 64-bit **big-endian**.
3. Raw sample bytes decoded from `data_hex`.

Only version 1 is accepted. Sequence numbers must strictly increase for the running reader, including after USB reconnect; health reset does **not** reset sequence tracking. Aoi-ChaosField uses `seq = boot_counter << 32 | frame_index`, with the boot counter persisted in flash, so a reset device never reuses a number. After `espflash erase-flash` the boot counter restarts at 1: restart Aoi so its replay tracking resets too. Anti-replay state is in memory and resets on Aoi restart; rotate the pairing key when resetting that trust boundary. HMAC authenticates possession of a key, not physical entropy quality. This contract supports one logical device stream per reader.

A Python reference encoder is included in `tools/bot.py` for firmware integration. Use raw physical samples if available and describe any upstream conditioning truthfully. Do not label a PRNG stream as raw hardware entropy.

## GuitaRNG wire contract

<details><summary>Show the GuitaRNG wire contract</summary>

One UDP datagram contains **32–4096 raw bytes**, with no header or JSON. The configured receiving port selects the source label. This intentionally small interface requires a sender adapter if your existing GuitaRNG sends another encoding. It does not assume compatibility with an unseen payload format. Bind `udp_ip` to the receiver's LAN address to receive remote traffic, and restrict the unencrypted, unauthenticated GuitaRNG ports to trusted senders with your firewall. Source labels identify receiver ports, not authenticated hardware identities.

### UDP receiver coexistence

Only one listener should own each GuitaRNG receiving port. If your existing Python collector owns UDP 5056–5060, Aoi's bind errors are expected. Keep Python on those ports and configure Aoi's `guitar_ports = [5156, 5157, 5158, 5159, 5160]` with `udp_ip = "127.0.0.1"` on the same machine. Then adapt the existing Python receiver to forward a copy of each decoded raw entropy sample to the corresponding local port (5056→5156, etc.). Inspect the sender/receiver's framing first; Aoi expects raw 32–4096-byte samples, not an arbitrary JSON envelope. Changing Aoi's ports alone does not create forwarding and will leave it waiting.

Do not use SO_REUSEPORT to try to duplicate UDP delivery: load-sharing sockets are not a broadcast/fanout mechanism.

</details>

## Wi-Fi / Bluetooth RSSI and possible movement

<details><summary>Show radio collector details</summary>

These collectors are optional, Linux-only, and independent of ESP32 firmware. Install the Linux distribution's `iw` and BlueZ (`bluetoothctl`) tools. On Debian/Raspberry Pi OS, the package names are `iw` and `bluez`. Aoi does not invoke `sudo`, pair devices, make the adapter discoverable, change your connection, or automatically power/unblock a radio.

Find your Wi-Fi interface with `iw dev`, then configure **one** `[radio]` section:

```toml
[radio]
wifi_interface = "wlan0" # replace with your actual interface
bluetooth_enabled = true
interval_ms = 2000
bluetooth_scan_seconds = 5
stale_seconds = 20
window_samples = 12
min_samples = 4
delta_db = 6.0
stddev_db = 3.0
```

Restart `aoi-harvest`. The default configuration leaves both collectors disabled. Configs without `[radio]` still load. The service continues working if tools, privileges or hardware are missing, and the radio row shows the problem. On other platforms the rows show unsupported platform when enabled.

**Wi-Fi:** queries `iw dev <interface> link` every two seconds by default, with a three-second command timeout. It observes the connected AP only. It does not actively scan other APs, use monitor mode, or read channel-state information (CSI). With a stationary Pi and one fixed AP this is a weak movement heuristic, not general room occupancy or person detection. An unchanged driver-cached RSSI is not counted as new entropy. Roaming to another BSSID starts a separate window rather than mistaking the new AP's signal level for motion.

**Bluetooth:** runs `bluetoothctl --timeout 5 scan on` against the default adapter, then waits the configured interval (default scan cycle approximately seven seconds). This is real discovery and consumes radio airtime; keep it disabled when that is inappropriate. It doesn't advertise, pair or connect to detected devices. New BlueZ RSSI events are collected; one final reading per transmitter per scan is used, preventing a burst of repeated events from instantly completing warmup. A silent device/unchanged event stream yields **no fresh sample**, not a fabricated stable reading. BlueZ can apply RSSI event thresholds, and Bluetooth privacy addresses can rotate, so observations are uneven and baselines may restart.

**Movement indicator:** each transmitter has its own bounded 12-observation history, minimum four observations. The default flag requires at least **two changes of 6 dB or more among the last three steps**, plus **3 dB standard deviation** over that transmitter's window. The dashboard calls that **possible movement / RF variation**. It shows the RSSI, last change, standard deviation, sample count and age for the strongest eligible transmitter window. Different transmitters are never subtracted from each other. With default timing, Wi-Fi warmup takes roughly 6–8 seconds and Bluetooth roughly 21–28 seconds if a fresh RSSI event appears every scan. A single level jump alone does not trigger the movement flag.

Warmup and stale readings suppress the assessment. A transmitter absent for more than `stale_seconds` starts a fresh baseline; at most 64 transmitter histories are retained per radio. Missing commands, permission failures, and command timeouts are visible, never blocking the OS-backed output service. Command stdout is capped at 64 KiB and each command has a hard process deadline (Bluetooth scan duration plus two seconds). If a Bluetooth scan reaches that deadline after emitting valid RSSI and no explicit BlueZ error, Aoi retains those samples and displays a hard-deadline warning. Empty/invalid output, explicit command errors and Wi-Fi timeouts still fail. This prevents loss of valid observations; it does not resolve a stuck adapter or invent readings. Device names, addresses and SSIDs are not published in telemetry or sent into the pool. The addresses exist briefly in worker memory only to keep histories separate.

RSSI is low-resolution, externally influenceable **supplemental telemetry**, with zero credited entropy. Only **nonzero differences** between valid readings of the same transmitter enter SHA3-512; unchanged RSSI and first observations don't add bytes. Radio accepted-byte counters count the two encoded delta bytes per change, not entropy bits. Radio validation is a numeric sanity range (-127..0 dBm), identity matching, warmup and freshness; the byte-stream repetition/proportion gates used by GuitaRNG/ESP32 are not meaningful for scalar RSSI and aren't applied to it. The radio baseline expires on silence or restart; the UDP health-reset button does not reset radio histories.

Interference, transmitter power control, antenna orientation, multipath, actual movement and hardware behavior can all alter RSSI. Conversely, movement can occur with little RSSI change. Thresholds require tuning on your installation; this release does not claim a validated movement classifier, human presence sensing, or an entropy measurement.

`python3 tools/radio_smoke.py` is a Linux fixture test against the built binary; no physical radio needed.

</details>

## Known limitations

This is a work in progress. As of 0.8.0:

- **Only one physical source is credited.** The PCM2902 audio source on the reference host is assessed with NIST's SP 800-90B reference tools. The ESP32, GuitaRNG, RF, timing, ethernet and NVMe sources are mixed in but credited 0 bits.
- **Credit is recorded, not enforced.** Credited bits are tracked and written into each birth certificate, but minting does not yet require a minimum (for example 1024 credited bits per SHA3-512 block). The OS CSPRNG floor applies to every output regardless.
- **Ledger anchoring is partial.** `anchor_ledger.py` compares the new head only with the last checkpoint. Someone holding `ledger-key` could rewrite history and extend past the anchored head without detection. Checkpoints written only to the local default log protect nothing against a host compromise; use `--git-push` or `--ots`. Repeated `--ots` runs on the same log file may not re-stamp.
- **`/api/birth-certificate` rescans the vault directory** on every call (the dashboard calls it every 15 seconds), which will slow the single-threaded HTTP service once there are many vaults.
- **Not externally reviewed.** The KATs, self-attack suite and audit tools are the author's own checks, not a third-party audit.

## Roadmap

1. **Done for audio:** SP 800-90B linked credit (`ea_non_iid` + `ea_restart`, Section 4.4 RCT/APT from H, credit = min(assessed, live)). **Next:** the same for the ESP32 and GuitaRNG sources from raw, unconditioned dumps (dumped samples never feed output).
2. **Done:** the entropy birth certificate. Each minted `public.json` carries, inside its ML-DSA-87 and SLH-DSA signatures, the credited sources at mint time, their assessed and effective H, credited bits since the last mint, health state, ledger head and KAT status. **Next:** require at least 1024 credited bits per SHA3-512 block before a mint, instead of only recording them.
3. **Started:** external ledger anchoring (`tools/anchor_ledger.py`). **Next:** verify that the last anchored entry is still in the current chain, and anchor off-host by default.
4. **Algorithm diversity for key establishment.** Key exchange is currently ML-KEM only. **Next:** a hybrid KEM (X25519 + ML-KEM-1024), then HQC once its FIPS is final and an unstructured-lattice option such as FrodoKEM; FN-DSA signatures once FIPS 206 is final.

## References

API references checked during implementation:

- https://docs.rs/ml-dsa/0.1.1/ml_dsa/struct.SigningKey.html
- https://docs.rs/ml-kem/0.2.3/ml_kem/trait.KemCore.html
- https://github.com/RustCrypto/signatures/tree/master/ml-dsa
- https://github.com/RustCrypto/KEMs/tree/master/ml-kem
- https://github.com/usnistgov/ACVP-Server (ML-KEM, ML-DSA and SLH-DSA keyGen vectors used by `kat`)
- https://github.com/usnistgov/SP800-90B_EntropyAssessment

Radio interface references:

- https://wireless.docs.kernel.org/en/latest/en/users/documentation/iw.html
- https://manpages.debian.org/trixie/bluez/bluetoothctl.1.en.html
- https://bluez.readthedocs.io/en/latest/device-api/
- https://bluez.readthedocs.io/en/latest/adapter-api/

## License

Apache License 2.0. See [LICENSE](LICENSE).
