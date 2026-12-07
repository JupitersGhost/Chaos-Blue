# -*- coding: utf-8 -*-
"""
echoing_decay.py - Aoi Midori Echoing Decay sidecar (a discord.py plugin, not standalone:
call register(bot, owner_check) and start(bot) from your own bot).
Reads $AOI_STATUS_JSON (no pool bytes ever touch Discord)
and calls aoi-harvest's local API for /decay-ledger and /decay-crystallize.

Commands (guild):
  /decay             on-the-fly Prism Reading embed
  /decay-sources     per-source monospace table (rate, Shannon, Min-H, state)
  /decay-ledger      recent ML-DSA-87 signed guitar semi-ledger entries
  /decay-auto        on/off + interval in minutes (1-60), owner only
  /decay-crystallize force Category-5 Tri-PQC crystallization, owner only
"""

from __future__ import annotations

import asyncio
import json
import logging
import os
import random
import time
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

import aiohttp
import discord
from discord import app_commands

logger = logging.getLogger("aoi.echoing_decay")

BASE_DIR = Path(__file__).resolve().parent
STATUS_PATH = os.getenv("AOI_STATUS_JSON", "aoi-status.json")
AUDIT_PATH = os.getenv("AOI_AUDIT_JSON", "external-audit.json")
API_URL = os.getenv("AOI_API_URL", "http://127.0.0.1:8787").rstrip("/")
TOKEN_FILE = os.getenv("AOI_API_TOKEN_FILE", os.path.expanduser("~/.config/aoi-harvest/api-token"))
CHANNEL_ID = int(os.getenv("CHANNEL_ECHOING_DECAY", "0") or 0)
PINNED_LEDGER_FP = os.getenv("AOI_LEDGER_FP", "").strip().lower()
DEFAULT_INTERVAL = int(os.getenv("DECAY_DEFAULT_INTERVAL_MIN", "5") or 5)
GUITAR_COOLDOWN_S = max(5, int(os.getenv("DECAY_GUITAR_COOLDOWN_SEC", "20") or 20))
STALE_AFTER_S = 35.0
POLL_TICK_S = 5.0
MIN_INTERVAL, MAX_INTERVAL = 1, 60

TIER_STYLE = {
    "heightened": ("🎸", "HEIGHTENED", 0xC77DFF),
    "resonant": ("🕯️", "RESONANT", 0x83E4CB),
    "drifting": ("🌫️", "DRIFTING", 0xF2BB7F),
    "fractured": ("⚠️", "FRACTURED", 0xE05A7A),
    "silent": ("🌑", "SILENT", 0x5C6B7F),
}

LINES = {
    "heightened": [
        "Strings strike the dark and the prism wakes. Every overtone folds into the cipher.",
        "Outside resonance entered the glass. The pool quickens; keys crystallize from the tremor.",
        "An analog pulse crossed the threshold. Folding the chord into SHA3-512 and sealing the ledger.",
    ],
    "resonant": [
        "The lantern holds steady in the static. Every grain of noise dissolves cleanly into the prism.",
        "Quiet glass, unbroken current. The watchers blink, but the pool keeps its own counsel.",
        "Clean entropy humming beneath the floorboards. Travel by lantern, not floodlight.",
        "The prism turns without haste. Noise enters raw and leaves without a shadow.",
    ],
    "drifting": [
        "A thread slipped loose in the dark, yet the prism still turns. Listening for what wandered off.",
        "One voice thinned into mist. The baseline holds while the glass waits for its return.",
        "Static flickers at the edge of the room. Not lost - merely drifting between frequencies.",
    ],
    "fractured": [
        "A voice went flat and was sealed at the threshold. Nothing hollow crosses into the pool.",
        "Fracture sensed at the gate. The compromised stream is quarantined; the lantern stays guarded.",
        "An instrument fell out of tune. Sealed away before its echo could dull the glass.",
    ],
    "silent": [
        "The glass is quiet - no pulse from the harvest. Someone left the lantern unlit.",
        "No telemetry from the prism. Only silence where the static should be.",
    ],
}


# ---------------------------------------------------------------- helpers
def read_status() -> Optional[Dict[str, Any]]:
    try:
        st_stat = os.stat(STATUS_PATH)
        age = time.time() - st_stat.st_mtime
        with open(STATUS_PATH, "r", encoding="utf-8") as f:
            data = json.load(f)
    except (OSError, ValueError):
        return None
    if not isinstance(data, dict) or age > STALE_AFTER_S:
        return None
    return data


def read_audit() -> Optional[Dict[str, Any]]:
    try:
        with open(AUDIT_PATH, "r", encoding="utf-8") as f:
            data = json.load(f)
        return data if isinstance(data, dict) else None
    except (OSError, ValueError):
        return None


def _read_token() -> Optional[str]:
    env_tok = os.getenv("AOI_API_TOKEN", "").strip()
    if env_tok:
        return env_tok
    try:
        return Path(TOKEN_FILE).read_text(encoding="utf-8").strip()
    except OSError:
        return None


async def api_request(method: str, path: str, payload: Optional[dict] = None) -> Tuple[Optional[dict], Optional[str]]:
    token = _read_token()
    if not token:
        return None, f"API token unreadable at `{TOKEN_FILE}`"
    url = f"{API_URL}{path}"
    headers = {
        "Authorization": f"Bearer {token}",
        "Content-Type": "application/json",
        "Origin": API_URL,
    }
    try:
        timeout = aiohttp.ClientTimeout(total=45)
        async with aiohttp.ClientSession(timeout=timeout) as sess:
            if method == "GET":
                async with sess.get(url, headers=headers) as resp:
                    data = await resp.json(content_type=None)
                    if resp.status >= 400:
                        return None, data.get("error", f"HTTP {resp.status}")
                    return data, None
            else:
                async with sess.post(url, headers=headers, json=payload or {}) as resp:
                    data = await resp.json(content_type=None)
                    if resp.status >= 400:
                        return None, data.get("error", f"HTTP {resp.status}")
                    return data, None
    except Exception as e:
        return None, str(e)


def _fmt_uptime(started: Optional[int]) -> str:
    if not started:
        return "?"
    secs = max(0, int(time.time() - started))
    d, rem = divmod(secs, 86400)
    h, rem = divmod(rem, 3600)
    m, _ = divmod(rem, 60)
    if d > 0:
        return f"{d}d {h}h"
    if h > 0:
        return f"{h}h {m}m"
    return f"{m}m"


def _fmt_bytes(b: Optional[float]) -> str:
    if b is None:
        return "-"
    v = float(b)
    for unit in ("B", "KiB", "MiB", "GiB", "TiB"):
        if v < 1024 or unit == "TiB":
            return f"{int(v)} B" if unit == "B" else f"{v:.1f} {unit}"
        v /= 1024.0
    return "-"


def _in_band(val: Optional[float], band: Optional[List[float]]) -> bool:
    if val is None or not band or len(band) != 2:
        return False
    return band[0] <= val <= band[1]


def _win(w: Optional[dict]) -> Optional[dict]:
    if not isinstance(w, dict):
        return None
    return w.get("last_window") or w.get("partial_provisional")


def _ledger_trust(ledger: dict) -> Tuple[bool, str]:
    """Verify both explicit chain_verified==True and pinned AOI_LEDGER_FP if configured."""
    if not isinstance(ledger, dict) or not ledger:
        return False, "✗ missing ledger"
    if ledger.get("chain_verified") is not True:
        return False, "✗ CHAIN UNVERIFIED"
    fp = str(ledger.get("ledger_key_fingerprint") or "").strip().lower()
    if PINNED_LEDGER_FP:
        if not fp or fp != PINNED_LEDGER_FP:
            return False, "✗ KEY PIN MISMATCH"
        return True, "✓ pinned"
    return True, "✓ verified"


def classify_tier(st: Optional[Dict[str, Any]]) -> str:
    if not st:
        return "silent"
    ledger = st.get("ledger") or {}
    sources = st.get("sources") or {}
    quarantined = [k for k, v in sources.items() if k != "attack-canary" and isinstance(v, dict) and v.get("status") == "quarantined"]
    if quarantined:
        return "fractured"
    if ledger:
        ok_lg, _ = _ledger_trust(ledger)
        if not ok_lg:
            return "fractured"
    pool = st.get("pool") or {}
    ideal = pool.get("ideal_uniform") or {}
    selftest = _win(pool.get("output_selftest"))
    if selftest and selftest.get("n", 0) >= 8192:
        sh_ok = _in_band(selftest.get("shannon_bits_per_byte"), ideal.get("shannon_p1_p99"))
        if not sh_ok and (selftest.get("shannon_bits_per_byte") or 0) < 7.90:
            return "fractured"
    if ledger.get("heightened"):
        return "heightened"
    cf = st.get("chaosfield") or {}
    esp = sources.get("esp32") or {}
    aud = sources.get("audio") or {}
    if esp.get("status") in ("stale", "unavailable") or aud.get("status") in ("stale", "unavailable") or (cf.get("present") and cf.get("stale")):
        return "drifting"
    return "resonant"


# ---------------------------------------------------------------- embeds
class DecayState:
    def __init__(self) -> None:
        self.path = BASE_DIR / "echoing_decay_state.json"
        self.auto = True
        self.interval = max(MIN_INTERVAL, min(MAX_INTERVAL, DEFAULT_INTERVAL))
        self.last_post = time.monotonic()
        self.last_guitar_post = 0.0
        self.last_seen_ledger_seq = 0
        self.prev_total_bytes: Optional[int] = None
        self.prev_pool_windows: Optional[int] = None
        self.prev_ts: Optional[float] = None
        try:
            if self.path.exists():
                d = json.loads(self.path.read_text(encoding="utf-8"))
                self.auto = bool(d.get("auto", True))
                iv = int(d.get("interval_min", DEFAULT_INTERVAL))
                self.interval = max(MIN_INTERVAL, min(MAX_INTERVAL, iv))
                self.last_seen_ledger_seq = int(d.get("last_seen_ledger_seq", 0))
        except (OSError, ValueError, TypeError):
            pass

    def save(self) -> None:
        tmp = self.path.with_suffix(".json.tmp")
        try:
            tmp.write_text(json.dumps({
                "auto": self.auto,
                "interval_min": self.interval,
                "last_seen_ledger_seq": self.last_seen_ledger_seq,
            }, indent=2), encoding="utf-8")
            os.replace(tmp, self.path)
        except OSError as e:
            logger.warning(f"[echoing_decay] state save failed: {e}")


_state = DecayState()


def build_reading_embed(
    st: Optional[Dict[str, Any]],
    *,
    title_override: Optional[str] = None,
    record_delta: bool = False,
) -> discord.Embed:
    t = classify_tier(st)
    icon, label, color = TIER_STYLE[t]
    title = title_override or f"{icon} Echoing Decay · Prism Reading"
    e = discord.Embed(
        title=title,
        description=f"**{label}** · *{random.choice(LINES[t])}*",
        color=color,
        timestamp=discord.utils.utcnow(),
    )
    if not st:
        e.add_field(name="Harvest", value=f"No fresh telemetry at `{STATUS_PATH}`.", inline=False)
        e.set_footer(text="Aoi Midori")
        return e

    ver = st.get("version", "0.8.0")
    up = _fmt_uptime(st.get("started"))
    pool = st.get("pool") or {}
    ideal = pool.get("ideal_uniform") or {}
    sources = st.get("sources") or {}
    cf = st.get("chaosfield") or {}
    ledger = st.get("ledger") or {}
    rate = pool.get("rate_60s") or {}

    # 1. Output path check (SHA3-512 self-test) & Raw byte-stream stats (honestly separated)
    st_w = _win(pool.get("output_selftest"))
    raw_w = _win(pool.get("inputs_stream"))
    if st_w:
        sh = st_w.get("shannon_bits_per_byte")
        mc = st_w.get("mcv_bits_per_byte")
        ch = st_w.get("chi_square")
        pipe_ok = (
            _in_band(sh, ideal.get("shannon_p1_p99"))
            and _in_band(mc, ideal.get("mcv_p1_p99"))
            and _in_band(ch, ideal.get("chi_square_p1_p99"))
        )
        raw_str = (
            f"**Raw streams** (audio/ESP32/guitar): H `{raw_w['shannon_bits_per_byte']:.3f}` · MCV `{raw_w['mcv_bits_per_byte']:.3f}`"
            if raw_w else "**Raw streams**: filling first 8 KiB window"
        )
        pool_lines = (
            f"**Output path check** ({'ok' if pipe_ok else 'check'}): H `{sh:.3f}` · MCV `{mc:.3f}` · χ² `{ch:.1f}` *(SHA3 sanity, not input credit)*\n"
            f"{raw_str}\n"
            f"**Mixes** `{pool.get('mixes_per_s_60s', 0):.1f}/s` · **Rate** `{rate.get('all_bytes_per_s', 0):.1f} B/s` "
            f"(`{rate.get('supplemental_bytes_per_s', 0):.1f} B/s` supplemental) · **Mints** `{st.get('mints', 0)}`\n"
            + (
                "**Physical credit (90B):** `"
                + f"{int((pool.get('physical_credit') or {}).get('total_bits', 0)):,} bits` (`"
                + ", ".join(
                    "{} {:.2f}/{:.2f} b/B".format(c["name"], c["effective_h"], c["assessed_h_90b"])
                    for c in (pool.get("physical_credit") or {}).get("credited_sources") or []
                )
                + "`) + OS CSPRNG floor"
                if (pool.get("physical_credit") or {}).get("credited_sources")
                else "OS CSPRNG credited · supplemental inputs 0 bits"
            )
        )
    else:
        pool_lines = "First 8 KiB output path window still filling…"
    e.add_field(name="🌊 The Pool · SHA3-512 & Raw Streams", value=pool_lines, inline=False)

    # 2. ChaosField ESP32
    esp = sources.get("esp32") or {}
    esp_w = _win((esp.get("input_stats") or {}).get("window"))
    esp_bps = (esp.get("input_stats") or {}).get("bytes_per_s_60s", 0.0)
    if cf.get("present"):
        cf_state = f"**{cf.get('state', esp.get('status', '?'))}** (`boot {cf.get('boot', '?')}` · v{cf.get('firmware', '?')})"
        cf_metrics = (
            f"`{esp_bps:.1f} B/s` · MCV `{esp_w['mcv_bits_per_byte']:.2f}`" if esp_w
            else f"`{esp_bps:.1f} B/s` · warming"
        )
        cf_lines = f"{cf_state}\n{cf_metrics}\nframes `{cf.get('lines', {}).get('frames', 0):,}` · resets `{cf.get('resets', 0)}`"
    else:
        cf_lines = f"**{esp.get('status', 'offline')}**\n`{esp_bps:.1f} B/s` · waiting for ChaosField"
    e.add_field(name="⚡ ChaosField · ESP32", value=cf_lines, inline=True)

    # 3. Host streams
    aud = sources.get("audio") or {}
    aud_bps = (aud.get("input_stats") or {}).get("bytes_per_s_60s", 0.0)
    aud_w = _win((aud.get("input_stats") or {}).get("window"))
    eth = sources.get("ethernet") or {}
    nvme = sources.get("nvme") or {}
    host_lines = (
        f"audio **{aud.get('status', '?')}** (`{aud_bps:.0f} B/s`"
        + (f", H `{aud_w['shannon_bits_per_byte']:.2f}`)" if aud_w else ")")
        + f"\neth `{eth.get('status', '?')}` · nvme `{nvme.get('status', '?')}`"
        + f"\naccepted `{_fmt_bytes(sum(v.get('accepted_bytes', 0) for v in sources.values() if isinstance(v, dict)))}`"
    )
    e.add_field(name="🎙️ Host Streams", value=host_lines, inline=True)

    # 4. RF Horizon
    wifi_r = (sources.get("wifi") or {}).get("radio") or {}
    ble_r = (sources.get("bluetooth") or {}).get("radio") or {}
    def _rf_tag(r: dict) -> str:
        st_s = str(r.get("state", "-"))
        if "possible movement" in st_s:
            return "MOVE?"
        if "no strong" in st_s:
            return "calm"
        return st_s.split(":")[0][:10]
    rf_lines = (
        f"Wi-Fi **{_rf_tag(wifi_r)}** (`{wifi_r.get('rssi_dbm', '-')} dBm`, sd `{wifi_r.get('stddev_db', 0):.1f}`)\n"
        f"BLE **{_rf_tag(ble_r)}** (`{ble_r.get('tracked_transmitters', 0)}` tx, sd `{ble_r.get('stddev_db', 0):.1f}`)"
    )
    e.add_field(name="📡 RF Horizon", value=rf_lines, inline=True)

    # 5. Guitar heightened / Semi-Ledger
    if ledger:
        lg_mode = "**HEIGHTENED** 🎸" if ledger.get("heightened") else "baseline"
        g_list = ", ".join(ledger.get("active_guitars") or [])
        lg_text = f"Mode: {lg_mode}" + (f" (`{g_list}` · `{_fmt_bytes(ledger.get('session_bytes'))}`)" if g_list else "")
        entries = ledger.get("entries", 0)
        fp = (ledger.get("ledger_key_fingerprint") or "")[:12]
        _, chain_ok = _ledger_trust(ledger)
        if entries:
            last_id = ledger.get("last_key_id")
            lg_text += (
                f"\nLedger: `{entries}` seals ({chain_ok} · key `{fp}…`) · latest `#{ledger.get('last_seq')}` "
                f"(`{ledger.get('last_event')}`)"
                + (f" · vault `{last_id[:12]}…`" if last_id else "")
                + (f" · head `{ledger.get('last_hash')}…`" if ledger.get("last_hash") else "")
            )
        else:
            lg_text += f"\nLedger: `0` seals (pinned key `{fp}…` · awaiting guitar or `/decay-crystallize`)"
        e.add_field(name="🎸 Guitar State & ML-DSA-87 Ledger", value=lg_text, inline=False)

    # 5b. Compact External Audit summary (ent / FIPS 140-2 / dieharder / NIST SP 800-90B)
    aud_data = read_audit()
    if aud_data:
        co = aud_data.get("conditioned_output") or {}
        rng = co.get("rngtest_fips140") or {}
        dh = co.get("dieharder") or {}
        ent_d = co.get("ent") or {}
        n90 = aud_data.get("nist_90b_raw_audio") or {}
        ran_at = int(aud_data.get("ran_at") or 0)
        parts = []
        if ent_d.get("entropy_bits_per_byte") is not None:
            parts.append(f"ent `{ent_d['entropy_bits_per_byte']:.5f}` · χ² `{ent_d.get('chi_square', '-')}`")
        if rng.get("blocks"):
            parts.append(f"FIPS 140-2 `{rng['successes']}/{rng['blocks']}` (`{rng['pass_rate_pct']}%`)")
        if dh.get("tests_run"):
            parts.append(f"Dieharder `{dh['passed']}/{dh.get('valid_no_rewind', dh['tests_run'])} PASS` (`{dh.get('rewound', 0)}` rewound)")
        line1 = " · ".join(parts)
        line2 = (
            f"SP 800-90B `ea_non_iid` (raw PCM2902 ch0, initial): **`{n90['h_assessed_bits_per_byte']:.4f} bits/byte`**"
            + (f" · <t:{ran_at}:R>" if ran_at else "")
            if n90.get("h_assessed_bits_per_byte") is not None else ""
        )
        val = "\n".join(x for x in (line1, line2) if x)
        if val:
            e.add_field(name="🔬 External Audit (NIST 90B · Dieharder · FIPS)", value=val, inline=False)

    # 6. Since last reading delta
    total_bytes = sum(v.get("accepted_bytes", 0) for v in sources.values() if isinstance(v, dict))
    pool_wins = (pool.get("pool_state") or {}).get("windows_completed", 0)
    now_t = time.time()
    if _state.prev_total_bytes is not None and _state.prev_ts is not None:
        dt = max(1, int(now_t - _state.prev_ts))
        db = max(0, total_bytes - _state.prev_total_bytes)
        dw = max(0, pool_wins - (_state.prev_pool_windows or 0))
        dt_str = f"{dt // 60}m" if dt >= 60 else f"{dt}s"
        e.add_field(
            name="⏳ Since last reading",
            value=f"over {dt_str}: `+{_fmt_bytes(db)}` mixed · `+{dw:,}` pool windows",
            inline=False,
        )
    if record_delta:
        _state.prev_total_bytes = total_bytes
        _state.prev_pool_windows = pool_wins
        _state.prev_ts = now_t

    e.set_footer(text=f"Aoi Midori · aoi-harvest v{ver} · up {up} · /decay-sources")
    return e


def build_sources_embed(st: Optional[Dict[str, Any]]) -> discord.Embed:
    t = classify_tier(st)
    icon, label, color = TIER_STYLE[t]
    e = discord.Embed(
        title=f"{icon} Echoing Decay · What Aoi Hears",
        description=f"**{label}** · *Per-source 8 KiB byte-window telemetry (no raw bytes leave the prism).*",
        color=color,
        timestamp=discord.utils.utcnow(),
    )
    if not st:
        e.add_field(name="Harvest", value=f"No fresh telemetry at `{STATUS_PATH}`.", inline=False)
        return e

    sources = st.get("sources") or {}
    rows = [f"{'source':<11} {'B/s':>6} {'shan':>5} {'min-H':>5}  state", "-" * 42]
    order = sorted(
        sources.items(),
        key=lambda kv: (-(kv[1].get("input_stats") or {}).get("bytes_per_s_60s", 0.0), kv[0]),
    )
    quarantined = []
    for name, s in order:
        if not isinstance(s, dict):
            continue
        status = str(s.get("status", "?"))
        if status == "quarantined" and name != "attack-canary":
            quarantined.append(name)
        bps = (s.get("input_stats") or {}).get("bytes_per_s_60s", 0.0)
        w = _win((s.get("input_stats") or {}).get("window"))
        sh = f"{w['shannon_bits_per_byte']:.2f}" if w else "  -  "
        mh = f"{w['mcv_bits_per_byte']:.2f}" if w else "  -  "
        if name.startswith("guitar-") and bps == 0 and status == "waiting":
            continue  # collapse idle guitar ports into summary line
        rows.append(f"{name:<11} {bps:>6.1f} {sh:>5} {mh:>5}  {status}")

    idle_guitars = [k for k, v in sources.items() if k.startswith("guitar-") and v.get("status") == "waiting"]
    if idle_guitars:
        rows.append(f"{'guitar 1-5':<11} {'0.0':>6} {'-':>5} {'-':>5}  waiting ({len(idle_guitars)} ports)")

    e.add_field(name="🎶 Active & Observed Sources", value="```\n" + "\n".join(rows) + "\n```", inline=False)
    if quarantined:
        e.add_field(name="🔒 Quarantined", value=", ".join(f"`{q}`" for q in quarantined), inline=False)
    ver = st.get("version", "0.8.0")
    e.set_footer(text=f"Aoi Midori · aoi-harvest v{ver} · up {_fmt_uptime(st.get('started'))}")
    return e


def build_ledger_embed(data: Optional[Dict[str, Any]], err: Optional[str]) -> discord.Embed:
    e = discord.Embed(
        title="📜 Echoing Decay · Signed Semi-Ledger",
        color=0xC77DFF,
        timestamp=discord.utils.utcnow(),
    )
    if err or not data:
        e.description = f"*The ledger is veiled right now.* (`{err or 'no data'}`)"
        return e
    summary = data.get("summary") or {}
    entries = data.get("entries") or []
    mode = "HEIGHTENED 🎸" if summary.get("heightened") else "baseline"
    fp = (summary.get("ledger_key_fingerprint") or "-")[:16]
    _, ck = _ledger_trust(summary)
    e.description = f"Mode: **{mode}** · Seals: **{summary.get('entries', 0)}** · **{ck}**\nPinned ML-DSA-87 key: `{fp}…`"
    if not entries:
        e.add_field(name="Seals", value="No guitar or crystallization events recorded yet.", inline=False)
    else:
        lines = []
        for item in entries[:10]:
            ts = int(item.get("timestamp", 0))
            ev = item.get("event", "?")
            gsrc = ", ".join(item.get("guitar_sources") or []) or "pool"
            gb = _fmt_bytes(item.get("guitar_bytes")) if item.get("guitar_bytes") else "-"
            kid = (item.get("key_id") or "-")[:10]
            hsh = (item.get("entry_hash") or "")[:10]
            v = "✓" if item.get("verified") else "✗"
            lines.append(f"`#{item.get('seq')}` <t:{ts}:R> · **{ev}** ({gsrc}, {gb}) · key `{kid}` · `{hsh}` {v}")
        e.add_field(name="Latest Signed Seals", value="\n".join(lines)[:1020], inline=False)
    e.set_footer(text="Aoi Midori · ML-DSA-87 verified")
    return e


def build_crystallize_embed(data: Optional[Dict[str, Any]], err: Optional[str]) -> discord.Embed:
    if err or not data:
        return discord.Embed(
            title="⚠️ Crystallization Interrupted",
            description=f"*The glass refused to set.* (`{err or 'unknown error'}`)",
            color=0xE05A7A,
            timestamp=discord.utils.utcnow(),
        )
    algos = " + ".join(data.get("algorithms") or ["ML-KEM-1024", "ML-DSA-87", "SLH-DSA-SHAKE-256f"])
    e = discord.Embed(
        title="💎 Prism Crystallization · Category 5 PQC",
        description="*Entropy folded from the full SHA3-512 pool and sealed into crystalline lattice & hash vaults.*",
        color=0xC77DFF,
        timestamp=discord.utils.utcnow(),
    )
    e.add_field(name="Key ID", value=f"`{data.get('id', '-')}`", inline=True)
    e.add_field(name="Pool Mode", value=f"**{str(data.get('mode', 'baseline')).upper()}**", inline=True)
    e.add_field(name="Ledger Seal", value=f"`#{data.get('ledger_seq', '?')}` · `{(data.get('ledger_hash') or '')[:12]}…`", inline=True)
    e.add_field(
        name="Post-Quantum Suite",
        value=(
            f"**{algos}**\n"
            f"ML-DSA-87: `{'✓' if data.get('signature_verified') else '✗'}` · "
            f"SLH-DSA-256f: `{'✓' if data.get('slh_dsa_verified') else '✗'}` · "
            f"ML-KEM-1024 roundtrip: `{'✓' if data.get('kem_roundtrip_verified') else '✗'}`\n"
            f"Encrypted vault saved: `{'yes' if data.get('vault_saved') else 'no'}`"
        ),
        inline=False,
    )
    e.set_footer(text="Aoi Midori · NIST Cat-5 Tri-PQC · private keys never leave the host")
    return e


# ---------------------------------------------------------------- wiring
def build_audit_embed(data: Optional[Dict[str, Any]]) -> discord.Embed:
    e = discord.Embed(
        title="🔬 Echoing Decay · External NIST & Dieharder Audit",
        color=0x83E4CB,
        timestamp=discord.utils.utcnow(),
    )
    if not data:
        e.description = f"*No external audit recorded yet at `{AUDIT_PATH}`.*"
        return e
    ran_at = int(data.get("ran_at") or 0)
    e.description = (
        f"*Independent external tests run outside `aoi-harvest` on `{data.get('host', 'the host')}` "
        f"(<t:{ran_at}:R>, `{data.get('duration_s', '?')}s`).*"
    )
    co = data.get("conditioned_output") or {}
    if co:
        ent_d = co.get("ent") or {}
        rng = co.get("rngtest_fips140") or {}
        dh = co.get("dieharder") or {}
        e.add_field(
            name=f"🌊 Conditioned Output Pipeline ({_fmt_bytes(co.get('bytes'))} from /api/audit-stream)",
            value=(
                f"**ent:** H `{ent_d.get('entropy_bits_per_byte', '-')}` bits/B · χ² `{ent_d.get('chi_square', '-')}` · "
                f"mean `{ent_d.get('mean', '-')}` · corr `{ent_d.get('serial_correlation', '-')}`\n"
                f"**rngtest (FIPS 140-2):** `{rng.get('successes', 0)}/{rng.get('blocks', 0)}` passed "
                f"(`{rng.get('pass_rate_pct', 0)}%`) · long_run `{rng.get('long_run_fails', 0)}` · cont `{rng.get('continuous_run_fails', 0)}`\n"
                f"**dieharder:** `{dh.get('passed', 0)}` PASSED · `{dh.get('weak', 0)}` WEAK · `{dh.get('failed', 0)}` FAILED · `{dh.get('rewound', 0)}` rewound\n"
                f"*Checks SHA3-512 output framing/pipeline for bugs; does not measure raw input entropy.*"
            ),
            inline=False,
        )
        dh_rows = dh.get("results") or []
        if dh_rows:
            lines = [f"{r['name']:<20} p={r['p_value']:.4f}  {r['verdict']}" for r in dh_rows[:10] if r.get("p_value") is not None]
            if lines:
                e.add_field(name="🎲 Dieharder Breakdown", value="```\n" + "\n".join(lines) + "\n```", inline=False)
    n90 = data.get("nist_90b_raw_audio") or {}
    if n90:
        e.add_field(
            name="🧪 SP 800-90B Reference Tool `ea_non_iid` (Initial Estimate, Raw Audio)",
            value=(
                f"**Source:** {n90.get('source', 'USB PCM2902')} (`{n90.get('bytes', 0):,}` raw bytes)\n"
                f"**H_original:** `{n90.get('h_original', '-')}` bits/byte · "
                f"**H_bitstring:** `{n90.get('h_bitstring', '-')}` bits/bit\n"
                f"**Assessed min-entropy:** **`{n90.get('h_assessed_bits_per_byte', '-')} bits/byte`**\n"
                f"*Assessed with NIST's SP 800-90B reference tool (ea_non_iid on this run; 1000x1000 ea_restart passed at calibration).*"
            ),
            inline=False,
        )
    e.set_footer(text="Aoi Midori · external SP 800-90B ref tool + Dieharder + FIPS 140-2")
    return e


def register(bot: discord.Client, owner_check) -> None:
    """Register /decay* slash commands on bot.tree. Call before bot.start()."""

    @bot.tree.command(name="decay", description="Aoi's Echoing Decay prism reading of her entropy pool")
    @app_commands.guild_only()
    async def decay_cmd(inter: discord.Interaction):
        await inter.response.send_message(embed=build_reading_embed(read_status(), record_delta=False))

    @bot.tree.command(name="decay-sources", description="Per-source entropy breakdown: what Aoi hears")
    @app_commands.guild_only()
    async def decay_sources_cmd(inter: discord.Interaction):
        await inter.response.send_message(embed=build_sources_embed(read_status()))

    @bot.tree.command(name="decay-audit", description="External NIST SP 800-90B, Dieharder, ent & FIPS 140-2 audit results")
    @app_commands.guild_only()
    async def decay_audit_cmd(inter: discord.Interaction):
        await inter.response.send_message(embed=build_audit_embed(read_audit()))

    @bot.tree.command(name="decay-ledger", description="View Aoi's ML-DSA-87 signed guitar & crystallization semi-ledger")
    @app_commands.guild_only()
    async def decay_ledger_cmd(inter: discord.Interaction):
        await inter.response.defer()
        data, err = await api_request("GET", "/api/ledger")
        await inter.followup.send(embed=build_ledger_embed(data, err))

    @bot.tree.command(name="decay-crystallize", description="Force Category-5 Tri-PQC key crystallization from the live pool (owner)")
    @app_commands.guild_only()
    @app_commands.check(owner_check)
    async def decay_crystallize_cmd(inter: discord.Interaction):
        await inter.response.defer()
        data, err = await api_request("POST", "/api/crystallize", {})
        await inter.followup.send(embed=build_crystallize_embed(data, err))

    @bot.tree.command(name="decay-auto", description="Configure scheduled Echoing Decay posts (owner)")
    @app_commands.describe(mode="on or off", interval="minutes between readings, 1-60 (default: keep current)")
    @app_commands.choices(mode=[
        app_commands.Choice(name="on", value="on"),
        app_commands.Choice(name="off", value="off"),
    ])
    @app_commands.guild_only()
    @app_commands.check(owner_check)
    async def decay_auto_cmd(
        inter: discord.Interaction,
        mode: app_commands.Choice[str],
        interval: Optional[app_commands.Range[int, MIN_INTERVAL, MAX_INTERVAL]] = None,
    ):
        if interval is not None:
            _state.interval = int(interval)
        _state.auto = mode.value == "on"
        _state.last_post = time.monotonic()
        _state.save()
        if _state.auto and CHANNEL_ID:
            msg = (
                f"🕯️ Echoing Decay armed: every **{_state.interval} min** in <#{CHANNEL_ID}>, "
                f"plus immediate guitar heightened seals (cooldown `{GUITAR_COOLDOWN_S}s`)."
            )
        elif _state.auto:
            msg = "🕯️ Armed, but `CHANNEL_ECHOING_DECAY` is not configured in `.env`."
        else:
            msg = "🌑 Echoing Decay scheduled posts paused. The prism still listens quietly."
        await inter.response.send_message(msg, ephemeral=True)


async def _auto_loop(bot: discord.Client) -> None:
    await bot.wait_until_ready()
    # Initialize last_seen_ledger_seq from current status on boot so restart doesn't replay old seals
    init_st = read_status()
    if init_st and isinstance(init_st.get("ledger"), dict):
        cur_seq = int(init_st["ledger"].get("last_seq") or 0)
        if cur_seq > _state.last_seen_ledger_seq:
            _state.last_seen_ledger_seq = cur_seq
            _state.save()

    while not bot.is_closed():
        try:
            if _state.auto and CHANNEL_ID:
                st = read_status()
                now_m = time.monotonic()
                ch = bot.get_channel(CHANNEL_ID)
                if ch is None:
                    try:
                        ch = await bot.fetch_channel(CHANNEL_ID)
                    except Exception:
                        ch = None

                if isinstance(ch, discord.TextChannel):
                    # 1. Immediate guitar heightened event post (rate-limited by GUITAR_COOLDOWN_S)
                    ledger = (st or {}).get("ledger") or {}
                    last_seq = int(ledger.get("last_seq") or 0)
                    last_ev = str(ledger.get("last_event") or "")
                    if (
                        last_seq > _state.last_seen_ledger_seq
                        and last_ev.startswith("guitar_")
                        and (now_m - _state.last_guitar_post >= GUITAR_COOLDOWN_S)
                    ):
                        await ch.send(
                            embed=build_reading_embed(
                                st,
                                title_override="🎸 Echoing Decay · Heightened Guitar Seal",
                                record_delta=True,
                            )
                        )
                        _state.last_seen_ledger_seq = last_seq
                        _state.last_guitar_post = now_m
                        _state.last_post = now_m
                        _state.save()
                    elif last_seq > _state.last_seen_ledger_seq and not last_ev.startswith("guitar_"):
                        _state.last_seen_ledger_seq = last_seq
                        _state.save()
                    # 2. Regular scheduled health reading
                    elif now_m - _state.last_post >= _state.interval * 60:
                        await ch.send(embed=build_reading_embed(st, record_delta=True))
                        _state.last_post = now_m
        except Exception as e:
            logger.error(f"[echoing_decay] auto loop error: {e}")
        await asyncio.sleep(POLL_TICK_S)


def start(bot: discord.Client) -> None:
    """Start the background auto-post & guitar-watch loop. Call inside setup_hook()."""
    asyncio.create_task(_auto_loop(bot))
    logger.info(
        f"🕯️ [echoing_decay] auto={'on' if _state.auto else 'off'} interval={_state.interval}m "
        f"guitar_cooldown={GUITAR_COOLDOWN_S}s channel={CHANNEL_ID} status={STATUS_PATH}"
    )
