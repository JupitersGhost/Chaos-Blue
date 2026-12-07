#!/usr/bin/env python3
"""
external_audit.py - External randomness & SP 800-90B reference-tool audit for aoi-harvest.
Runs outside the Rust daemon:
  1. Pulls 1 MiB of live conditioned output from GET /api/audit-stream and runs:
     - ent (entropy, chi-square, mean, Monte Carlo pi, serial correlation)
     - rngtest (FIPS 140-2 20,000-bit blocks)
     - dieharder (tests sized to fit 1 MiB with 0 rewinds; rewinds explicitly detected & flagged)
  2. Captures 1,000,000 continuous, unconditioned low-bytes from a single channel (left, ch0)
     of USB PCM2902 (08bb:2902) in one uninterrupted recording, checks ch1 independently,
     and runs NIST's SP 800-90B reference tool (ea_non_iid -i -a -v, initial estimate).
  3. Writes numbers-only JSON atomically to $AOI_AUDIT_JSON (default ./external-audit.json)
     (mode 0640) and deletes all temporary sample files immediately.
"""

from __future__ import annotations

import http.client
import json
import os
import re
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple
from urllib.parse import urlparse

API_URL = os.getenv("AOI_API_URL", "http://127.0.0.1:8787").rstrip("/")
TOKEN_FILE = os.getenv("AOI_API_TOKEN_FILE", os.path.expanduser("~/.config/aoi-harvest/api-token"))
OUT_JSON = os.getenv("AOI_AUDIT_JSON", "external-audit.json")
EA_NON_IID = os.getenv("NIST_EA_NON_IID", "ea_non_iid")
COND_BYTES = int(os.getenv("AOI_AUDIT_COND_BYTES", str(5 * 1024 * 1024)))   # 5 MiB (zero dieharder rewinds)
RAW_BYTES = int(os.getenv("AOI_AUDIT_RAW_BYTES", "1000000"))            # 1,000,000 continuous bytes

# Tests sized with -p 1 so they consume < 1 MiB without rewinding the file.
DIEHARDER_TESTS = [
    (0, "diehard_birthdays", 1),
    (15, "diehard_runs", 1),
    (100, "sts_monobit", 1),
    (101, "sts_runs", 1),
]


def read_token() -> str:
    env_tok = os.getenv("AOI_API_TOKEN", "").strip()
    if env_tok:
        return env_tok
    return Path(TOKEN_FILE).read_text(encoding="utf-8").strip()


def fetch_conditioned_sample(dest: Path, target_bytes: int) -> int:
    """Pull conditioned audit bytes in a single HTTP request via GET /api/audit-stream."""
    token = read_token()
    parsed = urlparse(API_URL)
    host = parsed.hostname or "127.0.0.1"
    port = parsed.port or 8787
    headers = {
        "Authorization": f"Bearer {token}",
        "Host": f"{host}:{port}",
    }
    conn = http.client.HTTPConnection(host, port, timeout=60)
    conn.request("GET", f"/api/audit-stream?bytes={target_bytes}", headers=headers)
    resp = conn.getresponse()
    data = resp.read()
    conn.close()
    if resp.status != 200:
        raise RuntimeError(f"/api/audit-stream HTTP {resp.status}: {data[:120]!r}")
    dest.write_bytes(data)
    return len(data)


def run_ent(sample: Path) -> Dict[str, Any]:
    out = subprocess.check_output(["ent", str(sample)], text=True, stderr=subprocess.STDOUT)
    def _m(pat: str) -> Optional[float]:
        m = re.search(pat, out, re.I | re.S)
        return float(m.group(1)) if m else None
    return {
        "entropy_bits_per_byte": _m(r"Entropy\s*=\s*([0-9.]+)\s+bits per byte"),
        "chi_square": _m(r"chi square distribution.*?is\s+([0-9.]+)"),
        "chi_exceed_pct": _m(r"would exceed this value\s+([0-9.]+)\s+percent"),
        "mean": _m(r"Arithmetic mean.*?is\s+([0-9.]+)"),
        "monte_carlo_pi": _m(r"Monte Carlo value for Pi is\s+([0-9.]+)"),
        "serial_correlation": _m(r"Serial correlation coefficient is\s+(-?[0-9.]+)"),
    }


def run_rngtest(sample: Path, blocks: int) -> Dict[str, Any]:
    with open(sample, "rb") as f:
        proc = subprocess.run(
            ["rngtest", "-c", str(blocks)],
            stdin=f,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True,
        )
    out = proc.stdout
    def _i(pat: str) -> int:
        m = re.search(pat, out)
        return int(m.group(1)) if m else 0
    succ = _i(r"FIPS 140-2 successes:\s+(\d+)")
    fail = _i(r"FIPS 140-2 failures:\s+(\d+)")
    return {
        "blocks": succ + fail,
        "successes": succ,
        "failures": fail,
        "pass_rate_pct": round(100.0 * succ / max(1, succ + fail), 2),
        "monobit_fails": _i(r"Monobit:\s+(\d+)"),
        "poker_fails": _i(r"Poker:\s+(\d+)"),
        "runs_fails": _i(r"Runs:\s+(\d+)"),
        "long_run_fails": _i(r"Long run:\s+(\d+)"),
        "continuous_run_fails": _i(r"Continuous run:\s+(\d+)"),
    }


def run_dieharder(sample: Path) -> Dict[str, Any]:
    results: List[Dict[str, Any]] = []
    passed = weak = failed = rewound_count = timeouts = 0
    for tid, name, psamples in DIEHARDER_TESTS:
        try:
            proc = subprocess.run(
                ["dieharder", "-g", "201", "-f", str(sample), "-d", str(tid), "-p", str(psamples)],
                stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT,
                text=True,
                timeout=45,
            )
        except subprocess.TimeoutExpired:
            timeouts += 1
            results.append({"id": tid, "name": name, "p_value": None, "verdict": "TIMEOUT", "rewinds": 0, "valid": False})
            continue

        rewinds = 0
        m_rw = re.search(r"was rewound\s+(\d+)\s+times", proc.stdout)
        if m_rw:
            rewinds = int(m_rw.group(1))

        for line in proc.stdout.splitlines():
            if "|" not in line or "test_name" in line or "===" in line:
                continue
            parts = [p.strip() for p in line.split("|")]
            if len(parts) >= 6 and parts[-1] in ("PASSED", "WEAK", "FAILED"):
                verdict = parts[-1]
                try:
                    pval = float(parts[-2])
                except ValueError:
                    pval = None
                valid = rewinds == 0
                if not valid:
                    rewound_count += 1
                results.append({
                    "id": tid,
                    "name": parts[0] or name,
                    "p_value": pval,
                    "verdict": verdict if valid else f"{verdict} (REWOUND x{rewinds})",
                    "rewinds": rewinds,
                    "valid": valid,
                })
                if valid:
                    if verdict == "PASSED":
                        passed += 1
                    elif verdict == "WEAK":
                        weak += 1
                    else:
                        failed += 1
    return {
        "tests_run": len(results),
        "valid_no_rewind": sum(1 for r in results if r["valid"]),
        "passed": passed,
        "weak": weak,
        "failed": failed,
        "rewound": rewound_count,
        "timeouts": timeouts,
        "results": results,
    }


def find_pcm2902_card() -> Optional[int]:
    root = Path("/proc/asound")
    for card in range(32):
        usbid = root / f"card{card}" / "usbid"
        if usbid.exists() and (root / f"card{card}" / "pcm0c").exists():
            if usbid.read_text(encoding="utf-8", errors="ignore").strip().lower() == "08bb:2902":
                return card
    return None


def capture_continuous_pcm2902(dest_ch0: Path, target_bytes: int, exact_decimation: bool = False) -> Dict[str, Any]:
    """Capture one continuous, gap-free recording from PCM2902.
    Default captures consecutive ch0 low bytes (fast 22s conservative bound);
    --exact-decimation applies host.rs step_by(47) alternating-channel decimation.
    """
    card = find_pcm2902_card()
    if card is None:
        raise RuntimeError("PCM2902 (08bb:2902) ALSA capture device not found")
    step = 47 if exact_decimation else 1
    needed_frames = target_bytes * step
    secs = max(1, (needed_frames // 48000) + 2)
    raw: Optional[bytes] = None
    for _ in range(10):
        proc = subprocess.run(
            ["arecord", "-q", "-D", f"plughw:{card},0", "-f", "S16_LE", "-r", "48000", "-c", "2", "-t", "raw", "-d", str(secs)],
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            timeout=secs + 15,
        )
        if proc.returncode == 0 and len(proc.stdout) >= needed_frames * 4:
            raw = proc.stdout
            break
        time.sleep(0.5)
    if raw is None:
        raise RuntimeError("Could not capture continuous PCM2902 stream (device busy or short read)")
    # Stereo S16_LE frame = [L_lo, L_hi, R_lo, R_hi]
    ch0_check = raw[0 : 8192 * 4 : 4]
    ch1_check = raw[2 : 8192 * 4 : 4]
    identical_channels = ch0_check == ch1_check
    if exact_decimation:
        out = bytearray(target_bytes)
        for idx in range(target_bytes):
            frame_i = idx * 47
            out[idx] = raw[frame_i * 4 + (0 if frame_i % 2 == 0 else 2)]
        dest_ch0.write_bytes(bytes(out))
    else:
        dest_ch0.write_bytes(raw[0 : target_bytes * 4 : 4])
    return {
        "capture_seconds": secs,
        "continuous": True,
        "decimation_step": step,
        "matches_host_decimation": exact_decimation,
        "ch0_unique_8k": len(set(ch0_check)),
        "ch1_unique_8k": len(set(ch1_check)),
        "stereo_channels_identical": identical_channels,
    }


def run_nist_90b(sample: Path, capture_meta: Dict[str, Any]) -> Dict[str, Any]:
    proc = subprocess.run(
        [EA_NON_IID, "-i", "-a", "-v", str(sample), "8"],
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
        timeout=180,
    )
    out = proc.stdout
    def _m(pat: str) -> Optional[float]:
        m = re.search(pat, out)
        return round(float(m.group(1)), 4) if m else None
    estimators: Dict[str, float] = {}
    estimators_bitstring: Dict[str, float] = {}
    for line in out.splitlines():
        m = re.match(r"^\s*([A-Za-z0-9 \-_()]+?)\s+Estimate\s*(\(bit string\))?\s*=\s*([0-9.]+)", line)
        if m:
            name = m.group(1).strip()
            is_bit = bool(m.group(2))
            val = round(float(m.group(3)), 4)
            if is_bit:
                estimators_bitstring[name] = val
            else:
                estimators[name] = val
    h_orig = _m(r"H_original:\s*([0-9.]+)")
    h_bit = _m(r"H_bitstring:\s*([0-9.]+)")
    h_min = _m(r"min\(H_original,\s*8\s*[xX*]\s*H_bitstring\):\s*([0-9.]+)")
    if h_min is None and h_orig is not None and h_bit is not None:
        h_min = round(min(h_orig, 8.0 * h_bit), 4)
    return {
        "source": "USB PCM2902 (08bb:2902) continuous ch0 (left) S16_LE low bytes",
        "bytes": sample.stat().st_size,
        "capture": capture_meta,
        "h_original": h_orig,
        "h_bitstring": h_bit,
        "h_assessed_bits_per_byte": h_min,
        "estimators": estimators,
        "estimators_bitstring": estimators_bitstring,
        "note": "Assessed with NIST's SP 800-90B reference tool (ea_non_iid -i -a -v, initial estimate only; restart test not included).",
    }


def write_atomic(path: Path, data: Dict[str, Any]) -> None:
    tmp = path.with_suffix(".json.tmp")
    fd = os.open(str(tmp), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o640)
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        json.dump(data, f, indent=2)
        f.write("\n")
        f.flush()
        os.fsync(f.fileno())
    os.replace(tmp, path)


def main() -> int:
    started = time.time()
    result: Dict[str, Any] = {
        "ran_at": int(started),
        "host": os.uname().nodename,
        "conditioned_output": None,
        "nist_90b_raw_audio": None,
        "errors": [],
    }
    with tempfile.TemporaryDirectory(prefix="aoi-audit-") as td:
        cond_path = Path(td) / "cond.bin"
        raw_path = Path(td) / "pcm2902_ch0_raw.bin"

        try:
            n = fetch_conditioned_sample(cond_path, COND_BYTES)
            ent_r = run_ent(cond_path)
            rng_r = run_rngtest(cond_path, blocks=max(1, (n // 2500) - 1))
            dh_r = run_dieharder(cond_path)
            result["conditioned_output"] = {
                "bytes": n,
                "ent": ent_r,
                "rngtest_fips140": rng_r,
                "dieharder": dh_r,
                "note": "Audits Aoi's live SHA3-512 conditioned output (single GET /api/audit-stream) for pipeline/framing bugs, not raw input entropy.",
            }
        except Exception as e:
            result["errors"].append(f"conditioned_output: {e}")

        try:
            exact = "--exact-decimation" in sys.argv
            meta = capture_continuous_pcm2902(raw_path, RAW_BYTES, exact_decimation=exact)
            result["nist_90b_raw_audio"] = run_nist_90b(raw_path, meta)
        except Exception as e:
            result["errors"].append(f"nist_90b_raw_audio: {e}")

    result["duration_s"] = round(time.time() - started, 1)
    write_atomic(Path(OUT_JSON), result)
    print(json.dumps(result, indent=2))
    return 0 if not result["errors"] else 1


if __name__ == "__main__":
    sys.exit(main())
