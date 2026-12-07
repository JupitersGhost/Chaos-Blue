#!/usr/bin/env python3
"""Aoi local bot client and ESP32 reference encoder. Python standard library only."""
import hashlib
import hmac
import json
import os
import sys
import urllib.request
from pathlib import Path


def default_url() -> str:
    """AOI_URL if set, else the http address in aoi.toml next to this file, else loopback."""
    env_url = os.environ.get("AOI_URL", "").strip()
    if env_url:
        return env_url
    cfg = Path(__file__).resolve().parent / "aoi.toml"
    if cfg.is_file():
        for line in cfg.read_text(encoding="utf-8").splitlines():
            key, sep, value = line.partition("=")
            if sep and key.strip() == "http":
                value = value.strip().strip('"').strip("'")
                if value:
                    return value if value.startswith(("http://", "https://")) else "http://" + value
    return "http://127.0.0.1:8787"


def esp32_packet(key: bytes, sequence: int, sample: bytes) -> bytes:
    """Encode measured samples; this function does not generate entropy."""
    if len(key) != 32 or not 32 <= len(sample) <= 4096:
        raise ValueError("32-byte key and 32..4096-byte sample required")
    message = b"aoi/esp32/v1" + sequence.to_bytes(8, "big") + sample
    return json.dumps({"version": 1, "seq": sequence, "data_hex": sample.hex(),
                       "mac_hex": hmac.new(key, message, hashlib.sha3_256).hexdigest()}).encode()


def call(command, source=None):
    if command not in ("status", "pool", "ledger", "random", "mint", "crystallize", "reset"):
        raise ValueError("command must be status, pool, ledger, random, mint, crystallize or reset")
    body = None if command in ("status", "pool", "ledger") else json.dumps({"source": source} if command == "reset" else {}).encode()
    req = urllib.request.Request(default_url().rstrip("/") + "/api/" + command,
        data=body, headers={"Authorization": "Bearer " + os.environ["AOI_API_TOKEN"], "Content-Type": "application/json"})
    with urllib.request.urlopen(req, timeout=30) as response:
        return json.load(response)


if __name__ == "__main__":
    try:
        print(json.dumps(call(sys.argv[1] if len(sys.argv) > 1 else "status", sys.argv[2] if len(sys.argv) > 2 else None), indent=2))
    except Exception as error:
        print(str(error), file=sys.stderr)
        sys.exit(1)
