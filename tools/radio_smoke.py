#!/usr/bin/env python3
"""Linux real-process RSSI integration using explicitly synthetic command fixtures."""
import json
import os
from pathlib import Path
import socket
import subprocess
import tempfile
import time
import urllib.error
import urllib.request

ROOT = Path(__file__).resolve().parents[1]
BINARY = ROOT / "target" / "release" / "aoi-harvest"
TOKEN = "radio-fixture-token-not-production-123456"

with tempfile.TemporaryDirectory(prefix="aoi-radio-fixture-") as tmp:
    directory = Path(tmp)
    scripts = directory / "bin"
    scripts.mkdir()
    fixture = '''#!/usr/bin/env python3
import os
from pathlib import Path
root = Path(os.environ["AOI_RADIO_FIXTURE"])
name = Path(__file__).name
phase = (root / "phase").read_text()
counter = root / (name + ".counter")
n = int(counter.read_text()) if counter.exists() else 0
counter.write_text(str(n + 1))
if phase == "silent":
    print("Not connected." if name == "iw" else "Discovery started")
else:
    rssi = -50 if phase == "steady" else [-50, -65, -48, -64][n % 4]
    if name == "iw":
        print("Connected to 01:02:03:04:05:06 (on fixture0)\\n signal: %d dBm" % rssi)
    else:
        print("[CHG] Device 11:12:13:14:15:16 RSSI: %d" % rssi)
'''
    for name in ("iw", "bluetoothctl"):
        script = scripts / name
        script.write_text(fixture)
        script.chmod(0o700)
    (directory / "phase").write_text("varying")
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        port = sock.getsockname()[1]
    config = directory / "aoi.toml"
    config.write_text(f'''http = "127.0.0.1:{port}"
udp_ip = "127.0.0.1"
guitar_ports = []
local_interval_ms = 100
[radio]
wifi_interface = "fixture0"
bluetooth_enabled = true
interval_ms = 1000
bluetooth_scan_seconds = 3
stale_seconds = 10
''')
    env = os.environ.copy()
    env.update(AOI_API_TOKEN=TOKEN, AOI_RADIO_FIXTURE=str(directory), PATH=str(scripts) + os.pathsep + env["PATH"])
    process = subprocess.Popen([str(BINARY), str(config)], env=env, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)

    def status():
        request = urllib.request.Request(f"http://127.0.0.1:{port}/api/status", headers={"Authorization": "Bearer " + TOKEN})
        with urllib.request.urlopen(request, timeout=3) as response:
            return json.load(response)

    def until(predicate, timeout=10):
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            try:
                state = status()
                if predicate(state):
                    return state
            except (ConnectionError, urllib.error.URLError):
                if process.poll() is not None:
                    raise RuntimeError(process.stderr.read().decode())
            time.sleep(.1)
        raise AssertionError("radio integration condition timed out")

    try:
        state = until(lambda s: all(s["sources"][n]["radio"]["state"] == "possible movement / RF variation" for n in ("wifi", "bluetooth")))
        for name in ("wifi", "bluetooth"):
            assert state["sources"][name]["radio"]["samples"] >= 4
            assert state["sources"][name]["accepted_bytes"] > 0
        serialized = json.dumps(state)
        assert "01:02:03:04:05:06" not in serialized and "11:12:13:14:15:16" not in serialized
        print("PASS: independent fixture collectors, RSSI deltas, movement warmup and address-free telemetry")
        (directory / "phase").write_text("steady")
        state = until(lambda s: all(s["sources"][n]["radio"]["state"] == "no strong RSSI variation" for n in ("wifi", "bluetooth")))
        counters = {n: state["sources"][n]["accepted_bytes"] for n in ("wifi", "bluetooth")}
        observations = {n: state["sources"][n]["radio"]["observations"] for n in counters}
        state = until(lambda s: all(s["sources"][n]["radio"]["observations"] >= observations[n] + 2 for n in counters))
        assert all(state["sources"][n]["accepted_bytes"] == counters[n] for n in counters)
        print("PASS: steady RSSI is observed without adding conditioner bytes")
        (directory / "phase").write_text("silent")
        state = until(lambda s: all(s["sources"][n]["status"] == "no fresh sample" for n in counters))
        assert all("no movement assessment" in state["sources"][n]["radio"]["state"] for n in counters)
        print("PASS: missing fresh readings suppress movement assessment")
    finally:
        process.terminate()
        process.wait(timeout=5)
        process.stderr.close()
print("Radio fixture smoke passed; no physical radio or movement claim is tested.")
