#!/usr/bin/env python3
"""
External Transparency Log Anchor for aoi-harvest.

Reads the latest verified ML-DSA-87 ledger chain head (either from a live
aoi-harvest HTTP API or directly from a guitar-ledger.jsonl file verified via
`aoi-harvest verify-ledger`) and appends a canonical checkpoint to an
append-only transparency log file.

Detects equivocation / chain rewinds against previously anchored checkpoints
and supports optional durable anchoring into a separate Git transparency
repository (--git-repo / --git-push) or OpenTimestamps (--ots).

Zero third-party dependencies (Python 3 standard library only).
"""

from __future__ import annotations

import argparse
import json
import os
import pathlib
import shutil
import subprocess
import sys
import time
import urllib.error
import urllib.request


SCRIPT_DIR = pathlib.Path(__file__).resolve().parent
# The script lives in tools/; aoi.toml and target/ are in the repository root.
REPO_ROOT = SCRIPT_DIR.parent


def detect_default_url() -> str:
    env_url = os.environ.get("AOI_URL", "").strip()
    if env_url:
        return env_url
    cfg = REPO_ROOT / "aoi.toml"
    if cfg.is_file():
        for line in cfg.read_text(encoding="utf-8").splitlines():
            stripped = line.strip()
            if stripped.startswith("http") and "=" in stripped:
                _, rhs = stripped.split("=", 1)
                val = rhs.strip().strip('"').strip("'")
                if val:
                    return val if val.startswith("http://") or val.startswith("https://") else f"http://{val}"
    return "http://127.0.0.1:8787"


DEFAULT_URL = detect_default_url()
DEFAULT_ANCHOR_LOG = os.environ.get(
    "AOI_ANCHOR_LOG", str(REPO_ROOT / "transparency-anchors.jsonl")
)
DEFAULT_VERIFIER_BIN = os.environ.get(
    "AOI_VERIFIER_BIN", str(REPO_ROOT / "target" / "release" / "aoi-harvest")
)
DEFAULT_TOKEN_PATH = pathlib.Path.home() / ".config" / "aoi-harvest" / "api-token"


def load_token(cli_token: str | None) -> str:
    if cli_token:
        return cli_token.strip()
    env_tok = os.environ.get("AOI_API_TOKEN", "").strip()
    if env_tok:
        return env_tok
    if DEFAULT_TOKEN_PATH.is_file():
        return DEFAULT_TOKEN_PATH.read_text(encoding="utf-8").strip()
    raise RuntimeError(
        "No API token found. Set AOI_API_TOKEN, pass --token, or run as the aoi service user."
    )


def fetch_head_from_api(base_url: str, token: str) -> dict:
    url = base_url.rstrip("/") + "/api/ledger"
    req = urllib.request.Request(
        url,
        headers={
            "Authorization": f"Bearer {token}",
            "Accept": "application/json",
        },
        method="GET",
    )
    try:
        with urllib.request.urlopen(req, timeout=15) as resp:
            data = json.loads(resp.read().decode("utf-8"))
    except urllib.error.URLError as exc:
        raise RuntimeError(f"Failed to query {url}: {exc}") from exc

    summary = data.get("summary") or {}
    entries = data.get("entries") or []
    if not entries:
        raise RuntimeError("Ledger has no entries to anchor yet.")
    if not summary.get("chain_verified", False):
        raise RuntimeError(
            "Refusing to anchor: live ledger reports chain_verified=false "
            f"(errors={summary.get('verification_errors')})."
        )
    # /api/ledger returns entries newest-first
    head = entries[0]
    if not head.get("verified", False):
        raise RuntimeError(
            f"Refusing to anchor: head entry #{head.get('seq')} is not verified."
        )
    return {
        "seq": int(head["seq"]),
        "entry_hash": str(head["entry_hash"]),
        "ledger_key_fingerprint": str(summary.get("ledger_key_fingerprint") or ""),
        "chain_verified": True,
        "event": str(head.get("event") or ""),
        "key_id": head.get("key_id"),
        "entry_timestamp": int(head.get("timestamp") or 0),
        "source": url,
    }


def fetch_head_from_file(ledger_file: str, verifier_bin: str, expected_fp: str | None) -> dict:
    cmd = [verifier_bin, "verify-ledger", ledger_file]
    if expected_fp:
        cmd.append(expected_fp)
    proc = subprocess.run(cmd, capture_output=True, text=True, check=False)
    if proc.returncode != 0:
        err = (proc.stderr or proc.stdout).strip()
        raise RuntimeError(f"verify-ledger failed: {err}")
    summary = json.loads(proc.stdout)
    # head_event comes from the same verified pass as head_seq/head_hash (no re-read race).
    return {
        "seq": int(summary["head_seq"]),
        "entry_hash": str(summary["head_hash"]),
        "ledger_key_fingerprint": str(summary.get("signer_fingerprint") or ""),
        "chain_verified": bool(summary.get("chain_verified")),
        "event": str(summary.get("head_event") or ""),
        "key_id": summary.get("head_key_id"),
        "entry_timestamp": int(summary.get("head_timestamp") or 0),
        "source": ledger_file,
    }


def check_ancestry_in_file(ledger_file: str, prev_seq: int, prev_hash: str) -> str:
    """Confirm the previously anchored entry is still in the (already verified) chain.

    Entries are append-only, so a concurrent append cannot change entry #prev_seq.
    Returns "verified" or raises on a rewritten history.
    """
    for line in pathlib.Path(ledger_file).read_text(encoding="utf-8").splitlines():
        if not line.strip():
            continue
        entry = json.loads(line)
        if int(entry.get("seq", -1)) == prev_seq:
            if str(entry.get("entry_hash")) != prev_hash:
                raise RuntimeError(
                    f"HISTORY REWRITE DETECTED at anchored seq=#{prev_seq}: "
                    f"anchored={prev_hash[:16]} vs file={str(entry.get('entry_hash'))[:16]}"
                )
            return "verified"
    raise RuntimeError(f"HISTORY REWRITE DETECTED: anchored seq=#{prev_seq} missing from {ledger_file}")


def check_ancestry_via_api(base_url: str, token: str, prev_seq: int, prev_hash: str) -> str:
    """The API serves the newest 50 entries; check the anchored one when it is in range."""
    req = urllib.request.Request(
        base_url.rstrip("/") + "/api/ledger",
        headers={"Authorization": f"Bearer {token}", "Accept": "application/json"},
        method="GET",
    )
    with urllib.request.urlopen(req, timeout=15) as resp:
        entries = json.loads(resp.read().decode("utf-8")).get("entries") or []
    for entry in entries:
        if int(entry.get("seq", -1)) == prev_seq:
            if str(entry.get("entry_hash")) != prev_hash:
                raise RuntimeError(
                    f"HISTORY REWRITE DETECTED at anchored seq=#{prev_seq}: "
                    f"anchored={prev_hash[:16]} vs live={str(entry.get('entry_hash'))[:16]}"
                )
            return "verified"
    return "not checked (anchored entry is older than the 50 entries the API serves; use --ledger-file)"


def read_last_anchor(anchor_log: pathlib.Path) -> dict | None:
    if not anchor_log.is_file():
        return None
    last_line = None
    for line in anchor_log.read_text(encoding="utf-8").splitlines():
        if line.strip():
            last_line = line.strip()
    return json.loads(last_line) if last_line else None


def append_anchor(anchor_log: pathlib.Path, checkpoint: dict) -> None:
    anchor_log.parent.mkdir(parents=True, exist_ok=True)
    with anchor_log.open("a", encoding="utf-8") as fh:
        fh.write(json.dumps(checkpoint, sort_keys=True) + "\n")
        fh.flush()
        os.fsync(fh.fileno())


def sync_git_repo(repo_dir: pathlib.Path, anchor_log: pathlib.Path, checkpoint: dict, push: bool) -> dict:
    if not (repo_dir / ".git").exists():
        raise RuntimeError(f"{repo_dir} is not a git repository (missing .git).")
    target = repo_dir / "transparency-anchors.jsonl"
    shutil.copyfile(anchor_log, target)
    subprocess.run(["git", "-C", str(repo_dir), "add", target.name], check=True)
    msg = (
        f"anchor aoi-ledger #{checkpoint['seq']} "
        f"{checkpoint['entry_hash'][:16]} fp:{checkpoint['ledger_key_fingerprint'][:16]}"
    )
    commit = subprocess.run(
        ["git", "-C", str(repo_dir), "commit", "-m", msg],
        capture_output=True,
        text=True,
        check=False,
    )
    pushed = False
    if commit.returncode == 0 and push:
        subprocess.run(["git", "-C", str(repo_dir), "push"], check=True)
        pushed = True
    return {"git_repo": str(repo_dir), "committed": commit.returncode == 0, "pushed": pushed}


def stamp_opentimestamps(anchor_log: pathlib.Path, checkpoint: dict) -> dict:
    """Stamp a per-checkpoint snapshot of the log.

    `ots stamp` refuses to overwrite an existing .ots proof, and a proof of the growing
    log would stop matching after the next append. A frozen copy per checkpoint fixes both.
    """
    ots_bin = shutil.which("ots")
    if not ots_bin:
        return {"ots_stamped": False, "note": "ots CLI not installed on PATH"}
    snap_dir = anchor_log.parent / "ots-checkpoints"
    snap_dir.mkdir(parents=True, exist_ok=True)
    snapshot = snap_dir / f"anchor-seq-{checkpoint['seq']}-{checkpoint['anchored_at']}.jsonl"
    shutil.copyfile(anchor_log, snapshot)
    proc = subprocess.run(
        [ots_bin, "stamp", str(snapshot)], capture_output=True, text=True, check=False
    )
    return {
        "ots_stamped": proc.returncode == 0,
        "stamped_file": str(snapshot),
        "proof_path": str(snapshot) + ".ots",
        "detail": (proc.stdout or proc.stderr).strip(),
    }


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Anchor aoi-harvest ML-DSA-87 ledger head to an external transparency log."
    )
    parser.add_argument("--url", default=DEFAULT_URL, help="aoi-harvest base URL")
    parser.add_argument("--token", default=None, help="API bearer token (or AOI_API_TOKEN)")
    parser.add_argument(
        "--ledger-file",
        default=None,
        help="Verify and anchor offline from a guitar-ledger.jsonl file instead of HTTP API",
    )
    parser.add_argument(
        "--verifier-bin",
        default=DEFAULT_VERIFIER_BIN,
        help="Path to aoi-harvest binary for offline verify-ledger",
    )
    parser.add_argument(
        "--expected-fp",
        default=os.environ.get("AOI_LEDGER_FP") or None,
        help="Expected ML-DSA-87 ledger key fingerprint (32 hex chars)",
    )
    parser.add_argument(
        "--anchor-log",
        default=DEFAULT_ANCHOR_LOG,
        help="Append-only transparency checkpoint JSONL path",
    )
    parser.add_argument(
        "--git-repo",
        default=None,
        help="Optional external git repository directory to commit the checkpoint file into",
    )
    parser.add_argument(
        "--git-push",
        action="store_true",
        help="Push commit to remote after committing in --git-repo",
    )
    parser.add_argument(
        "--ots",
        action="store_true",
        help="Stamp anchor log with OpenTimestamps CLI (`ots stamp`) if installed",
    )
    args = parser.parse_args()

    try:
        token = None
        if args.ledger_file:
            head = fetch_head_from_file(args.ledger_file, args.verifier_bin, args.expected_fp)
        else:
            token = load_token(args.token)
            head = fetch_head_from_api(args.url, token)

        if args.expected_fp:
            if head["ledger_key_fingerprint"].lower() != args.expected_fp.strip().lower():
                raise RuntimeError(
                    "Pinned fingerprint mismatch: "
                    f"got {head['ledger_key_fingerprint']}, expected {args.expected_fp.strip()}"
                )

        anchor_log = pathlib.Path(args.anchor_log)
        prev = read_last_anchor(anchor_log)
        if prev is not None:
            prev_seq = int(prev["seq"])
            prev_hash = str(prev["entry_hash"])
            prev_fp = str(prev.get("ledger_key_fingerprint") or "")
            if prev_fp and prev_fp != head["ledger_key_fingerprint"]:
                raise RuntimeError(
                    f"KEY ROTATION / EQUIVOCATION DETECTED: previous anchor fp={prev_fp}, "
                    f"new head fp={head['ledger_key_fingerprint']}"
                )
            if head["seq"] < prev_seq:
                raise RuntimeError(
                    f"LEDGER REWIND DETECTED: previous anchored seq=#{prev_seq}, "
                    f"current head seq=#{head['seq']}"
                )
            if head["seq"] == prev_seq:
                if head["entry_hash"] != prev_hash:
                    raise RuntimeError(
                        f"EQUIVOCATION DETECTED at seq=#{prev_seq}: "
                        f"anchored={prev_hash[:16]} vs live={head['entry_hash'][:16]}"
                    )
                print(
                    json.dumps(
                        {
                            "status": "unchanged",
                            "seq": head["seq"],
                            "entry_hash": head["entry_hash"],
                            "ledger_key_fingerprint": head["ledger_key_fingerprint"],
                            "anchor_log": str(anchor_log),
                        },
                        indent=2,
                    )
                )
                return 0

        ancestry = "first anchor"
        if prev is not None:
            if args.ledger_file:
                ancestry = check_ancestry_in_file(args.ledger_file, prev_seq, prev_hash)
            else:
                ancestry = check_ancestry_via_api(args.url, token, prev_seq, prev_hash)

        checkpoint = {
            "schema": "aoi-transparency-anchor/v1",
            "anchored_at": int(time.time()),
            "seq": head["seq"],
            "entry_hash": head["entry_hash"],
            "ledger_key_fingerprint": head["ledger_key_fingerprint"],
            "chain_verified": head["chain_verified"],
            "event": head["event"],
            "key_id": head["key_id"],
            "entry_timestamp": head["entry_timestamp"],
        }
        append_anchor(anchor_log, checkpoint)

        result = {
            "status": "anchored",
            "anchor_log": str(anchor_log),
            "previous_anchor_still_in_chain": ancestry,
            "checkpoint": checkpoint,
        }
        if args.git_repo:
            result["git"] = sync_git_repo(
                pathlib.Path(args.git_repo), anchor_log, checkpoint, args.git_push
            )
        if args.ots:
            result["opentimestamps"] = stamp_opentimestamps(anchor_log, checkpoint)

        print(json.dumps(result, indent=2))
        return 0
    except Exception as exc:
        print(f"anchor_ledger: ERROR: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
