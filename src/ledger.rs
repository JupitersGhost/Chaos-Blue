//! Heightened guitar state and hash-chained, ML-DSA-87 signed semi-ledger.
//! Signed by Aoi's persistent ML-DSA-87 ledger key (~/.config/aoi-harvest/ledger-key).
//! Every entry's chain hash commits to both the canonical payload (including
//! signer_public_hex) and its ML-DSA-87 signature. load() re-verifies the full
//! chain from genesis on startup.

use crate::{entropy::now, pqc::{verify_ml_dsa_87, LedgerKey}};
use serde::{Deserialize, Serialize};
use sha3::{Digest, Sha3_512};
use std::{
    collections::{BTreeSet, VecDeque},
    fs::{self, OpenOptions},
    io::Write,
    path::{Path, PathBuf},
    sync::Arc,
};

/// Seconds after last guitar packet before heightened mode returns to baseline.
pub const HEIGHTENED_TIMEOUT_SECS: u64 = 20;
/// Minimum seconds between guitar ledger entries during continuous play.
pub const GUITAR_LEDGER_INTERVAL_SECS: u64 = 30;
/// Minimum seconds between automatic Tri-PQC vault mints during long guitar sessions (10 min).
pub const GUITAR_MINT_COOLDOWN_SECS: u64 = 600;
const MAX_IN_MEMORY: usize = 200;

#[derive(Clone, Serialize, Deserialize)]
pub struct LedgerEntry {
    pub seq: u64,
    pub prev_hash: String,
    pub entry_hash: String,
    pub timestamp: u64,
    pub event: String,
    pub mode: String,
    pub guitar_sources: Vec<String>,
    pub guitar_bytes: u64,
    pub duration_s: u64,
    pub pool_sources_active: Vec<String>,
    /// Raw health-tested byte-stream window stats (inputs_stream), never SHA3 self-test.
    pub stream_mcv: Option<f64>,
    pub stream_shannon: Option<f64>,
    pub stream_chi_square: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub key_id: Option<String>,
    pub pqc_algorithms: Vec<String>,
    pub signer_public_hex: String,
    pub signature_hex: String,
    #[serde(default)]
    pub verified: bool,
}

#[derive(Clone)]
pub struct PendingEvent {
    pub event: String,
    pub mode: String,
    pub guitar_sources: Vec<String>,
    pub guitar_bytes: u64,
    pub duration_s: u64,
    pub allow_mint: bool,
}

#[derive(Default)]
struct GuitarSession {
    sources: BTreeSet<String>,
    started_at: u64,
    last_at: u64,
    bytes: u64,
    last_ledger_at: Option<u64>,
    bytes_at_last_ledger: u64,
}

pub struct GuitarLedger {
    path: Option<PathBuf>,
    key: Option<Arc<LedgerKey>>,
    entries: VecDeque<LedgerEntry>,
    /// key_id -> (seq, entry_hash, verified) for every mint seal, kept beyond the
    /// 200-entry in-memory window so old vaults still show their ledger seal.
    seals: std::collections::HashMap<String, (u64, String, bool)>,
    next_seq: u64,
    last_hash: String,
    session: Option<GuitarSession>,
    last_auto_mint_at: Option<u64>,
    pub total_entries: u64,
    pub chain_verified: bool,
    pub verification_errors: u64,
}

impl Default for GuitarLedger {
    fn default() -> Self {
        Self {
            path: None,
            key: None,
            entries: VecDeque::new(),
            seals: Default::default(),
            next_seq: 1,
            last_hash: "0".repeat(128),
            session: None,
            last_auto_mint_at: None,
            total_entries: 0,
            chain_verified: true,
            verification_errors: 0,
        }
    }
}

impl GuitarLedger {
    pub fn load(path: Option<PathBuf>, key: Option<Arc<LedgerKey>>) -> Self {
        let mut ledger = Self {
            path: path.clone(),
            key: key.clone(),
            ..Default::default()
        };
        let Some(p) = path else {
            return ledger;
        };
        let Ok(text) = fs::read_to_string(&p) else {
            return ledger;
        };
        let expected_pk = key.as_ref().map(|k| k.public_hex.as_str());
        let mut expected_seq = 1u64;
        let mut expected_prev = "0".repeat(128);
        for line in text.lines().filter(|l| !l.trim().is_empty()) {
            match serde_json::from_str::<LedgerEntry>(line) {
                Ok(mut entry) => {
                    let ok = verify_entry(&entry, expected_seq, &expected_prev, expected_pk);
                    entry.verified = ok;
                    if !ok {
                        ledger.chain_verified = false;
                        ledger.verification_errors += 1;
                    }
                    expected_seq = entry.seq.saturating_add(1);
                    expected_prev = entry.entry_hash.clone();
                    ledger.next_seq = expected_seq;
                    ledger.last_hash = expected_prev.clone();
                    ledger.total_entries += 1;
                    ledger.note_seal(&entry);
                    ledger.entries.push_back(entry);
                    while ledger.entries.len() > MAX_IN_MEMORY {
                        ledger.entries.pop_front();
                    }
                }
                Err(_) => {
                    ledger.chain_verified = false;
                    ledger.verification_errors += 1;
                }
            }
        }
        ledger
    }

    pub fn key(&self) -> Option<Arc<LedgerKey>> {
        self.key.clone()
    }

    pub fn note_guitar(&mut self, source: &str, bytes: usize) {
        let t = now();
        match self.session.as_mut() {
            Some(s) if t.saturating_sub(s.last_at) <= HEIGHTENED_TIMEOUT_SECS => {
                s.sources.insert(source.to_string());
                s.last_at = t;
                s.bytes = s.bytes.saturating_add(bytes as u64);
            }
            _ => {
                let mut sources = BTreeSet::new();
                sources.insert(source.to_string());
                self.session = Some(GuitarSession {
                    sources,
                    started_at: t,
                    last_at: t,
                    bytes: bytes as u64,
                    last_ledger_at: None,
                    bytes_at_last_ledger: 0,
                });
            }
        }
    }

    pub fn is_heightened(&self) -> bool {
        self.session
            .as_ref()
            .is_some_and(|s| now().saturating_sub(s.last_at) <= HEIGHTENED_TIMEOUT_SECS)
    }

    /// Check if a guitar event should be sealed in the ledger (and optionally minted) now.
    pub fn poll_trigger(&mut self) -> Option<PendingEvent> {
        let t = now();
        let s = self.session.as_mut()?;
        let idle = t.saturating_sub(s.last_at);
        if idle > HEIGHTENED_TIMEOUT_SECS {
            let done = self.session.take().unwrap();
            if done.bytes > done.bytes_at_last_ledger || done.last_ledger_at.is_none() {
                return Some(PendingEvent {
                    event: "guitar_session_close".into(),
                    mode: "heightened".into(),
                    guitar_sources: done.sources.into_iter().collect(),
                    guitar_bytes: done.bytes,
                    duration_s: done.last_at.saturating_sub(done.started_at),
                    allow_mint: false,
                });
            }
            return None;
        }
        let due = match s.last_ledger_at {
            None => true,
            Some(last) => {
                t.saturating_sub(last) >= GUITAR_LEDGER_INTERVAL_SECS
                    && s.bytes > s.bytes_at_last_ledger
            }
        };
        if due {
            s.last_ledger_at = Some(t);
            s.bytes_at_last_ledger = s.bytes;
            let mint_ready = self
                .last_auto_mint_at
                .is_none_or(|m| t.saturating_sub(m) >= GUITAR_MINT_COOLDOWN_SECS);
            if mint_ready {
                self.last_auto_mint_at = Some(t);
            }
            return Some(PendingEvent {
                event: "guitar_heightened".into(),
                mode: "heightened".into(),
                guitar_sources: s.sources.iter().cloned().collect(),
                guitar_bytes: s.bytes,
                duration_s: t.saturating_sub(s.started_at),
                allow_mint: mint_ready,
            });
        }
        None
    }

    pub fn next_chain_head(&self) -> (u64, String) {
        (self.next_seq, self.last_hash.clone())
    }

    /// Writes the entry to disk first; the in-memory chain head only advances once
    /// the file has it, so a failed write can never desynchronize memory and file.
    pub fn append(&mut self, entry: LedgerEntry) -> Result<(), String> {
        if let Some(path) = self.path.as_ref() {
            append_jsonl(path, &entry).map_err(|e| format!("guitar_ledger write failed: {e}"))?;
        }
        if !entry.verified {
            self.chain_verified = false;
            self.verification_errors += 1;
        }
        self.next_seq = entry.seq.saturating_add(1);
        self.last_hash = entry.entry_hash.clone();
        self.total_entries += 1;
        self.note_seal(&entry);
        self.entries.push_back(entry);
        while self.entries.len() > MAX_IN_MEMORY {
            self.entries.pop_front();
        }
        Ok(())
    }

    fn note_seal(&mut self, entry: &LedgerEntry) {
        if let Some(id) = entry.key_id.as_ref() {
            self.seals.insert(id.clone(), (entry.seq, entry.entry_hash.clone(), entry.verified));
        }
    }

    pub fn seal_for_key_id(&self, key_id: &str) -> Option<(u64, String, bool)> {
        self.seals.get(key_id).cloned()
    }

    pub fn summary(&self) -> serde_json::Value {
        let heightened = self.is_heightened();
        let active_guitars: Vec<String> = if heightened {
            self.session
                .as_ref()
                .map(|s| s.sources.iter().cloned().collect())
                .unwrap_or_default()
        } else {
            vec![]
        };
        let last = self.entries.back();
        serde_json::json!({
            "mode": if heightened { "heightened" } else { "baseline" },
            "heightened": heightened,
            "active_guitars": active_guitars,
            "heightened_since": if heightened { self.session.as_ref().map(|s| s.started_at) } else { None },
            "session_bytes": if heightened { self.session.as_ref().map(|s| s.bytes).unwrap_or(0) } else { 0 },
            "entries": self.total_entries,
            "chain_verified": self.chain_verified,
            "verification_errors": self.verification_errors,
            "ledger_key_fingerprint": self.key.as_ref().map(|k| k.fingerprint.as_str()),
            "last_seq": last.map(|e| e.seq),
            "last_event": last.map(|e| e.event.as_str()),
            "last_at": last.map(|e| e.timestamp),
            "last_key_id": last.and_then(|e| e.key_id.as_deref()),
            "last_hash": last.map(|e| &e.entry_hash[..16.min(e.entry_hash.len())]),
            "last_guitar_sources": last.map(|e| e.guitar_sources.clone()).unwrap_or_default(),
        })
    }

    pub fn detail(&self) -> serde_json::Value {
        let recent: Vec<&LedgerEntry> = self.entries.iter().rev().take(50).collect();
        serde_json::json!({
            "summary": self.summary(),
            "entries": recent,
        })
    }
}

pub fn canonical_payload(
    seq: u64,
    prev_hash: &str,
    timestamp: u64,
    event: &str,
    mode: &str,
    guitar_sources: &[String],
    guitar_bytes: u64,
    duration_s: u64,
    pool_sources_active: &[String],
    stream_mcv: Option<f64>,
    stream_shannon: Option<f64>,
    stream_chi_square: Option<f64>,
    key_id: Option<&str>,
    pqc_algorithms: &[String],
    signer_public_hex: &str,
) -> String {
    let payload = serde_json::json!({
        "seq": seq,
        "prev_hash": prev_hash,
        "timestamp": timestamp,
        "event": event,
        "mode": mode,
        "guitar_sources": guitar_sources,
        "guitar_bytes": guitar_bytes,
        "duration_s": duration_s,
        "pool_sources_active": pool_sources_active,
        "stream_mcv": stream_mcv,
        "stream_shannon": stream_shannon,
        "stream_chi_square": stream_chi_square,
        "key_id": key_id,
        "pqc_algorithms": pqc_algorithms,
        "signer_public_hex": signer_public_hex,
    });
    serde_json::to_string(&payload).unwrap_or_default()
}

/// Chain hash covers both the signed canonical payload AND the ML-DSA-87 signature.
pub fn compute_entry_hash(payload_json: &str, signature_hex: &str) -> String {
    let mut h = Sha3_512::new();
    h.update(b"aoi/ledger-hash/v2\0");
    h.update(payload_json.as_bytes());
    h.update(b"\n");
    h.update(signature_hex.as_bytes());
    hex::encode(h.finalize())
}

pub fn verify_entry(
    entry: &LedgerEntry,
    expected_seq: u64,
    expected_prev_hash: &str,
    expected_public_hex: Option<&str>,
) -> bool {
    if entry.seq != expected_seq || entry.prev_hash != expected_prev_hash {
        return false;
    }
    if let Some(pk) = expected_public_hex {
        if entry.signer_public_hex != pk {
            return false;
        }
    }
    let payload = canonical_payload(
        entry.seq,
        &entry.prev_hash,
        entry.timestamp,
        &entry.event,
        &entry.mode,
        &entry.guitar_sources,
        entry.guitar_bytes,
        entry.duration_s,
        &entry.pool_sources_active,
        entry.stream_mcv,
        entry.stream_shannon,
        entry.stream_chi_square,
        entry.key_id.as_deref(),
        &entry.pqc_algorithms,
        &entry.signer_public_hex,
    );
    let expected_hash = compute_entry_hash(&payload, &entry.signature_hex);
    if entry.entry_hash != expected_hash {
        return false;
    }
    verify_ml_dsa_87(&entry.signer_public_hex, &payload, &entry.signature_hex)
}

pub fn fingerprint_from_public_hex(public_hex: &str) -> Result<String, String> {
    let bytes = hex::decode(public_hex).map_err(|_| "invalid signer_public_hex".to_string())?;
    Ok(hex::encode(&Sha3_512::digest(&bytes)[..16]))
}

/// Offline full-chain verifier for a guitar-ledger.jsonl file.
/// Checks genesis seq=1, unbroken prev_hash links, SHA3-512 entry hashes,
/// single consistent signer key across all entries, optional pinned fingerprint,
/// and ML-DSA-87 signatures over every canonical payload.
pub fn verify_ledger_file(
    path: &str,
    expected_fp: Option<&str>,
) -> Result<serde_json::Value, String> {
    let text = fs::read_to_string(path).map_err(|e| format!("read {path}: {e}"))?;
    let mut expected_seq = 1u64;
    let mut expected_prev = "0".repeat(128);
    let mut first_pk: Option<String> = None;
    let mut signer_fp: Option<String> = None;
    let mut count = 0u64;
    let mut head_seq: Option<u64> = None;
    let mut head_hash: Option<String> = None;
    let mut head_key_id: Option<String> = None;
    let mut head_timestamp: Option<u64> = None;
    let mut head_event: Option<String> = None;

    for (idx, line) in text.lines().enumerate() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let line_no = idx + 1;
        let entry: LedgerEntry = serde_json::from_str(trimmed)
            .map_err(|e| format!("line {line_no}: invalid JSON: {e}"))?;
        let entry_fp = fingerprint_from_public_hex(&entry.signer_public_hex)
            .map_err(|e| format!("line {line_no}: {e}"))?;
        if let Some(want_fp) = expected_fp {
            if !entry_fp.eq_ignore_ascii_case(want_fp.trim()) {
                return Err(format!(
                    "line {line_no} (seq #{}): signer fingerprint mismatch (got {entry_fp}, expected {})",
                    entry.seq,
                    want_fp.trim()
                ));
            }
        }
        if let Some(ref pk) = first_pk {
            if &entry.signer_public_hex != pk {
                return Err(format!(
                    "line {line_no} (seq #{}): signer public key changed mid-chain (got fp {entry_fp}, genesis fp {})",
                    entry.seq,
                    signer_fp.as_deref().unwrap_or("unknown")
                ));
            }
        } else {
            first_pk = Some(entry.signer_public_hex.clone());
            signer_fp = Some(entry_fp);
        }
        if !verify_entry(&entry, expected_seq, &expected_prev, first_pk.as_deref()) {
            return Err(format!(
                "line {line_no} (seq #{}): verification failed (expected seq #{expected_seq}, valid prev_hash, entry_hash, and ML-DSA-87 signature)",
                entry.seq
            ));
        }
        expected_seq = entry.seq.saturating_add(1);
        expected_prev = entry.entry_hash.clone();
        head_seq = Some(entry.seq);
        head_hash = Some(entry.entry_hash);
        head_key_id = entry.key_id;
        head_timestamp = Some(entry.timestamp);
        head_event = Some(entry.event);
        count += 1;
    }
    if count == 0 {
        return Err(format!("{path}: ledger file contains no entries"));
    }
    Ok(serde_json::json!({
        "file": path,
        "entries": count,
        "chain_verified": true,
        "signer_fingerprint": signer_fp,
        "fingerprint_pinned": expected_fp.is_some(),
        "head_seq": head_seq,
        "head_hash": head_hash,
        "head_timestamp": head_timestamp,
        "head_key_id": head_key_id,
        "head_event": head_event,
    }))
}

fn append_jsonl(path: &Path, entry: &LedgerEntry) -> std::io::Result<()> {
    let mut options = OpenOptions::new();
    options.create(true).append(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o640);
    }
    let mut file = options.open(path)?;
    let line = serde_json::to_string(entry).unwrap_or_default();
    file.write_all(line.as_bytes())?;
    file.write_all(b"\n")?;
    file.sync_all()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn persistent_key_chain_verifies_and_detects_tamper() {
        let path = std::env::temp_dir().join(format!("aoi-ledger-v2-{}.jsonl", std::process::id()));
        let _ = fs::remove_file(&path);
        let key = Arc::new(LedgerKey::from_seed([0x42u8; 32]));
        let mut l = GuitarLedger::load(Some(path.clone()), Some(key.clone()));
        assert!(!l.is_heightened());
        l.note_guitar("guitar-1", 512);
        assert!(l.is_heightened());
        let trig = l.poll_trigger().expect("first guitar packet triggers");
        assert!(trig.allow_mint);
        assert!(l.poll_trigger().is_none());

        let (seq, prev) = l.next_chain_head();
        let ts = now();
        let algos = vec!["ML-DSA-87".to_string()];
        let payload = canonical_payload(
            seq, &prev, ts, &trig.event, &trig.mode, &trig.guitar_sources,
            trig.guitar_bytes, trig.duration_s, &["os".into(), "guitar-1".into()],
            Some(5.9), Some(6.8), Some(12000.0), None, &algos, &key.public_hex,
        );
        let sig = key.sign(&payload).unwrap();
        let hash = compute_entry_hash(&payload, &sig);
        let mut entry = LedgerEntry {
            seq, prev_hash: prev, entry_hash: hash.clone(), timestamp: ts,
            event: trig.event, mode: trig.mode, guitar_sources: trig.guitar_sources,
            guitar_bytes: trig.guitar_bytes, duration_s: trig.duration_s,
            pool_sources_active: vec!["os".into(), "guitar-1".into()],
            stream_mcv: Some(5.9), stream_shannon: Some(6.8), stream_chi_square: Some(12000.0),
            key_id: None, pqc_algorithms: algos,
            signer_public_hex: key.public_hex.clone(), signature_hex: sig, verified: true,
        };
        assert!(verify_entry(&entry, 1, &"0".repeat(128), Some(&key.public_hex)));
        l.append(entry.clone()).unwrap();

        // Clean reload verifies whole chain with pinned key
        let reloaded = GuitarLedger::load(Some(path.clone()), Some(key.clone()));
        assert!(reloaded.chain_verified);
        assert_eq!(reloaded.verification_errors, 0);
        assert_eq!(reloaded.total_entries, 1);

        // Wrong pinned key fails verification
        let other_key = Arc::new(LedgerKey::from_seed([0x99u8; 32]));
        let wrong = GuitarLedger::load(Some(path.clone()), Some(other_key));
        assert!(!wrong.chain_verified);
        assert_eq!(wrong.verification_errors, 1);

        // Tampering payload fails verification even if re-hashed without key
        entry.guitar_bytes = 9999;
        assert!(!verify_entry(&entry, 1, &"0".repeat(128), Some(&key.public_hex)));
        let _ = fs::remove_file(&path);
    }

    #[test]
    fn verify_ledger_file_checks_chain_pin_and_tamper() {
        let path = std::env::temp_dir().join(format!("aoi-ledger-cli-test-{}.jsonl", std::process::id()));
        let _ = fs::remove_file(&path);
        let key = Arc::new(LedgerKey::from_seed([0x55u8; 32]));
        let mut l = GuitarLedger::load(Some(path.clone()), Some(key.clone()));

        for step in 0..2u64 {
            let (seq, prev) = l.next_chain_head();
            let ts = now() + step;
            let algos = vec!["ML-KEM-1024".to_string(), "ML-DSA-87".to_string(), "SLH-DSA-SHAKE-256f".to_string()];
            let kid = format!("key-{step}");
            let payload = canonical_payload(
                seq, &prev, ts, "manual_crystallize", "baseline", &[],
                0, 0, &["os".into(), "audio".into()],
                Some(6.1), Some(7.3), Some(8400.0), Some(&kid), &algos, &key.public_hex,
            );
            let sig = key.sign(&payload).unwrap();
            let hash = compute_entry_hash(&payload, &sig);
            l.append(LedgerEntry {
                seq, prev_hash: prev, entry_hash: hash, timestamp: ts,
                event: "manual_crystallize".into(), mode: "baseline".into(),
                guitar_sources: vec![], guitar_bytes: 0, duration_s: 0,
                pool_sources_active: vec!["os".into(), "audio".into()],
                stream_mcv: Some(6.1), stream_shannon: Some(7.3), stream_chi_square: Some(8400.0),
                key_id: Some(kid), pqc_algorithms: algos,
                signer_public_hex: key.public_hex.clone(), signature_hex: sig, verified: true,
            }).unwrap();
        }

        let pstr = path.to_str().unwrap();
        let ok = verify_ledger_file(pstr, Some(&key.fingerprint)).expect("pinned chain verifies");
        assert_eq!(ok["entries"], 2);
        assert_eq!(ok["chain_verified"], true);
        assert_eq!(ok["head_seq"], 2);
        assert_eq!(ok["head_event"], "manual_crystallize");
        assert_eq!(l.seal_for_key_id("key-1").map(|s| s.0), Some(2));
        assert_eq!(GuitarLedger::load(Some(path.clone()), Some(key.clone())).seal_for_key_id("key-0").map(|s| s.0), Some(1));
        assert_eq!(ok["signer_fingerprint"], key.fingerprint);

        // Wrong pinned fingerprint must fail
        assert!(verify_ledger_file(pstr, Some("00000000000000000000000000000000")).is_err());

        // Tampered file must fail
        let tampered = fs::read_to_string(&path).unwrap().replace("key-1", "key-9");
        fs::write(&path, tampered).unwrap();
        assert!(verify_ledger_file(pstr, Some(&key.fingerprint)).is_err());

        let _ = fs::remove_file(&path);
    }
}
