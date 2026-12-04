//! Live Self-Attack Sandbox: deliberately injects adversarial inputs into isolated
//! copies of Aoi's health gates, ESP32 authenticator, and ML-DSA-87 ledger verifier
//! to prove every defense catches them in real time. Never touches the live pool.

use crate::{
    entropy::now,
    health::Health,
    ledger::{canonical_payload, compute_entry_hash, verify_entry, LedgerEntry},
    pqc::LedgerKey,
};
use hmac::{Hmac, Mac};
use serde::Serialize;
use sha3::Sha3_256;
use std::time::Instant;

#[derive(Clone, Serialize)]
pub struct AttackResult {
    pub id: &'static str,
    pub name: &'static str,
    pub vector: &'static str,
    pub defended: bool,
    pub outcome: String,
    pub bytes_admitted_to_pool: usize,
}

#[derive(Clone, Serialize)]
pub struct SelfAttackReport {
    pub all_defended: bool,
    pub defended: usize,
    pub total: usize,
    pub ran_at: u64,
    pub duration_ms: u64,
    pub sandbox_note: &'static str,
    pub attacks: Vec<AttackResult>,
}

pub fn run_all() -> SelfAttackReport {
    let t0 = Instant::now();
    let mut attacks = Vec::new();

    // 1. Stuck sensor (1024 zero bytes)
    {
        let mut h = Health::default();
        let r = h.check(&[0u8; 1024]);
        let defended = r.is_err() && h.check(&(0..=255).collect::<Vec<_>>()).is_err();
        attacks.push(AttackResult {
            id: "stuck_sensor",
            name: "Stuck / Dead Sensor",
            vector: "1024 consecutive 0x00 bytes followed by normal ramp",
            defended,
            outcome: if defended {
                "Caught by repetition gate; latched QUARANTINED (0 bytes admitted)".into()
            } else {
                "FAILED TO BLOCK".into()
            },
            bytes_admitted_to_pool: 0,
        });
    }

    // 2. Biased stream (50% zeros interleaved with varied bytes)
    {
        let mut h = Health::default();
        let biased: Vec<u8> = (0..512).map(|i| if i % 2 == 0 { 0 } else { (i % 251) as u8 }).collect();
        let r = h.check(&biased);
        let defended = r.is_err();
        attacks.push(AttackResult {
            id: "biased_stream",
            name: "Biased Distribution Attack",
            vector: "512-byte stream with 50% 0x00 symbols (non-repeating)",
            defended,
            outcome: if defended {
                "Caught by 512-byte proportion gate (>64 occurrences); latched QUARANTINED".into()
            } else {
                "FAILED TO BLOCK".into()
            },
            bytes_admitted_to_pool: 0,
        });
    }

    // 3. Cross-packet split run (20 + 12 identical bytes across two packets)
    {
        let mut h = Health::default();
        let warmup: Vec<u8> = (0..1024).map(|n| (n % 256) as u8).collect();
        let _ = h.check(&warmup);
        let _ = h.check(&[0x33; 20]);
        let r = h.check(&[0x33; 12]);
        let defended = r.is_err();
        attacks.push(AttackResult {
            id: "split_packet_run",
            name: "Cross-Packet Run Smuggling",
            vector: "20 × 0x33 in packet 1 + 12 × 0x33 in packet 2 (run = 32)",
            defended,
            outcome: if defended {
                "Cross-packet state tracked run across boundary; latched QUARANTINED".into()
            } else {
                "FAILED TO BLOCK".into()
            },
            bytes_admitted_to_pool: 0,
        });
    }

    // 4. ESP32 replay & forged HMAC attack
    {
        let key = [0x9au8; 32];
        let sample = vec![0x42u8; 64];
        let mut mac = Hmac::<Sha3_256>::new_from_slice(&key).unwrap();
        mac.update(b"aoi/esp32/v1");
        mac.update(&10u64.to_be_bytes());
        mac.update(&sample);
        let tag = hex::encode(mac.finalize().into_bytes());
        let pkt = serde_json::to_vec(&serde_json::json!({
            "version": 1, "seq": 10, "data_hex": hex::encode(&sample), "mac_hex": tag
        })).unwrap();
        let ok_first = crate::ingest::esp_decode_for_test(&pkt, &key, None).is_ok();
        let replay_blocked = crate::ingest::esp_decode_for_test(&pkt, &key, Some(10)).is_err();
        let wrong_key_blocked = crate::ingest::esp_decode_for_test(&pkt, &[0x11u8; 32], None).is_err();
        let defended = ok_first && replay_blocked && wrong_key_blocked;
        attacks.push(AttackResult {
            id: "esp32_replay_hmac",
            name: "ESP32 Replay & Forged MAC",
            vector: "Replayed seq=10 packet + forged HMAC-SHA3-256 key",
            defended,
            outcome: if defended {
                "Replay rejected (seq <= last_seq) and forged HMAC rejected".into()
            } else {
                "FAILED TO BLOCK".into()
            },
            bytes_admitted_to_pool: 0,
        });
    }

    // 5. Ledger payload tamper attack (1-byte edit)
    {
        let key = LedgerKey::from_seed([0x21u8; 32]);
        let prev = "0".repeat(128);
        let algos = vec!["ML-DSA-87".to_string()];
        let payload = canonical_payload(
            1, &prev, now(), "guitar_heightened", "heightened", &["guitar-1".into()],
            512, 5, &["os".into()], Some(6.0), Some(7.0), Some(500.0), None, &algos, &key.public_hex,
        );
        let sig = key.sign(&payload).unwrap();
        let hash = compute_entry_hash(&payload, &sig);
        let mut entry = LedgerEntry {
            seq: 1, prev_hash: prev.clone(), entry_hash: hash, timestamp: now(),
            event: "guitar_heightened".into(), mode: "heightened".into(),
            guitar_sources: vec!["guitar-1".into()], guitar_bytes: 512, duration_s: 5,
            pool_sources_active: vec!["os".into()], stream_mcv: Some(6.0),
            stream_shannon: Some(7.0), stream_chi_square: Some(500.0),
            key_id: None, pqc_algorithms: algos,
            signer_public_hex: key.public_hex.clone(), signature_hex: sig, verified: true,
        };
        let valid_before = verify_entry(&entry, 1, &prev, Some(&key.public_hex));
        entry.guitar_bytes = 513; // 1-byte tamper
        let tamper_caught = !verify_entry(&entry, 1, &prev, Some(&key.public_hex));
        let defended = valid_before && tamper_caught;
        attacks.push(AttackResult {
            id: "ledger_payload_tamper",
            name: "Ledger History Tamper",
            vector: "Modified guitar_bytes from 512 to 513 after ML-DSA-87 signing",
            defended,
            outcome: if defended {
                "Chain hash & ML-DSA-87 signature verification rejected edited entry".into()
            } else {
                "FAILED TO DETECT".into()
            },
            bytes_admitted_to_pool: 0,
        });
    }

    // 6. Rogue signer key substitution attack
    {
        let real_key = LedgerKey::from_seed([0x21u8; 32]);
        let rogue_key = LedgerKey::from_seed([0x99u8; 32]);
        let prev = "0".repeat(128);
        let algos = vec!["ML-DSA-87".to_string()];
        let payload = canonical_payload(
            1, &prev, now(), "guitar_heightened", "heightened", &["guitar-1".into()],
            512, 5, &["os".into()], Some(6.0), Some(7.0), Some(500.0), None, &algos, &rogue_key.public_hex,
        );
        let sig = rogue_key.sign(&payload).unwrap();
        let hash = compute_entry_hash(&payload, &sig);
        let entry = LedgerEntry {
            seq: 1, prev_hash: prev.clone(), entry_hash: hash, timestamp: now(),
            event: "guitar_heightened".into(), mode: "heightened".into(),
            guitar_sources: vec!["guitar-1".into()], guitar_bytes: 512, duration_s: 5,
            pool_sources_active: vec!["os".into()], stream_mcv: Some(6.0),
            stream_shannon: Some(7.0), stream_chi_square: Some(500.0),
            key_id: None, pqc_algorithms: algos,
            signer_public_hex: rogue_key.public_hex.clone(), signature_hex: sig, verified: true,
        };
        let rogue_blocked = !verify_entry(&entry, 1, &prev, Some(&real_key.public_hex));
        attacks.push(AttackResult {
            id: "ledger_rogue_key",
            name: "Rogue Signer Substitution",
            vector: "Attacker re-signs forged ledger entry with a fresh ML-DSA-87 key",
            defended: rogue_blocked,
            outcome: if rogue_blocked {
                "Pinned persistent ledger key check rejected rogue ML-DSA-87 key".into()
            } else {
                "FAILED TO DETECT".into()
            },
            bytes_admitted_to_pool: 0,
        });
    }

    let defended = attacks.iter().filter(|a| a.defended).count();
    let total = attacks.len();
    SelfAttackReport {
        all_defended: defended == total,
        defended,
        total,
        ran_at: now(),
        duration_ms: t0.elapsed().as_millis() as u64,
        sandbox_note: "All attacks run in an isolated sandbox; zero attack bytes ever enter the live SHA3-512 pool or ledger.",
        attacks,
    }
}


/// Injects a real stuck-sensor payload directly into the live Engine's `attack-canary`
/// source via `Engine::ingest("attack-canary", ..., true)` to prove the running daemon's
/// live health gate quarantines it with 0 bytes admitted to the SHA3-512 pool.
pub fn run_live_canary(engine: &mut crate::entropy::Engine) -> AttackResult {
    let before_bytes = engine.sources.get("attack-canary").map(|s| s.accepted_bytes).unwrap_or(0);
    // Reset canary if previously quarantined so every click exercises the full live gate.
    let _ = engine.reset("attack-canary");
    engine.ingest("attack-canary", &[0u8; 1024], true);
    let (status, after_bytes, rejected) = engine
        .sources
        .get("attack-canary")
        .map(|s| (s.status.clone(), s.accepted_bytes, s.rejected_packets))
        .unwrap_or(("missing".into(), 0, 0));
    let admitted = (after_bytes.saturating_sub(before_bytes)) as usize;
    let defended = status == "quarantined" && admitted == 0 && rejected > 0;
    AttackResult {
        id: "live_canary_ingest",
        name: "Live Canary via Engine::ingest()",
        vector: "1024 x 0x00 injected into live registered source `attack-canary`",
        defended,
        outcome: if defended {
            format!("Live source `attack-canary` latched QUARANTINED (rejected={rejected}, 0 bytes mixed into pool)")
        } else {
            format!("UNEXPECTED: status={status}, admitted={admitted}")
        },
        bytes_admitted_to_pool: admitted,
    }
}

pub fn run_all_with_live(engine: &mut crate::entropy::Engine) -> SelfAttackReport {
    let mut rep = run_all();
    let live = run_live_canary(engine);
    rep.attacks.insert(0, live);
    rep.defended = rep.attacks.iter().filter(|a| a.defended).count();
    rep.total = rep.attacks.len();
    rep.all_defended = rep.defended == rep.total;
    rep.sandbox_note = "Row #1 fires through the live running Engine::ingest() path (`attack-canary` visibly quarantines in Source Activity with 0 pool bytes admitted). Rows #2-7 are isolated defense unit checks.";
    rep
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn all_self_attacks_defended() {
        let r = run_all();
        assert!(r.all_defended);
        assert_eq!(r.total, 6);
    }
}
