//! Time-aligned pairwise statistical independence monitor for raw byte streams.
//! Compares only raw byte streams (os, audio, esp32, guitar-*), aligned by 1-second
//! timestamp bucket, using Pearson r and a 200-trial permutation test on 4x4 binned
//! Mutual Information (removing finite-sample upward bias).

use serde::Serialize;
use std::collections::BTreeMap;

const MAX_BUCKETS: usize = 512;
const MIN_ALIGNED: usize = 32;
const PERM_TRIALS: usize = 200;

#[derive(Clone, Serialize)]
pub struct PairMetric {
    pub source_a: String,
    pub source_b: String,
    pub aligned_seconds: usize,
    pub pearson_r: f64,
    pub mi_excess_bits: f64,
    pub mi_null_p99_bits: f64,
    pub p_value: f64,
    pub assessment: &'static str,
}

#[derive(Default)]
pub struct IndependenceMonitor {
    /// Timestamp (unix sec) -> 2-bit quartile bin (0..3) per raw byte-stream source.
    buckets: BTreeMap<String, BTreeMap<u64, u8>>,
}

impl IndependenceMonitor {
    pub fn push(&mut self, source: &str, t: u64, bytes: &[u8]) {
        if bytes.is_empty() {
            return;
        }
        // Only compare raw byte streams; exclude zero-padded counters (timing/ethernet/nvme).
        if !matches!(source, "os" | "audio" | "esp32") && !source.starts_with("guitar-") {
            return;
        }
        // Use the first byte's top 2 bits (0..3) as a single representative sample for second `t`.
        // Known limit: this is a fast online screen. It cannot see coupling confined to
        // lower bits or later bytes of a packet (XOR-folding the packet would hide partial
        // coupling instead); offline tests on raw dumps remain the real check.
        let bin = bytes[0] >> 6;
        let map = self.buckets.entry(source.to_string()).or_default();
        map.insert(t, bin);
        while map.len() > MAX_BUCKETS {
            if let Some(&oldest) = map.keys().next() {
                map.remove(&oldest);
            } else {
                break;
            }
        }
    }

    pub fn report(&self) -> serde_json::Value {
        let names: Vec<&String> = self
            .buckets
            .iter()
            .filter(|(_, m)| m.len() >= MIN_ALIGNED)
            .map(|(k, _)| k)
            .collect();
        let mut pairs = Vec::new();
        for i in 0..names.len() {
            for j in (i + 1)..names.len() {
                let ma = &self.buckets[names[i]];
                let mb = &self.buckets[names[j]];
                let mut va = Vec::new();
                let mut vb = Vec::new();
                for (ts, &a_bin) in ma {
                    if let Some(&b_bin) = mb.get(ts) {
                        va.push(a_bin);
                        vb.push(b_bin);
                    }
                }
                if va.len() < MIN_ALIGNED {
                    continue;
                }
                let (r, mi_excess, null_p99, p_val) = analyze_aligned(&va, &vb);
                let assessment = if r.abs() >= 0.35 || (p_val <= 0.01 && mi_excess >= 0.15) {
                    "correlated"
                } else if r.abs() >= 0.25 || p_val <= 0.01 {
                    "mild coupling"
                } else {
                    "independent"
                };
                pairs.push(PairMetric {
                    source_a: names[i].clone(),
                    source_b: names[j].clone(),
                    aligned_seconds: va.len(),
                    pearson_r: round4(r),
                    mi_excess_bits: round4(mi_excess),
                    mi_null_p99_bits: round4(null_p99),
                    p_value: round4(p_val),
                    assessment,
                });
            }
        }
        serde_json::json!({
            "sources_monitored": names,
            "pairs": pairs,
            "note": "Time-aligned (1s buckets) raw byte-stream pairs only (counters excluded). Mutual Information uses 4x4 bins with a 200-trial permutation null test to remove finite-sample bias.",
        })
    }
}

fn round4(v: f64) -> f64 {
    (v * 10_000.0).round() / 10_000.0
}

fn mutual_info_4x4(a: &[u8], b: &[u8]) -> f64 {
    let n = a.len() as f64;
    let mut joint = [[0u32; 4]; 4];
    let mut ma = [0u32; 4];
    let mut mb = [0u32; 4];
    for (&x, &y) in a.iter().zip(b.iter()) {
        let xi = (x & 3) as usize;
        let yi = (y & 3) as usize;
        joint[xi][yi] += 1;
        ma[xi] += 1;
        mb[yi] += 1;
    }
    let mut mi = 0.0;
    for i in 0..4 {
        if ma[i] == 0 { continue; }
        let pa = ma[i] as f64 / n;
        for j in 0..4 {
            let c = joint[i][j];
            if c == 0 { continue; }
            let pb = mb[j] as f64 / n;
            let pab = c as f64 / n;
            mi += pab * (pab / (pa * pb)).log2();
        }
    }
    mi.max(0.0)
}

fn pearson_r(a: &[u8], b: &[u8]) -> f64 {
    let n = a.len() as f64;
    let mean_a = a.iter().map(|&v| v as f64).sum::<f64>() / n;
    let mean_b = b.iter().map(|&v| v as f64).sum::<f64>() / n;
    let mut cov = 0.0;
    let mut va = 0.0;
    let mut vb = 0.0;
    for (&x, &y) in a.iter().zip(b.iter()) {
        let dx = x as f64 - mean_a;
        let dy = y as f64 - mean_b;
        cov += dx * dy;
        va += dx * dx;
        vb += dy * dy;
    }
    let denom = (va * vb).sqrt();
    if denom > 1e-12 { cov / denom } else { 0.0 }
}

fn analyze_aligned(a: &[u8], b: &[u8]) -> (f64, f64, f64, f64) {
    let r = pearson_r(a, b);
    let mi_raw = mutual_info_4x4(a, b);
    // Deterministic 200-trial Fisher-Yates permutation test for the null MI distribution.
    let mut shuffled = b.to_vec();
    let mut state: u64 = 0x9E37_79B9_7F4A_7C15 ^ (a.len() as u64);
    let mut null_mis = Vec::with_capacity(PERM_TRIALS);
    let mut ge_count = 0usize;
    for _ in 0..PERM_TRIALS {
        for i in (1..shuffled.len()).rev() {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            let j = (state as usize) % (i + 1);
            shuffled.swap(i, j);
        }
        let m = mutual_info_4x4(a, &shuffled);
        if m >= mi_raw {
            ge_count += 1;
        }
        null_mis.push(m);
    }
    null_mis.sort_by(|x, y| x.total_cmp(y));
    let null_mean = null_mis.iter().sum::<f64>() / PERM_TRIALS as f64;
    let null_p99 = null_mis[(PERM_TRIALS * 99 / 100).min(PERM_TRIALS - 1)];
    let p_val = (ge_count + 1) as f64 / (PERM_TRIALS + 1) as f64;
    let mi_excess = (mi_raw - null_mean).max(0.0);
    (r, mi_excess, null_p99, p_val)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn passes_independent_csprng_and_flags_correlated_streams() {
        let mut m = IndependenceMonitor::default();
        let mut buf_a = [0u8; 256];
        let mut buf_b = [0u8; 256];
        getrandom::getrandom(&mut buf_a).unwrap();
        getrandom::getrandom(&mut buf_b).unwrap();
        for t in 0..256u64 {
            m.push("os", 1000 + t, &[buf_a[t as usize]]);
            m.push("audio", 1000 + t, &[buf_b[t as usize]]);
            m.push("esp32", 1000 + t, &[buf_a[t as usize]]); // identical to os
            m.push("ethernet", 1000 + t, &[(t % 256) as u8]); // counter: excluded
        }
        let rep = m.report();
        let monitored = rep["sources_monitored"].as_array().unwrap();
        assert!(!monitored.iter().any(|v| v == "ethernet"));
        let pairs = rep["pairs"].as_array().unwrap();
        let os_audio = pairs.iter().find(|p| p["source_a"] == "audio" && p["source_b"] == "os").unwrap();
        assert_eq!(os_audio["assessment"], "independent");
        assert!(os_audio["mi_excess_bits"].as_f64().unwrap() < 0.10);
        let os_esp = pairs.iter().find(|p| p["source_a"] == "esp32" && p["source_b"] == "os").unwrap();
        assert_eq!(os_esp["assessment"], "correlated");
        assert!(os_esp["pearson_r"].as_f64().unwrap() > 0.99);
    }
}
