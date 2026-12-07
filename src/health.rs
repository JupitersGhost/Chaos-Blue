//! Continuous health tests: NIST SP 800-90B Section 4.4 RCT & APT when calibrated
//! with an assessed min-entropy H (bits/byte), or conservative diagnostic cutoffs
//! (RCT=32, APT=64) for uncredited supplemental streams.

use serde::Serialize;

pub const APT_WINDOW: usize = 512;

#[derive(Clone, Copy, Serialize)]
pub struct HealthSnapshot {
    pub calibrated_90b: bool,
    pub rct_cutoff: usize,
    pub apt_cutoff: usize,
    pub rct_failures: u64,
    pub apt_failures: u64,
    pub warmed_up: bool,
    pub failed: bool,
}

pub struct Health {
    last: Option<u8>,
    run: usize,
    apt_ref: Option<u8>,
    apt_ref_count: usize,
    count: [u16; 256],
    window: usize,
    seen: usize,
    failed: bool,
    pub calibrated_90b: bool,
    pub rct_cutoff: usize,
    pub apt_cutoff: usize,
    pub rct_failures: u64,
    pub apt_failures: u64,
}

impl Default for Health {
    fn default() -> Self {
        // Conservative diagnostic defaults for uncredited supplemental streams.
        Self::with_cutoffs(32, 64, false)
    }
}

impl Health {
    pub fn with_cutoffs(rct_cutoff: usize, apt_cutoff: usize, calibrated_90b: bool) -> Self {
        Self {
            last: None,
            run: 0,
            apt_ref: None,
            apt_ref_count: 0,
            count: [0; 256],
            window: 0,
            seen: 0,
            failed: false,
            calibrated_90b,
            rct_cutoff: rct_cutoff.max(2),
            apt_cutoff: apt_cutoff.clamp(2, APT_WINDOW),
            rct_failures: 0,
            apt_failures: 0,
        }
    }

    /// Derive exact NIST SP 800-90B Section 4.4 RCT & APT cutoffs from assessed H (bits/byte)
    /// and false-positive rate alpha = 2^(-alpha_bits).
    pub fn new_90b(h_per_byte: f64, alpha_bits: f64) -> Self {
        let h = h_per_byte.clamp(0.1, 8.0);
        let a = alpha_bits.clamp(20.0, 40.0);
        let rct = rct_cutoff_90b(h, a);
        let apt = apt_cutoff_90b(APT_WINDOW, 2.0f64.powf(-h), 2.0f64.powf(-a));
        Self::with_cutoffs(rct, apt, true)
    }

    pub fn snapshot(&self) -> HealthSnapshot {
        HealthSnapshot {
            calibrated_90b: self.calibrated_90b,
            rct_cutoff: self.rct_cutoff,
            apt_cutoff: self.apt_cutoff,
            rct_failures: self.rct_failures,
            apt_failures: self.apt_failures,
            warmed_up: self.seen >= 1024,
            failed: self.failed,
        }
    }

    pub fn check(&mut self, bytes: &[u8]) -> Result<bool, &'static str> {
        if self.failed {
            return Err("quarantined; waiting for auto-reset or manual reset");
        }
        for &b in bytes {
            // SP 800-90B Section 4.4.1 Repetition Count Test (RCT)
            self.run = if self.last == Some(b) {
                self.run + 1
            } else {
                1
            };
            self.last = Some(b);
            if self.run >= self.rct_cutoff {
                self.rct_failures += 1;
                self.failed = true;
                return Err("SP 800-90B RCT repetition limit exceeded");
            }

            // SP 800-90B Section 4.4.2 Adaptive Proportion Test (APT, W=512)
            if self.window == 0 {
                self.apt_ref = Some(b);
                self.apt_ref_count = 1;
            } else if self.apt_ref == Some(b) {
                self.apt_ref_count += 1;
            }
            self.count[b as usize] += 1;
            self.window += 1;
            self.seen += 1;

            // For 90B calibrated sources check exact Section 4.4.2 reference symbol count;
            // also check max-symbol proportion so any biased non-initial symbol is caught.
            // The extra all-symbol check is stricter than 90B, so its false-alarm rate is a
            // union over symbols: roughly 2^H x alpha in the worst case (only 2^H symbols
            // can reach probability 2^-H), about 4x of 2^-30 at H = 2. Revisit before
            // calibrating a source at high H (e.g. H >= 6).
            let apt_trip = if self.calibrated_90b {
                self.apt_ref_count >= self.apt_cutoff || (self.count[b as usize] as usize) >= self.apt_cutoff
            } else {
                (self.count[b as usize] as usize) > self.apt_cutoff
            };
            if apt_trip {
                self.apt_failures += 1;
                self.failed = true;
                return Err("SP 800-90B APT proportion limit exceeded");
            }
            if self.window == APT_WINDOW {
                self.count = [0; 256];
                self.apt_ref = None;
                self.apt_ref_count = 0;
                self.window = 0;
            }
        }
        Ok(self.seen >= 1024)
    }
}

/// NIST SP 800-90B Section 4.4.1: C = 1 + ceil(-log2(alpha) / H).
pub fn rct_cutoff_90b(h_per_byte: f64, alpha_bits: f64) -> usize {
    1 + (alpha_bits / h_per_byte).ceil() as usize
}

/// NIST SP 800-90B (final, Jan 2018) Section 4.4.2: C = 1 + CRITBINOM(W, 2^-H, 1 - alpha),
/// with W = 512 for non-binary samples. The count B includes the reference sample itself,
/// which is why the binomial uses W trials, not W - 1. These values reproduce Table 2 of
/// SP 800-90B exactly (H=1: 311, H=2: 177, H=4: 62, H=8: 13 at alpha = 2^-20).
/// Uses log-space binomial PMF accumulation for numerical stability at small alpha.
pub fn apt_cutoff_90b(window: usize, p: f64, alpha: f64) -> usize {
    let n = window;
    let q = (1.0 - p).max(1e-15);
    let ln_p = p.max(1e-15).ln();
    let ln_q = q.ln();
    // Precompute log factorials
    let mut ln_fact = vec![0.0f64; n + 1];
    for i in 1..=n {
        ln_fact[i] = ln_fact[i - 1] + (i as f64).ln();
    }
    // Sum upper tail from k = n down to 0 until tail > alpha
    let mut tail = 0.0f64;
    for k in (0..=n).rev() {
        let ln_pmf = ln_fact[n] - ln_fact[k] - ln_fact[n - k]
            + (k as f64) * ln_p
            + ((n - k) as f64) * ln_q;
        tail += ln_pmf.exp();
        if tail > alpha {
            // P(X >= k) > alpha but P(X >= k + 1) <= alpha, so CRITBINOM = k and cutoff C = 1 + k
            return (k + 1).min(window);
        }
    }
    window
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn stuck_and_latched() {
        let mut h = Health::default();
        assert!(h.check(&[7; 32]).is_err());
        assert!(h.check(&(0..=255).collect::<Vec<_>>()).is_err());
    }
    #[test]
    fn startup_and_cross_packet_run() {
        let mut h = Health::default();
        let data: Vec<u8> = (0..1024).map(|n| (n % 256) as u8).collect();
        assert!(!h.check(&data[..512]).unwrap());
        assert!(h.check(&data[512..]).unwrap());
        assert!(h.check(&[3; 20]).is_ok());
        assert!(h.check(&[3; 12]).is_err());
    }
    #[test]
    fn biased_but_not_stuck() {
        let mut h = Health::default();
        let b: Vec<_> = (0..512)
            .map(|n| if n % 2 == 0 { 0 } else { (n % 251) as u8 })
            .collect();
        assert!(h.check(&b).is_err());
    }
    #[test]
    fn nist_90b_cutoffs_match_formula() {
        // H = 2.0, alpha = 2^-20 -> RCT = 1 + ceil(20/2) = 11; APT = 1 + CRITBINOM(512, 0.25, 1 - 2^-20) = 177
        assert_eq!(rct_cutoff_90b(2.0, 20.0), 11);
        let apt20 = apt_cutoff_90b(512, 0.25, 2.0f64.powf(-20.0));
        assert_eq!(apt20, 177);
        // H = 2.0, alpha = 2^-30 -> RCT = 16; APT = 190 (exact rational reference)
        assert_eq!(rct_cutoff_90b(2.0, 30.0), 16);
        let apt30 = apt_cutoff_90b(512, 0.25, 2.0f64.powf(-30.0));
        assert_eq!(apt30, 190);
        // H = 1.0, alpha = 2^-30 -> APT = 325; H = 4.0 -> 71 (both checked against exact rational arithmetic)
        assert_eq!(apt_cutoff_90b(512, 0.5, 2.0f64.powf(-30.0)), 325);
        assert_eq!(apt_cutoff_90b(512, 2.0f64.powf(-4.0), 2.0f64.powf(-30.0)), 71);
        let h90 = Health::new_90b(2.0, 30.0);
        assert!(h90.calibrated_90b);
        assert_eq!(h90.rct_cutoff, 16);
        assert_eq!(h90.apt_cutoff, apt30);
    }
}
