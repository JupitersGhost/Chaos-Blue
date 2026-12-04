//! Fixed-vector Known-Answer Tests (KAT) for Aoi's compiled cryptographic primitives.
//! Every check verifies exact output bytes (or SHA3-512 of full key bytes) against
//! official NIST FIPS 202 / CAVP / ACVP fixed vectors (FIPS 203, 204, 205, SP 800-38D).

use crate::entropy::now;
use aes_gcm::{
    aead::{Aead, KeyInit, Payload},
    Aes256Gcm, Nonce,
};
use fips205::{
    slh_dsa_shake_256f,
    traits::{KeyGen as SlhKeyGen, SerDes as SlhSerDes, Signer as SlhSigner, Verifier as SlhVerifier},
    CryptoRng, RngCore, RngError,
};
use hmac::{Hmac, Mac};
use ml_dsa::{
    signature::{Keypair, Signer, Verifier},
    MlDsa87, Signature, SigningKey,
};
use ml_kem::{kem::Decapsulate, EncapsulateDeterministic, EncodedSizeUser, KemCore, MlKem1024};
use serde::Serialize;
use sha3::{Digest, Sha3_256, Sha3_512};
use std::time::Instant;

#[derive(Clone, Serialize)]
pub struct KatCheck {
    pub id: &'static str,
    pub standard: &'static str,
    pub vector_source: &'static str,
    pub passed: bool,
    pub detail: String,
    pub duration_ms: u64,
}

#[derive(Clone, Serialize)]
pub struct KatReport {
    pub all_passed: bool,
    pub passed: usize,
    pub total: usize,
    pub ran_at: u64,
    pub duration_ms: u64,
    pub checks: Vec<KatCheck>,
}

struct KatRng<'a> {
    seed: &'a [u8],
    pos: usize,
}
impl RngCore for KatRng<'_> {
    fn next_u32(&mut self) -> u32 {
        let mut b = [0u8; 4];
        self.fill_bytes(&mut b);
        u32::from_le_bytes(b)
    }
    fn next_u64(&mut self) -> u64 {
        let mut b = [0u8; 8];
        self.fill_bytes(&mut b);
        u64::from_le_bytes(b)
    }
    fn fill_bytes(&mut self, dest: &mut [u8]) {
        dest.copy_from_slice(&self.seed[self.pos..self.pos + dest.len()]);
        self.pos += dest.len();
    }
    fn try_fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), RngError> {
        self.fill_bytes(dest);
        Ok(())
    }
}
impl CryptoRng for KatRng<'_> {}

fn timed<F: FnOnce() -> Result<String, String>>(
    id: &'static str,
    standard: &'static str,
    vector_source: &'static str,
    f: F,
) -> KatCheck {
    let t0 = Instant::now();
    match f() {
        Ok(detail) => KatCheck {
            id,
            standard,
            vector_source,
            passed: true,
            detail,
            duration_ms: t0.elapsed().as_millis() as u64,
        },
        Err(detail) => KatCheck {
            id,
            standard,
            vector_source,
            passed: false,
            detail,
            duration_ms: t0.elapsed().as_millis() as u64,
        },
    }
}

pub fn run_all() -> KatReport {
    let total_t0 = Instant::now();
    let checks = vec![
        // 1. Official NIST FIPS 202 SHA3-512("abc") vector
        timed("sha3_512_abc", "NIST FIPS 202", "NIST FIPS 202 fixed vector", || {
            let got = hex::encode(Sha3_512::digest(b"abc"));
            let want = "b751850b1a57168a5693cd924b6b096e08f621827444f70d884f5d0240d2712e10e116e9192af3c91a7ec57647e3934057340b4cf408d5a56592f8274eec53f0";
            if got == want {
                Ok("Exact 64-byte digest match against FIPS 202 SHA3-512(\"abc\")".into())
            } else {
                Err("SHA3-512 vector mismatch".into())
            }
        }),
        // 2. Official NIST FIPS 202 SHA3-512("") empty vector
        timed("sha3_512_empty", "NIST FIPS 202", "NIST FIPS 202 fixed vector", || {
            let got = hex::encode(Sha3_512::digest(b""));
            let want = "a69f73cca23a9ac5c8b567dc185a756e97c982164fe25859e0d1dcc1475c80a615b2123af1f5f94c11e3e9402c3ac558f500199d95b6d3e301758586281dcd26";
            if got == want {
                Ok("Exact 64-byte digest match against FIPS 202 SHA3-512(\"\")".into())
            } else {
                Err("SHA3-512 empty vector mismatch".into())
            }
        }),
        // 3. HMAC-SHA3-256 independent fixed reference vector (Python hashlib) + tamper check
        timed("hmac_sha3_256", "FIPS 198-1 + FIPS 202", "Independent Python hashlib fixed vector", || {
            let key = [0x0bu8; 32];
            let mut mac = <Hmac<Sha3_256> as Mac>::new_from_slice(&key).map_err(|_| "key")?;
            mac.update(b"aoi/esp32/v1");
            mac.update(&1u64.to_be_bytes());
            mac.update(b"kat-payload");
            let tag = mac.finalize().into_bytes();
            let want = "4c16e760d05d6a34186404fd323b9d96baadddc640882d7ffa34b42356bb4173";
            if hex::encode(&tag) != want {
                return Err("HMAC-SHA3-256 fixed vector mismatch".into());
            }
            let mut bad = tag;
            bad[0] ^= 0x01;
            let mut v2 = <Hmac<Sha3_256> as Mac>::new_from_slice(&key).map_err(|_| "key")?;
            v2.update(b"aoi/esp32/v1");
            v2.update(&1u64.to_be_bytes());
            v2.update(b"kat-payload");
            if v2.verify_slice(&bad).is_ok() {
                return Err("tampered MAC unexpectedly accepted".into());
            }
            Ok("Exact 32-byte MAC match + 1-bit tamper rejection passed".into())
        }),
        // 4. Official NIST CAVP AES-256-GCM vector (gcmEncryptExtIV256.rsp, PT + AAD)
        timed("aes_256_gcm_cavp", "NIST SP 800-38D", "NIST CAVP gcmEncryptExtIV256.rsp", || {
            let key = hex::decode("92e11dcdaa866f5ce790fd24501f92509aacf4cb8b1339d50c9c1240935dd08b").unwrap();
            let iv = hex::decode("ac93a1a6145299bde902f21a").unwrap();
            let pt = hex::decode("2d71bcfa914e4ac045b2aa60955fad24").unwrap();
            let aad = hex::decode("1e0889016f67601c8ebea4943bc23ad6").unwrap();
            let want_ct_tag = "8995ae2e6df3dbf96fac7b7137bae67feca5aa77d51d4a0a14d9c51e1da474ab";
            let cipher = Aes256Gcm::new_from_slice(&key).map_err(|_| "key")?;
            let ct = cipher
                .encrypt(Nonce::from_slice(&iv), Payload { msg: &pt, aad: &aad })
                .map_err(|_| "encrypt failed")?;
            if hex::encode(&ct) != want_ct_tag {
                return Err("NIST CAVP AES-256-GCM ciphertext/tag mismatch".into());
            }
            if cipher.decrypt(Nonce::from_slice(&iv), Payload { msg: &ct, aad: b"wrong" }).is_ok() {
                return Err("wrong AAD unexpectedly decrypted".into());
            }
            Ok("Exact CAVP ciphertext + 16-byte GCM tag match + AAD tamper rejection".into())
        }),
        // 5. Official NIST ACVP FIPS 203 ML-KEM-1024 keyGen tcId 51 + encaps/decaps
        timed("ml_kem_1024_acvp", "NIST FIPS 203 (Cat 5)", "NIST ACVP ML-KEM-keyGen tcId 51", || {
            let d_raw = hex::decode("7C8871D318C2C067887104C7E51C86D10F91CE1EBBFDC1C05584468E878D1114").unwrap();
            let z_raw = hex::decode("EF0634E59C78932B723A17FD4053A08B61CEAA9ABEF3B2B16E0D4BABEE33A2A0").unwrap();
            let d = ml_kem::B32::try_from(d_raw.as_slice()).unwrap();
            let z = ml_kem::B32::try_from(z_raw.as_slice()).unwrap();
            let (dk, ek) = MlKem1024::generate_deterministic(&d, &z);
            let ek_sha3 = hex::encode(Sha3_512::digest(ek.as_bytes()));
            let dk_sha3 = hex::encode(Sha3_512::digest(dk.as_bytes()));
            let want_ek = "02618cb40b41eecac9b9ef45660786c2af86ac94bca5f775ff0f03c7df615b1d1887d9667b2cb9610bb705d8545215d0258d4840c963b56c47a8b321d0c973c5";
            let want_dk = "d953439d661081fa39b044e54463cd798456584518114fa09272f0c4de5fc1a05ac7654f6eb8d0ae1a81c27a2ed889859530e1f5fefa4986dccb9be7b5b3af32";
            if ek_sha3 != want_ek || dk_sha3 != want_dk {
                return Err("NIST ACVP ML-KEM-1024 keyGen ek/dk mismatch".into());
            }
            let m = ml_kem::B32::from([0x33u8; 32]);
            let (ct, ss1) = ek.encapsulate_deterministic(&m).map_err(|_| "encaps failed")?;
            let ss2 = dk.decapsulate(&ct).map_err(|_| "decaps failed")?;
            if ss1 != ss2 {
                return Err("encaps/decaps shared secret mismatch".into());
            }
            let mut bad_ct = ct;
            bad_ct[0] ^= 0xff;
            if dk.decapsulate(&bad_ct).map_err(|_| "decaps")? == ss1 {
                return Err("tampered ciphertext did not trigger implicit rejection".into());
            }
            Ok("Exact ACVP tcId 51 ek+dk match + encaps/decaps & implicit rejection".into())
        }),
        // 6. Official NIST ACVP FIPS 204 ML-DSA-87 keyGen tcId 51 + sign/verify
        timed("ml_dsa_87_acvp", "NIST FIPS 204 (Cat 5)", "NIST ACVP ML-DSA-keyGen tcId 51", || {
            let seed_raw = hex::decode("8998D24AC3C5BC14F7A882DB264AD148BDA19CA0245B5FF3619C23886EAAE8E8").unwrap();
            let seed = ml_dsa::Seed::try_from(seed_raw.as_slice()).unwrap();
            let sk = SigningKey::<MlDsa87>::from_seed(&seed);
            let vk = sk.verifying_key();
            let pk_sha3 = hex::encode(Sha3_512::digest(vk.encode()));
            let want_pk = "d9662e26b60545bb954975fe1882f5f531c8269f4ecae33e767548d38945c8c010c274e3e53dc0e84479815de0eadcbfe863b762230ea71af341f4fef6a41499";
            if pk_sha3 != want_pk {
                return Err("NIST ACVP ML-DSA-87 keyGen pk mismatch".into());
            }
            let msg = b"aoi-harvest/kat/ml-dsa-87";
            let sig: Signature<MlDsa87> = sk.try_sign(msg).map_err(|_| "sign failed")?;
            vk.verify(msg, &sig).map_err(|_| "verify failed")?;
            if vk.verify(b"aoi-harvest/kat/tampered", &sig).is_ok() {
                return Err("tampered message unexpectedly verified".into());
            }
            Ok("Exact ACVP tcId 51 pk match + sign/verify & tamper rejection".into())
        }),
        // 7. Official NIST ACVP FIPS 205 SLH-DSA-SHAKE-256f keyGen tcId 111 + sign/verify
        timed("slh_dsa_256f_acvp", "NIST FIPS 205 (Cat 5)", "NIST ACVP SLH-DSA-keyGen tcId 111", || {
            let kg_seed = hex::decode(
                "8D2961B709D8E78FC87292D681889C88B3A641FF2B8B7D478FD80C09560A838BE6D7CE3422C74210F9AA6D694B4E02543F8FCD664094BEA369E0FC8D7CFBC538D435BD344B6C021BCB24DE12B5B59857C26132FD17DD1FBC8B252A453AF3FD53"
            ).unwrap();
            let want_pk = "d435bd344b6c021bcb24de12b5b59857c26132fd17dd1fbc8b252a453af3fd53d5996acc6a94aa14e576382ecde5a5f7d712bf94900db608721fa450d30348f0";
            let mut rng = KatRng { seed: &kg_seed, pos: 0 };
            let (pk, sk) = slh_dsa_shake_256f::KG::try_keygen_with_rng(&mut rng)
                .map_err(|_| "keygen failed")?;
            if hex::encode(pk.clone().into_bytes()) != want_pk {
                return Err("NIST ACVP SLH-DSA-SHAKE-256f keyGen pk mismatch".into());
            }
            let sign_seed = [0x66u8; 32];
            let mut srng = KatRng { seed: &sign_seed, pos: 0 };
            let msg = b"aoi-harvest/kat/slh-dsa-256f";
            let sig = sk.try_sign_with_rng(&mut srng, msg, b"aoi/pqc/v2", true)
                .map_err(|_| "sign failed")?;
            if !pk.verify(msg, &sig, b"aoi/pqc/v2") {
                return Err("verify failed".into());
            }
            if pk.verify(b"aoi-harvest/kat/tampered", &sig, b"aoi/pqc/v2") {
                return Err("tampered message unexpectedly verified".into());
            }
            Ok("Exact ACVP tcId 111 64-byte pk match + sign/verify & tamper rejection".into())
        }),
    ];
    let passed = checks.iter().filter(|c| c.passed).count();
    let total = checks.len();
    KatReport {
        all_passed: passed == total,
        passed,
        total,
        ran_at: now(),
        duration_ms: total_t0.elapsed().as_millis() as u64,
        checks,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn all_nist_acvp_kats_pass() {
        let r = run_all();
        assert!(
            r.all_passed,
            "KAT failed: {:?}",
            r.checks.iter().filter(|c| !c.passed).map(|c| (c.id, &c.detail)).collect::<Vec<_>>()
        );
        assert_eq!(r.total, 7);
    }
}
