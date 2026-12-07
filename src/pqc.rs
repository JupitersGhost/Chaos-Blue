use crate::entropy::{now, Shared};
use aes_gcm::{
    aead::{Aead, KeyInit, Payload},
    Aes256Gcm, Nonce,
};
use fips205::{
    slh_dsa_shake_256f,
    traits::{KeyGen as SlhKeyGen, SerDes as SlhSerDes, Signer as SlhSigner, Verifier as SlhVerifier},
    CryptoRng, RngCore, RngError,
};
use ml_dsa::{
    signature::{Keypair, Signer, Verifier},
    MlDsa87, Signature, SigningKey, VerifyingKey,
};
use ml_kem::{kem::Decapsulate, EncapsulateDeterministic, EncodedSizeUser, KemCore, MlKem1024};
use serde::{Deserialize, Serialize};
use sha3::{Digest, Sha3_512};
use std::{
    fs::{self, OpenOptions},
    io::Write,
    path::Path,
};
use zeroize::{Zeroize, Zeroizing};

struct KemSeed(ml_kem::B32);
impl Drop for KemSeed {
    fn drop(&mut self) {
        self.0.as_mut_slice().zeroize();
    }
}

/// Deterministic RNG adapter backed by Aoi's SHA3-512 conditioner bytes for FIPS 205 keygen.
struct SeedRng<'a> {
    seed: &'a [u8],
    offset: usize,
}
impl<'a> SeedRng<'a> {
    fn new(seed: &'a [u8]) -> Self {
        Self { seed, offset: 0 }
    }
}
impl RngCore for SeedRng<'_> {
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
        assert!(self.offset + dest.len() <= self.seed.len(), "seed exhausted");
        dest.copy_from_slice(&self.seed[self.offset..self.offset + dest.len()]);
        self.offset += dest.len();
    }
    fn try_fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), RngError> {
        if self.offset + dest.len() > self.seed.len() {
            return Err(core::num::NonZeroU32::new(RngError::CUSTOM_START).unwrap().into());
        }
        self.fill_bytes(dest);
        Ok(())
    }
}
impl CryptoRng for SeedRng<'_> {}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct PublicBundle {
    format: String,
    // Exact UTF-8 bytes of this string are signed; verifiers must not reserialize it.
    signed_json: String,
    signature_hex: String,
    signer_public_hex: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    slh_dsa_public_hex: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    slh_dsa_signature_hex: Option<String>,
}

const SLH_CTX: &[u8] = b"aoi/pqc/v2";

/// Persistent long-lived ML-DSA-87 signing key for Aoi's semi-ledger.
/// Stored as a 32-byte hex seed in ~/.config/aoi-harvest/ledger-key (mode 0600).
pub struct LedgerKey {
    seed: Zeroizing<[u8; 32]>,
    pub public_hex: String,
    pub fingerprint: String,
}

impl LedgerKey {
    pub fn from_seed(seed: [u8; 32]) -> Self {
        let mut seed = seed;
        let key = Self::from_seed_ref(&seed);
        seed.zeroize();
        key
    }

    /// Builds the key from a borrowed seed so callers can keep it in zeroizing storage.
    pub fn from_seed_ref(seed_in: &[u8; 32]) -> Self {
        let seed = Zeroizing::new(*seed_in);
        let dsa_seed = Zeroizing::new(ml_dsa::Seed::try_from(&seed[..]).expect("32-byte seed"));
        let signer = SigningKey::<MlDsa87>::from_seed(&dsa_seed);
        let vk_bytes = signer.verifying_key().encode();
        let fingerprint = hex::encode(&Sha3_512::digest(&vk_bytes)[..16]);
        Self {
            seed,
            public_hex: hex::encode(vk_bytes),
            fingerprint,
        }
    }

    pub fn load_or_create_default() -> Result<Self, String> {
        #[cfg(unix)]
        {
            let home = std::env::var_os("HOME")
                .ok_or("HOME required for persistent ledger-key; run as service user")?;
            let home = std::path::PathBuf::from(home);
            // Same ownership/permission checks as the API token (server::pairing_token).
            crate::server::check_owned_directory(&home, false)?;
            let config = home.join(".config");
            if !config.exists() {
                use std::os::unix::fs::DirBuilderExt;
                fs::DirBuilder::new().mode(0o700).create(&config).map_err(|e| e.to_string())?;
            }
            crate::server::check_owned_directory(&config, false)?;
            let dir = config.join("aoi-harvest");
            let key = Self::load_or_create_in(&dir)?;
            crate::server::check_owned_directory(&dir, true)?;
            Ok(key)
        }
        #[cfg(not(unix))]
        {
            let mut seed = Zeroizing::new([0u8; 32]);
            getrandom::getrandom(&mut *seed).map_err(|e| e.to_string())?;
            Ok(Self::from_seed_ref(&seed))
        }
    }

    #[cfg(unix)]
    pub fn load_or_create_in(dir: &Path) -> Result<Self, String> {
        use std::io::Read;
        use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt, PermissionsExt};
        match fs::DirBuilder::new().recursive(true).mode(0o700).create(dir) {
            Ok(()) => {}
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {}
            Err(e) => return Err(e.to_string()),
        }
        let path = dir.join("ledger-key");
        let open = || OpenOptions::new().read(true).custom_flags(libc::O_NOFOLLOW).open(&path);
        let file = match open() {
            Ok(f) => f,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                let mut random = Zeroizing::new([0u8; 32]);
                getrandom::getrandom(&mut *random).map_err(|e| e.to_string())?;
                let encoded = Zeroizing::new(hex::encode(&*random));
                match OpenOptions::new()
                    .write(true)
                    .create_new(true)
                    .mode(0o600)
                    .custom_flags(libc::O_NOFOLLOW)
                    .open(&path)
                {
                    Ok(mut f) => {
                        f.write_all(encoded.as_bytes())
                            .and_then(|_| f.sync_all())
                            .map_err(|e| e.to_string())?;
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {}
                    Err(e) => return Err(e.to_string()),
                }
                open().map_err(|e| e.to_string())?
            }
            Err(e) => return Err(e.to_string()),
        };
        let meta = file.metadata().map_err(|e| e.to_string())?;
        let uid = unsafe { libc::geteuid() };
        if !meta.is_file() || meta.uid() != uid || meta.permissions().mode() & 0o077 != 0 || meta.nlink() != 1 {
            return Err("ledger-key must be a regular file owned by service user with mode 0600 and no hard links".into());
        }
        let mut text = Zeroizing::new(String::new());
        file.take(128).read_to_string(&mut text).map_err(|e| e.to_string())?;
        let raw = Zeroizing::new(hex::decode(text.trim()).map_err(|_| "invalid ledger-key hex")?);
        if raw.len() != 32 {
            return Err("ledger-key must be 32 bytes (64 hex chars)".into());
        }
        let mut seed = Zeroizing::new([0u8; 32]);
        seed.copy_from_slice(&raw);
        Ok(Self::from_seed_ref(&seed))
    }

    pub fn sign(&self, payload_json: &str) -> Result<String, String> {
        let dsa_seed = Zeroizing::new(ml_dsa::Seed::try_from(&self.seed[..]).map_err(|_| "seed size")?);
        let signer = SigningKey::<MlDsa87>::from_seed(&dsa_seed);
        let vk = signer.verifying_key();
        let sig: Signature<MlDsa87> = signer
            .try_sign(payload_json.as_bytes())
            .map_err(|_| "ledger sign failed")?;
        vk.verify(payload_json.as_bytes(), &sig)
            .map_err(|_| "ledger signature self-check failed")?;
        Ok(hex::encode(sig.encode()))
    }
}

pub fn verify_ml_dsa_87(public_hex: &str, payload_json: &str, signature_hex: &str) -> bool {
    let Ok(pk) = hex::decode(public_hex) else { return false; };
    let Ok(sig) = hex::decode(signature_hex) else { return false; };
    let Ok(pk_arr) = pk.as_slice().try_into() else { return false; };
    let vk = VerifyingKey::<MlDsa87>::decode(&pk_arr);
    let Ok(sig_obj) = Signature::<MlDsa87>::try_from(sig.as_slice()) else { return false; };
    vk.verify(payload_json.as_bytes(), &sig_obj).is_ok()
}

pub fn mint(engine: &Shared, dir: &Path, passphrase: &str) -> Result<serde_json::Value, String> {
    if passphrase.len() < 16 {
        return Err("AOI_VAULT_PASSPHRASE must have at least 16 characters".into());
    }
    if !dir.is_dir() {
        return Err("export_dir must already exist".into());
    }
    // 256 bytes from the SHA3-512 conditioner (fresh OS CSPRNG mixed into each call):
    // [0..32]    ML-DSA-87 seed
    // [32..96]   ML-KEM-1024 (d, z)
    // [96..192]  SLH-DSA-SHAKE-256f keygen seed (SK.seed || SK.prf || PK.seed)
    // [192..224] ephemeral ML-KEM-1024 encapsulation coins (m) - not persisted
    // [224..256] ephemeral SLH-DSA hedged signing randomness - not persisted
    let (mut seeds, provenance) = {
        let mut e = engine.lock().unwrap();
        let p1 = e.output(b"pqc/ml-dsa-87+ml-kem-1024+slh-dsa-256f/part1")?;
        let p2 = e.output(b"pqc/ml-dsa-87+ml-kem-1024+slh-dsa-256f/part2")?;
        let p3 = e.output(b"pqc/ml-dsa-87+ml-kem-1024+slh-dsa-256f/part3")?;
        let p4 = e.output(b"pqc/ml-dsa-87+ml-kem-1024+slh-dsa-256f/part4")?;
        let mut seeds = Zeroizing::new([0u8; 256]);
        seeds[0..64].copy_from_slice(&*p1);
        seeds[64..128].copy_from_slice(&*p2);
        seeds[128..192].copy_from_slice(&*p3);
        seeds[192..256].copy_from_slice(&*p4);
        (seeds, e.snapshot())
    };
    let dsa_seed = Zeroizing::new(ml_dsa::Seed::try_from(&seeds[..32]).map_err(|_| "seed size")?);
    let signer = SigningKey::<MlDsa87>::from_seed(&dsa_seed);
    let vk = signer.verifying_key();

    let d = KemSeed(ml_kem::B32::try_from(&seeds[32..64]).map_err(|_| "seed size")?);
    let z = KemSeed(ml_kem::B32::try_from(&seeds[64..96]).map_err(|_| "seed size")?);
    let m = KemSeed(ml_kem::B32::try_from(&seeds[192..224]).map_err(|_| "seed size")?);
    let (dk, ek) = MlKem1024::generate_deterministic(&d.0, &z.0);
    let (ct, mut shared) = ek
        .encapsulate_deterministic(&m.0)
        .map_err(|_| "encapsulation failed")?;
    let mut recovered = dk.decapsulate(&ct).map_err(|_| "decapsulation failed")?;
    if shared != recovered {
        return Err("ML-KEM self-check failed".into());
    }

    let mut slh_kg_rng = SeedRng::new(&seeds[96..192]);
    let (slh_pk, slh_sk) = slh_dsa_shake_256f::KG::try_keygen_with_rng(&mut slh_kg_rng)
        .map_err(|_| "SLH-DSA-SHAKE-256f keygen failed")?;
    let slh_pk_bytes = slh_pk.clone().into_bytes();
    let slh_public_hex = hex::encode(slh_pk_bytes);

    let public_key = hex::encode(vk.encode());
    let id = hex::encode(&Sha3_512::digest(vk.encode())[..16]);
    let credited_detail: serde_json::Map<String, serde_json::Value> = provenance["sources"]
        .as_object()
        .map(|map| {
            map.iter()
                .filter(|(_, v)| v["assessed_h"].as_f64().unwrap_or(0.0) > 0.0)
                .map(|(k, v)| {
                    (
                        k.clone(),
                        serde_json::json!({
                            "status": v["status"],
                            "assessed_h_90b": v["assessed_h"],
                            "live_mcv": v["input_stats"]["window"]["last_window"]["mcv_bits_per_byte"],
                            "effective_h": v["effective_h"],
                            "credited_bits": v["credited_bits"],
                            "health_90b": v["health_90b"],
                        }),
                    )
                })
                .collect()
        })
        .unwrap_or_default();
    let birth_certificate = serde_json::json!({
        "os_csprng_floor": "Mandatory fresh 64B OS CSPRNG mixed into every derivation",
        "physical_credited_bits_since_last_mint": provenance["pool"]["physical_credit"]["bits_since_last_mint"],
        "physical_credited_bits_total": provenance["pool"]["physical_credit"]["total_bits"],
        "credited_sources": credited_detail,
        "active_sources": provenance["pool"]["rate_60s"]["active"],
        "raw_stream_window": provenance["pool"]["inputs_stream"]["last_window"],
        "ledger_mode": provenance["ledger"]["mode"],
        "ledger_last_seq": provenance["ledger"]["last_seq"],
        "ledger_key_fingerprint": provenance["ledger"]["ledger_key_fingerprint"],
        "ledger_chain_verified": provenance["ledger"]["chain_verified"],
        "kat_all_passed": provenance["kat_all_passed"],
        "self_attack_all_defended": provenance["self_attack_all_defended"],
    });
    let record = serde_json::json!({
        "version": 2,
        "id": id,
        "created_unix": now(),
        "security_level": "NIST Category 5 (Tri-PQC)",
        "signature_algorithm": "ML-DSA-87",
        "hash_signature_algorithm": "SLH-DSA-SHAKE-256f",
        "kem_algorithm": "ML-KEM-1024",
        "signer_public_hex": public_key,
        "slh_dsa_public_hex": slh_public_hex,
        "kem_public_hex": hex::encode(ek.as_bytes()),
        "kem_ciphertext_hex": hex::encode(&ct),
        "kem_roundtrip_verified": true,
        "key_seed_origin": "Aoi SHA3-512 conditioner with fresh OS CSPRNG per output",
        "birth_certificate": birth_certificate,
        "provenance": provenance
    });
    let signed_json = serde_json::to_string(&record).map_err(|e| e.to_string())?;
    let sig: Signature<MlDsa87> = signer
        .try_sign(signed_json.as_bytes())
        .map_err(|_| "sign failed")?;
    vk.verify(signed_json.as_bytes(), &sig)
        .map_err(|_| "ML-DSA-87 signature self-check failed")?;

    let mut slh_sign_rng = SeedRng::new(&seeds[224..256]);
    let slh_sig = slh_sk
        .try_sign_with_rng(&mut slh_sign_rng, signed_json.as_bytes(), SLH_CTX, true)
        .map_err(|_| "SLH-DSA-SHAKE-256f sign failed")?;
    if !slh_pk.verify(signed_json.as_bytes(), &slh_sig, SLH_CTX) {
        return Err("SLH-DSA-SHAKE-256f signature self-check failed".into());
    }

    let bundle = PublicBundle {
        format: "aoi-public-v2".into(),
        signed_json,
        signature_hex: hex::encode(sig.encode()),
        signer_public_hex: public_key,
        slh_dsa_public_hex: Some(slh_public_hex),
        slh_dsa_signature_hex: Some(hex::encode(slh_sig)),
    };
    // Persist only the 192 key seed bytes (ML-DSA-87 + ML-KEM-1024 + SLH-DSA-SHAKE-256f).
    let public_bytes = serde_json::to_vec_pretty(&bundle).map_err(|e| e.to_string())?;
    let vault = seal_v2(&seeds[..192], passphrase, &public_bytes)?;
    shared.zeroize();
    recovered.zeroize();
    seeds.zeroize();

    // A new directory is the transaction boundary; incomplete directories are never reported as mints.
    let target = dir.join(&id);
    fs::create_dir(&target).map_err(|e| e.to_string())?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&target, fs::Permissions::from_mode(0o700))
            .map_err(|e| e.to_string())?;
    }
    let write_result = (|| {
        write_new(&target.join("secret.aoi-vault"), &vault)?;
        write_new(&target.join("public.json"), &public_bytes)?;
        write_new(&target.join("COMPLETE"), b"aoi-mint-v2\n")
    })();
    if let Err(e) = write_result {
        let _ = fs::remove_dir_all(&target);
        return Err(e);
    }
    let mut e = engine.lock().unwrap();
    e.mints += 1;
    e.last_mint = Some(id.clone());
    e.credited_bits_since_mint = 0.0;
    Ok(serde_json::json!({
        "id": id,
        "directory": target,
        "algorithms": ["ML-KEM-1024", "ML-DSA-87", "SLH-DSA-SHAKE-256f"],
        "bundle": record,
        "signature_verified": true,
        "slh_dsa_verified": true,
        "kem_roundtrip_verified": true
    }))
}

fn write_new(path: &Path, bytes: &[u8]) -> Result<(), String> {
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut file = options.open(path).map_err(|e| e.to_string())?;
    file.write_all(bytes)
        .and_then(|_| file.sync_all())
        .map_err(|e| e.to_string())
}

fn seal_with_magic(magic: &[u8; 8], secret: &[u8], pass: &str, public: &[u8]) -> Result<Vec<u8>, String> {
    let mut salt = [0u8; 16];
    let mut nonce = [0u8; 12];
    getrandom::getrandom(&mut salt).map_err(|e| e.to_string())?;
    getrandom::getrandom(&mut nonce).map_err(|e| e.to_string())?;
    let mut key = Zeroizing::new([0u8; 32]);
    argon2::Argon2::default()
        .hash_password_into(pass.as_bytes(), &salt, &mut *key)
        .map_err(|e| e.to_string())?;
    let cipher = Aes256Gcm::new_from_slice(&*key).map_err(|_| "vault key")?;
    let aad = Sha3_512::digest(public);
    let encrypted = cipher
        .encrypt(
            Nonce::from_slice(&nonce),
            Payload {
                msg: secret,
                aad: &aad,
            },
        )
        .map_err(|_| "vault encryption")?;
    let mut out = magic.to_vec();
    out.extend(salt);
    out.extend(nonce);
    out.extend(encrypted);
    Ok(out)
}

fn seal_v2(secret: &[u8], pass: &str, public: &[u8]) -> Result<Vec<u8>, String> {
    seal_with_magic(b"AOIVLT02", secret, pass, public)
}

/// Returns Ok(true) for a dual-signed aoi-public-v2 bundle, Ok(false) for legacy v1.
pub fn verify_file(path: &str) -> Result<bool, String> {
    let bytes = fs::read(path).map_err(|e| e.to_string())?;
    verify(&bytes)
}

fn verify(bytes: &[u8]) -> Result<bool, String> {
    let b: PublicBundle = serde_json::from_slice(bytes).map_err(|e| e.to_string())?;
    if b.format != "aoi-public-v1" && b.format != "aoi-public-v2" {
        return Err("unsupported bundle format".into());
    }
    let pk = hex::decode(&b.signer_public_hex).map_err(|_| "public hex")?;
    let sig = hex::decode(&b.signature_hex).map_err(|_| "signature hex")?;
    let pk = pk.as_slice().try_into().map_err(|_| "public key length")?;
    let vk = VerifyingKey::<MlDsa87>::decode(&pk);
    let sig = Signature::<MlDsa87>::try_from(sig.as_slice()).map_err(|_| "invalid signature")?;
    vk.verify(b.signed_json.as_bytes(), &sig)
        .map_err(|_| "ML-DSA-87 signature verification failed")?;
    let record: serde_json::Value =
        serde_json::from_str(&b.signed_json).map_err(|e| e.to_string())?;
    if record["signer_public_hex"] != b.signer_public_hex {
        return Err("signer mismatch".into());
    }
    // The outer `format` label is not signed. Decide from the ML-DSA-signed record
    // whether SLH-DSA is required, so a v2 bundle relabelled as v1 cannot drop it.
    let signed_v2 = record.get("slh_dsa_public_hex").is_some()
        || record["version"].as_u64().is_some_and(|v| v >= 2);
    if signed_v2 && b.format != "aoi-public-v2" {
        return Err("format downgrade rejected: signed record is v2 but bundle is not labelled aoi-public-v2".into());
    }
    if b.format == "aoi-public-v2" {
        let slh_pk_hex = b.slh_dsa_public_hex.as_deref().ok_or("missing slh_dsa_public_hex")?;
        let slh_sig_hex = b.slh_dsa_signature_hex.as_deref().ok_or("missing slh_dsa_signature_hex")?;
        if record["slh_dsa_public_hex"] != slh_pk_hex {
            return Err("SLH-DSA signer mismatch".into());
        }
        let pk_raw = hex::decode(slh_pk_hex).map_err(|_| "SLH-DSA public hex")?;
        let sig_raw = hex::decode(slh_sig_hex).map_err(|_| "SLH-DSA sig hex")?;
        let pk_arr: [u8; slh_dsa_shake_256f::PK_LEN] = pk_raw
            .try_into()
            .map_err(|_| "SLH-DSA public key length")?;
        let sig_arr: [u8; slh_dsa_shake_256f::SIG_LEN] = sig_raw
            .try_into()
            .map_err(|_| "SLH-DSA signature length")?;
        let slh_pk = slh_dsa_shake_256f::PublicKey::try_from_bytes(pk_arr)
            .map_err(|_| "SLH-DSA public key decode")?;
        if !slh_pk.verify(b.signed_json.as_bytes(), &sig_arr, SLH_CTX) {
            return Err("SLH-DSA-SHAKE-256f signature verification failed".into());
        }
    }
    Ok(b.format == "aoi-public-v2")
}

/// Check a saved vault against its public bundle without exposing private bytes.
/// Returns Ok(true) when all three v2 seeds were checked, Ok(false) for legacy v1.
pub fn check_vault(public_path: &str, vault_path: &str, pass: &str) -> Result<bool, String> {
    let public = fs::read(public_path).map_err(|e| e.to_string())?;
    verify(&public)?;
    let vault = fs::read(vault_path).map_err(|e| e.to_string())?;
    let is_v2 = vault.len() == 244 && &vault[..8] == b"AOIVLT02";
    let is_v1 = vault.len() == 148 && &vault[..8] == b"AOIVLT01";
    if !is_v1 && !is_v2 {
        return Err("invalid vault header/length".into());
    }
    let mut key = Zeroizing::new([0u8; 32]);
    argon2::Argon2::default()
        .hash_password_into(pass.as_bytes(), &vault[8..24], &mut *key)
        .map_err(|e| e.to_string())?;
    let cipher = Aes256Gcm::new_from_slice(&*key).map_err(|_| "vault key")?;
    let aad = Sha3_512::digest(&public);
    let seed = Zeroizing::new(
        cipher
            .decrypt(
                Nonce::from_slice(&vault[24..36]),
                Payload {
                    msg: &vault[36..],
                    aad: &aad,
                },
            )
            .map_err(|_| "vault authentication failed")?,
    );
    let dsa = Zeroizing::new(ml_dsa::Seed::try_from(&seed[..32]).map_err(|_| "seed size")?);
    let d = KemSeed(ml_kem::B32::try_from(&seed[32..64]).map_err(|_| "seed size")?);
    let z = KemSeed(ml_kem::B32::try_from(&seed[64..96]).map_err(|_| "seed size")?);
    let signer = SigningKey::<MlDsa87>::from_seed(&dsa);
    let (_, ek) = MlKem1024::generate_deterministic(&d.0, &z.0);
    let b: PublicBundle = serde_json::from_slice(&public).map_err(|e| e.to_string())?;
    let record: serde_json::Value =
        serde_json::from_str(&b.signed_json).map_err(|e| e.to_string())?;
    if hex::encode(signer.verifying_key().encode()) != b.signer_public_hex
        || record["kem_public_hex"] != hex::encode(ek.as_bytes())
    {
        return Err("vault/public key mismatch".into());
    }
    if is_v2 {
        let mut slh_rng = SeedRng::new(&seed[96..192]);
        let (slh_pk, _) = slh_dsa_shake_256f::KG::try_keygen_with_rng(&mut slh_rng)
            .map_err(|_| "SLH-DSA keygen failed")?;
        if b.slh_dsa_public_hex.as_deref() != Some(hex::encode(slh_pk.into_bytes()).as_str()) {
            return Err("SLH-DSA vault/public key mismatch".into());
        }
    }
    Ok(is_v2)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn vault_roundtrip_and_tamper() {
        let vault = seal_v2(b"secret seed", "a sufficiently long passphrase", b"public").unwrap();
        let mut key = Zeroizing::new([0u8; 32]);
        argon2::Argon2::default()
            .hash_password_into(b"a sufficiently long passphrase", &vault[8..24], &mut *key)
            .unwrap();
        let cipher = Aes256Gcm::new_from_slice(&*key).unwrap();
        let aad = Sha3_512::digest(b"public");
        assert_eq!(
            cipher
                .decrypt(
                    Nonce::from_slice(&vault[24..36]),
                    Payload {
                        msg: &vault[36..],
                        aad: &aad
                    }
                )
                .unwrap(),
            b"secret seed"
        );
        assert!(cipher
            .decrypt(
                Nonce::from_slice(&vault[24..36]),
                Payload {
                    msg: &vault[36..],
                    aad: b"wrong"
                }
            )
            .is_err());
    }
    #[test]
    fn real_pqc_mint_and_signature_tamper() {
        let mut e = crate::entropy::Engine::new().unwrap();
        e.register("os", "OS", "active");
        let engine = std::sync::Arc::new(std::sync::Mutex::new(e));
        let dir = std::env::temp_dir().join(format!("aoi-test-{}-{}", std::process::id(), now()));
        fs::create_dir_all(&dir).unwrap();
        let result = mint(&engine, &dir, "a sufficiently long test passphrase").unwrap();
        assert_eq!(result["slh_dsa_verified"], true);
        let path = Path::new(result["directory"].as_str().unwrap()).join("public.json");
        let bytes = fs::read(&path).unwrap();
        verify(&bytes).unwrap();
        let vault_path = path.with_file_name("secret.aoi-vault");
        check_vault(
            path.to_str().unwrap(),
            vault_path.to_str().unwrap(),
            "a sufficiently long test passphrase",
        )
        .unwrap();
        assert!(check_vault(
            path.to_str().unwrap(),
            vault_path.to_str().unwrap(),
            "incorrect passphrase"
        )
        .is_err());
        let mut b: PublicBundle = serde_json::from_slice(&bytes).unwrap();
        b.signed_json.push(' ');
        assert!(verify(&serde_json::to_vec(&b).unwrap()).is_err());
        fs::remove_dir_all(dir).unwrap();
    }
    #[test]
    fn v2_bundle_relabelled_v1_is_rejected() {
        let mut e = crate::entropy::Engine::new().unwrap();
        e.register("os", "OS", "active");
        let engine = std::sync::Arc::new(std::sync::Mutex::new(e));
        let dir = std::env::temp_dir().join(format!("aoi-downgrade-{}-{}", std::process::id(), now()));
        fs::create_dir_all(&dir).unwrap();
        let result = mint(&engine, &dir, "a sufficiently long test passphrase").unwrap();
        let path = Path::new(result["directory"].as_str().unwrap()).join("public.json");
        let bytes = fs::read(&path).unwrap();
        assert_eq!(verify(&bytes), Ok(true));
        let mut b: PublicBundle = serde_json::from_slice(&bytes).unwrap();
        b.format = "aoi-public-v1".into();
        b.slh_dsa_public_hex = None;
        b.slh_dsa_signature_hex = None;
        let err = verify(&serde_json::to_vec(&b).unwrap()).unwrap_err();
        assert!(err.contains("downgrade"));
        let _ = fs::remove_dir_all(&dir);
    }
}
