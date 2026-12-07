mod attack;
mod chaosfield;
mod config;
mod entropy;
mod health;
mod host;
mod independence;
mod ingest;
mod kat;
mod ledger;
mod pqc;
mod server;
use std::sync::{Arc, Mutex};
fn main() {
    if let Err(e) = run() {
        eprintln!("aoi-harvest: {e}");
        std::process::exit(1);
    }
}
fn run() -> Result<(), String> {
    let args: Vec<_> = std::env::args().collect();
    if args.get(1).map(String::as_str) == Some("pairing-token") {
        println!("{}", server::pairing_token()?.as_str());
        return Ok(());
    }
    if args.get(1).map(String::as_str) == Some("kat") {
        let rep = kat::run_all();
        println!("{}", serde_json::to_string_pretty(&rep).unwrap_or_default());
        return if rep.all_passed { Ok(()) } else { Err("one or more KAT checks failed".into()) };
    }
    if args.get(1).map(String::as_str) == Some("verify-ledger") {
        let path = args
            .get(2)
            .ok_or("usage: aoi-harvest verify-ledger <guitar-ledger.jsonl> [expected-fingerprint]")?;
        let expected_fp = args.get(3).map(String::as_str);
        let rep = ledger::verify_ledger_file(path, expected_fp)?;
        println!("{}", serde_json::to_string_pretty(&rep).unwrap_or_default());
        return Ok(());
    }
    if args.get(1).map(String::as_str) == Some("verify") {
        let path = args.get(2).ok_or("usage: aoi-harvest verify public.json")?;
        let v2 = pqc::verify_file(path)?;
        println!("{}", if v2 {
            "ML-DSA-87 and SLH-DSA-SHAKE-256f signatures verified (aoi-public-v2)"
        } else {
            "ML-DSA-87 signature verified (legacy aoi-public-v1)"
        });
        return Ok(());
    }
    if args.get(1).map(String::as_str) == Some("check-vault") {
        let public = args
            .get(2)
            .ok_or("usage: aoi-harvest check-vault public.json secret.aoi-vault")?;
        let vault = args
            .get(3)
            .ok_or("usage: aoi-harvest check-vault public.json secret.aoi-vault")?;
        let pass = zeroize::Zeroizing::new(
            std::env::var("AOI_VAULT_PASSPHRASE").map_err(|_| "AOI_VAULT_PASSPHRASE required")?,
        );
        let v2 = pqc::check_vault(public, vault, &pass)?;
        println!("{}", if v2 {
            "Vault authenticated; all three private seeds (ML-DSA-87, ML-KEM-1024, SLH-DSA-SHAKE-256f) match their public keys"
        } else {
            "Vault authenticated; both private seeds (ML-DSA-87, ML-KEM-1024) match their public keys"
        });
        return Ok(());
    }
    let c = config::Config::load(args.get(1).map(String::as_str).unwrap_or("aoi.toml"))?;
    let mut e = entropy::Engine::new()?;
    e.auto_reset_secs = c.health.auto_reset_seconds;
    e.auto_reset_credited = c.health.auto_reset_credited;
    let ledger_key = std::sync::Arc::new(pqc::LedgerKey::load_or_create_default()?);
    e.ledger = ledger::GuitarLedger::load(c.guitar_ledger.clone(), Some(ledger_key));
    e.register(
        "os",
        "Operating-system CSPRNG; mandatory baseline",
        "active",
    );
    e.register(
        "timing",
        "Local scheduler timing; uncredited supplemental input",
        "waiting",
    );
    e.kat_report = Some(kat::run_all());
    e.register("attack-canary", "Live self-attack canary source; injected with bad inputs via real ingest() to prove live quarantine", "waiting");
    let atk = attack::run_all_with_live(&mut e);
    e.attack_report = Some(atk);
    let shared = Arc::new(Mutex::new(e));
    ingest::start(&c, &shared);
    let pass = zeroize::Zeroizing::new(std::env::var("AOI_VAULT_PASSPHRASE").unwrap_or_default());
    entropy::start_monitor(shared.clone(), c.status_json.clone(), c.export_dir.clone(), pass);
    host::start(&c, &shared);
    server::serve(c, shared)
}
