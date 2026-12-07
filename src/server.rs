use crate::{config::Config, entropy::Shared, pqc};
use std::{
    io::Read,
    time::{Duration, Instant},
};
use tiny_http::{Header, Method, Request, Response, Server, StatusCode};
use zeroize::Zeroizing;
use hmac::{Hmac, Mac};
use sha3::Sha3_256;

pub fn serve(c: Config, engine: Shared) -> Result<(), String> {
    let token = pairing_token()?;
    let origin = format!("http://{}", c.http);
    let cookie_name = format!("aoi_session_{}", c.http.port());
    let pass = Zeroizing::new(std::env::var("AOI_VAULT_PASSPHRASE").unwrap_or_default());
    let server = Server::http(c.http).map_err(|e| e.to_string())?;
    println!("Aoi dashboard: {}\nPair this browser once using: aoi-harvest pairing-token\nRun that command as the same Unix user and with the same environment as this service.", origin);
    let mut last_mint: Option<Instant> = None;
    // Birth certificate cache: rescanning vaults/ and re-verifying both signatures
    // only when the vault directory or the mint counter changes.
    let mut cert_cache: Option<(CertKey, serde_json::Value)> = None;
    for mut request in server.incoming_requests() {
        // Reject DNS rebinding and all browser origins except the exact local service.
        let host_ok = header(&request, "Host") == Some(c.http.to_string().as_str());
        if !host_ok || header(&request, "Origin").is_some_and(|v| v != origin) {
            reply(
                request,
                403,
                "application/json",
                r#"{"error":"host/origin rejected"}"#.into(),
            );
            continue;
        }
        if request.method() == &Method::Get && request.url() == "/" {
            reply(
                request,
                200,
                "text/html; charset=utf-8",
                include_str!("../dashboard.html").into(),
            );
            continue;
        }
        let bearer = header(&request, "Authorization")
            .and_then(|h| h.strip_prefix("Bearer "))
            .is_some_and(|value| constant_eq(value.as_bytes(), token.as_bytes()));
        let same_origin = header(&request, "Origin") == Some(origin.as_str());
        if request.method() == &Method::Post && request.url() == "/api/pair" {
            if !same_origin {
                reply(request, 403, "application/json", r#"{"error":"pairing requires exact Origin"}"#.into());
            } else if !bearer {
                reply(request, 401, "application/json", r#"{"error":"pairing token required"}"#.into());
            } else {
                match issue_session(&token, &origin, crate::entropy::now()) {
                    Ok(session) => reply_cookie(request, 200, "application/json", r#"{"paired":true,"valid_days":90}"#.into(), Some(session_cookie(&cookie_name, &session, SESSION_SECONDS))),
                    Err(_) => reply(request, 503, "application/json", r#"{"error":"cannot issue browser session"}"#.into()),
                }
            }
            continue;
        }
        let session = header(&request, "Cookie")
            .and_then(|cookies| cookie_value(cookies, &cookie_name))
            .is_some_and(|value| valid_session(&token, &origin, value, crate::entropy::now()));
        if !bearer && !session {
            reply(request, 401, "application/json", r#"{"error":"pair this browser or provide a bearer token"}"#.into());
            continue;
        }
        if request.method() != &Method::Get && !bearer && !same_origin {
            reply(request, 403, "application/json", r#"{"error":"cookie actions require exact Origin"}"#.into());
            continue;
        }
        if request.method() == &Method::Post && request.url() == "/api/logout" {
            reply_cookie(request, 200, "application/json", r#"{"logged_out":true}"#.into(), Some(session_cookie(&cookie_name, "", 0)));
            continue;
        }
        let (url_path, url_query) = match request.url().split_once('?') {
            Some((p, q)) => (p.to_string(), Some(q.to_string())),
            None => (request.url().to_string(), None),
        };
        if request.method() == &Method::Get && url_path == "/api/audit-stream" {
            let requested = match url_query.as_deref() {
                None => Some(5 * 1024 * 1024),
                Some(q) => q.strip_prefix("bytes=").and_then(|v| v.parse::<usize>().ok()),
            };
            let Some(requested) = requested else {
                reply(request, 400, "application/json", r#"{"error":"query must be ?bytes=N"}"#.into());
                continue;
            };
            // Generate in 64 KiB chunks so the engine lock is never held for long.
            if requested == 0 || requested > 16 * 1024 * 1024 || requested % 64 != 0 {
                reply(request, 400, "application/json", r#"{"error":"bytes must be multiple of 64 in 64..=16777216"}"#.into());
                continue;
            }
            let mut out = Vec::with_capacity(requested);
            let mut err: Option<String> = None;
            while out.len() < requested {
                let chunk = (requested - out.len()).min(65536);
                match engine.lock().unwrap().audit_stream(chunk) {
                    Ok(part) => out.extend_from_slice(&part),
                    Err(e) => { err = Some(e); break; }
                }
            }
            match err {
                Some(e) => reply(request, 500, "application/json", serde_json::json!({"error": e}).to_string()),
                None => reply_bytes(request, 200, "application/octet-stream", out),
            }
            continue;
        }
        let result: Result<serde_json::Value, String> = match (request.method(), request.url()) {
            (&Method::Get, "/api/status") => {
                let mut value = engine.lock().unwrap().snapshot();
                value["mint_enabled"] =
                    serde_json::json!(c.export_dir.is_some() && pass.len() >= 16);
                Ok(value)
            }
            (&Method::Get, "/api/pool") => Ok(engine.lock().unwrap().pool_detail()),
            (&Method::Get, "/api/chaosfield") => Ok(engine.lock().unwrap().chaosfield.detail()),
            (&Method::Get, "/api/ledger") => Ok(engine.lock().unwrap().ledger.detail()),
            (&Method::Get, "/api/birth-certificate") => {
                let key = cert_key(c.export_dir.as_deref(), &engine);
                match cert_cache.as_ref() {
                    Some((k, v)) if *k == key => Ok(v.clone()),
                    _ => {
                        let v = latest_birth_certificate(c.export_dir.as_deref(), &engine);
                        cert_cache = Some((key, v.clone()));
                        Ok(v)
                    }
                }
            }
            (&Method::Get, "/api/kat") => {
                let rep = engine.lock().unwrap().kat_report.clone().unwrap_or_else(crate::kat::run_all);
                Ok(serde_json::to_value(rep).unwrap_or_default())
            }
            (&Method::Post, "/api/kat") => {
                let rep = crate::kat::run_all();
                engine.lock().unwrap().kat_report = Some(rep.clone());
                Ok(serde_json::to_value(rep).unwrap_or_default())
            }
            (&Method::Get, "/api/self-attack") => {
                let rep = engine.lock().unwrap().attack_report.clone().unwrap_or_else(crate::attack::run_all);
                Ok(serde_json::to_value(rep).unwrap_or_default())
            }
            (&Method::Post, "/api/self-attack") => {
                let mut e = engine.lock().unwrap();
                let rep = crate::attack::run_all_with_live(&mut e);
                e.attack_report = Some(rep.clone());
                Ok(serde_json::to_value(rep).unwrap_or_default())
            }
            (&Method::Get, "/api/independence") => Ok(engine.lock().unwrap().independence.report()),
            (&Method::Get, "/api/external-audit") => {
                let path = c.status_json.as_ref()
                    .and_then(|p| p.parent())
                    .map(|d| d.join("external-audit.json"))
                    .unwrap_or_else(|| std::path::PathBuf::from("external-audit.json"));
                match std::fs::read_to_string(&path) {
                    Ok(txt) => serde_json::from_str(&txt).map_err(|_| "invalid external-audit.json".into()),
                    Err(_) => Ok(serde_json::json!({"present": false})),
                }
            }
            (&Method::Post, "/api/random") => engine
                .lock()
                .unwrap()
                .output(b"api/random")
                .map(|b| serde_json::json!({"bytes":64,"hex":hex::encode(&*b)})),
            (&Method::Post, "/api/crystallize") => {
                if c.export_dir.is_none() || pass.len() < 16 {
                    Err("minting disabled: set export_dir and AOI_VAULT_PASSPHRASE (16+ characters) to crystallize".into())
                } else if last_mint.is_some_and(|t| t.elapsed() < Duration::from_secs(2)) {
                    Err("crystallize cooldown: 2 seconds".into())
                } else {
                    last_mint = Some(Instant::now());
                    let summary = engine.lock().unwrap().ledger.summary();
                    let mode = summary["mode"].as_str().unwrap_or("baseline").to_string();
                    let guitars: Vec<String> = summary["active_guitars"]
                        .as_array()
                        .map(|a| a.iter().filter_map(|v| v.as_str().map(str::to_string)).collect())
                        .unwrap_or_default();
                    let pending = crate::ledger::PendingEvent {
                        event: "manual_crystallize".into(),
                        mode: mode.clone(),
                        guitar_sources: guitars,
                        guitar_bytes: summary["session_bytes"].as_u64().unwrap_or(0),
                        duration_s: 0,
                        allow_mint: true,
                    };
                    crate::entropy::record_ledger_event(&engine, pending, c.export_dir.as_deref(), &pass).map(|(entry, minted)| {
                        serde_json::json!({
                            "id": entry.key_id,
                            "mode": mode,
                            "algorithms": entry.pqc_algorithms,
                            "vault_saved": minted.is_some(),
                            "signature_verified": entry.verified,
                            "slh_dsa_verified": minted.as_ref().is_some_and(|m| m["slh_dsa_verified"] == true),
                            "kem_roundtrip_verified": minted.as_ref().is_some_and(|m| m["kem_roundtrip_verified"] == true),
                            "ledger_seq": entry.seq,
                            "ledger_hash": entry.entry_hash,
                            "timestamp": entry.timestamp,
                        })
                    })
                }
            }
            (&Method::Post, "/api/mint") => {
                if last_mint.is_some_and(|t| t.elapsed() < Duration::from_secs(2)) {
                    Err("mint cooldown: 2 seconds".into())
                } else {
                    last_mint = Some(Instant::now());
                    match c.export_dir.as_ref() {
                        Some(dir) => pqc::mint(&engine, dir, &pass),
                        None => {
                            Err("set export_dir and AOI_VAULT_PASSPHRASE to enable minting".into())
                        }
                    }
                }
            }
            (&Method::Post, "/api/reset") => {
                let mut body = String::new();
                let read = request.as_reader().take(2049).read_to_string(&mut body);
                if read.is_err() || body.len() > 2048 {
                    Err("invalid/oversized body".into())
                } else {
                    serde_json::from_str::<serde_json::Value>(&body)
                        .map_err(|_| "invalid JSON".to_string())
                        .and_then(|v| {
                            let name = v["source"].as_str().ok_or("source required")?;
                            engine.lock().unwrap().reset(name)?;
                            Ok(serde_json::json!({"reset":name}))
                        })
                }
            }
            _ => {
                reply(
                    request,
                    404,
                    "application/json",
                    r#"{"error":"unknown route"}"#.into(),
                );
                continue;
            }
        };
        match result {
            Ok(value) => reply(request, 200, "application/json", value.to_string()),
            Err(error) => reply(
                request,
                400,
                "application/json",
                serde_json::json!({"error":error}).to_string(),
            ),
        }
    }
    Ok(())
}
fn latest_birth_certificate(
    export_dir: Option<&std::path::Path>,
    engine: &Shared,
) -> serde_json::Value {
    let Some(dir) = export_dir else {
        return serde_json::json!({"present": false, "reason": "export_dir not configured"});
    };
    let Ok(entries) = std::fs::read_dir(dir) else {
        return serde_json::json!({"present": false, "reason": "vault directory unreadable"});
    };
    let mut vault_count: u64 = 0;
    let mut best: Option<(u64, bool, std::path::PathBuf, String, serde_json::Value)> = None;
    for entry in entries.flatten() {
        let path = entry.path();
        if !path.is_dir() || !path.join("COMPLETE").is_file() {
            continue;
        }
        let pub_path = path.join("public.json");
        if !pub_path.is_file() {
            continue;
        }
        vault_count += 1;
        let Ok(raw) = std::fs::read_to_string(&pub_path) else {
            continue;
        };
        let Ok(outer) = serde_json::from_str::<serde_json::Value>(&raw) else {
            continue;
        };
        let format = outer["format"].as_str().unwrap_or("unknown").to_string();
        let Some(signed_str) = outer["signed_json"].as_str() else {
            continue;
        };
        let Ok(inner) = serde_json::from_str::<serde_json::Value>(signed_str) else {
            continue;
        };
        let created = inner["created_unix"].as_u64().unwrap_or(0);
        let has_cert = inner.get("birth_certificate").is_some_and(|v| v.is_object());
        let replace = match &best {
            None => true,
            Some((best_ts, best_cert, _, _, _)) => {
                (created, has_cert) > (*best_ts, *best_cert)
            }
        };
        if replace {
            best = Some((created, has_cert, pub_path, format, inner));
        }
    }
    let Some((created, _, pub_path, format, inner)) = best else {
        return serde_json::json!({"present": false, "vault_count": 0});
    };
    let sig_ok = pub_path
        .to_str()
        .is_some_and(|p| pqc::verify_file(p).is_ok());
    let key_id = inner["id"].as_str().unwrap_or("").to_string();
    let (sealed_seq, sealed_hash, sealed_verified) = {
        let eng = engine.lock().unwrap();
        match eng.ledger.seal_for_key_id(&key_id) {
            Some((seq, hash, verified)) => (Some(seq), Some(hash), Some(verified)),
            None => (None, None, None),
        }
    };
    serde_json::json!({
        "present": true,
        "format": format,
        "id": key_id,
        "created_unix": created,
        "security_level": inner["security_level"],
        "signature_algorithm": inner["signature_algorithm"],
        "hash_signature_algorithm": inner["hash_signature_algorithm"],
        "kem_algorithm": inner["kem_algorithm"],
        "kem_roundtrip_verified": inner["kem_roundtrip_verified"],
        "bundle_signatures_verified": sig_ok,
        "key_seed_origin": inner["key_seed_origin"],
        "vault_count": vault_count,
        "sealed_ledger_seq": sealed_seq,
        "sealed_ledger_hash": sealed_hash,
        "sealed_ledger_verified": sealed_verified,
        "birth_certificate": inner.get("birth_certificate").cloned().unwrap_or(serde_json::Value::Null),
    })
}

/// Changes whenever a vault directory is added/removed, a mint completes, or a
/// ledger entry is appended (a seal may land just after its vault is written).
#[derive(PartialEq)]
struct CertKey {
    dir_modified: Option<std::time::SystemTime>,
    mints: u64,
    ledger_entries: u64,
}
fn cert_key(export_dir: Option<&std::path::Path>, engine: &Shared) -> CertKey {
    let dir_modified = export_dir.and_then(|d| std::fs::metadata(d).ok()).and_then(|m| m.modified().ok());
    let e = engine.lock().unwrap();
    CertKey { dir_modified, mints: e.mints, ledger_entries: e.ledger.total_entries }
}

fn header<'a>(r: &'a Request, name: &'static str) -> Option<&'a str> {
    r.headers()
        .iter()
        .find(|h| h.field.equiv(name))
        .map(|h| h.value.as_str())
}
fn constant_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}
fn reply(r: Request, status: u16, content_type: &str, body: String) {
    reply_cookie(r, status, content_type, body, None)
}
fn reply_bytes(r: Request, status: u16, content_type: &str, body: Vec<u8>) {
    let mut response = Response::from_data(body).with_status_code(StatusCode(status));
    for (key, value) in [
        ("Content-Type", content_type),
        ("Cache-Control", "no-store"),
        ("X-Content-Type-Options", "nosniff"),
    ] {
        response.add_header(Header::from_bytes(key, value).unwrap());
    }
    let _ = r.respond(response);
}
fn reply_cookie(r: Request, status: u16, content_type: &str, body: String, cookie: Option<String>) {
    let mut response = Response::from_string(body).with_status_code(StatusCode(status));
    for (key,value) in [("Content-Type", content_type), ("Cache-Control","no-store"),
        ("X-Content-Type-Options","nosniff"), ("X-Frame-Options","DENY"),
        ("Content-Security-Policy", "default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'") ] {
        response.add_header(Header::from_bytes(key, value).unwrap());
    }
    if let Some(cookie) = cookie { response.add_header(Header::from_bytes("Set-Cookie", cookie).unwrap()); }
    let _ = r.respond(response);
}

const SESSION_SECONDS: u64 = 90 * 24 * 60 * 60;

pub fn pairing_token() -> Result<Zeroizing<String>, String> {
    if let Some(value) = std::env::var_os("AOI_API_TOKEN") {
        let value = value.into_string().map_err(|_| "AOI_API_TOKEN must be UTF-8")?;
        validate_token(&value)?;
        return Ok(Zeroizing::new(value));
    }
    #[cfg(unix)] {
        let home = std::env::var_os("HOME").ok_or("HOME required for persistent pairing token; run as your service user")?;
        let home = std::path::PathBuf::from(home);
        check_owned_directory(&home, false)?;
        let config = home.join(".config");
        if !config.exists() { use std::os::unix::fs::DirBuilderExt; std::fs::DirBuilder::new().mode(0o700).create(&config).map_err(|e| e.to_string())?; }
        check_owned_directory(&config, false)?;
        load_token_file(&config.join("aoi-harvest"))
    }
    #[cfg(not(unix))] { Err("Set AOI_API_TOKEN to a stable random token on non-Unix systems".into()) }
}
fn validate_token(value: &str) -> Result<(), String> {
    if !(32..=512).contains(&value.len()) || !value.bytes().all(|b| b.is_ascii_graphic()) {
        Err("API/pairing token must be 32..512 printable ASCII characters without spaces".into())
    } else { Ok(()) }
}
#[cfg(unix)]
pub(crate) fn check_owned_directory(path: &std::path::Path, private: bool) -> Result<(), String> {
    use std::os::unix::fs::{MetadataExt, PermissionsExt};
    let meta = std::fs::symlink_metadata(path).map_err(|e| e.to_string())?;
    // SAFETY: geteuid has no arguments or memory preconditions.
    let uid = unsafe { libc::geteuid() };
    let forbidden = if private { 0o077 } else { 0o022 };
    if !meta.is_dir() || meta.file_type().is_symlink() || meta.uid() != uid || meta.permissions().mode() & forbidden != 0 {
        return Err(format!("{} must be owned by the service user and {}", path.display(), if private { "mode 0700" } else { "not group/world writable or a symlink" }));
    }
    Ok(())
}
#[cfg(unix)]
fn load_token_file(directory: &std::path::Path) -> Result<Zeroizing<String>, String> {
    use std::{fs::{DirBuilder, OpenOptions}, io::Write, os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt, PermissionsExt}};
    match DirBuilder::new().mode(0o700).create(directory) {
        Ok(()) => {}, Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {}, Err(e) => return Err(e.to_string()),
    }
    check_owned_directory(directory, true)?;
    let path = directory.join("api-token");
    let open = || OpenOptions::new().read(true).custom_flags(libc::O_NOFOLLOW).open(&path);
    let file = match open() {
        Ok(file) => file,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            let mut random = Zeroizing::new([0u8; 32]);
            getrandom::getrandom(&mut *random).map_err(|e| e.to_string())?;
            let token = Zeroizing::new(hex::encode(&*random));
            match OpenOptions::new().write(true).create_new(true).mode(0o600).custom_flags(libc::O_NOFOLLOW).open(&path) {
                Ok(mut file) => { file.write_all(token.as_bytes()).and_then(|_| file.sync_all()).map_err(|e| e.to_string())?; },
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {},
                Err(e) => return Err(e.to_string()),
            }
            open().map_err(|e| e.to_string())?
        },
        Err(e) => return Err(e.to_string()),
    };
    let meta = file.metadata().map_err(|e| e.to_string())?;
    let uid = unsafe { libc::geteuid() };
    if !meta.is_file() || meta.uid() != uid || meta.permissions().mode() & 0o077 != 0 || meta.nlink() != 1 {
        return Err("api-token must be a regular file owned by the service user with mode 0600 and no hard links".into());
    }
    let mut text = Zeroizing::new(String::new());
    file.take(514).read_to_string(&mut text).map_err(|e| e.to_string())?;
    let token = Zeroizing::new(text.trim().to_owned()); validate_token(&token)?;
    Ok(token)
}
fn session_mac(secret: &str, origin: &str, payload: &str) -> Hmac<Sha3_256> {
    let mut mac = <Hmac<Sha3_256> as Mac>::new_from_slice(secret.as_bytes()).expect("HMAC accepts any key length");
    mac.update(b"aoi/browser-session/v1\0");
    mac.update(&(origin.len() as u64).to_be_bytes()); mac.update(origin.as_bytes()); mac.update(payload.as_bytes()); mac
}
fn issue_session(secret: &str, origin: &str, now: u64) -> Result<String, String> {
    let expires = now.checked_add(SESSION_SECONDS).ok_or("clock overflow")?;
    let mut nonce = [0u8; 16]; getrandom::getrandom(&mut nonce).map_err(|e| e.to_string())?;
    let payload = format!("v1.{now}.{expires}.{}", hex::encode(nonce));
    let tag = hex::encode(session_mac(secret, origin, &payload).finalize().into_bytes());
    Ok(format!("{payload}.{tag}"))
}
fn valid_session(secret: &str, origin: &str, value: &str, now: u64) -> bool {
    if value.len() > 180 { return false; }
    let parts: Vec<_> = value.split('.').collect();
    if parts.len() != 5 || parts[0] != "v1" || parts[3].len() != 32 || !parts[3].bytes().all(|b| b.is_ascii_hexdigit()) { return false; }
    let (Ok(issued), Ok(expires)) = (parts[1].parse::<u64>(), parts[2].parse::<u64>()) else { return false; };
    if issued > now || expires <= now || expires.checked_sub(issued) != Some(SESSION_SECONDS) { return false; }
    let Ok(tag) = hex::decode(parts[4]) else { return false; };
    let Some((payload, _)) = value.rsplit_once('.') else { return false; };
    session_mac(secret, origin, payload).verify_slice(&tag).is_ok()
}
fn cookie_value<'a>(cookies: &'a str, name: &str) -> Option<&'a str> {
    let mut found = None;
    for part in cookies.split(';') {
        if let Some((key, value)) = part.trim().split_once('=') {
            if key == name { if found.is_some() { return None; } found = Some(value); }
        }
    }
    found
}
fn session_cookie(name: &str, value: &str, seconds: u64) -> String {
    // Headscale uses HTTP inside the tailnet. Secure requires HTTPS, so cannot
    // be set here. No Domain attribute: host-only. Names include the HTTP port.
    format!("{name}={value}; Path=/api/; HttpOnly; SameSite=Strict; Max-Age={seconds}")
}

#[cfg(test)]
mod session_tests {
    use super::*;
    #[test]
    fn session_survives_refresh_and_restart_with_same_secret() {
        let secret = "a-stable-test-token-of-at-least-32-characters";
        let origin = "http://100.64.1.2:8787";
        let cookie = issue_session(secret, origin, 1000).unwrap();
        assert!(valid_session(secret, origin, &cookie, 1000));
        assert!(valid_session(&secret.to_owned(), origin, &cookie, 1100));
        assert!(valid_session(secret, origin, &cookie, 1000 + SESSION_SECONDS - 1));
        assert!(!valid_session(secret, origin, &cookie, 1000 + SESSION_SECONDS));
        assert!(!valid_session(secret, origin, &cookie, 999));
        assert!(!valid_session("rotated-test-token-of-at-least-32-characters", origin, &cookie, 1100));
        assert!(!valid_session(secret, "http://100.64.1.3:8787", &cookie, 1100));
        let mut tampered = cookie.into_bytes(); let last = tampered.len() - 1;
        tampered[last] = if tampered[last] == b'a' { b'b' } else { b'a' };
        assert!(!valid_session(secret, origin, std::str::from_utf8(&tampered).unwrap(), 1100));
    }
    #[test]
    fn cookie_scope_duplicates_and_logout() {
        let cookie = session_cookie("aoi_session_8787", "fixture", SESSION_SECONDS);
        assert!(cookie.contains("HttpOnly; SameSite=Strict"));
        assert!(cookie.contains("Path=/api/")); assert!(!cookie.contains("Domain="));
        assert!(session_cookie("aoi_session_8787", "", 0).ends_with("Max-Age=0"));
        assert_eq!(cookie_value("other=x; aoi_session_8787=abc", "aoi_session_8787"), Some("abc"));
        assert!(cookie_value("aoi_session_8787=a; aoi_session_8787=b", "aoi_session_8787").is_none());
    }
    #[test]
    #[cfg(unix)]
    fn private_secret_persists_and_rejects_unsafe_file() {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        let mut nonce = [0u8; 8]; getrandom::getrandom(&mut nonce).unwrap();
        let dir = std::env::temp_dir().join(format!("aoi-auth-test-{}", hex::encode(nonce)));
        let first = load_token_file(&dir).unwrap();
        assert_eq!(first.len(), 64);
        let second = load_token_file(&dir).unwrap();
        assert!(constant_eq(first.as_bytes(), second.as_bytes()));
        let file = dir.join("api-token");
        assert_eq!(std::fs::metadata(&file).unwrap().mode() & 0o777, 0o600);
        std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o644)).unwrap();
        assert!(load_token_file(&dir).is_err());
        std::fs::remove_file(&file).unwrap();
        std::os::unix::fs::symlink("/dev/null", &file).unwrap();
        assert!(load_token_file(&dir).is_err());
        std::fs::remove_dir_all(dir).unwrap();
    }
}
