//! SHA3-512 pool: private state, fresh input required on every emission.
//!
//! Each emission absorbs the private state plus every ready source's pending
//! chain. The TRNG chain is mandatory (same rule as Aoi's OS RNG): no fresh,
//! health-passing TRNG block means no frame. Pickups and timing are
//! supplemental. Separate domains keep the transmitted block from ever
//! becoming the next state. No entropy is credited anywhere.

use crate::health::{N_SOURCES, SRC_TRNG, Source};
use alloc::string::String;
use core::fmt::Write as _;
use hmac::{Hmac, Mac};
use sha3::{Digest, Sha3_256, Sha3_512};

/// Volatile zeroing so the compiler cannot elide it.
pub fn wipe(buf: &mut [u8]) {
    for b in buf.iter_mut() {
        unsafe { core::ptr::write_volatile(b, 0) };
    }
    core::sync::atomic::compiler_fence(core::sync::atomic::Ordering::SeqCst);
}

pub fn finish(h: &mut Sha3_512) -> [u8; 64] {
    let mut out = [0u8; 64];
    out.copy_from_slice(&h.finalize_reset());
    out
}

pub enum Suppressed {
    /// TRNG has no fresh accepted block (radio off, warming up, or quarantined).
    TrngNotReady,
}

pub struct Pool {
    state: [u8; 64],
    pub updates: u64,
    pub absorbed: [u64; N_SOURCES],
    pub last_absorbed_us: [u64; N_SOURCES],
    pub ever_mask: u32,
}

impl Pool {
    pub fn new(session: &[u8; 16]) -> Self {
        let mut h = Sha3_512::new();
        h.update(b"CF2/pool/init");
        h.update(session);
        Pool {
            state: finish(&mut h),
            updates: 0,
            absorbed: [0; N_SOURCES],
            last_absorbed_us: [0; N_SOURCES],
            ever_mask: 0,
        }
    }

    /// Returns the 64-byte conditioned block and the blocks used per source.
    pub fn output(
        &mut self,
        sources: &mut [Source; N_SOURCES],
        session: &[u8; 16],
        seq: u64,
        now: u64,
    ) -> Result<([u8; 64], [u64; N_SOURCES]), Suppressed> {
        let mut used = [0u64; N_SOURCES];
        for s in sources.iter_mut() {
            s.expire(now);
            if !s.active || s.last_us == 0 {
                s.discard();
            }
        }
        let trng = &sources[SRC_TRNG];
        if !(trng.active && trng.pending_blocks != 0) {
            return Err(Suppressed::TrngNotReady);
        }
        let mut h = Sha3_512::new();
        h.update(b"CF2/pool/absorb/SHA3-512");
        h.update(self.state);
        h.update(session);
        h.update(seq.to_le_bytes());
        h.update(now.to_le_bytes());
        h.update(self.updates.to_le_bytes());
        for (i, s) in sources.iter_mut().enumerate() {
            if s.active && s.pending_blocks != 0 {
                used[i] = s.pending_blocks;
                h.update((i as u64).to_le_bytes());
                h.update(used[i].to_le_bytes());
                let mut digest = s.take_pending();
                h.update(digest);
                wipe(&mut digest);
                self.absorbed[i] = self.absorbed[i].saturating_add(used[i]);
                self.last_absorbed_us[i] = now;
                self.ever_mask |= 1 << i;
            }
        }
        let mut mixed = finish(&mut h);
        h.update(b"CF2/pool/output");
        h.update(mixed);
        h.update(seq.to_le_bytes());
        let out = finish(&mut h);
        h.update(b"CF2/pool/ratchet");
        h.update(mixed);
        h.update(seq.to_le_bytes());
        wipe(&mut self.state);
        self.state = finish(&mut h);
        wipe(&mut mixed);
        self.updates = self.updates.saturating_add(1);
        Ok((out, used))
    }
}

impl Drop for Pool {
    fn drop(&mut self) {
        wipe(&mut self.state);
    }
}

/// HMAC-SHA3-256 over exactly what Aoi's esp_decode verifies:
/// "aoi/esp32/v1" || seq as u64 big-endian || raw data bytes.
pub fn aoi_mac(key: &[u8; 32], seq: u64, data: &[u8]) -> [u8; 32] {
    let mut mac = <Hmac<Sha3_256> as Mac>::new_from_slice(key).expect("any key length");
    mac.update(b"aoi/esp32/v1");
    mac.update(&seq.to_be_bytes());
    mac.update(data);
    let mut out = [0u8; 32];
    out.copy_from_slice(&mac.finalize().into_bytes());
    out
}

/// Known-answer tests run once at boot. A failure halts before any output.
pub fn selftest() -> bool {
    const SHA3_ABC: [u8; 64] = [
        0xb7, 0x51, 0x85, 0x0b, 0x1a, 0x57, 0x16, 0x8a, 0x56, 0x93, 0xcd, 0x92, 0x4b, 0x6b, 0x09, 0x6e,
        0x08, 0xf6, 0x21, 0x82, 0x74, 0x44, 0xf7, 0x0d, 0x88, 0x4f, 0x5d, 0x02, 0x40, 0xd2, 0x71, 0x2e,
        0x10, 0xe1, 0x16, 0xe9, 0x19, 0x2a, 0xf3, 0xc9, 0x1a, 0x7e, 0xc5, 0x76, 0x47, 0xe3, 0x93, 0x40,
        0x57, 0x34, 0x0b, 0x4c, 0xf4, 0x08, 0xd5, 0xa5, 0x65, 0x92, 0xf8, 0x27, 0x4e, 0xec, 0x53, 0xf0,
    ];
    // Python: hmac.new(bytes(range(32)), b"aoi/esp32/v1" + (1).to_bytes(8,"big")
    //         + bytes(range(64)), hashlib.sha3_256).hexdigest()
    const AOI_KAT: [u8; 32] = [
        0xa0, 0x6d, 0x96, 0x29, 0xf3, 0x24, 0x2b, 0xde, 0x1b, 0x31, 0x96, 0x36, 0x32, 0xa3, 0xef, 0xc4,
        0xb1, 0x96, 0x76, 0x4e, 0xe9, 0x97, 0x53, 0x62, 0x75, 0xdc, 0x46, 0xa2, 0xcf, 0x06, 0x22, 0x8f,
    ];
    let mut h = Sha3_512::new();
    h.update(b"abc");
    let sha_ok = finish(&mut h) == SHA3_ABC;
    let mut key = [0u8; 32];
    let mut data = [0u8; 64];
    for (i, b) in key.iter_mut().enumerate() {
        *b = i as u8;
    }
    for (i, b) in data.iter_mut().enumerate() {
        *b = i as u8;
    }
    let mac_ok = aoi_mac(&key, 1, &data) == AOI_KAT;
    sha_ok && mac_ok
}

const HEX: &[u8; 16] = b"0123456789abcdef";

pub fn push_hex(out: &mut String, bytes: &[u8]) {
    for b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 15) as usize] as char);
    }
}

/// One serial line in Aoi's exact ESP32 packet format, newline terminated.
/// Exactly the four fields Aoi's deny_unknown_fields struct accepts.
pub fn aoi_line(out: &mut String, key: &[u8; 32], seq: u64, data: &[u8; 64]) {
    let mut mac = aoi_mac(key, seq, data);
    let _ = write!(out, "AOI {{\"version\":1,\"seq\":{},\"data_hex\":\"", seq);
    push_hex(out, data);
    out.push_str("\",\"mac_hex\":\"");
    push_hex(out, &mac);
    out.push_str("\"}\n");
    wipe(&mut mac);
}

/// CRC-32 (IEEE, same as zlib.crc32). Integrity for status lines only.
pub fn crc32(data: &[u8]) -> u32 {
    let mut c = 0xffff_ffffu32;
    for &b in data {
        c ^= b as u32;
        for _ in 0..8 {
            c = (c >> 1) ^ (0xedb8_8320 & (0u32.wrapping_sub(c & 1)));
        }
    }
    !c
}

// ---- Boot counter log (persists the upper half of the Aoi sequence) ----
//
// Aoi rejects any seq at or below the last one it accepted, so a reset device
// must never reuse a number: seq = boot_counter << 32 | frame_index. Two 4 KiB
// sectors hold a log of 8-byte records (value, !value), written in order. A
// torn write or half-erased sector never forms a valid pair. When the sector
// holding the maximum is full, the other sector is erased and written; the
// old maximum stays readable until the new record lands.

pub trait Nor {
    fn read(&mut self, addr: u32, buf: &mut [u8]) -> Result<(), ()>;
    fn write(&mut self, addr: u32, buf: &[u8]) -> Result<(), ()>;
    fn erase_sector(&mut self, addr: u32) -> Result<(), ()>;
}

const SECTOR: u32 = 4096;
const RECORDS: u32 = SECTOR / 8;

/// (largest valid value, first free slot)
fn scan_sector<F: Nor>(flash: &mut F, base: u32) -> Result<(Option<u32>, Option<u32>), &'static str> {
    let mut best: Option<u32> = None;
    let mut free: Option<u32> = None;
    let mut rec = [0u8; 8];
    for i in 0..RECORDS {
        flash.read(base + i * 8, &mut rec).map_err(|_| "flash read failed")?;
        if rec == [0xff; 8] {
            free = Some(i);
            break;
        }
        let v = u32::from_le_bytes([rec[0], rec[1], rec[2], rec[3]]);
        let check = u32::from_le_bytes([rec[4], rec[5], rec[6], rec[7]]);
        if check == !v {
            best = Some(best.map_or(v, |b| b.max(v)));
        }
    }
    Ok((best, free))
}

fn write_record<F: Nor>(flash: &mut F, addr: u32, value: u32) -> Result<(), &'static str> {
    let mut rec = [0u8; 8];
    rec[..4].copy_from_slice(&value.to_le_bytes());
    rec[4..].copy_from_slice(&(!value).to_le_bytes());
    flash.write(addr, &rec).map_err(|_| "flash write failed")?;
    let mut back = [0u8; 8];
    flash.read(addr, &mut back).map_err(|_| "flash read failed")?;
    if back != rec {
        return Err("flash verify failed");
    }
    Ok(())
}

/// Advance the persistent counter and return the new value (first boot = 1).
pub fn advance_counter<F: Nor>(flash: &mut F, sectors: [u32; 2]) -> Result<u32, &'static str> {
    let a = scan_sector(flash, sectors[0])?;
    let b = scan_sector(flash, sectors[1])?;
    let (holder, max) = match (a.0, b.0) {
        (None, None) => (0, 0),
        (Some(x), None) => (0, x),
        (None, Some(y)) => (1, y),
        (Some(x), Some(y)) => {
            if x >= y { (0, x) } else { (1, y) }
        }
    };
    let next = max.checked_add(1).filter(|v| *v != u32::MAX).ok_or("boot counter exhausted")?;
    match if holder == 0 { a.1 } else { b.1 } {
        Some(slot) => write_record(flash, sectors[holder] + slot * 8, next)?,
        None => {
            let other = sectors[1 - holder];
            flash.erase_sector(other).map_err(|_| "flash erase failed")?;
            write_record(flash, other, next)?;
        }
    }
    Ok(next)
}
