//! Signed WASM security guard (sandboxed, no imports, no syscalls).
//!
//! Each `fn_id` encodes the *trigger condition* of one real, documented CVE.
//! The guard only ever reads a bounded byte buffer and returns a verdict.
//! It cannot touch the filesystem, network, or the host process memory.
//!
//! ABI (host -> guard):
//!   input_ptr() -> u32     offset of the shared input buffer in linear memory
//!   input_cap() -> u32     capacity of that buffer
//!   evaluate(fn_id, len)   verdict over input_ptr[..len]
//!
//! Verdicts: 0 = ALLOW, 1 = DENY, 2 = ERROR
#![no_std]
#![no_main]

use core::panic::PanicInfo;

#[panic_handler]
fn panic(_: &PanicInfo) -> ! {
    loop {}
}

const CAP: usize = 8192;
static mut BUF: [u8; CAP] = [0u8; CAP];

const ALLOW: i32 = 0;
const DENY: i32 = 1;
const ERROR: i32 = 2;

#[no_mangle]
pub extern "C" fn input_ptr() -> u32 {
    core::ptr::addr_of!(BUF) as u32
}

#[no_mangle]
pub extern "C" fn input_cap() -> u32 {
    CAP as u32
}

#[no_mangle]
pub extern "C" fn evaluate(fn_id: u32, len: u32) -> i32 {
    let len = len as usize;
    if len > CAP {
        return ERROR;
    }
    let data = unsafe { core::slice::from_raw_parts(core::ptr::addr_of!(BUF) as *const u8, len) };
    match fn_id {
        1 => eval_gzip_extra(data), // C/C++  zlib   CVE-2022-37434
        2 => eval_vec_n(data),      // Rust   (RUSTSEC-2025-0109 shape)
        3 => eval_zip_entries(data),// Go     archive/zip CVE-2025-61728 shape
        4 => eval_base64_tail(data),// JVM-style Java4Shell analog on native base64
        _ => ERROR,
    }
}

/// CVE-2022-37434 (zlib <= 1.2.12): heap over-read in `inflate` when the gzip
/// header carries an EXTRA field (FLG.FEXTRA) and `inflateGetHeader` is used.
/// Legitimate gzip almost never sets FEXTRA. Policy: block any gzip stream that
/// sets FEXTRA with an oversized declared extra length (the trigger shape).
fn eval_gzip_extra(d: &[u8]) -> i32 {
    // gzip magic + deflate method
    if d.len() < 4 || d[0] != 0x1f || d[1] != 0x8b || d[2] != 0x08 {
        return ALLOW; // not gzip/deflate -> not this code path
    }
    let flg = d[3];
    let fextra = (flg & 0x04) != 0;
    if !fextra {
        return ALLOW; // no extra field -> cannot reach the vulnerable branch
    }
    // base header is 10 bytes, then 2-byte little-endian XLEN
    if d.len() < 12 {
        return DENY; // FEXTRA set but header truncated: refuse, fail safe
    }
    let xlen = (d[10] as u16) | ((d[11] as u16) << 8);
    const MAX_SAFE_XLEN: u16 = 32;
    if xlen > MAX_SAFE_XLEN {
        return DENY;
    }
    ALLOW
}

/// RUSTSEC-2025-0109 shape: a function takes one reference but writes it `n`
/// times, overflowing when n > 1. Input: 4-byte little-endian `n`.
fn eval_vec_n(d: &[u8]) -> i32 {
    if d.len() < 4 {
        return ERROR;
    }
    let n = u32::from_le_bytes([d[0], d[1], d[2], d[3]]);
    if n > 1 {
        DENY
    } else {
        ALLOW
    }
}

/// Go archive/zip CVE-2025-61728 shape: super-linear name indexing when an
/// archive declares a very large number of entries. Input: 4-byte LE count.
fn eval_zip_entries(d: &[u8]) -> i32 {
    if d.len() < 4 {
        return ERROR;
    }
    let count = u32::from_le_bytes([d[0], d[1], d[2], d[3]]);
    const MAX_ENTRIES: u32 = 10_000;
    if count > MAX_ENTRIES {
        DENY
    } else {
        ALLOW
    }
}

/// Java4Shell analog applied to a native base64 decoder: reject the malformed
/// short tail that drives the length miscalculation. Input: base64 ASCII bytes.
fn eval_base64_tail(d: &[u8]) -> i32 {
    let len = d.len();
    if len < 65 {
        return ALLOW;
    }
    let rem = len & 63;
    if !(1..=3).contains(&rem) {
        return ALLOW;
    }
    let mut pad = 0usize;
    let mut i = len;
    while i > 0 && d[i - 1] == b'=' {
        pad += 1;
        i -= 1;
    }
    if !(1..=2).contains(&pad) || pad > rem {
        return ALLOW;
    }
    // body must be valid base64 alphabet
    for &b in &d[..i] {
        let ok = b.is_ascii_alphanumeric() || b == b'+' || b == b'/';
        if !ok {
            return ALLOW;
        }
    }
    DENY
}
