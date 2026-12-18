//! Rust "service" with an out-of-bounds write bug in the shape of
//! RUSTSEC-2025-0109: a routine takes ONE value but writes it `n` times into a
//! buffer sized for 1, overflowing when n > 1.
//!
//! Hook point: `process_payload(buf, len)` -- an exported `extern "C"`, non-
//! inlined symbol (opt-level=0) so Frida can resolve and replace it. This is
//! the honest Rust story: interception needs a real symbol, so inlined/generic
//! code is NOT a valid target; a stable `#[no_mangle] extern "C"` seam is.
//!
//! The overflow is kept INSIDE a 16-byte struct we own (target + canary), so it
//! deterministically corrupts the canary to prove the write happened, without
//! crashing the demo harness.

use std::fs::File;
use std::io::{BufRead, BufReader};
use std::{thread, time::Duration};

#[repr(C)]
struct Guarded {
    target: [u8; 1],
    canary: u64,
}

const CANARY: u64 = 0xDEAD_BEEF_CAFE_BABE;

/// The vulnerable routine. Returns true if memory corruption was detected.
#[inline(never)]
fn fill_n(n: u32) -> bool {
    let mut g = Guarded {
        target: [0xAA; 1],
        canary: CANARY,
    };
    let src: u8 = 0x41;
    let p = g.target.as_mut_ptr();
    // RUSTSEC-2025-0109 shape: write n copies though capacity is 1.
    // Bounded to <=8 by the demo payloads so it stays within this struct.
    for i in 0..(n as usize) {
        unsafe {
            core::ptr::write(p.add(i), src);
        }
    }
    // Read canary back through a volatile load so the compiler can't elide it.
    let observed = unsafe { core::ptr::read_volatile(&g.canary) };
    observed != CANARY
}

/// Exported hook point. `buf` points to a 4-byte little-endian `n`.
#[no_mangle]
pub extern "C" fn process_payload(buf: *const u8, len: u32) -> i32 {
    if buf.is_null() || len < 4 {
        return -2;
    }
    let bytes = unsafe { std::slice::from_raw_parts(buf, len as usize) };
    let n = u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]);
    let corrupted = fill_n(n);
    eprintln!(
        "[svc] process_payload n={} corrupted={}",
        n, corrupted
    );
    if corrupted {
        1
    } else {
        0
    }
}

fn main() {
    let fifo = "/tmp/rust_in";
    eprintln!("[svc] pid={} waiting for hex payloads on {}", std::process::id(), fifo);
    loop {
        let f = match File::open(fifo) {
            Ok(f) => f,
            Err(_) => {
                thread::sleep(Duration::from_millis(500));
                continue;
            }
        };
        for line in BufReader::new(f).lines() {
            let line = match line {
                Ok(l) => l,
                Err(_) => break,
            };
            let hex: String = line.trim().chars().filter(|c| !c.is_whitespace()).collect();
            if hex.len() < 2 || hex.len() % 2 != 0 {
                continue;
            }
            let mut b = Vec::with_capacity(hex.len() / 2);
            let bytes = hex.as_bytes();
            let mut ok = true;
            let mut i = 0;
            while i < bytes.len() {
                let hi = (bytes[i] as char).to_digit(16);
                let lo = (bytes[i + 1] as char).to_digit(16);
                match (hi, lo) {
                    (Some(h), Some(l)) => b.push(((h << 4) | l) as u8),
                    _ => {
                        ok = false;
                        break;
                    }
                }
                i += 2;
            }
            if ok && !b.is_empty() {
                process_payload(b.as_ptr(), b.len() as u32);
            }
        }
    }
}
