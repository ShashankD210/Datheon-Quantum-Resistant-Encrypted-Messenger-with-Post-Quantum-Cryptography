//! ByteEncode/ByteDecode and Compress/Decompress (algorithms 5-6).
use crate::{field::Q, ntt::Poly};

/// Appends 256 d-bit values (32*d bytes).
pub fn encode(out: &mut Vec<u8>, p: &Poly, d: u32) {
    let (mut acc, mut bits) = (0u32, 0);
    for &c in p {
        acc |= (c as u32) << bits;
        bits += d;
        while bits >= 8 {
            out.push(acc as u8);
            acc >>= 8;
            bits -= 8;
        }
    }
}

/// Reads 256 d-bit values. For d = 12, callers must check values are < q.
pub fn decode(b: &[u8], d: u32) -> Poly {
    let mut p = [0u16; 256];
    let (mut acc, mut bits, mut i) = (0u32, 0, 0);
    for &byte in &b[..32 * d as usize] {
        acc |= (byte as u32) << bits;
        bits += 8;
        while bits >= d {
            p[i] = (acc & ((1 << d) - 1)) as u16;
            acc >>= d;
            bits -= d;
            i += 1;
        }
    }
    p
}

/// round(2^d * x / q) mod 2^d, using multiply-shift (avoids the KyberSlash leak).
pub fn compress(p: &mut Poly, d: u32) {
    for c in p.iter_mut() {
        let n = ((*c as u64) << d) + (Q as u64 / 2);
        *c = (((n * 10_321_340) >> 35) as u16) & ((1 << d) - 1);
    }
}

pub fn decompress(p: &mut Poly, d: u32) {
    for c in p.iter_mut() {
        *c = ((*c as u32 * Q as u32 + (1 << (d - 1))) >> d) as u16;
    }
}
