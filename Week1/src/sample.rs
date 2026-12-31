//! Hashes and samplers (algorithms 7-8).
use crate::{field, ntt::Poly};
use sha3::digest::{ExtendableOutput, Update, XofReader};
use sha3::{Digest, Sha3_256, Sha3_512, Shake128, Shake256};

pub fn h(x: &[u8]) -> [u8; 32] {
    Sha3_256::digest(x).into()
}
pub fn g(x: &[u8]) -> [u8; 64] {
    Sha3_512::digest(x).into()
}
pub fn j(z: &[u8], c: &[u8]) -> [u8; 32] {
    let mut x = Shake256::default();
    x.update(z);
    x.update(c);
    let mut out = [0; 32];
    x.finalize_xof().read(&mut out);
    out
}

/// Uniform NTT-domain polynomial (rejection sampling on public data).
pub fn sample_ntt(rho: &[u8], a: u8, b: u8) -> Poly {
    let mut x = Shake128::default();
    x.update(rho);
    x.update(&[a, b]);
    let mut r = x.finalize_xof();
    let mut p = [0u16; 256];
    let mut n = 0;
    let mut buf = [0u8; 3];
    while n < 256 {
        r.read(&mut buf);
        let d1 = buf[0] as u16 | ((buf[1] as u16 & 0x0f) << 8);
        let d2 = (buf[1] >> 4) as u16 | ((buf[2] as u16) << 4);
        for d in [d1, d2] {
            if d < field::Q && n < 256 {
                p[n] = d;
                n += 1;
            }
        }
    }
    p
}

/// Centered binomial distribution from PRF_eta(seed, nonce).
pub fn sample_cbd(seed: &[u8], nonce: u8, eta: usize) -> Poly {
    let mut x = Shake256::default();
    x.update(seed);
    x.update(&[nonce]);
    let mut buf = vec![0u8; 64 * eta];
    x.finalize_xof().read(&mut buf);
    let bit = |i: usize| ((buf[i / 8] >> (i % 8)) & 1) as u16;
    let mut p = [0u16; 256];
    for (i, c) in p.iter_mut().enumerate() {
        let start = 2 * i * eta;
        let a: u16 = (0..eta).map(|k| bit(start + k)).sum();
        let b: u16 = (0..eta).map(|k| bit(start + eta + k)).sum();
        *c = field::sub(a, b);
    }
    p
}
