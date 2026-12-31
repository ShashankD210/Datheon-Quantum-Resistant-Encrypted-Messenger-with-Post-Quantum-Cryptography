//! Number Theoretic Transform (FIPS 203, algorithms 9-12).
use crate::field::{add, mul, sub, Q};

pub type Poly = [u16; 256];

const fn pow17(e: u32) -> u16 {
    let (mut r, mut i) = (1u32, 0);
    while i < e {
        r = r * 17 % Q as u32;
        i += 1;
    }
    r as u16
}
const fn table(gamma: bool) -> [u16; 128] {
    let mut t = [0u16; 128];
    let mut i = 0;
    while i < 128 {
        let r = ((i as u8).reverse_bits() >> 1) as u32;
        t[i] = pow17(if gamma { 2 * r + 1 } else { r });
        i += 1;
    }
    t
}
const ZETAS: [u16; 128] = table(false);
const GAMMAS: [u16; 128] = table(true);

pub fn ntt(f: &mut Poly) {
    let (mut i, mut len) = (1, 128);
    while len >= 2 {
        for start in (0..256).step_by(2 * len) {
            let z = ZETAS[i];
            i += 1;
            for j in start..start + len {
                let t = mul(z, f[j + len]);
                f[j + len] = sub(f[j], t);
                f[j] = add(f[j], t);
            }
        }
        len /= 2;
    }
}

pub fn inv_ntt(f: &mut Poly) {
    let (mut i, mut len) = (127, 2);
    while len <= 128 {
        for start in (0..256).step_by(2 * len) {
            let z = ZETAS[i];
            i -= 1;
            for j in start..start + len {
                let t = f[j];
                f[j] = add(t, f[j + len]);
                f[j + len] = mul(z, sub(f[j + len], t));
            }
        }
        len *= 2;
    }
    for c in f.iter_mut() {
        *c = mul(*c, 3303);
    } // 128^-1 mod q
}

/// acc += a * b in the NTT domain.
pub fn mul_acc(acc: &mut Poly, a: &Poly, b: &Poly) {
    for (i, &gamma) in GAMMAS.iter().enumerate() {
        let (x, y) = (2 * i, 2 * i + 1);
        let c0 = add(mul(a[x], b[x]), mul(mul(a[y], b[y]), gamma));
        let c1 = add(mul(a[x], b[y]), mul(a[y], b[x]));
        acc[x] = add(acc[x], c0);
        acc[y] = add(acc[y], c1);
    }
}

pub fn add_assign(a: &mut Poly, b: &Poly) {
    for (x, y) in a.iter_mut().zip(b) {
        *x = add(*x, *y);
    }
}
