//! K-PKE, the inner public-key encryption (algorithms 13-15).
use crate::encode::*;
use crate::ntt::*;
use crate::sample::*;
use zeroize::Zeroizing;

#[derive(Clone, Copy)]
pub struct Params {
    pub k: usize,
    pub eta1: usize,
    pub eta2: usize,
    pub du: u32,
    pub dv: u32,
}
pub const ML_KEM_512: Params = Params {
    k: 2,
    eta1: 3,
    eta2: 2,
    du: 10,
    dv: 4,
};
pub const ML_KEM_768: Params = Params {
    k: 3,
    eta1: 2,
    eta2: 2,
    du: 10,
    dv: 4,
};
pub const ML_KEM_1024: Params = Params {
    k: 4,
    eta1: 2,
    eta2: 2,
    du: 11,
    dv: 5,
};

impl Params {
    pub fn ek_len(&self) -> usize {
        384 * self.k + 32
    }
    pub fn dk_len(&self) -> usize {
        768 * self.k + 96
    }
    pub fn ct_len(&self) -> usize {
        32 * (self.du as usize * self.k + self.dv as usize)
    }
}

fn noise(seed: &[u8], n: &mut u8, count: usize, eta: usize) -> Zeroizing<Vec<Poly>> {
    Zeroizing::new(
        (0..count)
            .map(|_| {
                let p = sample_cbd(seed, *n, eta);
                *n += 1;
                p
            })
            .collect(),
    )
}

pub fn keygen(p: &Params, d: &[u8; 32]) -> (Vec<u8>, Vec<u8>) {
    let mut input = Zeroizing::new(d.to_vec());
    input.push(p.k as u8);
    let out = Zeroizing::new(g(&input));
    let (rho, sigma) = out.split_at(32);
    let mut n = 0;
    let mut s = noise(sigma, &mut n, p.k, p.eta1);
    let mut e = noise(sigma, &mut n, p.k, p.eta1);
    s.iter_mut().for_each(ntt);
    e.iter_mut().for_each(ntt);
    let (mut ek, mut dk) = (Vec::new(), Vec::new());
    for i in 0..p.k {
        let mut t = e[i];
        for j in 0..p.k {
            mul_acc(&mut t, &sample_ntt(rho, j as u8, i as u8), &s[j]);
        }
        encode(&mut ek, &t, 12);
    }
    ek.extend_from_slice(rho);
    s.iter().for_each(|x| encode(&mut dk, x, 12));
    (ek, dk)
}

pub fn encrypt(p: &Params, ek: &[u8], m: &[u8; 32], r: &[u8]) -> Vec<u8> {
    let t: Vec<Poly> = (0..p.k).map(|i| decode(&ek[384 * i..], 12)).collect();
    let rho = &ek[384 * p.k..];
    let mut n = 0;
    let mut y = noise(r, &mut n, p.k, p.eta1);
    let e1 = noise(r, &mut n, p.k, p.eta2);
    let e2 = noise(r, &mut n, 1, p.eta2)[0];
    y.iter_mut().for_each(ntt);
    let mut c = Vec::with_capacity(p.ct_len());
    for i in 0..p.k {
        let mut u = [0; 256];
        for j in 0..p.k {
            mul_acc(&mut u, &sample_ntt(rho, i as u8, j as u8), &y[j]);
        }
        inv_ntt(&mut u);
        add_assign(&mut u, &e1[i]);
        compress(&mut u, p.du);
        encode(&mut c, &u, p.du);
    }
    let mut v = [0; 256];
    for i in 0..p.k {
        mul_acc(&mut v, &t[i], &y[i]);
    }
    inv_ntt(&mut v);
    add_assign(&mut v, &e2);
    let mut mu = decode(m, 1);
    decompress(&mut mu, 1);
    add_assign(&mut v, &mu);
    compress(&mut v, p.dv);
    encode(&mut c, &v, p.dv);
    c
}

pub fn decrypt(p: &Params, dk: &[u8], c: &[u8]) -> [u8; 32] {
    let step = 32 * p.du as usize;
    let mut su = [0; 256];
    for i in 0..p.k {
        let mut u = decode(&c[step * i..], p.du);
        decompress(&mut u, p.du);
        ntt(&mut u);
        mul_acc(&mut su, &decode(&dk[384 * i..], 12), &u);
    }
    inv_ntt(&mut su);
    let mut w = decode(&c[step * p.k..], p.dv);
    decompress(&mut w, p.dv);
    for (a, b) in w.iter_mut().zip(&su) {
        *a = crate::field::sub(*a, *b);
    }
    compress(&mut w, 1);
    let mut m = Vec::with_capacity(32);
    encode(&mut m, &w, 1);
    m.try_into().unwrap()
}
