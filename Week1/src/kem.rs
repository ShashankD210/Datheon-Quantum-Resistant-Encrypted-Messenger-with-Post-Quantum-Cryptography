//! ML-KEM with the FIPS 203 input checks (algorithms 16-21).
use crate::pke::{self, Params};
use crate::{encode, field, sample};
use zeroize::Zeroizing;

#[derive(Debug, PartialEq)]
pub enum Error {
    BadEncapsKey,
    BadDecapsKey,
    BadCiphertext,
    Rng,
}

/// Returns (ek, dk). Deterministic: d and z must be fresh random bytes.
pub(crate) fn keygen_internal(p: &Params, d: &[u8; 32], z: &[u8; 32]) -> (Vec<u8>, Vec<u8>) {
    let (ek, mut dk) = pke::keygen(p, d);
    dk.extend_from_slice(&ek);
    dk.extend_from_slice(&sample::h(&ek));
    dk.extend_from_slice(z);
    (ek, dk)
}

fn check_ek(p: &Params, ek: &[u8]) -> Result<(), Error> {
    let ok = ek.len() == p.ek_len()
        && (0..p.k).all(|i| {
            encode::decode(&ek[384 * i..], 12)
                .iter()
                .all(|&c| c < field::Q)
        });
    if ok {
        Ok(())
    } else {
        Err(Error::BadEncapsKey)
    }
}

/// Returns (shared secret, ciphertext). Deterministic: m must be fresh random.
pub(crate) fn encaps_internal(
    p: &Params,
    ek: &[u8],
    m: &[u8; 32],
) -> Result<([u8; 32], Vec<u8>), Error> {
    check_ek(p, ek)?;
    let mut input = Zeroizing::new(m.to_vec());
    input.extend_from_slice(&sample::h(ek));
    let out = Zeroizing::new(sample::g(&input));
    let c = pke::encrypt(p, ek, m, &out[32..]);
    Ok((out[..32].try_into().unwrap(), c))
}

pub fn decaps(p: &Params, dk: &[u8], c: &[u8]) -> Result<[u8; 32], Error> {
    if dk.len() != p.dk_len() {
        return Err(Error::BadDecapsKey);
    }
    if c.len() != p.ct_len() {
        return Err(Error::BadCiphertext);
    }
    let (dk_pke, rest) = dk.split_at(384 * p.k);
    let (ek, rest) = rest.split_at(p.ek_len());
    let (hash, z) = rest.split_at(32);
    if sample::h(ek) != hash {
        return Err(Error::BadDecapsKey);
    }

    let m = Zeroizing::new(pke::decrypt(p, dk_pke, c));
    let mut input = Zeroizing::new(m.to_vec());
    input.extend_from_slice(hash);
    let out = Zeroizing::new(sample::g(&input));
    let reject = Zeroizing::new(sample::j(z, c));
    let c2 = pke::encrypt(p, ek, &m, &out[32..]);

    // Implicit rejection, selected in constant time.
    let diff = c.iter().zip(&c2).fold(0u8, |acc, (a, b)| acc | (a ^ b));
    let diff = std::hint::black_box(diff);
    let mask = ((diff as u16).wrapping_sub(1) >> 8) as u8; // 0xff if equal
    let mut key = [0; 32];
    for i in 0..32 {
        key[i] = (out[i] & mask) | (reject[i] & !mask);
    }
    Ok(key)
}

#[cfg(not(target_arch = "wasm32"))]
fn random() -> Result<Zeroizing<[u8; 32]>, Error> {
    let mut b = Zeroizing::new([0; 32]);
    getrandom::getrandom(&mut *b).map_err(|_| Error::Rng)?;
    Ok(b)
}
#[cfg(not(target_arch = "wasm32"))]
pub fn keygen(p: &Params) -> Result<(Vec<u8>, Vec<u8>), Error> {
    Ok(keygen_internal(p, &*random()?, &*random()?))
}
#[cfg(not(target_arch = "wasm32"))]
pub fn encaps(p: &Params, ek: &[u8]) -> Result<([u8; 32], Vec<u8>), Error> {
    encaps_internal(p, ek, &*random()?)
}
