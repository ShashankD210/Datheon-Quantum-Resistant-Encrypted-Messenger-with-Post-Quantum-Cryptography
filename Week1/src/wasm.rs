//! Minimal C ABI for ML-KEM-768. JavaScript supplies the randomness.
use crate::kem::{encaps_internal, keygen_internal};
use crate::*;

static mut BUF: [u8; 8192] = [0; 8192];
const P: Params = ML_KEM_768;

fn buf() -> &'static mut [u8; 8192] {
    // Safety: wasm32 here is single-threaded and no export is re-entrant.
    unsafe { &mut *std::ptr::addr_of_mut!(BUF) }
}

#[no_mangle]
pub extern "C" fn buffer() -> *mut u8 {
    buf().as_mut_ptr()
}

/// in: d || z. out: ek || dk.
#[no_mangle]
pub extern "C" fn kem_keygen() {
    let b = buf();
    let (d, z) = (b[..32].try_into().unwrap(), b[32..64].try_into().unwrap());
    let (ek, dk) = keygen_internal(&P, &d, &z);
    b[..ek.len()].copy_from_slice(&ek);
    b[ek.len()..ek.len() + dk.len()].copy_from_slice(&dk);
}

/// in: ek || m. out: key || ciphertext. Returns 0 on success.
#[no_mangle]
pub extern "C" fn kem_encaps() -> u32 {
    let b = buf();
    let n = P.ek_len();
    let m = b[n..n + 32].try_into().unwrap();
    match encaps_internal(&P, &b[..n], &m) {
        Ok((k, c)) => {
            b[..32].copy_from_slice(&k);
            b[32..32 + c.len()].copy_from_slice(&c);
            b[n..n + 32].fill(0); // wipe m
            0
        }
        Err(_) => 1,
    }
}

/// in: dk || ciphertext. out: key. Returns 0 on success.
#[no_mangle]
pub extern "C" fn kem_decaps() -> u32 {
    let b = buf();
    let (n, c) = (P.dk_len(), P.ct_len());
    match decaps(&P, &b[..n], &b[n..n + c]) {
        Ok(k) => {
            b[..n + c].fill(0); // wipe dk
            b[..32].copy_from_slice(&k);
            0
        }
        Err(_) => 1,
    }
}
