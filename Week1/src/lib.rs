//! ML-KEM (FIPS 203). Learning project: not audited, do not use in production.
mod encode;
mod field;
mod kem;
mod ntt;
mod pke;
mod sample;
#[cfg(test)]
mod tests;
#[cfg(target_arch = "wasm32")]
mod wasm;

pub use kem::{decaps, Error};
#[cfg(not(target_arch = "wasm32"))]
pub use kem::{encaps, keygen};
pub use pke::{Params, ML_KEM_1024, ML_KEM_512, ML_KEM_768};
