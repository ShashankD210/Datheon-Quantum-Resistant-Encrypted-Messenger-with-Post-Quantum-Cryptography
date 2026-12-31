//! Hybrid X25519 + ML-KEM-768 key establishment used by the session layer.
//! Experimental and unaudited. It does NOT authenticate either side.

use hkdf::Hkdf;
use ml_kem::{
    MlKem768,
    kem::{Decapsulate, Encapsulate, Kem, KeyExport},
};
use sha2::Sha256;
use x25519_dalek::{EphemeralSecret, PublicKey, StaticSecret};
use zeroize::Zeroizing;

pub const EK_LEN: usize = 1184;
pub const CT_LEN: usize = 1088;
pub const PUBLIC_LEN: usize = 32 + EK_LEN;
pub const HELLO_LEN: usize = 32 + CT_LEN;
const LABEL: &[u8] = b"pq-kex v1 X25519+ML-KEM-768";

pub type SessionKey = Zeroizing<[u8; 32]>;

#[derive(Debug, PartialEq, Eq)]
pub enum Error {
    Length,
    InvalidKey,
}

pub mod keystore;
pub mod relay;
pub mod session;
pub mod web;

pub struct Recipient {
    pub(crate) x: StaticSecret,
    kem: ml_kem::ml_kem_768::DecapsulationKey,
    public: Vec<u8>,
}

impl Recipient {
    pub fn generate() -> Self {
        let x = StaticSecret::random();
        let (kem, _) = MlKem768::generate_keypair();
        Self::from_parts(x, kem)
    }

    fn from_parts(x: StaticSecret, kem: ml_kem::ml_kem_768::DecapsulationKey) -> Self {
        let mut public = PublicKey::from(&x).as_bytes().to_vec();
        public.extend_from_slice(&kem.encapsulation_key().to_bytes());
        Self { x, kem, public }
    }

    /// X25519 secret (32 bytes) then ML-KEM seed (64 bytes).
    pub(crate) fn secret_bytes(&self) -> Zeroizing<Vec<u8>> {
        let seed = Zeroizing::new(self.kem.to_bytes());
        Zeroizing::new([&self.x.to_bytes()[..], seed.as_slice()].concat())
    }

    pub(crate) fn from_secret_bytes(b: &[u8; 96]) -> Self {
        let x = Zeroizing::new(<[u8; 32]>::try_from(&b[..32]).expect("32 bytes"));
        let seed = Zeroizing::new(<[u8; 64]>::try_from(&b[32..]).expect("64 bytes"));
        let kem = ml_kem::ml_kem_768::DecapsulationKey::from_seed((*seed).into());
        Self::from_parts(StaticSecret::from(*x), kem)
    }

    /// X25519 public key followed by the ML-KEM encapsulation key.
    pub fn public_bytes(&self) -> &[u8] {
        &self.public
    }

    /// Note: ML-KEM does not report a tampered ciphertext; it yields a different key.
    /// The mismatch shows up when the first authenticated message fails to decrypt.
    pub fn accept(&self, hello: &[u8]) -> Result<SessionKey, Error> {
        if hello.len() != HELLO_LEN {
            return Err(Error::Length);
        }
        let (x_bytes, ct_bytes) = hello.split_at(32);
        let eph = PublicKey::from(<[u8; 32]>::try_from(x_bytes).map_err(|_| Error::Length)?);
        let ct = ct_bytes.try_into().map_err(|_| Error::Length)?;
        let dh = self.x.diffie_hellman(&eph);
        if !dh.was_contributory() {
            return Err(Error::InvalidKey);
        }
        let pq = Zeroizing::new(self.kem.decapsulate(&ct));
        Ok(derive(pq.as_slice(), dh.as_bytes(), &self.public, hello))
    }
}

/// Sender side: returns the bytes to send and the session key.
pub fn initiate(public: &[u8]) -> Result<(Vec<u8>, SessionKey), Error> {
    if public.len() != PUBLIC_LEN {
        return Err(Error::Length);
    }
    let (x_bytes, ek_bytes) = public.split_at(32);
    let their_x = PublicKey::from(<[u8; 32]>::try_from(x_bytes).map_err(|_| Error::Length)?);
    let ek_array = ek_bytes.try_into().map_err(|_| Error::Length)?;
    let ek = ml_kem::ml_kem_768::EncapsulationKey::new(&ek_array).map_err(|_| Error::InvalidKey)?;

    let secret = EphemeralSecret::random();
    let mut hello = PublicKey::from(&secret).as_bytes().to_vec();
    let dh = secret.diffie_hellman(&their_x);
    if !dh.was_contributory() {
        return Err(Error::InvalidKey);
    }
    let (ct, pq) = ek.encapsulate();
    let pq = Zeroizing::new(pq);
    hello.extend_from_slice(&ct);
    let key = derive(pq.as_slice(), dh.as_bytes(), public, &hello);
    Ok((hello, key))
}

/// Binds both shared secrets to everything exchanged. All fields are fixed length.
fn derive(pq: &[u8], dh: &[u8], public: &[u8], hello: &[u8]) -> SessionKey {
    let ikm = Zeroizing::new([pq, dh].concat());
    let mut key = Zeroizing::new([0u8; 32]);
    Hkdf::<Sha256>::new(None, &ikm)
        .expand_multi_info(&[LABEL, public, hello], key.as_mut())
        .expect("32 bytes is a valid HKDF length");
    key
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn both_sides_agree() {
        let bob = Recipient::generate();
        let (hello, key) = initiate(bob.public_bytes()).unwrap();
        assert_eq!(*bob.accept(&hello).unwrap(), *key);
    }

    #[test]
    fn tampering_changes_the_key() {
        let bob = Recipient::generate();
        let (hello, key) = initiate(bob.public_bytes()).unwrap();
        for i in [0, 32, HELLO_LEN - 1] {
            let mut bad = hello.clone();
            bad[i] ^= 1;
            assert_ne!(bob.accept(&bad).ok().map(|k| *k), Some(*key));
        }
    }

    #[test]
    fn rejects_bad_input() {
        let bob = Recipient::generate();
        assert_eq!(bob.accept(&[0; 10]).err(), Some(Error::Length));
        assert_eq!(initiate(&[0; 10]).err(), Some(Error::Length));
        // all-zero X25519 point
        assert_eq!(bob.accept(&[0; HELLO_LEN]).err(), Some(Error::InvalidKey));
        // out-of-range ML-KEM coefficients
        let mut bad = bob.public_bytes().to_vec();
        bad[32..64].fill(0xff);
        assert_eq!(initiate(&bad).err(), Some(Error::InvalidKey));
    }
}
