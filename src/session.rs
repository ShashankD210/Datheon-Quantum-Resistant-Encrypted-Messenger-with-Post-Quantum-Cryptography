//! Identity keys, signed prekey bundle and Double Ratchet.
//! Follows the shape of Signal's design but is not that protocol, and is unaudited.
//! No one-time prekeys: a recorded first message can be replayed to the recipient
//! for as long as the same prekey is in use.

use crate::{HELLO_LEN, PUBLIC_LEN, Recipient, initiate};
use aes_gcm::{
    Aes256Gcm, KeyInit,
    aead::{Aead, Payload},
};
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use hkdf::Hkdf;
use hmac::{Hmac, Mac};
use sha2::{Digest, Sha256};
use std::collections::VecDeque;
use x25519_dalek::{PublicKey, StaticSecret};
use zeroize::Zeroizing;

pub const ID_LEN: usize = 32;
pub const BUNDLE_LEN: usize = ID_LEN + PUBLIC_LEN + 64;
pub const INIT_LEN: usize = ID_LEN + HELLO_LEN + 64;
const HEADER_LEN: usize = 40;
const MAX_SKIP: u32 = 100;
const MAX_STORED: usize = 500;

type Key = Zeroizing<[u8; 32]>;

#[derive(Debug, PartialEq, Eq)]
pub enum Error {
    Format,
    Signature,
    WrongPeer,
    Decrypt,
    TooManySkipped,
}

pub fn random32() -> Zeroizing<[u8; 32]> {
    let mut b = Zeroizing::new([0u8; 32]);
    getrandom::fill(b.as_mut()).expect("operating system RNG failed");
    b
}

pub struct Identity {
    signing: SigningKey,
    prekey: Recipient,
}

impl Identity {
    pub fn generate() -> Self {
        Self {
            signing: SigningKey::from_bytes(&random32()),
            prekey: Recipient::generate(),
        }
    }

    pub(crate) fn secret_bytes(&self) -> Zeroizing<Vec<u8>> {
        let signing = Zeroizing::new(self.signing.to_bytes());
        Zeroizing::new([&signing[..], &self.prekey.secret_bytes()].concat())
    }

    pub(crate) fn from_secret_bytes(b: &[u8; 128]) -> Self {
        let signing = Zeroizing::new(<[u8; 32]>::try_from(&b[..32]).expect("32 bytes"));
        let prekey = Recipient::from_secret_bytes(b[32..].try_into().expect("96 bytes"));
        Self {
            signing: SigningKey::from_bytes(&signing),
            prekey,
        }
    }

    pub(crate) fn rotate_prekey(&mut self) {
        self.prekey = Recipient::generate();
    }

    pub fn id(&self) -> [u8; ID_LEN] {
        self.signing.verifying_key().to_bytes()
    }

    pub fn sign(&self, label: &[u8], data: &[u8]) -> [u8; 64] {
        self.signing.sign(&[label, data].concat()).to_bytes()
    }

    /// Identity key, prekey, signature over the prekey.
    pub fn bundle(&self) -> Vec<u8> {
        let public = self.prekey.public_bytes();
        [&self.id()[..], public, &self.sign(b"pq prekey v1", public)].concat()
    }

    /// Start a session. `expected` is the ID the user got from their peer out of band.
    pub fn start(&self, expected: &[u8; ID_LEN], bundle: &[u8]) -> Result<(Vec<u8>, Session), Error> {
        if bundle.len() != BUNDLE_LEN {
            return Err(Error::Format);
        }
        let (peer, rest) = bundle.split_at(ID_LEN);
        let (public, sig) = rest.split_at(PUBLIC_LEN);
        if peer != expected {
            return Err(Error::WrongPeer);
        }
        verify(expected, b"pq prekey v1", public, sig)?;
        let (hello, secret) = initiate(public).map_err(|_| Error::Format)?;
        let signed = [bundle, &hello].concat();
        let init = [&self.id()[..], &hello, &self.sign(b"pq init v1", &signed)].concat();

        let their: [u8; 32] = public[..32].try_into().map_err(|_| Error::Format)?;
        let mine = StaticSecret::random();
        let (root, send) = root_step(&secret, &mine, &their);
        let session = Session {
            ad: [&self.id()[..], expected].concat(),
            state: State {
                root,
                mine,
                theirs: Some(their),
                send: Some(send),
                recv: None,
                ns: 0,
                nr: 0,
                turns: 0,
                pn: 0,
                skipped: VecDeque::new(),
            },
        };
        Ok((init, session))
    }

    /// Accept a session. The caller decides whether it trusts the returned peer ID.
    pub fn accept(&self, init: &[u8]) -> Result<([u8; ID_LEN], Session), Error> {
        if init.len() != INIT_LEN {
            return Err(Error::Format);
        }
        let (peer, rest) = init.split_at(ID_LEN);
        let (hello, sig) = rest.split_at(HELLO_LEN);
        let peer: [u8; ID_LEN] = peer.try_into().map_err(|_| Error::Format)?;
        verify(&peer, b"pq init v1", &[&self.bundle()[..], hello].concat(), sig)?;
        let root = self.prekey.accept(hello).map_err(|_| Error::Format)?;
        let session = Session {
            ad: [&peer[..], &self.id()].concat(),
            state: State {
                root,
                mine: self.prekey.x.clone(),
                theirs: None,
                send: None,
                recv: None,
                ns: 0,
                nr: 0,
                turns: 0,
                pn: 0,
                skipped: VecDeque::new(),
            },
        };
        Ok((peer, session))
    }
}

fn verify(id: &[u8; 32], label: &[u8], data: &[u8], sig: &[u8]) -> Result<(), Error> {
    let key = VerifyingKey::from_bytes(id).map_err(|_| Error::Signature)?;
    let sig = Signature::from_slice(sig).map_err(|_| Error::Signature)?;
    key.verify_strict(&[label, data].concat(), &sig)
        .map_err(|_| Error::Signature)
}

/// Same digits on both sides for the same pair of identity keys.
pub fn safety_number(a: &[u8; 32], b: &[u8; 32]) -> String {
    let (x, y) = if a <= b { (a, b) } else { (b, a) };
    let h = Sha256::new()
        .chain_update(b"pq safety v1")
        .chain_update(x)
        .chain_update(y)
        .finalize();
    h.chunks_exact(5)
        .map(|c| {
            let n = c.iter().fold(0u64, |n, &b| (n << 8) | u64::from(b));
            format!("{:05}", n % 100_000)
        })
        .collect::<Vec<_>>()
        .join(" ")
}

fn root_step(root: &Key, mine: &StaticSecret, theirs: &[u8; 32]) -> (Key, Key) {
    let dh = mine.diffie_hellman(&PublicKey::from(*theirs));
    let mut out = Zeroizing::new([0u8; 64]);
    Hkdf::<Sha256>::new(Some(root.as_ref()), dh.as_bytes())
        .expand(b"pq ratchet v1", out.as_mut())
        .expect("valid length");
    let mut a = Zeroizing::new([0u8; 32]);
    let mut b = Zeroizing::new([0u8; 32]);
    a.copy_from_slice(&out[..32]);
    b.copy_from_slice(&out[32..]);
    (a, b)
}

/// Returns (next chain key, message key).
fn chain_step(chain: &Key) -> (Key, Key) {
    let f = |tag: u8| {
        let mut m = <Hmac<Sha256> as hmac::KeyInit>::new_from_slice(chain.as_ref()).expect("any length");
        m.update(&[tag]);
        Zeroizing::new(<[u8; 32]>::from(m.finalize().into_bytes()))
    };
    (f(2), f(1))
}

/// Each message key encrypts exactly one message, so the nonce derived from it is unique.
fn cipher(mk: &Key) -> (Aes256Gcm, [u8; 12]) {
    let mut out = Zeroizing::new([0u8; 44]);
    Hkdf::<Sha256>::new(None, mk.as_ref())
        .expand(b"pq message v1", out.as_mut())
        .expect("valid length");
    let mut nonce = [0u8; 12];
    nonce.copy_from_slice(&out[32..]);
    (Aes256Gcm::new_from_slice(&out[..32]).expect("32-byte key"), nonce)
}

fn open(mk: &Key, aad: &[u8], body: &[u8]) -> Result<Vec<u8>, Error> {
    let (c, nonce) = cipher(mk);
    c.decrypt(&nonce.into(), Payload { msg: body, aad })
        .map_err(|_| Error::Decrypt)
}

#[derive(Clone)]
struct State {
    root: Key,
    mine: StaticSecret,
    theirs: Option<[u8; 32]>,
    send: Option<Key>,
    recv: Option<Key>,
    ns: u32,
    nr: u32,
    pn: u32,
    /// Number of X25519 ratchet turns taken in response to the peer.
    turns: u32,
    skipped: VecDeque<([u8; 32], u32, Key)>,
}

impl State {
    fn skip_to(&mut self, until: u32) -> Result<(), Error> {
        let (Some(mut chain), Some(theirs)) = (self.recv.clone(), self.theirs) else {
            return Ok(());
        };
        if until.saturating_sub(self.nr) > MAX_SKIP {
            return Err(Error::TooManySkipped);
        }
        while self.nr < until {
            let (next, mk) = chain_step(&chain);
            chain = next;
            self.skipped.push_back((theirs, self.nr, mk));
            if self.skipped.len() > MAX_STORED {
                self.skipped.pop_front();
            }
            self.nr += 1;
        }
        self.recv = Some(chain);
        Ok(())
    }
}

pub struct Session {
    ad: Vec<u8>,
    state: State,
}

impl Session {
    /// Number of the current sending message, for display.
    pub fn sent(&self) -> u32 {
        self.state.ns
    }

    /// (ratchet turns, messages sent in this chain, messages received in this chain)
    pub fn ratchet_position(&self) -> (u32, u32, u32) {
        (self.state.turns, self.state.ns, self.state.nr)
    }

    /// `None` until the responder has received the first message.
    pub fn encrypt(&mut self, plaintext: &[u8]) -> Option<Vec<u8>> {
        let s = &mut self.state;
        let (next, mk) = chain_step(s.send.as_ref()?);
        let mut out = PublicKey::from(&s.mine).as_bytes().to_vec();
        out.extend_from_slice(&s.pn.to_be_bytes());
        out.extend_from_slice(&s.ns.to_be_bytes());
        let aad = [&self.ad[..], &out].concat();
        let (c, nonce) = cipher(&mk);
        let body = c
            .encrypt(
                &nonce.into(),
                Payload {
                    msg: plaintext,
                    aad: &aad,
                },
            )
            .ok()?;
        out.extend_from_slice(&body);
        s.send = Some(next);
        s.ns += 1;
        Some(out)
    }

    /// State only changes if the message authenticates.
    pub fn decrypt(&mut self, msg: &[u8]) -> Result<Vec<u8>, Error> {
        if msg.len() < HEADER_LEN {
            return Err(Error::Format);
        }
        let (header, body) = msg.split_at(HEADER_LEN);
        let dh: [u8; 32] = header[..32].try_into().map_err(|_| Error::Format)?;
        let pn = u32::from_be_bytes(header[32..36].try_into().map_err(|_| Error::Format)?);
        let n = u32::from_be_bytes(header[36..].try_into().map_err(|_| Error::Format)?);
        let aad = [&self.ad[..], header].concat();

        if let Some(i) = self
            .state
            .skipped
            .iter()
            .position(|(k, m, _)| *k == dh && *m == n)
        {
            let plain = open(&self.state.skipped[i].2, &aad, body)?;
            self.state.skipped.remove(i);
            return Ok(plain);
        }

        let mut s = self.state.clone();
        if s.theirs != Some(dh) {
            s.skip_to(pn)?;
            s.theirs = Some(dh);
            s.turns += 1;
            s.pn = s.ns;
            s.ns = 0;
            s.nr = 0;
            let (root, recv) = root_step(&s.root, &s.mine, &dh);
            s.mine = StaticSecret::random();
            let (root, send) = root_step(&root, &s.mine, &dh);
            s.root = root;
            s.recv = Some(recv);
            s.send = Some(send);
        }
        if n < s.nr {
            return Err(Error::Decrypt); // replay or expired key
        }
        s.skip_to(n)?;
        let (next, mk) = chain_step(s.recv.as_ref().ok_or(Error::Format)?);
        let plain = open(&mk, &aad, body)?;
        s.recv = Some(next);
        s.nr += 1;
        self.state = s;
        Ok(plain)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pair() -> (Session, Session) {
        let (a, b) = (Identity::generate(), Identity::generate());
        let (init, alice) = a.start(&b.id(), &b.bundle()).unwrap();
        let (peer, bob) = b.accept(&init).unwrap();
        assert_eq!(peer, a.id());
        (alice, bob)
    }

    #[test]
    fn two_way_and_out_of_order() {
        let (mut a, mut b) = pair();
        assert!(b.encrypt(b"too early").is_none());
        for round in 0..3 {
            let m: Vec<_> = (0..3).map(|i| a.encrypt(&[round, i]).unwrap()).collect();
            assert_eq!(b.decrypt(&m[2]).unwrap(), [round, 2]);
            assert_eq!(b.decrypt(&m[0]).unwrap(), [round, 0]);
            let r = b.encrypt(b"reply").unwrap();
            assert_eq!(a.decrypt(&r).unwrap(), b"reply");
            // a message from the previous chain still opens
            assert_eq!(b.decrypt(&m[1]).unwrap(), [round, 1]);
        }
    }

    #[test]
    fn rejects_replay_tamper_truncation() {
        let (mut a, mut b) = pair();
        let m = a.encrypt(b"hi").unwrap();
        for i in [0, 33, 39, m.len() - 1] {
            let mut bad = m.clone();
            bad[i] ^= 1;
            assert!(b.decrypt(&bad).is_err());
        }
        assert!(b.decrypt(&m[..m.len() - 1]).is_err());
        assert!(b.decrypt(&m[..10]).is_err());
        assert_eq!(b.decrypt(&m).unwrap(), b"hi"); // failures left state intact
        assert!(b.decrypt(&m).is_err());
    }

    #[test]
    fn rejects_impersonation() {
        let (a, b, mallory) = (Identity::generate(), Identity::generate(), Identity::generate());
        assert_eq!(a.start(&b.id(), &mallory.bundle()).err(), Some(Error::WrongPeer));
        let mut forged = mallory.bundle();
        forged[..32].copy_from_slice(&b.id());
        assert_eq!(a.start(&b.id(), &forged).err(), Some(Error::Signature));
        let (mut init, _) = mallory.start(&b.id(), &b.bundle()).unwrap();
        init[..32].copy_from_slice(&a.id());
        assert_eq!(b.accept(&init).err(), Some(Error::Signature));
    }

    #[test]
    fn safety_number_is_symmetric() {
        assert_eq!(
            safety_number(&[1; 32], &[2; 32]),
            safety_number(&[2; 32], &[1; 32])
        );
        assert_ne!(
            safety_number(&[1; 32], &[2; 32]),
            safety_number(&[1; 32], &[3; 32])
        );
    }
}
