//! Identity keys on disk: Argon2id password key, AES-256-GCM encryption.
//! File layout: magic (8) | salt (16) | nonce (12) | ciphertext and tag.

use crate::session::{Identity, random32};
use aes_gcm::{
    Aes256Gcm, KeyInit,
    aead::{Aead, Payload},
};
use argon2::Argon2;
use std::time::{SystemTime, UNIX_EPOCH};
use std::{
    fs,
    io::{self, Write},
    path::Path,
};
use zeroize::Zeroizing;

const MAGIC: &[u8; 8] = b"PQKEY001";
const HEADER: usize = 36;
const MIN_PASSWORD: usize = 12;

fn error(message: &str) -> io::Error {
    io::Error::other(message)
}

fn cipher(password: &str, salt: &[u8]) -> io::Result<Aes256Gcm> {
    let mut key = Zeroizing::new([0u8; 32]);
    Argon2::default()
        .hash_password_into(password.as_bytes(), salt, key.as_mut())
        .map_err(|_| error("key derivation failed"))?;
    Aes256Gcm::new_from_slice(key.as_ref()).map_err(|_| error("bad key length"))
}

const ROTATE_AFTER: u64 = 7 * 24 * 60 * 60;

/// Opens the key file, creating it if missing. A prekey older than seven days is replaced.
pub fn load_or_create(path: &Path, password: &str) -> io::Result<Identity> {
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| error("clock before 1970"))?
        .as_secs();
    load_at(path, password, now)
}

fn load_at(path: &Path, password: &str, now: u64) -> io::Result<Identity> {
    match fs::read(path) {
        Ok(data) => {
            let (mut identity, created) = open(&data, password)?;
            if now.abs_diff(created) >= ROTATE_AFTER {
                identity.rotate_prekey();
                save(path, password, &identity, now)?;
            }
            Ok(identity)
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
            if password.chars().count() < MIN_PASSWORD {
                return Err(error("new password must be at least 12 characters"));
            }
            let identity = Identity::generate();
            save(path, password, &identity, now)?;
            Ok(identity)
        }
        Err(e) => Err(e),
    }
}

/// Returns the identity and when its prekey was made.
fn open(data: &[u8], password: &str) -> io::Result<(Identity, u64)> {
    if data.len() < HEADER || &data[..8] != MAGIC {
        return Err(error("not a key file"));
    }
    let nonce: [u8; 12] = data[24..HEADER].try_into().map_err(|_| error("bad nonce"))?;
    let plain = Zeroizing::new(
        cipher(password, &data[8..24])?
            .decrypt(
                &nonce.into(),
                Payload {
                    msg: &data[HEADER..],
                    aad: &data[..HEADER],
                },
            )
            .map_err(|_| error("wrong password or damaged key file"))?,
    );
    // 128-byte files from the first version have no timestamp, so they rotate at once.
    let created = match plain.len() {
        128 => 0,
        136 => u64::from_be_bytes(plain[128..].try_into().map_err(|_| error("bad timestamp"))?),
        _ => return Err(error("bad key length")),
    };
    let secret: &[u8; 128] = plain[..128].try_into().map_err(|_| error("bad key length"))?;
    Ok((Identity::from_secret_bytes(secret), created))
}

/// Writes to a temporary file first, so a crash cannot leave half a key file.
fn save(path: &Path, password: &str, identity: &Identity, created: u64) -> io::Result<()> {
    let random = random32();
    let mut data = MAGIC.to_vec();
    data.extend_from_slice(&random[..28]); // salt and nonce
    let nonce: [u8; 12] = data[24..HEADER].try_into().map_err(|_| error("bad nonce"))?;
    let plain = Zeroizing::new([&identity.secret_bytes()[..], &created.to_be_bytes()].concat());
    let sealed = cipher(password, &data[8..24])?
        .encrypt(
            &nonce.into(),
            Payload {
                msg: &plain,
                aad: &data,
            },
        )
        .map_err(|_| error("encryption failed"))?;
    data.extend_from_slice(&sealed);

    let mut tmp = path.as_os_str().to_owned();
    tmp.push(".tmp");
    let tmp = std::path::PathBuf::from(tmp);
    let _ = fs::remove_file(&tmp);
    let mut options = fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
    let mut file = options.open(&tmp)?;
    file.write_all(&data)?;
    file.sync_all()?;
    fs::rename(&tmp, path)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trip_wrong_password_and_tamper() {
        let path = std::env::temp_dir().join(format!("pq-key-{}", std::process::id()));
        let _ = fs::remove_file(&path);
        assert!(load_or_create(&path, "short").is_err());
        let first = load_or_create(&path, "correct horse battery").unwrap();
        let again = load_or_create(&path, "correct horse battery").unwrap();
        assert_eq!(first.bundle(), again.bundle());
        assert!(load_or_create(&path, "wrong password!").is_err());
        let mut data = fs::read(&path).unwrap();
        *data.last_mut().unwrap() ^= 1;
        assert!(open(&data, "correct horse battery").is_err());

        let later = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_secs() + ROTATE_AFTER + 1;
        let rotated = load_at(&path, "correct horse battery", later).unwrap();
        assert_eq!(rotated.id(), first.id());
        assert_ne!(rotated.bundle(), first.bundle());
        let kept = load_at(&path, "correct horse battery", later + 1).unwrap();
        assert_eq!(kept.bundle(), rotated.bundle());
        fs::remove_file(path).unwrap();
    }
}
