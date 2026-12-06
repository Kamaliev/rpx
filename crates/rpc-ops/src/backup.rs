//! Backup/restore (E8-6). Container format:
//! `RPCBK1\n` then a mode byte (0 = secrets in clear, 1 = secrets encrypted), then for each file:
//! `u8 secret flag, u16 name length, name, u32 data length, data`. In mode 1 the data of secret files is
//! `salt(16) ‖ nonce(12) ‖ AES-256-GCM(ciphertext+tag)` with a key from PBKDF2-HMAC-SHA256.
//! Non-secret files are always stored in clear.

use ring::aead::{AES_256_GCM, Aad, LessSafeKey, Nonce, UnboundKey};
use ring::pbkdf2;
use ring::rand::{SecureRandom, SystemRandom};
use std::num::NonZeroU32;

const MAGIC: &[u8] = b"RPCBK1\n";
const ITERATIONS: u32 = 100_000;

#[derive(Debug, PartialEq, Eq)]
pub enum Error {
    Format(&'static str),
    /// Wrong password or corrupted secret.
    Decrypt,
    PasswordRequired,
    Crypto,
}

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Error::Format(m) => write!(f, "invalid backup: {m}"),
            Error::Decrypt => f.write_str("wrong password or corrupted backup"),
            Error::PasswordRequired => f.write_str("backup is encrypted, password required"),
            Error::Crypto => f.write_str("crypto failure"),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct File {
    pub name: String,
    pub data: Vec<u8>,
    pub secret: bool,
}

fn key(password: &str, salt: &[u8]) -> Result<LessSafeKey, Error> {
    let mut k = [0u8; 32];
    pbkdf2::derive(
        pbkdf2::PBKDF2_HMAC_SHA256,
        NonZeroU32::new(ITERATIONS).unwrap(),
        salt,
        password.as_bytes(),
        &mut k,
    );
    UnboundKey::new(&AES_256_GCM, &k)
        .map(LessSafeKey::new)
        .map_err(|_| Error::Crypto)
}

fn encrypt(password: &str, data: &[u8]) -> Result<Vec<u8>, Error> {
    let rng = SystemRandom::new();
    let mut salt = [0u8; 16];
    let mut nonce = [0u8; 12];
    rng.fill(&mut salt).map_err(|_| Error::Crypto)?;
    rng.fill(&mut nonce).map_err(|_| Error::Crypto)?;
    let mut buf = data.to_vec();
    key(password, &salt)?
        .seal_in_place_append_tag(Nonce::assume_unique_for_key(nonce), Aad::empty(), &mut buf)
        .map_err(|_| Error::Crypto)?;
    let mut out = Vec::with_capacity(28 + buf.len());
    out.extend_from_slice(&salt);
    out.extend_from_slice(&nonce);
    out.extend_from_slice(&buf);
    Ok(out)
}

fn decrypt(password: &str, data: &[u8]) -> Result<Vec<u8>, Error> {
    if data.len() < 28 + 16 {
        return Err(Error::Format("encrypted entry too short"));
    }
    let (salt, rest) = data.split_at(16);
    let (nonce, ct) = rest.split_at(12);
    let mut buf = ct.to_vec();
    let plain = key(password, salt)?
        .open_in_place(
            Nonce::assume_unique_for_key(nonce.try_into().unwrap()),
            Aad::empty(),
            &mut buf,
        )
        .map_err(|_| Error::Decrypt)?;
    Ok(plain.to_vec())
}

pub fn create(files: &[File], password: Option<&str>) -> Result<Vec<u8>, Error> {
    let mut out = MAGIC.to_vec();
    out.push(password.is_some() as u8);
    for f in files {
        let name = f.name.as_bytes();
        let name_len = u16::try_from(name.len()).map_err(|_| Error::Format("name too long"))?;
        let data = match (f.secret, password) {
            (true, Some(p)) => encrypt(p, &f.data)?,
            _ => f.data.clone(),
        };
        let len = u32::try_from(data.len()).map_err(|_| Error::Format("file too large"))?;
        out.push(f.secret as u8);
        out.extend_from_slice(&name_len.to_be_bytes());
        out.extend_from_slice(name);
        out.extend_from_slice(&len.to_be_bytes());
        out.extend_from_slice(&data);
    }
    Ok(out)
}

fn take<'a>(buf: &mut &'a [u8], n: usize) -> Result<&'a [u8], Error> {
    if buf.len() < n {
        return Err(Error::Format("truncated"));
    }
    let (head, tail) = buf.split_at(n);
    *buf = tail;
    Ok(head)
}

pub fn restore(blob: &[u8], password: Option<&str>) -> Result<Vec<File>, Error> {
    let mut buf = blob;
    if take(&mut buf, MAGIC.len())? != MAGIC {
        return Err(Error::Format("bad magic"));
    }
    let encrypted = match take(&mut buf, 1)?[0] {
        0 => false,
        1 => true,
        _ => return Err(Error::Format("bad mode")),
    };
    let mut files = Vec::new();
    while !buf.is_empty() {
        let secret = match take(&mut buf, 1)?[0] {
            0 => false,
            1 => true,
            _ => return Err(Error::Format("bad flag")),
        };
        let n = u16::from_be_bytes(take(&mut buf, 2)?.try_into().unwrap()) as usize;
        let name = std::str::from_utf8(take(&mut buf, n)?)
            .map_err(|_| Error::Format("name is not utf-8"))?
            .to_owned();
        if name.is_empty() || name.starts_with('/') || name.split('/').any(|c| c == "..") {
            return Err(Error::Format("unsafe file name"));
        }
        let len = u32::from_be_bytes(take(&mut buf, 4)?.try_into().unwrap()) as usize;
        let raw = take(&mut buf, len)?;
        let data = if secret && encrypted {
            decrypt(password.ok_or(Error::PasswordRequired)?, raw)?
        } else {
            raw.to_vec()
        };
        files.push(File { name, data, secret });
    }
    Ok(files)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample() -> Vec<File> {
        vec![
            File {
                name: "rpx.conf".into(),
                data: b"listen 1".to_vec(),
                secret: false,
            },
            File {
                name: "admin.token".into(),
                data: b"s3cr3t-token".to_vec(),
                secret: true,
            },
        ]
    }

    #[test]
    fn roundtrip_without_password() {
        let blob = create(&sample(), None).unwrap();
        assert_eq!(restore(&blob, None).unwrap(), sample());
    }

    #[test]
    fn encrypted_secrets_do_not_leak_and_roundtrip() {
        let blob = create(&sample(), Some("pw")).unwrap();
        assert!(!blob.windows(12).any(|w| w == b"s3cr3t-token"));
        assert!(blob.windows(8).any(|w| w == b"listen 1"));
        assert_eq!(restore(&blob, Some("pw")).unwrap(), sample());
        assert_eq!(restore(&blob, Some("bad")), Err(Error::Decrypt));
        assert_eq!(restore(&blob, None), Err(Error::PasswordRequired));
    }

    #[test]
    fn malformed_and_unsafe_input_is_rejected() {
        assert!(restore(b"nope", None).is_err());
        let blob = create(&sample(), None).unwrap();
        assert!(restore(&blob[..blob.len() - 1], None).is_err());
        let evil = create(
            &[File {
                name: "../x".into(),
                data: vec![],
                secret: false,
            }],
            None,
        )
        .unwrap();
        assert_eq!(restore(&evil, None), Err(Error::Format("unsafe file name")));
    }
}
