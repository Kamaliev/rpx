//! Signed updates (E8-5). A release is `binary` + a detached Ed25519 signature over the binary.
//! A bad signature is rejected before anything on disk is touched. After the new binary is installed
//! the health check runs; if it fails the previous binary is restored.

use ring::signature::{ED25519, UnparsedPublicKey};
use std::fs;
use std::io;
use std::path::{Path, PathBuf};

#[derive(Debug)]
pub enum Error {
    BadSignature,
    Io(io::Error),
    /// Health check failed; the previous binary was restored (`restored`) or restoring failed.
    Unhealthy {
        restored: bool,
    },
}

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Error::BadSignature => f.write_str("signature verification failed"),
            Error::Io(e) => write!(f, "io error: {e}"),
            Error::Unhealthy { restored: true } => {
                f.write_str("health check failed, previous version restored")
            }
            Error::Unhealthy { restored: false } => {
                f.write_str("health check failed and rollback failed")
            }
        }
    }
}

impl From<io::Error> for Error {
    fn from(e: io::Error) -> Self {
        Error::Io(e)
    }
}

pub fn verify(public_key: &[u8; 32], data: &[u8], signature: &[u8]) -> Result<(), Error> {
    UnparsedPublicKey::new(&ED25519, public_key)
        .verify(data, signature)
        .map_err(|_| Error::BadSignature)
}

fn sibling(target: &Path, suffix: &str) -> PathBuf {
    let mut name = target.as_os_str().to_owned();
    name.push(suffix);
    PathBuf::from(name)
}

fn write_executable(path: &Path, data: &[u8]) -> io::Result<()> {
    use std::io::Write;
    use std::os::unix::fs::OpenOptionsExt;
    let mut f = fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o755)
        .open(path)?;
    f.write_all(data)?;
    f.sync_all()
}

/// Installs `new_binary` over `target` after verifying `signature`. `health` is called once the new
/// binary is in place (the caller restarts the service there); `Err` or `false` triggers rollback.
pub fn apply(
    public_key: &[u8; 32],
    target: &Path,
    new_binary: &[u8],
    signature: &[u8],
    health: impl FnOnce() -> bool,
) -> Result<(), Error> {
    verify(public_key, new_binary, signature)?;
    let staged = sibling(target, ".new");
    let backup = sibling(target, ".prev");
    write_executable(&staged, new_binary)?;
    let had_previous = target.exists();
    if had_previous {
        fs::copy(target, &backup)?;
    }
    fs::rename(&staged, target)?;
    if health() {
        return Ok(());
    }
    let restored = if had_previous {
        fs::rename(&backup, target).is_ok()
    } else {
        fs::remove_file(target).is_ok()
    };
    Err(Error::Unhealthy { restored })
}

#[cfg(test)]
mod tests {
    use super::*;
    use ring::rand::SystemRandom;
    use ring::signature::{Ed25519KeyPair, KeyPair};

    fn keys() -> (Ed25519KeyPair, [u8; 32]) {
        let pkcs8 = Ed25519KeyPair::generate_pkcs8(&SystemRandom::new()).unwrap();
        let pair = Ed25519KeyPair::from_pkcs8(pkcs8.as_ref()).unwrap();
        let public = pair.public_key().as_ref().try_into().unwrap();
        (pair, public)
    }

    fn tmp(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("rpc-ops-{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        dir.join("rpx")
    }

    #[test]
    fn valid_update_is_installed() {
        let (pair, public) = keys();
        let target = tmp("ok");
        fs::write(&target, b"old").unwrap();
        let sig = pair.sign(b"new");
        apply(&public, &target, b"new", sig.as_ref(), || true).unwrap();
        assert_eq!(fs::read(&target).unwrap(), b"new");
    }

    #[test]
    fn wrong_signature_is_refused_without_touching_disk() {
        let (pair, public) = keys();
        let (other, _) = keys();
        let target = tmp("badsig");
        fs::write(&target, b"old").unwrap();
        let mut called = false;
        let err = apply(
            &public,
            &target,
            b"new",
            other.sign(b"new").as_ref(),
            || {
                called = true;
                true
            },
        )
        .unwrap_err();
        assert!(matches!(err, Error::BadSignature));
        assert!(!called);
        assert_eq!(fs::read(&target).unwrap(), b"old");
        // Tampered payload with a valid signature for different bytes is refused too.
        let err = apply(
            &public,
            &target,
            b"evil",
            pair.sign(b"new").as_ref(),
            || true,
        );
        assert!(matches!(err, Err(Error::BadSignature)));
        assert!(!sibling(&target, ".new").exists());
    }

    #[test]
    fn failed_health_check_rolls_back() {
        let (pair, public) = keys();
        let target = tmp("rollback");
        fs::write(&target, b"old").unwrap();
        let err = apply(&public, &target, b"new", pair.sign(b"new").as_ref(), || {
            false
        })
        .unwrap_err();
        assert!(matches!(err, Error::Unhealthy { restored: true }));
        assert_eq!(fs::read(&target).unwrap(), b"old");
    }
}
