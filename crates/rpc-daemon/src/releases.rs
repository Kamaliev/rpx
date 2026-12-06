use serde_json::{Value, json};
use std::io::Read;
use std::process::{Command, Stdio};
use std::sync::{Arc, Mutex, mpsc};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

const REPOSITORY: Option<&str> = option_env!("RPX_RELEASE_REPOSITORY");
const PUBLIC_KEY: Option<&str> = option_env!("RPX_RELEASE_PUBLIC_KEY");
const INTERVAL: Duration = Duration::from_secs(30 * 60);
const RETRY: Duration = Duration::from_secs(60);

pub const VERSION: &str = match option_env!("RPX_BUILD_VERSION") {
    Some(version) => version,
    None => env!("CARGO_PKG_VERSION"),
};

pub struct Checker {
    status: Arc<Mutex<Value>>,
    _lifetime: mpsc::Sender<()>,
}

impl Checker {
    pub fn start() -> Option<Self> {
        let repository = repository()?;
        let status = Arc::new(Mutex::new(
            json!({"repository": repository, "checking": true}),
        ));
        let shared = status.clone();
        let (lifetime, stopped) = mpsc::channel::<()>();
        std::thread::Builder::new()
            .name("github-releases".into())
            .stack_size(128 * 1024)
            .spawn(move || {
                let mut latest = None;
                loop {
                    let result = check(repository, VERSION, architecture());
                    let (delay, error) = match result {
                        Ok(release) => {
                            latest = release;
                            (INTERVAL, None)
                        }
                        Err(error) => (RETRY, Some(error)),
                    };
                    let checked_at = SystemTime::now()
                        .duration_since(UNIX_EPOCH)
                        .unwrap_or_default()
                        .as_secs();
                    *shared.lock().unwrap() = json!({
                        "repository": repository,
                        "checking": false,
                        "checked_at": checked_at,
                        "available": latest.as_ref().map(Release::snapshot),
                        "error": error,
                    });
                    if stopped.recv_timeout(delay) != Err(mpsc::RecvTimeoutError::Timeout) {
                        break;
                    }
                }
            })
            .ok()?;
        Some(Self {
            status,
            _lifetime: lifetime,
        })
    }

    pub fn snapshot(&self) -> Value {
        self.status.lock().unwrap().clone()
    }
}

fn repository() -> Option<&'static str> {
    let repository = REPOSITORY?;
    let (owner, name) = repository.split_once('/')?;
    [owner, name]
        .into_iter()
        .all(|part| {
            !part.is_empty()
                && part
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
                && !matches!(part, "." | "..")
        })
        .then_some(repository)
}

fn architecture() -> Option<&'static str> {
    match (std::env::consts::OS, std::env::consts::ARCH) {
        ("linux", "mips") if cfg!(target_endian = "little") => Some("mipsel-3.4_kn"),
        ("linux", "aarch64") => Some("aarch64-3.10"),
        _ => None,
    }
}

fn version(tag: &str) -> Option<(u64, u64, u64)> {
    let tag = tag.strip_prefix('v').unwrap_or(tag);
    let mut parts = tag.split_once('+').map_or(tag, |(core, _)| core).split('.');
    let parsed = (
        parts.next()?.parse().ok()?,
        parts.next()?.parse().ok()?,
        parts.next()?.parse().ok()?,
    );
    parts.next().is_none().then_some(parsed)
}

struct Release {
    tag: String,
    url: String,
    package: Option<String>,
    signature: Option<String>,
}

impl Release {
    fn snapshot(&self) -> Value {
        json!({"tag": self.tag, "url": self.url, "package": self.package, "signature": self.signature})
    }
}

fn release(info: &Value, repository: &str, installed: &str, arch: Option<&str>) -> Option<Release> {
    let tag = info.get("tag_name")?.as_str()?;
    let core = tag.strip_prefix('v')?;
    if info["draft"].as_bool() != Some(false)
        || info["prerelease"].as_bool() != Some(false)
        || !core.bytes().all(|b| b.is_ascii_digit() || b == b'.')
        || version(core)? <= version(installed)?
    {
        return None;
    }
    let url = format!("https://github.com/{repository}/releases");
    let asset = |name: &str| {
        let expected = format!("{url}/download/{tag}/{name}");
        info["assets"]
            .as_array()?
            .iter()
            .any(|asset| {
                asset["name"].as_str() == Some(name)
                    && asset["state"].as_str() == Some("uploaded")
                    && asset["browser_download_url"]
                        .as_str()
                        .is_some_and(|url| url.eq_ignore_ascii_case(&expected))
            })
            .then_some(expected)
    };
    let name = arch.map(|arch| format!("rpx_{core}_{arch}.ipk"));
    let package = name.as_deref().and_then(asset);
    let signature = name.and_then(|name| asset(&format!("{name}.sig")));
    Some(Release {
        tag: tag.into(),
        url: format!("{url}/tag/{tag}"),
        package,
        signature,
    })
}

fn check(repository: &str, installed: &str, arch: Option<&str>) -> Result<Option<Release>, String> {
    let url = format!("https://api.github.com/repos/{repository}/releases/latest");
    let (code, body) = download(&url, 1024 * 1024)?;
    match code {
        200 => {
            let info =
                serde_json::from_slice(&body).map_err(|_| "Invalid GitHub release response")?;
            Ok(release(&info, repository, installed, arch))
        }
        404 => Ok(None),
        _ => Err(format!("GitHub returned HTTP {code}")),
    }
}

fn download(url: &str, limit: usize) -> Result<(u16, Vec<u8>), String> {
    let mut child = Command::new("curl")
        .args([
            "-q",
            "--silent",
            "--location",
            "--max-redirs",
            "3",
            "--proto",
            "=https",
            "--proto-redir",
            "=https",
            "--max-time",
            "60",
            "--max-filesize",
            &limit.to_string(),
            "--user-agent",
            "rpx-release-checker",
            "--write-out",
            "\n%{http_code}",
            url,
        ])
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|_| "Could not start curl")?;
    let mut output = Vec::new();
    let read = child
        .stdout
        .take()
        .unwrap()
        .take((limit + 5) as u64)
        .read_to_end(&mut output);
    if read.is_err() || output.len() > limit + 4 {
        let _ = child.kill();
    }
    if !child
        .wait()
        .map_err(|_| "Could not wait for curl")?
        .success()
        || read.is_err()
    {
        return Err("Could not download from GitHub".into());
    }
    let marker = output.len().checked_sub(4).ok_or("Missing HTTP status")?;
    let code = std::str::from_utf8(&output[marker + 1..])
        .ok()
        .and_then(|code| code.parse().ok())
        .ok_or("Invalid HTTP status")?;
    output.truncate(marker);
    Ok((code, output))
}

pub fn upgrade() -> Result<(), String> {
    use std::fs;
    use std::os::unix::fs::DirBuilderExt;
    let key = PUBLIC_KEY
        .and_then(crate::ops::decode_key)
        .ok_or("Release signing key is not configured in this build")?;
    let repo = repository().ok_or("GitHub release repository is not configured")?;
    let arch = architecture().ok_or("No Entware package for this platform")?;
    let Some(release) = check(repo, VERSION, Some(arch))? else {
        println!("rpx {VERSION} is up to date");
        return Ok(());
    };
    let fetch = |url: Option<String>, limit| -> Result<Vec<u8>, String> {
        let url = url.ok_or("Release is missing the package or its signature")?;
        let (code, data) = download(&url, limit)?;
        if code != 200 {
            return Err(format!("GitHub returned HTTP {code}"));
        }
        Ok(data)
    };
    let package = fetch(release.package, 32 * 1024 * 1024)?;
    let signature = fetch(release.signature, 64)?;
    rpc_ops::update::verify(&key, &package, &signature).map_err(|e| e.to_string())?;
    let nonce = rpc_platform::random_bytes::<8>().map_err(|e| e.to_string())?;
    let dir = std::env::temp_dir().join(format!("rpx-upgrade-{:016x}", u64::from_ne_bytes(nonce)));
    fs::DirBuilder::new()
        .mode(0o700)
        .create(&dir)
        .map_err(|e| e.to_string())?;
    let file = dir.join("rpx.ipk");
    let result = fs::write(&file, package)
        .map_err(|e| e.to_string())
        .and_then(|()| {
            let status = Command::new("opkg")
                .arg("install")
                .arg(&file)
                .status()
                .map_err(|e| e.to_string())?;
            if status.success() {
                Ok(())
            } else {
                Err(format!("opkg failed ({status})"))
            }
        });
    let _ = fs::remove_dir_all(&dir);
    result
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_a_newer_stable_release_can_advertise_signed_packages() {
        let mut info = json!({
            "tag_name": "v0.10.0",
            "draft": false,
            "prerelease": false,
            "assets": [
                {"name": "rpx_0.10.0_mipsel-3.4_kn.ipk", "state": "uploaded",
                 "browser_download_url": "https://github.com/Test/rpx/releases/download/v0.10.0/rpx_0.10.0_mipsel-3.4_kn.ipk"},
                {"name": "rpx_0.10.0_mipsel-3.4_kn.ipk.sig", "state": "uploaded",
                 "browser_download_url": "https://github.com/Test/rpx/releases/download/v0.10.0/rpx_0.10.0_mipsel-3.4_kn.ipk.sig"}
            ],
        });
        let arch = Some("mipsel-3.4_kn");
        let candidate = release(&info, "Test/rpx", "0.9.9+github", arch).unwrap();
        assert_eq!(candidate.tag, "v0.10.0");
        assert!(candidate.package.is_some() && candidate.signature.is_some());
        assert!(release(&info, "Test/rpx", "0.10.0", arch).is_none());
        assert!(release(&info, "Test/rpx", "1.0.0", arch).is_none());

        info["assets"][0]["browser_download_url"] = json!("https://example.com/untrusted.ipk");
        assert!(
            release(&info, "Test/rpx", "0.9.9", arch)
                .unwrap()
                .package
                .is_none()
        );
        info["prerelease"] = json!(true);
        assert!(release(&info, "Test/rpx", "0.9.9", arch).is_none());
    }
}
