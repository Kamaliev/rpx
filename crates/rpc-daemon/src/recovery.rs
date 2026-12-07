//! Bounded, atomic last-known-good route persistence and startup recovery.
//!
//! Only route text is stored. Outbounds, credentials, subscription settings and
//! other configuration never enter the snapshot. The envelope has a fixed-size
//! header and an exact-length payload so truncated or torn writes are rejected.

use crate::config::{
    CompiledRoute, Config, RouteError, RouteErrorKind, RouteKind, RouteText, check_outbounds,
};
use rpc_net::serve::Outbounds;
use sha1::{Digest, Sha1};
use std::io::Read;
use std::path::{Path, PathBuf};

pub const MAX_ROUTE_BYTES: usize = 16 * 1024 * 1024;
const MAX_HEADER_BYTES: usize = 256;
const MAX_ENVELOPE_BYTES: usize = MAX_HEADER_BYTES + MAX_ROUTE_BYTES;
const MAGIC: &str = "RPX_POLICY_SNAPSHOT";
const VERSION: &str = "1";

#[derive(Clone, Debug)]
struct RecoveryPaths {
    snapshot: PathBuf,
    recovery: PathBuf,
}

#[derive(Debug)]
struct Failure {
    reason: &'static str,
    path: Option<PathBuf>,
}

impl Failure {
    fn new(reason: &'static str, path: Option<&Path>) -> Self {
        Self {
            reason,
            path: path.map(Path::to_path_buf),
        }
    }

    fn render(&self, role: &str) -> String {
        match &self.path {
            Some(path) => format!("{role} {}: {}", path.display(), self.reason),
            None => format!("{role} <implicit-direct>: {}", self.reason),
        }
    }
}

pub struct InitialRoute {
    pub route: CompiledRoute,
    pub recovered: bool,
}

fn paths(config: &Config) -> Result<Option<RecoveryPaths>, String> {
    match (&config.policy_snapshot, &config.policy_recovery_state) {
        (Some(snapshot), Some(recovery)) => Ok(Some(RecoveryPaths {
            snapshot: snapshot.clone(),
            recovery: recovery.clone(),
        })),
        (None, None) => Ok(None),
        _ => Err("policy-snapshot and policy-recovery-state must be configured together".into()),
    }
}

fn active_path(config: &Config) -> Option<&Path> {
    config.policies.as_deref().or(config.rules.as_deref())
}

fn active_failure(config: &Config, error: RouteError) -> Failure {
    let reason = match error.kind {
        RouteErrorKind::Read => "active-route-unreadable",
        RouteErrorKind::Compile => "active-route-invalid",
    };
    Failure {
        reason,
        path: error
            .path
            .or_else(|| active_path(config).map(Path::to_path_buf)),
    }
}

fn compile_active(config: &Config, outbounds: &Outbounds) -> Result<CompiledRoute, Failure> {
    let route = config
        .load_route()
        .map_err(|error| active_failure(config, error))?;
    check_outbounds(&route.router, outbounds).map_err(|_| Failure {
        reason: "active-outbounds-invalid",
        path: active_path(config).map(Path::to_path_buf),
    })?;
    Ok(route)
}

/// Compile a SIGHUP candidate without consulting or modifying either recovery file.
pub fn load_reload(config: &Config, outbounds: &Outbounds) -> Result<CompiledRoute, String> {
    compile_active(config, outbounds).map_err(|error| {
        format!(
            "reload rejected: {}; active router and policy snapshot retained",
            error.render("active route")
        )
    })
}

fn kind_name(kind: RouteKind) -> &'static str {
    match kind {
        RouteKind::LegacyRules => "legacy-rules",
        RouteKind::PolicyV2 => "policy-v2",
    }
}

fn encode_snapshot(source: &RouteText) -> Result<String, &'static str> {
    if source.text.len() > MAX_ROUTE_BYTES {
        return Err("snapshot-oversized");
    }
    let digest = format!("{:x}", Sha1::digest(source.text.as_bytes()));
    Ok(format!(
        "{MAGIC}\nversion={VERSION}\nkind={}\nbytes={}\nsha1={digest}\n\n{}",
        kind_name(source.kind),
        source.text.len(),
        source.text
    ))
}

fn header_value<'a>(line: &'a str, key: &str) -> Result<&'a str, &'static str> {
    line.strip_prefix(key)
        .ok_or("snapshot-corrupt")
        .and_then(|value| {
            if value.is_empty() || value.bytes().any(|byte| byte.is_ascii_control()) {
                Err("snapshot-corrupt")
            } else {
                Ok(value)
            }
        })
}

fn decode_snapshot(bytes: Vec<u8>) -> Result<RouteText, &'static str> {
    if bytes.len() > MAX_ENVELOPE_BYTES {
        return Err("snapshot-oversized");
    }
    let header_end = bytes
        .windows(2)
        .position(|window| window == b"\n\n")
        .ok_or("snapshot-corrupt")?;
    if header_end > MAX_HEADER_BYTES {
        return Err("snapshot-corrupt");
    }
    let header = std::str::from_utf8(&bytes[..header_end]).map_err(|_| "snapshot-corrupt")?;
    let mut lines = header.split('\n');
    if lines.next() != Some(MAGIC) {
        return Err("snapshot-corrupt");
    }
    let version = header_value(lines.next().ok_or("snapshot-corrupt")?, "version=")?;
    if version != VERSION {
        return Err("snapshot-wrong-version");
    }
    let kind = match header_value(lines.next().ok_or("snapshot-corrupt")?, "kind=")? {
        "legacy-rules" => RouteKind::LegacyRules,
        "policy-v2" => RouteKind::PolicyV2,
        _ => return Err("snapshot-corrupt"),
    };
    let expected_bytes = header_value(lines.next().ok_or("snapshot-corrupt")?, "bytes=")?
        .parse::<usize>()
        .map_err(|_| "snapshot-corrupt")?;
    if expected_bytes > MAX_ROUTE_BYTES {
        return Err("snapshot-oversized");
    }
    let expected_hash = header_value(lines.next().ok_or("snapshot-corrupt")?, "sha1=")?;
    if expected_hash.len() != 40
        || !expected_hash.bytes().all(|byte| byte.is_ascii_hexdigit())
        || lines.next().is_some()
    {
        return Err("snapshot-corrupt");
    }
    let payload = &bytes[header_end + 2..];
    if payload.len() != expected_bytes {
        return Err("snapshot-corrupt");
    }
    if format!("{:x}", Sha1::digest(payload)) != expected_hash {
        return Err("snapshot-corrupt");
    }
    let text = String::from_utf8(payload.to_vec()).map_err(|_| "snapshot-corrupt")?;
    Ok(RouteText { kind, text })
}

fn read_snapshot(path: &Path) -> Result<RouteText, Failure> {
    let file = std::fs::File::open(path).map_err(|error| {
        let reason = if error.kind() == std::io::ErrorKind::NotFound {
            "snapshot-missing"
        } else {
            "snapshot-unreadable"
        };
        Failure::new(reason, Some(path))
    })?;
    let mut bytes = Vec::new();
    file.take((MAX_ENVELOPE_BYTES + 1) as u64)
        .read_to_end(&mut bytes)
        .map_err(|_| Failure::new("snapshot-unreadable", Some(path)))?;
    decode_snapshot(bytes).map_err(|reason| Failure::new(reason, Some(path)))
}

fn compile_snapshot(
    config: &Config,
    outbounds: &Outbounds,
    path: &Path,
) -> Result<CompiledRoute, Failure> {
    let source = read_snapshot(path)?;
    let route = config
        .compile_route(source.kind, source.text)
        .map_err(|_| Failure::new("snapshot-route-invalid", Some(path)))?;
    check_outbounds(&route.router, outbounds)
        .map_err(|_| Failure::new("snapshot-outbounds-invalid", Some(path)))?;
    Ok(route)
}

fn persist_snapshot(path: &Path, source: &RouteText) -> Result<(), String> {
    let encoded = encode_snapshot(source)
        .map_err(|reason| format!("policy snapshot {}: {reason}", path.display()))?;
    crate::policy::persist(path, &encoded).map_err(|error| {
        format!(
            "policy snapshot {}: snapshot-write-failed: {error}",
            path.display()
        )
    })
}

fn sync_parent(path: &Path) -> std::io::Result<()> {
    let parent = path
        .parent()
        .filter(|path| !path.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    std::fs::File::open(parent)?.sync_all()
}

fn clear_recovery(path: &Path) -> Result<bool, String> {
    match std::fs::remove_file(path) {
        Ok(()) => {
            sync_parent(path).map_err(|error| {
                format!(
                    "policy recovery state {}: recovery-clear-failed: {error}",
                    path.display()
                )
            })?;
            Ok(true)
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(error) => Err(format!(
            "policy recovery state {}: recovery-clear-failed: {error}",
            path.display()
        )),
    }
}

fn write_recovery(path: &Path, reason: &'static str) -> Result<(), String> {
    let record = serde_json::json!({
        "version": 1,
        "state": "recovered",
        "reason": reason,
    })
    .to_string();
    crate::policy::persist(path, &record).map_err(|error| {
        format!(
            "policy recovery state {}: recovery-write-failed: {error}",
            path.display()
        )
    })
}

/// Persist a fully validated SIGHUP candidate before its router is published.
/// Invalid reload input never reaches this function and never falls back to the snapshot.
pub fn persist_reload(config: &Config, source: &RouteText) -> Result<(), String> {
    let Some(paths) = paths(config)? else {
        return Ok(());
    };
    persist_snapshot(&paths.snapshot, source)?;
    if clear_recovery(&paths.recovery)? {
        eprintln!("policy recovery: state=current reason=active-route-valid");
    }
    Ok(())
}

/// Resolve the initial route and perform all durable recovery transitions before
/// the caller binds any listener. Errors deliberately exclude route parser details.
pub fn startup(config: &Config, outbounds: &Outbounds) -> Result<InitialRoute, String> {
    let paths = paths(config)?;
    match compile_active(config, outbounds) {
        Ok(route) => {
            if let Some(paths) = &paths {
                // The old recovery marker survives until the replacement is durable.
                persist_snapshot(&paths.snapshot, &route.source)?;
                if clear_recovery(&paths.recovery)? {
                    eprintln!("policy recovery: state=current reason=active-route-valid");
                }
            }
            Ok(InitialRoute {
                route,
                recovered: false,
            })
        }
        Err(active) => {
            let Some(paths) = &paths else {
                return Err(format!(
                    "{}; no listener started",
                    active.render("active route")
                ));
            };
            match compile_snapshot(config, outbounds, &paths.snapshot) {
                Ok(route) => {
                    write_recovery(&paths.recovery, active.reason)?;
                    eprintln!(
                        "policy recovery: state=recovered reason={} active={} snapshot={}",
                        active.reason,
                        active.path.as_deref().map_or_else(
                            || "<implicit-direct>".into(),
                            |path| path.display().to_string()
                        ),
                        paths.snapshot.display()
                    );
                    Ok(InitialRoute {
                        route,
                        recovered: true,
                    })
                }
                Err(snapshot) => Err(format!(
                    "policy recovery failed: {}; {}; no listener started",
                    active.render("active route"),
                    snapshot.render("policy snapshot")
                )),
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rpc_route::{Action, RouteContext};
    use std::sync::atomic::{AtomicU64, Ordering};

    static NEXT_DIR: AtomicU64 = AtomicU64::new(0);

    struct TestDir(PathBuf);

    impl TestDir {
        fn new() -> Self {
            let sequence = NEXT_DIR.fetch_add(1, Ordering::Relaxed);
            let path = std::env::temp_dir()
                .join(format!("rpx-recovery-{}-{sequence}", std::process::id()));
            std::fs::create_dir_all(path.join("state")).unwrap();
            Self(path)
        }

        fn join(&self, path: &str) -> PathBuf {
            self.0.join(path)
        }
    }

    impl Drop for TestDir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    fn config(root: &TestDir, policy: bool, route: &str) -> Config {
        let (key, name) = if policy {
            ("policies", "policy.yaml")
        } else {
            ("rules", "rules.txt")
        };
        std::fs::write(root.join(name), route).unwrap();
        Config::parse(
            &format!(
                "socks 127.0.0.1:0\n{key} {name}\npolicy-snapshot state/policy.last-good\npolicy-recovery-state state/policy.recovery\n"
            ),
            &root.0,
        )
        .unwrap()
    }

    fn default_route() -> RouteContext<'static> {
        RouteContext::default()
    }

    #[test]
    fn persists_only_bounded_route_text_and_clears_stale_recovery() {
        let root = TestDir::new();
        let route = "DOMAIN,example.test,DIRECT\nMATCH,REJECT\n";
        let mut config = config(&root, false, route);
        config
            .set(
                "subscription",
                "home 6h https://provider.invalid/SUBSCRIPTION-SECRET",
            )
            .unwrap();
        config
            .set("outbound", "edge socks5://127.0.0.1:1080")
            .unwrap();
        let initial = startup(&config, &Outbounds::default()).unwrap();
        assert!(!initial.recovered);
        assert_eq!(initial.route.router.route(&default_route()), Action::Reject);
        let snapshot = root.join("state/policy.last-good");
        let recovery = root.join("state/policy.recovery");
        let bytes = std::fs::read(&snapshot).unwrap();
        let rendered = String::from_utf8(bytes).unwrap();
        assert!(rendered.contains("version=1\nkind=legacy-rules\n"));
        assert!(rendered.ends_with(route));
        assert!(!rendered.contains("SUBSCRIPTION-SECRET"));
        assert!(!rendered.contains("socks5://"));
        assert!(!recovery.exists());
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(
                std::fs::metadata(&snapshot).unwrap().permissions().mode() & 0o777,
                0o600
            );
        }

        write_recovery(&recovery, "active-route-invalid").unwrap();
        startup(&config, &Outbounds::default()).unwrap();
        assert!(!recovery.exists());
    }

    #[test]
    fn recovers_legacy_route_and_then_returns_to_current() {
        let root = TestDir::new();
        let config = config(&root, false, "MATCH,REJECT\n");
        let initial = startup(&config, &Outbounds::default()).unwrap();
        assert_eq!(initial.route.router.route(&default_route()), Action::Reject);
        let snapshot = root.join("state/policy.last-good");
        let recovery = root.join("state/policy.recovery");
        let known_good = std::fs::read(&snapshot).unwrap();

        std::fs::write(root.join("rules.txt"), "MATCH,TOP-SECRET-ACTION\n").unwrap();
        let recovered = startup(&config, &Outbounds::default()).unwrap();
        assert!(recovered.recovered);
        assert_eq!(
            recovered.route.router.route(&default_route()),
            Action::Reject
        );
        assert_eq!(std::fs::read(&snapshot).unwrap(), known_good);
        let marker: serde_json::Value =
            serde_json::from_str(&std::fs::read_to_string(&recovery).unwrap()).unwrap();
        assert_eq!(marker["version"], 1);
        assert_eq!(marker["state"], "recovered");
        assert_eq!(marker["reason"], "active-route-invalid");

        std::fs::write(root.join("rules.txt"), "MATCH,DIRECT\n").unwrap();
        let current = startup(&config, &Outbounds::default()).unwrap();
        assert!(!current.recovered);
        assert_eq!(current.route.router.route(&default_route()), Action::Direct);
        assert!(!recovery.exists());
        assert!(
            std::fs::read_to_string(snapshot)
                .unwrap()
                .ends_with("MATCH,DIRECT\n")
        );
    }

    #[test]
    fn recovers_v2_route_with_the_same_compiler() {
        let root = TestDir::new();
        let config = config(
            &root,
            true,
            "version: 2\ndefault: {type: reject}\nrules: []\n",
        );
        startup(&config, &Outbounds::default()).unwrap();
        assert!(
            std::fs::read_to_string(root.join("state/policy.last-good"))
                .unwrap()
                .contains("kind=policy-v2")
        );
        std::fs::write(
            root.join("policy.yaml"),
            "version: 2\ndefault: {type: group, target: TOP-SECRET-GROUP}\nrules: []\n",
        )
        .unwrap();
        let recovered = startup(&config, &Outbounds::default()).unwrap();
        assert!(recovered.recovered);
        assert_eq!(
            recovered.route.router.route(&default_route()),
            Action::Reject
        );
        assert_eq!(
            recovered.route.document.as_ref().unwrap().default,
            Action::Reject
        );
        std::fs::write(
            root.join("policy.yaml"),
            "version: 2\ndefault: {type: direct}\nrules: []\n",
        )
        .unwrap();
        let current = startup(&config, &Outbounds::default()).unwrap();
        assert!(!current.recovered);
        assert_eq!(current.route.router.route(&default_route()), Action::Direct);
        assert!(!root.join("state/policy.recovery").exists());
    }

    #[test]
    fn unreadable_active_route_recovers_with_a_stable_reason() {
        let root = TestDir::new();
        let config = config(&root, false, "MATCH,DIRECT\n");
        startup(&config, &Outbounds::default()).unwrap();
        std::fs::remove_file(root.join("rules.txt")).unwrap();
        let recovered = startup(&config, &Outbounds::default()).unwrap();
        assert!(recovered.recovered);
        assert_eq!(
            recovered.route.router.route(&default_route()),
            Action::Direct
        );
        let marker: serde_json::Value = serde_json::from_str(
            &std::fs::read_to_string(root.join("state/policy.recovery")).unwrap(),
        )
        .unwrap();
        assert_eq!(marker["state"], "recovered");
        assert_eq!(marker["reason"], "active-route-unreadable");
    }

    #[test]
    fn valid_envelope_with_invalid_route_is_rejected_without_content_leaks() {
        let root = TestDir::new();
        let config = config(&root, false, "MATCH,ACTIVE-SECRET\n");
        let snapshot = root.join("state/policy.last-good");
        let invalid_snapshot = encode_snapshot(&RouteText {
            kind: RouteKind::LegacyRules,
            text: "MATCH,SNAPSHOT-SECRET\n".into(),
        })
        .unwrap();
        std::fs::write(&snapshot, invalid_snapshot).unwrap();
        let error = startup(&config, &Outbounds::default()).err().unwrap();
        assert!(error.contains("snapshot-route-invalid"), "{error}");
        assert!(error.contains("no listener started"));
        assert!(!error.contains("ACTIVE-SECRET"));
        assert!(!error.contains("SNAPSHOT-SECRET"));
    }

    #[test]
    fn active_and_snapshot_routes_both_require_defined_outbounds() {
        let root = TestDir::new();
        let config = config(&root, false, "DOMAIN,example.test,edge\nMATCH,DIRECT\n");
        let error = startup(&config, &Outbounds::default()).err().unwrap();
        assert!(error.contains("active-outbounds-invalid"), "{error}");
        assert!(error.contains("snapshot-missing"), "{error}");

        let mut with_outbound = config.clone();
        with_outbound
            .set("outbound", "edge socks5://127.0.0.1:1080")
            .unwrap();
        let outbounds = with_outbound.load_base_outbounds().unwrap();
        startup(&with_outbound, &outbounds).unwrap();
        std::fs::write(root.join("rules.txt"), "MATCH,ACTIVE-SECRET\n").unwrap();
        let error = startup(&with_outbound, &Outbounds::default())
            .err()
            .unwrap();
        assert!(error.contains("snapshot-outbounds-invalid"), "{error}");
        assert!(!error.contains("ACTIVE-SECRET"));
    }

    #[test]
    fn rejects_corrupt_truncated_oversized_and_wrong_version_envelopes() {
        let root = TestDir::new();
        let path = root.join("state/policy.last-good");
        let valid = encode_snapshot(&RouteText {
            kind: RouteKind::LegacyRules,
            text: "MATCH,DIRECT\n".into(),
        })
        .unwrap();

        std::fs::write(&path, "not an envelope").unwrap();
        assert_eq!(read_snapshot(&path).unwrap_err().reason, "snapshot-corrupt");

        std::fs::write(&path, &valid.as_bytes()[..valid.len() - 1]).unwrap();
        assert_eq!(read_snapshot(&path).unwrap_err().reason, "snapshot-corrupt");

        let wrong_version = valid.replacen("version=1", "version=2", 1);
        std::fs::write(&path, wrong_version).unwrap();
        assert_eq!(
            read_snapshot(&path).unwrap_err().reason,
            "snapshot-wrong-version"
        );

        let same_length_corruption = valid.replacen("MATCH,DIRECT", "MATCH,REJECT", 1);
        std::fs::write(&path, same_length_corruption).unwrap();
        assert_eq!(read_snapshot(&path).unwrap_err().reason, "snapshot-corrupt");

        let oversized = format!(
            "{MAGIC}\nversion=1\nkind=legacy-rules\nbytes={}\nsha1=0000000000000000000000000000000000000000\n\n",
            MAX_ROUTE_BYTES + 1
        );
        std::fs::write(&path, oversized).unwrap();
        assert_eq!(
            read_snapshot(&path).unwrap_err().reason,
            "snapshot-oversized"
        );

        std::fs::write(&path, vec![b'x'; MAX_ENVELOPE_BYTES + 1]).unwrap();
        assert_eq!(
            read_snapshot(&path).unwrap_err().reason,
            "snapshot-oversized"
        );
    }

    #[test]
    fn missing_snapshot_fails_closed_without_leaking_route_content() {
        let root = TestDir::new();
        let config = config(&root, false, "MATCH,TOP-SECRET-ACTION\n");
        let error = startup(&config, &Outbounds::default()).err().unwrap();
        assert!(error.contains("active-route-invalid"), "{error}");
        assert!(error.contains("snapshot-missing"), "{error}");
        assert!(error.contains(root.join("rules.txt").to_str().unwrap()));
        assert!(error.contains(root.join("state/policy.last-good").to_str().unwrap()));
        assert!(error.contains("no listener started"));
        assert!(!error.contains("TOP-SECRET-ACTION"), "{error}");
        assert!(!root.join("state/policy.recovery").exists());
    }

    #[test]
    fn invalid_reload_keeps_live_router_and_snapshot_untouched() {
        let root = TestDir::new();
        let config = config(&root, false, "MATCH,REJECT\n");
        let initial = startup(&config, &Outbounds::default()).unwrap();
        let live = rpc_route::Live::new(initial.route.router);
        let snapshot = root.join("state/policy.last-good");
        let known_good = std::fs::read(&snapshot).unwrap();
        std::fs::write(root.join("rules.txt"), "MATCH,RELOAD-SECRET-ACTION\n").unwrap();

        let error = load_reload(&config, &Outbounds::default()).err().unwrap();
        assert!(error.contains("active-route-invalid"), "{error}");
        assert!(error.contains("active router and policy snapshot retained"));
        assert!(!error.contains("RELOAD-SECRET-ACTION"), "{error}");
        assert_eq!(live.get().route(&default_route()), Action::Reject);
        assert_eq!(std::fs::read(&snapshot).unwrap(), known_good);
        assert!(!root.join("state/policy.recovery").exists());
    }

    #[test]
    fn valid_reload_persists_before_publication_and_write_failure_rejects() {
        let root = TestDir::new();
        let current = config(&root, false, "MATCH,REJECT\n");
        let initial = startup(&current, &Outbounds::default()).unwrap();
        let live = rpc_route::Live::new(initial.route.router);
        std::fs::write(root.join("rules.txt"), "MATCH,DIRECT\n").unwrap();
        let candidate = load_reload(&current, &Outbounds::default()).unwrap();
        persist_reload(&current, &candidate.source).unwrap();
        live.set(candidate.router);
        assert_eq!(live.get().route(&default_route()), Action::Direct);
        assert!(
            std::fs::read_to_string(root.join("state/policy.last-good"))
                .unwrap()
                .ends_with("MATCH,DIRECT\n")
        );

        let blocked = TestDir::new();
        let mut bad = config(&blocked, false, "MATCH,DIRECT\n");
        bad.policy_snapshot = Some(blocked.join("not-a-directory/snapshot"));
        std::fs::write(blocked.join("not-a-directory"), "blocks parent traversal").unwrap();
        let candidate = load_reload(&bad, &Outbounds::default()).unwrap();
        let error = persist_reload(&bad, &candidate.source).unwrap_err();
        assert!(error.contains("snapshot-write-failed"), "{error}");
        assert_eq!(live.get().route(&default_route()), Action::Direct);
    }

    #[test]
    fn active_route_over_sixteen_mib_is_unreadable_and_never_sampled() {
        let root = TestDir::new();
        let config = config(&root, false, "MATCH,DIRECT\n");
        let oversized = vec![b' '; MAX_ROUTE_BYTES + 1];
        std::fs::write(root.join("rules.txt"), oversized).unwrap();
        let error = startup(&config, &Outbounds::default()).err().unwrap();
        assert!(error.contains("active-route-unreadable"), "{error}");
        assert!(error.contains("snapshot-missing"));
        assert!(!root.join("state/policy.recovery").exists());
    }
}
