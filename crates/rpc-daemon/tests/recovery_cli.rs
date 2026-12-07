use std::path::{Path, PathBuf};
use std::process::{Child, Command, Output, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

static NEXT_DIR: AtomicU64 = AtomicU64::new(0);

struct TestDir(PathBuf);

impl TestDir {
    fn new() -> Self {
        let sequence = NEXT_DIR.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!(
            "rpx-recovery-cli-{}-{sequence}",
            std::process::id()
        ));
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

struct RunningChild(Child);

impl Drop for RunningChild {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn write_config(root: &TestDir, route: &str) {
    std::fs::write(root.join("rules.txt"), route).unwrap();
    std::fs::write(
        root.join("rpx.conf"),
        "socks 127.0.0.1:0\nrules rules.txt\n",
    )
    .unwrap();
}

fn check(root: &TestDir, snapshot: &Path, recovery: &Path) -> Output {
    Command::new(env!("CARGO_BIN_EXE_rpx"))
        .arg("check")
        .arg(root.join("rpx.conf"))
        .arg("--policy-snapshot")
        .arg(snapshot)
        .arg("--policy-recovery-state")
        .arg(recovery)
        .output()
        .unwrap()
}

fn output_text(output: &Output) -> String {
    format!(
        "{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    )
}

#[test]
fn check_persists_recovers_and_returns_to_current_through_cli() {
    let root = TestDir::new();
    let snapshot = root.join("state/policy.last-good");
    let recovery = root.join("state/policy.recovery");
    write_config(&root, "MATCH,REJECT\n");

    let output = check(&root, &snapshot, &recovery);
    assert!(output.status.success(), "{}", output_text(&output));
    assert!(snapshot.exists());
    assert!(!recovery.exists());

    std::fs::write(root.join("rules.txt"), "MATCH,CLI-SECRET-ACTION\n").unwrap();
    let output = check(&root, &snapshot, &recovery);
    assert!(output.status.success(), "{}", output_text(&output));
    let text = output_text(&output);
    assert!(text.contains("state=recovered reason=active-route-invalid"));
    assert!(!text.contains("CLI-SECRET-ACTION"));
    let marker: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(&recovery).unwrap()).unwrap();
    assert_eq!(marker["state"], "recovered");
    assert_eq!(marker["reason"], "active-route-invalid");

    std::fs::write(root.join("rules.txt"), "MATCH,DIRECT\n").unwrap();
    let output = check(&root, &snapshot, &recovery);
    assert!(output.status.success(), "{}", output_text(&output));
    assert!(!recovery.exists());
    assert!(
        std::fs::read_to_string(snapshot)
            .unwrap()
            .ends_with("MATCH,DIRECT\n")
    );
}

#[test]
fn unpaired_options_and_unrecoverable_startup_fail_without_route_leaks() {
    let root = TestDir::new();
    let snapshot = root.join("state/policy.last-good");
    let recovery = root.join("state/policy.recovery");
    write_config(&root, "MATCH,STARTUP-SECRET-ACTION\n");

    let output = Command::new(env!("CARGO_BIN_EXE_rpx"))
        .arg("check")
        .arg(root.join("rpx.conf"))
        .arg("--policy-snapshot")
        .arg(&snapshot)
        .output()
        .unwrap();
    assert!(!output.status.success());
    let text = output_text(&output);
    assert!(text.contains("must be configured together"));
    assert!(!text.contains("STARTUP-SECRET-ACTION"));

    let output = check(&root, &snapshot, &recovery);
    assert!(!output.status.success());
    let text = output_text(&output);
    assert!(text.contains("active-route-invalid"));
    assert!(text.contains("snapshot-missing"));
    assert!(text.contains(snapshot.to_str().unwrap()));
    assert!(!text.contains("STARTUP-SECRET-ACTION"));

    let output = Command::new(env!("CARGO_BIN_EXE_rpx"))
        .arg("serve")
        .arg("--config")
        .arg(root.join("rpx.conf"))
        .arg("--policy-snapshot")
        .arg(&snapshot)
        .arg("--policy-recovery-state")
        .arg(&recovery)
        .output()
        .unwrap();
    assert!(!output.status.success());
    let text = output_text(&output);
    assert!(text.contains("no listener started"));
    assert!(text.contains("snapshot-missing"));
    assert!(!text.contains("STARTUP-SECRET-ACTION"));
}

fn wait_until(mut condition: impl FnMut() -> bool, description: &str) {
    let deadline = Instant::now() + Duration::from_secs(10);
    while Instant::now() < deadline {
        if condition() {
            return;
        }
        std::thread::sleep(Duration::from_millis(25));
    }
    panic!("timed out waiting for {description}");
}

fn sighup(child: &Child) {
    let status = Command::new("kill")
        .arg("-HUP")
        .arg(child.id().to_string())
        .status()
        .unwrap();
    assert!(status.success());
}

#[test]
fn sighup_rejects_invalid_route_without_changing_snapshot_then_persists_valid_route() {
    let root = TestDir::new();
    let snapshot = root.join("state/policy.last-good");
    let recovery = root.join("state/policy.recovery");
    let log_path = root.join("daemon.log");
    write_config(&root, "MATCH,REJECT\n");
    let log = std::fs::File::create(&log_path).unwrap();
    let child = Command::new(env!("CARGO_BIN_EXE_rpx"))
        .arg("serve")
        .arg("--config")
        .arg(root.join("rpx.conf"))
        .arg("--policy-snapshot")
        .arg(&snapshot)
        .arg("--policy-recovery-state")
        .arg(&recovery)
        .stdout(Stdio::from(log.try_clone().unwrap()))
        .stderr(Stdio::from(log))
        .spawn()
        .unwrap();
    let mut child = RunningChild(child);
    wait_until(
        || {
            if let Some(status) = child.0.try_wait().unwrap() {
                panic!(
                    "daemon exited during startup with {status}: {}",
                    std::fs::read_to_string(&log_path).unwrap()
                );
            }
            snapshot.exists()
        },
        "initial snapshot",
    );
    // SIGHUP is installed after the listeners; allow startup to cross that boundary.
    std::thread::sleep(Duration::from_millis(500));
    assert!(child.0.try_wait().unwrap().is_none());
    let known_good = std::fs::read(&snapshot).unwrap();

    std::fs::write(root.join("rules.txt"), "MATCH,SIGHUP-SECRET-ACTION\n").unwrap();
    sighup(&child.0);
    wait_until(
        || {
            std::fs::read_to_string(&log_path)
                .unwrap()
                .contains("reload failed, keeping previous rules:")
        },
        "invalid SIGHUP rejection",
    );
    assert!(child.0.try_wait().unwrap().is_none());
    assert_eq!(std::fs::read(&snapshot).unwrap(), known_good);
    assert!(!recovery.exists());
    assert!(
        !std::fs::read_to_string(&log_path)
            .unwrap()
            .contains("SIGHUP-SECRET-ACTION")
    );

    std::fs::write(root.join("rules.txt"), "MATCH,DIRECT\n").unwrap();
    sighup(&child.0);
    wait_until(
        || {
            std::fs::read_to_string(&snapshot)
                .is_ok_and(|snapshot| snapshot.ends_with("MATCH,DIRECT\n"))
        },
        "valid SIGHUP snapshot",
    );
    assert!(child.0.try_wait().unwrap().is_none());
    assert!(!recovery.exists());
}
