#![cfg(all(target_os = "macos", not(miri)))]
#![forbid(unsafe_code)]
//! Isolated macOS `launchd` guard and opt-in crash/restart verification (CONF-003 C3-06).
//!
//! Domain and path/permission guards run unconditionally on macOS without touching `launchd`.
//! The live `launchctl bootstrap` + `SIGKILL` + `KeepAlive` test runs ONLY when explicitly
//! opted in with `CURATOR_LEASE_LAUNCHD_TEST=1` (or legacy `HALIGWARD_LEASE_LAUNCHD_TEST=1`)
//! and `CURATOR_LEASE_LAUNCHD_TEST_DOMAIN=user/<euid>` (never `gui/<uid>` or `system`).

use curator_lease_cli::launch_agent::{LABEL, LaunchAgentDefinition, render_launch_agent};
use nix::unistd::Uid;
use serde_json::Value;
use std::collections::BTreeMap;
use std::fs::{self, OpenOptions};
use std::io::{self, BufRead, BufReader, Write};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

type TestResult<T = ()> = Result<T, Box<dyn std::error::Error + Send + Sync>>;

fn launchd_test_domain_allowed(domain: &str, uid: u32) -> bool {
    uid > 0 && domain == format!("user/{uid}")
}

fn check_launchd_directory_chain(path: &Path, uid: u32) -> Result<(), String> {
    let abs = std::path::absolute(path).map_err(|e| e.to_string())?;
    let mut current = abs.as_path();
    loop {
        let meta = fs::symlink_metadata(current)
            .map_err(|e| format!("inspect parent {}: {e}", current.display()))?;
        if meta.file_type().is_symlink() || !meta.is_dir() {
            return Err(format!(
                "launchd path parent {} is not a real directory",
                current.display()
            ));
        }
        let perm = meta.mode() & 0o7777;
        if perm & 0o022 != 0 {
            return Err(format!(
                "launchd path parent {} is a group/world-writable directory: mode {perm:04o}",
                current.display()
            ));
        }
        if meta.uid() != 0 && meta.uid() != uid {
            return Err(format!(
                "launchd path parent {} is not owned by root or uid {uid}",
                current.display()
            ));
        }
        match current.parent() {
            Some(parent) if parent != current => current = parent,
            _ => return Ok(()),
        }
    }
}

fn validate_launchd_fixture_file(path: &Path, uid: u32, executable: bool) -> Result<(), String> {
    let meta = fs::symlink_metadata(path)
        .map_err(|e| format!("inspect launchd fixture file {}: {e}", path.display()))?;
    if meta.file_type().is_symlink() || !meta.is_file() {
        return Err(format!(
            "launchd fixture file {} is not a regular file",
            path.display()
        ));
    }
    let perm = meta.mode() & 0o7777;
    if perm & 0o022 != 0 {
        return Err(format!(
            "launchd fixture path {} is a group/world-writable file: mode {perm:04o}",
            path.display()
        ));
    }
    if executable && perm & 0o111 == 0 {
        return Err(format!(
            "launchd fixture program {} has no executable permission",
            path.display()
        ));
    }
    if meta.uid() != uid {
        return Err(format!(
            "launchd fixture file {} is not owned by uid {uid}",
            path.display()
        ));
    }
    let parent = path
        .parent()
        .ok_or_else(|| format!("missing parent for {}", path.display()))?;
    check_launchd_directory_chain(parent, uid)
}

fn make_secure_launchd_test_root(uid: u32) -> TestResult<PathBuf> {
    let home = curator_lease_cli::launch_agent::system_home()
        .map_err(|code| format!("resolve system-account home: {code}"))?;
    let home = fs::canonicalize(home)?;
    let meta = fs::metadata(&home)?;
    if !meta.is_dir() || meta.uid() != uid {
        return Err(format!("home {} is not owned by uid {uid}", home.display()).into());
    }
    check_launchd_directory_chain(&home, uid)?;
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos();
    let root = home.join(format!(".cl-ld-{}-{nanos}", std::process::id()));
    fs::create_dir(&root)?;
    fs::set_permissions(&root, fs::Permissions::from_mode(0o700))?;
    if let Err(err) = check_launchd_directory_chain(&root, uid) {
        let _ = fs::remove_dir_all(&root);
        return Err(err.into());
    }
    Ok(root)
}

fn env_first(keys: &[&str]) -> String {
    keys.iter()
        .find_map(|k| std::env::var(k).ok().filter(|v| !v.trim().is_empty()))
        .unwrap_or_default()
}

fn launchd_label_loaded(target: &str) -> Result<(bool, String), String> {
    let out = Command::new("launchctl")
        .args(["print", target])
        .output()
        .map_err(|e| format!("launchctl print failed: {e}"))?;
    let combined = format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    if out.status.success() {
        return Ok((true, combined));
    }
    if combined.contains("Could not find service") {
        return Ok((false, combined));
    }
    Err(format!(
        "launchctl print failed ({}): {combined}",
        out.status
    ))
}

fn extract_launchd_pid(print_output: &str) -> Option<u32> {
    for line in print_output.lines() {
        let trimmed = line.trim();
        if let Some(rest) = trimmed.strip_prefix("pid = ")
            && let Ok(pid) = rest.trim().parse::<u32>()
            && pid > 0
        {
            return Some(pid);
        }
    }
    None
}

fn probe_socket_status(socket: &Path) -> bool {
    let Ok(mut stream) = UnixStream::connect(socket) else {
        return false;
    };
    let timeout = Duration::from_secs(2);
    if stream.set_read_timeout(Some(timeout)).is_err()
        || stream.set_write_timeout(Some(timeout)).is_err()
    {
        return false;
    }
    let request = b"{\"version\":1,\"type\":\"request\",\"op\":\"service.status\",\"data\":{}}\n";
    if stream.write_all(request).is_err() || stream.flush().is_err() {
        return false;
    }
    let mut reader = BufReader::new(stream);
    let mut line = String::new();
    if reader.read_line(&mut line).ok().unwrap_or(0) == 0 {
        return false;
    }
    serde_json::from_str::<Value>(&line).ok().is_some_and(|v| {
        v["op"] == "service.status" && v["state"] == "ok" && v.get("code").is_none()
    })
}

fn run_bootout_bounded(target: &str, timeout: Duration) -> Result<(), String> {
    let mut child = Command::new("launchctl")
        .args(["bootout", "--wait", target])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|e| format!("spawn launchctl bootout failed: {e}"))?;
    let deadline = Instant::now() + timeout;
    loop {
        match child.try_wait() {
            Ok(Some(status)) if status.success() => return Ok(()),
            Ok(Some(status)) => {
                return Err(format!("launchctl bootout exited with {status}"));
            }
            Ok(None) => {
                if Instant::now() >= deadline {
                    let _ = child.kill();
                    let _ = child.wait();
                    return Err(format!("launchctl bootout timed out after {timeout:?}"));
                }
                std::thread::sleep(Duration::from_millis(50));
            }
            Err(e) => {
                let _ = child.kill();
                let _ = child.wait();
                return Err(format!("wait for launchctl bootout failed: {e}"));
            }
        }
    }
}

struct LaunchdServiceGuard {
    target: String,
    cleanup: RootCleanup,
    disarmed: bool,
}

impl LaunchdServiceGuard {
    fn new(target: String, root: PathBuf) -> Self {
        Self {
            target,
            cleanup: RootCleanup {
                path: root,
                retain: false,
            },
            disarmed: false,
        }
    }

    fn unload_now(&mut self) -> Result<(), String> {
        if self.disarmed {
            return Ok(());
        }
        self.disarmed = true;
        match launchd_label_loaded(&self.target) {
            Ok((false, _)) => Ok(()),
            Ok((true, _)) | Err(_) => {
                let bootout = run_bootout_bounded(&self.target, Duration::from_secs(15));
                let still_loaded = launchd_label_loaded(&self.target)
                    .map(|(l, _)| l)
                    .unwrap_or(true);
                if bootout.is_err() || still_loaded {
                    self.cleanup.retain = true;
                    return Err(format!(
                        "isolated launchd service {} could not be confirmed stopped ({bootout:?}); retaining {}",
                        self.target,
                        self.cleanup.path.display()
                    ));
                }
                Ok(())
            }
        }
    }
}

impl Drop for LaunchdServiceGuard {
    fn drop(&mut self) {
        let _ = self.unload_now();
    }
}

fn wait_for_service_pid(target: &str, socket: &Path, exclude_pid: Option<u32>) -> TestResult<u32> {
    let deadline = Instant::now() + Duration::from_secs(30);
    while Instant::now() < deadline {
        if let Ok((true, text)) = launchd_label_loaded(target)
            && let Some(pid) = extract_launchd_pid(&text)
            && exclude_pid.is_none_or(|old| pid != old)
            && probe_socket_status(socket)
        {
            return Ok(pid);
        }
        std::thread::sleep(Duration::from_millis(100));
    }
    Err(format!(
        "isolated launchd service {target} did not reach healthy service.status state on socket {}",
        socket.display()
    )
    .into())
}

struct RootCleanup {
    path: PathBuf,
    retain: bool,
}

impl Drop for RootCleanup {
    fn drop(&mut self) {
        if !self.retain {
            let _ = fs::remove_dir_all(&self.path);
        }
    }
}

#[test]
fn launchd_domain_guard_allows_only_own_background_domain() {
    let uid = 501;
    assert!(launchd_test_domain_allowed(&format!("user/{uid}"), uid));
    for domain in [
        format!("gui/{uid}"),
        format!("user/{}", uid + 1),
        "system".to_owned(),
        "user/0".to_owned(),
    ] {
        assert!(
            !launchd_test_domain_allowed(&domain, uid),
            "unsafe domain {domain:?} was accepted"
        );
    }
    assert!(!launchd_test_domain_allowed("user/0", 0));
}

#[test]
fn launchd_fixture_path_guard_rejects_writable_file_and_parent() -> TestResult {
    let uid = Uid::effective().as_raw();
    let root = make_secure_launchd_test_root(uid)?;
    let _cleanup = RootCleanup {
        path: root.clone(),
        retain: false,
    };

    let plist_path = root.join("private.plist");
    fs::write(&plist_path, b"fixture")?;
    fs::set_permissions(&plist_path, fs::Permissions::from_mode(0o600))?;
    validate_launchd_fixture_file(&plist_path, uid, false)?;

    let non_exec = validate_launchd_fixture_file(&plist_path, uid, true);
    assert!(
        non_exec
            .as_ref()
            .err()
            .is_some_and(|e| e.contains("no executable permission")),
        "expected missing executable refusal, got {non_exec:?}"
    );

    fs::set_permissions(&plist_path, fs::Permissions::from_mode(0o660))?;
    let writable = validate_launchd_fixture_file(&plist_path, uid, false);
    assert!(
        writable
            .as_ref()
            .err()
            .is_some_and(|e| e.contains("group/world-writable file")),
        "expected writable file refusal, got {writable:?}"
    );

    let unsafe_parent = root.join("writable-parent");
    fs::create_dir(&unsafe_parent)?;
    fs::set_permissions(&unsafe_parent, fs::Permissions::from_mode(0o770))?;
    let unsafe_plist = unsafe_parent.join("job.plist");
    fs::write(&unsafe_plist, b"fixture")?;
    fs::set_permissions(&unsafe_plist, fs::Permissions::from_mode(0o600))?;
    let bad_parent = validate_launchd_fixture_file(&unsafe_plist, uid, false);
    assert!(
        bad_parent
            .as_ref()
            .err()
            .is_some_and(|e| e.contains("group/world-writable directory")),
        "expected writable parent refusal, got {bad_parent:?}"
    );
    Ok(())
}

#[test]
fn launch_agent_crash_restart_in_isolated_user_domain() -> TestResult {
    let enabled = env_first(&["CURATOR_LEASE_LAUNCHD_TEST", "HALIGWARD_LEASE_LAUNCHD_TEST"]);
    if enabled != "1" {
        return Ok(());
    }
    let uid = Uid::effective().as_raw();
    let domain = env_first(&[
        "CURATOR_LEASE_LAUNCHD_TEST_DOMAIN",
        "HALIGWARD_LEASE_LAUNCHD_TEST_DOMAIN",
    ]);
    if !launchd_test_domain_allowed(&domain, uid) {
        return Err(format!(
            "refusing launchd target {domain:?}; require user/{uid}, never gui/<uid>"
        )
        .into());
    }
    let source_bin = fs::canonicalize(Path::new(env!("CARGO_BIN_EXE_curator-lease")))?;
    let root = make_secure_launchd_test_root(uid)?;
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos();
    let label = format!("{LABEL}.test.{nanos}");
    let target = format!("{domain}/{label}");
    // Unwind-safe RAII guard established before setup/bootstrap so panics, bootstrap
    // failures, and mid-test errors all run bounded bootout before touching root files.
    let mut guard = LaunchdServiceGuard::new(target.clone(), root.clone());
    let fixture_bin = root.join("curator-lease-launchd-fixture");
    {
        let mut src = fs::File::open(&source_bin)?;
        let mut dst = OpenOptions::new()
            .create_new(true)
            .write(true)
            .mode(0o700)
            .open(&fixture_bin)?;
        io::copy(&mut src, &mut dst)?;
        dst.sync_all()?;
    }
    fs::set_permissions(&fixture_bin, fs::Permissions::from_mode(0o700))?;
    validate_launchd_fixture_file(&fixture_bin, uid, true)?;

    let state_dir = root.join("state");
    let socket = state_dir.join("service.sock");
    let def = LaunchAgentDefinition {
        label: label.clone(),
        arguments: vec![
            fixture_bin.to_string_lossy().into_owned(),
            "serve".to_owned(),
            "--state-dir".to_owned(),
            state_dir.to_string_lossy().into_owned(),
            "--socket".to_owned(),
            socket.to_string_lossy().into_owned(),
        ],
        environment: BTreeMap::new(),
        requires_background_session: true,
    };
    let plist_xml = render_launch_agent(&def)?;
    let plist_path = root.join(format!("{label}.plist"));
    fs::write(&plist_path, plist_xml.as_bytes())?;
    fs::set_permissions(&plist_path, fs::Permissions::from_mode(0o600))?;
    validate_launchd_fixture_file(&plist_path, uid, false)?;

    let plutil = Command::new("plutil")
        .args(["-lint"])
        .arg(&plist_path)
        .output()?;
    if !plutil.status.success() {
        return Err(format!(
            "plutil rejected plist: {}",
            String::from_utf8_lossy(&plutil.stderr)
        )
        .into());
    }
    let (loaded, out) = launchd_label_loaded(&target)?;
    if loaded {
        return Err(format!("test label {target} already loaded: {out}").into());
    }

    let run_result = (|| -> TestResult {
        let boot = Command::new("launchctl")
            .args(["bootstrap", &domain])
            .arg(&plist_path)
            .output()?;
        if !boot.status.success() {
            return Err(format!(
                "launchctl bootstrap failed: {}",
                String::from_utf8_lossy(&boot.stderr)
            )
            .into());
        }
        let first_pid = wait_for_service_pid(&target, &socket, None)?;
        let killed = Command::new("launchctl")
            .args(["kill", "SIGKILL", &target])
            .output()?;
        if !killed.status.success() {
            return Err(format!(
                "launchctl kill SIGKILL failed: {}",
                String::from_utf8_lossy(&killed.stderr)
            )
            .into());
        }
        let second_pid = wait_for_service_pid(&target, &socket, Some(first_pid))?;
        assert_ne!(first_pid, second_pid);
        Ok(())
    })();

    let unload_result = guard.unload_now();
    match (run_result, unload_result) {
        (Err(err), Err(unload)) => Err(format!("{err}; additionally {unload}").into()),
        (Err(err), Ok(())) => Err(err),
        (Ok(()), Err(unload)) => Err(unload.into()),
        (Ok(()), Ok(())) => Ok(()),
    }
}
