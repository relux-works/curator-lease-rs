#![cfg(not(miri))]
#![forbid(unsafe_code)]
//! CONF-004 `C4-06` & CONF-001 `C1-06`/`C1-08`: pure-Rust HTTP-vs-Unix CLI parity,
//! frozen canonical SQLite v1/v2/v3->v4 migration + reopen and native-v4 restart interop,
//! SSO CLI login/cache expiry, compatibility binaries/env precedence, and daemon process
//! stdout/stderr privacy.
//!
//! Drives isolated ephemeral Rust daemons (`curator-lease`, `haligward-lease`,
//! `archon-lease`, `swarma-lease`) in private `/tmp` `0700` state directories with
//! explicit `CURATOR_LEASE_STATE_DIR` and loopback listeners. Never touches a host daemon,
//! home state, or keychain.

use std::io::{BufRead, BufReader, Write};
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, ExitStatus, Stdio};
use std::sync::OnceLock;
use std::time::{Duration, Instant};
use std::{env, fs};

use curator_lease_conformance::*;
use curator_lease_server::{OsClock, read_clock_sample, schema};
use nix::sys::signal::{Signal, kill};
use nix::unistd::{Pid, Uid};
use rusqlite::{Connection, params};
use serde_json::{Value, json};

const ADMIN: &str = "interop-admin";
const USER: &str = "interop-user";
const FAKE_LEASE: &str = "ffffffffffffffffffffffffffffffff";

const CANONICAL_V1_SQL: &str = include_str!("../testdata/canonical-v1.sql");
const CANONICAL_V2_SQL: &str = include_str!("../testdata/canonical-v2.sql");
const CANONICAL_V3_SQL: &str = include_str!("../testdata/canonical-v3.sql");

// ---------------------------------------------------------------------------
// Binaries & sanitized environment.
// ---------------------------------------------------------------------------

fn repo_root() -> TestResult<PathBuf> {
    let manifest = env::var_os("CARGO_MANIFEST_DIR")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(env!("CARGO_MANIFEST_DIR")));
    Ok(fs::canonicalize(manifest.join("../.."))?)
}

fn rust_bin_dir() -> TestResult<PathBuf> {
    const BINS: [&str; 4] = [
        "curator-lease",
        "haligward-lease",
        "archon-lease",
        "swarma-lease",
    ];
    static BUILT_DIR: OnceLock<Result<PathBuf, String>> = OnceLock::new();
    let res = BUILT_DIR.get_or_init(|| {
        let root = repo_root().map_err(|e| e.to_string())?;
        let profile = if cfg!(not(debug_assertions)) {
            "release"
        } else {
            "debug"
        };
        let mut candidates = Vec::new();
        if let Some(dir) = env::var_os("CARGO_TARGET_DIR") {
            candidates.push(root.join(dir).join(profile));
        }
        if let Ok(exe) = env::current_exe() {
            for ancestor in exe.ancestors().skip(1) {
                candidates.push(ancestor.to_owned());
                candidates.push(ancestor.join(profile));
            }
        }
        candidates.push(root.join("target").join(profile));
        let prebuilt = || {
            candidates
                .iter()
                .find(|dir| BINS.iter().all(|b| dir.join(b).is_file()))
                .cloned()
        };
        if let Some(dir) = prebuilt() {
            return Ok(dir);
        }
        let cargo = env::var_os("CARGO").unwrap_or_else(|| "cargo".into());
        let mut cmd = Command::new(cargo);
        cmd.args(["build", "--locked", "--bins", "-p", "curator-lease-cli"]);
        if profile == "release" {
            cmd.arg("--release");
        }
        let status = cmd
            .current_dir(&root)
            .status()
            .map_err(|e| format!("cargo build --locked --bins spawn failed: {e}"))?;
        if !status.success() {
            return Err(format!("cargo build --locked --bins failed: {status}"));
        }
        prebuilt().ok_or_else(|| "built Rust binaries not found".to_owned())
    });
    match res {
        Ok(dir) => Ok(dir.clone()),
        Err(msg) => fail(msg),
    }
}

fn rust_bin() -> TestResult<PathBuf> {
    Ok(rust_bin_dir()?.join("curator-lease"))
}

/// Removes every inherited lease/SSO variable and pins HOME to the private root.
fn sanitized(binary: &Path, root: &Root) -> Command {
    let mut cmd = Command::new(binary);
    for (key, _) in std::env::vars_os() {
        let key = key.to_string_lossy().into_owned();
        if key.contains("_LEASE_") || key.starts_with("SEALLINK") || key == "XDG_CONFIG_HOME" {
            cmd.env_remove(key);
        }
    }
    cmd.env("HOME", root.join("home"))
        .env("CURATOR_LEASE_SESSION_FILE", root.join("sessions.json"))
        .stdin(Stdio::null());
    cmd
}

// ---------------------------------------------------------------------------
// Ephemeral daemons.
// ---------------------------------------------------------------------------

struct Proc {
    child: Option<Child>,
    url: String,
    state: PathBuf,
    out_log: PathBuf,
    log: PathBuf,
    name: String,
}

impl Proc {
    fn spawn(
        binary: &Path,
        root: &Root,
        name: &str,
        state: &Path,
        env: &[(&str, &str)],
        bootstrap_flag: bool,
        rbac_enforce: bool,
    ) -> TestResult<Self> {
        let secret = root.join("hmac.secret");
        if !secret.exists() {
            write_private(&secret, HMAC_SECRET, 0o600)?;
        }
        fs::create_dir_all(root.join("home"))?;
        let port = free_port()?;
        let out_log = root.join(&format!("{name}.out"));
        let log = root.join(&format!("{name}.log"));
        let mut cmd = sanitized(binary, root);
        cmd.arg("serve")
            .args(["--listen", &format!("127.0.0.1:{port}")])
            .arg("--state-dir")
            .arg(state)
            .arg("--socket")
            .arg(state.join("service.sock"))
            .arg("--hmac-secret-file")
            .arg(&secret)
            .args([
                "--auth-provider",
                "stub",
                "--sanctuary-bin",
                "/usr/bin/true",
            ]);
        if bootstrap_flag {
            cmd.args(["--bootstrap-admin", ADMIN]);
        }
        if rbac_enforce {
            cmd.arg("--rbac-enforce");
        }
        for (k, v) in env {
            cmd.env(k, v);
        }
        let child = cmd
            .stdout(fs::File::create(&out_log)?)
            .stderr(fs::File::create(&log)?)
            .spawn()?;
        let mut proc = Self {
            child: Some(child),
            url: format!("http://127.0.0.1:{port}"),
            state: state.to_owned(),
            out_log,
            log,
            name: name.to_owned(),
        };
        proc.wait_ready()?;
        Ok(proc)
    }

    fn wait_ready(&mut self) -> TestResult {
        let client = reqwest::blocking::Client::builder()
            .timeout(Duration::from_secs(2))
            .build()?;
        let deadline = Instant::now() + Duration::from_secs(30);
        loop {
            if let Some(child) = self.child.as_mut()
                && let Some(status) = child.try_wait()?
            {
                return fail(format!(
                    "{} exited early ({status}): {}",
                    self.name,
                    self.log_tail()
                ));
            }
            if let Ok(resp) = client.get(format!("{}/healthz", self.url)).send()
                && resp.status().is_success()
                && self.state.join("service.sock").exists()
            {
                return Ok(());
            }
            if Instant::now() >= deadline {
                return fail(format!("{} not ready: {}", self.name, self.log_tail()));
            }
            std::thread::sleep(Duration::from_millis(50));
        }
    }

    fn log_tail(&self) -> String {
        fs::read_to_string(&self.log)
            .map(|s| {
                s.chars()
                    .rev()
                    .take(600)
                    .collect::<String>()
                    .chars()
                    .rev()
                    .collect()
            })
            .unwrap_or_default()
    }

    /// Graceful SIGTERM shutdown; a clean exit leaves no orphan WAL sidecars and
    /// propagates any failure reading captured stdout/stderr bytes.
    fn stop(mut self) -> TestResult<(Vec<u8>, Vec<u8>)> {
        let pid = {
            let child = self.child.as_ref().ok_or("already stopped")?;
            Pid::from_raw(i32::try_from(child.id())?)
        };
        kill(pid, Signal::SIGTERM)?;
        let deadline = Instant::now() + Duration::from_secs(15);
        let status: ExitStatus = loop {
            let child = self.child.as_mut().ok_or("already stopped")?;
            if let Some(status) = child.try_wait()? {
                self.child = None;
                break status;
            }
            if Instant::now() >= deadline {
                let _ = child.kill();
                let _ = child.wait();
                self.child = None;
                return fail(format!("{} did not stop on SIGTERM", self.name));
            }
            std::thread::sleep(Duration::from_millis(20));
        };
        ensure(
            status.success(),
            format!("{} exit {status}: {}", self.name, self.log_tail()),
        )?;
        let stdout = fs::read(&self.out_log)?;
        let stderr = fs::read(&self.log)?;
        Ok((stdout, stderr))
    }
}

impl Drop for Proc {
    fn drop(&mut self) {
        if let Some(mut child) = self.child.take() {
            let _ = child.kill();
            let _ = child.wait();
        }
    }
}

// ---------------------------------------------------------------------------
// CLI execution and normalization.
// ---------------------------------------------------------------------------

struct Run {
    code: i32,
    stdout: Vec<u8>,
    json: Value,
}

fn cli_http(
    binary: &Path,
    root: &Root,
    words: &[String],
    url: &str,
    token: &str,
) -> TestResult<Run> {
    let mut cmd = sanitized(binary, root);
    cmd.args(words).env("CURATOR_LEASE_URL", url);
    if !token.is_empty() {
        cmd.env("CURATOR_LEASE_TOKEN", token);
    }
    let output = cmd.output()?;
    let code = output.status.code().ok_or("CLI terminated by signal")?;
    let json = serde_json::from_slice(&output.stdout).unwrap_or(Value::Null);
    Ok(Run {
        code,
        stdout: output.stdout,
        json,
    })
}

/// Runs the CLI strictly against an ephemeral daemon's Unix socket via explicit
/// `CURATOR_LEASE_STATE_DIR` with every URL and legacy state-dir env var removed.
fn cli_unix(
    binary: &Path,
    root: &Root,
    words: &[String],
    state_dir: &Path,
    token: &str,
) -> TestResult<Run> {
    let mut cmd = sanitized(binary, root);
    cmd.args(words).env("CURATOR_LEASE_STATE_DIR", state_dir);
    if !token.is_empty() {
        cmd.env("CURATOR_LEASE_TOKEN", token);
    }
    let output = cmd.output()?;
    let code = output.status.code().ok_or("CLI terminated by signal")?;
    let json = serde_json::from_slice(&output.stdout).unwrap_or(Value::Null);
    Ok(Run {
        code,
        stdout: output.stdout,
        json,
    })
}

fn is_timestamp(s: &str) -> bool {
    let b = s.as_bytes();
    b.len() >= 20
        && b.len() <= 35
        && b.get(4) == Some(&b'-')
        && b.get(10) == Some(&b'T')
        && b.last() == Some(&b'Z')
        && b.iter().take(4).all(u8::is_ascii_digit)
}

fn is_lease_id(s: &str) -> bool {
    s.len() == 32
        && s.bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

/// Replaces volatile JSON string values (timestamps, random lease IDs) with
/// placeholders while preserving every other byte, including key order.
fn normalize(raw: &[u8]) -> String {
    let text = String::from_utf8_lossy(raw);
    let mut out = String::with_capacity(text.len());
    let mut chars = text.chars().peekable();
    while let Some(c) = chars.next() {
        if c != '"' {
            out.push(c);
            continue;
        }
        let mut literal = String::new();
        let mut escaped = false;
        for d in chars.by_ref() {
            if escaped {
                literal.push(d);
                escaped = false;
            } else if d == '\\' {
                literal.push(d);
                escaped = true;
            } else if d == '"' {
                break;
            } else {
                literal.push(d);
            }
        }
        out.push('"');
        if is_timestamp(&literal) {
            out.push_str("<ts>");
        } else if is_lease_id(&literal) && literal != FAKE_LEASE {
            out.push_str("<lease-id>");
        } else {
            out.push_str(&literal);
        }
        out.push('"');
    }
    out
}

// ---------------------------------------------------------------------------
// Dual-transport HTTP vs Unix parity across all 19 SPEC-001 operations.
// ---------------------------------------------------------------------------

#[derive(Clone, Copy)]
enum Mode {
    Http,
    Unix,
}

struct Lane {
    label: String,
    mode: Mode,
    daemon: Proc,
    cli: PathBuf,
    leases: Vec<String>,
}

struct Dual<'a> {
    root: &'a Root,
    lanes: Vec<Lane>,
    tokens: (String, String),
}

impl Dual<'_> {
    fn resolve_token(&self, who: &str) -> String {
        match who {
            "admin" => self.tokens.0.clone(),
            "user" => self.tokens.1.clone(),
            other => other.to_owned(),
        }
    }

    fn exec_lane(&self, lane: &Lane, argv: &[String], token: &str) -> TestResult<Run> {
        match lane.mode {
            Mode::Http => cli_http(&lane.cli, self.root, argv, &lane.daemon.url, token),
            Mode::Unix => cli_unix(&lane.cli, self.root, argv, &lane.daemon.state, token),
        }
    }

    /// Runs one authenticated/syntax command on both HTTP and Unix lanes; exit codes
    /// and normalized stdout bytes must match.
    fn step(&mut self, words: &[&str], who: &str, expect_code: i32) -> TestResult<Vec<Value>> {
        let token = self.resolve_token(who);
        let mut reference: Option<(String, String)> = None;
        let mut results = Vec::new();
        for i in 0..self.lanes.len() {
            let argv: Vec<String> = words
                .iter()
                .map(|w| match *w {
                    "{lease}" => self.lanes[i].leases.last().cloned().unwrap_or_default(),
                    other => other.to_owned(),
                })
                .collect();
            let run = self.exec_lane(&self.lanes[i], &argv, &token)?;
            let label = self.lanes[i].label.clone();
            ensure_eq(
                run.code,
                expect_code,
                format!(
                    "{label} exit for {words:?}: {}",
                    String::from_utf8_lossy(&run.stdout)
                ),
            )?;
            let normalized = normalize(&run.stdout);
            match &reference {
                None => reference = Some((label, normalized)),
                Some((ref_label, want)) => ensure_eq(
                    &normalized,
                    want,
                    format!("{words:?}: {label} vs {ref_label}"),
                )?,
            }
            if let Some(id) = run.json.pointer("/data/lease/id").and_then(Value::as_str)
                && run.json["op"] == "lease.acquire"
            {
                self.lanes[i].leases.push(id.to_owned());
            }
            results.push(run.json);
        }
        Ok(results)
    }

    /// Spawns a blocking `lease request --wait` CLI subprocess per lane and waits
    /// until both daemons report `queued_count == expected_queued`.
    fn spawn_waiters(
        &self,
        request_id: &str,
        expected_queued: i64,
    ) -> TestResult<Vec<(String, std::thread::JoinHandle<TestResult<Run>>)>> {
        let mut handles = Vec::new();
        let words = args(&[
            "lease",
            "request",
            "--tag",
            "qa.pool",
            "--duration",
            "30s",
            "--wait",
            "--wait-timeout",
            "30s",
            "--request-id",
            request_id,
            "--json",
        ]);
        for lane in &self.lanes {
            let bin = lane.cli.clone();
            let mode = lane.mode;
            let url = lane.daemon.url.clone();
            let state = lane.daemon.state.clone();
            let token = self.tokens.1.clone();
            let words = words.clone();
            let home = self.root.join("home");
            let sess = self.root.join("sessions.json");
            let label = lane.label.clone();
            let handle = std::thread::spawn(move || -> TestResult<Run> {
                let mut cmd = Command::new(&bin);
                for (key, _) in std::env::vars_os() {
                    let key = key.to_string_lossy().into_owned();
                    if key.contains("_LEASE_")
                        || key.starts_with("SEALLINK")
                        || key == "XDG_CONFIG_HOME"
                    {
                        cmd.env_remove(key);
                    }
                }
                cmd.env("HOME", &home)
                    .env("CURATOR_LEASE_SESSION_FILE", &sess)
                    .env("CURATOR_LEASE_TOKEN", &token)
                    .stdin(Stdio::null())
                    .args(&words);
                match mode {
                    Mode::Http => {
                        cmd.env("CURATOR_LEASE_URL", &url);
                    }
                    Mode::Unix => {
                        cmd.env("CURATOR_LEASE_STATE_DIR", &state);
                    }
                }
                let output = cmd.output()?;
                let code = output.status.code().ok_or("waiter terminated by signal")?;
                let json = serde_json::from_slice(&output.stdout).unwrap_or(Value::Null);
                Ok(Run {
                    code,
                    stdout: output.stdout,
                    json,
                })
            });
            handles.push((label, handle));
        }
        let deadline = Instant::now() + Duration::from_secs(10);
        let q_args = args(&["queue", "status", "--tag", "qa.pool", "--json"]);
        for lane in &self.lanes {
            loop {
                let run = self.exec_lane(lane, &q_args, &self.tokens.0)?;
                if run.code == 0 && int(&run.json, "/data/queued_count")? == expected_queued {
                    break;
                }
                if Instant::now() >= deadline {
                    return fail(format!(
                        "{}: waiter {request_id} did not reach queued_count={expected_queued}",
                        lane.label
                    ));
                }
                std::thread::sleep(Duration::from_millis(25));
            }
        }
        Ok(handles)
    }

    fn http_on_first(
        &self,
        method: &str,
        path: &str,
        token: Option<&str>,
        body: Option<Vec<u8>>,
    ) -> TestResult<(u16, Value)> {
        let lane = self.lanes.first().ok_or("missing http lane")?;
        let client = reqwest::blocking::Client::builder()
            .timeout(Duration::from_secs(10))
            .build()?;
        let method = reqwest::Method::from_bytes(method.as_bytes())?;
        let mut request = client.request(method, format!("{}{path}", lane.daemon.url));
        if let Some(token) = token {
            request = request.bearer_auth(token);
        }
        if let Some(body) = body {
            request = request.body(body);
        }
        let reply = to_reply(request.send()?)?;
        Ok((reply.status, reply.body))
    }
}

// C4-06 / HL-NET-003: identical authenticated CLI sequences over HTTP (`--url`) and
// isolated Unix socket (`CURATOR_LEASE_STATE_DIR`) cover all 19 SPEC-001 operations
// with matching exit codes (0/2/3/4/5/6/75) and normalized JSON, while asserting
// transport-specific negative auth envelopes and raw HTTP/REST statuses independently.
#[test]
fn c4_06_wire_cli_http_unix_parity() -> TestResult {
    let root = Root::new()?;
    let bin = rust_bin()?;
    let http_daemon = Proc::spawn(
        &bin,
        &root,
        "http-lane",
        &root.join("http-state"),
        &[],
        true,
        true,
    )?;
    let unix_daemon = Proc::spawn(
        &bin,
        &root,
        "unix-lane",
        &root.join("unix-state"),
        &[],
        true,
        true,
    )?;
    let mut d = Dual {
        root: &root,
        lanes: vec![
            Lane {
                label: "http-lane".to_owned(),
                mode: Mode::Http,
                daemon: http_daemon,
                cli: bin.clone(),
                leases: Vec::new(),
            },
            Lane {
                label: "unix-lane".to_owned(),
                mode: Mode::Unix,
                daemon: unix_daemon,
                cli: bin.clone(),
                leases: Vec::new(),
            },
        ],
        tokens: (hs256(ADMIN)?, hs256(USER)?),
    };

    // 1..9: service.status, rbac.grant/list, resource.add/disable/enable/recover, pool.configure
    d.step(&["service", "status", "--json"], "admin", 0)?;
    d.step(
        &[
            "rbac",
            "grant",
            "--subject",
            USER,
            "--role",
            "consumer",
            "--scope",
            "tag:qa.pool",
            "--json",
        ],
        "admin",
        0,
    )?;
    d.step(
        &[
            "rbac",
            "grant",
            "--subject",
            "interop-admin2",
            "--role",
            "admin",
            "--scope",
            "*",
            "--json",
        ],
        "admin",
        0,
    )?;
    d.step(&["rbac", "list", "--json"], "admin", 0)?;
    d.step(
        &[
            "resource", "add", "--tag", "qa.pool", "--id", "qa-01", "--mode", "manual", "--json",
        ],
        "admin",
        0,
    )?;
    d.step(
        &[
            "resource", "add", "--tag", "cmd.pool", "--id", "cmd-01", "--mode", "command", "--json",
        ],
        "admin",
        0,
    )?;
    d.step(
        &["resource", "disable", "--id", "qa-01", "--json"],
        "admin",
        0,
    )?;
    d.step(
        &["resource", "enable", "--id", "qa-01", "--json"],
        "admin",
        0,
    )?;
    // resource.recover: syntax refusal without --confirm-stopped (exit 2) and non-quarantined refusal (exit 5).
    d.step(
        &["resource", "recover", "--id", "cmd-01", "--json"],
        "admin",
        2,
    )?;
    d.step(
        &[
            "resource",
            "recover",
            "--id",
            "cmd-01",
            "--confirm-stopped",
            "--json",
        ],
        "admin",
        5,
    )?;
    d.step(
        &[
            "pool",
            "configure",
            "--tag",
            "qa.pool",
            "--max-lease",
            "1m",
            "--max-total-lease",
            "4m",
            "--max-wait",
            "4h",
            "--priority",
            "2",
            "--max-active",
            "1",
            "--json",
        ],
        "admin",
        0,
    )?;

    // 10..15: lease.acquire, busy/cmd/disable refusals, lease.renew, lease.status, queue.status
    let granted = d.step(
        &[
            "lease",
            "request",
            "--tag",
            "qa.pool",
            "--duration",
            "30s",
            "--no-wait",
            "--request-id",
            "parity-1",
            "--json",
        ],
        "user",
        0,
    )?;
    for g in &granted {
        ensure_eq(&g["state"], &json!("granted"), "granted")?;
    }
    d.step(
        &[
            "lease",
            "request",
            "--tag",
            "qa.pool",
            "--duration",
            "30s",
            "--no-wait",
            "--request-id",
            "parity-busy",
            "--json",
        ],
        "user",
        75,
    )?;
    d.step(
        &[
            "lease",
            "request",
            "--tag",
            "cmd.pool",
            "--duration",
            "30s",
            "--no-wait",
            "--request-id",
            "parity-cmd",
            "--json",
        ],
        "admin",
        5,
    )?;
    d.step(
        &["resource", "disable", "--id", "qa-01", "--json"],
        "admin",
        5,
    )?;
    d.step(
        &[
            "lease",
            "renew",
            "--id",
            "{lease}",
            "--duration",
            "20s",
            "--json",
        ],
        "user",
        0,
    )?;
    d.step(
        &["lease", "status", "--request-id", "parity-1", "--json"],
        "user",
        0,
    )?;
    d.step(
        &["queue", "status", "--tag", "qa.pool", "--json"],
        "admin",
        0,
    )?;

    // Blocking wait + lease.cancel + lease.wait parity across HTTP and Unix.
    let cancel_waiters = d.spawn_waiters("parity-wait-cancel", 1)?;
    d.step(
        &[
            "lease",
            "cancel",
            "--request-id",
            "parity-wait-cancel",
            "--json",
        ],
        "user",
        0,
    )?;
    let mut cancel_ref: Option<(String, String)> = None;
    for (label, handle) in cancel_waiters {
        let run = handle
            .join()
            .map_err(|_| "cancel waiter thread panicked")??;
        ensure_eq(run.code, 4, format!("{label} cancelled waiter exit"))?;
        refused(&run.json, "request_cancelled")?;
        let norm = normalize(&run.stdout);
        match &cancel_ref {
            None => cancel_ref = Some((label, norm)),
            Some((ref_label, want)) => ensure_eq(
                &norm,
                want,
                format!("cancelled waiter {label} vs {ref_label}"),
            )?,
        }
    }
    d.step(
        &[
            "lease",
            "wait",
            "--request-id",
            "parity-wait-cancel",
            "--json",
        ],
        "user",
        4,
    )?;

    // Blocking wait promotion across HTTP (single terminal response) and Unix (queued + event).
    let promote_waiters = d.spawn_waiters("parity-wait-promote", 1)?;
    d.step(
        &["lease", "release", "--id", "{lease}", "--json"],
        "user",
        0,
    )?;
    let mut promote_ref: Option<(String, String)> = None;
    let mut promoted_leases = Vec::new();
    for (label, handle) in promote_waiters {
        let run = handle
            .join()
            .map_err(|_| "promote waiter thread panicked")??;
        ensure_eq(run.code, 0, format!("{label} promoted waiter exit"))?;
        ensure_eq(&run.json["state"], &json!("granted"), &label)?;
        promoted_leases.push(text(&run.json, "/data/lease/id")?);
        let norm = normalize(&run.stdout);
        match &promote_ref {
            None => promote_ref = Some((label, norm)),
            Some((ref_label, want)) => ensure_eq(
                &norm,
                want,
                format!("promoted waiter {label} vs {ref_label}"),
            )?,
        }
    }
    for (lane, lease_id) in d.lanes.iter_mut().zip(promoted_leases) {
        lane.leases.push(lease_id);
    }
    d.step(
        &[
            "lease",
            "wait",
            "--request-id",
            "parity-wait-promote",
            "--json",
        ],
        "user",
        0,
    )?;
    d.step(
        &["lease", "release", "--id", "{lease}", "--json"],
        "user",
        0,
    )?;
    d.step(
        &[
            "lease",
            "renew",
            "--id",
            "{lease}",
            "--duration",
            "1s",
            "--json",
        ],
        "user",
        4,
    )?;

    // 16..19: lease.evict, eviction.list, unknown lease, forbidden, syntax error, rbac.revoke, history
    d.step(
        &[
            "lease",
            "request",
            "--tag",
            "qa.pool",
            "--duration",
            "30s",
            "--no-wait",
            "--request-id",
            "parity-2",
            "--json",
        ],
        "user",
        0,
    )?;
    d.step(
        &[
            "lease", "evict", "--id", "{lease}", "--reason", "preempt", "--json",
        ],
        "admin",
        0,
    )?;
    d.step(
        &["eviction", "list", "--lease-id", "{lease}", "--json"],
        "admin",
        0,
    )?;
    d.step(
        &["lease", "status", "--id", FAKE_LEASE, "--json"],
        "admin",
        3,
    )?;
    d.step(
        &[
            "resource", "add", "--tag", "qa.pool", "--id", "qa-02", "--mode", "manual", "--json",
        ],
        "user",
        6,
    )?;
    d.step(
        &[
            "lease",
            "request",
            "--tag",
            "qa.pool",
            "--duration",
            "0s",
            "--no-wait",
            "--request-id",
            "parity-zero",
            "--json",
        ],
        "user",
        2,
    )?;
    d.step(
        &[
            "rbac",
            "revoke",
            "--subject",
            "interop-admin2",
            "--role",
            "admin",
            "--scope",
            "*",
            "--json",
        ],
        "admin",
        0,
    )?;
    d.step(
        &[
            "rbac",
            "revoke",
            "--subject",
            ADMIN,
            "--role",
            "admin",
            "--scope",
            "*",
            "--json",
        ],
        "admin",
        5,
    )?;
    let history = d.step(&["history", "--limit", "100", "--json"], "admin", 0)?;
    for h in &history {
        let entries = array(h, "/data/entries")?;
        ensure(!entries.is_empty(), "audit rows present")?;
        ensure_audit_allowlist(entries)?;
    }
    d.step(&["service", "status", "--json"], "admin", 0)?;

    // Transport-specific negative auth envelopes asserted independently.
    let status_cmd = args(&["service", "status", "--json"]);
    let http_lane = d.lanes.first().ok_or("missing http lane")?;
    let unix_lane = d.lanes.get(1).ok_or("missing unix lane")?;

    let http_bad = cli_http(
        &bin,
        &root,
        &status_cmd,
        &http_lane.daemon.url,
        "not-a-token",
    )?;
    ensure_eq(http_bad.code, 6, "HTTP invalid token exit")?;
    ensure_eq(
        &http_bad.json["op"],
        &json!("protocol"),
        "HTTP invalid token op",
    )?;
    refused(&http_bad.json, "unauthenticated")?;

    let unix_bad = cli_unix(
        &bin,
        &root,
        &status_cmd,
        &unix_lane.daemon.state,
        "not-a-token",
    )?;
    ensure_eq(unix_bad.code, 6, "Unix invalid token exit")?;
    ensure_eq(
        &unix_bad.json["op"],
        &json!("service.status"),
        "Unix invalid token op",
    )?;
    refused(&unix_bad.json, "unauthenticated")?;

    let http_missing = cli_http(&bin, &root, &status_cmd, &http_lane.daemon.url, "")?;
    ensure_eq(http_missing.code, 6, "HTTP missing token exit")?;
    ensure_eq(
        &http_missing.json["op"],
        &json!("protocol"),
        "HTTP missing token op",
    )?;
    refused(&http_missing.json, "unauthenticated")?;

    let unix_missing = cli_unix(&bin, &root, &status_cmd, &unix_lane.daemon.state, "")?;
    ensure_eq(
        unix_missing.code,
        6,
        "Unix --rbac-enforce missing token exit",
    )?;
    ensure_eq(
        &unix_missing.json["op"],
        &json!("service.status"),
        "Unix --rbac-enforce missing token op",
    )?;
    refused(&unix_missing.json, "unauthenticated")?;

    // Separate ephemeral Unix daemon without --rbac-enforce preserves same-UID local compat.
    let unix_local = Proc::spawn(
        &bin,
        &root,
        "unix-local",
        &root.join("unix-local-state"),
        &[],
        false,
        false,
    )?;
    let local_ok = cli_unix(&bin, &root, &status_cmd, &unix_local.state, "")?;
    ensure_eq(
        local_ok.code,
        0,
        "Unix same-UID compat without --rbac-enforce",
    )?;
    ok_state(&local_ok.json, "ok")?;
    unix_local.stop()?;

    // Raw HTTP & REST status checks on the HTTP lane.
    let admin = d.tokens.0.clone();
    let status = frame("service.status", "", json!({}));
    let (code, _) = d.http_on_first("POST", "/v1/rpc", None, Some(serde_json::to_vec(&status)?))?;
    ensure_eq(code, 401, "missing bearer")?;
    let (code, body) =
        d.http_on_first("POST", "/v1/rpc", Some(&admin), Some(vec![b' '; 65_537]))?;
    ensure_eq(code, 413, "frame too large")?;
    refused(&body, "frame_too_large")?;
    let dup =
        br#"{"version":1,"version":1,"type":"request","op":"service.status","data":{}}"#.to_vec();
    let (code, body) = d.http_on_first("POST", "/v1/rpc", Some(&admin), Some(dup))?;
    ensure_eq(code, 400, "duplicate keys")?;
    refused(&body, "invalid_json")?;
    let (code, _) = d.http_on_first(
        "GET",
        &format!("/v1/leases/{FAKE_LEASE}"),
        Some(&admin),
        None,
    )?;
    ensure_eq(code, 404, "unknown lease")?;
    let (code, _) = d.http_on_first("GET", "/v1/status", Some(&admin), None)?;
    ensure_eq(code, 200, "REST status")?;
    let (code, body) = d.http_on_first("GET", "/v1/audit?limit=100", Some(&admin), None)?;
    ensure_eq(code, 200, "REST audit")?;
    ensure_audit_allowlist(array(&body, "/data/entries")?)?;
    let (code, _) = d.http_on_first(
        "POST",
        "/v1/rpc",
        Some(&d.tokens.1.clone()),
        Some(serde_json::to_vec(&frame("rbac.list", "", json!({})))?),
    )?;
    ensure_eq(code, 403, "consumer rbac.list")?;

    // Stop both daemons cleanly and verify schema v4 + identical audit table columns.
    let mut columns: Vec<(String, Vec<String>)> = Vec::new();
    let lanes = std::mem::take(&mut d.lanes);
    for lane in lanes {
        let db_path = lane.daemon.state.join("leases.sqlite");
        lane.daemon.stop()?;
        let db = Connection::open(&db_path)?;
        let mut stmt = db.prepare("SELECT name FROM pragma_table_info('audit') ORDER BY cid")?;
        let names = stmt
            .query_map([], |r| r.get::<_, String>(0))?
            .collect::<Result<Vec<_>, _>>()?;
        ensure_eq(
            curator_lease_server::schema::verify(&db, Uid::effective().as_raw())?,
            4,
            format!("{} schema v4", lane.label),
        )?;
        columns.push((lane.label, names));
    }
    let (first_label, first) = columns.first().ok_or("columns")?;
    for field in AUDIT_FIELDS {
        ensure(
            first.iter().any(|c| c == field),
            format!("audit column {field}"),
        )?;
    }
    for (label, names) in &columns {
        ensure_eq(
            names,
            first,
            format!("audit columns {label} vs {first_label}"),
        )?;
    }

    // Exercise REST `/v1/requests/{id}/wait` and `/v1/requests/{id}/cancel` against
    // RPC `/v1/rpc` across isolated daemons (positive wait/promote, cancel+waiter,
    // unknown_request, request_cancelled replay, and request_not_cancellable).
    verify_rest_wait_and_cancel_parity(&root, &bin, &admin, &d.tokens.1)
}

fn verify_rest_wait_and_cancel_parity(
    root: &Root,
    bin: &Path,
    admin: &str,
    user: &str,
) -> TestResult {
    let rest_daemon = Proc::spawn(
        bin,
        root,
        "rest-parity",
        &root.join("rest-parity-state"),
        &[],
        true,
        true,
    )?;
    let rpc_daemon = Proc::spawn(
        bin,
        root,
        "rpc-parity",
        &root.join("rpc-parity-state"),
        &[],
        true,
        true,
    )?;
    let client = reqwest::blocking::Client::builder()
        .timeout(Duration::from_secs(15))
        .build()?;

    let post_json =
        |url: &str, token: &str, body: Option<&Value>| -> TestResult<(u16, Value, String)> {
            let mut req = client.post(url).bearer_auth(token);
            if let Some(b) = body {
                req = req
                    .header("Content-Type", "application/json")
                    .body(serde_json::to_vec(b)?);
            }
            let reply = to_reply(req.send()?)?;
            let norm = normalize(&reply.raw);
            Ok((reply.status, reply.body, norm))
        };

    // Seed identical pool, resource, and consumer grant on both daemons.
    for daemon in [&rest_daemon, &rpc_daemon] {
        must(
            cli_http(
                bin,
                root,
                &args(&[
                    "rbac",
                    "grant",
                    "--subject",
                    USER,
                    "--role",
                    "consumer",
                    "--scope",
                    "tag:rest.pool",
                    "--json",
                ]),
                &daemon.url,
                admin,
            )?,
            0,
            "rest/rpc parity grant",
        )?;
        must(
            cli_http(
                bin,
                root,
                &args(&[
                    "resource",
                    "add",
                    "--tag",
                    "rest.pool",
                    "--id",
                    "rp-01",
                    "--mode",
                    "manual",
                    "--json",
                ]),
                &daemon.url,
                admin,
            )?,
            0,
            "rest/rpc parity resource add",
        )?;
    }

    // Hold the single resource on each daemon so queued waiters can be tested.
    let mut held_leases = Vec::new();
    for daemon in [&rest_daemon, &rpc_daemon] {
        let r = must(
            cli_http(
                bin,
                root,
                &args(&[
                    "lease",
                    "request",
                    "--tag",
                    "rest.pool",
                    "--duration",
                    "60s",
                    "--no-wait",
                    "--request-id",
                    "rp-hold",
                    "--json",
                ]),
                &daemon.url,
                user,
            )?,
            0,
            "hold lease",
        )?;
        held_leases.push(text(&r, "/data/lease/id")?);
    }

    // 1. Unknown request refusals on wait & cancel: REST vs RPC must match (404 unknown_request).
    for (rest_suffix, rpc_op) in [
        ("/v1/requests/no-such-req/wait", "lease.wait"),
        ("/v1/requests/no-such-req/cancel", "lease.cancel"),
    ] {
        let (rs, rb, rn) = post_json(&format!("{}{rest_suffix}", rest_daemon.url), admin, None)?;
        let (ps, pb, pn) = post_json(
            &format!("{}/v1/rpc", rpc_daemon.url),
            admin,
            Some(&frame(rpc_op, "no-such-req", json!({}))),
        )?;
        ensure_eq(rs, 404, format!("REST {rest_suffix} status"))?;
        ensure_eq(rs, ps, format!("REST vs RPC status for {rpc_op} unknown"))?;
        refused(&rb, "unknown_request")?;
        refused(&pb, "unknown_request")?;
        ensure_eq(&rn, &pn, format!("REST vs RPC body for {rpc_op} unknown"))?;
    }

    // 2. Non-cancellable active lease on cancel: REST vs RPC must match (409 request_not_cancellable).
    let (rs, rb, rn) = post_json(
        &format!("{}/v1/requests/rp-hold/cancel", rest_daemon.url),
        user,
        None,
    )?;
    let (ps, pb, pn) = post_json(
        &format!("{}/v1/rpc", rpc_daemon.url),
        user,
        Some(&frame("lease.cancel", "rp-hold", json!({}))),
    )?;
    ensure_eq(rs, 409, "REST active cancel status")?;
    ensure_eq(rs, ps, "REST vs RPC active cancel status")?;
    refused(&rb, "request_not_cancellable")?;
    refused(&pb, "request_not_cancellable")?;
    ensure_eq(&rn, &pn, "REST vs RPC active cancel body")?;

    // Helper to enqueue one waiting request via background CLI acquire until queued_count == 1.
    let enqueue_waiter = |daemon: &Proc, req_id: &str| -> TestResult<std::thread::JoinHandle<()>> {
        let url = format!("{}/v1/rpc", daemon.url);
        let tok = user.to_owned();
        let body = frame(
            "lease.acquire",
            req_id,
            acquire_data("rest.pool", 30 * SECOND, Some(60 * SECOND)),
        );
        let handle = std::thread::spawn(move || {
            if let Ok(c) = reqwest::blocking::Client::builder()
                .timeout(Duration::from_secs(15))
                .build()
            {
                let _ = c.post(url).bearer_auth(tok).json(&body).send();
            }
        });
        wait_for(Duration::from_secs(5), "queued rest/rpc waiter", || {
            let q = must(
                cli_http(
                    bin,
                    root,
                    &args(&["queue", "status", "--tag", "rest.pool", "--json"]),
                    &daemon.url,
                    admin,
                )?,
                0,
                "poll rest/rpc queue",
            )?;
            Ok((int(&q, "/data/queued_count")? == 1).then_some(()))
        })?;
        Ok(handle)
    };

    // 3. Queued request observed concurrently by REST `POST /v1/requests/{id}/wait` vs RPC `lease.wait`,
    //    then cancelled by REST `POST /v1/requests/{id}/cancel` vs RPC `lease.cancel`.
    let acq_rest = enqueue_waiter(&rest_daemon, "rp-cancel")?;
    let acq_rpc = enqueue_waiter(&rpc_daemon, "rp-cancel")?;
    let rest_wait_url = format!("{}/v1/requests/rp-cancel/wait", rest_daemon.url);
    let rpc_wait_url = format!("{}/v1/rpc", rpc_daemon.url);
    let u1 = user.to_owned();
    let u2 = user.to_owned();
    let rest_waiter = std::thread::spawn(move || -> TestResult<(u16, Value, String)> {
        let c = reqwest::blocking::Client::builder()
            .timeout(Duration::from_secs(15))
            .build()?;
        let reply = to_reply(c.post(rest_wait_url).bearer_auth(u1).send()?)?;
        let norm = normalize(&reply.raw);
        Ok((reply.status, reply.body, norm))
    });
    let rpc_waiter = std::thread::spawn(move || -> TestResult<(u16, Value, String)> {
        let c = reqwest::blocking::Client::builder()
            .timeout(Duration::from_secs(15))
            .build()?;
        let reply = to_reply(
            c.post(rpc_wait_url)
                .bearer_auth(u2)
                .json(&frame("lease.wait", "rp-cancel", json!({})))
                .send()?,
        )?;
        let norm = normalize(&reply.raw);
        Ok((reply.status, reply.body, norm))
    });
    std::thread::sleep(Duration::from_millis(150));

    let (rs, rb, rn) = post_json(
        &format!("{}/v1/requests/rp-cancel/cancel", rest_daemon.url),
        user,
        None,
    )?;
    let (ps, pb, pn) = post_json(
        &format!("{}/v1/rpc", rpc_daemon.url),
        user,
        Some(&frame("lease.cancel", "rp-cancel", json!({}))),
    )?;
    ensure_eq(rs, 200, "REST cancel queued status")?;
    ensure_eq(rs, ps, "REST vs RPC cancel queued status")?;
    ok_state(&rb, "cancelled")?;
    ok_state(&pb, "cancelled")?;
    ensure_eq(&rn, &pn, "REST vs RPC cancel queued body")?;

    let (rws, rwb, rwn) = rest_waiter
        .join()
        .map_err(|_| "REST cancel waiter panicked")??;
    let (pws, pwb, pwn) = rpc_waiter
        .join()
        .map_err(|_| "RPC cancel waiter panicked")??;
    let _ = acq_rest.join();
    let _ = acq_rpc.join();
    ensure_eq(rws, 409, "REST wait cancelled status")?;
    ensure_eq(rws, pws, "REST vs RPC wait cancelled status")?;
    refused(&rwb, "request_cancelled")?;
    refused(&pwb, "request_cancelled")?;
    ensure_eq(&rwn, &pwn, "REST vs RPC wait cancelled body")?;

    // Replay on already-cancelled request via both REST wait and cancel matches RPC.
    for (rest_suffix, rpc_op) in [
        ("/v1/requests/rp-cancel/wait", "lease.wait"),
        ("/v1/requests/rp-cancel/cancel", "lease.cancel"),
    ] {
        let (rs, rb, rn) = post_json(&format!("{}{rest_suffix}", rest_daemon.url), user, None)?;
        let (ps, pb, pn) = post_json(
            &format!("{}/v1/rpc", rpc_daemon.url),
            user,
            Some(&frame(rpc_op, "rp-cancel", json!({}))),
        )?;
        ensure_eq(rs, 409, format!("REST {rest_suffix} replay status"))?;
        ensure_eq(rs, ps, format!("REST vs RPC {rpc_op} replay status"))?;
        refused(&rb, "request_cancelled")?;
        refused(&pb, "request_cancelled")?;
        ensure_eq(&rn, &pn, format!("REST vs RPC {rpc_op} replay body"))?;
    }

    // 4. Positive promotion via REST `POST /v1/requests/{id}/wait` vs RPC `lease.wait`.
    let acq_rest2 = enqueue_waiter(&rest_daemon, "rp-promote")?;
    let acq_rpc2 = enqueue_waiter(&rpc_daemon, "rp-promote")?;
    let rest_wait_url2 = format!("{}/v1/requests/rp-promote/wait", rest_daemon.url);
    let rpc_wait_url2 = format!("{}/v1/rpc", rpc_daemon.url);
    let u3 = user.to_owned();
    let u4 = user.to_owned();
    let rest_prom = std::thread::spawn(move || -> TestResult<(u16, Value, String)> {
        let c = reqwest::blocking::Client::builder()
            .timeout(Duration::from_secs(15))
            .build()?;
        let reply = to_reply(c.post(rest_wait_url2).bearer_auth(u3).send()?)?;
        let norm = normalize(&reply.raw);
        Ok((reply.status, reply.body, norm))
    });
    let rpc_prom = std::thread::spawn(move || -> TestResult<(u16, Value, String)> {
        let c = reqwest::blocking::Client::builder()
            .timeout(Duration::from_secs(15))
            .build()?;
        let reply = to_reply(
            c.post(rpc_wait_url2)
                .bearer_auth(u4)
                .json(&frame("lease.wait", "rp-promote", json!({})))
                .send()?,
        )?;
        let norm = normalize(&reply.raw);
        Ok((reply.status, reply.body, norm))
    });
    std::thread::sleep(Duration::from_millis(150));

    for (daemon, lease_id) in [&rest_daemon, &rpc_daemon].into_iter().zip(&held_leases) {
        must(
            cli_http(
                bin,
                root,
                &args(&["lease", "release", "--id", lease_id, "--json"]),
                &daemon.url,
                user,
            )?,
            0,
            "release hold for rest/rpc promotion",
        )?;
    }
    let (rps, rpb, rpn) = rest_prom
        .join()
        .map_err(|_| "REST promote waiter panicked")??;
    let (pps, ppb, ppn) = rpc_prom
        .join()
        .map_err(|_| "RPC promote waiter panicked")??;
    let _ = acq_rest2.join();
    let _ = acq_rpc2.join();
    ensure_eq(rps, 200, "REST wait promoted status")?;
    ensure_eq(rps, pps, "REST vs RPC wait promoted status")?;
    ok_state(&rpb, "granted")?;
    ok_state(&ppb, "granted")?;
    ensure_eq(&rpn, &ppn, "REST vs RPC wait promoted body")?;

    // Final resulting state (GET /v1/requests/{id} and audit.list) must match across REST and RPC daemons.
    let rest_req = to_reply(
        client
            .get(format!("{}/v1/requests/rp-promote", rest_daemon.url))
            .bearer_auth(user)
            .send()?,
    )?;
    let rpc_req = to_reply(
        client
            .post(format!("{}/v1/rpc", rpc_daemon.url))
            .bearer_auth(user)
            .json(&frame(
                "lease.status",
                "",
                json!({"request_id":"rp-promote"}),
            ))
            .send()?,
    )?;
    ensure_eq(rest_req.status, 200, "REST GET request status")?;
    ensure_eq(rpc_req.status, 200, "RPC status")?;
    ensure_eq(
        normalize(&rest_req.raw),
        normalize(&rpc_req.raw),
        "REST vs RPC resulting request state",
    )?;
    let rest_audit = cli_http(
        bin,
        root,
        &args(&["history", "--limit", "100", "--json"]),
        &rest_daemon.url,
        admin,
    )?;
    ensure_eq(
        rest_audit.code,
        0,
        format!(
            "REST audit history exit: {}",
            String::from_utf8_lossy(&rest_audit.stdout)
        ),
    )?;
    let rpc_audit = cli_http(
        bin,
        root,
        &args(&["history", "--limit", "100", "--json"]),
        &rpc_daemon.url,
        admin,
    )?;
    ensure_eq(
        rpc_audit.code,
        0,
        format!(
            "RPC audit history exit: {}",
            String::from_utf8_lossy(&rpc_audit.stdout)
        ),
    )?;
    for (label, resp) in [("REST", &rest_audit.json), ("RPC", &rpc_audit.json)] {
        ok_state(resp, "ok")?;
        let entries = array(resp, "/data/entries")?;
        ensure(
            !entries.is_empty(),
            format!("{label} audit entries non-empty"),
        )?;
        ensure_audit_allowlist(entries)?;
        ensure(
            entries.iter().any(|e| {
                e["request_id"] == "rp-cancel"
                    && e["operation"] == "lease.cancel"
                    && e["to_state"] == "cancelled"
            }),
            format!("{label} audit missing rp-cancel cancellation record"),
        )?;
        ensure(
            entries.iter().any(|e| {
                e["request_id"] == "rp-promote"
                    && e["cause"] == "promotion"
                    && e["to_state"] == "leased"
            }),
            format!("{label} audit missing rp-promote promotion record"),
        )?;
    }
    ensure_eq(
        normalize(&rest_audit.stdout),
        normalize(&rpc_audit.stdout),
        "REST vs RPC resulting audit history",
    )?;

    rest_daemon.stop()?;
    rpc_daemon.stop()?;
    Ok(())
}

// ---------------------------------------------------------------------------
// C4-06 / C3-02 / C3-05: SSO /auth/verify, /auth/me, and CLI cached expiry.
// ---------------------------------------------------------------------------

mod sso {
    use super::*;
    use curator_lease_server::{
        ExternalSsoRuntime, ServerConfig, SsoCaller, SsoGlobalRole, SsoHttpError, seallink_identity,
    };
    use std::sync::Arc;

    const SERVICE: &str = "lease.test";
    const NAME: &str = "id/interop";
    const EXPIRY: i64 = 4_070_908_800;

    struct FixtureSso {
        token: String,
    }

    impl ExternalSsoRuntime for FixtureSso {
        fn service_id(&self) -> &str {
            SERVICE
        }
        fn registry_url(&self) -> &str {
            "http://127.0.0.1:9106"
        }
        fn network(&self) -> &str {
            "regtest"
        }
        fn genesis(&self) -> &str {
            ""
        }
        fn authenticate_session(&self, raw_token: &str) -> Result<SsoCaller, SsoHttpError> {
            if raw_token != self.token {
                return Err(SsoHttpError::new(401, "UNAUTHENTICATED", "invalid session"));
            }
            let sub = "sub-interop";
            Ok(SsoCaller {
                identity: seallink_identity(sub, SsoGlobalRole::Admin),
                record: json!({"sub":sub,"name":NAME,"role":"admin","disabled":false}),
                card_digest: "card-interop".into(),
                sub: sub.into(),
                name: NAME.into(),
                global_role: SsoGlobalRole::Admin,
                disabled: false,
                scopes: std::collections::BTreeMap::new(),
                capabilities: vec!["leases.read".into()],
                session_id: "sess-interop".into(),
                expires_at: EXPIRY,
            })
        }
        fn create_challenge(&self, _: Value) -> Result<Value, SsoHttpError> {
            Ok(json!({"challenge":"fixture"}))
        }
        fn verify_challenge(&self, _: Value) -> Result<(Value, Option<String>), SsoHttpError> {
            Ok((
                json!({
                    "token": self.token,
                    "token_type": "Bearer",
                    "session_id": "sess-interop",
                    "expires_at": EXPIRY,
                    "session_expires_at": EXPIRY,
                    "sub": "sub-interop",
                    "name": NAME,
                    "role": "admin",
                    "record_role": "admin",
                    "is_superadmin": false,
                    "capabilities": ["leases.read"],
                    "record": {"sub":"sub-interop","name":NAME,"role":"admin","disabled":false},
                }),
                Some(self.token.clone()),
            ))
        }
        fn logout(&self, _: &str) -> Result<Value, SsoHttpError> {
            Ok(json!({"status":"logged_out"}))
        }
        fn redeem_invite(&self, _: &SsoCaller, _: Value) -> Result<Value, SsoHttpError> {
            Err(SsoHttpError::new(400, "INVALID_REQUEST", "unused"))
        }
        fn status(&self, _: &SsoCaller) -> Result<Value, SsoHttpError> {
            Ok(json!({"provider":"seallink"}))
        }
        fn list_identities(&self, _: &SsoCaller, _: Option<&str>) -> Result<Value, SsoHttpError> {
            Ok(json!({"identities":[]}))
        }
        fn list_guests(&self, _: &SsoCaller) -> Result<Value, SsoHttpError> {
            Ok(json!({"guests":[],"records":[]}))
        }
        fn approve_identity(&self, _: &SsoCaller, _: Value) -> Result<Value, SsoHttpError> {
            Err(SsoHttpError::new(400, "INVALID_REQUEST", "unused"))
        }
        fn revoke_identity(&self, _: &SsoCaller, _: Value) -> Result<Value, SsoHttpError> {
            Err(SsoHttpError::new(400, "INVALID_REQUEST", "unused"))
        }
        fn list_invites(&self, _: &SsoCaller, _: Option<&str>) -> Result<Value, SsoHttpError> {
            Ok(json!({"invites":[]}))
        }
        fn mint_invite(&self, _: &SsoCaller, _: Value) -> Result<Value, SsoHttpError> {
            Err(SsoHttpError::new(400, "INVALID_REQUEST", "unused"))
        }
        fn revoke_invite(&self, _: &SsoCaller, _: Value) -> Result<Value, SsoHttpError> {
            Err(SsoHttpError::new(400, "INVALID_REQUEST", "unused"))
        }
        fn list_roles(&self, _: &SsoCaller) -> Result<Value, SsoHttpError> {
            Ok(json!({"presets":[]}))
        }
        fn get_role(&self, _: &SsoCaller, _: &str) -> Result<Value, SsoHttpError> {
            Err(SsoHttpError::new(404, "NOT_FOUND", "unused"))
        }
        fn save_role(&self, _: &SsoCaller, _: Value) -> Result<Value, SsoHttpError> {
            Err(SsoHttpError::new(400, "INVALID_REQUEST", "unused"))
        }
        fn delete_role(&self, _: &SsoCaller, _: &str) -> Result<Value, SsoHttpError> {
            Err(SsoHttpError::new(400, "INVALID_REQUEST", "unused"))
        }
    }

    fn check_me(me: &Value, label: &str) -> TestResult {
        for field in ["/expires_at", "/session_expires_at"] {
            ensure_eq(int(me, field)?, EXPIRY, format!("{label} {field}"))?;
        }
        ensure_eq(&me["scopes"], &json!([]), format!("{label} scopes"))?;
        ensure_eq(&me["name"], NAME, format!("{label} identity"))
    }

    #[test]
    fn c4_06_sso_auth_me_and_cached_expiry() -> TestResult {
        let root = Root::new()?;
        let binary = rust_bin()?;
        let daemon = Daemon::start(ServerConfig {
            auth_provider: Some("seallink".into()),
            seallink_service_id: Some(SERVICE.into()),
            seallink_runtime: Some(Arc::new(FixtureSso {
                token: format!("slsso_{}", "a".repeat(64)),
            })),
            ..base_config(&root)
        })?;
        let url = daemon.base()?;
        let verified = daemon.post("/auth/verify", None, &json!({"challenge":"fixture"}))?;
        ensure_eq(verified.status, 200, "Rust /auth/verify")?;

        let client = reqwest::blocking::Client::builder()
            .timeout(Duration::from_secs(5))
            .no_proxy()
            .build()?;
        let methods: Value = client
            .get(format!("{url}/v1/auth/methods"))
            .send()?
            .error_for_status()?
            .json()?;
        ensure_eq(&methods["provider"], "seallink", "SSO provider")?;
        ensure_eq(&methods["service_id"], SERVICE, "service discovery")?;
        ensure_eq(&methods["seallink_enabled"], &json!(true), "SSO enabled")?;

        let token = verified.body["token"]
            .as_str()
            .ok_or("missing verified session")?;
        for field in ["expires_at", "session_expires_at"] {
            ensure_eq(
                verified.body[field].as_i64(),
                Some(EXPIRY),
                format!("rust /auth/verify {field}"),
            )?;
        }
        let me: Value = client
            .get(format!("{url}/auth/me"))
            .bearer_auth(token)
            .send()?
            .error_for_status()?
            .json()?;
        check_me(&me, "rust")?;

        let label = "rust CLI / rust server";
        let lane = Root::new()?;
        let signer = lane.join("signer");
        write_private(
            &signer,
            br#"#!/bin/sh
set -eu
test "$1" = login
cat "$0.token"
"#,
            0o700,
        )?;
        write_private(&lane.join("signer.token"), token.as_bytes(), 0o600)?;
        let dir = lane.join("cache");
        let cache = dir.join("sessions.json");
        let path = cache.to_str().ok_or("cache path")?;
        let login = args(&[
            "auth",
            "login-sso",
            "--name",
            NAME,
            "--bin",
            signer.to_str().ok_or("signer path")?,
            "--session-file",
            path,
            "--json",
        ]);
        let logged_in = must(cli_http(&binary, &lane, &login, &url, "")?, 0, label)?;
        ensure_eq(&logged_in["ok"], &json!(true), label)?;
        ensure_eq(int(&logged_in, "/expires_at")?, EXPIRY, label)?;
        ensure_eq(mode_of(&dir)?, 0o700, label)?;
        ensure_eq(mode_of(&cache)?, 0o600, label)?;
        let saved: Value = serde_json::from_slice(&fs::read(&cache)?)?;
        let entry = &saved["sessions"][format!("url:{url}")];
        ensure_eq(
            entry["expires_at"].as_i64(),
            Some(EXPIRY),
            format!("{label} cached expiry"),
        )?;
        ensure(entry["token"] == token, format!("{label} cached session"))?;

        let status = args(&["auth", "status", "--session-file", path, "--json"]);
        let active = must(cli_http(&binary, &lane, &status, &url, "")?, 0, label)?;
        ensure_eq(&active["authenticated"], &json!(true), label)?;
        check_me(&active, label)?;
        daemon.close()
    }
}

// ---------------------------------------------------------------------------
// Frozen canonical SQLite v1/v2/v3->v4 migration + reopen & native-v4 restart.
// ---------------------------------------------------------------------------

fn must(run: Run, code: i32, what: &str) -> TestResult<Value> {
    ensure_eq(
        run.code,
        code,
        format!("{what}: {}", String::from_utf8_lossy(&run.stdout)),
    )?;
    Ok(run.json)
}

/// Seeds pools, policies, grants, completed leases, plus one active lease and queued waiter.
fn seed(
    cli_bin: &Path,
    root: &Root,
    url: &str,
    admin: &str,
    user: &str,
    tag: &str,
) -> TestResult<(i64, String, std::thread::JoinHandle<()>)> {
    let a = |w: &[&str]| cli_http(cli_bin, root, &args(w), url, admin);
    let u = |w: &[&str]| cli_http(cli_bin, root, &args(w), url, user);
    let scope = format!("tag:{tag}");
    must(
        a(&[
            "rbac",
            "grant",
            "--subject",
            USER,
            "--role",
            "consumer",
            "--scope",
            &scope,
            "--json",
        ])?,
        0,
        "grant",
    )?;
    must(
        a(&[
            "resource", "add", "--tag", tag, "--id", "io-1", "--mode", "manual", "--json",
        ])?,
        0,
        "add",
    )?;
    must(
        a(&[
            "pool",
            "configure",
            "--tag",
            tag,
            "--max-lease",
            "2m",
            "--max-total-lease",
            "10m",
            "--priority",
            "1",
            "--json",
        ])?,
        0,
        "configure",
    )?;
    for id in ["seed-1", "seed-2"] {
        let granted = must(
            u(&[
                "lease",
                "request",
                "--tag",
                tag,
                "--duration",
                "60s",
                "--no-wait",
                "--request-id",
                id,
                "--json",
            ])?,
            0,
            id,
        )?;
        let lease = text(&granted, "/data/lease/id")?;
        let _ = int(&granted, "/data/lease/fencing_token")?;
        must(
            u(&[
                "lease",
                "renew",
                "--id",
                &lease,
                "--duration",
                "90s",
                "--json",
            ])?,
            0,
            "renew",
        )?;
        must(
            u(&["lease", "release", "--id", &lease, "--json"])?,
            0,
            "release",
        )?;
    }
    let active = must(
        u(&[
            "lease",
            "request",
            "--tag",
            tag,
            "--duration",
            "90s",
            "--no-wait",
            "--request-id",
            "seed-active",
            "--json",
        ])?,
        0,
        "seed active lease",
    )?;
    let active_lease = text(&active, "/data/lease/id")?;
    let token = int(&active, "/data/lease/fencing_token")?;
    let waiter_body = json!({
        "version": 1,
        "type": "request",
        "op": "lease.acquire",
        "request_id": "seed-waiter",
        "data": {
            "tag": tag,
            "duration_ns": 60_000_000_000_i64,
            "wait_mode": "wait",
            "wait_timeout_ns": 60_000_000_000_i64,
        }
    });
    let waiter_url = format!("{url}/v1/rpc");
    let waiter_user = user.to_owned();
    let waiter_thread = std::thread::spawn(move || {
        if let Ok(http) = reqwest::blocking::Client::builder()
            .timeout(Duration::from_secs(15))
            .build()
        {
            let _ = http
                .post(waiter_url)
                .bearer_auth(waiter_user)
                .json(&waiter_body)
                .send();
        }
    });
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        let q = must(
            a(&["queue", "status", "--tag", tag, "--json"])?,
            0,
            "poll seeded queue status",
        )?;
        if int(&q, "/data/queued_count")? == 1 {
            break;
        }
        if Instant::now() >= deadline {
            return fail("seeded waiter did not enter queue");
        }
        std::thread::sleep(Duration::from_millis(25));
    }
    Ok((token, active_lease, waiter_thread))
}

/// Reopens persisted state, verifies writer audit prefix continuity, active lease +
/// queued waiter promotion, then leases with higher fence.
fn verify_reopened(
    cli_bin: &Path,
    root: &Root,
    url: &str,
    admin: &str,
    user: &str,
    tag: &str,
    seeded: (i64, &str, &[Value]),
) -> TestResult {
    let (previous, active_lease, writer_audit) = seeded;
    let a = |w: &[&str]| cli_http(cli_bin, root, &args(w), url, admin);
    let u = |w: &[&str]| cli_http(cli_bin, root, &args(w), url, user);
    // Verify complete pre-shutdown audit prefix before performing any post-restart mutations.
    let history_before = must(
        a(&["history", "--limit", "100", "--json"])?,
        0,
        "history before release",
    )?;
    let entries_before = array(&history_before, "/data/entries")?;
    ensure_audit_allowlist(entries_before)?;
    ensure(
        entries_before.starts_with(writer_audit),
        format!(
            "reopened daemon lost pre-shutdown audit prefix (before={}, writer={})",
            entries_before.len(),
            writer_audit.len()
        ),
    )?;
    for (expected_seq, entry) in (1_i64..).zip(entries_before) {
        ensure_eq(
            int(entry, "/sequence")?,
            expected_seq,
            "reopened pre-release audit sequence continuity",
        )?;
    }
    let status = must(a(&["service", "status", "--json"])?, 0, "service status")?;
    let pool = array(&status, "/data/pools")?
        .iter()
        .find(|p| p["tag"] == tag)
        .ok_or("seeded pool missing")?;
    let resource = array(pool, "/resources")?
        .iter()
        .find(|r| r["id"] == "io-1")
        .ok_or("seeded resource missing")?;
    ensure_eq(&resource["state"], &json!("leased"), "resource leased")?;
    ensure_eq(
        int(resource, "/fencing_token")?,
        previous,
        "persisted fence",
    )?;
    let q = must(
        a(&["queue", "status", "--tag", tag, "--json"])?,
        0,
        "queue status",
    )?;
    ensure_eq(
        int(&q, "/data/queued_count")?,
        1,
        "reopened queued waiter preserved",
    )?;
    let waiter_before = must(
        u(&["lease", "status", "--request-id", "seed-waiter", "--json"])?,
        0,
        "reopened waiter status before release",
    )?;
    ensure_eq(
        text(&waiter_before, "/data/request/state")?,
        "queued",
        "reopened waiter queued before release",
    )?;
    must(
        u(&["lease", "release", "--id", active_lease, "--json"])?,
        0,
        "release reopened active lease",
    )?;
    let q_after = must(
        a(&["queue", "status", "--tag", tag, "--json"])?,
        0,
        "queue status after promotion",
    )?;
    ensure_eq(
        int(&q_after, "/data/queued_count")?,
        0,
        "reopened waiter promoted out of queue",
    )?;
    let promoted = must(
        u(&["lease", "status", "--request-id", "seed-waiter", "--json"])?,
        0,
        "reopened waiter promoted status",
    )?;
    ensure_eq(
        text(&promoted, "/data/request/state")?,
        "leased",
        "reopened waiter promoted to leased",
    )?;
    let promoted_id = text(&promoted, "/data/lease/id")?;
    let promoted_fence = int(&promoted, "/data/lease/fencing_token")?;
    ensure(
        promoted_fence > previous,
        format!("promoted fence {promoted_fence} > persisted {previous}"),
    )?;
    must(
        u(&["lease", "release", "--id", &promoted_id, "--json"])?,
        0,
        "release promoted reopened waiter",
    )?;
    let history = must(a(&["history", "--limit", "100", "--json"])?, 0, "history")?;
    let entries = array(&history, "/data/entries")?;
    ensure_audit_allowlist(entries)?;
    ensure(
        entries.starts_with(writer_audit),
        "post-release audit preserves exact pre-shutdown prefix",
    )?;
    ensure(
        entries.len() > writer_audit.len(),
        "post-release audit must append post-restart transitions after writer prefix",
    )?;
    let writer_last_seq = int(
        writer_audit.last().ok_or("non-empty writer audit")?,
        "/sequence",
    )?;
    let appended = &entries[writer_audit.len()..];
    for (expected_seq, entry) in ((writer_last_seq + 1)..).zip(appended) {
        ensure_eq(
            int(entry, "/sequence")?,
            expected_seq,
            "post-restart appended audit sequence continuity",
        )?;
    }
    ensure(
        appended.iter().any(|e| {
            e["operation"] == "lease.release"
                && e["request_id"] == "seed-active"
                && e["to_state"] == "released"
        }),
        "appended audit missing post-restart seed-active release",
    )?;
    ensure(
        appended.iter().any(|e| {
            e["cause"] == "promotion"
                && e["request_id"] == "seed-waiter"
                && e["to_state"] == "active"
        }),
        "appended audit missing post-restart seed-waiter promotion",
    )?;
    ensure(
        appended.iter().any(|e| {
            e["operation"] == "lease.release"
                && e["request_id"] == "seed-waiter"
                && e["to_state"] == "released"
        }),
        "appended audit missing post-restart seed-waiter release",
    )?;
    let grants = must(a(&["rbac", "list", "--json"])?, 0, "rbac list")?;
    ensure(
        array(&grants, "/data/grants")?
            .iter()
            .any(|g| g["subject"] == USER && g["role"] == "consumer"),
        "persisted grant readable",
    )?;
    ensure(
        array(&grants, "/data/grants")?
            .iter()
            .any(|g| g["subject"] == ADMIN && g["role"] == "admin" && g["scope"] == "*"),
        "persisted bootstrap admin readable",
    )?;
    let granted = must(
        u(&[
            "lease",
            "request",
            "--tag",
            tag,
            "--duration",
            "60s",
            "--no-wait",
            "--request-id",
            "after-restart",
            "--json",
        ])?,
        0,
        "acquire after restart",
    )?;
    let fence = int(&granted, "/data/lease/fencing_token")?;
    ensure(
        fence > promoted_fence,
        format!("fencing {fence} > promoted {promoted_fence}"),
    )?;
    let lease = text(&granted, "/data/lease/id")?;
    must(
        u(&[
            "lease",
            "renew",
            "--id",
            &lease,
            "--duration",
            "90s",
            "--json",
        ])?,
        0,
        "renew after restart",
    )?;
    must(
        u(&["lease", "release", "--id", &lease, "--json"])?,
        0,
        "release after restart",
    )?;
    let replay = u(&[
        "lease",
        "request",
        "--tag",
        tag,
        "--duration",
        "60s",
        "--no-wait",
        "--request-id",
        "seed-1",
        "--json",
    ])?;
    ensure_eq(replay.code, 4, "persisted request replay")?;
    refused(&replay.json, "lease_released")
}

const OLD_LEASE: &str = "00000000000000000000000000000007";

fn frozen_legacy_sql(version: u32) -> TestResult<&'static str> {
    match version {
        1 => Ok(CANONICAL_V1_SQL),
        2 => Ok(CANONICAL_V2_SQL),
        3 => Ok(CANONICAL_V3_SQL),
        _ => fail(format!("unsupported legacy fixture version {version}")),
    }
}

/// Seeds a canonical v1, v2, or v3 database strictly from frozen independent SQL files
/// (never from `schema::ddl`) so migration tests cannot become self-referential.
fn seed_legacy_from_frozen_sql(state: &Path, version: u32) -> TestResult {
    let uid = Uid::effective().as_raw();
    curator_lease_server::storage::ensure_state_dir(state, uid)?;
    let path = state.join("leases.sqlite");
    write_private(&path, &[], 0o600)?;
    let db = Connection::open(path)?;
    db.execute_batch(frozen_legacy_sql(version)?)?;
    let sample = read_clock_sample(&OsClock)?;
    let at = sample.wall_timestamp()?;
    let deadline = sample.wall_timestamp_plus_ns(300 * SECOND)?;
    let end = sample.monotonic_ns + 300 * SECOND;
    let max_wait = if version == 1 { 1800 } else { 14400 };
    db.execute(
        "INSERT INTO settings VALUES(1,?,?,1200000000000,?,?,?)",
        params![version, uid, max_wait * SECOND, sample.boot_session_id, at],
    )?;
    let (request_cols, lease_cols, live, terminal) = if version == 3 {
        db.execute(
            "INSERT INTO lease_classes VALUES('go-test',1,1,1200000000000,1,?1),
                                             ('jvm-build',2,1,1800000000000,1,?1)",
            [&at],
        )?;
        (
            ",requester_id,legacy_unattributed",
            ",holder_id,legacy_unattributed",
            ",'io-owner',0",
            ",NULL,1",
        )
    } else {
        ("", "", "", "")
    };
    db.execute(
        "INSERT INTO pools(tag,mode,next_queue_sequence,created_at) VALUES
         ('io.pool','manual',2,?1),('qa.a','manual',3,?1),('qa.z','manual',2,?1)",
        [&at],
    )?;
    db.execute(
        "INSERT INTO resources VALUES ('io-1','io.pool','leased',7,?1,?1),
         ('res-a','qa.a','available',0,?1,?1),('res-z','qa.z','available',0,?1,?1)",
        [&at],
    )?;
    db.execute(
        &format!("INSERT INTO requests(request_id,tag,duration_ns,wait_mode,state,outcome_code,
                  created_at,updated_at{request_cols}) VALUES
                  ('io-done','io.pool',300000000000,'no_wait','released','lease_released',?1,?1{terminal}),
                  ('io-active','io.pool',300000000000,'no_wait','leased',NULL,?1,?1{live})"),
        [&at],
    )?;
    db.execute(
        &format!("INSERT INTO leases(id,request_id,resource_id,state,duration_ns,granted_at,
                  hard_end_at,boot_session_id,granted_monotonic_ns,hard_end_monotonic_ns,
                  fencing_token,ended_at,ended_resource_state,ended_fencing_token{lease_cols}) VALUES
                  ('00000000000000000000000000000006','io-done','io-1','released',300000000000,
                   ?1,?2,?3,?4,?5,6,?1,'available',6{terminal}),
                  (?6,'io-active','io-1','active',300000000000,?1,?2,?3,?4,?5,7,NULL,NULL,NULL{live})"),
        params![at, deadline, sample.boot_session_id, sample.monotonic_ns, end, OLD_LEASE],
    )?;
    for (id, tag, seq) in [
        ("io-waiter", "io.pool", 1),
        ("a-seq2", "qa.a", 2),
        ("z-seq1", "qa.z", 1),
    ] {
        db.execute(
            &format!("INSERT INTO requests(request_id,tag,duration_ns,wait_mode,wait_timeout_ns,
                      queue_sequence,queued_at,wait_deadline_at,queue_boot_session_id,
                      queue_started_monotonic_ns,wait_deadline_monotonic_ns,state,created_at,
                      updated_at{request_cols}) VALUES
                      (?1,?2,300000000000,'wait',300000000000,?3,?4,?5,?6,?7,?8,'queued',?4,?4{live})"),
            params![id, tag, seq, at, deadline, sample.boot_session_id, sample.monotonic_ns, end],
        )?;
    }
    if version == 3 {
        db.execute(
            "INSERT INTO audit(sequence,at,operation,actor_kind,origin,request_id,requester_id,
             holder_id,legacy_unattributed,target_id,result_code,from_state,to_state) VALUES
             (40,?1,'lease.release','legacy','pre_v3','io-done',NULL,NULL,1,'io-done','lease_released','leased','released'),
             (41,?1,'lease.acquire','caller',NULL,'io-active','io-owner','io-owner',0,'io-active','ok',NULL,'leased')",
            [&at],
        )?;
    } else {
        db.execute(
            "INSERT INTO audit VALUES
             (40,?1,'lease.release','io-done','io-done','lease_released','leased','released'),
             (41,?1,'lease.acquire','io-active','io-active','ok',NULL,'leased')",
            [&at],
        )?;
    }
    ensure_eq(schema::verify(&db, uid)?, version, "legacy fixture version")
}

fn check_migrated_audit(migrated: &[Value], owner: &Value) -> TestResult {
    let legacy = owner.is_null();
    let done = migrated.first().ok_or("missing terminal audit")?;
    ensure_eq(&done["request_id"], "io-done", "terminal audit")?;
    ensure_eq(&done["actor_kind"], "legacy", "terminal actor")?;
    ensure_eq(&done["origin"], "pre_v3", "terminal origin")?;
    ensure_eq(&done["legacy_unattributed"], true, "terminal marker")?;
    let active = migrated.get(1).ok_or("missing active audit")?;
    ensure_eq(&active["request_id"], "io-active", "active audit")?;
    ensure_eq(
        &active["actor_kind"],
        if legacy { "legacy" } else { "caller" },
        "active actor",
    )?;
    ensure_eq(&active["legacy_unattributed"], legacy, "active marker")?;
    ensure_eq(&active["requester_id"], owner, "active requester")?;
    ensure_eq(&active["holder_id"], owner, "active holder")?;
    let promotions = migrated
        .iter()
        .filter(|row| {
            row["cause"] == "promotion"
                && row["from_state"] == "queued"
                && row["to_state"] == "leased"
        })
        .map(|row| text(row, "/request_id"))
        .collect::<TestResult<Vec<_>>>()?;
    ensure_eq(
        promotions,
        ["z-seq1", "a-seq2"],
        "equal-priority recovery order",
    )
}

fn check_grant(data: &Value, owner: &Value, fence: i64) -> TestResult {
    let request = &data["request"];
    let lease = &data["lease"];
    ensure_eq(&request["state"], "leased", "leased request")?;
    ensure_eq(&request["requester_id"], owner, "request owner")?;
    ensure_eq(
        &request["legacy_unattributed"],
        owner.is_null(),
        "request attribution",
    )?;
    ensure_eq(&lease["state"], "active", "active lease")?;
    ensure_eq(&lease["holder_id"], owner, "lease holder")?;
    ensure_eq(
        &lease["legacy_unattributed"],
        owner.is_null(),
        "lease attribution",
    )?;
    ensure_eq(&lease["resource_id"], "io-1", "same resource")?;
    ensure_eq(int(lease, "/fencing_token")?, fence, "lease fence")?;
    ensure_eq(
        int(data, "/resource/fencing_token")?,
        fence,
        "resource fence",
    )
}

fn legacy_migration_and_reopen(
    root: &Root,
    bin: &Path,
    admin: &str,
    case: &str,
    version: u32,
) -> TestResult {
    let state = root.join(case);
    seed_legacy_from_frozen_sql(&state, version)?;
    let verify_v4 = || -> TestResult {
        let db = Connection::open(state.join("leases.sqlite"))?;
        ensure_eq(schema::verify(&db, Uid::effective().as_raw())?, 4, case)
    };
    let legacy = version < 3;
    let owner = json!((!legacy).then_some("io-owner"));
    let run = |daemon: &Proc, words: &[&str]| -> TestResult<Value> {
        let response = must(
            cli_http(bin, root, &args(words), &daemon.url, admin)?,
            0,
            case,
        )?;
        Ok(response["data"].clone())
    };
    let snapshot = |daemon: &Proc| -> TestResult<[Value; 3]> {
        let status = |id: &str| run(daemon, &["lease", "status", "--request-id", id, "--json"]);
        Ok([
            status("io-done")?,
            status("io-active")?,
            status("io-waiter")?,
        ])
    };
    let history = |daemon: &Proc| -> TestResult<Vec<Value>> {
        let data = run(daemon, &["history", "--limit", "100", "--json"])?;
        let entries = array(&data, "/entries")?;
        ensure_audit_allowlist(entries)?;
        for (sequence, entry) in (40_i64..).zip(entries) {
            ensure_eq(
                int(entry, "/sequence")?,
                sequence,
                "continuous audit sequence",
            )?;
        }
        Ok(entries.clone())
    };
    let writer = Proc::spawn(
        bin,
        root,
        &format!("{case}-upgrade"),
        &state,
        &[],
        true,
        false,
    )?;
    let upgraded = snapshot(&writer)?;
    let migrated = history(&writer)?;
    writer.stop()?;
    verify_v4()?;
    check_migrated_audit(&migrated, &owner)?;

    // Reopen migrated state in a fresh daemon without re-bootstrapping admin and compare
    // complete public records before mutating any migrated leases.
    let reader = Proc::spawn(
        bin,
        root,
        &format!("{case}-reopen"),
        &state,
        &[],
        false,
        false,
    )?;
    let reopened = snapshot(&reader)?;
    ensure_eq(&reopened, &upgraded, "records across reopen")?;
    let [done, active, queued] = reopened;
    ensure_eq(&done["request"]["state"], "released", "terminal request")?;
    ensure_eq(
        &done["request"]["outcome_code"],
        "lease_released",
        "terminal outcome",
    )?;
    ensure_eq(&done["lease"]["state"], "released", "terminal lease")?;
    ensure_eq(
        &done["request"]["legacy_unattributed"],
        true,
        "terminal request marker",
    )?;
    ensure_eq(
        &done["lease"]["legacy_unattributed"],
        true,
        "terminal lease marker",
    )?;
    ensure_eq(
        int(&done, "/lease/ended_fencing_token")?,
        6,
        "terminal fence",
    )?;
    ensure_eq(&active["lease"]["id"], OLD_LEASE, "original lease")?;
    check_grant(&active, &owner, 7)?;
    let waiter = &queued["request"];
    ensure_eq(&waiter["state"], "queued", "queued state")?;
    ensure_eq(int(waiter, "/queue_sequence")?, 1, "waiter sequence")?;
    ensure_eq(&waiter["requester_id"], &owner, "queued owner")?;
    ensure_eq(&waiter["legacy_unattributed"], legacy, "queued attribution")?;

    let status = |id: &str| run(&reader, &["lease", "status", "--request-id", id, "--json"]);
    let release = |id: &str| run(&reader, &["lease", "release", "--id", id, "--json"]);
    release(OLD_LEASE)?;
    let promoted = status("io-waiter")?;
    check_grant(&promoted, &owner, 8)?;
    release(&text(&promoted, "/lease/id")?)?;
    let fresh = run(
        &reader,
        &[
            "lease",
            "request",
            "--tag",
            "io.pool",
            "--duration",
            "60s",
            "--no-wait",
            "--request-id",
            "io-fresh",
            "--json",
        ],
    )?;
    check_grant(&fresh, &json!(ADMIN), 9)?;
    ensure_eq(status("io-done")?, done, "immutable terminal result")?;
    let after = history(&reader)?;
    ensure(
        after.starts_with(&migrated),
        "reopened daemon preserved migrated audit",
    )?;
    let appended = &after[migrated.len()..];
    ensure(
        appended.iter().any(|row| {
            row["request_id"] == "io-waiter"
                && row["cause"] == "promotion"
                && row["to_state"] == "active"
                && row["legacy_unattributed"] == legacy
                && row["holder_id"] == owner
        }),
        "reopened promotion audit with inherited identity",
    )?;
    ensure(
        appended.iter().any(|row| {
            row["request_id"] == "io-fresh" && row["cause"] == "grant" && row["holder_id"] == ADMIN
        }),
        "reopened grant appended to audit",
    )?;
    reader.stop()?;
    verify_v4()
}

// C4-06 / HL-RUST-010: frozen canonical v1/v2/v3->v4 migration + fresh-daemon reopen,
// plus native-v4 clean-shutdown restart interop preserving queued promotion, fencing,
// RBAC, audit continuity, and immutable terminal replay without re-bootstrapping admin.
#[test]
fn c4_06_sqlite_v1_to_v4_migration_and_restart_interop() -> TestResult {
    let root = Root::new()?;
    let bin = rust_bin()?;
    let admin = hs256(ADMIN)?;
    let user = hs256(USER)?;

    for version in 1..=3 {
        let case = format!("frozen-v{version}");
        legacy_migration_and_reopen(&root, &bin, &admin, &case, version)
            .map_err(|err| format!("{case}: {err}"))?;
    }

    let state = root.join("native-v4-state");
    let writer = Proc::spawn(&bin, &root, "v4-writer", &state, &[], true, false)?;
    let tag = "io.pool";
    let (previous, active_lease, waiter_thread) =
        seed(&bin, &root, &writer.url, &admin, &user, tag)?;
    ensure_eq(previous, 3, "v4 restart: three seeded grants")?;
    let writer_history = must(
        cli_http(
            &bin,
            &root,
            &args(&["history", "--limit", "100", "--json"]),
            &writer.url,
            &admin,
        )?,
        0,
        "capture pre-shutdown v4 writer audit history",
    )?;
    let writer_audit = array(&writer_history, "/data/entries")?.clone();
    ensure_audit_allowlist(&writer_audit)?;
    ensure(!writer_audit.is_empty(), "pre-shutdown audit non-empty")?;
    for req_id in ["seed-1", "seed-2", "seed-active", "seed-waiter"] {
        ensure(
            writer_audit.iter().any(|e| e["request_id"] == req_id),
            format!("writer audit missing seeded request {req_id}"),
        )?;
    }
    writer.stop()?;
    let _ = waiter_thread.join();
    ensure(
        !state.join("leases.sqlite-journal").exists(),
        "v4 restart: clean shutdown left a hot journal",
    )?;

    // Fresh daemon reopens v4 files without re-bootstrapping admin.
    let reader = Proc::spawn(&bin, &root, "v4-reader", &state, &[], false, false)?;
    verify_reopened(
        &bin,
        &root,
        &reader.url,
        &admin,
        &user,
        tag,
        (previous, &active_lease, &writer_audit),
    )?;
    reader.stop()?;
    ensure_eq(
        curator_lease_server::schema::verify(
            &Connection::open(state.join("leases.sqlite"))?,
            Uid::effective().as_raw(),
        )?,
        4,
        "v4 restart: shared state remains schema v4",
    )
}

// ---------------------------------------------------------------------------
// Backwards-compatible binaries and environment precedence.
// ---------------------------------------------------------------------------

/// (name, binary, environment, expected exit code)
type EnvCase<'a> = (&'a str, &'a Path, Vec<(&'a str, String)>, i32);

fn env_cli(binary: &Path, root: &Root, env: &[(&str, &str)]) -> TestResult<Run> {
    let mut cmd = sanitized(binary, root);
    cmd.args(["service", "status", "--json"]);
    for (k, v) in env {
        cmd.env(k, v);
    }
    let output = cmd.output()?;
    Ok(Run {
        code: output.status.code().ok_or("signal")?,
        json: serde_json::from_slice(&output.stdout).unwrap_or(Value::Null),
        stdout: output.stdout,
    })
}

// C4-06 / HL-COMPAT: curator-lease, haligward-lease, archon-lease and swarma-lease run
// against the live Rust daemon and honour CURATOR_LEASE_* > HALIGWARD_LEASE_* >
// ARCHON_LEASE_* > SWARMA_LEASE_* for URL, token and serve-time bootstrap admin.
#[test]
fn c4_06_compat_binaries_and_env_precedence() -> TestResult {
    let root = Root::new()?;
    let dir = rust_bin_dir()?;
    let (rust, haligward, archon, swarma) = (
        dir.join("curator-lease"),
        dir.join("haligward-lease"),
        dir.join("archon-lease"),
        dir.join("swarma-lease"),
    );
    // archon-lease serves; bootstrap admin comes from env with CURATOR > HALIGWARD > ARCHON precedence.
    let daemon = Proc::spawn(
        &archon,
        &root,
        "compat",
        &root.join("compat-state"),
        &[
            ("CURATOR_LEASE_BOOTSTRAP_ADMIN", ADMIN),
            ("HALIGWARD_LEASE_BOOTSTRAP_ADMIN", "haligward-only-admin"),
            ("ARCHON_LEASE_BOOTSTRAP_ADMIN", "archon-only-admin"),
            ("SWARMA_LEASE_BOOTSTRAP_ADMIN", "swarma-only-admin"),
        ],
        false,
        false,
    )?;
    let url = daemon.url.clone();
    let dead = format!("http://127.0.0.1:{}", free_port()?);
    let admin = hs256(ADMIN)?;
    let grants = cli_http(
        &rust,
        &root,
        &args(&["rbac", "list", "--json"]),
        &url,
        &admin,
    )?;
    ensure_eq(grants.code, 0, "rbac list")?;
    let subjects: Vec<&str> = array(&grants.json, "/data/grants")?
        .iter()
        .filter_map(|g| g["subject"].as_str())
        .collect();
    ensure_eq(subjects, vec![ADMIN], "CURATOR bootstrap env wins")?;
    let cases: Vec<EnvCase> = vec![
        (
            "curator env",
            &rust,
            vec![
                ("CURATOR_LEASE_URL", url.clone()),
                ("CURATOR_LEASE_TOKEN", admin.clone()),
            ],
            0,
        ),
        (
            "haligward env",
            &haligward,
            vec![
                ("HALIGWARD_LEASE_URL", url.clone()),
                ("HALIGWARD_LEASE_TOKEN", admin.clone()),
            ],
            0,
        ),
        (
            "archon env",
            &archon,
            vec![
                ("ARCHON_LEASE_URL", url.clone()),
                ("ARCHON_LEASE_TOKEN", admin.clone()),
            ],
            0,
        ),
        (
            "swarma env",
            &swarma,
            vec![
                ("SWARMA_LEASE_URL", url.clone()),
                ("SWARMA_LEASE_TOKEN", admin.clone()),
            ],
            0,
        ),
        (
            "CURATOR token beats HALIGWARD",
            &haligward,
            vec![
                ("CURATOR_LEASE_URL", url.clone()),
                ("CURATOR_LEASE_TOKEN", "bogus".into()),
                ("HALIGWARD_LEASE_TOKEN", admin.clone()),
            ],
            6,
        ),
        (
            "HALIGWARD token beats ARCHON",
            &archon,
            vec![
                ("HALIGWARD_LEASE_URL", url.clone()),
                ("HALIGWARD_LEASE_TOKEN", "bogus".into()),
                ("ARCHON_LEASE_TOKEN", admin.clone()),
            ],
            6,
        ),
        (
            "blank CURATOR and HALIGWARD fall through to ARCHON",
            &swarma,
            vec![
                ("ARCHON_LEASE_URL", url.clone()),
                ("CURATOR_LEASE_TOKEN", "  ".into()),
                ("HALIGWARD_LEASE_TOKEN", "  ".into()),
                ("ARCHON_LEASE_TOKEN", admin.clone()),
                ("SWARMA_LEASE_TOKEN", "bogus".into()),
            ],
            0,
        ),
        (
            "ARCHON URL beats SWARMA",
            &swarma,
            vec![
                ("ARCHON_LEASE_URL", url.clone()),
                ("SWARMA_LEASE_URL", dead.clone()),
                ("SWARMA_LEASE_TOKEN", admin.clone()),
            ],
            0,
        ),
        (
            "CURATOR URL beats HALIGWARD",
            &rust,
            vec![
                ("CURATOR_LEASE_URL", dead.clone()),
                ("HALIGWARD_LEASE_URL", url.clone()),
                ("HALIGWARD_LEASE_TOKEN", admin.clone()),
            ],
            69,
        ),
        (
            "HALIGWARD URL beats ARCHON",
            &archon,
            vec![
                ("HALIGWARD_LEASE_URL", dead.clone()),
                ("ARCHON_LEASE_URL", url.clone()),
                ("ARCHON_LEASE_TOKEN", admin.clone()),
            ],
            69,
        ),
    ];
    for (name, binary, env, code) in cases {
        let env: Vec<(&str, &str)> = env.iter().map(|(k, v)| (*k, v.as_str())).collect();
        let run = env_cli(binary, &root, &env)?;
        ensure_eq(
            run.code,
            code,
            format!("{name}: {}", String::from_utf8_lossy(&run.stdout)),
        )?;
        if code == 0 {
            ensure_eq(&run.json["op"], &json!("service.status"), name)?;
            ok_state(&run.json, "ok")?;
        }
        ensure(
            !contains_bytes(&run.stdout, admin.as_bytes()),
            "token echoed",
        )?;
    }
    daemon.stop()?;
    Ok(())
}

// ---------------------------------------------------------------------------
// C1-08: Daemon child-process stdout/stderr & internal clock privacy test.
// ---------------------------------------------------------------------------

fn raw_unix_exchange(socket: &Path, line: &str) -> TestResult<(String, Value)> {
    let mut stream = UnixStream::connect(socket)?;
    stream.set_read_timeout(Some(Duration::from_secs(5)))?;
    stream.set_write_timeout(Some(Duration::from_secs(5)))?;
    stream.write_all(line.as_bytes())?;
    stream.write_all(b"\n")?;
    stream.flush()?;
    let mut reader = BufReader::new(stream);
    let mut reply = String::new();
    let n = reader.read_line(&mut reply)?;
    ensure(n > 0, "empty Unix socket reply")?;
    let parsed: Value = serde_json::from_str(&reply)?;
    Ok((reply, parsed))
}

fn assert_privacy_response_keys(value: &Value, has_request_id: bool) -> TestResult {
    let obj = value.as_object().ok_or("response must be JSON object")?;
    let mut expected: Vec<&str> = vec!["version", "type", "op", "state", "data"];
    if has_request_id {
        expected.push("request_id");
    }
    ensure_eq(obj.len(), expected.len(), format!("response keys: {obj:?}"))?;
    for key in expected {
        ensure(obj.contains_key(key), format!("missing response key {key}"))?;
    }
    Ok(())
}

fn assert_privacy_db_counts(db_path: &Path, want_audit: i64, want_requests: i64) -> TestResult {
    let db = Connection::open(db_path)?;
    let (audits, requests): (i64, i64) = db.query_row(
        "SELECT (SELECT COUNT(*) FROM audit), (SELECT COUNT(*) FROM requests)",
        [],
        |r| Ok((r.get(0)?, r.get(1)?)),
    )?;
    ensure_eq(audits, want_audit, "privacy db audit count")?;
    ensure_eq(requests, want_requests, "privacy db request count")
}

fn assert_markers_absent_from_db(db_path: &Path, markers: &[&str]) -> TestResult {
    let db = Connection::open(db_path)?;
    let checks = [
        "SELECT COUNT(*) FROM requests WHERE instr(request_id,?1)>0 OR instr(COALESCE(requester_id,''),?1)>0 OR instr(tag,?1)>0 OR instr(COALESCE(outcome_code,''),?1)>0",
        "SELECT COUNT(*) FROM leases WHERE instr(id,?1)>0 OR instr(request_id,?1)>0 OR instr(COALESCE(holder_id,''),?1)>0 OR instr(resource_id,?1)>0 OR instr(state,?1)>0",
        "SELECT COUNT(*) FROM resources WHERE instr(id,?1)>0 OR instr(tag,?1)>0 OR instr(state,?1)>0",
        "SELECT COUNT(*) FROM pools WHERE instr(tag,?1)>0 OR instr(mode,?1)>0",
        "SELECT COUNT(*) FROM audit WHERE instr(operation,?1)>0 OR instr(COALESCE(actor_component,''),?1)>0 OR instr(COALESCE(cause,''),?1)>0 OR instr(COALESCE(cause_ref_kind,''),?1)>0 OR instr(COALESCE(cause_ref_id,''),?1)>0 OR instr(COALESCE(origin,''),?1)>0 OR instr(COALESCE(request_id,''),?1)>0 OR instr(COALESCE(requester_id,''),?1)>0 OR instr(COALESCE(holder_id,''),?1)>0 OR instr(COALESCE(target_id,''),?1)>0 OR instr(result_code,?1)>0 OR instr(COALESCE(from_state,''),?1)>0 OR instr(COALESCE(to_state,''),?1)>0",
    ];
    for marker in markers {
        for sql in checks {
            let count: i64 = db.query_row(sql, [marker], |r| r.get(0))?;
            ensure_eq(
                count,
                0,
                format!("rejected marker {marker:?} persisted in {sql}"),
            )?;
        }
    }
    Ok(())
}

// C1-08: Real ephemeral `curator-lease serve` child process persists no rejected secret,
// command, or environment markers, never reflects them or its own real SQLite
// boot_session_id / monotonic timestamps into stdout, stderr, or wire responses, and
// exposes only allowlisted envelope and 17-field audit keys.
#[test]
fn c1_08_daemon_process_output_privacy() -> TestResult {
    let root = Root::new()?;
    let bin = rust_bin()?;
    let state = root.join("privacy-state");
    let daemon = Proc::spawn(&bin, &root, "privacy-proc", &state, &[], false, false)?;
    let socket = state.join("service.sock");
    let db_path = state.join("leases.sqlite");

    // Read the daemon's REAL internal boot_session_id from its private SQLite database.
    let actual_boot_id: String = Connection::open(&db_path)?.query_row(
        "SELECT boot_session_id FROM settings WHERE singleton_id = 1",
        [],
        |r| r.get(0),
    )?;
    ensure_eq(actual_boot_id.len(), 36, "real boot_session_id UUID")?;

    const SECRET_MARKER: &str = "private/rejected/value-marker";
    const COMMAND_MARKER: &str = "synthetic-command-secret-marker";
    const ENV_MARKER: &str = "synthetic-environment-secret-marker";
    let rejected_raw = format!(
        r#"{{"version":1,"type":"request","op":"lease.acquire","request_id":"privacy-rejection","data":{{"requester_id":"test-caller","tag":"{SECRET_MARKER}","duration_ns":1,"wait_mode":"no_wait","command":"{COMMAND_MARKER}","environment":{{"SYNTHETIC_TOKEN":"{ENV_MARKER}"}},"boot_session_id":"{actual_boot_id}","monotonic_ns":712345678901234567}}}}"#
    );
    let (rejected_str, rejected) = raw_unix_exchange(&socket, &rejected_raw)?;
    ensure_eq(&rejected["state"], &json!("error"), "rejected state")?;
    ensure_eq(
        &rejected["code"],
        &json!("invalid_request"),
        "rejected code",
    )?;
    ensure_eq(
        &rejected["request_id"],
        &json!("privacy-rejection"),
        "rejected request_id",
    )?;
    ensure(
        rejected["data"].as_object().is_some_and(|m| m.is_empty()),
        "rejected empty data",
    )?;
    assert_privacy_db_counts(&db_path, 0, 0)?;
    assert_markers_absent_from_db(&db_path, &[SECRET_MARKER, COMMAND_MARKER, ENV_MARKER])?;

    let (added_str, added) = raw_unix_exchange(
        &socket,
        r#"{"version":1,"type":"request","op":"resource.add","data":{"requester_id":"test-caller","tag":"qa.privacy","resource_id":"privacy-control","mode":"manual"}}"#,
    )?;
    ensure_eq(&added["state"], &json!("added"), "added state")?;
    ensure(added["code"].is_null(), "added no code")?;
    ensure_eq(
        added["data"].as_object().map(|m| m.len()),
        Some(2),
        "added data field count",
    )?;
    ensure(
        !added["data"]["pool"].is_null() && !added["data"]["resource"].is_null(),
        "added pool/resource fields",
    )?;
    assert_privacy_response_keys(&added, false)?;

    let (granted_str, granted) = raw_unix_exchange(
        &socket,
        r#"{"version":1,"type":"request","op":"lease.acquire","request_id":"privacy-control","data":{"requester_id":"test-caller","tag":"qa.privacy","duration_ns":1000000000,"wait_mode":"no_wait"}}"#,
    )?;
    ensure_eq(&granted["state"], &json!("granted"), "granted state")?;
    ensure_eq(
        &granted["request_id"],
        &json!("privacy-control"),
        "granted id",
    )?;
    ensure_eq(
        granted["data"].as_object().map(|m| m.len()),
        Some(3),
        "granted data field count",
    )?;
    ensure(
        !granted["data"]["request"].is_null()
            && !granted["data"]["lease"].is_null()
            && !granted["data"]["resource"].is_null(),
        "granted request/lease/resource fields",
    )?;
    assert_privacy_response_keys(&granted, true)?;

    let (history_str, history) = raw_unix_exchange(
        &socket,
        r#"{"version":1,"type":"request","op":"audit.list","data":{"limit":10}}"#,
    )?;
    ensure_eq(&history["state"], &json!("ok"), "history state")?;
    assert_privacy_response_keys(&history, false)?;
    let entries = array(&history, "/data/entries")?;
    ensure_eq(entries.len(), 4, "four transition audit rows")?;
    ensure_audit_allowlist(entries)?;

    // Read the daemon's REAL persisted monotonic timestamps for the granted lease.
    let (granted_mono, hard_end_mono): (i64, i64) = Connection::open(&db_path)?.query_row(
        "SELECT granted_monotonic_ns, hard_end_monotonic_ns FROM leases WHERE request_id = 'privacy-control'",
        [],
        |r| Ok((r.get(0)?, r.get(1)?)),
    )?;
    let granted_mono_str = granted_mono.to_string();
    let hard_end_mono_str = hard_end_mono.to_string();

    let (stdout, stderr) = daemon.stop()?;
    let mut process_output = Vec::with_capacity(stdout.len() + 1 + stderr.len());
    process_output.extend_from_slice(&stdout);
    process_output.push(b'\n');
    process_output.extend_from_slice(&stderr);
    let private_markers = [
        SECRET_MARKER,
        COMMAND_MARKER,
        ENV_MARKER,
        actual_boot_id.as_str(),
        granted_mono_str.as_str(),
        hard_end_mono_str.as_str(),
        "712345678901234567",
    ];
    for marker in private_markers {
        ensure(
            !contains_bytes(&process_output, marker.as_bytes()),
            format!("daemon process stdout/stderr leaked private marker {marker:?}"),
        )?;
        for (label, resp) in [
            ("rejected", &rejected_str),
            ("added", &added_str),
            ("granted", &granted_str),
            ("history", &history_str),
        ] {
            ensure(
                !resp.contains(marker),
                format!("{label} response leaked private marker {marker:?}"),
            )?;
        }
    }
    assert_privacy_db_counts(&db_path, 4, 1)
}
