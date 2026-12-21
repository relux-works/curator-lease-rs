#![cfg(not(miri))]
#![forbid(unsafe_code)]
mod common;
use common::{TestResult, args};
use curator_lease_cli::{
    cli::{build_request, run_rpc},
    transport::*,
};
use curator_lease_wire::{WireRequest, WireResponse};
use serde_json::{Value, json};
use std::{
    io::{BufRead, BufReader, Read, Write},
    net::TcpListener,
    os::unix::net::UnixListener,
    thread,
    time::Duration,
};
fn acquire() -> Result<WireRequest, String> {
    build_request(
        &args(&[
            "lease",
            "request",
            "--tag",
            "qa.pool",
            "--duration",
            "10s",
            "--wait",
            "--wait-timeout",
            "30s",
            "--requester-id",
            "test-caller",
            "--json",
        ]),
        false,
    )
    .map_err(|r| format!("{r:?}"))
}
#[test]
fn unix_interruption_retains_auto_key_and_disconnects_without_cancel() -> TestResult {
    let root = tempfile::Builder::new().prefix("hl-").tempdir_in("/tmp")?;
    std::fs::set_permissions(
        root.path(),
        std::os::unix::fs::PermissionsExt::from_mode(0o700),
    )?;
    let path = std::fs::canonicalize(root.path())?.join("s");
    let listener = UnixListener::bind(&path)?;
    std::fs::set_permissions(&path, std::os::unix::fs::PermissionsExt::from_mode(0o600))?;
    let cancel = Cancellation::new();
    let client_cancel = cancel.clone();
    let client = thread::spawn(move || {
        let mut out = Vec::new();
        let code = run_rpc(
            &args(&[
                "lease",
                "request",
                "--tag",
                "qa.pool",
                "--duration",
                "10s",
                "--wait",
                "--wait-timeout",
                "30s",
                "--requester-id",
                "test-caller",
                "--json",
            ]),
            &mut out,
            "",
            &client_cancel,
            &UnixClient::new(path),
        );
        (code, out)
    });
    let (mut stream, _) = listener.accept()?;
    stream.set_read_timeout(Some(Duration::from_secs(3)))?;
    let mut line = String::new();
    BufReader::new(stream.try_clone()?).read_line(&mut line)?;
    let sent: WireRequest = serde_json::from_str(&line)?;
    let key = sent.request_id.as_deref().ok_or("missing key")?;
    writeln!(
        stream,
        "{}",
        json!({"version":1,"type":"response","op":"lease.acquire","request_id":key,"state":"queued","data":{"request":{"request_id":key},"lease":null,"resource":null}})
    )?;
    cancel.cancel();
    let (code, out) = client.join().map_err(|_| "client failed")?;
    let r: WireResponse = serde_json::from_slice(&out)?;
    assert_eq!(code, 130);
    assert_eq!(r.code.as_deref(), Some("client_interrupted"));
    assert_eq!(r.request_id, sent.request_id);
    assert_eq!(key.len(), 32);
    assert_eq!(r.data.get("attempt_state"), Some(&json!("unknown")));
    assert!(!String::from_utf8_lossy(&out).contains("qa.pool"));
    let mut byte = [0];
    assert_eq!(stream.read(&mut byte)?, 0);
    Ok(())
}
#[test]
fn pre_cancelled_transports_never_send() -> TestResult {
    let request = acquire()?;
    let c = Cancellation::new();
    c.cancel();
    for client in [
        &UnixClient::new("/nonexistent/fixture.sock") as &dyn TransportClient,
        &HttpClient::new("http://127.0.0.1:1", ""),
    ] {
        let r = client.exchange(&request, &c);
        assert_eq!(r.code.as_deref(), Some("client_interrupted"));
        assert_eq!(r.data["attempt_state"], "not_sent");
        assert_eq!(r.request_id, request.request_id);
    }
    Ok(())
}
#[test]
fn unix_terminal_events_translate_to_wire_response() -> TestResult {
    for (name, state, code) in [
        ("lease.granted", "leased", None),
        ("lease.granted", "released", Some("lease_released")),
        ("lease.granted", "expired", Some("lease_expired")),
        ("lease.granted", "evicted", Some("lease_evicted")),
        ("request.timed_out", "timed_out", Some("request_timed_out")),
        ("request.cancelled", "cancelled", Some("request_cancelled")),
    ] {
        let root = tempfile::Builder::new().prefix("hl-").tempdir_in("/tmp")?;
        std::fs::set_permissions(
            root.path(),
            std::os::unix::fs::PermissionsExt::from_mode(0o700),
        )?;
        let path = std::fs::canonicalize(root.path())?.join("s");
        let listener = UnixListener::bind(&path)?;
        std::fs::set_permissions(&path, std::os::unix::fs::PermissionsExt::from_mode(0o600))?;
        let request = acquire()?;
        let client_request = request.clone();
        let worker = thread::spawn(move || {
            UnixClient::new(path).exchange(&client_request, &Cancellation::new())
        });
        let (mut stream, _) = listener.accept()?;
        let mut line = String::new();
        BufReader::new(stream.try_clone()?).read_line(&mut line)?;
        let id = request.request_id.as_deref().ok_or("missing key")?;
        writeln!(
            stream,
            "{}",
            json!({"version":1,"type":"response","op":"lease.acquire","request_id":id,"state":"queued","data":{}})
        )?;
        let data = if name == "lease.granted" {
            json!({"request":{"request_id":id,"state":state},"lease":{"request_id":id,"state":"active"},"resource":{"id":"qa-01"}})
        } else {
            json!({"request":{"request_id":id,"state":state},"lease":null,"resource":null})
        };
        writeln!(
            stream,
            "{}",
            json!({"version":1,"type":"event","name":name,"request_id":id,"sequence":1,"data":data})
        )?;
        let r = worker.join().map_err(|_| "client thread failed")?;
        assert_eq!(r.code.as_deref(), code);
        assert_eq!(r.state, if code.is_none() { "granted" } else { "error" });
        assert_eq!(json!(r.data), data);
    }
    Ok(())
}
#[test]
fn malformed_peer_frames_fail_closed() -> TestResult {
    let request = build_request(&args(&["service", "status", "--json"]), false)
        .map_err(|r| format!("{r:?}"))?;
    for raw in [
        r#"{"version":1,"type":"response","op":"service.status","state":"ok","data":{},"secret":"private"}"#,
        r#"{"version":1,"version":1,"type":"response","op":"service.status","state":"ok","data":{}}"#,
        r#"{"version":1,"type":"response","op":"service.status","state":"ok","data":{"count":1.5}}"#,
        r#"{"version":1,"type":"response","op":"service.status","state":"ok","data":{"count":1e1}}"#,
        r#"{"version":1,"type":"response","op":"wrong.operation","state":"ok","data":{}}"#,
        r#"{"version":1,"type":"response","op":"service.status","state":"ok","data":null}"#,
        r#"{"version":1,"type":"response","op":"service.status","state":"ok","data":{}} {}"#,
    ] {
        assert!(
            decode_response(raw.as_bytes(), &request, true).is_none(),
            "accepted {raw}"
        );
    }
    let protocol=br#"{"version":1,"type":"response","op":"protocol","state":"error","data":{},"code":"unauthenticated"}"#;
    assert!(decode_response(protocol, &request, true).is_some());
    assert!(decode_response(protocol, &request, false).is_none());
    assert!(decode_response(&vec![b' '; 65537], &request, true).is_none());
    Ok(())
}
#[test]
fn http_native_request_headers_and_json_contract() -> TestResult {
    let fixture = common::HttpFixture::new(|r| {
        let valid = r.method == "POST"
            && r.path == "/prefix/v1/rpc"
            && r.headers.get("authorization").map(String::as_str) == Some("Bearer test-bearer")
            && r.body.get("auth_token").is_none()
            && r.body["op"] == "lease.acquire";
        (
            200,
            json!({"version":1,"type":"response","op":"lease.acquire","request_id":r.body["request_id"],"state":if valid {"granted"} else {"bad_fixture_request"},"data":{"echo":r.body["data"]}}),
        )
    })?;
    let mut request = acquire()?;
    request.auth_token = Some("body-secret-must-not-appear".into());
    let result = HttpClient::new(&format!("{}/prefix", fixture.url), "test-bearer")
        .exchange(&request, &Cancellation::new());
    assert_eq!(result.state, "granted");
    assert_eq!(result.data["echo"], json!(request.data));
    fixture.finish()
}
#[test]
fn http_interruption_after_send_returns_unknown() -> TestResult {
    let listener = TcpListener::bind("127.0.0.1:0")?;
    let url = format!("http://{}", listener.local_addr()?);
    let request = acquire()?;
    let cancel = Cancellation::new();
    let client_cancel = cancel.clone();
    let worker =
        thread::spawn(move || HttpClient::new(&url, "").exchange(&request, &client_cancel));
    let (mut stream, _) = listener.accept()?;
    stream.set_read_timeout(Some(Duration::from_secs(3)))?;
    let mut reader = BufReader::new(stream.try_clone()?);
    let mut line = String::new();
    let mut len = 0;
    loop {
        line.clear();
        reader.read_line(&mut line)?;
        if line.trim().is_empty() {
            break;
        }
        if let Some(value) = line.to_lowercase().strip_prefix("content-length:") {
            len = value.trim().parse::<usize>()?;
        }
    }
    let mut body = vec![0; len];
    reader.read_exact(&mut body)?;
    let sent: Value = serde_json::from_slice(&body)?;
    cancel.cancel();
    let r = worker.join().map_err(|_| "client failed")?;
    assert_eq!(r.code.as_deref(), Some("client_interrupted"));
    assert_eq!(r.data["attempt_state"], "unknown");
    assert_eq!(json!(r.request_id), sent["request_id"]);
    let mut byte = [0];
    assert_eq!(stream.read(&mut byte)?, 0);
    Ok(())
}
#[test]
fn daemon_failure_preserves_only_known_request_keys() -> TestResult {
    let root = tempfile::Builder::new().prefix("hl-").tempdir_in("/tmp")?;
    std::fs::set_permissions(
        root.path(),
        std::os::unix::fs::PermissionsExt::from_mode(0o700),
    )?;
    let canonical = std::fs::canonicalize(root.path())?;
    for (flags, id) in [
        (&["--request-id", "known-key"][..], Some("known-key")),
        (&["--id", "00000000000000000000000000000001"][..], None),
    ] {
        let mut a = args(&["lease", "status", "--json"]);
        a.extend(args(flags));
        let req = build_request(&a, false).map_err(|r| format!("{r:?}"))?;
        let r = UnixClient::new(canonical.join("absent")).exchange(&req, &Cancellation::new());
        assert_eq!(r.code.as_deref(), Some("daemon_unavailable"));
        assert_eq!(r.request_id.as_deref(), id);
        assert!(r.data.is_empty());
    }
    Ok(())
}
#[test]
fn multi_segment_names_are_not_encoded_slashes() -> TestResult {
    let mut url = endpoint_url("https://example.test/base", "v1/identities")?;
    append_name(&mut url, "id/owner")?;
    assert_eq!(
        url.as_str(),
        "https://example.test/base/v1/identities/id/owner"
    );
    for name in [
        "id/../owner",
        "id/./owner",
        "id//owner",
        "id/owner?secret",
        "id/%2fowner",
        "id/owner#fragment",
    ] {
        assert!(append_name(&mut url, name).is_err());
    }
    Ok(())
}

#[test]
fn process_sigint_and_sigterm_emit_json_exit_130() -> TestResult {
    use std::process::{Command, Stdio};
    for signal in ["-INT", "-TERM"] {
        let listener = TcpListener::bind("127.0.0.1:0")?;
        let url = format!("http://{}", listener.local_addr()?);
        let child = Command::new(env!("CARGO_BIN_EXE_curator-lease"))
            .args([
                "lease",
                "request",
                "--url",
                &url,
                "--token",
                "fixture-token",
                "--tag",
                "qa.pool",
                "--duration",
                "10s",
                "--wait",
                "--wait-timeout",
                "30s",
                "--json",
            ])
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()?;
        let (mut stream, _) = listener.accept()?;
        let request = common::read_request(&mut stream)?;
        let status = Command::new("/bin/kill")
            .args([signal, &child.id().to_string()])
            .status()?;
        assert!(status.success());
        let output = child.wait_with_output()?;
        assert_eq!(output.status.code(), Some(130));
        assert!(output.stderr.is_empty());
        let r: Value = serde_json::from_slice(&output.stdout)?;
        assert_eq!(r["code"], "client_interrupted");
        assert_eq!(r["data"], json!({"attempt_state":"unknown"}));
        assert_eq!(r["request_id"], request.body["request_id"]);
        let mut byte = [0];
        assert_eq!(stream.read(&mut byte)?, 0);
    }
    Ok(())
}

#[test]
fn unix_client_fails_closed_before_connecting_or_sending_bearer() -> TestResult {
    use std::os::unix::fs::{PermissionsExt, symlink};

    let root = tempfile::Builder::new()
        .prefix("cl-uc-")
        .tempdir_in("/tmp")?;
    let base = std::fs::canonicalize(root.path())?;
    let real_parent = base.join("real-curator");
    let real_state = real_parent.join("lease");
    std::fs::create_dir_all(&real_state)?;
    std::fs::set_permissions(&real_parent, std::fs::Permissions::from_mode(0o700))?;
    std::fs::set_permissions(&real_state, std::fs::Permissions::from_mode(0o700))?;
    let real_sock = real_state.join("service.sock");
    let listener = UnixListener::bind(&real_sock)?;
    listener.set_nonblocking(true)?;
    std::fs::set_permissions(&real_sock, std::fs::Permissions::from_mode(0o600))?;

    let mut authed_req = build_request(&args(&["service", "status", "--json"]), true)
        .map_err(|r| format!("{r:?}"))?;
    authed_req.auth_token = Some("secret-bearer-must-never-leak".into());

    // 1. Symlinked .curator parent fails closed before connect.
    let sym_home = base.join("sym-home");
    std::fs::create_dir(&sym_home)?;
    symlink(&real_parent, sym_home.join(".curator"))?;
    let r = UnixClient::new(sym_home.join(".curator").join("lease").join("service.sock"))
        .exchange(&authed_req, &Cancellation::new());
    assert_eq!(r.code.as_deref(), Some("unsafe_state_path"));
    assert!(matches!(
        listener.accept(),
        Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock
    ));

    // 2. Symlinked socket leaf fails closed before connect.
    let leaf_dir = base.join("leaf-dir");
    std::fs::create_dir(&leaf_dir)?;
    std::fs::set_permissions(&leaf_dir, std::fs::Permissions::from_mode(0o700))?;
    let sym_sock = leaf_dir.join("service.sock");
    symlink(&real_sock, &sym_sock)?;
    let r = UnixClient::new(&sym_sock).exchange(&authed_req, &Cancellation::new());
    assert_eq!(r.code.as_deref(), Some("unsafe_state_path"));
    assert!(matches!(
        listener.accept(),
        Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock
    ));

    // 3. Group-writable existing .curator parent fails closed before connect.
    let bad_home = base.join("bad-home");
    let bad_curator = bad_home.join(".curator");
    let bad_state = bad_curator.join("lease");
    std::fs::create_dir_all(&bad_state)?;
    std::fs::set_permissions(&bad_curator, std::fs::Permissions::from_mode(0o775))?;
    std::fs::set_permissions(&bad_state, std::fs::Permissions::from_mode(0o700))?;
    let bad_sock = bad_state.join("service.sock");
    let bad_listener = UnixListener::bind(&bad_sock)?;
    bad_listener.set_nonblocking(true)?;
    std::fs::set_permissions(&bad_sock, std::fs::Permissions::from_mode(0o600))?;
    let r = UnixClient::new(&bad_sock).exchange(&authed_req, &Cancellation::new());
    assert_eq!(r.code.as_deref(), Some("permissions_invalid"));
    assert!(matches!(
        bad_listener.accept(),
        Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock
    ));

    // 4. Permissive socket mode 0644 fails closed before connect.
    std::fs::set_permissions(&bad_curator, std::fs::Permissions::from_mode(0o700))?;
    std::fs::set_permissions(&bad_sock, std::fs::Permissions::from_mode(0o644))?;
    let r = UnixClient::new(&bad_sock).exchange(&authed_req, &Cancellation::new());
    assert_eq!(r.code.as_deref(), Some("permissions_invalid"));
    assert!(matches!(
        bad_listener.accept(),
        Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock
    ));
    Ok(())
}
