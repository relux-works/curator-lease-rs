#![cfg(not(miri))]
#![forbid(unsafe_code)]
mod common;
use common::{TestResult, args};
use curator_lease_cli::{cli::*, hooks::*, launch_agent::*, transport::*};
use curator_lease_wire::{WireRequest, WireResponse, cli_exit_status_for_code, parse_cli_duration};
use serde_json::{Map, json};
use std::{cell::RefCell, process::Command};

fn request(words: &[&str], token: bool) -> Result<WireRequest, String> {
    build_request(&args(words), token).map_err(|e| format!("{e:?}"))
}
#[test]
fn exact_wire_error_and_no_private_reflection() -> TestResult {
    let mut out = Vec::new();
    let mut err = Vec::new();
    assert_eq!(
        run_at_url(
            &args(&[
                "lease",
                "request",
                "--tag",
                "private/rejected/value",
                "--duration",
                "10s",
                "--no-wait",
                "--json"
            ]),
            &mut out,
            &mut err,
            "http://127.0.0.1:1",
            "test-bearer"
        ),
        2
    );
    assert_eq!(
        String::from_utf8(out)?,
        "{\"version\":1,\"type\":\"response\",\"op\":\"lease.acquire\",\"state\":\"error\",\"data\":{},\"code\":\"invalid_tag\"}\n"
    );
    let err_str = String::from_utf8(err)?;
    assert!(err_str.contains("curator-lease: invalid_tag:"), "{err_str}");
    assert!(!err_str.contains("private/rejected/value"), "{err_str}");
    Ok(())
}
#[test]
fn ambiguous_and_known_request_keys_match_go() -> TestResult {
    let cases: [(&[&str], Option<&str>); 12] = [
        (&["--request-id", "syntax-key"], Some("syntax-key")),
        (
            &["--unknown=value", "--request-id=syntax-key", "--json"],
            Some("syntax-key"),
        ),
        (
            &["--request-id=syntax-key", "--unknown=value", "--json"],
            Some("syntax-key"),
        ),
        (
            &["--request-id", "syntax-key", "--unknown"],
            Some("syntax-key"),
        ),
        (
            &["--request-id", "syntax-key", "--json", "--json"],
            Some("syntax-key"),
        ),
        (&["--unknown", "--request-id", "syntax-key"], None),
        (
            &[
                "--request-id",
                "syntax-key",
                "--request-id",
                "other",
                "--json",
            ],
            None,
        ),
        (
            &[
                "--request-id",
                "syntax-key",
                "--unknown",
                "--request-id",
                "other",
            ],
            None,
        ),
        (&["--request-id", "bad key", "--unknown"], None),
        (&["--request-id", "--json"], None),
        (
            &["--request-id=syntax-key", "--json=true"],
            Some("syntax-key"),
        ),
        (
            &["--request-id=syntax-key", "positional", "--json"],
            Some("syntax-key"),
        ),
    ];
    for sub in ["request", "wait", "cancel", "status"] {
        for (flags, id) in cases {
            let mut a = args(&["lease", sub]);
            a.extend(args(flags));
            let response = build_request(&a, false)
                .err()
                .ok_or("malformed command accepted")?;
            assert_eq!(response.code.as_deref(), Some("invalid_request"), "{a:?}");
            assert_eq!(response.request_id.as_deref(), id, "{a:?}");
            assert!(response.data.is_empty());
        }
    }
    let e = build_request(
        &args(&[
            "lease",
            "status",
            "--request-id",
            "key",
            "--id",
            "00000000000000000000000000000001",
            "--unknown",
        ]),
        false,
    )
    .err()
    .ok_or("accepted")?;
    assert!(e.request_id.is_none());
    Ok(())
}
#[test]
fn every_resource_mutation_binds_requester_before_transport() -> TestResult {
    for words in [
        args(&[
            "resource", "add", "--tag", "qa.pool", "--id", "qa-01", "--mode", "manual",
        ]),
        args(&["resource", "disable", "--id", "qa-01"]),
        args(&["resource", "enable", "--id", "qa-01"]),
        args(&["resource", "recover", "--id", "qa-01", "--confirm-stopped"]),
    ] {
        for id in [None, Some(""), Some("bad\nvalue"), Some("--json")] {
            let mut a = words.clone();
            if let Some(id) = id {
                a.extend(args(&["--requester-id", id]));
            }
            a.push("--json".into());
            let e = build_request(&a, false)
                .err()
                .ok_or("invalid requester accepted")?;
            assert_eq!(e.code.as_deref(), Some("invalid_requester_id"));
        }
        let mut a = words.clone();
        a.extend(args(&["--requester-id=--json", "--json"]));
        let r = build_request(&a, false).map_err(|e| format!("{e:?}"))?;
        assert_eq!(r.data["requester_id"], "--json");
        let mut a = words;
        a.push("--json".into());
        assert!(build_request(&a, true).is_ok());
    }
    Ok(())
}
#[test]
fn acquisition_validation_order_and_auto_key() -> TestResult {
    let base = args(&[
        "lease",
        "request",
        "--tag",
        "qa.pool",
        "--duration",
        "10s",
        "--no-wait",
        "--json",
    ]);
    let mut a = base.clone();
    a.extend(args(&["--request-id", "caller-validation"]));
    let e = build_request(&a, false)
        .err()
        .ok_or("missing requester accepted")?;
    assert_eq!(e.code.as_deref(), Some("invalid_requester_id"));
    assert_eq!(e.request_id.as_deref(), Some("caller-validation"));
    let id = "λ".repeat(64);
    let mut a = base.clone();
    a.extend(["--requester-id".into(), id.clone()]);
    let one = build_request(&a, false).map_err(|e| format!("{e:?}"))?;
    let two = build_request(&a, false).map_err(|e| format!("{e:?}"))?;
    assert_eq!(one.data["requester_id"], id);
    let key = one.request_id.as_deref().ok_or("missing auto key")?;
    assert!(
        key.len() == 32
            && key
                .bytes()
                .all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c))
    );
    assert_ne!(one.request_id, two.request_id);
    for (flag, value, code) in [
        ("--tag", "Bad Tag", "invalid_tag"),
        ("--duration", "0s", "invalid_duration"),
    ] {
        let mut a = base.clone();
        let index = a.iter().position(|s| s == flag).ok_or("flag absent")?;
        a[index + 1] = value.into();
        a.extend(args(&["--request-id", "bad key"]));
        let e = build_request(&a, false).err().ok_or("accepted")?;
        assert_eq!(e.code.as_deref(), Some(code));
        assert!(e.request_id.is_none());
    }
    for (flags, code) in [
        (&["--wait", "--no-wait"][..], "invalid_wait_mode"),
        (&["--wait"][..], "invalid_wait_timeout"),
        (
            &["--no-wait", "--wait-timeout", "1s"][..],
            "invalid_wait_timeout",
        ),
    ] {
        let mut a = args(&[
            "lease",
            "request",
            "--tag",
            "qa.pool",
            "--duration",
            "10s",
            "--request-id",
            "safe",
            "--json",
        ]);
        a.extend(args(flags));
        let e = build_request(&a, true).err().ok_or("accepted")?;
        assert_eq!(e.code.as_deref(), Some(code));
        assert_eq!(e.request_id.as_deref(), Some("safe"));
    }
    Ok(())
}
#[test]
fn native_operations_have_exact_fields() -> TestResult {
    let r = request(
        &[
            "resource",
            "add",
            "--tag",
            "mac.jvm-build",
            "--id",
            "jvm-cli-01",
            "--mode",
            "manual",
            "--class",
            "jvm-build",
            "--requester-id",
            "opaque:manager",
            "--json",
        ],
        false,
    )?;
    assert_eq!(
        json!(r.data),
        json!({"tag":"mac.jvm-build","resource_id":"jvm-cli-01","mode":"manual","class":"jvm-build","requester_id":"opaque:manager"})
    );
    for sub in ["wait", "cancel"] {
        let r = request(&["lease", sub, "--request-id", "req-01", "--json"], false)?;
        assert_eq!(r.op, format!("lease.{sub}"));
        assert_eq!(r.request_id.as_deref(), Some("req-01"));
        assert!(r.data.is_empty());
    }
    let r = request(
        &["queue", "status", "--class", "jvm-build", "--json"],
        false,
    )?;
    assert_eq!(json!(r.data), json!({"class":"jvm-build"}));
    let r = request(&["history", "--json"], false)?;
    assert_eq!(r.op, "audit.list");
    assert_eq!(json!(r.data), json!({"limit":20}));
    let r = request(
        &[
            "history",
            "--limit",
            "1",
            "--before-sequence",
            "2",
            "--json",
        ],
        false,
    )?;
    assert_eq!(json!(r.data), json!({"limit":1,"before_sequence":2}));
    let r = request(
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
        true,
    )?;
    assert_eq!(
        json!(r.data),
        json!({"tag":"qa.pool","max_lease_ns":60000000000_i64,"max_total_lease_ns":240000000000_i64,"max_wait_ns":14400000000000_i64,"priority":2,"max_active":1})
    );
    let r = request(
        &[
            "rbac",
            "grant",
            "--subject",
            "role:operator",
            "--role",
            "consumer",
            "--scope",
            "prefix:qa",
            "--json",
        ],
        true,
    )?;
    assert_eq!(
        json!(r.data),
        json!({"subject":"role:operator","role":"consumer","scope":"prefix:qa"})
    );
    for sub in ["release", "renew", "evict"] {
        let mut a = args(&[
            "lease",
            sub,
            "--id",
            "00000000000000000000000000000001",
            "--json",
        ]);
        if sub == "renew" {
            a.extend(args(&["--duration", "2s"]));
        }
        let r = build_request(&a, true).map_err(|e| format!("{e:?}"))?;
        assert_eq!(r.data["lease_id"], "00000000000000000000000000000001");
    }
    assert_eq!(
        request(&["eviction", "list", "--json"], false)?.data["limit"],
        20
    );
    Ok(())
}
#[test]
fn malformed_selectors_and_limits_are_local() -> TestResult {
    for words in [
        &["queue", "status", "--json"][..],
        &["queue", "status", "--tag", "bad/tag", "--json"],
        &[
            "queue",
            "status",
            "--tag",
            "qa.first",
            "--tag",
            "qa.second",
            "--json",
        ],
        &["queue", "status", "--tag", "qa.valid"],
        &["queue", "status", "--class", "unknown", "--json"],
        &[
            "queue", "status", "--tag", "qa.pool", "--class", "go-test", "--json",
        ],
        &[
            "resource", "add", "--tag", "qa.pool", "--id", "qa-01", "--mode", "command", "--class",
            "go-test", "--json",
        ],
        &["history", "--limit", "101", "--json"],
        &["history", "--before-sequence", "0", "--json"],
        &["lease", "status", "--json"],
    ] {
        let e = build_request(&args(words), true)
            .err()
            .ok_or("invalid command accepted")?;
        assert_eq!(e.code.as_deref(), Some("invalid_request"));
    }
    Ok(())
}
#[test]
fn duration_grammar_and_refusal_exits() {
    for (input, want) in [
        ("1ns", 1),
        ("2us", 2000),
        ("3ms", 3_000_000),
        ("4s", 4_000_000_000),
        ("5m", 300_000_000_000),
        ("1h", 3_600_000_000_000),
    ] {
        assert_eq!(parse_cli_duration(input).ok(), Some(want));
    }
    for input in [
        "0s",
        "-1s",
        "+1s",
        "1.5s",
        " 1s",
        "1µs",
        "9223372036854775808ns",
    ] {
        assert!(parse_cli_duration(input).is_err());
    }
    for (code, want) in [
        ("", 0),
        ("invalid_json", 2),
        ("invalid_requester_id", 2),
        ("unknown_request", 3),
        ("lease_evicted", 4),
        ("request_timed_out", 4),
        ("request_id_conflict", 5),
        ("unauthenticated", 6),
        ("forbidden", 6),
        ("no_wait_busy", 75),
        ("daemon_unavailable", 69),
        ("socket_path_too_long", 69),
        ("client_interrupted", 130),
    ] {
        assert_eq!(cli_exit_status_for_code(code), want);
    }
}
#[test]
fn every_command_requires_json_and_rejects_duplicates() -> TestResult {
    for words in [
        &[
            "resource", "add", "--tag", "qa.pool", "--id", "qa-01", "--mode", "manual",
        ][..],
        &["resource", "enable", "--id", "qa-01"],
        &["resource", "disable", "--id", "qa-01"],
        &["resource", "recover", "--id", "qa-01", "--confirm-stopped"],
        &[
            "lease",
            "request",
            "--tag",
            "qa.pool",
            "--duration",
            "1s",
            "--no-wait",
        ],
        &["lease", "wait", "--request-id", "key"],
        &["lease", "cancel", "--request-id", "key"],
        &["lease", "status", "--request-id", "key"],
        &["pool", "configure", "--tag", "qa.pool"],
        &["eviction", "list"],
        &["rbac", "list"],
        &["service", "status"],
        &["queue", "status", "--tag", "qa.pool"],
        &["history", "--limit", "20"],
    ] {
        let e = build_request(&args(words), true)
            .err()
            .ok_or("missing json accepted")?;
        assert_eq!(e.code.as_deref(), Some("invalid_request"));
        let mut a = args(words);
        a.extend(args(&["--json", "--json"]));
        assert!(build_request(&a, true).is_err());
        let mut a = args(words);
        a.extend(args(&["--json", "--unknown=secret"]));
        assert!(build_request(&a, true).is_err());
    }
    Ok(())
}
struct Capture(RefCell<Vec<WireRequest>>);
impl TransportClient for Capture {
    fn exchange(&self, r: &WireRequest, _: &Cancellation) -> WireResponse {
        self.0.borrow_mut().push(r.clone());
        WireResponse::ok(&r.op, r.request_id.clone(), "ok", Map::new())
    }
}
#[test]
fn transport_port_receives_only_validated_requests() {
    let t = Capture(RefCell::new(vec![]));
    let mut out = Vec::new();
    assert_eq!(
        run_rpc(
            &args(&["service", "status", "--json"]),
            &mut out,
            "test-bearer",
            &Cancellation::new(),
            &t
        ),
        0
    );
    assert_eq!(t.0.borrow().len(), 1);
    assert_eq!(t.0.borrow()[0].auth_token.as_deref(), Some("test-bearer"));
    assert_eq!(
        run_rpc(
            &args(&["service", "status", "--oops"]),
            &mut out,
            "",
            &Cancellation::new(),
            &t
        ),
        2
    );
    assert_eq!(t.0.borrow().len(), 1);
}
#[test]
fn all_binaries_preserve_environment_precedence() -> TestResult {
    let fixture = common::HttpFixture::new(|r| {
        if r.headers.get("authorization").map(String::as_str) != Some("Bearer test-caller") {
            return (
                401,
                json!({"version":1,"type":"response","op":"protocol","state":"error","data":{},"code":"unauthenticated"}),
            );
        }
        (
            200,
            json!({"version":1,"type":"response","op":"service.status","state":"ok","data":{}}),
        )
    })?;
    for binary in [
        env!("CARGO_BIN_EXE_curator-lease"),
        env!("CARGO_BIN_EXE_haligward-lease"),
        env!("CARGO_BIN_EXE_archon-lease"),
        env!("CARGO_BIN_EXE_swarma-lease"),
    ] {
        for chosen in 0..4 {
            let mut command = Command::new(binary);
            command.args(["service", "status", "--json"]);
            for (i, prefix) in ["CURATOR", "HALIGWARD", "ARCHON", "SWARMA"]
                .iter()
                .enumerate()
            {
                command.env(
                    format!("{prefix}_LEASE_URL"),
                    if i == chosen {
                        fixture.url.as_str()
                    } else if i < chosen {
                        "  "
                    } else {
                        "http://127.0.0.1:1"
                    },
                );
                command.env(
                    format!("{prefix}_LEASE_TOKEN"),
                    if i == chosen {
                        " test-caller "
                    } else if i < chosen {
                        " "
                    } else {
                        "wrong-bearer"
                    },
                );
            }
            let output = command.output()?;
            assert!(
                output.status.success(),
                "{}",
                String::from_utf8_lossy(&output.stdout)
            );
            assert!(output.stderr.is_empty());
        }
    }
    fixture.finish()
}
#[test]
fn transport_flag_overrides_and_refusals() -> TestResult {
    let (a, url, token, _) = extract_transport_flags(
        &args(&[
            "service",
            "status",
            "--url",
            "https://flag.example",
            "--token=flag-token",
            "--json",
        ]),
        "https://env.example",
        "env-token",
    )?;
    assert_eq!(a, args(&["service", "status", "--json"]));
    assert_eq!(url, "https://flag.example");
    assert_eq!(token, "flag-token");
    for words in [
        &["--url", "one", "--url", "two"][..],
        &["--token="],
        &["--url"],
        &["--url", "--json"],
    ] {
        assert!(extract_transport_flags(&args(words), "", "").is_err());
    }
    Ok(())
}
#[test]
fn serve_and_token_hooks_parse_without_implementation_dependencies() -> TestResult {
    let config = parse_serve_config(&args(&[
        "--listen",
        "127.0.0.1:0",
        "--rbac-enforce",
        "--bootstrap-admin",
        "operator",
        "--bootstrap-admin",
        "second",
        "--callback",
        "notify=/bin/true",
        "--superadmin-ttl",
        "1m30s",
    ]))?;
    assert!(config.rbac_enforce);
    assert_eq!(config.all("bootstrap-admin"), args(&["operator", "second"]));
    assert_eq!(config.get("listen"), "127.0.0.1:0");
    for words in [
        &["--listen", "a", "--listen", "b"][..],
        &["--rbac-enforce=true"],
        &["--unknown", "x"],
        &["--superadmin-ttl", "1ms"],
        &[
            "--callback",
            "bad=/bin/true",
            "--callback",
            "bad=/bin/false",
        ],
        &["--callback", "name=relative"],
    ] {
        assert!(parse_serve_config(&args(words)).is_err());
    }
    let seen = RefCell::new(false);
    let handler = ServeHandler(
        |c: &ServeConfig, _: &Cancellation, _: &mut dyn std::io::Write| {
            assert_eq!(c.get("listen"), "127.0.0.1:0");
            *seen.borrow_mut() = true;
            0
        },
    );
    assert_eq!(
        run_with_hooks(
            &args(&["serve", "--listen", "127.0.0.1:0"]),
            &mut Vec::new(),
            &mut Vec::new(),
            "",
            "",
            &Cancellation::new(),
            &handler,
            &UnavailableHooks
        ),
        0
    );
    assert!(*seen.borrow());
    let c = parse_token_command(&args(&[
        "verify",
        "--token",
        "test-bearer",
        "--ed25519-pub",
        "first.pem",
        "--ed25519-pub",
        "second.pem",
        "--issuer",
        "first",
        "--issuer",
        "second",
        "--json",
    ]))
    .map_err(|r| format!("{r:?}"))?;
    assert_eq!(c.all("ed25519-pub").len(), 2);
    let c = parse_token_command(&args(&[
        "issue",
        "--sub",
        "operator",
        "--kind",
        "human",
        "--hmac-secret-file",
        "secret.file",
        "--json",
    ]))
    .map_err(|r| format!("{r:?}"))?;
    assert_eq!(c.operation, "token.issue");
    let e = parse_token_command(&args(&[
        "keygen",
        "--priv-out",
        "secret.file",
        "--pub-out",
        "public.file",
    ]))
    .err()
    .ok_or("accepted")?;
    assert_eq!(e.code.as_deref(), Some("invalid_request"));
    Ok(())
}
#[test]
fn go_config_duration_grammar() -> TestResult {
    for (s, n) in [
        ("1h30m", 5_400_000_000_000),
        ("1.5s", 1_500_000_000),
        (".5s", 500_000_000),
        ("1.s", 1_000_000_000),
        ("-1s", -1_000_000_000),
        ("0", 0),
        ("1µs", 1000),
    ] {
        assert_eq!(parse_go_duration(s)?, n);
    }
    for s in ["", "1", "1..5s", "1e3s", "1 s", "9223372036854775808ns"] {
        assert!(parse_go_duration(s).is_err());
    }
    Ok(())
}
#[test]
fn state_directory_migration_is_ordered() -> TestResult {
    let dir = tempfile::tempdir()?;
    let home = dir.path();
    assert_eq!(default_state_dir(home), home.join(".curator").join("lease"));
    for name in [".swarma-lease", ".archon-lease", ".haligward-lease"] {
        std::fs::create_dir(home.join(name))?;
        assert_eq!(default_state_dir(home), home.join(name));
    }
    std::fs::create_dir(home.join(".curator"))?;
    assert_eq!(default_state_dir(home), home.join(".haligward-lease"));
    std::fs::create_dir(home.join(".curator").join("lease"))?;
    assert_eq!(default_state_dir(home), home.join(".curator").join("lease"));
    Ok(())
}

#[test]
fn transport_prefix_preserves_nested_session_file() -> TestResult {
    for words in [
        &["auth", "status"][..],
        &["sso", "status"],
        &["service", "status"],
    ] {
        let mut a = args(&["--url", "https://example.test"]);
        a.extend(args(words));
        a.extend(args(&["--session-file", "fixture.json", "--json"]));
        let (remaining, _, _, session) = extract_transport_flags(&a, "", "")?;
        assert!(session.is_empty());
        assert!(
            remaining
                .windows(2)
                .any(|w| w == ["--session-file", "fixture.json"])
        );
    }
    Ok(())
}
#[test]
fn json_html_and_line_separator_escaping_matches_go() -> TestResult {
    let mut out = Vec::new();
    let data = json!({"value":"<&>\u{2028}\u{2029}"})
        .as_object()
        .cloned()
        .ok_or("object")?;
    assert_eq!(
        write_response(
            &mut out,
            &WireResponse::ok("service.status", None, "ok", data)
        ),
        0
    );
    assert!(String::from_utf8(out)?.contains(r#""value":"\u003c\u0026\u003e\u2028\u2029""#));
    Ok(())
}

#[test]
fn self_describing_help_exits_zero_without_transport() -> TestResult {
    // Bind a real non-blocking TCP listener so we directly observe 0 attempted I/O.
    let listener = std::net::TcpListener::bind("127.0.0.1:0")?;
    listener.set_nonblocking(true)?;
    let url = format!("http://{}", listener.local_addr()?);
    let url_args = ["--url", url.as_str(), "pool", "list", "--help"];

    for words in [&["--version"][..], &["-V"][..]] {
        let mut out = Vec::new();
        let mut err = Vec::new();
        let code = run_at_url(&args(words), &mut out, &mut err, &url, "");
        assert_eq!(code, 0, "expected exit 0 for {words:?}");
        assert_eq!(
            String::from_utf8(out)?,
            format!("curator-lease {}\n", env!("CARGO_PKG_VERSION"))
        );
        assert!(err.is_empty(), "unexpected stderr for {words:?}");
    }
    for (words, expected) in [
        (&[][..], "Usage:\n  curator-lease <command>"),
        (&["--help"][..], "Usage:\n  curator-lease <command>"),
        (&["-h"][..], "Usage:\n  curator-lease <command>"),
        (&["help"][..], "Usage:\n  curator-lease <command>"),
        (&["help", "--help"][..], "Usage:\n  curator-lease <command>"),
        (&["help", "pool"][..], "curator-lease pool <subcommand>"),
        (
            &["help", "pool", "list"][..],
            "curator-lease pool list [--json]",
        ),
        (&["pool", "--help"][..], "curator-lease pool <subcommand>"),
        (&["pool", "-h"][..], "curator-lease pool <subcommand>"),
        (
            &["pool", "list", "--help"][..],
            "curator-lease pool list [--json]",
        ),
        (
            &["help", "resource"][..],
            "curator-lease resource <subcommand>",
        ),
        (
            &["help", "resource", "list"][..],
            "curator-lease resource list [--tag <pool-tag>] [--json]",
        ),
        (
            &["resource", "--help"][..],
            "curator-lease resource <subcommand>",
        ),
        (
            &["resource", "list", "-h"][..],
            "curator-lease resource list [--tag <pool-tag>] [--json]",
        ),
        (
            &["resource", "recover", "--help"][..],
            "quarantined command-pool",
        ),
        (&["lease", "--help"][..], "curator-lease lease <subcommand>"),
        (
            &["lease", "request", "--help"][..],
            "curator-lease lease request",
        ),
        (&["lease", "evict", "--help"][..], "128 UTF-8 bytes"),
        (
            &["service", "--help"][..],
            "curator-lease service <subcommand>",
        ),
        (&["service", "install", "-h"][..], "--auth-provider <mode>"),
        (
            &["service", "uninstall", "-h"][..],
            "curator-lease service uninstall",
        ),
        (&["serve", "--help"][..], "(seallink|stub|dual)"),
        (&["token", "--help"][..], "curator-lease token <subcommand>"),
        (&["rbac", "grant", "-h"][..], "--requester-id <id>"),
        (&["auth", "--help"][..], "curator-lease auth <subcommand>"),
        (&["sso", "--help"][..], "curator-lease sso <subcommand>"),
        (
            &["sso", "invite", "list", "--help"][..],
            "curator-lease sso invite list",
        ),
        (&["sso", "invite", "revoke", "-h"][..], "--jti <jti>"),
        (
            &["launch-agent", "--help"][..],
            "curator-lease launch-agent",
        ),
        (&url_args[..], "curator-lease pool list [--json]"),
        (
            &["--session-file", "cache.json", "service", "status", "-h"][..],
            "curator-lease service status [--json] [--launchd]",
        ),
        (&["sso", "invite", "-h"][..], "invite_token"),
        (
            &["--session-file", "cache.json", "auth", "status", "-h"][..],
            "curator-lease auth <subcommand>",
        ),
        (
            &["--session-file", "cache.json", "sso", "status", "-h"][..],
            "curator-lease sso <subcommand>",
        ),
    ] {
        let mut out = Vec::new();
        let mut err = Vec::new();
        let code = run_at_url(&args(words), &mut out, &mut err, &url, "");
        assert_eq!(code, 0, "expected exit 0 for {words:?}");
        let stdout = String::from_utf8(out)?;
        assert!(
            stdout.contains(expected),
            "expected {expected:?} in stdout for {words:?}, got:\n{stdout}"
        );
        assert!(err.is_empty(), "unexpected stderr for {words:?}");
    }
    assert!(
        matches!(listener.accept(), Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock),
        "help commands must not attempt network I/O"
    );

    // Invalid flags, invalid explicit URLs, and unknown help topics preserve structured JSON refusal.
    let bad_session_dir = tempfile::tempdir()?;
    let bad_session = bad_session_dir.path().join("bad-session.json");
    std::fs::write(&bad_session, b"{corrupt")?;
    let bad_session_str = bad_session.to_str().ok_or("utf8 path")?;
    let bad_url_empty_cmd = ["--url", url.as_str(), "--session-file", bad_session_str];

    for words in [
        &["--bogus"][..],
        &["--version", "--bogus"][..],
        &["-V", "--bogus"][..],
        &["--help", "--bogus"][..],
        &["help", "nonexistent"][..],
        &["help", "pool", "nonexistent"][..],
        &["nonexistent", "--help"][..],
        &["pool", "nonexistent", "--help"][..],
        &["--url", "invalid", "pool", "list", "--help"][..],
        &["--url", url.as_str()][..],
        &bad_url_empty_cmd[..],
    ] {
        let mut out = Vec::new();
        let mut err = Vec::new();
        let code = run_at_url(&args(words), &mut out, &mut err, &url, "");
        assert_eq!(code, 2, "expected exit 2 for {words:?}");
        let parsed: serde_json::Value = serde_json::from_slice(&out)?;
        assert_eq!(parsed["state"], "error", "{words:?}");
        assert_eq!(parsed["code"], "invalid_request", "{words:?}");
        let err_str = String::from_utf8(err)?;
        assert!(
            err_str.contains("curator-lease: invalid_request:"),
            "expected stderr hint for {words:?}, got: {err_str:?}"
        );
        assert!(!err_str.contains("nonexistent"), "{err_str}");
    }

    // Mixed `--session-file` + subcommand-local `--url` with empty base URL must NOT be rejected
    // by the outer transport URL validator; `auth status` runs with its own URL and reports unauthenticated.
    let missing_cache = bad_session_dir.path().join("absent-session.json");
    let missing_cache_str = missing_cache.to_str().ok_or("utf8 path")?;
    let mut out = Vec::new();
    let mut err = Vec::new();
    let code = run_at_url(
        &args(&[
            "--session-file",
            missing_cache_str,
            "auth",
            "status",
            "--url",
            "https://lease.example",
        ]),
        &mut out,
        &mut err,
        "",
        "",
    );
    assert_eq!(code, 6);
    assert!(String::from_utf8(out)?.contains("not authenticated on https://lease.example"));
    assert!(err.is_empty());
    Ok(())
}

#[test]
fn pool_list_and_resource_list_human_and_json_contract() -> TestResult {
    struct StaticTransport(WireResponse);
    impl TransportClient for StaticTransport {
        fn exchange(&self, _: &WireRequest, _: &Cancellation) -> WireResponse {
            self.0.clone()
        }
    }

    // Request building: positive cases (with and without --json).
    let r = request(&["pool", "list"], false)?;
    assert_eq!(r.op, "pool.list");
    assert!(r.data.is_empty());
    let r = request(&["pool", "list", "--json"], false)?;
    assert_eq!(r.op, "pool.list");
    assert!(r.data.is_empty());
    let r = request(&["resource", "list"], false)?;
    assert_eq!(r.op, "resource.list");
    assert!(r.data.is_empty());
    let r = request(&["resource", "list", "--tag", "qa.pool"], false)?;
    assert_eq!(r.op, "resource.list");
    assert_eq!(r.data["tag"], "qa.pool");
    let r = request(&["resource", "list", "--tag", "qa.pool", "--json"], false)?;
    assert_eq!(r.op, "resource.list");
    assert_eq!(r.data["tag"], "qa.pool");

    // Request building: negative refusals.
    for (words, expected_code) in [
        (&["pool", "list", "--bogus"][..], "invalid_request"),
        (&["pool", "list", "--json=true"][..], "invalid_request"),
        (&["resource", "list", "--bogus"][..], "invalid_request"),
        (&["resource", "list", "--tag", "../bad"][..], "invalid_tag"),
        (&["resource", "list", "--tag", ""][..], "invalid_request"),
        (
            &["resource", "list", "--tag", "qa.a", "--tag", "qa.b"][..],
            "invalid_request",
        ),
    ] {
        let e = build_request(&args(words), false)
            .err()
            .ok_or("malformed list command accepted")?;
        assert_eq!(e.code.as_deref(), Some(expected_code), "{words:?}");
    }

    // Empty human output.
    let empty_pools = StaticTransport(WireResponse::ok(
        "pool.list",
        None,
        "ok",
        json!({"pools": []}).as_object().cloned().ok_or("obj")?,
    ));
    let mut out = Vec::new();
    assert_eq!(
        run_rpc(
            &args(&["pool", "list"]),
            &mut out,
            "",
            &Cancellation::new(),
            &empty_pools,
        ),
        0
    );
    assert_eq!(String::from_utf8(out)?, "No pools configured.\n");

    let empty_resources = StaticTransport(WireResponse::ok(
        "resource.list",
        None,
        "ok",
        json!({"resources": []}).as_object().cloned().ok_or("obj")?,
    ));
    let mut out = Vec::new();
    assert_eq!(
        run_rpc(
            &args(&["resource", "list"]),
            &mut out,
            "",
            &Cancellation::new(),
            &empty_resources,
        ),
        0
    );
    assert_eq!(String::from_utf8(out)?, "No resources found.\n");

    // Populated pool list (human table + JSON envelope).
    let pools_payload = json!({
        "pools": [
            {
                "tag": "qa.alpha",
                "mode": "manual",
                "max_active": 2,
                "max_lease_ns": 1_200_000_000_000_i64,
                "max_total_lease_ns": 4_800_000_000_000_i64,
                "max_wait_ns": 14_400_000_000_000_i64,
                "priority": 5,
                "active_count": 1,
                "available_count": 1,
                "queued_count": 2
            },
            {
                "tag": "qa.beta",
                "mode": "command",
                "max_active": null,
                "max_lease_ns": 60_000_000_000_i64,
                "max_total_lease_ns": 240_000_000_000_i64,
                "max_wait_ns": 90_000_000_000_i64,
                "priority": 0,
                "active_count": 0,
                "available_count": 1,
                "queued_count": 0
            }
        ]
    })
    .as_object()
    .cloned()
    .ok_or("obj")?;
    let pools_transport = StaticTransport(WireResponse::ok("pool.list", None, "ok", pools_payload));
    let mut human = Vec::new();
    assert_eq!(
        run_rpc(
            &args(&["pool", "list"]),
            &mut human,
            "",
            &Cancellation::new(),
            &pools_transport,
        ),
        0
    );
    let human_str = String::from_utf8(human)?;
    assert!(
        human_str.contains("TAG")
            && human_str.contains("MAX_ACTIVE")
            && human_str.contains("QUEUED")
    );
    assert!(
        human_str.contains("qa.alpha")
            && human_str.contains("20m")
            && human_str.contains("1h20m")
            && human_str.contains("4h")
    );
    assert!(
        human_str.contains("qa.beta")
            && human_str.contains("unlimited")
            && human_str.contains("1m30s")
    );

    let mut json_out = Vec::new();
    assert_eq!(
        run_rpc(
            &args(&["pool", "list", "--json"]),
            &mut json_out,
            "",
            &Cancellation::new(),
            &pools_transport,
        ),
        0
    );
    let parsed: serde_json::Value = serde_json::from_slice(&json_out)?;
    assert_eq!(parsed["op"], "pool.list");
    assert_eq!(parsed["state"], "ok");
    assert_eq!(parsed["data"]["pools"][0]["tag"], "qa.alpha");
    let beta_obj = parsed["data"]["pools"][1].as_object().ok_or("beta obj")?;
    assert_eq!(beta_obj.len(), 10);
    assert!(beta_obj.contains_key("max_active") && beta_obj["max_active"].is_null());

    // Independent ground-truth Unicode terminal display-width assertions (UAX #11).
    assert_eq!(curator_lease_cli::format::display_width("か\u{3099}"), 2);
    assert_eq!(curator_lease_cli::format::display_width("a\u{0301}"), 1);
    assert_eq!(curator_lease_cli::format::display_width("中"), 2);

    // Populated resource list (wide/combining Unicode display width + JSON envelope).
    let resources_payload = json!({
        "resources": [
            {
                "id": "res-01",
                "tag": "qa.alpha",
                "mode": "manual",
                "state": "leased",
                "fencing_token": 7,
                "active_lease": {
                    "lease_id": "00000000000000000000000000000001",
                    "holder_id": "か\u{3099}a\u{0301}",
                    "hard_end_at": "2026-12-20T03:00:00.000000000Z"
                }
            },
            {
                "id": "res-02",
                "tag": "qa.alpha",
                "mode": "manual",
                "state": "available",
                "fencing_token": 3,
                "active_lease": null
            }
        ]
    })
    .as_object()
    .cloned()
    .ok_or("obj")?;
    let res_transport = StaticTransport(WireResponse::ok(
        "resource.list",
        None,
        "ok",
        resources_payload,
    ));
    let mut human = Vec::new();
    assert_eq!(
        run_rpc(
            &args(&["resource", "list", "--tag", "qa.alpha"]),
            &mut human,
            "",
            &Cancellation::new(),
            &res_transport,
        ),
        0
    );
    let human_str = String::from_utf8(human)?;
    let lines: Vec<&str> = human_str.lines().collect();
    assert_eq!(lines.len(), 3, "unexpected table rows:\n{human_str}");
    assert!(human_str.contains("00000000000000000000000000000001"));
    assert!(human_str.contains("res-02"));
    // Holder `"か\u{3099}a\u{0301}"` has independently known terminal width 3 (2 + 1), while header
    // `"HOLDER"` has width 6 -> exactly 3 padding spaces + 2 separator spaces = 5 spaces before HARD_END_AT.
    assert!(
        lines[1].contains("か\u{3099}a\u{0301}     2026-12-20T03:00:00.000000000Z"),
        "misaligned wide+combining row:\n{}\n{}",
        lines[0],
        lines[1]
    );
    let sanitized = curator_lease_cli::format::sanitize_cell("alice\u{001b}[31m\n\r\u{2028}bob");
    assert!(!sanitized.contains('\x1b'));
    assert!(!sanitized.contains('\n'));
    assert!(!sanitized.contains('\r'));
    assert!(!sanitized.contains('\u{2028}'));

    let mut json_out = Vec::new();
    assert_eq!(
        run_rpc(
            &args(&["resource", "list", "--tag", "qa.alpha", "--json"]),
            &mut json_out,
            "",
            &Cancellation::new(),
            &res_transport,
        ),
        0
    );
    let parsed: serde_json::Value = serde_json::from_slice(&json_out)?;
    assert_eq!(parsed["op"], "resource.list");
    let res1_obj = parsed["data"]["resources"][1]
        .as_object()
        .ok_or("res1 obj")?;
    assert_eq!(res1_obj.len(), 6);
    assert!(res1_obj.contains_key("active_lease") && res1_obj["active_lease"].is_null());

    // Errors in human mode preserve structured JSON refusal and exact exit status.
    let err_transport = StaticTransport(WireResponse::err(
        "pool.list",
        None,
        "forbidden",
        Map::new(),
    ));
    let mut out = Vec::new();
    assert_eq!(
        run_rpc(
            &args(&["pool", "list"]),
            &mut out,
            "",
            &Cancellation::new(),
            &err_transport,
        ),
        6
    );
    let parsed: serde_json::Value = serde_json::from_slice(&out)?;
    assert_eq!(parsed["code"], "forbidden");

    // Malformed responses and envelopes MUST fail closed with storage_unavailable / exit 69.
    let malformed_cases: Vec<(&[&str], WireResponse)> = vec![
        (
            &["pool", "list"],
            WireResponse::ok("pool.list", None, "ok", Map::new()),
        ),
        (
            &["pool", "list"],
            WireResponse::ok(
                "pool.list",
                None,
                "ok",
                json!({"pools": [{"tag":"p","mode":"manual","max_lease_ns":1,"max_total_lease_ns":1,"max_wait_ns":1,"priority":0,"active_count":0,"available_count":0,"queued_count":0}]})
                    .as_object()
                    .cloned()
                    .ok_or("obj")?,
            ),
        ),
        (
            &["pool", "list", "--json"],
            WireResponse::ok(
                "pool.list",
                None,
                "ok",
                json!({"pools": [{"tag":"p","mode":"manual","max_active":null,"max_lease_ns":1,"max_total_lease_ns":1,"max_wait_ns":1,"priority":0,"active_count":0,"available_count":0,"queued_count":0,"extra":1}]})
                    .as_object()
                    .cloned()
                    .ok_or("obj")?,
            ),
        ),
        (
            &["resource", "list"],
            WireResponse::ok(
                "resource.list",
                None,
                "ok",
                json!({"resources": [{"id":"r1","tag":"p","mode":"manual","state":"leased","fencing_token":1,"active_lease":null}]})
                    .as_object()
                    .cloned()
                    .ok_or("obj")?,
            ),
        ),
        (
            &["pool", "list", "--json"],
            WireResponse {
                version: 1,
                msg_type: "response".into(),
                op: "pool.list".into(),
                request_id: None,
                state: "error".into(),
                data: Map::new(),
                code: None,
            },
        ),
        (
            &["pool", "list"],
            WireResponse::ok(
                "pool.list",
                None,
                "queued",
                json!({"pools": []}).as_object().cloned().ok_or("obj")?,
            ),
        ),
        // Manual resource in quarantined state violates SPEC-001 §3.1.
        (
            &["resource", "list"],
            WireResponse::ok(
                "resource.list",
                None,
                "ok",
                json!({"resources": [{"id":"r1","tag":"p","mode":"manual","state":"quarantined","fencing_token":1,"active_lease":null}]})
                    .as_object()
                    .cloned()
                    .ok_or("obj")?,
            ),
        ),
        // Leased resource with empty lease_id and invalid hard_end_at violates SPEC-001 §4.1.
        (
            &["resource", "list", "--json"],
            WireResponse::ok(
                "resource.list",
                None,
                "ok",
                json!({"resources": [{"id":"r1","tag":"p","mode":"manual","state":"leased","fencing_token":1,"active_lease":{"lease_id":"","holder_id":"alice","hard_end_at":"bad-ts"}}]})
                    .as_object()
                    .cloned()
                    .ok_or("obj")?,
            ),
        ),
        // Tag filter mismatch (`--tag pool-a` receiving `pool-b`) fails closed.
        (
            &["resource", "list", "--tag", "pool-a"],
            WireResponse::ok(
                "resource.list",
                None,
                "ok",
                json!({"resources": [{"id":"r1","tag":"pool-b","mode":"manual","state":"available","fencing_token":0,"active_lease":null}]})
                    .as_object()
                    .cloned()
                    .ok_or("obj")?,
            ),
        ),
        // Unsolicited request_id on list response fails closed.
        (
            &["pool", "list", "--json"],
            WireResponse::ok(
                "pool.list",
                Some("unsolicited".into()),
                "ok",
                json!({"pools": []}).as_object().cloned().ok_or("obj")?,
            ),
        ),
        // Consecutive separators in resource ID (`a--b`, `a__b`, `a.-b`) violate SPEC-001 §4.1.
        (
            &["resource", "list"],
            WireResponse::ok(
                "resource.list",
                None,
                "ok",
                json!({"resources": [{"id":"a--b","tag":"p","mode":"manual","state":"available","fencing_token":0,"active_lease":null}]})
                    .as_object()
                    .cloned()
                    .ok_or("obj")?,
            ),
        ),
        // Non-empty `data` on received list refusal violates SPEC-001 §4.5 (must NOT forward exit 6).
        (
            &["pool", "list", "--json"],
            WireResponse::err(
                "pool.list",
                None,
                "forbidden",
                json!({"pools": []}).as_object().cloned().ok_or("obj")?,
            ),
        ),
        // Malformed `frame_too_large` with non-empty `data` must fail closed without paginating.
        (
            &["pool", "list"],
            WireResponse::err(
                "pool.list",
                None,
                "frame_too_large",
                json!({"extra": 1}).as_object().cloned().ok_or("obj")?,
            ),
        ),
    ];
    for (cmd, bad_resp) in malformed_cases {
        let transport = StaticTransport(bad_resp);
        let mut out = Vec::new();
        assert_eq!(
            run_rpc(&args(cmd), &mut out, "", &Cancellation::new(), &transport),
            69,
            "expected fail-closed exit 69 for {cmd:?}"
        );
        let parsed: serde_json::Value = serde_json::from_slice(&out)?;
        assert_eq!(parsed["code"], "storage_unavailable", "{cmd:?}");
    }

    // Grammar check: consecutive separators rejected for both <=128 and legacy >128 resource IDs.
    for bad_id in ["a--b", "a__b", "a.-b", &format!("{}--b", "a".repeat(130))] {
        assert!(
            !curator_lease_wire::valid_resource_id_or_legacy(bad_id),
            "invalid resource ID accepted: {bad_id}"
        );
    }
    assert!(curator_lease_wire::valid_resource_id_or_legacy(
        &"r".repeat(140)
    ));

    // Real decoder + live HTTP/Unix transport consistency on malformed raw JSON list envelopes,
    // oversized/malformed/disconnect Unix frames, remote `client_interrupted` rejection,
    // malformed `frame_too_large` no-pagination exchange count, and page-2 cancellation `attempt_state`.
    let pool_req = request(&["pool", "list", "--json"], false)?;
    for bad_raw in [
        r#"{"version":1,"type":"response","op":"pool.list","state":"ok","code":null,"data":{"pools":[]}}"#,
        r#"{"version":1,"type":"response","op":"pool.list","request_id":"req-1","state":"ok","data":{"pools":[]}}"#,
        r#"{"version":1,"type":"response","op":"pool.list","state":"error","data":{}}"#,
        r#"{"version":1,"type":"response","op":"pool.list","state":"error","code":"forbidden","data":{"pools":[]}}"#,
        r#"{"version":1,"type":"response","op":"pool.list","state":"error","code":"client_interrupted","data":{}}"#,
    ] {
        assert!(
            decode_response(bad_raw.as_bytes(), &pool_req, true).is_none(),
            "http decode_response accepted malformed envelope: {bad_raw}"
        );
        assert!(
            decode_response(bad_raw.as_bytes(), &pool_req, false).is_none(),
            "unix decode_response accepted malformed envelope: {bad_raw}"
        );
        let payload = bad_raw.as_bytes().to_vec();
        let fixture = common::HttpFixture::raw(move |req| {
            if req.path == "/auth/me" {
                (404, b"{}".to_vec())
            } else {
                (200, payload.clone())
            }
        })?;
        let mut out = Vec::new();
        let mut err = Vec::new();
        assert_eq!(
            run_at_url(
                &args(&["pool", "list", "--json"]),
                &mut out,
                &mut err,
                &fixture.url,
                "test-bearer",
            ),
            69
        );
        let parsed: serde_json::Value = serde_json::from_slice(&out)?;
        assert_eq!(parsed["code"], "storage_unavailable");
        fixture.finish()?;
    }

    // Oversized 65,537-byte HTTP response on list operation maps to `storage_unavailable` / exit 69.
    let huge_body = vec![b' '; curator_lease_wire::MAX_FRAME_BYTES + 1];
    let huge_fixture = common::HttpFixture::raw(move |req| {
        if req.path == "/auth/me" {
            (404, b"{}".to_vec())
        } else {
            (200, huge_body.clone())
        }
    })?;
    let mut out = Vec::new();
    let mut err = Vec::new();
    assert_eq!(
        run_at_url(
            &args(&["pool", "list", "--json"]),
            &mut out,
            &mut err,
            &huge_fixture.url,
            "test-bearer",
        ),
        69
    );
    let parsed: serde_json::Value = serde_json::from_slice(&out)?;
    assert_eq!(parsed["code"], "storage_unavailable");
    huge_fixture.finish()?;

    // Legacy Go/pre-DIR-201 daemon `op:"protocol", code:"unknown_operation"` over BOTH HTTP and Unix
    // preserves exact `unknown_operation` refusal (exit 2) for transport parity (SPEC-001 HL-NET-003).
    let legacy_unknown =
        br#"{"version":1,"type":"response","op":"protocol","state":"error","data":{},"code":"unknown_operation"}"#;
    let decoded_unix = decode_response(legacy_unknown, &pool_req, false)
        .ok_or("unix decode_response rejected legacy unknown_operation")?;
    assert_eq!(decoded_unix.code.as_deref(), Some("unknown_operation"));
    let decoded_http = decode_response(legacy_unknown, &pool_req, true)
        .ok_or("http decode_response rejected legacy unknown_operation")?;
    assert_eq!(decoded_http.code.as_deref(), Some("unknown_operation"));
    let mut out = Vec::new();
    assert_eq!(
        run_rpc(
            &args(&["pool", "list"]),
            &mut out,
            "",
            &Cancellation::new(),
            &StaticTransport(decoded_unix),
        ),
        2
    );
    let parsed: serde_json::Value = serde_json::from_slice(&out)?;
    assert_eq!(parsed["code"], "unknown_operation");

    // Transparent cursor pagination fallback when unpaginated list returns `frame_too_large`.
    struct PagedResourceTransport {
        stalled: bool,
    }
    impl TransportClient for PagedResourceTransport {
        fn exchange(&self, req: &WireRequest, _: &Cancellation) -> WireResponse {
            if !req.data.contains_key("limit") {
                return WireResponse::err("resource.list", None, "frame_too_large", Map::new());
            }
            let after_id = req.data.get("after_id").and_then(|v| v.as_str());
            let (items, has_more) = match after_id {
                None => (
                    json!([{"id":"r001","tag":"p","mode":"manual","state":"available","fencing_token":0,"active_lease":null}]),
                    true,
                ),
                Some("r001") if self.stalled => (
                    json!([{"id":"r001","tag":"p","mode":"manual","state":"available","fencing_token":0,"active_lease":null}]),
                    true,
                ),
                Some("r001") => (
                    json!([{"id":"r002","tag":"p","mode":"manual","state":"available","fencing_token":0,"active_lease":null}]),
                    false,
                ),
                _ => (json!([]), false),
            };
            let data = json!({"resources": items, "has_more": has_more})
                .as_object()
                .cloned()
                .unwrap_or_default();
            WireResponse::ok("resource.list", None, "ok", data)
        }
    }
    let mut paged_out = Vec::new();
    assert_eq!(
        run_rpc(
            &args(&["resource", "list", "--tag", "p", "--json"]),
            &mut paged_out,
            "",
            &Cancellation::new(),
            &PagedResourceTransport { stalled: false },
        ),
        0
    );
    let paged: serde_json::Value = serde_json::from_slice(&paged_out)?;
    assert_eq!(paged["data"]["resources"].as_array().ok_or("arr")?.len(), 2);
    assert_eq!(paged["data"]["resources"][0]["id"], "r001");
    assert_eq!(paged["data"]["resources"][1]["id"], "r002");

    let mut stalled_out = Vec::new();
    assert_eq!(
        run_rpc(
            &args(&["resource", "list", "--tag", "p"]),
            &mut stalled_out,
            "",
            &Cancellation::new(),
            &PagedResourceTransport { stalled: true },
        ),
        69
    );
    let stalled_json: serde_json::Value = serde_json::from_slice(&stalled_out)?;
    assert_eq!(stalled_json["code"], "storage_unavailable");

    // Counting transport proves malformed `frame_too_large` makes strictly 1 exchange (no pagination)
    // and page-2 local interruption normalizes `attempt_state` to `"unknown"` (never `"not_sent"`).
    struct CountingTransport {
        calls: std::sync::atomic::AtomicUsize,
        mode: &'static str,
    }
    impl TransportClient for CountingTransport {
        fn exchange(&self, req: &WireRequest, _: &Cancellation) -> WireResponse {
            let n = self.calls.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            match (self.mode, n) {
                ("malformed_ftl", _) => WireResponse::err(
                    &req.op,
                    None,
                    "frame_too_large",
                    json!({"extra": 1}).as_object().cloned().unwrap_or_default(),
                ),
                ("interrupt_page2", 0) => {
                    WireResponse::err(&req.op, None, "frame_too_large", Map::new())
                }
                _ => interrupted(req, false),
            }
        }
    }
    let bad_ftl = CountingTransport {
        calls: std::sync::atomic::AtomicUsize::new(0),
        mode: "malformed_ftl",
    };
    let mut bad_ftl_out = Vec::new();
    assert_eq!(
        run_rpc(
            &args(&["pool", "list"]),
            &mut bad_ftl_out,
            "",
            &Cancellation::new(),
            &bad_ftl,
        ),
        69
    );
    assert_eq!(bad_ftl.calls.load(std::sync::atomic::Ordering::SeqCst), 1);

    let p2_int = CountingTransport {
        calls: std::sync::atomic::AtomicUsize::new(0),
        mode: "interrupt_page2",
    };
    let mut p2_out = Vec::new();
    assert_eq!(
        run_rpc(
            &args(&["pool", "list"]),
            &mut p2_out,
            "",
            &Cancellation::new(),
            &p2_int,
        ),
        130
    );
    let p2_json: serde_json::Value = serde_json::from_slice(&p2_out)?;
    assert_eq!(p2_json["code"], "client_interrupted");
    assert_eq!(p2_json["data"]["attempt_state"], "unknown");

    // Actual Unix socket exchanges: zero-byte EOF disconnect -> `result_unknown`;
    // malformed unterminated frame and oversized >64 KiB frame -> `storage_unavailable`.
    use std::io::{BufRead, Write};
    for (reply_bytes, expected_code) in [
        (Vec::<u8>::new(), "result_unknown"),
        (b"{not-terminated".to_vec(), "storage_unavailable"),
        (
            {
                let mut v = vec![b' '; curator_lease_wire::MAX_FRAME_BYTES + 1];
                v.push(b'\n');
                v
            },
            "storage_unavailable",
        ),
    ] {
        let sock_dir = tempfile::Builder::new()
            .prefix("hl-u-")
            .tempdir_in("/tmp")?;
        std::fs::set_permissions(
            sock_dir.path(),
            std::os::unix::fs::PermissionsExt::from_mode(0o700),
        )?;
        let sock_path = std::fs::canonicalize(sock_dir.path())?.join("s.sock");
        let listener = std::os::unix::net::UnixListener::bind(&sock_path)?;
        std::fs::set_permissions(
            &sock_path,
            std::os::unix::fs::PermissionsExt::from_mode(0o600),
        )?;
        let handle = std::thread::spawn(move || -> Result<(), String> {
            let (mut stream, _) = listener.accept().map_err(|e| e.to_string())?;
            let mut reader =
                std::io::BufReader::new(stream.try_clone().map_err(|e| e.to_string())?);
            let mut req_line = String::new();
            let _ = reader.read_line(&mut req_line);
            if !reply_bytes.is_empty() {
                let _ = stream.write_all(&reply_bytes);
                let _ = stream.flush();
            }
            Ok(())
        });
        let mut unix_out = Vec::new();
        assert_eq!(
            run_at_socket(
                &args(&["pool", "list", "--json"]),
                &mut unix_out,
                &sock_path,
                "",
                &Cancellation::new(),
            ),
            69
        );
        handle.join().map_err(|_| "unix thread panicked")??;
        let unix_json: serde_json::Value = serde_json::from_slice(&unix_out)?;
        assert_eq!(unix_json["code"], expected_code);
    }
    Ok(())
}

#[test]
fn lease_release_accepts_lease_id_alias_and_hints_on_positional_id() -> TestResult {
    let valid_id = "00000000000000000000000000000001";
    let other_id = "00000000000000000000000000000002";

    // --lease-id is accepted cleanly as an alias for --id.
    let req = request(
        &["lease", "release", "--lease-id", valid_id, "--json"],
        false,
    )?;
    assert_eq!(req.op, "lease.release");
    assert_eq!(req.data["lease_id"], valid_id);

    // Invalid --lease-id value still fails strictly with invalid_lease_id.
    let bad_val = build_request(
        &args(&["lease", "release", "--lease-id", "not-a-hex-id", "--json"]),
        false,
    )
    .err()
    .ok_or("bad lease-id accepted")?;
    assert_eq!(bad_val.code.as_deref(), Some("invalid_lease_id"));
    assert!(bad_val.data.is_empty());

    // Mutual exclusion: specifying both --id and --lease-id fails strictly with static usage hint.
    let both = build_request(
        &args(&[
            "lease",
            "release",
            "--id",
            valid_id,
            "--lease-id",
            other_id,
            "--json",
        ]),
        false,
    )
    .err()
    .ok_or("conflicting --id and --lease-id accepted")?;
    assert_eq!(both.code.as_deref(), Some("invalid_request"));
    assert_eq!(
        both.data.get("hint").and_then(serde_json::Value::as_str),
        Some("usage: curator-lease lease release --id <lease-id> --json")
    );

    // Duplicate --lease-id still fails strictly.
    let dup = build_request(
        &args(&[
            "lease",
            "release",
            "--lease-id",
            valid_id,
            "--lease-id",
            other_id,
            "--json",
        ]),
        false,
    )
    .err()
    .ok_or("duplicate --lease-id accepted")?;
    assert_eq!(dup.code.as_deref(), Some("invalid_request"));

    // Positional ID (with or without --json) fails exit 2 with static usage hint and zero reflection.
    for argv in [
        &["lease", "release", "secret-positional-id", "--json"][..],
        &["lease", "release", "secret-positional-id"][..],
        &["lease", "release", "--json", "secret-positional-id"][..],
    ] {
        let mut out = Vec::new();
        let mut err = Vec::new();
        let exit = run_at_url(&args(argv), &mut out, &mut err, "http://127.0.0.1:1", "");
        assert_eq!(exit, 2, "{argv:?}");
        let err_str = String::from_utf8(err)?;
        assert!(
            err_str.contains(
                "curator-lease: invalid_request: usage: curator-lease lease release --id <lease-id> --json"
            ),
            "{err_str}"
        );
        assert!(
            !err_str.contains("secret-positional-id"),
            "reflected input on stderr: {err_str}"
        );
        let raw = String::from_utf8(out)?;
        assert!(
            !raw.contains("secret-positional-id"),
            "reflected input: {raw}"
        );
        let parsed: serde_json::Value = serde_json::from_str(&raw)?;
        assert_eq!(parsed["op"], "lease.release");
        assert_eq!(parsed["code"], "invalid_request");
        assert_eq!(
            parsed["data"]["hint"],
            "usage: curator-lease lease release --id <lease-id> --json"
        );
    }

    // Unknown flag without positional ID preserves clean empty data and zero reflection.
    let mut out = Vec::new();
    let mut err = Vec::new();
    let exit = run_at_url(
        &args(&[
            "lease",
            "release",
            "--id",
            valid_id,
            "--unknown=secret-flag",
            "--json",
        ]),
        &mut out,
        &mut err,
        "http://127.0.0.1:1",
        "",
    );
    assert_eq!(exit, 2);
    let raw = String::from_utf8(out)?;
    assert!(!raw.contains("secret-flag"));
    let parsed: serde_json::Value = serde_json::from_str(&raw)?;
    assert_eq!(parsed["code"], "invalid_request");
    assert_eq!(parsed["data"], json!({}));

    // Help text documents --lease-id alias.
    let mut help_out = Vec::new();
    let mut help_err = Vec::new();
    assert_eq!(
        run_at_url(
            &args(&["lease", "release", "--help"]),
            &mut help_out,
            &mut help_err,
            "",
            ""
        ),
        0
    );
    let help = String::from_utf8(help_out)?;
    assert!(help.contains("--lease-id"));
    Ok(())
}

#[test]
fn exit_2_and_5_emit_dynamic_hints_and_help_recipe() -> TestResult {
    // 1. Canonical 2-line recipe in top-level --help and lease --help.
    for argv in [&["--help"][..], &["lease", "--help"][..]] {
        let mut out = Vec::new();
        let mut err = Vec::new();
        assert_eq!(run_at_url(&args(argv), &mut out, &mut err, "", ""), 0);
        assert!(err.is_empty());
        let text = String::from_utf8(out)?;
        assert!(text.contains("lease request --tag"), "{argv:?}:\n{text}");
        assert!(text.contains(".data.lease.id"), "{argv:?}:\n{text}");
        assert!(text.contains("lease release --id"), "{argv:?}:\n{text}");
    }

    // 2. Over-limit duration (15m pool, 45s pool, renew cap) emits exit 5, JSON hints, and stderr.
    for (max_dur, max_total, want_stderr_substr) in [
        (
            "15m",
            None,
            "curator-lease: duration_exceeds_max: duration exceeds pool max_duration (15m); retry with --duration <= 15m or renew/split the lease",
        ),
        (
            "45s",
            None,
            "curator-lease: duration_exceeds_max: duration exceeds pool max_duration (45s); retry with --duration <= 45s or renew/split the lease",
        ),
        (
            "15m",
            Some("45m"),
            "curator-lease: duration_exceeds_max: duration exceeds pool max_duration (15m) or max_total_duration (45m); retry with --duration <= 15m within 45m total",
        ),
    ] {
        let max_s = max_dur.to_owned();
        let max_tot = max_total.map(str::to_owned);
        let fixture = common::HttpFixture::new(move |r| {
            let mut data = json!({
                "request": null,
                "lease": null,
                "resource": null,
                "max_duration": max_s,
                "max_duration_ns": 900_000_000_000_i64,
                "hint": format!("duration exceeds pool max_duration ({max_s})")
            });
            if let Some(ref mt) = max_tot {
                data["max_total_duration"] = json!(mt);
                data["max_total_duration_ns"] = json!(2_700_000_000_000_i64);
            }
            let mut body = json!({
                "version": 1,
                "type": "response",
                "op": r.body["op"],
                "state": "error",
                "data": data,
                "code": "duration_exceeds_max"
            });
            if let Some(id) = r.body.get("request_id") {
                body["request_id"] = id.clone();
            }
            (409, body)
        })?;
        let mut out = Vec::new();
        let mut err = Vec::new();
        let argv = if max_total.is_some() {
            args(&[
                "lease",
                "renew",
                "--id",
                "00000000000000000000000000000001",
                "--duration",
                "20m",
                "--json",
            ])
        } else {
            args(&[
                "lease",
                "request",
                "--tag",
                "build-host.rust-test",
                "--duration",
                "20m",
                "--wait",
                "--wait-timeout",
                "30m",
                "--requester-id",
                "tester",
                "--json",
            ])
        };
        let exit = run_at_url(&argv, &mut out, &mut err, &fixture.url, "");
        fixture.finish()?;
        assert_eq!(exit, 5);
        let parsed: serde_json::Value = serde_json::from_slice(&out)?;
        assert_eq!(parsed["code"], "duration_exceeds_max");
        assert_eq!(parsed["data"]["max_duration"], max_dur);
        let err_str = String::from_utf8(err)?;
        assert!(err_str.contains(want_stderr_substr), "{err_str}");
    }

    // 3. Hostile remote server injecting ESC/newline in max_duration falls back safely with zero injection.
    let hostile = common::HttpFixture::new(|r| {
        let mut body = json!({
            "version": 1,
            "type": "response",
            "op": r.body["op"],
            "state": "error",
            "data": {"max_duration": "\u{001b}[31mPWN\n"},
            "code": "duration_exceeds_max"
        });
        if let Some(id) = r.body.get("request_id") {
            body["request_id"] = id.clone();
        }
        (409, body)
    })?;
    let mut out = Vec::new();
    let mut err = Vec::new();
    let exit = run_at_url(
        &args(&[
            "lease",
            "request",
            "--tag",
            "qa.pool",
            "--duration",
            "20m",
            "--no-wait",
            "--requester-id",
            "tester",
            "--json",
        ]),
        &mut out,
        &mut err,
        &hostile.url,
        "",
    );
    hostile.finish()?;
    assert_eq!(exit, 5);
    let err_str = String::from_utf8(err)?;
    assert!(!err_str.contains('\u{001b}') && !err_str.contains("PWN"));
    assert!(err_str.contains("curator-lease pool list"), "{err_str}");

    // 4. Missing --json (human attempt) & deferred `run` subcommand exit 2 with concise stderr hints.
    for (argv, want_stderr) in [
        (
            &[
                "lease",
                "request",
                "--tag",
                "qa.pool",
                "--duration",
                "20m",
                "--wait",
                "--wait-timeout",
                "30m",
                "--requester-id",
                "tester",
            ][..],
            "curator-lease: invalid_request: usage: curator-lease lease request",
        ),
        (
            &["run", "--tag", "qa.pool", "--", "true"][..],
            "curator-lease: invalid_request: unknown command or invalid flags; use canonical subcommands such as 'lease request', 'resource list', or 'lease status' (run 'curator-lease --help')",
        ),
    ] {
        let mut out = Vec::new();
        let mut err = Vec::new();
        let exit = run_at_url(&args(argv), &mut out, &mut err, "http://127.0.0.1:1", "");
        assert_eq!(exit, 2, "{argv:?}");
        let err_str = String::from_utf8(err)?;
        assert!(err_str.contains(want_stderr), "{argv:?}: {err_str}");
    }

    // 5. Successful grant preserves .data.lease.id verbatim and writes ZERO bytes to stderr.
    let ok_fixture = common::HttpFixture::new(|r| {
        let mut body = json!({
            "version": 1,
            "type": "response",
            "op": r.body["op"],
            "state": "granted",
            "data": {
                "lease": {"id": "000000000000000000000000000000aa"},
                "request": null,
                "resource": null
            }
        });
        if let Some(id) = r.body.get("request_id") {
            body["request_id"] = id.clone();
        }
        (200, body)
    })?;
    let mut out = Vec::new();
    let mut err = Vec::new();
    let exit = run_at_url(
        &args(&[
            "lease",
            "request",
            "--tag",
            "qa.pool",
            "--duration",
            "15m",
            "--no-wait",
            "--requester-id",
            "tester",
            "--json",
        ]),
        &mut out,
        &mut err,
        &ok_fixture.url,
        "",
    );
    ok_fixture.finish()?;
    assert_eq!(exit, 0);
    assert!(err.is_empty(), "success must emit zero stderr");
    let parsed: serde_json::Value = serde_json::from_slice(&out)?;
    assert_eq!(
        parsed["data"]["lease"]["id"],
        "000000000000000000000000000000aa"
    );
    Ok(())
}

#[test]
fn sharpened_cli_and_adapter_required_stderr_diagnostics() -> TestResult {
    // 1. Unknown top-level / subcommand invocations exit 2 with canonical stdout JSON
    //    (empty `data: {}`, zero reflection) and sharpened stderr naming canonical commands.
    for argv in [
        &["acquire"][..],
        &["lease", "list", "--json"][..],
        &["run", "--tag", "secret-pool", "--", "true"][..],
    ] {
        let mut out = Vec::new();
        let mut err = Vec::new();
        let exit = run_at_url(&args(argv), &mut out, &mut err, "http://127.0.0.1:1", "");
        assert_eq!(exit, 2, "{argv:?}");
        let out_str = String::from_utf8(out)?;
        assert_eq!(
            out_str,
            "{\"version\":1,\"type\":\"response\",\"op\":\"cli\",\"state\":\"error\",\"data\":{},\"code\":\"invalid_request\"}\n",
            "{argv:?}"
        );
        let err_str = String::from_utf8(err)?;
        assert_eq!(
            err_str,
            "curator-lease: invalid_request: unknown command or invalid flags; use canonical subcommands such as 'lease request', 'resource list', or 'lease status' (run 'curator-lease --help')\n",
            "{argv:?}"
        );
        assert!(!out_str.contains("secret-pool") && !err_str.contains("secret-pool"));
    }

    // 2. `lease release` remains `lease_id`-only: passing `--requester-id` fails exit 2
    //    with empty JSON `data: {}`, zero input reflection, and `LEASE_RELEASE_HINT` on stderr.
    {
        let mut out = Vec::new();
        let mut err = Vec::new();
        let exit = run_at_url(
            &args(&[
                "lease",
                "release",
                "--id",
                "00000000000000000000000000000000",
                "--requester-id",
                "secret-caller",
                "--json",
            ]),
            &mut out,
            &mut err,
            "http://127.0.0.1:1",
            "",
        );
        assert_eq!(exit, 2);
        let out_str = String::from_utf8(out)?;
        assert_eq!(
            out_str,
            "{\"version\":1,\"type\":\"response\",\"op\":\"lease.release\",\"state\":\"error\",\"data\":{},\"code\":\"invalid_request\"}\n"
        );
        let err_str = String::from_utf8(err)?;
        assert_eq!(
            err_str,
            "curator-lease: invalid_request: usage: curator-lease lease release --id <lease-id> --json\n"
        );
        assert!(!out_str.contains("secret-caller") && !err_str.contains("secret-caller"));
    }

    // 3. `adapter_required` refusal exits 5, preserves canonical stdout envelope, and emits
    //    sharpened stderr guiding operators to configured manual pools.
    {
        let fixture = common::HttpFixture::new(|r| {
            let body = json!({
                "version": 1,
                "type": "response",
                "op": r.body["op"],
                "request_id": r.body["request_id"],
                "state": "error",
                "data": {"request": {"request_id": "req-cmd-01", "state": "refused", "outcome_code": "adapter_required"}, "lease": null, "resource": null},
                "code": "adapter_required"
            });
            (409, body)
        })?;
        let mut out = Vec::new();
        let mut err = Vec::new();
        let exit = run_at_url(
            &args(&[
                "lease",
                "request",
                "--tag",
                "mac.go-test",
                "--duration",
                "5m",
                "--no-wait",
                "--request-id",
                "req-cmd-01",
                "--requester-id",
                "tester",
                "--json",
            ]),
            &mut out,
            &mut err,
            &fixture.url,
            "",
        );
        fixture.finish()?;
        assert_eq!(exit, 5);
        let out_str = String::from_utf8(out)?;
        assert_eq!(
            out_str,
            "{\"version\":1,\"type\":\"response\",\"op\":\"lease.acquire\",\"request_id\":\"req-cmd-01\",\"state\":\"error\",\"data\":{\"lease\":null,\"request\":{\"outcome_code\":\"adapter_required\",\"request_id\":\"req-cmd-01\",\"state\":\"refused\"},\"resource\":null},\"code\":\"adapter_required\"}\n"
        );
        let parsed: serde_json::Value = serde_json::from_str(&out_str)?;
        assert_eq!(
            parsed,
            json!({
                "version": 1,
                "type": "response",
                "op": "lease.acquire",
                "request_id": "req-cmd-01",
                "state": "error",
                "data": {
                    "request": {
                        "request_id": "req-cmd-01",
                        "state": "refused",
                        "outcome_code": "adapter_required"
                    },
                    "lease": null,
                    "resource": null
                },
                "code": "adapter_required"
            })
        );
        assert_eq!(
            String::from_utf8(err)?,
            "curator-lease: adapter_required: command-mode acquisition is unavailable; choose a configured manual pool ('curator-lease pool list')\n"
        );
    }

    // 4. `request_timed_out` preserves exit 4 with canonical stdout and empty stderr.
    {
        let fixture = common::HttpFixture::new(|r| {
            let body = json!({
                "version": 1,
                "type": "response",
                "op": r.body["op"],
                "request_id": r.body["request_id"],
                "state": "error",
                "data": {"request": {"request_id": "req-to-01", "state": "timed_out", "outcome_code": "request_timed_out"}, "lease": null, "resource": null},
                "code": "request_timed_out"
            });
            (409, body)
        })?;
        let mut out = Vec::new();
        let mut err = Vec::new();
        let exit = run_at_url(
            &args(&["lease", "wait", "--request-id", "req-to-01", "--json"]),
            &mut out,
            &mut err,
            &fixture.url,
            "",
        );
        fixture.finish()?;
        assert_eq!(exit, 4);
        assert!(err.is_empty());
        let out_str = String::from_utf8(out)?;
        assert_eq!(
            out_str,
            "{\"version\":1,\"type\":\"response\",\"op\":\"lease.wait\",\"request_id\":\"req-to-01\",\"state\":\"error\",\"data\":{\"lease\":null,\"request\":{\"outcome_code\":\"request_timed_out\",\"request_id\":\"req-to-01\",\"state\":\"timed_out\"},\"resource\":null},\"code\":\"request_timed_out\"}\n"
        );
        let parsed: serde_json::Value = serde_json::from_str(&out_str)?;
        assert_eq!(
            parsed,
            json!({
                "version": 1,
                "type": "response",
                "op": "lease.wait",
                "request_id": "req-to-01",
                "state": "error",
                "data": {
                    "request": {
                        "request_id": "req-to-01",
                        "state": "timed_out",
                        "outcome_code": "request_timed_out"
                    },
                    "lease": null,
                    "resource": null
                },
                "code": "request_timed_out"
            })
        );
    }
    Ok(())
}

#[test]
fn cli_19_ops_flag_wire_and_refusal_matrix() -> TestResult {
    let fixture = common::HttpFixture::new(|r| {
        let mut value = json!({
            "version": 1,
            "type": "response",
            "op": r.body["op"],
            "state": "ok",
            "data": r.body["data"]
        });
        if let Some(id) = r
            .body
            .get("request_id")
            .or_else(|| r.body["data"].get("request_id"))
        {
            value["request_id"] = id.clone();
        }
        (200, value)
    })?;
    let cases: [(&str, Vec<String>); 19] = [
        (
            "resource.add",
            args(&[
                "resource",
                "add",
                "--tag",
                "qa.pool",
                "--id",
                "qa-01",
                "--mode",
                "manual",
                "--requester-id",
                "opaque caller:<&> λ",
                "--json",
            ]),
        ),
        (
            "resource.disable",
            args(&["resource", "disable", "--id", "qa-01", "--json"]),
        ),
        (
            "resource.enable",
            args(&["resource", "enable", "--id", "qa-01", "--json"]),
        ),
        (
            "resource.recover",
            args(&[
                "resource",
                "recover",
                "--id",
                "qa-01",
                "--confirm-stopped",
                "--json",
            ]),
        ),
        (
            "lease.acquire",
            args(&[
                "lease",
                "request",
                "--tag",
                "qa.pool",
                "--duration",
                "30s",
                "--wait",
                "--wait-timeout",
                "1m",
                "--request-id",
                "matrix-req",
                "--json",
            ]),
        ),
        (
            "lease.wait",
            args(&["lease", "wait", "--request-id", "matrix-req", "--json"]),
        ),
        (
            "lease.cancel",
            args(&["lease", "cancel", "--request-id", "matrix-req", "--json"]),
        ),
        (
            "lease.status",
            args(&["lease", "status", "--request-id", "matrix-req", "--json"]),
        ),
        (
            "lease.release",
            args(&[
                "lease",
                "release",
                "--id",
                "00000000000000000000000000000001",
                "--json",
            ]),
        ),
        (
            "lease.renew",
            args(&[
                "lease",
                "renew",
                "--id",
                "00000000000000000000000000000001",
                "--duration",
                "1s",
                "--json",
            ]),
        ),
        (
            "lease.evict",
            args(&[
                "lease",
                "evict",
                "--id",
                "00000000000000000000000000000001",
                "--reason",
                "preempt",
                "--json",
            ]),
        ),
        (
            "pool.configure",
            args(&[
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
            ]),
        ),
        (
            "eviction.list",
            args(&["eviction", "list", "--limit", "20", "--json"]),
        ),
        (
            "rbac.grant",
            args(&[
                "rbac",
                "grant",
                "--subject",
                "matrix-user",
                "--role",
                "consumer",
                "--scope",
                "tag:qa.pool",
                "--json",
            ]),
        ),
        (
            "rbac.revoke",
            args(&[
                "rbac",
                "revoke",
                "--subject",
                "matrix-user",
                "--role",
                "consumer",
                "--scope",
                "tag:qa.pool",
                "--json",
            ]),
        ),
        ("rbac.list", args(&["rbac", "list", "--json"])),
        ("service.status", args(&["service", "status", "--json"])),
        (
            "queue.status",
            args(&["queue", "status", "--tag", "qa.pool", "--json"]),
        ),
        ("audit.list", args(&["history", "--limit", "20", "--json"])),
    ];

    for (expected_op, argv) in cases {
        let mut out = Vec::new();
        let mut err = Vec::new();
        let code = run_at_url(&argv, &mut out, &mut err, &fixture.url, "fixture-token");
        assert_eq!(code, 0, "{argv:?}: {}", String::from_utf8_lossy(&out));
        assert!(err.is_empty(), "{argv:?} emitted stderr");
        let parsed: serde_json::Value = serde_json::from_slice(&out)?;
        assert_eq!(parsed["op"], expected_op);
        assert_eq!(parsed["state"], "ok");

        // Missing --json fails exit 2 (plain `service status` selects LaunchAgent status).
        if argv.first().map(String::as_str) != Some("service") {
            let mut missing = argv.clone();
            missing.retain(|s| s != "--json");
            let mut out = Vec::new();
            let mut err = Vec::new();
            let code = run_at_url(&missing, &mut out, &mut err, &fixture.url, "fixture-token");
            assert_eq!(code, 2, "missing --json for {expected_op}");
            let parsed: serde_json::Value = serde_json::from_slice(&out)?;
            assert_eq!(parsed["op"], expected_op);
            assert_eq!(parsed["code"], "invalid_request");
        }

        // Duplicate --json and unknown flags fail exit 2 with zero reflection of private values.
        for extra in [
            &["--json"][..],
            &["--unknown=private-value"],
            &["--unknown", "--request-id", "private-value"],
        ] {
            let mut bad = argv.clone();
            bad.extend(args(extra));
            let mut out = Vec::new();
            let mut err = Vec::new();
            let code = run_at_url(&bad, &mut out, &mut err, &fixture.url, "fixture-token");
            assert_eq!(code, 2, "{bad:?}");
            let out_s = String::from_utf8(out)?;
            let err_s = String::from_utf8(err)?;
            assert!(!out_s.contains("private-value"), "stdout leaked: {out_s}");
            assert!(!err_s.contains("private-value"), "stderr leaked: {err_s}");
            let parsed: serde_json::Value = serde_json::from_str(&out_s)?;
            assert_eq!(parsed["op"], expected_op);
            assert_eq!(parsed["code"], "invalid_request");
        }
    }

    // Valid `--lease-id` alias on `lease release` succeeds (exit 0) over wire.
    let mut out = Vec::new();
    let mut err = Vec::new();
    let code = run_at_url(
        &args(&[
            "lease",
            "release",
            "--lease-id",
            "00000000000000000000000000000001",
            "--json",
        ]),
        &mut out,
        &mut err,
        &fixture.url,
        "fixture-token",
    );
    assert_eq!(code, 0, "--lease-id alias failed");
    assert!(err.is_empty());
    let alias_resp: serde_json::Value = serde_json::from_slice(&out)?;
    assert_eq!(alias_resp["op"], "lease.release");
    assert_eq!(
        alias_resp["data"]["lease_id"],
        "00000000000000000000000000000001"
    );

    // Additional conflicting / malformed flag, positional-secret, token, and serve refusals.
    for (argv, expected_op, forbidden_secret) in [
        (
            args(&[
                "lease",
                "wait",
                "--request-id",
                "first",
                "--request-id",
                "second",
                "--json",
            ]),
            "lease.wait",
            None,
        ),
        (
            args(&[
                "lease",
                "status",
                "--request-id",
                "first",
                "--id",
                "00000000000000000000000000000001",
                "--json",
            ]),
            "lease.status",
            None,
        ),
        (
            args(&[
                "lease",
                "release",
                "--id",
                "00000000000000000000000000000001",
                "--lease-id",
                "00000000000000000000000000000002",
                "--json",
            ]),
            "lease.release",
            None,
        ),
        (
            args(&["lease", "release", "positional-secret", "--json"]),
            "lease.release",
            Some("positional-secret"),
        ),
        (
            args(&["lease", "release", "positional-secret"]),
            "lease.release",
            Some("positional-secret"),
        ),
        (args(&["token", "issue", "--json"]), "token.issue", None),
        (args(&["token", "verify", "--json"]), "token.verify", None),
        (args(&["token", "keygen", "--json"]), "token.keygen", None),
    ] {
        let mut out = Vec::new();
        let mut err = Vec::new();
        let code = run_at_url(&argv, &mut out, &mut err, &fixture.url, "fixture-token");
        assert_eq!(code, 2, "{argv:?}");
        let out_s = String::from_utf8(out)?;
        let err_s = String::from_utf8(err)?;
        if let Some(secret) = forbidden_secret {
            assert!(!out_s.contains(secret), "stdout leaked {secret}: {out_s}");
            assert!(!err_s.contains(secret), "stderr leaked {secret}: {err_s}");
        }
        let parsed: serde_json::Value = serde_json::from_str(&out_s)?;
        assert_eq!(parsed["op"], expected_op);
        assert_eq!(parsed["code"], "invalid_request");
    }

    // `serve --unknown=private-value` fails exit 2 without reflecting the secret on stdout/stderr.
    let mut out = Vec::new();
    let mut err = Vec::new();
    let code = run_at_url(
        &args(&["serve", "--unknown=private-value"]),
        &mut out,
        &mut err,
        &fixture.url,
        "fixture-token",
    );
    assert_eq!(code, 2);
    assert!(!String::from_utf8_lossy(&out).contains("private-value"));
    assert!(!String::from_utf8_lossy(&err).contains("private-value"));
    fixture.finish()
}
