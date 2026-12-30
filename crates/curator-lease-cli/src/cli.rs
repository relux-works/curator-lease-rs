use crate::{
    flags::{Flags, parse_flags},
    hooks::{ServeHook, TokenHook},
    transport::{Cancellation, HttpClient, TransportClient, UnixClient},
};
use curator_lease_wire::*;
use serde_json::{Map, Value};
use std::{io::Write, path::Path};

pub fn env_value(suffix: &str) -> String {
    let keys = [
        format!("CURATOR_LEASE_{suffix}"),
        format!("HALIGWARD_LEASE_{suffix}"),
        format!("ARCHON_LEASE_{suffix}"),
        format!("SWARMA_LEASE_{suffix}"),
    ];
    first_non_empty_env(&keys.iter().map(String::as_str).collect::<Vec<_>>()).unwrap_or_default()
}
pub fn new_request_id() -> Result<String, &'static str> {
    let mut bytes = [0_u8; 16];
    getrandom::fill(&mut bytes).map_err(|_| "storage_unavailable")?;
    Ok(bytes.iter().map(|b| format!("{b:02x}")).collect())
}
const LEASE_RELEASE_HINT: &str = "usage: curator-lease lease release --id <lease-id> --json";

pub fn error(op: &str, id: Option<String>, code: &str) -> WireResponse {
    WireResponse::err(op, id, code, Map::new())
}
fn error_with_hint(op: &str, id: Option<String>, code: &str, hint: &str) -> WireResponse {
    let mut data = Map::new();
    data.insert("hint".into(), Value::String(hint.to_owned()));
    WireResponse::err(op, id, code, data)
}
// Go's encoding/json escapes HTML characters and Unicode line separators in JSON strings.
// Preserve those bytes as well as the shared WireResponse field order.
fn json_line(value: &impl serde::Serialize) -> Result<Vec<u8>, serde_json::Error> {
    let encoded = serde_json::to_string(value)?;
    let escaped = encoded
        .replace('&', "\\u0026")
        .replace('<', "\\u003c")
        .replace('>', "\\u003e")
        .replace('\u{2028}', "\\u2028")
        .replace('\u{2029}', "\\u2029");
    let mut raw = escaped.into_bytes();
    raw.push(b'\n');
    Ok(raw)
}
pub fn write_response(out: &mut dyn Write, response: &WireResponse) -> i32 {
    write_response_with_stderr(out, &mut std::io::sink(), response)
}

fn valid_cli_duration_str<'a>(data: &'a Map<String, Value>, key: &str) -> Option<&'a str> {
    data.get(key)
        .and_then(Value::as_str)
        .filter(|s| parse_cli_duration(s).is_ok())
}

fn diagnostic_line(response: &WireResponse, exit_code: i32) -> Option<String> {
    if !matches!(exit_code, 2 | 5) {
        return None;
    }
    let code = response.code.as_deref().filter(|c| !c.is_empty())?;
    let detail: String = match code {
        "duration_exceeds_max" => {
            match (
                valid_cli_duration_str(&response.data, "max_duration"),
                valid_cli_duration_str(&response.data, "max_total_duration"),
            ) {
                (Some(max), Some(max_total)) => format!(
                    "duration exceeds pool max_duration ({max}) or max_total_duration ({max_total}); retry with --duration <= {max} within {max_total} total"
                ),
                (Some(max), None) => format!(
                    "duration exceeds pool max_duration ({max}); retry with --duration <= {max} or renew/split the lease"
                ),
                _ => "duration exceeds pool max_duration; run 'curator-lease pool list' to inspect pool limits".into(),
            }
        }
        "wait_exceeds_max" => match valid_cli_duration_str(&response.data, "max_wait") {
            Some(max_wait) => format!(
                "wait_timeout exceeds pool max_wait ({max_wait}); retry with --wait-timeout <= {max_wait}"
            ),
            None => "wait_timeout exceeds pool max_wait; run 'curator-lease pool list' to inspect pool limits".into(),
        },
        "adapter_required" => {
            "command-mode acquisition is unavailable; choose a configured manual pool ('curator-lease pool list')".into()
        }
        "pool_disabled" => {
            "all resources in pool are disabled; inspect with 'curator-lease resource list'".into()
        }
        "queue_sequence_exhausted" => "pool queue sequence exhausted".into(),
        "request_id_conflict" => {
            "request_id already exists with different parameters; use a new --request-id or inspect 'curator-lease lease status'".into()
        }
        "duplicate_resource_id" => {
            "resource ID already exists; inspect with 'curator-lease resource list'".into()
        }
        "pool_mode_mismatch" => {
            "resource mode conflicts with existing pool mode; inspect with 'curator-lease pool list'".into()
        }
        "invalid_transition" => {
            "resource or lease state does not permit this operation; inspect current state first".into()
        }
        "request_not_cancellable" => {
            "request is no longer queued; inspect with 'curator-lease lease status --request-id <id> --json'".into()
        }
        "invalid_duration" => {
            "use a positive duration like 15m or 30s (units: ns, us, ms, s, m, h)".into()
        }
        "invalid_wait_mode" => {
            "specify either --no-wait or --wait --wait-timeout <dur>".into()
        }
        "invalid_wait_timeout" => {
            "--wait requires --wait-timeout <dur> (disallowed with --no-wait)".into()
        }
        "invalid_tag" => {
            "pass a valid pool tag (--tag <tag>); run 'curator-lease pool list' to see pools".into()
        }
        "invalid_requester_id" => {
            "pass a valid --requester-id <id> (or authenticate with a bearer token)".into()
        }
        "invalid_lease_id" => {
            "pass a 32-hex lease ID via --id <lease-id> (from .data.lease.id)".into()
        }
        "invalid_request" => match response.op.as_str() {
            "lease.acquire" => {
                "usage: curator-lease lease request --tag <tag> --duration <dur> (--no-wait | --wait --wait-timeout <dur>) --requester-id <id> --json".into()
            }
            "lease.release" => LEASE_RELEASE_HINT.into(),
            "lease.renew" => {
                "usage: curator-lease lease renew --id <lease-id> --duration <dur> --json".into()
            }
            "lease.evict" => {
                "usage: curator-lease lease evict --id <lease-id> --requester-id <id> --json".into()
            }
            "lease.wait" => "usage: curator-lease lease wait --request-id <id> --json".into(),
            "lease.cancel" => "usage: curator-lease lease cancel --request-id <id> --json".into(),
            "lease.status" => {
                "usage: curator-lease lease status (--id <lease-id> | --request-id <id>) --json".into()
            }
            "cli" => {
                "unknown command or invalid flags; use canonical subcommands such as 'lease request', 'resource list', or 'lease status' (run 'curator-lease --help')".into()
            }
            _ => "run 'curator-lease --help' for usage".into(),
        },
        _ => "run 'curator-lease --help' for usage".into(),
    };
    Some(format!("curator-lease: {code}: {detail}\n"))
}

pub(crate) fn write_response_with_stderr(
    out: &mut dyn Write,
    err: &mut dyn Write,
    response: &WireResponse,
) -> i32 {
    let Ok(raw) = json_line(response) else {
        return 69;
    };
    if out.write_all(&raw).is_err() {
        return 69;
    }
    let _ = out.flush();
    let status = cli_exit_status_for_code(response.code.as_deref().unwrap_or(""));
    if let Some(line) = diagnostic_line(response, status) {
        let _ = err.write_all(line.as_bytes());
        let _ = err.flush();
    }
    status
}
const MAX_LIST_PAGES: usize = 1_000;
const LIST_PAGE_LIMIT: i64 = 200;

fn valid_list_error(response: &WireResponse) -> bool {
    let Some(code) = response.code.as_deref().filter(|c| !c.is_empty()) else {
        return false;
    };
    if response.request_id.is_some() {
        return false;
    }
    if code == "client_interrupted" {
        return true;
    }
    response.data.is_empty()
}

pub(crate) fn write_cli_response_with_stderr(
    out: &mut dyn Write,
    err: &mut dyn Write,
    response: &WireResponse,
    json_output: bool,
    expected_tag: Option<&str>,
) -> i32 {
    if response.state == "error" {
        if matches!(response.op.as_str(), "pool.list" | "resource.list") {
            return if valid_list_error(response) {
                write_response_with_stderr(out, err, response)
            } else {
                write_response_with_stderr(
                    out,
                    err,
                    &error(&response.op, None, "storage_unavailable"),
                )
            };
        }
        if response.code.as_deref().is_some_and(|c| !c.is_empty()) {
            return write_response_with_stderr(out, err, response);
        }
        return write_response_with_stderr(
            out,
            err,
            &error(
                &response.op,
                response.request_id.clone(),
                "storage_unavailable",
            ),
        );
    }
    if matches!(response.op.as_str(), "pool.list" | "resource.list") {
        if response.state != "ok" || response.code.is_some() || response.request_id.is_some() {
            return write_response_with_stderr(
                out,
                err,
                &error(&response.op, None, "storage_unavailable"),
            );
        }
        let validated = match response.op.as_str() {
            "pool.list" => crate::format::validate_pools_response(response).and_then(|pools| {
                if json_output {
                    Ok(())
                } else {
                    crate::format::render_pool_list_items(out, &pools)
                }
            }),
            "resource.list" => crate::format::validate_resources_response(response, expected_tag)
                .and_then(|resources| {
                    if json_output {
                        Ok(())
                    } else {
                        crate::format::render_resource_list_items(out, &resources)
                    }
                }),
            _ => Ok(()),
        };
        return match validated {
            Ok(()) if json_output => write_response_with_stderr(out, err, response),
            Ok(()) => {
                let _ = out.flush();
                0
            }
            Err("write_failed") => 69,
            Err(code) => write_response_with_stderr(out, err, &error(&response.op, None, code)),
        };
    }
    write_response_with_stderr(out, err, response)
}

fn exchange_list_all(
    request: &WireRequest,
    transport: &dyn TransportClient,
    cancellation: &Cancellation,
) -> WireResponse {
    let first = transport.exchange(request, cancellation);
    if !matches!(request.op.as_str(), "pool.list" | "resource.list")
        || first.state != "error"
        || !valid_list_error(&first)
        || first.code.as_deref() != Some("frame_too_large")
    {
        return first;
    }
    if request.op == "pool.list" {
        let mut all_pools: Vec<PoolListItem> = Vec::new();
        let mut after_tag: Option<String> = None;
        for _ in 0..MAX_LIST_PAGES {
            if cancellation.is_cancelled() {
                return crate::transport::interrupted(request, true);
            }
            let mut page_req = request.clone();
            page_req.data.clear();
            page_req
                .data
                .insert("limit".into(), Value::from(LIST_PAGE_LIMIT));
            if let Some(cursor) = &after_tag {
                page_req
                    .data
                    .insert("after_tag".into(), Value::String(cursor.clone()));
            }
            let page = transport.exchange(&page_req, cancellation);
            if page.state == "error" {
                if page.code.as_deref() == Some("client_interrupted") {
                    return crate::transport::interrupted(request, true);
                }
                return if valid_list_error(&page) {
                    page
                } else {
                    error(&request.op, None, "storage_unavailable")
                };
            }
            if page.state != "ok" || page.code.is_some() || page.request_id.is_some() {
                return error(&request.op, None, "storage_unavailable");
            }
            let Ok((items, has_more)) = crate::format::validate_pools_page(&page) else {
                return error(&request.op, None, "storage_unavailable");
            };
            if has_more && items.is_empty() {
                return error(&request.op, None, "storage_unavailable");
            }
            for item in &items {
                if let Some(prev) = &after_tag
                    && item.tag.as_str() <= prev.as_str()
                {
                    return error(&request.op, None, "storage_unavailable");
                }
                after_tag = Some(item.tag.clone());
            }
            all_pools.extend(items);
            if !has_more {
                let mut data = Map::new();
                let Ok(value) = serde_json::to_value(all_pools) else {
                    return error(&request.op, None, "storage_unavailable");
                };
                data.insert("pools".into(), value);
                return WireResponse::ok("pool.list", None, "ok", data);
            }
        }
        return error(&request.op, None, "frame_too_large");
    }

    let expected_tag = request.data.get("tag").and_then(Value::as_str);
    let mut all_resources: Vec<ResourceListItem> = Vec::new();
    let mut cursor: Option<(String, String)> = None;
    for _ in 0..MAX_LIST_PAGES {
        if cancellation.is_cancelled() {
            return crate::transport::interrupted(request, true);
        }
        let mut page_req = request.clone();
        page_req.data.remove("after_tag");
        page_req.data.remove("after_id");
        page_req
            .data
            .insert("limit".into(), Value::from(LIST_PAGE_LIMIT));
        if let Some((ref at, ref ai)) = cursor {
            page_req
                .data
                .insert("after_tag".into(), Value::String(at.clone()));
            page_req
                .data
                .insert("after_id".into(), Value::String(ai.clone()));
        }
        let page = transport.exchange(&page_req, cancellation);
        if page.state == "error" {
            if page.code.as_deref() == Some("client_interrupted") {
                return crate::transport::interrupted(request, true);
            }
            return if valid_list_error(&page) {
                page
            } else {
                error(&request.op, None, "storage_unavailable")
            };
        }
        if page.state != "ok" || page.code.is_some() || page.request_id.is_some() {
            return error(&request.op, None, "storage_unavailable");
        }
        let Ok((items, has_more)) = crate::format::validate_resources_page(&page, expected_tag)
        else {
            return error(&request.op, None, "storage_unavailable");
        };
        if has_more && items.is_empty() {
            return error(&request.op, None, "storage_unavailable");
        }
        for item in &items {
            if let Some((ref prev_tag, ref prev_id)) = cursor
                && (item.tag.as_str(), item.id.as_str()) <= (prev_tag.as_str(), prev_id.as_str())
            {
                return error(&request.op, None, "storage_unavailable");
            }
            cursor = Some((item.tag.clone(), item.id.clone()));
        }
        all_resources.extend(items);
        if !has_more {
            let mut data = Map::new();
            let Ok(value) = serde_json::to_value(all_resources) else {
                return error(&request.op, None, "storage_unavailable");
            };
            data.insert("resources".into(), value);
            return WireResponse::ok("resource.list", None, "ok", data);
        }
    }
    error(&request.op, None, "frame_too_large")
}
pub(crate) fn write_json(out: &mut dyn Write, value: &Value) -> i32 {
    match json_line(value) {
        Ok(raw) if out.write_all(&raw).is_ok() => 0,
        _ => 69,
    }
}
fn requester(
    f: &Flags,
    data: &mut Map<String, Value>,
    has_token: bool,
) -> Result<(), &'static str> {
    if f.has("--requester-id") {
        if !valid_requester_id(f.get("--requester-id")) {
            return Err("invalid_requester_id");
        }
        data.insert("requester_id".into(), f.get("--requester-id").into());
    } else if !has_token {
        return Err("invalid_requester_id");
    }
    Ok(())
}
fn require(
    value: &str,
    valid: fn(&str) -> bool,
    code: &'static str,
) -> Result<Value, &'static str> {
    if valid(value) {
        Ok(value.into())
    } else {
        Err(code)
    }
}
fn duration(value: &str, code: &'static str) -> Result<Value, &'static str> {
    parse_cli_duration(value).map(Value::from).map_err(|_| code)
}
fn integer(value: &str, min: i64, max: i64) -> Result<Value, &'static str> {
    let n = value.parse::<i64>().map_err(|_| "invalid_request")?;
    if n < min || n > max {
        return Err("invalid_request");
    }
    Ok(n.into())
}
/// Builds a validated native RPC request without opening a transport or reflecting rejected values.
pub fn build_request(args: &[String], has_token: bool) -> Result<WireRequest, Box<WireResponse>> {
    build_request_with_format(args, has_token).map(|(request, _)| request)
}

pub(crate) fn build_request_with_format(
    args: &[String],
    has_token: bool,
) -> Result<(WireRequest, bool), Box<WireResponse>> {
    let a = args.first().map(String::as_str).unwrap_or("");
    let b = args.get(1).map(String::as_str).unwrap_or("");
    let (op, values, bools): (&str, &[&str], &[&str]) = match (a, b) {
        ("resource", "list") => ("resource.list", &["--tag"], &["--json"]),
        ("resource", "add") => (
            "resource.add",
            &["--tag", "--id", "--mode", "--requester-id", "--class"],
            &["--json"],
        ),
        ("resource", "disable" | "enable") => (
            if b == "disable" {
                "resource.disable"
            } else {
                "resource.enable"
            },
            &["--id", "--requester-id"],
            &["--json"],
        ),
        ("resource", "recover") => (
            "resource.recover",
            &["--id", "--requester-id"],
            &["--confirm-stopped", "--json"],
        ),
        ("lease", "request") => (
            "lease.acquire",
            &[
                "--tag",
                "--duration",
                "--wait-timeout",
                "--request-id",
                "--requester-id",
                "--notify-webhook",
                "--notify-sanctuary-holder",
                "--notify-sanctuary-supervisor",
                "--notify-callback",
            ],
            &["--wait", "--no-wait", "--json"],
        ),
        ("lease", "wait" | "cancel") => (
            if b == "wait" {
                "lease.wait"
            } else {
                "lease.cancel"
            },
            &["--request-id"],
            &["--json"],
        ),
        ("lease", "release") => ("lease.release", &["--id", "--lease-id"], &["--json"]),
        ("lease", "renew") => (
            "lease.renew",
            &["--id", "--duration", "--requester-id"],
            &["--json"],
        ),
        ("lease", "evict") => (
            "lease.evict",
            &["--id", "--requester-id", "--reason"],
            &["--json"],
        ),
        ("pool", "list") => ("pool.list", &[], &["--json"]),
        ("pool", "configure") => (
            "pool.configure",
            &[
                "--tag",
                "--requester-id",
                "--max-lease",
                "--max-total-lease",
                "--max-wait",
                "--priority",
                "--max-active",
                "--default-webhook",
                "--default-supervisor",
                "--default-callback",
            ],
            &["--json"],
        ),
        ("eviction", "list") => ("eviction.list", &["--lease-id", "--limit"], &["--json"]),
        ("rbac", "grant" | "revoke") => (
            if b == "grant" {
                "rbac.grant"
            } else {
                "rbac.revoke"
            },
            &["--subject", "--role", "--scope", "--requester-id"],
            &["--json"],
        ),
        ("rbac", "list") => ("rbac.list", &["--subject", "--scope"], &["--json"]),
        ("lease", "status") => ("lease.status", &["--request-id", "--id"], &["--json"]),
        ("service", "status") => ("service.status", &[], &["--json"]),
        ("queue", "status") => ("queue.status", &["--tag", "--class"], &["--json"]),
        ("history", _) if args.len() >= 2 => {
            ("audit.list", &["--limit", "--before-sequence"], &["--json"])
        }
        _ => return Err(Box::new(error("cli", None, "invalid_request"))),
    };
    let f = parse_flags(&args[if a == "history" { 1 } else { 2 }..], values, bools);
    let safe_id = if (is_key_operation(op) || (op == "lease.status" && !f.has("--id")))
        && !f.ambiguous.contains("--request-id")
        && valid_request_id(f.get("--request-id"))
    {
        Some(f.get("--request-id").into())
    } else {
        None
    };
    let needs_caller = op_accepts_requester_id(op) && op != "lease.renew";
    if f.invalid && needs_caller && f.has("--requester-id") && f.get("--requester-id").is_empty() {
        return Err(Box::new(error(op, safe_id, "invalid_requester_id")));
    }
    let json_optional = matches!(op, "pool.list" | "resource.list");
    if f.invalid || (!json_optional && !f.has("--json")) {
        if op == "lease.release" && f.has_positional {
            return Err(Box::new(error_with_hint(
                op,
                safe_id,
                "invalid_request",
                LEASE_RELEASE_HINT,
            )));
        }
        return Err(Box::new(error(op, safe_id, "invalid_request")));
    }
    if op == "lease.release" && f.has("--id") && f.has("--lease-id") {
        return Err(Box::new(error_with_hint(
            op,
            safe_id,
            "invalid_request",
            LEASE_RELEASE_HINT,
        )));
    }
    let mut request = WireRequest {
        version: 1,
        msg_type: "request".into(),
        op: op.into(),
        request_id: None,
        auth_token: None,
        data: Map::new(),
    };
    let result = (|| -> Result<(), &'static str> {
        let d = &mut request.data;
        match op {
            "resource.list" => {
                if f.has("--tag") {
                    d.insert(
                        "tag".into(),
                        require(f.get("--tag"), valid_tag_or_resource_id, "invalid_tag")?,
                    );
                }
            }
            "resource.add" | "resource.disable" | "resource.enable" | "resource.recover" => {
                requester(&f, d, has_token)?;
                if op == "resource.add" {
                    d.insert(
                        "tag".into(),
                        require(f.get("--tag"), valid_tag_or_resource_id, "invalid_tag")?,
                    );
                }
                d.insert(
                    "resource_id".into(),
                    require(
                        f.get("--id"),
                        valid_tag_or_resource_id,
                        "invalid_resource_id",
                    )?,
                );
                if op == "resource.add" {
                    if !matches!(f.get("--mode"), "manual" | "command") {
                        return Err("invalid_pool_mode");
                    }
                    d.insert("mode".into(), f.get("--mode").into());
                    if f.has("--class") {
                        if !valid_lease_class(f.get("--class")) || f.get("--mode") != "manual" {
                            return Err("invalid_request");
                        }
                        d.insert("class".into(), f.get("--class").into());
                    }
                }
                if op == "resource.recover" {
                    if !f.has("--confirm-stopped") {
                        return Err("invalid_request");
                    }
                    d.insert("confirm_stopped".into(), true.into());
                }
            }
            "lease.acquire" => {
                d.insert(
                    "tag".into(),
                    require(f.get("--tag"), valid_tag_or_resource_id, "invalid_tag")?,
                );
                d.insert(
                    "duration_ns".into(),
                    duration(f.get("--duration"), "invalid_duration")?,
                );
                if f.has("--wait") == f.has("--no-wait") {
                    return Err("invalid_wait_mode");
                }
                if f.has("--wait") {
                    d.insert("wait_mode".into(), "wait".into());
                    d.insert(
                        "wait_timeout_ns".into(),
                        duration(f.get("--wait-timeout"), "invalid_wait_timeout")?,
                    );
                } else {
                    if f.has("--wait-timeout") {
                        return Err("invalid_wait_timeout");
                    }
                    d.insert("wait_mode".into(), "no_wait".into());
                }
                request.request_id = Some(if f.get("--request-id").is_empty() {
                    new_request_id()?
                } else {
                    if !valid_request_id(f.get("--request-id")) {
                        return Err("invalid_request_id");
                    }
                    f.get("--request-id").into()
                });
                requester(&f, d, has_token)?;
                for (flag, key) in [
                    ("--notify-webhook", "notify_webhook"),
                    ("--notify-sanctuary-holder", "notify_sanctuary_holder"),
                    (
                        "--notify-sanctuary-supervisor",
                        "notify_sanctuary_supervisor",
                    ),
                    ("--notify-callback", "notify_callback"),
                ] {
                    if f.has(flag) {
                        d.insert(key.into(), f.get(flag).into());
                    }
                }
            }
            "lease.wait" | "lease.cancel" => {
                require(
                    f.get("--request-id"),
                    valid_request_id,
                    "invalid_request_id",
                )?;
                request.request_id = Some(f.get("--request-id").into());
            }
            "lease.release" | "lease.renew" | "lease.evict" => {
                let raw_id = if op == "lease.release" && f.has("--lease-id") {
                    f.get("--lease-id")
                } else {
                    f.get("--id")
                };
                d.insert(
                    "lease_id".into(),
                    require(raw_id, valid_lease_id, "invalid_lease_id")?,
                );
                if op == "lease.renew" {
                    d.insert(
                        "duration_ns".into(),
                        duration(f.get("--duration"), "invalid_duration")?,
                    );
                    requester(&f, d, true)?;
                }
                if op == "lease.evict" {
                    requester(&f, d, has_token)?;
                    if f.has("--reason") {
                        if f.get("--reason").is_empty() || f.get("--reason").len() > 128 {
                            return Err("invalid_request");
                        }
                        d.insert("reason".into(), f.get("--reason").into());
                    }
                }
            }
            "pool.configure" => {
                d.insert(
                    "tag".into(),
                    require(f.get("--tag"), valid_tag_or_resource_id, "invalid_tag")?,
                );
                requester(&f, d, has_token)?;
                for (flag, key) in [
                    ("--max-lease", "max_lease_ns"),
                    ("--max-total-lease", "max_total_lease_ns"),
                    ("--max-wait", "max_wait_ns"),
                ] {
                    if f.has(flag) {
                        d.insert(key.into(), duration(f.get(flag), "invalid_request")?);
                    }
                }
                for (flag, key, min) in [
                    ("--priority", "priority", 0),
                    ("--max-active", "max_active", 1),
                ] {
                    if f.has(flag) {
                        d.insert(key.into(), integer(f.get(flag), min, i64::MAX)?);
                    }
                }
                for (flag, key) in [
                    ("--default-webhook", "default_webhook_url"),
                    ("--default-supervisor", "default_sanctuary_supervisor"),
                    ("--default-callback", "default_callback_name"),
                ] {
                    if f.has(flag) {
                        d.insert(key.into(), f.get(flag).into());
                    }
                }
            }
            "eviction.list" | "audit.list" => {
                d.insert(
                    "limit".into(),
                    if f.has("--limit") {
                        integer(f.get("--limit"), 1, 100)?
                    } else {
                        20.into()
                    },
                );
                if f.has("--before-sequence") {
                    d.insert(
                        "before_sequence".into(),
                        integer(f.get("--before-sequence"), 1, i64::MAX)?,
                    );
                }
                if f.has("--lease-id") {
                    d.insert(
                        "lease_id".into(),
                        require(f.get("--lease-id"), valid_lease_id, "invalid_lease_id")?,
                    );
                }
            }
            "rbac.grant" | "rbac.revoke" | "rbac.list" => {
                if op != "rbac.list" {
                    requester(&f, d, has_token)?;
                }
                for (flag, key, valid) in [
                    (
                        "--subject",
                        "subject",
                        validate_subject_pattern as fn(&str) -> bool,
                    ),
                    ("--scope", "scope", validate_scope),
                ] {
                    if f.has(flag) || op != "rbac.list" {
                        d.insert(key.into(), require(f.get(flag), valid, "invalid_request")?);
                    }
                }
                if op != "rbac.list" {
                    if AuthRole::parse(f.get("--role")).is_none() {
                        return Err("invalid_request");
                    }
                    d.insert("role".into(), f.get("--role").into());
                }
            }
            "lease.status" => {
                if f.has("--request-id") == f.has("--id") {
                    return Err("invalid_request");
                }
                if f.has("--request-id") {
                    d.insert(
                        "request_id".into(),
                        require(
                            f.get("--request-id"),
                            valid_request_id,
                            "invalid_request_id",
                        )?,
                    );
                } else {
                    d.insert(
                        "lease_id".into(),
                        require(f.get("--id"), valid_lease_id, "invalid_lease_id")?,
                    );
                }
            }
            "queue.status" => {
                if f.has("--tag") == f.has("--class") {
                    return Err("invalid_request");
                }
                if f.has("--tag") {
                    d.insert(
                        "tag".into(),
                        require(f.get("--tag"), valid_tag_or_resource_id, "invalid_request")?,
                    );
                } else {
                    d.insert(
                        "class".into(),
                        require(f.get("--class"), valid_lease_class, "invalid_request")?,
                    );
                }
            }
            _ => {}
        }
        Ok(())
    })();
    result.map_err(|code| Box::new(error(op, safe_id, code)))?;
    Ok((request, f.has("--json")))
}

pub fn run_env() -> i32 {
    run_env_with_hooks(
        &crate::server_hook::ServerServeHook,
        &crate::authstub_hook::AuthstubTokenHook,
    )
}

/// Process entrypoint for the integration crate; installs SIGINT/SIGTERM cancellation once.
pub fn run_env_with_hooks(serve: &dyn ServeHook, token: &dyn TokenHook) -> i32 {
    let cancellation = Cancellation::new();
    let signal = cancellation.clone();
    if ctrlc::set_handler(move || signal.cancel()).is_err() {
        return write_response(
            &mut std::io::stdout(),
            &error("cli", None, "storage_unavailable"),
        );
    }
    run_with_hooks(
        &std::env::args().skip(1).collect::<Vec<_>>(),
        &mut std::io::stdout(),
        &mut std::io::stderr(),
        &env_value("URL"),
        &env_value("TOKEN"),
        &cancellation,
        serve,
        token,
    )
}
pub fn run(args: &[String], stdout: &mut dyn Write, stderr: &mut dyn Write) -> i32 {
    run_at_url(args, stdout, stderr, &env_value("URL"), &env_value("TOKEN"))
}
pub fn run_at_url(
    args: &[String],
    stdout: &mut dyn Write,
    stderr: &mut dyn Write,
    url: &str,
    token: &str,
) -> i32 {
    run_with_hooks(
        args,
        stdout,
        stderr,
        url,
        token,
        &Cancellation::new(),
        &crate::server_hook::ServerServeHook,
        &crate::authstub_hook::AuthstubTokenHook,
    )
}
pub fn run_at_socket(
    args: &[String],
    stdout: &mut dyn Write,
    socket: &Path,
    token: &str,
    cancellation: &Cancellation,
) -> i32 {
    run_at_socket_with_stderr(
        args,
        stdout,
        &mut std::io::sink(),
        socket,
        token,
        cancellation,
    )
}
pub fn run_at_socket_with_stderr(
    args: &[String],
    stdout: &mut dyn Write,
    stderr: &mut dyn Write,
    socket: &Path,
    token: &str,
    cancellation: &Cancellation,
) -> i32 {
    run_rpc_with_stderr(
        args,
        stdout,
        stderr,
        token,
        cancellation,
        &UnixClient::new(socket),
    )
}
pub fn run_rpc(
    args: &[String],
    stdout: &mut dyn Write,
    token: &str,
    cancellation: &Cancellation,
    transport: &dyn TransportClient,
) -> i32 {
    run_rpc_with_stderr(
        args,
        stdout,
        &mut std::io::sink(),
        token,
        cancellation,
        transport,
    )
}
pub fn run_rpc_with_stderr(
    args: &[String],
    stdout: &mut dyn Write,
    stderr: &mut dyn Write,
    token: &str,
    cancellation: &Cancellation,
    transport: &dyn TransportClient,
) -> i32 {
    let (response, json_output, expected_tag) =
        match build_request_with_format(args, !token.is_empty()) {
            Ok((mut request, json_output)) => {
                if !token.is_empty() {
                    request.auth_token = Some(token.into());
                }
                let expected_tag = if request.op == "resource.list" {
                    request
                        .data
                        .get("tag")
                        .and_then(Value::as_str)
                        .map(str::to_owned)
                } else {
                    None
                };
                (
                    exchange_list_all(&request, transport, cancellation),
                    json_output,
                    expected_tag,
                )
            }
            Err(response) => (*response, true, None),
        };
    write_cli_response_with_stderr(
        stdout,
        stderr,
        &response,
        json_output,
        expected_tag.as_deref(),
    )
}
#[allow(clippy::too_many_arguments)]
pub fn run_with_hooks(
    args: &[String],
    stdout: &mut dyn Write,
    stderr: &mut dyn Write,
    base_url: &str,
    token: &str,
    cancellation: &Cancellation,
    serve: &dyn ServeHook,
    token_hook: &dyn TokenHook,
) -> i32 {
    curator_lease_server::tls::ensure_crypto_provider();
    if let Some(code) = crate::help::try_render_version(args, stdout) {
        return code;
    }
    if let Some(code) = crate::help::try_render(args, stdout) {
        return code;
    }
    let first = args.first().map(String::as_str).unwrap_or("");
    match first {
        "launch-agent" => return crate::launch_agent::run(args, stdout, stderr),
        "serve" => {
            return match crate::hooks::parse_serve_config(&args[1..]) {
                Ok(config) => match serve.validate(&config) {
                    Ok(()) => serve.serve(&config, cancellation, stderr),
                    Err(_) => write_response_with_stderr(
                        stdout,
                        stderr,
                        &error("cli", None, "invalid_request"),
                    ),
                },
                Err(code) => write_response_with_stderr(stdout, stderr, &error("cli", None, code)),
            };
        }
        "token" => {
            return crate::hooks::run_token_with_stderr(&args[1..], stdout, stderr, token_hook);
        }
        "auth" => return crate::sso_auth_cmd::run(&args[1..], base_url, token, stdout, stderr),
        "sso" => return crate::sso_admin_cmd::run(&args[1..], base_url, token, stdout, stderr),
        _ => {}
    }
    if crate::service_ops::is_lifecycle(args) {
        return crate::service_ops::run(
            &args[1..],
            base_url,
            token,
            stdout,
            stderr,
            &crate::service_ops::SystemService,
        );
    }
    let Ok((args, url, mut token, session_file, consumed_url)) =
        extract_transport_flags_with_meta(args, base_url, token)
    else {
        return write_response_with_stderr(stdout, stderr, &error("cli", None, "invalid_request"));
    };
    if consumed_url && !crate::transport::valid_http_base_url(&url) {
        return write_response_with_stderr(stdout, stderr, &error("cli", None, "invalid_request"));
    }
    if let Some(code) = crate::help::try_render_explicit(&args, stdout) {
        return code;
    }
    match args.first().map(String::as_str).unwrap_or("") {
        "auth" => return crate::sso_auth_cmd::run(&args[1..], &url, &token, stdout, stderr),
        "sso" => return crate::sso_admin_cmd::run(&args[1..], &url, &token, stdout, stderr),
        _ => {}
    }
    if crate::service_ops::is_lifecycle(&args) {
        return crate::service_ops::run(
            &args[1..],
            &url,
            &token,
            stdout,
            stderr,
            &crate::service_ops::SystemService,
        );
    }
    if !url.is_empty() {
        if !crate::transport::valid_http_base_url(&url) || args.is_empty() {
            return write_response_with_stderr(
                stdout,
                stderr,
                &error("cli", None, "invalid_request"),
            );
        }
        let cached = match crate::sso_auth_cmd::resolve_bearer(&url, &token, &session_file, stderr)
        {
            Ok((resolved, cached)) => {
                token = resolved;
                cached
            }
            Err(_) => {
                return write_response_with_stderr(
                    stdout,
                    stderr,
                    &error("cli", None, "permissions_invalid"),
                );
            }
        };
        let (mut request, json_output) = match build_request_with_format(&args, !token.is_empty()) {
            Ok(built) => built,
            Err(response) => return write_response_with_stderr(stdout, stderr, &response),
        };
        if cancellation.is_cancelled() {
            return write_response_with_stderr(
                stdout,
                stderr,
                &crate::transport::interrupted(&request, false),
            );
        }
        crate::sso_auth_cmd::inspect_bearer(&url, &token, cached.as_ref(), cancellation, stderr);
        if cancellation.is_cancelled() {
            return write_response_with_stderr(
                stdout,
                stderr,
                &crate::transport::interrupted(&request, false),
            );
        }
        if !token.is_empty() {
            request.auth_token = Some(token.clone());
        }
        let expected_tag = if request.op == "resource.list" {
            request
                .data
                .get("tag")
                .and_then(Value::as_str)
                .map(str::to_owned)
        } else {
            None
        };
        let client = HttpClient::new(&url, &token);
        write_cli_response_with_stderr(
            stdout,
            stderr,
            &exchange_list_all(&request, &client, cancellation),
            json_output,
            expected_tag.as_deref(),
        )
    } else {
        if !session_file.is_empty() {
            return write_response_with_stderr(
                stdout,
                stderr,
                &error("cli", None, "invalid_request"),
            );
        }
        match crate::launch_agent::default_socket_path() {
            Ok(socket) => {
                run_at_socket_with_stderr(&args, stdout, stderr, &socket, &token, cancellation)
            }
            Err(code) => write_response_with_stderr(stdout, stderr, &error("cli", None, code)),
        }
    }
}
pub fn extract_transport_flags(
    args: &[String],
    base_url: &str,
    token: &str,
) -> Result<(Vec<String>, String, String, String), &'static str> {
    extract_transport_flags_with_meta(args, base_url, token)
        .map(|(rem, url, tok, session, _)| (rem, url, tok, session))
}

fn extract_transport_flags_with_meta(
    args: &[String],
    base_url: &str,
    token: &str,
) -> Result<(Vec<String>, String, String, String, bool), &'static str> {
    let mut remaining = Vec::new();
    let mut url = base_url.to_owned();
    let mut tok = token.to_owned();
    let mut session = String::new();
    let mut seen = std::collections::BTreeSet::new();
    let mut i = 0;
    while let Some(arg) = args.get(i) {
        if remaining.is_empty() && matches!(arg.as_str(), "auth" | "sso") {
            remaining.extend_from_slice(&args[i..]);
            break;
        }
        i += 1;
        let (name, inline) = arg
            .split_once('=')
            .map_or((arg.as_str(), None), |(k, v)| (k, Some(v)));
        if !matches!(name, "--url" | "--token" | "--session-file") {
            remaining.push(arg.clone());
            continue;
        }
        if !seen.insert(name) {
            return Err("invalid_request");
        }
        let value = if let Some(v) = inline {
            v
        } else {
            let v = args.get(i).ok_or("invalid_request")?;
            i += 1;
            if v.starts_with("--") {
                return Err("invalid_request");
            }
            v
        };
        if value.is_empty() {
            return Err("invalid_request");
        }
        match name {
            "--url" => url = value.into(),
            "--token" => tok = value.into(),
            _ => session = value.into(),
        }
    }
    if !session.is_empty()
        && !crate::help::is_explicit_help(&remaining)
        && (matches!(remaining.first().map(String::as_str), Some("auth" | "sso"))
            || (remaining.first().map(String::as_str) == Some("service")
                && remaining.get(1).map(String::as_str) == Some("status")))
    {
        remaining.extend(["--session-file".into(), std::mem::take(&mut session)]);
    }
    Ok((remaining, url, tok, session, seen.contains("--url")))
}
