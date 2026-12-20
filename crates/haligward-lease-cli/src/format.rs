//! Strict validation and human-readable table formatting for read-only CLI listing commands.
use haligward_lease_wire::{
    PoolListItem, ResourceListItem, WireResponse, valid_lease_id, valid_requester_id,
    valid_resource_id_or_legacy, valid_tag_or_resource_id, valid_utc_timestamp,
};
use serde_json::{Map, Value};
use std::io::Write;
use unicode_width::UnicodeWidthStr;

const POOL_ITEM_KEYS: [&str; 10] = [
    "tag",
    "mode",
    "max_active",
    "max_lease_ns",
    "max_total_lease_ns",
    "max_wait_ns",
    "priority",
    "active_count",
    "available_count",
    "queued_count",
];

const RESOURCE_ITEM_KEYS: [&str; 6] = [
    "id",
    "tag",
    "mode",
    "state",
    "fencing_token",
    "active_lease",
];

const ACTIVE_LEASE_KEYS: [&str; 3] = ["lease_id", "holder_id", "hard_end_at"];

/// Strips terminal/control characters (including ESC, CR, LF, C0/C1, and Unicode line separators).
pub fn sanitize_cell(raw: &str) -> String {
    raw.chars()
        .map(|c| {
            if c.is_control() || matches!(c, '\u{2028}' | '\u{2029}') {
                ' '
            } else {
                c
            }
        })
        .collect()
}

/// Terminal display width of an already-sanitized cell string using Unicode Standard Annex #11.
pub fn display_width(s: &str) -> usize {
    UnicodeWidthStr::width(s)
}

/// Formats positive nanosecond durations into compact Go/CLI-style units (e.g. `20m`, `1h20m`, `4h`).
pub fn format_duration_ns(ns: i64) -> String {
    if ns == 0 {
        return "0s".to_owned();
    }
    let mut rem = ns.unsigned_abs() as u128;
    let mut out = String::new();
    if ns < 0 {
        out.push('-');
    }
    for (unit, suffix) in [
        (3_600_000_000_000_u128, "h"),
        (60_000_000_000_u128, "m"),
        (1_000_000_000_u128, "s"),
        (1_000_000_u128, "ms"),
        (1_000_u128, "us"),
        (1_u128, "ns"),
    ] {
        let count = rem / unit;
        if count > 0 {
            out.push_str(&format!("{count}{suffix}"));
            rem %= unit;
        }
    }
    out
}

fn has_exact_keys(obj: &Map<String, Value>, expected: &[&str]) -> bool {
    obj.len() == expected.len() && expected.iter().all(|k| obj.contains_key(*k))
}

fn valid_mode_state(mode: &str, state: &str) -> bool {
    match mode {
        "manual" => matches!(state, "available" | "leased" | "disabled"),
        "command" => matches!(
            state,
            "available" | "leased" | "disabled" | "cleanup_pending" | "quarantined"
        ),
        _ => false,
    }
}

fn validate_pools_array(raw: &Value) -> Result<Vec<PoolListItem>, &'static str> {
    let items = raw.as_array().ok_or("storage_unavailable")?;
    let mut out = Vec::with_capacity(items.len());
    for item in items {
        let obj = item.as_object().ok_or("storage_unavailable")?;
        if !has_exact_keys(obj, &POOL_ITEM_KEYS) {
            return Err("storage_unavailable");
        }
        let pool: PoolListItem =
            serde_json::from_value(item.clone()).map_err(|_| "storage_unavailable")?;
        if !valid_tag_or_resource_id(&pool.tag)
            || !matches!(pool.mode.as_str(), "manual" | "command")
            || pool.priority < 0
            || pool.max_active.is_some_and(|n| n < 1)
            || pool.max_lease_ns <= 0
            || pool.max_total_lease_ns < pool.max_lease_ns
            || pool.max_wait_ns <= 0
            || pool.active_count < 0
            || pool.available_count < 0
            || pool.queued_count < 0
        {
            return Err("storage_unavailable");
        }
        out.push(pool);
    }
    Ok(out)
}

fn validate_resources_array(
    raw: &Value,
    expected_tag: Option<&str>,
) -> Result<Vec<ResourceListItem>, &'static str> {
    let items = raw.as_array().ok_or("storage_unavailable")?;
    let mut out = Vec::with_capacity(items.len());
    for item in items {
        let obj = item.as_object().ok_or("storage_unavailable")?;
        if !has_exact_keys(obj, &RESOURCE_ITEM_KEYS) {
            return Err("storage_unavailable");
        }
        match obj.get("active_lease") {
            Some(Value::Null) => {}
            Some(Value::Object(lease_obj)) if has_exact_keys(lease_obj, &ACTIVE_LEASE_KEYS) => {}
            _ => return Err("storage_unavailable"),
        }
        let resource: ResourceListItem =
            serde_json::from_value(item.clone()).map_err(|_| "storage_unavailable")?;
        let min_token = if resource.state == "leased" { 1 } else { 0 };
        if !valid_resource_id_or_legacy(&resource.id)
            || !valid_tag_or_resource_id(&resource.tag)
            || expected_tag.is_some_and(|want| resource.tag != want)
            || !valid_mode_state(&resource.mode, &resource.state)
            || (resource.state == "leased") != resource.active_lease.is_some()
            || resource.fencing_token < min_token
        {
            return Err("storage_unavailable");
        }
        if let Some(lease) = &resource.active_lease
            && (!valid_lease_id(&lease.lease_id)
                || !lease.holder_id.as_deref().is_none_or(valid_requester_id)
                || !valid_utc_timestamp(&lease.hard_end_at))
        {
            return Err("storage_unavailable");
        }
        out.push(resource);
    }
    Ok(out)
}

pub fn validate_pools_response(response: &WireResponse) -> Result<Vec<PoolListItem>, &'static str> {
    if !has_exact_keys(&response.data, &["pools"]) {
        return Err("storage_unavailable");
    }
    let raw = response.data.get("pools").ok_or("storage_unavailable")?;
    validate_pools_array(raw)
}

pub fn validate_pools_page(
    response: &WireResponse,
) -> Result<(Vec<PoolListItem>, bool), &'static str> {
    if !has_exact_keys(&response.data, &["pools", "has_more"]) {
        return Err("storage_unavailable");
    }
    let has_more = response
        .data
        .get("has_more")
        .and_then(Value::as_bool)
        .ok_or("storage_unavailable")?;
    let raw = response.data.get("pools").ok_or("storage_unavailable")?;
    Ok((validate_pools_array(raw)?, has_more))
}

pub fn validate_resources_response(
    response: &WireResponse,
    expected_tag: Option<&str>,
) -> Result<Vec<ResourceListItem>, &'static str> {
    if !has_exact_keys(&response.data, &["resources"]) {
        return Err("storage_unavailable");
    }
    let raw = response
        .data
        .get("resources")
        .ok_or("storage_unavailable")?;
    validate_resources_array(raw, expected_tag)
}

pub fn validate_resources_page(
    response: &WireResponse,
    expected_tag: Option<&str>,
) -> Result<(Vec<ResourceListItem>, bool), &'static str> {
    if !has_exact_keys(&response.data, &["resources", "has_more"]) {
        return Err("storage_unavailable");
    }
    let has_more = response
        .data
        .get("has_more")
        .and_then(Value::as_bool)
        .ok_or("storage_unavailable")?;
    let raw = response
        .data
        .get("resources")
        .ok_or("storage_unavailable")?;
    Ok((validate_resources_array(raw, expected_tag)?, has_more))
}

fn write_table(out: &mut dyn Write, headers: &[&str], rows: &[Vec<String>]) -> std::io::Result<()> {
    let mut widths: Vec<usize> = headers.iter().map(|h| display_width(h)).collect();
    for row in rows {
        for (i, cell) in row.iter().enumerate() {
            if let Some(w) = widths.get_mut(i) {
                *w = (*w).max(display_width(cell));
            }
        }
    }
    let format_line = |cells: &[String]| -> String {
        let mut line = String::new();
        for (i, cell) in cells.iter().enumerate() {
            if i > 0 {
                line.push_str("  ");
            }
            line.push_str(cell);
            if i + 1 < cells.len()
                && let Some(&w) = widths.get(i)
            {
                let pad = w.saturating_sub(display_width(cell));
                for _ in 0..pad {
                    line.push(' ');
                }
            }
        }
        line.trim_end().to_owned()
    };
    let header_cells: Vec<String> = headers.iter().map(|h| (*h).to_owned()).collect();
    writeln!(out, "{}", format_line(&header_cells))?;
    for row in rows {
        writeln!(out, "{}", format_line(row))?;
    }
    Ok(())
}

pub fn render_pool_list_items(
    out: &mut dyn Write,
    pools: &[PoolListItem],
) -> Result<(), &'static str> {
    if pools.is_empty() {
        return writeln!(out, "No pools configured.").map_err(|_| "write_failed");
    }
    let rows: Vec<Vec<String>> = pools
        .iter()
        .map(|p| {
            vec![
                sanitize_cell(&p.tag),
                sanitize_cell(&p.mode),
                p.priority.to_string(),
                p.max_active
                    .map(|n| n.to_string())
                    .unwrap_or_else(|| "unlimited".to_owned()),
                format_duration_ns(p.max_lease_ns),
                format_duration_ns(p.max_total_lease_ns),
                format_duration_ns(p.max_wait_ns),
                p.active_count.to_string(),
                p.available_count.to_string(),
                p.queued_count.to_string(),
            ]
        })
        .collect();
    write_table(
        out,
        &[
            "TAG",
            "MODE",
            "PRIORITY",
            "MAX_ACTIVE",
            "MAX_LEASE",
            "MAX_TOTAL",
            "MAX_WAIT",
            "ACTIVE",
            "AVAIL",
            "QUEUED",
        ],
        &rows,
    )
    .map_err(|_| "write_failed")
}

pub fn render_resource_list_items(
    out: &mut dyn Write,
    resources: &[ResourceListItem],
) -> Result<(), &'static str> {
    if resources.is_empty() {
        return writeln!(out, "No resources found.").map_err(|_| "write_failed");
    }
    let rows: Vec<Vec<String>> = resources
        .iter()
        .map(|r| {
            let (lease_id, holder, hard_end) = match &r.active_lease {
                Some(lease) => (
                    sanitize_cell(&lease.lease_id),
                    lease
                        .holder_id
                        .as_deref()
                        .map(sanitize_cell)
                        .unwrap_or_else(|| "-".to_owned()),
                    sanitize_cell(&lease.hard_end_at),
                ),
                None => ("-".to_owned(), "-".to_owned(), "-".to_owned()),
            };
            vec![
                sanitize_cell(&r.id),
                sanitize_cell(&r.tag),
                sanitize_cell(&r.mode),
                sanitize_cell(&r.state),
                r.fencing_token.to_string(),
                lease_id,
                holder,
                hard_end,
            ]
        })
        .collect();
    write_table(
        out,
        &[
            "ID",
            "TAG",
            "MODE",
            "STATE",
            "FENCING",
            "LEASE_ID",
            "HOLDER",
            "HARD_END_AT",
        ],
        &rows,
    )
    .map_err(|_| "write_failed")
}
