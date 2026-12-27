#![forbid(unsafe_code)]
#![cfg(not(miri))]

use curator_lease_server::storage::{check_owned_file, default_state_dir, ensure_state_dir};
use nix::unistd::Uid;
use std::fs;
use std::os::unix::fs::{PermissionsExt, symlink};

#[test]
fn state_directory_order_and_permissions() -> Result<(), Box<dyn std::error::Error>> {
    let root = tempfile::Builder::new()
        .prefix("cl-store-")
        .tempdir_in("/tmp")?;
    let canonical = fs::canonicalize(root.path())?;
    let home = canonical.as_path();
    let preferred = home.join(".curator").join("lease");
    assert_eq!(default_state_dir(home)?, preferred);
    fs::create_dir(home.join(".swarma-lease"))?;
    assert_eq!(default_state_dir(home)?, home.join(".swarma-lease"));
    fs::create_dir(home.join(".archon-lease"))?;
    assert_eq!(default_state_dir(home)?, home.join(".archon-lease"));
    fs::create_dir(home.join(".haligward-lease"))?;
    assert_eq!(default_state_dir(home)?, home.join(".haligward-lease"));
    // Empty ~/.curator without lease/ must still fall back to existing ~/.haligward-lease.
    fs::create_dir(home.join(".curator"))?;
    assert_eq!(default_state_dir(home)?, home.join(".haligward-lease"));
    ensure_state_dir(&preferred, Uid::effective().as_raw())?;
    assert_eq!(default_state_dir(home)?, preferred);
    fs::set_permissions(&preferred, fs::Permissions::from_mode(0o755))?;
    assert!(ensure_state_dir(&preferred, Uid::effective().as_raw()).is_err());

    // Fresh home auto-creates both ~/.curator and ~/.curator/lease with 0700.
    let fresh_root = tempfile::Builder::new()
        .prefix("cl-fresh-")
        .tempdir_in("/tmp")?;
    let fresh_home = fs::canonicalize(fresh_root.path())?;
    let fresh_state = fresh_home.join(".curator").join("lease");
    ensure_state_dir(&fresh_state, Uid::effective().as_raw())?;
    assert_eq!(
        fs::metadata(fresh_home.join(".curator"))?
            .permissions()
            .mode()
            & 0o7777,
        0o700
    );
    assert_eq!(
        fs::metadata(&fresh_state)?.permissions().mode() & 0o7777,
        0o700
    );
    assert_eq!(default_state_dir(&fresh_home)?, fresh_state);

    // Symlinked ~/.curator fails closed in both default_state_dir and ensure_state_dir.
    let sym_root = tempfile::Builder::new()
        .prefix("cl-sym-")
        .tempdir_in("/tmp")?;
    let sym_home = fs::canonicalize(sym_root.path())?;
    let target = sym_home.join("target");
    fs::create_dir(&target)?;
    symlink(&target, sym_home.join(".curator"))?;
    assert!(default_state_dir(&sym_home).is_err());
    assert!(
        ensure_state_dir(
            &sym_home.join(".curator").join("lease"),
            Uid::effective().as_raw()
        )
        .is_err()
    );

    // Pre-existing group/world-writable ~/.curator fails closed identically to creation
    // across both daemon startup (ensure_state_dir) and installer path validation.
    for bad_mode in [0o775, 0o777] {
        let bad_root = tempfile::Builder::new()
            .prefix("cl-bad-parent-")
            .tempdir_in("/tmp")?;
        let bad_home = fs::canonicalize(bad_root.path())?;
        let curator_dir = bad_home.join(".curator");
        fs::create_dir(&curator_dir)?;
        fs::set_permissions(&curator_dir, fs::Permissions::from_mode(bad_mode))?;
        let state_dir = curator_dir.join("lease");
        assert!(matches!(
            ensure_state_dir(&state_dir, Uid::effective().as_raw()),
            Err(curator_lease_server::StoreError::Startup(ref code)) if code == "permissions_invalid"
        ));
        let val_err = curator_lease_server::unix_server::validate_paths(
            &state_dir.join("service.sock"),
            &state_dir,
        )
        .err()
        .ok_or("expected validate_paths to reject writable .curator parent")?;
        assert_eq!(val_err.to_string(), "permissions_invalid");
    }

    // Pre-existing owner-writable-only 0755 ~/.curator is accepted while lease/ remains 0700.
    let ok_root = tempfile::Builder::new()
        .prefix("cl-ok-parent-")
        .tempdir_in("/tmp")?;
    let ok_home = fs::canonicalize(ok_root.path())?;
    let ok_curator = ok_home.join(".curator");
    fs::create_dir(&ok_curator)?;
    fs::set_permissions(&ok_curator, fs::Permissions::from_mode(0o755))?;
    let ok_state = ok_curator.join("lease");
    curator_lease_server::unix_server::validate_paths(&ok_state.join("service.sock"), &ok_state)?;
    ensure_state_dir(&ok_state, Uid::effective().as_raw())?;
    assert_eq!(
        fs::metadata(&ok_state)?.permissions().mode() & 0o7777,
        0o700
    );
    Ok(())
}

#[test]
fn rejects_symlinks_and_nonprivate_database() -> Result<(), Box<dyn std::error::Error>> {
    let root = tempfile::Builder::new()
        .prefix("hl-store-")
        .tempdir_in("/tmp")?;
    let real = fs::canonicalize(root.path())?.join("real");
    fs::create_dir(&real)?;
    let link = fs::canonicalize(root.path())?.join("link");
    symlink(&real, &link)?;
    assert!(ensure_state_dir(&link.join("state"), Uid::effective().as_raw()).is_err());
    let db = real.join("leases.sqlite");
    fs::write(&db, b"")?;
    fs::set_permissions(&db, fs::Permissions::from_mode(0o600))?;
    check_owned_file(&db, Uid::effective().as_raw())?;
    fs::set_permissions(&db, fs::Permissions::from_mode(0o640))?;
    assert!(check_owned_file(&db, Uid::effective().as_raw()).is_err());
    let alias = real.join("alias");
    symlink(&db, &alias)?;
    assert!(check_owned_file(&alias, Uid::effective().as_raw()).is_err());
    Ok(())
}

use curator_lease_core::{MaxActivePatch, PositiveI64, WaitSpec};
use curator_lease_server::{
    AcquireInput, Clock, ClockError, ClockSample, HookPatch, LeaseStore, PoolPolicyInput,
    ServerConfig, Store, StoreOutcome, deliver_pending_evictions,
};
use curator_lease_wire::refined::{HookName, RequestId, RequesterId, ShortId, WebhookUrl};
use curator_lease_wire::{AuditEntry, LeaseRecord, RequestRecord, ResourceRecord};
use rusqlite::{Connection, params};
use serde_json::{Value, json};
use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::{Duration, UNIX_EPOCH};

type TestResult<T = ()> = Result<T, Box<dyn std::error::Error + Send + Sync>>;
const BOOT: &str = "12345678-1234-1234-1234-123456789abc";
const OTHER_BOOT: &str = "abcdefab-1234-1234-1234-123456789abc";
const SECOND: i64 = 1_000_000_000;

struct FakeClock(Mutex<Result<ClockSample, ClockError>>);
impl FakeClock {
    fn new() -> Self {
        Self(Mutex::new(Ok(ClockSample {
            wall: UNIX_EPOCH + Duration::from_secs(1_700_000_000),
            monotonic_ns: SECOND,
            boot_session_id: BOOT.to_owned(),
        })))
    }
    fn advance(&self, ns: i64) -> TestResult {
        let mut guard = self.0.lock().map_err(|_| "clock lock")?;
        let sample = guard.as_mut().map_err(|_| "clock failed")?;
        sample.monotonic_ns += ns;
        sample.wall += Duration::from_nanos(u64::try_from(ns)?);
        Ok(())
    }
    fn reboot(&self) -> TestResult {
        self.0
            .lock()
            .map_err(|_| "clock lock")?
            .as_mut()
            .map_err(|_| "clock failed")?
            .boot_session_id = OTHER_BOOT.to_owned();
        Ok(())
    }
}
impl Clock for FakeClock {
    fn sample(&self) -> Result<ClockSample, ClockError> {
        self.0.lock().map_err(|_| ClockError)?.clone()
    }
}
struct Fixture {
    _dir: tempfile::TempDir,
    config: ServerConfig,
    clock: Arc<FakeClock>,
    store: Arc<Store>,
}
impl Fixture {
    fn new() -> TestResult<Self> {
        let dir = tempfile::Builder::new()
            .prefix("hl-store-")
            .tempdir_in("/tmp")?;
        let config = ServerConfig {
            state_dir: Some(fs::canonicalize(dir.path())?.join("state")),
            ..ServerConfig::default()
        };
        let clock = Arc::new(FakeClock::new());
        let store = Arc::new(Store::open(&config, clock.clone())?);
        Ok(Self {
            _dir: dir,
            config,
            clock,
            store,
        })
    }
    fn db(&self) -> TestResult<Connection> {
        Ok(Connection::open(self.path()?)?)
    }
    fn path(&self) -> TestResult<PathBuf> {
        Ok(self
            .config
            .state_dir
            .as_ref()
            .ok_or("state dir")?
            .join("leases.sqlite"))
    }
    fn add(&self, tag: &str, id: &str) -> TestResult {
        success(
            self.store
                .add_resource_with_class(tag, None, id, "manual", "operator"),
            "added",
        )?;
        Ok(())
    }
}
fn parse_ok<T>(r: Result<T, &'static str>) -> TestResult<T> {
    r.map_err(|e| format!("unexpected parse error: {e}").into())
}
fn pos(value: i64) -> TestResult<PositiveI64> {
    PositiveI64::parse(value).map_err(|_| "expected positive i64".into())
}
fn input(id: &str, tag: &str, wait: bool) -> TestResult<AcquireInput> {
    parse_ok(AcquireInput::parse(
        id,
        "holder",
        tag,
        10 * SECOND,
        if wait { "wait" } else { "no_wait" },
        wait.then_some(60 * SECOND),
        None,
        None,
        None,
        None,
    ))
}
fn policy(tag: &str) -> TestResult<PoolPolicyInput> {
    parse_ok(PoolPolicyInput::parse(
        tag, "operator", None, None, None, None, false, None, None, None, None,
    ))
}
fn success(out: StoreOutcome, state: &str) -> TestResult<Value> {
    assert_eq!(out.code, "", "unexpected store error: {out:?}");
    assert_eq!(out.state, state);
    Ok(Value::Object(out.data))
}
fn lease_id(data: &Value) -> TestResult<String> {
    Ok(data["lease"]["id"].as_str().ok_or("lease id")?.to_owned())
}
fn code(out: StoreOutcome, expected: &str) {
    assert_eq!(out.state, "error");
    assert_eq!(out.code, expected, "{out:?}");
}

#[test]
fn bootstrap_schema_pragmas_and_wire_shapes() -> TestResult {
    let f = Fixture::new()?;
    assert_eq!(
        curator_lease_server::schema::verify(&f.db()?, Uid::effective().as_raw())?,
        4
    );
    assert_eq!(
        f.db()?
            .query_row("PRAGMA journal_mode", [], |r| r.get::<_, String>(0))?,
        "wal"
    );
    for suffix in ["", "-wal", "-shm"] {
        check_owned_file(
            &f.path()?.with_file_name(format!("leases.sqlite{suffix}")),
            Uid::effective().as_raw(),
        )?;
    }
    let status = success(f.store.service_status(), "ok")?;
    assert_eq!(status["pools"].as_array().ok_or("pools")?.len(), 2);
    assert_eq!(status["counts"]["audit_rows"], 0);
    code(
        f.store.acquire(input("command", "mac.go-test", false)?),
        "adapter_required",
    );
    f.add("qa.pool", "resource-1")?;
    let result = success(
        f.store.acquire(input("first", "qa.pool", false)?),
        "granted",
    )?;
    let _: RequestRecord = serde_json::from_value(result["request"].clone())?;
    let _: LeaseRecord = serde_json::from_value(result["lease"].clone())?;
    let _: ResourceRecord = serde_json::from_value(result["resource"].clone())?;
    assert_eq!(result["request"].as_object().ok_or("request")?.len(), 12);
    assert_eq!(result["lease"].as_object().ok_or("lease")?.len(), 14);
    assert_eq!(result["resource"].as_object().ok_or("resource")?.len(), 5);
    assert!(result["request"]["queue_sequence"].is_null());
    assert!(result["lease"]["ended_at"].is_null());
    let history = success(f.store.history(100, None), "ok")?;
    for row in history["entries"].as_array().ok_or("entries")? {
        assert_eq!(row.as_object().ok_or("audit")?.len(), 17);
        let _: AuditEntry = serde_json::from_value(row.clone())?;
        assert!(!row.to_string().contains("monotonic"));
    }
    Ok(())
}

#[test]
fn replay_conflict_and_immutable_terminal_snapshots() -> TestResult {
    let f = Fixture::new()?;
    f.add("qa.pool", "resource-1")?;
    let original = input("first", "qa.pool", false)?;
    let granted = success(f.store.acquire(original.clone()), "granted")?;
    let id = lease_id(&granted)?;
    assert_eq!(
        success(f.store.acquire(original.clone()), "granted")?,
        granted
    );
    let mut conflict = original.clone();
    conflict.requester_id = parse_ok(RequesterId::try_from("different"))?;
    code(f.store.acquire(conflict), "request_id_conflict");
    let mut conflict = original.clone();
    conflict.notify_callback = Some(parse_ok(HookName::try_from("hook"))?);
    code(f.store.acquire(conflict), "request_id_conflict");
    let released = success(f.store.release(&id), "released")?;
    assert_eq!(success(f.store.release(&id), "released")?, released);
    code(f.store.acquire(original), "lease_released");
    let next = success(
        f.store.acquire(input("second", "qa.pool", false)?),
        "granted",
    )?;
    assert_eq!(next["lease"]["fencing_token"], 2);
    assert_eq!(
        success(f.store.status(None, Some(&id)), "released")?,
        released
    );
    assert_eq!(released["resource"]["state"], "available");
    assert_eq!(released["resource"]["fencing_token"], 1);
    Ok(())
}

#[test]
fn wait_fifo_timeout_cancel_and_commit_notifications() -> TestResult {
    let f = Fixture::new()?;
    f.add("qa.pool", "resource-1")?;
    let mut events = f.store.subscribe_events();
    let mut changes = f.store.subscribe_changes();
    let first = success(
        f.store.acquire(input("first", "qa.pool", false)?),
        "granted",
    )?;
    assert!(changes.has_changed()?);
    changes.borrow_and_update();
    let queued = success(
        f.store.acquire(input("queued-1", "qa.pool", true)?),
        "queued",
    )?;
    success(
        f.store.acquire(input("queued-2", "qa.pool", true)?),
        "queued",
    )?;
    assert_eq!(queued["request"]["queue_sequence"], 1);
    assert!(queued["lease"].is_null());
    assert!(f.store.event_snapshot("queued-1")?.1);
    assert_eq!(f.store.run_scheduler_pass()?, Some(10 * SECOND));
    success(f.store.release(&lease_id(&first)?), "released")?;
    let event = events.try_recv()?;
    assert_eq!(event.request_id, "queued-1");
    assert_eq!(event.state, "granted");
    let promoted = success(f.store.status(Some("queued-1"), None), "leased")?;
    assert_eq!(promoted["lease"]["fencing_token"], 2);
    code(f.store.cancel("queued-1"), "request_not_cancellable");
    success(f.store.cancel("queued-2"), "cancelled")?;
    assert_eq!(events.try_recv()?.code, "request_cancelled");
    code(f.store.cancel("queued-2"), "request_cancelled");
    let mut timed = input("timed", "qa.pool", true)?;
    timed.wait_spec = WaitSpec::Wait(pos(SECOND)?);
    success(f.store.acquire(timed), "queued")?;
    f.clock.advance(SECOND)?;
    assert_eq!(
        success(f.store.queue_status(Some("qa.pool")), "ok")?["queued_count"],
        0
    );
    code(f.store.cancel("timed"), "request_timed_out");
    assert_eq!(events.try_recv()?.code, "request_timed_out");
    assert!(f.store.event_snapshot("timed")?.0.is_some());
    Ok(())
}

#[test]
fn policy_caps_max_active_renewal_and_eviction() -> TestResult {
    let f = Fixture::new()?;
    f.add("qa.pool", "resource-1")?;
    f.add("qa.pool", "resource-2")?;
    let mut p = policy("qa.pool")?;
    p.max_active = MaxActivePatch::Set(pos(1)?);
    p.max_lease_ns = Some(20 * SECOND);
    p.max_total_lease_ns = Some(25 * SECOND);
    p.max_wait_ns = Some(60 * SECOND);
    success(f.store.configure_pool(p), "configured")?;
    let first = success(
        f.store.acquire(input("first", "qa.pool", false)?),
        "granted",
    )?;
    let id = lease_id(&first)?;
    code(
        f.store.acquire(input("busy", "qa.pool", false)?),
        "no_wait_busy",
    );
    success(f.store.acquire(input("wait", "qa.pool", true)?), "queued")?;
    f.clock.advance(5 * SECOND)?;
    let renewed = success(f.store.renew(&id, 20 * SECOND, Some("operator")), "renewed")?;
    assert_eq!(renewed["lease"]["duration_ns"], 25 * SECOND);
    assert_eq!(
        success(f.store.renew(&id, SECOND, None), "renewed")?["lease"],
        renewed["lease"]
    );
    f.clock.advance(SECOND)?;
    code(
        f.store.renew(&id, 20 * SECOND, None),
        "duration_exceeds_max",
    );
    let evicted = success(f.store.evict(&id, "operator", "capacity"), "evicted")?;
    assert_eq!(evicted["request"]["outcome_code"], "lease_evicted");
    assert_eq!(
        success(f.store.evict(&id, "operator", ""), "evicted")?,
        evicted
    );
    code(f.store.renew(&id, SECOND, None), "lease_evicted");
    success(f.store.status(Some("wait"), None), "leased")?;
    let mut p = policy("qa.pool")?;
    p.max_active = MaxActivePatch::Clear;
    success(f.store.configure_pool(p), "configured")?;
    success(
        f.store.acquire(input("parallel", "qa.pool", false)?),
        "granted",
    )?;
    let mut p = policy("qa.pool")?;
    p.priority = Some(-1);
    code(f.store.configure_pool(p), "invalid_request");
    Ok(())
}

#[test]
fn class_priority_blocks_lower_class_and_preserves_fifo() -> TestResult {
    let f = Fixture::new()?;
    f.add("mac.go-test-manual", "go-1")?;
    f.add("mac.jvm-build", "jvm-1")?;
    success(
        f.store
            .add_resource_with_class("qa.go", Some("go-test"), "go-2", "manual", "operator"),
        "added",
    )?;
    let jvm = success(
        f.store.acquire(input("jvm", "mac.jvm-build", false)?),
        "granted",
    )?;
    success(
        f.store.acquire(input("jvm-wait", "mac.jvm-build", true)?),
        "queued",
    )?;
    code(
        f.store
            .acquire(input("go-busy", "mac.go-test-manual", false)?),
        "no_wait_busy",
    );
    success(
        f.store
            .acquire(input("go-wait", "mac.go-test-manual", true)?),
        "queued",
    )?;
    success(f.store.acquire(input("go-next", "qa.go", true)?), "queued")?;
    success(f.store.release(&lease_id(&jvm)?), "released")?;
    let go = success(f.store.status(Some("go-wait"), None), "leased")?;
    success(f.store.status(Some("go-next"), None), "queued")?;
    let status = success(f.store.class_queue_status("go-test"), "ok")?;
    assert_eq!(status["active_count"], 1);
    assert_eq!(status["queued_count"], 1);
    assert_eq!(
        status["active_leases"][0]
            .as_object()
            .ok_or("active")?
            .len(),
        4
    );
    assert_eq!(
        status["queued_requests"][0]
            .as_object()
            .ok_or("queued")?
            .len(),
        4
    );
    success(f.store.release(&lease_id(&go)?), "released")?;
    success(f.store.status(Some("go-next"), None), "leased")?;
    code(f.store.class_queue_status("unknown"), "invalid_request");
    Ok(())
}

#[test]
fn fencing_saturation_and_resource_transitions() -> TestResult {
    let f = Fixture::new()?;
    f.add("qa.pool", "resource-1")?;
    success(
        f.store
            .set_resource("resource.disable", "resource-1", false, "operator"),
        "disabled",
    )?;
    code(
        f.store.acquire(input("disabled", "qa.pool", false)?),
        "pool_disabled",
    );
    success(
        f.store
            .set_resource("resource.enable", "resource-1", false, "operator"),
        "enabled",
    )?;
    f.db()?.execute(
        "UPDATE resources SET fencing_token=? WHERE id='resource-1'",
        [i64::MAX - 1],
    )?;
    let granted = success(f.store.acquire(input("last", "qa.pool", false)?), "granted")?;
    assert_eq!(granted["lease"]["fencing_token"], i64::MAX);
    code(
        f.store
            .set_resource("resource.disable", "resource-1", false, "operator"),
        "invalid_transition",
    );
    let released = success(f.store.release(&lease_id(&granted)?), "released")?;
    assert_eq!(released["resource"]["state"], "disabled");
    code(
        f.store
            .set_resource("resource.enable", "resource-1", false, "operator"),
        "invalid_transition",
    );
    f.add("qa.pool", "resource-2")?;
    f.db()?.execute(
        "UPDATE resources SET fencing_token=? WHERE id='resource-2'",
        [i64::MAX],
    )?;
    f.store.run_scheduler_pass()?;
    assert_eq!(
        f.db()?.query_row(
            "SELECT state FROM resources WHERE id='resource-2'",
            [],
            |r| r.get::<_, String>(0)
        )?,
        "disabled"
    );
    f.db()?.execute(
        "UPDATE resources SET state='quarantined' WHERE id='go-test-01'",
        [],
    )?;
    code(
        f.store
            .set_resource("resource.recover", "go-test-01", false, "operator"),
        "invalid_request",
    );
    success(
        f.store
            .set_resource("resource.recover", "go-test-01", true, "operator"),
        "recovered",
    )?;
    Ok(())
}

#[test]
fn invalid_stored_fencing_tokens_fail_closed() -> TestResult {
    let f = Fixture::new()?;
    f.add("qa.pool", "resource-1")?;
    let db = f.db()?;
    db.execute_batch(
        "PRAGMA ignore_check_constraints=ON;
         UPDATE resources SET fencing_token=-1 WHERE id='resource-1'",
    )?;
    let request = input("fencing-check", "qa.pool", false)?;
    code(f.store.acquire(request.clone()), "storage_unavailable");
    code(
        f.store.status(Some("fencing-check"), None),
        "unknown_request",
    );

    db.execute(
        "UPDATE resources SET fencing_token=0 WHERE id='resource-1'",
        [],
    )?;
    let granted = success(f.store.acquire(request), "granted")?;
    let id = lease_id(&granted)?;
    db.execute("UPDATE leases SET fencing_token=0 WHERE id=?", [&id])?;
    code(f.store.status(None, Some(&id)), "storage_unavailable");
    Ok(())
}

#[test]
fn expiry_boundary_read_only_status_and_boot_recovery() -> TestResult {
    let f = Fixture::new()?;
    f.add("qa.pool", "resource-1")?;
    let granted = success(
        f.store.acquire(input("first", "qa.pool", false)?),
        "granted",
    )?;
    let id = lease_id(&granted)?;
    f.clock.advance(10 * SECOND)?;
    success(f.store.status(None, Some(&id)), "active")?;
    code(f.store.renew(&id, SECOND, None), "lease_expired");
    success(f.store.release(&id), "expired")?;
    let active = success(
        f.store.acquire(input("active", "qa.pool", false)?),
        "granted",
    )?;
    success(
        f.store.acquire(input("waiting", "qa.pool", true)?),
        "queued",
    )?;
    f.clock.reboot()?;
    code(f.store.queue_status(Some("qa.pool")), "storage_unavailable");
    let reopened = Store::open(&f.config, f.clock.clone())?;
    success(reopened.status(None, Some(&lease_id(&active)?)), "expired")?;
    success(reopened.status(Some("waiting"), None), "timed_out")?;
    assert_eq!(
        f.db()?
            .query_row("SELECT boot_session_id FROM settings", [], |r| r
                .get::<_, String>(0))?,
        OTHER_BOOT
    );
    assert_eq!(
        f.db()?.query_row(
            "SELECT COUNT(*) FROM audit WHERE cause='boot_change'",
            [],
            |r| r.get::<_, i64>(0)
        )?,
        4
    );
    Ok(())
}

#[test]
fn rbac_idempotence_last_admin_and_authorization_targets() -> TestResult {
    let f = Fixture::new()?;
    f.store
        .ensure_bootstrap_admins(&[" root, role:operator,root ".to_owned()])?;
    assert_eq!(f.store.load_all_rbac_grants()?.len(), 2);
    let grant = success(
        f.store
            .grant_rbac("worker", "consumer", "prefix:qa", "root"),
        "granted",
    )?;
    assert_eq!(
        success(
            f.store
                .grant_rbac("worker", "consumer", "prefix:qa", "someone"),
            "granted"
        )?,
        grant
    );
    assert_eq!(
        success(f.store.rbac_list(Some("worker"), None), "ok")?["grants"]
            .as_array()
            .ok_or("grants")?
            .len(),
        1
    );
    assert_eq!(
        success(f.store.revoke_rbac("root", "admin", "*", "root"), "revoked")?["revoked"],
        true
    );
    code(
        f.store.revoke_rbac("role:operator", "admin", "*", "root"),
        "invalid_transition",
    );
    assert_eq!(
        success(
            f.store.revoke_rbac("missing", "admin", "*", "root"),
            "revoked"
        )?["revoked"],
        false
    );
    code(
        f.store.grant_rbac("../invalid", "admin", "*", "root"),
        "invalid_request",
    );
    f.add("qa.pool", "resource-1")?;
    let acquired = success(
        f.store.acquire(input("target", "qa.pool", false)?),
        "granted",
    )?;
    let data = serde_json::from_value::<BTreeMap<String, Box<serde_json::value::RawValue>>>(
        json!({"lease_id":lease_id(&acquired)?}),
    )?;
    let target = f
        .store
        .resolve_authorization_target("lease.release", "", &data)?;
    assert!(target.found);
    assert_eq!(target.target_tag, "qa.pool");
    assert_eq!(target.owner_sub, "holder");
    let target =
        f.store
            .resolve_authorization_target("lease.cancel", "target", &BTreeMap::new())?;
    assert!(target.found);
    assert_eq!(target.owner_sub, "holder");
    assert!(
        !f.store
            .resolve_authorization_target("lease.cancel", "missing", &BTreeMap::new())?
            .found
    );
    assert!(
        f.store
            .resolve_authorization_target("eviction.list", "", &BTreeMap::new())?
            .found
    );
    Ok(())
}

fn old_database(version: u32) -> TestResult<(tempfile::TempDir, ServerConfig, Arc<FakeClock>)> {
    let dir = tempfile::Builder::new()
        .prefix("hl-migrate-")
        .tempdir_in("/tmp")?;
    let path = fs::canonicalize(dir.path())?.join("state");
    ensure_state_dir(&path, Uid::effective().as_raw())?;
    let db_path = path.join("leases.sqlite");
    let db = Connection::open(&db_path)?;
    fs::set_permissions(&db_path, fs::Permissions::from_mode(0o600))?;
    db.execute_batch(&curator_lease_server::schema::ddl(version)?)?;
    let clock = Arc::new(FakeClock::new());
    let at = clock.sample()?.wall_timestamp()?;
    db.execute(
        "INSERT INTO settings VALUES(1,?,?,?,?,?,?)",
        params![
            version,
            Uid::effective().as_raw(),
            1_200_000_000_000_i64,
            if version == 1 {
                1_800_000_000_000_i64
            } else {
                14_400_000_000_000_i64
            },
            BOOT,
            at
        ],
    )?;
    if version >= 3 {
        db.execute(
            "INSERT INTO lease_classes VALUES('go-test',1,1,1200000000000,2,?)",
            [&at],
        )?;
        db.execute(
            "INSERT INTO lease_classes VALUES('jvm-build',2,1,1800000000000,1,?)",
            [&at],
        )?;
        db.execute(
            "INSERT INTO pools VALUES('mac.go-test-manual','go-test','manual',8,?)",
            [&at],
        )?;
    } else {
        db.execute(
            "INSERT INTO pools VALUES('mac.go-test-manual','manual',8,?)",
            [&at],
        )?;
    }
    db.execute(
        "INSERT INTO resources VALUES('old-resource','mac.go-test-manual','leased',7,?,?)",
        params![at, at],
    )?;
    let identity_columns = if version >= 3 {
        ",requester_id,legacy_unattributed,class,class_queue_sequence"
    } else {
        ""
    };
    let identity_active = if version >= 3 {
        ",'old-holder',0,'go-test',NULL"
    } else {
        ""
    };
    let identity_queued = if version >= 3 {
        ",'old-waiter',0,'go-test',1"
    } else {
        ""
    };
    db.execute(&format!("INSERT INTO requests(request_id,tag,duration_ns,wait_mode,state,created_at,updated_at{identity_columns}) VALUES('old-active','mac.go-test-manual',10000000000,'no_wait','leased',?1,?1{identity_active})"),[&at])?;
    db.execute(&format!("INSERT INTO requests(request_id,tag,duration_ns,wait_mode,wait_timeout_ns,queue_sequence,queued_at,wait_deadline_at,queue_boot_session_id,queue_started_monotonic_ns,wait_deadline_monotonic_ns,state,created_at,updated_at{identity_columns}) VALUES('old-queued','mac.go-test-manual',10000000000,'wait',60000000000,7,?1,?2,?3,1000000000,61000000000,'queued',?1,?1{identity_queued})"),params![at,clock.sample()?.wall_timestamp_plus_ns(60*SECOND)?,BOOT])?;
    let (lease_identity, lease_values) = if version >= 3 {
        (",holder_id,legacy_unattributed", ",'old-holder',0")
    } else {
        ("", "")
    };
    db.execute(&format!("INSERT INTO leases(id,request_id,resource_id,state,duration_ns,granted_at,hard_end_at,boot_session_id,granted_monotonic_ns,hard_end_monotonic_ns,fencing_token{lease_identity}) VALUES('0123456789abcdef0123456789abcdef','old-active','old-resource','active',10000000000,?1,?2,?3,1000000000,11000000000,7{lease_values})"),params![at,clock.sample()?.wall_timestamp_plus_ns(10*SECOND)?,BOOT])?;
    if version >= 3 {
        db.execute("INSERT INTO audit(sequence,at,operation,actor_kind,request_id,requester_id,holder_id,legacy_unattributed,target_id,result_code,to_state) VALUES(9,?,'lease.acquire','caller','old-active','old-holder','old-holder',0,'old-active','ok','leased')",[&at])?;
        db.execute("UPDATE sqlite_sequence SET seq=999 WHERE name='audit'", [])?;
    } else {
        db.execute("INSERT INTO audit VALUES(9,?,'lease.acquire','old-active','old-active','ok',NULL,'leased')",[&at])?;
    }
    drop(db);
    Ok((
        dir,
        ServerConfig {
            state_dir: Some(path),
            ..ServerConfig::default()
        },
        clock,
    ))
}

#[test]
fn migrations_v1_v2_v3_preserve_data_identity_and_sequences() -> TestResult {
    for version in 1..=3 {
        let (_dir, config, clock) = old_database(version)?;
        let store = Store::open(&config, clock)?;
        let db = Connection::open(
            config
                .state_dir
                .as_ref()
                .ok_or("dir")?
                .join("leases.sqlite"),
        )?;
        assert_eq!(
            curator_lease_server::schema::verify(&db, Uid::effective().as_raw())?,
            4
        );
        let active = success(store.status(Some("old-active"), None), "leased")?;
        assert_eq!(active["request"]["legacy_unattributed"], version < 3);
        assert_eq!(
            active["request"]["requester_id"],
            if version < 3 {
                Value::Null
            } else {
                json!("old-holder")
            }
        );
        assert_eq!(active["lease"]["fencing_token"], 7);
        assert_eq!(
            db.query_row(
                "SELECT class_queue_sequence FROM requests WHERE request_id='old-queued'",
                [],
                |r| r.get::<_, i64>(0)
            )?,
            1
        );
        assert_eq!(
            db.query_row(
                "SELECT next_queue_sequence FROM lease_classes WHERE class='go-test'",
                [],
                |r| r.get::<_, i64>(0)
            )?,
            if version < 3 { 8 } else { 2 }
        );
        let history = success(store.history(100, None), "ok")?;
        assert_eq!(
            history["entries"][0]["actor_kind"],
            if version < 3 { "legacy" } else { "caller" }
        );
        assert_eq!(
            history["entries"][0]["origin"],
            if version < 3 {
                json!("pre_v3")
            } else {
                Value::Null
            }
        );
        assert_eq!(history["entries"][0].as_object().ok_or("audit")?.len(), 17);
        success(
            store.release("0123456789abcdef0123456789abcdef"),
            "released",
        )?;
        let promoted = success(store.status(Some("old-queued"), None), "leased")?;
        assert_eq!(promoted["lease"]["fencing_token"], 8);
        assert_eq!(promoted["lease"]["legacy_unattributed"], version < 3);
        assert!(store.event_snapshot("old-queued")?.0.is_some());
        if version == 3 {
            assert!(
                db.query_row(
                    "SELECT MIN(sequence) FROM audit WHERE sequence>9",
                    [],
                    |r| r.get::<_, i64>(0)
                )? > 999
            );
        }
        let mut replay = input("old-active", "mac.go-test-manual", false)?;
        replay.requester_id = parse_ok(RequesterId::try_from("old-holder"))?;
        code(
            store.acquire(replay),
            if version < 3 {
                "request_id_conflict"
            } else {
                "lease_released"
            },
        );
    }
    Ok(())
}

#[test]
fn migration_and_recovery_are_atomic_on_clock_failure() -> TestResult {
    for version in 1..=3 {
        let (_dir, config, clock) = old_database(version)?;
        *clock.0.lock().map_err(|_| "clock lock")? = Err(ClockError);
        assert!(Store::open(&config, clock.clone()).is_err());
        let db = Connection::open(
            config
                .state_dir
                .as_ref()
                .ok_or("dir")?
                .join("leases.sqlite"),
        )?;
        assert_eq!(
            curator_lease_server::schema::verify(&db, Uid::effective().as_raw())?,
            version
        );
        *clock.0.lock().map_err(|_| "clock lock")? = FakeClock::new().sample();
        clock.reboot()?;
        let store = Store::open(&config, clock)?;
        success(store.status(Some("old-active"), None), "expired")?;
        success(store.status(Some("old-queued"), None), "timed_out")?;
        assert_eq!(
            db.query_row(
                "SELECT COUNT(*) FROM audit WHERE cause='boot_change'",
                [],
                |r| r.get::<_, i64>(0)
            )?,
            4
        );
        assert_eq!(
            curator_lease_server::schema::verify(&db, Uid::effective().as_raw())?,
            4
        );
    }
    Ok(())
}

#[test]
fn corruption_and_overflow_fail_closed_without_partial_mutations() -> TestResult {
    let f = Fixture::new()?;
    f.add("qa.pool", "resource-1")?;
    let before = success(f.store.service_status(), "ok")?;
    f.clock
        .0
        .lock()
        .map_err(|_| "clock lock")?
        .as_mut()
        .map_err(|_| "clock")?
        .monotonic_ns = i64::MAX - 1;
    code(
        f.store.acquire(input("overflow", "qa.pool", false)?),
        "storage_unavailable",
    );
    assert_eq!(success(f.store.service_status(), "ok")?, before);
    *f.clock.0.lock().map_err(|_| "clock lock")? = FakeClock::new().sample();
    let held = success(f.store.acquire(input("held", "qa.pool", false)?), "granted")?;
    f.db()?.execute(
        "UPDATE pools SET next_queue_sequence=? WHERE tag='qa.pool'",
        [i64::MAX],
    )?;
    code(
        f.store.acquire(input("exhausted", "qa.pool", true)?),
        "queue_sequence_exhausted",
    );
    f.db()?.execute(
        "UPDATE leases SET boot_session_id=? WHERE id=?",
        params![OTHER_BOOT, lease_id(&held)?],
    )?;
    assert!(Store::open(&f.config, f.clock.clone()).is_err());
    Ok(())
}

#[test]
fn concurrent_connections_serialize_reservations_and_fences() -> TestResult {
    let f = Fixture::new()?;
    f.add("qa.pool", "resource-1")?;
    let a = Store::open(&f.config, f.clock.clone())?;
    let b = Store::open(&f.config, f.clock.clone())?;
    let barrier = Arc::new(std::sync::Barrier::new(2));
    let other = barrier.clone();
    let req_left = input("shared", "qa.pool", false)?;
    let req_right = input("shared", "qa.pool", false)?;
    let left = std::thread::spawn(move || {
        other.wait();
        a.acquire(req_left)
    });
    let right = std::thread::spawn(move || {
        barrier.wait();
        b.acquire(req_right)
    });
    let left = success(left.join().map_err(|_| "worker failed")?, "granted")?;
    let right = success(right.join().map_err(|_| "worker failed")?, "granted")?;
    assert_eq!(left, right);
    assert_eq!(
        f.db()?
            .query_row("SELECT COUNT(*) FROM leases", [], |r| r.get::<_, i64>(0))?,
        1
    );
    Ok(())
}

struct CaptureNotifier(Mutex<Vec<Value>>);
impl curator_lease_server::SanctuaryNotifier for CaptureNotifier {
    fn notify(
        &self,
        target: &str,
        notice: &curator_lease_server::EvictionNotice,
        prompt: &str,
    ) -> Result<(), String> {
        let payload: Value = serde_json::from_str(prompt).map_err(|e| e.to_string())?;
        if payload != serde_json::to_value(notice).map_err(|e| e.to_string())? {
            return Err("payload mismatch".to_owned());
        }
        self.0
            .lock()
            .map_err(|_| "notifier lock".to_owned())?
            .push(json!({"target":target,"notice":payload}));
        Ok(())
    }
}
async fn webhook_server(
    statuses: Vec<u16>,
) -> TestResult<(
    String,
    tokio::task::JoinHandle<TestResult<Vec<(String, Vec<u8>)>>>,
)> {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
    let url = format!("http://{}/hook", listener.local_addr()?);
    let task = tokio::spawn(async move {
        let mut captured = Vec::new();
        for status in statuses {
            let (mut stream, _) = listener.accept().await?;
            let mut bytes = Vec::new();
            let mut chunk = [0; 1024];
            let (headers, start, length) = loop {
                let n = stream.read(&mut chunk).await?;
                if n == 0 {
                    return Err("unexpected EOF".into());
                }
                bytes.extend_from_slice(&chunk[..n]);
                if let Some(end) = bytes.windows(4).position(|w| w == b"\r\n\r\n") {
                    let headers = std::str::from_utf8(&bytes[..end])?.to_ascii_lowercase();
                    let length = headers
                        .lines()
                        .find_map(|line| line.strip_prefix("content-length: "))
                        .ok_or("content length")?
                        .parse::<usize>()?;
                    break (headers, end + 4, length);
                }
            };
            while bytes.len() < start + length {
                let n = stream.read(&mut chunk).await?;
                if n == 0 {
                    return Err("body EOF".into());
                }
                bytes.extend_from_slice(&chunk[..n]);
            }
            captured.push((headers, bytes[start..start + length].to_vec()));
            stream
                .write_all(
                    format!(
                        "HTTP/1.1 {status} Test\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                    )
                    .as_bytes(),
                )
                .await?;
        }
        Ok(captured)
    });
    Ok((url, task))
}

#[tokio::test]
async fn eviction_webhook_retry_signature_sanctuary_and_callback() -> TestResult {
    use hmac::{Hmac, Mac};
    use sha2::Sha256;
    let f = Fixture::new()?;
    f.add("qa.pool", "resource-1")?;
    let (url, server) = webhook_server(vec![503, 204]).await?;
    let callback_path = fs::canonicalize(f._dir.path())?.join("callback.json");
    let notifier = Arc::new(CaptureNotifier(Mutex::new(Vec::new())));
    let mut config = f.config.clone();
    config.webhook_secret = Some(b"test-hook-secret".to_vec().into());
    config.sanctuary_notifier = Some(notifier.clone());
    config.callbacks.insert(
        "record".to_owned(),
        vec![
            "/bin/sh".to_owned(),
            "-c".to_owned(),
            "cat > \"$1\"".to_owned(),
            "callback".to_owned(),
            callback_path.to_string_lossy().into_owned(),
        ],
    );
    let mut req = input("hooks", "qa.pool", false)?;
    req.notify_webhook = Some(parse_ok(WebhookUrl::try_from(url))?);
    req.notify_sanctuary_holder = Some(parse_ok(ShortId::try_from("holder-job"))?);
    req.notify_sanctuary_supervisor = Some(parse_ok(ShortId::try_from("supervisor-job"))?);
    req.notify_callback = Some(parse_ok(HookName::try_from("record"))?);
    let granted = success(f.store.acquire(req), "granted")?;
    let id = lease_id(&granted)?;
    success(f.store.evict(&id, "operator", "capacity"), "evicted")?;
    assert_eq!(f.store.pending_eviction_jobs()?.len(), 4);
    deliver_pending_evictions(f.store.clone(), &config).await;
    assert!(f.store.pending_eviction_jobs()?.is_empty());
    let captured = tokio::time::timeout(Duration::from_secs(3), server)
        .await???
        .into_iter()
        .collect::<Vec<_>>();
    assert_eq!(captured.len(), 2);
    let body: Value = serde_json::from_slice(&captured[0].1)?;
    assert_eq!(body["event"], "lease.evicted");
    assert_eq!(body["evicted_by"], "operator");
    assert_eq!(body["ended_resource_state"], "available");
    assert!(body["ended_at"].is_string());
    assert_eq!(body.as_object().ok_or("notice")?.len(), 11);
    assert_eq!(
        body,
        serde_json::from_slice::<Value>(&fs::read(callback_path)?)?
    );
    let mut mac = Hmac::<Sha256>::new_from_slice(b"test-hook-secret")?;
    mac.update(&captured[0].1);
    let signature = format!("sha256={}", hex::encode(mac.finalize().into_bytes()));
    for (headers, payload) in captured {
        assert_eq!(serde_json::from_slice::<Value>(&payload)?, body);
        for prefix in ["x-curator-lease", "x-haligward-lease", "x-archon-lease"] {
            assert!(headers.contains(&format!("{prefix}-event: lease.evicted")));
            assert!(headers.contains(&format!("{prefix}-signature: {signature}")));
        }
    }
    {
        let notices = notifier.0.lock().map_err(|_| "notifier")?;
        assert_eq!(notices.len(), 2);
        assert!(notices.iter().any(|n| n["target"] == "holder-job"));
        assert!(notices.iter().any(|n| n["target"] == "supervisor-job"));
    }
    let deliveries = success(f.store.eviction_list(Some(&id), 100), "ok")?;
    for row in deliveries["deliveries"].as_array().ok_or("deliveries")? {
        assert_eq!(row["status"], "delivered");
        assert_eq!(
            row["attempts"],
            if row["channel"] == "webhook" { 2 } else { 1 }
        );
        assert!(row["last_error_code"].is_null());
    }
    // A second pass cannot redeliver persisted terminal jobs.
    deliver_pending_evictions(f.store.clone(), &config).await;
    assert_eq!(notifier.0.lock().map_err(|_| "notifier")?.len(), 2);
    Ok(())
}

#[tokio::test]
async fn expiry_defaults_override_and_delivery_failures() -> TestResult {
    let f = Fixture::new()?;
    f.add("qa.pool", "resource-1")?;
    let (url, server) = webhook_server(vec![400]).await?;
    let mut p = policy("qa.pool")?;
    p.default_webhook_url = HookPatch::Set(parse_ok(WebhookUrl::try_from(url))?);
    p.default_callback_name = HookPatch::Set(parse_ok(HookName::try_from("unknown"))?);
    success(f.store.configure_pool(p), "configured")?;
    let granted = success(
        f.store.acquire(input("defaults", "qa.pool", false)?),
        "granted",
    )?;
    f.clock.advance(10 * SECOND)?;
    f.store.run_scheduler_pass()?;
    let jobs = f.store.pending_eviction_jobs()?;
    assert_eq!(jobs.len(), 2);
    assert_eq!(jobs[0].notice.event, "lease.expired");
    assert!(jobs[0].notice.evicted_by.is_empty());
    let notice = serde_json::to_value(&jobs[0].notice)?;
    assert!(notice.get("evicted_by").is_none());
    deliver_pending_evictions(f.store.clone(), &f.config).await;
    assert_eq!(
        tokio::time::timeout(Duration::from_secs(3), server)
            .await???
            .len(),
        1
    );
    let result = success(f.store.eviction_list(Some(&lease_id(&granted)?), 20), "ok")?;
    let deliveries = result["deliveries"].as_array().ok_or("deliveries")?;
    assert_eq!(deliveries[0]["last_error_code"], "unconfigured");
    assert_eq!(deliveries[1]["last_error_code"], "http_status");
    assert_eq!(deliveries[1]["attempts"], 1);
    let mut clear = policy("qa.pool")?;
    clear.default_webhook_url = HookPatch::Clear;
    clear.default_callback_name = HookPatch::Clear;
    success(f.store.configure_pool(clear), "configured")?;
    let mut req = input("override", "qa.pool", false)?;
    req.notify_callback = Some(parse_ok(HookName::try_from("slow"))?);
    let granted = success(f.store.acquire(req), "granted")?;
    success(
        f.store.evict(&lease_id(&granted)?, "operator", ""),
        "evicted",
    )?;
    let mut config = f.config.clone();
    config.hook_timeout = Duration::from_millis(20);
    config.callbacks.insert(
        "slow".to_owned(),
        vec!["/bin/sleep".to_owned(), "1".to_owned()],
    );
    deliver_pending_evictions(f.store.clone(), &config).await;
    assert_eq!(
        success(f.store.eviction_list(Some(&lease_id(&granted)?), 20), "ok")?["deliveries"][0]["last_error_code"],
        "timeout"
    );
    Ok(())
}

#[tokio::test]
async fn sanctuary_executable_receives_exact_enqueue_arguments() -> TestResult {
    let f = Fixture::new()?;
    f.add("qa.pool", "resource-1")?;
    let root = fs::canonicalize(f._dir.path())?;
    let script = root.join("sanctuary");
    let output = root.join("arguments");
    fs::write(
        &script,
        format!(
            "#!/bin/sh\nprintf '%s\\n' \"$@\" > '{}'\n",
            output.display()
        ),
    )?;
    fs::set_permissions(&script, fs::Permissions::from_mode(0o700))?;
    let mut config = f.config.clone();
    config.sanctuary_bin = Some(script.to_string_lossy().into_owned());
    let mut req = input("notice", "qa.pool", false)?;
    req.notify_sanctuary_holder = Some(parse_ok(ShortId::try_from("worker"))?);
    let granted = success(f.store.acquire(req), "granted")?;
    let id = lease_id(&granted)?;
    success(f.store.evict(&id, "operator", ""), "evicted")?;
    deliver_pending_evictions(f.store.clone(), &config).await;
    let args = fs::read_to_string(output)?;
    let lines: Vec<_> = args.lines().collect();
    assert_eq!(
        &lines[..8],
        &[
            "enqueue",
            "--execution",
            "worker",
            "--id",
            &format!("{id}-sanctuary_holder"),
            "--ref",
            &id,
            "--prompt"
        ]
    );
    assert_eq!(
        serde_json::from_str::<Value>(lines.get(8).ok_or("prompt")?)?["lease_id"],
        id
    );
    Ok(())
}

#[test]
fn refusal_precedence_reservation_replay_and_strict_waits() -> TestResult {
    let f = Fixture::new()?;
    let mut duration = input("duration", "unknown", true)?;
    duration.duration_ns = pos(1_200_000_000_001)?;
    duration.wait_spec = WaitSpec::Wait(pos(14_400_000_000_001)?);
    code(f.store.acquire(duration.clone()), "duration_exceeds_max");
    code(f.store.cancel("duration"), "duration_exceeds_max");
    duration.request_id = parse_ok(RequestId::try_from("wait-max"))?;
    duration.duration_ns = pos(SECOND)?;
    code(f.store.acquire(duration), "wait_exceeds_max");
    let unknown = input("unknown", "qa.later", false)?;
    let refused = f.store.acquire(unknown.clone());
    code(refused.clone(), "unknown_tag");
    assert_eq!(refused.data.get("lease"), Some(&Value::Null));
    f.add("qa.later", "later")?;
    let replay = f.store.acquire(unknown);
    code(replay.clone(), "unknown_tag");
    assert_eq!(replay.data, refused.data);
    for (i, mode, timeout, expected) in [
        (0, "bad", None, "invalid_wait_mode"),
        (1, "wait", None, "invalid_wait_timeout"),
        (2, "wait", Some(0), "invalid_wait_timeout"),
        (3, "no_wait", Some(SECOND), "invalid_wait_timeout"),
        (4, "no_wait", Some(0), "invalid_wait_timeout"),
    ] {
        let id = format!("invalid-{i}");
        assert_eq!(
            AcquireInput::parse(
                id.clone(),
                "holder",
                "qa.later",
                10 * SECOND,
                mode,
                timeout,
                None,
                None,
                None,
                None,
            )
            .err(),
            Some(expected)
        );
        code(f.store.status(Some(&id), None), "unknown_request");
    }
    let mut p = policy("qa.later")?;
    p.max_lease_ns = Some(2_000_000_000_000);
    success(f.store.configure_pool(p), "configured")?;
    // Policy expansion does not reconsider an earlier persisted refusal.
    code(
        f.store.acquire(input("unknown", "qa.later", false)?),
        "unknown_tag",
    );
    assert!(f.store.event_snapshot("unknown")?.0.is_none());
    Ok(())
}

#[test]
fn audit_exact_causal_rows_and_pagination() -> TestResult {
    let f = Fixture::new()?;
    f.add("qa.pool", "resource-1")?;
    let granted = success(
        f.store.acquire(input("audit-request", "qa.pool", false)?),
        "granted",
    )?;
    let id = lease_id(&granted)?;
    success(f.store.evict(&id, "operator", ""), "evicted")?;
    let history = success(f.store.history(100, None), "ok")?;
    let entries = history["entries"].as_array().ok_or("entries")?;
    assert_eq!(entries.len(), 8);
    assert_eq!(entries[0]["operation"], "resource.add");
    assert_eq!(entries[0]["requester_id"], "operator");
    assert!(entries[0]["request_id"].is_null());
    assert!(entries[0]["holder_id"].is_null());
    assert_eq!(entries[1]["actor_kind"], "caller");
    assert_eq!(entries[1]["requester_id"], "holder");
    assert_eq!(entries[1]["holder_id"], "holder");
    assert!(entries[1]["cause"].is_null());
    for row in &entries[2..4] {
        assert_eq!(row["actor_component"], "scheduler");
        assert_eq!(row["cause"], "grant");
        assert_eq!(row["cause_ref_kind"], "request");
        assert_eq!(row["cause_ref_id"], "audit-request");
        assert_eq!(row["legacy_unattributed"], false);
        assert!(row["origin"].is_null());
    }
    for row in &entries[4..7] {
        assert_eq!(row["actor_kind"], "system");
        assert_eq!(row["cause"], "eviction");
        assert_eq!(row["cause_ref_kind"], "lease");
        assert_eq!(row["cause_ref_id"], id);
        assert_eq!(row["result_code"], "lease_evicted");
    }
    assert_eq!(entries[7]["actor_kind"], "caller");
    assert_eq!(entries[7]["requester_id"], "operator");
    assert_eq!(entries[7]["target_id"], id);
    assert!(entries[7]["holder_id"].is_null());
    let page = success(f.store.history(2, Some(7)), "ok")?;
    assert_eq!(page["entries"][0]["sequence"], 5);
    assert_eq!(page["entries"][1]["sequence"], 6);
    Ok(())
}

#[test]
fn class_duration_caps_and_sequence_exhaustion() -> TestResult {
    let f = Fixture::new()?;
    f.add("mac.jvm-build", "jvm-resource")?;
    let mut long = input("long", "mac.jvm-build", false)?;
    long.duration_ns = pos(1_800_000_000_000)?;
    let granted = success(f.store.acquire(long), "granted")?;
    f.db()?.execute(
        "UPDATE lease_classes SET next_queue_sequence=? WHERE class='jvm-build'",
        [i64::MAX],
    )?;
    code(
        f.store.acquire(input("full-class", "mac.jvm-build", true)?),
        "queue_sequence_exhausted",
    );
    success(f.store.release(&lease_id(&granted)?), "released")?;
    // Sequence exhaustion only refuses queuing; it cannot prevent a direct grant.
    success(
        f.store.acquire(input("direct", "mac.jvm-build", true)?),
        "granted",
    )?;
    code(
        f.store.add_resource_with_class(
            "mac.jvm-build",
            Some("go-test"),
            "bad",
            "manual",
            "operator",
        ),
        "invalid_request",
    );
    Ok(())
}

#[test]
fn opening_rejects_orphan_journals_and_schema_drift() -> TestResult {
    let f = Fixture::new()?;
    let path = f.path()?.with_file_name("leases.sqlite-journal");
    fs::write(&path, [])?;
    fs::set_permissions(&path, fs::Permissions::from_mode(0o600))?;
    assert!(Store::open(&f.config, f.clock.clone()).is_err());
    fs::remove_file(path)?;
    f.db()?
        .execute_batch("CREATE TABLE unexpected(value TEXT);")?;
    assert!(Store::open(&f.config, f.clock.clone()).is_err());
    let dir = tempfile::Builder::new()
        .prefix("hl-orphan-")
        .tempdir_in("/tmp")?;
    let state = fs::canonicalize(dir.path())?.join("state");
    ensure_state_dir(&state, Uid::effective().as_raw())?;
    fs::write(state.join("leases.sqlite-wal"), [])?;
    let config = ServerConfig {
        state_dir: Some(state.clone()),
        ..ServerConfig::default()
    };
    assert!(Store::open(&config, Arc::new(FakeClock::new())).is_err());
    assert!(!state.join("leases.sqlite").exists());
    Ok(())
}

use curator_lease_server::StoreError;
use curator_lease_server::eviction::{EvictionDispatcher, validate_callbacks};

fn startup_code<T>(result: Result<T, StoreError>, expected: &str) {
    assert!(matches!(result, Err(StoreError::Startup(ref code)) if code == expected));
}

#[test]
fn acquire_validates_identifiers_and_hooks_before_any_transaction() -> TestResult {
    let f = Fixture::new()?;
    f.add("qa.pool", "resource-1")?;
    let mut valid = input("valid", "qa.pool", false)?;
    valid.notify_webhook = Some(parse_ok(WebhookUrl::try_from("https://example.com/hook"))?);
    valid.notify_sanctuary_holder = Some(parse_ok(ShortId::try_from("holder-1"))?);
    valid.notify_sanctuary_supervisor = Some(parse_ok(ShortId::try_from("supervisor-1"))?);
    valid.notify_callback = Some(parse_ok(HookName::try_from("callback-1"))?);
    success(f.store.acquire(valid), "granted")?;
    let before: i64 = f
        .db()?
        .query_row("SELECT count(*) FROM audit", [], |r| r.get(0))?;
    *f.clock.0.lock().map_err(|_| "clock")? = Err(ClockError);
    for bad in ["", "bad id", "../bad", "bad/id", "bad\0id"] {
        assert_eq!(
            AcquireInput::parse(
                bad,
                "holder",
                "qa.pool",
                10 * SECOND,
                "no_wait",
                None,
                None,
                None,
                None,
                None,
            )
            .err(),
            Some("invalid_request_id")
        );
        assert_eq!(
            AcquireInput::parse(
                "unreserved",
                "holder",
                bad,
                10 * SECOND,
                "no_wait",
                None,
                None,
                None,
                None,
                None,
            )
            .err(),
            Some("invalid_tag")
        );
    }
    for field in 0..4 {
        for bad in ["", "bad value", "../hook", "file:///tmp/hook", "bad\0hook"] {
            let (wh, sh, ss, cb) = match field {
                0 => (Some(bad.to_owned()), None, None, None),
                1 => (None, Some(bad.to_owned()), None, None),
                2 => (None, None, Some(bad.to_owned()), None),
                _ => (None, None, None, Some(bad.to_owned())),
            };
            assert_eq!(
                AcquireInput::parse(
                    "unreserved",
                    "holder",
                    "qa.pool",
                    10 * SECOND,
                    "no_wait",
                    None,
                    wh,
                    sh,
                    ss,
                    cb,
                )
                .err(),
                Some("invalid_request")
            );
        }
    }
    assert_eq!(
        f.db()?
            .query_row("SELECT count(*) FROM requests", [], |r| r.get::<_, i64>(0))?,
        1
    );
    assert_eq!(
        f.db()?
            .query_row("SELECT count(*) FROM audit", [], |r| r.get::<_, i64>(0))?,
        before
    );
    Ok(())
}

#[test]
fn policy_hook_defaults_validate_and_clear_before_writing() -> TestResult {
    let f = Fixture::new()?;
    f.add("qa.pool", "resource-1")?;
    let mut p = policy("qa.pool")?;
    p.default_webhook_url =
        HookPatch::Set(parse_ok(WebhookUrl::try_from("https://example.com/hook"))?);
    p.default_sanctuary_supervisor = HookPatch::Set(parse_ok(ShortId::try_from("supervisor-1"))?);
    p.default_callback_name = HookPatch::Set(parse_ok(HookName::try_from("callback-1"))?);
    success(f.store.configure_pool(p), "configured")?;
    let before = f.db()?.query_row("SELECT default_webhook_url || default_sanctuary_supervisor || default_callback_name FROM pool_policies WHERE tag='qa.pool'", [], |r| r.get::<_, String>(0))?;
    *f.clock.0.lock().map_err(|_| "clock")? = Err(ClockError);
    for field in 0..3 {
        for bad in ["bad value", "../hook", "file:///tmp/hook", "bad\0hook"] {
            let (wh, ss, cb) = match field {
                0 => (Some(bad.to_owned()), None, None),
                1 => (None, Some(bad.to_owned()), None),
                _ => (None, None, Some(bad.to_owned())),
            };
            assert_eq!(
                PoolPolicyInput::parse(
                    "qa.pool", "operator", None, None, None, None, false, None, wh, ss, cb,
                )
                .err(),
                Some("invalid_request")
            );
        }
    }
    *f.clock.0.lock().map_err(|_| "clock")? = FakeClock::new().sample();
    assert_eq!(f.db()?.query_row("SELECT default_webhook_url || default_sanctuary_supervisor || default_callback_name FROM pool_policies WHERE tag='qa.pool'", [], |r| r.get::<_, String>(0))?, before);
    let mut clear = policy("qa.pool")?;
    clear.default_webhook_url = HookPatch::Clear;
    clear.default_sanctuary_supervisor = HookPatch::Clear;
    clear.default_callback_name = HookPatch::Clear;
    let cleared = success(f.store.configure_pool(clear), "configured")?;
    for key in [
        "default_webhook_url",
        "default_sanctuary_supervisor",
        "default_callback_name",
    ] {
        assert!(cleared["policy"][key].is_null());
    }
    Ok(())
}

#[test]
fn history_and_eviction_filters_reject_invalid_boundaries() -> TestResult {
    let f = Fixture::new()?;
    for limit in [i64::MIN, -1, 0, 101, i64::MAX] {
        code(f.store.history(limit, None), "invalid_request");
        code(f.store.eviction_list(None, limit), "invalid_request");
    }
    for before in [i64::MIN, -1, 0] {
        code(f.store.history(1, Some(before)), "invalid_request");
    }
    for id in ["", "bad", "../lease", "fffffffffffffffffffffffffffffffff"] {
        code(f.store.eviction_list(Some(id), 1), "invalid_request");
    }
    for limit in [1, 100] {
        success(f.store.history(limit, None), "ok")?;
        success(f.store.history(limit, Some(1)), "ok")?;
        success(f.store.eviction_list(None, limit), "ok")?;
        success(
            f.store
                .eviction_list(Some("0123456789abcdef0123456789abcdef"), limit),
            "ok",
        )?;
    }
    Ok(())
}

#[test]
fn startup_refusals_have_exact_codes() -> TestResult {
    let f = Fixture::new()?;
    let uid = Uid::effective().as_raw();
    let dir = f.config.state_dir.as_ref().ok_or("state dir")?;
    fs::set_permissions(dir, fs::Permissions::from_mode(0o755))?;
    startup_code(
        Store::open(&f.config, f.clock.clone()),
        "permissions_invalid",
    );
    fs::set_permissions(dir, fs::Permissions::from_mode(0o700))?;
    fs::set_permissions(f.path()?, fs::Permissions::from_mode(0o644))?;
    startup_code(
        Store::open(&f.config, f.clock.clone()),
        "permissions_invalid",
    );
    fs::set_permissions(f.path()?, fs::Permissions::from_mode(0o600))?;
    startup_code(
        check_owned_file(&f.path()?, uid.wrapping_add(1)),
        "unsafe_state_path",
    );
    startup_code(
        ensure_state_dir(dir, uid.wrapping_add(1)),
        "unsafe_state_path",
    );
    let alias = dir.join("alias");
    symlink(f.path()?, &alias)?;
    startup_code(check_owned_file(&alias, uid), "unsafe_state_path");
    Store::open(&f.config, f.clock.clone())?;
    for (sql, expected) in [
        ("PRAGMA user_version=5", "state_incompatible"),
        ("CREATE TABLE extra(value TEXT)", "state_incompatible"),
        (
            "DROP INDEX requests_tag_queue_sequence",
            "state_incompatible",
        ),
        (
            "PRAGMA foreign_keys=OFF; UPDATE resources SET tag='missing'",
            "state_corrupt",
        ),
        (
            "PRAGMA ignore_check_constraints=ON; UPDATE resources SET fencing_token=-1",
            "state_corrupt",
        ),
        (
            "UPDATE settings SET owner_uid=owner_uid+1",
            "unsafe_state_path",
        ),
    ] {
        let f = Fixture::new()?;
        f.db()?.execute_batch(sql)?;
        startup_code(Store::open(&f.config, f.clock.clone()), expected);
    }
    let Fixture {
        _dir,
        config,
        clock,
        store,
    } = Fixture::new()?;
    drop(store);
    fs::write(
        config
            .state_dir
            .as_ref()
            .ok_or("dir")?
            .join("leases.sqlite"),
        b"not a database",
    )?;
    startup_code(Store::open(&config, clock), "state_corrupt");
    Ok(())
}

#[test]
fn root_execution_is_refused_before_resolving_or_creating_state() -> TestResult {
    let dir = tempfile::tempdir()?;
    let path = fs::canonicalize(dir.path())?.join("state");
    let config = ServerConfig {
        state_dir: Some(path.clone()),
        ..ServerConfig::default()
    };
    if Uid::effective().is_root() {
        startup_code(
            curator_lease_server::storage::resolve_state_dir(&config),
            "unsafe_state_path",
        );
        startup_code(
            Store::open(&config, Arc::new(FakeClock::new())),
            "unsafe_state_path",
        );
        assert!(!path.exists());
    } else {
        assert_eq!(
            curator_lease_server::storage::resolve_state_dir(&config)?,
            path
        );
        Store::open(&config, Arc::new(FakeClock::new()))?;
        assert!(path.join("leases.sqlite").exists());
    }
    Ok(())
}

#[test]
fn orphan_sidecars_and_bootstrap_cleanup_are_fail_closed() -> TestResult {
    for suffix in ["-wal", "-shm", "-journal"] {
        let root = tempfile::tempdir()?;
        let state = fs::canonicalize(root.path())?.join("state");
        ensure_state_dir(&state, Uid::effective().as_raw())?;
        let path = state.join(format!("leases.sqlite{suffix}"));
        fs::write(&path, [])?;
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600))?;
        let config = ServerConfig {
            state_dir: Some(state.clone()),
            ..ServerConfig::default()
        };
        startup_code(
            Store::open(&config, Arc::new(FakeClock::new())),
            "state_corrupt",
        );
        assert!(path.exists());
        assert!(!state.join("leases.sqlite").exists());
    }
    for defect in [
        "none",
        "base_mode",
        "journal_mode",
        "base_link",
        "journal_link",
        "wal",
        "shm",
    ] {
        let root = tempfile::tempdir()?;
        let state = fs::canonicalize(root.path())?.join("state");
        ensure_state_dir(&state, Uid::effective().as_raw())?;
        let base = state.join(".leases.sqlite.init-0123456789abcdef0123456789abcdef");
        let journal =
            base.with_file_name(".leases.sqlite.init-0123456789abcdef0123456789abcdef-journal");
        for path in [&base, &journal] {
            fs::write(path, b"unfinished")?;
            fs::set_permissions(path, fs::Permissions::from_mode(0o600))?;
        }
        let expected = match defect {
            "base_mode" | "journal_mode" => {
                fs::set_permissions(
                    if defect == "base_mode" {
                        &base
                    } else {
                        &journal
                    },
                    fs::Permissions::from_mode(0o644),
                )?;
                "permissions_invalid"
            }
            "base_link" | "journal_link" => {
                let path = if defect == "base_link" {
                    &base
                } else {
                    &journal
                };
                fs::remove_file(path)?;
                symlink("missing", path)?;
                "unsafe_state_path"
            }
            "wal" | "shm" => {
                fs::write(
                    state.join(format!(
                        ".leases.sqlite.init-0123456789abcdef0123456789abcdef-{defect}"
                    )),
                    [],
                )?;
                "state_corrupt"
            }
            _ => "",
        };
        let config = ServerConfig {
            state_dir: Some(state.clone()),
            ..ServerConfig::default()
        };
        let result = Store::open(&config, Arc::new(FakeClock::new()));
        if defect == "none" {
            result?;
            assert!(!base.exists() && !journal.exists());
            assert!(state.join("leases.sqlite").exists());
        } else {
            startup_code(result, expected);
            assert!(
                fs::symlink_metadata(&base).is_ok(),
                "base removed for {defect}"
            );
            assert!(
                fs::symlink_metadata(&journal).is_ok(),
                "journal removed for {defect}"
            );
            assert!(!state.join("leases.sqlite").exists());
        }
    }
    Ok(())
}

fn pending_callback(f: &Fixture, id: &str, name: &str) -> TestResult<i64> {
    let mut req = input(id, "qa.pool", false)?;
    req.notify_callback = Some(parse_ok(HookName::try_from(name))?);
    let granted = success(f.store.acquire(req), "granted")?;
    success(
        f.store.evict(&lease_id(&granted)?, "operator", ""),
        "evicted",
    )?;
    Ok(f.store.pending_eviction_jobs()?.last().ok_or("job")?.id)
}

#[test]
fn eviction_result_allowlist_and_clock_fallback() -> TestResult {
    let f = Fixture::new()?;
    f.add("qa.pool", "resource-1")?;
    let id = pending_callback(&f, "pending", "callback")?;
    for (status, error) in [
        ("pending", None),
        ("unknown", None),
        ("failed", None),
        ("delivered", Some("timeout")),
        ("failed", Some("invalid_request")),
        ("failed", Some("")),
        ("failed", Some("arbitrary")),
    ] {
        assert!(matches!(
            f.store.record_eviction_result(id, status, 1, error),
            Err(StoreError::InvalidRequest)
        ));
        assert_eq!(f.store.pending_eviction_jobs()?.len(), 1);
    }
    for attempts in [-1, 0] {
        assert!(matches!(
            f.store
                .record_eviction_result(id, "delivered", attempts, None),
            Err(StoreError::InvalidRequest)
        ));
    }
    for error in [
        None,
        Some("http_status"),
        Some("connect_failed"),
        Some("timeout"),
        Some("exec_failed"),
        Some("unconfigured"),
    ] {
        f.db()?.execute("UPDATE eviction_deliveries SET status='pending',attempts=0,last_error_code=NULL WHERE id=?", [id])?;
        *f.clock.0.lock().map_err(|_| "clock")? = Err(ClockError);
        f.store.record_eviction_result(
            id,
            if error.is_none() {
                "delivered"
            } else {
                "failed"
            },
            2,
            error,
        )?;
        assert!(f.store.pending_eviction_jobs()?.is_empty());
        let row = &success(f.store.eviction_list(None, 1), "ok")?["deliveries"][0];
        assert_eq!(row["last_error_code"], json!(error));
        assert_eq!(row["attempts"], 2);
        assert!(row["updated_at"].as_str().is_some_and(|v| !v.is_empty()));
        f.store.record_eviction_result(id, "delivered", 1, None)?;
        assert_eq!(
            success(f.store.eviction_list(None, 1), "ok")?["deliveries"][0],
            *row
        );
    }
    Ok(())
}

#[test]
fn callback_allowlist_validation_matches_go() {
    assert!(validate_callbacks(&BTreeMap::new()).is_ok());
    assert!(
        validate_callbacks(&BTreeMap::from([(
            "hook-1".into(),
            vec!["/bin/echo".into(), "".into(), "hello world".into()]
        )]))
        .is_ok()
    );
    for (key, argv) in [
        ("", vec!["/bin/true"]),
        ("Bad", vec!["/bin/true"]),
        ("../bad", vec!["/bin/true"]),
        ("hook", vec![]),
        ("hook", vec![""]),
        ("hook", vec!["true"]),
        ("hook", vec!["./true"]),
        ("hook", vec!["/bin/tr\0ue"]),
        ("hook", vec!["/bin/echo", "bad\0arg"]),
    ] {
        assert_eq!(
            validate_callbacks(&BTreeMap::from([(
                key.into(),
                argv.into_iter().map(str::to_owned).collect()
            )])),
            Err("invalid_request")
        );
    }
}

#[test]
fn scheduler_rejects_corrupt_class_membership_and_preserves_queue() -> TestResult {
    for classified in [false, true] {
        let f = Fixture::new()?;
        success(
            f.store.add_resource_with_class(
                "qa.pool",
                classified.then_some("go-test"),
                "resource-1",
                "manual",
                "operator",
            ),
            "added",
        )?;
        let granted = success(
            f.store.acquire(input("holder", "qa.pool", false)?),
            "granted",
        )?;
        success(f.store.acquire(input("waiter", "qa.pool", true)?), "queued")?;
        if classified {
            f.db()?
                .execute("UPDATE pools SET class='jvm-build' WHERE tag='qa.pool'", [])?;
        } else {
            f.db()?.execute("UPDATE requests SET class='go-test',class_queue_sequence=1 WHERE request_id='waiter'", [])?;
        }
        code(f.store.release(&lease_id(&granted)?), "storage_unavailable");
        assert_eq!(
            f.db()?.query_row(
                "SELECT state FROM requests WHERE request_id='waiter'",
                [],
                |r| r.get::<_, String>(0)
            )?,
            "queued"
        );
        if classified {
            f.db()?
                .execute("UPDATE pools SET class='go-test' WHERE tag='qa.pool'", [])?;
        } else {
            f.db()?.execute("UPDATE requests SET class=NULL,class_queue_sequence=NULL WHERE request_id='waiter'", [])?;
        }
        success(f.store.release(&lease_id(&granted)?), "released")?;
        success(f.store.status(Some("waiter"), None), "leased")?;
    }
    Ok(())
}

use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

struct GatedNotifier {
    calls: AtomicUsize,
    active: AtomicUsize,
    peak: AtomicUsize,
    released: Mutex<bool>,
    gate: std::sync::Condvar,
}
impl curator_lease_server::SanctuaryNotifier for GatedNotifier {
    fn notify(
        &self,
        _: &str,
        _: &curator_lease_server::EvictionNotice,
        _: &str,
    ) -> Result<(), String> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        let active = self.active.fetch_add(1, Ordering::SeqCst) + 1;
        self.peak.fetch_max(active, Ordering::SeqCst);
        let guard = self.released.lock().map_err(|_| "gate")?;
        // A bounded wait also keeps a failing assertion from hanging the runtime.
        let _guard = self
            .gate
            .wait_timeout_while(guard, Duration::from_secs(5), |v| !*v)
            .map_err(|_| "gate")?;
        self.active.fetch_sub(1, Ordering::SeqCst);
        Ok(())
    }
}

#[tokio::test]
async fn dispatcher_bounds_deduplicates_and_joins_shutdown() -> TestResult {
    let f = Fixture::new()?;
    f.add("qa.pool", "resource-1")?;
    for i in 0..12 {
        let mut req = input(&format!("job-{i}"), "qa.pool", false)?;
        req.notify_sanctuary_holder = Some(parse_ok(ShortId::try_from("holder"))?);
        let granted = success(f.store.acquire(req), "granted")?;
        success(
            f.store.evict(&lease_id(&granted)?, "operator", ""),
            "evicted",
        )?;
    }
    let notifier = Arc::new(GatedNotifier {
        calls: AtomicUsize::new(0),
        active: AtomicUsize::new(0),
        peak: AtomicUsize::new(0),
        released: Mutex::new(false),
        gate: std::sync::Condvar::new(),
    });
    let config = ServerConfig {
        sanctuary_notifier: Some(notifier.clone()),
        hook_timeout: Duration::from_secs(3),
        ..f.config.clone()
    };
    let dispatcher = Arc::new(EvictionDispatcher::new(f.store.clone(), &config)?);
    tokio::join!(dispatcher.dispatch_pending(), dispatcher.dispatch_pending());
    tokio::time::timeout(Duration::from_secs(2), async {
        while notifier.active.load(Ordering::SeqCst) != 8 {
            tokio::task::yield_now().await;
        }
    })
    .await?;
    dispatcher.dispatch_pending().await;
    assert_eq!(notifier.calls.load(Ordering::SeqCst), 8);
    let stopping = {
        let dispatcher = dispatcher.clone();
        tokio::spawn(async move { dispatcher.stop().await })
    };
    tokio::time::sleep(Duration::from_millis(30)).await;
    assert!(
        !stopping.is_finished(),
        "shutdown must join active deliveries"
    );
    *notifier.released.lock().map_err(|_| "gate")? = true;
    notifier.gate.notify_all();
    tokio::time::timeout(Duration::from_secs(2), stopping).await??;
    assert_eq!(notifier.active.load(Ordering::SeqCst), 0);
    assert_eq!(notifier.peak.load(Ordering::SeqCst), 8);
    assert_eq!(notifier.calls.load(Ordering::SeqCst), 8);
    assert_eq!(f.store.pending_eviction_jobs()?.len(), 4);
    dispatcher.dispatch_pending().await;
    dispatcher.stop().await;
    assert_eq!(f.store.pending_eviction_jobs()?.len(), 4);
    let next = EvictionDispatcher::new(f.store.clone(), &config)?;
    next.dispatch_pending().await;
    next.join().await;
    next.dispatch_pending().await;
    next.stop().await;
    assert_eq!(notifier.calls.load(Ordering::SeqCst), 12);
    assert!(f.store.pending_eviction_jobs()?.is_empty());
    Ok(())
}

struct WriterProbeClock {
    inner: FakeClock,
    path: PathBuf,
    enabled: AtomicBool,
    saw_writer_lock: AtomicBool,
    caller_thread: std::thread::ThreadId,
    saw_blocking_thread: AtomicBool,
}
impl Clock for WriterProbeClock {
    fn sample(&self) -> Result<ClockSample, ClockError> {
        if self.enabled.load(Ordering::SeqCst) {
            let db = Connection::open(&self.path).map_err(|_| ClockError)?;
            db.busy_timeout(Duration::ZERO).map_err(|_| ClockError)?;
            let locked = matches!(db.execute_batch("BEGIN IMMEDIATE"), Err(rusqlite::Error::SqliteFailure(e, _)) if e.code == rusqlite::ErrorCode::DatabaseBusy);
            self.saw_writer_lock.store(locked, Ordering::SeqCst);
            self.saw_blocking_thread.store(
                std::thread::current().id() != self.caller_thread,
                Ordering::SeqCst,
            );
            return Err(ClockError);
        }
        self.inner.sample()
    }
}

#[tokio::test]
async fn result_recording_owns_immediate_transaction_on_blocking_worker() -> TestResult {
    let f = Fixture::new()?;
    f.add("qa.pool", "resource-1")?;
    pending_callback(&f, "pending", "missing")?;
    let clock = Arc::new(WriterProbeClock {
        inner: FakeClock::new(),
        path: f.path()?,
        enabled: AtomicBool::new(false),
        saw_writer_lock: AtomicBool::new(false),
        caller_thread: std::thread::current().id(),
        saw_blocking_thread: AtomicBool::new(false),
    });
    let store = Arc::new(Store::open(&f.config, clock.clone())?);
    clock.enabled.store(true, Ordering::SeqCst);
    deliver_pending_evictions(store, &f.config).await;
    assert!(clock.saw_writer_lock.load(Ordering::SeqCst));
    assert!(clock.saw_blocking_thread.load(Ordering::SeqCst));
    assert!(f.store.pending_eviction_jobs()?.is_empty());
    Ok(())
}

async fn response_server(
    headers: String,
    body: Vec<u8>,
) -> TestResult<(String, tokio::task::JoinHandle<TestResult>)> {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
    let url = format!("http://{}/hook", listener.local_addr()?);
    let task = tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await?;
        let mut received = Vec::new();
        loop {
            let mut buf = [0; 2048];
            let n = stream.read(&mut buf).await?;
            if n == 0 {
                return Err("short request".into());
            }
            received.extend_from_slice(&buf[..n]);
            if let Some(end) = received.windows(4).position(|v| v == b"\r\n\r\n") {
                let text = String::from_utf8_lossy(&received[..end]).to_ascii_lowercase();
                let length: usize = text
                    .lines()
                    .find_map(|line| line.strip_prefix("content-length: "))
                    .ok_or("content length")?
                    .parse()?;
                if received.len() >= end + 4 + length {
                    break;
                }
            }
        }
        stream.write_all(headers.as_bytes()).await?;
        stream.write_all(&body).await?;
        // Leave the response open to distinguish bounded drainage from EOF reads.
        tokio::time::sleep(Duration::from_secs(3)).await;
        Ok(())
    });
    Ok((url, task))
}

async fn evict_to_webhook(f: &Fixture, url: String, config: &ServerConfig) -> TestResult<Value> {
    f.add("qa.pool", "resource-1")?;
    let mut req = input("webhook", "qa.pool", false)?;
    req.notify_webhook = Some(parse_ok(WebhookUrl::try_from(url))?);
    let granted = success(f.store.acquire(req), "granted")?;
    success(
        f.store.evict(&lease_id(&granted)?, "operator", ""),
        "evicted",
    )?;
    deliver_pending_evictions(f.store.clone(), config).await;
    Ok(success(f.store.eviction_list(None, 1), "ok")?["deliveries"][0].clone())
}

#[tokio::test]
async fn webhook_never_redirects_signed_payload_even_with_injected_client() -> TestResult {
    let f = Fixture::new()?;
    let sink = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
    let (url, server) = response_server(
        format!(
            "HTTP/1.1 302 Found\r\nLocation: http://{}/secret\r\nContent-Length: 0\r\n\r\n",
            sink.local_addr()?
        ),
        vec![],
    )
    .await?;
    let config = ServerConfig {
        webhook_secret: Some(b"test-secret".to_vec().into()),
        http_client: Some(reqwest::Client::new()),
        ..f.config.clone()
    };
    let row = evict_to_webhook(&f, url, &config).await?;
    server.abort();
    assert_eq!(row["last_error_code"], "http_status");
    assert_eq!(row["attempts"], 1);
    assert!(
        tokio::time::timeout(Duration::from_millis(50), sink.accept())
            .await
            .is_err()
    );
    Ok(())
}

#[tokio::test]
async fn webhook_response_drain_is_bounded_and_inside_attempt_timeout() -> TestResult {
    for (length, expected) in [(1, "timeout"), (4096, ""), (8192, "")] {
        let f = Fixture::new()?;
        let (url, server) = response_server(
            "HTTP/1.1 200 OK\r\nContent-Length: 100000\r\n\r\n".into(),
            vec![b'x'; length],
        )
        .await?;
        let config = ServerConfig {
            hook_timeout: Duration::from_millis(150),
            ..f.config.clone()
        };
        let row = tokio::time::timeout(Duration::from_secs(1), evict_to_webhook(&f, url, &config))
            .await??;
        server.abort();
        if expected.is_empty() {
            assert_eq!(row["status"], "delivered");
        } else {
            assert_eq!(row["last_error_code"], expected);
        }
        assert_eq!(row["attempts"], 1);
    }
    Ok(())
}

#[tokio::test]
async fn persisted_invalid_delivery_targets_fail_closed() -> TestResult {
    let f = Fixture::new()?;
    f.add("qa.pool", "resource-1")?;
    let notifier = Arc::new(CaptureNotifier(Mutex::new(Vec::new())));
    let config = ServerConfig {
        sanctuary_notifier: Some(notifier.clone()),
        callbacks: BTreeMap::from([("Bad".into(), vec!["/bin/true".into()])]),
        ..f.config.clone()
    };
    for (i, (channel, target)) in [
        ("webhook", ""),
        ("webhook", "file:///tmp/hook"),
        ("webhook", "http://localhost/bad path"),
        ("sanctuary_holder", ""),
        ("sanctuary_supervisor", "../job"),
        ("callback", "Bad"),
    ]
    .into_iter()
    .enumerate()
    {
        let id = pending_callback(&f, &format!("invalid-{i}"), "hook")?;
        f.db()?.execute(
            "UPDATE eviction_deliveries SET channel=?,target=? WHERE id=?",
            params![channel, target, id],
        )?;
        deliver_pending_evictions(f.store.clone(), &config).await;
        let row = &success(f.store.eviction_list(None, 1), "ok")?["deliveries"][0];
        assert_eq!(row["last_error_code"], "unconfigured");
        assert_eq!(row["attempts"], 1);
    }
    assert!(notifier.0.lock().map_err(|_| "notifier")?.is_empty());
    Ok(())
}

#[test]
fn sanctuary_path_resolution_ignores_relative_entries_and_paths() -> TestResult {
    let root = tempfile::tempdir()?;
    let root_path = fs::canonicalize(root.path())?;
    let bin = root_path.join("bin");
    fs::create_dir(&bin)?;
    for dir in [&root_path, &bin] {
        for name in [
            "curator-host",
            "curator-sanctuary",
            "haligward-sanctuary",
            "archon-sanctuary",
        ] {
            let path = dir.join(name);
            fs::write(&path, b"#!/bin/sh\nexit 0\n")?;
            fs::set_permissions(path, fs::Permissions::from_mode(0o700))?;
        }
    }
    for (path, configured, expected) in [
        (":", "", "unconfigured"),
        (".", "", "unconfigured"),
        ("bin", "", "unconfigured"),
        (bin.to_str().ok_or("bin")?, "./curator-host", "unconfigured"),
        (
            root_path.to_str().ok_or("root")?,
            "bin/curator-host",
            "unconfigured",
        ),
        (
            bin.to_str().ok_or("bin")?,
            "./curator-sanctuary",
            "unconfigured",
        ),
        (
            root_path.to_str().ok_or("root")?,
            "bin/curator-sanctuary",
            "unconfigured",
        ),
        (bin.to_str().ok_or("bin")?, "curator-host", "delivered"),
        (bin.to_str().ok_or("bin")?, "curator-sanctuary", "delivered"),
        (bin.to_str().ok_or("bin")?, "", "delivered"),
    ] {
        let output = std::process::Command::new(std::env::current_exe()?)
            .args(["--exact", "sanctuary_path_resolution_child", "--nocapture"])
            .current_dir(&root_path)
            .env("PATH", path)
            .env("HL_TEST_SANCTUARY_BIN", configured)
            .env("HL_TEST_SANCTUARY_EXPECTED", expected)
            .output()?;
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stdout)
        );
    }
    Ok(())
}

#[test]
fn sanctuary_lookup_precedence_and_real_enqueue_args() -> TestResult {
    let root = tempfile::tempdir()?;
    let root_path = fs::canonicalize(root.path())?;
    let bin = root_path.join("bin");
    fs::create_dir(&bin)?;
    let log = root_path.join("invoked.log");
    let explicit = root_path.join("explicit-host");
    let write_stub = |path: &std::path::Path, label: &str| -> TestResult {
        let script = format!(
            "#!/bin/sh\nprintf '%s\\n' '{label}' > \"$HL_TEST_SANCTUARY_LOG\"\nfor arg in \"$@\"; do printf '%s\\n' \"$arg\" >> \"$HL_TEST_SANCTUARY_LOG\"; done\nexit 0\n"
        );
        fs::write(path, script)?;
        fs::set_permissions(path, fs::Permissions::from_mode(0o755))?;
        Ok(())
    };
    write_stub(&explicit, "explicit")?;
    for name in [
        "curator-host",
        "curator-sanctuary",
        "haligward-sanctuary",
        "archon-sanctuary",
    ] {
        write_stub(&bin.join(name), name)?;
    }

    let cases = [
        (explicit.to_str().ok_or("explicit")?.to_owned(), "explicit"),
        (String::new(), "curator-host"),
    ];
    for (configured, want) in cases {
        let _ = fs::remove_file(&log);
        let output = std::process::Command::new(std::env::current_exe()?)
            .args(["--exact", "sanctuary_path_resolution_child", "--nocapture"])
            .current_dir(&root_path)
            .env("PATH", bin.to_str().ok_or("bin")?)
            .env("HL_TEST_SANCTUARY_BIN", &configured)
            .env("HL_TEST_SANCTUARY_EXPECTED", "delivered")
            .env("HL_TEST_SANCTUARY_LOG", &log)
            .output()?;
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stdout)
        );
        let lines: Vec<String> = fs::read_to_string(&log)?
            .lines()
            .map(str::to_owned)
            .collect();
        assert_eq!(lines.first().map(String::as_str), Some(want));
        assert_eq!(lines.get(1).map(String::as_str), Some("enqueue"));
        assert_eq!(lines.get(2).map(String::as_str), Some("--execution"));
        assert_eq!(lines.get(3).map(String::as_str), Some("holder"));
        assert_eq!(lines.get(4).map(String::as_str), Some("--id"));
        assert_eq!(lines.get(6).map(String::as_str), Some("--ref"));
        assert_eq!(lines.get(8).map(String::as_str), Some("--prompt"));
        let notice: Value = serde_json::from_str(lines.get(9).ok_or("prompt")?)?;
        assert_eq!(notice["event"], "lease.evicted");
        assert_eq!(notice["trigger"], "eviction");
    }

    // Remove binaries one by one to prove exact fallback chain:
    // curator-host > curator-sanctuary > haligward-sanctuary > archon-sanctuary.
    for (removed, next_winner) in [
        ("curator-host", "curator-sanctuary"),
        ("curator-sanctuary", "haligward-sanctuary"),
        ("haligward-sanctuary", "archon-sanctuary"),
    ] {
        fs::remove_file(bin.join(removed))?;
        let _ = fs::remove_file(&log);
        let output = std::process::Command::new(std::env::current_exe()?)
            .args(["--exact", "sanctuary_path_resolution_child", "--nocapture"])
            .current_dir(&root_path)
            .env("PATH", bin.to_str().ok_or("bin")?)
            .env("HL_TEST_SANCTUARY_BIN", "")
            .env("HL_TEST_SANCTUARY_EXPECTED", "delivered")
            .env("HL_TEST_SANCTUARY_LOG", &log)
            .output()?;
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stdout)
        );
        let lines: Vec<String> = fs::read_to_string(&log)?
            .lines()
            .map(str::to_owned)
            .collect();
        assert_eq!(lines.first().map(String::as_str), Some(next_winner));
    }

    // Group/world-writable curator-host must be rejected in favor of safe fallback.
    write_stub(&bin.join("curator-host"), "unsafe-host")?;
    fs::set_permissions(bin.join("curator-host"), fs::Permissions::from_mode(0o777))?;
    let _ = fs::remove_file(&log);
    let output = std::process::Command::new(std::env::current_exe()?)
        .args(["--exact", "sanctuary_path_resolution_child", "--nocapture"])
        .current_dir(&root_path)
        .env("PATH", bin.to_str().ok_or("bin")?)
        .env("HL_TEST_SANCTUARY_BIN", "")
        .env("HL_TEST_SANCTUARY_EXPECTED", "delivered")
        .env("HL_TEST_SANCTUARY_LOG", &log)
        .output()?;
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stdout)
    );
    let lines: Vec<String> = fs::read_to_string(&log)?
        .lines()
        .map(str::to_owned)
        .collect();
    assert_eq!(lines.first().map(String::as_str), Some("archon-sanctuary"));
    Ok(())
}

#[tokio::test]
async fn sanctuary_path_resolution_child() -> TestResult {
    let Ok(expected) = std::env::var("HL_TEST_SANCTUARY_EXPECTED") else {
        return Ok(());
    };
    let f = Fixture::new()?;
    f.add("qa.pool", "resource-1")?;
    let mut req = input("path", "qa.pool", false)?;
    req.notify_sanctuary_holder = Some(parse_ok(ShortId::try_from("holder"))?);
    let granted = success(f.store.acquire(req), "granted")?;
    success(
        f.store.evict(&lease_id(&granted)?, "operator", ""),
        "evicted",
    )?;
    let configured = std::env::var("HL_TEST_SANCTUARY_BIN")?;
    let config = ServerConfig {
        sanctuary_bin: (!configured.is_empty()).then_some(configured),
        ..f.config.clone()
    };
    deliver_pending_evictions(f.store.clone(), &config).await;
    let row = &success(f.store.eviction_list(None, 1), "ok")?["deliveries"][0];
    if expected == "delivered" {
        assert_eq!(row["status"], expected);
    } else {
        assert_eq!(row["last_error_code"], expected);
    }
    Ok(())
}

struct BlockingClock {
    inner: FakeClock,
    enabled: AtomicBool,
    entered: AtomicBool,
    released: Mutex<bool>,
    gate: std::sync::Condvar,
}
impl Clock for BlockingClock {
    fn sample(&self) -> Result<ClockSample, ClockError> {
        if self.enabled.load(Ordering::SeqCst) {
            self.entered.store(true, Ordering::SeqCst);
            let guard = self.released.lock().map_err(|_| ClockError)?;
            let _guard = self
                .gate
                .wait_timeout_while(guard, Duration::from_secs(3), |v| !*v)
                .map_err(|_| ClockError)?;
        }
        self.inner.sample()
    }
}

#[tokio::test]
async fn pending_snapshot_does_not_block_the_async_runtime() -> TestResult {
    let f = Fixture::new()?;
    let clock = Arc::new(BlockingClock {
        inner: FakeClock::new(),
        enabled: AtomicBool::new(false),
        entered: AtomicBool::new(false),
        released: Mutex::new(false),
        gate: std::sync::Condvar::new(),
    });
    let store = Arc::new(Store::open(&f.config, clock.clone())?);
    clock.enabled.store(true, Ordering::SeqCst);
    let writer = {
        let store = store.clone();
        tokio::task::spawn_blocking(move || store.run_scheduler_pass())
    };
    tokio::time::timeout(Duration::from_secs(1), async {
        while !clock.entered.load(Ordering::SeqCst) {
            tokio::task::yield_now().await;
        }
    })
    .await?;
    let dispatcher = Arc::new(EvictionDispatcher::new(store, &f.config)?);
    let dispatch = {
        let dispatcher = dispatcher.clone();
        tokio::spawn(async move { dispatcher.dispatch_pending().await })
    };
    let start = std::time::Instant::now();
    tokio::time::sleep(Duration::from_millis(30)).await;
    assert!(
        start.elapsed() < Duration::from_secs(1),
        "SQLite snapshot blocked the runtime"
    );
    assert!(!dispatch.is_finished());
    *clock.released.lock().map_err(|_| "gate")? = true;
    clock.gate.notify_all();
    writer.await??;
    dispatch.await?;
    dispatcher.stop().await;
    Ok(())
}

#[tokio::test]
async fn timed_out_notifier_is_joined_before_dispatcher_shutdown() -> TestResult {
    let f = Fixture::new()?;
    f.add("qa.pool", "resource-1")?;
    let mut req = input("timeout", "qa.pool", false)?;
    req.notify_sanctuary_holder = Some(parse_ok(ShortId::try_from("holder"))?);
    let granted = success(f.store.acquire(req), "granted")?;
    success(
        f.store.evict(&lease_id(&granted)?, "operator", ""),
        "evicted",
    )?;
    let notifier = Arc::new(GatedNotifier {
        calls: AtomicUsize::new(0),
        active: AtomicUsize::new(0),
        peak: AtomicUsize::new(0),
        released: Mutex::new(false),
        gate: std::sync::Condvar::new(),
    });
    let config = ServerConfig {
        sanctuary_notifier: Some(notifier.clone()),
        hook_timeout: Duration::from_millis(20),
        ..f.config.clone()
    };
    let dispatcher = Arc::new(EvictionDispatcher::new(f.store.clone(), &config)?);
    dispatcher.dispatch_pending().await;
    tokio::time::timeout(Duration::from_secs(1), async {
        while notifier.active.load(Ordering::SeqCst) != 1 {
            tokio::task::yield_now().await;
        }
    })
    .await?;
    tokio::time::sleep(Duration::from_millis(50)).await;
    let stopping = tokio::spawn(async move { dispatcher.stop().await });
    tokio::time::sleep(Duration::from_millis(30)).await;
    assert!(!stopping.is_finished());
    *notifier.released.lock().map_err(|_| "gate")? = true;
    notifier.gate.notify_all();
    tokio::time::timeout(Duration::from_secs(1), stopping).await??;
    assert_eq!(notifier.active.load(Ordering::SeqCst), 0);
    assert_eq!(
        success(f.store.eviction_list(None, 1), "ok")?["deliveries"][0]["last_error_code"],
        "timeout"
    );
    Ok(())
}

fn parse_core_lease_state(name: &str) -> TestResult<curator_lease_core::LeaseState> {
    match name {
        "active" => Ok(curator_lease_core::LeaseState::Active),
        "released" => Ok(curator_lease_core::LeaseState::Released),
        "expired" => Ok(curator_lease_core::LeaseState::Expired),
        "evicted" => Ok(curator_lease_core::LeaseState::Evicted),
        other => Err(format!("unexpected lease state: {other}").into()),
    }
}

fn parse_core_request_state(name: &str) -> TestResult<curator_lease_core::RequestState> {
    match name {
        "queued" => Ok(curator_lease_core::RequestState::Queued),
        "leased" => Ok(curator_lease_core::RequestState::Leased),
        "released" => Ok(curator_lease_core::RequestState::Released),
        "expired" => Ok(curator_lease_core::RequestState::Expired),
        "evicted" => Ok(curator_lease_core::RequestState::Evicted),
        "cancelled" => Ok(curator_lease_core::RequestState::Cancelled),
        "timed_out" => Ok(curator_lease_core::RequestState::TimedOut),
        "refused" => Ok(curator_lease_core::RequestState::Refused),
        other => Err(format!("unexpected request state: {other}").into()),
    }
}

fn db_lease_state(f: &Fixture, lid: &str) -> TestResult<(curator_lease_core::LeaseState, i64)> {
    let (state, hard_end): (String, i64) = f.db()?.query_row(
        "SELECT state, hard_end_monotonic_ns FROM leases WHERE id=?",
        [lid],
        |r| Ok((r.get(0)?, r.get(1)?)),
    )?;
    Ok((parse_core_lease_state(&state)?, hard_end))
}

fn db_request_state(f: &Fixture, rid: &str) -> TestResult<(curator_lease_core::RequestState, i64)> {
    let (state, deadline): (String, Option<i64>) = f.db()?.query_row(
        "SELECT state, wait_deadline_monotonic_ns FROM requests WHERE request_id=?",
        [rid],
        |r| Ok((r.get(0)?, r.get(1)?)),
    )?;
    Ok((parse_core_request_state(&state)?, deadline.unwrap_or(0)))
}

fn promoted_audit_order(f: &Fixture) -> TestResult<Vec<String>> {
    let db = f.db()?;
    let mut stmt = db.prepare(
        "SELECT request_id FROM audit \
         WHERE from_state='queued' AND to_state='leased' \
         ORDER BY sequence ASC",
    )?;
    let rows = stmt
        .query_map([], |r| r.get::<_, String>(0))?
        .collect::<Result<Vec<_>, _>>()?;
    Ok(rows)
}

#[test]
fn seam_waiter_outranks_matches_sqlite_promotion_order() -> TestResult {
    use curator_lease_core::waiter_outranks;
    let f = Fixture::new()?;

    // 1. Multi-pool equal-priority unclassified promotion (regression for scheduler.rs:155):
    //    Pool `qa.a` (prio 10) has queued head at seq=2, while pool `qa.z` (prio 10) has queued
    //    head at seq=1. Both holders expire simultaneously in ONE scheduler pass; `qa.z` (seq=1)
    //    MUST be promoted strictly before `qa.a` (seq=2), matching `waiter_outranks(10, 1, 10, 2)`.
    f.add("qa.a", "a-res-1")?;
    f.add("qa.z", "z-res-1")?;
    let mut pa = policy("qa.a")?;
    pa.priority = Some(10);
    success(f.store.configure_pool(pa), "configured")?;
    let mut pz = policy("qa.z")?;
    pz.priority = Some(10);
    success(f.store.configure_pool(pz), "configured")?;

    let mut hold_a = input("hold-a", "qa.a", false)?;
    hold_a.duration_ns = pos(5 * SECOND)?;
    let mut hold_z = input("hold-z", "qa.z", false)?;
    hold_z.duration_ns = pos(5 * SECOND)?;
    success(f.store.acquire(hold_a), "granted")?;
    success(f.store.acquire(hold_z), "granted")?;

    // Advance qa.a's next_queue_sequence to 2 by enqueuing & cancelling a dummy waiter.
    let q_dummy = success(f.store.acquire(input("a-dummy", "qa.a", true)?), "queued")?;
    assert_eq!(q_dummy["request"]["queue_sequence"], 1);
    success(f.store.cancel("a-dummy"), "cancelled")?;

    let q_a2 = success(f.store.acquire(input("a-seq2", "qa.a", true)?), "queued")?;
    let q_a3 = success(f.store.acquire(input("a-seq3", "qa.a", true)?), "queued")?;
    let q_z1 = success(f.store.acquire(input("z-seq1", "qa.z", true)?), "queued")?;
    let seq_a2 = q_a2["request"]["queue_sequence"].as_i64().ok_or("a2 seq")?;
    let seq_a3 = q_a3["request"]["queue_sequence"].as_i64().ok_or("a3 seq")?;
    let seq_z1 = q_z1["request"]["queue_sequence"].as_i64().ok_or("z1 seq")?;
    assert_eq!((seq_z1, seq_a2, seq_a3), (1, 2, 3));

    // Expire both holders in one scheduler pass and observe the committed audit promotion sequence!
    f.clock.advance(5 * SECOND)?;
    f.store.run_scheduler_pass()?;
    let pass1 = promoted_audit_order(&f)?;
    assert_eq!(
        pass1,
        vec!["z-seq1", "a-seq2"],
        "equal-priority unclassified pools must promote seq=1 (qa.z) before seq=2 (qa.a)"
    );
    // Release `a-seq2` so `a-seq3` promotes next; verify full FIFO sequence on committed audit rows.
    let a2_st = success(f.store.status(Some("a-seq2"), None), "leased")?;
    success(f.store.release(&lease_id(&a2_st)?), "released")?;
    let uncl_audit = promoted_audit_order(&f)?;
    assert_eq!(uncl_audit, vec!["z-seq1", "a-seq2", "a-seq3"]);
    let uncl_keys = [
        ("z-seq1", 10_i64, seq_z1),
        ("a-seq2", 10, seq_a2),
        ("a-seq3", 10, seq_a3),
    ];
    for i in 0..uncl_keys.len() {
        for j in (i + 1)..uncl_keys.len() {
            assert!(waiter_outranks(
                uncl_keys[i].1,
                uncl_keys[i].2,
                uncl_keys[j].1,
                uncl_keys[j].2
            ));
            assert!(!waiter_outranks(
                uncl_keys[j].1,
                uncl_keys[j].2,
                uncl_keys[i].1,
                uncl_keys[i].2
            ));
        }
    }

    // 2. Cross-class priority (jvm-build prio 2 > go-test prio 1) + multi-pool class FIFO,
    //    verified strictly from committed `audit.sequence` rows (never polling candidates).
    let base_audit_len = promoted_audit_order(&f)?.len();
    f.add("mac.go-test-manual", "go-1")?;
    f.add("mac.jvm-build", "jvm-1")?;
    success(
        f.store.add_resource_with_class(
            "qa.go-extra",
            Some("go-test"),
            "go-2",
            "manual",
            "operator",
        ),
        "added",
    )?;
    let jvm_hold = success(
        f.store.acquire(input("cls-hold", "mac.jvm-build", false)?),
        "granted",
    )?;
    let q_jvm = success(
        f.store.acquire(input("cls-jvm-w", "mac.jvm-build", true)?),
        "queued",
    )?;
    let q_go1 = success(
        f.store
            .acquire(input("cls-go-w1", "mac.go-test-manual", true)?),
        "queued",
    )?;
    let q_go2 = success(
        f.store.acquire(input("cls-go-w2", "qa.go-extra", true)?),
        "queued",
    )?;
    assert_eq!(q_jvm["request"]["state"], "queued");
    assert_eq!(q_go1["request"]["state"], "queued");
    assert_eq!(q_go2["request"]["state"], "queued");

    let class_prios: BTreeMap<String, i64> = f
        .db()?
        .prepare("SELECT class, priority FROM lease_classes")?
        .query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, i64>(1)?)))?
        .collect::<Result<_, _>>()?;
    let go_prio = *class_prios.get("go-test").ok_or("go-test priority")?;
    let jvm_prio = *class_prios.get("jvm-build").ok_or("jvm-build priority")?;
    let cseq = |rid: &str| -> TestResult<i64> {
        Ok(f.db()?.query_row(
            "SELECT class_queue_sequence FROM requests WHERE request_id=?",
            [rid],
            |r| r.get(0),
        )?)
    };
    let meta: BTreeMap<String, (i64, i64)> = [
        ("cls-jvm-w".to_owned(), (jvm_prio, cseq("cls-jvm-w")?)),
        ("cls-go-w1".to_owned(), (go_prio, cseq("cls-go-w1")?)),
        ("cls-go-w2".to_owned(), (go_prio, cseq("cls-go-w2")?)),
    ]
    .into_iter()
    .collect();

    // Release the JVM holder -> in one transaction, higher-priority `cls-jvm-w` promotes strictly
    // before `cls-go-w1` (once the jvm-build queue drains, go-test unblocks up to max_active=1),
    // while `cls-go-w2` remains queued. Committed `audit.sequence` proves exact promotion order.
    success(f.store.release(&lease_id(&jvm_hold)?), "released")?;
    let after_r1 = &promoted_audit_order(&f)?[base_audit_len..];
    assert_eq!(after_r1, ["cls-jvm-w", "cls-go-w1"]);
    assert_eq!(
        success(f.store.status(Some("cls-go-w2"), None), "queued")?["request"]["state"],
        "queued"
    );

    // Release cls-jvm-w -> go-test is still at max_active=1 (`cls-go-w1`), so no promotion yet.
    let jvm_w_st = success(f.store.status(Some("cls-jvm-w"), None), "leased")?;
    success(f.store.release(&lease_id(&jvm_w_st)?), "released")?;
    let after_r2 = &promoted_audit_order(&f)?[base_audit_len..];
    assert_eq!(after_r2, ["cls-jvm-w", "cls-go-w1"]);

    // Release cls-go-w1 -> cls-go-w2 promotes next in strict class FIFO order.
    let go1_st = success(f.store.status(Some("cls-go-w1"), None), "leased")?;
    success(f.store.release(&lease_id(&go1_st)?), "released")?;
    let cls_audit = &promoted_audit_order(&f)?[base_audit_len..];
    assert_eq!(cls_audit, ["cls-jvm-w", "cls-go-w1", "cls-go-w2"]);

    for i in 0..cls_audit.len() {
        for j in (i + 1)..cls_audit.len() {
            let (pa, sa) = meta[&cls_audit[i]];
            let (pb, sb) = meta[&cls_audit[j]];
            assert!(waiter_outranks(pa, sa, pb, sb));
            assert!(!waiter_outranks(pb, sb, pa, sa));
        }
    }
    Ok(())
}

#[test]
fn seam_step_lease_matches_live_server_transitions() -> TestResult {
    use curator_lease_core::{BootEpochMatch, LeaseState, LeaseStepOp, step_lease};
    let f = Fixture::new()?;
    f.add("qa.lease-seam", "res-1")?;
    let boot0 = f.clock.sample()?.boot_session_id;

    // Same-boot precondition holds across Paths 1..4 (boot-change boundary tested in Path 5).
    // Path 1: Active -> Released (non-overdue), then post-terminal Evict/ExpireCheck stay Released.
    let g1 = success(
        f.store.acquire(input("ls-rel", "qa.lease-seam", false)?),
        "granted",
    )?;
    let lid1 = lease_id(&g1)?;
    let (mut model1, he1) = db_lease_state(&f, &lid1)?;
    assert_eq!(model1, LeaseState::Active);
    let now = f.clock.sample()?.monotonic_ns;
    assert_eq!(f.clock.sample()?.boot_session_id, boot0);
    success(f.store.release(&lid1), "released")?;
    model1 = step_lease(
        model1,
        LeaseStepOp::Release,
        BootEpochMatch::SameBoot,
        now,
        he1,
    );
    assert_eq!(db_lease_state(&f, &lid1)?.0, model1);
    assert_eq!(model1, LeaseState::Released);
    f.clock.advance(20 * SECOND)?;
    let now_after = f.clock.sample()?.monotonic_ns;
    success(f.store.evict(&lid1, "operator", "post-release"), "released")?;
    model1 = step_lease(
        model1,
        LeaseStepOp::Evict,
        BootEpochMatch::SameBoot,
        now_after,
        he1,
    );
    assert_eq!(db_lease_state(&f, &lid1)?.0, model1);
    f.store.run_scheduler_pass()?;
    model1 = step_lease(
        model1,
        LeaseStepOp::ExpireCheck,
        BootEpochMatch::SameBoot,
        now_after,
        he1,
    );
    assert_eq!(db_lease_state(&f, &lid1)?.0, model1);

    // Path 2: Active -> Expired at inclusive boundary `now == hard_end` via ExpireCheck sweep.
    let g2 = success(
        f.store.acquire(input("ls-exp", "qa.lease-seam", false)?),
        "granted",
    )?;
    let lid2 = lease_id(&g2)?;
    let (mut model2, he2) = db_lease_state(&f, &lid2)?;
    f.clock.advance(10 * SECOND)?;
    let now_eq = f.clock.sample()?.monotonic_ns;
    assert_eq!(now_eq, he2);
    f.store.run_scheduler_pass()?;
    model2 = step_lease(
        model2,
        LeaseStepOp::ExpireCheck,
        BootEpochMatch::SameBoot,
        now_eq,
        he2,
    );
    assert_eq!(db_lease_state(&f, &lid2)?.0, model2);
    assert_eq!(model2, LeaseState::Expired);
    success(f.store.release(&lid2), "expired")?;
    model2 = step_lease(
        model2,
        LeaseStepOp::Release,
        BootEpochMatch::SameBoot,
        now_eq,
        he2,
    );
    assert_eq!(db_lease_state(&f, &lid2)?.0, model2);
    success(f.store.evict(&lid2, "operator", "post-expire"), "expired")?;
    model2 = step_lease(
        model2,
        LeaseStepOp::Evict,
        BootEpochMatch::SameBoot,
        now_eq,
        he2,
    );
    assert_eq!(db_lease_state(&f, &lid2)?.0, model2);

    // Path 3: Direct `release` & direct `evict` AT the exact inclusive deadline (`now == hard_end`)
    //         MUST transition to `Expired` matching `step_lease`.
    let g3a = success(
        f.store
            .acquire(input("ls-rel-at-dl", "qa.lease-seam", false)?),
        "granted",
    )?;
    let lid3a = lease_id(&g3a)?;
    let (m3a, he3a) = db_lease_state(&f, &lid3a)?;
    f.clock.advance(10 * SECOND)?;
    let now3a = f.clock.sample()?.monotonic_ns;
    assert_eq!(now3a, he3a);
    success(f.store.release(&lid3a), "expired")?;
    assert_eq!(
        db_lease_state(&f, &lid3a)?.0,
        step_lease(
            m3a,
            LeaseStepOp::Release,
            BootEpochMatch::SameBoot,
            now3a,
            he3a
        )
    );

    let g3b = success(
        f.store
            .acquire(input("ls-ev-at-dl", "qa.lease-seam", false)?),
        "granted",
    )?;
    let lid3b = lease_id(&g3b)?;
    let (m3b, he3b) = db_lease_state(&f, &lid3b)?;
    f.clock.advance(10 * SECOND)?;
    let now3b = f.clock.sample()?.monotonic_ns;
    assert_eq!(now3b, he3b);
    success(f.store.evict(&lid3b, "operator", "at-deadline"), "expired")?;
    assert_eq!(
        db_lease_state(&f, &lid3b)?.0,
        step_lease(
            m3b,
            LeaseStepOp::Evict,
            BootEpochMatch::SameBoot,
            now3b,
            he3b
        )
    );

    // Path 4: Active -> Evicted (non-overdue), then Release/ExpireCheck stay Evicted.
    let g4 = success(
        f.store.acquire(input("ls-ev", "qa.lease-seam", false)?),
        "granted",
    )?;
    let lid4 = lease_id(&g4)?;
    let (mut model4, he4) = db_lease_state(&f, &lid4)?;
    let now4 = f.clock.sample()?.monotonic_ns;
    success(f.store.evict(&lid4, "operator", "reclaim"), "evicted")?;
    model4 = step_lease(
        model4,
        LeaseStepOp::Evict,
        BootEpochMatch::SameBoot,
        now4,
        he4,
    );
    assert_eq!(db_lease_state(&f, &lid4)?.0, model4);
    assert_eq!(model4, LeaseState::Evicted);
    f.clock.advance(20 * SECOND)?;
    let now4_after = f.clock.sample()?.monotonic_ns;
    success(f.store.release(&lid4), "evicted")?;
    model4 = step_lease(
        model4,
        LeaseStepOp::Release,
        BootEpochMatch::SameBoot,
        now4_after,
        he4,
    );
    assert_eq!(db_lease_state(&f, &lid4)?.0, model4);

    // Path 5: Boot-change epoch mismatch (HL-CORE-006): reboot expires an Active lease
    //         strictly before its numeric deadline, matching `step_lease(..., BootChanged, ...)`.
    let g5 = success(
        f.store.acquire(input("ls-boot", "qa.lease-seam", false)?),
        "granted",
    )?;
    let lid5 = lease_id(&g5)?;
    let (m5, he5) = db_lease_state(&f, &lid5)?;
    let now5 = f.clock.sample()?.monotonic_ns;
    assert!(now5 < he5);
    assert_eq!(
        step_lease(
            m5,
            LeaseStepOp::ExpireCheck,
            BootEpochMatch::SameBoot,
            now5,
            he5
        ),
        LeaseState::Active
    );
    f.clock.reboot()?;
    let now5_reboot = f.clock.sample()?.monotonic_ns;
    f.store.run_scheduler_pass()?;
    assert_eq!(
        db_lease_state(&f, &lid5)?.0,
        step_lease(
            m5,
            LeaseStepOp::ExpireCheck,
            BootEpochMatch::BootChanged,
            now5_reboot,
            he5
        )
    );
    Ok(())
}

#[test]
fn seam_step_request_matches_live_server_transitions() -> TestResult {
    use curator_lease_core::{BootEpochMatch, RequestState, RequestStepOp, step_request};
    let f = Fixture::new()?;
    f.add("qa.req-seam", "res-1")?;
    let boot0 = f.clock.sample()?.boot_session_id;

    // Hold resource so subsequent requests enqueue
    let hold = success(
        f.store.acquire(input("rq-hold", "qa.req-seam", false)?),
        "granted",
    )?;
    let hold_lid = lease_id(&hold)?;

    // Path 1: Queued -> Cancelled (before wait_deadline), then terminal absorption + refusal replay.
    success(
        f.store.acquire(input("rq-cancel", "qa.req-seam", true)?),
        "queued",
    )?;
    let (mut m_cancel, dl_cancel) = db_request_state(&f, "rq-cancel")?;
    let now_c = f.clock.sample()?.monotonic_ns;
    assert_eq!(f.clock.sample()?.boot_session_id, boot0);
    success(f.store.cancel("rq-cancel"), "cancelled")?;
    m_cancel = step_request(
        m_cancel,
        RequestStepOp::Cancel,
        BootEpochMatch::SameBoot,
        now_c,
        dl_cancel,
    );
    assert_eq!(db_request_state(&f, "rq-cancel")?.0, m_cancel);
    assert_eq!(m_cancel, RequestState::Cancelled);
    code(f.store.cancel("rq-cancel"), "request_cancelled");
    m_cancel = step_request(
        m_cancel,
        RequestStepOp::Cancel,
        BootEpochMatch::SameBoot,
        now_c,
        dl_cancel,
    );
    assert_eq!(db_request_state(&f, "rq-cancel")?.0, m_cancel);

    // Path 2: Queued -> Promote -> Leased -> Release -> Released, then terminal absorption.
    success(
        f.store.acquire(input("rq-promote", "qa.req-seam", true)?),
        "queued",
    )?;
    let (mut m_prom, dl_prom) = db_request_state(&f, "rq-promote")?;
    let now_p = f.clock.sample()?.monotonic_ns;
    success(f.store.release(&hold_lid), "released")?;
    m_prom = step_request(
        m_prom,
        RequestStepOp::Promote,
        BootEpochMatch::SameBoot,
        now_p,
        dl_prom,
    );
    assert_eq!(db_request_state(&f, "rq-promote")?.0, m_prom);
    assert_eq!(m_prom, RequestState::Leased);
    let prom_st = success(f.store.status(Some("rq-promote"), None), "leased")?;
    let prom_lid = lease_id(&prom_st)?;
    let (_, prom_he) = db_lease_state(&f, &prom_lid)?;
    success(f.store.release(&prom_lid), "released")?;
    m_prom = step_request(
        m_prom,
        RequestStepOp::Release,
        BootEpochMatch::SameBoot,
        now_p,
        prom_he,
    );
    assert_eq!(db_request_state(&f, "rq-promote")?.0, m_prom);
    assert_eq!(m_prom, RequestState::Released);
    code(f.store.cancel("rq-promote"), "request_not_cancellable");
    m_prom = step_request(
        m_prom,
        RequestStepOp::Cancel,
        BootEpochMatch::SameBoot,
        now_p,
        prom_he,
    );
    assert_eq!(db_request_state(&f, "rq-promote")?.0, m_prom);

    // Path 3: Direct `cancel` AT exact inclusive wait deadline (`now == wait_deadline`) -> TimedOut.
    let mut hold2_in = input("rq-hold2", "qa.req-seam", false)?;
    hold2_in.duration_ns = pos(120 * SECOND)?;
    let hold2 = success(f.store.acquire(hold2_in), "granted")?;
    let hold2_lid = lease_id(&hold2)?;
    let mut to_in = input("rq-cancel-at-dl", "qa.req-seam", true)?;
    to_in.wait_spec = WaitSpec::Wait(pos(5 * SECOND)?);
    success(f.store.acquire(to_in), "queued")?;
    let (mut m_to, dl_to) = db_request_state(&f, "rq-cancel-at-dl")?;
    f.clock.advance(5 * SECOND)?;
    let now_to = f.clock.sample()?.monotonic_ns;
    assert_eq!(now_to, dl_to);
    code(f.store.cancel("rq-cancel-at-dl"), "request_timed_out");
    m_to = step_request(
        m_to,
        RequestStepOp::Cancel,
        BootEpochMatch::SameBoot,
        now_to,
        dl_to,
    );
    assert_eq!(db_request_state(&f, "rq-cancel-at-dl")?.0, m_to);
    assert_eq!(m_to, RequestState::TimedOut);
    success(f.store.release(&hold2_lid), "released")?;
    m_to = step_request(
        m_to,
        RequestStepOp::Promote,
        BootEpochMatch::SameBoot,
        now_to,
        dl_to,
    );
    assert_eq!(db_request_state(&f, "rq-cancel-at-dl")?.0, m_to);

    // Path 4: Leased -> Evicted and Leased -> Expired match step_request.
    let g_ev = success(
        f.store.acquire(input("rq-evict", "qa.req-seam", false)?),
        "granted",
    )?;
    let lid_ev = lease_id(&g_ev)?;
    let (mut m_ev, _) = db_request_state(&f, "rq-evict")?;
    let (_, he_ev) = db_lease_state(&f, &lid_ev)?;
    let now_ev = f.clock.sample()?.monotonic_ns;
    success(f.store.evict(&lid_ev, "operator", "seam-evict"), "evicted")?;
    m_ev = step_request(
        m_ev,
        RequestStepOp::Evict,
        BootEpochMatch::SameBoot,
        now_ev,
        he_ev,
    );
    assert_eq!(db_request_state(&f, "rq-evict")?.0, m_ev);
    assert_eq!(m_ev, RequestState::Evicted);

    let g_ex = success(
        f.store.acquire(input("rq-expire", "qa.req-seam", false)?),
        "granted",
    )?;
    let lid_ex = lease_id(&g_ex)?;
    let (mut m_ex, _) = db_request_state(&f, "rq-expire")?;
    let (_, he_ex) = db_lease_state(&f, &lid_ex)?;
    f.clock.advance(10 * SECOND)?;
    let now_ex = f.clock.sample()?.monotonic_ns;
    f.store.run_scheduler_pass()?;
    m_ex = step_request(
        m_ex,
        RequestStepOp::Expire,
        BootEpochMatch::SameBoot,
        now_ex,
        he_ex,
    );
    assert_eq!(db_request_state(&f, "rq-expire")?.0, m_ex);
    assert_eq!(m_ex, RequestState::Expired);

    // Path 5: Refused request stays Refused and replays its exact stored refusal code on cancel.
    let mut bad_dur = input("rq-refused", "qa.req-seam", false)?;
    bad_dur.duration_ns = pos(curator_lease_core::DEFAULT_MAX_LEASE_NS + 1)?;
    code(f.store.acquire(bad_dur), "duration_exceeds_max");
    let (mut m_ref, _) = db_request_state(&f, "rq-refused")?;
    assert_eq!(m_ref, RequestState::Refused);
    code(f.store.cancel("rq-refused"), "duration_exceeds_max");
    m_ref = step_request(
        m_ref,
        RequestStepOp::Cancel,
        BootEpochMatch::SameBoot,
        now_ex,
        0,
    );
    assert_eq!(db_request_state(&f, "rq-refused")?.0, m_ref);
    assert_eq!(m_ref, RequestState::Refused);

    // Path 6: Boot-change epoch mismatch (HL-CORE-006): reboot times out a Queued request
    //         before its numeric wait deadline, matching `step_request(..., BootChanged, ...)`.
    let mut hold3_in = input("rq-hold3", "qa.req-seam", false)?;
    hold3_in.duration_ns = pos(120 * SECOND)?;
    success(f.store.acquire(hold3_in), "granted")?;
    success(
        f.store.acquire(input("rq-boot-wait", "qa.req-seam", true)?),
        "queued",
    )?;
    let (m_bw, dl_bw) = db_request_state(&f, "rq-boot-wait")?;
    let now_bw = f.clock.sample()?.monotonic_ns;
    assert!(now_bw < dl_bw);
    assert_eq!(
        step_request(
            m_bw,
            RequestStepOp::TimeoutCheck,
            BootEpochMatch::SameBoot,
            now_bw,
            dl_bw
        ),
        RequestState::Queued
    );
    f.clock.reboot()?;
    let now_bw_reboot = f.clock.sample()?.monotonic_ns;
    f.store.run_scheduler_pass()?;
    assert_eq!(
        db_request_state(&f, "rq-boot-wait")?.0,
        step_request(
            m_bw,
            RequestStepOp::TimeoutCheck,
            BootEpochMatch::BootChanged,
            now_bw_reboot,
            dl_bw
        )
    );
    Ok(())
}

#[test]
fn seam_coupled_fsm_matches_live_server_transitions() -> TestResult {
    use curator_lease_core::{
        BootEpochMatch, CoreError, LeaseState, LeaseStepOp, PoolMode, RequestState, RequestStepOp,
        ResourceSnapshot, ResourceState, end_resource_lease, grant_resource, step_lease,
        step_request,
    };

    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    struct CoupledTuple {
        resource: ResourceSnapshot,
        lease_state: LeaseState,
        lease_token: i64,
        lease_boot: BootEpochMatch,
        request_state: RequestState,
    }

    fn parse_res_state(name: &str) -> TestResult<ResourceState> {
        match name {
            "available" => Ok(ResourceState::Available),
            "leased" => Ok(ResourceState::Leased),
            "disabled" => Ok(ResourceState::Disabled),
            "cleanup_pending" => Ok(ResourceState::CleanupPending),
            "quarantined" => Ok(ResourceState::Quarantined),
            other => Err(format!("unexpected resource state: {other}").into()),
        }
    }

    fn db_resource(f: &Fixture, rid: &str) -> TestResult<ResourceSnapshot> {
        let (mode, state, token): (String, String, i64) = f.db()?.query_row(
            "SELECT p.mode, r.state, r.fencing_token FROM resources r JOIN pools p ON p.tag=r.tag WHERE r.id=?",
            [rid],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        )?;
        Ok(ResourceSnapshot {
            mode: if mode == "command" {
                PoolMode::Command
            } else {
                PoolMode::Manual
            },
            state: parse_res_state(&state)?,
            fencing_token: token,
        })
    }

    fn db_coupled(
        f: &Fixture,
        resource_id: &str,
        lease_id: &str,
        request_id: &str,
    ) -> TestResult<(CoupledTuple, i64)> {
        let resource = db_resource(f, resource_id)?;
        let (l_state, l_token, l_boot, hard_end): (String, i64, String, i64) = f.db()?.query_row(
            "SELECT state, fencing_token, boot_session_id, hard_end_monotonic_ns FROM leases WHERE id=?",
            [lease_id],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
        )?;
        let current_boot = f.clock.sample()?.boot_session_id;
        let lease_boot = if l_boot == current_boot {
            BootEpochMatch::SameBoot
        } else {
            BootEpochMatch::BootChanged
        };
        let (request_state, _) = db_request_state(f, request_id)?;
        Ok((
            CoupledTuple {
                resource,
                lease_state: parse_core_lease_state(&l_state)?,
                lease_token: l_token,
                lease_boot,
                request_state,
            },
            hard_end,
        ))
    }

    fn coupled_valid(t: CoupledTuple) -> bool {
        let paired = match t.lease_state {
            LeaseState::Active => RequestState::Leased,
            LeaseState::Released => RequestState::Released,
            LeaseState::Expired => RequestState::Expired,
            LeaseState::Evicted => RequestState::Evicted,
        };
        let owns = (t.lease_state == LeaseState::Active)
            == (t.resource.state == ResourceState::Leased
                && t.request_state == RequestState::Leased
                && t.lease_token == t.resource.fencing_token
                && t.lease_token >= 1);
        t.request_state == paired && t.lease_token <= t.resource.fencing_token && owns
    }

    fn coupled_step(
        cur: CoupledTuple,
        op: LeaseStepOp,
        now: i64,
        deadline: i64,
    ) -> Result<CoupledTuple, CoreError> {
        let req_op = match op {
            LeaseStepOp::ExpireCheck => RequestStepOp::Expire,
            LeaseStepOp::Release => RequestStepOp::Release,
            LeaseStepOp::Evict => RequestStepOp::Evict,
        };
        let next_lease = step_lease(cur.lease_state, op, cur.lease_boot, now, deadline);
        let next_req = step_request(cur.request_state, req_op, cur.lease_boot, now, deadline);
        let next = CoupledTuple {
            lease_state: next_lease,
            request_state: next_req,
            ..cur
        };
        match (cur.lease_state, next_lease) {
            (LeaseState::Active, LeaseState::Active) => Ok(next),
            (LeaseState::Active, _) => Ok(CoupledTuple {
                resource: end_resource_lease(cur.resource)?,
                ..next
            }),
            _ => Ok(next),
        }
    }

    let f = Fixture::new()?;
    f.add("qa.coupled", "res-c1")?;
    let initial_res = db_resource(&f, "res-c1")?;
    assert_eq!(
        initial_res,
        ResourceSnapshot {
            mode: PoolMode::Manual,
            state: ResourceState::Available,
            fencing_token: 0,
        }
    );

    // Phase 1: Grant generation 1 — coupled tuple must match core `grant_resource`.
    let g1 = success(
        f.store.acquire(input("coupled-g1", "qa.coupled", false)?),
        "granted",
    )?;
    let lid1 = lease_id(&g1)?;
    let expected_r1 = grant_resource(initial_res).map_err(|e| format!("{e:?}"))?;
    let (mut m1, he1) = db_coupled(&f, "res-c1", &lid1, "coupled-g1")?;
    assert_eq!(
        m1,
        CoupledTuple {
            resource: expected_r1,
            lease_state: LeaseState::Active,
            lease_token: 1,
            lease_boot: BootEpochMatch::SameBoot,
            request_state: RequestState::Leased,
        }
    );
    assert!(coupled_valid(m1));

    // Phase 2: Refusal while leased leaves active generation 1 untouched and records Refused request.
    code(
        f.store
            .acquire(input("coupled-refused", "qa.coupled", false)?),
        "no_wait_busy",
    );
    assert_eq!(
        db_request_state(&f, "coupled-refused")?.0,
        RequestState::Refused
    );
    assert_eq!(
        grant_resource(m1.resource),
        Err(CoreError::InvalidTransition)
    );
    code(
        f.store
            .set_resource("resource.disable", "res-c1", false, "operator"),
        "invalid_transition",
    );
    assert_eq!(db_coupled(&f, "res-c1", &lid1, "coupled-g1")?.0, m1);

    // Phase 3: Renewal keeps generation 1 active; Release terminates coupled tuple & frees resource.
    f.clock.advance(2 * SECOND)?;
    success(f.store.renew(&lid1, 10 * SECOND, Some("holder")), "renewed")?;
    let (m1_after_renew, he1_renewed) = db_coupled(&f, "res-c1", &lid1, "coupled-g1")?;
    assert_eq!(m1_after_renew, m1);
    assert!(he1_renewed > he1);

    let now1 = f.clock.sample()?.monotonic_ns;
    success(f.store.release(&lid1), "released")?;
    m1 = coupled_step(m1, LeaseStepOp::Release, now1, he1_renewed).map_err(|e| format!("{e:?}"))?;
    assert_eq!(db_coupled(&f, "res-c1", &lid1, "coupled-g1")?.0, m1);
    assert!(coupled_valid(m1));
    assert_eq!(m1.resource.state, ResourceState::Available);
    assert_eq!(m1.lease_state, LeaseState::Released);
    assert_eq!(m1.request_state, RequestState::Released);
    // Post-terminal Evict/ExpireCheck preserve terminal generation 1 identically.
    success(f.store.evict(&lid1, "operator", "post-release"), "released")?;
    m1 = coupled_step(m1, LeaseStepOp::Evict, now1, he1_renewed).map_err(|e| format!("{e:?}"))?;
    assert_eq!(db_coupled(&f, "res-c1", &lid1, "coupled-g1")?.0, m1);

    // Phase 4: Generation 2 Evict, then Generation 3 Reboot expiry before deadline.
    let db_ended_resource_state = |lid: &str| -> TestResult<Option<String>> {
        Ok(f.db()?.query_row(
            "SELECT ended_resource_state FROM leases WHERE id=?",
            [lid],
            |r| r.get(0),
        )?)
    };
    assert_eq!(
        db_ended_resource_state(&lid1)?.as_deref(),
        Some("available")
    );

    let g2 = success(
        f.store.acquire(input("coupled-g2", "qa.coupled", false)?),
        "granted",
    )?;
    let lid2 = lease_id(&g2)?;
    let expected_r2 = grant_resource(m1.resource).map_err(|e| format!("{e:?}"))?;
    let (mut m2, he2) = db_coupled(&f, "res-c1", &lid2, "coupled-g2")?;
    assert_eq!(
        m2,
        CoupledTuple {
            resource: expected_r2,
            lease_state: LeaseState::Active,
            lease_token: 2,
            lease_boot: BootEpochMatch::SameBoot,
            request_state: RequestState::Leased,
        }
    );
    assert!(coupled_valid(m2));
    let now2 = f.clock.sample()?.monotonic_ns;
    success(f.store.evict(&lid2, "operator", "reclaim"), "evicted")?;
    m2 = coupled_step(m2, LeaseStepOp::Evict, now2, he2).map_err(|e| format!("{e:?}"))?;
    assert_eq!(db_coupled(&f, "res-c1", &lid2, "coupled-g2")?.0, m2);
    assert!(coupled_valid(m2));
    assert_eq!(m2.lease_state, LeaseState::Evicted);
    assert_eq!(m2.request_state, RequestState::Evicted);
    assert_eq!(
        db_ended_resource_state(&lid2)?.as_deref(),
        Some("available")
    );

    let g3 = success(
        f.store.acquire(input("coupled-g3", "qa.coupled", false)?),
        "granted",
    )?;
    let lid3 = lease_id(&g3)?;
    let expected_r3 = grant_resource(m2.resource).map_err(|e| format!("{e:?}"))?;
    let (m3_before_reboot, he3) = db_coupled(&f, "res-c1", &lid3, "coupled-g3")?;
    assert_eq!(
        m3_before_reboot,
        CoupledTuple {
            resource: expected_r3,
            lease_state: LeaseState::Active,
            lease_token: 3,
            lease_boot: BootEpochMatch::SameBoot,
            request_state: RequestState::Leased,
        }
    );
    assert!(coupled_valid(m3_before_reboot));
    f.clock.reboot()?;
    let now3_reboot = f.clock.sample()?.monotonic_ns;
    assert!(now3_reboot < he3);
    // Independently observe BootChanged from live DB vs rebooted clock BEFORE sweeping.
    let (m3_observed_reboot, _) = db_coupled(&f, "res-c1", &lid3, "coupled-g3")?;
    assert_eq!(
        m3_observed_reboot,
        CoupledTuple {
            resource: expected_r3,
            lease_state: LeaseState::Active,
            lease_token: 3,
            lease_boot: BootEpochMatch::BootChanged,
            request_state: RequestState::Leased,
        }
    );
    f.store.run_scheduler_pass()?;
    let m3 = coupled_step(
        m3_observed_reboot,
        LeaseStepOp::ExpireCheck,
        now3_reboot,
        he3,
    )
    .map_err(|e| format!("{e:?}"))?;
    assert_eq!(db_coupled(&f, "res-c1", &lid3, "coupled-g3")?.0, m3);
    assert!(coupled_valid(m3));
    assert_eq!(m3.resource.state, ResourceState::Available);
    assert_eq!(m3.lease_state, LeaseState::Expired);
    assert_eq!(m3.request_state, RequestState::Expired);
    assert_eq!(
        db_ended_resource_state(&lid3)?.as_deref(),
        Some("available")
    );

    // Phase 5: Subsequent grant after reboot increments fencing token to 4 while preserving
    //          all prior terminal generations (1=Released, 2=Evicted, 3=Expired) immutably,
    //          including their boot epochs and persisted terminal resource states.
    let g4 = success(
        f.store.acquire(input("coupled-g4", "qa.coupled", false)?),
        "granted",
    )?;
    let lid4 = lease_id(&g4)?;
    let expected_r4 = grant_resource(m3.resource).map_err(|e| format!("{e:?}"))?;
    let (mut m4, he4) = db_coupled(&f, "res-c1", &lid4, "coupled-g4")?;
    assert_eq!(
        m4,
        CoupledTuple {
            resource: expected_r4,
            lease_state: LeaseState::Active,
            lease_token: 4,
            lease_boot: BootEpochMatch::SameBoot,
            request_state: RequestState::Leased,
        }
    );
    assert!(coupled_valid(m4));

    let (prior1, _) = db_coupled(&f, "res-c1", &lid1, "coupled-g1")?;
    let (prior2, _) = db_coupled(&f, "res-c1", &lid2, "coupled-g2")?;
    let (prior3, _) = db_coupled(&f, "res-c1", &lid3, "coupled-g3")?;
    assert_eq!(
        prior1,
        CoupledTuple {
            resource: expected_r4,
            lease_state: LeaseState::Released,
            lease_token: 1,
            lease_boot: BootEpochMatch::BootChanged,
            request_state: RequestState::Released,
        }
    );
    assert_eq!(
        prior2,
        CoupledTuple {
            resource: expected_r4,
            lease_state: LeaseState::Evicted,
            lease_token: 2,
            lease_boot: BootEpochMatch::BootChanged,
            request_state: RequestState::Evicted,
        }
    );
    assert_eq!(
        prior3,
        CoupledTuple {
            resource: expected_r4,
            lease_state: LeaseState::Expired,
            lease_token: 3,
            lease_boot: BootEpochMatch::BootChanged,
            request_state: RequestState::Expired,
        }
    );
    assert_eq!(
        db_ended_resource_state(&lid1)?.as_deref(),
        Some("available")
    );
    assert_eq!(
        db_ended_resource_state(&lid2)?.as_deref(),
        Some("available")
    );
    assert_eq!(
        db_ended_resource_state(&lid3)?.as_deref(),
        Some("available")
    );

    let now4 = f.clock.sample()?.monotonic_ns;
    success(f.store.release(&lid4), "released")?;
    m4 = coupled_step(m4, LeaseStepOp::Release, now4, he4).map_err(|e| format!("{e:?}"))?;
    assert_eq!(db_coupled(&f, "res-c1", &lid4, "coupled-g4")?.0, m4);
    assert!(coupled_valid(m4));
    assert_eq!(
        db_ended_resource_state(&lid4)?.as_deref(),
        Some("available")
    );
    Ok(())
}

#[test]
fn same_class_waiting_blocks_direct_acquire_across_class_tags() -> TestResult {
    // Two manual pools in the same `go-test` class (class max_active=1 by default;
    // raise pool resources so tag B has a free slot while tag A has an older waiter).
    let f = Fixture::new()?;
    success(
        f.store
            .add_resource_with_class("qa.go-a", Some("go-test"), "res-a", "manual", "operator"),
        "added",
    )?;
    success(
        f.store
            .add_resource_with_class("qa.go-b", Some("go-test"), "res-b", "manual", "operator"),
        "added",
    )?;
    // Raise go-test class max_active to 2 so class capacity is NOT the blocker —
    // ONLY same_class_waiting blocks a direct acquire on qa.go-b.
    f.db()?.execute(
        "UPDATE lease_classes SET max_active=2 WHERE class='go-test'",
        [],
    )?;
    // Acquire tag A's only slot, then enqueue a second waiter on tag A.
    let hold_a = success(
        f.store.acquire(input("hold-a", "qa.go-a", false)?),
        "granted",
    )?;
    let hold_a_lid = lease_id(&hold_a)?;
    success(f.store.acquire(input("wait-a", "qa.go-a", true)?), "queued")?;

    // Tag B has a free resource (`res-b`) and class active=1 < class max_active=2,
    // yet an older same-class waiter (`wait-a`) is queued on tag A -> direct acquire MUST queue!
    code(
        f.store.acquire(input("nowait-b", "qa.go-b", false)?),
        "no_wait_busy",
    );
    success(f.store.acquire(input("wait-b", "qa.go-b", true)?), "queued")?;

    // Releasing tag A's holder promotes `wait-a` first, then `wait-b` in strict class FIFO order.
    let base_len = promoted_audit_order(&f)?.len();
    success(f.store.release(&hold_a_lid), "released")?;
    let promoted = &promoted_audit_order(&f)?[base_len..];
    assert_eq!(promoted, ["wait-a", "wait-b"]);
    Ok(())
}

#[test]
fn disable_if_saturated_handles_legacy_oversized_resource_id() -> TestResult {
    let f = Fixture::new()?;
    f.add("qa.legacy-sat", "res-ok")?;
    let oversized_id = "r".repeat(140);
    let now = "2026-01-01T00:00:00.000000000Z";
    f.db()?.execute(
        "INSERT INTO resources VALUES(?,'qa.legacy-sat','available',?,?,?)",
        rusqlite::params![oversized_id, i64::MAX, now, now],
    )?;
    f.store.run_scheduler_pass()?;
    let state: String = f.db()?.query_row(
        "SELECT state FROM resources WHERE id=?",
        [&oversized_id],
        |r| r.get(0),
    )?;
    assert_eq!(state, "disabled");
    let (cause, cause_ref_id): (Option<String>, Option<String>) = f.db()?.query_row(
        "SELECT cause, cause_ref_id FROM audit WHERE target_id=? AND to_state='disabled'",
        [&oversized_id],
        |r| Ok((r.get(0)?, r.get(1)?)),
    )?;
    assert_eq!(cause.as_deref(), Some("exhaustion"));
    assert_eq!(cause_ref_id, None);
    Ok(())
}

#[test]
fn acquire_and_add_resource_enforce_128_byte_tag_and_resource_id_bounds() -> TestResult {
    let f = Fixture::new()?;
    let tag128 = "t".repeat(128);
    let tag129 = "t".repeat(129);
    let res128 = "r".repeat(128);
    let res129 = "r".repeat(129);
    success(
        f.store
            .add_resource_with_class(&tag128, None, &res128, "manual", "operator"),
        "added",
    )?;
    code(
        f.store
            .add_resource_with_class(&tag129, None, "res-1", "manual", "operator"),
        "invalid_tag",
    );
    code(
        f.store
            .add_resource_with_class(&tag128, None, &res129, "manual", "operator"),
        "invalid_resource_id",
    );
    success(
        f.store.acquire(input("req-128", &tag128, false)?),
        "granted",
    )?;
    assert_eq!(
        AcquireInput::parse(
            "req-129",
            "holder",
            &tag129,
            10 * SECOND,
            "no_wait",
            None,
            None,
            None,
            None,
            None,
        )
        .err(),
        Some("invalid_tag")
    );
    Ok(())
}

#[test]
fn missing_target_rbac_enforces_tier_isolation() -> TestResult {
    use curator_lease_core::LeaseAction;
    use curator_lease_wire::{
        AuthRole, AuthTarget, Grant, Identity, PrincipalKind, authorize_identity,
    };
    let make_id = |sub: &str| Identity {
        iss: "curator-lease-auth-stub".to_owned(),
        sub: sub.to_owned(),
        kind: PrincipalKind::Agent,
        role_profile: String::new(),
        execution: String::new(),
        supervisor: String::new(),
        host: String::new(),
        iat: 1,
        exp: 1000,
        jti: String::new(),
    };
    let grants = vec![
        Grant {
            subject: "w".to_owned(),
            role: AuthRole::Watcher,
            scope: "*".to_owned(),
            granted_by: "boot".to_owned(),
            created_at: String::new(),
        },
        Grant {
            subject: "c".to_owned(),
            role: AuthRole::Consumer,
            scope: "*".to_owned(),
            granted_by: "boot".to_owned(),
            created_at: String::new(),
        },
        Grant {
            subject: "a".to_owned(),
            role: AuthRole::Admin,
            scope: "*".to_owned(),
            granted_by: "boot".to_owned(),
            created_at: String::new(),
        },
    ];
    let missing = |action: LeaseAction| AuthTarget {
        action,
        target_tag: "",
        target_found: false,
        owner_sub: "",
    };
    let w = make_id("w");
    let c = make_id("c");
    let a = make_id("a");
    // Global watcher: allowed on missing read targets, denied on missing consumer/admin mutations.
    assert!(authorize_identity(
        &w,
        &grants,
        false,
        true,
        missing(LeaseAction::LeaseStatus)
    ));
    assert!(authorize_identity(
        &w,
        &grants,
        false,
        true,
        missing(LeaseAction::EvictionList)
    ));
    assert!(!authorize_identity(
        &w,
        &grants,
        false,
        true,
        missing(LeaseAction::LeaseRelease)
    ));
    assert!(!authorize_identity(
        &w,
        &grants,
        false,
        true,
        missing(LeaseAction::LeaseEvict)
    ));
    assert!(!authorize_identity(
        &w,
        &grants,
        false,
        true,
        missing(LeaseAction::ResourceDisable)
    ));
    // Global consumer: allowed on missing consumer/read targets, denied on missing admin mutations.
    assert!(authorize_identity(
        &c,
        &grants,
        false,
        true,
        missing(LeaseAction::LeaseRelease)
    ));
    assert!(authorize_identity(
        &c,
        &grants,
        false,
        true,
        missing(LeaseAction::LeaseCancel)
    ));
    assert!(!authorize_identity(
        &c,
        &grants,
        false,
        true,
        missing(LeaseAction::LeaseEvict)
    ));
    assert!(!authorize_identity(
        &c,
        &grants,
        false,
        true,
        missing(LeaseAction::ResourceDisable)
    ));
    // Global admin: allowed on all missing targets so handlers can return canonical unknown_*.
    assert!(authorize_identity(
        &a,
        &grants,
        false,
        true,
        missing(LeaseAction::ResourceDisable)
    ));
    assert!(authorize_identity(
        &a,
        &grants,
        false,
        true,
        missing(LeaseAction::LeaseEvict)
    ));
    assert!(authorize_identity(
        &a,
        &grants,
        false,
        true,
        missing(LeaseAction::LeaseRelease)
    ));
    Ok(())
}

#[test]
fn pool_list_and_resource_list_schema_v4_compat_and_live_counts() -> TestResult {
    let f = Fixture::new()?;
    // Fresh DB contains the 2 built-in default command pools (`mac.go-test`, `mac.swift-test`).
    let seeded_pools = success(f.store.list_pools(None, None), "ok")?;
    let seeded_pool_tags: Vec<&str> = seeded_pools["pools"]
        .as_array()
        .ok_or("pools array")?
        .iter()
        .filter_map(|p| p["tag"].as_str())
        .collect();
    assert_eq!(seeded_pool_tags, vec!["mac.go-test", "mac.swift-test"]);
    let seeded_resources = success(f.store.list_resources(None, None, None), "ok")?;
    assert_eq!(
        seeded_resources["resources"].as_array().ok_or("arr")?.len(),
        2
    );

    // Populate manual, classified, and command pools.
    f.add("qa.alpha", "alpha-01")?;
    f.add("qa.alpha", "alpha-02")?;
    success(
        f.store.add_resource_with_class(
            "mac.go-test-manual",
            Some("go-test"),
            "go-01",
            "manual",
            "operator",
        ),
        "added",
    )?;
    success(
        f.store
            .add_resource_with_class("qa.cmd", None, "cmd-01", "command", "operator"),
        "added",
    )?;

    // Configure dynamic policy on qa.alpha (max_active = 1 so a 2nd waiter queues while alpha-02 stays available).
    success(
        f.store.configure_pool(PoolPolicyInput::parse(
            "qa.alpha",
            "operator",
            Some(60 * SECOND),
            Some(240 * SECOND),
            Some(600 * SECOND),
            Some(5),
            false,
            Some(1),
            None,
            None,
            None,
        )?),
        "configured",
    )?;

    let mut hold_in = input("req-hold", "qa.alpha", false)?;
    hold_in.requester_id = RequesterId::try_from("alice".to_owned())?;
    let hold = success(f.store.acquire(hold_in), "granted")?;
    let hold_lease_id = lease_id(&hold)?;
    let hold_hard_end = hold["lease"]["hard_end_at"]
        .as_str()
        .ok_or("missing hard_end_at")?
        .to_owned();

    let mut wait_in = input("req-wait", "qa.alpha", true)?;
    wait_in.requester_id = RequesterId::try_from("bob".to_owned())?;
    success(f.store.acquire(wait_in), "queued")?;

    // pool.list returns deterministic tag order, exact 10-key objects, effective policies, and live counts.
    let pools_data = success(f.store.list_pools(None, None), "ok")?;
    let pools = pools_data["pools"].as_array().ok_or("pools array")?;
    let tags: Vec<&str> = pools.iter().filter_map(|p| p["tag"].as_str()).collect();
    assert_eq!(
        tags,
        vec![
            "mac.go-test",
            "mac.go-test-manual",
            "mac.swift-test",
            "qa.alpha",
            "qa.cmd"
        ]
    );
    for pool in pools {
        let obj = pool.as_object().ok_or("pool object")?;
        assert_eq!(obj.len(), 10);
        assert!(obj.contains_key("max_active"));
    }
    assert_eq!(pools[1]["tag"], "mac.go-test-manual");
    assert_eq!(pools[1]["mode"], "manual");
    assert_eq!(pools[1]["max_active"], 1);
    assert_eq!(pools[1]["active_count"], 0);
    assert_eq!(pools[1]["available_count"], 1);
    assert_eq!(pools[1]["queued_count"], 0);

    assert_eq!(pools[3]["tag"], "qa.alpha");
    assert_eq!(pools[3]["mode"], "manual");
    assert_eq!(pools[3]["max_active"], 1);
    assert_eq!(pools[3]["max_lease_ns"], 60 * SECOND);
    assert_eq!(pools[3]["max_total_lease_ns"], 240 * SECOND);
    assert_eq!(pools[3]["max_wait_ns"], 600 * SECOND);
    assert_eq!(pools[3]["priority"], 5);
    assert_eq!(pools[3]["active_count"], 1);
    assert_eq!(pools[3]["available_count"], 1);
    assert_eq!(pools[3]["queued_count"], 1);

    assert_eq!(pools[4]["tag"], "qa.cmd");
    assert_eq!(pools[4]["mode"], "command");
    assert!(pools[4]["max_active"].is_null());
    assert_eq!(pools[4]["priority"], 0);
    assert_eq!(pools[4]["active_count"], 0);
    assert_eq!(pools[4]["available_count"], 1);
    assert_eq!(pools[4]["queued_count"], 0);

    // resource.list returns exact 6-key objects with active_lease summary or explicit null.
    let all_res = success(f.store.list_resources(None, None, None), "ok")?;
    let items = all_res["resources"].as_array().ok_or("resources array")?;
    assert_eq!(items.len(), 6);
    for item in items {
        let obj = item.as_object().ok_or("resource object")?;
        assert_eq!(obj.len(), 6);
        assert!(obj.contains_key("active_lease"));
    }
    assert_eq!(items[0]["id"], "go-test-01");
    assert_eq!(items[1]["id"], "go-01");
    assert!(items[1]["active_lease"].is_null());
    assert_eq!(items[2]["id"], "swift-test-01");
    assert_eq!(items[3]["id"], "alpha-01");
    assert_eq!(items[3]["state"], "leased");
    assert_eq!(items[3]["fencing_token"], 1);
    let lease_obj = items[3]["active_lease"]
        .as_object()
        .ok_or("active_lease object")?;
    assert_eq!(lease_obj.len(), 3);
    assert_eq!(lease_obj["lease_id"], hold_lease_id);
    assert_eq!(lease_obj["holder_id"], "alice");
    assert_eq!(lease_obj["hard_end_at"], hold_hard_end);
    assert_eq!(items[4]["id"], "alpha-02");
    assert_eq!(items[4]["state"], "available");
    assert!(items[4]["active_lease"].is_null());
    assert_eq!(items[5]["id"], "cmd-01");
    assert_eq!(items[5]["mode"], "command");
    assert!(items[5]["active_lease"].is_null());

    // Tag filter + unknown tag + invalid tag refusal.
    let filtered = success(f.store.list_resources(Some("qa.alpha"), None, None), "ok")?;
    assert_eq!(filtered["resources"].as_array().ok_or("arr")?.len(), 2);
    let missing = success(
        f.store.list_resources(Some("qa.nonexistent"), None, None),
        "ok",
    )?;
    assert_eq!(missing["resources"], json!([]));
    let bad = f.store.list_resources(Some("../bad"), None, None);
    assert_eq!(bad.state, "error");
    assert_eq!(bad.code, "invalid_tag");

    // Release alice -> bob promotes; release bob -> all available with active_lease: null.
    success(f.store.release(&hold_lease_id), "released")?;
    let after_promote = success(f.store.list_resources(Some("qa.alpha"), None, None), "ok")?;
    let promoted_items = after_promote["resources"].as_array().ok_or("arr")?;
    let bob_item = promoted_items
        .iter()
        .find(|item| item["state"] == "leased")
        .ok_or("expected promoted leased resource")?;
    assert_eq!(bob_item["active_lease"]["holder_id"], "bob");
    let bob_lease_id = bob_item["active_lease"]["lease_id"]
        .as_str()
        .ok_or("bob lease id")?
        .to_owned();
    success(f.store.release(&bob_lease_id), "released")?;

    let final_pools = success(f.store.list_pools(None, None), "ok")?;
    let alpha_pool = final_pools["pools"]
        .as_array()
        .ok_or("pools")?
        .iter()
        .find(|p| p["tag"] == "qa.alpha")
        .ok_or("alpha pool")?;
    assert_eq!(alpha_pool["active_count"], 0);
    assert_eq!(alpha_pool["available_count"], 2);
    assert_eq!(alpha_pool["queued_count"], 0);
    let final_alpha_res = success(f.store.list_resources(Some("qa.alpha"), None, None), "ok")?;
    for item in final_alpha_res["resources"].as_array().ok_or("arr")? {
        assert_eq!(item["state"], "available");
        assert!(item["active_lease"].is_null());
    }

    // Reopen SQLite DB directly and verify strict schema v4 compatibility.
    let version = curator_lease_server::schema::verify(&f.db()?, Uid::effective().as_raw())?;
    assert_eq!(version, 4);

    // Empty pools/resources tables return empty arrays cleanly.
    let empty_f = Fixture::new()?;
    empty_f
        .db()?
        .execute_batch("DELETE FROM resources; DELETE FROM pools;")?;
    assert_eq!(
        success(empty_f.store.list_pools(None, None), "ok")?["pools"],
        json!([])
    );
    assert_eq!(
        success(empty_f.store.list_resources(None, None, None), "ok")?["resources"],
        json!([])
    );
    Ok(())
}

#[test]
fn list_consistency_stale_deadlines_legacy_holder_and_bounded_pagination() -> TestResult {
    // 1. Stale queued waiter at monotonic deadline boundary is excluded from pool.list (matches queue.status).
    let f = Fixture::new()?;
    f.add("qa.stale", "s-01")?;
    success(
        f.store.acquire(input("stale-hold", "qa.stale", false)?),
        "granted",
    )?;
    let mut w = input("stale-wait", "qa.stale", true)?;
    w.wait_spec = WaitSpec::Wait(PositiveI64::parse(5 * SECOND).map_err(|_| "positive")?);
    success(f.store.acquire(w), "queued")?;
    f.clock.advance(5 * SECOND)?;
    let q_status = success(f.store.queue_status(Some("qa.stale")), "ok")?;
    assert_eq!(q_status["queued_count"], 0);
    let pools = success(f.store.list_pools(None, None), "ok")?;
    let stale_pool = pools["pools"]
        .as_array()
        .ok_or("pools")?
        .iter()
        .find(|p| p["tag"] == "qa.stale")
        .ok_or("qa.stale")?;
    assert_eq!(stale_pool["queued_count"], 0);

    // 2. Legacy unattributed lease (`holder_id IS NULL` + `requester_id IS NULL` + both legacy_unattributed=1)
    //    renders cleanly with explicit null `holder_id`.
    let leg = Fixture::new()?;
    leg.add("qa.leg", "leg-01")?;
    let g = success(
        leg.store.acquire(input("leg-req", "qa.leg", false)?),
        "granted",
    )?;
    let lid = lease_id(&g)?;
    leg.db()?.execute(
        "UPDATE requests SET legacy_unattributed=1, requester_id=NULL WHERE request_id='leg-req'",
        [],
    )?;
    leg.db()?.execute(
        "UPDATE leases SET legacy_unattributed=1, holder_id=NULL WHERE id=?",
        [&lid],
    )?;
    let leg_res = success(leg.store.list_resources(Some("qa.leg"), None, None), "ok")?;
    let leg_lease = leg_res["resources"][0]["active_lease"]
        .as_object()
        .ok_or("active_lease")?;
    assert!(leg_lease.contains_key("holder_id") && leg_lease["holder_id"].is_null());

    // 2b. Mismatched holder/requester attribution, non-null outcome_code on live leased/queued rows,
    //     malformed hard_end_at, and >4096-byte resource IDs MUST all fail closed with storage_unavailable.
    let mismatch = Fixture::new()?;
    mismatch.add("qa.mm", "mm-01")?;
    success(
        mismatch.store.acquire(input("mm-req", "qa.mm", false)?),
        "granted",
    )?;
    mismatch.db()?.execute(
        "UPDATE leases SET holder_id='other-holder' WHERE request_id='mm-req'",
        [],
    )?;
    assert_eq!(
        mismatch.store.list_pools(None, None).code,
        "storage_unavailable"
    );
    assert_eq!(
        mismatch
            .store
            .list_resources(Some("qa.mm"), None, None)
            .code,
        "storage_unavailable"
    );

    let bad_outcome = Fixture::new()?;
    bad_outcome.add("qa.bo", "bo-01")?;
    success(
        bad_outcome.store.acquire(input("bo-hold", "qa.bo", false)?),
        "granted",
    )?;
    bad_outcome.db()?.execute(
        "UPDATE requests SET outcome_code='lease_released' WHERE request_id='bo-hold'",
        [],
    )?;
    assert_eq!(
        bad_outcome.store.list_pools(None, None).code,
        "storage_unavailable"
    );
    assert_eq!(
        bad_outcome
            .store
            .list_resources(Some("qa.bo"), None, None)
            .code,
        "storage_unavailable"
    );

    let bad_q_outcome = Fixture::new()?;
    bad_q_outcome.add("qa.bqo", "bqo-01")?;
    success(
        bad_q_outcome
            .store
            .acquire(input("bqo-hold", "qa.bqo", false)?),
        "granted",
    )?;
    success(
        bad_q_outcome
            .store
            .acquire(input("bqo-wait", "qa.bqo", true)?),
        "queued",
    )?;
    bad_q_outcome.db()?.execute(
        "UPDATE requests SET outcome_code='request_cancelled' WHERE request_id='bqo-wait'",
        [],
    )?;
    assert_eq!(
        bad_q_outcome.store.list_pools(None, None).code,
        "storage_unavailable"
    );

    let bad_ts = Fixture::new()?;
    bad_ts.add("qa.bts", "bts-01")?;
    success(
        bad_ts.store.acquire(input("bts-req", "qa.bts", false)?),
        "granted",
    )?;
    bad_ts.db()?.execute(
        "UPDATE leases SET hard_end_at='not-a-timestamp' WHERE request_id='bts-req'",
        [],
    )?;
    assert_eq!(
        bad_ts.store.list_resources(Some("qa.bts"), None, None).code,
        "storage_unavailable"
    );

    let huge_id = Fixture::new()?;
    huge_id.add("qa.huge", "ok-01")?;
    let id_4097 = "r".repeat(4097);
    huge_id.db()?.execute(
        "INSERT INTO resources(id,tag,state,fencing_token,created_at,updated_at) VALUES(?,'qa.huge','available',0,'2026-01-01T00:00:00.000000000Z','2026-01-01T00:00:00.000000000Z')",
        [&id_4097],
    )?;
    assert_eq!(
        huge_id
            .store
            .list_resources(Some("qa.huge"), None, None)
            .code,
        "storage_unavailable"
    );

    // Persisted invalid pool tag (`a--b`) MUST fail closed in `list_pools` before emission.
    let bad_pool_tag = Fixture::new()?;
    bad_pool_tag.db()?.execute(
        "INSERT INTO pools(tag,class,mode,next_queue_sequence,created_at) VALUES('a--b',NULL,'manual',1,'2026-01-01T00:00:00.000000000Z')",
        [],
    )?;
    assert_eq!(
        bad_pool_tag.store.list_pools(None, None).code,
        "storage_unavailable"
    );

    // 3. Corrupt/inconsistent fencing tokens and state mismatches MUST fail closed in BOTH list ops.
    let bad_tok = Fixture::new()?;
    bad_tok.add("qa.corrupt", "c-01")?;
    success(
        bad_tok.store.acquire(input("c-req", "qa.corrupt", false)?),
        "granted",
    )?;
    bad_tok
        .db()?
        .execute("UPDATE resources SET fencing_token=2 WHERE id='c-01'", [])?;
    assert_eq!(
        bad_tok.store.list_pools(None, None).code,
        "storage_unavailable"
    );
    assert_eq!(
        bad_tok
            .store
            .list_resources(Some("qa.corrupt"), None, None)
            .code,
        "storage_unavailable"
    );

    let bad_state = Fixture::new()?;
    bad_state.add("qa.corrupt2", "c-02")?;
    success(
        bad_state
            .store
            .acquire(input("c2-req", "qa.corrupt2", false)?),
        "granted",
    )?;
    bad_state
        .db()?
        .execute("UPDATE resources SET state='available' WHERE id='c-02'", [])?;
    assert_eq!(
        bad_state.store.list_pools(None, None).code,
        "storage_unavailable"
    );
    assert_eq!(
        bad_state
            .store
            .list_resources(Some("qa.corrupt2"), None, None)
            .code,
        "storage_unavailable"
    );

    // 4. Large inventory (> MAX_FRAME_BYTES, 700 resources): unpaginated returns deterministic
    //    `frame_too_large`; cursor pagination yields every resource strictly within MAX_FRAME_BYTES.
    let big = Fixture::new()?;
    {
        let db = big.db()?;
        let at = "2026-12-20T00:00:00.000000000Z";
        db.execute(
            "INSERT INTO pools(tag,class,mode,next_queue_sequence,created_at) VALUES('p',NULL,'manual',1,?)",
            [at],
        )?;
        let mut stmt = db.prepare(
            "INSERT INTO resources(id,tag,state,fencing_token,created_at,updated_at) VALUES(?,'p','available',0,?,?)",
        )?;
        for i in 1..=700 {
            let id = format!("r{i:03}");
            stmt.execute(params![id, at, at])?;
        }
    }
    let unpaged = big.store.list_resources(Some("p"), None, None);
    assert_eq!(unpaged.state, "error");
    assert_eq!(unpaged.code, "frame_too_large");

    let mut collected = Vec::new();
    let mut cursor: Option<(String, String)> = None;
    loop {
        let outcome = big.store.list_resources(
            Some("p"),
            cursor.as_ref().map(|(t, i)| (t.as_str(), i.as_str())),
            Some(500),
        );
        assert_eq!(outcome.state, "ok", "code={}", outcome.code);
        let wire =
            curator_lease_wire::WireResponse::ok("resource.list", None, "ok", outcome.data.clone());
        assert!(
            serde_json::to_vec(&wire)?.len() <= curator_lease_wire::MAX_FRAME_BYTES,
            "paged frame exceeded MAX_FRAME_BYTES"
        );
        let items = outcome.data["resources"]
            .as_array()
            .ok_or("resources array")?;
        assert!(!items.is_empty());
        for item in items {
            let tag = item["tag"].as_str().ok_or("tag")?.to_owned();
            let id = item["id"].as_str().ok_or("id")?.to_owned();
            collected.push(id.clone());
            cursor = Some((tag, id));
        }
        if !outcome.data["has_more"].as_bool().ok_or("has_more")? {
            break;
        }
    }
    assert_eq!(collected.len(), 700);
    assert_eq!(collected.first().map(String::as_str), Some("r001"));
    assert_eq!(collected.last().map(String::as_str), Some("r700"));

    // 5. Dynamic policy reduction (`max_wait` lowered from 60s to 30s while a 60s waiter is queued)
    //    must NOT break global `pool.list`; waiter stays counted until its original 60s deadline.
    let dyn_f = Fixture::new()?;
    dyn_f.add("qa.dyn", "d-01")?;
    success(
        dyn_f.store.acquire(input("dyn-hold", "qa.dyn", false)?),
        "granted",
    )?;
    let mut dyn_w = input("dyn-wait", "qa.dyn", true)?;
    dyn_w.wait_spec = WaitSpec::Wait(PositiveI64::parse(60 * SECOND).map_err(|_| "positive")?);
    success(dyn_f.store.acquire(dyn_w), "queued")?;
    success(
        dyn_f.store.configure_pool(PoolPolicyInput::parse(
            "qa.dyn",
            "operator",
            None,
            None,
            Some(30 * SECOND),
            None,
            false,
            None,
            None,
            None,
            None,
        )?),
        "configured",
    )?;
    let dyn_pools = success(dyn_f.store.list_pools(None, None), "ok")?;
    let dyn_pool = dyn_pools["pools"]
        .as_array()
        .ok_or("pools")?
        .iter()
        .find(|p| p["tag"] == "qa.dyn")
        .ok_or("qa.dyn")?;
    assert_eq!(dyn_pool["queued_count"], 1);
    dyn_f.clock.advance(60 * SECOND)?;
    let dyn_pools_after = success(dyn_f.store.list_pools(None, None), "ok")?;
    let dyn_pool_after = dyn_pools_after["pools"]
        .as_array()
        .ok_or("pools")?
        .iter()
        .find(|p| p["tag"] == "qa.dyn")
        .ok_or("qa.dyn")?;
    assert_eq!(dyn_pool_after["queued_count"], 0);

    // 6. Active lease whose associated request row has a terminal state violates SPEC-001 §3.2
    //    and MUST fail closed in BOTH `list_pools` and `list_resources`.
    let bad_req = Fixture::new()?;
    bad_req.add("qa.badreq", "br-01")?;
    success(
        bad_req.store.acquire(input("br-req", "qa.badreq", false)?),
        "granted",
    )?;
    bad_req.db()?.execute(
        "UPDATE requests SET state='released' WHERE request_id='br-req'",
        [],
    )?;
    assert_eq!(
        bad_req.store.list_pools(None, None).code,
        "storage_unavailable"
    );
    assert_eq!(
        bad_req
            .store
            .list_resources(Some("qa.badreq"), None, None)
            .code,
        "storage_unavailable"
    );

    // 7. Binary-search byte-budget page packing: 250 long-ID leased resources (~300 B each, ~75 KiB)
    //    requested with `limit = 250` MUST truncate strictly below 250 per page, keep every frame
    //    <= MAX_FRAME_BYTES, and cover all 250 in exact binary order.
    let bin_f = Fixture::new()?;
    {
        let db = bin_f.db()?;
        let at = "2026-12-20T00:00:00.000000000Z";
        let end = "2026-12-20T00:10:00.000000000Z";
        db.execute(
            "INSERT INTO pools(tag,class,mode,next_queue_sequence,created_at) VALUES('pack',NULL,'manual',1,?)",
            [at],
        )?;
        let prefix = "r".repeat(117);
        for i in 1..=250 {
            let res_id = format!("{prefix}{i:03}");
            let req_id = format!("req-{i:03}");
            let lease_id = format!("{i:032x}");
            db.execute(
                "INSERT INTO resources(id,tag,state,fencing_token,created_at,updated_at) VALUES(?,'pack','leased',1,?,?)",
                params![res_id, at, at],
            )?;
            db.execute(
                "INSERT INTO requests(request_id,requester_id,legacy_unattributed,tag,class,duration_ns,wait_mode,wait_timeout_ns,queue_sequence,class_queue_sequence,queued_at,wait_deadline_at,queue_boot_session_id,queue_started_monotonic_ns,wait_deadline_monotonic_ns,state,outcome_code,created_at,updated_at) VALUES(?,'holder-binary-pack',0,'pack',NULL,600000000000,'no_wait',NULL,NULL,NULL,NULL,NULL,NULL,NULL,NULL,'leased',NULL,?,?)",
                params![req_id, at, at],
            )?;
            db.execute(
                "INSERT INTO leases(id,request_id,holder_id,legacy_unattributed,resource_id,state,duration_ns,granted_at,hard_end_at,boot_session_id,granted_monotonic_ns,hard_end_monotonic_ns,fencing_token,ended_at,ended_resource_state,ended_fencing_token) VALUES(?,?,'holder-binary-pack',0,?,'active',600000000000,?,?,?,1000,600000001000,1,NULL,NULL,NULL)",
                params![lease_id, req_id, res_id, at, end, BOOT],
            )?;
        }
    }
    let mut packed = Vec::new();
    let mut p_cursor: Option<(String, String)> = None;
    let mut truncated_below_limit = false;
    loop {
        let outcome = bin_f.store.list_resources(
            Some("pack"),
            p_cursor.as_ref().map(|(t, i)| (t.as_str(), i.as_str())),
            Some(250),
        );
        assert_eq!(outcome.state, "ok", "code={}", outcome.code);
        let wire =
            curator_lease_wire::WireResponse::ok("resource.list", None, "ok", outcome.data.clone());
        assert!(serde_json::to_vec(&wire)?.len() <= curator_lease_wire::MAX_FRAME_BYTES);
        let items = outcome.data["resources"].as_array().ok_or("arr")?;
        let has_more = outcome.data["has_more"].as_bool().ok_or("has_more")?;
        if has_more && items.len() < 250 {
            truncated_below_limit = true;
        }
        for item in items {
            let tag = item["tag"].as_str().ok_or("tag")?.to_owned();
            let id = item["id"].as_str().ok_or("id")?.to_owned();
            packed.push(id.clone());
            p_cursor = Some((tag, id));
        }
        if !has_more {
            break;
        }
    }
    assert!(
        truncated_below_limit,
        "expected binary-search packing to truncate below requested limit=250"
    );
    assert_eq!(packed.len(), 250);
    let prefix = "r".repeat(117);
    assert_eq!(
        packed.first().map(String::as_str),
        Some(format!("{prefix}001").as_str())
    );
    assert_eq!(
        packed.last().map(String::as_str),
        Some(format!("{prefix}250").as_str())
    );

    // 8. Legacy 140-byte resource ID at a nonfinal page boundary MUST be accepted as `after_id`
    //    continuation cursor in both Store and Protocol layers.
    let leg_cur = Fixture::new()?;
    let legacy_id = "r".repeat(140);
    leg_cur.add("qa.legcur", "a-01")?;
    leg_cur.add("qa.legcur", "z-01")?;
    leg_cur.db()?.execute(
        "INSERT INTO resources(id,tag,state,fencing_token,created_at,updated_at) VALUES(?,'qa.legcur','available',0,'2026-01-01T00:00:00.000000000Z','2026-01-01T00:00:00.000000000Z')",
        [&legacy_id],
    )?;
    let p1 = success(
        leg_cur
            .store
            .list_resources(Some("qa.legcur"), None, Some(2)),
        "ok",
    )?;
    assert_eq!(p1["has_more"], true);
    assert_eq!(p1["resources"][0]["id"], "a-01");
    assert_eq!(p1["resources"][1]["id"], legacy_id);
    let p2 = success(
        leg_cur
            .store
            .list_resources(Some("qa.legcur"), Some(("qa.legcur", &legacy_id)), Some(2)),
        "ok",
    )?;
    assert_eq!(p2["has_more"], false);
    assert_eq!(p2["resources"].as_array().ok_or("arr")?.len(), 1);
    assert_eq!(p2["resources"][0]["id"], "z-01");

    // Verify Protocol dispatch accepts the legacy 140-byte `after_id` cursor too.
    let proto = curator_lease_server::protocol::Protocol::new(
        leg_cur.store.clone(),
        ServerConfig::default(),
    );
    let raw_data: curator_lease_server::protocol::RawObject = serde_json::from_value(json!({
        "tag": "qa.legcur",
        "after_tag": "qa.legcur",
        "after_id": legacy_id,
        "limit": 2
    }))?;
    let proto_resp = proto.dispatch("resource.list", "", &raw_data);
    assert_eq!(proto_resp.state, "ok");
    assert_eq!(proto_resp.data["resources"][0]["id"], "z-01");
    Ok(())
}

#[test]
fn duration_exceeds_max_emits_structured_max_duration_hints() -> TestResult {
    let f = Fixture::new()?;
    f.add("qa.cap", "cap-1")?;
    let mut cfg = policy("qa.cap")?;
    cfg.max_lease_ns = Some(30 * SECOND);
    cfg.max_total_lease_ns = Some(90 * SECOND);
    success(f.store.configure_pool(cfg), "configured")?;

    // Acquire over limit emits max_duration + max_duration_ns alongside request/lease/resource.
    let mut over = input("req-over", "qa.cap", false)?;
    over.duration_ns = pos(31 * SECOND)?;
    let acq_refusal = f.store.acquire(over.clone());
    assert_eq!(acq_refusal.state, "error");
    assert_eq!(acq_refusal.code, "duration_exceeds_max");
    assert_eq!(acq_refusal.data["max_duration"], "30s");
    assert_eq!(acq_refusal.data["max_duration_ns"], 30 * SECOND);
    assert_eq!(
        acq_refusal.data["hint"],
        "duration exceeds pool max_duration (30s); retry with --duration <= 30s or renew/split the lease"
    );
    assert_eq!(acq_refusal.data["request"]["request_id"], "req-over");
    assert!(acq_refusal.data["lease"].is_null());
    assert!(acq_refusal.data["resource"].is_null());

    // Idempotent replay and cancel of the same refused request retain the hint.
    let replay = f.store.acquire(over);
    assert_eq!(replay.code, "duration_exceeds_max");
    assert_eq!(replay.data["max_duration"], "30s");
    assert_eq!(replay.data["max_duration_ns"], 30 * SECOND);
    assert_eq!(replay.data["hint"], acq_refusal.data["hint"]);
    let cancel_replay = f.store.cancel("req-over");
    assert_eq!(cancel_replay.code, "duration_exceeds_max");
    assert_eq!(cancel_replay.data["max_duration"], "30s");
    assert_eq!(cancel_replay.data["max_duration_ns"], 30 * SECOND);
    assert_eq!(cancel_replay.data["hint"], acq_refusal.data["hint"]);

    // wait_exceeds_max emits max_wait/max_wait_ns + hint without max_duration.
    let mut wait_over = input("req-wait-over", "qa.cap", true)?;
    wait_over.duration_ns = pos(10 * SECOND)?;
    wait_over.wait_spec = WaitSpec::Wait(pos(14_400 * SECOND + 1)?);
    let wait_refusal = f.store.acquire(wait_over.clone());
    assert_eq!(wait_refusal.code, "wait_exceeds_max");
    assert!(!wait_refusal.data.contains_key("max_duration"));
    assert_eq!(wait_refusal.data["max_wait"], "4h");
    assert_eq!(wait_refusal.data["max_wait_ns"], 14_400 * SECOND);
    assert_eq!(
        wait_refusal.data["hint"],
        "wait_timeout exceeds pool max_wait (4h); retry with --wait-timeout <= 4h"
    );
    let wait_replay = f.store.acquire(wait_over);
    assert_eq!(wait_replay.code, "wait_exceeds_max");
    assert_eq!(wait_replay.data["max_wait"], "4h");
    assert_eq!(wait_replay.data["hint"], wait_refusal.data["hint"]);

    // Renew over single or total cap emits both max_duration and max_total_duration hints.
    let mut ok_req = input("req-ok", "qa.cap", false)?;
    ok_req.duration_ns = pos(30 * SECOND)?;
    let granted = success(f.store.acquire(ok_req), "granted")?;
    let lid = lease_id(&granted)?;
    let renew_single = f.store.renew(&lid, 31 * SECOND, None);
    assert_eq!(renew_single.code, "duration_exceeds_max");
    assert_eq!(renew_single.data["max_duration"], "30s");
    assert_eq!(renew_single.data["max_duration_ns"], 30 * SECOND);
    assert_eq!(renew_single.data["max_total_duration"], "90s");
    assert_eq!(renew_single.data["max_total_duration_ns"], 90 * SECOND);
    assert_eq!(
        renew_single.data["hint"],
        "duration exceeds pool max_duration (30s) or max_total_duration (90s); retry with --duration <= 30s within 90s total"
    );

    f.clock.advance(25 * SECOND)?;
    success(f.store.renew(&lid, 30 * SECOND, None), "renewed")?;
    f.clock.advance(25 * SECOND)?;
    success(f.store.renew(&lid, 30 * SECOND, None), "renewed")?;
    f.clock.advance(25 * SECOND)?;
    let renew_total = f.store.renew(&lid, 20 * SECOND, None);
    assert_eq!(renew_total.code, "duration_exceeds_max");
    assert_eq!(renew_total.data["max_duration"], "30s");
    assert_eq!(renew_total.data["max_duration_ns"], 30 * SECOND);
    assert_eq!(renew_total.data["max_total_duration"], "90s");
    assert_eq!(renew_total.data["max_total_duration_ns"], 90 * SECOND);
    assert_eq!(renew_total.data["hint"], renew_single.data["hint"]);
    Ok(())
}
