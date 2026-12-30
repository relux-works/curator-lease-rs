# CONF-004: Executable Conformance & Formal Proof Gate for SPEC-004 (Lean 4 Theorems, Axiom Audit & Pure-Rust Interop)

<!-- axiloom-spec-sync: key=CONF-004 type=conformance state=accepted rev_no=11 rev_id=rev_mzzx4slb3hd735exyphbflev44 -->

> **Key:** `CONF-004` · **Type:** `conformance` · **State:** `accepted` · **Support:** `supported` · **Revision:** `r11` (`rev_mzzx4slb3hd735exyphbflev44`)
> **Grounded On:** [SPEC-004](./SPEC-004.md)

## 1. Purpose & Runner Binding

Executable conformance and formal verification suite verifying every normative requirement of `SPEC-004` (`HL-RUST-001..010`, referencing `FSPEC-001` / `PROOF-001` `HL-FCORE-001..055` and `SPEC-002` `HL-RBAC-002`) alongside full regression, HTTP/Unix CLI parity, frozen canonical SQLite v1/v2/v3->v4 migration, restart interop, and compatibility-shim parity for `SPEC-001..003` (legacy Go oracle retired per `ADR-001` after verified parity at `0a29adc`/`fa04f52`).

- **Governing Specification:** `SPEC-004`
- **Runner Tool:** `TOOL-002` (`rust-test 0.2.4`)
- **Vector Paths:**
  - `lean/CuratorLeaseCore/Proofs.lean`
  - `lean/CuratorLeaseCore/Proofs/{Common,SpecModel,Resource,Policy,LeaseFsm,Rbac,Scope}.lean`
  - `lean/CuratorLeaseCore/CheckAxioms.lean`
  - `crates/curator-lease-core-tests/src/lib.rs`
  - `crates/curator-lease-conformance/tests/conformance_spec001.rs`
  - `crates/curator-lease-conformance/tests/conformance_spec002.rs`
  - `crates/curator-lease-conformance/tests/conformance_spec003.rs`
  - `crates/curator-lease-conformance/tests/conformance_spec004.rs`
  - `crates/curator-lease-conformance/tests/compat_and_interop.rs`

## 2. Positive & Negative Conformance Vector Matrix

| Vector ID | Rule / Theorem IDs | Positive Vector | Negative / Refusal Vector |
| --- | --- | --- | --- |
| `C4-01` | `HL-RUST-002`, `HL-RUST-003` | `charon cargo --preset=aeneas -- --no-default-features` + `aeneas -backend lean` extracts `crates/curator-lease-core` cleanly to `lean/CuratorLeaseCore/CuratorLeaseCore.lean` with 0 bytes drift. | Generated Lean grep for `^\s*(noncomputable|axiom)\b` or `\b(sorry|admit|bv_decide)\b` MUST find 0 matches; `const .*=.*<<` in core MUST find 0 matches. |
| `C4-02` | `HL-RUST-004`, `HL-RUST-005` | `rust-test proof` and `rust-test proof-tree --strict-fspec --strict-shell-seam` verify all 38 gated formal safety theorems (`PROOF-001`, `HL-FCORE-001..055` + `HL-RBAC-002`) declared directly in `CuratorLeaseCore.Proofs` and audited by `CuratorLeaseCore.CheckAxioms` (`{propext, Classical.choice, Quot.sound}` only, 0 waivers, 0 seam gaps). | Introducing any custom axiom, `sorry`, `admit`, `bv_decide`, unproven core caller, or stale spec rev causes `rust-test proof` / `proof-tree` to fail closed non-zero. |
| `C4-03` | `HL-RUST-001`, `HL-RUST-006` | `rust-test` lanes `lint`, `security`, `prop`, and `miri` pass with `#![forbid(unsafe_code)]` and `unwrap_used`/`expect_used`/`panic` denied; `curator-lease-wire` matches all 19 ops, grammars, 48 error codes, HTTP statuses, and exit codes. | Any `unsafe` block, `.unwrap()`, `.expect()`, `panic!()`, duplicate JSON key, >65,536B frame, float-for-integer, or malformed identifier fails compilation or fails closed with exact refusal code. |
| `C4-04` | `HL-RUST-007`, `HL-RUST-008` | `curator-lease-server` passes all `CONF-001`, `CONF-002`, and `CONF-003` vectors over live loopback HTTP/TLS and local Unix socket, including SQLite v1/v2/v3->v4 migration, eviction hooks, bounded `OwnedSemaphorePermit` blocking isolation, HTTP/2 limits, opt-in `authstub`, and pinned Git-rev `seallink-sdk` SSO/RBAC (`20m` break-glass vs `8h` daily, `SUPERADMIN_REQUIRED`, `PRIVILEGE_ESCALATION_DENIED`). | `Cargo.toml` grep for local `path = .*seallink-sso` MUST return 0; non-allowlisted `authstub` token in `seallink` mode fails `401`; `guest`/disabled caller fails `403`; symlink/bad-mode state paths fail closed; `Server::close` drains eviction tasks cleanly. |
| `C4-05` | `HL-RUST-009` | `curator-lease-cli` binaries (`curator-lease`, `haligward-lease`, `archon-lease`, `swarma-lease`) pass env precedence, Unix + HTTP transport, `token keygen|issue|verify`, `auth login-sso|status|logout`, `sso *`, `WARNING [BREAK-GLASS SUPERADMIN]` on stderr, and `service install --dry-run` Aqua LaunchAgent tests with typed `BootoutOutcome`. | Non-loopback `--listen`, symlinked/git-repo/temp/writable binaries, hardlinked/non-`0600` session caches, and non-`0700` cache directories fail closed without leaking secrets to stdout/stderr. |
| `C4-06` | `HL-RUST-010` | Core-to-shell seam equivalence tests (`waiter_outranks`, `step_lease`, `step_request`, `same_class_waiting`, missing-target RBAC tiers) pure-Rust HTTP-vs-Unix CLI/RPC/REST parity tests (`c4_06_wire_cli_http_unix_parity`) execute all 19 operations against isolated ephemeral daemons with explicit `CURATOR_LEASE_STATE_DIR` and transport-specific refusal checks, `c4_06_sqlite_v1_to_v4_migration_and_restart_interop` validates frozen independent `canonical-v{1,2,3}.sql` migrations + reopen and native-v4 restart continuity, `c1_08_daemon_process_output_privacy` validates real daemon stdout/stderr non-disclosure of rejected inputs and internal clock markers, and `c4_06_compat_binaries_and_env_precedence` verifies all 4 Rust binaries and env precedence. | Any schema mismatch, divergent refusal code/exit code, missing 17-field audit column, or leaked internal monotonic/boot-session metadata fails the oracle suite. |
