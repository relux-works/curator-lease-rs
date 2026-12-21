# Curator Lease

Curator Lease (`curator-lease`, repository `curator-lease-rs`) is a durable lease service for shared resources. It grants one resource per lease, supports FIFO wait queues, enforces monotonic hard deadlines and fencing tokens, and records caller and scheduler actions in an append-only audit log. Pools can set their own lease, wait, priority, and concurrency limits. Active leases can be renewed or force-evicted, with asynchronous webhook, Sanctuary, and allowlisted callback notifications.

The local service uses a permission-checked Unix socket. An optional HTTP/JSON listener exposes the same dispatcher for cross-machine clients and supports TLS and mutual TLS. SQLite is the source of truth. The schema migrates transactionally from versions 1, 2, and 3 to version 4; unknown future versions fail closed.

## Verified Rust + Lean 4 Architecture & Workspace

Curator Lease maintains a **verified Rust Edition 2024 + Lean 4** workspace alongside the legacy Go oracle implementation (preserving 100% wire, CLI, SQLite v4 schema, and backwards-compatibility parity):

- **`crates/curator-lease-core`** (`#![no_std]`, `#![forbid(unsafe_code)]`, zero external dependencies): Pure resource FSM, fencing monotonicity/saturation, pool policy bounds, lease renewal/cancel/release/evict transitions, and scoped 3-role RBAC evaluator.
- **`lean/CuratorLeaseCore/`**: Extracted via `Charon` -> `Aeneas` into Lean 4 (`0 sorry`, standard axioms `{propext, Classical.choice, Quot.sound}` only via `CheckAxioms.lean`), verifying all 38 gated safety theorems.
- **`crates/curator-lease-wire`**: Shared DTOs, canonical grammars, O(N) iterative strict JSON validator, HTTP status / CLI exit tables, and RBAC authorization contract.
- **`crates/curator-lease-authstub`**: Opt-in local compact JWS signer/verifier (`EdDSA` with cofactorless `verify_strict`, `HS256` with constant-time equality, strict `0600` key custody).
- **`crates/curator-lease-server`**: Panic-free `#![forbid(unsafe_code)]` SQLite v4 store, boot-epoch recovery, priority/FIFO scheduler, eviction dispatcher, Unix socket + Axum 0.8 HTTP/TLS 1.3 transport, and SealLink SSO/RBAC runtime.
- **`crates/curator-lease-cli`**: Thin binaries (`curator-lease`, plus compatibility shims `haligward-lease`, `archon-lease`, `swarma-lease`) preserving full flag, exit-code, env-precedence, and LaunchAgent parity.
- **`crates/curator-lease-conformance`**: Executable `CONF-001..004` conformance suite plus Rust-vs-Go wire and bidirectional SQLite v4 oracle interop tests.

## Build, verify, and run

Install `rust-test` 0.2.3 on the controller and at `~/.local/bin/rust-test` on the SSH build host. Replace `build-host` with the SSH destination. The Rust and Lean verification targets require `REMOTE` and give each run 600 seconds by default. Strict proof-tree verification also requires access to the Axiloom project on the controller through machine-local `.axiloom.json`.

```sh
# Strict Lean 4 proof tree, extraction, and shell-seam checks
make proof-tree REMOTE=build-host

# Clippy, workspace tests (including CONF-001..004 and the Go oracle), and dependency checks
make lint test security REMOTE=build-host

# Go vet and race tests on the machine running make
make go-test

# Build Go packages and Rust release binaries locally
make build
```

`make verify-proof-tree` aliases `make proof-tree`, and `make conformance` runs the same suite as `make test`. `make vet REMOTE=build-host` combines offloaded Rust lint with local `go vet`. The `proof`, `prop`, and `miri` targets also run on the build host.

For an identical controller and worker binary, Make derives the expected worker SHA-256 from the binary selected by `RUST_TEST` (default `rust-test`). To select a worker for a different platform, pass `WORKER_MANIFEST` with the path to the release's platform manifest. You can also pass an independently verified `WORKER_SHA` when `WORKER_MANIFEST` is unset. Set `REV` to a full commit OID to verify committed inputs.

### Schema v3 proof attestation

Commit the verification inputs first. Generate the attestation for that exact commit, then record `lean/proof-attestation.json` in a second commit. Use the first commit's OID again when comparing the recorded attestation with a fresh run.

```sh
verified_rev=$(git rev-parse HEAD)
make proof-attest REMOTE=build-host REV="$verified_rev"
git add lean/proof-attestation.json
git commit -m "Record schema v3 proof attestation"
make proof-compare REMOTE=build-host REV="$verified_rev"
```

The legacy Go toolchain commands remain supported for dual-implementation oracle testing (Go 1.25.5+ with CGO SQLite):

```sh
gofmt -w cmd internal
go vet ./...
CGO_ENABLED=1 go test -race -count=1 ./...
go build -o .temp/bin/curator-lease ./cmd/curator-lease
```

Start the local Unix-socket service:

```sh
.temp/bin/curator-lease serve
```

The service prefers `~/.curator/lease/`. If it does not exist, it reuses `~/.haligward-lease/` when present, then `~/.archon-lease/`, then `~/.swarma-lease/`, and otherwise selects `~/.curator/lease/`. The account home is resolved from the system account record. The socket is `service.sock` inside the selected state directory.

## CLI

Run `curator-lease --help` or `curator-lease --version` for self-describing usage and version output. Management commands print one JSON response to stdout. Use `--json` on commands that take flags (`pool list` and `resource list` render human tables by default and canonical JSON with `--json`).

```sh
.temp/bin/curator-lease resource add --tag qa.pool --id qa-01 --mode manual --requester-id example-caller --json
.temp/bin/curator-lease pool list
.temp/bin/curator-lease resource list --tag qa.pool
.temp/bin/curator-lease lease request --tag qa.pool --duration 20m --no-wait --requester-id example-caller --json
.temp/bin/curator-lease lease request --tag qa.pool --duration 20m --wait --wait-timeout 4h --requester-id example-caller --json
.temp/bin/curator-lease lease renew --id <lease-id> --duration 10m --requester-id example-caller --json
.temp/bin/curator-lease lease evict --id <lease-id> --requester-id administrator --reason preemption --json
.temp/bin/curator-lease pool configure --tag qa.pool --requester-id administrator --max-lease 30m --max-total-lease 2h --max-wait 4h --priority 1 --max-active 2 --json
.temp/bin/curator-lease eviction list --limit 20 --json
.temp/bin/curator-lease queue status --tag qa.pool --json
.temp/bin/curator-lease service status --json
.temp/bin/curator-lease history --limit 20 --json
```

Use `--url https://lease.example:8443` and optional `--token <token>` to select HTTP transport. Environment defaults use `CURATOR_LEASE_URL` and `CURATOR_LEASE_TOKEN`, falling back in order to `HALIGWARD_LEASE_*`, `ARCHON_LEASE_*`, and `SWARMA_LEASE_*`. Explicit `--url` and `--token` flags take precedence. `lease request` accepts `--notify-webhook`, `--notify-sanctuary-holder`, `--notify-sanctuary-supervisor`, and `--notify-callback` to configure active-lease notifications.

`serve` accepts `--listen`, `--state-dir`, `--socket`, `--tls-cert`, `--tls-key`, `--tls-client-ca`, `--webhook-secret-file`, `--sanctuary-bin`, repeatable `--callback name=/absolute/path`, `--auth-provider seallink|dual|stub`, `--seallink-service-id`, `--seallink-registry`, `--seallink-network`, `--seallink-genesis`, repeatable `--seallink-bootstrap-superadmin`, `--seallink-state-file`, `--superadmin-ttl` (default `20m`), `--session-ttl` (default `8h`), plus opt-in stub flags `--hmac-secret-file`, repeatable `--ed25519-pub [kid=]/path/pub.pem`, repeatable `--issuer`, `--rbac-enforce`, and repeatable `--bootstrap-admin <subject>` (environment precedence: `CURATOR_LEASE_BOOTSTRAP_ADMIN`, then `HALIGWARD_LEASE_BOOTSTRAP_ADMIN`, then `ARCHON_LEASE_BOOTSTRAP_ADMIN`, then `SWARMA_LEASE_BOOTSTRAP_ADMIN`). With no flags, it remains a local Unix-socket service.

## SealLink SSO & RBAC (`seallink-sso` + `pkg/rbacadmin`)

Curator Lease integrates first-class SealLink SSO (`github.com/relux-works/seallink-sso/pkg/seallinksso`) and canonical RBAC/SSO administration (`github.com/relux-works/seallink-sso/pkg/rbacadmin`). The temporary local JWS stub (`internal/authstub`) remains opt-in (`--auth-provider stub` or `dual`) for tests and backwards compatibility.

- **Public Discovery & Auth Endpoints:** `GET /healthz` (reports non-secret `auth.provider`, `seallink_enabled`, `service_id`), `GET /v1/auth/methods`, `POST /auth/challenge`, `POST /auth/verify` (enforcing `20m` break-glass `superadmin` TTL vs `8h` daily TTL), `GET /auth/me`, `POST /auth/logout`, `DELETE /v1/auth/session`, and `POST /auth/invites/redeem`.
- **Admin SSO & Role Endpoints (`pkg/rbacadmin`):** `GET /v1/sso/status`, `GET /v1/sso/identities`, `GET /v1/sso/guests`, `POST /v1/sso/approve` (supports direct pre-approval by SealLink `--name id/...` via the registry resolver before first login), `POST /v1/sso/revoke`, `GET|POST /v1/sso/invites`, `POST /v1/sso/invites/revoke`, and `GET|POST|DELETE /v1/roles` (`SUPERADMIN_REQUIRED` enforced for break-glass ops and `PRIVILEGE_ESCALATION_DENIED` for privilege widening).
- **Role Mapping:** `superadmin` (break-glass root, `20m` TTL) and `admin` (daily operator, `8h` TTL) receive global lease/pool/resource admin authority; `user` is default-deny and authorized by explicit scoped grants (`*`, `tag:<tag>`, `prefix:<prefix>`); `guest` and disabled accounts are strictly fail-closed (`403 forbidden`).

```sh
# Login via SealLink SSO (stores 0600 host-scoped cache; warns loudly on stderr for break-glass superadmin)
curator-lease auth login-sso --name id/owner --signer vaultward:owner/seallink-auth
curator-lease sso approve --name id/owner.admin --role admin
curator-lease auth login-sso --name id/owner.admin --signer vaultward:owner/seallink-auth-admin
curator-lease auth status
curator-lease sso list
curator-lease auth logout
```

### Opt-In Local JWS Stub (`--auth-provider stub|dual`)

For isolated tests or deployments without SealLink SSO, HTTP endpoints can authenticate signed compact JWS tokens (`typ: "lease-auth-stub+jwt"`, `EdDSA`/`HS256`, default issuer `curator-lease-auth-stub`; default verifier allowlist accepts both `curator-lease-auth-stub` and legacy `haligward-lease-auth-stub` unless `--issuer` is explicitly configured) behind `authstub.IdentityVerifier`. Unix sockets preserve local same-UID compatibility by default and enforce identity tokens when `--rbac-enforce` is passed or when `auth_token` is supplied.

Three pool RBAC roles are enforced globally (`*`) or per resource scope (`tag:<tag>`, `prefix:<prefix>`, or `role:<profile>`):

- **`admin`** (e.g. `sysadmin-lead`): register/configure/disable/enable/recover resource pools, manage RBAC grants (`rbac grant|revoke|list`), force-evict stuck leases (`lease evict`), and release/cancel/renew across holders.
- **`consumer`** (agents & human developers): request, wait, heartbeat/renew, cancel, and release own leases (ownership isolated per verified `sub`).
- **`watcher`** (read-only observers): inspect `service status`, `queue status`, `lease status`, `history`, and `eviction list`; denied (`403 forbidden`, CLI exit `6`) on all mutations.

```sh
curator-lease token keygen --priv-out /etc/curator-lease/authstub.key.pem --pub-out /etc/curator-lease/authstub.pub.pem --json
curator-lease token issue --sub sysadmin-lead --kind agent --role-profile ap-role-sysadmin --execution sysadmin-lead --supervisor cto --kid k1 --ed25519-key /etc/curator-lease/authstub.key.pem --ttl 12h --json
curator-lease token verify --token "$CURATOR_LEASE_TOKEN" --ed25519-pub k1=/etc/curator-lease/authstub.pub.pem --json
curator-lease rbac grant --subject build-runner-agent --role consumer --scope prefix:build-host. --url https://lease.example:8443 --token "$ADMIN_TOKEN" --json
curator-lease rbac grant --subject pulse-observer --role watcher --scope '*' --url https://lease.example:8443 --token "$ADMIN_TOKEN" --json
curator-lease rbac list --url https://lease.example:8443 --token "$ADMIN_TOKEN" --json
```

For example, enable HTTPS with mutual TLS, Ed25519 identity verification, bootstrap admin, and a callback allowlist:

```sh
.temp/bin/curator-lease serve \
  --listen 127.0.0.1:8443 \
  --tls-cert /etc/curator-lease/server.crt \
  --tls-key /etc/curator-lease/server.key \
  --tls-client-ca /etc/curator-lease/clients.pem \
  --ed25519-pub k1=/etc/curator-lease/authstub.pub.pem \
  --bootstrap-admin sysadmin-lead \
  --rbac-enforce \
  --callback cleanup=/usr/local/bin/cleanup-hook
```

## HTTP API

`GET /healthz` returns service health. `POST /v1/rpc` accepts the same version 1 JSON request envelope as the Unix socket. The REST routes include `/v1/status`, `/v1/queues`, `/v1/audit`, `/v1/evictions`, `/v1/leases/acquire`, lease renew/release/evict/status, request wait/cancel/status, resource add/enable/disable/recover, and pool policy configuration. Queued HTTP requests wait for a terminal result; disconnecting the client leaves the durable queued request intact.

Webhook notices are JSON POSTs signed with HMAC-SHA256 when a webhook secret file is configured. The service sends `X-Curator-Lease-Event` and `X-Curator-Lease-Signature` and duplicates those values in `X-Haligward-Lease-*` and `X-Archon-Lease-*` during migration. Sanctuary notifications use `curator-sanctuary` when available, falling back to `haligward-sanctuary` and `archon-sanctuary`, and run without a shell. Callback commands are selected only from the server's absolute-path allowlist.

The temporary local JWS identity stub in `internal/authstub` uses `typ: "lease-auth-stub+jwt"` and defaults to issuer `curator-lease-auth-stub`. It sits behind `authstub.IdentityVerifier` for future `seallink-sso` integration. Explicit `--issuer` values allow custom identity providers. The service enforces the `admin`, `consumer`, and `watcher` RBAC roles.

## macOS LaunchAgent

The LaunchAgent label is `works.relux.curator-lease` (`LimitLoadToSessionType: Aqua`, loopback HTTP + Unix socket). Install a standalone signed binary to `~/.local/bin/curator-lease` (symlinks and mutable repo paths are refused unless `--allow-dev-path` is passed) and manage it with `service install|uninstall|status`:

```sh
curator-lease service install \
  --listen 127.0.0.1:9110 \
  --service-id curator-lease.local \
  --registry http://127.0.0.1:9106 \
  --bootstrap-superadmin id/owner
curator-lease service status
curator-lease service uninstall
```

The legacy `curator-lease launch-agent` plist renderer remains available for manual installation. The `haligward-lease`, `archon-lease`, and `swarma-lease` executables remain as compatibility entry points alongside `curator-lease`. All binaries use the same service state and protocol.

## Tools and outputs

| Tool or entry point | Use | Exact commands / entry point | Output |
| --- | --- | --- | --- |
| `rust-test` 0.2.3 (`make`) | Verify Lean 4 proofs, lint, test, conformance, and dependency policy | `make proof-tree lint test security REMOTE=build-host` | Proof, Clippy, workspace test, and dependency check results. |
| Go and Rust build toolchains (`make`) | Build release binaries | `make build` | Rust binaries under `target/release/{curator-lease,haligward-lease,archon-lease,swarma-lease}`. |
| Go toolchain and CGO SQLite library | Format, vet, test, and build | `gofmt -w cmd internal`; `go vet ./...`; `CGO_ENABLED=1 go test -race -count=1 ./...`; `go build -o .temp/bin/curator-lease ./cmd/curator-lease` | Diagnostics go to the terminal; the binary is `.temp/bin/curator-lease`; scratch artifacts belong in ignored `.temp/`. |
| Curator Lease CLI | Run the service and manage resources, leases, policies, queues, and delivery records | `.temp/bin/curator-lease serve`; command examples above | JSON responses go to stdout; service logs go to stderr; persistent state is in the selected state directory. |
| HTTP/JSON API | Use the service from another machine or application | Configure with `serve --listen`; call `/healthz`, `/v1/rpc`, or the REST routes above | JSON responses are returned over HTTP; TLS keys and webhook secrets are read from configured files. |
| SQLite | Persist lease state, pool policies, hooks, delivery attempts, RBAC grant records, and audit history | Managed by the service; database path is `<state-dir>/leases.sqlite` | SQLite database and its lock/socket files stay in the state directory. |
| macOS `install`, `plutil`, and `launchctl` | Install, validate, and manage the per-user LaunchAgent | Commands in the LaunchAgent section | Binary under Application Support; plist under `~/Library/LaunchAgents/`; `plutil` reports plist validity. |
| GitHub Actions | Check pushes and pull requests | `.github/workflows/ci.yml` | Hosted formatting, vet, and race-test results stay in the workflow run. |

## State and durability

The service checks state-directory and custom socket-parent components without following symlinks. Socket paths that exceed the platform limit are rejected before state creation. Lease deadlines use a boot-scoped monotonic clock; wall timestamps are descriptive. Fencing tokens increase on each grant and resources at the signed integer limit are disabled. Audit entries keep the existing 17-field JSON allowlist.

Schema v4 adds pool policies, per-request notification hooks, delivery records, and the `rbac_grants` integration table. Existing `.haligward-lease`, `.archon-lease`, and `.swarma-lease` state directories are reused in that migration order when `.curator/lease` is absent.

## License

Apache License 2.0. See [LICENSE](LICENSE).
