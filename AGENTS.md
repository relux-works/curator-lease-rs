# Curator Lease

This is the public repository for [Curator Lease](https://github.com/relux-works/curator-lease-rs) (clean CLI binary `curator-lease`). Keep all committed content public-safe: do not include personal paths, internal hostnames, personal names, hardware or SIM identifiers, internal board IDs, credentials, or private operational details.

## Workflow

- Start work with `axiloom guide --with-status` and validate with `axiloom validate --strict`.
- Keep machine-local Axiloom configuration in `.axiloom.json`; it is gitignored and must not be committed.
- Follow the four-stage `SPEC -> CONF -> TOOL -> STORY` chain for tracked work.
- Format Go code with `gofmt -w cmd internal` and Rust code with `cargo fmt --all`.
- Verify Rust + Lean 4 changes via leased remote offload (`make verify-all REMOTE=<build-host> REV=<oid>` / `rust-test`), and verify Go oracle parity with `go test -race -count=1 ./...`.

## Architecture mandate

Curator Lease is a cross-machine resource leasing service. It exposes a local Unix socket and an HTTP/JSON API for clients on other machines. Pool policies must remain dynamic and support per-pool lease, wait, priority, and concurrency limits. Expiry and preemption actively trigger eviction hooks, including webhooks, Sanctuary notifications, and allowlisted callbacks.

Every authenticated mutation and lease reservation is bound to an identity verified through SealLink SSO (`github.com/relux-works/seallink-sso/pkg/seallinksso` + `pkg/rbacadmin`, default when `--seallink-service-id` is configured) or the opt-in local JWS stub in `internal/authstub` (`authstub.IdentityVerifier`, `typ: "lease-auth-stub+jwt"`, default issuer `curator-lease-auth-stub`, with default verifier compatibility for legacy `haligward-lease-auth-stub` tokens when `--issuer` is unset). Enforce `superadmin`/`admin`/`user`/`guest` SSO roles alongside the `admin`, `consumer`, and `watcher` pool RBAC roles.

## Backwards-compatibility invariants

Preserve environment-variable precedence `CURATOR_LEASE_*` > `HALIGWARD_LEASE_*` > `ARCHON_LEASE_*` > `SWARMA_LEASE_*`; state-directory migration `~/.curator/lease` > `~/.haligward-lease` > `~/.archon-lease` > `~/.swarma-lease`; the `curator-lease` primary binary plus `haligward-lease`, `archon-lease`, and `swarma-lease` CLI compatibility entry points (Rust `crates/curator-lease-cli/src/bin/` and Go `cmd/`); webhook headers `X-Curator-Lease-*`, `X-Haligward-Lease-*`, and `X-Archon-Lease-*`; and Sanctuary lookup explicit `--sanctuary-bin` > `curator-host` > `curator-sanctuary` > `haligward-sanctuary` > `archon-sanctuary`. Changes to these behaviors require corresponding tests and documentation.
