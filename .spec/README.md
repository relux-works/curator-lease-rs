# Curator Lease — Specification Snapshot (`.spec/`)

> Generated directly from published Axiloom `knowledge` nodes (`accepted`, `superseded`, `deprecated`, `retired`). Do not hand-edit; refresh via `axiloom spec sync --commit`.

- **Project:** `Curator Lease` (`proj_vhn5gb3gn26pdyucfb4bwyilxm`)
- **Board Sequence (`board_seq`):** `651`
- **Published Nodes:** `12` (`21` epistemic edges)
- **Artifacts:** [SPEC-COMPILED.md](./SPEC-COMPILED.md) · [spec-graph.json](./spec-graph.json) · `./specs/<KEY>.md`

## Table of Contents & Status

| Key | Type | State | Support | Rev | Title |
|---|---|---|---|---|---|
| [AXIOM-001](./specs/AXIOM-001.md) | `axiom` | `accepted` | `supported` | r4 (`rev_owsmzcpero5fmw5rlvnazmjst4`) | AXIOM-001: Haligward Lease Foundational Invariants — Cross-Machine Resource Leasing, Active Expiry Reclamation & Fail-Closed RBAC |
| [FSPEC-001](./specs/FSPEC-001.md) | `fspec` | `accepted` | `supported` | r6 (`rev_xuhiknsnnghwvb5uo2i7xc35o4`) | FSPEC-001: Pure Zero-I/O Lease State Machine, Fencing, Policy & Scoped RBAC Formal Core |
| [PROOF-001](./specs/PROOF-001.md) | `proof` | `accepted` | `supported` | r8 (`rev_gucwht36cayhwoffm7cz7nyjly`) | PROOF-001: Lean 4 Formal Proof Suite for FSPEC-001 (38 Gated Theorems, SpecModel+Refinement, 0 Sorry, Strict Shell Seam) |
| [SPEC-001](./specs/SPEC-001.md) | `spec` | `accepted` | `supported` | r14 (`rev_o3em75zl2ap2cdcwsicc7qmunq`) | SPEC-001: Curator Lease v4 Core Pool/Lease FSM, SQLite v4 Store, Dual HTTP/Unix Transport & Active Expiry Eviction Hooks |
| [SPEC-002](./specs/SPEC-002.md) | `spec` | `accepted` | `supported` | r11 (`rev_6cjdsk33zbcvckndkvlpjzn2fy`) | SPEC-002: Pluggable Identity Verifier Contract, Opt-In Local JWS Auth Stub & Scoped Pool RBAC (admin, consumer, watcher) |
| [SPEC-003](./specs/SPEC-003.md) | `spec` | `accepted` | `supported` | r10 (`rev_ed46yr5ir3flysnsuhb3keudvy`) | SPEC-003: External Cryptographic SSO & Canonical RBAC Administration Boundary, CLI Auth UX & macOS Aqua LaunchAgent Lifecycle |
| [SPEC-004](./specs/SPEC-004.md) | `spec` | `accepted` | `supported` | r14 (`rev_yr3fxbkech3wsb5wenhzvmvy5y`) | SPEC-004: Verified Rust Workspace Architecture, Thin-Shell Integration & Conformance Gate |
| [ADR-001](./specs/ADR-001.md) | `adr` | `accepted` | `supported` | r2 (`rev_mfkotsorhk4swm7kvkvqly5dee`) | ADR-001: Retire Legacy Go Implementation After Verified Rust + Lean 4 Parity Cutover |
| [CONF-001](./specs/CONF-001.md) | `conformance` | `accepted` | `supported` | r11 (`rev_x4d4llvfzia4kgg5m26tbqc2mi`) | CONF-001: Executable Conformance Vector Suite for SPEC-001 (Pool/Lease FSM, Schema v4 Migration, Dual Transport & Eviction Hooks) |
| [CONF-002](./specs/CONF-002.md) | `conformance` | `accepted` | `supported` | r10 (`rev_ccswkfhirrdeaslijnzs7gydwe`) | CONF-002: Executable Conformance Vector Suite for SPEC-002 (IdentityVerifier JWS Stub & Scoped Pool RBAC: admin, consumer, watcher) |
| [CONF-003](./specs/CONF-003.md) | `conformance` | `accepted` | `supported` | r9 (`rev_jotqewcmxnewhsswdqhfsm4pje`) | CONF-003: Executable Conformance Vector Suite for SPEC-003 (External SSO Boundary, Capability Catalog, CLI Auth UX & Aqua LaunchAgent) |
| [CONF-004](./specs/CONF-004.md) | `conformance` | `accepted` | `supported` | r11 (`rev_mzzx4slb3hd735exyphbflev44`) | CONF-004: Executable Conformance & Formal Proof Gate for SPEC-004 (Lean 4 Theorems, Axiom Audit & Pure-Rust Interop) |
