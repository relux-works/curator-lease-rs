//! Self-describing CLI usage text for top-level, command groups, and subcommands.
use std::io::Write;

const VERSION_TEXT: &str = concat!("curator-lease ", env!("CARGO_PKG_VERSION"), "\n");

const TOP_HELP: &str = "\
curator-lease — Cross-machine resource leasing CLI and daemon

Usage:
  curator-lease <command> [subcommand] [flags]
  curator-lease help [command [subcommand]]
  curator-lease --version | -V

Commands:
  lease         Acquire, wait, renew, release, cancel, evict, and inspect leases
  pool          List configured pools and update dynamic pool policies
  resource      List, add, enable, disable, and recover pool resources
  queue         Inspect waiting queues by pool tag or lease class
  service       Inspect daemon status or manage the macOS LaunchAgent
  history       Inspect recent audit history
  eviction      Inspect eviction notification deliveries
  rbac          Manage pool RBAC grants
  auth          Authenticate with SealLink SSO
  sso           Manage SealLink SSO identities and invites
  token         Generate, issue, and verify local auth-stub tokens
  serve         Run the curator-lease daemon
  launch-agent  Render the default macOS LaunchAgent plist
  help          Show help for a command or subcommand

Global flags:
  --version, -V            Print CLI version and exit
  --help, -h               Print usage information and exit
  --url <url>              HTTP(S) daemon URL (default: local Unix socket)
  --token <bearer>         Bearer authentication token
  --session-file <path>    Cached SSO session file path

Environment variables:
  CURATOR_LEASE_URL, CURATOR_LEASE_TOKEN, CURATOR_LEASE_STATE_DIR
  (legacy fallbacks: HALIGWARD_LEASE_*, ARCHON_LEASE_*, SWARMA_LEASE_*)

Quick recipe (inspect pool max_duration via 'curator-lease pool list'):
  LEASE_ID=$(curator-lease lease request --tag <tag> --duration 15m --wait --wait-timeout 30m --requester-id <id> --json | jq -r '.data.lease.id')
  curator-lease lease release --id \"$LEASE_ID\" --json

Run 'curator-lease help <command>' or 'curator-lease <command> --help' for details.
";

const POOL_HELP: &str = "\
Usage:
  curator-lease pool <subcommand> [flags]

Subcommands:
  list          List configured pools with effective policies and live counts
  configure     Update dynamic policy limits and default eviction hooks for a pool

Run 'curator-lease pool <subcommand> --help' for flags.
";

const POOL_LIST_HELP: &str = "\
Usage:
  curator-lease pool list [--json]

List all configured pools with effective limits and live counts
(active, available, and queued).

Flags:
  --json        Emit canonical JSON response envelope (default: human table)
";

const POOL_CONFIGURE_HELP: &str = "\
Usage:
  curator-lease pool configure --tag <tag> [options] --json

Flags:
  --tag <tag>                     Pool tag (required)
  --requester-id <id>             Caller identifier (required without bearer token)
  --max-lease <duration>          Maximum single lease duration (e.g. 20m)
  --max-total-lease <duration>    Maximum total lease duration including renewals
  --max-wait <duration>           Maximum wait queue timeout (e.g. 4h)
  --priority <int>                Scheduling priority (>= 0)
  --max-active <int>              Maximum concurrent active leases (>= 1)
  --default-webhook <url>         Default eviction webhook URL
  --default-supervisor <id>       Default Sanctuary supervisor ID
  --default-callback <name>       Default allowlisted eviction callback name
  --json                          Emit canonical JSON response envelope (required)
";

const RESOURCE_HELP: &str = "\
Usage:
  curator-lease resource <subcommand> [flags]

Subcommands:
  list          List resources with state, fencing token, and active lease summary
  add           Register a new resource in a pool
  enable        Enable a disabled resource
  disable       Disable a resource for new leases
  recover       Recover a quarantined command-pool resource

Run 'curator-lease resource <subcommand> --help' for flags.
";

const RESOURCE_LIST_HELP: &str = "\
Usage:
  curator-lease resource list [--tag <pool-tag>] [--json]

List resources across all pools or filtered to a single pool tag, including
active lease summary (lease_id, holder_id, hard_end_at) when leased.

Flags:
  --tag <pool-tag>    Filter resources by pool tag
  --json              Emit canonical JSON response envelope (default: human table)
";

const RESOURCE_ADD_HELP: &str = "\
Usage:
  curator-lease resource add --tag <tag> --id <id> --mode <manual|command> [options] --json

Flags:
  --tag <tag>               Pool tag (required)
  --id <id>                 Resource identifier (required)
  --mode <manual|command>   Pool mode (required)
  --class <class>           Optional lease class (manual pools only)
  --requester-id <id>       Caller identifier (required without bearer token)
  --json                    Emit canonical JSON response envelope (required)
";

const RESOURCE_TOGGLE_HELP: &str = "\
Usage:
  curator-lease resource <enable|disable> --id <id> [--requester-id <id>] --json

Flags:
  --id <id>               Resource identifier (required)
  --requester-id <id>     Caller identifier (required without bearer token)
  --json                  Emit canonical JSON response envelope (required)
";

const RESOURCE_RECOVER_HELP: &str = "\
Usage:
  curator-lease resource recover --id <id> --confirm-stopped [--requester-id <id>] --json

Recover a quarantined command-pool resource after confirming the workload stopped.

Flags:
  --id <id>               Resource identifier (required)
  --confirm-stopped       Confirm prior workload is stopped (required)
  --requester-id <id>     Caller identifier (required without bearer token)
  --json                  Emit canonical JSON response envelope (required)
";

const LEASE_HELP: &str = "\
Usage:
  curator-lease lease <subcommand> [flags]

Subcommands:
  request       Acquire or enqueue a lease on a pool
  wait          Wait for a queued lease request to resolve
  cancel        Cancel a queued lease request
  renew         Extend an active lease duration
  release       Release an active lease
  evict         Force-evict an active lease (admin)
  status        Inspect a lease or request by ID

Quick recipe (check pool max_duration via 'curator-lease pool list'):
  LEASE_ID=$(curator-lease lease request --tag <tag> --duration 15m --wait --wait-timeout 30m --requester-id <id> --json | jq -r '.data.lease.id')
  curator-lease lease release --id \"$LEASE_ID\" --json

Run 'curator-lease lease <subcommand> --help' for flags.
";

const LEASE_REQUEST_HELP: &str = "\
Usage:
  curator-lease lease request --tag <tag> --duration <dur> (--no-wait | --wait --wait-timeout <dur>) [options] --json

Flags:
  --tag <tag>                             Pool tag (required)
  --duration <duration>                   Lease duration (e.g. 15m) (required)
  --no-wait                               Refuse immediately if pool is busy
  --wait                                  Enqueue and wait until available or timeout
  --wait-timeout <duration>               Queue wait timeout (required with --wait)
  --request-id <id>                       Idempotency request key (auto-generated if omitted)
  --requester-id <id>                     Caller identifier (required without bearer token)
  --notify-webhook <url>                  Eviction webhook URL
  --notify-sanctuary-holder <id>          Sanctuary holder execution ID
  --notify-sanctuary-supervisor <id>      Sanctuary supervisor execution ID
  --notify-callback <name>                Allowlisted eviction callback name
  --json                                  Emit canonical JSON response envelope (required)

Inspect pool max_duration/max_wait with 'curator-lease pool list'; granted lease ID is at .data.lease.id.
";

const LEASE_WAIT_CANCEL_HELP: &str = "\
Usage:
  curator-lease lease <wait|cancel> --request-id <id> --json

Flags:
  --request-id <id>       Request identifier (required)
  --json                  Emit canonical JSON response envelope (required)
";

const LEASE_RELEASE_HELP: &str = "\
Usage:
  curator-lease lease release --id <lease-id> --json

Flags:
  --id <lease-id>         Active lease ID (32 lowercase hex chars) (required; alias: --lease-id)
  --lease-id <lease-id>   Alias for --id (mutually exclusive with --id)
  --json                  Emit canonical JSON response envelope (required)
";

const LEASE_RENEW_HELP: &str = "\
Usage:
  curator-lease lease renew --id <lease-id> --duration <duration> [--requester-id <id>] --json

Flags:
  --id <lease-id>         Active lease ID (required)
  --duration <duration>   New duration from now (e.g. 10m) (required)
  --requester-id <id>     Optional caller identifier
  --json                  Emit canonical JSON response envelope (required)
";

const LEASE_EVICT_HELP: &str = "\
Usage:
  curator-lease lease evict --id <lease-id> [--reason <text>] [--requester-id <id>] --json

Flags:
  --id <lease-id>         Active lease ID (required)
  --reason <text>         Optional eviction reason (1..=128 UTF-8 bytes)
  --requester-id <id>     Caller identifier (required without bearer token)
  --json                  Emit canonical JSON response envelope (required)
";

const LEASE_STATUS_HELP: &str = "\
Usage:
  curator-lease lease status (--id <lease-id> | --request-id <request-id>) --json

Flags:
  --id <lease-id>             Inspect by lease ID (mutually exclusive with --request-id)
  --request-id <request-id>   Inspect by request ID (mutually exclusive with --id)
  --json                      Emit canonical JSON response envelope (required)
";

const QUEUE_HELP: &str = "\
Usage:
  curator-lease queue status (--tag <tag> | --class <class>) --json

Flags:
  --tag <tag>             Inspect queue for a specific pool tag
  --class <class>         Inspect queue for a lease class
  --json                  Emit canonical JSON response envelope (required)
";

const SERVICE_HELP: &str = "\
Usage:
  curator-lease service <subcommand> [flags]

Subcommands:
  status        Show daemon status, pools, and request counts (or LaunchAgent status)
  install       Install and start the macOS LaunchAgent
  uninstall     Stop and remove the macOS LaunchAgent

Run 'curator-lease service <subcommand> --help' for flags.
";

const SERVICE_STATUS_HELP: &str = "\
Usage:
  curator-lease service status [--json] [--launchd] [flags]

Flags:
  --json                  Emit structured JSON (alone: daemon RPC status; with --launchd: LaunchAgent status JSON)
  --launchd               Inspect macOS LaunchAgent and HTTP /healthz (combinable with --json)
  --plist <path>          LaunchAgent plist path
  --listen <addr>         Loopback listen address to probe
  --session-file <path>   Cached SSO session file path
";

const SERVICE_INSTALL_HELP: &str = "\
Usage:
  curator-lease service install [flags]

Install and start the macOS LaunchAgent for curator-lease.

Flags:
  --bin <path>                      Standalone executable path
  --plist <path>                    Destination LaunchAgent plist path
  --state-dir <dir>                 Daemon state directory
  --log <path>                      Daemon log file path
  --listen <addr>                   Loopback HTTP listen address (default: 127.0.0.1:9110)
  --auth-provider <mode>            Authentication provider (seallink|stub|dual)
  --service-id <id>                 SealLink SSO service ID (alias: --seallink-service-id)
  --registry <url>                  SealLink registry URL (alias: --seallink-registry)
  --network <name>                  SealLink network (alias: --seallink-network)
  --genesis <hex>                   SealLink genesis hash (alias: --seallink-genesis)
  --bootstrap-superadmin <s>        Bootstrap superadmin (repeatable)
  --superadmin-ttl <duration>       Superadmin session TTL (default: 20m)
  --session-ttl <duration>          Standard session TTL (default: 8h)
  --allow-dev-path                  Allow symlink/git/temp binary path (development only)
  --dry-run                         Validate and render plist without modifying launchd
  --json                            Emit structured JSON result
";

const SERVICE_UNINSTALL_HELP: &str = "\
Usage:
  curator-lease service uninstall [--plist <path>] [--json]

Stop and remove the macOS LaunchAgent plist.

Flags:
  --plist <path>          LaunchAgent plist path
  --json                  Emit structured JSON result
";

const HISTORY_HELP: &str = "\
Usage:
  curator-lease history [--limit <1..100>] [--before-sequence <seq>] --json

Flags:
  --limit <int>              Maximum audit rows to return (default: 20, max: 100)
  --before-sequence <int>    Pagination cursor (sequence > 0)
  --json                     Emit canonical JSON response envelope (required)
";

const EVICTION_HELP: &str = "\
Usage:
  curator-lease eviction list [--lease-id <lease-id>] [--limit <1..100>] --json

Flags:
  --lease-id <lease-id>      Filter deliveries by lease ID
  --limit <int>              Maximum delivery rows to return (default: 20, max: 100)
  --json                     Emit canonical JSON response envelope (required)
";

const RBAC_HELP: &str = "\
Usage:
  curator-lease rbac <subcommand> [flags]

Subcommands:
  list          List RBAC grants (--subject, --scope, --json)
  grant         Grant a role (--subject, --role, --scope, [--requester-id], --json)
  revoke        Revoke a role (--subject, --role, --scope, [--requester-id], --json)

Run 'curator-lease rbac <subcommand> --help' for flags.
";

const RBAC_LIST_HELP: &str = "\
Usage:
  curator-lease rbac list [--subject <pattern>] [--scope <scope>] --json

Flags:
  --subject <pattern>     Filter by subject pattern
  --scope <scope>         Filter by scope (*, tag:<tag>, or prefix:<prefix>)
  --json                  Emit canonical JSON response envelope (required)
";

const RBAC_MUTATE_HELP: &str = "\
Usage:
  curator-lease rbac <grant|revoke> --subject <pattern> --role <admin|consumer|watcher> --scope <scope> [--requester-id <id>] --json

Flags:
  --subject <pattern>                 Subject or role:<profile> pattern (required)
  --role <admin|consumer|watcher>     RBAC role (required)
  --scope <scope>                     Scope (*, tag:<tag>, or prefix:<prefix>) (required)
  --requester-id <id>                 Caller identifier (required without bearer token)
  --json                              Emit canonical JSON response envelope (required)
";

const AUTH_HELP: &str = "\
Usage:
  curator-lease auth <subcommand> [flags]

Subcommands:
  login-sso       Authenticate via SealLink SSO (--name, --service-id, --invite, --url, --session-file, --json)
  status          Show active SSO session status (--url, --session-file, --json)
  logout          Revoke active SSO session (--url, --session-file, --json)
  redeem-invite   Redeem an invite token (--token | --token-stdin, --url, --session-file, --json)
";

const SSO_HELP: &str = "\
Usage:
  curator-lease sso <subcommand> [flags]

Subcommands:
  status          Show SSO service status
  list            List SSO identities (aliases: identities, guests; --role)
  approve         Approve an identity (--name, --sub, --role, --scope, --project, --level, --dims)
  revoke          Revoke an identity (--name, --sub, --scope, --project)
  invite          Mint, list, or revoke invites (sso invite [mint|list|revoke] ...)
  login           Alias for 'auth login-sso'

Run 'curator-lease sso invite <mint|list|revoke> --help' for invite flags.
";

const SSO_INVITE_HELP: &str = "\
Usage:
  curator-lease sso invite [mint] [flags]
  curator-lease sso invite list [--scope <scope>] [--project <id>] [--json]
  curator-lease sso invite revoke --jti <jti> [--json]

Flags for 'sso invite [mint]':
  --scope <scope>         Target scope
  --project <id>          Project identifier
  --level <level>         Capability level
  --role-preset <name>    Role preset name
  --role <role>           SSO role
  --target <target>       Target identity/subject
  --ttl <duration>        Invite TTL
  --dims <dims>           Allowed dimensions
  --token <invite-token>  Explicit invite_token value in request body (separate from auth bearer/session)
  --url <url>             Daemon HTTP(S) base URL
  --session-file <path>   Cached SSO session file path
  --json                  Emit structured JSON result
";

const SSO_INVITE_LIST_HELP: &str = "\
Usage:
  curator-lease sso invite list [--scope <scope>] [--project <id>] [--url <url>] [--session-file <path>] [--json]
";

const SSO_INVITE_REVOKE_HELP: &str = "\
Usage:
  curator-lease sso invite revoke --jti <jti> [--url <url>] [--session-file <path>] [--json]

Flags:
  --jti <jti>             Invite token ID to revoke (required)
  --url <url>             Daemon HTTP(S) base URL
  --session-file <path>   Cached SSO session file path
  --json                  Emit structured JSON result
";

const TOKEN_HELP: &str = "\
Usage:
  curator-lease token <subcommand> [flags]

Subcommands:
  keygen        Generate an Ed25519 keypair (--priv-out, --pub-out, --json)
  issue         Issue a local auth-stub token (--sub, --kind, --hmac-secret-file | --ed25519-key, --ttl, --json)
  verify        Verify a local auth-stub token (--token, --hmac-secret-file | --ed25519-pub, --issuer, --json)
";

const SERVE_HELP: &str = "\
Usage:
  curator-lease serve [flags]

Run the curator-lease daemon (Unix socket + optional HTTP/TLS server).

Common flags:
  --state-dir <dir>                  State directory (default: ~/.curator/lease)
  --socket <path>                    Unix socket path (default: <state-dir>/service.sock)
  --listen <addr>                    HTTP listen address (e.g. 127.0.0.1:9110)
  --tls-cert <path>                  TLS certificate PEM
  --tls-key <path>                   TLS private key PEM
  --tls-client-ca <path>             Optional mTLS client CA PEM
  --rbac-enforce                     Require authenticated tokens on Unix socket too
  --auth-provider <mode>             Authentication provider (seallink|stub|dual)
  --seallink-service-id <id>         SealLink SSO service ID
  --seallink-registry <url>          SealLink registry base URL
  --seallink-bootstrap-superadmin <s> Bootstrap SealLink superadmin (repeatable)
  --bootstrap-admin <s>              Bootstrap local RBAC admin (repeatable)
  --sanctuary-bin <path|name>        Explicit session-host binary (default lookup: curator-host > curator-sanctuary > haligward-sanctuary > archon-sanctuary)
  --callback <name=/abs/path>        Allowlisted eviction callback (repeatable)
";

const LAUNCH_AGENT_HELP: &str = "\
Usage:
  curator-lease launch-agent

Render the default macOS LaunchAgent plist XML to stdout.
";

pub fn lookup_topic(topic: &[String]) -> Option<&'static str> {
    let words: Vec<&str> = topic.iter().map(String::as_str).collect();
    match words.as_slice() {
        [] => Some(TOP_HELP),
        ["pool"] => Some(POOL_HELP),
        ["pool", "list"] => Some(POOL_LIST_HELP),
        ["pool", "configure"] => Some(POOL_CONFIGURE_HELP),
        ["resource"] => Some(RESOURCE_HELP),
        ["resource", "list"] => Some(RESOURCE_LIST_HELP),
        ["resource", "add"] => Some(RESOURCE_ADD_HELP),
        ["resource", "enable" | "disable"] => Some(RESOURCE_TOGGLE_HELP),
        ["resource", "recover"] => Some(RESOURCE_RECOVER_HELP),
        ["lease"] => Some(LEASE_HELP),
        ["lease", "request"] => Some(LEASE_REQUEST_HELP),
        ["lease", "wait" | "cancel"] => Some(LEASE_WAIT_CANCEL_HELP),
        ["lease", "release"] => Some(LEASE_RELEASE_HELP),
        ["lease", "renew"] => Some(LEASE_RENEW_HELP),
        ["lease", "evict"] => Some(LEASE_EVICT_HELP),
        ["lease", "status"] => Some(LEASE_STATUS_HELP),
        ["queue"] | ["queue", "status"] => Some(QUEUE_HELP),
        ["service"] => Some(SERVICE_HELP),
        ["service", "status"] => Some(SERVICE_STATUS_HELP),
        ["service", "install"] => Some(SERVICE_INSTALL_HELP),
        ["service", "uninstall"] => Some(SERVICE_UNINSTALL_HELP),
        ["history"] => Some(HISTORY_HELP),
        ["eviction"] | ["eviction", "list"] => Some(EVICTION_HELP),
        ["rbac"] => Some(RBAC_HELP),
        ["rbac", "list"] => Some(RBAC_LIST_HELP),
        ["rbac", "grant" | "revoke"] => Some(RBAC_MUTATE_HELP),
        ["auth"]
        | [
            "auth",
            "login-sso" | "sso-login" | "status" | "logout" | "redeem-invite",
        ] => Some(AUTH_HELP),
        ["sso"]
        | [
            "sso",
            "status" | "list" | "identities" | "guests" | "approve" | "revoke" | "login",
        ] => Some(SSO_HELP),
        ["sso", "invite"] | ["sso", "invite", "mint"] => Some(SSO_INVITE_HELP),
        ["sso", "invite", "list"] => Some(SSO_INVITE_LIST_HELP),
        ["sso", "invite", "revoke"] => Some(SSO_INVITE_REVOKE_HELP),
        ["token"] | ["token", "keygen" | "issue" | "verify"] => Some(TOKEN_HELP),
        ["serve"] => Some(SERVE_HELP),
        ["launch-agent"] => Some(LAUNCH_AGENT_HELP),
        _ => None,
    }
}

pub fn is_explicit_help(args: &[String]) -> bool {
    let Some(first) = args.first().map(String::as_str) else {
        return false;
    };
    if args.len() == 1 && matches!(first, "--help" | "-h") {
        return true;
    }
    if first == "help" {
        return (args.len() == 2 && matches!(args[1].as_str(), "--help" | "-h"))
            || lookup_topic(&args[1..]).is_some();
    }
    args.last()
        .is_some_and(|last| matches!(last.as_str(), "--help" | "-h"))
        && lookup_topic(&args[..args.len() - 1]).is_some()
}

fn write_help(stdout: &mut dyn Write, text: &str) -> i32 {
    if stdout.write_all(text.as_bytes()).is_ok() {
        0
    } else {
        69
    }
}

/// Renders the CLI version string for exact `--version` / `-V` invocations.
pub fn try_render_version(args: &[String], stdout: &mut dyn Write) -> Option<i32> {
    if args.len() == 1 && matches!(args[0].as_str(), "--version" | "-V") {
        return Some(write_help(stdout, VERSION_TEXT));
    }
    None
}

/// Renders help when invoked with no arguments or an explicit help form (`--help`, `-h`, `help [topic]`, `<cmd> --help`).
pub fn try_render(args: &[String], stdout: &mut dyn Write) -> Option<i32> {
    if args.is_empty() {
        return Some(write_help(stdout, TOP_HELP));
    }
    try_render_explicit(args, stdout)
}

/// Renders help ONLY on explicit help forms (does not treat empty args as help).
pub fn try_render_explicit(args: &[String], stdout: &mut dyn Write) -> Option<i32> {
    let first = args.first().map(String::as_str)?;
    if args.len() == 1 && matches!(first, "--help" | "-h") {
        return Some(write_help(stdout, TOP_HELP));
    }
    if first == "help" {
        if args.len() == 2 && matches!(args[1].as_str(), "--help" | "-h") {
            return Some(write_help(stdout, TOP_HELP));
        }
        return lookup_topic(&args[1..]).map(|text| write_help(stdout, text));
    }
    if args
        .last()
        .is_some_and(|last| matches!(last.as_str(), "--help" | "-h"))
    {
        return lookup_topic(&args[..args.len() - 1]).map(|text| write_help(stdout, text));
    }
    None
}
