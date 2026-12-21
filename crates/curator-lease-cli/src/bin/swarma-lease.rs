#![forbid(unsafe_code)]
#![deny(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
fn main() {
    std::process::exit(curator_lease_cli::run_env());
}
