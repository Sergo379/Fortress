#!/bin/sh
set -eu

case "$(uname -s)" in
    Linux) ;;
    *) printf '%s\n' 'This check requires a native Linux host.' >&2; exit 2 ;;
esac

repo=$(CDPATH='' cd -- "$(dirname -- "$0")/.." && pwd)
cd "$repo"
cargo fmt --all -- --check
cargo check --workspace --locked
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo test --workspace --locked
cargo build --workspace --locked
cargo build --workspace --release --locked

if command -v systemd-analyze >/dev/null 2>&1; then
    printf '%s\n' 'Verify the unit after provisioning the service account and its EXE:'
    printf '%s\n' '  systemd-analyze verify /etc/systemd/system/fortress.service'
fi
