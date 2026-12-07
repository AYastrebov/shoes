#!/usr/bin/env bash
# Checks what this branch adds to upstream. The build scripts check the rest.
source "$(dirname "$0")/common.sh"

cargo fmt --all --check
# The tests that need no server, network or root.
cargo test --locked --lib --features ffi -- kvn:: vpn:: wireguard::
