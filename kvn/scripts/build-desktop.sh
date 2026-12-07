#!/usr/bin/env bash
# Builds the desktop daemon for this system: kvn/output/shoesd-<system>-<architecture>.tar.gz.
# "test" tests it instead. As that starts a session, it needs sudo or, on Windows, an administrator
# and WINTUN_DLL, the path of wintun.dll.
#
# Needs protoc and, on Windows, NASM or (ARM64) clang-cl. KVN_VERSION is the version of a release.
source "$(dirname "$0")/common.sh"

# Not small, as elsewhere, but fast.
unset CARGO_PROFILE_RELEASE_OPT_LEVEL

command -v protoc >/dev/null || fail "protoc is not installed"
[ -n "${KVN_VERSION:-}" ] || unset KVN_VERSION

case $(uname -s) in
    Darwin) system=macos executable=shoesd ;;
    Linux) system=linux executable=shoesd ;;
    MINGW* | MSYS*) system=windows executable=shoesd.exe ;;
    *) fail "there is no daemon for $(uname -s)" ;;
esac

case ${1:-} in
    '')
        arch=$(rustc -vV | sed -n 's/^host: \([^-]*\).*/\1/p')
        archive=shoesd-$system-${arch/aarch64/arm64}.tar.gz
        cargo build --locked --release -p shoesd
        mkdir -p "$output"
        (cd "${CARGO_TARGET_DIR:-target}/release" && tar -czf "$output/$archive" "$executable")
        version=$("${CARGO_TARGET_DIR:-target}/release/$executable" --version)
        [ "$version" = "shoesd ${KVN_VERSION:-0.0.0}" ] || fail "it says that it is $version"
        echo "$output/$archive"
        ;;
    test)
        cargo test --locked -p shoesd
        session=$(cargo test --locked -p shoesd --test session --no-run --color never 2>&1 |
            sed -n 's/^ *Executable tests.session\.rs (\(.*\))$/\1/p' | tr '\\' /)
        [ -x "$session" ] || fail "where is the test? $session"
        if [ "$system" = windows ]; then
            cp "$WINTUN_DLL" "$(dirname "$session")/wintun.dll"
            "$session" --ignored --nocapture
        else
            sudo "$session" --ignored --nocapture
        fi
        ;;
    *) fail "unknown argument: $1" ;;
esac
