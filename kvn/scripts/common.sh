# Sourced by the build scripts.
set -euo pipefail

root=$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)
output=$root/kvn/output
cd "$root"

# Upstream's release profile, but small: an iOS extension may use 50 MB of memory.
export CARGO_PROFILE_RELEASE_OPT_LEVEL=s
export CARGO_PROFILE_RELEASE_CODEGEN_UNITS=1

fail() {
    echo "error: $*" >&2
    exit 1
}

need_targets() {
    local target
    for target in "$@"; do
        [ -d "$(rustc --print sysroot)/lib/rustlib/$target/lib" ] || rustup target add "$target"
    done
}
