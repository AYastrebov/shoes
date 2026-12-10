# The kvn branch

Upstream [shoes](https://github.com/cfal/shoes), plus what the KVN app needs: more protocols, an
Android and an iOS library, and a daemon for macOS, Linux and Windows.

It is a stack of commits on upstream's `master`, which is kept by rebasing, never by merging:

| Commits | What | From |
| --- | --- | --- |
| `kvn: ...` | `src/kvn`, `kvn`, `Package.swift`, `.github/workflows/kvn.yml`, and the hooks below | only here |
| `Add Xray's XHTTP client request layout settings` | `src/xhttp`, `src/config/types/xhttp.rs` | `feat/xhttp-request-layout`, [cfal/shoes#305](https://github.com/cfal/shoes/pull/305) |
| `Add SSTP and OpenConnect clients` | `src/vpn` | `feat/sstp-openconnect` |
| the rest | AmneziaWG and Phobos, mostly in `src/wireguard` | `feat/amnezia-phobos`, [cfal/shoes#275](https://github.com/cfal/shoes/pull/275) |

`git log --oneline upstream/master..kvn` shows them. Keep each kind together and in this order.
Fix a protocol on its own branch first, then bring it here, so that what we offer upstream stays what
we ship.

## Rebasing

`fork/rebase.sh` does it, together with the `panel` branch: see `fork/README.md`.

Upstream's files contain only these lines of the KVN layer. If one is lost in a conflict, put it back
in the place described:

| File | Hook | Place |
| --- | --- | --- |
| `Cargo.toml` | `kvn/shoesd` | the workspace's `members`; take upstream's `Cargo.lock` in a conflict, and any `cargo` command adds what is missing |
| `src/lib.rs` | `pub mod kvn;` | with the modules |
| `src/ffi/mod.rs` | `pub(crate)` on `mod common` | `src/kvn/session.rs` starts and stops upstream's service |
| `src/ffi/common.rs` | `kvn::RotatingFile::open()` | `setup_log_file`; without it the log file grows without limit |
| `src/logging/file.rs` | `impl Write` instead of `File` | `FileLogWriter::from_file`, which takes that file |
| `src/tun/mod.rs` | `hooks::tun_ready()` | when the TUN server is up; without it every start times out |
| `src/tun/tcp_stack_direct.rs` | `hooks::uploaded()`, `hooks::downloaded()` | where a packet is read from and written to the TUN device |
| `src/client_proxy_selector.rs` | `mod kvn` | with the imports; `src/kvn/refusal.rs` reads its private fields |
| `src/tun/tun_server.rs`, `src/tun/mod.rs` | `rules` | in `TunServerConfig`, and set where the TCP stack gets its copy of that |
| `src/tun/tcp_stack_direct.rs` | `rules.refuses()` | where a SYN gets a socket; without it an app sees a blocked connection open and then close, and does not try another address |
| `src/config/validate.rs`, `src/tcp/tcp_client_handler_factory.rs`, `src/vless/vless_client_handler.rs` | `kvn::parse_user_id` | instead of `parse_uuid`, for a VLESS client; without it only version 4 UUIDs connect |
| `src/rustls_config_util.rs` | `kvn::ChainVerifier`, `kvn::verify_server_cert` | where a client verifies a certificate, without and with fingerprints; without them a Keenetic's OpenConnect server is refused |
| `src/wireguard/mod.rs` | `hooks::network_changes()` | the loop of an endpoint that has no `peer_client_chain` |

TUN, WireGuard and the VPNs run on Windows too, which upstream does not have:

| File | Hook | Place |
| --- | --- | --- |
| `src/tun/{mod,retained,tcp_stack_direct}.rs`, `src/ip_stack/wake.rs`, `src/wireguard/io.rs` | `crate::kvn::os` | instead of `std::os`, and for `libc`, where the code is not for one system only |
| `src/tun/tcp_stack_direct.rs` | `cfg(unix)` | `set_nonblocking` and its caller |
| `src/lib.rs`, `src/ffi/common.rs`, `src/config`, `src/wireguard/mod.rs` | `any(unix, windows)` | instead of `unix`, where that kept TUN or WireGuard from Windows |
| `Cargo.toml` | dependencies | those for Unix are for Windows too, which also needs `windows-sys` and `wintun-bindings` |

CI finds what a rebase missed of these.

`src/vpn/tunnel.rs` also uses `hooks::network_changes()`, but is ours.

### When SSTP or OpenConnect changed

With `LAST` being the commit `Add SSTP and OpenConnect clients`:

    git checkout --detach LAST~
    git cherry-pick $(git merge-base upstream/master origin/feat/sstp-openconnect)..origin/feat/sstp-openconnect
    git rebase --no-update-refs --onto HEAD LAST kvn
    git push --force-with-lease origin kvn

`fork/README.md` has the same for AmneziaWG and Phobos. Both add dependencies in the same place in
`Cargo.toml`. Keep both.

## Building

    kvn/scripts/check.sh           # format and tests
    kvn/scripts/build-android.sh   # kvn/output/shoes-release.aar
    kvn/scripts/build-apple.sh     # kvn/output/apple/Shoes.xcframework and .zip
    kvn/scripts/build-apple.sh test
    kvn/scripts/build-desktop.sh   # kvn/output/shoesd-<system>-<architecture>.tar.gz
    kvn/scripts/build-desktop.sh test

Each script says at its top what it needs. CI runs all of them for this branch.

## Releasing

    git tag kvn-0.10.0
    git push origin kvn-0.10.0

CI then publishes the release `v0.10.0` with everything. Its numbers continue those of the
`mobile` branch, as KVN pins them; they are not upstream's, and `getVersion` returns upstream's.

- Android: the release's `shoes-release.aar`.
- iOS: this repository as a Swift package, at that version. The extension uses the product
  `ShoesTunnel` and subclasses `ShoesPacketTunnelProvider`; the app uses `ShoesTunnelHost`.
- Desktop: the release's `shoesd-*.tar.gz`, each with the daemon. On Windows, `wintun.dll` must be
  beside it.

## The interface

`kvn/android/.../ShoesNative.kt`, `kvn/swift` and the comments in `src/kvn/ios.rs` describe it. It
adds to upstream's, which remains as it is:

- A start waits until the tunnel is up, or says why it is not.
- A session that ends by itself is reported.
- A session has an ID, so that a late stop cannot stop the next one.
- The app can read the traffic, set the log level and report a network change.
- The log file is rotated: at 4 MiB it becomes `<path>.1`.

`kvn/shoesd` is the daemon. It runs as root, and the app controls it through a socket, with the
protocol in `kvn/shoesd/proto`. It creates the TUN device, and sets and restores the routes and the
DNS servers. `src/kvn/desktop.rs` is all that it uses of shoes, and refuses a configuration that has
a listener or writes to files.

Its log, `/var/log/shoesd/shoesd.log` on macOS and `shoesd.log` in the service's log folder on
Windows, is rotated in the same way. On Linux it goes to the journal.

Configurations are upstream's, so those for the `mobile` branch need these changes:

| | `mobile` | here |
| --- | --- | --- |
| WireGuard | `peer_public_key` | `public_key` |
| | `preshared_key` | `pre_shared_key` |
| | `local_addresses` | `addresses` |
| AmneziaWG | `type: amneziawg` with `awg: {...}` | `type: wireguard` with `amnezia: {...}` |
| Hysteria2 | `port_hopping` | `hopping` |
| mieru | `type: mieru` | not available |

`src/kvn/config_tests.rs` has an example of every protocol that KVN uses.
