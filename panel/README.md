# The panel branch

Upstream [shoes](https://github.com/cfal/shoes) for shoes-panel, with what upstream has not merged
yet. It is a stack of commits on upstream's `master`, which is kept by rebasing:

| Commits | What | From |
| --- | --- | --- |
| `panel: ...` | this file and `.github/workflows/panel.yml` | only here |
| `Let the Clash controller change the log level` | `PATCH /configs` | `feat/log-level` |
| `Start with certificate files that are out of date` | an expired certificate stops only its own listeners | `fix/expired-certificate-files` |
| `Let the Clash controller end what one target ...` | `DELETE /inbounds/NAME/scopes/SCOPE/connections` | `feat/close-scope-connections` |
| `Let the Clash controller end everything ...` | `DELETE /inbounds/NAME/connections` | `feat/close-inbound-connections` |
| `Report per-peer WireGuard traffic ...` | `shoesPeerTotals` in `/connections` | `feat/wireguard-peer-totals` |
| `Keep WireGuard servers running ...` | reloads that leave WireGuard clients connected | `feat/wireguard-reload` |
| `Report per-scope traffic totals ...` | `shoesScopeTotals` in `/connections` | `feat/scope-totals`, [cfal/shoes#294](https://github.com/cfal/shoes/pull/294) |
| the rest | AmneziaWG and Phobos | `feat/amnezia-phobos`, [cfal/shoes#275](https://github.com/cfal/shoes/pull/275) |

The `kvn` branch, for the KVN app, is another such stack. They share only AmneziaWG and Phobos.

## Rebasing

`fork/rebase.sh` does it, together with the `kvn` branch: see `fork/README.md`.

## Releasing

With upstream's version, as in `Cargo.toml`, and a number of our own:

    git tag panel-0.3.8-5
    git push origin panel-0.3.8-5

CI publishes the release of that name, with the archives for x86_64 and ARM64 Linux (musl) that
upstream's releases have too. The notes contain their checksums for shoes-panel's
`deploy/shoes-pins.env`. `shoes -V` tells such a build from upstream's: `shoes 0.3.8+g<commit>`.
