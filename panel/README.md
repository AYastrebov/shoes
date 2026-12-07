# The panel branch

Upstream [shoes](https://github.com/cfal/shoes) for shoes-panel, with what upstream has not merged
yet. It is a stack of commits on upstream's `master`, which is kept by rebasing:

| Commits | What | From |
| --- | --- | --- |
| `panel: ...` | this file and `.github/workflows/panel.yml` | only here |
| `Report per-scope traffic totals ...` | `shoesScopeTotals` in `/connections` | `feat/scope-totals`, [cfal/shoes#294](https://github.com/cfal/shoes/pull/294) |
| the rest | AmneziaWG and Phobos | `feat/amnezia-phobos`, [cfal/shoes#275](https://github.com/cfal/shoes/pull/275) |

The `kvn` branch, for the KVN app, is another such stack. They share only AmneziaWG and Phobos.

## Rebasing

    git fetch upstream
    git checkout panel
    git rebase --no-update-refs upstream/master
    git push --force-with-lease origin panel

Drop what upstream merged meanwhile. When one of the feature branches changed, take its commits
instead of those here. `DEPENDENCIES.md` says what to do when upstream updated gotatun.

## Releasing

With upstream's version, as in `Cargo.toml`, and a number of our own:

    git tag panel-0.3.8-1
    git push origin panel-0.3.8-1

CI publishes the release of that name, with the archives for x86_64 and ARM64 Linux (musl) that
upstream's releases have too. The notes contain their checksums for shoes-panel's
`deploy/shoes-pins.env`. `shoes -V` tells such a build from upstream's: `shoes 0.3.8+g<commit>`.
