# The branches of this fork

Both are upstream's `master` plus commits of ours, and are kept by rebasing, never by merging:

- `kvn`, for the KVN app: see `kvn/README.md` there.
- `panel`, for shoes-panel: see `panel/README.md` there.

They start with the same commits, AmneziaWG and Phobos. This folder is in both; change it in both.

## Rebasing

Both at once, from either branch, with all commits pushed:

    fork/rebase.sh
    fork/rebase.sh push

The first works in a folder beside this one, and changes neither branch. When it stops for a
conflict, go there, then:

- resolve it, `git add` the files and `git rebase --continue`; or,
- if upstream has merged what the commit does, `git rebase --skip`.

Run it again once that rebase is finished. A conflict in the commits that both share comes up once.
`fork/rebase.sh abort` gives up.

The second replaces both branches on GitHub, where CI then tests them.

`Cargo.lock` is often in a conflict: take upstream's (`git checkout --ours Cargo.lock`), and let
`cargo metadata --format-version 1 >/dev/null` add what is missing.

If upstream updated gotatun, the conflict is in `Cargo.toml`. AmneziaWG and Phobos need our fork of it:
rebase its `feat/amnezia-phobos` branch on upstream's, with what cfal/gotatun changed, then set `rev`
to the result.
`DEPENDENCIES.md` says more.

## Changing AmneziaWG or Phobos

On `feat/amnezia-phobos`, which is [cfal/shoes#275](https://github.com/cfal/shoes/pull/275). Then this
brings it to both, instead of what they have:

    fork/rebase.sh origin/feat/amnezia-phobos
    fork/rebase.sh push
