#!/usr/bin/env bash
# Rebases kvn and panel, as they are on origin, on upstream's master: see README.md.
#
#   fork/rebase.sh [SHARED]   starts, or goes on once a conflict is resolved; SHARED is a branch to
#                             take the shared commits from, instead of those that are there
#   fork/rebase.sh push       pushes both
#   fork/rebase.sh abort      forgets it all
#
# All happens in a worktree of its own. Until the push, no branch but rebase/* changes.
set -euo pipefail

branches=(kvn panel)

fail() {
    echo "error: $*" >&2
    exit 1
}

in_worktree() {
    git -C "$worktree" -c rerere.enabled=true -c rerere.autoUpdate=true "$@"
}

is_rebasing() {
    [ -d "$(in_worktree rev-parse --path-format=absolute --git-path rebase-merge)" ]
}

is_done() { # BRANCH ONTO
    git merge-base --is-ancestor "$2" "$1"
}

start() {
    clean_up
    git fetch --quiet upstream master
    git fetch --quiet origin "${branches[@]}"
    for branch in "${branches[@]}"; do
        if git show-ref --quiet --verify "refs/heads/$branch"; then
            git merge-base --is-ancestor "refs/heads/$branch" "origin/$branch" ||
                fail "the local $branch has commits that origin does not have: push it, or reset it"
        fi
    done
    local shared
    shared=$(git merge-base "origin/${branches[0]}" "origin/${branches[1]}")
    git branch --quiet --no-track rebase/shared "${1:-$shared}"
    # Where all was before.
    git update-ref refs/fork/upstream upstream/master
    git update-ref refs/fork/shared "$shared"
    for branch in "${branches[@]}"; do
        git branch --quiet --no-track "rebase/$branch" "origin/$branch"
        git update-ref "refs/fork/$branch" "origin/$branch"
    done
    git worktree add --quiet --detach "$worktree" refs/fork/upstream
}

rebase() { # BRANCH ONTO FROM
    is_done "$1" "$2" && return
    echo "== $1"
    in_worktree rebase --no-update-refs --onto "$2" "$3" "$1" && return
    # Without a conflict, it was one that was resolved before, or the commit could not be signed.
    for _ in 1 2 3 4 5; do
        is_rebasing || break
        [ -z "$(in_worktree ls-files --unmerged)" ] || break
        sleep 2
        GIT_EDITOR=true in_worktree rebase --continue && return
    done
    fail "resolve this in $worktree, with git rebase --continue or --skip there, then run this again"
}

go_on() {
    if is_rebasing; then
        fail "there is still a rebase in $worktree: git rebase --continue there, then run this again"
    fi
    rebase rebase/shared refs/fork/upstream refs/fork/upstream
    for branch in "${branches[@]}"; do
        rebase "rebase/$branch" rebase/shared refs/fork/shared
    done
    local changed=
    for branch in "${branches[@]}"; do
        [ "$(git rev-parse "rebase/$branch")" = "$(git rev-parse "refs/fork/$branch")" ] ||
            changed="$changed $branch"
    done
    if [ -z "$changed" ]; then
        clean_up
        echo "There is nothing to do."
        return
    fi
    echo "Rebased:$changed. They are rebase/* in $worktree; to push them: fork/rebase.sh push"
}

push() {
    [ -d "$worktree" ] || fail "there is nothing to push"
    if is_rebasing || ! is_done rebase/shared refs/fork/upstream; then
        fail "it is not finished"
    fi
    local args=()
    for branch in "${branches[@]}"; do
        is_done "rebase/$branch" rebase/shared || fail "it is not finished"
        args+=("--force-with-lease=$branch:$(git rev-parse "refs/fork/$branch")")
    done
    for branch in "${branches[@]}"; do
        args+=("refs/heads/rebase/$branch:refs/heads/$branch")
    done
    git push --atomic origin "${args[@]}"
    for branch in "${branches[@]}"; do
        git show-ref --quiet --verify "refs/heads/$branch" || continue
        local path
        path=$(git worktree list --porcelain | awk -v wanted="branch refs/heads/$branch" \
            '/^worktree / { path = substr($0, 10) } $0 == wanted { print path }')
        if [ -n "$path" ]; then
            git -C "$path" reset --quiet --keep "origin/$branch"
        else
            git branch --quiet --force "$branch" "origin/$branch"
        fi || echo "The local $branch is still the old one: git reset --keep origin/$branch"
    done
    clean_up
}

clean_up() {
    if grep -qxF "worktree $worktree" <<<"$(git worktree list --porcelain)"; then
        git worktree remove --force "$worktree"
    fi
    git for-each-ref --format='delete %(refname)' refs/fork refs/heads/rebase/shared \
        "${branches[@]/#/refs/heads/rebase/}" | git update-ref --stdin
}

main() {
    cd "$(git -C "$(dirname "$0")" rev-parse --show-toplevel)"
    worktree=$(dirname "$(git rev-parse --path-format=absolute --git-common-dir)")-rebase
    case ${1:-} in
        push) push ;;
        abort) clean_up ;;
        -*) fail "unknown option: $1" ;;
        *)
            [ -d "$worktree" ] || start "$@"
            go_on
            ;;
    esac
}

# Read as a whole first, as this file may change on the way.
main "$@"
exit
