#!/bin/bash
# Exercise the exact published archive with launchd's file-creation mask.
set -euo pipefail
[[ "$(uname -s)" = Darwin && "${RUNNER_ENVIRONMENT:-}" = github-hosted ]]
umask 077
cd "$(mktemp -d)"
root="$(pwd -P)"
mkdir registry before after
sudo /bin/bash -c 'umask 077; /bin/ln -s "$1/registry" "$1/before"' bash "$root"
/bin/ln -s "$root/registry" "$root/after"
stat -f '%N user=%u mode=%Lp' before/registry after/registry
if CARGO_HOME="$root/before" cargo info aegis-tool@0.5.6 >before.log 2>&1; then
    echo 'Expected the builder to be unable to canonicalize the root-owned link' >&2
    exit 1
fi
cat before.log
grep -q 'Permission denied .*while canonicalizing .*aegis-tool-0.5.6' before.log
CARGO_HOME="$root/after" cargo info aegis-tool@0.5.6
test -f after/registry/src/*/aegis-tool-0.5.6/.cargo_vcs_info.json
