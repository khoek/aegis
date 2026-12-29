#!/bin/bash
# Disposable GitHub runner only. A deliberately invalid build layout stops the
# real launchd job before installation. The old executable must never run.
set -euo pipefail
[[ "$(uname -s)" = Darwin && "${RUNNER_ENVIRONMENT:-}" = github-hosted ]]
installed=/Library/PrivilegedHelperTools/aegis
build=/private/var/lib/capulus-build
jobs=/private/var/lib/capulus/jobs/aegis
stage=/private/var/root/aegis-recovery
for path in "$installed" "$build" "$jobs" "$stage" /etc/aegis; do
    sudo test ! -e "$path"
done
sudo mkdir -p /Library/PrivilegedHelperTools /etc/aegis /private/var/lib
sudo touch /etc/aegis/agent.toml
sudo mkdir -m 711 "$build"
sudo touch "$build/unexpected"
sudo /usr/bin/install -o root -g wheel -m 755 /usr/bin/false "$installed"
sudo /usr/bin/install -o root -g wheel -m 755 "$1" "$stage"
version=$("$1" --version | awk '{print $NF}')
if sudo "$stage" advanced redeploy --recover-worker --version "$version" --wait; then
    echo 'Unexpectedly accepted invalid build home' >&2
    exit 1
fi
sudo cmp /usr/bin/false "$installed"
sudo /bin/bash -eu -c '
    cd "$1"
    cat ./*.log
    grep -q "unexpected top-level entry" ./*.diagnostic
    grep -q "system_committed.*false" ./*.json
    grep -q "managed redeploy failed.*[.]log" ./*.json
' bash "$jobs"
