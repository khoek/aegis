#!/bin/bash
# Disposable GitHub runner only. A deliberately invalid build layout stops the
# real launchd job before installation. The old executable only reports a version.
set -euo pipefail
[[ "$(uname -s)" = Darwin && "${RUNNER_ENVIRONMENT:-}" = github-hosted ]]
installed=/Library/PrivilegedHelperTools/aegis
build=/private/var/lib/capulus-build
jobs=/private/var/lib/capulus/jobs/aegis
for path in "$installed" "$build" "$jobs" /etc/aegis; do
    sudo test ! -e "$path"
done
sudo mkdir -p /Library/PrivilegedHelperTools /etc/aegis /private/var/lib
sudo touch /etc/aegis/agent.toml
sudo mkdir -m 711 "$build"
sudo touch "$build/unexpected"
fixture="$(mktemp -d)"
mkdir -p "$fixture/.cargo/bin"
cp "$1" "$fixture/.cargo/bin/aegis"
cat > "$fixture/old" <<'OLD'
#!/bin/bash
[[ "$*" = "--version" ]] || exit 1
echo 'aegis 0.4.13'
OLD
sudo /usr/bin/install -o root -g wheel -m 755 "$fixture/old" "$installed"
if HOME="$fixture" /bin/bash -s -- < tools/migrations/recover-macos-0.5.7.sh 2>&1 | tee "$fixture/output"; then
    echo 'Unexpectedly accepted invalid build home' >&2
    exit 1
fi
sudo cmp "$fixture/old" "$installed"
grep -q 'Status and private diagnostics for this recovery job' "$fixture/output"
grep -q 'unexpected top-level entry' "$fixture/output"
sudo /bin/bash -eu -c '
    cd "$1"
    cat ./*.log
    grep -q "unexpected top-level entry" ./*.diagnostic
    grep -q "system_committed.*false" ./*.json
    grep -q "managed redeploy failed.*[.]log" ./*.json
' bash "$jobs"
