#!/bin/bash
# One-time recovery for Macs whose installed Capulus worker cannot build its own update.
set -euo pipefail

version=0.5.7
system=/Library/PrivilegedHelperTools/aegis
cli="$HOME/.cargo/bin/aegis"
jobs=/private/var/lib/capulus/jobs/aegis

diagnose() {
    local job
    job="$(sed -nE 's/.*aegis-redeploy-([0-9a-f]{32})\.plist.*/\1/p' "$trace" | tail -n 1)"
    if [[ "$job" =~ ^[0-9a-f]{32}$ ]]; then
        echo "Status and private diagnostics for this recovery job ($job)" >&2
        sudo "$worker" advanced redeploy-status "$job" --json || echo 'Agent status unavailable' >&2
        for file in "$jobs/$job.log" "$jobs/$job.diagnostic"; do
            if sudo test -f "$file"; then
                sudo tail -n 100 "$file" >&2
                printf '\n' >&2
            fi
        done
    fi
    echo "Recovery did not finish. The separate worker remains at $worker." >&2
}

main() {
    if [[ "$(uname -s)" != Darwin || "$EUID" = 0 || ! -x "$system" ]]; then
        echo 'Run as the normal login user on an enrolled Mac.' >&2
        return 1
    fi
    local before
    before="$("$system" --version)"
    echo "Installed agent binary: $before"
    case "$before" in
        "aegis $version"|"aegis 0.4."*|"aegis 0.5."[0-6]) ;;
        *) echo "Unexpected installed release. Refusing to replace $before." >&2; return 1 ;;
    esac
    xcode-select -p >/dev/null
    if [[ ! -x "$cli" || "$("$cli" --version)" != "aegis $version" ]]; then
        cargo install --locked --force --registry crates-io --root "$HOME/.cargo" --version "=$version" aegis-tool
    fi
    [[ "$("$cli" --version)" = "aegis $version" ]] || { echo 'CLI version check failed' >&2; return 1; }
    if [[ "$before" != "aegis $version" ]]; then
        trace="$(mktemp "${TMPDIR:-/tmp}/aegis-redeploy.XXXXXXXX")"
        trap 'rm -f "$trace"' EXIT
        stage="$(sudo /usr/bin/mktemp -d /private/var/root/aegis-recovery.XXXXXXXX)"
        worker="$stage/aegis"
        sudo /usr/bin/install -o root -g wheel -m 0755 "$cli" "$worker"
        if ! sudo "$worker" --progress plain --color never advanced redeploy \
                --recover-worker --version "$version" --wait 2>&1 | tee "$trace"; then
            diagnose
            return 1
        fi
        sudo /bin/rm "$worker"
        sudo /bin/rmdir "$stage"
    fi
    [[ "$("$system" --version)" = "aegis $version" ]] || { echo 'Agent version check failed' >&2; return 1; }
    echo "CLI and installed agent binary are both v$version."
    if [[ -n "${1:-}" ]]; then
        "$cli" ssh "$1" --command hostname
    fi
}

main "$@"
