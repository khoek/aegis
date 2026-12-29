unset ID ID_LIKE
. /etc/os-release
aegis_linux_family() (
    set -f
    for candidate in "${ID:-}" ${ID_LIKE:-}; do
        case "$candidate" in
            arch|ubuntu) printf '%s\n' "$candidate"; return 0 ;;
        esac
    done
    echo "Unsupported Linux distribution ${ID:-unknown} (ID_LIKE=${ID_LIKE:-unset})" >&2
    return 1
)
aegis_distro="$(aegis_linux_family)" || exit 1
