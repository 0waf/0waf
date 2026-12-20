#!/usr/bin/env bash
set -euo pipefail
umask 027

script_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd -P)"

usage() {
    cat <<'EOF'
Usage: waf-restore.sh --backup-dir DIR --target DIR [--allow-overwrite]

Verify and restore a backup created by waf-backup.sh into TARGET.

TARGET is a directory laid out relative to /:
  TARGET/etc/waf/waf.yaml
  TARGET/etc/waf/packs/...              (when present in the backup)
  TARGET/etc/waf/certs/...              (when present in the backup)
  TARGET/etc/waf/geoip/...              (when present in the backup)
  TARGET/etc/waf/nginx/active.conf      (when present in the backup)
  TARGET/etc/waf/nginx/history/...      (when present in the backup)
  TARGET/etc/waf/nginx/sites/<site>.conf (when present in the backup)
  TARGET/var/lib/waf/control.db
  TARGET/var/lib/waf/events.db          (when present in the backup)
  TARGET/var/lib/waf/artifacts/...      (when present in the backup)

Required:
  --backup-dir DIR     Backup directory containing manifest.json
  --target DIR         Destination root directory (never defaults to /)

Options:
  --allow-overwrite    Explicitly allow replacing existing files in TARGET,
                       including live SQLite databases. Required to restore
                       into / or over an existing wafd layout. Stop wafd
                       services first.
  -h, --help           Show this help

Safety:
  - The manifest schema and all relative paths are validated first; absolute,
    "..", and symlink paths are refused. /etc/waf install entries may only
    target packs/, certs/, geoip/, or nginx/ (active.conf, history/, and
    flat sites/<site-id>.conf); nginx/staging and other /etc/waf files are
    refused.
  - Every file's size and SHA-256 are checked, and each SQLite backup is opened
    read-only for PRAGMA integrity_check and row-count verification, before
    anything is written to TARGET.
  - Existing files (including live databases) are never overwritten without
    --allow-overwrite. Symlinks in the target path are refused.
  - New targets are assembled in a sibling temporary tree and atomically
    renamed into place; existing-target files are staged in their destination
    directory and atomically renamed. Temporary state is cleaned with traps.
  - File modes (for example 0600 private keys and 0640 packs/configs) are
    restored from the manifest; new parent directories are created 0750.
  - Restored SQLite databases are integrity-checked again and table row counts
    are reported. File contents and secrets are never printed.
EOF
}

die() {
    printf 'waf-restore: error: %s\n' "$*" >&2
    exit 1
}

# shellcheck source=scripts/lib/shell-options.sh
. "$script_dir/lib/shell-options.sh"

usage_error() {
    waf_usage_error waf-restore "$@"
}

backup_dir=""
target_dir=""
allow_overwrite=0

while [ "$#" -gt 0 ]; do
    case "$1" in
        -h|--help)
            usage
            exit 0
            ;;
        --)
            shift
            break
            ;;
        --allow-overwrite)
            allow_overwrite=1
            shift
            continue
            ;;
    esac
    opt_rc=0
    waf_parse_long_option "$1" "${2-}" "$#" backup-dir target \
        || opt_rc=$?
    case "$opt_rc" in
        0)
            case "$WAF_OPT_NAME" in
                backup-dir) backup_dir="$WAF_OPT_VALUE" ;;
                target) target_dir="$WAF_OPT_VALUE" ;;
            esac
            shift "$WAF_OPT_SHIFT"
            ;;
        2)
            usage_error "missing value for --$WAF_OPT_NAME"
            ;;
        *)
            case "$1" in
                -*) usage_error "unknown option: $1 (try --help)" ;;
                *) usage_error "unexpected argument: $1 (try --help)" ;;
            esac
            ;;
    esac
done

if [ "$#" -gt 0 ]; then
    usage_error "unexpected argument: $1 (try --help)"
fi

[ -n "$backup_dir" ] || usage_error "--backup-dir is required"
[ -n "$target_dir" ] || usage_error "--target is required"
command -v python3 >/dev/null 2>&1 || die "python3 is required"

tmp_dir="$(mktemp -d "${TMPDIR:-/tmp}/waf-restore.XXXXXX")" \
    || die "could not create temporary directory"

cleanup() {
    set +e
    if [ -n "${tmp_dir:-}" ] && [ -d "$tmp_dir" ]; then
        rm -rf -- "$tmp_dir"
    fi
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

PYTHONPATH="$script_dir/lib${PYTHONPATH:+:$PYTHONPATH}" \
    TMPDIR="$tmp_dir" python3 "$script_dir/lib/waf_restore_ops.py" \
    "$backup_dir" "$target_dir" "$allow_overwrite"
