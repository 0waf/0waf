#!/usr/bin/env bash
set -euo pipefail
umask 027

script_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd -P)"

usage() {
    cat <<'EOF'
Usage: waf-backup.sh --backup-dir DIR --config FILE --control-db FILE
                     [--events-db FILE] [--artifacts-dir DIR]
                     [--etc-waf-dir DIR]

Create a verified single-node WAF backup directory containing the config,
consistent SQLite database copies, optional artifacts and /etc/waf install
files, and a SHA-256 manifest.

Required:
  --backup-dir DIR     New or empty destination directory for the backup
  --config FILE        Shared wafd config file (usually /etc/waf/waf.yaml)
  --control-db FILE    Control SQLite database (usually /var/lib/waf/control.db)

Optional:
  --events-db FILE     Event SQLite database (usually /var/lib/waf/events.db)
  --artifacts-dir DIR  Content-addressed artifacts directory to copy recursively
  --etc-waf-dir DIR    WAF install root (usually /etc/waf) to back up packs/,
                       certs/, geoip/, and nginx/ (active.conf, history, and
                       per-site sites/; nginx/staging is excluded)
  -h, --help           Show this help

Output layout:
  <backup-dir>/manifest.json
  <backup-dir>/config/waf.yaml
  <backup-dir>/databases/control.db
  <backup-dir>/databases/events.db        (when --events-db is supplied)
  <backup-dir>/artifacts/...              (when --artifacts-dir is supplied)
  <backup-dir>/etc-waf/...                (when --etc-waf-dir is supplied)

SQLite databases are copied through Python's sqlite3 online backup API so
committed WAL state is included without stopping writers. All outputs are
verified before the temporary staging tree is atomically renamed into place.
Symlinks, path escapes, non-empty backup targets, and unsupported files are
refused. File contents and secrets are never printed.
EOF
}

die() {
    printf 'waf-backup: error: %s\n' "$*" >&2
    exit 1
}

# shellcheck source=scripts/lib/shell-options.sh
. "$script_dir/lib/shell-options.sh"

usage_error() {
    waf_usage_error waf-backup "$@"
}

backup_dir=""
config_file=""
control_db=""
events_db=""
artifacts_dir=""
etc_waf_dir=""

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
    esac
    opt_rc=0
    waf_parse_long_option "$1" "${2-}" "$#" \
        backup-dir config control-db events-db artifacts-dir etc-waf-dir \
        || opt_rc=$?
    case "$opt_rc" in
        0)
            case "$WAF_OPT_NAME" in
                backup-dir) backup_dir="$WAF_OPT_VALUE" ;;
                config) config_file="$WAF_OPT_VALUE" ;;
                control-db) control_db="$WAF_OPT_VALUE" ;;
                events-db) events_db="$WAF_OPT_VALUE" ;;
                artifacts-dir) artifacts_dir="$WAF_OPT_VALUE" ;;
                etc-waf-dir) etc_waf_dir="$WAF_OPT_VALUE" ;;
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
[ -n "$config_file" ] || usage_error "--config is required"
[ -n "$control_db" ] || usage_error "--control-db is required"
command -v python3 >/dev/null 2>&1 || die "python3 is required"

tmp_dir="$(mktemp -d "${TMPDIR:-/tmp}/waf-backup.XXXXXX")" \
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
    TMPDIR="$tmp_dir" python3 "$script_dir/lib/waf_backup_ops.py" \
    "$backup_dir" "$config_file" "$control_db" "$events_db" \
    "$artifacts_dir" "$etc_waf_dir"
