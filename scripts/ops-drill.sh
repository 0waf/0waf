#!/usr/bin/env bash
set -euo pipefail
umask 027

# Repeatable, non-destructive operational drills for wafd.
#
# Everything runs in a private temporary workspace with dynamically allocated
# loopback ports and temporary config/database/socket paths. The script never
# modifies /etc, /var/lib, /run, host services, or the repository.

usage() {
    cat <<'EOF'
Usage: ops-drill.sh [--only DRILL[,DRILL...]]... [--help]

Run repeatable, non-destructive operational drills using only a private temp
workspace, dynamically allocated loopback ports, and temporary config, DB,
and socket paths. Child processes are killed and temp directories are removed
on exit or failure. The script never modifies /etc, /var/lib, /run, host
services, or the repository.

Drills (default: all, in this order):
  upgrade-rollback
      Builds wafd from the current tree into temp, validates a strict minimal
      temp config, starts a temp fake deployer socket and wafd control on a
      dynamic loopback port, creates a listener and protected site via the
      two-step API, runs scripts/waf-backup.sh against the temp
      config/control DB/temp /etc/waf-like tree, stops control, stages a
      current-binary swap, restores the backup into the temp target with
      scripts/waf-restore.sh, and restarts control from the restored config/DB.
      Verifies /healthz returns 200 and the created site is still present.
      LIMITATION: this is a current-binary/backup-restore staging drill, not an
      old-schema binary compatibility test.

  deployer-down
      Starts wafd control with a temp config whose deployer Unix socket does
      not exist. Verifies /healthz returns 200 and /api/v1/system/status
      reports deployer transport=unix, status=unavailable, applying=false
      without crashing, then stops control cleanly.

  logd-disk-pressure
      Starts wafd logd with temp event DB/archive/socket, a controlled low
      disk watermark (disk_watermark_percent=1), and, when reliably supported,
      a subshell file-size limit (ulimit -f with SIGXFSZ ignored). Sends
      bounded events over the Unix datagram socket, verifies logd remains
      alive, the socket stays usable, shutdown stats record pressure/errors,
      and the event DB remains intact. If pressure cannot be simulated
      reliably, prints an explicit SKIP with the reason instead of a fake PASS.
      LIMITATION: this is a bounded local simulation (per-file size limit
      and/or disk watermark), not a real full-filesystem host drill.

Options:
  --only NAME   Run only the named drill. May be repeated or comma-separated.
  -h, --help    Show this help and exit 0.

Output and SKIP semantics:
  Each drill prints INFO lines plus exactly one outcome line:
    PASS: [drill] ...
    FAIL: [drill] ...   (non-zero exit)
    SKIP: [drill] ...   (intentionally not performed; states why)
  A SKIP is not a pass and is counted separately. The final summary line is:
    drills: N passed, M failed, K skipped
  The script exits non-zero if any drill fails; skipped drills alone do not
  cause a non-zero exit.

Additional limitations:
  - Temp-dir staging only; no host install or service state is touched.
  - logd disk-pressure coverage is not a real full-filesystem host drill.
  - Real NGINX reload-failure injection is not performed here; reload failure
    and rollback are covered by deployer unit/fake-runner tests and E2E
    elsewhere.
  - Requires bash, go, curl, and python3 depending on the selected drills;
    missing commands fail clearly before any drill runs.
EOF
}

die() {
    printf 'ops-drill: error: %s\n' "$*" >&2
    exit 2
}

err_msg() {
    printf 'ops-drill: error: %s\n' "$*" >&2
}

log_info() {
    printf 'INFO: [%s] %s\n' "$1" "$2"
}

log_pass() {
    printf 'PASS: [%s] %s\n' "$1" "$2"
}

log_skip() {
    printf 'SKIP: [%s] %s\n' "$1" "$2"
}

log_fail() {
    printf 'FAIL: [%s] %s\n' "$1" "$2" >&2
}

dump_file() {
    local label="$1"
    local path="$2"
    local lines="${3:-40}"

    if [ -n "$path" ] && [ -f "$path" ]; then
        printf -- '--- %s (%s) ---\n' "$label" "$path" >&2
        tail -n "$lines" "$path" >&2 || true
    fi
}

script_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd -P)"
repo_root="$(cd "$script_dir/.." && pwd -P)"

# shellcheck source=scripts/lib/shell-options.sh
. "$script_dir/lib/shell-options.sh"

drill_names=(upgrade-rollback deployer-down logd-disk-pressure)
declare -A drill_commands=(
    [upgrade-rollback]="go curl python3"
    [deployer-down]="go curl python3"
    [logd-disk-pressure]="go python3"
)
declare -A drill_functions=(
    [upgrade-rollback]="drill_upgrade_rollback"
    [deployer-down]="drill_deployer_down"
    [logd-disk-pressure]="drill_logd_disk_pressure"
)
all_drills=("${drill_names[@]}")
selected_drills=()
only_specs=()

while [ "$#" -gt 0 ]; do
    case "$1" in
        -h|--help)
            usage
            exit 0
            ;;
        --)
            shift
            if [ "$#" -gt 0 ]; then
                die "unexpected argument: $1 (try --help)"
            fi
            break
            ;;
    esac
    opt_rc=0
    waf_parse_long_option "$1" "${2-}" "$#" only || opt_rc=$?
    case "$opt_rc" in
        0)
            only_specs+=("$WAF_OPT_VALUE")
            shift "$WAF_OPT_SHIFT"
            ;;
        2)
            die "missing value for --only (try --help)"
            ;;
        *)
            case "$1" in
                -*) die "unknown option: $1 (try --help)" ;;
                *) die "unexpected argument: $1 (try --help)" ;;
            esac
            ;;
    esac
done

if [ "${#only_specs[@]}" -eq 0 ]; then
    selected_drills=("${all_drills[@]}")
else
    for spec in "${only_specs[@]}"; do
        [ -n "$spec" ] || die "empty drill name in --only (try --help)"
        IFS=',' read -r -a parts <<<"$spec"
        for part in "${parts[@]}"; do
            [ -n "$part" ] || die "empty drill name in --only (try --help)"
            valid=0
            for known in "${all_drills[@]}"; do
                if [ "$part" = "$known" ]; then
                    valid=1
                    break
                fi
            done
            if [ "$valid" -ne 1 ]; then
                die "unknown drill: $part (valid: ${all_drills[*]})"
            fi
            duplicate=0
            for existing in "${selected_drills[@]}"; do
                if [ "$existing" = "$part" ]; then
                    duplicate=1
                    break
                fi
            done
            if [ "$duplicate" -eq 0 ]; then
                selected_drills+=("$part")
            fi
        done
    done
fi

require_command() {
    local name="$1"
    if ! command -v "$name" >/dev/null 2>&1; then
        err_msg "required command not found: $name"
        exit 1
    fi
}

declare -A required_commands=()
for drill in "${selected_drills[@]}"; do
    for command_name in ${drill_commands[$drill]:-}; do
        required_commands["$command_name"]=1
    done
done
for command_name in go curl python3; do
    if [ "${required_commands[$command_name]:-0}" -eq 1 ]; then
        require_command "$command_name"
    fi
done

tmp_base="${TMPDIR:-/tmp}"
tmp_base="${tmp_base%/}"
if [ -z "$tmp_base" ]; then
    tmp_base="/"
fi
# sockaddr_un.sun_path is ~107 bytes on Linux. Keep the private workspace path
# short enough for temp Unix sockets even when TMPDIR is unusually long.
if [ "${#tmp_base}" -gt 24 ] && [ -d /tmp ] && [ -w /tmp ]; then
    tmp_base="/tmp"
fi
workspace="$(mktemp -d "$tmp_base/waf-ops-drill.XXXXXX")" \
    || { err_msg "could not create private temporary workspace"; exit 1; }
chmod 0700 "$workspace" || { err_msg "could not secure temporary workspace"; exit 1; }
mkdir -p "$workspace/tmp" || { err_msg "could not create temp directory"; exit 1; }
export TMPDIR="$workspace/tmp"

wafd_bin=""
fake_deployer_pid=""
child_pids=()

track_pid() {
    child_pids+=("$1")
}

untrack_pid() {
    local target="$1"
    local pid
    local keep=()

    if [ "${#child_pids[@]}" -gt 0 ]; then
        for pid in "${child_pids[@]}"; do
            if [ "$pid" != "$target" ]; then
                keep+=("$pid")
            fi
        done
    fi
    child_pids=("${keep[@]}")
}

# Stops a child process with SIGTERM, then SIGKILL after the wait limit.
# When label is non-empty and require_clean is 1, SIGKILL or a non-zero exit
# status is reported as an error and the function returns 1.
# shellcheck disable=SC2317  # invoked indirectly from cleanup trap
stop_pid() {
    local pid="$1"
    local label="${2:-}"
    local attempts="${3:-20}"
    local require_clean="${4:-0}"
    local i=0
    local status=0

    if [ -z "$pid" ]; then
        return 0
    fi
    if kill -0 "$pid" 2>/dev/null; then
        kill -TERM "$pid" 2>/dev/null || true
        while kill -0 "$pid" 2>/dev/null && [ "$i" -lt "$attempts" ]; do
            sleep 0.05
            i=$((i + 1))
        done
        if kill -0 "$pid" 2>/dev/null; then
            kill -KILL "$pid" 2>/dev/null || true
            wait "$pid" 2>/dev/null || true
            untrack_pid "$pid"
            if [ -n "$label" ]; then
                err_msg "$label (pid $pid) did not stop after SIGTERM"
            fi
            return 1
        fi
    fi
    wait "$pid" 2>/dev/null || status=$?
    untrack_pid "$pid"
    if [ "$require_clean" -eq 1 ] && [ "$status" -ne 0 ]; then
        err_msg "$label (pid $pid) exited with status $status"
        return 1
    fi
    return 0
}

stop_pid_force() {
    stop_pid "$1" "" 20 0 || true
}

stop_pid_clean() {
    stop_pid "$1" "${2:-}" 100 1
}

fail_drill() {
    local drill="$1"
    local message="$2"
    local pid="${3:-}"
    local label="${4:-}"

    if [ -n "$pid" ]; then
        stop_pid_clean "$pid" "$label" >/dev/null 2>&1 || true
    fi
    log_fail "$drill" "$message"
}

api_code=""
api_request() {
    local method="$1"
    local url="$2"
    local expected="$3"
    local output="$4"
    local stderr_path="$5"
    local data="${6:-}"
    local -a args=(
        -sS --max-time 5
        -X "$method"
        -o "$output"
        -w '%{http_code}'
    )

    if [ -n "$data" ]; then
        args+=(-H 'Content-Type: application/json' --data-binary "$data")
    fi
    api_code="$(curl "${args[@]}" "$url" 2>"$stderr_path" || true)"
    if [ "$api_code" != "$expected" ]; then
        dump_file "$method $url response" "$output" 20
        dump_file "$method $url curl stderr" "$stderr_path" 20
        return 1
    fi
    return 0
}

# shellcheck disable=SC2317  # invoked indirectly as the EXIT trap
cleanup() {
    local rc=$?
    local pid

    set +e
    if [ "${#child_pids[@]}" -gt 0 ]; then
        for pid in "${child_pids[@]}"; do
            stop_pid_force "$pid"
        done
    fi
    if [ -n "${workspace:-}" ] && [ -d "$workspace" ]; then
        rm -rf -- "$workspace"
    fi
    exit "$rc"
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM


alloc_loopback_port() {
    python3 "$repo_root/scripts/lib/ops_drill_probes.py" ports 1
}

start_fake_deployer() {
    local socket="$1"
    local script="$2"
    local log_prefix="$3"

    cp "$repo_root/scripts/lib/fake-deployer.py" "$script"
    python3 "$script" "$socket" \
        >"${log_prefix}.out" 2>"${log_prefix}.err" &
    fake_deployer_pid="$!"
}

write_drill_config() {
    local path="$1"
    local listen="$2"
    local root="$3"
    local watermark="$4"
    local queue="$5"
    local parent

    parent="$(dirname "$path")"
    mkdir -p "$parent" || return 1
    python3 - "$path" "$listen" "$root" "$watermark" "$queue" <<'PY'
import json
import os
import sys

path, listen, root, watermark, queue = sys.argv[1:6]
config = {
    "control": {
        "listen": listen,
        "database": os.path.join(root, "var/lib/waf/control.db"),
    },
    "deployer": {
        "socket": os.path.join(root, "run/waf/deployer.sock"),
        "artifacts_root": os.path.join(root, "var/lib/waf/artifacts"),
        "install_root": os.path.join(root, "etc/waf"),
    },
    "logd": {
        "socket": os.path.join(root, "run/waf/events.sock"),
        "event_database": os.path.join(root, "var/lib/waf/events.db"),
        "archive_dir": os.path.join(root, "var/log/waf/events"),
        "queue_capacity": int(queue),
        "disk_watermark_percent": int(watermark),
    },
}
with open(path, "w", encoding="utf-8") as handle:
    json.dump(config, handle, indent=2, sort_keys=True)
    handle.write("\n")
os.chmod(path, 0o600)
PY
}

ensure_wafd_built() {
    local out
    local build_out
    local build_err

    if [ -n "$wafd_bin" ] && [ -x "$wafd_bin" ]; then
        return 0
    fi
    mkdir -p "$workspace/bin" || return 1
    out="$workspace/bin/wafd"
    build_out="$workspace/bin/go-build.out"
    build_err="$workspace/bin/go-build.err"
    printf 'INFO: [build] building wafd from current tree into private temp workspace\n'
    if ! (cd "$repo_root" && go build -mod=readonly -o "$out" ./cmd/wafd) \
        >"$build_out" 2>"$build_err"; then
        dump_file "go build stderr" "$build_err" 80
        err_msg "go build ./cmd/wafd failed"
        return 1
    fi
    if [ ! -x "$out" ]; then
        err_msg "go build did not produce an executable at $out"
        return 1
    fi
    wafd_bin="$out"
    return 0
}

wait_for_http_ok() {
    local url="$1"
    local pid="$2"
    local label="$3"
    local log_file="$4"
    local attempts=150
    local i=0
    local code=""

    while [ "$i" -lt "$attempts" ]; do
        code="$(curl -sS -o /dev/null -w '%{http_code}' --max-time 2 "$url" 2>/dev/null || true)"
        if [ "$code" = "200" ]; then
            return 0
        fi
        if ! kill -0 "$pid" 2>/dev/null; then
            err_msg "$label exited before $url returned HTTP 200"
            dump_file "$label stderr" "$log_file" 80
            return 1
        fi
        sleep 0.1
        i=$((i + 1))
    done
    err_msg "$label did not return HTTP 200 at $url within 15s (last status: ${code:-none})"
    dump_file "$label stderr" "$log_file" 80
    return 1
}

wait_for_logd_ready() {
    local sock="$1"
    local db="$2"
    local pid="$3"
    local log_file="$4"
    local attempts=150
    local i=0

    while [ "$i" -lt "$attempts" ]; do
        if [ -S "$sock" ] && [ -f "$db" ]; then
            return 0
        fi
        if ! kill -0 "$pid" 2>/dev/null; then
            err_msg "wafd logd exited before creating its socket and event database"
            dump_file "logd stderr" "$log_file" 80
            return 1
        fi
        sleep 0.1
        i=$((i + 1))
    done
    err_msg "wafd logd did not create its socket and event database within 15s"
    dump_file "logd stderr" "$log_file" 80
    return 1
}

drill_validate_config() {
    local bin="$1"
    local config="$2"
    local out_prefix="$3"
    local label="$4"

    if ! "$bin" validate --config "$config" \
        >"$out_prefix.json" 2>"$out_prefix.err"; then
        dump_file "$label stderr" "$out_prefix.err" 40
        return 1
    fi
    python3 "$repo_root/scripts/lib/ops_drill_probes.py" \
        validate-summary "$out_prefix.json"
}

drill_upgrade_rollback() {
    local drill="upgrade-rollback"
    local dir="$workspace/$drill"
    local root="$dir/root"
    local config="$root/etc/waf/waf.yaml"
    local backup_dir="$dir/backup"
    local bin_v1="$dir/bin/wafd-v1"
    local bin_v2="$dir/bin/wafd-v2"
    local active_bin="$dir/bin/wafd-active"
    local port=""
    local base=""
    local pid=""
    local deployer_pid=""
    local fake_deployer="$dir/fake-deployer.py"
    local listener_port=""
    local listener_id=""
    local listener_body=""
    local site_id=""
    local site_body=""

    mkdir -p "$root/etc/waf/packs" "$root/var/lib/waf/artifacts" "$root/run/waf" \
        "$root/var/log/waf/events" "$dir/bin" "$dir/logs" || {
        log_fail "$drill" "could not create temp workspace directories"
        return 1
    }
    printf 'drill-pack-placeholder\n' >"$root/etc/waf/packs/drill.pack" || {
        log_fail "$drill" "could not write temp etc-waf pack fixture"
        return 1
    }

    if ! ensure_wafd_built; then
        log_fail "$drill" "could not build wafd from the current tree"
        return 1
    fi
    if ! cp "$wafd_bin" "$bin_v1" \
        || ! cp "$wafd_bin" "$bin_v2" \
        || ! cp "$bin_v1" "$active_bin" \
        || ! chmod 0700 "$bin_v1" "$bin_v2" "$active_bin"; then
        log_fail "$drill" "could not stage temp binary copies"
        return 1
    fi
    log_info "$drill" "built current-tree wafd into temp and staged v1/v2 binary copies"

    if ! port="$(alloc_loopback_port)"; then
        log_fail "$drill" "could not allocate a dynamic loopback port"
        return 1
    fi
    base="http://127.0.0.1:$port"
    if ! write_drill_config "$config" "127.0.0.1:$port" "$root" 90 4096; then
        log_fail "$drill" "could not write strict minimal temp config"
        return 1
    fi

    if ! drill_validate_config "$active_bin" "$config" \
        "$dir/logs/validate-initial" "wafd validate"; then
        log_fail "$drill" "wafd validate failed for the initial strict temp config"
        return 1
    fi
    log_info "$drill" "wafd validate accepted strict temp config (control loopback 127.0.0.1:$port)"

    start_fake_deployer \
        "$root/run/waf/deployer.sock" \
        "$fake_deployer" \
        "$dir/logs/fake-deployer"
    deployer_pid="$fake_deployer_pid"
    track_pid "$deployer_pid"
    local deployer_wait=0
    while [ "$deployer_wait" -lt 100 ] && [ ! -S "$root/run/waf/deployer.sock" ]; do
        sleep 0.05
        deployer_wait=$((deployer_wait + 1))
    done
    if [ ! -S "$root/run/waf/deployer.sock" ]; then
        log_fail "$drill" "fake deployer socket was not created"
        return 1
    fi

    "$active_bin" control --config "$config" \
        >"$dir/logs/control-1.out" 2>"$dir/logs/control-1.err" &
    pid=$!
    track_pid "$pid"
    if ! wait_for_http_ok "$base/healthz" "$pid" "wafd control (initial)" "$dir/logs/control-1.err"; then
        fail_drill "$drill" "initial wafd control did not become healthy" \
            "$pid" "wafd control (initial)"
        return 1
    fi

    listener_port="$(alloc_loopback_port)"
    listener_body="{\"bind_address\":\"127.0.0.1\",\"port\":${listener_port},\"protocol\":\"http\"}"
    if ! api_request POST "$base/api/v1/listeners" 201 \
        "$dir/logs/listener-create.json" \
        "$dir/logs/listener-create.curl.err" \
        "$listener_body"; then
        fail_drill "$drill" "POST /api/v1/listeners returned HTTP ${api_code:-none}, want 201" \
            "$pid" "wafd control (initial)"
        return 1
    fi
    if ! listener_id="$(python3 \
        "$repo_root/scripts/lib/ops_drill_probes.py" \
        entity-id "$dir/logs/listener-create.json")"; then
        fail_drill "$drill" "created listener response was not strict JSON with an id" \
            "$pid" "wafd control (initial)"
        return 1
    fi

    if ! site_body="$(python3 "$repo_root/scripts/lib/ops_drill_probes.py" \
        site-body "$listener_id")"; then
        log_fail "$drill" "could not build site configuration payload"
        return 1
    fi

    if ! api_request POST "$base/api/v1/sites" 201 \
        "$dir/logs/site-create.json" \
        "$dir/logs/site-create.curl.err" \
        "$site_body"; then
        fail_drill "$drill" "POST /api/v1/sites returned HTTP ${api_code:-none}, want 201" \
            "$pid" "wafd control (initial)"
        return 1
    fi
    if ! site_id="$(python3 "$repo_root/scripts/lib/ops_drill_probes.py" \
        entity-id "$dir/logs/site-create.json" "drill-site")"; then
        fail_drill "$drill" "created site response was not strict JSON with an id and name" \
            "$pid" "wafd control (initial)"
        return 1
    fi
    log_info "$drill" "created site $site_id via POST /api/v1/sites"

    log_info "$drill" "running scripts/waf-backup.sh against temp config/control DB/etc-waf"
    if ! bash "$repo_root/scripts/waf-backup.sh" \
        --backup-dir "$backup_dir" \
        --config "$config" \
        --control-db "$root/var/lib/waf/control.db" \
        --etc-waf-dir "$root/etc/waf" \
        >"$dir/logs/backup.out" 2>"$dir/logs/backup.err"; then
        dump_file "waf-backup stdout" "$dir/logs/backup.out" 40
        dump_file "waf-backup stderr" "$dir/logs/backup.err" 40
        fail_drill "$drill" "scripts/waf-backup.sh failed" \
            "$pid" "wafd control (initial)"
        return 1
    fi

    if ! stop_pid_clean "$pid" "wafd control (initial)"; then
        pid=""
        log_fail "$drill" "initial wafd control did not stop cleanly"
        return 1
    fi
    pid=""
    log_info "$drill" "backup created and initial wafd control stopped cleanly"

    # Remove residual SQLite sidecars in the temp root so the simulated
    # rollback starts from a cleanly stopped temp layout (temp workspace only).
    if ! python3 "$repo_root/scripts/lib/ops_drill_probes.py" \
        clear-sqlite-sidecars "$root/var/lib/waf"; then
        log_fail "$drill" "could not clear temp SQLite sidecars before rollback"
        return 1
    fi

    # Simulate an upgrade by swapping the active binary path/copy to v2 (the
    # same current-tree build) and validating the config with that binary.
    if ! cp "$bin_v2" "$active_bin"; then
        log_fail "$drill" "could not swap temp active binary copy"
        return 1
    fi
    if ! drill_validate_config "$active_bin" "$config" \
        "$dir/logs/validate-upgraded" "upgraded wafd validate"; then
        log_fail "$drill" "swapped binary failed wafd validate"
        return 1
    fi
    log_info "$drill" "staged current-binary swap (v1 -> v2 copy) and validated with upgraded binary"

    # Simulate an upgrade state that requires rollback from the backup.
    if ! printf 'corrupt-config (simulated failed upgrade)\n' >"$config" \
        || ! printf 'corrupt-db (simulated failed upgrade)\n' >"$root/var/lib/waf/control.db" \
        || ! printf 'corrupt-pack (simulated failed upgrade)\n' >"$root/etc/waf/packs/drill.pack"; then
        log_fail "$drill" "could not simulate failed upgrade state in temp root"
        return 1
    fi

    log_info "$drill" "running scripts/waf-restore.sh --backup-dir ... --target temp-root --allow-overwrite"
    if ! bash "$repo_root/scripts/waf-restore.sh" \
        --backup-dir "$backup_dir" \
        --target "$root" \
        --allow-overwrite \
        >"$dir/logs/restore.out" 2>"$dir/logs/restore.err"; then
        dump_file "waf-restore stdout" "$dir/logs/restore.out" 40
        dump_file "waf-restore stderr" "$dir/logs/restore.err" 40
        log_fail "$drill" "scripts/waf-restore.sh failed"
        return 1
    fi

    if ! python3 "$repo_root/scripts/lib/ops_drill_probes.py" \
        verify-restored "$backup_dir" "$root"; then
        log_fail "$drill" "restored config or pack did not match the backup"
        return 1
    fi
    if ! drill_validate_config "$active_bin" "$config" \
        "$dir/logs/validate-restored" "restored wafd validate"; then
        log_fail "$drill" "wafd validate failed for the restored config"
        return 1
    fi
    log_info "$drill" "backup restored into temp target; restored config and pack match backup"

    "$active_bin" control --config "$config" \
        >"$dir/logs/control-2.out" 2>"$dir/logs/control-2.err" &
    pid=$!
    track_pid "$pid"
    if ! wait_for_http_ok "$base/healthz" "$pid" "wafd control (restored)" "$dir/logs/control-2.err"; then
        fail_drill "$drill" "restarted wafd control did not become healthy from restored DB/config" \
            "$pid" "wafd control (restored)"
        return 1
    fi

    if ! api_request GET "$base/api/v1/sites" 200 \
        "$dir/logs/sites-after-restore.json" \
        "$dir/logs/sites.curl.err"; then
        fail_drill "$drill" "GET /api/v1/sites after restore returned HTTP ${api_code:-none}, want 200" \
            "$pid" "wafd control (restored)"
        return 1
    fi
    if ! python3 "$repo_root/scripts/lib/ops_drill_probes.py" \
        verify-site-present "$dir/logs/sites-after-restore.json" "$site_id"; then
        fail_drill "$drill" "created site $site_id was not present after restore" \
            "$pid" "wafd control (restored)"
        return 1
    fi

    if ! kill -0 "$pid" 2>/dev/null; then
        fail_drill "$drill" "restarted wafd control exited unexpectedly" \
            "$pid" "wafd control (restored)"
        return 1
    fi
    if ! stop_pid_clean "$pid" "wafd control (restored)"; then
        pid=""
        log_fail "$drill" "restored wafd control did not stop cleanly"
        return 1
    fi
    pid=""

    log_info "$drill" "limitation: current-binary/backup-restore staging drill only; not an old-schema binary compatibility test"
    log_info "$drill" "limitation: temp workspace only; no /etc, /var/lib, /run, or host service state was modified"
    if [ -n "$deployer_pid" ]; then
        if ! stop_pid_clean "$deployer_pid" "fake deployer"; then
            log_fail "$drill" "fake deployer did not stop cleanly"
            return 1
        fi
        deployer_pid=""
    fi
    log_pass "$drill" "validate, backup, binary swap/restore, restart from restored DB/config, /healthz 200, site $site_id preserved"
    return 0
}

drill_deployer_down() {
    local drill="deployer-down"
    local dir="$workspace/$drill"
    local root="$dir/root"
    local config="$root/etc/waf/waf.yaml"
    local socket="$root/run/waf/deployer.sock"
    local port=""
    local base=""
    local pid=""

    mkdir -p "$dir/logs" "$root/etc/waf" || {
        log_fail "$drill" "could not create temp workspace directories"
        return 1
    }
    if ! ensure_wafd_built; then
        log_fail "$drill" "could not build wafd from the current tree"
        return 1
    fi
    if ! port="$(alloc_loopback_port)"; then
        log_fail "$drill" "could not allocate a dynamic loopback port"
        return 1
    fi
    base="http://127.0.0.1:$port"
    if ! write_drill_config "$config" "127.0.0.1:$port" "$root" 90 4096; then
        log_fail "$drill" "could not write temp config"
        return 1
    fi
    if [ -e "$socket" ]; then
        log_fail "$drill" "deployer socket unexpectedly exists before drill: $socket"
        return 1
    fi

    "$wafd_bin" control --config "$config" \
        >"$dir/logs/control.out" 2>"$dir/logs/control.err" &
    pid=$!
    track_pid "$pid"
    if ! wait_for_http_ok "$base/healthz" "$pid" "wafd control (deployer-down)" "$dir/logs/control.err"; then
        fail_drill "$drill" "/healthz did not return 200 with deployer socket absent" \
            "$pid" "wafd control (deployer-down)"
        return 1
    fi

    if ! api_request GET "$base/api/v1/system/status" 200 \
        "$dir/logs/status.json" "$dir/logs/status.curl.err"; then
        fail_drill "$drill" "GET /api/v1/system/status returned HTTP ${api_code:-none}, want 200" \
            "$pid" "wafd control (deployer-down)"
        return 1
    fi
    if ! python3 "$repo_root/scripts/lib/ops_drill_probes.py" \
        verify-deployer-down "$dir/logs/status.json"; then
        dump_file "system status response" "$dir/logs/status.json" 20
        fail_drill "$drill" "/api/v1/system/status did not report deployer unavailable with expected fields" \
            "$pid" "wafd control (deployer-down)"
        return 1
    fi

    if ! kill -0 "$pid" 2>/dev/null; then
        fail_drill "$drill" "wafd control exited after reporting deployer unavailable" \
            "$pid" "wafd control (deployer-down)"
        return 1
    fi
    if ! stop_pid_clean "$pid" "wafd control (deployer-down)"; then
        pid=""
        log_fail "$drill" "wafd control did not stop cleanly"
        return 1
    fi
    pid=""
    if [ -e "$socket" ]; then
        log_fail "$drill" "control created the deployer socket path unexpectedly"
        return 1
    fi

    log_info "$drill" "control stayed alive and reported deployer transport=unix status=unavailable applying=false; socket absent"
    log_pass "$drill" "/healthz 200 and /api/v1/system/status reported deployer unavailable"
    return 0
}

drill_logd_disk_pressure() {
    local drill="logd-disk-pressure"
    local dir="$workspace/$drill"
    local root="$dir/root"
    local config="$root/etc/waf/waf.yaml"
    local sock="$root/run/waf/events.sock"
    local db="$root/var/lib/waf/events.db"
    local archive_dir="$root/var/log/waf/events"
    local log_file="$dir/logs/logd.err"
    local probe_file="$dir/ulimit-probe.bin"
    local port=""
    local pid=""
    local file_limit_ok=0
    local fs_usage=""
    local watermark_expected=0
    local mode=""
    local event_burst=1024
    local stats_summary=""

    mkdir -p "$dir/logs" "$root/etc/waf" "$archive_dir" || {
        log_fail "$drill" "could not create temp workspace directories"
        return 1
    }
    if ! ensure_wafd_built; then
        log_fail "$drill" "could not build wafd from the current tree"
        return 1
    fi
    if ! port="$(alloc_loopback_port)"; then
        log_fail "$drill" "could not allocate a dynamic loopback port"
        return 1
    fi
    if ! write_drill_config "$config" "127.0.0.1:$port" "$root" 1 4096; then
        log_fail "$drill" "could not write temp logd config"
        return 1
    fi

    # Probe whether a subshell file-size limit reliably yields EFBIG while
    # SIGXFSZ is ignored, so logd can survive and count write errors.
    if ( trap '' XFSZ; ulimit -f 512 2>/dev/null && \
        python3 "$repo_root/scripts/lib/ops_drill_probes.py" \
            ulimit-probe "$probe_file" ) >/dev/null 2>&1; then
        file_limit_ok=1
    fi

    # Check whether disk_watermark_percent=1 is exceeded on the temp archive's
    # filesystem so the watermark-skip path is deterministic.
    fs_usage="$(python3 "$repo_root/scripts/lib/ops_drill_probes.py" \
        fs-usage "$archive_dir")"
    if [ -n "$fs_usage" ] && python3 -c \
        'import sys; raise SystemExit(0 if float(sys.argv[1]) >= 1.0 else 1)' \
        "$fs_usage"; then
        watermark_expected=1
    fi

    if [ "$file_limit_ok" -eq 0 ] && [ "$watermark_expected" -eq 0 ]; then
        log_skip "$drill" "cannot reliably simulate disk pressure (file-size ulimit probe failed and archive filesystem usage ${fs_usage:-unknown}% is below disk_watermark_percent=1); refusing a fake PASS"
        return 2
    fi

    if [ "$file_limit_ok" -eq 1 ] && [ "$watermark_expected" -eq 1 ]; then
        mode="per-file size limit + disk watermark"
    elif [ "$file_limit_ok" -eq 1 ]; then
        mode="per-file size limit"
    else
        mode="disk watermark"
    fi
    log_info "$drill" "bounded local simulation only: $mode (archive fs usage ${fs_usage:-unknown}%, watermark=1%); this is not a real full-filesystem host drill"

    if [ "$file_limit_ok" -eq 1 ]; then
        ( trap '' XFSZ; ulimit -f 512; exec "$wafd_bin" logd --config "$config" ) \
            >"$dir/logs/logd.out" 2>"$log_file" &
    else
        "$wafd_bin" logd --config "$config" \
            >"$dir/logs/logd.out" 2>"$log_file" &
    fi
    pid=$!
    track_pid "$pid"

    if ! wait_for_logd_ready "$sock" "$db" "$pid" "$log_file"; then
        fail_drill "$drill" "wafd logd did not become ready (socket + event DB)" \
            "$pid" "wafd logd"
        return 1
    fi

    if ! python3 "$repo_root/scripts/lib/ops_drill_probes.py" \
        send-burst "$sock" "$event_burst"; then
        fail_drill "$drill" "could not send bounded event datagrams to the logd socket" \
            "$pid" "wafd logd"
        return 1
    fi

    sleep 0.5
    if ! kill -0 "$pid" 2>/dev/null; then
        dump_file "logd stderr" "$log_file" 80
        fail_drill "$drill" "wafd logd exited after the write-pressure/error burst" \
            "$pid" "wafd logd"
        return 1
    fi

    # Send post-pressure events to verify the socket remains usable.
    if ! python3 "$repo_root/scripts/lib/ops_drill_probes.py" \
        send-post-pressure "$sock"; then
        fail_drill "$drill" "logd socket was not usable after write pressure/errors" \
            "$pid" "wafd logd"
        return 1
    fi

    sleep 0.5
    if ! kill -0 "$pid" 2>/dev/null; then
        dump_file "logd stderr" "$log_file" 80
        fail_drill "$drill" "wafd logd exited after post-pressure events" \
            "$pid" "wafd logd"
        return 1
    fi
    if ! stop_pid_clean "$pid" "wafd logd"; then
        pid=""
        log_fail "$drill" "wafd logd did not stop cleanly after pressure simulation"
        return 1
    fi
    pid=""

    if ! stats_summary="$(python3 \
        "$repo_root/scripts/lib/ops_drill_probes.py" verify-pressure \
        "$log_file" "$db" "$archive_dir" "$event_burst" \
        "$watermark_expected" "$file_limit_ok")"; then
        dump_file "logd stderr" "$log_file" 80
        log_fail "$drill" "logd disk-pressure assertions failed"
        return 1
    fi

    if [ -e "$sock" ]; then
        log_fail "$drill" "logd socket still exists after clean shutdown"
        return 1
    fi
    log_info "$drill" "shutdown stats: $stats_summary"
    log_info "$drill" "limitation: bounded local simulation only (not a real full-filesystem host drill)"
    log_pass "$drill" "logd stayed alive, socket remained usable, bounded pressure was counted ($mode), and event DB integrity_check=ok"
    return 0
}

run_one_drill() {
    local name="$1"
    local runner="${drill_functions[$name]:-}"
    local rc=0

    printf '\n==> drill: %s\n' "$name"
    if [ -z "$runner" ]; then
        err_msg "internal error: unknown drill dispatch: $name"
        rc=1
    else
        set +e
        "$runner"
        rc=$?
        set -e
    fi
    case "$rc" in
        0)
            passed_drills=$((passed_drills + 1))
            ;;
        2)
            skipped_drills=$((skipped_drills + 1))
            ;;
        *)
            failed_drills=$((failed_drills + 1))
            ;;
    esac
}

printf 'ops-drill: repeatable non-destructive operational drills (temp-dir staging only)\n'
printf 'Limitations:\n'
printf '  - Temp-dir staging only; never modifies /etc, /var/lib, /run, host services, or the repo.\n'
printf '  - Only Docker Compose deployment is supported; no host service manager integration is provided.\n'
printf '  - logd disk-pressure simulation is bounded local (per-file size limit and/or disk watermark), not a full-filesystem host drill.\n'
printf '  - No real NGINX reload-failure injection here; reload failure/rollback is covered by deployer unit/fake-runner tests and E2E elsewhere.\n'
printf '  - upgrade-rollback is a current-binary/backup-restore staging drill, not an old-schema binary compatibility test.\n'
printf 'Private temp workspace: %s\n' "$workspace"

passed_drills=0
failed_drills=0
skipped_drills=0

for drill in "${selected_drills[@]}"; do
    run_one_drill "$drill"
done

printf '\ndrills: %d passed, %d failed, %d skipped\n' \
    "$passed_drills" "$failed_drills" "$skipped_drills"

if [ "$failed_drills" -gt 0 ]; then
    exit 1
fi
exit 0
