#!/usr/bin/env bash
# Supervisor entrypoint for the single-container WAF appliance.
#
# Startup order: wafd logd -> nginx -> wafd deployer -> wafd control.
# Any unexpected child exit terminates the container non-zero so the Compose
# restart policy can restart it; SIGTERM/SIGINT stops children gracefully.

set -euo pipefail
umask 027

PATH="/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"
export PATH

readonly CONFIG_DIR="/etc/waf"
readonly CONFIG_FILE="/etc/waf/waf.yaml"
readonly NGINX_DIR="/etc/waf/nginx"
readonly NGINX_CONF="/etc/waf/nginx/nginx.conf"
readonly ACTIVE_CONF="/etc/waf/nginx/active.conf"
readonly NGINX_ERROR_LOG="/etc/waf/nginx/error.log"
readonly NGINX_PID_FILE="/etc/waf/nginx/nginx.pid"
readonly NGINX_BIN="/usr/local/sbin/nginx"
readonly NGINX_MODULE="/usr/local/nginx/modules/ngx_http_waf_module.so"
readonly WAFD_BIN="/usr/local/bin/wafd"
readonly WAF_EVAL_BIN="/usr/local/bin/waf-eval"
readonly WEB_DIR="/usr/share/waf/web"
readonly ADMIN_HASH_FILE="/var/lib/waf/admin-password.phc"
readonly INITIAL_PASSWORD_FILE="/var/lib/waf/initial-admin-password"
readonly MASTER_KEY_FILE="/etc/waf/cert-master.key"
readonly BOOTSTRAP_PACK="/var/lib/waf/artifacts/packs/bootstrap.pack"
readonly EVENTS_SOCKET="/run/waf/events.sock"
readonly DEPLOYER_SOCKET="/run/waf/deployer.sock"
readonly CONTROL_HEALTH_FILE="/run/waf/control-health-url"
readonly DEFAULT_GEOIP_DB="/etc/waf/geoip/ip-country.mmdb"

logd_pid=""
nginx_pid=""
deployer_pid=""
control_pid=""
tail_pid=""
waf_uid=""
control_listen=""
status_port="18080"
nginx_status_url=""
shutdown_requested=0
tmp_files=()

log() {
    printf '[waf-entrypoint] %s %s\n' \
        "$(date -u +%Y-%m-%dT%H:%M:%SZ)" "$*" >&2
}

die() {
    log "ERROR: $*"
    exit 1
}

on_signal() {
    local signal_name="$1"
    if [ "$shutdown_requested" -eq 0 ]; then
        shutdown_requested=1
        log "received SIG${signal_name}; shutting down gracefully"
    fi
}

trap 'on_signal TERM' TERM
trap 'on_signal INT' INT

generate_random_hex() {
    local bytes="$1"
    od -An -tx1 -N "$bytes" /dev/urandom | tr -d ' \n'
}

ensure_dir() {
    local path="$1"
    local owner="$2"
    local mode="$3"
    mkdir -p -- "$path"
    chown -- "$owner" "$path"
    chmod -- "$mode" "$path"
}

parse_bool_env() {
    local name="$1"
    local value="${2,,}"

    case "$value" in
        1 | true | yes | on) REPLY="true" ;;
        0 | false | no | off | "") REPLY="false" ;;
        *) die "$name must be true or false" ;;
    esac
}

validate_port() {
    local name="$1"
    local value="$2"

    if [[ ! "$value" =~ ^[0-9]{1,5}$ ]] ||
        ((10#$value < 1 || 10#$value > 65535)); then
        die "$name must be an integer between 1 and 65535"
    fi
    REPLY=$((10#$value))
}

stop_process() {
    local name="$1"
    local pid="$2"
    local attempts="${3:-50}"
    local seconds=$((attempts / 10))
    local i

    if [ -z "$pid" ]; then
        return 0
    fi
    if kill -0 "$pid" 2>/dev/null; then
        log "stopping $name (pid $pid)"
        kill -TERM "$pid" 2>/dev/null || true
        for ((i = 0; i < attempts; i++)); do
            if ! kill -0 "$pid" 2>/dev/null; then
                break
            fi
            sleep 0.1
        done
        if kill -0 "$pid" 2>/dev/null; then
            log "$name (pid $pid) did not exit after ${seconds}s; sending SIGKILL"
            kill -KILL "$pid" 2>/dev/null || true
        fi
    fi
    wait "$pid" 2>/dev/null || true
}

stop_all_services() {
    stop_process "control" "$control_pid"
    control_pid=""
    stop_process "deployer" "$deployer_pid"
    deployer_pid=""
    stop_process "nginx" "$nginx_pid"
    nginx_pid=""
    stop_process "logd" "$logd_pid"
    logd_pid=""
    if [ -n "$tail_pid" ]; then
        kill -TERM "$tail_pid" 2>/dev/null || true
        wait "$tail_pid" 2>/dev/null || true
        tail_pid=""
    fi
}

cleanup() {
    local rc=$?
    trap - EXIT INT TERM
    set +e
    if [ "${#tmp_files[@]}" -gt 0 ]; then
        for tmp_file in "${tmp_files[@]}"; do
            rm -f -- "$tmp_file"
        done
    fi
    stop_all_services
    if [ "$rc" -ne 0 ]; then
        log "entrypoint exited with status $rc"
    fi
    exit "$rc"
}

trap cleanup EXIT

main() {
    waf_uid="$(id -u waf)"

    if ! id www-data >/dev/null 2>&1; then
        die "www-data user is missing from the image"
    fi
    if ! id -nG www-data | tr ' ' '\n' | grep -qx 'waf'; then
        log "adding www-data to group waf"
        usermod -aG waf www-data
    fi
    if [ ! -x "$WAF_EVAL_BIN" ] || ! "$WAF_EVAL_BIN" --help >/dev/null 2>&1; then
        die "waf-eval is missing, not executable, or cannot start: $WAF_EVAL_BIN"
    fi

    prepare_runtime_dirs
    ensure_admin_credentials
    ensure_master_key
    write_config
    bootstrap_nginx
    start_logd
    start_nginx
    start_deployer
    start_control

    log "all services ready (logd -> nginx -> deployer -> control)"
    supervise
}

prepare_runtime_dirs() {
    local -a dir_specs=(
        "$CONFIG_DIR|root:waf|0750"
        "$NGINX_DIR|root:waf|0750"
        "$NGINX_DIR/sites|root:waf|0750"
        "$NGINX_DIR/staging|root:waf|0750"
        "$NGINX_DIR/history|root:waf|0750"
        "$NGINX_DIR/logs|root:waf|0750"
        "$CONFIG_DIR/packs|root:waf|0750"
        "$CONFIG_DIR/certs|root:waf|0750"
        "$CONFIG_DIR/geoip|root:waf|0750"
        "$CONFIG_DIR/templates|root:waf|0750"
        "/var/lib/waf|waf:waf|0750"
        "/var/lib/waf/artifacts|waf:waf|0750"
        "/var/lib/waf/artifacts/packs|waf:waf|0750"
        "/var/lib/waf/backups|waf:waf|0750"
        "/var/log/waf|waf:waf|0750"
        "/var/log/waf/events|waf:waf|0750"
        "/run/waf|waf:waf|0770"
        "$NGINX_DIR/client_body_temp|root:www-data|0770"
        "$NGINX_DIR/proxy_temp|root:www-data|0770"
        "$NGINX_DIR/fastcgi_temp|root:www-data|0770"
        "$NGINX_DIR/uwsgi_temp|root:www-data|0770"
        "$NGINX_DIR/scgi_temp|root:www-data|0770"
    )
    local spec path owner mode

    for spec in "${dir_specs[@]}"; do
        IFS="|" read -r path owner mode <<< "$spec"
        ensure_dir "$path" "$owner" "$mode"
    done

    touch "$NGINX_ERROR_LOG"
    chown root:waf "$NGINX_ERROR_LOG"
    chmod 0640 "$NGINX_ERROR_LOG"

    # A persisted /etc/waf volume may carry a PID file from the previous
    # container. Never let a stale PID file influence nginx or the deployer.
    rm -f -- "$NGINX_PID_FILE"
}

ensure_admin_credentials() {
    if [ -s "$ADMIN_HASH_FILE" ]; then
        chown waf:waf "$ADMIN_HASH_FILE"
        chmod 0600 "$ADMIN_HASH_FILE"
        log "admin credentials: reusing persisted password hash"
        return 0
    fi

    local password="${WAFD_ADMIN_PASSWORD:-}"
    local generated=0
    if [ -z "$password" ]; then
        password="$(generate_random_hex 32)"
        generated=1
    fi
    if [ -z "$password" ]; then
        die "failed to generate an admin password"
    fi

    local hash_tmp
    hash_tmp="$(mktemp /var/lib/waf/.admin-password.phc.XXXXXX)"
    tmp_files+=("$hash_tmp")
    printf '%s\n' "$password" | "$WAFD_BIN" hash-password > "$hash_tmp"
    case "$(head -n 1 -- "$hash_tmp")" in
        "\$argon2id\$"*) ;;
        *) die "wafd hash-password returned an invalid Argon2id PHC string" ;;
    esac
    chown waf:waf "$hash_tmp"
    chmod 0600 "$hash_tmp"

    local password_tmp
    password_tmp="$(mktemp /var/lib/waf/.initial-admin-password.XXXXXX)"
    tmp_files+=("$password_tmp")
    printf '%s\n' "$password" > "$password_tmp"
    chown waf:waf "$password_tmp"
    chmod 0600 "$password_tmp"
    unset password

    mv -f -- "$hash_tmp" "$ADMIN_HASH_FILE"
    mv -f -- "$password_tmp" "$INITIAL_PASSWORD_FILE"
    chown waf:waf "$ADMIN_HASH_FILE" "$INITIAL_PASSWORD_FILE"
    chmod 0600 "$ADMIN_HASH_FILE" "$INITIAL_PASSWORD_FILE"

    log "first-run: created admin user 'admin' (password hash persisted at $ADMIN_HASH_FILE)"
    if [ "$generated" -eq 1 ]; then
        log "first-run: WAFD_ADMIN_PASSWORD was not set; generated a random initial password"
    else
        log "first-run: initial password was taken from WAFD_ADMIN_PASSWORD"
    fi
    log "first-run: read the initial password inside the container with: docker compose exec waf cat $INITIAL_PASSWORD_FILE"
}

ensure_master_key() {
    if [ -e "$MASTER_KEY_FILE" ] || [ -L "$MASTER_KEY_FILE" ]; then
        log "certificate master key: using existing $MASTER_KEY_FILE"
        return 0
    fi

    local key
    key="$(generate_random_hex 32)"
    if [ "${#key}" -ne 64 ]; then
        die "failed to generate a 32-byte certificate master key"
    fi

    local key_tmp
    key_tmp="$(mktemp /etc/waf/.cert-master.key.XXXXXX)"
    tmp_files+=("$key_tmp")
    printf '%s\n' "$key" > "$key_tmp"
    unset key
    chown waf:waf "$key_tmp"
    chmod 0400 "$key_tmp"
    mv -f -- "$key_tmp" "$MASTER_KEY_FILE"
    chown waf:waf "$MASTER_KEY_FILE"
    chmod 0400 "$MASTER_KEY_FILE"

    log "certificate master key: generated $MASTER_KEY_FILE (waf:waf 0400)"
    log "certificate master key: back it up separately from database/volume backups"
}

render_waf_yaml() {
    local control_listen="$1"
    local password_hash="$2"
    local cookie_secure="$3"
    local request_samples="$4"
    local geoip_db="$5"
    local status_port="$6"
    shift 6
    local -a trusted_proxies=("$@")

    # wafd merges this partial config over internal/config.Default(); only
    # container-specific overrides and environment-driven values are emitted.
    printf 'control:\n'
    printf '  listen: "%s"\n' "$control_listen"
    printf '  waf_eval: %s\n' "$WAF_EVAL_BIN"
    printf '  auth:\n'
    printf '    enabled: true\n'
    printf "    password_hash: '%s'\n" "$password_hash"
    printf '    cookie_secure: %s\n' "$cookie_secure"
    printf '  certificates:\n'
    printf '    master_key_file: %s\n' "$MASTER_KEY_FILE"
    printf '    materialize_dir: /var/lib/waf/artifacts/certs\n'
    printf 'deployer:\n'
    printf '  status_url: "%s"\n' "$nginx_status_url"
    printf '  nginx_module: %s\n' "$NGINX_MODULE"
    printf '  nginx_status_url: "%s"\n' "$nginx_status_url"
    printf '  allowed_uids:\n'
    printf '    - %s\n' "$waf_uid"
    printf 'logd:\n'
    printf '  request_samples: %s\n' "$request_samples"
    printf 'nginx:\n'
    printf '  event_socket: %s\n' "$EVENTS_SOCKET"
    printf '  cc_zone_name: waf_cc\n'
    printf '  cc_zone_size: 16m\n'
    printf '  ban_zone_name: waf_ban\n'
    printf '  ban_zone_size: 16m\n'
    printf '  ban_socket: /run/waf/ban.sock\n'
    printf '  ban_state: /run/waf/ban-state.bin\n'
    printf '  ban_event_interval_seconds: 60\n'
    printf '  geoip_db: "%s"\n' "$geoip_db"
    printf '  status_listen: "127.0.0.1:%s"\n' "$status_port"
    if [ "${#trusted_proxies[@]}" -eq 0 ]; then
        printf '  trusted_proxies: []\n'
    else
        printf '  trusted_proxies:\n'
        local proxy
        for proxy in "${trusted_proxies[@]}"; do
            printf '    - "%s"\n' "$proxy"
        done
    fi
}

write_config() {
    control_listen="${WAF_CONTROL_LISTEN:-}"
    if [ -z "$control_listen" ]; then
        validate_port WAF_CONTROL_PORT "${WAF_CONTROL_PORT:-8443}"
        control_listen="0.0.0.0:$REPLY"
    fi
    validate_port WAF_STATUS_PORT "${WAF_STATUS_PORT:-18080}"
    status_port="$REPLY"

    case "$control_listen" in
        *[[:space:]]* | *\"* | *\'* | *\\* | *\{* | *\}* | *'$'* | *';'* | *'#'*)
            die "WAF_CONTROL_LISTEN contains unsupported characters"
            ;;
    esac
    if [[ ! "$control_listen" =~ :[0-9]{1,5}$ ]]; then
        die "WAF_CONTROL_LISTEN must use host:port syntax"
    fi
    nginx_status_url="${WAF_NGINX_STATUS_URL:-http://127.0.0.1:${status_port}/__waf/status}"

    case "$nginx_status_url" in
        http://* | https://*) ;;
        *)
            die "WAF_NGINX_STATUS_URL must be an http:// or https:// URL"
            ;;
    esac
    case "$nginx_status_url" in
        *[[:space:]]* | *\"* | *\'* | *\\*)
            die "WAF_NGINX_STATUS_URL contains unsupported characters"
            ;;
    esac

    local cookie_secure
    parse_bool_env WAF_COOKIE_SECURE "${WAF_COOKIE_SECURE:-false}"
    cookie_secure="$REPLY"

    local request_samples
    parse_bool_env WAF_LOG_REQUEST_SAMPLES "${WAF_LOG_REQUEST_SAMPLES:-true}"
    request_samples="$REPLY"

    local geoip_override="${WAF_GEOIP_DB:-}"
    local geoip_db=""
    case "${geoip_override,,}" in
        off | false | disabled | none) geoip_db="" ;;
        "") geoip_db="$DEFAULT_GEOIP_DB" ;;
        *) geoip_db="$geoip_override" ;;
    esac
    if [ -n "$geoip_db" ]; then
        if [[ ! "$geoip_db" =~ ^/[A-Za-z0-9._/-]+$ ]] ||
            [ ! -f "$geoip_db" ] || [ ! -r "$geoip_db" ]; then
            log "WARN: GeoIP database is not a readable absolute regular file: $geoip_db; GeoIP disabled"
            geoip_db=""
        elif [ "$geoip_db" = "$DEFAULT_GEOIP_DB" ]; then
            log "GeoIP database: using embedded $geoip_db"
        else
            log "GeoIP database: using override $geoip_db"
        fi
    fi

    local trusted_proxies_raw="${WAF_TRUSTED_PROXIES:-}"
    local -a trusted_proxies=()
    if [ -n "$trusted_proxies_raw" ]; then
        local -a raw_proxies=()
        local proxy
        IFS=',' read -r -a raw_proxies <<< "$trusted_proxies_raw"
        for proxy in "${raw_proxies[@]}"; do
            proxy="$(printf '%s' "$proxy" | sed -e 's/^[[:space:]]*//' -e 's/[[:space:]]*$//')"
            [ -n "$proxy" ] || continue
            if [[ ! "$proxy" =~ ^[0-9A-Fa-f:.]+/[0-9]{1,3}$ ]]; then
                die "WAF_TRUSTED_PROXIES contains an invalid CIDR entry: $proxy"
            fi
            trusted_proxies+=("$proxy")
        done
    fi

    local password_hash=""
    read -r password_hash < "$ADMIN_HASH_FILE"
    if [[ ! "$password_hash" =~ ^\$argon2id\$ ]]; then
        die "persisted admin password hash is invalid"
    fi

    local yaml_tmp
    yaml_tmp="$(mktemp /etc/waf/.waf.yaml.XXXXXX)"
    tmp_files+=("$yaml_tmp")
    render_waf_yaml \
        "$control_listen" \
        "$password_hash" \
        "$cookie_secure" \
        "$request_samples" \
        "$geoip_db" \
        "$status_port" \
        "${trusted_proxies[@]}" > "$yaml_tmp"

    chown root:waf "$yaml_tmp"
    chmod 0640 "$yaml_tmp"
    mv -f -- "$yaml_tmp" "$CONFIG_FILE"
    chown root:waf "$CONFIG_FILE"
    chmod 0640 "$CONFIG_FILE"

    printf '%s\n' "$(control_health_url "$control_listen")" \
        > "$CONTROL_HEALTH_FILE"
    chown root:waf "$CONTROL_HEALTH_FILE"
    chmod 0640 "$CONTROL_HEALTH_FILE"

    local validate_output
    if ! validate_output="$("$WAFD_BIN" validate --config "$CONFIG_FILE" 2>&1)"; then
        log "ERROR: wafd validate failed: $validate_output"
        exit 1
    fi
    log "config validated: $validate_output"
}

write_bootstrap_pack() {
    local policy_tmp
    policy_tmp="$(mktemp "$NGINX_DIR/staging/.bootstrap-policy.XXXXXX")"
    tmp_files+=("$policy_tmp")
    cat > "$policy_tmp" <<'JSON'
{
  "sites": [
    {
      "id": "bootstrap_site",
      "mode": "observe",
      "fail_mode": "open",
      "block_level": "high",
      "rules": [
        {
          "rule_id": "bootstrap.literal",
          "literal": "bootstrap-marker",
          "status": 403,
          "stage": "waf_common"
        }
      ]
    }
  ]
}
JSON
    local pack_tmp
    pack_tmp="$(mktemp /var/lib/waf/artifacts/packs/.bootstrap.XXXXXX)"
    tmp_files+=("$pack_tmp")
    local pack_output
    if ! pack_output="$("$WAFD_BIN" pack --policy "$policy_tmp" --out "$pack_tmp" 2>&1)"; then
        log "ERROR: wafd pack failed for bootstrap pack: $pack_output"
        exit 1
    fi
    chown waf:waf "$pack_tmp"
    chmod 0640 "$pack_tmp"
    mv -f -- "$pack_tmp" "$BOOTSTRAP_PACK"
    chown waf:waf "$BOOTSTRAP_PACK"
    chmod 0640 "$BOOTSTRAP_PACK"
    rm -f -- "$policy_tmp"
    log "bootstrap: generated Pack v2 at $BOOTSTRAP_PACK"
}

bootstrap_nginx() {
    if [ ! -f "$ACTIVE_CONF" ]; then
        write_bootstrap_pack
        local active_tmp
        active_tmp="$(mktemp "$NGINX_DIR/.active.conf.XXXXXX")"
        tmp_files+=("$active_tmp")
        cat > "$active_tmp" <<EOF
    waf_pack $BOOTSTRAP_PACK;
    waf_metrics_zone waf_metrics 1m;
    waf_ban_zone waf_ban 16m;
    waf_ban_sock /run/waf/ban.sock;
    waf_ban_state /run/waf/ban-state.bin;
    waf_ban_event_interval 60;
    server {
        listen 127.0.0.1:${status_port};
        server_name _;

        location = /__waf/status {
            allow 127.0.0.1;
            allow ::1;
            deny all;
            waf_status;
        }

        location = /__waf/metrics {
            allow 127.0.0.1;
            allow ::1;
            deny all;
            waf_metrics;
        }
    }
EOF
        chown root:waf "$active_tmp"
        chmod 0640 "$active_tmp"
        mv -f -- "$active_tmp" "$ACTIVE_CONF"
        log "bootstrap: created $ACTIVE_CONF with loopback diagnostics on 127.0.0.1:${status_port}"
    else
        log "nginx: reusing persisted $ACTIVE_CONF"
    fi

    if [ ! -f "$NGINX_CONF" ]; then
        local wrapper_tmp
        wrapper_tmp="$(mktemp "$NGINX_DIR/.nginx.conf.XXXXXX")"
        tmp_files+=("$wrapper_tmp")
        cat > "$wrapper_tmp" <<EOF
load_module "$NGINX_MODULE";
worker_processes 1;
pid "$NGINX_PID_FILE";
error_log "$NGINX_ERROR_LOG" info;
events {
    worker_connections 128;
}

http {
    client_body_temp_path "$NGINX_DIR/client_body_temp";
    proxy_temp_path "$NGINX_DIR/proxy_temp";
    fastcgi_temp_path "$NGINX_DIR/fastcgi_temp";
    uwsgi_temp_path "$NGINX_DIR/uwsgi_temp";
    scgi_temp_path "$NGINX_DIR/scgi_temp";
    client_body_buffer_size 1m;
    access_log off;
    waf_config_file "$ACTIVE_CONF";
    waf_config_dir "$NGINX_DIR/sites";
    include "$ACTIVE_CONF";
    include "$NGINX_DIR/sites/*.conf";
}
EOF
        chown root:waf "$wrapper_tmp"
        chmod 0640 "$wrapper_tmp"
        mv -f -- "$wrapper_tmp" "$NGINX_CONF"
        log "bootstrap: created $NGINX_CONF"
    else
        log "nginx: reusing persisted $NGINX_CONF"
    fi

    chown root:waf "$ACTIVE_CONF" "$NGINX_CONF"
    chmod 0640 "$ACTIVE_CONF" "$NGINX_CONF"

    local test_output
    if ! test_output="$("$NGINX_BIN" -t -c "$NGINX_CONF" -p "$NGINX_DIR" 2>&1)"; then
        log "ERROR: nginx -t failed: $test_output"
        exit 1
    fi
    log "nginx -t passed"
}

wait_for_condition() {
    local name="$1"
    local pid="$2"
    local attempts="$3"
    local interval="$4"
    local timeout_message="$5"
    shift 5
    local i

    for ((i = 0; i < attempts; i++)); do
        if "$@"; then
            return 0
        fi
        if [ -n "$pid" ] && ! kill -0 "$pid" 2>/dev/null; then
            log "ERROR: $name (pid $pid) exited during startup"
            return 1
        fi
        sleep "$interval"
    done
    log "ERROR: $timeout_message"
    return 1
}

socket_exists() {
    [ -S "$1" ]
}

wait_for_socket() {
    local name="$1"
    local path="$2"
    local pid="$3"
    local attempts="${4:-150}"

    wait_for_condition "$name" "$pid" "$attempts" 0.1 \
        "timed out waiting for $name socket $path" \
        socket_exists "$path"
}

http_ready() {
    curl -fsS --max-time 2 -o /dev/null "$1" 2>/dev/null
}

wait_for_nginx() {
    local url="$1"
    local pid="$2"

    wait_for_condition "nginx" "$pid" 125 0.2 \
        "timed out waiting for nginx status URL $url" \
        http_ready "$url"
}

control_health_url() {
    local listen="$1"
    local port="${listen##*:}"
    local host="${listen%:*}"
    case "$host" in
        "" | 0.0.0.0 | :: | "[::]" | localhost)
            host="127.0.0.1"
            ;;
    esac
    if [[ "$host" == *:* ]] && [[ "$host" != \[*\] ]]; then
        host="[$host]"
    fi
    printf 'http://%s:%s/healthz\n' "$host" "$port"
}

wait_for_control() {
    local listen="$1"
    local pid="$2"
    local url
    url="$(control_health_url "$listen")"

    wait_for_condition "control" "$pid" 150 0.2 \
        "timed out waiting for control health at $url" \
        http_ready "$url"
}

start_logd() {
    log "starting wafd logd as waf (uid $waf_uid)"
    setpriv --reuid=waf --regid=waf --init-groups \
        "$WAFD_BIN" logd --config "$CONFIG_FILE" &
    logd_pid=$!
    wait_for_socket "logd" "$EVENTS_SOCKET" "$logd_pid" || exit 1
    log "logd ready: $EVENTS_SOCKET"
}

start_nginx() {
    log "tailing nginx error log $NGINX_ERROR_LOG"
    tail -n +1 -F -- "$NGINX_ERROR_LOG" >&2 &
    tail_pid=$!

    log "starting nginx as root (workers run as www-data in group waf)"
    "$NGINX_BIN" -c "$NGINX_CONF" -p "$NGINX_DIR" -g 'daemon off;' &
    nginx_pid=$!
    if ! wait_for_nginx "$nginx_status_url" "$nginx_pid"; then
        tail -n 50 "$NGINX_ERROR_LOG" >&2 2>/dev/null || true
        exit 1
    fi
    log "nginx ready (status URL: $nginx_status_url)"
}

start_deployer() {
    log "starting wafd deployer as root (primary group waf)"
    setpriv --reuid=0 --regid=waf --clear-groups \
        "$WAFD_BIN" deployer --config "$CONFIG_FILE" \
        --nginx-binary "$NGINX_BIN" &
    deployer_pid=$!
    wait_for_socket "deployer" "$DEPLOYER_SOCKET" "$deployer_pid" || exit 1
    log "deployer ready: $DEPLOYER_SOCKET"
}

start_control() {
    log "starting wafd control as waf (uid $waf_uid)"
    setpriv --reuid=waf --regid=waf --init-groups \
        "$WAFD_BIN" control --config "$CONFIG_FILE" --ui-dir "$WEB_DIR" &
    control_pid=$!
    wait_for_control "$control_listen" "$control_pid" || exit 1
    log "control ready on $control_listen"
}

supervise() {
    local exited_pid=""
    local status=0
    local name=""

    while true; do
        if [ "$shutdown_requested" -eq 1 ]; then
            stop_all_services
            return 0
        fi

        exited_pid=""
        status=0
        set +e
        wait -n -p exited_pid \
            "$logd_pid" "$nginx_pid" "$deployer_pid" "$control_pid"
        status=$?
        set -e

        if [ "$shutdown_requested" -eq 1 ]; then
            stop_all_services
            return 0
        fi
        if [ -z "$exited_pid" ]; then
            log "ERROR: supervisor wait returned without a child pid (status $status)"
            stop_all_services
            return 1
        fi

        name="unknown"
        case "$exited_pid" in
            "$logd_pid") name="logd" ;;
            "$nginx_pid") name="nginx" ;;
            "$deployer_pid") name="deployer" ;;
            "$control_pid") name="control" ;;
        esac
        log "ERROR: $name (pid $exited_pid) exited unexpectedly with status $status"
        stop_all_services
        return 1
    done
}

main "$@"
