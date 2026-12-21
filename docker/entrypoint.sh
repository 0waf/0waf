#!/usr/bin/env bash
# Supervisor entrypoint for the single-container WAF appliance.
#
# Startup order: wafd logd -> nginx -> wafd deployer -> wafd control.
# Any unexpected child exit terminates the container non-zero so the Compose
# restart policy can restart it; SIGTERM/SIGINT stops children gracefully.

set -euo pipefail
umask 077

PATH="/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"
export PATH

readonly CONFIG_DIR="/etc/waf"
readonly CONFIG_FILE="/etc/waf/waf.yaml"
readonly NGINX_DIR="/etc/waf/nginx"
readonly NGINX_CONF="/etc/waf/nginx/nginx.conf"
readonly ACTIVE_CONF="/etc/waf/nginx/active.conf"
readonly NGINX_ERROR_LOG="/etc/waf/nginx/error.log"
readonly NGINX_PID_FILE="/etc/waf/nginx/nginx.pid"
readonly NGINX_TEMP_DIR="/run/waf-nginx"
readonly NGINX_MASTER_PID_FILE="/run/waf/nginx-master.pid"
readonly NGINX_BIN="/usr/local/sbin/nginx"
readonly NGINX_MODULE="/usr/local/nginx/modules/ngx_http_waf_module.so"
readonly WAFD_BIN="/usr/local/bin/wafd"
readonly WAF_EVAL_BIN="/usr/local/bin/waf-eval"
readonly WEB_DIR="/usr/share/waf/web"
readonly ADMIN_HASH_FILE="/var/lib/waf/admin-password.phc"
readonly INITIAL_PASSWORD_FILE="/var/lib/waf/initial-admin-password"
readonly CONTROL_DB_FILE="/var/lib/waf/control.db"
readonly EVENTS_DB_FILE="/var/lib/waf/events.db"
readonly BAN_STATE_FILE="/var/lib/waf/ban-state.bin"
readonly MASTER_KEY_FILE="/etc/waf/cert-master.key"
readonly BOOTSTRAP_PACK="/var/lib/waf/artifacts/packs/bootstrap.pack"
readonly RUNTIME_DIR="/run/waf"
readonly EVENTS_DIR="/run/waf-events"
readonly EVENTS_SOCKET="/run/waf-events/events.sock"
readonly LOG_FORWARD_DIR="/run/waf-log"
readonly LOG_FORWARD_SOCKET="/run/waf-log/forward.sock"
readonly LOG_CONTROL_SOCKET="/run/waf-log/control.sock"
readonly BAN_DIR="/run/waf-ban"
readonly BAN_SOCKET="/run/waf-ban/ban.sock"
readonly DEPLOYER_SOCKET="/run/waf/deployer.sock"
readonly DEPLOYER_SECRET_FILE="/run/waf/deployer.secret"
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
syslog_forward_ready=0
tmp_files=()
parsed_cidrs=()

log_send() {
    local level="$1"
    local message="$2"
    [ "$syslog_forward_ready" -eq 1 ] || return 0
    [ -x "$WAFD_BIN" ] || return 0
    printf '%s' "$message" | "$WAFD_BIN" log-send \
        --socket "$LOG_FORWARD_SOCKET" \
        --source entrypoint \
        --level "$level" \
        --pid "$$" >/dev/null 2>&1 || true
}

log() {
    local message="$*"
    printf '[waf-entrypoint] %s %s\n' \
        "$(date -u +%Y-%m-%dT%H:%M:%SZ)" "$message" >&2
    local level="info"
    case "$message" in
        ERROR:* | error:*) level="error" ;;
        WARN:* | warn:*) level="warn" ;;
    esac
    log_send "$level" "$message"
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
    if [ -L "$path" ]; then
        die "runtime directory must not be a symbolic link: $path"
    fi
    mkdir -p -- "$path"
    chown -- "$owner" "$path"
    chmod -- "$mode" "$path"
}

parse_uint_env() {
    local name="$1"
    local value="$2"

    if [[ ! "$value" =~ ^[0-9]+$ ]]; then
        die "$name must be a non-negative integer"
    fi
    REPLY=$((10#$value))
}

parse_cidr_list() {
    local name="$1"
    local raw="$2"
    local proxy
    local -a raw_proxies=()

    parsed_cidrs=()
    if [ -z "$raw" ]; then
        return 0
    fi
    IFS=',' read -r -a raw_proxies <<< "$raw"
    for proxy in "${raw_proxies[@]}"; do
        proxy="$(printf '%s' "$proxy" | sed -e 's/^[[:space:]]*//' -e 's/[[:space:]]*$//')"
        [ -n "$proxy" ] || continue
        if [[ ! "$proxy" =~ ^[0-9A-Fa-f:.]+/[0-9]{1,3}$ ]]; then
            die "$name contains an invalid CIDR entry: $proxy"
        fi
        parsed_cidrs+=("$proxy")
    done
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
    syslog_forward_ready=0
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
    ensure_worker_group_isolation
    if [ ! -x "$WAF_EVAL_BIN" ] || ! "$WAF_EVAL_BIN" --help >/dev/null 2>&1; then
        die "waf-eval is missing, not executable, or cannot start: $WAF_EVAL_BIN"
    fi

    prepare_runtime_dirs
    tighten_sensitive_files
    ensure_deployer_secret
    ensure_admin_credentials
    ensure_master_key
    write_config
    start_logd
    bootstrap_nginx
    start_nginx
    start_deployer
    start_control

    log "all services ready (logd -> nginx -> deployer -> control)"
    supervise
}

ensure_worker_group_isolation() {
    if ! getent group waf-events >/dev/null 2>&1; then
        die "waf-events group is missing from the image"
    fi
    if id -nG www-data | tr ' ' '\n' | grep -qx 'waf'; then
        log "removing legacy www-data membership in control-plane group waf"
        gpasswd -d www-data waf >/dev/null 2>&1 ||
            die "failed to remove www-data from group waf"
    fi
    if id -nG www-data | tr ' ' '\n' | grep -qx 'waf'; then
        die "www-data remains in group waf; refusing to start with control-plane access"
    fi
    if ! id -nG www-data | tr ' ' '\n' | grep -qx 'waf-events'; then
        log "adding www-data to group waf-events"
        usermod -aG waf-events www-data ||
            die "failed to add www-data to group waf-events"
    fi
    if ! id -nG www-data | tr ' ' '\n' | grep -qx 'waf-events'; then
        die "www-data is missing from group waf-events; event socket would be unreachable"
    fi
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
        "$RUNTIME_DIR|root:waf|0750"
        "$EVENTS_DIR|waf:waf-events|2750"
        "$LOG_FORWARD_DIR|waf:waf|0750"
        "$BAN_DIR|root:waf|0750"
        "$NGINX_TEMP_DIR|root:www-data|0710"
        "$NGINX_TEMP_DIR/client_body_temp|www-data:www-data|0700"
        "$NGINX_TEMP_DIR/proxy_temp|www-data:www-data|0700"
        "$NGINX_TEMP_DIR/fastcgi_temp|www-data:www-data|0700"
        "$NGINX_TEMP_DIR/uwsgi_temp|www-data:www-data|0700"
        "$NGINX_TEMP_DIR/scgi_temp|www-data:www-data|0700"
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

tighten_sensitive_files() {
    local -a file_specs=(
        "$ADMIN_HASH_FILE|root:root|0600"
        "$INITIAL_PASSWORD_FILE|root:root|0600"
        "$CONTROL_DB_FILE|waf:waf|0600"
        "${CONTROL_DB_FILE}-wal|waf:waf|0600"
        "${CONTROL_DB_FILE}-shm|waf:waf|0600"
        "${CONTROL_DB_FILE}-journal|waf:waf|0600"
        "$EVENTS_DB_FILE|waf:waf|0600"
        "${EVENTS_DB_FILE}-wal|waf:waf|0600"
        "${EVENTS_DB_FILE}-shm|waf:waf|0600"
        "${EVENTS_DB_FILE}-journal|waf:waf|0600"
        "$BAN_STATE_FILE|waf:waf|0600"
    )
    local spec path owner mode

    for spec in "${file_specs[@]}"; do
        IFS="|" read -r path owner mode <<< "$spec"
        [ -e "$path" ] || [ -L "$path" ] || continue
        if [ -L "$path" ]; then
            die "sensitive path must not be a symbolic link: $path"
        fi
        if [ ! -f "$path" ]; then
            die "sensitive path must be a regular file: $path"
        fi
        chown -- "$owner" "$path" ||
            die "failed to set owner on sensitive file: $path"
        chmod -- "$mode" "$path" ||
            die "failed to set mode on sensitive file: $path"
    done
}

ensure_deployer_secret() {
    local secret
    secret="$(generate_random_hex 32)"
    if [ "${#secret}" -ne 64 ]; then
        die "failed to generate a 32-byte deployer authentication secret"
    fi

    local secret_tmp
    secret_tmp="$(mktemp "$RUNTIME_DIR/.deployer-secret.XXXXXX")"
    tmp_files+=("$secret_tmp")
    printf '%s\n' "$secret" > "$secret_tmp"
    unset secret
    chown root:waf "$secret_tmp"
    chmod 0640 "$secret_tmp"
    mv -f -- "$secret_tmp" "$DEPLOYER_SECRET_FILE"
    chown root:waf "$DEPLOYER_SECRET_FILE"
    chmod 0640 "$DEPLOYER_SECRET_FILE"
}

ensure_admin_credentials() {
    if [ -s "$ADMIN_HASH_FILE" ]; then
        chown root:root "$ADMIN_HASH_FILE"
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
    chown root:root "$hash_tmp"
    chmod 0600 "$hash_tmp"

    local password_tmp
    password_tmp="$(mktemp /var/lib/waf/.initial-admin-password.XXXXXX)"
    tmp_files+=("$password_tmp")
    printf '%s\n' "$password" > "$password_tmp"
    chown root:root "$password_tmp"
    chmod 0600 "$password_tmp"
    unset password

    mv -f -- "$hash_tmp" "$ADMIN_HASH_FILE"
    mv -f -- "$password_tmp" "$INITIAL_PASSWORD_FILE"
    chown root:root "$ADMIN_HASH_FILE" "$INITIAL_PASSWORD_FILE"
    chmod 0600 "$ADMIN_HASH_FILE" "$INITIAL_PASSWORD_FILE"

    log "first-run: created admin user 'admin' (password hash persisted at $ADMIN_HASH_FILE)"
    if [ "$generated" -eq 1 ]; then
        log "first-run: WAFD_ADMIN_PASSWORD was not set; generated a random initial password"
    else
        log "first-run: initial password was taken from WAFD_ADMIN_PASSWORD"
    fi
    log "first-run: read the initial password inside the container with: docker compose exec waf cat $INITIAL_PASSWORD_FILE (removed after the first successful login)"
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
    local event_database="$7"
    local max_db_bytes="$8"
    local max_event_rows="$9"
    local audit_retention_days="${10}"
    local audit_max_rows="${11}"
    local allow_insecure="${12}"
    shift 12
    local -a trusted_proxies=("$@")
    local -a control_trusted_proxies=()
    parse_cidr_list WAF_CONTROL_TRUSTED_PROXIES "${WAF_CONTROL_TRUSTED_PROXIES:-}"
    if [ "${#parsed_cidrs[@]}" -gt 0 ]; then
        control_trusted_proxies=("${parsed_cidrs[@]}")
    fi

    # wafd merges this partial config over internal/config.Default(); only
    # container-specific overrides and environment-driven values are emitted.
    printf 'control:\n'
    printf '  listen: "%s"\n' "$control_listen"
    printf '  allow_insecure: %s\n' "$allow_insecure"
    printf '  waf_eval: %s\n' "$WAF_EVAL_BIN"
    if [ "${#control_trusted_proxies[@]}" -eq 0 ]; then
        printf '  trusted_proxies: []\n'
    else
        printf '  trusted_proxies:\n'
        local control_proxy
        for control_proxy in "${control_trusted_proxies[@]}"; do
            printf '    - "%s"\n' "$control_proxy"
        done
    fi
    printf '  auth:\n'
    printf '    enabled: true\n'
    printf "    password_hash: '%s'\n" "$password_hash"
    printf '    cookie_secure: %s\n' "$cookie_secure"
    printf '    initial_password_file: %s\n' "$INITIAL_PASSWORD_FILE"
    printf '  audit:\n'
    printf '    retention_days: %s\n' "$audit_retention_days"
    printf '    max_rows: %s\n' "$audit_max_rows"
    printf '  certificates:\n'
    printf '    master_key_file: %s\n' "$MASTER_KEY_FILE"
    printf '    materialize_dir: /var/lib/waf/artifacts/certs\n'
    printf 'deployer:\n'
    printf '  status_url: "%s"\n' "$nginx_status_url"
    printf '  nginx_module: %s\n' "$NGINX_MODULE"
    printf '  nginx_status_url: "%s"\n' "$nginx_status_url"
    printf '  nginx_temp_root: %s\n' "$NGINX_TEMP_DIR"
    printf '  allowed_uids:\n'
    printf '    - %s\n' "$waf_uid"
    printf '  allowed_server_uids:\n'
    printf '    - 0\n'
    printf '  auth_secret_file: %s\n' "$DEPLOYER_SECRET_FILE"
    printf 'logd:\n'
    printf '  socket: %s\n' "$EVENTS_SOCKET"
    printf '  forward_socket: %s\n' "$LOG_FORWARD_SOCKET"
    printf '  control_socket: %s\n' "$LOG_CONTROL_SOCKET"
    printf '  event_database: %s\n' "$event_database"
    printf '  request_samples: %s\n' "$request_samples"
    printf '  max_database_bytes: %s\n' "$max_db_bytes"
    printf '  max_event_rows: %s\n' "$max_event_rows"
    printf 'nginx:\n'
    printf '  event_socket: %s\n' "$EVENTS_SOCKET"
    printf '  cc_zone_name: waf_cc\n'
    printf '  cc_zone_size: 16m\n'
    printf '  ban_zone_name: waf_ban\n'
    printf '  ban_zone_size: 16m\n'
    printf '  ban_socket: %s\n' "$BAN_SOCKET"
    printf '  ban_state: %s\n' "$BAN_STATE_FILE"
    printf '  ban_server_uid: 0\n'
    printf '  ban_master_pid_file: %s\n' "$NGINX_MASTER_PID_FILE"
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
    render_syslog_yaml
}

validate_syslog_path_env() {
    local name="$1"
    local value="$2"

    [ -z "$value" ] && return 0
    if [[ ! "$value" =~ ^/[A-Za-z0-9._+/-]+$ ]] ||
        [[ "$value" == *"/../"* ]] ||
        [[ "$value" == *"/.." ]] ||
        [[ "$value" == *"//"* ]] ||
        [[ "$value" == *"/./"* ]] ||
        [[ "$value" == *"/." ]] ||
        [[ "$value" == */ ]]; then
        die "$name must be an absolute clean path without unsupported characters"
    fi
}

render_syslog_yaml() {
    local enabled transport address facility hostname max_message_bytes timeout
    local queue_capacity queue_max_bytes events audit ops
    local ops_min_level ops_wafd ops_nginx ops_entrypoint
    local tls_server_name tls_ca_file tls_client_cert_file tls_client_key_file
    local tls_insecure_skip_verify

    parse_bool_env WAF_SYSLOG_ENABLED "${WAF_SYSLOG_ENABLED:-false}"
    enabled="$REPLY"

    transport="${WAF_SYSLOG_TRANSPORT:-}"
    case "$transport" in
        "" | udp | tcp | tls) ;;
        *) die "WAF_SYSLOG_TRANSPORT must be udp, tcp, or tls" ;;
    esac

    address="${WAF_SYSLOG_ADDRESS:-}"
    if [ -n "$address" ]; then
        if [[ ! "$address" =~ ^[][A-Za-z0-9._:-]+$ ]] ||
            [[ "$address" != *:* ]]; then
            die "WAF_SYSLOG_ADDRESS must be a host:port address without unsupported characters"
        fi
    fi

    facility="${WAF_SYSLOG_FACILITY:-local0}"
    case "$facility" in
        kern | user | mail | daemon | auth | syslog | lpr | news | uucp | \
            cron | authpriv | ftp | local0 | local1 | local2 | local3 | \
            local4 | local5 | local6 | local7) ;;
        *) die "WAF_SYSLOG_FACILITY must be a standard RFC 5424 facility name" ;;
    esac

    hostname="${WAF_SYSLOG_HOSTNAME:-}"
    if [ -n "$hostname" ]; then
        if [ "${#hostname}" -gt 255 ]; then
            die "WAF_SYSLOG_HOSTNAME must not exceed 255 characters"
        fi
        if [[ ! "$hostname" =~ ^[!-~]+$ ]]; then
            die "WAF_SYSLOG_HOSTNAME must contain printable ASCII without whitespace"
        fi
    fi
    local hostname_yaml="${hostname//\\/\\\\}"
    hostname_yaml="${hostname_yaml//\"/\\\"}"

    parse_uint_env WAF_SYSLOG_MAX_MESSAGE_BYTES \
        "${WAF_SYSLOG_MAX_MESSAGE_BYTES:-33792}"
    max_message_bytes="$REPLY"
    parse_uint_env WAF_SYSLOG_QUEUE_CAPACITY \
        "${WAF_SYSLOG_QUEUE_CAPACITY:-2048}"
    queue_capacity="$REPLY"
    parse_uint_env WAF_SYSLOG_QUEUE_MAX_BYTES \
        "${WAF_SYSLOG_QUEUE_MAX_BYTES:-8388608}"
    queue_max_bytes="$REPLY"

    timeout="${WAF_SYSLOG_TIMEOUT:-5s}"
    if [[ ! "$timeout" =~ ^[0-9]+(\.[0-9]+)?(ms|s)$ ]]; then
        die "WAF_SYSLOG_TIMEOUT must be a Go duration such as 5s or 500ms"
    fi

    parse_bool_env WAF_SYSLOG_SOURCE_EVENTS "${WAF_SYSLOG_SOURCE_EVENTS:-true}"
    events="$REPLY"
    parse_bool_env WAF_SYSLOG_SOURCE_AUDIT "${WAF_SYSLOG_SOURCE_AUDIT:-false}"
    audit="$REPLY"
    parse_bool_env WAF_SYSLOG_SOURCE_OPS "${WAF_SYSLOG_SOURCE_OPS:-false}"
    ops="$REPLY"

    ops_min_level="${WAF_SYSLOG_OPS_MIN_LEVEL:-info}"
    case "$ops_min_level" in
        debug | info | warn | error) ;;
        *) die "WAF_SYSLOG_OPS_MIN_LEVEL must be debug, info, warn, or error" ;;
    esac
    parse_bool_env WAF_SYSLOG_OPS_WAFD "${WAF_SYSLOG_OPS_WAFD:-true}"
    ops_wafd="$REPLY"
    parse_bool_env WAF_SYSLOG_OPS_NGINX "${WAF_SYSLOG_OPS_NGINX:-true}"
    ops_nginx="$REPLY"
    parse_bool_env WAF_SYSLOG_OPS_ENTRYPOINT "${WAF_SYSLOG_OPS_ENTRYPOINT:-true}"
    ops_entrypoint="$REPLY"

    tls_server_name="${WAF_SYSLOG_TLS_SERVER_NAME:-}"
    if [ -n "$tls_server_name" ] &&
        [[ ! "$tls_server_name" =~ ^[][A-Za-z0-9._:-]+$ ]]; then
        die "WAF_SYSLOG_TLS_SERVER_NAME contains unsupported characters"
    fi
    tls_ca_file="${WAF_SYSLOG_TLS_CA_FILE:-}"
    validate_syslog_path_env WAF_SYSLOG_TLS_CA_FILE "$tls_ca_file"
    tls_client_cert_file="${WAF_SYSLOG_TLS_CLIENT_CERT_FILE:-}"
    validate_syslog_path_env WAF_SYSLOG_TLS_CLIENT_CERT_FILE "$tls_client_cert_file"
    tls_client_key_file="${WAF_SYSLOG_TLS_CLIENT_KEY_FILE:-}"
    validate_syslog_path_env WAF_SYSLOG_TLS_CLIENT_KEY_FILE "$tls_client_key_file"
    parse_bool_env WAF_SYSLOG_TLS_INSECURE_SKIP_VERIFY \
        "${WAF_SYSLOG_TLS_INSECURE_SKIP_VERIFY:-false}"
    tls_insecure_skip_verify="$REPLY"

    printf 'syslog:\n'
    printf '  enabled: %s\n' "$enabled"
    printf '  transport: "%s"\n' "$transport"
    printf '  address: "%s"\n' "$address"
    printf '  facility: "%s"\n' "$facility"
    printf '  hostname: "%s"\n' "$hostname_yaml"
    printf '  max_message_bytes: %s\n' "$max_message_bytes"
    printf '  timeout: "%s"\n' "$timeout"
    printf '  queue_capacity: %s\n' "$queue_capacity"
    printf '  queue_max_bytes: %s\n' "$queue_max_bytes"
    printf '  sources:\n'
    printf '    events: %s\n' "$events"
    printf '    audit: %s\n' "$audit"
    printf '    ops:\n'
    printf '      enabled: %s\n' "$ops"
    printf '      min_level: "%s"\n' "$ops_min_level"
    printf '      wafd: %s\n' "$ops_wafd"
    printf '      nginx: %s\n' "$ops_nginx"
    printf '      entrypoint: %s\n' "$ops_entrypoint"
    printf '      nginx_log_file: "%s"\n' "$NGINX_ERROR_LOG"
    printf '  tls:\n'
    printf '    server_name: "%s"\n' "$tls_server_name"
    printf '    ca_file: "%s"\n' "$tls_ca_file"
    printf '    client_cert_file: "%s"\n' "$tls_client_cert_file"
    printf '    client_key_file: "%s"\n' "$tls_client_key_file"
    printf '    insecure_skip_verify: %s\n' "$tls_insecure_skip_verify"
}

write_config() {
    control_listen="${WAF_CONTROL_LISTEN:-}"
    if [ -z "$control_listen" ]; then
        validate_port WAF_CONTROL_PORT "${WAF_CONTROL_PORT:-8443}"
        control_listen="127.0.0.1:$REPLY"
    fi
    validate_port WAF_STATUS_PORT "${WAF_STATUS_PORT:-18080}"
    status_port="$REPLY"

    local event_database_file="${WAF_EVENT_DATABASE:-$EVENTS_DB_FILE}"
    if [[ ! "$event_database_file" =~ ^/[A-Za-z0-9._/-]+$ ]] ||
        [[ "$event_database_file" == *"/../"* ]] ||
        [[ "$event_database_file" == *"/.." ]] ||
        [[ "$event_database_file" == *"//"* ]] ||
        [[ "$event_database_file" == *"/./"* ]] ||
        [[ "$event_database_file" == *"/." ]] ||
        [[ "$event_database_file" == */ ]]; then
        die "WAF_EVENT_DATABASE must be an absolute clean path without unsupported characters"
    fi
    local event_database_dir
    event_database_dir="$(dirname -- "$event_database_file")"
    case "$event_database_dir" in
        /var/lib/waf | /var/lib/waf/*)
            ensure_dir "$event_database_dir" "waf:waf" 0750
            ;;
        *)
            if [ -L "$event_database_dir" ] || [ ! -d "$event_database_dir" ]; then
                die "WAF_EVENT_DATABASE directory must already exist as a real directory or be under /var/lib/waf"
            fi
            ;;
    esac
    local event_candidate
    local event_suffix
    for event_suffix in "" "-wal" "-shm" "-journal"; do
        event_candidate="${event_database_file}${event_suffix}"
        [ -e "$event_candidate" ] || [ -L "$event_candidate" ] || continue
        if [ -L "$event_candidate" ]; then
            die "sensitive path must not be a symbolic link: $event_candidate"
        fi
        if [ ! -f "$event_candidate" ]; then
            die "sensitive path must be a regular file: $event_candidate"
        fi
        chown waf:waf "$event_candidate"
        chmod 0600 "$event_candidate"
    done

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
    parse_bool_env WAF_COOKIE_SECURE "${WAF_COOKIE_SECURE:-true}"
    cookie_secure="$REPLY"

    local allow_insecure
    parse_bool_env WAF_CONTROL_ALLOW_INSECURE "${WAF_CONTROL_ALLOW_INSECURE:-false}"
    allow_insecure="$REPLY"
    if [ "$allow_insecure" = "true" ]; then
        log "WARN: WAF_CONTROL_ALLOW_INSECURE=true; plain HTTP control access is enabled (trusted networks only)"
    fi

    local request_samples
    parse_bool_env WAF_LOG_REQUEST_SAMPLES "${WAF_LOG_REQUEST_SAMPLES:-true}"
    request_samples="$REPLY"

    local max_db_bytes
    parse_uint_env WAF_LOG_MAX_DB_BYTES "${WAF_LOG_MAX_DB_BYTES:-268435456}"
    max_db_bytes="$REPLY"

    local max_event_rows
    parse_uint_env WAF_LOG_MAX_EVENT_ROWS "${WAF_LOG_MAX_EVENT_ROWS:-200000}"
    max_event_rows="$REPLY"

    local audit_retention_days
    parse_uint_env WAF_AUDIT_RETENTION_DAYS "${WAF_AUDIT_RETENTION_DAYS:-90}"
    audit_retention_days="$REPLY"

    local audit_max_rows
    parse_uint_env WAF_AUDIT_MAX_ROWS "${WAF_AUDIT_MAX_ROWS:-200000}"
    audit_max_rows="$REPLY"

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

    local -a trusted_proxies=()
    parse_cidr_list WAF_TRUSTED_PROXIES "${WAF_TRUSTED_PROXIES:-}"
    if [ "${#parsed_cidrs[@]}" -gt 0 ]; then
        trusted_proxies=("${parsed_cidrs[@]}")
    fi
    parse_cidr_list WAF_CONTROL_TRUSTED_PROXIES "${WAF_CONTROL_TRUSTED_PROXIES:-}"
    if [ -n "${WAF_CONTROL_TRUSTED_PROXIES:-}" ]; then
        log "control trusted proxies: ${WAF_CONTROL_TRUSTED_PROXIES}"
    elif [ "$cookie_secure" = "true" ]; then
        log "control trusted proxies: none; remote HTTPS access requires an explicitly listed reverse proxy"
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
        "$event_database_file" \
        "$max_db_bytes" \
        "$max_event_rows" \
        "$audit_retention_days" \
        "$audit_max_rows" \
        "$allow_insecure" \
        "${trusted_proxies[@]}" > "$yaml_tmp"

    chown root:waf "$yaml_tmp"
    chmod 0440 "$yaml_tmp"
    mv -f -- "$yaml_tmp" "$CONFIG_FILE"
    chown root:waf "$CONFIG_FILE"
    chmod 0440 "$CONFIG_FILE"

    printf '%s\n' "$(control_health_url "$control_listen")" \
        > "$CONTROL_HEALTH_FILE"
    chown root:waf "$CONTROL_HEALTH_FILE"
    chmod 0440 "$CONTROL_HEALTH_FILE"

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

migrate_legacy_active_conf() {
    [ -f "$ACTIVE_CONF" ] || return 0
    local active_tmp
    active_tmp="$(mktemp "$NGINX_DIR/.active.conf.migrate.XXXXXX")"
    tmp_files+=("$active_tmp")
    sed \
        -e 's#waf_event_socket /run/waf/events\.sock;#waf_event_socket /run/waf-events/events.sock;#' \
        -e 's#waf_ban_sock /run/waf/ban\.sock;#waf_ban_sock /run/waf-ban/ban.sock;#' \
        -e 's#waf_ban_state /run/waf/ban-state\.bin;#waf_ban_state /var/lib/waf/ban-state.bin;#' \
        "$ACTIVE_CONF" > "$active_tmp"
    if ! cmp -s "$ACTIVE_CONF" "$active_tmp"; then
        chown root:waf "$active_tmp"
        chmod 0640 "$active_tmp"
        mv -f -- "$active_tmp" "$ACTIVE_CONF"
        log "migrated legacy socket paths in $ACTIVE_CONF"
    else
        rm -f -- "$active_tmp"
    fi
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
    waf_ban_sock $BAN_SOCKET;
    waf_ban_state $BAN_STATE_FILE;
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
        migrate_legacy_active_conf
        log "nginx: reusing persisted $ACTIVE_CONF"
    fi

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
    client_body_temp_path "$NGINX_TEMP_DIR/client_body_temp";
    proxy_temp_path "$NGINX_TEMP_DIR/proxy_temp";
    fastcgi_temp_path "$NGINX_TEMP_DIR/fastcgi_temp";
    uwsgi_temp_path "$NGINX_TEMP_DIR/uwsgi_temp";
    scgi_temp_path "$NGINX_TEMP_DIR/scgi_temp";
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
    log "nginx: wrote generated $NGINX_CONF"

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
    wait_for_socket "logd forward" "$LOG_FORWARD_SOCKET" "$logd_pid" || exit 1
    wait_for_socket "logd control" "$LOG_CONTROL_SOCKET" "$logd_pid" || exit 1
    syslog_forward_ready=1
    log "logd ready: $EVENTS_SOCKET"
}

start_nginx() {
    log "tailing nginx error log $NGINX_ERROR_LOG"
    tail -n +1 -F -- "$NGINX_ERROR_LOG" >&2 &
    tail_pid=$!

    log "starting nginx as root (workers run as www-data with only waf-events group access)"
    "$NGINX_BIN" -c "$NGINX_CONF" -p "$NGINX_DIR" -g 'daemon off;' &
    nginx_pid=$!
    local pid_tmp
    pid_tmp="$(mktemp "$RUNTIME_DIR/.nginx-master.pid.XXXXXX")"
    tmp_files+=("$pid_tmp")
    printf '%s\n' "$nginx_pid" > "$pid_tmp"
    chown root:waf "$pid_tmp"
    chmod 0640 "$pid_tmp"
    mv -f -- "$pid_tmp" "$NGINX_MASTER_PID_FILE"
    chown root:waf "$NGINX_MASTER_PID_FILE"
    chmod 0640 "$NGINX_MASTER_PID_FILE"
    if ! wait_for_nginx "$nginx_status_url" "$nginx_pid"; then
        tail -n 50 "$NGINX_ERROR_LOG" >&2 2>/dev/null || true
        exit 1
    fi
    log "nginx ready (status URL: $nginx_status_url)"
}

start_deployer() {
    log "starting wafd deployer as root (primary group waf; response authentication enabled)"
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
