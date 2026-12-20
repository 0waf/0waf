# Shared long-option parsing helpers for WAF shell scripts (bash).
# Source from scripts after defining the script-specific error helpers.

# Exits with the conventional usage-error status (2). Callers pass their own
# message prefix and text so existing diagnostics stay unchanged.
waf_usage_error() {
    local prefix="$1"
    shift
    printf '%s: error: %s\n' "$prefix" "$*" >&2
    exit 2
}

# Parses one long option that takes a value.
# Arguments: <arg> <next> <remaining-count> <allowed-name>...
# Supports --name VALUE and --name=VALUE for names in the allowed list.
# On success sets WAF_OPT_NAME, WAF_OPT_VALUE, WAF_OPT_SHIFT and returns 0.
# Returns 2 when the value is missing, 1 when the option is not recognized.
waf_parse_long_option() {
    local arg="$1"
    local next="${2-}"
    local remaining="$3"
    local allowed name

    shift 3
    case "$arg" in
        --?*=*)
            name="${arg%%=*}"
            name="${name#--}"
            for allowed in "$@"; do
                if [ "$name" = "$allowed" ]; then
                    WAF_OPT_NAME="$name"
                    WAF_OPT_VALUE="${arg#*=}"
                    WAF_OPT_SHIFT=1
                    return 0
                fi
            done
            ;;
        --?*)
            name="${arg#--}"
            for allowed in "$@"; do
                if [ "$name" = "$allowed" ]; then
                    WAF_OPT_NAME="$name"
                    if [ "$remaining" -lt 2 ] || [[ "$next" == --?* ]]; then
                        WAF_OPT_VALUE=""
                        WAF_OPT_SHIFT=0
                        return 2
                    fi
                    WAF_OPT_VALUE="$next"
                    WAF_OPT_SHIFT=2
                    return 0
                fi
            done
            ;;
    esac
    return 1
}
