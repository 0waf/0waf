#!/bin/sh
# Test-only wrapper used by scripts/e2e-reload-failure.py.
# It injects one-shot "nginx -s reload" failures when the marker exists.

REAL="/usr/local/sbin/nginx.real"
MARKER="${WAF_E2E_RELOAD_FAULT_MARKER:-/e2e-state/reload-fault}"

for arg in "$@"; do
    if [ "$arg" = "reload" ] && [ -f "$MARKER" ]; then
        rm -f "$MARKER"
        printf 'waf-e2e: injected nginx reload failure\n' >&2
        exit 1
    fi
done

exec "$REAL" "$@"
