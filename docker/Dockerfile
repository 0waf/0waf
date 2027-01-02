# syntax=docker/dockerfile:1

# Single-node WAF appliance image.
#
# Build stages:
#   web-builder    Node 24 + pnpm 12.26.0 -> /src/web/dist
#   go-builder     Go 1.26.12 -> static /out/wafd
#   libwaf-tools   Fixed 0waf/libwaf-tools image -> /usr/local/bin/waf-eval
#   geoip-builder  Downloads DB-IP Lite MMDB from ip-location-db and verifies
#                  the pinned SHA-256 -> /out/geoip/ip-country.mmdb
#   runtime        Fixed 0waf/libwaf image (NGINX + ngx_http_waf_module.so) plus
#                  wafd, web console, waf-eval, GeoIP data, notices, and the
#                  supervisor entrypoint
#
# GeoIP data is DB-IP Lite (dbip-country.mmdb) published by ip-location-db
# under CC BY 4.0. Attribution: IP Geolocation by DB-IP (https://db-ip.com).
# The default URL uses ip-location-db's rolling "latest" release; when upstream
# refreshes it, this build fails until GEOIP_DB_SHA256 is updated (see
# docker/geoip/README.md).
#
# Base image digests are pinned from libwaf.lock.json. Local development can
# override them with --build-arg LIBWAF_IMAGE=... and
# --build-arg LIBWAF_TOOLS_IMAGE=....
#
# Official release builds inject the Ed25519 feed public key at build time
# (single-line hex or base64, not PEM). An empty value keeps the public build
# fail-closed with no default key:
#   docker build \
#     --build-arg WAF_RULE_FEED_DEFAULT_PUBLIC_KEY=<hex-or-base64> \
#     --build-arg WAF_RULE_FEED_DEFAULT_KEY_ID=v1 \
#     -f docker/Dockerfile -t 0waf:latest .
#
# Optional proxy arguments (empty by default; never commit proxy addresses):
#   docker build --build-arg HTTP_PROXY=... --build-arg HTTPS_PROXY=... \
#     --build-arg NO_PROXY=... -f docker/Dockerfile -t 0waf:dev .

ARG LIBWAF_IMAGE=0waf/libwaf@sha256:41c3b4238a406514427dbf88c4537b4810940ab474919ebcd1d2b05a6ad1192e
ARG LIBWAF_TOOLS_IMAGE=0waf/libwaf-tools@sha256:5936977f4443e981567c50555bc7a460411d2dfdbd98c5ce27a40c49b0af7b53
ARG GEOIP_DB_URL=https://github.com/sapics/ip-location-db/releases/download/latest/dbip-country.mmdb
ARG GEOIP_DB_SHA256=c957fd70386537b99049df341cfb222d963dcf0ac3356f26ffd3476bac270786

# Public base image tags resolved to verified multi-arch index digests on
# 2026-12-21. Refresh all three deliberately when upgrading; do not replace
# with mutable tags.
FROM node:26-trixie-slim@sha256:a74d637856659a6f5bb7e8e815a0c9c0be1901711ae0d0279c1e8a53e8d0c27e AS web-builder
WORKDIR /src/web

COPY web/package.json web/pnpm-lock.yaml web/pnpm-workspace.yaml ./
RUN npm install --global pnpm@12.26.0
RUN pnpm install --frozen-lockfile

COPY web/ ./
RUN pnpm build

FROM golang:1.26.12-trixie@sha256:b2c8c53becd3d01a624909c470eb30447fd04bbdd6785b24dfc6ec9842f73045 AS go-builder
WORKDIR /src

ARG WAF_RULE_FEED_DEFAULT_PUBLIC_KEY=""
ARG WAF_RULE_FEED_DEFAULT_KEY_ID="v1"
ARG WAF_FEEDBACK_DEFAULT_URL=""

COPY go.mod go.sum ./
RUN go mod download

COPY cmd ./cmd
COPY internal ./internal
COPY pkg ./pkg
COPY rules ./rules
RUN set -eu; \
    ldflags="-s -w"; \
    if [ -n "${WAF_FEEDBACK_DEFAULT_URL}" ]; then \
        case "${WAF_FEEDBACK_DEFAULT_URL}" in \
            http://127.0.0.1:*|https://*) ;; \
            *) \
                echo "WAF_FEEDBACK_DEFAULT_URL must be HTTPS or a loopback test URL" >&2; \
                exit 1 ;; \
        esac; \
        case "${WAF_FEEDBACK_DEFAULT_URL}" in \
            *[\"\'\ ]*) \
                echo "WAF_FEEDBACK_DEFAULT_URL must not contain spaces or quotes" >&2; \
                exit 1 ;; \
        esac; \
        ldflags="${ldflags} -X github.com/0waf/0waf/internal/buildinfo.DefaultFeedbackURL=${WAF_FEEDBACK_DEFAULT_URL}"; \
    fi; \
    if [ -n "${WAF_RULE_FEED_DEFAULT_PUBLIC_KEY}" ]; then \
        case "${WAF_RULE_FEED_DEFAULT_PUBLIC_KEY}" in \
            *[!A-Za-z0-9+/=_-]*) \
                echo "WAF_RULE_FEED_DEFAULT_PUBLIC_KEY must be single-line hex/base64" >&2; \
                exit 1 ;; \
        esac; \
        key_id="${WAF_RULE_FEED_DEFAULT_KEY_ID:-v1}"; \
        case "${key_id}" in \
            ""|*[!A-Za-z0-9._-]*) \
                echo "WAF_RULE_FEED_DEFAULT_KEY_ID is invalid" >&2; \
                exit 1 ;; \
        esac; \
        ldflags="${ldflags} -X github.com/0waf/0waf/internal/rulefeed.buildDefaultKeyID=${key_id} -X github.com/0waf/0waf/internal/rulefeed.buildDefaultPublicKey=${WAF_RULE_FEED_DEFAULT_PUBLIC_KEY}"; \
    fi; \
    CGO_ENABLED=0 GOTOOLCHAIN=local \
        go build -trimpath -buildvcs=false \
            -ldflags="${ldflags}" -o /out/wafd ./cmd/wafd

FROM ${LIBWAF_TOOLS_IMAGE} AS libwaf-tools

FROM debian:trixie-slim@sha256:faa19aad47c2bab02ff384beff2e98af8a452d6a089015a639b502e123d48979 AS geoip-builder
ARG GEOIP_DB_URL
ARG GEOIP_DB_SHA256

RUN set -eu; \
    DEBIAN_FRONTEND=noninteractive apt-get update \
    && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
       ca-certificates curl \
    && rm -rf /var/lib/apt/lists/*; \
    install -d -m 0755 /out/geoip; \
    curl -fsSL --retry 3 --retry-delay 2 -o /out/geoip/ip-country.mmdb "${GEOIP_DB_URL}"; \
    printf '%s  %s\n' "${GEOIP_DB_SHA256}" /out/geoip/ip-country.mmdb | sha256sum -c -; \
    chmod 0644 /out/geoip/ip-country.mmdb; \
    test -s /out/geoip/ip-country.mmdb; \
    tail -c 262144 /out/geoip/ip-country.mmdb | grep -Faq 'MaxMind.com'; \
    tail -c 262144 /out/geoip/ip-country.mmdb | grep -Faq 'ip-location-db - dbip-country'

FROM ${LIBWAF_IMAGE} AS runtime

# Runtime libraries only. The libwaf base image provides NGINX, the dynamic WAF
# module, and its matching runtime libraries; these packages keep the 0waf
# runtime contract (setpriv for the entrypoint, curl for health/readiness
# probes, CA certificates for outbound TLS, and the system libraries used by
# waf-eval and the NGINX module).
RUN DEBIAN_FRONTEND=noninteractive apt-get update \
    && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
       ca-certificates curl libmaxminddb0 libpcre2-8-0 libssl3t64 \
       libvectorscan5 util-linux zlib1g \
    && rm -rf /var/lib/apt/lists/*

# Fixed appliance accounts: waf (999:999) owns server-side state and www-data
# (33:33) runs NGINX workers. Workers are never members of the control-plane
# group waf; they join only the dedicated waf-events group so they can write to
# the event socket while remaining unable to read /etc/waf, /var/lib/waf, or
# control-plane sockets.
RUN groupadd --system --gid 999 waf \
    && useradd --system --uid 999 --gid waf --home-dir /var/lib/waf \
       --no-create-home --shell /usr/sbin/nologin waf \
    && { getent group waf-events >/dev/null || groupadd --system waf-events; } \
    && if ! getent passwd www-data >/dev/null; then \
         groupadd --system --gid 33 www-data \
         && useradd --system --uid 33 --gid www-data --home-dir /var/www \
            --no-create-home --shell /usr/sbin/nologin www-data; \
       fi \
    && usermod -aG waf-events www-data \
    && install -d -m 0755 /usr/local/nginx/modules /usr/share/doc/0waf \
    && install -d -m 0750 -o root -g waf \
       /etc/waf /etc/waf/nginx /etc/waf/nginx/sites \
       /etc/waf/nginx/staging /etc/waf/nginx/history \
       /etc/waf/packs /etc/waf/certs /etc/waf/geoip /etc/waf/templates \
       /etc/waf/nginx/logs \
    && install -d -m 0750 -o waf -g waf \
       /var/lib/waf /var/lib/waf/artifacts /var/lib/waf/backups \
       /var/log/waf /var/log/waf/events \
    && install -d -m 0750 -o root -g waf /run/waf \
    && install -d -m 2750 -o waf -g waf-events /run/waf-events \
    && install -d -m 0750 -o waf -g waf /run/waf-log \
    && install -d -m 0750 -o root -g waf /run/waf-ban \
    && install -d -m 0710 -o root -g www-data /run/waf-nginx \
    && install -d -m 0700 -o www-data -g www-data \
       /run/waf-nginx/client_body_temp /run/waf-nginx/proxy_temp \
       /run/waf-nginx/fastcgi_temp /run/waf-nginx/uwsgi_temp \
       /run/waf-nginx/scgi_temp \
    && install -d -m 0755 /usr/share/waf/web

COPY --from=go-builder /out/wafd /usr/local/bin/wafd
COPY --from=libwaf-tools /usr/local/bin/waf-eval /usr/local/bin/waf-eval
COPY --from=web-builder /src/web/dist/ /usr/share/waf/web/
COPY --from=geoip-builder /out/geoip/ip-country.mmdb /etc/waf/geoip/ip-country.mmdb
COPY docker/entrypoint.sh /usr/local/bin/waf-entrypoint
COPY docker/geoip/NOTICE.txt /usr/share/doc/0waf/geoip-NOTICE.txt

RUN set -eu; \
    chmod 0755 /usr/local/bin/wafd /usr/local/bin/waf-eval \
        /usr/local/sbin/nginx /usr/local/bin/waf-entrypoint; \
    chmod 0644 /usr/local/nginx/modules/ngx_http_waf_module.so \
        /usr/share/doc/0waf/geoip-NOTICE.txt; \
    test -s /etc/waf/geoip/ip-country.mmdb; \
    grep -Faq 'MaxMind.com' /etc/waf/geoip/ip-country.mmdb; \
    chown root:waf /etc/waf/geoip/ip-country.mmdb; \
    chmod 0640 /etc/waf/geoip/ip-country.mmdb; \
    test ! -e /usr/local/bin/waf-pack-check; \
    grep -Fq 'IP Geolocation by DB-IP (https://db-ip.com)' /usr/share/doc/0waf/geoip-NOTICE.txt; \
    grep -Fq 'https://creativecommons.org/licenses/by/4.0/' /usr/share/doc/0waf/geoip-NOTICE.txt; \
    chmod -R a+rX /usr/share/waf/web; \
    ldd /usr/local/bin/waf-eval /usr/local/sbin/nginx \
        /usr/local/nginx/modules/ngx_http_waf_module.so > /tmp/ldd.txt; \
    if grep -q 'not found' /tmp/ldd.txt; then \
        cat /tmp/ldd.txt >&2; \
        rm -f /tmp/ldd.txt; \
        exit 1; \
    fi; \
    rm -f /tmp/ldd.txt; \
    /usr/local/bin/wafd help >/dev/null; \
    /usr/local/bin/waf-eval --help >/dev/null

# Host networking only: run with `--network host` (or `network_mode: host`).
# Do not publish ports with `-p`; console and business listeners bind host
# ports directly. No EXPOSE metadata is declared because ports are not mapped.
VOLUME ["/etc/waf", "/var/lib/waf", "/var/log/waf"]
STOPSIGNAL SIGTERM
ENTRYPOINT ["/usr/local/bin/waf-entrypoint"]
