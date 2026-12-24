"""Containerized E2E for site request headers and client_max_body_size split."""

from __future__ import annotations

import argparse
import json
import shutil
import tempfile
from pathlib import Path

from .. import fixtures, harness
from ..reporting import Reporter, ScenarioFailure


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="scripts/e2e-site-options.py",
        description=(
            "Run the appliance container E2E for site upstream request headers "
            "and the split between client_max_body_size and WAF body detection "
            "limits."
        ),
    )
    parser.add_argument(
        "--require",
        action="store_true",
        help="Fail when Docker Compose is unavailable",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = _build_parser()
    args = parser.parse_args(argv)
    reporter = Reporter("site-options")
    reason = harness.docker_gate(reporter, required=args.require)
    if reason is not None:
        if args.require:
            print("E2E site-options result: FAIL (Docker unavailable)")
            return 1
        print(f"E2E site-options result: SKIP ({reason})")
        return 0
    try:
        _run(reporter)
    except ScenarioFailure:
        print("E2E site-options result: FAIL")
        return 1
    print(f"E2E site-options result: PASS ({reporter.passes} checks)")
    return 0


def _request(
    port: int,
    host: str,
    path: str,
    *,
    method: str = "GET",
    body: bytes | None = None,
    headers: dict[str, str] | None = None,
) -> harness.HTTPResult:
    request_headers = {"Host": host}
    if headers:
        request_headers.update(headers)
    return harness.http_request(
        method,
        f"http://127.0.0.1:{port}{path}",
        headers=request_headers,
        body=body,
        timeout=15,
    )


def _run(reporter: Reporter) -> None:
    tmp = Path(tempfile.mkdtemp(prefix="waf-site-options-e2e-")).resolve()
    try:
        control_port, status_port, http_port, upstream_port = harness.allocate_ports(4)
        with harness.ImageBuilder(reporter, tmp) as image:
            with harness.LocalUpstream(upstream_port):
                with harness.ComposeAppliance(
                    reporter,
                    image=image.image,
                    control_port=control_port,
                    status_port=status_port,
                    env_overrides={"WAF_TRUSTED_PROXIES": ""},
                    tmp_prefix="waf-site-options-work",
                ) as appliance:
                    _run_checks(
                        reporter,
                        appliance,
                        control_port=control_port,
                        status_port=status_port,
                        http_port=http_port,
                        upstream_port=upstream_port,
                    )
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def _run_checks(
    reporter: Reporter,
    appliance: harness.ComposeAppliance,
    *,
    control_port: int,
    status_port: int,
    http_port: int,
    upstream_port: int,
) -> None:
    password = appliance.read_initial_password()
    client = harness.ControlClient(
        f"http://127.0.0.1:{control_port}",
        reporter,
    )
    client.login(password)
    listener = client.post(
        "/api/v1/listeners",
        {"port": http_port, "protocol": "http"},
        expect=201,
    ).json()
    listener_id = str(listener["id"])
    harness.sync_active_identities(client, reporter, status_port=status_port)

    host = "options.site-e2e.test"
    payload = fixtures.site_payload(
        name="site-options",
        listener_ids=[listener_id],
        host=host,
        upstream_port=upstream_port,
        common=False,
        vuln=False,
    )
    payload["policy"]["waf"]["body"] = {
        "mode": "stream",
        "window_bytes": 8192,
        "overlap_bytes": 1024,
        "stream_limit": 1024,
        "stream_forward": False,
        "overflow": "observe",
    }
    created_resp = client.post("/api/v1/sites", payload, expect=201)
    created = created_resp.json()
    site_id = str(created["id"])
    etag = created_resp.header("etag")
    reporter.require(bool(site_id) and bool(etag), "created site id/etag")
    reporter.require_eq(created.get("client_max_body_size"), 1024, "default effective body limit")
    reporter.require_eq(
        created.get("request_headers"),
        [
            {"name": "X-Real-IP", "value": "$remote_addr"},
            {"name": "X-Forwarded-For", "value": "$remote_addr"},
            {"name": "X-Forwarded-Proto", "value": "$scheme"},
        ],
        "default effective request headers",
    )
    harness.sync_active_identities(client, reporter, status_port=status_port)

    site_conf_path = f"/etc/waf/nginx/sites/{site_id}.conf"
    site_conf = appliance.read_text(site_conf_path)
    for wanted in (
        "waf_body_stream_limit 1k;",
        "client_max_body_size 1k;",
        "proxy_set_header X-Real-IP $remote_addr;",
        "proxy_set_header X-Forwarded-For $remote_addr;",
        "proxy_set_header X-Forwarded-Proto $scheme;",
    ):
        reporter.require(
            wanted in site_conf,
            f"default site config missing {wanted!r}",
        )
    reporter.pass_(
        "site defaults render waf_body_stream_limit, client_max_body_size, and forwarding headers"
    )

    echo = _request(
        http_port,
        host,
        "/__waf/echo",
        headers={
            "X-Real-IP": "203.0.113.9",
            "X-Forwarded-For": "203.0.113.9",
            "X-Forwarded-Proto": "https",
        },
    )
    reporter.require_eq(echo.status, 200, "default header echo status")
    echoed_headers = echo.json().get("headers", {})
    reporter.require_eq(echoed_headers.get("x-real-ip"), "127.0.0.1", "overwritten X-Real-IP")
    reporter.require_eq(
        echoed_headers.get("x-forwarded-for"),
        "127.0.0.1",
        "overwritten X-Forwarded-For",
    )
    reporter.require_eq(
        echoed_headers.get("x-forwarded-proto"),
        "http",
        "forwarded X-Forwarded-Proto",
    )
    reporter.pass_(
        "default request headers reach upstream and overwrite spoofed client values"
    )

    limited = _request(
        http_port,
        host,
        "/__waf/echo",
        method="POST",
        body=b"a" * 2048,
    )
    reporter.require_eq(limited.status, 413, "default client_max_body_size status")
    reporter.pass_(
        "default client_max_body_size follows the 1k WAF stream limit and returns 413"
    )

    custom_payload = json.loads(json.dumps(payload))
    custom_payload["request_headers"] = [
        {"name": "X-Real-IP", "value": "$remote_addr"},
        {"name": "X-Custom", "value": "hello world"},
        {"name": "X-Host-Echo", "value": "$host"},
        {"name": "X-Empty", "value": ""},
    ]
    custom_payload["client_max_body_size"] = 0
    updated_resp = client.put(
        f"/api/v1/sites/{site_id}",
        custom_payload,
        expect=200,
        headers={"If-Match": etag},
    )
    updated = updated_resp.json()
    etag = updated_resp.header("etag")
    reporter.require(bool(etag), "updated site etag")
    reporter.require_eq(updated.get("active_revision"), 2, "site revision 2")
    reporter.require_eq(updated.get("client_max_body_size"), 0, "explicit unlimited body limit")
    reporter.require_eq(
        updated.get("request_headers"),
        custom_payload["request_headers"],
        "explicit request headers response",
    )
    harness.sync_active_identities(client, reporter, status_port=status_port)

    site_conf = appliance.read_text(site_conf_path)
    for wanted in (
        "waf_body_stream_limit 1k;",
        "client_max_body_size 0;",
        'proxy_set_header X-Custom "hello world";',
        "proxy_set_header X-Host-Echo $host;",
        'proxy_set_header X-Empty "";',
    ):
        reporter.require(
            wanted in site_conf,
            f"updated site config missing {wanted!r}",
        )
    reporter.require(
        "proxy_set_header X-Forwarded-For" not in site_conf,
        "explicit request_headers retained omitted default header",
    )
    reporter.pass_(
        "explicit request_headers and client_max_body_size 0 render independently"
    )

    echo = _request(
        http_port,
        host,
        "/__waf/echo",
        headers={"X-Real-IP": "203.0.113.9", "X-Custom": "spoofed"},
    )
    reporter.require_eq(echo.status, 200, "custom header echo status")
    echoed_headers = echo.json().get("headers", {})
    reporter.require_eq(echoed_headers.get("x-real-ip"), "127.0.0.1", "custom X-Real-IP")
    reporter.require_eq(echoed_headers.get("x-custom"), "hello world", "custom static header")
    reporter.require_eq(echoed_headers.get("x-host-echo"), host, "custom variable header")
    reporter.require(
        "x-empty" not in echoed_headers,
        "empty configured header should not be forwarded",
    )
    reporter.pass_("configured upstream headers apply at runtime and override client input")

    large_body = b"b" * 4096
    echo = _request(
        http_port,
        host,
        "/__waf/echo",
        method="POST",
        body=large_body,
    )
    reporter.require_eq(echo.status, 200, "unlimited client body status")
    reporter.require_eq(
        echo.json().get("body_length"),
        len(large_body),
        "upstream received body larger than WAF stream limit",
    )
    reporter.pass_(
        "client_max_body_size 0 allows a body larger than waf_body_stream_limit"
    )

    finite_payload = json.loads(json.dumps(payload))
    finite_payload["request_headers"] = []
    finite_payload["client_max_body_size"] = 3000
    updated_resp = client.put(
        f"/api/v1/sites/{site_id}",
        finite_payload,
        expect=200,
        headers={"If-Match": etag},
    )
    etag = updated_resp.header("etag")
    reporter.require(bool(etag), "finite site etag")
    finite = updated_resp.json()
    reporter.require_eq(finite.get("client_max_body_size"), 3000, "finite body limit response")
    reporter.require_eq(finite.get("request_headers"), [], "empty request headers response")
    harness.sync_active_identities(client, reporter, status_port=status_port)
    site_conf = appliance.read_text(site_conf_path)
    for wanted in (
        "waf_body_stream_limit 1k;",
        "client_max_body_size 3000;",
    ):
        reporter.require(
            wanted in site_conf,
            f"finite site config missing {wanted!r}",
        )
    for forbidden in (
        "proxy_set_header X-Real-IP",
        "proxy_set_header X-Custom",
        "proxy_set_header X-Forwarded-For",
    ):
        reporter.require(
            forbidden not in site_conf,
            f"explicit empty request_headers still rendered {forbidden!r}",
        )
    reporter.pass_("finite client_max_body_size and empty request_headers render correctly")

    allowed = _request(
        http_port,
        host,
        "/__waf/echo",
        method="POST",
        body=b"c" * 2500,
    )
    reporter.require_eq(allowed.status, 200, "body below finite limit status")
    reporter.require_eq(
        allowed.json().get("body_length"),
        2500,
        "upstream received body below finite limit",
    )
    rejected = _request(
        http_port,
        host,
        "/__waf/echo",
        method="POST",
        body=b"d" * 3001,
    )
    reporter.require_eq(rejected.status, 413, "body above finite limit status")
    reporter.pass_(
        "finite client_max_body_size=3000 allows 2500 bytes and rejects 3001 bytes"
    )

    invalid_payload = json.loads(json.dumps(finite_payload))
    invalid_payload["request_headers"] = [
        {"name": "Host", "value": "evil.example"},
    ]
    client.put(
        f"/api/v1/sites/{site_id}",
        invalid_payload,
        expect=400,
        headers={"If-Match": etag},
    )
    reporter.pass_("API rejects reserved request header overrides")
