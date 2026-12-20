"""Containerized custom block-page E2E: responses, CSP, scenes, overrides."""

from __future__ import annotations

import argparse
import base64
import gzip
import http.client
import shutil
import tempfile
from pathlib import Path
from typing import Any

from .. import fixtures, harness
from ..reporting import Reporter, ScenarioFailure

SQLI_PATH = "/?q=1%20union%20select%20x"


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="scripts/e2e-block-page.py",
        description=(
            "Run custom block-page E2E in the appliance container: global "
            "pages, default/ban/cc scenes, site overrides, POST body blocks, "
            "custom statuses, gzip/HEAD/headers/CSP, error_page precedence, "
            "tampered artifact validation, and disable behavior."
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
    reporter = Reporter("block-page")
    reason = harness.docker_gate(reporter, required=args.require)
    if reason is not None:
        if args.require:
            print("E2E block-page result: FAIL (Docker unavailable)")
            return 1
        print(f"E2E block-page result: SKIP ({reason})")
        return 0
    try:
        _run(reporter)
    except ScenarioFailure:
        print("E2E block-page result: FAIL")
        return 1
    print(f"E2E block-page result: PASS ({reporter.passes} checks)")
    return 0


def _http(
    port: int,
    host: str,
    path: str = "/",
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
        timeout=10,
    )


def _put_block_page(
    client: harness.ControlClient,
    document: dict[str, Any],
    etag: str,
) -> tuple[dict[str, Any], str]:
    result = client.put(
        "/api/v1/block-page",
        document,
        headers={"If-Match": etag},
        expect=200,
    )
    return result.json(), result.header("etag")


def _run(reporter: Reporter) -> None:
    tmp = Path(tempfile.mkdtemp(prefix="waf-block-page-e2e-")).resolve()
    try:
        control_port, status_port, http_port, upstream_port = harness.allocate_ports(4)
        with harness.ImageBuilder(reporter, tmp) as image:
            with harness.LocalUpstream(upstream_port):
                with harness.ComposeAppliance(
                    reporter,
                    image=image.image,
                    control_port=control_port,
                    status_port=status_port,
                    tmp_prefix="waf-block-page-work",
                ) as appliance:
                    _run_checks(
                        reporter,
                        appliance,
                        control_port=control_port,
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
    http_port: int,
    upstream_port: int,
) -> None:
    password = appliance.read_initial_password()
    client = harness.ControlClient(f"http://127.0.0.1:{control_port}", reporter)
    client.login(password)

    listener = client.post(
        "/api/v1/listeners",
        {"bind_address": "127.0.0.1", "port": http_port, "protocol": "http"},
        expect=201,
    ).json()
    listener_id = listener["id"]

    site_a_payload = fixtures.site_payload(
        host="a.block-page.test",
        upstream_port=upstream_port,
        listener_ids=[listener_id],
        name="block-page-a",
    )
    site_a = client.post("/api/v1/sites", site_a_payload, expect=201).json()

    site_b_payload = fixtures.site_payload(
        host="b.block-page.test",
        upstream_port=upstream_port,
        listener_ids=[listener_id],
        name="block-page-b",
    )
    site_b_payload["block_page"] = {
        "mode": "custom",
        "pages": {"default": {"html": "<h1>site-b-blocked</h1>"}},
    }
    site_b = client.post("/api/v1/sites", site_b_payload, expect=201).json()

    site_c_payload = fixtures.site_payload(
        host="c.block-page.test",
        upstream_port=upstream_port,
        listener_ids=[listener_id],
        name="block-page-c",
    )
    site_c_payload["custom_config"] = (
        "error_page 403 =200 /custom-error;\n"
        "location = /custom-error {\n"
        "    default_type text/html;\n"
        '    return 200 "CUSTOM-ERROR-PAGE";\n'
        "}"
    )
    client.post("/api/v1/sites", site_c_payload, expect=201)

    status_rules = {
        418: "custom.blockpage.418",
        444: "custom.blockpage.444",
        494: "custom.blockpage.494",
        500: "custom.blockpage.500",
        599: "custom.blockpage.599",
    }
    for status, rule_id in status_rules.items():
        client.post(
            "/api/v1/custom-rules",
            {
                "id": rule_id,
                "name": f"block page status {status}",
                "family": "sqli",
                "confidence": "high",
                "matcher": "literal",
                "patterns": [f"bp-status-{status}"],
                "requires": None,
                "keys": [],
                "fields": ["target"],
                "status": status,
                "default_enabled": True,
                "default_mode": "block",
            },
            expect=201,
        )

    site_d_payload = fixtures.site_payload(
        host="d.block-page.test",
        upstream_port=upstream_port,
        listener_ids=[listener_id],
        name="block-page-d",
        rule_ids=list(status_rules.values()),
    )
    site_d_payload["custom_config"] = (
        "gzip on;\n"
        "gzip_min_length 1;\n"
        "charset utf-8;\n"
        "add_header X-Block-Test yes always;\n"
        "location = /local403 {\n"
        "    return 403;\n"
        "}\n"
        "location /denied {\n"
        "    deny all;\n"
        "}"
    )
    client.post("/api/v1/sites", site_d_payload, expect=201)

    site_e_payload = fixtures.site_payload(
        host="e.block-page.test",
        upstream_port=upstream_port,
        listener_ids=[listener_id],
        name="block-page-e",
        policy_extra={
            "cc": {
                "enabled": True,
                "rules": [
                    {
                        "id": "cc.blockpage.e2e",
                        "path": {"type": "prefix", "value": "/cc"},
                        "key": "ip",
                        "threshold": 1,
                        "window_seconds": 60,
                        "action": "block",
                        "status": 429,
                        "expires_at": None,
                        "enabled": True,
                    }
                ],
            }
        },
    )
    client.post("/api/v1/sites", site_e_payload, expect=201)

    site_f_payload = fixtures.site_payload(
        host="f.block-page.test",
        upstream_port=upstream_port,
        listener_ids=[listener_id],
        name="block-page-f",
    )
    site_f_payload["policy"]["mode"] = "observe"
    client.post("/api/v1/sites", site_f_payload, expect=201)

    # Defaults: disabled and no custom page.
    initial = client.get("/api/v1/block-page")
    initial_doc = initial.json()
    initial_etag = initial.header("etag")
    reporter.require_eq(initial_doc["enabled"], False, "initial block page disabled")
    reporter.require_eq(
        sorted(initial_doc["pages"]),
        ["ban", "cc", "default"],
        "built-in default page scenes present",
    )
    reporter.require(
        "请求已被拦截" in initial_doc["pages"]["default"]["html"],
        "built-in default page content present",
    )
    initial_request = _http(http_port, "a.block-page.test", SQLI_PATH)
    reporter.require_eq(initial_request.status, 403, "default NGINX block status")
    reporter.require(
        "global-blocked" not in initial_request.text,
        "custom page body appeared before configuration",
    )

    # Missing / stale If-Match and invalid documents.
    bad = client.put(
        "/api/v1/block-page",
        {"schema_version": 1, "enabled": True, "pages": {}},
        headers={"If-Match": initial_etag},
        expect=400,
    )
    reporter.require("requires" in bad.text or "default" in bad.text, "invalid doc detail")
    client.put(
        "/api/v1/block-page",
        {"schema_version": 1, "enabled": False, "pages": {}},
        expect=428,
    )

    # Enabling the built-in defaults serves them without editing HTML.
    builtin_doc = dict(initial_doc)
    builtin_doc["enabled"] = True
    _, builtin_etag = _put_block_page(client, builtin_doc, initial_etag)
    builtin_blocked = _http(http_port, "a.block-page.test", SQLI_PATH)
    reporter.require_eq(builtin_blocked.status, 403, "built-in page block status")
    reporter.require(
        "请求已被拦截" in builtin_blocked.text,
        "built-in default page body",
    )
    reporter.require(
        "global-blocked" not in builtin_blocked.text,
        "built-in page is not the custom test page",
    )
    reporter.pass_("built-in default pages serve when enabled")

    # Enable global pages.
    global_doc = {
        "schema_version": 1,
        "enabled": True,
        "pages": {
            "default": {"html": "<h1>global-blocked</h1>"},
            "ban": {"html": "<h1>global-banned</h1>"},
            "cc": {"html": "<h1>global-cc</h1>"},
        },
    }
    saved, etag = _put_block_page(client, global_doc, builtin_etag)
    reporter.require_eq(saved["enabled"], True, "global block page enabled")
    reporter.require(etag != initial_etag, "block page ETag changed")
    reporter.pass_("global block page saved with ETag")

    # Site A inherits global default; response replaces NGINX default page.
    blocked = _http(http_port, "a.block-page.test", SQLI_PATH)
    reporter.require_eq(blocked.status, 403, "WAF block status preserved")
    reporter.require("global-blocked" in blocked.text, "global page body")
    reporter.require("<center>nginx</center>" not in blocked.text, "NGINX error page replaced")
    reporter.require(
        "text/html" in (blocked.header("content-type") or "").lower(),
        "custom page content type",
    )
    reporter.require_eq(blocked.header("cache-control"), "no-store", "cache-control")
    reporter.require_eq(blocked.header("x-content-type-options"), "nosniff", "nosniff")
    reporter.require_eq(blocked.header("referrer-policy"), "no-referrer", "referrer-policy")
    reporter.require(
        "default-src 'none'" in (blocked.header("content-security-policy") or ""),
        "custom page CSP",
    )
    reporter.pass_("global custom page with status, headers, and CSP")

    post_blocked = _http(
        http_port,
        "a.block-page.test",
        "/",
        method="POST",
        body=b"q=1+union+select+x",
        headers={"Content-Type": "application/x-www-form-urlencoded"},
    )
    reporter.require_eq(post_blocked.status, 403, "POST body block status")
    reporter.require("global-blocked" in post_blocked.text, "POST body block page")
    reporter.pass_("POST request-body block renders the custom page")

    # HEAD keeps content length but sends no body.
    head = _http(http_port, "a.block-page.test", SQLI_PATH, method="HEAD")
    reporter.require_eq(head.status, 403, "HEAD block status")
    reporter.require_eq(head.body, b"", "HEAD has no body")
    reporter.require_eq(
        head.header("content-length"),
        str(len("<h1>global-blocked</h1>".encode("utf-8"))),
        "HEAD content-length matches page",
    )
    reporter.pass_("HEAD returns page headers without body")

    # Site B custom override wins over global pages.
    site_b_blocked = _http(http_port, "b.block-page.test", SQLI_PATH)
    reporter.require_eq(site_b_blocked.status, 403, "site B block status")
    reporter.require("site-b-blocked" in site_b_blocked.text, "site B override body")
    reporter.require("global-blocked" not in site_b_blocked.text, "site B not global body")
    reporter.pass_("site-level block page override")

    # Manual ban uses the ban scene.
    manual = client.post(
        "/api/v1/bans",
        {"scope": "site", "site_id": site_a["id"], "cidr": "127.0.0.1", "note": "bp-ban"},
        expect=201,
    ).json()
    banned = _http(http_port, "a.block-page.test")
    reporter.require_eq(banned.status, 403, "manual ban status")
    reporter.require("global-banned" in banned.text, "ban scene body")
    ban_etag = client.get(f"/api/v1/bans/{manual['id']}").header("etag")
    client.request(
        "DELETE",
        f"/api/v1/bans/{manual['id']}",
        headers={"If-Match": ban_etag},
        expect=204,
    )
    reporter.pass_("ban scene selects configured ban page")

    # Site custom fallback: site B has only default, so ban falls back to it.
    site_b_ban = client.post(
        "/api/v1/bans",
        {"scope": "site", "site_id": site_b["id"], "cidr": "127.0.0.1", "note": "bp-site-ban"},
        expect=201,
    ).json()
    site_b_banned = _http(http_port, "b.block-page.test")
    reporter.require_eq(site_b_banned.status, 403, "site B ban status")
    reporter.require(
        "site-b-blocked" in site_b_banned.text,
        "site B ban falls back to site default",
    )
    site_b_ban_etag = client.get(f"/api/v1/bans/{site_b_ban['id']}").header("etag")
    client.request(
        "DELETE",
        f"/api/v1/bans/{site_b_ban['id']}",
        headers={"If-Match": site_b_ban_etag},
        expect=204,
    )
    reporter.pass_("site custom ban falls back to site default page")

    # CC scene selects the cc page.
    cc_blocked = _http(http_port, "e.block-page.test", "/cc")
    reporter.require_eq(cc_blocked.status, 429, "CC block status preserved")
    reporter.require("global-cc" in cc_blocked.text, "cc scene body")
    reporter.pass_("CC scene selects configured cc page")

    # Observe responses and non-WAF NGINX errors are not replaced.
    observed = _http(http_port, "f.block-page.test", SQLI_PATH)
    reporter.require_eq(observed.status, 200, "observe site status")
    reporter.require("global-blocked" not in observed.text, "observe not replaced")
    local403 = _http(http_port, "d.block-page.test", "/local403")
    reporter.require_eq(local403.status, 403, "local NGINX 403 status")
    reporter.require("global-blocked" not in local403.text, "local 403 not replaced")
    denied = _http(http_port, "d.block-page.test", "/denied")
    reporter.require_eq(denied.status, 403, "deny all status")
    reporter.require("global-blocked" not in denied.text, "deny 403 not replaced")
    reporter.pass_("observe and non-WAF 403 responses keep original bodies")

    # Custom rule statuses: 418/494/500/599 are replaced, 444 closes connection.
    for status in (418, 494, 500, 599):
        result = _http(http_port, "d.block-page.test", f"/bp-status-{status}")
        expected_status = 400 if 494 <= status <= 497 else status
        reporter.require_eq(result.status, expected_status, f"custom status {status}")
        reporter.require("global-blocked" in result.text, f"custom status {status} page")
    try:
        _http(http_port, "d.block-page.test", "/bp-status-444")
    except (OSError, http.client.HTTPException):
        pass
    else:
        reporter.fail("custom status 444 did not close the connection")
    reporter.pass_("custom statuses 418/494/500/599 render pages; 444 closes connection")

    # gzip response filter remains consistent with the WAF page filter.
    gzipped = _http(
        http_port,
        "d.block-page.test",
        SQLI_PATH,
        headers={"Accept-Encoding": "gzip"},
    )
    reporter.require_eq(gzipped.status, 403, "gzip block status")
    reporter.require(
        (gzipped.header("content-encoding") or "").lower() == "gzip",
        "gzip content-encoding",
    )
    reporter.require_eq(gzipped.header("x-block-test"), "yes", "custom add_header")
    reporter.require(
        "charset=utf-8" in (gzipped.header("content-type") or "").lower(),
        "charset content-type",
    )
    reporter.require_eq(
        gzip.decompress(gzipped.body),
        b"<h1>global-blocked</h1>",
        "gzip decompressed page body",
    )
    reporter.pass_("gzip compresses the custom page with consistent headers")

    # custom_config error_page is bypassed while a WAF page applies.
    site_c_blocked = _http(http_port, "c.block-page.test", SQLI_PATH)
    reporter.require_eq(site_c_blocked.status, 403, "site C block status")
    reporter.require("global-blocked" in site_c_blocked.text, "WAF page beats error_page")
    reporter.require(
        "CUSTOM-ERROR-PAGE" not in site_c_blocked.text,
        "custom_config error_page did not hijack WAF page",
    )
    reporter.pass_("r->error_page bypasses custom_config error_page")

    # A corrupted page is rejected by nginx -t and blocks further applies.
    site_b_conf = appliance.read_text(f"/etc/waf/nginx/sites/{site_b['id']}.conf")
    site_b_page_path = ""
    for line in site_b_conf.splitlines():
        stripped = line.strip()
        if stripped.startswith("waf_block_page default "):
            site_b_page_path = stripped.split()[2].rstrip(";")
            break
    reporter.require(bool(site_b_page_path), "site B block page directive found")
    original_page = appliance.read_text(site_b_page_path)
    appliance.exec_shell(
        f"printf 'tampered' > {site_b_page_path}"
    )
    try:
        config_test = appliance.exec_shell(
            "/usr/local/sbin/nginx -t -c /etc/waf/nginx/nginx.conf",
            check=False,
        )
        reporter.require(
            config_test.returncode != 0
            and (
                "sha256" in config_test.stdout + config_test.stderr
                or "waf_block_page" in config_test.stdout + config_test.stderr
            ),
            "nginx -t rejects a tampered page artifact",
        )
        served_from_memory = _http(http_port, "b.block-page.test", SQLI_PATH)
        reporter.require(
            "site-b-blocked" in served_from_memory.text,
            "running worker still serves in-memory page after tamper",
        )
        failed_put = client.put(
            "/api/v1/block-page",
            {
                "schema_version": 1,
                "enabled": True,
                "pages": {"default": {"html": "<h1>new-global</h1>"}},
            },
            headers={"If-Match": etag},
            expect=None,
        )
        reporter.require(
            failed_put.status in (409, 500),
            f"tampered page apply rejected, got {failed_put.status}",
        )
        current = client.get("/api/v1/block-page").json()
        reporter.require_eq(
            current["pages"]["default"]["html"],
            "<h1>global-blocked</h1>",
            "failed apply keeps stored global page",
        )
    finally:
        encoded = base64.b64encode(original_page.encode()).decode()
        appliance.exec_shell(
            f"printf '%s' '{encoded}' | base64 -d > {site_b_page_path}"
        )
    restored_test = appliance.exec_shell(
        "/usr/local/sbin/nginx -t -c /etc/waf/nginx/nginx.conf",
        check=False,
    )
    reporter.require_eq(restored_test.returncode, 0, "nginx -t passes after restore")
    reporter.require_eq(
        appliance.read_text(site_b_page_path),
        original_page,
        "site B page restored byte-for-byte",
    )
    still_served = _http(http_port, "a.block-page.test", SQLI_PATH)
    reporter.require("global-blocked" in still_served.text, "old page still active after rollback")
    reporter.pass_("tampered page artifact fails nginx -t and apply without changing stored config")

    # Disabling global pages restores NGINX and custom_config behavior.
    etag = client.get("/api/v1/block-page").header("etag")
    disabled_doc = {
        "schema_version": 1,
        "enabled": False,
        "pages": {
            "default": {"html": "<h1>global-blocked</h1>"},
            "ban": {"html": "<h1>global-banned</h1>"},
        },
    }
    _put_block_page(client, disabled_doc, etag)
    disabled_a = _http(http_port, "a.block-page.test", SQLI_PATH)
    reporter.require_eq(disabled_a.status, 403, "disabled global status")
    reporter.require(
        "global-blocked" not in disabled_a.text,
        "disabled global page still served",
    )
    disabled_b = _http(http_port, "b.block-page.test", SQLI_PATH)
    reporter.require("site-b-blocked" in disabled_b.text, "site override survives disable")
    disabled_c = _http(http_port, "c.block-page.test", SQLI_PATH)
    reporter.require_eq(disabled_c.status, 200, "custom_config error_page restored status")
    reporter.require(
        "CUSTOM-ERROR-PAGE" in disabled_c.text,
        "custom_config error_page restored body",
    )
    reporter.pass_("disable restores NGINX/custom error_page while site override remains")

    # Artifact directory is under the artifacts root and readable by master.
    pages = appliance.exec_shell(
        "ls /var/lib/waf/artifacts/pages/sha256-*.html 2>/dev/null | wc -l"
    ).stdout.strip()
    reporter.require(int(pages) >= 3, "block page artifacts under artifacts root")
    reporter.pass_(f"found {pages} content-addressed page artifacts")
