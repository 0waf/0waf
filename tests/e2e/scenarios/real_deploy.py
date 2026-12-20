"""Containerized two-step deployment, certificate, rollback, and drift E2E."""

from __future__ import annotations

import argparse
import shutil
import tempfile
import time
from pathlib import Path

from .. import fixtures, harness
from ..cli import run_cli
from ..reporting import Reporter, ScenarioFailure


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="scripts/e2e-real-deploy.py",
        description=(
            "Run the real appliance container through certificate import and "
            "rotation, HTTP/HTTPS sites, rollback, multi-site composition, "
            "event evidence, and deployer drift checks."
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
    reporter = Reporter("real-deploy")
    reason = harness.docker_gate(reporter, required=args.require)
    if reason is not None:
        if args.require:
            return 1
        print("E2E result: skipped (Docker unavailable).")
        return 0
    try:
        _run(reporter)
    except ScenarioFailure:
        return 1
    print(
        "E2E result: all real NGINX two-step deployment checks passed "
        f"({reporter.passes} PASS)."
    )
    return 0


def _https_request(
    port: int,
    host: str,
    path: str = "/",
) -> harness.HTTPResult:
    return harness.http_request(
        "GET",
        f"https://127.0.0.1:{port}{path}",
        headers={"Host": host},
        tls_server_name=host,
        timeout=10,
    )


def _assert_installed_certificate(
    reporter: Reporter,
    appliance: harness.ComposeAppliance,
    cert_id: str,
    want_fp: str,
    label: str,
) -> None:
    got = harness.installed_certificate_fingerprint(reporter, appliance, cert_id)
    reporter.require_eq(got, want_fp, f"{label} installed certificate")


def _http_request(
    port: int,
    host: str,
    path: str,
    *,
    user_agent: str = "waf-real-e2e/1.0",
    method: str = "GET",
    body: bytes | None = None,
    extra_headers: dict[str, str] | None = None,
) -> harness.HTTPResult:
    headers = {"Host": host, "User-Agent": user_agent}
    if extra_headers:
        headers.update(extra_headers)
    return harness.http_request(
        method,
        f"http://127.0.0.1:{port}{path}",
        headers=headers,
        body=body,
        timeout=10,
    )


def _run(reporter: Reporter) -> None:
    tmp = Path(tempfile.mkdtemp(prefix="waf-real-deploy-e2e-")).resolve()
    try:
        control_port, status_port, http_port, https_port, upstream_port = (
            harness.allocate_ports(5)
        )
        cert1 = tmp / "tls" / "cert1.pem"
        key1 = tmp / "tls" / "key1.pem"
        cert2 = tmp / "tls" / "cert2.pem"
        key2 = tmp / "tls" / "key2.pem"
        cert1.parent.mkdir(parents=True)
        fixtures.generate_self_signed_cert(
            "cert1",
            "waf.real-e2e.test",
            "DNS:waf.real-e2e.test,IP:127.0.0.1",
            cert1,
            key1,
            tmp,
        )
        fixtures.generate_self_signed_cert(
            "cert2",
            "waf-rotated.real-e2e.test",
            "DNS:waf-rotated.real-e2e.test,DNS:waf.real-e2e.test,IP:127.0.0.1",
            cert2,
            key2,
            tmp,
        )
        cert1_fp = fixtures.certificate_fingerprint(cert1)
        cert2_fp = fixtures.certificate_fingerprint(cert2)
        reporter.require(cert1_fp != cert2_fp, "test certificates are not distinct")
        reporter.pass_("generated two distinct TLS certificate pairs")

        with harness.ImageBuilder(reporter, tmp) as image:
            with harness.LocalUpstream(upstream_port):
                with harness.ComposeAppliance(
                    reporter,
                    image=image.image,
                    control_port=control_port,
                    status_port=status_port,
                    env_overrides={
                        "WAF_TRUSTED_PROXIES": "127.0.0.0/8",
                    },
                    tmp_prefix="waf-real-deploy-work",
                ) as appliance:
                    _run_checks(
                        reporter,
                        appliance,
                        control_port=control_port,
                        status_port=status_port,
                        http_port=http_port,
                        https_port=https_port,
                        upstream_port=upstream_port,
                        cert1=cert1,
                        key1=key1,
                        cert2=cert2,
                        key2=key2,
                        cert1_fp=cert1_fp,
                        cert2_fp=cert2_fp,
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
    https_port: int,
    upstream_port: int,
    cert1: Path,
    key1: Path,
    cert2: Path,
    key2: Path,
    cert1_fp: str,
    cert2_fp: str,
) -> None:
    password = appliance.read_initial_password()
    client = harness.ControlClient(
        f"http://127.0.0.1:{control_port}",
        reporter,
    )
    client.login(password)
    test_host = "waf.real-e2e.test"
    vuln_host = "vuln.real-e2e.test"

    cert_import = client.post(
        "/api/v1/certificates",
        {
            "name": "e2e-cert",
            "certificate_pem": cert1.read_text(encoding="utf-8"),
            "private_key_pem": key1.read_text(encoding="utf-8"),
        },
        expect=201,
    )
    cert_id = cert_import.json().get("id")
    cert_etag = cert_import.header("etag")
    reporter.require(bool(cert_id) and bool(cert_etag), "certificate id/etag")
    for path in (
        f"/var/lib/waf/artifacts/certs/{cert_id}/fullchain.pem",
        f"/var/lib/waf/artifacts/certs/{cert_id}/key.pem",
    ):
        reporter.require(
            appliance.exec("test", "-f", path, check=False).returncode == 0,
            f"materialized certificate file missing: {path}",
        )

    http_listener = client.post(
        "/api/v1/listeners",
        {
            "bind_address": "127.0.0.1",
            "port": http_port,
            "protocol": "http",
        },
        expect=201,
    ).json()
    http_listener_id = http_listener["id"]
    harness.sync_active_identities(client, reporter, status_port=status_port)
    placeholder = _http_request(http_port, test_host, "/")
    reporter.require_eq(placeholder.status, 404, "HTTP listener placeholder status")
    reporter.pass_(
        "HTTP listener saved and applied immediately; unbound port returns 404"
    )

    https_listener = client.post(
        "/api/v1/listeners",
        {
            "bind_address": "127.0.0.1",
            "port": https_port,
            "protocol": "https",
        },
        expect=201,
    ).json()
    https_listener_id = https_listener["id"]
    harness.sync_active_identities(client, reporter, status_port=status_port)
    https_placeholder = _http_request(https_port, test_host, "/")
    reporter.require_eq(
        https_placeholder.status,
        404,
        "HTTPS listener placeholder status",
    )
    reporter.pass_(
        "HTTPS listener saved and applied immediately; unbound port returns 404"
    )

    for rule_id, pattern in (
        ("custom.e2e.d1", "waf-literal-d1"),
        ("custom.e2e.d2", "waf-literal-d2"),
    ):
        client.post(
            "/api/v1/custom-rules",
            {
                "id": rule_id,
                "name": f"e2e literal {pattern}",
                "family": "sqli",
                "confidence": "high",
                "matcher": "literal",
                "patterns": [pattern],
                "requires": None,
                "keys": [],
                "fields": ["target"],
                "status": 403,
                "default_enabled": True,
                "default_mode": "block",
            },
            expect=201,
        )
    reporter.pass_("global custom literal rules created")

    site1_payload = fixtures.site_payload(
        name="e2e-site",
        listener_ids=[http_listener_id, https_listener_id],
        certificate_id=cert_id,
        host=test_host,
        upstream_port=upstream_port,
        rule_ids=["custom.e2e.d1"],
    )
    site1 = client.post("/api/v1/sites", site1_payload, expect=201)
    site1_json = site1.json()
    site_id = site1_json.get("id")
    site_etag = site1.header("etag")
    reporter.require(bool(site_id) and bool(site_etag), "site id/etag")
    reporter.require_eq(site1_json.get("active_revision"), 1, "site revision")
    reporter.require_eq(site1_json.get("mode"), "enforce", "site mode")
    harness.sync_active_identities(client, reporter, status_port=status_port)
    harness.wait_for_https_cert(
        reporter, https_port, test_host, cert1_fp, "site-1"
    )
    _assert_installed_certificate(
        reporter,
        appliance,
        str(cert_id),
        cert1_fp,
        "site-1",
    )
    site_conf = f"/etc/waf/nginx/sites/{site_id}.conf"
    site_conf_text = appliance.exec("cat", site_conf, check=False)
    reporter.require_eq(
        site_conf_text.returncode,
        0,
        "per-site config exists",
    )
    reporter.require(
        f"server_name {test_host};" in site_conf_text.stdout,
        "per-site config missing server_name",
    )
    reporter.require(
        f"waf_site {site_id};" in site_conf_text.stdout,
        "per-site config missing waf_site",
    )
    active_text = appliance.read_text("/etc/waf/nginx/active.conf")
    reporter.require(
        f"waf_site {site_id};" not in active_text,
        "active.conf still contains inline site config",
    )
    site_list = client.get("/api/v1/sites").json()
    listed = next((item for item in site_list if item.get("id") == site_id), None)
    reporter.require(listed is not None, "site list missing created site")
    reporter.require_eq(
        listed.get("url"),
        f"https://{test_host}:{https_port}",
        "site list url",
    )
    safe = _http_request(http_port, test_host, "/")
    reporter.require_eq(safe.status, 200, "safe HTTP status")
    reporter.require("upstream-ok" in safe.text, "safe HTTP upstream body")
    sqli = _http_request(http_port, test_host, "/?q=1%20union%20select%20x")
    reporter.require_eq(sqli.status, 403, "SQLi HTTP status")
    literal1 = _http_request(http_port, test_host, "/waf-literal-d1")
    reporter.require_eq(literal1.status, 403, "literal d1 status")
    https_safe = _https_request(https_port, test_host)
    reporter.require_eq(https_safe.status, 200, "HTTPS safe status")
    reporter.require("upstream-ok" in https_safe.text, "HTTPS upstream body")
    reporter.pass_(
        "site saved and applied immediately; HTTP/HTTPS, SQLi, and literal rule verified"
    )

    site2_payload = fixtures.site_payload(
        name="",
        listener_ids=[http_listener_id, https_listener_id],
        certificate_id=cert_id,
        host=test_host,
        upstream_port=upstream_port,
        rule_ids=["custom.e2e.d2"],
    )
    site2 = client.put(
        f"/api/v1/sites/{site_id}",
        site2_payload,
        expect=200,
        headers={"If-Match": str(site_etag)},
    )
    site_etag = site2.header("etag")
    site2_json = site2.json()
    reporter.require_eq(site2_json.get("active_revision"), 2, "site revision 2")
    harness.sync_active_identities(client, reporter, status_port=status_port)
    old_lit = _http_request(http_port, test_host, "/waf-literal-d1")
    reporter.require_eq(old_lit.status, 200, "removed literal d1 status")
    new_lit = _http_request(http_port, test_host, "/waf-literal-d2")
    reporter.require_eq(new_lit.status, 403, "new literal d2 status")
    reporter.pass_("site revision 2 saved and applied; whole configuration replaced")

    listener_get = client.get(f"/api/v1/listeners/{https_listener_id}")
    listener_etag = listener_get.header("etag")
    reporter.require(bool(listener_etag), "listener etag")
    client.patch(
        f"/api/v1/listeners/{https_listener_id}",
        {"protocol": "http"},
        expect=409,
        headers={"If-Match": str(listener_etag)},
    )
    listener_after = client.get(f"/api/v1/listeners/{https_listener_id}").json()
    reporter.require_eq(
        listener_after.get("protocol"),
        "https",
        "listener protocol after failed update",
    )
    harness.wait_for_https_cert(
        reporter, https_port, test_host, cert1_fp, "after failed listener update"
    )
    reporter.pass_(
        "failed listener save returned 409 and kept previous listener/runtime"
    )

    before_rollback = client.get(f"/api/v1/sites/{site_id}")
    rollback_etag = before_rollback.header("etag")
    reporter.require(bool(rollback_etag), "rollback etag")
    rollback = client.post(
        f"/api/v1/sites/{site_id}/revisions/1/activate",
        None,
        expect=200,
        headers={"If-Match": str(rollback_etag)},
    ).json()
    reporter.require_eq(rollback.get("active_revision"), 3, "rollback revision")
    reporter.require_eq(
        rollback.get("restored_from_revision"),
        1,
        "rollback restored_from_revision",
    )
    harness.sync_active_identities(client, reporter, status_port=status_port)
    lit_back = _http_request(http_port, test_host, "/waf-literal-d1")
    reporter.require_eq(lit_back.status, 403, "restored literal d1 status")
    lit_gone = _http_request(http_port, test_host, "/waf-literal-d2")
    reporter.require_eq(lit_gone.status, 200, "removed literal d2 status")
    revisions = client.get(f"/api/v1/sites/{site_id}/revisions").json()
    reporter.require_eq(
        revisions.get("active_revision"),
        3,
        "revisions active revision",
    )
    reporter.pass_("site rolled back to revision 1 as new active revision 3")

    rule_package = fixtures.read_json(
        harness.repo_root() / "rules" / "testdata" / "rule-package.json"
    )
    imported_package = client.put(
        "/api/v1/rule-catalog",
        rule_package,
        expect=200,
    ).json()
    reporter.require_eq(
        imported_package.get("rule_count"),
        len(rule_package.get("rules", [])),
        "imported test rule package count",
    )
    reporter.pass_("imported self-authored test rule package before multi-site apply")

    vuln_payload = fixtures.site_payload(
        name="vuln-site",
        listener_ids=[http_listener_id],
        host=vuln_host,
        upstream_port=upstream_port,
        rule_ids=[],
        common=False,
        vuln=True,
        block_level="medium",
    )
    vuln_site = client.post("/api/v1/sites", vuln_payload, expect=201).json()
    vuln_site_id = vuln_site["id"]
    config_sha, _ = harness.sync_active_identities(
        client, reporter, status_port=status_port
    )
    for sid in (site_id, vuln_site_id):
        path = f"/etc/waf/nginx/sites/{sid}.conf"
        reporter.require(
            appliance.exec("test", "-f", path, check=False).returncode == 0,
            f"site config missing after multi-site apply: {path}",
        )
    vuln_conf = appliance.read_text(f"/etc/waf/nginx/sites/{vuln_site_id}.conf")
    reporter.require(
        f"server_name {vuln_host};" in vuln_conf,
        "vuln site config missing server_name",
    )
    blocked_ua = _http_request(
        http_port,
        vuln_host,
        "/",
        user_agent="Mozilla/5.0 testscanner",
    )
    reporter.require_eq(blocked_ua.status, 403, "imported test rule scanner status")
    benign_ua = _http_request(
        http_port,
        vuln_host,
        "/",
        user_agent="Mozilla/5.0 (X11; Linux x86_64) Firefox/130.0",
    )
    reporter.require_eq(benign_ua.status, 200, "vuln benign browser status")
    original = _http_request(http_port, test_host, "/")
    reporter.require_eq(original.status, 200, "original site status")
    original_lit = _http_request(http_port, test_host, "/waf-literal-d1")
    reporter.require_eq(original_lit.status, 403, "original literal status")
    original_site = client.get(f"/api/v1/sites/{site_id}").json()
    reporter.require_eq(
        original_site.get("active_revision"),
        3,
        "original revision after adding second site",
    )
    reporter.pass_(
        "second site added; both sites coexist and original revision is preserved"
    )

    cert_get = client.get(f"/api/v1/certificates/{cert_id}")
    rotate_etag = cert_get.header("etag")
    reporter.require(bool(rotate_etag), "certificate rotate etag")
    client.post(
        f"/api/v1/certificates/{cert_id}/rotate",
        {
            "certificate_pem": cert2.read_text(encoding="utf-8"),
            "private_key_pem": key2.read_text(encoding="utf-8"),
        },
        expect=200,
        headers={"If-Match": str(rotate_etag)},
    )
    harness.wait_for_https_cert(
        reporter, https_port, test_host, cert2_fp, "cert-rotate"
    )
    _assert_installed_certificate(
        reporter,
        appliance,
        str(cert_id),
        cert2_fp,
        "cert-rotate",
    )
    reporter.pass_(
        "certificate rotation applied immediately to the HTTPS site"
    )

    blocked = _http_request(
        http_port,
        test_host,
        "/?q=1%20union%20select%20x",
        extra_headers={"X-Forwarded-For": "203.0.113.9"},
    )
    reporter.require_eq(blocked.status, 403, "event trigger status")
    event_id = ""
    deadline = time.monotonic() + 20
    while time.monotonic() < deadline:
        page = client.get(f"/api/v1/sites/{site_id}/events?action=block&limit=50").json()
        for event in page.get("events") or []:
            if (
                event.get("site_id") == site_id
                and event.get("host") == test_host
                and event.get("action") == "block"
                and event.get("status") == 403
                and event.get("rule_id")
                and event.get("policy_revision") == 3
                and (event.get("request") or {}).get("method") == "GET"
                and event.get("hits")
            ):
                event_id = event["event_id"]
                break
        if event_id:
            break
        time.sleep(0.2)
    reporter.require(
        bool(event_id),
        "blocked event with request details/hits was not ingested",
    )
    detail = client.get(f"/api/v1/events/{event_id}").json()
    reporter.require_eq(detail.get("event_id"), event_id, "event detail id")
    reporter.require_eq(detail.get("site_id"), site_id, "event detail site")
    reporter.require_eq(detail.get("action"), "block", "event detail action")
    reporter.require_eq(
        detail.get("policy_revision"),
        3,
        "event detail policy revision",
    )
    reporter.require_eq(
        (detail.get("request") or {}).get("method"),
        "GET",
        "event request method",
    )
    reporter.pass_(f"logd ingested blocked event {event_id} with evidence")

    deployer = client.get("/api/v1/system/deployer").json()
    reporter.require_eq(
        (deployer.get("drift") or {}).get("state"),
        "in_sync",
        "final drift state",
    )
    reporter.require_eq(
        (deployer.get("drift") or {}).get("observed_config_sha256"),
        config_sha,
        "final observed config sha",
    )
    status = client.get("/api/v1/system/status").json()
    reporter.require_eq(
        (status.get("publish") or {}).get("status"),
        "automatic",
        "final publish status",
    )
    reporter.require_eq(
        (status.get("deployer") or {}).get("status"),
        "available",
        "final deployer status",
    )
    reporter.require_eq(
        ((status.get("deployer") or {}).get("drift") or {}).get("state"),
        "in_sync",
        "final system drift state",
    )
    final_http = _http_request(http_port, test_host, "/")
    reporter.require_eq(final_http.status, 200, "final HTTP status")
    final_https = _https_request(https_port, test_host)
    reporter.require_eq(final_https.status, 200, "final HTTPS status")
    reporter.pass_("deployer drift in_sync, system automatic, HTTP and HTTPS live")


if __name__ == "__main__":
    raise SystemExit(run_cli(main))
