"""Containerized real reload-failure rollback and recovery E2E."""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import shutil
import tempfile
import time
from pathlib import Path

from .. import fixtures, harness
from ..cli import run_cli
from ..reporting import Reporter, ScenarioFailure


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="scripts/e2e-reload-failure.py",
        description=(
            "Run the appliance container with a test-only nginx wrapper that "
            "injects one-shot reload failures and verifies certificate/site "
            "rollback and recovery."
        ),
        epilog=(
            "Missing Docker prints SKIP and exits 0 unless --require is set; "
            "reload failures exercise rollback and recovery."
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
    reporter = Reporter("reload-failure")
    reason = harness.docker_gate(reporter, required=args.require)
    if reason is not None:
        if args.require:
            return 1
        print("E2E summary: 0 passed, 0 failed, 1 skipped")
        return 0
    try:
        _run(reporter)
    except ScenarioFailure:
        return 1
    print(f"E2E summary: {reporter.passes} passed, 0 failed, 0 skipped")
    return 0


def _http(
    port: int,
    host: str,
    path: str,
) -> harness.HTTPResult:
    return harness.http_get(
        f"http://127.0.0.1:{port}{path}",
        headers={"Host": host, "User-Agent": "waf-reload-e2e/1.0"},
        timeout=10,
    )


def _run(reporter: Reporter) -> None:
    tmp = Path(tempfile.mkdtemp(prefix="waf-reload-failure-e2e-")).resolve()
    state_dir = tmp / "state"
    state_dir.mkdir(parents=True)
    state_dir.chmod(0o777)
    wrapper_tag = f"waf-e2e-wrapper-{os.getpid()}-{int(time.time()) % 100000}:latest"
    wrapper_built = False
    try:
        ports = harness.allocate_ports(5)
        control_port, status_port, http_port, https_port, upstream_port = ports
        cert1 = tmp / "tls" / "cert1.pem"
        key1 = tmp / "tls" / "key1.pem"
        cert2 = tmp / "tls" / "cert2.pem"
        key2 = tmp / "tls" / "key2.pem"
        cert1.parent.mkdir(parents=True)
        fixtures.generate_self_signed_cert(
            "cert1",
            "waf.reload-e2e.test",
            "DNS:waf.reload-e2e.test,IP:127.0.0.1",
            cert1,
            key1,
            tmp,
        )
        fixtures.generate_self_signed_cert(
            "cert2",
            "waf-rotated.reload-e2e.test",
            "DNS:waf-rotated.reload-e2e.test,DNS:waf.reload-e2e.test,IP:127.0.0.1",
            cert2,
            key2,
            tmp,
        )
        cert1_fp = fixtures.certificate_fingerprint(cert1)
        cert2_fp = fixtures.certificate_fingerprint(cert2)
        reporter.require(cert1_fp != cert2_fp, "test certificates are not distinct")
        reporter.pass_("generated two distinct TLS certificate pairs")

        with harness.ImageBuilder(reporter, tmp) as base_image:
            build = harness.run_command(
                [
                    "docker",
                    "build",
                    "-q",
                    "-f",
                    str(harness.repo_root() / "docker" / "e2e.Dockerfile"),
                    "--build-arg",
                    f"BASE_IMAGE={base_image.image}",
                    "-t",
                    wrapper_tag,
                    str(harness.repo_root()),
                ],
                timeout=300,
            )
            if build.returncode != 0:
                reporter.fail(
                    f"building reload wrapper image failed: {build.stderr[-500:]}"
                )
            wrapper_built = True
            with harness.LocalUpstream(upstream_port):
                with harness.ComposeAppliance(
                    reporter,
                    image=wrapper_tag,
                    control_port=control_port,
                    status_port=status_port,
                    extra_volumes=[f"{state_dir}:/e2e-state"],
                    tmp_prefix="waf-reload-failure-work",
                ) as appliance:
                    _run_checks(
                        reporter,
                        appliance,
                        state_dir,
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
        if wrapper_built:
            harness.run_command(["docker", "image", "rm", "--force", wrapper_tag], timeout=60)
        shutil.rmtree(tmp, ignore_errors=True)


def _run_checks(
    reporter: Reporter,
    appliance: harness.ComposeAppliance,
    state_dir: Path,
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
    test_host = "waf.reload-e2e.test"
    marker = state_dir / "reload-fault"

    cert_import = client.post(
        "/api/v1/certificates",
        {
            "name": "reload-cert",
            "certificate_pem": cert1.read_text(encoding="utf-8"),
            "private_key_pem": key1.read_text(encoding="utf-8"),
        },
        expect=201,
    )
    cert_id = cert_import.json()["id"]
    http_listener = client.post(
        "/api/v1/listeners",
        {
            "bind_address": "127.0.0.1",
            "port": http_port,
            "protocol": "http",
        },
        expect=201,
    ).json()["id"]
    https_listener = client.post(
        "/api/v1/listeners",
        {
            "bind_address": "127.0.0.1",
            "port": https_port,
            "protocol": "https",
        },
        expect=201,
    ).json()["id"]
    harness.sync_active_identities(client, reporter, status_port=status_port)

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

    site_d1 = client.post(
        "/api/v1/sites",
        fixtures.site_payload(
            name="reload-site",
            listener_ids=[http_listener, https_listener],
            certificate_id=cert_id,
            host=test_host,
            upstream_port=upstream_port,
            rule_ids=["custom.e2e.d1"],
        ),
        expect=201,
    )
    site_id = site_d1.json()["id"]
    site_etag = site_d1.header("etag")
    reporter.require(bool(site_etag), "site etag")
    harness.sync_active_identities(client, reporter, status_port=status_port)
    harness.wait_for_https_cert(
        reporter, https_port, test_host, cert1_fp, "site-d1"
    )
    reporter.require_eq(
        harness.installed_certificate_fingerprint(reporter, appliance, cert_id),
        cert1_fp,
        "site D1 installed cert",
    )
    reporter.require_eq(_http(http_port, test_host, "/").status, 200, "D1 safe")
    reporter.require_eq(
        _http(http_port, test_host, "/waf-literal-d1").status,
        403,
        "D1 literal d1",
    )
    reporter.require_eq(
        _http(http_port, test_host, "/waf-literal-d2").status,
        200,
        "D1 literal d2",
    )
    site_conf = f"/etc/waf/nginx/sites/{site_id}.conf"
    site_conf_text = appliance.read_text(site_conf)
    reporter.require(
        "waf_policy_revision 1;" in site_conf_text,
        "D1 per-site config missing policy revision 1",
    )
    active_sha_d1 = hashlib.sha256(
        appliance.read_text("/etc/waf/nginx/active.conf").encode()
    ).hexdigest()
    site_sha_d1 = hashlib.sha256(site_conf_text.encode()).hexdigest()
    reporter.pass_("site D1 active with literal d1 and cert1")

    marker.write_text("fault\n", encoding="utf-8")
    cert_get = client.get(f"/api/v1/certificates/{cert_id}")
    cert_etag = cert_get.header("etag")
    reporter.require(bool(cert_etag), "certificate etag")
    rotate_body = {
        "certificate_pem": cert2.read_text(encoding="utf-8"),
        "private_key_pem": key2.read_text(encoding="utf-8"),
    }
    failed_rotate = client.post(
        f"/api/v1/certificates/{cert_id}/rotate",
        rotate_body,
        expect=409,
        headers={"If-Match": str(cert_etag)},
    )
    try:
        detail = str(failed_rotate.json().get("detail", "")).lower()
    except json.JSONDecodeError:
        detail = failed_rotate.text.lower()
    reporter.require(
        "已自动恢复上一版本" in failed_rotate.text or "rollback" in detail,
        f"failed rotate detail did not report rollback: {detail!r}",
    )
    reporter.require(not marker.exists(), "fault marker was not consumed")
    cert_after_fail = client.get(f"/api/v1/certificates/{cert_id}").json()
    reporter.require_eq(
        cert_after_fail.get("common_name"),
        "waf.reload-e2e.test",
        "certificate record after failed rotate",
    )
    harness.wait_for_https_cert(
        reporter, https_port, test_host, cert1_fp, "after failed rotate"
    )
    reporter.require_eq(
        harness.installed_certificate_fingerprint(reporter, appliance, cert_id),
        cert1_fp,
        "installed cert after failed rotate",
    )
    reporter.pass_(
        "real reload failure rolled back certificate rotation and kept cert1"
    )

    cert_get = client.get(f"/api/v1/certificates/{cert_id}")
    cert_etag = cert_get.header("etag")
    client.post(
        f"/api/v1/certificates/{cert_id}/rotate",
        rotate_body,
        expect=200,
        headers={"If-Match": str(cert_etag)},
    )
    harness.wait_for_https_cert(
        reporter, https_port, test_host, cert2_fp, "after rotate ok"
    )
    reporter.require_eq(
        harness.installed_certificate_fingerprint(reporter, appliance, cert_id),
        cert2_fp,
        "installed cert after rotate",
    )
    reporter.pass_("certificate rotation applied cert2 after clearing fault")

    site_before_d2 = client.get(f"/api/v1/sites/{site_id}")
    site_etag = site_before_d2.header("etag")
    reporter.require(bool(site_etag), "site etag before D2")
    site_d2_payload = fixtures.site_payload(
        listener_ids=[http_listener, https_listener],
        certificate_id=cert_id,
        host=test_host,
        upstream_port=upstream_port,
        rule_ids=["custom.e2e.d2"],
    )
    marker.write_text("fault\n", encoding="utf-8")
    failed_d2 = client.put(
        f"/api/v1/sites/{site_id}",
        site_d2_payload,
        expect=409,
        headers={"If-Match": str(site_etag)},
    )
    try:
        detail = str(failed_d2.json().get("detail", "")).lower()
    except json.JSONDecodeError:
        detail = failed_d2.text.lower()
    reporter.require(
        "已自动恢复上一版本" in failed_d2.text or "rollback" in detail,
        f"failed D2 detail did not report rollback: {detail!r}",
    )
    reporter.require(not marker.exists(), "fault marker was not consumed by D2")
    site_after_fail = client.get(f"/api/v1/sites/{site_id}").json()
    reporter.require_eq(
        site_after_fail.get("active_revision"),
        1,
        "active revision after failed D2",
    )
    reporter.require_eq(
        (
            (
                (site_after_fail.get("policy") or {}).get("waf") or {}
            ).get("vuln")
            or {}
        )
        .get("custom_rules", [{}])[0]
        .get("rule_id"),
        "custom.e2e.d1",
        "rule after failed D2",
    )
    reporter.require_eq(
        hashlib.sha256(
            appliance.read_text("/etc/waf/nginx/active.conf").encode()
        ).hexdigest(),
        active_sha_d1,
        "active.conf hash after failed D2",
    )
    reporter.require_eq(
        hashlib.sha256(
            appliance.read_text(site_conf).encode()
        ).hexdigest(),
        site_sha_d1,
        "per-site config hash after failed D2",
    )
    reporter.require_eq(
        _http(http_port, test_host, "/waf-literal-d1").status,
        403,
        "literal d1 after failed D2",
    )
    reporter.require_eq(
        _http(http_port, test_host, "/waf-literal-d2").status,
        200,
        "literal d2 after failed D2",
    )
    harness.wait_for_https_cert(
        reporter, https_port, test_host, cert2_fp, "after failed D2"
    )
    reporter.pass_(
        "real reload failure rolled back D2 and kept active revision 1 and cert2"
    )

    saved_d2 = client.put(
        f"/api/v1/sites/{site_id}",
        site_d2_payload,
        expect=200,
        headers={"If-Match": str(site_etag)},
    ).json()
    reporter.require_eq(saved_d2.get("active_revision"), 2, "D2 revision")
    reporter.require(
        "waf_policy_revision 2;" in appliance.read_text(site_conf),
        "D2 per-site config missing policy revision 2",
    )
    harness.sync_active_identities(client, reporter, status_port=status_port)
    reporter.require_eq(
        _http(http_port, test_host, "/waf-literal-d1").status,
        200,
        "D1 literal gone after recovery",
    )
    reporter.require_eq(
        _http(http_port, test_host, "/waf-literal-d2").status,
        403,
        "D2 literal blocked after recovery",
    )
    harness.wait_for_https_cert(
        reporter, https_port, test_host, cert2_fp, "after recovery"
    )
    reporter.pass_("site D2 saved and observed after clearing fault")


if __name__ == "__main__":
    raise SystemExit(run_cli(main))
