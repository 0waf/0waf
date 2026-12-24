"""Containerized Docker Compose appliance smoke E2E."""

from __future__ import annotations

import argparse
import hashlib
import tempfile
import time
from pathlib import Path

from .. import fixtures, harness
from ..cli import run_cli
from ..reporting import Reporter, ScenarioFailure, ScenarioSkip


def _print_summary(status: str, passes: int, detail: str = "") -> None:
    if status == "PASS":
        print(f"E2E docker result: PASS ({passes} passed, 0 failed, 0 skipped)")
    elif status == "SKIP":
        print(f"E2E docker result: SKIP ({detail})")
    else:
        print(f"E2E docker result: FAIL ({passes} passed, 1 failed)")


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="scripts/e2e-docker.py",
        description=(
            "Run a live Docker Compose smoke test for the single-node WAF "
            "appliance in an isolated temporary project with dynamic host ports."
        ),
        epilog=(
            "SKIP semantics: missing Docker/Compose prints an explicit SKIP "
            "and exits 0; --require turns that into a failure. HTTP_PROXY, "
            "HTTPS_PROXY, and NO_PROXY are passed as optional build args."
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
    reporter = Reporter("docker")
    reason = harness.docker_gate(reporter, required=args.require)
    if reason is not None:
        if args.require:
            _print_summary("FAIL", reporter.passes)
            return 1
        _print_summary("SKIP", reporter.passes, reason)
        return 0

    try:
        _run(reporter)
    except ScenarioFailure:
        _print_summary("FAIL", reporter.passes)
        return 1
    except ScenarioSkip as exc:
        _print_summary("SKIP", reporter.passes, str(exc))
        return 0
    _print_summary("PASS", reporter.passes)
    return 0


def _run(reporter: Reporter) -> None:
    ports = harness.allocate_ports(4, exclude={8080, 8443})
    control_port, status_port, http_port, upstream_port = ports
    with tempfile.TemporaryDirectory(prefix="waf-docker-e2e-") as tmp_name:
        tmp = Path(tmp_name)
        with harness.ImageBuilder(reporter, tmp) as image:
            with harness.LocalUpstream(upstream_port):
                with harness.ComposeAppliance(
                    reporter,
                    image=image.image,
                    control_port=control_port,
                    status_port=status_port,
                    tmp_prefix="waf-docker-e2e-work",
                ) as appliance:
                    _run_checks(
                        reporter,
                        appliance,
                        image.image,
                        http_port=http_port,
                        upstream_port=upstream_port,
                        control_port=control_port,
                        status_port=status_port,
                    )
                leftovers = harness.run_command(
                    [
                        "docker",
                        "ps",
                        "-a",
                        "--filter",
                        f"label=com.docker.compose.project={appliance.project}",
                        "-q",
                    ],
                    timeout=30,
                ).stdout.strip()
                if leftovers:
                    reporter.fail("temporary compose project left containers behind")
        reporter.pass_("removed temporary containers, volumes, network, and workspace")


def _run_checks(
    reporter: Reporter,
    appliance: harness.ComposeAppliance,
    image: str,
    *,
    http_port: int,
    upstream_port: int,
    control_port: int,
    status_port: int,
) -> None:
    password = appliance.read_initial_password()
    reporter.pass_("initial admin password file exists")
    reporter.require_eq(
        appliance.stat_mode_owner("/var/lib/waf/initial-admin-password"),
        "600 root:root",
        "initial admin password mode",
    )
    reporter.require_eq(
        appliance.stat_mode_owner("/etc/waf/cert-master.key"),
        "400 waf:waf",
        "certificate master key mode",
    )
    reporter.require_eq(
        appliance.stat_mode_owner("/var/lib/waf/admin-password.phc"),
        "600 root:root",
        "admin password hash mode",
    )
    worker_groups = appliance.exec("id", "-nG", "www-data").stdout.split()
    reporter.require(
        "waf" not in worker_groups,
        "www-data is still a member of control-plane group waf",
    )
    reporter.require(
        "waf-events" in worker_groups,
        "www-data is missing the isolated event group waf-events",
    )

    def worker_test(flag: str, path: str) -> bool:
        result = appliance.exec(
            "setpriv",
            "--reuid=www-data",
            "--regid=www-data",
            "--init-groups",
            "test",
            flag,
            path,
            check=False,
        )
        return result.returncode == 0

    for path in (
        "/var/lib/waf/initial-admin-password",
        "/var/lib/waf/admin-password.phc",
        "/etc/waf/waf.yaml",
        "/var/lib/waf/control.db",
        "/var/lib/waf/events.db",
    ):
        reporter.require(
            not worker_test("-r", path),
            f"www-data can read control-plane file {path}",
        )
    waf_initial_password = appliance.exec(
        "setpriv",
        "--reuid=waf",
        "--regid=waf",
        "--init-groups",
        "test",
        "-r",
        "/var/lib/waf/initial-admin-password",
        check=False,
    )
    reporter.require(
        waf_initial_password.returncode != 0,
        "control user waf can read the root-only initial admin password file",
    )
    reporter.require(
        not worker_test("-x", "/run/waf") and not worker_test("-w", "/run/waf"),
        "www-data can access /run/waf control socket directory",
    )
    reporter.require(
        not worker_test("-x", "/run/waf-ban") and not worker_test("-w", "/run/waf-ban"),
        "www-data can access /run/waf-ban control socket directory",
    )
    for path in (
        "/run/waf/deployer.sock",
        "/run/waf/deployer.secret",
        "/run/waf/nginx-master.pid",
    ):
        reporter.require(
            not worker_test("-e", path),
            f"www-data can access control-plane path {path}",
        )
    reporter.require(
        worker_test("-w", "/run/waf-events/events.sock"),
        "www-data cannot write the isolated event socket",
    )
    reporter.require(
        not worker_test("-w", "/run/waf-events"),
        "www-data can modify the event socket directory",
    )
    appliance.exec("test", "-f", "/etc/waf/nginx/active.conf")
    appliance.exec("test", "-f", "/etc/waf/nginx/nginx.conf")
    reporter.pass_(
        "initial admin password, certificate master key, and bootstrap NGINX files exist"
    )
    reporter.pass_(
        "www-data is isolated from control-plane config, databases, sockets, and secrets "
        "while retaining event socket write access"
    )

    client = harness.ControlClient(
        f"http://127.0.0.1:{control_port}",
        reporter,
    )
    unauth = client.request(
        "GET",
        "/api/v1/sites",
        expect=401,
        csrf=False,
    )
    reporter.require_eq(unauth.status, 401, "unauthenticated sites status")
    client.login(password)
    reporter.pass_("admin login succeeded with the first-run password")
    removed = appliance.exec_shell(
        "test ! -e /var/lib/waf/initial-admin-password",
        check=False,
    )
    reporter.require(
        removed.returncode == 0,
        "initial admin password file was not removed after the first login",
    )
    reporter.pass_(
        "initial admin password file is removed after the first successful login"
    )
    reporter.pass_("control API rejects unauthenticated requests")

    custom_rule = {
        "id": "custom.docker-e2e",
        "family": "sqli",
        "confidence": "high",
        "matcher": "literal",
        "patterns": ["waf-e2e-custom-marker"],
        "requires": None,
        "keys": [],
        "fields": ["target"],
        "status": 403,
        "default_enabled": True,
        "default_mode": "block",
    }
    created_rule = client.post(
        "/api/v1/custom-rules",
        custom_rule,
        expect=201,
    ).json()
    reporter.require_eq(
        created_rule.get("id"),
        "custom.docker-e2e",
        "created custom rule id",
    )
    tested_rule = client.post(
        "/api/v1/custom-rule-test",
        {
            "rule": custom_rule,
            "test_request": (
                "GET /waf-e2e-custom-marker HTTP/1.1\r\n"
                "Host: e2e.waf.test\r\n\r\n"
            ),
        },
        expect=200,
    ).json()
    tested_decision = tested_rule.get("decision") or {}
    reporter.require_eq(
        tested_rule.get("matched"),
        True,
        "custom rule online test matched",
    )
    reporter.require_eq(
        tested_decision.get("rule_id"),
        "custom.docker-e2e",
        "custom rule online test rule_id",
    )
    reporter.require_eq(
        tested_decision.get("action"),
        "block",
        "custom rule online test action",
    )
    reporter.pass_(
        "embedded waf-eval validated a custom rule and matched an online test request"
    )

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
    reporter.require_eq(
        imported_package.get("imported"),
        True,
        "imported test rule package flag",
    )
    reporter.pass_(
        "imported self-authored test rule package through the rule catalog API"
    )

    listener = client.post(
        "/api/v1/listeners",
        {
            "bind_address": "127.0.0.1",
            "port": http_port,
            "protocol": "http",
        },
        expect=201,
    ).json()
    listener_id = listener.get("id")
    reporter.require(bool(listener_id), "created listener has no id")
    reporter.require_eq(listener.get("port"), http_port, "listener port")
    reporter.require_eq(listener.get("protocol"), "http", "listener protocol")

    test_host = "e2e.waf.test"
    site_payload = fixtures.site_payload(
        name="docker_e2e",
        listener_ids=[listener_id],
        host=test_host,
        upstream_port=upstream_port,
        block_level="medium",
        rule_ids=["custom.docker-e2e"],
    )
    site = client.post("/api/v1/sites", site_payload, expect=201).json()
    site_id = site.get("id")
    reporter.require(bool(site_id), "created site has no id")
    reporter.require_eq(site.get("active_revision"), 1, "site active revision")
    reporter.require_eq(site.get("mode"), "enforce", "site mode")
    reporter.require_eq(site.get("host"), test_host, "site host")
    reporter.require_eq(
        site.get("listener_ids"),
        [listener_id],
        "site listener ids",
    )
    reporter.pass_(
        f"created listener 127.0.0.1:{http_port} and site {site_id} with immediate apply"
    )

    deployer = client.get("/api/v1/system/deployer").json()
    drift = deployer.get("drift") or {}
    reporter.require_eq(drift.get("state"), "in_sync", "deployer drift state")
    reporter.require(
        bool(drift.get("active_config_sha256"))
        and bool(drift.get("observed_pack_id")),
        "deployer drift did not report active and observed identities",
    )
    status_result = harness.http_get(
        f"http://127.0.0.1:{status_port}/__waf/status",
    )
    reporter.require_eq(status_result.status, 200, "NGINX status endpoint status")
    nginx_status = status_result.json()
    reporter.require_eq(nginx_status.get("schema_version"), 1, "status schema")
    reporter.require_eq(nginx_status.get("pack_format"), 2, "status pack format")
    reporter.require_eq(
        nginx_status.get("config_sha256"),
        drift.get("active_config_sha256"),
        "status config_sha256",
    )
    reporter.require_eq(
        nginx_status.get("pack_id"),
        drift.get("observed_pack_id"),
        "status pack_id",
    )
    reporter.pass_(
        "save applied immediately; deployer and NGINX observed the active config and pack"
    )

    site_conf = f"/etc/waf/nginx/sites/{site_id}.conf"
    reporter.require_eq(
        appliance.stat_mode_owner(site_conf),
        "640 root:waf",
        "per-site nginx config mode",
    )
    site_text = appliance.read_text(site_conf)
    reporter.require(
        f"server_name {test_host};" in site_text,
        "per-site config is missing site host",
    )
    reporter.require(
        f"waf_site {site_id};" in site_text,
        "per-site config is missing waf_site",
    )
    active_text = appliance.read_text("/etc/waf/nginx/active.conf")
    reporter.require(
        f"waf_site {site_id};" not in active_text,
        "active.conf still embeds per-site configuration",
    )
    sites_list = client.get("/api/v1/sites").json()
    matching = [item for item in sites_list if item.get("id") == site_id]
    reporter.require_eq(len(matching), 1, "site list entry count")
    reporter.require_eq(
        matching[0].get("url"),
        f"http://{test_host}:{http_port}",
        "site list url",
    )
    reporter.pass_(
        "per-site config is active, active.conf stays global, and site list exposes address"
    )

    expected_modes = {
        "/etc/waf": "750 root:waf",
        "/etc/waf/waf.yaml": "440 root:waf",
        "/etc/waf/nginx": "750 root:waf",
        "/etc/waf/nginx/active.conf": "640 root:waf",
        "/etc/waf/nginx/nginx.conf": "640 root:waf",
        "/etc/waf/cert-master.key": "400 waf:waf",
        "/var/lib/waf": "750 waf:waf",
        "/var/lib/waf/artifacts": "750 waf:waf",
        "/var/lib/waf/control.db": "600 waf:waf",
        "/var/lib/waf/events.db": "600 waf:waf",
        "/var/lib/waf/ban-state.bin": "600 waf:waf",
        "/var/log/waf/events": "750 waf:waf",
        "/run/waf": "750 root:waf",
        "/run/waf/deployer.sock": "660 root:waf",
        "/run/waf/deployer.secret": "640 root:waf",
        "/run/waf/nginx-master.pid": "640 root:waf",
        "/run/waf-events": "2750 waf:waf-events",
        "/run/waf-events/events.sock": "660 waf:waf-events",
        "/run/waf-ban": "750 root:waf",
        "/run/waf-ban/ban.sock": "660 root:waf",
        "/run/waf-nginx": "710 root:www-data",
        "/run/waf-nginx/client_body_temp": "700 www-data:www-data",
    }
    for path, want in expected_modes.items():
        reporter.require_eq(
            appliance.stat_mode_owner(path),
            want,
            f"{path} mode/owner",
        )
    for stale_path in ("/run/waf/events.sock", "/run/waf/ban.sock"):
        stale = appliance.exec_shell(
            f"test ! -e {stale_path}",
            check=False,
        )
        reporter.require(
            stale.returncode == 0,
            f"legacy control socket path still exists: {stale_path}",
        )
    reporter.pass_(
        "runtime directories, isolated sockets, databases, and NGINX config files "
        "have expected ownership and modes"
    )

    system_status = client.get("/api/v1/system/status").json()
    deployer_info = system_status.get("deployer") or {}
    reporter.require_eq(
        deployer_info.get("status"),
        "available",
        "deployer status",
    )
    publish = system_status.get("publish") or {}
    reporter.require_eq(publish.get("status"), "automatic", "publish status")
    reporter.require_eq(publish.get("applied"), True, "publish applied")
    reporter.pass_(
        "control reports automatic apply, deployer available, and drift in_sync"
    )

    base_headers = {"Host": test_host, "User-Agent": "waf-docker-e2e/1.0"}
    benign = harness.http_get(
        f"http://127.0.0.1:{http_port}/",
        headers=base_headers,
    )
    reporter.require_eq(benign.status, 200, "benign request status")
    reporter.require(
        "upstream-ok" in benign.text,
        "benign request did not reach the temporary upstream",
    )
    reporter.pass_(f"benign request through host port {http_port} returned 200")

    subpath = harness.http_get(
        f"http://127.0.0.1:{http_port}/api/config",
        headers=base_headers,
    )
    reporter.require_eq(subpath.status, 200, "subpath request status")
    reporter.require("upstream-ok" in subpath.text, "subpath did not reach upstream")
    reporter.pass_("whole-host location / forwarded /api/config to the upstream")

    sqli = harness.http_get(
        f"http://127.0.0.1:{http_port}/?q=1%20union%20select%20x",
        headers=base_headers,
    )
    reporter.require_eq(sqli.status, 403, "SQLi request status")
    reporter.pass_(f"SQLi attack returned 403 through host port {http_port}")

    custom_hit = harness.http_get(
        f"http://127.0.0.1:{http_port}/waf-e2e-custom-marker",
        headers=base_headers,
    )
    reporter.require_eq(custom_hit.status, 403, "custom rule HTTP enforcement status")
    reporter.pass_(f"custom rule blocked a matching request through host port {http_port}")

    scanner = harness.http_get(
        f"http://127.0.0.1:{http_port}/",
        headers={
            "Host": test_host,
            "User-Agent": "Mozilla/5.0 testscanner",
        },
    )
    reporter.require_eq(scanner.status, 403, "imported test rule package scanner status")
    reporter.pass_(
        f"imported test rule package blocked a scanner request through host port {http_port}"
    )

    event_id = ""
    deadline = time.monotonic() + 20
    while time.monotonic() < deadline:
        page = client.get(f"/api/v1/sites/{site_id}/events?action=block&limit=50").json()
        for event in page.get("events") or []:
            if (
                event.get("schema_version") == 1
                and event.get("site_id") == site_id
                and event.get("host") == test_host
                and event.get("action") == "block"
                and event.get("status") == 403
                and event.get("event_id")
                and event.get("stage")
                and event.get("rule_id")
            ):
                event_id = event["event_id"]
                break
        if event_id:
            break
        time.sleep(0.2)
    reporter.require(bool(event_id), "logd did not persist a queryable blocked event")
    detail = client.get(f"/api/v1/events/{event_id}").json()
    reporter.require_eq(detail.get("event_id"), event_id, "event detail id")
    reporter.require_eq(detail.get("site_id"), site_id, "event detail site")
    reporter.require_eq(detail.get("action"), "block", "event detail action")
    reporter.pass_(f"blocked event {event_id} is persisted and detail is queryable")

    key_sha_before = _sha256_file_from_container(
        appliance, "/etc/waf/cert-master.key"
    )
    appliance.restart()
    reporter.pass_("container healthcheck and /healthz recovered after restart")
    session = client.get("/api/v1/auth/session").json()
    reporter.require_eq(session.get("authenticated"), True, "session after restart")
    reporter.require_eq(session.get("actor"), "admin", "session actor after restart")
    reporter.pass_("admin session persisted across container restart")
    removed_after_restart = appliance.exec_shell(
        "test ! -e /var/lib/waf/initial-admin-password",
        check=False,
    )
    reporter.require(
        removed_after_restart.returncode == 0,
        "initial admin password file reappeared after restart",
    )
    key_sha_after = _sha256_file_from_container(
        appliance, "/etc/waf/cert-master.key"
    )
    reporter.require_eq(key_sha_after, key_sha_before, "master key after restart")
    client.login(password)
    reporter.pass_("admin login still succeeds after restart")

    sites_after = client.get("/api/v1/sites").json()
    reporter.require(
        any(item.get("id") == site_id for item in sites_after),
        "site was not retained across restart",
    )
    site_after = client.get(f"/api/v1/sites/{site_id}").json()
    reporter.require_eq(site_after.get("active_revision"), 1, "revision after restart")
    event_after = client.get(f"/api/v1/events/{event_id}").json()
    reporter.require_eq(event_after.get("event_id"), event_id, "event after restart")
    benign_after = harness.http_get(
        f"http://127.0.0.1:{http_port}/",
        headers=base_headers,
    )
    reporter.require_eq(benign_after.status, 200, "benign after restart")
    sqli_after = harness.http_get(
        f"http://127.0.0.1:{http_port}/?q=1%20union%20select%20x",
        headers=base_headers,
    )
    reporter.require_eq(sqli_after.status, 403, "SQLi after restart")
    custom_after = harness.http_get(
        f"http://127.0.0.1:{http_port}/waf-e2e-custom-marker",
        headers=base_headers,
    )
    reporter.require_eq(custom_after.status, 403, "custom rule after restart")
    reporter.pass_(
        "site, listener, active configuration, event, and WAF enforcement persisted"
    )
    reporter.info(f"checked appliance image {image}")


def _sha256_file_from_container(
    appliance: harness.ComposeAppliance,
    path: str,
) -> str:
    data = appliance.exec("sha256sum", path).stdout.split()[0]
    return data


if __name__ == "__main__":
    raise SystemExit(run_cli(main))
