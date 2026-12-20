"""Containerized GeoIP E2E using the embedded DB-IP Lite MMDB and overrides."""

from __future__ import annotations

import argparse
import os
import shutil
import tempfile
from pathlib import Path

from .. import fixtures, harness
from ..cli import run_cli
from ..reporting import Reporter, ScenarioFailure, ScenarioSkip


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="scripts/e2e-geoip.py",
        description=(
            "Validate the embedded GeoIP database, container nginx -t behavior, "
            "GeoIP block/allow/observe requests, status flags, and metrics."
        ),
        epilog=(
            "The appliance image embeds /etc/waf/geoip/ip-country.mmdb "
            "(DB-IP Lite via ip-location-db) by default. --geoip-db or "
            "GEOIP_DB optionally overrides it at runtime. Missing Docker "
            "prints SKIP and exits 0 unless --require."
        ),
    )
    parser.add_argument(
        "--geoip-db",
        default="",
        help="Optional host .mmdb path mounted as a runtime override",
    )
    parser.add_argument(
        "--require",
        action="store_true",
        help="Fail when Docker Compose is unavailable",
    )
    return parser


def _validate_override(reporter: Reporter, path: Path) -> Path:
    if not path.exists():
        reporter.fail(f"--geoip-db/GEOIP_DB path does not exist: {path}")
    if not path.is_file():
        reporter.fail(f"--geoip-db/GEOIP_DB path is not a regular file: {path}")
    if not os.access(path, os.R_OK):
        reporter.fail(f"--geoip-db/GEOIP_DB path is not readable: {path}")
    data = path.read_bytes()
    if not data:
        reporter.fail(f"--geoip-db/GEOIP_DB path is empty: {path}")
    if b"MaxMind.com" not in data[-262144:]:
        reporter.fail(
            f"--geoip-db/GEOIP_DB path is not a valid MMDB database: {path}"
        )
    return path.resolve()


def _print_summary(reporter: Reporter) -> None:
    print(
        f"GeoIP E2E: {reporter.passes} passed, {len(reporter.skips)} skipped",
        flush=True,
    )


def main(argv: list[str] | None = None) -> int:
    parser = _build_parser()
    args = parser.parse_args(argv)
    reporter = Reporter("geoip")
    raw_override = args.geoip_db or os.environ.get("GEOIP_DB", "")
    override: Path | None = None
    try:
        if raw_override:
            override = _validate_override(reporter, Path(raw_override).expanduser())
        if harness.docker_gate(reporter, required=args.require) is not None:
            _print_summary(reporter)
            return 1 if args.require else 0
        _run(reporter, override)
    except ScenarioFailure:
        _print_summary(reporter)
        return 1
    except ScenarioSkip as exc:
        reporter.skip(str(exc))
        _print_summary(reporter)
        return 0
    _print_summary(reporter)
    return 0


def _run(reporter: Reporter, override: Path | None) -> None:
    tmp = Path(tempfile.mkdtemp(prefix="waf-geoip-e2e-")).resolve()
    try:
        with harness.ImageBuilder(reporter, tmp) as image:
            _run_container_config_checks(reporter, image.image, tmp)
            _run_appliance_checks(reporter, image.image, tmp, override)
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def _nginx_test_conf(
    *,
    port: int,
    geoip_db: str,
    prefix: str = "/tmp/waf-e2e",
) -> str:
    return f"""load_module /usr/local/nginx/modules/ngx_http_waf_module.so;
worker_processes 1;
pid {prefix}/nginx.pid;
error_log {prefix}/error.log info;
events {{ worker_connections 128; }}
http {{
    access_log off;
    client_body_temp_path {prefix}/client_body_temp;
    proxy_temp_path {prefix}/proxy_temp;
    fastcgi_temp_path {prefix}/fastcgi_temp;
    uwsgi_temp_path {prefix}/uwsgi_temp;
    scgi_temp_path {prefix}/scgi_temp;
    waf_pack /test/geoip.pack;
    waf_geoip {geoip_db};
    server {{
        listen 127.0.0.1:{port};
        server_name geoip.test;
        location / {{ return 404; }}
    }}
}}
"""


def _run_container_config_checks(
    reporter: Reporter,
    image: str,
    tmp: Path,
) -> None:
    workdir = tmp / "config-tests"
    workdir.mkdir(parents=True)
    fixtures.write_policy_fixture("geoip", workdir / "policy.json")
    pack_result = harness.run_command(
        [
            "docker",
            "run",
            "--rm",
            "-v",
            f"{workdir}:/test",
            "--entrypoint",
            "/usr/local/bin/wafd",
            image,
            "pack",
            "--policy",
            "/test/policy.json",
            "--out",
            "/test/geoip.pack",
        ],
        timeout=60,
    )
    if pack_result.returncode != 0:
        reporter.fail(f"container wafd pack failed: {pack_result.stderr[-400:]}")
    (workdir / "bad.mmdb").write_text(
        "not an MMDB database\n",
        encoding="utf-8",
    )
    fixtures.write_unknown_country_mmdb(workdir / "unknown.mmdb")

    configs = {
        "valid": "/etc/waf/geoip/ip-country.mmdb",
        "missing": "/test/missing.mmdb",
        "bad": "/test/bad.mmdb",
    }
    for name, db_path in configs.items():
        config = _nginx_test_conf(port=19020, geoip_db=db_path)
        (workdir / f"nginx-{name}.conf").write_text(config, encoding="utf-8")

    rc, output = harness.nginx_config_test(
        image,
        workdir,
        "nginx-valid.conf",
    )
    if rc != 0:
        reporter.fail(f"containerized nginx -t rejected embedded DB: {output}")
    reporter.pass_("containerized nginx -t accepted the embedded GeoIP database")

    rc, output = harness.nginx_config_test(image, workdir, "nginx-missing.conf")
    if rc == 0:
        reporter.fail("containerized nginx -t accepted a missing GeoIP database")
    if "waf_geoip" not in output or not any(
        token in output.lower()
        for token in ("cannot open", "invalid", "no such file")
    ):
        reporter.fail(f"missing DB error was not explicit: {output[-500:]}")
    reporter.pass_("containerized nginx -t rejected a missing GeoIP database")

    rc, output = harness.nginx_config_test(image, workdir, "nginx-bad.conf")
    if rc == 0:
        reporter.fail("containerized nginx -t accepted an invalid GeoIP database")
    if "waf_geoip" not in output or not any(
        token in output.lower()
        for token in ("invalid", "metadata", "cannot open")
    ):
        reporter.fail(f"invalid DB error was not explicit: {output[-500:]}")
    reporter.pass_("containerized nginx -t rejected an invalid GeoIP database")

    _run_unknown_country_container(reporter, image, workdir)


def _run_unknown_country_container(
    reporter: Reporter,
    image: str,
    workdir: Path,
) -> None:
    ports = harness.allocate_ports(3)
    nginx_port, status_port, upstream_port = ports
    config = f"""load_module /usr/local/nginx/modules/ngx_http_waf_module.so;
worker_processes 1;
daemon off;
pid /tmp/waf-e2e/nginx.pid;
error_log /tmp/waf-e2e/error.log info;
events {{ worker_connections 128; }}
http {{
    access_log off;
    client_body_temp_path /tmp/waf-e2e/client_body_temp;
    proxy_temp_path /tmp/waf-e2e/proxy_temp;
    fastcgi_temp_path /tmp/waf-e2e/fastcgi_temp;
    uwsgi_temp_path /tmp/waf-e2e/uwsgi_temp;
    scgi_temp_path /tmp/waf-e2e/scgi_temp;
    waf_pack /test/geoip.pack;
    waf_geoip /test/unknown.mmdb;
    waf_metrics_zone waf_metrics 1m;
    waf_trusted_proxy 127.0.0.1/32;
    server {{
        listen 127.0.0.1:{nginx_port};
        server_name geoip.test;
        location = /allow {{
            waf_site site_geo_unknown_allow;
            proxy_pass http://127.0.0.1:{upstream_port};
        }}
        location = /block {{
            waf_site site_geo_unknown_block;
            proxy_pass http://127.0.0.1:{upstream_port};
        }}
    }}
    server {{
        listen 127.0.0.1:{status_port};
        server_name _;
        location = /__waf/status {{
            allow 127.0.0.1;
            allow ::1;
            deny all;
            waf_status;
        }}
    }}
}}
"""
    (workdir / "nginx-unknown.conf").write_text(config, encoding="utf-8")
    with harness.LocalUpstream(upstream_port):
        with harness.NginxContainer(
            reporter,
            image=image,
            workdir=workdir,
            conf_name="nginx-unknown.conf",
            ready_url=f"http://127.0.0.1:{status_port}/__waf/status",
        ):
            known = harness.http_get(
                f"http://127.0.0.1:{nginx_port}/allow",
                headers={
                    "Host": "geoip.test",
                    "X-Forwarded-For": "198.51.100.1",
                },
            )
            reporter.require_eq(known.status, 403, "unknown-allow known US block")
            unknown_allow = harness.http_get(
                f"http://127.0.0.1:{nginx_port}/allow",
                headers={
                    "Host": "geoip.test",
                    "X-Forwarded-For": "203.0.113.1",
                },
            )
            reporter.require_eq(
                unknown_allow.status,
                200,
                "unknown-allow unresolved IP status",
            )
            unknown_block = harness.http_get(
                f"http://127.0.0.1:{nginx_port}/block",
                headers={
                    "Host": "geoip.test",
                    "X-Forwarded-For": "203.0.113.1",
                },
            )
            reporter.require_eq(
                unknown_block.status,
                403,
                "unknown-block unresolved IP status",
            )
            reporter.pass_(
                "synthetic unknown-country MMDB honored allow and block policies"
            )


def _run_appliance_checks(
    reporter: Reporter,
    image: str,
    tmp: Path,
    override: Path | None,
) -> None:
    control_port, status_port, http_port, upstream_port = harness.allocate_ports(4)
    env_overrides = {"WAF_TRUSTED_PROXIES": "127.0.0.1/32"}
    extra_volumes: list[str] = []
    if override is not None:
        target = "/etc/waf/geoip/override.mmdb"
        env_overrides["WAF_GEOIP_DB"] = target
        extra_volumes.append(f"{override}:{target}:ro")
    with harness.LocalUpstream(upstream_port):
        with harness.ComposeAppliance(
            reporter,
            image=image,
            control_port=control_port,
            status_port=status_port,
            env_overrides=env_overrides,
            extra_volumes=extra_volumes,
            tmp_prefix="waf-geoip-work",
        ) as appliance:
            password = appliance.read_initial_password()
            client = harness.ControlClient(
                f"http://127.0.0.1:{control_port}",
                reporter,
            )
            client.login(password)

            listener = client.post(
                "/api/v1/listeners",
                {
                    "bind_address": "127.0.0.1",
                    "port": http_port,
                    "protocol": "http",
                },
                expect=201,
            ).json()
            listener_id = listener["id"]

            def site_payload(host: str, geo_mode: str) -> dict[str, object]:
                return fixtures.site_payload(
                    name=f"geoip-{geo_mode}",
                    listener_ids=[listener_id],
                    host=host,
                    upstream_port=upstream_port,
                    common=False,
                    vuln=False,
                    block_level="medium",
                    policy_extra={
                        "geo": {
                            "enabled": True,
                            "mode": geo_mode,
                            "countries": ["US"],
                            "unknown": "allow",
                        },
                    },
                )

            block_site = client.post(
                "/api/v1/sites",
                site_payload("geoip-block.test", "block"),
                expect=201,
            ).json()
            observe_site = client.post(
                "/api/v1/sites",
                site_payload("geoip-observe.test", "observe"),
                expect=201,
            ).json()

            status = harness.http_get(
                f"http://127.0.0.1:{status_port}/__waf/status"
            )
            reporter.require_eq(status.status, 200, "GeoIP status endpoint status")
            status_json = status.json()
            reporter.require_eq(
                status_json.get("geoip_configured"),
                True,
                "geoip_configured",
            )
            reporter.require_eq(
                status_json.get("geoip_loaded"),
                True,
                "geoip_loaded",
            )
            mode = "override" if override else "embedded"
            reporter.pass_(
                f"/__waf/status reports {mode} GeoIP configured and loaded"
            )

            def request(path: str, host: str, xff: str) -> harness.HTTPResult:
                return harness.http_get(
                    f"http://127.0.0.1:{http_port}{path}",
                    headers={"Host": host, "X-Forwarded-For": xff},
                )

            blocked = request("/", "geoip-block.test", "8.8.8.8")
            reporter.require_eq(blocked.status, 403, "US block request status")
            allowed = request("/", "geoip-block.test", "81.2.69.142")
            reporter.require_eq(allowed.status, 200, "GB allow request status")
            reporter.require(
                "upstream-ok" in allowed.text,
                "allowed-country request did not reach upstream",
            )
            reporter.pass_(
                "embedded DB blocked 8.8.8.8 (US) with 403 and allowed 81.2.69.142 (GB)"
            )
            observed = request("/", "geoip-observe.test", "8.8.8.8")
            reporter.require_eq(observed.status, 200, "observe request status")
            reporter.require(
                "upstream-ok" in observed.text,
                "observe request did not reach upstream",
            )
            reporter.pass_("GeoIP observe site allowed 8.8.8.8 with 200")

            metrics = harness.http_get(
                f"http://127.0.0.1:{status_port}/__waf/metrics"
            )
            reporter.require_eq(metrics.status, 200, "metrics endpoint status")
            block_id = block_site["id"]
            observe_id = observe_site["id"]
            block_label = (
                f'waf_geo_rejections_total{{site="{block_id}",country="US"}}'
            )
            observe_label = (
                f'waf_geo_rejections_total{{site="{observe_id}",'
            )
            lines = metrics.text.splitlines()
            reporter.require(
                any(
                    line.startswith(block_label + " ")
                    and int(line.rsplit(" ", 1)[1]) >= 1
                    for line in lines
                ),
                "missing or zero GeoIP rejection counter for block site",
            )
            reporter.require(
                not any(line.startswith(observe_label) for line in lines),
                "observe site must not increment enforced GeoIP rejections",
            )
            reporter.require(
                any(
                    line.startswith(
                        f'waf_requests_total{{site="{block_site["id"]}",'
                        'action="block",stage="geo"} '
                    )
                    and int(line.rsplit(" ", 1)[1]) >= 1
                    for line in lines
                ),
                "missing blocked GeoIP request counter",
            )
            reporter.pass_(
                "live metrics expose the GeoIP rejection counter and observe exclusion"
            )


if __name__ == "__main__":
    raise SystemExit(run_cli(main))
