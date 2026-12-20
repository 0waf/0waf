"""Render/config and containerized runtime E2E for render-deploy."""

from __future__ import annotations

import argparse
import json
import shutil
import tempfile
from pathlib import Path

from .. import fixtures, harness
from ..cli import run_cli
from ..reporting import Reporter, ScenarioFailure


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="scripts/e2e-render-deploy.py",
        description=(
            "Render a representative NGINX config, verify deployer fake-runner "
            "rollback behavior, and run the rendered config inside the image."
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
    reporter = Reporter("render-deploy")
    if args.require and harness.docker_gate(reporter, required=True) is not None:
        return 1
    try:
        _run(reporter)
    except ScenarioFailure:
        return 1
    if reporter.skips:
        print(
            "E2E result: non-skipped render-deploy checks passed; "
            "skipped checks were not run."
        )
    else:
        print("E2E result: all render-deploy checks passed.")
    return 0


def _assert_metrics_config(text: str, reporter: Reporter) -> None:
    lines = [line.strip() for line in text.splitlines()]
    zone_lines = [line for line in lines if line.startswith("waf_metrics_zone ")]
    reporter.require_eq(
        zone_lines,
        ["waf_metrics_zone waf_metrics 1m;"],
        "rendered metrics zone",
    )
    reporter.require(
        sum(1 for line in lines if line == "server {") > 0,
        "rendered config has no server blocks",
    )
    blocks: list[list[str]] = []
    for index, raw in enumerate(lines):
        if raw != "location = /__waf/metrics {":
            continue
        depth = 0
        body: list[str] = []
        for offset in range(index, len(lines)):
            line = lines[offset]
            depth += line.count("{") - line.count("}")
            if offset > index and line != "}":
                body.append(line)
            if depth <= 0:
                break
        blocks.append(body)
    reporter.require_eq(len(blocks), 1, "metrics location count")
    reporter.require_eq(
        blocks[0],
        ["allow 127.0.0.1;", "allow ::1;", "deny all;", "waf_metrics;"],
        "metrics location body",
    )


def _run(reporter: Reporter) -> None:
    root = harness.repo_root()
    tmp = Path(tempfile.mkdtemp(prefix="waf-render-deploy-e2e-")).resolve()
    try:
        policy_path = tmp / "policy.json"
        fixtures.write_policy_fixture("render-deploy", policy_path)
        pack_path = tmp / "render.pack"
        pack_result = harness.run_command(
            [
                "go",
                "run",
                "./cmd/wafd",
                "pack",
                "--policy",
                str(policy_path),
                "--out",
                str(pack_path),
            ],
            cwd=root,
            timeout=300,
        )
        if pack_result.returncode != 0:
            reporter.fail(f"wafd pack failed: {pack_result.stderr[-400:]}")
        pack_json = json.loads(pack_result.stdout)
        fixtures.assert_json_fields(
            pack_json,
            {
                "format_version": 2,
            },
        )
        reporter.require(pack_json["size_bytes"] > 0, "pack size")
        reporter.require(
            pack_json["pack_sha256"].startswith("sha256:")
            and len(pack_json["pack_sha256"]) == 71,
            "pack sha",
        )
        reporter.require(
            pack_json["payload_sha256"].startswith("sha256:")
            and len(pack_json["payload_sha256"]) == 71,
            "payload sha",
        )
        reporter.require_eq(len(pack_json["build_id"]), 16, "build_id")
        payload_sha = pack_json["payload_sha256"]
        reporter.pass_(f"built Pack v2 ({pack_json['pack_sha256']})")

        nginx_port, upstream_port, status_port = harness.allocate_ports(3)
        render_host = "render.e2e.test"
        rendered_path = tmp / "rendered-http.conf"
        render_result = harness.run_command(
            [
                "go",
                "run",
                "./tests/cmd/renderconf",
                "-pack",
                "/test/render.pack",
                "-listen-address",
                "127.0.0.1",
                "-listen-port",
                str(nginx_port),
                "-upstream",
                f"127.0.0.1:{upstream_port}",
                "-host",
                render_host,
                "-status-path",
                "/__waf/status",
                "-status-listen",
                f"127.0.0.1:{status_port}",
                "-out",
                str(rendered_path),
            ],
            cwd=root,
            timeout=180,
        )
        if render_result.returncode != 0:
            reporter.fail(
                f"renderer helper failed: {render_result.stderr[-400:]}"
            )
        reporter.require(rendered_path.is_file(), "renderer output missing")
        rendered = rendered_path.read_text(encoding="utf-8")
        for needle in (
            "waf_pack /test/render.pack;",
            f"server_name enforce.{render_host};",
            f"server_name observe.{render_host};",
            f"server_name safe.{render_host};",
            "proxy_set_header Host $host;",
            f"listen 127.0.0.1:{status_port};",
            "location = /__waf/status {",
        ):
            reporter.require(
                needle in rendered,
                f"rendered config missing {needle!r}",
            )
        reporter.require_eq(
            rendered.count("        location / {"),
            3,
            "whole-host location count",
        )
        reporter.require(
            "waf_fail_mode" not in rendered,
            "rendered config contains unsupported waf_fail_mode",
        )
        _assert_metrics_config(rendered, reporter)
        reporter.pass_(
            "rendered deterministic config with metrics zone and loopback locations"
        )

        fake_runner = harness.run_command(
            [
                "go",
                "test",
                "-count=1",
                "-run",
                "^TestDeployerFakeRunnerSuccessFailureRollback$",
                "./tests/renderfixture",
            ],
            cwd=root,
            timeout=180,
        )
        if fake_runner.returncode != 0:
            reporter.fail(
                f"deployer fake-runner smoke failed: "
                f"{(fake_runner.stdout + fake_runner.stderr)[-400:]}"
            )
        reporter.pass_("deployer fake-runner success, failure, and rollback")

        ok, reason = harness.docker_available()
        if not ok:
            reporter.skip(
                f"{reason}; containerized rendered runtime was not run"
            )
            return
        _run_container_runtime(
            reporter,
            tmp,
            pack_path,
            rendered_path,
            render_host=render_host,
            nginx_port=nginx_port,
            upstream_port=upstream_port,
            status_port=status_port,
            payload_sha=payload_sha,
        )
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def _run_container_runtime(
    reporter: Reporter,
    tmp: Path,
    pack_path: Path,
    rendered_path: Path,
    *,
    render_host: str,
    nginx_port: int,
    upstream_port: int,
    status_port: int,
    payload_sha: str,
) -> None:
    workdir = tmp / "runtime"
    workdir.mkdir(parents=True)
    shutil.copy(pack_path, workdir / "render.pack")
    shutil.copy(rendered_path, workdir / "rendered.conf")
    wrapper = """load_module /usr/local/nginx/modules/ngx_http_waf_module.so;
worker_processes 1;
daemon off;
error_log /tmp/waf-e2e/error.log info;
pid /tmp/waf-e2e/nginx.pid;
events { worker_connections 128; }
include /test/rendered.conf;
"""
    (workdir / "nginx.conf").write_text(wrapper, encoding="utf-8")
    with harness.ImageBuilder(reporter, tmp) as image:
        with harness.LocalUpstream(upstream_port):
            with harness.NginxContainer(
                reporter,
                image=image.image,
                workdir=workdir,
                conf_name="nginx.conf",
                ready_url=f"http://127.0.0.1:{status_port}/__waf/status",
            ):
                status = harness.http_get(
                    f"http://127.0.0.1:{status_port}/__waf/status"
                )
                reporter.require_eq(status.status, 200, "status endpoint status")
                status_json = status.json()
                fixtures.assert_json_fields(
                    status_json,
                    {
                        "schema_version": 1,
                        "pack_format": 2,
                        "pack_id": payload_sha,
                        "metrics_zone_configured": True,
                        "metrics_zone_name": "waf_metrics",
                        "metrics_zone_size": 1048576,
                    },
                )
                reporter.pass_(
                    f"rendered /__waf/status reports Pack v2 {payload_sha}"
                )

                business = harness.http_get(
                    f"http://127.0.0.1:{nginx_port}/__waf/status",
                    headers={"Host": f"enforce.{render_host}"},
                )
                reporter.require_eq(business.status, 200, "business status status")
                reporter.require(
                    "upstream-status-ok" in business.text,
                    "business host /__waf/status was not forwarded to upstream",
                )
                reporter.pass_(
                    "business host /__waf/status reached the upstream"
                )

                block = harness.http_get(
                    f"http://127.0.0.1:{nginx_port}/enforce?x=render-e2e-block",
                    headers={"Host": f"enforce.{render_host}"},
                )
                reporter.require_eq(block.status, 403, "enforce block status")
                observe = harness.http_get(
                    f"http://127.0.0.1:{nginx_port}/observe?x=render-e2e-block",
                    headers={"Host": f"observe.{render_host}"},
                )
                reporter.require_eq(observe.status, 200, "observe status")
                reporter.require(
                    "upstream-ok" in observe.text,
                    "observe did not reach upstream",
                )
                safe = harness.http_get(
                    f"http://127.0.0.1:{nginx_port}/safe",
                    headers={"Host": f"safe.{render_host}"},
                )
                reporter.require_eq(safe.status, 200, "safe status")
                reporter.require(
                    "upstream-ok" in safe.text,
                    "safe did not reach upstream",
                )
                reporter.pass_(
                    "enforce block, observe allow, and safe allow verified"
                )

                metrics = harness.http_get(
                    f"http://127.0.0.1:{status_port}/__waf/metrics"
                )
                reporter.require_eq(metrics.status, 200, "metrics status")
                reporter.require_eq(
                    metrics.header("content-type"),
                    "text/plain; version=0.0.4; charset=utf-8",
                    "metrics content-type",
                )
                for wanted in (
                    "# HELP waf_requests_total ",
                    "# TYPE waf_requests_total counter",
                    "# HELP waf_hits_total ",
                    "# TYPE waf_hits_total counter",
                    'waf_requests_total{site="render_enforce",action="block",stage="waf_common"} 1',
                    'waf_requests_total{site="render_observe",action="observe",stage="waf_common"} 1',
                    'waf_requests_total{site="render_safe",action="allow",stage="none"} 1',
                    'waf_hits_total{site="render_enforce",family="literal",confidence="high"} 1',
                    'waf_hits_total{site="render_observe",family="literal",confidence="high"} 1',
                ):
                    if wanted.startswith("# "):
                        present = wanted in metrics.text
                    else:
                        present = wanted in metrics.text.splitlines()
                    if not present:
                        relevant = [
                            line
                            for line in metrics.text.splitlines()
                            if "waf_requests_total" in line
                            or "waf_hits_total" in line
                        ]
                        reporter.fail(
                            f"metrics missing {wanted!r}; relevant={relevant!r}"
                        )
                reporter.require(
                    "rule_id=" not in metrics.text,
                    "metrics contains forbidden rule_id label",
                )
                reporter.pass_(
                    "GET /__waf/metrics returned expected allow/observe/block counters"
                )
                post = harness.http_request(
                    "POST",
                    f"http://127.0.0.1:{status_port}/__waf/metrics",
                )
                reporter.require_eq(post.status, 405, "POST metrics status")
                reporter.require_eq(
                    post.header("allow"),
                    "GET, HEAD",
                    "POST metrics Allow header",
                )
                reporter.pass_("POST /__waf/metrics returned 405 with Allow: GET, HEAD")

                subpath = harness.http_get(
                    f"http://127.0.0.1:{nginx_port}/enforce/nested"
                    "?x=render-e2e-block",
                    headers={"Host": f"enforce.{render_host}"},
                )
                reporter.require_eq(subpath.status, 403, "enforce subpath status")
                reporter.pass_(
                    "whole-host location / applied policy to /enforce/nested"
                )


if __name__ == "__main__":
    raise SystemExit(run_cli(main))
