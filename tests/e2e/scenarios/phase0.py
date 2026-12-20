"""Phase 0 pack/tool checks plus containerized NGINX smoke."""

from __future__ import annotations

import argparse
import json
import os
import shutil
import tempfile
from pathlib import Path

from .. import fixtures, harness
from ..cli import run_cli
from ..reporting import Reporter, ScenarioFailure, ScenarioSkip

DEFAULT_TOOLS_IMAGE = "0waf/libwaf-tools:v0.1.0"


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="scripts/e2e-phase0.py",
        description=(
            "Compile a Pack v2 without a built-in vulnerability catalog, "
            "exercise waf-pack-check/waf-eval when real libwaf tools are "
            "available, then run the enforce/observe/body smoke inside the "
            "appliance container image."
        ),
        epilog=(
            "Tool lookup: LIBWAF_TOOLS_DIR (must contain executable waf-eval "
            "and waf-pack-check) or a local 0waf/libwaf-tools:v0.1.0 image "
            "(override with LIBWAF_TOOLS_IMAGE). Missing tools report an "
            "explicit local SKIP and fail when CI is set; explicitly configured "
            "but invalid tool paths fail. Missing Docker reports a SKIP and "
            "exits 0 unless --require is set."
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
    reporter = Reporter("phase0")
    if args.require and harness.docker_gate(reporter, required=True) is not None:
        return 1
    try:
        _run(reporter)
    except ScenarioFailure:
        return 1
    except ScenarioSkip as exc:
        reporter.skip(str(exc))
        print("E2E result: non-skipped checks passed; skipped checks were not run.")
        return 0
    if reporter.skips:
        print("E2E result: non-skipped checks passed; skipped checks were not run.")
    else:
        print("E2E result: all checks passed.")
    return 0


def _ci_environment() -> bool:
    return os.environ.get("CI", "").strip().lower() not in {
        "",
        "0",
        "false",
        "no",
        "off",
    }


def _tools_in_dir(reporter: Reporter, directory: Path) -> tuple[Path, Path]:
    tools = (directory / "waf-pack-check", directory / "waf-eval")
    missing = [
        str(path)
        for path in tools
        if not (path.is_file() and os.access(path, os.X_OK))
    ]
    if missing:
        reporter.fail(
            f"LIBWAF_TOOLS_DIR is missing executable libwaf tools: {', '.join(missing)}"
        )
    return tools


def _tools_from_image(
    reporter: Reporter,
    tmp: Path,
    image: str,
) -> tuple[Path, Path] | None:
    if shutil.which("docker") is None:
        return None
    inspect = harness.run_command(
        ["docker", "image", "inspect", image],
        timeout=20,
    )
    if inspect.returncode != 0:
        return None
    tools_dir = tmp / "libwaf-tools"
    tools_dir.mkdir(parents=True, exist_ok=True)
    created = harness.run_command(["docker", "create", image], timeout=60)
    if created.returncode != 0 or not created.stdout.strip():
        reporter.fail(
            f"failed to create temporary container from {image}: "
            f"{(created.stderr or created.stdout)[-300:]}"
        )
    container_id = created.stdout.strip().splitlines()[0]
    try:
        for name in ("waf-eval", "waf-pack-check"):
            copied = harness.run_command(
                [
                    "docker",
                    "cp",
                    f"{container_id}:/usr/local/bin/{name}",
                    str(tools_dir / name),
                ],
                timeout=60,
            )
            if copied.returncode != 0:
                reporter.fail(
                    f"failed to extract {name} from {image}: "
                    f"{(copied.stderr or copied.stdout)[-300:]}"
                )
    finally:
        harness.run_command(["docker", "rm", "-f", container_id], timeout=60)
    for name in ("waf-eval", "waf-pack-check"):
        path = tools_dir / name
        if not path.is_file():
            reporter.fail(f"tools image {image} did not provide /usr/local/bin/{name}")
        path.chmod(0o755)
    return _tools_in_dir(reporter, tools_dir)


def _resolve_tools(reporter: Reporter, tmp: Path) -> tuple[Path, Path] | None:
    tools_dir_env = os.environ.get("LIBWAF_TOOLS_DIR", "").strip()
    if tools_dir_env:
        directory = Path(tools_dir_env).expanduser()
        if not directory.is_dir():
            reporter.fail(f"LIBWAF_TOOLS_DIR is not a directory: {directory}")
        return _tools_in_dir(reporter, directory)

    image_env = os.environ.get("LIBWAF_TOOLS_IMAGE", "").strip()
    image = image_env or DEFAULT_TOOLS_IMAGE
    tools = _tools_from_image(reporter, tmp, image)
    if tools is not None:
        return tools

    if image_env:
        reporter.fail(f"LIBWAF_TOOLS_IMAGE is not available locally: {image}")
    if _ci_environment():
        reporter.fail(
            "real libwaf tools are unavailable in CI: set LIBWAF_TOOLS_DIR or "
            f"provide {DEFAULT_TOOLS_IMAGE}"
        )
    reporter.skip(
        "real waf-eval/waf-pack-check unavailable: set LIBWAF_TOOLS_DIR or "
        f"provide local {DEFAULT_TOOLS_IMAGE} image"
    )
    return None


def _run(reporter: Reporter) -> None:
    root = harness.repo_root()
    tmp = Path(tempfile.mkdtemp(prefix="waf-phase0-e2e-")).resolve()
    try:
        policy_path = tmp / "tiny-policy.json"
        fixtures.write_policy_fixture("phase0", policy_path)
        pack_path = tmp / "tiny.pack"
        # Compile without --rules: the public repository has no built-in
        # vulnerability rule catalog.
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
            reporter.fail(
                f"go run ./cmd/wafd pack failed: {pack_result.stderr[-400:]}"
            )
        pack_json = json.loads(pack_result.stdout)
        reporter.require(pack_json.get("size_bytes", 0) > 0, "pack size")
        reporter.require(
            str(pack_json.get("pack_sha256", "")).startswith("sha256:"),
            "pack_sha256",
        )
        reporter.require(
            str(pack_json.get("payload_sha256", "")).startswith("sha256:"),
            "payload_sha256",
        )
        reporter.require_eq(
            len(str(pack_json.get("build_id", ""))),
            16,
            "build_id length",
        )
        payload_sha = pack_json["payload_sha256"]
        reporter.pass_(
            f"Go pack compiled (pack={pack_json['pack_sha256']}, "
            f"payload={payload_sha})"
        )

        tools = _resolve_tools(reporter, tmp)
        if tools is not None:
            pack_check_bin, waf_eval_bin = tools
            pack_check = harness.run_command(
                [str(pack_check_bin), str(pack_path)],
                cwd=root,
                timeout=60,
            )
            if pack_check.returncode != 0:
                reporter.fail(
                    f"waf-pack-check rejected the pack: {pack_check.stderr[-300:]}"
                )
            expected_prefix = f"ok pack_id={payload_sha} format=2 sites=3 "
            reporter.require(
                pack_check.stdout.startswith(expected_prefix),
                f"unexpected waf-pack-check output: {pack_check.stdout.strip()}",
            )
            reporter.pass_("waf-pack-check loaded the Go pack")

            def run_eval(site: str, target: str) -> tuple[int, dict[str, object]]:
                result = harness.run_command(
                    [
                        str(waf_eval_bin),
                        "--pack",
                        str(pack_path),
                        "--site",
                        site,
                        "--target",
                        target,
                    ],
                    cwd=root,
                    timeout=60,
                )
                try:
                    payload = json.loads(result.stdout)
                except json.JSONDecodeError:
                    reporter.fail(
                        f"waf-eval returned invalid JSON: {result.stdout[:300]}"
                    )
                return result.returncode, payload

            rc, eval_json = run_eval("site_enforce", "/block?x=waf-e2e-block")
            reporter.require_eq(rc, 3, "waf-eval enforce exit code")
            fixtures.assert_json_fields(
                eval_json,
                {
                    "ok": True,
                    "action": "block",
                    "status": 403,
                    "would_block": 1,
                    "internal_error": 0,
                    "rule_id": "e2e.target.block",
                    "family": "literal",
                    "field": "target",
                },
            )
            rc, eval_json = run_eval("site_observe", "/block?x=waf-e2e-block")
            reporter.require_eq(rc, 0, "waf-eval observe exit code")
            fixtures.assert_json_fields(
                eval_json,
                {
                    "ok": True,
                    "action": "allow",
                    "would_block": 1,
                    "internal_error": 0,
                    "rule_id": "e2e.target.block",
                    "family": "literal",
                    "field": "target",
                },
            )
            rc, eval_json = run_eval("site_allow", "/safe")
            reporter.require_eq(rc, 0, "waf-eval allow exit code")
            fixtures.assert_json_fields(
                eval_json,
                {
                    "ok": True,
                    "action": "allow",
                    "status": 0,
                    "would_block": 0,
                    "internal_error": 0,
                    "rule_id": None,
                },
            )
            reporter.pass_("waf-eval enforce/observe/allow semantics")

        ok, reason = harness.docker_available()
        if not ok:
            reporter.skip(
                f"{reason}; containerized Phase 0 NGINX smoke was not run"
            )
            return
        _run_container_smoke(reporter, tmp, pack_path, payload_sha)
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def _run_container_smoke(
    reporter: Reporter,
    tmp: Path,
    pack_path: Path,
    payload_sha: str,
) -> None:
    workdir = tmp / "nginx-smoke"
    workdir.mkdir(parents=True)
    shutil.copy(pack_path, workdir / "tiny.pack")
    nginx_port, upstream_port, status_port = harness.allocate_ports(3)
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
    waf_pack /test/tiny.pack;
    server {{
        listen 127.0.0.1:{nginx_port};
        location = /observe {{
            waf_site site_observe;
            waf_mode observe;
            waf_body_mode stream;
            proxy_pass http://127.0.0.1:{upstream_port}/;
        }}
        location = /safe {{
            waf_site site_enforce;
            waf_mode enforce;
            waf_body_mode stream;
            proxy_pass http://127.0.0.1:{upstream_port}/;
        }}
        location = /block {{
            waf_site site_enforce;
            waf_mode enforce;
            waf_body_mode stream;
            proxy_pass http://127.0.0.1:{upstream_port}/;
        }}
        location = /body {{
            waf_site site_enforce;
            waf_mode enforce;
            waf_body_mode stream;
            waf_body_window 64k;
            waf_body_overlap 4k;
            waf_body_stream_limit 16m;
            proxy_pass http://127.0.0.1:{upstream_port}/;
        }}
        location / {{ return 404; }}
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
    (workdir / "nginx.conf").write_text(config, encoding="utf-8")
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
                        "mode": "enforce",
                        "body_mode": "stream",
                        "stream_forward": False,
                        "pack_id": payload_sha,
                    },
                )
                reporter.pass_("containerized nginx status endpoint matches Pack v2")

                block = harness.http_get(
                    f"http://127.0.0.1:{nginx_port}/block?x=waf-e2e-block"
                )
                reporter.require_eq(block.status, 403, "enforce target status")
                body = harness.http_request(
                    "POST",
                    f"http://127.0.0.1:{nginx_port}/body",
                    headers={"Content-Type": "text/plain"},
                    body=b"waf-e2e-body",
                )
                reporter.require_eq(body.status, 403, "enforce body status")
                observe = harness.http_get(
                    f"http://127.0.0.1:{nginx_port}/observe?x=waf-e2e-block"
                )
                reporter.require_eq(observe.status, 200, "observe status")
                reporter.require(
                    "upstream-ok" in observe.text,
                    "observe request did not reach upstream",
                )
                safe = harness.http_get(f"http://127.0.0.1:{nginx_port}/safe")
                reporter.require_eq(safe.status, 200, "safe status")
                reporter.require(
                    "upstream-ok" in safe.text,
                    "safe request did not reach upstream",
                )
                reporter.pass_(
                    "containerized NGINX blocked target/body and allowed observe/safe"
                )


if __name__ == "__main__":
    raise SystemExit(run_cli(main))
