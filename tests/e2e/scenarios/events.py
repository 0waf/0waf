"""Containerized event pipeline, redaction, drop, and lazy-open E2E."""

from __future__ import annotations

import argparse
import base64
import datetime
import hashlib
import json
import os
import re
import shutil
import sys
import tempfile
import time
from pathlib import Path
from typing import Any

from .. import fixtures, harness
from ..cli import run_cli
from ..reporting import Reporter, ScenarioFailure


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="scripts/e2e-events.py",
        description=(
            "Run the events pipeline inside the appliance image: drop before "
            "logd, control before logd, lazy event DB open, schema/redaction "
            "checks, exception/observe events, archive listing/download, "
            "retention updates and cleanup, and drop after logd stops."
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
    reporter = Reporter("events")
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
    print(f"E2E result: all events checks passed ({reporter.passes} PASS).")
    return 0


class _ContainerTracker:
    def __init__(self) -> None:
        self.names: list[str] = []

    def start(
        self,
        reporter: Reporter,
        image: str,
        shared: Path,
        name: str,
        command: str,
    ) -> str:
        result = harness.run_command(
            [
                "docker",
                "run",
                "-d",
                "--name",
                name,
                "--network",
                "host",
                "-v",
                f"{shared}:/data",
                "--entrypoint",
                "/bin/sh",
                image,
                "-c",
                command,
            ],
            timeout=60,
        )
        if result.returncode != 0:
            reporter.fail(
                f"failed to start container {name}: {result.stderr[-400:]}"
            )
        self.names.append(name)
        return name

    def stop(self, name: str) -> None:
        if name in self.names:
            harness.run_command(["docker", "rm", "-f", name], timeout=30)
            self.names.remove(name)

    def cleanup(self) -> None:
        for name in list(self.names):
            self.stop(name)


def _is_running(name: str) -> bool:
    result = harness.run_command(
        ["docker", "inspect", "--format", "{{.State.Running}}", name],
        timeout=15,
    )
    return result.returncode == 0 and result.stdout.strip() == "true"


def _container_logs(name: str, tail: int = 80) -> str:
    result = harness.run_command(
        ["docker", "logs", "--tail", str(tail), name],
        timeout=20,
    )
    return result.stdout + result.stderr


def _run(reporter: Reporter) -> None:
    tmp = Path(tempfile.mkdtemp(prefix="waf-events-e2e-")).resolve()
    shared = tmp / "shared"
    shared.mkdir(parents=True)
    shared.chmod(0o777)
    tracker = _ContainerTracker()
    try:
        ports = harness.allocate_ports(4)
        control_port, nginx_port, upstream_port, status_port = ports
        with harness.ImageBuilder(reporter, tmp) as image:
            try:
                _build_events_pack(reporter, image.image, shared)
                http_conf = shared / "http.conf"
                http_conf.write_text(
                    _http_conf(
                        nginx_port=nginx_port,
                        upstream_port=upstream_port,
                        status_port=status_port,
                    ),
                    encoding="utf-8",
                )
                (shared / "nginx.conf").write_text(
                    _wrapper_conf(),
                    encoding="utf-8",
                )
                (shared / "wafd.yaml").write_text(
                    json.dumps(
                        _wafd_config(control_port, status_port),
                        indent=2,
                    )
                    + "\n",
                    encoding="utf-8",
                )
                with harness.LocalUpstream(upstream_port):
                    _run_checks(
                        reporter,
                        image.image,
                        shared,
                        tracker,
                        control_port=control_port,
                        nginx_port=nginx_port,
                        status_port=status_port,
                    )
            finally:
                tracker.cleanup()
                harness.run_command(
                    [
                        "docker",
                        "run",
                        "--rm",
                        "-v",
                        f"{tmp}:/cleanup",
                        "--entrypoint",
                        "/bin/sh",
                        image.image,
                        "-c",
                        "chmod -R a+rwX /cleanup",
                    ],
                    timeout=30,
                )
    finally:
        tracker.cleanup()
        shutil.rmtree(tmp, ignore_errors=True)


def _build_events_pack(reporter: Reporter, image: str, shared: Path) -> None:
    policy = shared / "policy.json"
    fixtures.write_policy_fixture("events", policy)
    result = harness.run_command(
        [
            "docker",
            "run",
            "--rm",
            "-v",
            f"{shared}:/data",
            "--entrypoint",
            "/usr/local/bin/wafd",
            image,
            "pack",
            "--policy",
            "/data/policy.json",
            "--out",
            "/data/events.pack",
        ],
        timeout=60,
    )
    if result.returncode != 0:
        reporter.fail(f"container wafd pack failed: {result.stderr[-400:]}")
    pack = shared / "events.pack"
    reporter.require(pack.is_file(), "events pack was not produced")
    reporter.pass_("built deterministic events Pack v2")


def _wafd_config(control_port: int, status_port: int) -> dict[str, Any]:
    return {
        "control": {
            "listen": f"127.0.0.1:{control_port}",
            "database": "/data/control.db",
        },
        "deployer": {
            "socket": "/data/deployer.sock",
            "artifacts_root": "/data/artifacts",
            "install_root": "/data/install",
        },
        "logd": {
            "socket": "/data/events.sock",
            "control_socket": "/data/control.sock",
            "event_database": "/data/events.db",
            "archive_dir": "/data/events-archive",
            "request_samples": True,
            "max_request_sample_bytes": 2048,
        },
        "nginx": {
            "event_socket": "/data/events.sock",
            "status_listen": f"127.0.0.1:{status_port}",
        },
    }


def _wrapper_conf() -> str:
    return """load_module /usr/local/nginx/modules/ngx_http_waf_module.so;
worker_processes 1;
daemon off;
error_log /tmp/waf-e2e/error.log info;
pid /tmp/waf-e2e/nginx.pid;
events { worker_connections 128; }
include /data/http.conf;
"""


def _http_conf(
    *,
    nginx_port: int,
    upstream_port: int,
    status_port: int,
) -> str:
    return f"""http {{
    access_log off;
    client_body_temp_path /tmp/waf-e2e/client_body_temp;
    proxy_temp_path /tmp/waf-e2e/proxy_temp;
    fastcgi_temp_path /tmp/waf-e2e/fastcgi_temp;
    uwsgi_temp_path /tmp/waf-e2e/uwsgi_temp;
    scgi_temp_path /tmp/waf-e2e/scgi_temp;

    waf_pack /data/events.pack;
    waf_config_file /data/http.conf;
    waf_event_socket /data/events.sock;

    waf_body_mode stream;
    waf_body_window 64k;
    waf_body_overlap 4k;
    waf_body_stream_limit 16m;
    waf_stream_forward off;

    server {{
        listen 127.0.0.1:{nginx_port};

        location = /observe {{
            waf_site site_observe;
            waf_mode observe;
            proxy_pass http://127.0.0.1:{upstream_port}/;
        }}

        location / {{
            waf_site site_events;
            waf_mode enforce;
            proxy_pass http://127.0.0.1:{upstream_port}/;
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


def _run_checks(
    reporter: Reporter,
    image: str,
    shared: Path,
    tracker: _ContainerTracker,
    *,
    control_port: int,
    nginx_port: int,
    status_port: int,
) -> None:
    nginx_name = tracker.start(
        reporter,
        image,
        shared,
        f"waf-events-nginx-{os.getpid()}",
        f"{harness.nginx_setup_command()} && "
        "exec /usr/local/sbin/nginx -c /data/nginx.conf -p /tmp/waf-e2e/",
    )
    harness.wait_for_http(
        f"http://127.0.0.1:{status_port}/__waf/status",
        timeout=20,
    )
    status_before = harness.http_get(
        f"http://127.0.0.1:{status_port}/__waf/status"
    ).json()
    fixtures.assert_json_fields(
        status_before,
        {
            "schema_version": 1,
            "pack_format": 2,
            "event_socket_configured": True,
        },
    )
    drop_before = int(status_before.get("event_dropped_total", 0))
    blocked = harness.http_get(
        f"http://127.0.0.1:{nginx_port}/blocked?x=events-e2e-block"
    )
    reporter.require_eq(blocked.status, 403, "drop-before-logd blocked status")
    status_after = harness.http_get(
        f"http://127.0.0.1:{status_port}/__waf/status"
    ).json()
    drop_after = int(status_after.get("event_dropped_total", 0))
    reporter.require(
        drop_after > drop_before and drop_after > 0,
        f"event_dropped_total did not increase without logd "
        f"({drop_before} -> {drop_after})",
    )
    reporter.pass_(
        "drop-before-logd: blocked request returned 403 and event_dropped_total "
        f"increased ({drop_before} -> {drop_after})"
    )

    control_name = tracker.start(
        reporter,
        image,
        shared,
        f"waf-events-control-{os.getpid()}",
        "exec setpriv --reuid=waf --regid=waf --init-groups "
        "/usr/local/bin/wafd control --config /data/wafd.yaml",
    )
    harness.wait_for_http(f"http://127.0.0.1:{control_port}/healthz", timeout=25)
    client = harness.ControlClient(
        f"http://127.0.0.1:{control_port}",
        reporter,
    )
    status_unavailable = client.get("/api/v1/system/status").json()
    reporter.require_eq(
        (status_unavailable.get("events") or {}).get("status"),
        "unavailable",
        "events status before logd",
    )
    site_503 = client.request(
        "GET",
        "/api/v1/sites/site_events/events?limit=200",
        expect=503,
        csrf=False,
    )
    reporter.require(
        "unavailable" in site_503.text.lower(),
        "site events 503 did not mention unavailable",
    )
    global_503 = client.request(
        "GET",
        "/api/v1/events?limit=200",
        expect=503,
        csrf=False,
    )
    reporter.require(
        "unavailable" in global_503.text.lower(),
        "global events 503 did not mention unavailable",
    )
    reporter.require(
        not (shared / "events.db").exists(),
        "control queries created the event database before logd started",
    )
    reporter.pass_(
        "control before logd reports events unavailable and returns 503 without "
        "creating the event database"
    )

    control_id_before = harness.run_command(
        [
            "docker",
            "inspect",
            "--format",
            "{{.Id}}",
            control_name,
        ],
        timeout=15,
    ).stdout.strip()
    logd_name = tracker.start(
        reporter,
        image,
        shared,
        f"waf-events-logd-{os.getpid()}",
        # The production socket directory is setgid waf-events; this
        # standalone scenario uses a host-mounted directory, so run logd with
        # the dedicated event group to match the container socket contract.
        "exec setpriv --reuid=waf --regid=waf-events --init-groups "
        "/usr/local/bin/wafd logd --config /data/wafd.yaml",
    )
    try:
        harness.wait_for(
            lambda: (shared / "events.sock").exists()
            and (shared / "events.db").is_file(),
            timeout=20,
            message="logd socket and event database",
        )
    except TimeoutError:
        print(_container_logs(logd_name), file=sys.stderr)
        reporter.fail("logd did not create its socket and event database")
    reporter.require(_is_running(control_name), "control exited before logd")
    control_id_after = harness.run_command(
        ["docker", "inspect", "--format", "{{.Id}}", control_name],
        timeout=15,
    ).stdout.strip()
    reporter.require_eq(
        control_id_after,
        control_id_before,
        "control container restarted when logd started",
    )
    reporter.pass_(
        "logd started after control; control stayed alive without restart"
    )

    config_sha = hashlib.sha256((shared / "http.conf").read_bytes()).hexdigest()
    status = harness.wait_for(
        lambda: _status_matching(
            status_port,
            f"sha256:{config_sha}",
        ),
        timeout=10,
        message="status with config_sha256",
    )
    reporter.pass_(
        f"status config_sha256 matches http.conf and pack_id={status.get('pack_id')}"
    )

    secret_cookie = "SECRET_COOKIE_VALUE"
    secret_auth = "SECRET_AUTH_VALUE"
    secret_api_key = "SECRET_API_KEY_VALUE"
    secret_auth_token = "SECRET_AUTH_TOKEN_VALUE"
    secret_query = "SECRET_QUERY_TOKEN"
    secret_ref = "SECRET_REF_TOKEN"
    secret_body = "SECRET_BODY_PASS"
    expect_agent = "waf-e2e-agent/1"
    expect_referer = f"http://example.test/ref?token={secret_ref}&view=1"
    sensitive_headers = {
        "User-Agent": expect_agent,
        "Referer": expect_referer,
        "Accept": "*/*",
        "X-Requested-With": "waf-e2e",
        "Cookie": f"e2e_session={secret_cookie}",
        "Authorization": f"Bearer {secret_auth}",
        "X-Api-Key": secret_api_key,
        "X-Auth-Token": secret_auth_token,
    }
    base_url = f"http://127.0.0.1:{nginx_port}"

    blocked_get = harness.http_get(
        f"{base_url}/blocked?x=events-e2e-block&token={secret_query}&q=keep-me",
        headers=sensitive_headers,
    )
    reporter.require_eq(blocked_get.status, 403, "/blocked GET status")
    reporter.pass_("/blocked?x=events-e2e-block returned 403")

    body = (
        f"user=bob&password={secret_body}"
        f"&q=events-e2e-block&note=keep&pad={'a' * 4096}"
    )
    blocked_post = harness.http_request(
        "POST",
        f"{base_url}/blocked?token={secret_query}&note=keep-me",
        headers={
            **sensitive_headers,
            "Content-Type": "application/x-www-form-urlencoded",
        },
        body=body,
    )
    reporter.require_eq(blocked_post.status, 403, "/blocked POST status")
    reporter.pass_(f"/blocked POST body ({len(body)} bytes) returned 403")

    excused = harness.http_get(
        f"{base_url}/excused?x=events-e2e-block&token={secret_query}",
        headers=sensitive_headers,
    )
    reporter.require_eq(excused.status, 200, "/excused status")
    reporter.require("upstream-ok" in excused.text, "/excused body")
    reporter.pass_("/excused returned 200 (exception suppressed the hit)")
    safe = harness.http_get(f"{base_url}/safe")
    reporter.require_eq(safe.status, 200, "/safe status")
    reporter.require("upstream-ok" in safe.text, "/safe body")
    reporter.pass_("/safe returned 200")
    observe = harness.http_get(
        f"{base_url}/observe?x=events-e2e-observe&token={secret_query}",
        headers=sensitive_headers,
    )
    reporter.require_eq(observe.status, 200, "/observe status")
    reporter.require("upstream-ok" in observe.text, "/observe body")
    reporter.pass_("/observe?x=events-e2e-observe returned 200")

    def site_page(site_id: str, count: int) -> list[dict[str, Any]] | None:
        page = client.get(f"/api/v1/sites/{site_id}/events?limit=200").json()
        events = page.get("events") or []
        return events if len(events) == count else None

    site_events = harness.wait_for(
        lambda: site_page("site_events", 3),
        timeout=15,
        message="site_events event count 3",
    )
    observe_events = harness.wait_for(
        lambda: site_page("site_observe", 1),
        timeout=15,
        message="site_observe event count 1",
    )
    time.sleep(0.2)
    global_page = client.get("/api/v1/events?limit=200").json()
    global_events = global_page.get("events") or []
    reporter.require_eq(len(global_events), 4, "global event count")
    reporter.require(
        not any(event.get("path") == "/safe" for event in global_events),
        "benign /safe request produced an event",
    )
    status_ok = client.get("/api/v1/system/status").json()
    reporter.require_eq(
        (status_ok.get("events") or {}).get("status"),
        "ok",
        "events status after lazy open",
    )
    reporter.require(_is_running(control_name), "control exited during queries")
    reporter.pass_(
        "control event API lazily opened/reopened the event DB without restart"
    )
    _assert_event_payloads(
        reporter,
        global_events,
        site_events,
        observe_events,
        shared=shared,
        expected_host=f"127.0.0.1:{nginx_port}",
        secret_query=secret_query,
        secret_ref=secret_ref,
        secret_body=secret_body,
        secret_cookie=secret_cookie,
        secret_auth=secret_auth,
        secret_api_key=secret_api_key,
        secret_auth_token=secret_auth_token,
        post_body_len=len(body),
        expect_agent=expect_agent,
    )
    reporter.pass_(
        "event API returned valid schema v1 block, exception, and observe evidence "
        "without leaking secrets"
    )
    _assert_archives_e2e(reporter, client, logd_name)
    logd_name = _assert_retention_e2e(
        reporter,
        client,
        shared,
        tracker=tracker,
        image=image,
        logd_name=logd_name,
    )

    drop_before_stop = int(
        harness.http_get(f"http://127.0.0.1:{status_port}/__waf/status")
        .json()
        .get("event_dropped_total", 0)
    )
    tracker.stop(logd_name)
    time.sleep(0.3)
    dropped_again = harness.http_get(
        f"{base_url}/blocked?x=events-e2e-block"
    )
    reporter.require_eq(dropped_again.status, 403, "post-stop blocked status")
    status_after_stop = harness.http_get(
        f"http://127.0.0.1:{status_port}/__waf/status"
    ).json()
    drop_after_stop = int(status_after_stop.get("event_dropped_total", 0))
    reporter.require(
        drop_after_stop > drop_before_stop,
        f"event_dropped_total did not increase after logd stop "
        f"({drop_before_stop} -> {drop_after_stop})",
    )
    reporter.pass_(
        "post-logd-stop: blocked request returned 403 and event_dropped_total "
        f"increased ({drop_before_stop} -> {drop_after_stop})"
    )
    tracker.stop(nginx_name)
    tracker.stop(control_name)
    reporter.pass_("stopped temporary nginx, logd, and control containers")


def _container_exec(name: str, *args: str) -> Any:
    return harness.run_command(["docker", "exec", name, *args], timeout=30)


def _container_file_exists(name: str, path: str) -> bool:
    return _container_exec(name, "test", "-f", path).returncode == 0


def _container_read_bytes(name: str, path: str) -> bytes:
    result = _container_exec(name, "base64", "-w0", path)
    if result.returncode != 0:
        return b""
    return base64.b64decode(result.stdout.strip())


def _assert_archives_e2e(
    reporter: Reporter,
    client: harness.ControlClient,
    logd_name: str,
) -> None:
    harness.wait_for(
        lambda: bool(
            client.get("/api/v1/events/archives?limit=20").json().get("files")
        ),
        timeout=10,
        message="logd archive files",
    )
    create_old = _container_exec(
        logd_name,
        "sh",
        "-c",
        "mkdir -p /data/events-archive/site_events && "
        "printf 'old-archive-for-retention-e2e' > "
        "/data/events-archive/site_events/20200101.jsonl.zst && "
        "chown waf:waf /data/events-archive/site_events/20200101.jsonl.zst && "
        "chmod 0640 /data/events-archive/site_events/20200101.jsonl.zst",
    )
    reporter.require(
        create_old.returncode == 0,
        f"could not create expired archive fixture: {create_old.stderr[-300:]}",
    )

    first_page = client.get("/api/v1/events/archives?limit=1").json()
    first_files = first_page.get("files") or []
    reporter.require_eq(first_page.get("page"), 1, "archive page")
    reporter.require_eq(first_page.get("limit"), 1, "archive limit")
    reporter.require(
        int(first_page.get("total", 0)) >= 2,
        f"archive total too small: {first_page}",
    )
    reporter.require(
        first_page.get("has_more") is True and len(first_files) == 1,
        f"archive first page shape: {first_page}",
    )
    reporter.require(
        first_files[0].get("date") != "2020-01-01",
        f"archive list is not newest-first: {first_files[0]}",
    )

    second_page = client.get("/api/v1/events/archives?page=2&limit=1").json()
    reporter.require_eq(second_page.get("page"), 2, "archive page 2")
    reporter.require(
        len(second_page.get("files") or []) == 1,
        f"archive page 2 files: {second_page}",
    )

    filtered = client.get(
        "/api/v1/events/archives?site_id=site_observe&limit=20"
    ).json()
    filtered_files = filtered.get("files") or []
    reporter.require(
        bool(filtered_files)
        and all(file.get("site_id") == "site_observe" for file in filtered_files),
        f"archive site filter mismatch: {filtered}",
    )
    chosen = filtered_files[0]
    site_id = str(chosen.get("site_id") or "")
    filename = str(chosen.get("filename") or "")
    expected = _container_read_bytes(
        logd_name,
        f"/data/events-archive/{site_id}/{filename}",
    )
    reporter.require(bool(expected), "archive fixture file is empty")

    download = client.get(f"/api/v1/events/archives/{site_id}/{filename}")
    reporter.require_eq(download.status, 200, "archive download status")
    reporter.require_eq(
        download.header("content-type"),
        "application/zstd",
        "archive download content-type",
    )
    disposition = download.header("content-disposition") or ""
    reporter.require(
        "attachment" in disposition and filename in disposition,
        f"archive download content-disposition: {disposition!r}",
    )
    reporter.require_eq(download.body, expected, "archive download bytes")

    client.request(
        "GET",
        "/api/v1/events/archives/site_events/20200101.jsonl.zst.partial",
        expect=400,
        csrf=False,
    )
    client.request(
        "GET",
        "/api/v1/events/archives/site_events/20990101.jsonl.zst",
        expect=404,
        csrf=False,
    )
    client.request(
        "GET",
        "/api/v1/events/archives?page=0",
        expect=400,
        csrf=False,
    )
    reporter.pass_(
        "archive API lists paginated files, filters by site, streams exact "
        "JSONL.zst bytes, and rejects invalid paths"
    )


def _event_ids(client: harness.ControlClient, event_id: str) -> list[str]:
    page = client.get(f"/api/v1/events?event_id={event_id}&limit=10").json()
    return [str(item.get("event_id") or "") for item in (page.get("events") or [])]


def _retention_runtime(
    client: harness.ControlClient,
) -> dict[str, Any]:
    response = client.get("/api/v1/events/retention").json()
    runtime = response.get("runtime")
    return runtime if isinstance(runtime, dict) else {}


def _retention_matches(
    client: harness.ControlClient,
    retention_days: int,
    archive_retention_days: int,
) -> bool:
    runtime = _retention_runtime(client)
    return (
        runtime.get("available") is True
        and runtime.get("retention_days") == retention_days
        and runtime.get("archive_retention_days") == archive_retention_days
    )


def _assert_retention_e2e(
    reporter: Reporter,
    client: harness.ControlClient,
    shared: Path,
    *,
    tracker: _ContainerTracker,
    image: str,
    logd_name: str,
) -> str:
    baseline = {"retention_days": 30, "archive_retention_days": 180}
    initial = client.get("/api/v1/events/retention").json()
    reporter.require_eq(initial.get("source"), "config", "initial retention source")
    reporter.require(
        initial.get("has_override") is False,
        f"initial retention override: {initial}",
    )
    reporter.require_eq(initial.get("config"), baseline, "initial retention config")
    initial_runtime = initial.get("runtime") or {}
    reporter.require(
        initial_runtime.get("available") is True
        and initial_runtime.get("retention_days") == 30
        and initial_runtime.get("archive_retention_days") == 180,
        f"initial retention runtime: {initial_runtime}",
    )

    old_time = datetime.datetime.now(datetime.timezone.utc) - datetime.timedelta(days=40)
    old_timestamp = (
        old_time.isoformat(timespec="milliseconds").replace("+00:00", "Z")
    )
    old_event_id = "evt_e2e_retention_old"
    old_archive_path = (
        "/data/events-archive/site_events/"
        f"{old_time.strftime('%Y%m%d')}.jsonl.zst"
    )
    chmod_socket = _container_exec(
        logd_name,
        "chmod",
        "0666",
        "/data/events.sock",
    )
    reporter.require(
        chmod_socket.returncode == 0,
        f"could not make test event socket writable: {chmod_socket.stderr[-300:]}",
    )
    fixtures.send_unix_datagram(
        shared / "events.sock",
        fixtures.seed_event_payload(
            event_id=old_event_id,
            rule_id="e2e.events.retention",
            path="/old-retention",
            matched_text="old retention",
            request_id="req_e2e_retention_old",
            site_id="site_events",
            timestamp=old_timestamp,
        ),
    )
    harness.wait_for(
        lambda: _event_ids(client, old_event_id) == [old_event_id],
        timeout=10,
        message="old retention event persistence",
    )
    harness.wait_for(
        lambda: _container_file_exists(logd_name, old_archive_path),
        timeout=10,
        message="old retention archive file",
    )

    updated = client.put(
        "/api/v1/events/retention",
        {"retention_days": 10, "archive_retention_days": 15},
    ).json()
    reporter.require_eq(updated.get("source"), "override", "updated retention source")
    reporter.require(
        updated.get("has_override") is True
        and updated.get("config") == {
            "retention_days": 10,
            "archive_retention_days": 15,
        },
        f"updated retention response: {updated}",
    )
    runtime = updated.get("runtime") or {}
    reporter.require(
        runtime.get("available") is True
        and runtime.get("retention_days") == 10
        and runtime.get("archive_retention_days") == 15,
        f"updated retention runtime: {runtime}",
    )

    harness.wait_for(
        lambda: _event_ids(client, old_event_id) == [],
        timeout=10,
        message="expired event cleanup",
    )
    harness.wait_for(
        lambda: not _container_file_exists(logd_name, old_archive_path)
        and not _container_file_exists(
            logd_name,
            "/data/events-archive/site_events/20200101.jsonl.zst",
        ),
        timeout=10,
        message="expired archive cleanup",
    )
    reporter.require(
        bool(
            client.get(
                "/api/v1/events/archives?site_id=site_observe&limit=20"
            ).json().get("files")
        ),
        "current archive was removed by retention cleanup",
    )
    reporter.pass_(
        "retention PUT hot-applied to logd and pruned expired events and archives"
    )

    configured_audit = client.get(
        "/api/v1/audit-logs?action=event_retention.configure"
    ).json()
    configured_logs = configured_audit.get("audit_logs") or []
    reporter.require(
        bool(configured_logs)
        and configured_logs[0].get("result") == "success",
        f"retention configure audit: {configured_audit}",
    )

    persisted = client.put(
        "/api/v1/events/retention",
        {"retention_days": 11, "archive_retention_days": 17},
    ).json()
    reporter.require_eq(
        persisted.get("config"),
        {"retention_days": 11, "archive_retention_days": 17},
        "persisted retention config",
    )

    tracker.stop(logd_name)
    restarted_name = tracker.start(
        reporter,
        image,
        shared,
        f"waf-events-logd-restart-{os.getpid()}",
        "exec setpriv --reuid=waf --regid=waf-events --init-groups "
        "/usr/local/bin/wafd logd --config /data/wafd.yaml",
    )
    try:
        harness.wait_for(
            lambda: _retention_matches(client, 11, 17),
            timeout=20,
            message="restarted logd applied persisted retention override",
        )
    except TimeoutError:
        print(_container_logs(restarted_name), file=sys.stderr)
        reporter.fail("restarted logd did not load persisted retention override")
    reporter.pass_(
        "logd restart loaded the persisted control.db retention override"
    )

    reset = client.request("DELETE", "/api/v1/events/retention", expect=200).json()
    reporter.require_eq(reset.get("source"), "config", "reset retention source")
    reporter.require(
        reset.get("has_override") is False
        and reset.get("config") == baseline,
        f"reset retention response: {reset}",
    )
    reset_runtime = reset.get("runtime") or {}
    reporter.require(
        reset_runtime.get("available") is True
        and reset_runtime.get("retention_days") == 30
        and reset_runtime.get("archive_retention_days") == 180,
        f"reset retention runtime: {reset_runtime}",
    )
    reset_audit = client.get(
        "/api/v1/audit-logs?action=event_retention.reset"
    ).json()
    reporter.require(
        bool(reset_audit.get("audit_logs")),
        f"retention reset audit: {reset_audit}",
    )
    download_audit = client.get(
        "/api/v1/audit-logs?action=event_archive.download"
    ).json()
    reporter.require(
        bool(download_audit.get("audit_logs")),
        f"archive download audit: {download_audit}",
    )
    reporter.pass_(
        "retention DELETE restored baseline and retention/archive actions are audited"
    )
    return restarted_name


def _status_matching(
    status_port: int,
    want_config_sha: str,
) -> dict[str, Any] | None:
    try:
        result = harness.http_get(
            f"http://127.0.0.1:{status_port}/__waf/status",
            timeout=2,
        )
    except OSError:
        return None
    if result.status != 200:
        return None
    payload = result.json()
    if payload.get("config_sha256") == want_config_sha:
        return payload
    return None


def _assert_event_payloads(
    reporter: Reporter,
    global_events: list[dict[str, Any]],
    site_events: list[dict[str, Any]],
    observe_events: list[dict[str, Any]],
    *,
    shared: Path,
    expected_host: str,
    secret_query: str,
    secret_ref: str,
    secret_body: str,
    secret_cookie: str,
    secret_auth: str,
    secret_api_key: str,
    secret_auth_token: str,
    post_body_len: int,
    expect_agent: str,
) -> None:
    pack_bytes = (shared / "events.pack").read_bytes()
    pack_id = str(global_events[0].get("pack_id") or "")
    reporter.require(pack_id.startswith("sha256:"), "event pack_id missing")
    reporter.require(
        (shared / "events.pack").is_file() and pack_bytes,
        "event pack bytes missing",
    )

    forbidden_keys = {
        "request_sample",
        "cookie",
        "cookies",
        "authorization",
        "set-cookie",
        "proxy-authorization",
        "x-api-key",
        "x-auth-token",
    }
    sensitive_fragments = (
        "token",
        "secret",
        "session",
        "auth",
        "cookie",
        "api-key",
        "apikey",
        "credential",
        "password",
        "passwd",
        "jwt",
    )

    def iter_keys(value: Any) -> list[str]:
        keys: list[str] = []
        if isinstance(value, dict):
            for key, nested in value.items():
                keys.append(key)
                keys.extend(iter_keys(nested))
        elif isinstance(value, list):
            for item in value:
                keys.extend(iter_keys(item))
        return keys

    seen_event_ids: set[str] = set()
    seen_request_ids: set[str] = set()
    for event in global_events:
        reporter.require_eq(event.get("schema_version"), 1, "event schema")
        event_id = str(event.get("event_id") or "")
        reporter.require(
            event_id.startswith("evt_"),
            f"event_id must use evt_ prefix: {event_id!r}",
        )
        reporter.require(event_id not in seen_event_ids, "duplicate event_id")
        seen_event_ids.add(event_id)
        request_id = str(event.get("request_id") or "")
        reporter.require(request_id.startswith("req_"), "request_id prefix")
        reporter.require(
            request_id not in seen_request_ids,
            "duplicate request_id",
        )
        seen_request_ids.add(request_id)
        reporter.require(
            bool(re.match(r"^\d{4}-\d{2}-\d{2}T", str(event.get("ts") or ""))),
            f"invalid ts {event.get('ts')!r}",
        )
        reporter.require(
            event.get("site_id") in {"site_events", "site_observe"},
            "unexpected event site_id",
        )
        reporter.require(
            event.get("event_type") in {"attack", "waf_exception_hit"},
            "unexpected event_type",
        )
        reporter.require(event.get("pack_id") == pack_id, "event pack_id")
        reporter.require_eq(
            event.get("trusted_client_ip"),
            "127.0.0.1",
            "event trusted_client_ip",
        )
        reporter.require_eq(event.get("host"), expected_host, "event host")
        bad_keys = set(iter_keys(event)) & forbidden_keys
        reporter.require(not bad_keys, f"event contains forbidden keys {bad_keys}")
        request = event.get("request")
        reporter.require(isinstance(request, dict), "event missing request context")
        assert isinstance(request, dict)
        reporter.require_eq(request.get("method"), event.get("method"), "request method")
        reporter.require_eq(request.get("host"), expected_host, "request host")
        reporter.require_eq(request.get("path"), event.get("path"), "request path")
        reporter.require_eq(request.get("client_ip"), "127.0.0.1", "request client_ip")
        reporter.require_eq(
            request.get("referer"),
            "http://example.test/ref?token=[REDACTED]&view=1",
            "request referer redaction",
        )
        headers = request.get("headers")
        reporter.require(isinstance(headers, list) and headers, "request headers")
        assert isinstance(headers, list)
        for header in headers:
            name = str(header.get("name") or "").lower()
            reporter.require(
                not any(fragment in name for fragment in sensitive_fragments),
                f"event retained sensitive header {name!r}",
            )
        reporter.require(
            any(
                str(header.get("name", "")).lower() == "user-agent"
                and header.get("value") == expect_agent
                for header in headers
            ),
            "request missing expected User-Agent",
        )

    raw_events = json.dumps(global_events, sort_keys=True)
    for label, secret in (
        ("Cookie", secret_cookie),
        ("Authorization", secret_auth),
        ("X-Api-Key", secret_api_key),
        ("X-Auth-Token", secret_auth_token),
        ("query token", secret_query),
        ("referer token", secret_ref),
        ("body password", secret_body),
    ):
        reporter.require(secret not in raw_events, f"event leaked {label}")

    blocked = next(
        (
            event
            for event in site_events
            if event.get("path") == "/blocked"
            and event.get("event_type") == "attack"
            and event.get("method") == "GET"
        ),
        None,
    )
    reporter.require(blocked is not None, "missing GET /blocked attack event")
    assert blocked is not None
    reporter.require_eq(blocked.get("rule_id"), "e2e.events.block", "blocked rule")
    reporter.require_eq(blocked.get("family"), "literal", "blocked family")
    reporter.require_eq(blocked.get("field"), "target", "blocked field")
    reporter.require_eq(blocked.get("stage"), "waf_common", "blocked stage")
    reporter.require_eq(blocked.get("status"), 403, "blocked status")
    reporter.require_eq(
        (blocked.get("request") or {}).get("query"),
        "x=events-e2e-block&token=[REDACTED]&q=keep-me",
        "blocked query redaction",
    )
    hits = blocked.get("hits") or []
    reporter.require_eq(len(hits), 1, "blocked hit count")
    reporter.require(
        "events-e2e-block" in str(hits[0].get("matched_text", "")),
        "blocked hit matched_text",
    )

    blocked_post = next(
        (
            event
            for event in site_events
            if event.get("path") == "/blocked"
            and event.get("event_type") == "attack"
            and event.get("method") == "POST"
        ),
        None,
    )
    reporter.require(blocked_post is not None, "missing POST /blocked attack event")
    assert blocked_post is not None
    reporter.require_eq(blocked_post.get("field"), "body", "POST blocked field")
    post_request = blocked_post.get("request") or {}
    reporter.require_eq(
        post_request.get("query"),
        "token=[REDACTED]&note=keep-me",
        "POST query redaction",
    )
    reporter.require_eq(
        post_request.get("content_length"),
        post_body_len,
        "POST content_length",
    )
    reporter.require(
        "application/x-www-form-urlencoded"
        in str(post_request.get("content_type", "")),
        "POST content_type",
    )
    body_excerpt = str(post_request.get("body_excerpt", ""))
    reporter.require(
        0 < len(body_excerpt) <= 2048,
        "POST body_excerpt length",
    )
    reporter.require(
        "password=[REDACTED]" in body_excerpt
        and "q=events-e2e-block" in body_excerpt,
        "POST body_excerpt redaction/content",
    )
    reporter.require_eq(
        post_request.get("body_truncated"),
        True,
        "POST body_truncated",
    )
    post_hits = blocked_post.get("hits") or []
    reporter.require_eq(len(post_hits), 1, "POST hit count")
    reporter.require(
        "events-e2e-block" in str(post_hits[0].get("matched_text", "")),
        "POST hit matched_text",
    )

    excused = next(
        (event for event in site_events if event.get("path") == "/excused"),
        None,
    )
    reporter.require(excused is not None, "missing /excused exception event")
    assert excused is not None
    reporter.require_eq(
        excused.get("event_type"),
        "waf_exception_hit",
        "exception event type",
    )
    reporter.require_eq(
        excused.get("exception_id"),
        "exc.e2e.block",
        "exception id",
    )
    reporter.require_eq(excused.get("action"), "allow", "exception action")
    reporter.require(
        excused.get("would_block", False) is False,
        "exception event must not set would_block",
    )
    reporter.require_eq(
        (excused.get("request") or {}).get("query"),
        "x=events-e2e-block&token=[REDACTED]",
        "exception query redaction",
    )

    reporter.require_eq(len(observe_events), 1, "observe event count")
    observe = observe_events[0]
    reporter.require_eq(observe.get("site_id"), "site_observe", "observe site")
    reporter.require_eq(observe.get("action"), "allow", "observe action")
    reporter.require_eq(observe.get("would_block"), True, "observe would_block")
    reporter.require_eq(observe.get("status"), 403, "observe status")
    reporter.require_eq(
        observe.get("rule_id"),
        "e2e.events.observe",
        "observe rule",
    )
    reporter.require_eq(observe.get("path"), "/observe", "observe path")
    reporter.require_eq(
        (observe.get("request") or {}).get("query"),
        "x=events-e2e-observe&token=[REDACTED]",
        "observe query redaction",
    )
    reporter.require(
        (shared / "events.db").is_file(),
        "event database missing after logd stop/query",
    )


if __name__ == "__main__":
    raise SystemExit(run_cli(main))
