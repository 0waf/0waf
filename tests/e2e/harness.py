"""Container, HTTP, API, and process helpers for Python E2E scenarios."""

from __future__ import annotations

import contextlib
import hashlib
import http.cookies
import http.server
import json
import os
import shutil
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path
from typing import Any, Callable

from tests.support.net import HTTPResult, allocate_ports as _allocate_ports, http_request
from tests.support.proc import run_command, wait_for

from .fixtures import certificate_fingerprint_text
from .reporting import Reporter, redact


def repo_root() -> Path:
    return Path(__file__).resolve().parents[2]


def sanitized_env(
    overrides: dict[str, str] | None = None,
    *,
    unset_prefixes: tuple[str, ...] = ("WAF", "COMPOSE"),
) -> dict[str, str]:
    env = {
        key: value
        for key, value in os.environ.items()
        if not any(key.startswith(prefix) for prefix in unset_prefixes)
    }
    if overrides:
        env.update(overrides)
    return env


def docker_available() -> tuple[bool, str]:
    if shutil.which("docker") is None:
        return False, "docker CLI not found in PATH"
    compose = run_command(["docker", "compose", "version"], timeout=10)
    if compose.returncode != 0:
        return False, "Docker Compose plugin is not available"
    info = run_command(["docker", "info"], timeout=15)
    if info.returncode != 0:
        return False, "Docker daemon is not reachable"
    return True, ""


def docker_gate(
    reporter: Reporter,
    *,
    required: bool,
    prefix: str = "",
) -> str | None:
    """Return the Docker unavailability reason, or None when available.

    Emits exactly one SKIP line when Docker is unavailable and a FAIL line
    when --require was set, without raising so callers can print their
    scenario-specific summary and choose the exit code.
    """
    ok, reason = docker_available()
    if ok:
        return None
    reporter.skip(f"{prefix}{reason}")
    if required:
        print(
            f"FAIL: {prefix}--require was set but Docker Compose is unavailable "
            f"({reason})",
            file=sys.stderr,
            flush=True,
        )
    return reason


def allocate_ports(
    count: int,
    *,
    bind: str = "0.0.0.0",
    exclude: set[int] | None = None,
) -> list[int]:
    return _allocate_ports(
        count,
        bind=bind,
        forbidden=exclude or (),
        attempts=None,
    )


def http_get(
    url: str,
    *,
    headers: dict[str, str] | None = None,
    timeout: float = 10.0,
    tls_server_name: str | None = None,
) -> HTTPResult:
    return http_request(
        "GET",
        url,
        headers=headers,
        timeout=timeout,
        tls_server_name=tls_server_name,
    )


def wait_for_http(
    url: str,
    *,
    timeout: float = 20.0,
    headers: dict[str, str] | None = None,
    tls_server_name: str | None = None,
) -> HTTPResult:
    def probe() -> HTTPResult | None:
        try:
            result = http_get(
                url,
                headers=headers,
                timeout=2.0,
                tls_server_name=tls_server_name,
            )
        except OSError:
            return None
        return result if result.status < 500 else None

    return wait_for(probe, timeout=timeout, message=f"HTTP {url}")


def wait_for_https_cert(
    reporter: Reporter,
    port: int,
    host: str,
    want_fp: str,
    label: str,
    *,
    timeout: float = 15.0,
) -> None:
    deadline = time.monotonic() + timeout
    last = ""
    while time.monotonic() < deadline:
        try:
            result = http_request(
                "GET",
                f"https://127.0.0.1:{port}/",
                headers={"Host": host},
                tls_server_name=host,
                timeout=10,
            )
        except OSError as exc:
            last = str(exc)
        else:
            if result.peer_cert_der is not None:
                last = hashlib.sha256(result.peer_cert_der).hexdigest()
                if result.status == 200 and last == want_fp:
                    return
        time.sleep(0.2)
    reporter.fail(f"{label}: HTTPS cert {last or 'none'}, want {want_fp}")


def installed_certificate_fingerprint(
    reporter: Reporter,
    appliance: ComposeAppliance,
    cert_id: str,
) -> str:
    path = f"/etc/waf/certs/{cert_id}/fullchain.pem"
    result = appliance.exec("cat", path, check=False)
    if result.returncode != 0:
        reporter.fail(f"installed certificate missing: {path}")
    return certificate_fingerprint_text(result.stdout)


def sync_active_identities(
    client: ControlClient,
    reporter: Reporter,
    *,
    status_port: int,
    timeout: float = 20.0,
) -> tuple[str, str]:
    deployer = client.get("/api/v1/system/deployer").json()
    drift = deployer.get("drift") or {}
    reporter.require_eq(drift.get("state"), "in_sync", "deployer drift state")
    config_sha = str(drift.get("active_config_sha256") or "")
    pack_id = str(drift.get("observed_pack_id") or "")
    reporter.require(
        bool(config_sha) and bool(pack_id),
        "deployer drift missing active config or pack identity",
    )

    def probe() -> bool:
        try:
            result = http_get(
                f"http://127.0.0.1:{status_port}/__waf/status",
                timeout=2,
            )
        except OSError:
            return False
        if result.status != 200:
            return False
        payload = result.json()
        return (
            payload.get("config_sha256") == config_sha
            and payload.get("pack_id") == pack_id
        )

    try:
        wait_for(
            probe,
            timeout=timeout,
            message="NGINX status to observe active config and pack",
        )
    except TimeoutError as exc:
        reporter.fail(str(exc))
    return config_sha, pack_id


class LocalUpstream:
    """In-process loopback HTTP upstream used by container E2E scenarios."""

    def __init__(self, port: int, *, body: str = "upstream-ok\n") -> None:
        self.port = port
        self.body = body.encode("utf-8")
        self._server: http.server.ThreadingHTTPServer | None = None
        self._thread: threading.Thread | None = None

    def __enter__(self) -> LocalUpstream:
        body_text = self.body

        class Handler(http.server.BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def _handle(self, body: bytes = b"") -> None:
                path = self.path.split("?", 1)[0]
                content_type = "text/plain"
                if path == "/__waf/status":
                    payload = b"upstream-status-ok\n"
                elif path == "/__waf/echo":
                    content_type = "application/json"
                    payload = json.dumps(
                        {
                            "method": self.command,
                            "path": self.path,
                            "headers": {
                                name.lower(): value
                                for name, value in self.headers.items()
                            },
                            "body_length": len(body),
                        },
                        separators=(",", ":"),
                    ).encode("utf-8")
                else:
                    payload = body_text
                self.send_response(200)
                self.send_header("Content-Type", content_type)
                self.send_header("Content-Length", str(len(payload)))
                self.end_headers()
                if self.command != "HEAD":
                    self.wfile.write(payload)

            def do_GET(self) -> None:  # noqa: N802
                self._handle()

            def do_POST(self) -> None:  # noqa: N802
                length = int(self.headers.get("Content-Length", "0") or 0)
                body = self.rfile.read(length) if length else b""
                self._handle(body)

            def do_PUT(self) -> None:  # noqa: N802
                length = int(self.headers.get("Content-Length", "0") or 0)
                body = self.rfile.read(length) if length else b""
                self._handle(body)

            def log_message(self, *_args: Any) -> None:
                return

        server = http.server.ThreadingHTTPServer(("127.0.0.1", self.port), Handler)
        server.daemon_threads = True
        self._server = server
        self._thread = threading.Thread(target=server.serve_forever, daemon=True)
        self._thread.start()
        return self

    def __exit__(self, *_exc: Any) -> None:
        if self._server is not None:
            self._server.shutdown()
            self._server.server_close()
        if self._thread is not None:
            self._thread.join(timeout=5)


class LocalFeedbackReceiver:
    """Loopback fake feedback service for compile-time 0waf endpoint E2E."""

    def __init__(self, port: int) -> None:
        self.port = port
        self.requests: list[dict[str, Any]] = []
        self._server: http.server.ThreadingHTTPServer | None = None
        self._thread: threading.Thread | None = None

    @property
    def url(self) -> str:
        return f"http://127.0.0.1:{self.port}/api/v1/feedback"

    @property
    def destination(self) -> str:
        return f"127.0.0.1:{self.port}"

    def __enter__(self) -> LocalFeedbackReceiver:
        receiver = self

        class Handler(http.server.BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def do_POST(self) -> None:  # noqa: N802
                length = int(self.headers.get("Content-Length", "0") or 0)
                body = self.rfile.read(length) if length else b""
                try:
                    parsed = json.loads(body.decode("utf-8"))
                except (UnicodeDecodeError, json.JSONDecodeError):
                    parsed = None
                receiver.requests.append(
                    {
                        "path": self.path.split("?", 1)[0],
                        "headers": {
                            name.lower(): value
                            for name, value in self.headers.items()
                        },
                        "body": body,
                        "json": parsed,
                    }
                )
                payload = json.dumps(
                    {
                        "id": "fb_12345678-1234-7123-8123-123456789abc",
                        "received_at": "2027-01-01T10:01:00Z",
                    },
                    separators=(",", ":"),
                ).encode("utf-8")
                self.send_response(201)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(payload)))
                self.end_headers()
                self.wfile.write(payload)

            def log_message(self, *_args: Any) -> None:
                return

        server = http.server.ThreadingHTTPServer(("127.0.0.1", self.port), Handler)
        server.daemon_threads = True
        self._server = server
        self._thread = threading.Thread(target=server.serve_forever, daemon=True)
        self._thread.start()
        return self

    def __exit__(self, *_exc: Any) -> None:
        if self._server is not None:
            self._server.shutdown()
            self._server.server_close()
        if self._thread is not None:
            self._thread.join(timeout=5)


class ControlClient:
    def __init__(
        self,
        base_url: str,
        reporter: Reporter,
        *,
        tls_server_name: str | None = None,
    ) -> None:
        self.base_url = base_url.rstrip("/")
        self.reporter = reporter
        self.tls_server_name = tls_server_name
        self.cookies: dict[str, str] = {}
        self.csrf_token = ""

    def _cookie_header(self) -> str:
        return "; ".join(f"{name}={value}" for name, value in self.cookies.items())

    def _update_cookies(self, result: HTTPResult) -> None:
        for name, value in result.raw_headers:
            if name.lower() != "set-cookie":
                continue
            parsed = http.cookies.SimpleCookie()
            parsed.load(value)
            for cookie_name, morsel in parsed.items():
                self.cookies[cookie_name] = morsel.value

    def request(
        self,
        method: str,
        path: str,
        *,
        json_body: Any | None = None,
        body: bytes | str | None = None,
        headers: dict[str, str] | None = None,
        expect: int | None = None,
        csrf: bool = True,
        timeout: float = 30.0,
    ) -> HTTPResult:
        request_headers = dict(headers or {})
        if self.cookies:
            request_headers["Cookie"] = self._cookie_header()
        if method.upper() in {"POST", "PUT", "PATCH", "DELETE"} and csrf:
            if self.csrf_token:
                request_headers["X-CSRF-Token"] = self.csrf_token
        if json_body is not None:
            body_bytes = json.dumps(json_body, separators=(",", ":")).encode("utf-8")
            request_headers.setdefault("Content-Type", "application/json")
        else:
            body_bytes = body
        result = http_request(
            method,
            self.base_url + path,
            headers=request_headers,
            body=body_bytes,
            timeout=timeout,
            tls_server_name=self.tls_server_name,
        )
        self._update_cookies(result)
        if expect is not None and result.status != expect:
            self.reporter.fail(
                f"{method.upper()} {path} returned {result.status}, want {expect}: "
                f"{result.text[:400]}"
            )
        return result

    def login(
        self,
        password: str,
        *,
        username: str = "admin",
    ) -> dict[str, Any]:
        result = self.request(
            "POST",
            "/api/v1/auth/login",
            json_body={"username": username, "password": password},
            expect=200,
            csrf=False,
        )
        session = result.json()
        if (
            session.get("auth_enabled") is not True
            or session.get("authenticated") is not True
            or session.get("actor") != username
            or not session.get("csrf_token")
        ):
            self.reporter.fail(f"unexpected login response: {session!r}")
        self.csrf_token = session["csrf_token"]
        return session

    def get(self, path: str, *, expect: int = 200) -> HTTPResult:
        return self.request("GET", path, expect=expect)

    def post(
        self,
        path: str,
        payload: Any | None = None,
        *,
        expect: int = 200,
        headers: dict[str, str] | None = None,
    ) -> HTTPResult:
        return self.request(
            "POST",
            path,
            json_body=payload if payload is not None else None,
            body=None if payload is not None else b"",
            expect=expect,
            headers=headers,
        )

    def put(
        self,
        path: str,
        payload: Any,
        *,
        expect: int = 200,
        headers: dict[str, str] | None = None,
    ) -> HTTPResult:
        return self.request(
            "PUT",
            path,
            json_body=payload,
            expect=expect,
            headers=headers,
        )

    def patch(
        self,
        path: str,
        payload: Any,
        *,
        expect: int = 200,
        headers: dict[str, str] | None = None,
    ) -> HTTPResult:
        return self.request(
            "PATCH",
            path,
            json_body=payload,
            expect=expect,
            headers=headers,
        )


class ImageBuilder:
    """Builds the appliance image once per scenario and cleans it up."""

    def __init__(
        self,
        reporter: Reporter,
        tmp_dir: Path,
        *,
        build_args: dict[str, str] | None = None,
    ) -> None:
        self.reporter = reporter
        self.tmp_dir = tmp_dir
        self.build_args = dict(build_args or {})
        self.image = ""
        self.owned = False

    def __enter__(self) -> ImageBuilder:
        override = os.environ.get("WAF_E2E_IMAGE", "").strip()
        if override:
            inspect = run_command(["docker", "image", "inspect", override], timeout=20)
            if inspect.returncode != 0:
                self.reporter.fail(f"WAF_E2E_IMAGE does not exist: {override}")
            self.image = override
            self.owned = False
            self.reporter.pass_(f"using prebuilt appliance image {override}")
            return self
        iidfile = self.tmp_dir / "image.iid"
        build_log = self.tmp_dir / "image-build.log"
        tag = f"waf-e2e-{os.getpid()}-{int(time.time() * 1000) % 100000000}:latest"
        args = [
            "docker",
            "build",
            "-q",
            "-t",
            tag,
            "-f",
            str(repo_root() / "docker" / "Dockerfile"),
            "--iidfile",
            str(iidfile),
        ]
        for name, value in self.build_args.items():
            args.extend(["--build-arg", f"{name}={value}"])
        for name in ("HTTP_PROXY", "HTTPS_PROXY", "NO_PROXY"):
            value = os.environ.get(name, "")
            if value:
                args.extend(["--build-arg", f"{name}={value}"])
        args.append(str(repo_root()))
        result = run_command(args, timeout=1800)
        build_log.write_text(
            result.stdout + "\n" + result.stderr,
            encoding="utf-8",
            errors="replace",
        )
        if result.returncode != 0:
            self.reporter.dump_file("image build log", build_log, 120)
            self.reporter.fail("failed to build the appliance Docker image")
        image_id = iidfile.read_text(encoding="utf-8").strip()
        if not image_id:
            self.reporter.fail("docker build did not report an image ID")
        self.image = tag
        self.owned = True
        self.reporter.pass_(f"built appliance Docker image {tag}")
        return self

    def __exit__(self, *_exc: Any) -> None:
        if self.owned and self.image:
            run_command(["docker", "image", "rm", "--force", self.image], timeout=60)


class ComposeAppliance:
    """Runs the appliance through an isolated Compose project."""

    def __init__(
        self,
        reporter: Reporter,
        *,
        image: str,
        control_port: int,
        status_port: int,
        env_overrides: dict[str, str] | None = None,
        extra_volumes: list[str] | None = None,
        tmp_prefix: str = "waf-e2e",
        secret: str | None = None,
    ) -> None:
        self.reporter = reporter
        self.image = image
        self.control_port = control_port
        self.status_port = status_port
        self.secret = secret
        self.tmp_dir = Path(tempfile.mkdtemp(prefix=tmp_prefix)).resolve()
        self.project = f"waf-e2e-{os.getpid()}-{int(time.time() * 1000) % 100000000}"
        self.container_id = ""
        self.env_overrides = {
            "WAFD_ADMIN_PASSWORD": "",
            "WAF_CONTROL_PORT": str(control_port),
            "WAF_CONTROL_LISTEN": f"127.0.0.1:{control_port}",
            "WAF_STATUS_PORT": str(status_port),
            "WAF_COOKIE_SECURE": "false",
            "WAF_LOG_REQUEST_SAMPLES": "true",
            "WAF_NGINX_STATUS_URL": "",
            "WAF_TRUSTED_PROXIES": "",
            "WAF_RULE_FEED_URL": "",
            "WAF_RULE_FEED_TOKEN": "",
            "WAF_RULE_FEED_PUBLIC_KEY": "",
            "WAF_RULE_FEED_PUBLIC_KEYS": "",
            "WAF_RULE_FEED_KEY_ID": "",
            "WAF_RULE_FEED_INTERVAL": "",
            "WAF_RULE_FEED_ALLOW_INSECURE": "",
        }
        if env_overrides:
            self.env_overrides.update(env_overrides)
        self.extra_volumes = list(extra_volumes or [])
        self.compose_files: list[str] = [str(repo_root() / "compose.yaml")]
        self._tmp_override: Path | None = None
        self._started = False
        self._pre_down: Callable[[], None] | None = None

    def pre_down(self, callback: Callable[[], None]) -> None:
        self._pre_down = callback

    def _write_override(self) -> None:
        override_path = self.tmp_dir / "compose.override.yaml"
        lines = [
            "services:",
            "  waf:",
            f'    image: "{self.image}"',
        ]
        if self.extra_volumes:
            lines.append("    volumes:")
            for volume in self.extra_volumes:
                lines.append(f'      - "{volume}"')
        override_path.write_text("\n".join(lines) + "\n", encoding="utf-8")
        self.compose_files.append(str(override_path))
        self._tmp_override = override_path

    @property
    def compose_base(self) -> list[str]:
        args = ["docker", "compose"]
        for compose_file in self.compose_files:
            args.extend(["-f", compose_file])
        args.extend(["-p", self.project])
        return args

    def compose(
        self,
        *args: str,
        check: bool = True,
        timeout: float = 900.0,
    ) -> subprocess.CompletedProcess[str]:
        env = sanitized_env(self.env_overrides)
        result = run_command(
            [*self.compose_base, *args],
            cwd=repo_root(),
            env=env,
            timeout=timeout,
        )
        if check and result.returncode != 0:
            self.reporter.fail(
                f"docker compose {' '.join(args)} failed: "
                f"{(result.stderr or result.stdout)[-500:]}"
            )
        return result

    def __enter__(self) -> ComposeAppliance:
        try:
            self._write_override()
            self.compose("config", timeout=60)
            self.reporter.pass_("docker compose config is valid")
            up = self.compose("up", "-d", "--no-build", timeout=180)
            if up.returncode != 0:
                self.reporter.fail(
                    f"docker compose up failed: {(up.stderr or up.stdout)[-500:]}"
                )
            self._started = True
            cid = self.compose("ps", "-q", "waf", timeout=30).stdout.strip()
            if not cid:
                self.reporter.fail("waf service container was not created")
            self.container_id = cid.splitlines()[0]
            self.wait_healthy()
            self.reporter.pass_(f"started compose project {self.project}")
            wait_for_http(
                f"http://127.0.0.1:{self.control_port}/healthz",
                timeout=20,
            )
            return self
        except Exception:
            self.close()
            raise

    def __exit__(self, *_exc: Any) -> None:
        self.close()

    def close(self) -> None:
        if self._pre_down is not None:
            with contextlib.suppress(Exception):
                self._pre_down()
        if self._started:
            self.compose(
                "down",
                "-v",
                "--remove-orphans",
                check=False,
                timeout=120,
            )
        shutil.rmtree(self.tmp_dir, ignore_errors=True)
        self._started = False

    def wait_healthy(self, timeout: float = 180.0) -> None:
        deadline = time.monotonic() + timeout
        state = ""
        health = ""
        while time.monotonic() < deadline:
            inspect = run_command(
                [
                    "docker",
                    "inspect",
                    "--format",
                    "{{.State.Status}}|"
                    "{{if .State.Health}}{{.State.Health.Status}}{{else}}none{{end}}",
                    self.container_id,
                ],
                timeout=10,
            )
            if inspect.returncode == 0:
                parts = inspect.stdout.strip().split("|", 1)
                state = parts[0]
                health = parts[1] if len(parts) > 1 else ""
                if state in {"exited", "dead"}:
                    self.dump_logs(secret=self.secret)
                    self.reporter.fail(f"waf container exited early ({state})")
                if health == "healthy":
                    return
            time.sleep(1)
        self.dump_logs(secret=self.secret)
        self.reporter.fail(
            f"waf container did not become healthy (state={state}, health={health})"
        )

    def restart(self) -> None:
        self.compose("restart", "waf", timeout=120)
        self.wait_healthy()

    def exec(
        self,
        *args: str,
        check: bool = True,
        timeout: float = 60.0,
    ) -> subprocess.CompletedProcess[str]:
        result = self.compose(
            "exec",
            "-T",
            "waf",
            *args,
            check=False,
            timeout=timeout,
        )
        if check and result.returncode != 0:
            self.reporter.fail(
                f"container exec {' '.join(args)} failed: "
                f"{(result.stderr or result.stdout)[-400:]}"
            )
        return result

    def exec_shell(
        self,
        script: str,
        *,
        check: bool = True,
        timeout: float = 60.0,
    ) -> subprocess.CompletedProcess[str]:
        return self.exec("/bin/sh", "-c", script, check=check, timeout=timeout)

    def read_text(self, path: str) -> str:
        return self.exec("cat", path).stdout

    def read_initial_password(self) -> str:
        password = self.read_text("/var/lib/waf/initial-admin-password").strip()
        if not password:
            self.reporter.fail("initial admin password file is empty")
        return password

    def stat_mode_owner(self, path: str) -> str:
        result = self.exec("stat", "-c", "%a %U:%G", path)
        return result.stdout.strip()

    def logs(self, tail: int = 250) -> str:
        result = run_command(
            ["docker", "logs", "--tail", str(tail), self.container_id],
            timeout=30,
        )
        return result.stdout + result.stderr

    def dump_logs(self, *, secret: str | None = None) -> None:
        if not self.container_id:
            return
        print("--- container logs (sanitized) ---", file=sys.stderr)
        print(redact(self.logs(), secret), file=sys.stderr)


def nginx_setup_command(prefix: str = "/tmp/waf-e2e") -> str:
    dirs = [
        f"{prefix}/client_body_temp",
        f"{prefix}/proxy_temp",
        f"{prefix}/fastcgi_temp",
        f"{prefix}/uwsgi_temp",
        f"{prefix}/scgi_temp",
    ]
    return "mkdir -p " + " ".join(dirs) + " && chmod 0777 " + " ".join(dirs)


class NginxContainer:
    """Starts the image's NGINX directly with a mounted test configuration."""

    def __init__(
        self,
        reporter: Reporter,
        *,
        image: str,
        workdir: Path,
        conf_name: str,
        ready_url: str,
        prefix: str = "/tmp/waf-e2e",
    ) -> None:
        self.reporter = reporter
        self.image = image
        self.workdir = workdir
        self.conf_name = conf_name
        self.ready_url = ready_url
        self.prefix = prefix
        self.name = f"waf-nginx-e2e-{os.getpid()}-{int(time.time() * 1000) % 100000}"
        self.started = False

    def __enter__(self) -> NginxContainer:
        command = (
            f"{nginx_setup_command(self.prefix)} && "
            f"exec /usr/local/sbin/nginx -c /test/{self.conf_name} "
            f"-p {self.prefix}/"
        )
        result = run_command(
            [
                "docker",
                "run",
                "-d",
                "--name",
                self.name,
                "--network",
                "host",
                "-v",
                f"{self.workdir}:/test:ro",
                "--entrypoint",
                "/bin/sh",
                self.image,
                "-c",
                command,
            ],
            timeout=60,
        )
        if result.returncode != 0:
            self.reporter.fail(
                f"failed to start containerized nginx: {result.stderr[-400:]}"
            )
        self.started = True
        try:
            wait_for_http(self.ready_url, timeout=20)
        except Exception:
            logs = run_command(["docker", "logs", self.name], timeout=20)
            print(logs.stdout + logs.stderr, file=sys.stderr)
            run_command(["docker", "rm", "-f", self.name], timeout=30)
            self.started = False
            self.reporter.fail("containerized nginx did not become ready")
        return self

    def __exit__(self, *_exc: Any) -> None:
        if self.started:
            run_command(["docker", "rm", "-f", self.name], timeout=30)
            self.started = False


def nginx_config_test(
    image: str,
    workdir: Path,
    conf_name: str,
    *,
    prefix: str = "/tmp/waf-e2e",
) -> tuple[int, str]:
    command = (
        f"{nginx_setup_command(prefix)} && "
        f"exec /usr/local/sbin/nginx -t -c /test/{conf_name} -p {prefix}/"
    )
    result = run_command(
        [
            "docker",
            "run",
            "--rm",
            "-v",
            f"{workdir}:/test:ro",
            "--entrypoint",
            "/bin/sh",
            image,
            "-c",
            command,
        ],
        timeout=60,
    )
    return result.returncode, result.stdout + result.stderr
