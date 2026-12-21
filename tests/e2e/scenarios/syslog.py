"""Containerized syslog forwarding E2E: TLS, redaction, sources, UI API reset."""

from __future__ import annotations

import argparse
import json
import socket
import ssl
import subprocess
import tempfile
import threading
import time
from pathlib import Path
from typing import Any, Callable, TextIO

from .. import fixtures, harness
from ..reporting import Reporter, ScenarioFailure


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="scripts/e2e-syslog.py",
        description=(
            "Run syslog forwarding E2E in the appliance container: TLS with CA "
            "verification, default WAF-only source switches, live API override "
            "with explicit insecure skip verification, audit and operational "
            "logs, redaction, reset to configuration defaults, and failure "
            "isolation."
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
    reporter = Reporter("syslog")
    reason = harness.docker_gate(reporter, required=args.require)
    if reason is not None:
        if args.require:
            print("E2E syslog result: FAIL (Docker unavailable)")
            return 1
        print(f"E2E syslog result: SKIP ({reason})")
        return 0
    try:
        _run(reporter)
    except ScenarioFailure:
        print("E2E syslog result: FAIL")
        return 1
    print(f"E2E syslog result: PASS ({reporter.passes} checks)")
    return 0


def _parse_syslog_line(line: str) -> tuple[str, dict[str, Any]]:
    index = line.find(" - {")
    if index < 0:
        raise ValueError(f"missing RFC 5424 separator: {line[:200]!r}")
    header = line[: index + 2]
    envelope = json.loads(line[index + 3 :])
    if not isinstance(envelope, dict):
        raise ValueError("envelope is not an object")
    return header, envelope


class _SyslogTLSReceiver:
    def __init__(self, port: int, cert_file: Path, key_file: Path) -> None:
        self.port = port
        self.cert_file = cert_file
        self.key_file = key_file
        self._ssl_context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        self._ssl_context.load_cert_chain(str(cert_file), str(key_file))
        self._listener: socket.socket | None = None
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None
        self._lock = threading.Condition()
        self._messages: list[str] = []
        self._clients: set[socket.socket] = set()

    def __enter__(self) -> _SyslogTLSReceiver:
        listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        listener.bind(("127.0.0.1", self.port))
        listener.listen(16)
        listener.settimeout(0.5)
        self._listener = listener
        self._thread = threading.Thread(target=self._accept_loop, daemon=True)
        self._thread.start()
        return self

    def __exit__(self, *_exc: Any) -> None:
        self.close()

    def close(self) -> None:
        self._stop.set()
        if self._listener is not None:
            try:
                self._listener.close()
            except OSError:
                pass
        with self._lock:
            clients = list(self._clients)
            self._clients.clear()
        for client in clients:
            try:
                client.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass
            try:
                client.close()
            except OSError:
                pass
        if self._thread is not None:
            self._thread.join(timeout=5)

    def _accept_loop(self) -> None:
        assert self._listener is not None
        while not self._stop.is_set():
            try:
                conn, _ = self._listener.accept()
            except TimeoutError:
                continue
            except OSError:
                return
            threading.Thread(
                target=self._handle_conn,
                args=(conn,),
                daemon=True,
            ).start()

    def _handle_conn(self, raw_conn: socket.socket) -> None:
        try:
            tls_conn = self._ssl_context.wrap_socket(raw_conn, server_side=True)
        except (ssl.SSLError, OSError):
            raw_conn.close()
            return
        with self._lock:
            self._clients.add(tls_conn)
        try:
            stream: TextIO = tls_conn.makefile("r", encoding="utf-8", errors="replace")
            with stream:
                for line in stream:
                    line = line.rstrip("\r\n")
                    if not line:
                        continue
                    with self._lock:
                        self._messages.append(line)
                        self._lock.notify_all()
        except OSError:
            pass
        finally:
            with self._lock:
                self._clients.discard(tls_conn)
            try:
                tls_conn.close()
            except OSError:
                pass

    def snapshot(self) -> list[str]:
        with self._lock:
            return list(self._messages)

    def wait_for(
        self,
        predicate: Callable[[str], bool],
        *,
        timeout: float = 15.0,
    ) -> str:
        deadline = time.monotonic() + timeout
        with self._lock:
            while True:
                for message in self._messages:
                    try:
                        if predicate(message):
                            return message
                    except (ValueError, json.JSONDecodeError):
                        continue
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    raise TimeoutError("timed out waiting for matching syslog message")
                self._lock.wait(remaining)


def _envelope_kind(line: str) -> str:
    _, envelope = _parse_syslog_line(line)
    value = envelope.get("kind")
    return value if isinstance(value, str) else ""


def _generate_tls_cert(reporter: Reporter, tmp: Path) -> tuple[Path, Path]:
    cert_file = tmp / "syslog-server.crt"
    key_file = tmp / "syslog-server.key"
    try:
        subprocess.run(
            [
                "openssl",
                "req",
                "-x509",
                "-newkey",
                "rsa:2048",
                "-nodes",
                "-keyout",
                str(key_file),
                "-out",
                str(cert_file),
                "-days",
                "2",
                "-subj",
                "/CN=127.0.0.1",
                "-addext",
                "subjectAltName=IP:127.0.0.1,DNS:localhost",
                "-addext",
                "basicConstraints=critical,CA:TRUE",
                "-addext",
                "keyUsage=critical,digitalSignature,keyEncipherment,keyCertSign",
            ],
            check=True,
            capture_output=True,
            text=True,
            timeout=60,
        )
    except (OSError, subprocess.CalledProcessError) as exc:
        reporter.fail(f"failed to generate syslog TLS test certificate: {exc}")
    cert_file.chmod(0o644)
    key_file.chmod(0o600)
    return cert_file, key_file


def _run(reporter: Reporter) -> None:
    with tempfile.TemporaryDirectory(prefix="waf-syslog-e2e-") as tmp_name:
        tmp = Path(tmp_name)
        (
            syslog_port,
            control_port,
            status_port,
            http_port,
            upstream_port,
        ) = harness.allocate_ports(5)
        cert_file, key_file = _generate_tls_cert(reporter, tmp)
        with harness.ImageBuilder(reporter, tmp) as image:
            with _SyslogTLSReceiver(syslog_port, cert_file, key_file) as receiver:
                with harness.LocalUpstream(upstream_port):
                    with harness.ComposeAppliance(
                        reporter,
                        image=image.image,
                        control_port=control_port,
                        status_port=status_port,
                        tmp_prefix="waf-syslog-e2e-work",
                        extra_volumes=[
                            f"{cert_file}:/run/waf-e2e/syslog-ca.pem:ro",
                        ],
                        env_overrides={
                            "WAF_SYSLOG_ENABLED": "true",
                            "WAF_SYSLOG_TRANSPORT": "tls",
                            "WAF_SYSLOG_ADDRESS": f"127.0.0.1:{syslog_port}",
                            "WAF_SYSLOG_TLS_CA_FILE": "/run/waf-e2e/syslog-ca.pem",
                            "WAF_SYSLOG_TIMEOUT": "2s",
                        },
                    ) as appliance:
                        _run_checks(
                            reporter,
                            appliance,
                            receiver,
                            syslog_port=syslog_port,
                            control_port=control_port,
                            http_port=http_port,
                            upstream_port=upstream_port,
                        )
                        receiver.close()


def _run_checks(
    reporter: Reporter,
    appliance: harness.ComposeAppliance,
    receiver: _SyslogTLSReceiver,
    *,
    syslog_port: int,
    control_port: int,
    http_port: int,
    upstream_port: int,
) -> None:
    password = appliance.read_initial_password()
    client = harness.ControlClient(f"http://127.0.0.1:{control_port}", reporter)
    client.login(password)

    def syslog_state() -> dict[str, Any]:
        return client.get("/api/v1/syslog").json()

    def connected_state() -> dict[str, Any] | None:
        state = syslog_state()
        runtime = state.get("runtime") or {}
        return state if runtime.get("available") and runtime.get("connected") else None

    initial = harness.wait_for(
        connected_state,
        timeout=20,
        message="initial TLS syslog connection",
    )
    config = initial.get("config") or {}
    reporter.require_eq(initial.get("source"), "config", "initial syslog source")
    reporter.require_eq(initial.get("has_override"), False, "initial override flag")
    reporter.require_eq(config.get("enabled"), True, "baseline syslog enabled")
    reporter.require_eq(config.get("transport"), "tls", "baseline transport")
    reporter.require_eq(config.get("address"), f"127.0.0.1:{syslog_port}", "baseline address")
    reporter.require_eq(config.get("tls", {}).get("ca_file"), "/run/waf-e2e/syslog-ca.pem", "baseline CA")
    reporter.require_eq(config.get("tls", {}).get("insecure_skip_verify"), False, "baseline skip verify")
    sources = config.get("sources") or {}
    reporter.require_eq(sources.get("events"), True, "default events source")
    reporter.require_eq(sources.get("audit"), False, "default audit source")
    reporter.require_eq((sources.get("ops") or {}).get("enabled"), False, "default ops source")
    reporter.pass_(
        "initial TLS connection uses CA verification and defaults to events-only sources"
    )

    host = "syslog.e2e.test"
    listener = client.post(
        "/api/v1/listeners",
        {
            "bind_address": "127.0.0.1",
            "port": http_port,
            "protocol": "http",
        },
        expect=201,
    ).json()
    site = client.post(
        "/api/v1/sites",
        fixtures.site_payload(
            host=host,
            upstream_port=upstream_port,
            listener_ids=[listener["id"]],
            name="syslog-e2e",
        ),
        expect=201,
    ).json()
    site_id = str(site["id"])

    blocked = harness.http_get(
        f"http://127.0.0.1:{http_port}/?q=1%20union%20select%20x&token=WAF_E2E_SECRET",
        headers={"Host": host},
    )
    reporter.require_eq(blocked.status, 403, "blocked request status")

    def is_waf_event(line: str) -> bool:
        if _envelope_kind(line) != "waf_event":
            return False
        _, envelope = _parse_syslog_line(line)
        data = envelope.get("data") or {}
        return data.get("action") == "block" and data.get("site_id") == site_id

    line = receiver.wait_for(is_waf_event, timeout=15)
    header, envelope = _parse_syslog_line(line)
    reporter.require(" waf-event -" in header, "WAF MSGID")
    reporter.require_eq(envelope.get("source"), "waf", "WAF envelope source")
    data = envelope.get("data") or {}
    reporter.require(str(data.get("event_id", "")).startswith("evt_"), "WAF event id")
    reporter.require("WAF_E2E_SECRET" not in line, "WAF syslog leaked query secret")
    reporter.require("token=[REDACTED]" in json.dumps(data), "WAF query redaction")
    reporter.pass_("blocked WAF event arrived over verified TLS with query redaction")

    time.sleep(0.3)
    before_update = receiver.snapshot()
    reporter.require(
        not any(_envelope_kind(item) in {"audit_event", "ops_log"} for item in before_update),
        "audit or ops log forwarded while default-disabled",
    )
    reporter.pass_("audit and operational logs remain disabled by default")

    updated = dict(config)
    updated_sources = dict(sources)
    updated_sources["audit"] = True
    updated_ops = dict(sources.get("ops") or {})
    updated_ops["enabled"] = True
    updated_ops["min_level"] = "debug"
    updated_sources["ops"] = updated_ops
    updated["sources"] = updated_sources
    updated_tls = dict(config.get("tls") or {})
    updated_tls["ca_file"] = ""
    updated_tls["insecure_skip_verify"] = True
    updated["tls"] = updated_tls
    applied = client.put("/api/v1/syslog", updated, expect=200).json()
    reporter.require_eq(applied.get("source"), "override", "updated config source")
    reporter.require_eq(applied.get("has_override"), True, "updated override flag")

    def updated_connected() -> dict[str, Any] | None:
        state = connected_state()
        if state is None:
            return None
        runtime = state.get("runtime") or {}
        return state if runtime.get("tls_insecure_skip_verify") else None

    connected_after = harness.wait_for(
        updated_connected,
        timeout=15,
        message="TLS syslog connection with insecure skip verify",
    )
    reporter.require_eq(
        connected_after.get("config", {}).get("tls", {}).get("insecure_skip_verify"),
        True,
        "skip verify persisted",
    )
    reporter.pass_("UI/API override applied live and explicit TLS skip verification connected")

    client.post("/api/v1/syslog/test", expect=200)
    receiver.wait_for(lambda line: _envelope_kind(line) == "syslog_test", timeout=10)
    reporter.pass_("syslog test endpoint delivered a test message")

    client.post(
        "/api/v1/bans",
        {
            "scope": "global",
            "cidr": "203.0.113.77",
            "note": "syslog e2e",
            "enabled": True,
        },
        expect=201,
    )

    def is_ban_audit(line: str) -> bool:
        if _envelope_kind(line) != "audit_event":
            return False
        _, envelope = _parse_syslog_line(line)
        data = envelope.get("data") or {}
        return data.get("action") == "ban.create"

    receiver.wait_for(is_ban_audit, timeout=10)
    reporter.pass_("committed audit logs forwarded after audit source was enabled")

    result = appliance.exec_shell(
        "printf '%s' 'entrypoint ops message token=OPS_E2E_SECRET' | "
        "/usr/local/bin/wafd log-send --socket /run/waf-log/forward.sock "
        "--source entrypoint --level warn --pid 1",
        check=False,
    )
    reporter.require_eq(result.returncode, 0, "wafd log-send exit status")

    def is_entrypoint_ops(line: str) -> bool:
        if _envelope_kind(line) != "ops_log":
            return False
        _, envelope = _parse_syslog_line(line)
        return envelope.get("source") == "entrypoint"

    entrypoint_line = receiver.wait_for(is_entrypoint_ops, timeout=10)
    _, entrypoint_env = _parse_syslog_line(entrypoint_line)
    entrypoint_data = entrypoint_env.get("data") or {}
    reporter.require_eq(entrypoint_data.get("level"), "warn", "entrypoint ops level")
    reporter.require("OPS_E2E_SECRET" not in entrypoint_line, "ops secret leaked")
    reporter.pass_("entrypoint operational log forwarded and redacted")

    appliance.exec_shell(
        "printf '%s\\n' "
        "'2026/12/21 01:02:03 [error] request: \"GET /?token=NGINX_E2E_SECRET HTTP/1.1\" upstream failed' "
        ">> /etc/waf/nginx/error.log"
    )

    def is_nginx_ops(line: str) -> bool:
        if _envelope_kind(line) != "ops_log":
            return False
        _, envelope = _parse_syslog_line(line)
        return envelope.get("source") == "nginx"

    nginx_line = receiver.wait_for(is_nginx_ops, timeout=10)
    _, nginx_env = _parse_syslog_line(nginx_line)
    nginx_data = nginx_env.get("data") or {}
    reporter.require_eq(nginx_data.get("level"), "error", "nginx ops level")
    reporter.require_eq(
        (nginx_data.get("fields") or {}).get("nginx_level"),
        "error",
        "nginx original level",
    )
    reporter.require("NGINX_E2E_SECRET" not in nginx_line, "nginx secret leaked")
    reporter.pass_("NGINX error log line tailed, forwarded, and redacted")

    logs = appliance.logs()
    reporter.require(
        "TLS certificate verification is disabled" in logs,
        "insecure TLS warning missing from container logs",
    )
    reporter.pass_("explicit TLS skip verification emits a warning log")

    reset = client.request("DELETE", "/api/v1/syslog", expect=200).json()
    reporter.require_eq(reset.get("source"), "config", "reset config source")
    reporter.require_eq(reset.get("has_override"), False, "reset override flag")
    reset_config = reset.get("config") or {}
    reporter.require_eq(reset_config.get("tls", {}).get("insecure_skip_verify"), False, "reset skip verify")
    reporter.require_eq(reset_config.get("sources", {}).get("audit"), False, "reset audit source")
    reporter.require_eq(
        (reset_config.get("sources", {}).get("ops") or {}).get("enabled"),
        False,
        "reset ops source",
    )
    harness.wait_for(
        connected_state,
        timeout=15,
        message="TLS syslog reconnect after reset",
    )
    reporter.pass_("DELETE /api/v1/syslog restored baseline and reconnected")

    existing_ids = {
        str((_parse_syslog_line(item)[1].get("data") or {}).get("event_id") or "")
        for item in receiver.snapshot()
        if _envelope_kind(item) == "waf_event"
    }
    blocked_again = harness.http_get(
        f"http://127.0.0.1:{http_port}/?q=1%20union%20select%20x&token=AFTER_RESET",
        headers={"Host": host},
    )
    reporter.require_eq(blocked_again.status, 403, "post-reset blocked status")

    def is_new_waf_event(line: str) -> bool:
        if _envelope_kind(line) != "waf_event":
            return False
        _, envelope = _parse_syslog_line(line)
        data = envelope.get("data") or {}
        return str(data.get("event_id") or "") not in existing_ids

    receiver.wait_for(is_new_waf_event, timeout=10)
    reporter.pass_("baseline events-only forwarding continues after reset")

    before_ops_count = sum(
        1 for item in receiver.snapshot() if _envelope_kind(item) == "ops_log"
    )
    appliance.exec_shell(
        "printf '%s' 'ops after reset' | "
        "/usr/local/bin/wafd log-send --socket /run/waf-log/forward.sock "
        "--source entrypoint --level info --pid 1",
        check=False,
    )
    time.sleep(0.5)
    after_ops_count = sum(
        1 for item in receiver.snapshot() if _envelope_kind(item) == "ops_log"
    )
    reporter.require_eq(after_ops_count, before_ops_count, "ops forwarded after reset")

    before_events = client.get(
        f"/api/v1/events?site_id={site_id}&limit=200"
    ).json().get("events") or []
    receiver.close()
    blocked_offline = harness.http_get(
        f"http://127.0.0.1:{http_port}/?q=1%20union%20select%20x&token=OFFLINE",
        headers={"Host": host},
    )
    reporter.require_eq(blocked_offline.status, 403, "offline syslog blocked status")

    def event_persisted_without_syslog() -> bool:
        page = client.get(f"/api/v1/events?site_id={site_id}&limit=200").json()
        return len(page.get("events") or []) > len(before_events)

    harness.wait_for(
        event_persisted_without_syslog,
        timeout=10,
        message="event persistence while syslog is unavailable",
    )
    reporter.pass_(
        "syslog outage did not affect blocking or local event persistence"
    )


if __name__ == "__main__":
    raise SystemExit(main())
