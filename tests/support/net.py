"""Shared loopback networking helpers for Python test suites."""

from __future__ import annotations

import http.client
import json
import socket
import ssl
import urllib.parse
from dataclasses import dataclass
from typing import Any, Iterable


@dataclass
class HTTPResult:
    status: int
    headers: dict[str, str]
    raw_headers: list[tuple[str, str]]
    body: bytes
    peer_cert_der: bytes | None = None

    @property
    def text(self) -> str:
        return self.body.decode("utf-8", errors="replace")

    def json(self) -> Any:
        return json.loads(self.body.decode("utf-8"))

    def header(self, name: str, default: str | None = None) -> str | None:
        return self.headers.get(name.lower(), default)


def allocate_ports(
    count: int,
    *,
    bind: str = "127.0.0.1",
    forbidden: Iterable[int] = (),
    attempts: int | None = 50,
) -> list[int]:
    forbidden_set = set(forbidden)
    sockets: list[socket.socket] = []
    ports: list[int] = []
    try:
        for _ in range(count):
            matched = False
            tries = 0
            while attempts is None or tries < attempts:
                tries += 1
                sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                try:
                    sock.bind((bind, 0))
                except OSError:
                    sock.close()
                    raise
                port = sock.getsockname()[1]
                if port in forbidden_set or port in ports:
                    sock.close()
                    continue
                sockets.append(sock)
                ports.append(port)
                matched = True
                break
            if not matched:
                raise RuntimeError(
                    f"could not allocate {count} free ports on {bind} "
                    f"after {attempts} attempts"
                )
        return ports
    finally:
        for sock in sockets:
            sock.close()


def _http_connection(
    host: str,
    port: int,
    *,
    timeout: float,
    tls_server_name: str | None,
) -> tuple[http.client.HTTPConnection, bytes | None]:
    if tls_server_name is None:
        return http.client.HTTPConnection(host, port, timeout=timeout), None
    context = ssl._create_unverified_context()  # noqa: SLF001
    raw = socket.create_connection((host, port), timeout=timeout)
    wrapped = context.wrap_socket(raw, server_hostname=tls_server_name)
    peer = wrapped.getpeercert(binary_form=True)
    conn = http.client.HTTPConnection(host, port, timeout=timeout)
    conn.sock = wrapped
    return conn, peer


def http_request(
    method: str,
    url: str,
    *,
    headers: dict[str, str] | None = None,
    body: bytes | str | None = None,
    timeout: float = 10.0,
    tls_server_name: str | None = None,
) -> HTTPResult:
    parsed = urllib.parse.urlsplit(url)
    host = parsed.hostname or "127.0.0.1"
    port = parsed.port or (443 if parsed.scheme == "https" else 80)
    path = parsed.path or "/"
    if parsed.query:
        path += "?" + parsed.query
    effective_tls = (
        tls_server_name
        if tls_server_name is not None
        else (host if parsed.scheme == "https" else None)
    )
    request_headers = dict(headers or {})
    if body is not None:
        if isinstance(body, str):
            body_bytes = body.encode("utf-8")
        else:
            body_bytes = body
    else:
        body_bytes = None
    conn, peer = _http_connection(
        host,
        port,
        timeout=timeout,
        tls_server_name=effective_tls,
    )
    try:
        conn.request(method, path, body=body_bytes, headers=request_headers)
        response = conn.getresponse()
        response_body = response.read()
        raw_headers = list(response.getheaders())
        headers_lower = {name.lower(): value for name, value in raw_headers}
        return HTTPResult(
            status=response.status,
            headers=headers_lower,
            raw_headers=raw_headers,
            body=response_body,
            peer_cert_der=peer,
        )
    finally:
        conn.close()
