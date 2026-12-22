"""Reusable fixtures for containerized E2E scenarios."""

from __future__ import annotations

import datetime
import hashlib
import json
import socket
import ssl
import struct
import subprocess
from pathlib import Path
from typing import Any


def write_json(path: Path, document: Any) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(document, indent=2) + "\n", encoding="utf-8")


def read_json(path: Path) -> Any:
    return json.loads(path.read_text(encoding="utf-8"))


def json_value(document: Any, dotted: str) -> Any:
    value = document
    for part in dotted.split("."):
        if isinstance(value, list):
            value = value[int(part)]
        else:
            value = value[part]
    return value


def assert_json_fields(document: Any, expectations: dict[str, Any]) -> None:
    mismatches: list[str] = []
    for dotted, expected in expectations.items():
        try:
            actual = json_value(document, dotted)
        except (KeyError, IndexError, TypeError, ValueError) as exc:
            mismatches.append(f"{dotted}: {exc}")
            continue
        if actual != expected:
            mismatches.append(f"{dotted}: got {actual!r}, want {expected!r}")
    if mismatches:
        raise AssertionError("; ".join(mismatches))


def body_policy() -> dict[str, Any]:
    return {
        "mode": "stream",
        "window_bytes": 65536,
        "overlap_bytes": 4096,
        "stream_limit": 16777216,
        "stream_forward": False,
        "overflow": "block",
    }


def site_rule(
    rule_id: str,
    literal: str,
    status: int = 403,
    stage: str = "waf_common",
) -> dict[str, Any]:
    return {
        "rule_id": rule_id,
        "literal": literal,
        "status": status,
        "stage": stage,
    }


def policy_skeleton(
    mode: str,
    *,
    common: bool,
    vuln: bool,
    body: bool = False,
    extra: dict[str, Any] | None = None,
) -> dict[str, Any]:
    policy: dict[str, Any] = {
        "schema_version": 1,
        "mode": mode,
        "fail_mode": "open",
    }
    if extra:
        policy.update(extra)
    policy["waf"] = {
        "common": {"enabled": common, "block_level": "medium"},
        "vuln": {"enabled": vuln, "rule_overrides": {}},
    }
    if body:
        policy["waf"]["body"] = body_policy()
    return policy


def pack_site(
    site_id: str,
    *,
    mode: str = "enforce",
    block_level: str = "medium",
    rules: list[dict[str, Any]] | None = None,
    policy: dict[str, Any] | None = None,
) -> dict[str, Any]:
    value: dict[str, Any] = {
        "id": site_id,
        "mode": mode,
        "fail_mode": "open",
        "block_level": block_level,
        "rules": list(rules or []),
    }
    if policy is not None:
        value["policy"] = policy
    return value


def site_payload(
    *,
    host: str,
    upstream_port: int,
    listener_ids: list[str],
    name: str = "",
    certificate_id: str = "",
    rule_ids: list[str] | None = None,
    common: bool = True,
    vuln: bool = True,
    block_level: str = "high",
    policy_extra: dict[str, Any] | None = None,
) -> dict[str, Any]:
    vuln_policy: dict[str, Any] = {
        "enabled": vuln,
        "rule_overrides": {},
    }
    if rule_ids:
        vuln_policy["enabled"] = True
        vuln_policy["custom_rules"] = [
            {"rule_id": rule_id, "enabled": True, "mode": "block"}
            for rule_id in rule_ids
        ]
    policy: dict[str, Any] = {"mode": "enforce", "fail_mode": "open"}
    if policy_extra:
        policy.update(policy_extra)
    policy["waf"] = {
        "common": {"enabled": common, "block_level": block_level},
        "vuln": vuln_policy,
    }
    payload: dict[str, Any] = {
        "listener_ids": sorted({listener for listener in listener_ids if listener}),
        "host": host,
        "upstream": {
            "algorithm": "round_robin",
            "servers": [
                {
                    "address": f"127.0.0.1:{upstream_port}",
                    "weight": 100,
                    "enabled": True,
                }
            ],
        },
        "policy": policy,
    }
    if name:
        payload["name"] = name
    if certificate_id:
        payload["certificate_id"] = certificate_id
    return payload


def bootstrap_policy() -> dict[str, Any]:
    return {
        "sites": [
            pack_site("bootstrap_site", mode="observe", block_level="high"),
        ],
    }


def events_policy() -> dict[str, Any]:
    exception = {
        "id": "exc.e2e.block",
        "target": {"kind": "rule_id", "value": "e2e.events.block"},
        "path": {"type": "exact", "value": "/excused"},
        "methods": [],
        "cidrs": [],
        "expires_at": None,
        "enabled": True,
    }
    return {
        "sites": [
            pack_site(
                "site_events",
                rules=[site_rule("e2e.events.block", "events-e2e-block")],
                policy=policy_skeleton(
                    "enforce",
                    common=False,
                    vuln=False,
                    body=True,
                    extra={"exceptions": {"enabled": True, "rules": [exception]}},
                ),
            ),
            pack_site(
                "site_observe",
                mode="observe",
                rules=[site_rule("e2e.events.observe", "events-e2e-observe")],
                policy=policy_skeleton(
                    "observe",
                    common=False,
                    vuln=False,
                    body=True,
                ),
            ),
        ],
    }


def render_deploy_policy() -> dict[str, Any]:
    rule = site_rule("render.e2e.target.block", "render-e2e-block")
    return {
        "sites": [
            pack_site("render_enforce", block_level="high", rules=[rule]),
            pack_site(
                "render_observe",
                mode="observe",
                block_level="high",
                rules=[rule],
            ),
            pack_site("render_safe", block_level="high"),
        ],
    }


def geoip_policy() -> dict[str, Any]:
    def geo_site(
        site_id: str,
        mode: str,
        unknown: str = "allow",
        countries: tuple[str, ...] = ("US",),
    ) -> dict[str, Any]:
        policy = policy_skeleton(
            "enforce",
            common=False,
            vuln=False,
            extra={
                "geo": {
                    "enabled": True,
                    "mode": mode,
                    "countries": list(countries),
                    "unknown": unknown,
                },
            },
        )
        return {"id": site_id, "policy": policy}

    return {
        "sites": [
            geo_site("site_geo_block", "block"),
            geo_site("site_geo_block_gb", "block", countries=("GB",)),
            geo_site("site_geo_observe", "observe"),
            geo_site("site_geo_unknown_allow", "block", unknown="allow"),
            geo_site("site_geo_unknown_block", "block", unknown="block"),
        ],
    }


def phase0_policy() -> dict[str, Any]:
    enforce_rules = [
        site_rule("e2e.target.block", "waf-e2e-block"),
        site_rule("e2e.body.block", "waf-e2e-body"),
    ]
    return {
        "sites": [
            pack_site("site_enforce", block_level="high", rules=enforce_rules),
            pack_site(
                "site_observe",
                mode="observe",
                block_level="high",
                rules=enforce_rules,
            ),
            pack_site("site_allow", block_level="high"),
        ],
    }


def bench_policy(allow_token: str, block_token: str, observe_token: str) -> dict[str, Any]:
    def perf_site(
        site_id: str,
        mode: str,
        rule: dict[str, Any],
        *,
        extra: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        return pack_site(
            site_id,
            mode=mode,
            rules=[rule],
            policy=policy_skeleton(
                mode,
                common=True,
                vuln=True,
                body=True,
                extra=extra,
            ),
        )

    cc_rule = {
        "id": "perf.cc.ip",
        "path": {"type": "exact", "value": "/cc"},
        "key": "ip",
        "threshold": 1000000,
        "window_seconds": 60,
        "action": "block",
        "status": 429,
        "expires_at": None,
        "enabled": True,
    }
    return {
        "sites": [
            perf_site(
                "site_perf_allow",
                "enforce",
                site_rule("perf.allow.nonmatching", allow_token),
            ),
            perf_site(
                "site_perf_block",
                "enforce",
                site_rule("perf.block.literal", block_token),
            ),
            perf_site(
                "site_perf_observe",
                "observe",
                site_rule("perf.observe.literal", observe_token),
            ),
            perf_site(
                "site_perf_cc",
                "enforce",
                site_rule("perf.cc.nonmatching", allow_token),
                extra={"cc": {"enabled": True, "rules": [cc_rule]}},
            ),
        ],
    }


POLICY_BUILDERS = {
    "bootstrap": lambda _args: bootstrap_policy(),
    "events": lambda _args: events_policy(),
    "render-deploy": lambda _args: render_deploy_policy(),
    "geoip": lambda _args: geoip_policy(),
    "phase0": lambda _args: phase0_policy(),
    "bench": lambda args: bench_policy(*args),
}


def write_policy_fixture(kind: str, path: Path, *args: str) -> None:
    builder = POLICY_BUILDERS.get(kind)
    if builder is None:
        raise ValueError(f"unknown policy fixture kind: {kind}")
    write_json(path, builder(args))


def generate_self_signed_cert(
    label: str,
    common_name: str,
    san: str,
    cert_file: Path,
    key_file: Path,
    log_dir: Path,
) -> None:
    log_dir.mkdir(parents=True, exist_ok=True)
    result = subprocess.run(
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
            f"/CN={common_name}",
            "-addext",
            f"subjectAltName={san}",
        ],
        text=True,
        capture_output=True,
        check=False,
    )
    (log_dir / f"openssl-{label}.out").write_text(result.stdout, encoding="utf-8")
    (log_dir / f"openssl-{label}.err").write_text(result.stderr, encoding="utf-8")
    if result.returncode != 0:
        raise RuntimeError(
            f"openssl failed to generate {label} test certificate: "
            f"{result.stderr.strip()[:400]}"
        )
    key_file.chmod(0o600)
    cert_file.chmod(0o644)


def certificate_fingerprint(cert_file: Path) -> str:
    pem = cert_file.read_text(encoding="utf-8")
    return certificate_fingerprint_text(pem)


def certificate_fingerprint_text(pem: str) -> str:
    der = ssl.PEM_cert_to_DER_cert(pem)
    return hashlib.sha256(der).hexdigest()


def _enc_size(value: int) -> tuple[int, bytes]:
    if value < 29:
        return value, b""
    if value < 285:
        return 29, bytes([value - 29])
    if value < 65821:
        return 30, struct.pack(">H", value - 285)
    return 31, struct.pack(">I", value - 65821)[1:]


def _enc_uint(value: int, length: int | None = None) -> bytes:
    if length is None:
        length = max(1, (value.bit_length() + 7) // 8)
    return value.to_bytes(length, "big")


def _ctrl(kind: int, size: int) -> bytes:
    return bytes([(kind << 5) | size])


def _enc_string(text: str) -> bytes:
    raw = text.encode("utf-8")
    size, extra = _enc_size(len(raw))
    return _ctrl(2, size) + extra + raw


def _enc_u16(value: int) -> bytes:
    raw = _enc_uint(value)
    return _ctrl(5, len(raw)) + raw


def _enc_u32(value: int) -> bytes:
    raw = _enc_uint(value)
    return _ctrl(6, len(raw)) + raw


def _enc_u64(value: int) -> bytes:
    raw = _enc_uint(value)
    return bytes([len(raw), 9 - 7]) + raw


def _enc_map(items: list[tuple[str, bytes]]) -> bytes:
    size, extra = _enc_size(len(items))
    out = _ctrl(7, size) + extra
    for key, value in items:
        out += _enc_string(key) + value
    return out


def _enc_array(items: list[bytes]) -> bytes:
    size, extra = _enc_size(len(items))
    return bytes([size, 11 - 7]) + extra + b"".join(items)


def write_unknown_country_mmdb(path: Path) -> None:
    network = 0xC6336400
    prefix_len = 24
    country = "US"
    node_count = prefix_len
    data_record = node_count + 16
    empty_record = node_count
    tree = bytearray()
    for depth in range(prefix_len):
        bit = (network >> (31 - depth)) & 1
        left = right = empty_record
        if depth == prefix_len - 1:
            if bit == 0:
                left = data_record
            else:
                right = data_record
        else:
            if bit == 0:
                left = depth + 1
            else:
                right = depth + 1
        tree += left.to_bytes(3, "big") + right.to_bytes(3, "big")
    data = _enc_map(
        [("country", _enc_map([("iso_code", _enc_string(country))]))]
    )
    metadata = _enc_map(
        [
            ("binary_format_major_version", _enc_u16(2)),
            ("binary_format_minor_version", _enc_u16(0)),
            ("build_epoch", _enc_u64(1700000000)),
            ("database_type", _enc_string("DB-IP-Country")),
            (
                "description",
                _enc_map(
                    [
                        (
                            "en",
                            _enc_string(
                                "ip-location-db - dbip-country (WAF E2E fixture)"
                            ),
                        )
                    ]
                ),
            ),
            ("ip_version", _enc_u16(4)),
            ("languages", _enc_array([_enc_string("en")])),
            ("node_count", _enc_u32(node_count)),
            ("record_size", _enc_u16(24)),
        ]
    )
    with path.open("wb") as handle:
        handle.write(tree)
        handle.write(b"\x00" * 16)
        handle.write(data)
        handle.write(b"\xab\xcd\xefMaxMind.com")
        handle.write(metadata)


def send_unix_datagram(socket_path: Path, payload: bytes) -> None:
    sock = socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM)
    try:
        sock.sendto(payload, str(socket_path))
    finally:
        sock.close()


def seed_event_payload(
    *,
    event_id: str,
    rule_id: str,
    path: str,
    matched_text: str,
    request_id: str = "req_e2e_web_ui_001",
    site_id: str = "site_e2e_web_ui",
    host: str = "e2e.example.test",
    user_agent: str = "Mozilla/5.0 E2E Browser",
    timestamp: str | None = None,
) -> bytes:
    now = timestamp or (
        datetime.datetime.now(datetime.timezone.utc)
        .isoformat(timespec="milliseconds")
        .replace("+00:00", "Z")
    )
    event = {
        "schema_version": 1,
        "event_id": event_id,
        "ts": now,
        "event_type": "attack",
        "request_id": request_id,
        "site_id": site_id,
        "host": host,
        "method": "GET",
        "path": path,
        "trusted_client_ip": "127.0.0.1",
        "action": "block",
        "would_block": True,
        "status": 403,
        "stage": "waf_common",
        "rule_set": "common",
        "rule_id": rule_id,
        "family": "literal",
        "field": "target",
        "confidence": "high",
        "request": {
            "scheme": "http",
            "http_version": "1.1",
            "method": "GET",
            "host": host,
            "path": path,
            "query": "probe=union%20select",
            "user_agent": user_agent,
            "referer": f"https://{host}/",
            "content_type": "",
            "content_length": 0,
            "client_ip": "127.0.0.1",
            "country": "US",
            "headers": [
                {"name": "Host", "value": host},
                {"name": "User-Agent", "value": user_agent},
            ],
            "body_excerpt": "",
            "body_bytes": 0,
            "body_truncated": False,
            "truncated": False,
        },
        "hits": [
            {
                "rule_id": rule_id,
                "family": "literal",
                "confidence": "high",
                "field": "target",
                "stage": "waf_common",
                "offset": 6,
                "matched_text": matched_text,
            }
        ],
    }
    return json.dumps(event, separators=(",", ":")).encode("utf-8")
