#!/usr/bin/env python3
"""Python probes used by scripts/ops-drill.sh."""

import errno
import filecmp
import glob
import json
import os
import socket
import sqlite3
import sys
import time
from datetime import datetime, timezone


def ulimit_probe(path):
    requested = 200 * 4096
    try:
        with open(path, "wb") as handle:
            for _ in range(200):
                handle.write(b"x" * 4096)
    except OSError as exc:
        written = os.path.getsize(path)
        if exc.errno == errno.EFBIG and 0 < written < requested:
            return 0
        raise
    return 1


def fs_usage(path):
    stats = os.statvfs(path)
    if stats.f_blocks == 0:
        print("")
        return 0
    used = stats.f_blocks - stats.f_bavail
    print(f"{used * 100.0 / stats.f_blocks:.4f}")
    return 0


def event_payload(event_id, request_id, reason):
    timestamp = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    return json.dumps(
        {
            "schema_version": 1,
            "event_id": event_id,
            "ts": timestamp,
            "event_type": "attack",
            "request_id": request_id,
            "site_id": "site_drill",
            "action": "block",
            "status": 403,
            "stage": "waf_common",
            "rule_id": "drill.rule",
            "family": "sqli",
            "field": "query",
            "confidence": "high",
            "decision_reason": reason,
        },
        separators=(",", ":"),
    ).encode("utf-8")


def send_burst(sock_path, count):
    sock = socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM)
    sock.settimeout(2.0)
    for index in range(count):
        payload = event_payload(
            f"evt_drill_{index:05d}",
            f"req_drill_{index:05d}",
            "bounded disk-pressure drill",
        )
        if len(payload) > 16384:
            raise SystemExit(f"drill event exceeds 16 KiB: {len(payload)}")
        sock.sendto(payload, sock_path)
        if index % 64 == 63:
            time.sleep(0.005)
    # One bounded malformed datagram exercises error isolation without killing logd.
    sock.sendto(b'{"schema_version":', sock_path)
    sock.close()


def send_post_pressure(sock_path):
    sock = socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM)
    sock.settimeout(2.0)
    for index in range(3):
        sock.sendto(
            event_payload(
                f"evt_post_pressure_{index:03d}",
                f"req_post_pressure_{index:03d}",
                "post-pressure socket usability check",
            ),
            sock_path,
        )
    sock.close()


def verify_pressure(args):
    log_path, db_path, archive_dir = args[0:3]
    burst = int(args[3])
    watermark_expected = int(args[4]) == 1
    file_limit_ok = int(args[5]) == 1

    stats = None
    with open(log_path, encoding="utf-8", errors="replace") as handle:
        for line in handle:
            line = line.strip()
            if not line or not line.startswith("{"):
                continue
            try:
                obj = json.loads(line)
            except json.JSONDecodeError:
                continue
            if (
                obj.get("msg") == "logd event sink stopped"
                and isinstance(obj.get("stats"), dict)
            ):
                stats = obj["stats"]
    if stats is None:
        raise SystemExit(
            "logd shutdown stats line was not found in stderr log"
        )

    total_valid = burst + 3
    total_datagrams = total_valid + 1
    db_errors = int(stats.get("db_errors", 0))
    archive_errors = int(stats.get("archive_errors", 0))
    watermark_skips = int(stats.get("archive_skipped_watermark", 0))
    db_watermark_drops = int(stats.get("db_watermark_dropped", 0))
    db_quota_drops = int(stats.get("db_quota_dropped", 0))
    errors = []
    if int(stats.get("datagrams", 0)) < total_datagrams:
        errors.append(
            f"datagrams={stats.get('datagrams')}, want >= {total_datagrams}"
        )
    if int(stats.get("accepted", 0)) < total_valid:
        errors.append(
            f"accepted={stats.get('accepted')}, want >= {total_valid}"
        )
    if int(stats.get("malformed_dropped", 0)) < 1:
        errors.append(
            f"malformed_dropped={stats.get('malformed_dropped')}, want >= 1"
        )
    if watermark_expected and watermark_skips < total_valid:
        errors.append(
            f"archive_skipped_watermark={watermark_skips}, want >= {total_valid}"
        )
    if (
        file_limit_ok
        and db_errors == 0
        and archive_errors == 0
        and db_watermark_drops == 0
        and db_quota_drops == 0
        and watermark_skips == 0
    ):
        errors.append(
            "file-size pressure produced no write errors "
            f"(db_errors={db_errors}, archive_errors={archive_errors}, "
            f"db_watermark_dropped={db_watermark_drops}, "
            f"db_quota_dropped={db_quota_drops}, "
            f"archive_skipped_watermark={watermark_skips})"
        )
    if watermark_expected:
        archived = glob.glob(
            os.path.join(archive_dir, "**", "*.jsonl.zst"), recursive=True
        )
        if archived:
            errors.append(
                f"archive files written despite active watermark: {archived[:3]}"
            )
    if errors:
        raise SystemExit("; ".join(errors))

    conn = sqlite3.connect(f"file:{db_path}?mode=ro", uri=True)
    try:
        integrity = [
            str(row[0])
            for row in conn.execute("PRAGMA integrity_check").fetchall()
        ]
        count = int(
            conn.execute("SELECT COUNT(*) FROM events").fetchone()[0]
        )
    finally:
        conn.close()
    if integrity != ["ok"]:
        raise SystemExit(
            f"event DB integrity_check failed: {integrity[:3]}"
        )
    persisted = int(stats.get("persisted", 0))
    if count != persisted:
        raise SystemExit(
            f"event DB row count {count} != persisted stat {persisted}"
        )

    print(
        f"datagrams={stats.get('datagrams')} accepted={stats.get('accepted')} "
        f"persisted={count} db_errors={db_errors} archive_errors={archive_errors} "
        f"db_watermark_dropped={db_watermark_drops} "
        f"archive_skipped_watermark={watermark_skips} db_integrity=ok"
    )
    return 0


def validate_summary(path):
    with open(path, encoding="utf-8") as handle:
        data = json.load(handle)
    if data.get("valid") is not True:
        raise SystemExit(
            f"validate summary did not report valid=true: {data!r}"
        )
    if not data.get("control", {}).get("database"):
        raise SystemExit("validate summary missing control.database")
    return 0


def entity_id(args):
    path = args[0]
    expected_name = args[1] if len(args) > 1 else None
    with open(path, encoding="utf-8") as handle:
        document = json.load(handle)
    if expected_name is not None and document.get("name") != expected_name:
        raise SystemExit(f"created entity name = {document.get('name')!r}")
    if not document.get("id"):
        raise SystemExit("created entity has no id")
    print(document["id"])
    return 0


def site_body(listener_id):
    print(
        json.dumps(
            {
                "name": "drill-site",
                "listener_ids": [listener_id],
                "host": "drill.example",
                "upstream": {
                    "algorithm": "round_robin",
                    "servers": [
                        {
                            "address": "127.0.0.1:9000",
                            "weight": 100,
                            "enabled": True,
                        }
                    ],
                },
                "policy": {
                    "mode": "observe",
                    "fail_mode": "open",
                    "waf": {
                        "common": {"enabled": True, "block_level": "high"}
                    },
                },
            },
            separators=(",", ":"),
        )
    )
    return 0


def verify_deployer_down(path):
    with open(path, encoding="utf-8") as handle:
        data = json.load(handle)
    dep = data.get("deployer") or {}
    errors = []
    if data.get("status") != "ok":
        errors.append(f"status={data.get('status')!r}, want 'ok'")
    if (data.get("storage") or {}).get("status") != "ok":
        errors.append(
            f"storage.status={(data.get('storage') or {}).get('status')!r}, "
            "want 'ok'"
        )
    if dep.get("transport") != "unix":
        errors.append(
            f"deployer.transport={dep.get('transport')!r}, want 'unix'"
        )
    if dep.get("status") != "unavailable":
        errors.append(
            f"deployer.status={dep.get('status')!r}, want 'unavailable'"
        )
    if dep.get("applying") is not False:
        errors.append(f"deployer.applying={dep.get('applying')!r}, want false")
    if "unavailable" not in str(dep.get("detail", "")).lower():
        errors.append(
            f"deployer.detail={dep.get('detail')!r}, "
            "want a detail mentioning unavailable"
        )
    if errors:
        raise SystemExit("; ".join(errors))
    return 0


def clear_sqlite_sidecars(directory):
    for suffix in ("-wal", "-shm", "-journal"):
        path = os.path.join(directory, "control.db" + suffix)
        try:
            os.unlink(path)
        except FileNotFoundError:
            pass
    return 0


def verify_restored(backup, root):
    pairs = [
        (
            os.path.join(backup, "config", "waf.yaml"),
            os.path.join(root, "etc", "waf", "waf.yaml"),
        ),
        (
            os.path.join(backup, "etc-waf", "packs", "drill.pack"),
            os.path.join(root, "etc", "waf", "packs", "drill.pack"),
        ),
    ]
    for src, dst in pairs:
        if not os.path.isfile(dst) or not filecmp.cmp(src, dst, shallow=False):
            raise SystemExit(f"restored file does not match backup: {dst}")
    return 0


def verify_site_present(sites_path, site_id):
    with open(sites_path, encoding="utf-8") as handle:
        sites = json.load(handle)
    matches = [
        site
        for site in sites
        if site.get("id") == site_id and site.get("name") == "drill-site"
    ]
    if not matches:
        raise SystemExit(
            f"created site {site_id} not present after restore: {sites!r}"
        )
    return 0


def alloc_ports(count):
    sockets = []
    ports = []
    try:
        for _ in range(count):
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.bind(("127.0.0.1", 0))
            sockets.append(sock)
            ports.append(sock.getsockname()[1])
    finally:
        for sock in sockets:
            sock.close()
    print(" ".join(str(port) for port in ports))
    return 0


def main(argv):
    if not argv:
        raise SystemExit("usage: ops_drill_probes.py COMMAND ...")
    command = argv[0]
    args = argv[1:]
    if command == "ulimit-probe":
        return ulimit_probe(args[0])
    if command == "fs-usage":
        return fs_usage(args[0])
    if command == "send-burst":
        send_burst(args[0], int(args[1]))
        return 0
    if command == "send-post-pressure":
        send_post_pressure(args[0])
        return 0
    if command == "verify-pressure":
        return verify_pressure(args)
    if command == "validate-summary":
        return validate_summary(args[0])
    if command == "entity-id":
        return entity_id(args)
    if command == "site-body":
        return site_body(args[0])
    if command == "verify-deployer-down":
        return verify_deployer_down(args[0])
    if command == "clear-sqlite-sidecars":
        return clear_sqlite_sidecars(args[0])
    if command == "verify-restored":
        return verify_restored(args[0], args[1])
    if command == "verify-site-present":
        return verify_site_present(args[0], args[1])
    if command == "ports":
        return alloc_ports(int(args[0]))
    raise SystemExit(f"unknown command: {command}")


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
