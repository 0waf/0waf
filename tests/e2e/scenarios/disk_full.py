"""Containerized 2 MiB tmpfs ENOSPC drill for wafd logd."""

from __future__ import annotations

import argparse
import json
import os
import shutil
import sqlite3
import sys
import tempfile
import time
from pathlib import Path
from typing import Any

from .. import fixtures, harness
from ..cli import run_cli
from ..reporting import Reporter


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="scripts/e2e-disk-full.py",
        description=(
            "Run a real 2 MiB tmpfs ENOSPC drill for wafd logd inside the "
            "appliance image. No host root or host tmpfs mount is required."
        ),
        epilog=(
            "Output uses PASS/SKIP/FAIL lines and a final SUMMARY: [disk-full] "
            "line. Missing Docker prints SKIP and exits 0 unless --require."
        ),
    )
    parser.add_argument(
        "--require",
        action="store_true",
        help="Fail when Docker is unavailable",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = _build_parser()
    args = parser.parse_args(argv)
    reporter = Reporter("disk-full")
    reason = harness.docker_gate(
        reporter,
        required=args.require,
        prefix="[disk-full] ",
    )
    if reason is not None:
        if args.require:
            print("SUMMARY: [disk-full] FAIL (Docker unavailable)", file=sys.stderr)
            return 1
        print("SUMMARY: [disk-full] SKIP (Docker unavailable)")
        return 0
    try:
        _run(reporter)
    except Exception as exc:  # noqa: BLE001 - report any drill failure
        from ..reporting import ScenarioFailure

        if isinstance(exc, ScenarioFailure):
            print(f"SUMMARY: [disk-full] FAIL: {exc}", file=sys.stderr)
            return 1
        print(f"FAIL: [disk-full] {exc}", file=sys.stderr)
        print(f"SUMMARY: [disk-full] FAIL: {exc}", file=sys.stderr)
        return 1
    print("SUMMARY: [disk-full] PASS")
    return 0


def _container_running(name: str) -> bool:
    result = harness.run_command(
        ["docker", "inspect", "--format", "{{.State.Running}}", name],
        timeout=15,
    )
    return result.returncode == 0 and result.stdout.strip() == "true"


def _docker_exec(name: str, *args: str, check: bool = True) -> Any:
    result = harness.run_command(
        ["docker", "exec", name, *args],
        timeout=60,
    )
    if check and result.returncode != 0:
        raise RuntimeError(
            f"docker exec {' '.join(args)} failed: {(result.stderr or result.stdout)[-400:]}"
        )
    return result


def _run(reporter: Reporter) -> None:
    tmp = Path(tempfile.mkdtemp(prefix="waf-disk-full-e2e-")).resolve()
    run_dir = tmp / "run"
    config_dir = tmp / "config"
    run_dir.mkdir(parents=True)
    config_dir.mkdir(parents=True)
    run_dir.chmod(0o777)
    config_dir.chmod(0o755)
    container = f"waf-disk-full-{os.getpid()}-{int(time.time()) % 100000}"
    started = False
    try:
        control_port, status_port = harness.allocate_ports(2)
        config = {
            "control": {
                "listen": f"127.0.0.1:{control_port}",
                "database": "/e2e/data/control.db",
            },
            "deployer": {
                "socket": "/e2e/run/deployer.sock",
                "artifacts_root": "/e2e/data/artifacts",
                "install_root": "/e2e/data/install",
            },
            "logd": {
                "socket": "/e2e/run/events.sock",
                "event_database": "/e2e/data/events.db",
                "archive_dir": "/e2e/data/archive",
                "queue_capacity": 4096,
                "request_samples": False,
                "retention_days": 0,
                "disk_watermark_percent": 100,
            },
            "nginx": {
                "status_listen": f"127.0.0.1:{status_port}",
            },
        }
        config_path = config_dir / "wafd.json"
        config_path.write_text(json.dumps(config, indent=2) + "\n", encoding="utf-8")
        config_path.chmod(0o644)
        with harness.ImageBuilder(reporter, tmp) as image:
            setup = (
                "mkdir -p /e2e/data/archive /e2e/data/artifacts "
                "/e2e/data/install /e2e/run && chmod 0777 /e2e/run && "
                "exec setpriv --reuid=waf --regid=waf --init-groups "
                "/usr/local/bin/wafd logd --config /e2e/config/wafd.json"
            )
            result = harness.run_command(
                [
                    "docker",
                    "run",
                    "-d",
                    "--name",
                    container,
                    "--entrypoint",
                    "/bin/sh",
                    "--tmpfs",
                    "/e2e/data:size=2048k,mode=0777",
                    "-v",
                    f"{run_dir}:/e2e/run",
                    "-v",
                    f"{config_dir}:/e2e/config:ro",
                    image.image,
                    "-c",
                    setup,
                ],
                timeout=60,
            )
            if result.returncode != 0:
                reporter.fail(
                    f"could not start logd container: {result.stderr[-400:]}"
                )
            started = True
            sock = run_dir / "events.sock"
            try:
                harness.wait_for(
                    lambda: sock.exists()
                    and _docker_exec(container, "test", "-f", "/e2e/data/events.db", check=False).returncode
                    == 0,
                    timeout=20,
                    message="logd socket and event database",
                )
            except TimeoutError:
                logs = harness.run_command(["docker", "logs", container], timeout=20)
                print(logs.stdout + logs.stderr, file=sys.stderr)
                reporter.fail("logd did not create its socket and event database")
            _docker_exec(container, "chmod", "0666", "/e2e/run/events.sock")
            reporter.pass_("[disk-full] started logd with a 2 MiB tmpfs data volume")

            def event_payload(event_id: str) -> bytes:
                return fixtures.seed_event_payload(
                    event_id=event_id,
                    rule_id="drill.rule",
                    path="/disk-full",
                    matched_text="disk-full",
                    request_id=f"req_{event_id}",
                    site_id="site_drill",
                )

            fixtures.send_unix_datagram(sock, event_payload("evt_disk_base"))
            time.sleep(0.3)
            reporter.require(
                _container_running(container),
                "logd exited after baseline event",
            )

            fill = _docker_exec(
                container,
                "dd",
                "if=/dev/zero",
                "of=/e2e/data/filler",
                "bs=65536",
                "status=none",
                check=False,
            )
            reporter.require(
                fill.returncode != 0,
                "dd unexpectedly succeeded without hitting ENOSPC",
            )
            reporter.require(
                fill.returncode != 0 and _container_running(container),
                "logd did not survive tmpfs fill",
            )
            reporter.pass_("[disk-full] filled the 2 MiB tmpfs to real ENOSPC")

            sent = 0
            for index in range(64):
                try:
                    fixtures.send_unix_datagram(
                        sock,
                        event_payload(f"evt_disk_full_{index:03d}"),
                    )
                    sent += 1
                except OSError:
                    break
            try:
                fixtures.send_unix_datagram(sock, b'{"schema_version":')
            except OSError:
                pass
            time.sleep(0.5)
            reporter.require(
                _container_running(container),
                "logd exited while the filesystem was full",
            )
            reporter.require(sent > 0, "no events could be sent while full")
            reporter.pass_(
                f"[disk-full] logd stayed alive while full; sent {sent} datagrams"
            )

            _docker_exec(container, "rm", "-f", "/e2e/data/filler")
            time.sleep(7.5)
            for index in range(8):
                fixtures.send_unix_datagram(
                    sock,
                    event_payload(f"evt_disk_recover_{index:03d}"),
                )
            time.sleep(1.0)
            reporter.require(
                _container_running(container),
                "logd exited during recovery",
            )
            copied_db = run_dir / "events.db"
            cp_result = _docker_exec(
                container,
                "sh",
                "-c",
                "cp /e2e/data/events.db /e2e/run/events.db; "
                "chmod 0644 /e2e/run/events.db; "
                "if [ -f /e2e/data/events.db-wal ]; then "
                "cp /e2e/data/events.db-wal /e2e/run/events.db-wal; "
                "chmod 0644 /e2e/run/events.db-wal; fi",
                check=False,
            )
            if cp_result.returncode != 0 or not copied_db.is_file():
                reporter.fail(
                    f"could not copy event database: {cp_result.stderr[-300:]}"
                )
            reporter.pass_("[disk-full] freed space and sent recovery events")

            stop = harness.run_command(
                ["docker", "stop", "-t", "10", container],
                timeout=30,
            )
            logs = harness.run_command(["docker", "logs", container], timeout=30)
            log_text = logs.stdout + logs.stderr
            (tmp / "logd.log").write_text(log_text, encoding="utf-8")
            reporter.require_eq(stop.returncode, 0, "docker stop logd")
            stats = _extract_shutdown_stats(log_text)
            reporter.require(stats is not None, "logd shutdown stats were not found")
            assert stats is not None

            conn = sqlite3.connect(f"file:{copied_db}?mode=ro", uri=True)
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
            reporter.require_eq(integrity, ["ok"], "event DB integrity")
            persisted = int(stats.get("persisted", 0))
            reporter.require_eq(count, persisted, "event DB row count vs stats")
            reporter.require(
                int(stats.get("db_errors", 0)) > 0
                or int(stats.get("archive_errors", 0)) > 0
                or int(stats.get("db_watermark_dropped", 0)) > 0
                or int(stats.get("db_quota_dropped", 0)) > 0,
                f"expected disk-pressure errors in shutdown stats: {stats}",
            )
            reporter.pass_(
                f"[disk-full] shutdown stats recorded datagrams="
                f"{stats.get('datagrams')} persisted={count} "
                f"db_errors={stats.get('db_errors')} "
                f"archive_errors={stats.get('archive_errors')} "
                f"db_watermark_dropped={stats.get('db_watermark_dropped')}"
            )
            reporter.pass_("[disk-full] event DB integrity_check ok after recovery")
    finally:
        if started:
            harness.run_command(["docker", "rm", "-f", container], timeout=30)
        shutil.rmtree(tmp, ignore_errors=True)


def _extract_shutdown_stats(log_text: str) -> dict[str, Any] | None:
    stats: dict[str, Any] | None = None
    for line in log_text.splitlines():
        line = line.strip()
        if not line.startswith("{"):
            continue
        try:
            obj = json.loads(line)
        except json.JSONDecodeError:
            continue
        if obj.get("msg") == "logd event sink stopped" and isinstance(
            obj.get("stats"),
            dict,
        ):
            stats = obj["stats"]
    return stats


if __name__ == "__main__":
    raise SystemExit(run_cli(main))
