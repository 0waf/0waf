"""Shared helpers for the waf-backup/waf-restore Python modules."""

import hashlib
import os
import re
import sqlite3
import sys
import urllib.parse


def make_fail_log(prefix):
    def fail(msg):
        print(f"{prefix}: error: {msg}", file=sys.stderr)
        sys.exit(1)

    def log(msg):
        print(f"{prefix}: {msg}")

    return fail, log


def hash_file(path):
    digest = hashlib.sha256()
    size = 0
    with open(path, "rb") as fh:
        while True:
            chunk = fh.read(1 << 20)
            if not chunk:
                break
            digest.update(chunk)
            size += len(chunk)
    return digest.hexdigest(), size


def sqlite_integrity(conn):
    rows = conn.execute("PRAGMA integrity_check").fetchall()
    return [str(row[0]) for row in rows]


def sqlite_counts(conn):
    tables = [
        row[0]
        for row in conn.execute(
            "SELECT name FROM sqlite_master "
            "WHERE type = 'table' AND name NOT LIKE 'sqlite_%' ORDER BY name"
        ).fetchall()
    ]
    counts = {}
    for table in tables:
        quoted = '"' + table.replace('"', '""') + '"'
        counts[table] = int(
            conn.execute(f"SELECT COUNT(*) FROM {quoted}").fetchone()[0]
        )
    return counts


def validate_rel_path(value, label, fail):
    if not isinstance(value, str) or not value:
        fail(f"manifest {label} must be a non-empty string")
    if "\x00" in value or "\n" in value or "\r" in value:
        fail(f"manifest {label} contains an unsupported control character")
    if value.startswith("/"):
        fail(f"manifest {label} must be relative: {value!r}")
    parts = value.split("/")
    if any(part in ("", ".", "..") for part in parts):
        fail(f"manifest {label} is not a clean relative path: {value!r}")
    return value


def validate_source_path(value, label, fail):
    if not isinstance(value, str) or not value:
        fail(f"manifest {label} must be a non-empty string")
    if "\x00" in value or "\n" in value or "\r" in value:
        fail(f"manifest {label} contains an unsupported control character")
    if not value.startswith("/"):
        fail(f"manifest {label} must be an absolute path: {value!r}")
    parts = value.split("/")[1:]
    if any(part in (".", "..") for part in parts):
        fail(f"manifest {label} must be a clean path: {value!r}")


def validate_etc_waf_rel(value, label, fail):
    parts = value.split("/")
    root = parts[0]
    if root in ("packs", "certs", "geoip"):
        if len(parts) < 2:
            fail(f"manifest {label} must point inside {root}/: {value!r}")
        return
    if root == "nginx":
        if len(parts) == 2 and parts[1] == "active.conf":
            return
        if len(parts) >= 3 and parts[1] == "history":
            return
        if (
            len(parts) == 3
            and parts[1] == "sites"
            and parts[2].endswith(".conf")
            and len(parts[2]) > len(".conf")
        ):
            return
        fail(f"manifest {label} has an unsupported nginx path: {value!r}")
    fail(
        f"manifest {label} must be under packs/, certs/, geoip/, or nginx/: "
        f"{value!r}"
    )


def reject_sqlite_sidecars(path, label, fail):
    for suffix in ("-wal", "-shm", "-journal"):
        sidecar = path + suffix
        if os.path.lexists(sidecar):
            fail(f"{label} has an unexpected SQLite sidecar file: {sidecar}")


def open_sqlite_ro(path, label, fail):
    reject_sqlite_sidecars(path, label, fail)
    quoted = urllib.parse.quote(path, safe="/")
    try:
        conn = sqlite3.connect(f"file:{quoted}?mode=ro", uri=True, timeout=30.0)
    except sqlite3.Error as exc:
        fail(f"could not open SQLite database {path}: {exc}")
    return conn


def verify_sqlite_file(path, entry, fail, label=None):
    if label is None:
        label = entry["dest_path"]
    conn = open_sqlite_ro(path, label, fail)
    try:
        integrity = sqlite_integrity(conn)
        if integrity != ["ok"]:
            fail(
                f"SQLite integrity_check failed for {label}: "
                + "; ".join(integrity[:5])
            )
        counts = sqlite_counts(conn)
        if "tables" in entry and counts != entry["tables"]:
            fail(f"SQLite row counts for {label} do not match the manifest")
        if "user_version" in entry:
            version = int(conn.execute("PRAGMA user_version").fetchone()[0])
            if version != entry["user_version"]:
                fail(
                    f"SQLite user_version for {label} is {version}, "
                    f"manifest says {entry['user_version']}"
                )
        return counts
    except sqlite3.Error as exc:
        fail(f"could not verify SQLite database {path}: {exc}")
    finally:
        conn.close()


def validate_manifest_entries(entries, fail):
    """Validate manifest entries and return the derived path/name sets."""
    if not isinstance(entries, list) or not entries:
        fail("manifest.json entries must be a non-empty list")
    required_fields = (
        "kind",
        "name",
        "source",
        "backup_path",
        "dest_path",
        "sha256",
        "size",
        "mode",
    )
    seen_backup_paths = set()
    seen_dest_paths = set()
    sqlite_names = set()
    config_count = 0

    for index, entry in enumerate(entries):
        if not isinstance(entry, dict):
            fail(f"manifest entries[{index}] must be an object")
        for field in required_fields:
            if field not in entry:
                fail(f"manifest entries[{index}] is missing {field}")
        if not isinstance(entry["name"], str) or not entry["name"]:
            fail(f"manifest entries[{index}].name must be a non-empty string")
        validate_source_path(entry["source"], f"entries[{index}].source", fail)
        backup_path = validate_rel_path(
            entry["backup_path"], f"entries[{index}].backup_path", fail
        )
        dest_path = validate_rel_path(
            entry["dest_path"], f"entries[{index}].dest_path", fail
        )
        sha = entry["sha256"]
        if (
            not isinstance(sha, str)
            or len(sha) != 64
            or any(ch not in "0123456789abcdef" for ch in sha)
        ):
            fail(f"manifest entries[{index}].sha256 must be 64 lowercase hex characters")
        size = entry["size"]
        if not isinstance(size, int) or isinstance(size, bool) or size < 0:
            fail(f"manifest entries[{index}].size must be a non-negative integer")
        mode_text = entry["mode"]
        if not isinstance(mode_text, str) or not re.fullmatch(r"[0-7]{3,4}", mode_text):
            fail(f"manifest entries[{index}].mode must be an octal mode string")
        if int(mode_text, 8) & ~0o777:
            fail(f"manifest entries[{index}].mode must not contain special bits")
        if entry["kind"] not in ("config", "sqlite", "artifact", "etc_waf"):
            fail(f"manifest entries[{index}].kind is unsupported")
        if entry["kind"] == "config":
            if (
                backup_path != "config/waf.yaml"
                or dest_path != "etc/waf/waf.yaml"
                or entry["name"] != "waf.yaml"
            ):
                fail(f"manifest entries[{index}] has an unexpected config path")
            config_count += 1
        elif entry["kind"] == "sqlite":
            db_name = entry["name"]
            if db_name not in ("control", "events"):
                fail(f"manifest entries[{index}] has unsupported SQLite name {db_name!r}")
            if (
                backup_path != f"databases/{db_name}.db"
                or dest_path != f"var/lib/waf/{db_name}.db"
            ):
                fail(f"manifest entries[{index}] has an unexpected SQLite path")
            if db_name in sqlite_names:
                fail(f"manifest contains duplicate SQLite entry {db_name!r}")
            sqlite_names.add(db_name)
            tables = entry.get("tables")
            if tables is not None:
                if not isinstance(tables, dict):
                    fail(f"manifest entries[{index}].tables must be an object")
                for table, count in tables.items():
                    if (
                        not isinstance(table, str)
                        or not isinstance(count, int)
                        or isinstance(count, bool)
                        or count < 0
                    ):
                        fail(f"manifest entries[{index}].tables has an invalid count")
            user_version = entry.get("user_version")
            if user_version is not None and (
                not isinstance(user_version, int)
                or isinstance(user_version, bool)
                or user_version < 0
            ):
                fail(f"manifest entries[{index}].user_version is invalid")
        elif entry["kind"] == "etc_waf":
            if not backup_path.startswith("etc-waf/"):
                fail(f"manifest entries[{index}] etc_waf backup_path is unsafe")
            rel = backup_path[len("etc-waf/") :]
            validate_rel_path(rel, f"entries[{index}].etc_waf_path", fail)
            validate_etc_waf_rel(rel, f"entries[{index}].etc_waf_path", fail)
            if dest_path != f"etc/waf/{rel}":
                fail(f"manifest entries[{index}] etc_waf dest_path is unsafe")
            if entry["name"] != rel:
                fail(f"manifest entries[{index}] etc_waf name does not match path")
        else:
            if not backup_path.startswith("artifacts/"):
                fail(f"manifest entries[{index}] artifact backup_path is unsafe")
            rel = backup_path[len("artifacts/") :]
            validate_rel_path(rel, f"entries[{index}].artifact_path", fail)
            if dest_path != f"var/lib/waf/artifacts/{rel}":
                fail(f"manifest entries[{index}] artifact dest_path is unsafe")
            if entry["name"] != backup_path:
                fail(f"manifest entries[{index}] artifact name does not match path")
        if backup_path in seen_backup_paths:
            fail(f"manifest contains duplicate backup_path {backup_path!r}")
        if dest_path in seen_dest_paths:
            fail(f"manifest contains duplicate dest_path {dest_path!r}")
        seen_backup_paths.add(backup_path)
        seen_dest_paths.add(dest_path)

    return {
        "backup_paths": seen_backup_paths,
        "dest_paths": seen_dest_paths,
        "sqlite_names": sqlite_names,
        "config_count": config_count,
    }
