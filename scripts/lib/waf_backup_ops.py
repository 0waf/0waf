#!/usr/bin/env python3
"""Backup implementation used by scripts/waf-backup.sh."""

import hashlib
import json
import os
import shutil
import sqlite3
import stat
import sys
import tempfile
import time
import urllib.parse

from waf_backup_common import (
    hash_file,
    make_fail_log,
    reject_sqlite_sidecars,
    sqlite_counts,
    sqlite_integrity,
    validate_manifest_entries,
    verify_sqlite_file,
)


def file_mode(path):
    st = os.stat(path, follow_symlinks=False)
    mode = stat.S_IMODE(st.st_mode) & 0o777
    if mode == 0:
        mode = 0o640
    return mode


def copy_regular(src, dst):
    os.makedirs(os.path.dirname(dst), mode=0o750, exist_ok=True)
    digest = hashlib.sha256()
    size = 0
    with open(src, "rb") as src_fh, open(dst, "xb") as dst_fh:
        while True:
            chunk = src_fh.read(1 << 20)
            if not chunk:
                break
            dst_fh.write(chunk)
            digest.update(chunk)
            size += len(chunk)
        dst_fh.flush()
        os.fsync(dst_fh.fileno())
    mode = file_mode(src)
    os.chmod(dst, mode)
    return digest.hexdigest(), size, mode


def check_regular(label, path, fail):
    abs_path = os.path.abspath(path)
    if os.path.islink(abs_path):
        fail(f"{label} must not be a symlink: {abs_path}")
    try:
        st = os.stat(abs_path, follow_symlinks=False)
    except OSError as exc:
        fail(f"{label} is not readable: {abs_path}: {exc}")
    if not stat.S_ISREG(st.st_mode):
        fail(f"{label} is not a regular file: {abs_path}")
    if not os.access(abs_path, os.R_OK):
        fail(f"{label} is not readable: {abs_path}")
    return abs_path


def collect_etc_waf_files(root_abs, fail):
    files = []
    real_root = os.path.realpath(root_abs)

    def ensure_inside(full, label):
        real_full = os.path.realpath(full)
        try:
            inside = os.path.commonpath([real_root, real_full]) == real_root
        except ValueError:
            inside = False
        if not inside:
            fail(f"--etc-waf-dir path escapes install root ({label}): {full}")

    def check_filename(full, name):
        if "\n" in name or "\r" in name or "\x00" in name:
            fail(
                "--etc-waf-dir filename contains an unsupported control "
                f"character: {full!r}"
            )

    def add_file(full, rel_parts):
        for part in rel_parts:
            check_filename(full, part)
        rel = "/".join(rel_parts)
        if not rel or rel.startswith("/") or any(
            part in ("", ".", "..") for part in rel_parts
        ):
            fail(f"unsafe --etc-waf-dir path: {rel!r}")
        try:
            st = os.lstat(full)
        except OSError as exc:
            fail(f"--etc-waf-dir file is not readable: {full}: {exc}")
        if stat.S_ISLNK(st.st_mode):
            fail(f"--etc-waf-dir contains a symlink: {full}")
        if not stat.S_ISREG(st.st_mode):
            fail(f"--etc-waf-dir contains a non-regular file: {full}")
        ensure_inside(full, rel)
        if not os.access(full, os.R_OK):
            fail(f"--etc-waf-dir file is not readable: {full}")
        files.append((os.path.abspath(full), rel))

    def walk_dir(dir_abs, rel_parts):
        try:
            st = os.lstat(dir_abs)
        except OSError as exc:
            fail(f"--etc-waf-dir directory is not readable: {dir_abs}: {exc}")
        if stat.S_ISLNK(st.st_mode):
            fail(f"--etc-waf-dir contains a symlink: {dir_abs}")
        if not stat.S_ISDIR(st.st_mode):
            fail(f"--etc-waf-dir entry is not a directory: {dir_abs}")
        ensure_inside(dir_abs, "/".join(rel_parts))
        if not os.access(dir_abs, os.R_OK | os.X_OK):
            fail(f"--etc-waf-dir directory is not readable: {dir_abs}")
        try:
            with os.scandir(dir_abs) as scan:
                children = sorted(scan, key=lambda item: item.name)
        except OSError as exc:
            fail(f"could not read --etc-waf-dir directory {dir_abs}: {exc}")
        for child in children:
            name = child.name
            full = os.path.join(dir_abs, name)
            check_filename(full, name)
            try:
                child_st = os.lstat(full)
            except OSError as exc:
                fail(f"could not inspect --etc-waf-dir entry {full}: {exc}")
            if stat.S_ISLNK(child_st.st_mode):
                fail(f"--etc-waf-dir contains a symlink: {full}")
            if stat.S_ISDIR(child_st.st_mode):
                walk_dir(full, rel_parts + [name])
            elif stat.S_ISREG(child_st.st_mode):
                add_file(full, rel_parts + [name])
            else:
                fail(f"--etc-waf-dir contains a non-regular file: {full}")

    for subdir in ("packs", "certs", "geoip"):
        full = os.path.join(root_abs, subdir)
        try:
            st = os.lstat(full)
        except FileNotFoundError:
            continue
        except OSError as exc:
            fail(f"could not inspect --etc-waf-dir entry {full}: {exc}")
        if stat.S_ISLNK(st.st_mode):
            fail(f"--etc-waf-dir contains a symlink: {full}")
        if not stat.S_ISDIR(st.st_mode):
            fail(f"--etc-waf-dir entry is not a directory: {full}")
        walk_dir(full, [subdir])

    nginx = os.path.join(root_abs, "nginx")
    try:
        nginx_st = os.lstat(nginx)
    except FileNotFoundError:
        nginx_st = None
    except OSError as exc:
        fail(f"could not inspect --etc-waf-dir entry {nginx}: {exc}")
    if nginx_st is not None:
        if stat.S_ISLNK(nginx_st.st_mode):
            fail(f"--etc-waf-dir contains a symlink: {nginx}")
        if not stat.S_ISDIR(nginx_st.st_mode):
            fail(f"--etc-waf-dir entry is not a directory: {nginx}")
        ensure_inside(nginx, "nginx")

        active = os.path.join(nginx, "active.conf")
        try:
            active_st = os.lstat(active)
        except FileNotFoundError:
            active_st = None
        except OSError as exc:
            fail(f"could not inspect --etc-waf-dir entry {active}: {exc}")
        if active_st is not None:
            if stat.S_ISLNK(active_st.st_mode):
                fail(f"--etc-waf-dir contains a symlink: {active}")
            if not stat.S_ISREG(active_st.st_mode):
                fail(f"--etc-waf-dir entry is not a regular file: {active}")
            add_file(active, ["nginx", "active.conf"])

        history = os.path.join(nginx, "history")
        try:
            history_st = os.lstat(history)
        except FileNotFoundError:
            history_st = None
        except OSError as exc:
            fail(f"could not inspect --etc-waf-dir entry {history}: {exc}")
        if history_st is not None:
            if stat.S_ISLNK(history_st.st_mode):
                fail(f"--etc-waf-dir contains a symlink: {history}")
            if not stat.S_ISDIR(history_st.st_mode):
                fail(f"--etc-waf-dir entry is not a directory: {history}")
            walk_dir(history, ["nginx", "history"])

        sites = os.path.join(nginx, "sites")
        try:
            sites_st = os.lstat(sites)
        except FileNotFoundError:
            sites_st = None
        except OSError as exc:
            fail(f"could not inspect --etc-waf-dir entry {sites}: {exc}")
        if sites_st is not None:
            if stat.S_ISLNK(sites_st.st_mode):
                fail(f"--etc-waf-dir contains a symlink: {sites}")
            if not stat.S_ISDIR(sites_st.st_mode):
                fail(f"--etc-waf-dir entry is not a directory: {sites}")
            walk_dir(sites, ["nginx", "sites"])
        # nginx/staging is ephemeral and intentionally skipped.

    return files


def open_source_sqlite(path, fail):
    quoted = urllib.parse.quote(path, safe="/")
    conn = None
    try:
        conn = sqlite3.connect(f"file:{quoted}?mode=ro", uri=True, timeout=30.0)
        conn.execute("SELECT count(*) FROM sqlite_master").fetchone()
        return conn
    except sqlite3.Error:
        if conn is not None:
            conn.close()
    conn = None
    try:
        conn = sqlite3.connect(path, timeout=30.0)
        conn.execute("SELECT count(*) FROM sqlite_master").fetchone()
        return conn
    except sqlite3.Error as exc:
        if conn is not None:
            conn.close()
        fail(f"could not open SQLite database {path}: {exc}")


def backup_sqlite(src, dst, name, fail, log):
    src_mode = file_mode(src)
    src_conn = open_source_sqlite(src, fail)
    dst_conn = None
    try:
        dst_conn = sqlite3.connect(dst, timeout=30.0)
        src_conn.backup(dst_conn)
        dst_conn.commit()
        dst_conn.execute("PRAGMA journal_mode=DELETE").fetchone()
        dst_conn.commit()
        integrity = sqlite_integrity(dst_conn)
        if integrity != ["ok"]:
            fail(
                f"SQLite integrity_check failed for backup of {src} ({name}): "
                + "; ".join(integrity[:5])
            )
        counts = sqlite_counts(dst_conn)
        user_version = int(dst_conn.execute("PRAGMA user_version").fetchone()[0])
    except sqlite3.Error as exc:
        fail(f"SQLite backup failed for {src}: {exc}")
    finally:
        if dst_conn is not None:
            dst_conn.close()
        src_conn.close()

    reject_sqlite_sidecars(dst, f"backup of {src} ({name})", fail)

    os.chmod(dst, src_mode)
    sha, size = hash_file(dst)
    log(
        f"verified {name}.db "
        f"(integrity_check=ok, tables={len(counts)}, rows={sum(counts.values())})"
    )
    return {
        "sha256": sha,
        "size": size,
        "mode": f"{src_mode:04o}",
        "tables": counts,
        "user_version": user_version,
    }


def prepare_backup(
    backup_dir,
    config_file,
    control_db,
    events_db,
    artifacts_dir,
    etc_waf_dir,
    fail,
):
    for label, value in (
        ("--backup-dir", backup_dir),
        ("--config", config_file),
        ("--control-db", control_db),
        ("--events-db", events_db),
        ("--artifacts-dir", artifacts_dir),
        ("--etc-waf-dir", etc_waf_dir),
    ):
        if "\n" in value or "\r" in value or "\x00" in value:
            fail(f"{label} contains an unsupported control character")

    backup_abs = os.path.abspath(backup_dir)
    if backup_abs == os.path.sep:
        fail("refusing to use / as --backup-dir")
    for forbidden in ("/proc", "/sys", "/dev"):
        if backup_abs == forbidden or backup_abs.startswith(forbidden + os.sep):
            fail(f"refusing unsafe --backup-dir: {backup_abs}")

    check_regular("--config", config_file, fail)
    check_regular("--control-db", control_db, fail)
    if events_db:
        check_regular("--events-db", events_db, fail)

    artifacts_abs = ""
    if artifacts_dir:
        artifacts_abs = os.path.abspath(artifacts_dir)
        if os.path.islink(artifacts_abs):
            fail(f"--artifacts-dir must not be a symlink: {artifacts_abs}")
        if not os.path.isdir(artifacts_abs):
            fail(f"--artifacts-dir is not a directory: {artifacts_abs}")
        if not os.access(artifacts_abs, os.R_OK | os.X_OK):
            fail(f"--artifacts-dir is not readable: {artifacts_abs}")

    etc_waf_abs = ""
    if etc_waf_dir:
        etc_waf_abs = os.path.abspath(etc_waf_dir)
        if etc_waf_abs == os.path.sep:
            fail("refusing to use / as --etc-waf-dir")
        for forbidden in ("/proc", "/sys", "/dev"):
            if etc_waf_abs == forbidden or etc_waf_abs.startswith(forbidden + os.sep):
                fail(f"refusing unsafe --etc-waf-dir: {etc_waf_abs}")
        try:
            etc_waf_st = os.lstat(etc_waf_abs)
        except OSError as exc:
            fail(f"--etc-waf-dir is not readable: {etc_waf_abs}: {exc}")
        if stat.S_ISLNK(etc_waf_st.st_mode):
            fail(f"--etc-waf-dir must not be a symlink: {etc_waf_abs}")
        if not stat.S_ISDIR(etc_waf_st.st_mode):
            fail(f"--etc-waf-dir is not a directory: {etc_waf_abs}")
        if not os.access(etc_waf_abs, os.R_OK | os.X_OK):
            fail(f"--etc-waf-dir is not readable: {etc_waf_abs}")

    if os.path.lexists(backup_abs):
        if os.path.islink(backup_abs):
            fail(f"--backup-dir must not be a symlink: {backup_abs}")
        if not os.path.isdir(backup_abs):
            fail(f"--backup-dir exists and is not a directory: {backup_abs}")
        if os.listdir(backup_abs):
            fail(f"--backup-dir exists and is not empty: {backup_abs}")

    backup_real = os.path.realpath(backup_abs)
    if artifacts_abs:
        artifacts_real = os.path.realpath(artifacts_abs)
        if os.path.commonpath([artifacts_real, backup_real]) == artifacts_real:
            fail("--backup-dir must not be inside --artifacts-dir")
    if etc_waf_abs:
        etc_waf_real = os.path.realpath(etc_waf_abs)
        try:
            overlap = os.path.commonpath([backup_real, etc_waf_real])
        except ValueError:
            overlap = ""
        if overlap in (backup_real, etc_waf_real):
            fail("--backup-dir and --etc-waf-dir must not overlap")

    parent = os.path.dirname(backup_abs)
    try:
        os.makedirs(parent, mode=0o750, exist_ok=True)
    except OSError as exc:
        fail(f"could not create backup parent directory {parent}: {exc}")
    if not os.path.isdir(parent):
        fail(f"backup parent is not a directory: {parent}")

    try:
        staging = tempfile.mkdtemp(prefix=".waf-backup.", dir=parent)
        os.chmod(staging, 0o700)
    except OSError as exc:
        fail(f"could not create backup staging directory under {parent}: {exc}")
    return backup_abs, staging


def write_backup(
    staging,
    config_path,
    control_db,
    events_db,
    artifacts_dir,
    etc_waf_dir,
    fail,
    log,
):
    entries = []

    config_abs = os.path.abspath(config_path)
    config_sha, config_size, config_mode = copy_regular(
        config_abs, os.path.join(staging, "config", "waf.yaml")
    )
    entries.append(
        {
            "kind": "config",
            "name": "waf.yaml",
            "source": config_abs,
            "backup_path": "config/waf.yaml",
            "dest_path": "etc/waf/waf.yaml",
            "sha256": config_sha,
            "size": config_size,
            "mode": f"{config_mode:04o}",
        }
    )

    os.makedirs(os.path.join(staging, "databases"), mode=0o750, exist_ok=True)

    control_abs = os.path.abspath(control_db)
    control_meta = backup_sqlite(
        control_abs,
        os.path.join(staging, "databases", "control.db"),
        "control",
        fail,
        log,
    )
    entries.append(
        {
            "kind": "sqlite",
            "name": "control",
            "source": control_abs,
            "backup_path": "databases/control.db",
            "dest_path": "var/lib/waf/control.db",
            "sha256": control_meta["sha256"],
            "size": control_meta["size"],
            "mode": control_meta["mode"],
            "tables": control_meta["tables"],
            "user_version": control_meta["user_version"],
        }
    )

    if events_db:
        events_abs = os.path.abspath(events_db)
        events_meta = backup_sqlite(
            events_abs,
            os.path.join(staging, "databases", "events.db"),
            "events",
            fail,
            log,
        )
        entries.append(
            {
                "kind": "sqlite",
                "name": "events",
                "source": events_abs,
                "backup_path": "databases/events.db",
                "dest_path": "var/lib/waf/events.db",
                "sha256": events_meta["sha256"],
                "size": events_meta["size"],
                "mode": events_meta["mode"],
                "tables": events_meta["tables"],
                "user_version": events_meta["user_version"],
            }
        )

    artifact_count = 0
    if artifacts_dir:
        artifacts_abs = os.path.abspath(artifacts_dir)
        for root, dirs, files in os.walk(
            artifacts_abs, topdown=True, followlinks=False
        ):
            dirs.sort()
            files.sort()
            for dirname in list(dirs):
                full = os.path.join(root, dirname)
                if os.path.islink(full):
                    fail(f"artifacts directory contains a symlink: {full}")
                if not os.path.isdir(full):
                    fail(f"artifacts directory contains a non-directory entry: {full}")
            for filename in files:
                full = os.path.join(root, filename)
                if "\n" in filename or "\r" in filename or "\x00" in filename:
                    fail(
                        "artifact filename contains an unsupported control character: "
                        f"{full!r}"
                    )
                st = os.lstat(full)
                if stat.S_ISLNK(st.st_mode):
                    fail(f"artifacts directory contains a symlink: {full}")
                if not stat.S_ISREG(st.st_mode):
                    fail(f"artifacts directory contains a non-regular file: {full}")
                rel = os.path.relpath(full, artifacts_abs).replace(os.sep, "/")
                parts = rel.split("/")
                if not rel or rel.startswith("/") or any(
                    part in ("", ".", "..") for part in parts
                ):
                    fail(f"unsafe artifact path: {rel!r}")
                dst = os.path.join(staging, "artifacts", *parts)
                sha, size, mode = copy_regular(full, dst)
                entries.append(
                    {
                        "kind": "artifact",
                        "name": f"artifacts/{rel}",
                        "source": os.path.join(artifacts_abs, *parts),
                        "backup_path": f"artifacts/{rel}",
                        "dest_path": f"var/lib/waf/artifacts/{rel}",
                        "sha256": sha,
                        "size": size,
                        "mode": f"{mode:04o}",
                    }
                )
                artifact_count += 1

    etc_waf_count = 0
    if etc_waf_dir:
        etc_waf_abs = os.path.abspath(etc_waf_dir)
        try:
            etc_waf_st = os.lstat(etc_waf_abs)
        except OSError as exc:
            fail(f"--etc-waf-dir is not readable: {etc_waf_abs}: {exc}")
        if stat.S_ISLNK(etc_waf_st.st_mode):
            fail(f"--etc-waf-dir must not be a symlink: {etc_waf_abs}")
        if not stat.S_ISDIR(etc_waf_st.st_mode):
            fail(f"--etc-waf-dir is not a directory: {etc_waf_abs}")
        for full, rel in collect_etc_waf_files(etc_waf_abs, fail):
            parts = rel.split("/")
            dst = os.path.join(staging, "etc-waf", *parts)
            sha, size, mode = copy_regular(full, dst)
            entries.append(
                {
                    "kind": "etc_waf",
                    "name": rel,
                    "source": full,
                    "backup_path": f"etc-waf/{rel}",
                    "dest_path": f"etc/waf/{rel}",
                    "sha256": sha,
                    "size": size,
                    "mode": f"{mode:04o}",
                }
            )
            etc_waf_count += 1

    manifest = {
        "format": "waf-backup",
        "version": 1,
        "created_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "generator": "waf-backup.sh",
        "entries": entries,
    }
    validate_manifest_entries(entries, fail)
    manifest_path = os.path.join(staging, "manifest.json")
    with open(manifest_path, "x", encoding="utf-8") as manifest_fh:
        json.dump(manifest, manifest_fh, indent=2, sort_keys=True)
        manifest_fh.write("\n")
        manifest_fh.flush()
        os.fsync(manifest_fh.fileno())
    os.chmod(manifest_path, 0o600)

    for entry in entries:
        full = os.path.join(staging, *entry["backup_path"].split("/"))
        sha, size = hash_file(full)
        if sha != entry["sha256"] or size != entry["size"]:
            fail(f"post-write verification failed for {entry['backup_path']}")
        if entry["kind"] == "sqlite":
            verify_sqlite_file(full, entry, fail, entry["backup_path"])

    sqlite_count = len(entries) - artifact_count - etc_waf_count - 1
    log(
        f"wrote {len(entries)} manifest entries "
        f"(config=1, sqlite={sqlite_count}, artifacts={artifact_count}, "
        f"etc_waf={etc_waf_count})"
    )


def install_staging(staging, backup_dir, fail):
    if os.path.lexists(backup_dir):
        if (
            os.path.islink(backup_dir)
            or not os.path.isdir(backup_dir)
            or os.listdir(backup_dir)
        ):
            fail(f"--backup-dir changed during backup: {backup_dir}")
        os.rmdir(backup_dir)
    os.rename(staging, backup_dir)


def run_backup(
    backup_dir,
    config_file,
    control_db,
    events_db="",
    artifacts_dir="",
    etc_waf_dir="",
):
    fail, log = make_fail_log("waf-backup")
    staging = ""
    try:
        backup_abs, staging = prepare_backup(
            backup_dir,
            config_file,
            control_db,
            events_db,
            artifacts_dir,
            etc_waf_dir,
            fail,
        )
        write_backup(
            staging,
            config_file,
            control_db,
            events_db,
            artifacts_dir,
            etc_waf_dir,
            fail,
            log,
        )
        install_staging(staging, backup_abs, fail)
        staging = ""
        print(f"waf-backup: created backup at {backup_abs}")
        return backup_abs
    finally:
        if staging and os.path.isdir(staging):
            shutil.rmtree(staging, ignore_errors=True)


def main(argv=None):
    args = sys.argv[1:] if argv is None else list(argv)
    if len(args) != 6:
        print(
            "waf-backup: error: expected 6 arguments",
            file=sys.stderr,
        )
        return 1
    run_backup(*args)
    return 0


if __name__ == "__main__":
    sys.exit(main())
