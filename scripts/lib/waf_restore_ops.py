#!/usr/bin/env python3
"""Restore implementation used by scripts/waf-restore.sh."""

import hashlib
import json
import os
import shutil
import stat
import sys
import tempfile

from waf_backup_common import (
    hash_file,
    make_fail_log,
    validate_manifest_entries,
    verify_sqlite_file,
)


def validate_inputs(backup_arg, target_arg, fail):
    for label, value in (("--backup-dir", backup_arg), ("--target", target_arg)):
        if "\n" in value or "\r" in value or "\x00" in value:
            fail(f"{label} contains an unsupported control character")


def load_manifest(backup_root, fail):
    manifest_path = os.path.join(backup_root, "manifest.json")
    try:
        manifest_stat = os.lstat(manifest_path)
    except OSError as exc:
        fail(f"manifest.json is missing or unreadable in {backup_root}: {exc}")
    if stat.S_ISLNK(manifest_stat.st_mode):
        fail(f"manifest.json must not be a symlink: {manifest_path}")
    if not stat.S_ISREG(manifest_stat.st_mode):
        fail(f"manifest.json is not a regular file: {manifest_path}")
    try:
        with open(manifest_path, "rb") as manifest_fh:
            raw_manifest = manifest_fh.read((16 << 20) + 1)
    except OSError as exc:
        fail(f"could not read manifest.json: {exc}")
    if len(raw_manifest) > 16 << 20:
        fail("manifest.json exceeds 16 MiB")
    try:
        manifest = json.loads(raw_manifest.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        fail(f"manifest.json is not valid JSON: {exc}")

    if not isinstance(manifest, dict):
        fail("manifest.json must contain a JSON object")
    if manifest.get("format") != "waf-backup":
        fail("manifest.json has an unsupported format")
    if manifest.get("version") != 1:
        fail(f"manifest.json version {manifest.get('version')!r} is not supported")
    return manifest


def reject_path_prefix_conflicts(paths, label, fail):
    for path in sorted(paths):
        parts = path.split("/")
        for prefix_len in range(1, len(parts)):
            prefix = "/".join(parts[:prefix_len])
            if prefix in paths:
                fail(
                    f"manifest {label} paths conflict: "
                    f"{prefix!r} and {path!r}"
                )


def validate_manifest(manifest, fail):
    entries = manifest.get("entries")
    validated = validate_manifest_entries(entries, fail)
    reject_path_prefix_conflicts(validated["backup_paths"], "backup", fail)
    reject_path_prefix_conflicts(validated["dest_paths"], "destination", fail)
    if validated["config_count"] != 1:
        fail("manifest must contain exactly one config entry")
    if "control" not in validated["sqlite_names"]:
        fail("manifest must contain the control SQLite database")
    return entries


def safe_backup_file(root, rel, fail):
    parts = rel.split("/")
    cur = root
    root_real = os.path.realpath(root)
    for index, part in enumerate(parts):
        cur = os.path.join(cur, part)
        try:
            st = os.lstat(cur)
        except FileNotFoundError:
            fail(f"backup file is missing: {rel}")
        except OSError as exc:
            fail(f"could not inspect backup path {rel}: {exc}")
        if stat.S_ISLNK(st.st_mode):
            fail(f"backup path must not contain symlinks: {rel}")
        if index < len(parts) - 1:
            if not stat.S_ISDIR(st.st_mode):
                fail(f"backup path component is not a directory: {rel}")
        elif not stat.S_ISREG(st.st_mode):
            fail(f"backup entry is not a regular file: {rel}")
    real = os.path.realpath(cur)
    try:
        inside = os.path.commonpath([root_real, real]) == root_real
    except ValueError:
        inside = False
    if not inside:
        fail(f"backup path escapes the backup directory: {rel}")
    return cur


def verify_backup_entries(entries, backup_root, fail):
    # Verify every backup file and SQLite database before touching the target.
    for entry in entries:
        backup_file = safe_backup_file(backup_root, entry["backup_path"], fail)
        st = os.lstat(backup_file)
        if st.st_size != entry["size"]:
            fail(
                f"size mismatch for {entry['backup_path']}: "
                f"got {st.st_size}, manifest {entry['size']}"
            )
        sha, size = hash_file(backup_file)
        if size != entry["size"] or sha != entry["sha256"]:
            fail(
                f"SHA-256 mismatch for {entry['backup_path']}: "
                f"got {sha}, manifest {entry['sha256']}"
            )
        if entry["kind"] == "sqlite":
            verify_sqlite_file(backup_file, entry, fail, entry["backup_path"])


def resolve_target(target_arg, backup_root, allow_overwrite, fail):
    target_abs = os.path.abspath(target_arg)
    target_real = os.path.realpath(target_abs)
    if target_abs == os.path.sep and not allow_overwrite:
        fail("refusing to restore directly into / without --allow-overwrite")
    for forbidden in ("/proc", "/sys", "/dev"):
        if target_real == forbidden or target_real.startswith(forbidden + os.sep):
            fail(f"refusing unsafe restore target: {target_real}")

    backup_real = os.path.realpath(backup_root)
    try:
        target_inside_backup = (
            target_real == backup_real
            or os.path.commonpath([backup_real, target_real]) == backup_real
        )
    except ValueError:
        target_inside_backup = False
    if target_inside_backup:
        fail("restore target must not be inside the backup directory")

    target_exists = os.path.lexists(target_abs)
    if target_exists:
        target_stat = os.lstat(target_abs)
        if stat.S_ISLNK(target_stat.st_mode):
            fail(f"restore target must not be a symlink: {target_abs}")
        if not stat.S_ISDIR(target_stat.st_mode):
            fail(f"restore target exists and is not a directory: {target_abs}")
    return target_real, target_exists


def check_dest_conflicts(root, entry, allow_overwrite, fail):
    parts = entry["dest_path"].split("/")
    cur = root
    for index, part in enumerate(parts):
        cur = os.path.join(cur, part)
        try:
            st = os.lstat(cur)
        except FileNotFoundError:
            return
        except OSError as exc:
            fail(f"could not inspect restore destination {cur}: {exc}")
        if stat.S_ISLNK(st.st_mode):
            fail(f"refusing symlink in restore target path: {cur}")
        if index < len(parts) - 1:
            if not stat.S_ISDIR(st.st_mode):
                fail(f"restore destination parent is not a directory: {cur}")
            continue
        if stat.S_ISDIR(st.st_mode):
            fail(f"restore destination is a directory: {cur}")
        if not stat.S_ISREG(st.st_mode):
            fail(f"restore destination is not a regular file: {cur}")
        if not allow_overwrite:
            if entry["kind"] == "sqlite":
                fail(
                    f"refusing to overwrite existing SQLite database {cur}; "
                    "stop services and pass --allow-overwrite"
                )
            fail(f"refusing to overwrite existing file {cur}; pass --allow-overwrite")


def copy_to_temp(backup_file, dest_dir, mode):
    fd, tmp_path = tempfile.mkstemp(prefix=".waf-restore.", dir=dest_dir)
    digest = hashlib.sha256()
    size = 0
    try:
        with os.fdopen(fd, "wb") as out_fh:
            with open(backup_file, "rb") as in_fh:
                while True:
                    chunk = in_fh.read(1 << 20)
                    if not chunk:
                        break
                    out_fh.write(chunk)
                    digest.update(chunk)
                    size += len(chunk)
            out_fh.flush()
            os.fsync(out_fh.fileno())
        os.chmod(tmp_path, mode)
    except BaseException:
        try:
            os.unlink(tmp_path)
        except OSError:
            pass
        raise
    return tmp_path, digest.hexdigest(), size


def verify_staged_file(tmp_path, entry, fail):
    sha, size = hash_file(tmp_path)
    if sha != entry["sha256"] or size != entry["size"]:
        fail(f"staged copy verification failed for {entry['backup_path']}")
    if entry["kind"] == "sqlite":
        verify_sqlite_file(tmp_path, entry, fail)


def fsync_dir(path):
    try:
        fd = os.open(path, os.O_RDONLY)
    except OSError:
        return
    try:
        os.fsync(fd)
    except OSError:
        pass
    finally:
        os.close(fd)


def report_restored(root, entries, fail, log):
    for entry in entries:
        dest = os.path.join(root, *entry["dest_path"].split("/"))
        if not os.path.lexists(dest):
            fail(f"restored file is missing: {dest}")
        if entry["kind"] == "sqlite":
            counts = verify_sqlite_file(dest, entry, fail)
            total_rows = sum(counts.values())
            if counts:
                details = ", ".join(
                    f"{name}={count}" for name, count in sorted(counts.items())
                )
                log(
                    f"{entry['dest_path']}: integrity_check=ok "
                    f"tables={len(counts)} rows={total_rows} ({details})"
                )
            else:
                log(f"{entry['dest_path']}: integrity_check=ok tables=0 rows=0")
        else:
            st = os.lstat(dest)
            if not stat.S_ISREG(st.st_mode):
                fail(f"restored path is not a regular file: {dest}")
            actual_mode = stat.S_IMODE(st.st_mode)
            if actual_mode != int(entry["mode"], 8):
                fail(
                    f"restored mode mismatch for {entry['dest_path']}: "
                    f"got {actual_mode:04o}, manifest {entry['mode']}"
                )
            log(f"{entry['dest_path']}: restored size={st.st_size}")
    log(f"restored {len(entries)} entries into {root}")


def restore_new_target(target_real, entries, backup_root, fail):
    parent = os.path.dirname(target_real)
    try:
        os.makedirs(parent, mode=0o750, exist_ok=True)
    except OSError as exc:
        fail(f"could not create restore target parent {parent}: {exc}")
    if not os.path.isdir(parent):
        fail(f"restore target parent is not a directory: {parent}")
    try:
        staging_root = tempfile.mkdtemp(prefix=".waf-restore.", dir=parent)
        os.chmod(staging_root, 0o750)
    except OSError as exc:
        fail(f"could not create restore staging directory in {parent}: {exc}")
    try:
        for entry in entries:
            backup_file = safe_backup_file(backup_root, entry["backup_path"], fail)
            dest = os.path.join(staging_root, *entry["dest_path"].split("/"))
            dest_dir = os.path.dirname(dest)
            os.makedirs(dest_dir, mode=0o750, exist_ok=True)
            tmp_path, _, _ = copy_to_temp(
                backup_file, dest_dir, int(entry["mode"], 8)
            )
            try:
                verify_staged_file(tmp_path, entry, fail)
                os.replace(tmp_path, dest)
            except BaseException:
                try:
                    os.unlink(tmp_path)
                except OSError:
                    pass
                raise
        os.rename(staging_root, target_real)
        staging_root = ""
    except BaseException:
        if staging_root and os.path.isdir(staging_root):
            shutil.rmtree(staging_root, ignore_errors=True)
        raise


def ensure_dirs_under(root, rel_dir, created_dirs, fail):
    cur = root
    for part in rel_dir.split("/"):
        if not part:
            continue
        cur = os.path.join(cur, part)
        try:
            st = os.lstat(cur)
        except FileNotFoundError:
            os.mkdir(cur, 0o750)
            os.chmod(cur, 0o750)
            created_dirs.append(cur)
            continue
        if stat.S_ISLNK(st.st_mode):
            fail(f"refusing symlink in restore target path: {cur}")
        if not stat.S_ISDIR(st.st_mode):
            fail(f"restore destination parent is not a directory: {cur}")


def restore_existing_target(
    target_real, entries, backup_root, allow_overwrite, fail
):
    created_dirs = []
    pending = []
    try:
        for entry in entries:
            check_dest_conflicts(target_real, entry, allow_overwrite, fail)
            dest = os.path.join(target_real, *entry["dest_path"].split("/"))
            dest_dir = os.path.dirname(dest)
            ensure_dirs_under(
                target_real, os.path.dirname(entry["dest_path"]), created_dirs, fail
            )
            backup_file = safe_backup_file(backup_root, entry["backup_path"], fail)
            tmp_path, _, _ = copy_to_temp(
                backup_file, dest_dir, int(entry["mode"], 8)
            )
            try:
                verify_staged_file(tmp_path, entry, fail)
            except BaseException:
                try:
                    os.unlink(tmp_path)
                except OSError:
                    pass
                raise
            pending.append((tmp_path, dest))

        touched_dirs = set()
        for tmp_path, dest in pending:
            os.replace(tmp_path, dest)
            touched_dirs.add(os.path.dirname(dest))
        pending = []
        for directory in touched_dirs:
            fsync_dir(directory)
    except BaseException:
        for tmp_path, _ in pending:
            try:
                os.unlink(tmp_path)
            except OSError:
                pass
        for directory in reversed(created_dirs):
            try:
                os.rmdir(directory)
            except OSError:
                pass
        raise


def run_restore(backup_dir, target_dir, allow_overwrite=False):
    fail, log = make_fail_log("waf-restore")
    validate_inputs(backup_dir, target_dir, fail)

    backup_root = os.path.abspath(backup_dir)
    if not os.path.isdir(backup_root):
        fail(f"--backup-dir is not a directory: {backup_root}")
    if os.path.islink(backup_root):
        fail(f"--backup-dir must not be a symlink: {backup_root}")

    manifest = load_manifest(backup_root, fail)
    entries = validate_manifest(manifest, fail)
    verify_backup_entries(entries, backup_root, fail)
    target_real, target_exists = resolve_target(
        target_dir, backup_root, allow_overwrite, fail
    )
    for entry in entries:
        check_dest_conflicts(target_real, entry, allow_overwrite, fail)

    if target_exists:
        restore_existing_target(
            target_real, entries, backup_root, allow_overwrite, fail
        )
    else:
        restore_new_target(target_real, entries, backup_root, fail)

    report_restored(target_real, entries, fail, log)
    return target_real


def main(argv=None):
    args = sys.argv[1:] if argv is None else list(argv)
    if len(args) != 3:
        print("waf-restore: error: expected 3 arguments", file=sys.stderr)
        return 1
    backup_arg, target_arg, allow_overwrite_arg = args
    run_restore(backup_arg, target_arg, allow_overwrite_arg == "1")
    return 0


if __name__ == "__main__":
    sys.exit(main())
