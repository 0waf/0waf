#!/usr/bin/env bash
set -euo pipefail
umask 027

repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
tmp=""
writer_pid=""

pass() {
    printf 'PASS: %s\n' "$*"
}

fail() {
    printf 'FAIL: %s\n' "$*" >&2
    exit 1
}

cleanup() {
    set +e
    if [ -n "${writer_pid:-}" ] && kill -0 "$writer_pid" 2>/dev/null; then
        kill "$writer_pid" 2>/dev/null
        wait "$writer_pid" 2>/dev/null
    fi
    if [ -n "${tmp:-}" ] && [ -d "$tmp" ]; then
        rm -rf -- "$tmp"
    fi
}

trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

tmp="$(mktemp -d "${TMPDIR:-/tmp}/waf-backup-restore-test.XXXXXX")" \
    || fail "could not create temporary test directory"
script_tmp="$tmp/cli-tmp"
mkdir -p "$script_tmp"
export TMPDIR="$script_tmp"

mkdir -p "$tmp/source/artifacts/nested"
mkdir -p "$tmp/source/artifacts/pages"
cp "$repo_root/deploy/waf.yaml.example" "$tmp/source/waf.yaml"
chmod 0640 "$tmp/source/waf.yaml"
printf 'pack-v2-fixture\n' > "$tmp/source/artifacts/sha256-fixture.pack"
chmod 0640 "$tmp/source/artifacts/sha256-fixture.pack"
printf 'server { listen 8080; }\n' > "$tmp/source/artifacts/nested/site.conf"
chmod 0600 "$tmp/source/artifacts/nested/site.conf"
printf '<h1>blocked</h1>\n' > "$tmp/source/artifacts/pages/sha256-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa.html"
chmod 0640 "$tmp/source/artifacts/pages/sha256-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa.html"

ready="$tmp/writer.ready"
stop="$tmp/writer.stop"
python3 - "$tmp/source/control.db" "$tmp/source/events.db" "$ready" "$stop" \
    >"$tmp/writer.out" 2>"$tmp/writer.err" <<'PY' &
import os
import sqlite3
import sys
import time

control_db, events_db, ready_path, stop_path = sys.argv[1:5]

control = sqlite3.connect(control_db)
control.execute("PRAGMA journal_mode=WAL").fetchone()
control.execute("PRAGMA wal_autocheckpoint=0")
control.executescript(
    """
    CREATE TABLE sites (id TEXT PRIMARY KEY, name TEXT NOT NULL);
    CREATE TABLE policy_revisions (
        site_id TEXT NOT NULL,
        revision INTEGER NOT NULL
    );
    INSERT INTO sites (id, name) VALUES
        ('site_a', 'Alpha'),
        ('site_b', 'Beta');
    INSERT INTO policy_revisions (site_id, revision) VALUES
        ('site_a', 1),
        ('site_a', 2),
        ('site_b', 1);
    """
)
control.commit()
# Keep this committed row in the WAL (no auto-checkpoint, connection stays open).
control.execute(
    "INSERT INTO sites (id, name) VALUES ('wal_site', 'Committed In WAL')"
)
control.commit()

events = sqlite3.connect(events_db)
events.execute("PRAGMA journal_mode=WAL").fetchone()
events.execute("PRAGMA wal_autocheckpoint=0")
events.executescript(
    """
    CREATE TABLE events (event_id TEXT PRIMARY KEY, site_id TEXT NOT NULL);
    INSERT INTO events (event_id, site_id) VALUES
        ('evt_1', 'site_a'),
        ('evt_2', 'site_a');
    """
)
events.commit()
events.execute(
    "INSERT INTO events (event_id, site_id) VALUES ('evt_wal', 'site_b')"
)
events.commit()

for db_path in (control_db, events_db):
    wal_path = db_path + "-wal"
    if not os.path.exists(wal_path) or os.path.getsize(wal_path) == 0:
        raise SystemExit(f"WAL file missing or empty for {db_path}")

with open(ready_path, "w", encoding="utf-8") as ready_fh:
    ready_fh.write("ready\n")
    ready_fh.flush()
    os.fsync(ready_fh.fileno())

while not os.path.exists(stop_path):
    time.sleep(0.05)

events.close()
control.close()
PY
writer_pid=$!

i=0
while [ ! -f "$ready" ]; do
    if ! kill -0 "$writer_pid" 2>/dev/null; then
        cat "$tmp/writer.err" >&2
        fail "WAL writer exited before becoming ready"
    fi
    i=$((i + 1))
    if [ "$i" -ge 200 ]; then
        cat "$tmp/writer.err" >&2
        fail "timed out waiting for WAL writer"
    fi
    sleep 0.05
done
pass "created WAL-mode control.db and events.db with uncheckpointed commits"

bash "$repo_root/scripts/waf-backup.sh" --help >"$tmp/backup-help.out"
grep -q -- '--backup-dir' "$tmp/backup-help.out" \
    || fail "waf-backup.sh --help does not document --backup-dir"
grep -q -- '--etc-waf-dir' "$tmp/backup-help.out" \
    || fail "waf-backup.sh --help does not document --etc-waf-dir"
bash "$repo_root/scripts/waf-restore.sh" --help >"$tmp/restore-help.out"
grep -q -- '--allow-overwrite' "$tmp/restore-help.out" \
    || fail "waf-restore.sh --help does not document --allow-overwrite"
grep -q -- 'etc/waf/packs' "$tmp/restore-help.out" \
    || fail "waf-restore.sh --help does not document /etc/waf restore paths"
pass "backup and restore --help output is available"

backup_dir="$tmp/backup"
if ! bash "$repo_root/scripts/waf-backup.sh" \
    --backup-dir "$backup_dir" \
    --config "$tmp/source/waf.yaml" \
    --control-db "$tmp/source/control.db" \
    --events-db "$tmp/source/events.db" \
    --artifacts-dir "$tmp/source/artifacts" \
    >"$tmp/backup.out" 2>"$tmp/backup.err"; then
    cat "$tmp/backup.err" >&2
    fail "waf-backup.sh failed"
fi

touch "$stop"
if ! wait "$writer_pid"; then
    cat "$tmp/writer.err" >&2
    fail "WAL writer failed"
fi
writer_pid=""
pass "backed up WAL-mode databases, config, and artifacts while the writer was open"

python3 - "$backup_dir" "$tmp/source/waf.yaml" "$tmp/source/artifacts" <<'PY'
import hashlib
import json
import os
import sqlite3
import stat
import sys

backup_dir, config_path, artifacts_dir = sys.argv[1:4]

if stat.S_IMODE(os.stat(backup_dir).st_mode) != 0o700:
    raise SystemExit("backup directory mode is not 0700")

with open(os.path.join(backup_dir, "manifest.json"), encoding="utf-8") as fh:
    manifest = json.load(fh)
assert manifest["format"] == "waf-backup", manifest
assert manifest["version"] == 1, manifest
entries = manifest["entries"]
assert len(entries) == 6, [entry["backup_path"] for entry in entries]

by_backup = {entry["backup_path"]: entry for entry in entries}
assert set(by_backup) == {
    "config/waf.yaml",
    "databases/control.db",
    "databases/events.db",
    "artifacts/sha256-fixture.pack",
    "artifacts/nested/site.conf",
    "artifacts/pages/sha256-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa.html",
}, sorted(by_backup)

for entry in entries:
    path = os.path.join(backup_dir, *entry["backup_path"].split("/"))
    with open(path, "rb") as fh:
        data = fh.read()
    assert len(data) == entry["size"], entry["backup_path"]
    assert hashlib.sha256(data).hexdigest() == entry["sha256"], entry["backup_path"]

assert by_backup["config/waf.yaml"]["dest_path"] == "etc/waf/waf.yaml"
assert by_backup["databases/control.db"]["dest_path"] == "var/lib/waf/control.db"
assert by_backup["databases/events.db"]["dest_path"] == "var/lib/waf/events.db"
assert (
    by_backup["artifacts/nested/site.conf"]["dest_path"]
    == "var/lib/waf/artifacts/nested/site.conf"
)

for rel, query, expected in (
    (
        "databases/control.db",
        "SELECT COUNT(*) FROM sites WHERE id = 'wal_site'",
        1,
    ),
    (
        "databases/events.db",
        "SELECT COUNT(*) FROM events WHERE event_id = 'evt_wal'",
        1,
    ),
):
    path = os.path.join(backup_dir, *rel.split("/"))
    for suffix in ("-wal", "-shm", "-journal"):
        assert not os.path.exists(path + suffix), path + suffix
    conn = sqlite3.connect(f"file:{path}?mode=ro", uri=True)
    try:
        integrity = conn.execute("PRAGMA integrity_check").fetchall()
        assert integrity == [("ok",)], integrity
        journal_mode = conn.execute("PRAGMA journal_mode").fetchone()[0]
        assert journal_mode.lower() == "delete", journal_mode
        assert conn.execute(query).fetchone()[0] == expected
    finally:
        conn.close()

assert by_backup["databases/control.db"]["tables"] == {
    "policy_revisions": 3,
    "sites": 3,
}, by_backup["databases/control.db"]["tables"]
assert by_backup["databases/events.db"]["tables"] == {
    "events": 3,
}, by_backup["databases/events.db"]["tables"]

with open(config_path, "rb") as fh:
    assert fh.read() == open(
        os.path.join(backup_dir, "config", "waf.yaml"), "rb"
    ).read()
with open(os.path.join(artifacts_dir, "nested", "site.conf"), "rb") as fh:
    assert fh.read() == open(
        os.path.join(backup_dir, "artifacts", "nested", "site.conf"), "rb"
    ).read()
PY
pass "manifest SHA-256 values, sizes, modes, counts, and WAL data are verified"

cp -a "$backup_dir" "$tmp/corrupt-backup"
python3 - "$tmp/corrupt-backup/config/waf.yaml" <<'PY'
import sys

path = sys.argv[1]
with open(path, "r+b") as fh:
    first = fh.read(1)
    fh.seek(0)
    fh.write(bytes([first[0] ^ 0x01]))
PY
if bash "$repo_root/scripts/waf-restore.sh" \
    --backup-dir "$tmp/corrupt-backup" \
    --target "$tmp/restore-corrupt" \
    >"$tmp/corrupt.out" 2>"$tmp/corrupt.err"; then
    fail "restore accepted a backup with a corrupted file"
fi
if ! grep -Eqi 'sha-256|hash|mismatch' "$tmp/corrupt.err"; then
    cat "$tmp/corrupt.err" >&2
    fail "corrupted backup restore did not report a hash/size mismatch"
fi
if [ -e "$tmp/restore-corrupt" ]; then
    fail "restore wrote to the target before verifying backup hashes"
fi
pass "restore rejects a corrupted backup before writing to the target"

cp -a "$backup_dir" "$tmp/escape-backup"
python3 - "$tmp/escape-backup/manifest.json" <<'PY'
import json
import sys

path = sys.argv[1]
with open(path, encoding="utf-8") as fh:
    manifest = json.load(fh)
for entry in manifest["entries"]:
    if entry["kind"] == "config":
        entry["dest_path"] = "../../outside-waf"
with open(path, "w", encoding="utf-8") as fh:
    json.dump(manifest, fh, indent=2, sort_keys=True)
    fh.write("\n")
PY
if bash "$repo_root/scripts/waf-restore.sh" \
    --backup-dir "$tmp/escape-backup" \
    --target "$tmp/restore-escape" \
    >"$tmp/escape.out" 2>"$tmp/escape.err"; then
    fail "restore accepted a manifest with an escaping destination path"
fi
if [ -e "$tmp/restore-escape" ] || [ -e "$tmp/outside-waf" ]; then
    fail "restore created files for an escaping manifest path"
fi
pass "restore refuses path escapes from a modified manifest"

cp -a "$backup_dir" "$tmp/symlink-backup"
rm "$tmp/symlink-backup/config/waf.yaml"
ln -s /etc/hostname "$tmp/symlink-backup/config/waf.yaml"
if bash "$repo_root/scripts/waf-restore.sh" \
    --backup-dir "$tmp/symlink-backup" \
    --target "$tmp/restore-symlink-backup" \
    >"$tmp/symlink.out" 2>"$tmp/symlink.err"; then
    fail "restore accepted a symlink inside the backup"
fi
if [ -e "$tmp/restore-symlink-backup" ]; then
    fail "restore wrote a target for a backup containing a symlink"
fi
pass "restore refuses symlinks inside the backup"

cp -a "$backup_dir" "$tmp/bad-db-backup"
python3 - "$tmp/bad-db-backup" <<'PY'
import hashlib
import json
import os
import sys

backup_dir = sys.argv[1]
manifest_path = os.path.join(backup_dir, "manifest.json")
with open(manifest_path, encoding="utf-8") as fh:
    manifest = json.load(fh)
target_entry = None
for entry in manifest["entries"]:
    if entry["backup_path"] == "databases/control.db":
        target_entry = entry
        break
assert target_entry is not None
db_path = os.path.join(backup_dir, "databases", "control.db")
with open(db_path, "r+b") as fh:
    data = bytearray(fh.read())
    data[0] ^= 0xFF
    fh.seek(0)
    fh.write(data)
    fh.truncate()
target_entry["size"] = len(data)
target_entry["sha256"] = hashlib.sha256(data).hexdigest()
with open(manifest_path, "w", encoding="utf-8") as fh:
    json.dump(manifest, fh, indent=2, sort_keys=True)
    fh.write("\n")
PY
if bash "$repo_root/scripts/waf-restore.sh" \
    --backup-dir "$tmp/bad-db-backup" \
    --target "$tmp/restore-bad-db" \
    >"$tmp/bad-db.out" 2>"$tmp/bad-db.err"; then
    fail "restore accepted a SQLite backup that fails integrity verification"
fi
if [ -e "$tmp/restore-bad-db" ]; then
    fail "restore wrote a target for a corrupt SQLite backup"
fi
pass "restore validates SQLite integrity and refuses a corrupt database before writing"

target="$tmp/restore-target"
if ! bash "$repo_root/scripts/waf-restore.sh" \
    --backup-dir "$backup_dir" \
    --target "$target" \
    >"$tmp/restore.out" 2>"$tmp/restore.err"; then
    cat "$tmp/restore.err" >&2
    fail "waf-restore.sh failed for a new target"
fi

python3 - "$backup_dir" "$target" "$tmp/restore.out" <<'PY'
import hashlib
import json
import os
import sqlite3
import stat
import sys

backup_dir, target, restore_out = sys.argv[1:4]

with open(os.path.join(backup_dir, "manifest.json"), encoding="utf-8") as fh:
    manifest = json.load(fh)

for entry in manifest["entries"]:
    src = os.path.join(backup_dir, *entry["backup_path"].split("/"))
    dst = os.path.join(target, *entry["dest_path"].split("/"))
    with open(src, "rb") as fh:
        expected = fh.read()
    with open(dst, "rb") as fh:
        actual = fh.read()
    assert actual == expected, entry["dest_path"]
    assert hashlib.sha256(actual).hexdigest() == entry["sha256"]
    assert stat.S_IMODE(os.stat(dst).st_mode) == int(entry["mode"], 8), (
        entry["dest_path"],
        oct(stat.S_IMODE(os.stat(dst).st_mode)),
        entry["mode"],
    )


def read_count(db_path, query):
    conn = sqlite3.connect(f"file:{db_path}?mode=ro", uri=True)
    try:
        assert conn.execute("PRAGMA integrity_check").fetchall() == [("ok",)]
        return conn.execute(query).fetchone()[0]
    finally:
        conn.close()


control_db = os.path.join(target, "var", "lib", "waf", "control.db")
events_db = os.path.join(target, "var", "lib", "waf", "events.db")
for path in (control_db, events_db):
    for suffix in ("-wal", "-shm", "-journal"):
        assert not os.path.exists(path + suffix), path + suffix

assert read_count(control_db, "SELECT COUNT(*) FROM sites") == 3
assert (
    read_count(control_db, "SELECT COUNT(*) FROM sites WHERE id = 'wal_site'") == 1
)
assert read_count(control_db, "SELECT COUNT(*) FROM policy_revisions") == 3
assert read_count(events_db, "SELECT COUNT(*) FROM events") == 3
assert (
    read_count(events_db, "SELECT COUNT(*) FROM events WHERE event_id = 'evt_wal'")
    == 1
)

with open(restore_out, encoding="utf-8") as fh:
    output = fh.read()
assert "integrity_check=ok" in output, output
assert "tables=2 rows=6" in output, output
assert "tables=1 rows=3" in output, output
for subdir in ("packs", "certs", "geoip", "nginx"):
    assert not os.path.lexists(
        os.path.join(target, "etc", "waf", subdir)
    ), f"legacy backup unexpectedly restored {subdir}"
PY
pass "restored backup into a new target and verified data, integrity, modes, and counts"
pass "backward-compatible restore of a backup created without --etc-waf-dir"

control_before="$(sha256sum "$target/var/lib/waf/control.db" | awk '{print $1}')"
if bash "$repo_root/scripts/waf-restore.sh" \
    --backup-dir "$backup_dir" \
    --target "$target" \
    >"$tmp/overwrite.out" 2>"$tmp/overwrite.err"; then
    fail "restore overwrote an existing live-layout SQLite database without --allow-overwrite"
fi
if ! grep -q -- '--allow-overwrite' "$tmp/overwrite.err"; then
    cat "$tmp/overwrite.err" >&2
    fail "overwrite refusal did not mention --allow-overwrite"
fi
control_after="$(sha256sum "$target/var/lib/waf/control.db" | awk '{print $1}')"
if [ "$control_before" != "$control_after" ]; then
    fail "refused restore modified an existing SQLite database"
fi
pass "restore refuses to overwrite existing live-layout databases without --allow-overwrite"

if ! bash "$repo_root/scripts/waf-restore.sh" \
    --backup-dir "$backup_dir" \
    --target "$target" \
    --allow-overwrite \
    >"$tmp/overwrite-ok.out" 2>"$tmp/overwrite-ok.err"; then
    cat "$tmp/overwrite-ok.err" >&2
    fail "restore with --allow-overwrite failed"
fi
pass "restore overwrites an existing target only with --allow-overwrite"

mkdir -p "$tmp/symlink-target/var/lib" "$tmp/outside-target"
ln -s "$tmp/outside-target" "$tmp/symlink-target/var/lib/waf"
if bash "$repo_root/scripts/waf-restore.sh" \
    --backup-dir "$backup_dir" \
    --target "$tmp/symlink-target" \
    --allow-overwrite \
    >"$tmp/target-symlink.out" 2>"$tmp/target-symlink.err"; then
    fail "restore followed a symlink in the target path"
fi
if [ -e "$tmp/outside-target/control.db" ]; then
    fail "restore wrote through a target symlink"
fi
pass "restore refuses symlinks in the target path"

# /etc/waf install directory coverage: packs, certs, geoip, and nginx
# active.conf/history/sites only. nginx/staging and root-level /etc/waf files such as
# wafd.env are intentionally excluded.
etc_waf_source="$tmp/source/etc-waf"
mkdir -p \
    "$etc_waf_source/packs/nested" \
    "$etc_waf_source/certs/site_a" \
    "$etc_waf_source/geoip" \
    "$etc_waf_source/nginx/history" \
    "$etc_waf_source/nginx/sites" \
    "$etc_waf_source/nginx/staging" \
    "$etc_waf_source/templates"
chmod 0750 \
    "$etc_waf_source" \
    "$etc_waf_source/packs" \
    "$etc_waf_source/packs/nested" \
    "$etc_waf_source/certs" \
    "$etc_waf_source/certs/site_a" \
    "$etc_waf_source/geoip" \
    "$etc_waf_source/nginx" \
    "$etc_waf_source/nginx/history" \
    "$etc_waf_source/nginx/sites" \
    "$etc_waf_source/nginx/staging" \
    "$etc_waf_source/templates"
printf 'pack-default-fixture\n' > "$etc_waf_source/packs/default.pack"
chmod 0640 "$etc_waf_source/packs/default.pack"
printf 'pack-nested-fixture\n' > "$etc_waf_source/packs/nested/extra.pack"
chmod 0640 "$etc_waf_source/packs/nested/extra.pack"
printf 'certificate-chain-fixture\n' > "$etc_waf_source/certs/site_a/fullchain.pem"
chmod 0640 "$etc_waf_source/certs/site_a/fullchain.pem"
printf 'private-key-fixture\n' > "$etc_waf_source/certs/site_a/key.pem"
chmod 0600 "$etc_waf_source/certs/site_a/key.pem"
printf 'geoip-fixture\n' > "$etc_waf_source/geoip/ip-country.mmdb"
chmod 0640 "$etc_waf_source/geoip/ip-country.mmdb"
printf 'server { listen 8443 ssl; }\n' > "$etc_waf_source/nginx/active.conf"
chmod 0640 "$etc_waf_source/nginx/active.conf"
printf 'history-config-fixture\n' > "$etc_waf_source/nginx/history/deadbeef.conf"
chmod 0640 "$etc_waf_source/nginx/history/deadbeef.conf"
printf 'server { listen 8080; server_name demo.example; }\n' \
    > "$etc_waf_source/nginx/sites/site_demo.conf"
chmod 0640 "$etc_waf_source/nginx/sites/site_demo.conf"
printf 'staging-must-be-skipped\n' > "$etc_waf_source/nginx/staging/ephemeral.conf"
chmod 0640 "$etc_waf_source/nginx/staging/ephemeral.conf"
printf 'WAFD_ADMIN_PASSWORD=fixture-not-a-secret\n' > "$etc_waf_source/wafd.env"
chmod 0600 "$etc_waf_source/wafd.env"
printf 'template-must-not-be-backed-up\n' > "$etc_waf_source/templates/site.tpl"
chmod 0640 "$etc_waf_source/templates/site.tpl"

etc_backup="$tmp/etc-backup"
if ! bash "$repo_root/scripts/waf-backup.sh" \
    --backup-dir "$etc_backup" \
    --config "$tmp/source/waf.yaml" \
    --control-db "$tmp/source/control.db" \
    --etc-waf-dir "$etc_waf_source" \
    >"$tmp/etc-backup.out" 2>"$tmp/etc-backup.err"; then
    cat "$tmp/etc-backup.err" >&2
    fail "waf-backup.sh failed with --etc-waf-dir"
fi

python3 - "$etc_backup" "$etc_waf_source" <<'PY'
import hashlib
import json
import os
import stat
import sys

backup_dir, source_root = sys.argv[1:3]
expected_modes = {
    "packs/default.pack": 0o640,
    "packs/nested/extra.pack": 0o640,
    "certs/site_a/fullchain.pem": 0o640,
    "certs/site_a/key.pem": 0o600,
    "geoip/ip-country.mmdb": 0o640,
    "nginx/active.conf": 0o640,
    "nginx/history/deadbeef.conf": 0o640,
    "nginx/sites/site_demo.conf": 0o640,
}
expected_dirs = (
    "packs",
    "packs/nested",
    "certs",
    "certs/site_a",
    "geoip",
    "nginx",
    "nginx/history",
    "nginx/sites",
)

with open(os.path.join(backup_dir, "manifest.json"), encoding="utf-8") as fh:
    manifest = json.load(fh)
entries = manifest["entries"]
etc_entries = [entry for entry in entries if entry["kind"] == "etc_waf"]
assert len(etc_entries) == len(expected_modes), [
    entry["backup_path"] for entry in etc_entries
]
by_name = {entry["name"]: entry for entry in etc_entries}
assert set(by_name) == set(expected_modes), sorted(by_name)

for rel, want_mode in expected_modes.items():
    entry = by_name[rel]
    assert entry["source"] == os.path.join(source_root, *rel.split("/")), entry
    assert entry["backup_path"] == f"etc-waf/{rel}", entry
    assert entry["dest_path"] == f"etc/waf/{rel}", entry
    assert entry["mode"] == f"{want_mode:04o}", (rel, entry["mode"])
    path = os.path.join(backup_dir, *entry["backup_path"].split("/"))
    with open(path, "rb") as fh:
        data = fh.read()
    assert len(data) == entry["size"], entry["backup_path"]
    assert hashlib.sha256(data).hexdigest() == entry["sha256"], entry["backup_path"]
    assert stat.S_IMODE(os.stat(path).st_mode) == want_mode, rel

for rel in expected_dirs:
    path = os.path.join(backup_dir, "etc-waf", *rel.split("/"))
    st = os.lstat(path)
    assert stat.S_ISDIR(st.st_mode), path
    assert stat.S_IMODE(st.st_mode) == 0o750, (rel, oct(stat.S_IMODE(st.st_mode)))

for entry in entries:
    assert "nginx/staging" not in entry["backup_path"], entry["backup_path"]
    assert "nginx/staging" not in entry["dest_path"], entry["dest_path"]
    assert entry["dest_path"] != "etc/waf/wafd.env", entry["dest_path"]
    assert not entry["dest_path"].startswith("etc/waf/templates/"), entry["dest_path"]
PY
pass "backed up packs, certs, geoip, and nginx active.conf/history/sites while excluding staging"

etc_target="$tmp/etc-restore-target"
if ! bash "$repo_root/scripts/waf-restore.sh" \
    --backup-dir "$etc_backup" \
    --target "$etc_target" \
    >"$tmp/etc-restore.out" 2>"$tmp/etc-restore.err"; then
    cat "$tmp/etc-restore.err" >&2
    fail "waf-restore.sh failed for an /etc/waf backup"
fi

python3 - "$etc_target" "$etc_waf_source" "$tmp/etc-restore.out" <<'PY'
import os
import stat
import sys

target, source_root, restore_out = sys.argv[1:4]
expected_modes = {
    "packs/default.pack": 0o640,
    "packs/nested/extra.pack": 0o640,
    "certs/site_a/fullchain.pem": 0o640,
    "certs/site_a/key.pem": 0o600,
    "geoip/ip-country.mmdb": 0o640,
    "nginx/active.conf": 0o640,
    "nginx/history/deadbeef.conf": 0o640,
    "nginx/sites/site_demo.conf": 0o640,
}
expected_dirs = (
    "etc",
    "etc/waf",
    "etc/waf/packs",
    "etc/waf/packs/nested",
    "etc/waf/certs",
    "etc/waf/certs/site_a",
    "etc/waf/geoip",
    "etc/waf/nginx",
    "etc/waf/nginx/history",
    "etc/waf/nginx/sites",
)

for rel, want_mode in expected_modes.items():
    src = os.path.join(source_root, *rel.split("/"))
    dst = os.path.join(target, "etc", "waf", *rel.split("/"))
    assert not os.path.islink(dst), dst
    with open(src, "rb") as src_fh, open(dst, "rb") as dst_fh:
        assert src_fh.read() == dst_fh.read(), dst
    assert stat.S_IMODE(os.stat(dst).st_mode) == want_mode, (
        rel,
        oct(stat.S_IMODE(os.stat(dst).st_mode)),
        oct(want_mode),
    )

for rel in expected_dirs:
    path = os.path.join(target, *rel.split("/"))
    st = os.lstat(path)
    assert stat.S_ISDIR(st.st_mode), path
    assert stat.S_IMODE(st.st_mode) == 0o750, (rel, oct(stat.S_IMODE(st.st_mode)))

for absent in (
    os.path.join(target, "etc", "waf", "nginx", "staging"),
    os.path.join(target, "etc", "waf", "wafd.env"),
    os.path.join(target, "etc", "waf", "templates"),
):
    assert not os.path.lexists(absent), absent

with open(restore_out, encoding="utf-8") as fh:
    output = fh.read()
assert "private-key-fixture" not in output, output
assert "etc/waf/certs/site_a/key.pem: restored size=" in output, output
PY
pass "restored /etc/waf backup into a new target with correct paths and content"
pass "preserved 0600 private key, 0640 pack/config, and 0750 directory modes"

cp -a "$etc_backup" "$tmp/etc-corrupt-backup"
python3 - "$tmp/etc-corrupt-backup/etc-waf/certs/site_a/key.pem" <<'PY'
import sys

path = sys.argv[1]
with open(path, "r+b") as fh:
    first = fh.read(1)
    fh.seek(0)
    fh.write(bytes([first[0] ^ 0x01]))
PY
if bash "$repo_root/scripts/waf-restore.sh" \
    --backup-dir "$tmp/etc-corrupt-backup" \
    --target "$tmp/etc-corrupt-target" \
    >"$tmp/etc-corrupt.out" 2>"$tmp/etc-corrupt.err"; then
    fail "restore accepted a corrupted /etc/waf key"
fi
if ! grep -Eqi 'sha-256|hash|mismatch' "$tmp/etc-corrupt.err"; then
    cat "$tmp/etc-corrupt.err" >&2
    fail "corrupted /etc/waf restore did not report a hash mismatch"
fi
if [ -e "$tmp/etc-corrupt-target" ]; then
    fail "restore wrote a target before verifying /etc/waf hashes"
fi
pass "restore rejects corrupted /etc/waf entries by SHA-256 before writing"

cp -a "$etc_waf_source" "$tmp/etc-waf-symlink-source"
ln -s /etc/hostname "$tmp/etc-waf-symlink-source/packs/escape.pack"
if bash "$repo_root/scripts/waf-backup.sh" \
    --backup-dir "$tmp/etc-symlink-backup" \
    --config "$tmp/source/waf.yaml" \
    --control-db "$tmp/source/control.db" \
    --etc-waf-dir "$tmp/etc-waf-symlink-source" \
    >"$tmp/etc-symlink-source.out" 2>"$tmp/etc-symlink-source.err"; then
    fail "backup accepted a symlink under /etc/waf/packs"
fi
if ! grep -qi 'symlink' "$tmp/etc-symlink-source.err"; then
    cat "$tmp/etc-symlink-source.err" >&2
    fail "backup symlink refusal did not mention symlink"
fi
if [ -e "$tmp/etc-symlink-backup" ]; then
    fail "backup created an output directory for a symlinked /etc/waf source"
fi
pass "backup refuses symlinks in /etc/waf install subdirectories"

cp -a "$etc_backup" "$tmp/etc-restore-symlink-backup"
rm "$tmp/etc-restore-symlink-backup/etc-waf/geoip/ip-country.mmdb"
ln -s /etc/hostname "$tmp/etc-restore-symlink-backup/etc-waf/geoip/ip-country.mmdb"
if bash "$repo_root/scripts/waf-restore.sh" \
    --backup-dir "$tmp/etc-restore-symlink-backup" \
    --target "$tmp/etc-restore-symlink-target" \
    >"$tmp/etc-restore-symlink.out" 2>"$tmp/etc-restore-symlink.err"; then
    fail "restore accepted a symlink in an /etc/waf entry"
fi
if ! grep -qi 'symlink' "$tmp/etc-restore-symlink.err"; then
    cat "$tmp/etc-restore-symlink.err" >&2
    fail "restore symlink refusal did not mention symlink"
fi
if [ -e "$tmp/etc-restore-symlink-target" ]; then
    fail "restore wrote a target for an /etc/waf backup containing a symlink"
fi
pass "restore refuses symlinks inside /etc/waf backup entries"

cp -a "$etc_backup" "$tmp/etc-escape-backup"
python3 - "$tmp/etc-escape-backup/manifest.json" <<'PY'
import json
import sys

path = sys.argv[1]
with open(path, encoding="utf-8") as fh:
    manifest = json.load(fh)
for entry in manifest["entries"]:
    if entry["kind"] == "etc_waf":
        entry["dest_path"] = "etc/waf/packs/../../../outside-etc-waf"
        break
with open(path, "w", encoding="utf-8") as fh:
    json.dump(manifest, fh, indent=2, sort_keys=True)
    fh.write("\n")
PY
if bash "$repo_root/scripts/waf-restore.sh" \
    --backup-dir "$tmp/etc-escape-backup" \
    --target "$tmp/etc-escape-target" \
    >"$tmp/etc-escape.out" 2>"$tmp/etc-escape.err"; then
    fail "restore accepted a path-escape in an /etc/waf manifest entry"
fi
if [ -e "$tmp/etc-escape-target" ] || [ -e "$tmp/outside-etc-waf" ]; then
    fail "restore created files for an escaping /etc/waf manifest entry"
fi
pass "restore refuses path escapes in /etc/waf entries"

cp -a "$etc_backup" "$tmp/etc-forbidden-backup"
python3 - "$tmp/etc-forbidden-backup/manifest.json" <<'PY'
import json
import sys

path = sys.argv[1]
with open(path, encoding="utf-8") as fh:
    manifest = json.load(fh)
for entry in manifest["entries"]:
    if entry["kind"] == "etc_waf":
        entry["name"] = "wafd.env"
        entry["backup_path"] = "etc-waf/wafd.env"
        entry["dest_path"] = "etc/waf/wafd.env"
        break
with open(path, "w", encoding="utf-8") as fh:
    json.dump(manifest, fh, indent=2, sort_keys=True)
    fh.write("\n")
PY
if bash "$repo_root/scripts/waf-restore.sh" \
    --backup-dir "$tmp/etc-forbidden-backup" \
    --target "$tmp/etc-forbidden-target" \
    >"$tmp/etc-forbidden.out" 2>"$tmp/etc-forbidden.err"; then
    fail "restore accepted an /etc/waf entry outside the allowed subdirectories"
fi
if [ -e "$tmp/etc-forbidden-target" ]; then
    fail "restore wrote a target for a forbidden /etc/waf destination"
fi
pass "restore refuses /etc/waf entries outside packs, certs, geoip, and nginx"

mkdir -p "$tmp/etc-overwrite-target/etc/waf/packs"
printf 'existing-pack\n' > "$tmp/etc-overwrite-target/etc/waf/packs/default.pack"
chmod 0640 "$tmp/etc-overwrite-target/etc/waf/packs/default.pack"
if bash "$repo_root/scripts/waf-restore.sh" \
    --backup-dir "$etc_backup" \
    --target "$tmp/etc-overwrite-target" \
    >"$tmp/etc-overwrite.out" 2>"$tmp/etc-overwrite.err"; then
    fail "restore overwrote an existing /etc/waf file without --allow-overwrite"
fi
if ! grep -q -- '--allow-overwrite' "$tmp/etc-overwrite.err"; then
    cat "$tmp/etc-overwrite.err" >&2
    fail "/etc/waf overwrite refusal did not mention --allow-overwrite"
fi
if [ "$(cat "$tmp/etc-overwrite-target/etc/waf/packs/default.pack")" != "existing-pack" ]; then
    fail "refused /etc/waf overwrite modified the existing file"
fi
if [ -e "$tmp/etc-overwrite-target/etc/waf/waf.yaml" ] \
    || [ -e "$tmp/etc-overwrite-target/var/lib/waf/control.db" ]; then
    fail "refused /etc/waf overwrite wrote other files before conflict checks"
fi
pass "restore refuses to overwrite existing /etc/waf files without --allow-overwrite"

if ! bash "$repo_root/scripts/waf-restore.sh" \
    --backup-dir "$etc_backup" \
    --target "$tmp/etc-overwrite-target" \
    --allow-overwrite \
    >"$tmp/etc-overwrite-ok.out" 2>"$tmp/etc-overwrite-ok.err"; then
    cat "$tmp/etc-overwrite-ok.err" >&2
    fail "restore with --allow-overwrite failed for /etc/waf files"
fi
if ! cmp -s "$etc_waf_source/packs/default.pack" \
    "$tmp/etc-overwrite-target/etc/waf/packs/default.pack"; then
    fail "restore with --allow-overwrite did not replace the /etc/waf pack"
fi
pass "restore replaces existing /etc/waf files only with --allow-overwrite"

mkdir -p "$tmp/etc-target-symlink/etc/waf" "$tmp/etc-outside-target"
ln -s "$tmp/etc-outside-target" "$tmp/etc-target-symlink/etc/waf/packs"
if bash "$repo_root/scripts/waf-restore.sh" \
    --backup-dir "$etc_backup" \
    --target "$tmp/etc-target-symlink" \
    --allow-overwrite \
    >"$tmp/etc-target-symlink.out" 2>"$tmp/etc-target-symlink.err"; then
    fail "restore followed a symlink under target /etc/waf"
fi
if ! grep -qi 'symlink' "$tmp/etc-target-symlink.err"; then
    cat "$tmp/etc-target-symlink.err" >&2
    fail "target /etc/waf symlink refusal did not mention symlink"
fi
if [ -e "$tmp/etc-outside-target/default.pack" ] \
    || [ -e "$tmp/etc-target-symlink/etc/waf/waf.yaml" ]; then
    fail "restore wrote through a target /etc/waf symlink"
fi
pass "restore refuses symlink targets under /etc/waf"

leftovers="$(find "$tmp" -name '.waf-*' -print -quit)"
if [ -n "$leftovers" ]; then
    fail "temporary staging directory was not cleaned: $leftovers"
fi
if find "$script_tmp" -mindepth 1 -print -quit | grep -q .; then
    find "$script_tmp" -mindepth 1 -print >&2
    fail "temporary command directory was not cleaned"
fi
pass "temporary staging and command directories are cleaned after success and failure"

printf 'ALL PASS: backup/restore verification completed\n'
