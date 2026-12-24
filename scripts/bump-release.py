#!/usr/bin/env python3
"""Bump the 0waf product version across source, web package, docs and README.

Usage:
  python3 scripts/bump-release.py --version 0.1.9 [--notes "..."] [--dry-run]
  python3 scripts/bump-release.py --patch [--allow-stale]
  python3 scripts/bump-release.py --check

--check verifies that the current version is consistent across buildinfo,
web/package.json and documentation; --check-stale OLD reports any residual
vOLD references left after a bump. Neither edits files. --notes replaces the
current release description paragraph in README.md; otherwise only its
leading version token is updated.
"""

from __future__ import annotations

import argparse
import json
import re
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
VERSION_FILE = ROOT / "internal/buildinfo/buildinfo.go"
PACKAGE_FILE = ROOT / "web/package.json"
README_FILE = ROOT / "README.md"
DOC_FILES = [
    "docs/README.md",
    "docs/01-product-scope.md",
    "docs/06-deployment-and-operations.md",
    "docs/07-delivery-and-verification.md",
    "docs/09-current-state-and-contracts.md",
    "deploy/README.md",
    "docker/DOCKERHUB.md",
]
VERSION_RE = re.compile(r"^(\d+)\.(\d+)\.(\d+)$")


def current_version() -> str:
    text = VERSION_FILE.read_text(encoding="utf-8")
    match = re.search(r'"(\d+\.\d+\.\d+)-phase0"', text)
    if not match:
        raise SystemExit(f"cannot read current version from {VERSION_FILE}")
    return match.group(1)


def next_patch(version: str) -> str:
    match = VERSION_RE.match(version)
    if not match:
        raise SystemExit(f"cannot auto-bump non-semver version: {version}")
    return f"{match.group(1)}.{match.group(2)}.{int(match.group(3)) + 1}"


def tracked_text_files() -> list[Path]:
    result = subprocess.run(
        ["git", "ls-files", "-z"],
        cwd=str(ROOT),
        capture_output=True,
        check=True,
    )
    paths: list[Path] = []
    for raw in result.stdout.split(b"\0"):
        if not raw:
            continue
        path = ROOT / raw.decode("utf-8", "surrogateescape")
        if not path.is_file() or path.stat().st_size > 2 * 1024 * 1024:
            continue
        try:
            path.read_text(encoding="utf-8")
        except (UnicodeDecodeError, OSError):
            continue
        paths.append(path)
    return paths


def find_stale_refs(version: str) -> list[str]:
    needle = f"v{version}"
    hits: list[str] = []
    for path in tracked_text_files():
        for number, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
            if needle in line:
                rel = path.relative_to(ROOT)
                hits.append(f"{rel}:{number}: {line.strip()[:140]}")
    return hits


def apply_changes(old: str, new: str, notes: str, dry_run: bool) -> None:
    changes: dict[Path, str] = {}

    def stage(path: Path, text: str) -> None:
        if path.exists() and path.read_text(encoding="utf-8") != text:
            changes[path] = text

    buildinfo = VERSION_FILE.read_text(encoding="utf-8")
    updated = buildinfo.replace(f'"{old}-phase0"', f'"{new}-phase0"')
    if updated == buildinfo:
        raise SystemExit(f"buildinfo version {old} not found in {VERSION_FILE}")
    stage(VERSION_FILE, updated)

    original_pkg = PACKAGE_FILE.read_text(encoding="utf-8")
    pkg = json.loads(original_pkg)
    if pkg.get("version") != old:
        raise SystemExit(f"web/package.json version {pkg.get('version')} != {old}")
    replacement = re.sub(
        r'("version":\s*)"' + re.escape(old) + r'"',
        r'\g<1>"' + new + '"',
        original_pkg,
        count=1,
    )
    stage(PACKAGE_FILE, replacement)

    for rel in DOC_FILES:
        path = ROOT / rel
        if not path.is_file():
            continue
        stage(path, path.read_text(encoding="utf-8").replace(f"v{old}", f"v{new}"))

    readme = README_FILE.read_text(encoding="utf-8")
    readme = readme.replace(f"当前文档对应 **v{old}**", f"当前文档对应 **v{new}**")
    readme = readme.replace(f"0waf/0waf:v{old}", f"0waf/0waf:v{new}")
    if notes:
        pattern = re.compile(r"^`v" + re.escape(old) + r"`.*$", re.M)
        if not pattern.search(readme):
            raise SystemExit(f"release description line for v{old} not found in {README_FILE}")
        readme = pattern.sub(f"`v{new}` {notes}", readme, count=1)
    else:
        readme = re.sub(
            r"^`v" + re.escape(old) + r"`",
            f"`v{new}`",
            readme,
            count=1,
            flags=re.M,
        )
    stage(README_FILE, readme)

    for path, text in changes.items():
        print(f"{'DRY-RUN ' if dry_run else 'UPDATE  '}{path.relative_to(ROOT)}")
        if not dry_run:
            path.write_text(text, encoding="utf-8")


def check_consistency(version: str) -> list[str]:
    issues: list[str] = []
    pkg = json.loads(PACKAGE_FILE.read_text(encoding="utf-8"))
    if pkg.get("version") != version:
        issues.append(f"web/package.json version {pkg.get('version')} != {version}")
    readme = README_FILE.read_text(encoding="utf-8")
    if f"当前文档对应 **v{version}**" not in readme:
        issues.append(f"README.md does not declare v{version}")
    if f"0waf/0waf:v{version}" not in readme:
        issues.append(f"README.md has no 0waf/0waf:v{version} image reference")
    docs_readme = (ROOT / "docs/README.md").read_text(encoding="utf-8")
    if f"v{version}" not in docs_readme:
        issues.append(f"docs/README.md does not mention v{version}")
    dockerhub = (ROOT / "docker/DOCKERHUB.md").read_text(encoding="utf-8")
    if f"0waf/0waf:v{version}" not in dockerhub:
        issues.append(f"docker/DOCKERHUB.md has no 0waf/0waf:v{version} reference")
    return issues


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Bump 0waf version across source, web and docs.")
    group = parser.add_mutually_exclusive_group()
    group.add_argument("--version", help="new semver version, e.g. 0.1.9")
    group.add_argument("--patch", action="store_true", help="increment patch version automatically")
    group.add_argument("--check", action="store_true", help="verify current version consistency")
    group.add_argument("--check-stale", metavar="OLD", help="report residual vOLD references")
    parser.add_argument("--notes", default="", help="replace the README release description line")
    parser.add_argument("--dry-run", action="store_true")
    parser.add_argument("--allow-stale", action="store_true", help="do not fail on residual v<old> references")
    args = parser.parse_args(argv)

    old = current_version()
    if args.check:
        issues = check_consistency(old)
        print(f"current version: {old}")
        if issues:
            for issue in issues:
                print(f"  - {issue}", file=sys.stderr)
            return 1
        print("version consistency ok")
        return 0
    if args.check_stale:
        stale = find_stale_refs(args.check_stale)
        print(f"residual v{args.check_stale} references: {len(stale)}")
        for hit in stale:
            print(f"  {hit}")
        return 1 if stale else 0

    if not args.version and not args.patch:
        parser.error("one of --version, --patch, --check, or --check-stale is required")
    new = args.version or next_patch(old)
    if not VERSION_RE.match(new):
        parser.error(f"invalid version: {new}")
    if new == old:
        parser.error(f"version already {old}")

    apply_changes(old, new, args.notes, args.dry_run)
    if args.dry_run:
        print(f"dry-run: {old} -> {new}")
        return 0
    stale = find_stale_refs(old)
    if stale:
        print(f"warning: residual v{old} references ({len(stale)}):", file=sys.stderr)
        for hit in stale:
            print(f"  {hit}", file=sys.stderr)
        if not args.allow_stale:
            return 1
    print(f"bumped version: {old} -> {new}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
