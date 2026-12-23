#!/usr/bin/env python3
"""0waf public-repository acceptance runner.

Supports --quick (skip slow race/fuzz/E2E checks) and --only to run a focused
gate (go, web, webui, boundary) before the full release acceptance suite.
"""

from __future__ import annotations

import argparse
import os
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]

E2E_SCRIPTS = [
    "scripts/e2e-phase0.py",
    "scripts/e2e-events.py",
    "scripts/e2e-overview.py",
    "scripts/e2e-ban.py",
    "scripts/e2e-block-page.py",
    "scripts/e2e-render-deploy.py",
    "scripts/e2e-real-deploy.py",
    "scripts/e2e-site-options.py",
    "scripts/e2e-reload-failure.py",
    "scripts/e2e-geoip.py",
    "scripts/e2e-web-ui.py",
    "scripts/e2e-docker.py",
    "scripts/e2e-disk-full.py",
    "scripts/e2e-syslog.py",
]


ONLY_GROUPS = {
    "webui": {"web", "webui", "boundary"},
    "web": {"web", "boundary"},
    "go": {"go", "boundary"},
    "boundary": {"boundary"},
}


class Acceptance:
    def __init__(self, *, quick: bool, tmp: Path, only: str = "") -> None:
        self.quick = quick
        self.tmp = tmp
        self.only = only
        self.passed: list[str] = []
        self.failed: list[str] = []
        self.skipped: list[str] = []

    def allows(self, group: str) -> bool:
        return not self.only or group in ONLY_GROUPS[self.only]

    def skip_unless(self, group: str, name: str) -> bool:
        if self.allows(group):
            return True
        self.skip(f"{name} (skipped by --only {self.only})")
        return False

    def section(self, title: str) -> None:
        print(f"\n==> {title}", flush=True)

    def pass_(self, name: str) -> None:
        self.passed.append(name)
        print(f"PASS: {name}", flush=True)

    def fail(self, name: str) -> None:
        self.failed.append(name)
        print(f"FAIL: {name}", file=sys.stderr, flush=True)

    def skip(self, name: str) -> None:
        self.skipped.append(name)
        print(f"SKIP: {name}", flush=True)

    def run(
        self,
        name: str,
        args: list[str],
        *,
        cwd: Path | None = None,
        env: dict[str, str] | None = None,
        group: str = "",
    ) -> bool:
        if group and not self.skip_unless(group, name):
            return False
        self.section(name)
        result = subprocess.run(
            args,
            cwd=str(cwd or ROOT),
            env=env,
            check=False,
        )
        if result.returncode == 0:
            self.pass_(name)
            return True
        self.fail(name)
        return False

    def run_web(self, label: str, args: list[str], *, group: str = "web") -> bool:
        name = f"Web: {label}"
        if not self.skip_unless(group, name):
            return False
        self.section(name)
        result = subprocess.run(
            ["pnpm", *args],
            cwd=str(ROOT / "web"),
            check=False,
        )
        if result.returncode == 0:
            self.pass_(name)
            return True
        self.fail(name)
        return False

    def run_script(
        self,
        name: str,
        script: str,
        *,
        args: list[str] | None = None,
        env: dict[str, str] | None = None,
        group: str = "go",
    ) -> None:
        if not self.skip_unless(group, name):
            return
        path = ROOT / script
        if not path.is_file():
            self.fail(f"{name} (missing)")
            return
        log_path = self.tmp / f"{path.name}.log"
        self.section(name)
        pass_count = 0
        skip_count = 0
        with log_path.open("w", encoding="utf-8") as log:
            proc = subprocess.Popen(
                [sys.executable, str(path), *(args or [])],
                cwd=str(ROOT),
                env={**os.environ, **(env or {})},
                stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT,
                text=True,
                bufsize=1,
            )
            assert proc.stdout is not None
            for line in proc.stdout:
                print(line, end="", flush=True)
                log.write(line)
                if line.startswith("PASS: "):
                    pass_count += 1
                elif line.startswith("SKIP: "):
                    skip_count += 1
            returncode = proc.wait()
        if returncode != 0:
            self.fail(name)
            return
        if skip_count:
            for line in log_path.read_text(encoding="utf-8").splitlines():
                if line.startswith("SKIP: "):
                    self.skip(f"{name}: {line.removeprefix('SKIP: ')}")
        if pass_count > 0:
            self.pass_(f"{name} (non-skipped checks)")
        elif skip_count == 0:
            self.pass_(name)

    def run_e2e(self, script: str) -> None:
        name = f"E2E: {script}"
        group = "webui" if script == "scripts/e2e-web-ui.py" else "e2e"
        if not self.skip_unless(group, name):
            return
        if self.quick:
            self.skip(f"{name} (skipped by --quick)")
            return
        self.run_script(name, script, group=group)


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="scripts/acceptance.py",
        description=(
            "Run the 0waf public-repository acceptance suite. Quick mode runs "
            "Go tests/vet/build, Python E2E harness unit tests, rules checks "
            "when present, backup/ops checks, public-boundary checks, and Web "
            "pnpm build/test/typecheck. Full mode also runs Go race tests, Go "
            "fuzz smoke, and container/browser E2E scripts. Checks whose "
            "prerequisites (Docker, pnpm, or real libwaf tools) are unavailable "
            "report explicit SKIPs instead of claiming success."
        ),
    )
    parser.add_argument(
        "--quick",
        action="store_true",
        help=(
            "Run core Go, Python harness, rules, backup/ops, boundary, and Web "
            "checks; skip race tests, fuzz smoke, and E2E scripts"
        ),
    )
    parser.add_argument(
        "--only",
        choices=sorted(ONLY_GROUPS),
        default="",
        help=(
            "Run a focused gate instead of the full suite: webui = Web + browser E2E; "
            "web = Web; go = Go/harness/backup/ops; boundary = boundary only"
        ),
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    args = _build_parser().parse_args(argv)
    tmp = Path(tempfile.mkdtemp(prefix="waf-acceptance-")).resolve()
    acc = Acceptance(quick=args.quick, tmp=tmp, only=args.only)
    try:
        _run_suite(acc)
    finally:
        shutil.rmtree(tmp, ignore_errors=True)
    print("\n==> Acceptance summary")
    print(f"PASS: {len(acc.passed)}")
    print(f"FAIL: {len(acc.failed)}")
    print(f"SKIP: {len(acc.skipped)}")
    _print_list("PASSED", acc.passed)
    _print_list("SKIPPED (not run)", acc.skipped)
    _print_list("FAILED", acc.failed)
    if acc.failed:
        print("\nAcceptance result: FAIL")
        return 1
    if acc.skipped:
        print("\nAcceptance result: PASS; skipped checks were not run.")
    else:
        print("\nAcceptance result: PASS")
    return 0


def _print_list(title: str, items: list[str]) -> None:
    if not items:
        return
    print(f"\n{title}:")
    for item in items:
        print(f"  - {item}")


def _run_suite(acc: Acceptance) -> None:
    os.chdir(ROOT)
    print("0waf acceptance runner")
    print("Usage: scripts/acceptance.py [--quick] [--only webui|web|go|boundary] [--help]")
    mode = acc.only or ("quick" if acc.quick else "full")
    detail = (
        f"focused gate: {', '.join(sorted(ONLY_GROUPS[acc.only]))}"
        if acc.only
        else (
            "skips Go race, fuzz smoke, and E2E scripts"
            if acc.quick
            else "Go race, fuzz smoke, and E2E scripts run with explicit SKIPs"
        )
    )
    print(f"Mode: {mode} ({detail})")
    print(f"Temporary workspace: {acc.tmp}")

    go_env = {
        **os.environ,
        "GOWORK": "off",
        "GOFLAGS": "-mod=readonly",
    }
    acc.run(
        "Go: go test -count=1 ./...",
        ["go", "test", "-count=1", "./..."],
        env=go_env,
        group="go",
    )
    if acc.quick:
        acc.skip("Go: go test -race -count=1 ./... (skipped by --quick)")
    else:
        acc.run(
            "Go: go test -race -count=1 ./...",
            ["go", "test", "-race", "-count=1", "./..."],
            env=go_env,
            group="go",
        )
    acc.run("Go: go vet ./...", ["go", "vet", "./..."], env=go_env, group="go")
    acc.run("Go: go build ./...", ["go", "build", "./..."], env=go_env, group="go")
    acc.run(
        "Go: CGO_ENABLED=0 go build ./...",
        ["go", "build", "./..."],
        env={**go_env, "CGO_ENABLED": "0"},
        group="go",
    )
    acc.run("Go: go mod verify", ["go", "mod", "verify"], env=go_env, group="go")
    acc.run(
        "Lockfile: scripts/check-libwaf-lock.py",
        [sys.executable, "scripts/check-libwaf-lock.py"],
        group="go",
    )
    acc.run(
        "Release: scripts/bump-release.py --check",
        [sys.executable, "scripts/bump-release.py", "--check"],
        group="go",
    )
    acc.run(
        "Python: E2E harness unit tests",
        [
            sys.executable,
            "-m",
            "unittest",
            "discover",
            "-s",
            "tests/e2e",
            "-p",
            "test_*.py",
        ],
        group="go",
    )

    rules_tools = ROOT / "rules" / "tools"
    if rules_tools.is_dir():
        validate = rules_tools / "validate.py"
        if validate.is_file():
            acc.run("Rules: python3 rules/tools/validate.py", ["python3", str(validate)], group="go")
        else:
            acc.skip("Rules: rules/tools/validate.py (not present)")
        acc.run(
            "Rules: python3 -m unittest discover -s rules/tools",
            [
                sys.executable,
                "-m",
                "unittest",
                "discover",
                "-s",
                "rules/tools",
                "-p",
                "test_*.py",
            ],
            group="go",
        )
    else:
        acc.skip("Rules: rules/tools validation/tests (not present)")

    boundary = ROOT / "scripts" / "check-public-boundary.sh"
    if boundary.is_file():
        acc.run(
            "Public boundary: scripts/check-public-boundary.sh",
            ["bash", str(boundary)],
            group="boundary",
        )
    else:
        acc.fail("Public boundary: scripts/check-public-boundary.sh (missing)")

    fuzz_smoke = ROOT / "scripts" / "fuzz-smoke.sh"
    if not fuzz_smoke.is_file():
        acc.skip("Go fuzz: scripts/fuzz-smoke.sh (not present)")
    elif acc.quick:
        acc.skip("Go fuzz: scripts/fuzz-smoke.sh (skipped by --quick)")
    else:
        acc.run("Go fuzz: scripts/fuzz-smoke.sh", ["bash", str(fuzz_smoke)], group="go")

    if shutil.which("pnpm") is None:
        acc.skip("Web: pnpm unavailable (install/build/test/typecheck skipped)")
    elif not (ROOT / "web" / "package.json").is_file():
        acc.skip("Web: web/package.json (not present)")
    else:
        acc.run_web("pnpm install --frozen-lockfile", ["install", "--frozen-lockfile"])
        acc.run_web("pnpm build", ["build"])
        acc.run_web("pnpm test", ["test"])
        acc.run_web("pnpm typecheck", ["typecheck"])

    backup_test = ROOT / "tests" / "ops" / "backup_restore.sh"
    if backup_test.is_file():
        acc.run(
            "Backups/ops: bash tests/ops/backup_restore.sh",
            ["bash", str(backup_test)],
            group="go",
        )
    else:
        acc.skip("Backups/ops: tests/ops/backup_restore.sh (not present)")

    for script in E2E_SCRIPTS:
        acc.run_e2e(script)

    acc.section("git diff --check")
    diff_check = subprocess.run(
        ["git", "diff", "--check"],
        cwd=str(ROOT),
        check=False,
    )
    if diff_check.returncode == 0:
        acc.pass_("Git: git diff --check")
    else:
        acc.fail("Git: git diff --check")

    acc.section("git status --short --branch")
    status = subprocess.run(
        ["git", "status", "--porcelain=v1", "--untracked-files=normal"],
        cwd=str(ROOT),
        capture_output=True,
        text=True,
        check=False,
    )
    if status.returncode != 0:
        acc.fail("Git: git status --porcelain")
    else:
        tracked = [
            line for line in status.stdout.splitlines() if not line.startswith("?? ")
        ]
        untracked = [
            line for line in status.stdout.splitlines() if line.startswith("?? ")
        ]
        if tracked:
            print("Unexpected tracked changes:")
            print("\n".join(tracked))
            acc.fail("Git: unexpected tracked changes")
        else:
            acc.pass_("Git: no unexpected tracked changes")
        if untracked:
            print("Untracked non-ignored files (reported, not failing):")
            print("\n".join(untracked))


if __name__ == "__main__":
    raise SystemExit(main())
