#!/usr/bin/env python3
"""Verify pinned Python Playwright and a launchable Chromium browser."""

from __future__ import annotations

import importlib.metadata
import os
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from tests.e2e import webui_browser  # noqa: E402


def _expected_playwright_version(requirements: Path) -> str | None:
    for raw_line in requirements.read_text(encoding="utf-8").splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        name, separator, version = line.partition("==")
        if separator and name.strip().lower() == "playwright":
            return version.strip()
    return None


def main() -> int:
    requirements = ROOT / "tests" / "webui" / "requirements.txt"
    if not requirements.is_file():
        print(f"FAIL: missing {requirements}", file=sys.stderr)
        return 1
    expected = _expected_playwright_version(requirements)
    if not expected:
        print(
            f"FAIL: {requirements} does not pin playwright==VERSION",
            file=sys.stderr,
        )
        return 1
    try:
        installed = importlib.metadata.version("playwright")
    except importlib.metadata.PackageNotFoundError:
        print(
            "FAIL: Python playwright is not installed; install with "
            "'python3 -m pip install -r tests/webui/requirements.txt'",
            file=sys.stderr,
        )
        return 1
    if installed != expected:
        print(
            f"FAIL: installed playwright {installed} does not match pinned "
            f"{expected} in {requirements}",
            file=sys.stderr,
        )
        return 1
    print(f"PASS: Python Playwright {installed} matches tests/webui/requirements.txt")

    try:
        description = webui_browser.detect_browser(
            os.environ.get("CHROME_BIN", "").strip()
        )
    except (webui_browser.BrowserUnavailable, webui_browser.BrowserLaunchError) as exc:
        print(f"FAIL: {exc}", file=sys.stderr)
        return 1
    print(f"PASS: Chromium browser launch detected ({description})")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
