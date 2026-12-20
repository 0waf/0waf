"""Shared PASS/SKIP/FAIL reporting and redaction helpers."""

from __future__ import annotations

import sys
from pathlib import Path


class ScenarioSkip(Exception):
    """Raised when a scenario's prerequisites are unavailable."""


class ScenarioFailure(Exception):
    """Raised when a scenario assertion or runtime step fails."""


class Reporter:
    def __init__(self, name: str) -> None:
        self.name = name
        self.passes = 0
        self.skips: list[str] = []
        self.failures: list[str] = []

    def info(self, message: str) -> None:
        print(f"INFO: [{self.name}] {message}", flush=True)

    def pass_(self, message: str) -> None:
        self.passes += 1
        print(f"PASS: {message}", flush=True)

    def skip(self, message: str) -> None:
        self.skips.append(message)
        print(f"SKIP: {message}", flush=True)

    def fail(self, message: str) -> None:
        self.failures.append(message)
        print(f"FAIL: {message}", file=sys.stderr, flush=True)
        raise ScenarioFailure(message)

    def require(self, condition: bool, message: str) -> None:
        if not condition:
            self.fail(message)

    def require_eq(self, actual: object, expected: object, message: str) -> None:
        if actual != expected:
            self.fail(f"{message}: got {actual!r}, want {expected!r}")

    def dump_file(
        self,
        label: str,
        path: Path | str,
        lines: int = 80,
        secret: str | None = None,
    ) -> None:
        file_path = Path(path)
        if not file_path.is_file():
            return
        text = file_path.read_text(encoding="utf-8", errors="replace")
        if secret:
            text = text.replace(secret, "[redacted]")
        selected = text.splitlines()[-lines:]
        print(f"--- {label} ({file_path}) ---", file=sys.stderr)
        if selected:
            print("\n".join(selected), file=sys.stderr)


def redact(text: str, secret: str | None) -> str:
    if secret:
        return text.replace(secret, "[redacted]")
    return text
