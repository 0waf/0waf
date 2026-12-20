"""Shared subprocess and polling helpers for Python test suites."""

from __future__ import annotations

import subprocess
import time
from pathlib import Path
from typing import Any, Callable


def run_command(
    args: list[Any],
    *,
    cwd: Path | str | None = None,
    env: dict[str, str] | None = None,
    timeout: float | None = None,
    check: bool = False,
) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [str(arg) for arg in args],
        cwd=str(cwd) if cwd is not None else None,
        env=env,
        text=True,
        capture_output=True,
        timeout=timeout,
        check=check,
    )


def wait_for(
    predicate: Callable[[], Any],
    *,
    timeout: float = 20.0,
    interval: float = 0.1,
    message: str = "condition",
    error_cls: type[Exception] = TimeoutError,
) -> Any:
    deadline = time.monotonic() + timeout
    last_error: Exception | None = None
    while time.monotonic() < deadline:
        try:
            result = predicate()
        except Exception as exc:  # noqa: BLE001 - polled readiness probe
            last_error = exc
        else:
            if result:
                return result
        time.sleep(interval)
    detail = f": {last_error}" if last_error else ""
    raise error_cls(f"timed out waiting for {message}{detail}")
