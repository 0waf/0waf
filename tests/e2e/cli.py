"""Thin CLI execution wrapper for E2E scenarios."""

from __future__ import annotations

import sys
from collections.abc import Callable

from .reporting import ScenarioFailure, ScenarioSkip


def run_cli(
    main: Callable[[list[str] | None], int],
    argv: list[str] | None = None,
) -> int:
    try:
        return main(argv)
    except ScenarioSkip as exc:
        print(f"SKIP: {exc}", flush=True)
        return 0
    except ScenarioFailure:
        return 1
    except KeyboardInterrupt:
        return 130
    except BrokenPipeError:
        return 0


def script_exit(
    main: Callable[[list[str] | None], int],
    argv: list[str] | None = None,
) -> None:
    raise SystemExit(run_cli(main, argv))
