#!/usr/bin/env python3
"""CLI entrypoint for writing shared Pack v2 policy fixtures."""

from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from tests.e2e.fixtures import write_policy_fixture  # noqa: E402


def main(argv: list[str]) -> int:
    if len(argv) < 2:
        raise SystemExit("usage: policy_fixture.py KIND OUTPUT [ARGS...]")
    write_policy_fixture(argv[0], Path(argv[1]), *argv[2:])
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
