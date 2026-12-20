#!/usr/bin/env python3
"""Entrypoint for the reload-failure E2E."""

from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from tests.e2e.scenarios.reload_failure import main  # noqa: E402


if __name__ == "__main__":
    raise SystemExit(main())
