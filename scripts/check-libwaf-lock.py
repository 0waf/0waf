#!/usr/bin/env python3
"""Validate libwaf.lock.json and the Dockerfile pinned base image defaults."""

from __future__ import annotations

import argparse
import json
import re
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
DIGEST_RE = re.compile(r"^sha256:[0-9a-f]{64}$")
SHA256_RE = re.compile(r"^[0-9a-f]{64}$")
COMMIT_RE = re.compile(r"^[0-9a-f]{40}$")
EXPECTED_REFS = {
    "libwaf": "0waf/libwaf",
    "libwaf_tools": "0waf/libwaf-tools",
}
SUPPORTED_PLATFORMS = ("linux/amd64", "linux/arm64")


def die(message: str) -> None:
    raise SystemExit(f"check-libwaf-lock: error: {message}")


def load_lock(path: Path) -> dict:
    try:
        document = json.loads(path.read_text(encoding="utf-8"))
    except OSError as exc:
        die(f"cannot read {path}: {exc}")
    except json.JSONDecodeError as exc:
        die(f"{path} is not valid JSON: {exc}")
    if not isinstance(document, dict) or document.get("schema_version") != 2:
        die("lock schema_version must be 2")
    platforms = document.get("platforms")
    if (
        not isinstance(platforms, list)
        or not platforms
        or any(not isinstance(platform, str) for platform in platforms)
        or len(set(platforms)) != len(platforms)
    ):
        die("lock platforms must be a non-empty list of unique strings")
    if set(platforms) != set(SUPPORTED_PLATFORMS):
        die(
            "lock platforms must contain exactly "
            + ", ".join(SUPPORTED_PLATFORMS)
        )
    images = document.get("images")
    if not isinstance(images, dict):
        die("lock images must be an object")
    for key, expected_ref in EXPECTED_REFS.items():
        image = images.get(key)
        if not isinstance(image, dict):
            die(f"lock images.{key} must be an object")
        if image.get("ref") != expected_ref:
            die(f"lock images.{key}.ref must be {expected_ref!r}")
        version = image.get("version")
        if not isinstance(version, str) or not version.startswith("v"):
            die(f"lock images.{key}.version must be a v-prefixed version")
        for field, pattern in (("digest", DIGEST_RE), ("git_commit", COMMIT_RE)):
            value = image.get(field)
            if not isinstance(value, str) or not pattern.match(value):
                die(f"lock images.{key}.{field} has invalid format: {value!r}")
        contract_hashes = image.get("contract_sha256")
        if (
            not isinstance(contract_hashes, dict)
            or set(contract_hashes) != set(platforms)
        ):
            die(
                f"lock images.{key}.contract_sha256 must contain hashes for "
                + ", ".join(platforms)
            )
        for platform, value in contract_hashes.items():
            if not isinstance(value, str) or not SHA256_RE.match(value):
                die(
                    f"lock images.{key}.contract_sha256.{platform} "
                    f"has invalid format: {value!r}"
                )
    return document


def check_dockerfile(path: Path, lock: dict) -> tuple[str, str]:
    try:
        text = path.read_text(encoding="utf-8")
    except OSError as exc:
        die(f"cannot read {path}: {exc}")
    images = lock["images"]
    refs = {
        "libwaf": f"{images['libwaf']['ref']}@{images['libwaf']['digest']}",
        "libwaf_tools": f"{images['libwaf_tools']['ref']}@{images['libwaf_tools']['digest']}",
    }
    expected_lines = {
        "libwaf": f"ARG LIBWAF_IMAGE={refs['libwaf']}",
        "libwaf_tools": f"ARG LIBWAF_TOOLS_IMAGE={refs['libwaf_tools']}",
    }
    lines = {line.strip() for line in text.splitlines()}
    for key, expected in expected_lines.items():
        if expected not in lines:
            die(f"docker/Dockerfile is missing pinned default: {expected}")
    return refs["libwaf"], refs["libwaf_tools"]


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--lock",
        type=Path,
        default=ROOT / "libwaf.lock.json",
        help="lock file path (default: %(default)s)",
    )
    parser.add_argument(
        "--dockerfile",
        type=Path,
        default=ROOT / "docker" / "Dockerfile",
        help="Dockerfile path (default: %(default)s)",
    )
    parser.add_argument(
        "--github-output",
        type=Path,
        default=None,
        help="write libwaf_image/libwaf_tools_image outputs to this file",
    )
    args = parser.parse_args()
    lock = load_lock(args.lock)
    libwaf_ref, tools_ref = check_dockerfile(args.dockerfile, lock)
    if args.github_output is not None:
        args.github_output.write_text(
            f"libwaf_image={libwaf_ref}\nlibwaf_tools_image={tools_ref}\n",
            encoding="utf-8",
        )
    print(
        "PASS: libwaf.lock.json pins "
        f"{libwaf_ref} and {tools_ref} ({', '.join(lock['platforms'])})"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
