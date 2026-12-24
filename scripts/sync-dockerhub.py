#!/usr/bin/env python3
"""Sync Docker Hub repository descriptions and overviews from a manifest."""

from __future__ import annotations

import argparse
import json
import os
import re
import time
import urllib.error
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
DEFAULT_MANIFEST = ROOT / "docker" / "dockerhub.json"
API_ROOT = "https://hub.docker.com/v2"
REPOSITORY_RE = re.compile(r"^[a-z0-9][a-z0-9._-]*/[a-z0-9][a-z0-9._-]*$")
MAX_DESCRIPTION_BYTES = 100
MAX_OVERVIEW_BYTES = 25_000
RETRYABLE_STATUS = frozenset({429, 500, 502, 503, 504})
MAX_ATTEMPTS = 4


def die(message: str) -> None:
    raise SystemExit(f"sync-dockerhub: error: {message}")


def request_json(
    method: str,
    url: str,
    *,
    payload: dict | None = None,
    token: str | None = None,
) -> dict:
    headers = {"Accept": "application/json"}
    data = None
    if payload is not None:
        data = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        headers["Content-Type"] = "application/json"
    if token:
        headers["Authorization"] = f"Bearer {token}"

    last_error = ""
    for attempt in range(1, MAX_ATTEMPTS + 1):
        req = urllib.request.Request(url, data=data, headers=headers, method=method)
        try:
            with urllib.request.urlopen(req, timeout=30) as response:
                body = response.read()
            if not body:
                return {}
            parsed = json.loads(body.decode("utf-8"))
            return parsed if isinstance(parsed, dict) else {}
        except urllib.error.HTTPError as exc:
            detail = exc.read().decode("utf-8", "replace").strip()[:500]
            if exc.code not in RETRYABLE_STATUS or attempt == MAX_ATTEMPTS:
                suffix = f": {detail}" if detail else ""
                die(f"{method} {url} failed with HTTP {exc.code}{suffix}")
            last_error = f"HTTP {exc.code}"
            retry_after = exc.headers.get("Retry-After")
            if retry_after and retry_after.isdigit():
                delay = min(int(retry_after), 10)
            else:
                delay = 2 ** (attempt - 1)
        except (urllib.error.URLError, TimeoutError, json.JSONDecodeError) as exc:
            if attempt == MAX_ATTEMPTS:
                die(f"{method} {url} failed: {exc}")
            last_error = str(exc)
            delay = 2 ** (attempt - 1)
        time.sleep(delay)
    die(f"{method} {url} failed after {MAX_ATTEMPTS} attempts: {last_error}")
    raise AssertionError("unreachable")


def load_manifest(path: Path) -> list[dict]:
    try:
        document = json.loads(path.read_text(encoding="utf-8"))
    except OSError as exc:
        die(f"cannot read manifest {path}: {exc}")
    except json.JSONDecodeError as exc:
        die(f"{path} is not valid JSON: {exc}")
    if not isinstance(document, dict) or document.get("schema_version") != 1:
        die("manifest schema_version must be 1")
    entries = document.get("repositories")
    if not isinstance(entries, list) or not entries:
        die("manifest repositories must be a non-empty list")

    base = path.parent.resolve()
    result = []
    seen = set()
    for index, entry in enumerate(entries):
        if not isinstance(entry, dict):
            die(f"repositories[{index}] must be an object")
        repository = entry.get("repository")
        description = entry.get("description")
        overview_file = entry.get("overview_file")
        if not isinstance(repository, str) or not REPOSITORY_RE.match(repository):
            die(f"repositories[{index}].repository must be <namespace>/<name>")
        if repository in seen:
            die(f"duplicate repository: {repository}")
        seen.add(repository)
        if not isinstance(description, str) or not description.strip():
            die(f"{repository}: description must be a non-empty string")
        if len(description.encode("utf-8")) > MAX_DESCRIPTION_BYTES:
            die(f"{repository}: description exceeds {MAX_DESCRIPTION_BYTES} bytes")
        if not isinstance(overview_file, str) or not overview_file.strip():
            die(f"{repository}: overview_file must be a non-empty string")
        overview_path = (base / overview_file).resolve()
        if base not in overview_path.parents:
            die(f"{repository}: overview_file must stay within {base}")
        try:
            overview = overview_path.read_text(encoding="utf-8")
        except OSError as exc:
            die(f"{repository}: cannot read overview {overview_path}: {exc}")
        if not overview.strip():
            die(f"{repository}: overview {overview_path} is empty")
        if len(overview.encode("utf-8")) > MAX_OVERVIEW_BYTES:
            die(f"{repository}: overview exceeds {MAX_OVERVIEW_BYTES} bytes")
        result.append(
            {
                "repository": repository,
                "description": description,
                "overview": overview,
                "overview_path": overview_path,
            }
        )
    return result


def login() -> str:
    username = os.environ.get("DOCKERHUB_USERNAME", "")
    token = os.environ.get("DOCKERHUB_TOKEN", "")
    if not username or not token:
        die("DOCKERHUB_USERNAME and DOCKERHUB_TOKEN must be set")
    response = request_json(
        "POST",
        f"{API_ROOT}/auth/token",
        payload={"identifier": username, "secret": token},
    )
    access_token = response.get("access_token")
    if not isinstance(access_token, str) or not access_token:
        die("Docker Hub authentication response did not contain access_token")
    return access_token


def sync(entries: list[dict], token: str) -> None:
    for entry in entries:
        repository = entry["repository"]
        response = request_json(
            "PATCH",
            f"{API_ROOT}/repositories/{repository}",
            token=token,
            payload={
                "description": entry["description"],
                "full_description": entry["overview"],
            },
        )
        returned = response.get("description")
        if isinstance(returned, str) and returned != entry["description"]:
            die(f"{repository}: Docker Hub returned an unexpected description")
        size = len(entry["overview"].encode("utf-8"))
        print(f"synced {repository} ({size} overview bytes)")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--manifest", type=Path, default=DEFAULT_MANIFEST)
    parser.add_argument(
        "--dry-run",
        action="store_true",
        help="validate the manifest without contacting Docker Hub",
    )
    args = parser.parse_args()

    entries = load_manifest(args.manifest)
    if args.dry_run:
        for entry in entries:
            description_size = len(entry["description"].encode("utf-8"))
            overview_size = len(entry["overview"].encode("utf-8"))
            print(
                f"ok {entry['repository']}: description={description_size}B "
                f"overview={overview_size}B ({entry['overview_path']})"
            )
        return 0

    sync(entries, login())
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
