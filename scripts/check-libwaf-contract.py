#!/usr/bin/env python3
"""Check that a libwaf image contract matches rules/common-display.json.

The contract is read from a pinned 0waf/libwaf or 0waf/libwaf-tools image (or
an explicit JSON file). This script only consumes the published contract and
never reads libwaf source code.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import subprocess
import sys
from pathlib import Path

CONTRACT_PATH = "/usr/share/libwaf/contract.json"
EXPECTED_SCHEMA_VERSION = 1
EXPECTED_PACK_FORMAT = 2


def die(message: str) -> None:
    print(f"check-libwaf-contract: error: {message}", file=sys.stderr)
    raise SystemExit(2)


def load_contract(args: argparse.Namespace) -> tuple[bytes, dict]:
    if args.contract is not None:
        try:
            raw = args.contract.read_bytes()
        except OSError as exc:
            die(f"cannot read contract file {args.contract}: {exc}")
        label = str(args.contract)
    else:
        command = [
            "docker",
            "run",
            "--rm",
            "--entrypoint",
            "cat",
            args.image,
            CONTRACT_PATH,
        ]
        try:
            completed = subprocess.run(
                command,
                check=False,
                capture_output=True,
                timeout=120,
            )
        except FileNotFoundError:
            die("docker is required when --contract is not provided")
        except subprocess.TimeoutExpired:
            die(f"timed out reading {CONTRACT_PATH} from {args.image}")
        if completed.returncode != 0:
            detail = completed.stderr.decode("utf-8", "replace").strip()
            die(
                f"cannot read {CONTRACT_PATH} from {args.image}"
                + (f": {detail}" if detail else "")
            )
        raw = completed.stdout
        label = args.image
    try:
        contract = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        die(f"{label} contract is not valid UTF-8 JSON: {exc}")
    if not isinstance(contract, dict):
        die(f"{label} contract must be a JSON object")
    return raw, contract


def load_common_display(path: Path) -> dict:
    try:
        document = json.loads(path.read_text(encoding="utf-8"))
    except OSError as exc:
        die(f"cannot read common display data {path}: {exc}")
    except json.JSONDecodeError as exc:
        die(f"common display data {path} is not valid JSON: {exc}")
    if not isinstance(document, dict):
        die(f"common display data {path} must be a JSON object")
    return document


def pairs(rules: list[dict], label: str) -> list[tuple[str, str]]:
    result: list[tuple[str, str]] = []
    seen: set[str] = set()
    for index, item in enumerate(rules):
        if not isinstance(item, dict):
            die(f"{label}[{index}] must be an object")
        rule_id = item.get("id")
        family = item.get("family")
        if not isinstance(rule_id, str) or not rule_id.strip():
            die(f"{label}[{index}].id must be a non-empty string")
        if not isinstance(family, str) or not family.strip():
            die(f"{label}[{index}].family must be a non-empty string")
        if rule_id in seen:
            die(f"{label} contains duplicate rule id {rule_id!r}")
        seen.add(rule_id)
        result.append((rule_id, family))
    return sorted(result)


def main() -> int:
    repo_root = Path(__file__).resolve().parent.parent
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--image",
        default="0waf/libwaf-tools:v0.1.1",
        help=f"image providing {CONTRACT_PATH} (default: %(default)s)",
    )
    parser.add_argument(
        "--contract",
        type=Path,
        default=None,
        help="read a contract JSON file instead of running docker",
    )
    parser.add_argument(
        "--common-display",
        type=Path,
        default=repo_root / "rules" / "common-display.json",
        help="path to rules/common-display.json (default: %(default)s)",
    )
    args = parser.parse_args()

    _, contract = load_contract(args)
    display = load_common_display(args.common_display)

    if contract.get("schema_version") != EXPECTED_SCHEMA_VERSION:
        die(
            "contract schema_version must be "
            f"{EXPECTED_SCHEMA_VERSION}, got {contract.get('schema_version')!r}"
        )
    if contract.get("pack_format") != EXPECTED_PACK_FORMAT:
        die(
            f"contract pack_format must be {EXPECTED_PACK_FORMAT}, "
            f"got {contract.get('pack_format')!r}"
        )
    if not isinstance(contract.get("libwaf_version"), str) or not contract[
        "libwaf_version"
    ].strip():
        die("contract libwaf_version is required")
    if display.get("schema_version") != EXPECTED_SCHEMA_VERSION:
        die("common display schema_version is not supported")

    detector_section = contract.get("common_detectors")
    if not isinstance(detector_section, dict):
        die("contract common_detectors is required")
    items = detector_section.get("items")
    if not isinstance(items, list):
        die("contract common_detectors.items must be an array")
    display_rules = display.get("rules")
    if not isinstance(display_rules, list):
        die("common display rules must be an array")

    contract_pairs = pairs(items, "contract common_detectors.items")
    display_pairs = pairs(display_rules, "common display rules")
    if detector_section.get("count") != len(items):
        die(
            "contract common_detectors.count does not match items: "
            f"{detector_section.get('count')!r} != {len(items)}"
        )

    canonical = json.dumps(
        items,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
    ).encode("utf-8")
    digest = hashlib.sha256(canonical).hexdigest()
    if detector_section.get("sha256") != digest:
        die(
            "contract common_detectors.sha256 does not match items: "
            f"{detector_section.get('sha256')!r} != {digest!r}"
        )

    if contract_pairs != display_pairs:
        contract_by_id = dict(contract_pairs)
        display_by_id = dict(display_pairs)
        missing = sorted(set(display_by_id) - set(contract_by_id))
        extra = sorted(set(contract_by_id) - set(display_by_id))
        changed = sorted(
            rule_id
            for rule_id in set(contract_by_id) & set(display_by_id)
            if contract_by_id[rule_id] != display_by_id[rule_id]
        )
        die(
            "common detector ID/family lists differ: "
            f"missing={missing[:5]} extra={extra[:5]} changed={changed[:5]}"
        )

    print(
        "PASS: libwaf contract matches rules/common-display.json "
        f"({len(contract_pairs)} common detectors, sha256 {digest})"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
