"""Container E2E for real traffic sampling, stats extensions, and overview UI."""

from __future__ import annotations

import argparse
import datetime
import json
import shutil
import sys
import tempfile
from pathlib import Path
from typing import Any

from .. import fixtures, harness, webui_browser
from ..cli import run_cli
from ..reporting import Reporter, ScenarioFailure, ScenarioSkip


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="scripts/e2e-overview.py",
        description=(
            "Run the appliance container E2E for the redesigned overview: real "
            "traffic sampling from loopback /__waf/metrics, GET /api/v1/traffic/stats, "
            "events stats previous/by_site, and the populated browser dashboard."
        ),
    )
    parser.add_argument("--require", action="store_true")
    parser.add_argument("--chrome-bin", default="")
    parser.add_argument(
        "--screenshot-dir",
        default="",
        help="Optional host directory to save desktop/mobile overview screenshots.",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = _build_parser()
    args = parser.parse_args(argv)
    reporter = Reporter("overview")
    reason = harness.docker_gate(reporter, required=args.require, prefix="overview: ")
    if reason is not None:
        if args.require:
            print("E2E overview result: FAIL (Docker unavailable)")
            return 1
        print(f"E2E overview result: SKIP ({reason})")
        return 0
    try:
        webui_browser.ensure_playwright_available()
        _run(
            reporter,
            chrome_bin=args.chrome_bin,
            screenshot_dir=args.screenshot_dir,
        )
    except webui_browser.BrowserUnavailable as exc:
        reporter.skip(str(exc))
        if args.require:
            print(f"E2E overview result: FAIL (browser unavailable: {exc})", file=sys.stderr)
            return 1
        print(f"E2E overview result: SKIP ({exc})")
        return 0
    except ScenarioSkip as exc:
        print(f"E2E overview result: SKIP ({exc})")
        return 0
    except ScenarioFailure:
        print(f"E2E overview result: FAIL ({reporter.passes} checks passed)", file=sys.stderr)
        return 1
    print(f"E2E overview result: PASS ({reporter.passes} checks passed)")
    return 0


def _run(
    reporter: Reporter,
    *,
    chrome_bin: str,
    screenshot_dir: str,
) -> None:
    tmp = Path(tempfile.mkdtemp(prefix="waf-overview-e2e-")).resolve()
    try:
        control_port, status_port, http_port, upstream_port = harness.allocate_ports(4)
        with harness.ImageBuilder(reporter, tmp) as image:
            with harness.LocalUpstream(upstream_port):
                with harness.ComposeAppliance(
                    reporter,
                    image=image.image,
                    control_port=control_port,
                    status_port=status_port,
                    tmp_prefix="waf-overview-work",
                ) as appliance:
                    _run_checks(
                        reporter,
                        appliance,
                        tmp,
                        control_port=control_port,
                        status_port=status_port,
                        http_port=http_port,
                        upstream_port=upstream_port,
                        chrome_bin=chrome_bin,
                        screenshot_dir=screenshot_dir,
                    )
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def _request(
    port: int,
    host: str,
    path: str,
    *,
    user_agent: str = "0waf-overview-e2e/1",
) -> harness.HTTPResult:
    return harness.http_request(
        "GET",
        f"http://127.0.0.1:{port}{path}",
        headers={
            "Host": host,
            "User-Agent": user_agent,
        },
        timeout=10,
    )


def _create_site(
    client: harness.ControlClient,
    *,
    name: str,
    host: str,
    listener_id: str,
    upstream_port: int,
    mode: str,
) -> dict[str, Any]:
    payload = fixtures.site_payload(
        name=name,
        host=host,
        listener_ids=[listener_id],
        upstream_port=upstream_port,
        common=False,
    )
    payload["policy"]["mode"] = mode
    return client.post("/api/v1/sites", payload, expect=201).json()


def _import_rules(reporter: Reporter, client: harness.ControlClient) -> int:
    package_path = harness.repo_root() / "rules" / "testdata" / "rule-package.json"
    package_json = package_path.read_text(encoding="utf-8")
    client.request(
        "PUT",
        "/api/v1/rule-catalog",
        body=package_json,
        headers={"Content-Type": "application/json"},
        expect=200,
    )
    catalog = client.get("/api/v1/rules").json()
    count = len(catalog.get("vuln") or [])
    reporter.require(count > 0, "test rule catalog has at least one vulnerability rule")
    reporter.pass_(f"imported public test rule catalog ({count} rules)")
    return count


def _run_checks(
    reporter: Reporter,
    appliance: harness.ComposeAppliance,
    tmp: Path,
    *,
    control_port: int,
    status_port: int,
    http_port: int,
    upstream_port: int,
    chrome_bin: str,
    screenshot_dir: str,
) -> None:
    password = appliance.read_initial_password()
    client = harness.ControlClient(
        f"http://127.0.0.1:{control_port}",
        reporter,
    )
    client.login(password)
    rule_count = _import_rules(reporter, client)

    listener = client.post(
        "/api/v1/listeners",
        {"bind_address": "127.0.0.1", "port": http_port, "protocol": "http"},
        expect=201,
    ).json()
    listener_id = str(listener["id"])

    shop = _create_site(
        client,
        name="overview-shop",
        host="shop.overview.test",
        listener_id=listener_id,
        upstream_port=upstream_port,
        mode="enforce",
    )
    api = _create_site(
        client,
        name="overview-api",
        host="api.overview.test",
        listener_id=listener_id,
        upstream_port=upstream_port,
        mode="observe",
    )
    docs = _create_site(
        client,
        name="overview-docs",
        host="docs.overview.test",
        listener_id=listener_id,
        upstream_port=upstream_port,
        mode="enforce",
    )
    shop_id = str(shop["id"])
    api_id = str(api["id"])
    docs_id = str(docs["id"])
    harness.sync_active_identities(client, reporter, status_port=status_port)

    # Confirm the sampler baseline exists before generating attributed traffic.
    try:
        harness.wait_for(
            lambda: client.get("/api/v1/traffic/stats").json().get("sampler", {}).get("status")
            == "ok",
            timeout=25,
            interval=0.5,
            message="traffic sampler baseline",
        )
    except TimeoutError:
        reporter.fail("traffic sampler did not reach ok baseline")

    # Generate real allowed, blocked, and observe-only requests through WAF.
    allowed_expected = 0
    for index in range(5):
        result = _request(http_port, "shop.overview.test", f"/normal-{index}")
        reporter.require_eq(result.status, 200, f"shop normal request {index} status")
        allowed_expected += 1
    for index in range(2):
        result = _request(http_port, "shop.overview.test", "/?q=union%20select")
        reporter.require_eq(result.status, 403, f"shop attack request {index} status")
    for index in range(3):
        result = _request(http_port, "api.overview.test", f"/normal-{index}")
        reporter.require_eq(result.status, 200, f"api normal request {index} status")
        allowed_expected += 1
    result = _request(http_port, "api.overview.test", "/?q=union%20select")
    reporter.require_eq(result.status, 200, "observe site attack request status")
    for index in range(2):
        result = _request(http_port, "docs.overview.test", f"/normal-{index}")
        reporter.require_eq(result.status, 200, f"docs normal request {index} status")
        allowed_expected += 1
    reporter.pass_(
        "sent real WAF traffic: allowed, blocked enforce, and observe-only requests"
    )

    try:
        harness.wait_for(
            lambda: _event_stats_ready(client, shop_id, api_id),
            timeout=15,
            interval=0.5,
            message="events stats with previous and by_site",
        )
    except TimeoutError:
        reporter.fail("events stats did not include previous/by_site and expected sites")
    event_stats = _verify_event_stats(client, reporter, shop_id, api_id)

    try:
        harness.wait_for(
            lambda: _traffic_stats_ready(
                client,
                minimum_requests=allowed_expected + 3,
                minimum_blocked=2,
                minimum_observed=1,
            ),
            timeout=40,
            interval=1,
            message="sampled traffic buckets",
        )
    except TimeoutError:
        reporter.fail("traffic sampler did not record real requests within 40s")
    traffic_stats = _verify_traffic_stats(
        client,
        reporter,
        minimum_requests=allowed_expected + 3,
        minimum_blocked=2,
        minimum_observed=1,
    )
    _verify_traffic_day_query(client, reporter)

    browser_result = tmp / "overview-browser-result.json"
    try:
        result = webui_browser.run_overview_flow(
            base_url=f"http://127.0.0.1:{control_port}",
            username="admin",
            password=password,
            expected={
                "total_requests": traffic_stats["total_requests"],
                "blocked": traffic_stats["blocked"],
                "observed": traffic_stats["observed"],
                "events_total": event_stats["total_events"],
                "site_count": 3,
                "rule_count": rule_count,
            },
            timeout_ms=30000,
            chrome_bin=chrome_bin,
            screenshot_dir=screenshot_dir,
            on_browser_launched=lambda desc: reporter.pass_(
                f"launched headless browser via {desc}"
            ),
        )
    except webui_browser.BrowserUnavailable as exc:
        reporter.skip(str(exc))
        raise ScenarioSkip(str(exc)) from exc
    except webui_browser.BrowserLaunchError as exc:
        reporter.fail(str(exc))
        return
    browser_result.write_text(
        json.dumps(result.as_json(), indent=2) + "\n",
        encoding="utf-8",
    )
    for assertion in result.assertions:
        reporter.pass_(str(assertion))
    if result.failures:
        reporter.fail(str(result.failures[0]))
    reporter.pass_("overview dashboard browser flow completed")

    # The docs site produced no events; keep the created object referenced in
    # assertions to make the intended third-site setup explicit.
    reporter.require(bool(docs_id), "third site created")


def _event_stats_ready(
    client: harness.ControlClient,
    shop_id: str,
    api_id: str,
) -> bool:
    status, payload = _get_json(client, "/api/v1/events/stats")
    if status != 200:
        return False
    by_site = {item.get("key"): item for item in payload.get("by_site") or []}
    return (
        payload.get("total_events", 0) >= 3
        and payload.get("blocked", 0) >= 2
        and payload.get("observed", 0) >= 1
        and isinstance(payload.get("previous"), dict)
        and int(by_site.get(shop_id, {}).get("total", 0)) >= 2
        and int(by_site.get(api_id, {}).get("total", 0)) >= 1
    )


def _verify_event_stats(
    client: harness.ControlClient,
    reporter: Reporter,
    shop_id: str,
    api_id: str,
) -> dict[str, Any]:
    stats = client.get("/api/v1/events/stats").json()
    reporter.require(
        isinstance(stats.get("previous"), dict)
        and "total_events" in stats["previous"]
        and "blocked" in stats["previous"],
        "events stats previous summary",
    )
    by_site = {item.get("key"): item for item in stats.get("by_site") or []}
    reporter.require(
        int(by_site.get(shop_id, {}).get("total", 0)) >= 2,
        "events stats by_site includes enforce site",
    )
    reporter.require(
        int(by_site.get(api_id, {}).get("total", 0)) >= 1,
        "events stats by_site includes observe site",
    )
    top_rules = {item.get("key"): item.get("count", 0) for item in stats.get("top_rules") or []}
    reporter.require(
        int(top_rules.get("test.rule.sqli.union", 0)) >= 3,
        "events stats top_rules includes test vulnerability rule",
    )
    reporter.pass_(
        f"events stats previous/by_site verified (total={stats.get('total_events')}, "
        f"blocked={stats.get('blocked')}, observed={stats.get('observed')})"
    )
    return stats


def _traffic_stats_ready(
    client: harness.ControlClient,
    *,
    minimum_requests: int,
    minimum_blocked: int,
    minimum_observed: int,
) -> bool:
    status, payload = _get_json(client, "/api/v1/traffic/stats")
    if status != 200:
        return False
    return (
        payload.get("samples", 0) > 0
        and payload.get("total_requests", 0) >= minimum_requests
        and payload.get("blocked", 0) >= minimum_blocked
        and payload.get("observed", 0) >= minimum_observed
    )


def _verify_traffic_stats(
    client: harness.ControlClient,
    reporter: Reporter,
    *,
    minimum_requests: int,
    minimum_blocked: int,
    minimum_observed: int,
) -> dict[str, Any]:
    stats = client.get("/api/v1/traffic/stats").json()
    reporter.require_eq(
        stats.get("metric_source"),
        "nginx_waf_requests_total",
        "traffic metric source",
    )
    reporter.require(
        int(stats.get("total_requests", 0)) >= minimum_requests,
        f"traffic total_requests >= {minimum_requests}",
    )
    reporter.require(
        int(stats.get("blocked", 0)) >= minimum_blocked,
        f"traffic blocked >= {minimum_blocked}",
    )
    reporter.require(
        int(stats.get("observed", 0)) >= minimum_observed,
        f"traffic observed >= {minimum_observed}",
    )
    reporter.require(
        int(stats.get("allowed", 0)) >= 10,
        "traffic allowed >= 10",
    )
    reporter.require(
        int(stats.get("samples", 0)) > 0
        and any(
            int(bucket.get("samples", 0)) > 0
            for bucket in stats.get("buckets") or []
        ),
        "traffic buckets contain sampled data",
    )
    previous = stats.get("previous") or {}
    reporter.require(
        isinstance(previous, dict)
        and "total_requests" in previous
        and "samples" in previous,
        "traffic previous summary present",
    )
    sampler = stats.get("sampler") or {}
    reporter.require_eq(sampler.get("status"), "ok", "traffic sampler status")
    reporter.require(
        sampler.get("interval_seconds") == 15
        and sampler.get("last_success_at"),
        "traffic sampler interval and success timestamp",
    )
    reporter.pass_(
        f"traffic stats verified (requests={stats.get('total_requests')}, "
        f"blocked={stats.get('blocked')}, observed={stats.get('observed')}, "
        f"allowed={stats.get('allowed')}, samples={stats.get('samples')})"
    )
    return stats


def _verify_traffic_day_query(
    client: harness.ControlClient,
    reporter: Reporter,
) -> None:
    now = datetime.datetime.now(datetime.timezone.utc).replace(microsecond=0)
    start = now - datetime.timedelta(days=7)
    path = (
        "/api/v1/traffic/stats?"
        f"from={start.strftime('%Y-%m-%dT%H:%M:%SZ')}"
        f"&to={now.strftime('%Y-%m-%dT%H:%M:%SZ')}"
        "&bucket=day"
    )
    stats = client.get(path).json()
    reporter.require_eq(stats.get("bucket"), "day", "traffic day query bucket")
    reporter.require(
        int(stats.get("samples", 0)) > 0
        and int(stats.get("total_requests", 0)) >= 13,
        "traffic day query preserves sampled totals",
    )
    reporter.pass_("traffic stats 7d/day aggregation verified")


def _get_json(
    client: harness.ControlClient,
    path: str,
) -> tuple[int, dict[str, Any]]:
    result = client.request("GET", path, expect=None)
    if result.status != 200:
        return result.status, {}
    try:
        payload = result.json()
    except Exception:  # noqa: BLE001
        return 0, {}
    return result.status, payload if isinstance(payload, dict) else {}


if __name__ == "__main__":
    raise SystemExit(run_cli(main))
