"""Containerized ban management E2E: hot update, tiers, scope, persistence."""

from __future__ import annotations

import argparse
import datetime
import tempfile
from pathlib import Path
from typing import Any

from .. import fixtures, harness
from ..reporting import Reporter, ScenarioFailure

SQLI_PATH = "/?q=1%20union%20select%20x"


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="scripts/e2e-ban.py",
        description=(
            "Run ban management E2E in the appliance container: default-off "
            "policy, manual/global/site bans and TTL expiry, hot updates "
            "without reload, same-day automatic-ban tier escalation, event "
            "one-click bans, allowlist bypass_ban scoping and manual-ban "
            "precedence, CC exclusion, observe would_block, persistence, "
            "status, metrics, and audit."
        ),
        epilog=(
            "SKIP semantics: missing Docker Compose prints an explicit SKIP "
            "and exits 0; --require turns unavailable Docker Compose into a "
            "FAIL."
        ),
    )
    parser.add_argument(
        "--require",
        action="store_true",
        help="Fail when Docker Compose is unavailable",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = _build_parser()
    args = parser.parse_args(argv)
    reporter = Reporter("ban")
    reason = harness.docker_gate(reporter, required=args.require)
    if reason is not None:
        if args.require:
            print("E2E ban result: FAIL (Docker unavailable)")
            return 1
        print(f"E2E ban result: SKIP ({reason})")
        return 0
    try:
        _run(reporter)
    except ScenarioFailure:
        print("E2E ban result: FAIL")
        return 1
    print(f"E2E ban result: PASS ({reporter.passes} checks)")
    return 0


def _http(port: int, host: str, path: str = "/") -> harness.HTTPResult:
    return harness.http_request(
        "GET",
        f"http://127.0.0.1:{port}{path}",
        headers={"Host": host},
        timeout=10,
    )


def _put_policy(
    client: harness.ControlClient,
    *,
    enabled: bool,
    threshold: int,
    window: int,
    tiers: list[int],
    scope: str,
) -> dict[str, Any]:
    etag = client.get("/api/v1/ban-policy").header("etag")
    result = client.put(
        "/api/v1/ban-policy",
        {
            "enabled": enabled,
            "threshold": threshold,
            "window_seconds": window,
            "tiers_seconds": tiers,
            "ban_scope": scope,
        },
        headers={"If-Match": etag},
        expect=200,
    )
    return result.json()


def _active(client: harness.ControlClient, query: str = "?status=all") -> dict[str, Any]:
    return client.get(f"/api/v1/bans/active{query}").json()


def _auto_for(result: dict[str, Any], site_id: str | None = None) -> list[dict[str, Any]]:
    entries = result.get("auto") or []
    if site_id is None:
        return list(entries)
    return [entry for entry in entries if entry.get("site_id") == site_id]


def _create_site(
    client: harness.ControlClient,
    *,
    host: str,
    name: str,
    listener_id: str,
    upstream_port: int,
    mode: str = "enforce",
    allowlist: dict[str, Any] | None = None,
    policy_extra: dict[str, Any] | None = None,
) -> dict[str, Any]:
    payload = fixtures.site_payload(
        host=host,
        upstream_port=upstream_port,
        listener_ids=[listener_id],
        name=name,
        policy_extra=policy_extra,
    )
    payload["policy"]["mode"] = mode
    if allowlist is not None:
        payload["policy"]["allowlist"] = allowlist
    return client.post("/api/v1/sites", payload, expect=201).json()


def _worker_pids(appliance: harness.ComposeAppliance) -> str:
    result = appliance.exec_shell(
        "ps -eo pid,args | grep 'nginx: worker' | grep -v grep | awk '{print $1}' | sort | tr '\\n' ','",
        check=False,
    )
    return result.stdout.strip()


def _rfc3339_in(seconds: int) -> str:
    value = (
        datetime.datetime.now(datetime.timezone.utc)
        + datetime.timedelta(seconds=seconds)
    )
    return value.strftime("%Y-%m-%dT%H:%M:%SZ")


def _wait_unbanned(port: int, host: str, timeout: float = 10.0) -> None:
    harness.wait_for(
        lambda: _http(port, host).status == 200,
        timeout=timeout,
        interval=0.1,
        message=f"{host} ban expiry",
    )


def _event_list(client: harness.ControlClient, site_id: str, stage: str = "") -> list[dict[str, Any]]:
    query = f"?site_id={site_id}&limit=200"
    if stage:
        query += f"&stage={stage}"
    page = client.get(f"/api/v1/events{query}").json()
    return list(page.get("events") or [])


def _wait_events(
    client: harness.ControlClient,
    site_id: str,
    predicate,
    *,
    timeout: float = 8.0,
    stage: str = "",
) -> list[dict[str, Any]]:
    result: list[dict[str, Any]] = []

    def probe() -> bool:
        nonlocal result
        result = _event_list(client, site_id, stage)
        return bool(predicate(result))

    harness.wait_for(probe, timeout=timeout, interval=0.2, message="ban events")
    return result


def _run(reporter: Reporter) -> None:
    with tempfile.TemporaryDirectory(prefix="waf-ban-e2e-") as tmp_name:
        tmp = Path(tmp_name)
        control_port, status_port, http_port, upstream_port = harness.allocate_ports(4)
        with harness.ImageBuilder(reporter, tmp) as image:
            with harness.LocalUpstream(upstream_port):
                with harness.ComposeAppliance(
                    reporter,
                    image=image.image,
                    control_port=control_port,
                    status_port=status_port,
                    tmp_prefix="waf-ban-e2e-work",
                ) as appliance:
                    _run_checks(
                        reporter,
                        appliance,
                        control_port=control_port,
                        status_port=status_port,
                        http_port=http_port,
                        upstream_port=upstream_port,
                    )


def _run_checks(
    reporter: Reporter,
    appliance: harness.ComposeAppliance,
    *,
    control_port: int,
    status_port: int,
    http_port: int,
    upstream_port: int,
) -> None:
    password = appliance.read_initial_password()
    client = harness.ControlClient(f"http://127.0.0.1:{control_port}", reporter)
    client.login(password)

    sock_stat = appliance.exec(
        "stat", "-c", "%a %U:%G", "/run/waf-ban/ban.sock"
    ).stdout.strip()
    reporter.require_eq(sock_stat, "660 www-data:waf", "ban admin socket permissions")

    listener = client.post(
        "/api/v1/listeners",
        {"bind_address": "127.0.0.1", "port": http_port, "protocol": "http"},
        expect=201,
    ).json()
    listener_id = listener["id"]

    site_a = _create_site(
        client,
        host="a.ban.test",
        name="ban-site-a",
        listener_id=listener_id,
        upstream_port=upstream_port,
        allowlist={
            "enabled": True,
            "rules": [
                {
                    "id": "allow.ban.a",
                    "cidr": "127.0.0.1",
                    "path": {"type": "any"},
                    "methods": [],
                    "expires_at": None,
                    "bypass_mask": 32,
                    "enabled": True,
                }
            ],
        },
    )
    site_b = _create_site(
        client,
        host="b.ban.test",
        name="ban-site-b",
        listener_id=listener_id,
        upstream_port=upstream_port,
    )
    site_plain = _create_site(
        client,
        host="plain.ban.test",
        name="ban-site-plain",
        listener_id=listener_id,
        upstream_port=upstream_port,
        allowlist={
            "enabled": True,
            "rules": [
                {
                    "id": "allow.ban.plain",
                    "cidr": "127.0.0.1",
                    "path": {"type": "any"},
                    "methods": [],
                    "expires_at": None,
                    "bypass_mask": 0,
                    "enabled": True,
                }
            ],
        },
    )
    site_cc = _create_site(
        client,
        host="cc.ban.test",
        name="ban-site-cc",
        listener_id=listener_id,
        upstream_port=upstream_port,
        policy_extra={
            "cc": {
                "enabled": True,
                "rules": [
                    {
                        "id": "cc.ban.e2e",
                        "path": {"type": "prefix", "value": "/cc"},
                        "key": "ip",
                        "threshold": 1,
                        "window_seconds": 60,
                        "action": "block",
                        "status": 429,
                        "expires_at": None,
                        "enabled": True,
                    }
                ],
            }
        },
    )
    site_obs = _create_site(
        client,
        host="obs.ban.test",
        name="ban-site-observe",
        listener_id=listener_id,
        upstream_port=upstream_port,
        mode="observe",
    )
    reporter.pass_(
        "created enforce, CC-enabled, bypass_ban/plain allowlist, and observe sites"
    )

    reporter.require_eq(_http(http_port, "a.ban.test").status, 200, "site A safe")
    reporter.require_eq(_http(http_port, "b.ban.test").status, 200, "site B safe")
    reporter.require_eq(_http(http_port, "plain.ban.test").status, 200, "plain allowlist site safe")
    reporter.require_eq(_http(http_port, "a.ban.test", SQLI_PATH).status, 403, "site A SQLi block")
    reporter.require_eq(_http(http_port, "b.ban.test", SQLI_PATH).status, 403, "site B SQLi block")
    reporter.require_eq(
        _http(http_port, "plain.ban.test", SQLI_PATH).status,
        403,
        "plain allowlist does not bypass WAF common block",
    )

    policy = client.get("/api/v1/ban-policy").json()
    reporter.require_eq(policy["enabled"], False, "auto-ban disabled by default")
    reporter.require_eq(policy["ban_scope"], "site", "default ban scope")
    _http(http_port, "b.ban.test", SQLI_PATH)
    _http(http_port, "b.ban.test", SQLI_PATH)
    reporter.require_eq(_auto_for(_active(client)), [], "disabled policy creates no auto bans")
    reporter.pass_("default policy is disabled and creates no automatic bans")

    # Manual site/global rules and immediate unban.
    manual = client.post(
        "/api/v1/bans",
        {"scope": "site", "site_id": site_b["id"], "cidr": "127.0.0.1", "note": "manual site"},
        expect=201,
    ).json()
    reporter.require_eq(_http(http_port, "b.ban.test").status, 403, "manual site ban blocks B")
    reporter.require_eq(_http(http_port, "a.ban.test").status, 200, "manual site ban spares A")
    manual_etag = client.get(f"/api/v1/bans/{manual['id']}").header("etag")
    client.request(
        "DELETE",
        f"/api/v1/bans/{manual['id']}",
        headers={"If-Match": manual_etag},
        expect=204,
    )
    reporter.require_eq(_http(http_port, "b.ban.test").status, 200, "manual unbanned immediately")

    global_manual = client.post(
        "/api/v1/bans",
        {"scope": "global", "cidr": "127.0.0.1", "note": "manual global"},
        expect=201,
    ).json()
    reporter.require_eq(
        _http(http_port, "a.ban.test").status,
        403,
        "global manual ban overrides allowlist bypass_ban",
    )
    reporter.require_eq(_http(http_port, "b.ban.test").status, 403, "global manual blocks B")
    reporter.require_eq(_http(http_port, "obs.ban.test").status, 200, "observe site not blocked by manual")
    global_etag = client.get(f"/api/v1/bans/{global_manual['id']}").header("etag")
    client.request(
        "DELETE",
        f"/api/v1/bans/{global_manual['id']}",
        headers={"If-Match": global_etag},
        expect=204,
    )
    reporter.pass_("manual site/global rules work, override bypass_ban, and unban immediately")

    # No reload for ban operations: worker PIDs stay identical.
    pids_before = _worker_pids(appliance)
    _put_policy(
        client,
        enabled=True,
        threshold=2,
        window=60,
        tiers=[60, 120, 180],
        scope="site",
    )
    _ = client.post(
        "/api/v1/bans",
        {"scope": "site", "site_id": site_a["id"], "cidr": "198.51.100.0/24"},
        expect=201,
    ).json()
    pids_after = _worker_pids(appliance)
    reporter.require_eq(pids_after, pids_before, "ban updates do not reload nginx workers")
    # Clean the temporary manual rule.
    for rule in client.get("/api/v1/bans").json():
        if rule["cidr"] == "198.51.100.0/24":
            etag = client.get(f"/api/v1/bans/{rule['id']}").header("etag")
            client.request(
                "DELETE",
                f"/api/v1/bans/{rule['id']}",
                headers={"If-Match": etag},
                expect=204,
            )
    reporter.pass_("ban policy and rule changes update without nginx reload")

    # Site-scoped auto ban + allowlist site isolation + bypass_ban.
    _http(http_port, "b.ban.test", SQLI_PATH)
    _http(http_port, "b.ban.test", SQLI_PATH)
    reporter.require_eq(_http(http_port, "b.ban.test").status, 403, "auto site ban blocks B")
    reporter.require_eq(_http(http_port, "a.ban.test").status, 200, "auto site ban spares A")
    auto_b = _auto_for(_active(client), site_b["id"])
    reporter.require_eq(len(auto_b), 1, "site B auto entry visible")
    reporter.require_eq(auto_b[0]["tier_index"], 0, "first tier selected")

    _http(http_port, "a.ban.test", SQLI_PATH)
    _http(http_port, "a.ban.test", SQLI_PATH)
    reporter.require_eq(
        _http(http_port, "a.ban.test").status,
        200,
        "allowlist bypass_ban keeps A reachable",
    )
    reporter.require_eq(
        _http(http_port, "b.ban.test").status,
        403,
        "site A bypass_ban does not leak to site B",
    )
    reporter.require_eq(
        len(_auto_for(_active(client), site_a["id"])),
        0,
        "allowlist bypass_ban prevents site A auto-ban counting",
    )
    _http(http_port, "plain.ban.test", SQLI_PATH)
    _http(http_port, "plain.ban.test", SQLI_PATH)
    harness.wait_for(
        lambda: len(_auto_for(_active(client), site_plain["id"])) == 1,
        timeout=4,
        interval=0.1,
        message="plain allowlist automatic-ban counting",
    )
    reporter.require_eq(
        _http(http_port, "plain.ban.test").status,
        403,
        "plain allowlist does not bypass automatic bans",
    )
    manual_over_allowlist = client.post(
        "/api/v1/bans",
        {"scope": "site", "site_id": site_a["id"], "cidr": "127.0.0.1"},
        expect=201,
    ).json()
    reporter.require_eq(
        _http(http_port, "a.ban.test").status,
        403,
        "manual ban overrides allowlist bypass_ban",
    )
    allowlist_etag = client.get(
        f"/api/v1/bans/{manual_over_allowlist['id']}"
    ).header("etag")
    client.request(
        "DELETE",
        f"/api/v1/bans/{manual_over_allowlist['id']}",
        headers={"If-Match": allowlist_etag},
        expect=204,
    )
    reporter.pass_(
        "site-scoped auto bans, allowlist bypass_ban isolation, and plain allowlist behavior work"
    )

    # Event throttling: subsequent blocked requests within 60s do not add events.
    harness.wait_for(
        lambda: len(_event_list(client, site_b["id"], "ban")) >= 1,
        timeout=8,
        interval=0.2,
        message="first ban event",
    )
    events_before = len(_event_list(client, site_b["id"], "ban"))
    for _ in range(4):
        reporter.require_eq(_http(http_port, "b.ban.test").status, 403, "throttled ban rejection")
    harness.wait_for(
        lambda: len(_event_list(client, site_b["id"], "ban")) >= events_before,
        timeout=2,
        interval=0.2,
        message="event count stable",
    )
    events_after = len(_event_list(client, site_b["id"], "ban"))
    reporter.require(
        events_after <= events_before,
        f"ban event throttle emitted {events_after - events_before} extra events",
    )
    reporter.pass_("ban hit events are throttled per IP while metrics still count")

    # Disable policy: auto bans cleared, manual still works.
    _put_policy(
        client,
        enabled=False,
        threshold=2,
        window=60,
        tiers=[60, 120, 180],
        scope="site",
    )
    reporter.require_eq(_auto_for(_active(client)), [], "disabling policy clears auto bans")
    reporter.require_eq(_http(http_port, "b.ban.test").status, 200, "site B allowed after disable")
    manual_keep = client.post(
        "/api/v1/bans",
        {"scope": "site", "site_id": site_b["id"], "cidr": "127.0.0.1"},
        expect=201,
    ).json()
    reporter.require_eq(_http(http_port, "b.ban.test").status, 403, "manual still blocks after disable")
    etag = client.get(f"/api/v1/bans/{manual_keep['id']}").header("etag")
    client.request(
        "DELETE",
        f"/api/v1/bans/{manual_keep['id']}",
        headers={"If-Match": etag},
        expect=204,
    )
    reporter.pass_("disabling auto-ban clears auto bans but keeps manual rules")

    # Same-day tier escalation: Nth trigger uses tier N, then caps at highest.
    _put_policy(
        client,
        enabled=True,
        threshold=1,
        window=60,
        tiers=[3, 3, 4],
        scope="site",
    )
    for index, (daily_count, tier_index) in enumerate(
        [(1, 0), (2, 1), (3, 2), (3, 2)]
    ):
        if index > 0:
            _wait_unbanned(http_port, "b.ban.test")
        _http(http_port, "b.ban.test", SQLI_PATH)

        def tier_ready(
            want_count: int = daily_count,
            want_tier: int = tier_index,
        ) -> bool:
            entries = _auto_for(_active(client), site_b["id"])
            return (
                len(entries) == 1
                and entries[0]["daily_ban_count"] == want_count
                and entries[0]["tier_index"] == want_tier
                and entries[0]["active"] is True
            )

        harness.wait_for(
            tier_ready,
            timeout=4,
            interval=0.1,
            message=f"daily automatic ban tier {daily_count}",
        )
        reporter.require_eq(
            _http(http_port, "b.ban.test").status,
            403,
            f"auto ban active at daily count {daily_count}",
        )
    client.post(
        "/api/v1/bans/active/unban",
        {"scope": "site", "site_id": site_b["id"], "ip": "127.0.0.1"},
        expect=204,
    )
    reporter.require_eq(
        _http(http_port, "b.ban.test").status,
        200,
        "site-scoped automatic unban restores site B",
    )
    _put_policy(
        client,
        enabled=False,
        threshold=1,
        window=60,
        tiers=[3, 3, 4],
        scope="site",
    )
    reporter.pass_(
        "automatic bans escalate through same-day tiers and cap at the highest tier"
    )

    # Event-derived manual ban inherits the event site and a 24h default TTL.
    events = _wait_events(
        client,
        site_b["id"],
        lambda items: any(item.get("trusted_client_ip") for item in items),
        stage="",
    )
    event_id = next(
        item["event_id"] for item in events if item.get("trusted_client_ip")
    )
    event_ban = client.post(
        f"/api/v1/events/{event_id}/ban",
        {"note": "event e2e"},
        expect=201,
    ).json()
    reporter.require_eq(event_ban["cidr"], "127.0.0.1", "event ban normalized IP")
    reporter.require_eq(event_ban["scope"], "site", "event ban default scope")
    reporter.require_eq(
        event_ban["site_id"],
        site_b["id"],
        "event ban inherited site",
    )
    reporter.require(bool(event_ban.get("expires_at")), "event ban default TTL")
    reporter.require_eq(
        _http(http_port, "b.ban.test").status,
        403,
        "event ban blocks immediately",
    )
    event_etag = client.get(f"/api/v1/bans/{event_ban['id']}").header("etag")
    client.request(
        "DELETE",
        f"/api/v1/bans/{event_ban['id']}",
        headers={"If-Match": event_etag},
        expect=204,
    )
    reporter.require_eq(
        _http(http_port, "b.ban.test").status,
        200,
        "event ban lifted after delete",
    )
    reporter.pass_(
        "event-derived ban defaults to the event site with a finite TTL"
    )

    # Manual ban TTL expiry: enforcement ends without an explicit unban.
    ttl_rule = client.post(
        "/api/v1/bans",
        {
            "scope": "site",
            "site_id": site_b["id"],
            "cidr": "127.0.0.1",
            "note": "ttl e2e",
            "expires_at": _rfc3339_in(4),
        },
        expect=201,
    ).json()
    reporter.require_eq(
        _http(http_port, "b.ban.test").status,
        403,
        "TTL ban blocks before expiry",
    )
    _wait_unbanned(http_port, "b.ban.test", timeout=10.0)
    expired = client.get(f"/api/v1/bans/{ttl_rule['id']}").json()
    reporter.require_eq(expired.get("expired"), True, "expired manual rule marker")
    ttl_etag = client.get(f"/api/v1/bans/{ttl_rule['id']}").header("etag")
    client.request(
        "DELETE",
        f"/api/v1/bans/{ttl_rule['id']}",
        headers={"If-Match": ttl_etag},
        expect=204,
    )
    reporter.pass_("manual bans expire after the configured TTL")

    # Global scope auto ban.
    _put_policy(
        client,
        enabled=True,
        threshold=2,
        window=60,
        tiers=[60, 120, 180],
        scope="global",
    )
    _http(http_port, "b.ban.test", SQLI_PATH)
    _http(http_port, "b.ban.test", SQLI_PATH)
    reporter.require_eq(_http(http_port, "b.ban.test").status, 403, "global auto ban blocks B")
    reporter.require_eq(_http(http_port, "cc.ban.test").status, 403, "global auto ban blocks CC site")
    reporter.require_eq(
        _http(http_port, "plain.ban.test").status,
        403,
        "plain allowlist does not exempt global auto bans",
    )
    reporter.require_eq(
        _http(http_port, "a.ban.test").status,
        200,
        "site A allowlist bypass_ban also exempts global auto bans on A",
    )
    reporter.require_eq(_http(http_port, "obs.ban.test").status, 200, "global ban does not block observe")
    global_auto = _auto_for(_active(client), None)
    reporter.require(
        any(entry.get("scope") == "global" and not entry.get("site_id") for entry in global_auto),
        "global auto entry visible",
    )
    client.post(
        "/api/v1/bans/active/unban",
        {"scope": "global", "ip": "127.0.0.1"},
        expect=204,
    )
    reporter.require_eq(_http(http_port, "b.ban.test").status, 200, "B allowed after global unban")
    reporter.require_eq(
        _http(http_port, "plain.ban.test").status,
        200,
        "plain allowlist site allowed after global unban",
    )
    reporter.pass_("global scope auto ban covers all enforce sites and can be lifted")

    # CC does not participate in auto-ban counting.
    _put_policy(
        client,
        enabled=True,
        threshold=1,
        window=60,
        tiers=[60, 120, 180],
        scope="site",
    )
    cc1 = _http(http_port, "cc.ban.test", "/cc")
    cc2 = _http(http_port, "cc.ban.test", "/cc")
    reporter.require_eq(cc1.status, 429, "CC rejection status")
    reporter.require_eq(cc2.status, 429, "CC rejection status repeat")
    reporter.require_eq(
        _auto_for(_active(client), site_cc["id"]),
        [],
        "CC rejection must not create an auto ban",
    )
    reporter.require_eq(_http(http_port, "cc.ban.test").status, 200, "CC site safe after CC rejection")
    reporter.pass_("CC blocks do not trigger automatic bans")

    # Observe site never triggers or blocks.
    _http(http_port, "obs.ban.test", SQLI_PATH)
    _http(http_port, "obs.ban.test", SQLI_PATH)
    reporter.require_eq(_auto_for(_active(client), site_obs["id"]), [], "observe site creates no auto ban")
    reporter.require_eq(_http(http_port, "obs.ban.test").status, 200, "observe site never blocks")
    obs_events = _wait_events(
        client,
        site_obs["id"],
        lambda events: len(events) >= 2,
        stage="",
    )
    reporter.require(
        all(event.get("action") == "allow" and event.get("would_block") is True for event in obs_events[:2]),
        "observe events use allow + would_block",
    )
    reporter.pass_("observe sites only record would_block and never trigger bans")

    # Persistence across site save (reload) and container restart.
    _put_policy(
        client,
        enabled=True,
        threshold=2,
        window=60,
        tiers=[600, 1200, 1800],
        scope="site",
    )
    _http(http_port, "b.ban.test", SQLI_PATH)
    _http(http_port, "b.ban.test", SQLI_PATH)
    reporter.require_eq(_http(http_port, "b.ban.test").status, 403, "auto ban B before save")
    manual_a = client.post(
        "/api/v1/bans",
        {"scope": "site", "site_id": site_a["id"], "cidr": "127.0.0.1"},
        expect=201,
    ).json()
    reporter.require_eq(_http(http_port, "a.ban.test").status, 403, "manual A before save")

    site_etag = client.get(f"/api/v1/sites/{site_b['id']}").header("etag")
    payload = fixtures.site_payload(
        host="b.ban.test",
        upstream_port=upstream_port,
        listener_ids=[listener_id],
        name="ban-site-b-renamed",
        common=False,
    )
    client.request(
        "PUT",
        f"/api/v1/sites/{site_b['id']}",
        json_body=payload,
        headers={"If-Match": site_etag},
        expect=200,
    )
    reporter.require_eq(_http(http_port, "a.ban.test").status, 403, "manual A persists across site save")
    reporter.require_eq(_http(http_port, "b.ban.test").status, 403, "auto B persists across site save")

    appliance.restart()
    client = harness.ControlClient(f"http://127.0.0.1:{control_port}", reporter)
    client.login(password)
    reporter.require_eq(_http(http_port, "a.ban.test").status, 403, "manual A persists across restart")
    reporter.require_eq(_http(http_port, "b.ban.test").status, 403, "auto B persists across restart")
    reporter.pass_("manual and automatic bans survive site save, reload, and restart")

    # Site deletion cleans site rules/runtime entries.
    manual_cc = client.post(
        "/api/v1/bans",
        {"scope": "site", "site_id": site_cc["id"], "cidr": "198.51.100.0/24"},
        expect=201,
    ).json()
    cc_etag = client.get(f"/api/v1/sites/{site_cc['id']}").header("etag")
    client.request(
        "DELETE",
        f"/api/v1/sites/{site_cc['id']}",
        headers={"If-Match": cc_etag},
        expect=204,
    )
    rules_after = client.get("/api/v1/bans").json()
    reporter.require(
        all(rule["id"] != manual_cc["id"] for rule in rules_after),
        "site delete removes site-scoped manual rules",
    )
    reporter.pass_("deleting a site removes its site-scoped ban rules")

    # Status, metrics, and audit observability.
    status = harness.http_request(
        "GET", f"http://127.0.0.1:{status_port}/__waf/status"
    ).json()
    reporter.require_eq(status.get("ban_zone_configured"), True, "status ban_zone_configured")
    reporter.require_eq(status.get("ban_zone_name"), "waf_ban", "status ban zone name")
    reporter.require(
        int(status.get("ban_zone_capacity") or 0) > 0,
        "status ban zone capacity",
    )
    metrics = harness.http_request(
        "GET", f"http://127.0.0.1:{status_port}/__waf/metrics"
    ).text
    for metric in (
        "waf_ban_rejections_total",
        "waf_auto_ban_triggered_total",
        "waf_ban_zone_full_total",
        "waf_requests_total",
    ):
        reporter.require(metric in metrics, f"metrics include {metric}")
    audit = (
        client.get("/api/v1/audit-logs?limit=200").json().get("audit_logs") or []
    )
    actions = {str(entry.get("action")) for entry in audit}
    reporter.require(
        "ban.create" in actions and "ban_policy.update" in actions,
        "audit logs include ban operations",
    )
    reporter.pass_("status, metrics, and audit expose ban state")

    # Cleanup remaining manual rule for A.
    etag = client.get(f"/api/v1/bans/{manual_a['id']}").header("etag")
    client.request(
        "DELETE",
        f"/api/v1/bans/{manual_a['id']}",
        headers={"If-Match": etag},
        expect=204,
    )
