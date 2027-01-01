"""Containerized Web UI E2E driven by Python Playwright on the host."""

from __future__ import annotations

import argparse
import json
import os
import shutil
import sys
import tempfile
from pathlib import Path

from .. import fixtures, harness, webui_browser
from ..cli import run_cli
from ..reporting import Reporter, ScenarioFailure, ScenarioSkip


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="scripts/e2e-web-ui.py",
        description=(
            "Launch the containerized appliance console and drive it with "
            "Python Playwright on the host: login, SPA routes, site creation, "
            "global and site block pages, ban list/config and event-detail "
            "bans, events, archive downloads, retention settings, audit, "
            "syslog forwarding, and system pages."
        ),
        epilog=(
            "SKIP semantics: missing Docker or Playwright browser prerequisites "
            "prints an explicit SKIP and exits 0; an explicitly configured but "
            "broken CHROME_BIN fails. Install Python dependencies with "
            "'python3 -m pip install -r tests/webui/requirements.txt' and a "
            "browser with 'python3 -m playwright install chromium'. "
            "Environment: CHROME_BIN, WEB_UI_PORT, PLAYWRIGHT_BROWSERS_PATH."
        ),
    )
    parser.add_argument("--chrome-bin", default=os.environ.get("CHROME_BIN", ""))
    parser.add_argument(
        "--port",
        type=int,
        default=0,
    )
    parser.add_argument(
        "--require",
        action="store_true",
        help=(
            "Fail when Docker Compose or Playwright browser prerequisites "
            "are unavailable"
        ),
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = _build_parser()
    args = parser.parse_args(argv)
    reporter = Reporter("web-ui")
    explicit_chrome = args.chrome_bin
    port = args.port
    env_port = os.environ.get("WEB_UI_PORT", "").strip()
    if port == 0 and env_port:
        if not env_port.isdigit():
            parser.print_usage(sys.stderr)
            print(
                "FAIL: WEB_UI_PORT/--port must be an integer between 1 and 65535",
                file=sys.stderr,
            )
            _summary("FAIL", reporter.passes, "invalid port")
            return 2
        port = int(env_port)
    if port and not (1 <= port <= 65535):
        parser.print_usage(sys.stderr)
        print(
            "FAIL: WEB_UI_PORT/--port must be an integer between 1 and 65535",
            file=sys.stderr,
        )
        _summary("FAIL", reporter.passes, "invalid port")
        return 2
    if explicit_chrome and not _resolve_executable(explicit_chrome):
        print(
            f"FAIL: CHROME_BIN is set to {explicit_chrome!r} "
            "but it is not an executable file",
            file=sys.stderr,
        )
        _summary("FAIL", reporter.passes, "bad CHROME_BIN")
        return 1
    try:
        reason = harness.docker_gate(reporter, required=args.require)
        if reason is not None:
            if args.require:
                _summary("FAIL", reporter.passes, reason)
                return 1
            _summary("SKIP", reporter.passes, reason)
            return 0
        webui_browser.ensure_playwright_available()
        _run(
            reporter,
            control_port=port,
            explicit_chrome=explicit_chrome,
            require=args.require,
        )
    except webui_browser.BrowserUnavailable as exc:
        reporter.skip(str(exc))
        if args.require:
            print(
                f"FAIL: --require was set but browser prerequisites are "
                f"unavailable ({exc})",
                file=sys.stderr,
            )
            _summary("FAIL", reporter.passes, str(exc))
            return 1
        _summary("SKIP", reporter.passes, str(exc))
        return 0
    except ScenarioFailure:
        _summary("FAIL", reporter.passes)
        return 1
    except ScenarioSkip as exc:
        _summary("SKIP", reporter.passes, str(exc))
        return 0
    _summary("PASS", reporter.passes)
    return 0


def _summary(status: str, passes: int, detail: str = "") -> None:
    if status == "PASS":
        print(f"E2E web UI result: PASS ({passes} checks passed)")
    elif status == "SKIP":
        print(f"E2E web UI result: SKIP ({detail})")
    else:
        print(
            f"E2E web UI result: FAIL ({passes} checks passed before failure)",
            file=sys.stderr,
        )


def _resolve_executable(candidate: str) -> str | None:
    if not candidate:
        return None
    if "/" in candidate:
        path = Path(candidate).expanduser()
        if path.is_file() and os.access(path, os.X_OK):
            return str(path)
        return None
    return shutil.which(candidate)


def _run(
    reporter: Reporter,
    *,
    control_port: int,
    explicit_chrome: str,
    require: bool,
) -> None:
    tmp = Path(tempfile.mkdtemp(prefix="waf-web-ui-e2e-")).resolve()
    state_dir = tmp / "run"
    state_dir.mkdir(parents=True)
    state_dir.chmod(0o777)
    try:
        if control_port == 0:
            control_port, status_port, listener_port, feedback_port = harness.allocate_ports(4)
        else:
            status_port, listener_port, feedback_port = harness.allocate_ports(
                3,
                exclude={control_port},
            )
        password = ""
        with harness.LocalFeedbackReceiver(feedback_port) as feedback_receiver:
            with harness.ImageBuilder(
                reporter,
                tmp,
                build_args={
                    "WAF_FEEDBACK_DEFAULT_URL": feedback_receiver.url,
                },
            ) as image:
                with harness.ComposeAppliance(
                    reporter,
                    image=image.image,
                    control_port=control_port,
                    status_port=status_port,
                    extra_volumes=[f"{state_dir}:/run/waf-events"],
                    tmp_prefix="waf-web-ui-work",
                ) as appliance:
                    password = appliance.read_initial_password()
                    client = harness.ControlClient(
                        f"http://127.0.0.1:{control_port}",
                        reporter,
                    )
                    client.login(password)
                    _import_test_rule_catalog(reporter, client)
                    _verify_spa_shell(reporter, control_port)
                    _create_listener(reporter, client, listener_port)
                    _seed_event(
                        reporter,
                        appliance,
                        client,
                        state_dir,
                        control_port=control_port,
                    )
                    _run_browser_flow(
                        reporter,
                        tmp,
                        control_port=control_port,
                        explicit_chrome=explicit_chrome,
                        password=password,
                        listener_port=listener_port,
                        feedback_destination=feedback_receiver.destination,
                        require=require,
                    )
                    _verify_feedback_capture(
                        reporter,
                        feedback_receiver,
                    )
                    _verify_persisted_state(
                        reporter,
                        appliance,
                        client,
                        password=password,
                        listener_port=listener_port,
                        browser_result=tmp / "browser-result.json",
                    )
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def _run_browser_flow(
    reporter: Reporter,
    tmp: Path,
    *,
    control_port: int,
    explicit_chrome: str,
    password: str,
    listener_port: int,
    feedback_destination: str,
    require: bool,
) -> None:
    result_path = tmp / "browser-result.json"
    try:
        result = webui_browser.run_web_ui_flow(
            base_url=f"http://127.0.0.1:{control_port}",
            username="admin",
            password=password,
            site_name="e2e_web_site",
            site_host="e2e.example.test",
            site_url=f"http://e2e.example.test:{listener_port}",
            seed_rule_id="e2e.web.ui.seed",
            seed_path="/e2e-seeded-attack",
            seed_match_text="union select",
            feedback_destination=feedback_destination,
            timeout_ms=30000,
            chrome_bin=explicit_chrome,
            on_browser_launched=lambda desc: reporter.pass_(
                f"launched real headless browser via {desc}"
            ),
        )
    except webui_browser.BrowserUnavailable as exc:
        reporter.skip(str(exc))
        if require:
            reporter.fail(
                "--require was set but browser prerequisites are unavailable: "
                f"{exc}"
            )
        raise ScenarioSkip(str(exc)) from exc
    except webui_browser.BrowserLaunchError as exc:
        reporter.fail(str(exc))
    result_path.write_text(
        json.dumps(result.as_json(), indent=2) + "\n",
        encoding="utf-8",
    )
    for item in result.assertions:
        reporter.pass_(str(item))
    if result.failures:
        reporter.fail(str(result.failures[0]))


def _verify_feedback_capture(
    reporter: Reporter,
    receiver: harness.LocalFeedbackReceiver,
) -> None:
    reporter.require_eq(
        len(receiver.requests),
        1,
        "real browser submitted exactly one feedback request",
    )
    request = receiver.requests[0]
    reporter.require_eq(
        request.get("path"),
        "/api/v1/feedback",
        "feedback capture path",
    )
    headers = request.get("headers") or {}
    reporter.require(
        str(headers.get("content-type", "")).startswith("application/json"),
        "feedback capture content type",
    )
    reporter.require(
        len(str(headers.get("idempotency-key", ""))) >= 16,
        "feedback capture idempotency key",
    )
    payload = request.get("json")
    reporter.require(
        isinstance(payload, dict),
        "feedback capture body must be a JSON object",
    )
    reporter.require_eq(
        payload.get("schema_version"),
        1,
        "feedback capture schema version",
    )
    reporter.require_eq(
        payload.get("rule_id"),
        "e2e.web.ui.seed",
        "feedback capture rule id",
    )
    reporter.require_eq(
        payload.get("contact_email"),
        "feedback-e2e@example.com",
        "feedback capture optional email",
    )
    for key in ("host", "site_id", "event_id", "request_id", "headers", "client_ip"):
        reporter.require(
            key not in payload,
            f"feedback capture must not include {key}",
        )
    raw = request.get("body") or b""
    reporter.require(
        b"e2e.example.test" not in raw,
        "feedback capture must not include request Host",
    )
    reporter.require(
        b"e2e-secret-token" not in raw
        and b"[REDACTED]" in raw,
        "feedback capture must preserve redaction and exclude seed credential",
    )
    reporter.pass_(
        "browser feedback reached the fixed endpoint with Host-free redacted payload"
    )


def _verify_spa_shell(reporter: Reporter, control_port: int) -> None:
    base = f"http://127.0.0.1:{control_port}"
    for path, name in (("/healthz", "healthz"), ("/", "console /"), ("/system", "SPA /system")):
        result = harness.http_get(base + path)
        reporter.require_eq(result.status, 200, f"{name} status")
    index = harness.http_get(base + "/system")
    reporter.require(
        '<div id="root">' in index.text,
        "control /system did not serve the built console index",
    )
    unauth = harness.http_get(base + "/api/v1/sites")
    reporter.require_eq(unauth.status, 401, "unauthenticated sites status")
    reporter.pass_(
        "control /healthz, /, and SPA fallback /system returned 200; API rejects unauthenticated requests"
    )


def _import_test_rule_catalog(
    reporter: Reporter,
    client: harness.ControlClient,
) -> None:
    """Load the public test catalog so vulnerability-family UI has rules."""

    package_path = harness.repo_root() / "rules" / "testdata" / "rule-package.json"
    package_json = package_path.read_text(encoding="utf-8")
    client.request(
        "PUT",
        "/api/v1/rule-catalog",
        body=package_json,
        headers={"Content-Type": "application/json"},
        expect=200,
    )
    reporter.pass_("imported public test rule catalog for vulnerability policy UI")


def _create_listener(
    reporter: Reporter,
    client: harness.ControlClient,
    listener_port: int,
) -> None:
    listener = client.post(
        "/api/v1/listeners",
        {"port": listener_port, "protocol": "http"},
        expect=201,
    ).json()
    reporter.require_eq(listener.get("protocol"), "http", "listener protocol")
    reporter.require_eq(listener.get("port"), listener_port, "listener port")
    reporter.require_eq(
        listener.get("bind_address"),
        "",
        "listener bind_address",
    )
    reporter.require(
        str(listener.get("id", "")).startswith("listener_"),
        "listener id prefix",
    )
    reporter.pass_("temporary wildcard listener created through the API")


def _seed_event(
    reporter: Reporter,
    appliance: harness.ComposeAppliance,
    client: harness.ControlClient,
    state_dir: Path,
    *,
    control_port: int,
) -> None:
    seed_event_id = "evt_e2e_web_ui_001"
    seed_rule_id = "e2e.web.ui.seed"
    seed_path = "/e2e-seeded-attack"
    seed_match_text = "union select Bearer e2e-secret-token"
    try:
        harness.wait_for(
            lambda: appliance.exec(
                "test",
                "-S",
                "/run/waf-events/events.sock",
                check=False,
            ).returncode
            == 0,
            timeout=20,
            message="container logd event socket",
        )
    except TimeoutError:
        reporter.fail("container logd event socket was not created")
    appliance.exec("chmod", "0777", "/run/waf-events")
    appliance.exec("chmod", "0666", "/run/waf-events/events.sock")
    socket_path = state_dir / "events.sock"
    reporter.require(socket_path.exists(), "host cannot see container event socket")
    payload = fixtures.seed_event_payload(
        event_id=seed_event_id,
        rule_id=seed_rule_id,
        path=seed_path,
        matched_text=seed_match_text,
    )
    fixtures.send_unix_datagram(socket_path, payload)

    def visible() -> bool:
        result = client.get(
            f"/api/v1/events?event_id={seed_event_id}&limit=10",
        )
        if result.status != 200:
            return False
        events = result.json().get("events") or []
        return (
            len(events) == 1
            and events[0].get("event_id") == seed_event_id
            and events[0].get("rule_id") == seed_rule_id
            and events[0].get("path") == seed_path
            and events[0].get("action") == "block"
        )

    try:
        harness.wait_for(visible, timeout=15, message="seeded event visibility")
    except TimeoutError:
        reporter.fail("seeded logd event was not readable through /api/v1/events")
    try:
        harness.wait_for(
            lambda: appliance.exec_shell(
                "ls /var/log/waf/events/*/*.jsonl.zst >/dev/null 2>&1",
                check=False,
            ).returncode
            == 0,
            timeout=10,
            message="seeded event archive file",
        )
    except TimeoutError:
        reporter.fail("seeded logd event did not produce a JSONL.zst archive")
    reporter.pass_("seeded logd event persisted and is readable through /api/v1/events")


def _verify_persisted_state(
    reporter: Reporter,
    appliance: harness.ComposeAppliance,
    client: harness.ControlClient,
    *,
    password: str,
    listener_port: int,
    browser_result: Path,
) -> None:
    sites = client.get("/api/v1/sites").json()
    matches = [
        site for site in sites if isinstance(site, dict) and site.get("name") == "e2e_web_site"
    ]
    reporter.require_eq(len(matches), 1, "UI-created site count")
    site = matches[0]
    reporter.require(
        str(site.get("id", "")).startswith("site_"),
        "site id prefix",
    )
    reporter.require_eq(site.get("mode"), "enforce", "site mode")
    reporter.require_eq(site.get("fail_mode"), "open", "site fail_mode")
    reporter.require_eq(site.get("block_level"), "medium", "site block_level")
    reporter.require_eq(site.get("host"), "e2e.example.test", "site host")
    reporter.require_eq(
        site.get("url"),
        f"http://e2e.example.test:{listener_port}",
        "site url",
    )
    reporter.pass_("UI-created site e2e_web_site is persisted in GET /api/v1/sites")

    block_page = client.get("/api/v1/block-page").json()
    reporter.require_eq(block_page.get("enabled"), True, "global block page enabled")
    reporter.require_eq(
        (
            (block_page.get("pages") or {}).get("default") or {}
        ).get("html"),
        "<h1>global-page-e2e</h1>",
        "global block page default html",
    )
    site_detail = client.get(f"/api/v1/sites/{site['id']}").json()
    reporter.require_eq(
        site_detail.get("client_max_body_size"),
        0,
        "site client_max_body_size from Web UI",
    )
    reporter.require_eq(
        site_detail.get("request_headers"),
        [
            {"name": "X-Real-IP", "value": "$remote_addr"},
            {"name": "X-Forwarded-For", "value": "$remote_addr"},
            {"name": "X-Forwarded-Proto", "value": "$scheme"},
            {"name": "X-Custom", "value": "hello world"},
        ],
        "site request_headers from Web UI",
    )
    reporter.pass_(
        "upstream request headers and client_max_body_size configured in Web UI persist through the API"
    )
    site_block_page = site_detail.get("block_page") or {}
    reporter.require_eq(
        site_block_page.get("mode"),
        "custom",
        "site block page override mode",
    )
    reporter.require_eq(
        ((site_block_page.get("pages") or {}).get("default") or {}).get("html"),
        "<h1>site-page-e2e</h1>",
        "site block page override html",
    )
    reporter.pass_("global and site block pages persist through the API")

    block_page_audit = client.get(
        "/api/v1/audit-logs?action=block_page.update&limit=10"
    ).json()
    block_page_entries = [
        entry
        for entry in (block_page_audit.get("audit_logs") or [])
        if entry.get("action") == "block_page.update"
    ]
    reporter.require(bool(block_page_entries), "block_page.update audit entry missing")
    reporter.require(
        all(entry.get("result") == "success" for entry in block_page_entries),
        "block_page.update audit entry was not successful",
    )
    reporter.pass_("block_page.update audit entries are recorded through the API")

    audit_page = client.get("/api/v1/audit-logs?action=site.create&limit=10").json()
    entries = audit_page.get("audit_logs") or []
    create_entries = [entry for entry in entries if entry.get("action") == "site.create"]
    reporter.require(bool(create_entries), "site.create audit entry missing")
    reporter.require(
        all(entry.get("result") == "success" for entry in create_entries),
        "site.create audit entry was not successful",
    )
    reporter.pass_("site.create audit entry is recorded through /api/v1/audit-logs")

    bans = client.get("/api/v1/bans").json()
    event_bans = [
        rule
        for rule in (bans if isinstance(bans, list) else [])
        if isinstance(rule, dict)
        and rule.get("cidr") == "127.0.0.1"
        and rule.get("scope") == "global"
        and rule.get("note") == "e2e event ban"
    ]
    reporter.require_eq(len(event_bans), 1, "UI-created event ban count")
    reporter.require_eq(event_bans[0].get("enabled"), True, "UI-created event ban enabled")
    reporter.require(bool(event_bans[0].get("expires_at")), "UI-created event ban finite TTL")
    reporter.pass_("event-detail ban persists in GET /api/v1/bans")

    policy = client.get("/api/v1/ban-policy").json()
    reporter.require_eq(policy.get("enabled"), True, "UI-saved ban policy enabled")
    reporter.require_eq(policy.get("threshold"), 3, "UI-saved ban policy threshold")
    reporter.require_eq(policy.get("window_seconds"), 60, "UI-saved ban policy window")
    reporter.require_eq(
        policy.get("tiers_seconds"),
        [300, 3600, 14400],
        "UI-saved ban policy tiers",
    )
    reporter.require_eq(policy.get("ban_scope"), "site", "UI-saved ban policy scope")
    reporter.pass_("ban policy saved through the UI persists in GET /api/v1/ban-policy")

    config_text = appliance.read_text("/etc/waf/waf.yaml")
    reporter.require(
        password not in config_text,
        "temporary admin password plaintext leaked into container config",
    )
    if browser_result.is_file():
        reporter.require(
            password not in browser_result.read_text(encoding="utf-8", errors="replace"),
            "temporary admin password plaintext leaked into browser result",
        )
    logs = appliance.logs(300)
    reporter.require(
        password not in logs,
        "temporary admin password plaintext leaked into container logs",
    )
    reporter.pass_(
        "temporary admin password plaintext is absent from container config and logs"
    )


if __name__ == "__main__":
    raise SystemExit(run_cli(main))
