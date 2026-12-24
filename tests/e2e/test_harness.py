"""Pure unit tests for the E2E harness helpers."""

from __future__ import annotations

import os
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from io import StringIO
from pathlib import Path
from unittest import mock

from tests.e2e import fixtures, harness
from tests.e2e.reporting import Reporter, ScenarioFailure


class PolicyFixtureTests(unittest.TestCase):
    def test_phase0_policy_shapes(self) -> None:
        policy = fixtures.phase0_policy()
        self.assertEqual(
            [site["id"] for site in policy["sites"]],
            ["site_enforce", "site_observe", "site_allow"],
        )
        self.assertEqual(
            policy["sites"][0]["rules"][0]["literal"],
            "waf-e2e-block",
        )

    def test_geoip_policy_disables_common_and_vuln(self) -> None:
        policy = fixtures.geoip_policy()
        self.assertEqual(len(policy["sites"]), 5)
        geo = policy["sites"][0]["policy"]["geo"]
        self.assertTrue(geo["enabled"])
        self.assertEqual(geo["countries"], ["US"])
        waf = policy["sites"][0]["policy"]["waf"]
        self.assertFalse(waf["common"]["enabled"])
        self.assertFalse(waf["vuln"]["enabled"])

    def test_bench_policy_accepts_tokens(self) -> None:
        policy = fixtures.bench_policy("allow", "block", "observe")
        rules = [
            site["rules"][0]["literal"] for site in policy["sites"][:3]
        ]
        self.assertEqual(rules, ["allow", "block", "observe"])

    def test_event_payload_contains_required_schema(self) -> None:
        payload = fixtures.seed_event_payload(
            event_id="evt_test",
            rule_id="rule.test",
            path="/test",
            matched_text="match",
        )
        document = __import__("json").loads(payload)
        self.assertEqual(document["schema_version"], 1)
        self.assertEqual(document["request"]["user_agent"], "Mozilla/5.0 E2E Browser")
        self.assertEqual(document["hits"][0]["matched_text"], "match")

    def test_unknown_country_mmdb_has_maxmind_marker(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "unknown.mmdb"
            fixtures.write_unknown_country_mmdb(path)
            data = path.read_bytes()
            self.assertGreater(len(data), 0)
            self.assertIn(b"\xab\xcd\xefMaxMind.com", data)

    def test_site_payload_builds_optional_fields_and_custom_rules(self) -> None:
        payload = fixtures.site_payload(
            name="site-a",
            listener_ids=["listener-b", "listener-a", ""],
            certificate_id="cert-1",
            host="site.example.test",
            upstream_port=9000,
            rule_ids=["rule.one"],
            block_level="medium",
        )
        self.assertEqual(payload["listener_ids"], ["listener-a", "listener-b"])
        self.assertEqual(payload["name"], "site-a")
        self.assertEqual(payload["certificate_id"], "cert-1")
        self.assertEqual(
            payload["upstream"]["servers"][0]["address"],
            "127.0.0.1:9000",
        )
        vuln = payload["policy"]["waf"]["vuln"]
        self.assertTrue(vuln["enabled"])
        self.assertEqual(
            vuln["custom_rules"],
            [{"rule_id": "rule.one", "enabled": True, "mode": "block"}],
        )
        self.assertEqual(
            payload["policy"]["waf"]["common"]["block_level"],
            "medium",
        )

    def test_site_payload_omits_empty_optional_fields(self) -> None:
        payload = fixtures.site_payload(
            listener_ids=["listener-a"],
            host="site.example.test",
            upstream_port=9000,
            common=False,
            vuln=False,
        )
        self.assertNotIn("name", payload)
        self.assertNotIn("certificate_id", payload)
        self.assertFalse(payload["policy"]["waf"]["vuln"]["enabled"])


class HarnessUnitTests(unittest.TestCase):
    def test_allocate_ports_are_distinct_and_exclude_requested(self) -> None:
        ports = harness.allocate_ports(4, exclude={8080, 8443})
        self.assertEqual(len(ports), 4)
        self.assertEqual(len(set(ports)), 4)
        self.assertNotIn(8080, ports)
        self.assertNotIn(8443, ports)

    def test_sanitized_env_strips_waf_and_compose(self) -> None:
        original = dict(os.environ)
        try:
            os.environ["WAF_TEST_ONLY"] = "secret"
            os.environ["COMPOSE_PROJECT_NAME"] = "ambient"
            env = harness.sanitized_env({"WAF_CONTROL_PORT": "9000"})
            self.assertNotIn("WAF_TEST_ONLY", env)
            self.assertNotIn("COMPOSE_PROJECT_NAME", env)
            self.assertEqual(env["WAF_CONTROL_PORT"], "9000")
        finally:
            os.environ.clear()
            os.environ.update(original)

    def test_wait_for_retries_until_true(self) -> None:
        attempts = {"count": 0}

        def probe() -> bool:
            attempts["count"] += 1
            return attempts["count"] >= 3

        self.assertTrue(
            harness.wait_for(probe, timeout=1, interval=0.01, message="test"),
        )
        self.assertEqual(attempts["count"], 3)

    def test_http_request_round_trip(self) -> None:
        ports = harness.allocate_ports(1)
        url = f"http://127.0.0.1:{ports[0]}/check"
        with harness.LocalUpstream(ports[0]):
            result = harness.http_request("POST", url, body="payload")
        self.assertEqual(result.status, 200)
        self.assertEqual(result.text, "upstream-ok\n")
        self.assertEqual(result.header("content-type"), "text/plain")

    def test_local_upstream_echo_reports_headers_and_body_length(self) -> None:
        ports = harness.allocate_ports(1)
        url = f"http://127.0.0.1:{ports[0]}/__waf/echo"
        with harness.LocalUpstream(ports[0]):
            result = harness.http_request(
                "POST",
                url,
                headers={"X-Test": "value", "Host": "echo.example.test"},
                body=b"abcdef",
            )
        self.assertEqual(result.status, 200)
        payload = result.json()
        self.assertEqual(payload["method"], "POST")
        self.assertEqual(payload["headers"]["x-test"], "value")
        self.assertEqual(payload["headers"]["host"], "echo.example.test")
        self.assertEqual(payload["body_length"], 6)

    def test_reporter_fail_raises_and_counts(self) -> None:
        reporter = Reporter("unit")
        reporter.pass_("ok")
        with self.assertRaises(ScenarioFailure):
            reporter.fail("bad")
        self.assertEqual(reporter.passes, 1)
        self.assertEqual(len(reporter.failures), 1)
        self.assertEqual(reporter.skips, [])

    def test_json_field_assertion(self) -> None:
        fixtures.assert_json_fields(
            {"a": {"b": [{"c": 1}]}},
            {"a.b.0.c": 1},
        )
        with self.assertRaises(AssertionError):
            fixtures.assert_json_fields({"a": 1}, {"a": 2})

    def test_docker_gate_reports_skip_once_and_fails_when_required(self) -> None:
        reporter = Reporter("unit")
        with mock.patch.object(
            harness,
            "docker_available",
            return_value=(False, "Docker Compose plugin is not available"),
        ):
            stdout = StringIO()
            stderr = StringIO()
            with redirect_stdout(stdout), redirect_stderr(stderr):
                reason = harness.docker_gate(reporter, required=False)
            self.assertEqual(reason, "Docker Compose plugin is not available")
            self.assertEqual(stdout.getvalue().count("SKIP:"), 1)
            self.assertEqual(stderr.getvalue(), "")

            stdout = StringIO()
            stderr = StringIO()
            with redirect_stdout(stdout), redirect_stderr(stderr):
                reason = harness.docker_gate(reporter, required=True)
            self.assertEqual(reason, "Docker Compose plugin is not available")
            self.assertEqual(stdout.getvalue().count("SKIP:"), 1)
            self.assertIn("FAIL: --require", stderr.getvalue())


if __name__ == "__main__":
    unittest.main()
