"""Python Playwright browser flow for the Web UI E2E scenario."""

from __future__ import annotations

import contextlib
import json
import shutil
import time
import urllib.parse
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable

SITE_UPSTREAM = "127.0.0.1:9000"


class BrowserUnavailable(Exception):
    """Raised when Playwright or a usable browser is unavailable."""


class BrowserLaunchError(Exception):
    """Raised when an explicitly configured browser fails to launch."""


class _AssertionFailure(Exception):
    pass


@dataclass
class FlowResult:
    assertions: list[str] = field(default_factory=list)
    failures: list[str] = field(default_factory=list)
    browser: str = ""

    def as_json(self) -> dict[str, Any]:
        return {
            "assertions": self.assertions,
            "failures": self.failures,
            "browser": self.browser,
        }


def _import_playwright() -> tuple[Any, type[Exception], type[Exception]]:
    try:
        from playwright.sync_api import (  # type: ignore[import-not-found]
            Error as PlaywrightError,
            TimeoutError as PlaywrightTimeoutError,
            sync_playwright,
        )
    except ImportError as exc:
        raise BrowserUnavailable(
            "python playwright is not installed; install it with "
            "'python3 -m pip install -r tests/webui/requirements.txt'"
        ) from exc
    return sync_playwright, PlaywrightError, PlaywrightTimeoutError


def ensure_playwright_available() -> None:
    """Import Python Playwright or raise BrowserUnavailable."""

    _import_playwright()


def detect_browser(chrome_bin: str = "") -> str:
    """Launch and close Chromium, returning a description of the chosen browser."""

    sync_playwright, playwright_error, _ = _import_playwright()
    playwright = sync_playwright().start()
    browser = None
    try:
        browser, description = _launch_browser(
            playwright,
            chrome_bin,
            playwright_error,
        )
        return description
    finally:
        if browser is not None:
            with contextlib.suppress(Exception):
                browser.close()
        with contextlib.suppress(Exception):
            playwright.stop()


def _launch_browser(
    playwright: Any,
    chrome_bin: str,
    playwright_error: type[Exception],
) -> tuple[Any, str]:
    args = ["--no-proxy-server", "--disable-dev-shm-usage"]
    if chrome_bin:
        try:
            browser = playwright.chromium.launch(
                executable_path=chrome_bin,
                headless=True,
                args=args,
            )
        except playwright_error as exc:
            raise BrowserLaunchError(
                f"explicitly configured CHROME_BIN failed to launch: {exc}"
            ) from exc
        return browser, f"CHROME_BIN ({chrome_bin})"

    for name in (
        "chromium",
        "chromium-browser",
        "google-chrome",
        "google-chrome-stable",
        "chrome",
    ):
        candidate = shutil.which(name)
        if not candidate:
            continue
        try:
            browser = playwright.chromium.launch(
                executable_path=candidate,
                headless=True,
                args=args,
            )
        except playwright_error:
            continue
        return browser, f"{name} in PATH ({candidate})"

    try:
        browser = playwright.chromium.launch(headless=True, args=args)
    except playwright_error as exc:
        raise BrowserUnavailable(
            "no usable Chromium/Chrome found; install the Playwright browser "
            "with 'python3 -m playwright install chromium' or set CHROME_BIN"
        ) from exc
    return browser, "Playwright Chromium"


class _WebUIFlow:
    def __init__(
        self,
        *,
        page: Any,
        context: Any,
        timeout_error: type[Exception],
        result: FlowResult,
        base_url: str,
        username: str,
        password: str,
        site_name: str,
        site_host: str,
        site_url: str,
        seed_rule_id: str,
        seed_path: str,
        seed_match_text: str,
        feedback_destination: str,
        timeout_ms: int,
    ) -> None:
        self.page = page
        self.context = context
        self.timeout_error = timeout_error
        self.result = result
        self.base_url = base_url.rstrip("/")
        self.username = username
        self.site_name = site_name
        self.site_host = site_host
        self.site_url = site_url
        self.seed_rule_id = seed_rule_id
        self.seed_path = seed_path
        self.seed_match_text = seed_match_text
        self.feedback_destination = feedback_destination
        self.timeout_ms = timeout_ms
        self._password = password
        self._origin = urllib.parse.urlsplit(self.base_url)
        self._requests: dict[int, dict[str, Any]] = {}
        self._order: list[dict[str, Any]] = []
        self._page_errors: list[str] = []
        self._console_errors: list[str] = []
        self._attach_listeners()

    def _attach_listeners(self) -> None:
        self.page.on("request", self._on_request)
        self.page.on("response", self._on_response)
        self.page.on("requestfailed", self._on_request_failed)
        self.page.on("pageerror", self._on_page_error)
        self.page.on("console", self._on_console)

    def _on_request(self, request: Any) -> None:
        headers = {
            str(key).lower(): str(value)
            for key, value in request.headers.items()
        }
        record = {
            "url": request.url,
            "method": request.method,
            "status": None,
            "headers": headers,
            "failed": None,
            "aborted": False,
            "request": request,
        }
        self._requests[id(request)] = record
        self._order.append(record)

    def _on_response(self, response: Any) -> None:
        record = self._requests.get(id(response.request))
        if record is not None:
            record["status"] = response.status

    def _on_request_failed(self, request: Any) -> None:
        record = self._requests.get(id(request))
        if record is None:
            return
        failure = request.failure or "requestfailed"
        if "ERR_ABORTED" in failure:
            record["aborted"] = True
        else:
            record["failed"] = failure

    def _on_page_error(self, error: Any) -> None:
        self._page_errors.append(str(error))

    def _on_console(self, message: Any) -> None:
        if message.type == "error":
            self._console_errors.append(message.text or "console.error")

    def _check(self, condition: bool, name: str, detail: str = "") -> None:
        if condition:
            self.result.assertions.append(name)
            return
        message = f"{name}: {detail}" if detail else name
        self.result.failures.append(message)
        raise _AssertionFailure(message)

    def _wait_for(
        self,
        expression: str,
        description: str,
        *,
        arg: Any = None,
        timeout: int | None = None,
    ) -> None:
        try:
            self.page.wait_for_function(
                expression,
                arg=arg,
                timeout=timeout or self.timeout_ms,
            )
        except self.timeout_error as exc:
            raise RuntimeError(f"timed out waiting for {description}") from exc

    def _wait_for_heading_and_text(
        self,
        heading: str,
        needles: list[str],
        description: str,
        *,
        timeout: int | None = None,
    ) -> None:
        self._wait_for(
            """({heading, needles}) => {
                const h = document.querySelector('h1');
                if (!h || h.textContent.trim() !== heading) return false;
                if (document.querySelector('.skeleton')) return false;
                const text = document.body ? document.body.innerText : '';
                return needles.every((needle) => text.includes(needle));
            }""",
            description,
            arg={"heading": heading, "needles": needles},
            timeout=timeout,
        )

    def _evaluate(self, expression: str, arg: Any = None) -> Any:
        return self.page.evaluate(expression, arg)

    def _click(self, selector: str) -> None:
        self.page.locator(selector).first.click(timeout=self.timeout_ms)

    def _fill(self, selector: str, text: str) -> None:
        self.page.locator(selector).first.fill(text, timeout=self.timeout_ms)

    def _set_checked(self, selector: str, checked: bool) -> None:
        self.page.locator(selector).first.set_checked(
            checked,
            force=True,
            timeout=self.timeout_ms,
        )

    def _navigate(self, url: str) -> None:
        self.page.goto(url, wait_until="load", timeout=self.timeout_ms)
        self._wait_for(
            "(url) => document.readyState === 'complete' && location.href.startsWith(url)",
            f"navigation to {url}",
            arg=url,
        )

    def _reload(self) -> None:
        self.page.reload(wait_until="load", timeout=self.timeout_ms)
        self._wait_for(
            "() => document.readyState === 'complete'",
            "page reload",
        )

    def _same_origin_path(self, url: str) -> str | None:
        parsed = urllib.parse.urlsplit(url)
        if (
            parsed.scheme != self._origin.scheme
            or parsed.netloc != self._origin.netloc
        ):
            return None
        return parsed.path

    def _requests_matching(self, method: str, pathname: str) -> list[dict[str, Any]]:
        out = []
        for record in self._order:
            if self._same_origin_path(record["url"]) != pathname:
                continue
            if method and record["method"] != method:
                continue
            out.append(record)
        return out

    def _check_request_ok(
        self,
        method: str,
        pathname: str,
        expected: int,
        name: str,
    ) -> dict[str, Any] | None:
        records = self._requests_matching(method, pathname)
        matched = next(
            (record for record in records if record["status"] == expected),
            None,
        )
        self._check(matched is not None, name)
        return matched

    def run(self) -> None:
        self._verify_login()
        self._verify_system_page()
        self._verify_spa_navigation()
        self._create_site()
        self._verify_site_configuration_tabs()
        self._edit_site_block_page()
        self._verify_site_list()
        self._verify_block_pages()
        self._verify_ban_page()
        self._verify_events_page()
        self._verify_events_management_page()
        self._verify_audit_page()
        self._verify_syslog_page()
        self._verify_request_invariants()

    def _verify_login(self) -> None:
        base = self.base_url
        self._navigate(f"{base}/")
        self._wait_for(
            """() => document.querySelector('h1') &&
                document.querySelector('h1').textContent.trim() === '管理员登录' &&
                !!document.querySelector('#login-username') &&
                !!document.querySelector('#login-password')""",
            "login page",
        )
        login_info = self._evaluate(
            """() => {
                const h1 = document.querySelector('h1');
                const user = document.querySelector('#login-username');
                const pass = document.querySelector('#login-password');
                const userLabel = document.querySelector('label[for="login-username"]');
                const passLabel = document.querySelector('label[for="login-password"]');
                const submit = document.querySelector('.login-form button[type="submit"]');
                return {
                    heading: h1 ? h1.textContent.trim() : '',
                    hasUsername: !!user,
                    hasPassword: !!pass,
                    usernameLabel: userLabel ? userLabel.textContent.trim() : '',
                    passwordLabel: passLabel ? passLabel.textContent.trim() : '',
                    submitText: submit ? submit.textContent.trim() : '',
                };
            }"""
        )
        self._check(
            login_info.get("heading") == "管理员登录"
            and login_info.get("hasUsername") is True
            and login_info.get("hasPassword") is True
            and "用户名" in str(login_info.get("usernameLabel", ""))
            and "密码" in str(login_info.get("passwordLabel", ""))
            and "登录" in str(login_info.get("submitText", "")),
            "login page renders heading, username/password fields, and submit button",
            json.dumps(login_info, ensure_ascii=False),
        )

        self._fill("#login-username", self.username)
        self._fill("#login-password", self._password)
        password_length = len(self._password)
        filled = self._evaluate(
            """() => ({
                user: document.querySelector('#login-username').value,
                passLength: document.querySelector('#login-password').value.length,
            })"""
        )
        self._check(
            filled.get("user") == self.username
            and filled.get("passLength") == password_length
            and password_length > 0,
            "login form accepts typed username and password",
            f"user={filled.get('user')!r} passLength={filled.get('passLength')}",
        )
        self._click('.login-form button[type="submit"]')
        self._password = ""

        self._wait_for_heading_and_text(
            "总览",
            [
                "系统健康",
                "服务正常",
                "还没有防护站点",
                "请求总数",
                "攻击事件",
                "规则更新",
                "请求与拦截趋势",
            ],
            "authenticated Overview with real API data",
        )
        overview_state = self._evaluate(
            """() => ({
                errors: document.querySelectorAll('.error-state').length,
                kpis: document.querySelectorAll('.overview-kpi').length,
                attention: document.querySelectorAll('.attention-section').length,
            })"""
        )
        self._check(
            overview_state.get("errors") == 0
            and overview_state.get("kpis") == 6
            and self._evaluate("() => location.pathname") == "/",
            "admin login through UI authenticates and Overview renders operator status data",
            f"overview-state={overview_state}",
        )

        cookies = self.context.cookies([f"{base}/"])
        session_cookie = next(
            (cookie for cookie in cookies if cookie.get("name") == "wafd_admin_session"),
            None,
        )
        document_cookie = self._evaluate("() => document.cookie")
        self._check(
            session_cookie is not None
            and session_cookie.get("httpOnly") is True
            and isinstance(session_cookie.get("value"), str)
            and len(session_cookie.get("value", "")) > 0,
            "session cookie wafd_admin_session is set with HttpOnly",
            "session cookie missing or not HttpOnly",
        )
        self._check(
            "wafd_admin_session" not in document_cookie,
            "session cookie is hidden from document.cookie",
        )

    def _verify_system_page(self) -> None:
        base = self.base_url
        self._navigate(f"{base}/system")
        self._wait_for_heading_and_text(
            "系统状态",
            [
                "服务健康",
                "控制存储",
                "规则数据",
                "本地部署器",
                "事件服务",
                "证书服务",
                "认证保护",
                "审计服务",
                "日志外发",
            ],
            "direct deep-link /system",
        )
        deep_link_errors = self._evaluate(
            "() => document.querySelectorAll('.error-state').length"
        )
        self._check(
            deep_link_errors == 0
            and self._evaluate("() => location.pathname") == "/system",
            "direct deep-link load of /system renders system page from SPA fallback",
            f"error-state={deep_link_errors}",
        )

        self._reload()
        self._wait_for_heading_and_text(
            "系统状态",
            [
                "服务健康",
                "控制存储",
                "规则数据",
                "本地部署器",
                "事件服务",
                "证书服务",
                "认证保护",
                "审计服务",
                "日志外发",
            ],
            "reload of /system",
        )
        self._check(
            self._evaluate("() => location.pathname") == "/system"
            and self._evaluate(
                "() => document.querySelector('h1').textContent.trim()"
            )
            == "系统状态",
            "reload keeps the authenticated session and re-renders /system",
        )

    def _verify_spa_navigation(self) -> None:
        self._evaluate(
            "() => { window.__wafE2eSpaMarker = 'kept'; return true; }"
        )
        self._click('nav[aria-label="主导航"] a[href="/sites"]')
        self._wait_for_heading_and_text(
            "防护站点",
            ["还没有防护站点"],
            "client-side navigation to /sites",
        )
        spa_state = self._evaluate(
            """() => ({
                path: location.pathname,
                marker: typeof window.__wafE2eSpaMarker === 'undefined'
                    ? null
                    : window.__wafE2eSpaMarker,
            })"""
        )
        self._check(
            spa_state.get("path") == "/sites" and spa_state.get("marker") == "kept",
            "client-side SPA navigation to /sites works without a document reload",
            json.dumps(spa_state, ensure_ascii=False),
        )

    def _create_site(self) -> None:
        self._click('.page-toolbar-actions a[href="/sites/new"]')
        self._wait_for(
            """() => document.querySelector('h1')?.textContent.trim() === '新建防护站点'
                && !!document.querySelector('#site-name')""",
            "new protected site form",
        )
        self._fill("#site-name", self.site_name)
        site_input = self._evaluate(
            "() => document.querySelector('#site-name').value"
        )
        self._check(
            site_input == self.site_name,
            "site creation form accepts the typed site name",
            f"value={site_input!r}",
        )
        basic_form = self._evaluate(
            """() => {
                const boxes = [...document.querySelectorAll(
                    '[aria-label="选择监听器"] input[type="checkbox"]'
                )];
                const certificate = document.querySelector('#site-certificate');
                return {
                    listenerCount: boxes.length,
                    firstListenerChecked: !!boxes[0] && boxes[0].checked,
                    certificateDisabled: !!certificate && certificate.disabled,
                };
            }"""
        )
        self._check(
            basic_form.get("listenerCount", 0) > 0
            and basic_form.get("firstListenerChecked") is True
            and basic_form.get("certificateDisabled") is True,
            "new site form preselects the HTTP listener and disables TLS certificate selection",
            json.dumps(basic_form, ensure_ascii=False),
        )
        self._fill("#site-host", self.site_host)
        self._fill('input[id^="site-server-address-"]', SITE_UPSTREAM)
        default_options = self._evaluate(
            """() => {
                const clientMax = document.querySelector('#site-client-max-body-size');
                const names = [...document.querySelectorAll(
                    'input[id^="site-request-header-name-"]'
                )].map((input) => input.value);
                const values = [...document.querySelectorAll(
                    'input[id^="site-request-header-value-"]'
                )].map((input) => input.value);
                return {
                    clientMax: clientMax ? clientMax.value : null,
                    names,
                    values,
                };
            }"""
        )
        self._check(
            default_options.get("clientMax") == "16777216"
            and default_options.get("names")
            == ["X-Real-IP", "X-Forwarded-For", "X-Forwarded-Proto"]
            and default_options.get("values")
            == ["$remote_addr", "$remote_addr", "$scheme"],
            "new site form exposes editable default request headers and client_max_body_size",
            json.dumps(default_options, ensure_ascii=False),
        )
        self._fill("#site-client-max-body-size", "0")
        self.page.get_by_role(
            "button",
            name="添加请求头",
        ).click(timeout=self.timeout_ms)
        header_names = self.page.locator('input[id^="site-request-header-name-"]')
        header_values = self.page.locator('input[id^="site-request-header-value-"]')
        header_names.nth(3).fill("Host", timeout=self.timeout_ms)
        self._wait_for(
            """() => document.body.innerText.includes('该请求头为系统保留，不能覆盖。')
                && [...document.querySelectorAll(
                    '[aria-label="保存配置"] button[type="submit"]'
                )].every((button) => button.disabled)""",
            "reserved request header validation",
        )
        header_names.nth(3).fill("X-Custom", timeout=self.timeout_ms)
        header_values.nth(3).fill("hello world", timeout=self.timeout_ms)
        self._check(
            True,
            "site form rejects reserved request headers and accepts custom headers and body limit 0",
        )
        self._wait_for(
            """() => {
                const button = [...document.querySelectorAll(
                    '[aria-label="保存配置"] button[type="submit"]'
                )].find((item) => item.textContent.includes('创建并生效'));
                return !!button && !button.disabled;
            }""",
            "new site form valid and ready to submit",
        )
        self._click('[aria-label="保存配置"] button[type="submit"]')
        self._wait_for(
            """(siteName) => {
                const h = document.querySelector('h1');
                return !!h
                    && h.textContent.trim() === siteName
                    && location.pathname.startsWith('/sites/')
                    && location.pathname !== '/sites/new'
                    && document.body.innerText.includes('当前生效版本 1')
                    && !document.querySelector('.skeleton');
            }""",
            "created site configuration page",
            arg=self.site_name,
        )
        self._check(
            self._evaluate("() => document.querySelector('#site-name').value")
            == self.site_name,
            "site creation saved and immediately activated the site configuration",
        )
    def _verify_site_configuration_tabs(self) -> None:
        tab_labels = self._evaluate(
            """() => [...document.querySelectorAll(
                '[role="tablist"][aria-label="站点配置分区"] [role="tab"]'
            )].map((tab) => tab.textContent.trim())"""
        )
        expected_partition_tabs = ["基础配置", "防护策略", "拦截页面", "高级配置", "历史版本"]
        self._check(
            isinstance(tab_labels, list)
            and all(
                any(text.startswith(label) for text in tab_labels)
                for label in expected_partition_tabs
            )
            and not any(text.startswith("供应商规则") for text in tab_labels),
            "site configuration page splits settings into basic, policy, advanced, and history tabs",
            json.dumps(tab_labels, ensure_ascii=False),
        )
        save_bar = self._evaluate(
            """() => {
                const bar = document.querySelector('[aria-label="保存配置"]');
                const tabs = document.querySelector(
                    '[role="tablist"][aria-label="站点配置分区"]'
                );
                const button = bar ? bar.querySelector('button[type="submit"]') : null;
                return {
                    hasBar: !!bar,
                    hasSave: !!button,
                    beforeTabs: !!(bar && tabs &&
                        (bar.compareDocumentPosition(tabs) & Node.DOCUMENT_POSITION_FOLLOWING)),
                    stickyRemoved: !document.querySelector('.sticky-actions'),
                };
            }"""
        )
        self._check(
            save_bar.get("hasBar") is True
            and save_bar.get("hasSave") is True
            and save_bar.get("beforeTabs") is True
            and save_bar.get("stickyRemoved") is True,
            "save action is placed above the site configuration tabs",
            json.dumps(save_bar, ensure_ascii=False),
        )
        self._click("#site-tab-policy")
        self._wait_for(
            """() => !!document.querySelector(
                '[role="tablist"][aria-label="防护策略分区"]'
            ) && !!document.querySelector('#policy-mode')""",
            "nested protection policy tabs",
        )
        policy_tab_labels = self._evaluate(
            """() => [...document.querySelectorAll(
                '[role="tablist"][aria-label="防护策略分区"] [role="tab"]'
            )].map((tab) => tab.textContent.trim())"""
        )
        expected_policy_tabs = [
            "基础防护",
            "白名单",
            "例外规则",
            "地域策略",
            "CC 限速",
            "HTTP 限制",
            "请求体检查",
            "自定义规则",
        ]
        self._check(
            isinstance(policy_tab_labels, list)
            and all(
                any(text.startswith(label) for text in policy_tab_labels)
                for label in expected_policy_tabs
            )
            and not any(text.startswith("供应商规则") for text in policy_tab_labels),
            "protection policy splits into focused nested tabs",
            json.dumps(policy_tab_labels, ensure_ascii=False),
        )
        self._click("#policy-tab-http")
        self._wait_for(
            """() => !!document.querySelector('#policy-panel-http #http-max-url')
                && !document.querySelector('#policy-mode')""",
            "policy HTTP limits tab",
        )
        self._check(
            True,
            "protection policy HTTP tab shows only HTTP limits and hides basic mode fields",
        )
        self._click("#policy-tab-basics")
        self._wait_for(
            """() => !!document.querySelector('#policy-panel-basics #policy-mode')
                && !!document.querySelector('[aria-label="通用漏洞防护设置"]')
                && !!document.querySelector('[aria-label="漏洞规则设置"]')""",
            "policy basics tab",
        )
        self._check(
            True,
            "protection policy basics tab shows mode, common protection, and vuln rule sections",
        )
        basic_protection = self._evaluate(
            """() => {
                const commonSwitches = document.querySelectorAll(
                    '[aria-label="通用漏洞防护子类"] input[role="switch"]'
                );
                const familyTabs = document.querySelectorAll(
                    '[aria-label="漏洞子类"] [role="tab"]'
                );
                const tabs = [...familyTabs];
                const targetTab = tabs.find((tab) =>
                    (tab.textContent || '').includes('代码注入')
                ) || tabs[0] || null;
                if (targetTab) targetTab.click();
                const vulnRegion = document.querySelector('[aria-label="漏洞规则设置"]');
                const familySwitch = vulnRegion
                    ? [...vulnRegion.querySelectorAll('input[role="switch"]')]
                        .find((item) =>
                            (item.getAttribute('aria-label') || '').startsWith('启用子类：')
                        )
                    : null;
                const details = vulnRegion
                    ? vulnRegion.querySelector('details.vuln-rule-details')
                    : null;
                return {
                    commonSwitches: commonSwitches.length,
                    familyTabs: familyTabs.length,
                    hasFamilySwitch: !!familySwitch,
                    detailsCollapsed: !!details && !details.open,
                    hasSupplierText: document.body.innerText.includes('供应商规则'),
                };
            }"""
        )
        self._check(
            basic_protection.get("commonSwitches", 0) > 0
            and basic_protection.get("familyTabs", 0) > 0
            and basic_protection.get("hasFamilySwitch") is True
            and basic_protection.get("detailsCollapsed") is True
            and basic_protection.get("hasSupplierText") is False,
            "basic protection shows common subcategory switches and collapsed vuln rules by family",
            json.dumps(basic_protection, ensure_ascii=False),
        )
        self._wait_for(
            """() => {
                const details = document.querySelector(
                    '[aria-label="漏洞规则设置"] details.vuln-rule-details'
                );
                return !!details && !details.open;
            }""",
            "vuln rules details collapsed",
        )
        expanded_rules = self._evaluate(
            """() => {
                const details = document.querySelector(
                    '[aria-label="漏洞规则设置"] details.vuln-rule-details'
                );
                if (!details) return { opened: false, switches: 0 };
                const summary = details.querySelector('summary');
                if (summary) summary.click();
                const switches = details.querySelectorAll('input[role="switch"]');
                return {
                    opened: details.open,
                    switches: switches.length,
                    anyEnabledByDefault: [...switches].some((item) => item.checked),
                };
            }"""
        )
        self._check(
            expanded_rules.get("opened") is True
            and expanded_rules.get("switches", 0) > 0
            and expanded_rules.get("anyEnabledByDefault") is True,
            "expanding a vuln subcategory shows its default-enabled rules",
            json.dumps(expanded_rules, ensure_ascii=False),
        )
        self._click("#site-tab-advanced")
        self._wait_for(
            """() => !!document.querySelector('#site-custom-config')
                && !!document.querySelector('pre[aria-label="站点 Nginx 配置"]')""",
            "site advanced tab shows custom config editor and rendered nginx config",
        )
        advanced_config = self._evaluate(
            """(siteHost) => {
                const pre = document.querySelector('pre[aria-label="站点 Nginx 配置"]');
                const text = pre ? pre.textContent : '';
                return {
                    hasServerName: text.includes(`server_name ${siteHost};`),
                    hasWafSite: text.includes('waf_site '),
                    hasTextarea: !!document.querySelector('#site-custom-config'),
                };
            }""",
            self.site_host,
        )
        self._check(
            advanced_config.get("hasServerName") is True
            and advanced_config.get("hasWafSite") is True
            and advanced_config.get("hasTextarea") is True,
            "advanced tab displays the read-only generated site nginx config and custom config input",
            json.dumps(advanced_config, ensure_ascii=False),
        )
        self._click("#site-tab-history")
        self._wait_for(
            """() => !!document.querySelector('#site-tabpanel-history')
                && document.querySelectorAll('#site-tabpanel-history button').length > 0""",
            "site history tab",
        )
        history_open = self._evaluate(
            """() => {
                const buttons = [...document.querySelectorAll('#site-tabpanel-history button')];
                const view = buttons.find((button) =>
                    button.textContent.trim().startsWith('查看')
                    && !button.textContent.includes('Nginx')
                );
                if (!view) return false;
                view.click();
                return true;
            }"""
        )
        self._check(
            history_open is True,
            "history revision view control is available",
        )
        self._wait_for(
            """() => [...document.querySelectorAll('#site-tabpanel-history button')]
                .some((button) => button.textContent.trim() === '查看 Nginx 配置')""",
            "history revision nginx config button",
        )
        self._evaluate(
            """() => {
                const button = [...document.querySelectorAll('#site-tabpanel-history button')]
                    .find((item) => item.textContent.trim() === '查看 Nginx 配置');
                if (button) button.click();
                return !!button;
            }"""
        )
        self._wait_for(
            """() => !!document.querySelector(
                '#site-tabpanel-history pre[aria-label*="Nginx 配置"]'
            )""",
            "history revision nginx config viewer",
        )
        history_config = self._evaluate(
            """() => {
                const pre = document.querySelector(
                    '#site-tabpanel-history pre[aria-label*="Nginx 配置"]'
                );
                return pre ? pre.textContent : '';
            }"""
        )
        self._check(
            isinstance(history_config, str) and "waf_site " in history_config,
            "history tab displays the selected revision nginx config",
        )

    def _edit_site_block_page(self) -> None:
        self._click("#site-tab-block-page")
        self._wait_for(
            """() => !!document.querySelector('#site-tabpanel-block-page')
                && !!document.querySelector('#site-block-page-mode')""",
            "site block page tab",
        )
        initial_mode = self._evaluate(
            "() => document.querySelector('#site-block-page-mode').value"
        )
        self._check(
            initial_mode == "inherit",
            "site block page defaults to inheriting the global configuration",
            f"mode={initial_mode!r}",
        )
        self.page.locator("#site-block-page-mode").select_option("custom")
        self._wait_for(
            "() => !!document.querySelector('#block-page-site-default')",
            "site custom block page editor",
        )
        self._fill("#block-page-site-default", "<h1>site-page-e2e</h1>")
        self._wait_for(
            """() => {
                const button = document.querySelector(
                    '[aria-label="保存配置"] button[type="submit"]'
                );
                return !!button && !button.disabled;
            }""",
            "site block page save enabled",
        )
        self._click('[aria-label="保存配置"] button[type="submit"]')
        self._wait_for(
            """() => document.body.innerText.includes('与当前生效版本一致')
                && !document.querySelector('[aria-label="保存配置"] button[type="submit"]:disabled')""",
            "site block page saved",
        )
        self._check(
            True,
            "site custom block page saved through the site configuration page",
        )

    def _save_global_block_page(self) -> None:
        self._click(".page-toolbar-actions button.primary")
        self._wait_for(
            """() => {
                const button = document.querySelector('.page-toolbar-actions button.primary');
                return !!button
                    && !button.textContent.includes('保存中')
                    && document.body.innerText.includes('当前页面配置与已保存版本一致');
            }""",
            "global block page saved",
        )

    def _verify_block_pages(self) -> None:
        self._click('nav[aria-label="主导航"] a[href="/block-pages"]')
        self._wait_for(
            """() => document.querySelector('h1')?.textContent.trim() === '拦截页面'
                && !!document.querySelector('#block-page-global-default')
                && !!document.querySelector('input[role="switch"]')""",
            "global block page editor",
        )
        initial_html = self._evaluate(
            "() => document.querySelector('#block-page-global-default').value"
        )
        self._check(
            isinstance(initial_html, str) and '请求已被拦截' in initial_html,
            "global block page editor starts with the built-in default page",
            json.dumps(initial_html, ensure_ascii=False)[:160],
        )
        self._set_checked('input[role="switch"]', True)
        self._fill("#block-page-global-default", "<h1>global-page-e2e</h1>")
        self._wait_for(
            """() => {
                const frame = document.querySelector('iframe.block-page-preview');
                return !!frame
                    && frame.getAttribute('sandbox') === ''
                    && (frame.getAttribute('srcdoc') || '').includes("default-src 'none'");
            }""",
            "sandboxed block page preview with CSP",
        )
        self._save_global_block_page()
        saved = self._evaluate(
            """async () => {
                const response = await fetch('/api/v1/block-page', {
                    credentials: 'same-origin',
                });
                return response.json();
            }"""
        )
        self._check(
            saved.get("enabled") is True
            and saved.get("pages", {}).get("default", {}).get("html")
            == "<h1>global-page-e2e</h1>",
            "saved global block page is enabled with the edited default HTML",
            json.dumps(saved, ensure_ascii=False),
        )

        self._set_checked('input[role="switch"]', False)
        self._save_global_block_page()
        disabled = self._evaluate(
            """async () => {
                const response = await fetch('/api/v1/block-page', {
                    credentials: 'same-origin',
                });
                return response.json();
            }"""
        )
        kept_html = self._evaluate(
            "() => document.querySelector('#block-page-global-default').value"
        )
        self._check(
            disabled.get("enabled") is False
            and disabled.get("pages", {}).get("default", {}).get("html")
            == "<h1>global-page-e2e</h1>"
            and kept_html == "<h1>global-page-e2e</h1>",
            "disabling the global block page keeps the stored and editor HTML",
            json.dumps(disabled, ensure_ascii=False),
        )

        self._set_checked('input[role="switch"]', True)
        self._save_global_block_page()
        reenabled = self._evaluate(
            """async () => {
                const response = await fetch('/api/v1/block-page', {
                    credentials: 'same-origin',
                });
                return response.json();
            }"""
        )
        self._check(
            reenabled.get("enabled") is True
            and reenabled.get("pages", {}).get("default", {}).get("html")
            == "<h1>global-page-e2e</h1>",
            "re-enabling the global block page restores the kept HTML",
            json.dumps(reenabled, ensure_ascii=False),
        )

        site_detail = self._evaluate(
            """async (siteName) => {
                const sitesResponse = await fetch('/api/v1/sites', {
                    credentials: 'same-origin',
                });
                const sites = await sitesResponse.json();
                const site = Array.isArray(sites)
                    ? sites.find((item) => item && item.name === siteName)
                    : null;
                if (!site) return null;
                const detailResponse = await fetch(
                    '/api/v1/sites/' + encodeURIComponent(site.id),
                    { credentials: 'same-origin' },
                );
                return detailResponse.json();
            }""",
            self.site_name,
        )
        block_page = (
            site_detail.get("block_page")
            if isinstance(site_detail, dict)
            else None
        )
        self._check(
            isinstance(block_page, dict)
            and block_page.get("mode") == "custom"
            and block_page.get("pages", {}).get("default", {}).get("html")
            == "<h1>site-page-e2e</h1>",
            "site block page override persists after global block page edits",
            json.dumps(site_detail, ensure_ascii=False),
        )
        self._check_request_ok(
            "PUT",
            "/api/v1/block-page",
            200,
            "block page edits saved through PUT /api/v1/block-page",
        )

    def _verify_site_list(self) -> None:
        self._click('nav[aria-label="主导航"] a[href="/sites"]')
        self._wait_for(
            """(siteName) => {
                const h = document.querySelector('h1');
                if (!h || h.textContent.trim() !== '防护站点') return false;
                if (document.querySelector('.skeleton')) return false;
                const text = document.body ? document.body.innerText : '';
                return text.includes(siteName)
                    && !!document.querySelector('table.data-table');
            }""",
            "created site rendered in /sites table",
            arg=self.site_name,
        )
        self._check(
            True,
            "site creation through /sites/new form mutates real API and renders the site",
        )
        site_list_address = self._evaluate(
            """(siteName) => {
                const row = [...document.querySelectorAll('main table.data-table tbody tr')]
                    .find((item) => (item.textContent || '').includes(siteName));
                const link = row ? row.querySelector('a.site-url') : null;
                const select = document.querySelector(
                    'select[aria-label=' + JSON.stringify(
                        '切换 ' + siteName + ' 的防护模式'
                    ) + ']'
                );
                return {
                    href: link ? link.getAttribute('href') : null,
                    target: link ? link.getAttribute('target') : null,
                    rel: link ? link.getAttribute('rel') : null,
                    mode: select ? select.value : null,
                };
            }""",
            self.site_name,
        )
        self._check(
            site_list_address.get("href") == self.site_url
            and site_list_address.get("target") == "_blank"
            and site_list_address.get("rel") == "noopener noreferrer"
            and site_list_address.get("mode") == "observe",
            "site list shows the composed site address link and current protection mode",
            json.dumps(site_list_address, ensure_ascii=False),
        )
        mode_selector = f'select[aria-label="切换 {self.site_name} 的防护模式"]'
        mode_locator = self.page.locator(mode_selector)
        self._check(
            mode_locator.count() > 0,
            "site list protection mode control accepts direct switch",
        )
        mode_locator.first.select_option("enforce", timeout=self.timeout_ms)
        self._wait_for(
            """(siteName) => {
                const select = document.querySelector(
                    'select[aria-label=' + JSON.stringify(
                        '切换 ' + siteName + ' 的防护模式'
                    ) + ']'
                );
                return !!select && select.value === 'enforce' && !select.disabled;
            }""",
            "site list protection mode switched to enforce",
            arg=self.site_name,
        )
        mode_persisted = self._evaluate(
            """(siteName) => fetch('/api/v1/sites', { credentials: 'same-origin' })
                .then((response) => response.json())
                .then((sites) => Array.isArray(sites) && sites.some((site) =>
                    site && site.name === siteName && site.mode === 'enforce'
                ))
                .catch(() => false)""",
            self.site_name,
        )
        self._check(
            mode_persisted is True,
            "site list direct mode switch applied through the API",
        )

        self._reload()
        self._wait_for_heading_and_text(
            "防护站点",
            [self.site_name],
            "reload /sites with created site",
        )
        api_sites = self._evaluate(
            """() => fetch('/api/v1/sites', { credentials: 'same-origin' })
                .then((response) => response.json())"""
        )
        persisted_site = next(
            (
                site
                for site in (api_sites if isinstance(api_sites, list) else [])
                if isinstance(site, dict)
                and site.get("name") == self.site_name
                and isinstance(site.get("id"), str)
                and site["id"].startswith("site_")
            ),
            None,
        )
        persisted_detail = (
            self._evaluate(
                """(siteId) => fetch(
                    '/api/v1/sites/' + encodeURIComponent(siteId),
                    { credentials: 'same-origin' }
                ).then((response) => response.json())""",
                persisted_site["id"],
            )
            if persisted_site is not None
            else None
        )
        detail = persisted_detail if isinstance(persisted_detail, dict) else {}
        servers = (detail.get("upstream") or {}).get("servers") or []
        listener_ids = detail.get("listener_ids") or []
        self._check(
            persisted_site is not None
            and isinstance(persisted_detail, dict)
            and detail.get("host") == self.site_host
            and isinstance(listener_ids, list)
            and len(listener_ids) == 1
            and isinstance(servers, list)
            and len(servers) == 1
            and isinstance(servers[0], dict)
            and servers[0].get("address") == SITE_UPSTREAM
            and not detail.get("certificate_id"),
            "created site persists listener, host, single upstream pool, and no HTTP-only certificate",
            json.dumps(persisted_detail, ensure_ascii=False),
        )

    def _verify_ban_page(self) -> None:
        self._click('nav[aria-label="主导航"] a[href="/bans"]')
        self._wait_for_heading_and_text(
            "封禁管理",
            ["封禁列表", "封禁配置", "手动封禁", "自动封禁", "添加封禁 IP"],
            "bans page from top-level navigation",
        )
        nav_state = self._evaluate(
            """() => {
                const link = document.querySelector(
                    'nav[aria-label="主导航"] a[href="/bans"]'
                );
                return {
                    active: !!link && link.getAttribute('aria-current') === 'page',
                    problems: document.querySelectorAll('.problem-note').length,
                };
            }"""
        )
        self._check(
            nav_state.get("active") is True
            and nav_state.get("problems") == 0,
            "top-level Ban navigation marks /bans active and renders no problem state",
            json.dumps(nav_state, ensure_ascii=False),
        )

        self._click('button:has-text("添加封禁 IP")')
        self._wait_for(
            """() => !!document.querySelector('#ban-cidr')
                && !!document.querySelector('#ban-site option')""",
            "manual ban creation form",
        )
        self.page.locator("#ban-site").select_option(
            label=self.site_name,
            timeout=self.timeout_ms,
        )
        self._fill("#ban-cidr", "198.51.100.23")
        self._fill("#ban-note", "e2e browser ban")
        self._click('form button[type="submit"]')
        self._wait_for(
            """() => {
                if (document.querySelector('.skeleton')) return false;
                const region = document.querySelector(
                    '[aria-label="手动封禁表格"]'
                );
                if (!region) return false;
                const row = [...region.querySelectorAll('tbody tr')]
                    .find((item) =>
                        (item.textContent || '').includes('198.51.100.23')
                    );
                const toast = [...document.querySelectorAll('.toast')]
                    .some((item) =>
                        (item.textContent || '').includes('封禁已生效')
                    );
                return !!row && toast && row.textContent.includes('生效中');
            }""",
            "manual ban created through the UI",
        )
        created_bans = self._evaluate(
            """() => fetch('/api/v1/bans', { credentials: 'same-origin' })
                .then((response) => response.json())"""
        )
        created_rule = next(
            (
                rule
                for rule in (created_bans if isinstance(created_bans, list) else [])
                if isinstance(rule, dict)
                and rule.get("cidr") == "198.51.100.23"
                and rule.get("scope") == "site"
                and rule.get("note") == "e2e browser ban"
            ),
            None,
        )
        self._check(
            created_rule is not None and created_rule.get("enabled") is True,
            "manual ban form creates a site-scoped rule through the real API",
            json.dumps(created_rule, ensure_ascii=False),
        )

        self.page.once("dialog", lambda dialog: dialog.accept())
        self.page.locator(
            '[aria-label="手动封禁表格"] tbody tr'
        ).filter(has_text="198.51.100.23").locator("button").click(
            timeout=self.timeout_ms
        )
        self._wait_for(
            """() => {
                const region = document.querySelector(
                    '[aria-label="手动封禁表格"]'
                );
                const row = region
                    ? [...region.querySelectorAll('tbody tr')]
                        .find((item) =>
                            (item.textContent || '').includes('198.51.100.23')
                        )
                    : null;
                const toast = [...document.querySelectorAll('.toast')]
                    .some((item) =>
                        (item.textContent || '').includes('已解封手动封禁')
                    );
                return !row && toast;
            }""",
            "manual ban removed through the UI",
        )
        remaining_bans = self._evaluate(
            """() => fetch('/api/v1/bans', { credentials: 'same-origin' })
                .then((response) => response.json())"""
        )
        self._check(
            isinstance(remaining_bans, list)
            and not any(
                isinstance(rule, dict) and rule.get("cidr") == "198.51.100.23"
                for rule in remaining_bans
            ),
            "manual unban deletes the rule through the real API and refreshes the list",
        )

        self._click('[role="tab"]:has-text("封禁配置")')
        self._wait_for(
            """() => !!document.querySelector('#ban-threshold')
                && !!document.querySelector(
                    'input[role="switch"][aria-label="启用自动封禁"]'
                )""",
            "ban policy configuration tab",
        )
        policy_copy = self._evaluate(
            "() => document.body ? document.body.innerText : ''"
        )
        self._check(
            isinstance(policy_copy, str)
            and "CC 触发限额只拦截，不参与自动封禁计数" in policy_copy
            and "手动封禁仍然生效" in policy_copy,
            "ban policy tab explains CC exclusion and that manual bans survive disabling auto-ban",
        )
        self.page.locator(
            'label:has(input[role="switch"][aria-label="启用自动封禁"])'
        ).click(timeout=self.timeout_ms)
        self._fill("#ban-threshold", "3")
        self._fill("#ban-window", "60")
        self._click('button:has-text("保存封禁配置")')
        self._wait_for(
            """() => {
                const switchInput = document.querySelector(
                    'input[role="switch"][aria-label="启用自动封禁"]'
                );
                const toast = [...document.querySelectorAll('.toast')]
                    .some((item) =>
                        (item.textContent || '').includes('封禁配置已保存')
                    );
                return !!switchInput && switchInput.checked && toast;
            }""",
            "ban policy saved through the UI",
        )
        saved_policy = self._evaluate(
            """() => fetch('/api/v1/ban-policy', { credentials: 'same-origin' })
                .then((response) => response.json())"""
        )
        self._check(
            isinstance(saved_policy, dict)
            and saved_policy.get("enabled") is True
            and saved_policy.get("threshold") == 3
            and saved_policy.get("window_seconds") == 60
            and saved_policy.get("tiers_seconds") == [300, 3600, 14400]
            and saved_policy.get("ban_scope") == "site",
            "ban policy form persists the global policy through the real API",
            json.dumps(saved_policy, ensure_ascii=False),
        )

    def _verify_events_page(self) -> None:
        self._click('nav[aria-label="主导航"] a[href="/events"]')
        self._wait_for_heading_and_text(
            "攻击日志",
            [self.seed_rule_id, self.seed_path],
            "events page with seeded logd event",
        )
        events_problems = self._evaluate(
            "() => document.querySelectorAll('.problem-note').length"
        )
        self._check(
            events_problems == 0,
            "Events page renders seeded logd event without error state",
            f"problem-note={events_problems}",
        )

        list_page = self.page
        with self.context.expect_page(timeout=self.timeout_ms) as popup_info:
            self._click("main table.data-table tbody tr .row-action a")
        detail_page = popup_info.value
        detail_page.wait_for_load_state("domcontentloaded")
        self.page = detail_page
        self._attach_listeners()
        self._wait_for_heading_and_text(
            "事件详情",
            [
                self.seed_rule_id,
                self.seed_match_text,
                self.seed_path,
                "请求详情",
                "规则命中",
                "命中内容",
                "Mozilla/5.0 E2E Browser",
                self.site_host,
            ],
            "event detail with request and hit evidence",
        )
        self._check(
            str(self._evaluate("() => location.pathname")).startswith("/events/")
            and self._evaluate(
                "() => document.querySelectorAll('.problem-note').length"
            )
            == 0,
            "event detail renders request details and matched content without error state",
        )
        self._wait_for(
            """() => {
                const heading = [...document.querySelectorAll('h2')]
                    .some((item) =>
                        (item.textContent || '').trim() === '误报反馈'
                    );
                return heading && !!document.querySelector('#event-feedback-email');
            }""",
            "event detail false-positive feedback panel",
        )
        feedback_panel = self.page.locator("section.panel").filter(
            has=self.page.locator("h2", has_text="误报反馈")
        )
        feedback_panel.locator("#event-feedback-email").fill(
            "feedback-e2e@example.com"
        )
        feedback_panel.get_by_role("button", name="预览并提交").click()
        feedback_dialog = self.page.get_by_role(
            "dialog",
            name="误报反馈提交预览",
        )
        feedback_dialog.wait_for(state="visible", timeout=self.timeout_ms)
        feedback_preview = feedback_dialog.evaluate(
            """(dialog, destination) => {
                const text = dialog.innerText || '';
                const json = dialog.querySelector('.feedback-preview-json')?.textContent || '';
                const submit = [...dialog.querySelectorAll('button')]
                    .find((button) =>
                        (button.textContent || '').includes('确认提交反馈')
                    );
                return {
                    hostRemoved: text.includes('已移除'),
                    destination: text.includes(destination),
                    email: text.includes('feedback-e2e@example.com'),
                    redacted: json.includes('[REDACTED]'),
                    noHostValue: !text.includes('e2e.example.test')
                        && !json.includes('e2e.example.test'),
                    noHostKey: !json.includes('"host"'),
                    submitDisabled: !!submit && submit.disabled,
                };
            }""",
            self.feedback_destination,
        )
        self._check(
            feedback_preview.get("hostRemoved") is True
            and feedback_preview.get("destination") is True
            and feedback_preview.get("email") is True
            and feedback_preview.get("redacted") is True
            and feedback_preview.get("noHostValue") is True
            and feedback_preview.get("noHostKey") is True
            and feedback_preview.get("submitDisabled") is True,
            "feedback preview shows exact Host-free redacted payload before confirmation",
            json.dumps(feedback_preview, ensure_ascii=False),
        )
        feedback_dialog.locator('input[type="checkbox"]').check()
        feedback_dialog.get_by_role("button", name="确认提交反馈").click()
        self._wait_for(
            """() => {
                const text = document.body ? document.body.innerText : '';
                return text.includes('误报反馈已提交')
                    && text.includes('fb_12345678-1234-7123-8123-123456789abc');
            }""",
            "feedback submission receipt",
        )
        self._check(
            True,
            "confirmed feedback submit displays the receipt returned by the backend",
        )
        self._wait_for(
            """() => {
                const title = [...document.querySelectorAll('h2')]
                    .some((item) =>
                        (item.textContent || '').trim() === '封禁来源 IP'
                    );
                return title && !!document.querySelector('#event-ban-scope');
            }""",
            "event detail ban panel",
        )
        panel_state = self._evaluate(
            """() => {
                const text = document.body ? document.body.innerText : '';
                return {
                    hasIP: text.includes('127.0.0.1'),
                    canBan: text.includes('可封禁'),
                    problems: document.querySelectorAll('.problem-note').length,
                };
            }"""
        )
        self._check(
            panel_state.get("hasIP") is True
            and panel_state.get("canBan") is True
            and panel_state.get("problems") == 0,
            "event detail exposes the trusted client IP in the ban panel",
            json.dumps(panel_state, ensure_ascii=False),
        )
        self.page.locator("#event-ban-scope").select_option(
            "global",
            timeout=self.timeout_ms,
        )
        self._fill("#event-ban-note", "e2e event ban")
        self._click('button:has-text("封禁来源 IP")')
        self._wait_for(
            """() => {
                const status = [...document.querySelectorAll('[role="status"]')]
                    .some((item) =>
                        (item.textContent || '').includes('已封禁 127.0.0.1')
                    );
                const link = [...document.querySelectorAll('a[href="/bans"]')]
                    .some((item) =>
                        (item.textContent || '').includes('查看封禁列表')
                    );
                return status && link;
            }""",
            "event one-click ban result",
        )
        event_bans = self._evaluate(
            """() => fetch('/api/v1/bans', { credentials: 'same-origin' })
                .then((response) => response.json())"""
        )
        event_rule = next(
            (
                rule
                for rule in (event_bans if isinstance(event_bans, list) else [])
                if isinstance(rule, dict)
                and rule.get("cidr") == "127.0.0.1"
                and rule.get("scope") == "global"
                and rule.get("note") == "e2e event ban"
            ),
            None,
        )
        self._check(
            event_rule is not None
            and isinstance(event_rule.get("expires_at"), str)
            and len(event_rule.get("expires_at", "")) > 0,
            "event detail one-click ban creates a global rule with the default finite TTL",
            json.dumps(event_rule, ensure_ascii=False),
        )
        self._click('a[href="/bans"]:has-text("查看封禁列表")')
        self._wait_for_heading_and_text(
            "封禁管理",
            ["127.0.0.1", "e2e event ban", "生效中"],
            "ban list after event-detail ban",
        )
        self._check(
            True,
            "event-detail ban links to /bans and renders the active rule",
        )
        self.page.close()
        self.page = list_page

    def _verify_events_management_page(self) -> None:
        self._click('nav[aria-label="主导航"] a[href="/events"]')
        self._wait_for_heading_and_text(
            "攻击日志",
            ["事件列表", "归档文件", "保留设置", self.seed_path],
            "events page tabs with seeded event",
        )

        self._click('button[role="tab"]:has-text("归档文件")')
        self._wait_for(
            """() => {
                const region = document.querySelector(
                    '[aria-label="归档文件表格"]'
                );
                return !!region &&
                    /\\.jsonl\\.zst/.test(region.innerText || '') &&
                    !!region.querySelector('button');
            }""",
            "archive files table with jsonl.zst and download action",
        )
        archive_state = self._evaluate(
            """() => {
                const region = document.querySelector(
                    '[aria-label="归档文件表格"]'
                );
                const rows = region
                    ? [...region.querySelectorAll('tbody tr')]
                    : [];
                return {
                    rows: rows.length,
                    hasZst: rows.some((row) =>
                        /\\.jsonl\\.zst/.test(row.textContent || '')
                    ),
                    hasSiteFilter: !!document.querySelector(
                        '#event-archive-site-filter'
                    ),
                    problems: document.querySelectorAll('.problem-note').length,
                };
            }"""
        )
        self._check(
            archive_state.get("rows", 0) >= 1
            and archive_state.get("hasZst") is True
            and archive_state.get("hasSiteFilter") is True
            and archive_state.get("problems") == 0,
            "Archive files tab lists JSONL.zst files with site filter",
            json.dumps(archive_state, ensure_ascii=False),
        )
        self._check_request_ok(
            "GET",
            "/api/v1/events/archives",
            200,
            "Archive files tab loaded GET /api/v1/events/archives with 200",
        )

        with self.page.expect_download(timeout=self.timeout_ms) as download_info:
            self._click(
                '[aria-label="归档文件表格"] tbody tr .row-action button'
            )
        download = download_info.value
        suggested = download.suggested_filename
        downloaded_path = download.path()
        downloaded_size = (
            downloaded_path.stat().st_size if downloaded_path is not None else 0
        )
        self._check(
            suggested.endswith(".jsonl.zst") and downloaded_size > 0,
            "Archive download produces a non-empty .jsonl.zst file",
            f"filename={suggested!r} size={downloaded_size}",
        )
        archive_download_requests = [
            record
            for record in self._order
            if record["method"] == "GET"
            and (
                self._same_origin_path(record["url"]) or ""
            ).startswith("/api/v1/events/archives/")
            and record["status"] == 200
        ]
        self._check(
            bool(archive_download_requests),
            "Archive download fetched the archive through the authenticated API",
        )

        self._click('button[role="tab"]:has-text("保留设置")')
        self._wait_for(
            """() => {
                const retention = document.querySelector(
                    '#event-retention-days'
                );
                const archive = document.querySelector(
                    '#event-archive-retention-days'
                );
                const text = document.body ? document.body.innerText : '';
                return !!retention && !!archive &&
                    text.includes('配置来源') &&
                    text.includes('当前生效') &&
                    text.includes('保存保留设置');
            }""",
            "retention settings form",
        )
        initial_retention = self._evaluate(
            """() => ({
                retention: document.querySelector(
                    '#event-retention-days'
                )?.value,
                archive: document.querySelector(
                    '#event-archive-retention-days'
                )?.value,
                source: document.body ? document.body.innerText : '',
            })"""
        )
        self._check(
            initial_retention.get("retention") == "30"
            and initial_retention.get("archive") == "180"
            and "配置文件默认" in str(initial_retention.get("source", "")),
            "Retention form shows baseline 30/180 days from config",
            json.dumps(
                {
                    "retention": initial_retention.get("retention"),
                    "archive": initial_retention.get("archive"),
                },
                ensure_ascii=False,
            ),
        )
        self._check_request_ok(
            "GET",
            "/api/v1/events/retention",
            200,
            "Retention tab loaded GET /api/v1/events/retention with 200",
        )

        self._fill("#event-retention-days", "7")
        self._fill("#event-archive-retention-days", "14")
        self._click('button[type="submit"]:has-text("保存保留设置")')
        self._wait_for(
            """() => {
                const retention = document.querySelector(
                    '#event-retention-days'
                );
                const archive = document.querySelector(
                    '#event-archive-retention-days'
                );
                const text = document.body ? document.body.innerText : '';
                const saved = [...document.querySelectorAll('[role="status"]')]
                    .some((item) =>
                        (item.textContent || '').includes(
                            '攻击日志保留设置已保存并应用'
                        )
                    );
                return retention?.value === '7' &&
                    archive?.value === '14' &&
                    text.includes('控制台覆盖') &&
                    text.includes('事件库 7 天') &&
                    saved;
            }""",
            "retention settings saved with 7/14 days",
        )
        self._check_request_ok(
            "PUT",
            "/api/v1/events/retention",
            200,
            "Retention save PUT /api/v1/events/retention returned 200",
        )

        def handle_dialog(dialog: Any) -> None:
            dialog.accept()

        self.page.on("dialog", handle_dialog)
        try:
            self._click('button:has-text("恢复默认")')
            self._wait_for(
                """() => {
                    const retention = document.querySelector(
                        '#event-retention-days'
                    );
                    const archive = document.querySelector(
                        '#event-archive-retention-days'
                    );
                    const text = document.body ? document.body.innerText : '';
                    return retention?.value === '30' &&
                        archive?.value === '180' &&
                        text.includes('配置文件默认');
                }""",
                "retention settings restored to baseline 30/180 days",
            )
        finally:
            self.page.remove_listener("dialog", handle_dialog)
        self._check_request_ok(
            "DELETE",
            "/api/v1/events/retention",
            200,
            "Retention reset DELETE /api/v1/events/retention returned 200",
        )

        self._click('button[role="tab"]:has-text("事件列表")')
        self._wait_for_heading_and_text(
            "攻击日志",
            [self.seed_path, "攻击记录"],
            "events list tab after archive and retention management",
        )
        self._check(
            self._evaluate(
                "() => document.querySelectorAll('.problem-note').length"
            )
            == 0,
            "Events list remains healthy after archive and retention tabs",
        )

    def _verify_audit_page(self) -> None:
        self._click('nav[aria-label="主导航"] a[href="/audit"]')
        self._wait_for_heading_and_text(
            "审计日志",
            [
                "管理员登录",
                "创建站点",
                "创建封禁",
                "修改封禁配置",
                "修改拦截页面",
                "配置攻击日志保留策略",
                "恢复攻击日志保留默认策略",
                "下载攻击日志归档",
            ],
            "audit page with login and site.create entries",
        )
        audit_state = self._evaluate(
            """() => {
                const rows = [...document.querySelectorAll(
                    'main table.data-table tbody tr'
                )].map((row) => row.textContent || '');
                const text = rows.join(' ');
                return {
                    problems: document.querySelectorAll('.problem-note').length,
                    rows: rows.length,
                    hasLogin: text.includes('管理员登录'),
                    hasSiteCreate: text.includes('创建站点'),
                    hasBanCreate: text.includes('创建封禁'),
                    hasBanPolicy: text.includes('修改封禁配置'),
                    hasBlockPage: text.includes('修改拦截页面'),
                    hasRetentionConfigure: text.includes('配置攻击日志保留策略'),
                    hasRetentionReset: text.includes('恢复攻击日志保留默认策略'),
                    hasArchiveDownload: text.includes('下载攻击日志归档'),
                };
            }"""
        )
        self._check(
            audit_state.get("problems") == 0
            and audit_state.get("rows", 0) >= 2
            and audit_state.get("hasLogin") is True
            and audit_state.get("hasSiteCreate") is True
            and audit_state.get("hasBanCreate") is True
            and audit_state.get("hasBanPolicy") is True
            and audit_state.get("hasBlockPage") is True
            and audit_state.get("hasRetentionConfigure") is True
            and audit_state.get("hasRetentionReset") is True
            and audit_state.get("hasArchiveDownload") is True,
            "Audit page renders login, site, ban, block page, archive download, and retention entries",
            json.dumps(audit_state, ensure_ascii=False),
        )
        self._click("main table.data-table tbody tr .row-action button")
        self._wait_for(
            """() => {
                const drawer = document.querySelector(
                    '[role="dialog"][aria-label="审计记录详情"]'
                );
                return !!drawer && (drawer.textContent || '').includes('审计记录详情')
                    && location.pathname === '/audit';
            }""",
            "audit detail side drawer",
        )
        self._check(
            True,
            "Audit detail opens in a side drawer without leaving /audit",
        )
        self._click('button:has-text("关闭详情")')
        self._wait_for(
            """() => !document.querySelector(
                '[role="dialog"][aria-label="审计记录详情"]'
            )""",
            "audit detail drawer closed",
        )

    def _verify_syslog_page(self) -> None:
        self._click('nav[aria-label="主导航"] a[href="/syslog"]')
        self._wait_for_heading_and_text(
            "日志外发",
            ["运行状态", "连接与 TLS", "启用日志外发", "保存并应用"],
            "syslog forwarding configuration page",
        )
        syslog_state = self._evaluate(
            """() => {
                const nav = document.querySelector(
                    'nav[aria-label="主导航"] a[href="/syslog"]'
                );
                const switchState = (label) => {
                    const input = document.querySelector(
                        `input[role="switch"][aria-label="${label}"]`
                    );
                    return input ? input.checked : null;
                };
                return {
                    path: location.pathname,
                    navActive: !!nav && nav.getAttribute('aria-current') === 'page',
                    errors: document.querySelectorAll('.error-state').length,
                    enabled: switchState('启用日志外发'),
                    events: switchState('WAF 安全事件'),
                    audit: switchState('审计日志'),
                    ops: switchState('收集运维日志'),
                };
            }"""
        )
        self._check_request_ok(
            "GET",
            "/api/v1/syslog",
            200,
            "Syslog page loaded GET /api/v1/syslog with 200",
        )
        self._check(
            syslog_state.get("path") == "/syslog"
            and syslog_state.get("navActive") is True
            and syslog_state.get("errors") == 0
            and syslog_state.get("enabled") is False
            and syslog_state.get("events") is True
            and syslog_state.get("audit") is False
            and syslog_state.get("ops") is False,
            "Syslog page defaults to disabled global forwarding with events-only source switch",
            json.dumps(syslog_state, ensure_ascii=False),
        )

    def _verify_request_invariants(self) -> None:
        time.sleep(0.2)

        failed_same_origin: list[str] = []
        pending_api: list[str] = []
        for record in self._order:
            path = self._same_origin_path(record["url"])
            if path is None or path == "/favicon.ico":
                continue
            if record["failed"]:
                failed_same_origin.append(
                    f"{record['method'] or 'REQUEST'} {path} -> {record['failed']}"
                )
                continue
            if record["status"] is None:
                if path.startswith("/api/") and not record["aborted"]:
                    pending_api.append(f"{record['method']} {path}")
                continue
            if record["status"] >= 400:
                failed_same_origin.append(
                    f"{record['method']} {path} -> {record['status']}"
                )

        fatal_console_errors = [
            text
            for text in self._console_errors
            if "favicon.ico" not in text
            and "Failed to load resource" not in text
        ]

        self._check(
            not self._page_errors,
            "no uncaught JavaScript page errors during the browser flow",
            " | ".join(self._page_errors[:3]),
        )
        self._check(
            not fatal_console_errors,
            "no fatal browser console errors during the browser flow",
            " | ".join(fatal_console_errors[:3]),
        )
        self._check(
            not failed_same_origin and not pending_api,
            "no failed or stuck same-origin API/static asset requests",
            " | ".join(
                [
                    *failed_same_origin,
                    *(f"pending {item}" for item in pending_api),
                ][:5]
            ),
        )

        self._check_request_ok(
            "POST",
            "/api/v1/auth/login",
            200,
            "browser login submitted POST /api/v1/auth/login and received 200",
        )
        self._check_request_ok(
            "GET",
            "/api/v1/system/status",
            200,
            "Overview loaded GET /api/v1/system/status with 200",
        )
        site_post = self._requests_matching("POST", "/api/v1/sites")
        site_post = next(
            (record for record in site_post if record["status"] == 201),
            None,
        )
        csrf_header = (
            site_post["headers"].get("x-csrf-token", "")
            if site_post is not None
            else ""
        )
        self._check(
            site_post is not None and len(csrf_header) > 0,
            "site creation POST /api/v1/sites returned 201 with X-CSRF-Token header",
            (
                f"status={site_post['status']} csrf={bool(csrf_header)}"
                if site_post is not None
                else "POST /api/v1/sites not captured"
            ),
        )
        self._check_request_ok(
            "POST",
            "/api/v1/bans",
            201,
            "manual ban creation POST /api/v1/bans returned 201",
        )
        self._check_request_ok(
            "PUT",
            "/api/v1/ban-policy",
            200,
            "ban policy save PUT /api/v1/ban-policy returned 200",
        )
        self._check_request_ok(
            "GET",
            "/api/v1/events",
            200,
            "Events page loaded GET /api/v1/events with 200",
        )
        self._check_request_ok(
            "GET",
            "/api/v1/audit-logs",
            200,
            "Audit page loaded GET /api/v1/audit-logs with 200",
        )


def run_web_ui_flow(
    *,
    base_url: str,
    username: str,
    password: str,
    site_name: str,
    site_host: str,
    site_url: str,
    seed_rule_id: str,
    seed_path: str,
    seed_match_text: str,
    feedback_destination: str = "",
    timeout_ms: int = 30000,
    chrome_bin: str = "",
    on_browser_launched: Callable[[str], None] | None = None,
) -> FlowResult:
    sync_playwright, playwright_error, timeout_error = _import_playwright()
    playwright = sync_playwright().start()
    browser = None
    context = None
    try:
        browser, browser_desc = _launch_browser(
            playwright,
            chrome_bin,
            playwright_error,
        )
        if on_browser_launched is not None:
            on_browser_launched(browser_desc)
        result = FlowResult(browser=browser_desc)
        context = browser.new_context(
            viewport={"width": 1280, "height": 900}
        )
        page = context.new_page()
        flow = _WebUIFlow(
            page=page,
            context=context,
            timeout_error=timeout_error,
            result=result,
            base_url=base_url,
            username=username,
            password=password,
            site_name=site_name,
            site_host=site_host,
            site_url=site_url,
            seed_rule_id=seed_rule_id,
            seed_path=seed_path,
            seed_match_text=seed_match_text,
            feedback_destination=feedback_destination,
            timeout_ms=timeout_ms,
        )
        try:
            flow.run()
        except _AssertionFailure:
            pass
        except Exception as exc:  # noqa: BLE001 - report browser flow failures
            result.failures.append(f"browser flow failed: {exc}")
        return result
    finally:
        if context is not None:
            with contextlib.suppress(Exception):
                context.close()
        if browser is not None:
            with contextlib.suppress(Exception):
                browser.close()
        with contextlib.suppress(Exception):
            playwright.stop()


def _format_count(value: int) -> str:
    return f"{int(value):,}"


def run_overview_flow(
    *,
    base_url: str,
    username: str,
    password: str,
    expected: dict[str, Any],
    timeout_ms: int = 30000,
    chrome_bin: str = "",
    screenshot_dir: str = "",
    on_browser_launched: Callable[[str], None] | None = None,
) -> FlowResult:
    """Verify the redesigned overview against real sampled traffic and events."""

    sync_playwright, playwright_error, timeout_error = _import_playwright()
    playwright = sync_playwright().start()
    browser = None
    context = None
    try:
        browser, browser_desc = _launch_browser(
            playwright,
            chrome_bin,
            playwright_error,
        )
        if on_browser_launched is not None:
            on_browser_launched(browser_desc)
        result = FlowResult(browser=browser_desc)
        context = browser.new_context(viewport={"width": 1440, "height": 1000})
        page = context.new_page()
        page_errors: list[str] = []
        console_errors: list[str] = []
        page.on("pageerror", lambda error: page_errors.append(str(error)))
        page.on("console", lambda message: (
            console_errors.append(message.text or "console.error")
            if message.type == "error" else None
        ))

        def check(condition: bool, name: str, detail: str = "") -> None:
            if condition:
                result.assertions.append(name)
                return
            message = f"{name}: {detail}" if detail else name
            result.failures.append(message)
            raise _AssertionFailure(message)

        def wait_for(expression: str, description: str, arg: Any = None) -> None:
            try:
                page.wait_for_function(
                    expression,
                    arg=arg,
                    timeout=timeout_ms,
                )
            except timeout_error as exc:
                raise RuntimeError(f"timed out waiting for {description}") from exc

        base = base_url.rstrip("/")
        page.goto(f"{base}/", wait_until="load", timeout=timeout_ms)
        wait_for(
            """() => document.querySelector('h1') &&
                document.querySelector('h1').textContent.trim() === '管理员登录'""",
            "admin login page",
        )
        page.fill("#login-username", username)
        page.fill("#login-password", password)
        page.click('.login-form button[type="submit"]')
        wait_for(
            """() => {
                const h = document.querySelector('h1');
                if (!h || h.textContent.trim() !== '总览') return false;
                if (document.querySelector('.skeleton')) return false;
                return document.querySelectorAll('.overview-kpi').length === 6;
            }""",
            "overview KPI dashboard",
        )

        total_requests = int(expected["total_requests"])
        blocked = int(expected["blocked"])
        observed = int(expected["observed"])
        events_total = int(expected["events_total"])
        site_count = int(expected["site_count"])
        rule_count = int(expected["rule_count"])
        kpis = page.evaluate(
            """() => Array.from(document.querySelectorAll('.overview-kpi'))
                .map((card) => card.innerText)"""
        )
        request_card = next((card for card in kpis if "请求总数" in card), "")
        rate_card = next((card for card in kpis if "拦截率" in card), "")
        site_card = next((card for card in kpis if "防护站点" in card), "")
        event_card = next((card for card in kpis if "攻击事件" in card), "")
        rule_card = next((card for card in kpis if "规则更新" in card), "")
        check(
            _format_count(total_requests) in request_card,
            "overview request KPI matches sampled traffic API",
            f"total={total_requests} card={request_card!r}",
        )
        check(
            _format_count(blocked) in rate_card
            and _format_count(observed) in rate_card,
            "overview interception KPI matches sampled traffic actions",
            f"blocked={blocked} observed={observed} card={rate_card!r}",
        )
        check(
            str(site_count) in site_card,
            "overview site KPI matches configured sites",
            f"sites={site_count} card={site_card!r}",
        )
        check(
            _format_count(events_total) in event_card,
            "overview event KPI matches stored event stats",
            f"events={events_total} card={event_card!r}",
        )
        check(
            f"{_format_count(rule_count)} 条" in rule_card,
            "overview rule KPI matches runtime rule catalog",
            f"rules={rule_count} card={rule_card!r}",
        )

        state = page.evaluate(
            """() => {
                const body = document.body.innerText || '';
                const panels = Array.from(document.querySelectorAll('section.panel'));
                const panel = (heading) => panels.find((section) =>
                    section.querySelector('h2')?.textContent.trim() === heading);
                const traffic = panel('请求与拦截趋势');
                const events = panel('攻击事件趋势');
                return {
                    errors: document.querySelectorAll('.error-state').length,
                    trafficBars: traffic ? traffic.querySelectorAll('.trend-col-link').length : 0,
                    eventBars: events ? events.querySelectorAll('.trend-col-link').length : 0,
                    familyLinks: document.querySelectorAll('a[href*="family=sqli"]').length,
                    ruleLinks: document.querySelectorAll('a[href*="rule_id=test.rule.sqli.union"]').length,
                    siteLinks: document.querySelectorAll('a[href*="site_id="]').length,
                    attention: document.querySelector('.attention-section')?.innerText || '',
                    primaryHasRaw: ['stored_waf_events', 'nginx_waf_requests_total', '/__waf/metrics']
                        .some((token) => body.includes(token)),
                };
            }"""
        )
        check(
            state.get("errors") == 0,
            "overview renders no error state with real sampled data",
            str(state),
        )
        check(
            int(state.get("trafficBars") or 0) > 0
            and int(state.get("eventBars") or 0) > 0,
            "overview renders real traffic and event trend charts",
            str(state),
        )
        check(
            int(state.get("familyLinks") or 0) > 0
            and int(state.get("ruleLinks") or 0) > 0
            and int(state.get("siteLinks") or 0) > 0,
            "overview renders family, rule, and site drill-down links",
            str(state),
        )
        check(
            "站点处于仅观察模式" in str(state.get("attention")),
            "overview attention surfaces observe-mode site",
            str(state),
        )
        check(
            not state.get("primaryHasRaw"),
            "overview primary copy hides raw identifiers and metric paths",
            str(state),
        )

        technical_details = page.evaluate(
            """() => ({
                section: !!document.querySelector('.overview-technical'),
                label: (document.body.innerText || '').includes('技术详情'),
            })"""
        )
        check(
            not technical_details.get("section")
            and not technical_details.get("label"),
            "overview omits internal technical details",
            str(technical_details),
        )

        page.evaluate(
            """() => {
                const panels = Array.from(document.querySelectorAll('section.panel'));
                const traffic = panels.find((section) =>
                    section.querySelector('h2')?.textContent.trim() === '请求与拦截趋势');
                if (!traffic) throw new Error('traffic panel missing');
                const button = Array.from(traffic.querySelectorAll('button'))
                    .find((item) => item.textContent.includes('查看数据表'));
                if (!button) throw new Error('traffic data table button missing');
                button.click();
            }"""
        )
        wait_for(
            """() => {
                const panels = Array.from(document.querySelectorAll('section.panel'));
                const traffic = panels.find((section) =>
                    section.querySelector('h2')?.textContent.trim() === '请求与拦截趋势');
                return !!traffic && traffic.querySelectorAll('table tbody tr').length > 0;
            }""",
            "traffic data table",
        )
        table_rows = page.evaluate(
            """() => {
                const panels = Array.from(document.querySelectorAll('section.panel'));
                const traffic = panels.find((section) =>
                    section.querySelector('h2')?.textContent.trim() === '请求与拦截趋势');
                return traffic ? traffic.querySelectorAll('table tbody tr').length : 0;
            }"""
        )
        check(
            int(table_rows) > 0,
            "overview traffic data table exposes accessible rows",
            f"rows={table_rows}",
        )
        page.evaluate(
            """() => {
                const panels = Array.from(document.querySelectorAll('section.panel'));
                const traffic = panels.find((section) =>
                    section.querySelector('h2')?.textContent.trim() === '请求与拦截趋势');
                const button = Array.from(traffic.querySelectorAll('button'))
                    .find((item) => item.textContent.includes('收起数据表'));
                if (button) button.click();
            }"""
        )
        wait_for(
            """() => {
                const panels = Array.from(document.querySelectorAll('section.panel'));
                const traffic = panels.find((section) =>
                    section.querySelector('h2')?.textContent.trim() === '请求与拦截趋势');
                return !!traffic && traffic.querySelectorAll('table').length === 0;
            }""",
            "traffic data table collapse",
        )

        desktop_layout = page.evaluate(
            """() => {
                const grids = Array.from(document.querySelectorAll('.overview-grid'));
                const rows = grids.map((grid) => {
                    const children = Array.from(grid.children)
                        .map((element) => element.getBoundingClientRect());
                    const first = children[0];
                    const last = children[children.length - 1];
                    return {
                        leftX: Math.round(first.x),
                        rightX: Math.round(last.x),
                        rightWidth: Math.round(last.width),
                        leftBottom: Math.round(first.bottom),
                        rightBottom: Math.round(last.bottom),
                    };
                });
                const columnsAligned = rows.length > 1 && rows.every((row) =>
                    Math.abs(row.leftX - rows[0].leftX) <= 1
                    && Math.abs(row.rightX - rows[0].rightX) <= 1
                    && Math.abs(row.rightWidth - rows[0].rightWidth) <= 1);
                const bottomsAligned = rows.length > 0 && rows.every((row) =>
                    Math.abs(row.leftBottom - row.rightBottom) <= 1);
                return {rows, columnsAligned, bottomsAligned};
            }"""
        )
        check(
            bool(desktop_layout.get("columnsAligned"))
            and bool(desktop_layout.get("bottomsAligned")),
            "overview desktop grid columns and card bottoms align",
            str(desktop_layout),
        )

        if screenshot_dir:
            shots = Path(screenshot_dir)
            shots.mkdir(parents=True, exist_ok=True)
            page.screenshot(path=str(shots / "overview-desktop.png"), full_page=True)

        with page.expect_response(
            lambda response: (
                "/api/v1/traffic/stats" in response.url
                and "bucket=day" in response.url
                and response.status == 200
            ),
            timeout=timeout_ms,
        ) as day_response:
            page.locator(".segmented-option", has_text="7 天").click()
        check(
            day_response.value.status == 200,
            "overview range switch requests sampled traffic day buckets",
        )
        wait_for(
            """() => {
                if (!location.search.includes('range=7d')) return false;
                if (document.querySelector('.skeleton')) return false;
                const body = document.body.innerText || '';
                return body.includes('近 7 天');
            }""",
            "overview 7 day range",
        )
        pressed = page.evaluate(
            """() => Array.from(document.querySelectorAll('.segmented-option'))
                .find((button) => button.textContent.includes('7 天'))
                ?.getAttribute('aria-pressed')"""
        )
        check(
            pressed == "true"
            and page.evaluate("() => document.querySelectorAll('.error-state').length") == 0,
            "overview 7 day range updates responsive state",
            f"aria-pressed={pressed!r}",
        )
        page.locator(".segmented-option", has_text="24 小时").click()
        wait_for(
            """() => {
                if (location.search.includes('range=')) return false;
                if (document.querySelector('.skeleton')) return false;
                return (document.body.innerText || '').includes('近 24 小时');
            }""",
            "overview 24 hour range restore",
        )

        page.set_viewport_size({"width": 390, "height": 844})
        page.wait_for_timeout(300)
        overflow = page.evaluate(
            """() => {
                const width = window.innerWidth;
                const scrollWidth = document.documentElement.scrollWidth;
                const bodyScrollWidth = document.body.scrollWidth;
                const page = document.querySelector('.overview-page');
                const rect = page ? page.getBoundingClientRect() : {left: 0, right: 0};
                const leftGap = rect.left;
                const rightGap = width - rect.right;
                const offenders = Array.from(document.querySelectorAll('body *'))
                    .map((element) => {
                        const rect = element.getBoundingClientRect();
                        return {
                            tag: element.tagName,
                            cls: typeof element.className === 'string' ? element.className : '',
                            right: Math.round(rect.right),
                            width: Math.round(rect.width),
                        };
                    })
                    .filter((item) => item.width > 0 && item.right > width + 1)
                    .slice(0, 8);
                return {
                    width,
                    scrollWidth,
                    bodyScrollWidth,
                    leftGap: Math.round(leftGap),
                    rightGap: Math.round(rightGap),
                    offenders,
                };
            }"""
        )
        check(
            int(overflow.get("scrollWidth") or 0) <= int(overflow.get("width") or 0)
            and int(overflow.get("bodyScrollWidth") or 0) <= int(overflow.get("width") or 0),
            "overview mobile layout has no horizontal overflow",
            str(overflow),
        )
        check(
            abs(int(overflow.get("leftGap") or 0) - int(overflow.get("rightGap") or 0)) <= 1,
            "overview mobile page gutters are symmetric",
            str(overflow),
        )
        if screenshot_dir:
            shots = Path(screenshot_dir)
            shots.mkdir(parents=True, exist_ok=True)
            page.screenshot(path=str(shots / "overview-mobile.png"), full_page=True)
        page.set_viewport_size({"width": 1440, "height": 1000})

        check(
            not page_errors and not console_errors,
            "overview browser flow has no page or console errors",
            f"page={page_errors} console={console_errors}",
        )
        return result
    finally:
        if context is not None:
            with contextlib.suppress(Exception):
                context.close()
        if browser is not None:
            with contextlib.suppress(Exception):
                browser.close()
        with contextlib.suppress(Exception):
            playwright.stop()
